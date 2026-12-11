//! Live CachyOS Pacman `.db` mirror client, parser, and unprivileged `.pkg.tar.zst` -> `.deb`
//! bundle staging pipeline (Wave 11; `docs/research/cachyos_kernel_nvidia_mesa_debian.md` §1, §2,
//! §6).
//!
//! Strictly unprivileged and read-only toward host system paths:
//! * Constructs fail-closed HTTPS `/usr/bin/curl` commands enforcing [`cachyos::assert_kernel_tier_lock`]
//!   before any download across [`CpuLevel::repo_priority`] and matching `cachyos-extra-*` repos.
//! * Parses Pacman `.db` `desc` blocks in pure safe Rust into [`cachyos::RepoCatalog`] and
//!   [`NvidiaMirrorCatalog`] / [`ResolvedNvidiaSuite`] descriptors.
//! * Extracts verified `.pkg.tar.zst` archives in pure safe Rust inside a caller-supplied private
//!   `0700` staging directory (never invoking `tar -C` or touching host system paths), verifies
//!   SHA-256 + pinned GPG signatures ([`CACHYOS_PINNED_FINGERPRINTS`]), checks staged releases and
//!   kbuild ELF64 ABI compatibility, builds deterministic `.deb` packages via [`crate::debbuild`],
//!   validates every built `.deb` with [`crate::footprint::check_deb_with_policy`], and writes a
//!   SHA-256 [`WrittenManifest`] ready for `pkexec /usr/libexec/debian-update-helper apply-cachyos-bundle`.

use crate::bootverify::SBVERIFY;
use crate::cachyos::{
    self, CACHYOS_PINNED_FINGERPRINTS, CpuLevel, HostAbiBaseline, KbuildToolAudit, KernelTrack,
    RepoCatalog, RepoPackageEntry, SelectedKernelSet, SignedArtifact,
};
use crate::debbuild::{
    self, Architecture, BuiltDeb, BundleArtifactEntry, DebPackageSpec, MaintainerScript,
    PackageName, TarCompression, WrittenManifest,
};
use crate::debver::DebVersion;
use crate::eac;
use crate::footprint::{self, FootprintPolicy, FootprintVerdict, LocalNvidiaRole};
use crate::nvidia::{self, CachyOsNvidiaSuitePlan, ModuleSource, NvidiaDriverBranch};
use crate::runner::{Cmd, CommandRunner};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default HTTPS base URL for the official CachyOS repository mirror (CDN77).
pub const DEFAULT_CACHYOS_MIRROR: &str = "https://cdn77.cachyos.org/repo";

/// Default HTTPS base URL for the Arch Linux `multilib` mirror (Fastly CDN, used for 32-bit
/// `lib32-mangohud` companion libraries).
pub const DEFAULT_ARCH_MULTILIB_MIRROR: &str =
    "https://fastly.mirror.pkgbuild.com/multilib/os/x86_64";

/// Maximum number of distinct mirrors tried during silent automatic failover.
pub const MAX_MIRROR_FAILOVER_ATTEMPTS: usize = 4;

/// Maximum staleness allowed behind the newest mirror's `Last-Modified` timestamp (24 hours).
pub const MIRROR_STALE_MAX_SECS: i64 = 24 * 3600;

/// Per-mirror HEAD probe timeout used by the parallel mirror ranker.
pub const MIRROR_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum concurrent HEAD probe threads during mirror ranking.
pub const MIRROR_RANK_CONCURRENCY: usize = 7;

/// Curated HTTPS-only allowlist of 14 verified CachyOS repository mirrors (ordered by reliability,
/// with `mirror.cachyos.org` kept strictly as last resort).
pub const CACHYOS_MIRROR_ALLOWLIST: &[&str] = &[
    "https://cdn77.cachyos.org/repo",
    "https://no.mirror.cx/cachyos/repo",
    "https://at.cachyos.org/repo",
    "https://mirror.zyner.org/cachyos/repo",
    "https://nl.mirror.cx/cachyos/repo",
    "https://cdn.lansing2600.org/cachyos/repo",
    "https://us.cachyos.org/repo",
    "https://mirror.init7.net/cachyos/repo",
    "https://repo.c48.uk/cachyos/repo",
    "https://ca.mirror.cx/cachyos/repo",
    "https://mirror.hb9hil.org/cachyos/repo",
    "https://cachyos.doridian.net/repo",
    "https://cachyos.next-works.it/repo",
    "https://mirror.cachyos.org/repo",
];

/// Curated HTTPS-only allowlist of 6 verified Arch Linux `multilib` mirrors for 32-bit companion
/// libraries (`lib32-mangohud`).
pub const ARCH_MULTILIB_MIRROR_ALLOWLIST: &[&str] = &[
    "https://fastly.mirror.pkgbuild.com/multilib/os/x86_64",
    "https://mirror.osbeck.com/archlinux/multilib/os/x86_64",
    "https://geo.mirror.pkgbuild.com/multilib/os/x86_64",
    "https://archlinux.thaller.ws/multilib/os/x86_64",
    "https://mirror.pkgbuild.com/multilib/os/x86_64",
    "https://mirror.rackspace.com/archlinux/multilib/os/x86_64",
];

/// Normalizes a mirror base URL by trimming surrounding whitespace and trailing `/`.
pub fn normalize_mirror_base(url: &str) -> String {
    url.trim().trim_end_matches('/').to_owned()
}

/// Extracts the hostname from an `https://host/...` URL for display in UI summaries.
pub fn mirror_host(url: &str) -> Option<&str> {
    let rest = url.trim().strip_prefix("https://")?;
    let host = rest.split('/').next()?;
    (!host.is_empty()).then_some(host)
}

/// Returns `true` iff `url` (after trimming trailing `/`) is in [`CACHYOS_MIRROR_ALLOWLIST`].
pub fn is_allowed_cachyos_mirror(url: &str) -> bool {
    let norm = normalize_mirror_base(url);
    CACHYOS_MIRROR_ALLOWLIST.contains(&norm.as_str())
}

/// Returns `true` iff `url` (after trimming trailing `/`) is in [`ARCH_MULTILIB_MIRROR_ALLOWLIST`].
pub fn is_allowed_arch_multilib_mirror(url: &str) -> bool {
    let norm = normalize_mirror_base(url);
    ARCH_MULTILIB_MIRROR_ALLOWLIST.contains(&norm.as_str())
}

fn filter_allowed_mirrors(urls: &[String], allowlist: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in urls {
        let norm = normalize_mirror_base(raw);
        if allowlist.contains(&norm.as_str()) && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Filters `urls` strictly through [`CACHYOS_MIRROR_ALLOWLIST`], preserving order and
/// deduplicating. Never permits arbitrary or non-HTTPS mirror injection from config.
pub fn filter_allowed_cachyos_mirrors(urls: &[String]) -> Vec<String> {
    filter_allowed_mirrors(urls, CACHYOS_MIRROR_ALLOWLIST)
}

/// Filters `urls` strictly through [`ARCH_MULTILIB_MIRROR_ALLOWLIST`], preserving order and
/// deduplicating. Never permits arbitrary or non-HTTPS mirror injection from config.
pub fn filter_allowed_arch_multilib_mirrors(urls: &[String]) -> Vec<String> {
    filter_allowed_mirrors(urls, ARCH_MULTILIB_MIRROR_ALLOWLIST)
}

/// Returns the ordered CachyOS mirror failover list: allowlist-filtered `preferred` mirrors first,
/// followed by all remaining curated mirrors from [`CACHYOS_MIRROR_ALLOWLIST`].
pub fn effective_cachyos_mirrors(preferred: &[String]) -> Vec<String> {
    let mut out = filter_allowed_cachyos_mirrors(preferred);
    for &mirror in CACHYOS_MIRROR_ALLOWLIST {
        if !out.iter().any(|m| m == mirror) {
            out.push(mirror.to_owned());
        }
    }
    out
}

/// Returns the ordered Arch `multilib` mirror failover list: allowlist-filtered `preferred`
/// mirrors first, followed by all remaining curated mirrors from [`ARCH_MULTILIB_MIRROR_ALLOWLIST`].
pub fn effective_arch_multilib_mirrors(preferred: &[String]) -> Vec<String> {
    let mut out = filter_allowed_arch_multilib_mirrors(preferred);
    for &mirror in ARCH_MULTILIB_MIRROR_ALLOWLIST {
        if !out.iter().any(|m| m == mirror) {
            out.push(mirror.to_owned());
        }
    }
    out
}

/// Rebases a CachyOS repository file URL (e.g. `https://cdn77.cachyos.org/repo/x86_64_v4/cachyos-znver4/foo.pkg.tar.zst`)
/// onto `new_mirror_base` (e.g. `https://no.mirror.cx/cachyos/repo`), preserving `/<arch>/<repo>/<file>`.
pub fn rewrite_cachyos_url_for_mirror(url: &str, new_mirror_base: &str) -> Option<String> {
    let base = normalize_mirror_base(new_mirror_base);
    validate_https_url(&base).ok()?;
    for marker in ["/x86_64_v4/", "/x86_64_v3/", "/x86_64/"] {
        if let Some(pos) = url.find(marker) {
            let suffix = &url[pos..];
            let candidate = format!("{base}{suffix}");
            if validate_https_url(&candidate).is_ok() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Absolute path to `curl` on Debian.
pub const CURL_BIN: &str = "/usr/bin/curl";

/// Absolute path to `zstd` on Debian.
pub const ZSTD_BIN: &str = "/usr/bin/zstd";

/// Absolute path to `gzip` on Debian.
pub const GZIP_BIN: &str = "/usr/bin/gzip";

/// Absolute path to `xz` on Debian.
pub const XZ_BIN: &str = "/usr/bin/xz";

/// Maximum time allowed for fetching a Pacman `.db` archive.
pub const DB_FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum time allowed for fetching a `.pkg.tar.zst` package archive.
pub const PKG_FETCH_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum time allowed for fetching a detached `.sig` signature file.
pub const SIG_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum time allowed for decompressing a downloaded `.db` or `.pkg.tar.zst` archive.
pub const DECOMPRESS_TIMEOUT: Duration = Duration::from_secs(180);

/// Maximum permitted byte size for a Pacman `.db` file (64 MiB).
pub const MAX_DB_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum permitted byte size for a single `.pkg.tar.zst` package (1 GiB).
pub const MAX_PKG_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum permitted byte size for a detached `.sig` file (64 KiB).
pub const MAX_SIG_BYTES: u64 = 64 * 1024;

/// Maximum cumulative unpacked byte size permitted from a single archive (2 GiB).
pub const MAX_UNPACKED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum time allowed for `sbverify` signature checks on staged EAC EFI payloads.
const SBVERIFY_TIMEOUT: Duration = Duration::from_secs(15);

/// Arch package name for the official CachyOS EAC CA certificate in `x86_64/cachyos`.
pub const CACHYOS_EAC_SIGNING_KEY_PKG: &str = "cachyos-eac-signing-key";

/// Arch package name for the CachyOS-signed `systemd-boot` EFI binary in `x86_64/cachyos`.
pub const CACHYOS_EAC_SYSTEMD_BOOT_PKG: &str = "systemd-boot-cachyos-signed";

/// Debian package name for the locally repackaged EAC CA + signed `systemd-boot` runtime `.deb`.
pub const NORSE_EAC_RUNTIME_DEB_NAME: &str = "norse-cachyos-eac-runtime";

/// Arch Linux package metadata files skipped during extraction and never packed into `.deb`s.
const ARCH_METADATA_FILES: &[&str] =
    &[".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL", ".CHANGELOG"];

/// Core NVIDIA kernel module basenames accepted for prebuilt CachyOS kernel module `.deb`s.
const CORE_NVIDIA_MODULES: &[&str] = &[
    "nvidia.ko.zst",
    "nvidia-drm.ko.zst",
    "nvidia-modeset.ko.zst",
    "nvidia-uvm.ko.zst",
    "nvidia-peermem.ko.zst",
    "nvidia.ko",
    "nvidia-drm.ko",
    "nvidia-modeset.ko",
    "nvidia-uvm.ko",
    "nvidia-peermem.ko",
];

// ---------------------------------------------------------------------------
// 1. Repository URLs & Fail-Closed HTTPS Curl Command Builders
// ---------------------------------------------------------------------------

/// Ordered CachyOS kernel repositories compatible with `level` (delegates to
/// [`CpuLevel::repo_priority`]).
pub fn kernel_repos_for_cpu(level: CpuLevel) -> &'static [&'static str] {
    level.repo_priority()
}

/// Ordered CachyOS extra/NVIDIA repositories compatible with `level`, from most specific to
/// generic `cachyos` fallback.
pub fn extra_repos_for_cpu(level: CpuLevel) -> &'static [&'static str] {
    match level {
        CpuLevel::Znver4 => &[
            "cachyos-extra-znver4",
            "cachyos-extra-v4",
            "cachyos-extra-v3",
            "cachyos",
        ],
        CpuLevel::V4 => &["cachyos-extra-v4", "cachyos-extra-v3", "cachyos"],
        CpuLevel::V3 => &["cachyos-extra-v3", "cachyos"],
        CpuLevel::Baseline => &["cachyos"],
    }
}

/// Maps a known CachyOS repository name to its mirror architecture subdirectory.
fn repo_arch_subdir(repo: &str) -> Result<&'static str, String> {
    match repo {
        "cachyos-znver4"
        | "cachyos-v4"
        | "cachyos-extra-znver4"
        | "cachyos-extra-v4"
        | "cachyos-core-znver4"
        | "cachyos-core-v4" => Ok("x86_64_v4"),
        "cachyos-v3" | "cachyos-extra-v3" | "cachyos-core-v3" => Ok("x86_64_v3"),
        "cachyos" | "cachyos-extra" | "cachyos-core" => Ok("x86_64"),
        other => Err(format!("unsupported CachyOS repository name: {other:?}")),
    }
}

/// Validates that `url` is a clean HTTPS URL without whitespace, control characters, or `..`
/// traversal segments.
pub fn validate_https_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed != url || trimmed.is_empty() {
        return Err("URL must not be empty or have surrounding whitespace".to_owned());
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(format!("refusing non-HTTPS URL: {url:?}"));
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(format!("HTTPS URL is missing host: {url:?}"));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'\'' || b == b'"')
    {
        return Err(format!(
            "HTTPS URL contains whitespace, quotes, or control characters: {url:?}"
        ));
    }
    if trimmed.contains("..") {
        return Err(format!("HTTPS URL must not contain '..': {url:?}"));
    }
    Ok(())
}

/// Validates a package filename from a Pacman `.db` `%FILENAME%` field.
pub fn validate_pkg_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty() || filename.len() > 255 {
        return Err(format!(
            "package filename {filename:?} must be 1..=255 bytes"
        ));
    }
    if filename.starts_with('.') || filename.starts_with('-') {
        return Err(format!(
            "package filename {filename:?} must not start with '.' or '-'"
        ));
    }
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err(format!(
            "package filename {filename:?} contains path separators or traversal"
        ));
    }
    if !filename.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b':' | b'~' | b'@')
    }) {
        return Err(format!(
            "package filename {filename:?} contains disallowed characters"
        ));
    }
    Ok(())
}

/// Constructs the trailing-slash HTTPS base URL for `repo` under `mirror_base`
/// (e.g. `https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/`).
pub fn repo_base_url(mirror_base: &str, repo: &str) -> Result<String, String> {
    let base = mirror_base.trim_end_matches('/');
    validate_https_url(base)?;
    let arch_dir = repo_arch_subdir(repo)?;
    let url = format!("{base}/{arch_dir}/{repo}/");
    validate_https_url(&url)?;
    Ok(url)
}

/// Constructs the HTTPS Pacman `.db` URL for `repo` under `mirror_base`
/// (e.g. `https://cdn77.cachyos.org/repo/x86_64_v4/cachyos-znver4/cachyos-znver4.db`).
pub fn repo_db_url(mirror_base: &str, repo: &str) -> Result<String, String> {
    let base = repo_base_url(mirror_base, repo)?;
    let url = format!("{base}{repo}.db");
    validate_https_url(&url)?;
    Ok(url)
}

/// Constructs the HTTPS Pacman `.db.sig` URL for `repo` under `mirror_base`
/// (e.g. `https://cdn77.cachyos.org/repo/x86_64_v4/cachyos-znver4/cachyos-znver4.db.sig`).
pub fn repo_db_sig_url(mirror_base: &str, repo: &str) -> Result<String, String> {
    let db_url = repo_db_url(mirror_base, repo)?;
    let url = format!("{db_url}.sig");
    validate_https_url(&url)?;
    Ok(url)
}

/// Builds a tier-locked HTTPS `/usr/bin/curl` command to fetch `repo.db.sig` into `dest_path`.
pub fn fetch_repo_db_sig_cmd(
    mirror_base: &str,
    host_level: CpuLevel,
    repo: &str,
    dest_path: &Path,
) -> Result<Cmd, String> {
    let url = repo_db_sig_url(mirror_base, repo)?;
    cachyos::assert_kernel_tier_lock(host_level, &url)?;
    curl_fetch_to_file_cmd(&url, dest_path, MAX_SIG_BYTES, SIG_FETCH_TIMEOUT)
}

/// Constructs `(pkg_url, sig_url)` for `filename` inside `repo` under `mirror_base`.
pub fn package_urls(
    mirror_base: &str,
    repo: &str,
    filename: &str,
) -> Result<(String, String), String> {
    validate_pkg_filename(filename)?;
    let base = repo_base_url(mirror_base, repo)?;
    let pkg_url = format!("{base}{filename}");
    let sig_url = format!("{pkg_url}.sig");
    validate_https_url(&pkg_url)?;
    validate_https_url(&sig_url)?;
    Ok((pkg_url, sig_url))
}

fn validate_dest_path<'a>(path: &'a Path, label: &str) -> Result<&'a str, String> {
    let s = path
        .to_str()
        .ok_or_else(|| format!("{label} path is not valid UTF-8"))?;
    if s.is_empty() {
        return Err(format!("{label} path must not be empty"));
    }
    if s.starts_with('-') {
        return Err(format!("{label} path must not start with '-'"));
    }
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(format!("{label} path contains control characters"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{label} path must not contain '..'"));
    }
    Ok(s)
}

/// Builds a fail-closed HTTPS `/usr/bin/curl` command writing `url` to `dest_path` with strict
/// TLS (`--proto =https --proto-redir =https --tlsv1.2`), bounded `--max-filesize`, and timeouts.
pub fn curl_fetch_to_file_cmd(
    url: &str,
    dest_path: &Path,
    max_bytes: u64,
    timeout: Duration,
) -> Result<Cmd, String> {
    validate_https_url(url)?;
    let dest_str = validate_dest_path(dest_path, "destination")?;
    if max_bytes == 0 {
        return Err("max_bytes must be greater than zero".to_owned());
    }
    let max_time_secs = timeout.as_secs().max(1);
    let connect_secs = max_time_secs.min(15);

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
            &max_bytes.to_string(),
            "--connect-timeout",
            &connect_secs.to_string(),
            "--max-time",
            &max_time_secs.to_string(),
            "--output",
            dest_str,
            "--",
            url,
        ])
        .timeout(timeout.saturating_add(Duration::from_secs(10))))
}

/// Builds a tier-locked HTTPS `/usr/bin/curl` command to fetch `repo.db` into `dest_path`.
///
/// Refuses any repository whose required ISA level exceeds `host_level` via
/// [`cachyos::assert_kernel_tier_lock`].
pub fn fetch_repo_db_cmd(
    mirror_base: &str,
    host_level: CpuLevel,
    repo: &str,
    dest_path: &Path,
) -> Result<Cmd, String> {
    let url = repo_db_url(mirror_base, repo)?;
    cachyos::assert_kernel_tier_lock(host_level, &url)?;
    curl_fetch_to_file_cmd(&url, dest_path, MAX_DB_BYTES, DB_FETCH_TIMEOUT)
}

// ---------------------------------------------------------------------------
// 2. Pure-Rust Pacman `.db` `desc` Parser & Catalog Builders
// ---------------------------------------------------------------------------

/// One parsed package `desc` entry from a Pacman `.db` archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacmanDesc {
    /// `%FILENAME%` (e.g. `linux-cachyos-7.3.5-2-x86_64_v4.pkg.tar.zst`).
    pub filename: String,
    /// `%NAME%` (e.g. `linux-cachyos`).
    pub name: String,
    /// `%VERSION%` (e.g. `7.3.5-2`).
    pub version: String,
    /// `%SHA256SUM%` normalized to 64 lowercase hexadecimal characters.
    pub sha256sum: String,
    /// Optional base64 `%PGPSIG%` embedded signature block.
    pub pgpsig: Option<String>,
    /// `%DEPENDS%` dependency entries.
    pub depends: Vec<String>,
    /// `%PROVIDES%` virtual provision entries.
    pub provides: Vec<String>,
}

fn validate_and_normalize_sha256(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 digest {trimmed:?}: expected 64 hexadecimal characters"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Parses a single Pacman `.db` `desc` block into a [`PacmanDesc`].
///
/// Extracts `%FILENAME%`, `%NAME%`, `%VERSION%`, `%SHA256SUM%`, `%PGPSIG%`, `%DEPENDS%`, and
/// `%PROVIDES%`. Fails closed if any required field (`FILENAME`, `NAME`, `VERSION`, `SHA256SUM`)
/// is missing or malformed.
pub fn parse_pacman_desc(text: &str) -> Result<PacmanDesc, String> {
    let mut filename: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut sha256sum: Option<String> = None;
    let mut pgpsig: Option<String> = None;
    let mut depends = Vec::new();
    let mut provides = Vec::new();

    let mut current_key: Option<&str> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            current_key = None;
            continue;
        }
        if trimmed.starts_with('%') && trimmed.ends_with('%') && trimmed.len() > 2 {
            current_key = Some(&trimmed[1..trimmed.len() - 1]);
            continue;
        }
        let Some(key) = current_key else {
            continue;
        };
        match key {
            "FILENAME" if filename.is_none() => filename = Some(trimmed.to_owned()),
            "NAME" if name.is_none() => name = Some(trimmed.to_owned()),
            "VERSION" if version.is_none() => version = Some(trimmed.to_owned()),
            "SHA256SUM" if sha256sum.is_none() => sha256sum = Some(trimmed.to_owned()),
            "PGPSIG" if pgpsig.is_none() => pgpsig = Some(trimmed.to_owned()),
            "DEPENDS" => depends.push(trimmed.to_owned()),
            "PROVIDES" => provides.push(trimmed.to_owned()),
            _ => {}
        }
    }

    let filename = filename.ok_or_else(|| "pacman desc missing %FILENAME%".to_owned())?;
    validate_pkg_filename(&filename)?;
    let name = name.ok_or_else(|| format!("pacman desc for {filename} missing %NAME%"))?;
    if name.is_empty() || name.chars().any(char::is_whitespace) {
        return Err(format!("invalid %NAME% {name:?} in pacman desc"));
    }
    let version = version.ok_or_else(|| format!("pacman desc for {name} missing %VERSION%"))?;
    if version.is_empty() || version.chars().any(char::is_whitespace) {
        return Err(format!("invalid %VERSION% {version:?} in pacman desc"));
    }
    let sha_raw = sha256sum.ok_or_else(|| format!("pacman desc for {name} missing %SHA256SUM%"))?;
    let sha256sum = validate_and_normalize_sha256(&sha_raw)?;

    Ok(PacmanDesc {
        filename,
        name,
        version,
        sha256sum,
        pgpsig,
        depends,
        provides,
    })
}

/// Parses every `<pkg>-<ver>/desc` entry inside an uncompressed Pacman `.db` tar byte slice.
pub fn parse_db_entries(tar_bytes: &[u8]) -> Result<Vec<PacmanDesc>, String> {
    let mut entries = Vec::new();
    let mut cursor = io::Cursor::new(tar_bytes);
    let mut total_read = 0u64;

    while let Some(tar_entry) = read_next_tar_entry(&mut cursor, MAX_DB_BYTES, &mut total_read)? {
        if !matches!(tar_entry.kind, TarEntryKind::File) {
            continue;
        }
        let clean = tar_entry
            .path
            .trim_start_matches("./")
            .trim_end_matches('/');
        let is_desc = clean == "desc" || clean.ends_with("/desc");
        if !is_desc {
            continue;
        }
        let text = String::from_utf8(tar_entry.data)
            .map_err(|_| format!("pacman db entry {clean:?} is not valid UTF-8"))?;
        entries.push(parse_pacman_desc(&text)?);
    }

    entries.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.filename.cmp(&b.filename))
    });
    Ok(entries)
}

/// Reads and parses a Pacman `.db` file from disk (automatically decompressing zstd, gzip, or xz
/// via `runner`, or reading directly if already an uncompressed tar archive).
pub fn read_pacman_db_file(
    runner: &dyn CommandRunner,
    db_path: &Path,
) -> Result<Vec<PacmanDesc>, String> {
    let meta = fs::symlink_metadata(db_path)
        .map_err(|e| format!("failed to stat {}: {e}", db_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular or symlink pacman db file {}",
            db_path.display()
        ));
    }
    if meta.len() > MAX_DB_BYTES {
        return Err(format!(
            "pacman db {} exceeds maximum size ({} > {MAX_DB_BYTES} bytes)",
            db_path.display(),
            meta.len()
        ));
    }

    let mut header = [0u8; 6];
    let n = {
        let mut f = File::open(db_path)
            .map_err(|e| format!("failed to open {}: {e}", db_path.display()))?;
        f.read(&mut header)
            .map_err(|e| format!("failed to read {}: {e}", db_path.display()))?
    };

    let compression = detect_compression_magic(&header[..n]);
    let tar_bytes = match compression {
        ArchiveCompression::None => {
            fs::read(db_path).map_err(|e| format!("failed to read {}: {e}", db_path.display()))?
        }
        other => decompress_to_bytes(runner, db_path, other, MAX_DB_BYTES)?,
    };

    parse_db_entries(&tar_bytes)
}

/// Parsed package index for a single CachyOS repository (e.g. `cachyos-znver4` or
/// `cachyos-extra-znver4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorRepoIndex {
    /// Repository name (e.g. `cachyos-znver4`).
    pub repo: String,
    /// Trailing-slash HTTPS base URL of the repository.
    pub base_url: String,
    /// Parsed `desc` entries from `<repo>.db`.
    pub entries: Vec<PacmanDesc>,
}

impl MirrorRepoIndex {
    /// Builds a [`MirrorRepoIndex`] from `mirror_base`, `repo`, and parsed [`PacmanDesc`] entries.
    pub fn new(mirror_base: &str, repo: &str, entries: Vec<PacmanDesc>) -> Result<Self, String> {
        let base_url = repo_base_url(mirror_base, repo)?;
        Ok(Self {
            repo: repo.to_owned(),
            base_url,
            entries,
        })
    }

    /// Converts this repository index into a [`cachyos::RepoCatalog`] ready to feed
    /// [`cachyos::select_best_kernel_set`].
    pub fn to_repo_catalog(&self) -> Result<RepoCatalog, String> {
        let mut packages = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            validate_pkg_filename(&entry.filename)?;
            let url = format!("{}{}", self.base_url, entry.filename);
            let sig_url = format!("{url}.sig");
            validate_https_url(&url)?;
            validate_https_url(&sig_url)?;
            packages.push(RepoPackageEntry {
                name: entry.name.clone(),
                version: entry.version.clone(),
                url,
                sig_url: Some(sig_url),
            });
        }
        Ok(RepoCatalog {
            repo: self.repo.clone(),
            packages,
        })
    }

    /// Builds a `url -> lowercase sha256` lookup table for every package in this repository.
    pub fn sha256_by_url(&self) -> Result<BTreeMap<String, String>, String> {
        let mut map = BTreeMap::new();
        for entry in &self.entries {
            validate_pkg_filename(&entry.filename)?;
            let url = format!("{}{}", self.base_url, entry.filename);
            map.insert(url, entry.sha256sum.clone());
        }
        Ok(map)
    }

    /// Builds a [`MirrorPackageRef`] for `entry` in this repository, enforcing
    /// [`cachyos::assert_kernel_tier_lock`] against `host_level`.
    pub fn package_ref(
        &self,
        host_level: CpuLevel,
        entry: &PacmanDesc,
    ) -> Result<MirrorPackageRef, String> {
        validate_pkg_filename(&entry.filename)?;
        let url = format!("{}{}", self.base_url, entry.filename);
        let sig_url = format!("{url}.sig");
        validate_https_url(&url)?;
        validate_https_url(&sig_url)?;
        cachyos::assert_kernel_tier_lock(host_level, &url)?;
        cachyos::assert_kernel_tier_lock(host_level, &sig_url)?;
        Ok(MirrorPackageRef {
            repo: self.repo.clone(),
            name: entry.name.clone(),
            version: entry.version.clone(),
            filename: entry.filename.clone(),
            url,
            sig_url,
            sha256: entry.sha256sum.clone(),
        })
    }
}

/// Converts a slice of [`MirrorRepoIndex`] into `(Vec<RepoCatalog>, BTreeMap<url, sha256>)` for
/// direct use with [`cachyos::select_best_kernel_set`] and [`stage_cachyos_kernel_bundle`].
pub fn build_kernel_catalogs(
    repos: &[MirrorRepoIndex],
) -> Result<(Vec<RepoCatalog>, BTreeMap<String, String>), String> {
    let mut catalogs = Vec::with_capacity(repos.len());
    let mut sha_map = BTreeMap::new();
    for repo in repos {
        catalogs.push(repo.to_repo_catalog()?);
        for (url, sha) in repo.sha256_by_url()? {
            sha_map.insert(url, sha);
        }
    }
    Ok((catalogs, sha_map))
}

/// Fetches and parses all compatible CachyOS kernel `.db` repositories for `host_level` into
/// [`MirrorRepoIndex`] records inside `staging_dir`.
pub fn fetch_kernel_repo_indexes(
    runner: &dyn CommandRunner,
    mirror_base: &str,
    host_level: CpuLevel,
    staging_dir: &Path,
) -> Result<Vec<MirrorRepoIndex>, String> {
    let db_dir = ensure_private_subdir(staging_dir, "repo-dbs")?;
    let mut indexes = Vec::new();
    let mut errors = Vec::new();

    for &repo in kernel_repos_for_cpu(host_level) {
        let db_path = db_dir.join(format!("{repo}.db"));
        let cmd = fetch_repo_db_cmd(mirror_base, host_level, repo, &db_path)?;
        match run_checked_cmd(runner, &cmd, &format!("curl {repo}.db")) {
            Ok(()) => {
                let entries = read_pacman_db_file(runner, &db_path)?;
                indexes.push(MirrorRepoIndex::new(mirror_base, repo, entries)?);
            }
            Err(e) => errors.push(format!("{repo}: {e}")),
        }
    }

    if indexes.is_empty() {
        return Err(format!(
            "failed to fetch any compatible CachyOS kernel repository db: {}",
            errors.join("; ")
        ));
    }
    Ok(indexes)
}

// ---------------------------------------------------------------------------
// 2b. Verified `.db.sig` Fetch, Silent Mirror Failover, Parallel Ranker & Self-Healing Keyring
// ---------------------------------------------------------------------------

/// Fetches `<repo>.db` AND `<repo>.db.sig` with silent failover across up to
/// [`MAX_MIRROR_FAILOVER_ATTEMPTS`] allowlisted CachyOS mirrors, verifies `<repo>.db.sig` via
/// `gpgv` against [`CACHYOS_PINNED_FINGERPRINTS`] (with 1-time automatic keyring refresh on
/// expired/missing key), and parses the verified Pacman database into a [`MirrorRepoIndex`].
pub fn fetch_repo_db_verified_with_failover(
    runner: &dyn CommandRunner,
    preferred_mirrors: &[String],
    host_level: CpuLevel,
    repo: &str,
    keyring_path: &Path,
    staging_dir: &Path,
) -> Result<MirrorRepoIndex, String> {
    cachyos::assert_kernel_tier_lock(host_level, repo)?;
    let db_dir = ensure_private_subdir(staging_dir, "repo-dbs")?;
    let resolved_keyring = cachyos::resolve_or_materialize_cachyos_keyring(keyring_path, staging_dir)?;
    let mirrors = effective_cachyos_mirrors(preferred_mirrors);
    let db_path = db_dir.join(format!("{repo}.db"));
    let sig_path = db_dir.join(format!("{repo}.db.sig"));

    let mut errors = Vec::new();
    for mirror in mirrors.iter().take(MAX_MIRROR_FAILOVER_ATTEMPTS) {
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_file(&sig_path);

        let db_cmd = match fetch_repo_db_cmd(mirror, host_level, repo, &db_path) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{mirror}: {e}"));
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &db_cmd, &format!("curl {repo}.db ({mirror})")) {
            errors.push(format!("{mirror}: {e}"));
            continue;
        }

        let sig_cmd = match fetch_repo_db_sig_cmd(mirror, host_level, repo, &sig_path) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{mirror}: {e}"));
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &sig_cmd, &format!("curl {repo}.db.sig ({mirror})"))
        {
            errors.push(format!("{mirror}: {e}"));
            continue;
        }

        let artifact = [SignedArtifact {
            keyring: resolved_keyring.as_path(),
            sig_path: sig_path.as_path(),
            payload_path: db_path.as_path(),
        }];
        if let Err(e) =
            verify_cachyos_artifacts_with_self_heal(runner, &artifact, &mirrors, staging_dir)
        {
            errors.push(format!("{mirror} (.db.sig verify): {e}"));
            continue;
        }

        match read_pacman_db_file(runner, &db_path) {
            Ok(entries) => return MirrorRepoIndex::new(mirror, repo, entries),
            Err(e) => errors.push(format!("{mirror} (parse {repo}.db): {e}")),
        }
    }

    Err(format!(
        "failed to fetch and verify {repo}.db after {} mirror attempts: {}",
        mirrors.len().min(MAX_MIRROR_FAILOVER_ATTEMPTS),
        errors.join("; ")
    ))
}

/// Fetches and `.db.sig`-verifies all compatible CachyOS kernel repositories for `host_level`
/// with silent mirror failover.
pub fn fetch_kernel_repo_indexes_with_failover(
    runner: &dyn CommandRunner,
    preferred_mirrors: &[String],
    host_level: CpuLevel,
    keyring_path: &Path,
    staging_dir: &Path,
) -> Result<Vec<MirrorRepoIndex>, String> {
    let mut indexes = Vec::new();
    let mut errors = Vec::new();
    for &repo in kernel_repos_for_cpu(host_level) {
        match fetch_repo_db_verified_with_failover(
            runner,
            preferred_mirrors,
            host_level,
            repo,
            keyring_path,
            staging_dir,
        ) {
            Ok(idx) => indexes.push(idx),
            Err(e) => errors.push(format!("{repo}: {e}")),
        }
    }
    if indexes.is_empty() {
        return Err(format!(
            "failed to fetch any compatible CachyOS kernel repository db: {}",
            errors.join("; ")
        ));
    }
    Ok(indexes)
}

/// Downloads a CachyOS package archive and its detached `.sig` with silent failover across up to
/// [`MAX_MIRROR_FAILOVER_ATTEMPTS`] mirrors, verifying `expected_sha256` on every attempt.
///
/// Returns the winning package URL on success.
#[allow(clippy::too_many_arguments)]
pub fn download_cachyos_package_with_failover(
    runner: &dyn CommandRunner,
    primary_url: &str,
    primary_sig_url: &str,
    expected_sha256: &str,
    host_level: CpuLevel,
    preferred_mirrors: &[String],
    pkg_path: &Path,
    sig_path: &Path,
    label: &str,
) -> Result<String, String> {
    let norm_sha = validate_and_normalize_sha256(expected_sha256)?;
    validate_https_url(primary_url)?;
    validate_https_url(primary_sig_url)?;
    cachyos::assert_kernel_tier_lock(host_level, primary_url)?;
    cachyos::assert_kernel_tier_lock(host_level, primary_sig_url)?;

    let mut candidates: Vec<(String, String)> =
        vec![(primary_url.to_owned(), primary_sig_url.to_owned())];
    for mirror in effective_cachyos_mirrors(preferred_mirrors) {
        if candidates.len() >= MAX_MIRROR_FAILOVER_ATTEMPTS {
            break;
        }
        if let (Some(u), Some(s)) = (
            rewrite_cachyos_url_for_mirror(primary_url, &mirror),
            rewrite_cachyos_url_for_mirror(primary_sig_url, &mirror),
        ) && !candidates.iter().any(|(existing, _)| existing == &u)
        {
            candidates.push((u, s));
        }
    }

    let mut errors = Vec::new();
    for (url, sig_url) in &candidates {
        if let Err(e) = cachyos::assert_kernel_tier_lock(host_level, url)
            .and_then(|_| cachyos::assert_kernel_tier_lock(host_level, sig_url))
        {
            errors.push(e);
            continue;
        }
        let _ = fs::remove_file(pkg_path);
        let _ = fs::remove_file(sig_path);

        let pkg_cmd = match curl_fetch_to_file_cmd(url, pkg_path, MAX_PKG_BYTES, PKG_FETCH_TIMEOUT)
        {
            Ok(c) => c,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &pkg_cmd, &format!("download {label}")) {
            errors.push(e);
            continue;
        }

        let sig_cmd = match curl_fetch_to_file_cmd(
            sig_url,
            sig_path,
            MAX_SIG_BYTES,
            SIG_FETCH_TIMEOUT,
        ) {
            Ok(c) => c,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &sig_cmd, &format!("download {label} signature")) {
            errors.push(e);
            continue;
        }

        match debbuild::sha256_file(pkg_path, MAX_PKG_BYTES) {
            Ok((actual_sha, _)) if actual_sha == norm_sha => return Ok(url.clone()),
            Ok((actual_sha, _)) => {
                let _ = fs::remove_file(pkg_path);
                let _ = fs::remove_file(sig_path);
                errors.push(format!(
                    "SHA-256 mismatch for {label} ({}): expected {norm_sha}, got {actual_sha}",
                    pkg_path.display()
                ));
            }
            Err(e) => {
                let _ = fs::remove_file(pkg_path);
                let _ = fs::remove_file(sig_path);
                errors.push(format!("failed to hash {label}: {e}"));
            }
        }
    }

    Err(errors
        .into_iter()
        .next()
        .unwrap_or_else(|| format!("failed to download {label}")))
}

/// Fetches and parses Arch Linux `multilib.db` with silent failover across up to
/// [`MAX_MIRROR_FAILOVER_ATTEMPTS`] allowlisted mirrors.
///
/// Returns `(winning_mirror_base, entries)`.
pub fn fetch_arch_multilib_db_with_failover(
    runner: &dyn CommandRunner,
    preferred_mirrors: &[String],
    db_path: &Path,
) -> Result<(String, Vec<PacmanDesc>), String> {
    let mirrors = effective_arch_multilib_mirrors(preferred_mirrors);
    let mut errors = Vec::new();
    for mirror in mirrors.iter().take(MAX_MIRROR_FAILOVER_ATTEMPTS) {
        let _ = fs::remove_file(db_path);
        let db_url = format!("{mirror}/multilib.db");
        let cmd = match curl_fetch_to_file_cmd(&db_url, db_path, MAX_DB_BYTES, DB_FETCH_TIMEOUT) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{mirror}: {e}"));
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &cmd, &format!("curl multilib.db ({mirror})")) {
            errors.push(format!("{mirror}: {e}"));
            continue;
        }
        match read_pacman_db_file(runner, db_path) {
            Ok(entries) => return Ok((mirror.clone(), entries)),
            Err(e) => errors.push(format!("{mirror} (parse multilib.db): {e}")),
        }
    }
    Err(format!(
        "failed to fetch Arch multilib.db after {} mirror attempts: {}",
        mirrors.len().min(MAX_MIRROR_FAILOVER_ATTEMPTS),
        errors.join("; ")
    ))
}

/// Downloads a package archive from Arch Linux `multilib` with silent failover across up to
/// [`MAX_MIRROR_FAILOVER_ATTEMPTS`] allowlisted mirrors, verifying `expected_sha256`.
///
/// Returns the winning package URL.
pub fn download_arch_multilib_package_with_failover(
    runner: &dyn CommandRunner,
    filename: &str,
    expected_sha256: &str,
    preferred_mirrors: &[String],
    pkg_path: &Path,
) -> Result<String, String> {
    validate_pkg_filename(filename)?;
    let norm_sha = validate_and_normalize_sha256(expected_sha256)?;
    let mirrors = effective_arch_multilib_mirrors(preferred_mirrors);
    let mut errors = Vec::new();
    for mirror in mirrors.iter().take(MAX_MIRROR_FAILOVER_ATTEMPTS) {
        let _ = fs::remove_file(pkg_path);
        let url = format!("{mirror}/{filename}");
        let cmd = match curl_fetch_to_file_cmd(&url, pkg_path, MAX_PKG_BYTES, PKG_FETCH_TIMEOUT) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{mirror}: {e}"));
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &cmd, &format!("download {filename} ({mirror})")) {
            errors.push(format!("{mirror}: {e}"));
            continue;
        }
        match debbuild::sha256_file(pkg_path, MAX_PKG_BYTES) {
            Ok((actual_sha, _)) if actual_sha == norm_sha => return Ok(url),
            Ok((actual_sha, _)) => {
                let _ = fs::remove_file(pkg_path);
                errors.push(format!(
                    "SHA-256 mismatch for {filename} from {mirror}: expected {norm_sha}, got {actual_sha}"
                ));
            }
            Err(e) => {
                let _ = fs::remove_file(pkg_path);
                errors.push(format!("failed to hash {filename}: {e}"));
            }
        }
    }
    Err(format!(
        "failed to download {filename} from Arch multilib after {} mirror attempts: {}",
        mirrors.len().min(MAX_MIRROR_FAILOVER_ATTEMPTS),
        errors.join("; ")
    ))
}

/// Refreshes the pinned CachyOS OpenPGP keyring (`882DCFE48E2051D48E2562ABF3B607488DB35A47`) in
/// an isolated `0700` `GNUPGHOME` and writes it atomically (`0600`) to `dest_path`.
///
/// Cascades through three MITM-safe sources:
/// 1. `cachyos-keyring-*.pkg.tar.zst` from CachyOS mirrors (`usr/share/pacman/keyrings/cachyos.gpg`)
/// 2. `https://keys.openpgp.org/vks/v1/by-fingerprint/882DCFE48E2051D48E2562ABF3B607488DB35A47`
/// 3. `https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x882DCFE48E2051D48E2562ABF3B607488DB35A47`
///
/// Only the pinned primary fingerprint is exported and validated; revoked or foreign keys fail
/// closed immediately.
pub fn refresh_cachyos_keyring(
    runner: &dyn CommandRunner,
    preferred_mirrors: &[String],
    dest_path: &Path,
    work_dir: &Path,
) -> Result<PathBuf, String> {
    let refresh_work = ensure_private_subdir(work_dir, "keyring-refresh")?;
    let now_unix = cachyos::now_unix_secs();
    let mut errors = Vec::new();

    // Source 1: `cachyos-keyring` package from CachyOS `x86_64/cachyos` mirror.
    match fetch_cachyos_keyring_bytes_from_mirror(runner, preferred_mirrors, &refresh_work) {
        Ok(raw_bytes) => {
            match cachyos::extract_pinned_key_in_isolated_gnupghome(
                runner,
                &raw_bytes,
                cachyos::CACHYOS_PRIMARY_GPG_FINGERPRINT,
                &refresh_work,
                now_unix,
            ) {
                Ok(exported) => {
                    cachyos::write_keyring_atomically(dest_path, &exported)?;
                    return Ok(dest_path.to_path_buf());
                }
                Err(e) => {
                    if e.contains("revoked") {
                        return Err(e);
                    }
                    errors.push(format!("cachyos-keyring package: {e}"));
                }
            }
        }
        Err(e) => errors.push(format!("cachyos-keyring package: {e}")),
    }

    // Source 2 & 3: Pinned-fingerprint keyservers (keys.openpgp.org -> keyserver.ubuntu.com).
    for (label, url) in [
        ("keys.openpgp.org", cachyos::CACHYOS_KEYSERVER_OPENPGP_URL),
        (
            "keyserver.ubuntu.com",
            cachyos::CACHYOS_KEYSERVER_UBUNTU_URL,
        ),
    ] {
        let key_path = refresh_work.join(format!("{label}.asc"));
        let _ = fs::remove_file(&key_path);
        let cmd = match curl_fetch_to_file_cmd(url, &key_path, 512 * 1024, SIG_FETCH_TIMEOUT) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{label}: {e}"));
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &cmd, &format!("fetch key from {label}")) {
            errors.push(format!("{label}: {e}"));
            continue;
        }
        let raw_bytes = match fs::read(&key_path) {
            Ok(b) if !b.is_empty() => b,
            Ok(_) => {
                errors.push(format!("{label}: empty response"));
                continue;
            }
            Err(e) => {
                errors.push(format!("{label}: failed to read fetched key: {e}"));
                continue;
            }
        };
        match cachyos::extract_pinned_key_in_isolated_gnupghome(
            runner,
            &raw_bytes,
            cachyos::CACHYOS_PRIMARY_GPG_FINGERPRINT,
            &refresh_work,
            now_unix,
        ) {
            Ok(exported) => {
                cachyos::write_keyring_atomically(dest_path, &exported)?;
                return Ok(dest_path.to_path_buf());
            }
            Err(e) => {
                if e.contains("revoked") {
                    return Err(e);
                }
                errors.push(format!("{label}: {e}"));
            }
        }
    }

    Err(format!(
        "failed to refresh pinned CachyOS keyring ({}): {}",
        cachyos::CACHYOS_PRIMARY_GPG_FINGERPRINT,
        errors.join("; ")
    ))
}

fn fetch_cachyos_keyring_bytes_from_mirror(
    runner: &dyn CommandRunner,
    preferred_mirrors: &[String],
    work_dir: &Path,
) -> Result<Vec<u8>, String> {
    let mirrors = effective_cachyos_mirrors(preferred_mirrors);
    let db_path = work_dir.join("cachyos-keyring-refresh.db");
    let pkg_path = work_dir.join("cachyos-keyring.pkg.tar.zst");
    let ext_dir = ensure_private_subdir(work_dir, "cachyos-keyring-ext")?;
    let mut errors = Vec::new();

    for mirror in mirrors.iter().take(MAX_MIRROR_FAILOVER_ATTEMPTS) {
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_file(&pkg_path);
        let db_cmd = match fetch_repo_db_cmd(mirror, CpuLevel::Baseline, "cachyos", &db_path) {
            Ok(c) => c,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &db_cmd, "fetch cachyos.db for keyring refresh") {
            errors.push(e);
            continue;
        }
        let entries = match read_pacman_db_file(runner, &db_path) {
            Ok(e) => e,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let Some(pkg) = entries.into_iter().find(|e| e.name == "cachyos-keyring") else {
            errors.push(format!("{mirror}: cachyos-keyring not found in cachyos.db"));
            continue;
        };
        let (pkg_url, _) = match package_urls(mirror, "cachyos", &pkg.filename) {
            Ok(u) => u,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let pkg_cmd = match curl_fetch_to_file_cmd(&pkg_url, &pkg_path, 4 * 1024 * 1024, DB_FETCH_TIMEOUT)
        {
            Ok(c) => c,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if let Err(e) = run_checked_cmd(runner, &pkg_cmd, "download cachyos-keyring package") {
            errors.push(e);
            continue;
        }
        let Ok((actual_sha, _)) = debbuild::sha256_file(&pkg_path, 4 * 1024 * 1024) else {
            errors.push("failed to hash cachyos-keyring package".to_owned());
            continue;
        };
        if actual_sha != pkg.sha256sum {
            errors.push("SHA-256 mismatch on cachyos-keyring package".to_owned());
            continue;
        }
        if let Err(e) = extract_arch_package_safely(runner, &pkg_path, &ext_dir, false) {
            errors.push(e);
            continue;
        }
        let gpg_file = ext_dir.join("usr/share/pacman/keyrings/cachyos.gpg");
        match fs::read(&gpg_file) {
            Ok(bytes) if !bytes.is_empty() => return Ok(bytes),
            Ok(_) => errors.push("extracted cachyos.gpg is empty".to_owned()),
            Err(e) => errors.push(format!("missing usr/share/pacman/keyrings/cachyos.gpg: {e}")),
        }
    }
    Err(errors.join("; "))
}

/// Verifies `artifacts` against [`CACHYOS_PINNED_FINGERPRINTS`] with automatic 1-time
/// pinned-fingerprint keyring refresh on `EXPKEYSIG` / `EXPSIG` / `NO_PUBKEY`.
pub fn verify_cachyos_artifacts_with_self_heal(
    runner: &dyn CommandRunner,
    artifacts: &[SignedArtifact<'_>],
    preferred_mirrors: &[String],
    work_dir: &Path,
) -> Result<(), String> {
    cachyos::verify_package_set_pinned_with_self_heal(
        runner,
        artifacts,
        CACHYOS_PINNED_FINGERPRINTS,
        || {
            let dest = cachyos::default_cachyos_keyring_state_path()
                .unwrap_or_else(|| work_dir.join("refreshed-cachyos-keyring.gpg"));
            refresh_cachyos_keyring(runner, preferred_mirrors, &dest, work_dir)
        },
    )
}

// ---------------------------------------------------------------------------
// 2c. Parallel Freshness-Checked Mirror Ranker
// ---------------------------------------------------------------------------

/// Classification of one mirror probed by the parallel mirror ranker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MirrorProbeStatus {
    /// Mirror responded HTTP 200 (with valid `.db.sig` for CachyOS) and is within 24h of newest.
    Fresh,
    /// Mirror responded HTTP 200 but its `Last-Modified` timestamp is >24h behind the newest mirror.
    Stale { behind_hours: u64 },
    /// Mirror timed out, failed TLS/HTTP, or omitted a valid `Last-Modified` header.
    Unreachable(String),
}

/// Result of probing one mirror during ranking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorProbeResult {
    /// Normalized HTTPS base URL.
    pub url: String,
    /// Display hostname (e.g. `no.mirror.cx`).
    pub host: String,
    /// Measured round-trip time in milliseconds, when reachable.
    pub rtt_ms: Option<u64>,
    /// Parsed HTTP `Last-Modified` UNIX timestamp, when present.
    pub last_modified_unix: Option<i64>,
    /// Freshness/reachability verdict.
    pub status: MirrorProbeStatus,
}

/// Complete output of a parallel mirror ranking run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MirrorRankReport {
    /// Ranked fresh mirror URLs ordered fastest-first (ready to persist in `config.json`).
    pub ranked_urls: Vec<String>,
    /// Per-mirror probe details sorted Fresh (by RTT) -> Stale -> Unreachable.
    pub probes: Vec<MirrorProbeResult>,
    /// Newest `Last-Modified` UNIX timestamp observed across all responding mirrors.
    pub newest_last_modified_unix: Option<i64>,
}

/// Raw result returned by a single mirror HEAD probe before cross-mirror freshness filtering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawMirrorProbe {
    pub url: String,
    pub rtt_ms: Option<u64>,
    pub last_modified_unix: Option<i64>,
    pub error: Option<String>,
}

/// Parses an RFC 7231 / IMF-fixdate HTTP `Last-Modified` header value (e.g.
/// `Sat, 05 Dec 2026 11:22:33 GMT`) into a UNIX timestamp (seconds since 1970-01-01T00:00:00Z).
pub fn parse_http_date_unix(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    // Strip optional weekday prefix: "Sat, "
    let rest = trimmed
        .split_once(',')
        .map(|(_, r)| r.trim())
        .unwrap_or(trimmed);
    let mut parts = rest.split_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let mon_str = parts.next()?;
    let year: i64 = parts.next()?.parse().ok()?;
    let time_str = parts.next()?;
    let _tz = parts.next()?; // "GMT" / "UTC"

    let month: i64 = match mon_str {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };

    let mut tparts = time_str.split(':');
    let hour: i64 = tparts.next()?.parse().ok()?;
    let min: i64 = tparts.next()?.parse().ok()?;
    let sec: i64 = tparts.next()?.parse().ok()?;

    if !(1970..=9999).contains(&year)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    // Howard Hinnant's civil-to-days algorithm (exact proleptic Gregorian calendar).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m_adj = if month > 2 { month - 3 } else { month + 9 }; // [0, 11]
    let doy = (153 * m_adj + 2) / 5 + day - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days_since_epoch = era * 146_097 + doe - 719_468;

    Some(days_since_epoch * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Extracts the final HTTP status code and `Last-Modified` UNIX timestamp from `curl --head`
/// response headers (handling redirect chains by taking the last response block).
pub fn parse_curl_head_headers(headers_text: &str) -> (Option<u16>, Option<i64>) {
    let mut last_status: Option<u16> = None;
    let mut last_modified: Option<i64> = None;
    for raw_line in headers_text.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.starts_with("HTTP/") {
            // New response block (e.g. after redirect): reset Last-Modified for this hop.
            last_modified = None;
            last_status = line
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok());
            continue;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("last-modified")
        {
            last_modified = parse_http_date_unix(v);
        }
    }
    (last_status, last_modified)
}

/// Applies the 24-hour `Last-Modified` freshness filter and sorts raw mirror probes into a
/// [`MirrorRankReport`].
pub fn finalize_mirror_ranking(
    raw_probes: Vec<RawMirrorProbe>,
    max_stale_secs: i64,
) -> MirrorRankReport {
    let newest = raw_probes
        .iter()
        .filter(|p| p.error.is_none())
        .filter_map(|p| p.last_modified_unix)
        .max();

    let mut probes: Vec<MirrorProbeResult> = raw_probes
        .into_iter()
        .map(|p| {
            let host = mirror_host(&p.url).unwrap_or(&p.url).to_owned();
            let status = if let Some(err) = p.error {
                MirrorProbeStatus::Unreachable(err)
            } else {
                match (p.last_modified_unix, newest) {
                    (Some(lm), Some(max_lm)) if max_lm.saturating_sub(lm) > max_stale_secs => {
                        let behind_hours =
                            (max_lm.saturating_sub(lm) as u64).saturating_add(1800) / 3600;
                        MirrorProbeStatus::Stale {
                            behind_hours: behind_hours.max(1),
                        }
                    }
                    (Some(_), Some(_)) => MirrorProbeStatus::Fresh,
                    _ => MirrorProbeStatus::Unreachable("missing Last-Modified header".to_owned()),
                }
            };
            MirrorProbeResult {
                url: p.url,
                host,
                rtt_ms: p.rtt_ms,
                last_modified_unix: p.last_modified_unix,
                status,
            }
        })
        .collect();

    probes.sort_by(|a, b| {
        let rank = |s: &MirrorProbeStatus| match s {
            MirrorProbeStatus::Fresh => 0u8,
            MirrorProbeStatus::Stale { .. } => 1u8,
            MirrorProbeStatus::Unreachable(_) => 2u8,
        };
        rank(&a.status)
            .cmp(&rank(&b.status))
            .then_with(|| {
                a.rtt_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.rtt_ms.unwrap_or(u64::MAX))
            })
            .then_with(|| a.url.cmp(&b.url))
    });

    let ranked_urls = probes
        .iter()
        .filter(|p| matches!(p.status, MirrorProbeStatus::Fresh))
        .map(|p| p.url.clone())
        .collect();

    MirrorRankReport {
        ranked_urls,
        probes,
        newest_last_modified_unix: newest,
    }
}

/// Runs `probe_fn` across `mirrors` in parallel (bounded by [`MIRROR_RANK_CONCURRENCY`]) and
/// returns a freshness-filtered [`MirrorRankReport`].
pub fn rank_mirrors_parallel_with_probe<F>(
    mirrors: &[String],
    max_stale_secs: i64,
    probe_fn: F,
) -> MirrorRankReport
where
    F: Fn(&str) -> RawMirrorProbe + Sync,
{
    if mirrors.is_empty() {
        return MirrorRankReport::default();
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results: Mutex<Vec<RawMirrorProbe>> = Mutex::new(Vec::with_capacity(mirrors.len()));
    let workers = mirrors.len().min(MIRROR_RANK_CONCURRENCY).max(1);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(url) = mirrors.get(idx) else {
                    break;
                };
                let probe = probe_fn(url);
                if let Ok(mut guard) = results.lock() {
                    guard.push(probe);
                }
            });
        }
    });

    let raw = results.into_inner().unwrap_or_default();
    finalize_mirror_ranking(raw, max_stale_secs)
}

fn curl_head_probe_cmd(url: &str, timeout: Duration) -> Result<Cmd, String> {
    validate_https_url(url)?;
    let max_secs = timeout.as_secs().max(1);
    let connect_secs = max_secs.min(3);
    Ok(Cmd::parsed(CURL_BIN)
        .args([
            "--head",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            &connect_secs.to_string(),
            "--max-time",
            &max_secs.to_string(),
            "--",
            url,
        ])
        .timeout(timeout.saturating_add(Duration::from_secs(2))))
}

fn run_head_probe(
    runner: &dyn CommandRunner,
    url: &str,
) -> Result<(u64, u16, Option<i64>), String> {
    let cmd = curl_head_probe_cmd(url, MIRROR_PROBE_TIMEOUT)?;
    let start = Instant::now();
    let out = runner.run(&cmd).map_err(|e| e.to_string())?;
    let rtt_ms = start.elapsed().as_millis().min(u64::MAX as u128) as u64;
    if out.timed_out {
        return Err("timeout".to_owned());
    }
    if !out.success() {
        let msg = out.stderr_text().trim().to_owned();
        return Err(if msg.is_empty() {
            format!("curl exit {:?}", out.code)
        } else {
            msg
        });
    }
    let (status, lm) = parse_curl_head_headers(&out.stdout_text());
    let code = status.ok_or_else(|| "missing HTTP status line".to_owned())?;
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    Ok((rtt_ms, code, lm))
}

/// Probes all 14 curated CachyOS mirrors in parallel, verifying HTTP 200 on both `<repo>.db` and
/// `<repo>.db.sig` and rejecting mirrors whose `Last-Modified` is >24h behind the newest mirror.
pub fn rank_cachyos_mirrors(
    runner: &(dyn CommandRunner + Sync),
    host_level: CpuLevel,
) -> MirrorRankReport {
    let repo = kernel_repos_for_cpu(host_level)
        .first()
        .copied()
        .unwrap_or("cachyos");
    let mirrors: Vec<String> = CACHYOS_MIRROR_ALLOWLIST
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    rank_mirrors_parallel_with_probe(&mirrors, MIRROR_STALE_MAX_SECS, |mirror| {
        let db_url = match repo_db_url(mirror, repo) {
            Ok(u) => u,
            Err(e) => {
                return RawMirrorProbe {
                    url: mirror.to_owned(),
                    rtt_ms: None,
                    last_modified_unix: None,
                    error: Some(e),
                };
            }
        };
        let sig_url = match repo_db_sig_url(mirror, repo) {
            Ok(u) => u,
            Err(e) => {
                return RawMirrorProbe {
                    url: mirror.to_owned(),
                    rtt_ms: None,
                    last_modified_unix: None,
                    error: Some(e),
                };
            }
        };
        match run_head_probe(runner, &db_url) {
            Ok((rtt_ms, _, lm)) => match run_head_probe(runner, &sig_url) {
                Ok(_) => RawMirrorProbe {
                    url: mirror.to_owned(),
                    rtt_ms: Some(rtt_ms),
                    last_modified_unix: lm,
                    error: None,
                },
                Err(sig_err) => RawMirrorProbe {
                    url: mirror.to_owned(),
                    rtt_ms: Some(rtt_ms),
                    last_modified_unix: lm,
                    error: Some(format!(".db.sig probe failed: {sig_err}")),
                },
            },
            Err(e) => RawMirrorProbe {
                url: mirror.to_owned(),
                rtt_ms: None,
                last_modified_unix: None,
                error: Some(e),
            },
        }
    })
}

/// Probes all 6 curated Arch Linux `multilib` mirrors in parallel, verifying HTTP 200 on
/// `multilib.db` and rejecting mirrors whose `Last-Modified` is >24h behind the newest mirror.
pub fn rank_arch_multilib_mirrors(runner: &(dyn CommandRunner + Sync)) -> MirrorRankReport {
    let mirrors: Vec<String> = ARCH_MULTILIB_MIRROR_ALLOWLIST
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    rank_mirrors_parallel_with_probe(&mirrors, MIRROR_STALE_MAX_SECS, |mirror| {
        let db_url = format!("{mirror}/multilib.db");
        match run_head_probe(runner, &db_url) {
            Ok((rtt_ms, _, lm)) => RawMirrorProbe {
                url: mirror.to_owned(),
                rtt_ms: Some(rtt_ms),
                last_modified_unix: lm,
                error: None,
            },
            Err(e) => RawMirrorProbe {
                url: mirror.to_owned(),
                rtt_ms: None,
                last_modified_unix: None,
                error: Some(e),
            },
        }
    })
}

// ---------------------------------------------------------------------------
// 3. NVIDIA Suite Descriptor Extraction & Plan Resolution
// ---------------------------------------------------------------------------

/// Fully resolved package reference from a CachyOS Pacman `.db` mirror.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorPackageRef {
    /// Repository name where this package lives.
    pub repo: String,
    /// Upstream Arch package name.
    pub name: String,
    /// Upstream Arch `pkgver-pkgrel` string.
    pub version: String,
    /// Archive filename (`*.pkg.tar.zst`).
    pub filename: String,
    /// Full HTTPS download URL for the package archive.
    pub url: String,
    /// Full HTTPS download URL for the detached `.sig` signature.
    pub sig_url: String,
    /// Expected lowercase 64-hex-character SHA-256 digest from `.db`.
    pub sha256: String,
}

/// Discovered NVIDIA driver suite descriptors extracted from CachyOS `.db` indexes for a given
/// [`NvidiaDriverBranch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaMirrorCatalog {
    /// NVIDIA driver branch (`Open620`, `Branch580xx`, or `Branch470xx`).
    pub branch: NvidiaDriverBranch,
    /// Extracted upstream driver version (e.g. `620.73.04`, `580.196.07`, `470.256.02`) suitable
    /// for [`nvidia::plan_approved_nvidia_suite`].
    pub driver_version: String,
    /// Primary 64-bit userspace package (`nvidia-utils`, `nvidia-580xx-utils`, `nvidia-470xx-utils`).
    pub utils: MirrorPackageRef,
    /// Matching 64-bit OpenCL package (`opencl-nvidia*`).
    pub opencl: Option<MirrorPackageRef>,
    /// Matching 32-bit userspace package (`lib32-nvidia-*utils`).
    pub lib32_utils: Option<MirrorPackageRef>,
    /// Matching 32-bit OpenCL package (`lib32-opencl-nvidia*`).
    pub lib32_opencl: Option<MirrorPackageRef>,
    /// Optional NVIDIA settings GUI package (`nvidia-*settings`).
    pub settings: Option<MirrorPackageRef>,
    /// Optional `egl-wayland2` package from `cachyos-extra-*`.
    pub egl_wayland2: Option<MirrorPackageRef>,
    /// Matching DKMS source package (`nvidia-open-dkms`, `nvidia-580xx-dkms`, `nvidia-470xx-dkms`).
    pub dkms: Option<MirrorPackageRef>,
    /// Prebuilt CachyOS kernel module packages keyed by Arch package name (e.g.
    /// `linux-cachyos-nvidia-open`).
    pub prebuilt_modules: BTreeMap<String, MirrorPackageRef>,
}

/// Resolved download set corresponding to a [`CachyOsNvidiaSuitePlan`] from
/// [`nvidia::plan_approved_nvidia_suite`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedNvidiaSuite {
    /// Upstream NVIDIA driver version.
    pub driver_version: String,
    /// Selected driver branch.
    pub branch: NvidiaDriverBranch,
    /// Required 64-bit userspace package.
    pub utils: MirrorPackageRef,
    /// Required 64-bit OpenCL package.
    pub opencl: MirrorPackageRef,
    /// Optional 32-bit userspace package (present when `include_i386` is planned).
    pub lib32_utils: Option<MirrorPackageRef>,
    /// Optional 32-bit OpenCL package (present when `include_i386` is planned).
    pub lib32_opencl: Option<MirrorPackageRef>,
    /// Optional `nvidia-settings` package when available.
    pub settings: Option<MirrorPackageRef>,
    /// Optional `egl-wayland2` package when available.
    pub egl_wayland2: Option<MirrorPackageRef>,
    /// DKMS source package when `plan.needs_dkms` is true.
    pub dkms: Option<MirrorPackageRef>,
    /// Prebuilt kernel module packages keyed by kernel release string (`uname -r`).
    pub prebuilt_by_release: BTreeMap<String, MirrorPackageRef>,
}

impl ResolvedNvidiaSuite {
    /// Returns every [`MirrorPackageRef`] that must be downloaded, SHA-256 checked, and GPG
    /// verified for this suite.
    pub fn all_packages(&self) -> Vec<&MirrorPackageRef> {
        let mut out = vec![&self.utils, &self.opencl];
        if let Some(ref p) = self.lib32_utils {
            out.push(p);
        }
        if let Some(ref p) = self.lib32_opencl {
            out.push(p);
        }
        if let Some(ref p) = self.settings {
            out.push(p);
        }
        if let Some(ref p) = self.egl_wayland2 {
            out.push(p);
        }
        if let Some(ref p) = self.dkms {
            out.push(p);
        }
        for p in self.prebuilt_by_release.values() {
            out.push(p);
        }
        out
    }
}

fn find_newest_pkg_in_repos<'a>(
    repos: &'a [MirrorRepoIndex],
    repo_order: &[&str],
    pkg_name: &str,
    required_upstream_ver: Option<&str>,
) -> Option<(&'a MirrorRepoIndex, &'a PacmanDesc)> {
    let mut best: Option<(&MirrorRepoIndex, &PacmanDesc, crate::debver::DebVersion)> = None;
    for &repo_name in repo_order {
        let Some(repo) = repos.iter().find(|r| r.repo == repo_name) else {
            continue;
        };
        for entry in repo.entries.iter().filter(|e| e.name == pkg_name) {
            if let Some(want_up) = required_upstream_ver
                && nvidia::extract_nvidia_upstream_version(&entry.version).as_deref()
                    != Some(want_up)
            {
                continue;
            }
            let Some(norm) = cachyos::normalize_arch_kernel_version(&entry.version) else {
                continue;
            };
            let replace = match &best {
                None => true,
                Some((_, _, best_ver)) => {
                    cachyos::strip_rebuild_suffix(&norm) > cachyos::strip_rebuild_suffix(best_ver)
                }
            };
            if replace {
                best = Some((repo, entry, norm));
            }
        }
    }
    best.map(|(r, e, _)| (r, e))
}

/// Extracts NVIDIA suite package descriptors for `branch` from parsed CachyOS `.db` indexes,
/// respecting `host_level`'s tier lock and repository priority.
///
/// The returned `driver_version` can be passed straight into
/// [`nvidia::plan_approved_nvidia_suite`].
pub fn extract_nvidia_suite_descriptors(
    host_level: CpuLevel,
    branch: NvidiaDriverBranch,
    repos: &[MirrorRepoIndex],
) -> Result<NvidiaMirrorCatalog, String> {
    let (utils_name, opencl_name, lib32_name, lib32_opencl_name, settings_name, dkms_name) =
        match branch {
            NvidiaDriverBranch::Open620 => (
                "nvidia-utils",
                "opencl-nvidia",
                "lib32-nvidia-utils",
                "lib32-opencl-nvidia",
                "nvidia-settings",
                "nvidia-open-dkms",
            ),
            NvidiaDriverBranch::Branch580xx => (
                "nvidia-580xx-utils",
                "opencl-nvidia-580xx",
                "lib32-nvidia-580xx-utils",
                "lib32-opencl-nvidia-580xx",
                "nvidia-580xx-settings",
                "nvidia-580xx-dkms",
            ),
            NvidiaDriverBranch::Branch470xx => (
                "nvidia-470xx-utils",
                "opencl-nvidia-470xx",
                "lib32-nvidia-470xx-utils",
                "lib32-opencl-nvidia-470xx",
                "nvidia-470xx-settings",
                "nvidia-470xx-dkms",
            ),
        };

    let primary_order: &[&str] = match branch {
        NvidiaDriverBranch::Open620 => kernel_repos_for_cpu(host_level),
        NvidiaDriverBranch::Branch580xx | NvidiaDriverBranch::Branch470xx => &["cachyos"],
    };
    let extra_order = extra_repos_for_cpu(host_level);

    let (utils_repo, utils_desc) =
        find_newest_pkg_in_repos(repos, primary_order, utils_name, None).ok_or_else(|| {
            format!(
                "NVIDIA package '{utils_name}' not found in repositories {primary_order:?} for {host_level:?}"
            )
        })?;
    let driver_version =
        nvidia::extract_nvidia_upstream_version(&utils_desc.version).ok_or_else(|| {
            format!(
                "could not extract upstream NVIDIA version from {}",
                utils_desc.version
            )
        })?;
    let utils = utils_repo.package_ref(host_level, utils_desc)?;

    let resolve_opt = |repo_order: &[&str],
                       pkg: &str,
                       match_ver: bool|
     -> Result<Option<MirrorPackageRef>, String> {
        let ver_filter = match_ver.then_some(driver_version.as_str());
        match find_newest_pkg_in_repos(repos, repo_order, pkg, ver_filter) {
            Some((r, d)) => Ok(Some(r.package_ref(host_level, d)?)),
            None => Ok(None),
        }
    };

    let opencl = resolve_opt(primary_order, opencl_name, true)?;
    let lib32_utils = resolve_opt(primary_order, lib32_name, true)?;
    let lib32_opencl = resolve_opt(primary_order, lib32_opencl_name, true)?;
    let settings = resolve_opt(primary_order, settings_name, false)?;
    let egl_wayland2 = resolve_opt(extra_order, "egl-wayland2", false)?;
    let dkms = resolve_opt(primary_order, dkms_name, true)?;

    let mut prebuilt_modules = BTreeMap::new();
    if branch.has_cachyos_prebuilt() {
        let suffix = match branch {
            NvidiaDriverBranch::Open620 => "-nvidia-open",
            NvidiaDriverBranch::Branch580xx => "-nvidia-580xx",
            NvidiaDriverBranch::Branch470xx => "",
        };
        for &repo_name in kernel_repos_for_cpu(host_level) {
            let Some(repo) = repos.iter().find(|r| r.repo == repo_name) else {
                continue;
            };
            for entry in &repo.entries {
                if entry.name.starts_with("linux-cachyos")
                    && entry.name.ends_with(suffix)
                    && !prebuilt_modules.contains_key(&entry.name)
                {
                    let pkg_ref = repo.package_ref(host_level, entry)?;
                    prebuilt_modules.insert(entry.name.clone(), pkg_ref);
                }
            }
        }
    }

    Ok(NvidiaMirrorCatalog {
        branch,
        driver_version,
        utils,
        opencl,
        lib32_utils,
        lib32_opencl,
        settings,
        egl_wayland2,
        dkms,
        prebuilt_modules,
    })
}

/// Returns `true` when an Arch/CachyOS rolling-mirror package version (with optional epoch
/// prefix such as `1:7.3.8-1`) matches an installed `kernel_release` (such as
/// `7.3.8-1-cachyos-bore`).
pub(crate) fn prebuilt_mirror_matches_kernel_release(
    mirror_pkg_version: &str,
    kernel_release: &str,
) -> bool {
    let ver = mirror_pkg_version
        .split(':')
        .next_back()
        .unwrap_or(mirror_pkg_version)
        .trim();
    if ver.is_empty() {
        return false;
    }
    kernel_release == ver || kernel_release.starts_with(&format!("{ver}-"))
}

/// Resolves every package required by a [`CachyOsNvidiaSuitePlan`] (produced by
/// [`nvidia::plan_approved_nvidia_suite`]) against parsed CachyOS `.db` indexes.
///
/// Fails closed if any required package (userspace, OpenCL, i386 when requested, DKMS when
/// `plan.needs_dkms`, or prebuilt CachyOS module for a prebuilt target) is missing or fails the
/// hardware tier lock.
pub fn resolve_nvidia_suite_plan(
    plan: &CachyOsNvidiaSuitePlan,
    repos: &[MirrorRepoIndex],
) -> Result<ResolvedNvidiaSuite, String> {
    let catalog = extract_nvidia_suite_descriptors(plan.cpu_level, plan.branch, repos)?;
    if catalog.driver_version != plan.driver_version {
        return Err(format!(
            "NVIDIA suite plan version {} does not match mirror catalog version {}",
            plan.driver_version, catalog.driver_version
        ));
    }

    let opencl = catalog.opencl.ok_or_else(|| {
        format!(
            "required OpenCL NVIDIA package for {} is missing from mirror catalog",
            plan.driver_version
        )
    })?;

    let wants_i386 = plan
        .cachyos_packages
        .iter()
        .any(|p| p.name.starts_with("lib32-"));
    let (lib32_utils, lib32_opencl) = if wants_i386 {
        let u32 = catalog.lib32_utils.ok_or_else(|| {
            format!(
                "required 32-bit NVIDIA utils package for {} is missing from mirror catalog",
                plan.driver_version
            )
        })?;
        let ocl32 = catalog.lib32_opencl.ok_or_else(|| {
            format!(
                "required 32-bit OpenCL NVIDIA package for {} is missing from mirror catalog",
                plan.driver_version
            )
        })?;
        (Some(u32), Some(ocl32))
    } else {
        (None, None)
    };

    let dkms = if plan.needs_dkms {
        Some(catalog.dkms.ok_or_else(|| {
            format!(
                "required NVIDIA DKMS package for {} is missing from mirror catalog",
                plan.driver_version
            )
        })?)
    } else {
        None
    };

    let mut prebuilt_by_release = BTreeMap::new();
    for target in &plan.kernel_targets {
        if target.source == ModuleSource::CachyOsPrebuilt {
            let pkg_name = target.prebuilt_pkg.as_deref().ok_or_else(|| {
                format!(
                    "prebuilt kernel target {} is missing prebuilt_pkg name",
                    target.kernel_release
                )
            })?;
            let found = catalog.prebuilt_modules.get(pkg_name).cloned().ok_or_else(|| {
                format!(
                    "required prebuilt NVIDIA module '{pkg_name}' for kernel {} not found in mirror catalog",
                    target.kernel_release
                )
            })?;
            // Rolling CachyOS mirrors only host the latest kernel revision for each track; older
            // installed CachyOS kernels no longer on the mirror are skipped cleanly instead of
            // pairing a mismatched prebuilt module archive.
            if prebuilt_mirror_matches_kernel_release(&found.version, &target.kernel_release) {
                prebuilt_by_release.insert(target.kernel_release.clone(), found);
            }
        }
    }

    Ok(ResolvedNvidiaSuite {
        driver_version: plan.driver_version.clone(),
        branch: plan.branch,
        utils: catalog.utils,
        opencl,
        lib32_utils,
        lib32_opencl,
        settings: catalog.settings,
        egl_wayland2: catalog.egl_wayland2,
        dkms,
        prebuilt_by_release,
    })
}

// ---------------------------------------------------------------------------
// 4. End-to-End Unprivileged `.pkg.tar.zst` -> `.deb` Staging
// ---------------------------------------------------------------------------

/// Configuration for [`stage_cachyos_kernel_bundle`].
#[derive(Clone, Debug)]
pub struct KernelStageConfig<'a> {
    /// Detected host CPU ISA level (enforced via `assert_kernel_tier_lock`).
    pub host_level: CpuLevel,
    /// Selected atomic kernel set from [`cachyos::select_best_kernel_set`].
    pub selected: &'a SelectedKernelSet,
    /// Expected lowercase SHA-256 digests keyed by package URL (from Pacman `.db`).
    pub expected_sha256: &'a BTreeMap<String, String>,
    /// Path to the trusted CachyOS OpenPGP keyring file.
    pub keyring_path: &'a Path,
    /// Caller-owned staging directory (a private `0700` workspace is created/enforced inside).
    pub staging_dir: &'a Path,
    /// Host Debian shared-library ABI baseline for [`cachyos::audit_kbuild_tree`].
    pub host_abi: &'a HostAbiBaseline,
    /// Compression format for generated `.deb` archives (`Zstd`, `Gzip`, `Xz`, or `None`).
    pub deb_compression: TarCompression,
    /// Upstream NVIDIA driver version when `selected.nvidia_module` is `Some(...)`.
    pub nvidia_driver_version: Option<&'a str>,
    /// NVIDIA driver branch when `selected.nvidia_module` is `Some(...)`.
    pub nvidia_branch: Option<NvidiaDriverBranch>,
}

/// Configuration for [`stage_nvidia_bundle`].
#[derive(Clone, Debug)]
pub struct NvidiaStageConfig<'a> {
    /// Detected host CPU ISA level (enforced via `assert_kernel_tier_lock`).
    pub host_level: CpuLevel,
    /// Approved NVIDIA suite plan from [`nvidia::plan_approved_nvidia_suite`].
    pub plan: &'a CachyOsNvidiaSuitePlan,
    /// Resolved mirror package references from [`resolve_nvidia_suite_plan`].
    pub resolved: &'a ResolvedNvidiaSuite,
    /// Path to the trusted CachyOS OpenPGP keyring file.
    pub keyring_path: &'a Path,
    /// Caller-owned staging directory (a private `0700` workspace is created/enforced inside).
    pub staging_dir: &'a Path,
    /// Compression format for generated `.deb` archives (`Zstd`, `Gzip`, `Xz`, or `None`).
    pub deb_compression: TarCompression,
}

/// Output of [`stage_cachyos_kernel_bundle`] or [`stage_nvidia_bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedBundleResult {
    /// Verified kernel release string (`uname -r`), populated for kernel bundles.
    pub kernel_release: Option<String>,
    /// All built and Footprint-Guard-verified `.deb` artifacts in installation order.
    pub built_debs: Vec<BuiltDeb>,
    /// Written SHA-256 `BundleManifest` ready for
    /// `pkexec /usr/libexec/debian-update-helper apply-cachyos-bundle`.
    pub manifest: WrittenManifest,
    /// ELF64 ABI audit results for kbuild tools inside staged kernel headers.
    pub kbuild_audits: Vec<KbuildToolAudit>,
    /// Non-fatal operator warnings (e.g. kbuild tools needing Debian `linux-kbuild-*` replacement).
    pub warnings: Vec<String>,
}

fn track_flavor(track: &KernelTrack) -> Result<String, String> {
    let pkgbase = track.pkgbase()?;
    let flavor = pkgbase.strip_prefix("linux-").unwrap_or(&pkgbase);
    Ok(flavor.to_owned())
}

fn url_filename(url: &str) -> Result<String, String> {
    let name = url
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("URL {url:?} has no filename"))?;
    validate_pkg_filename(name)?;
    Ok(name.to_owned())
}

/// Stages a complete CachyOS kernel bundle (`linux-image-<rel>-norse.deb`,
/// `linux-headers-<rel>-norse.deb`, and optional prebuilt NVIDIA module `.deb`) completely without
/// root privileges:
///
/// 1. Enforces [`cachyos::assert_kernel_tier_lock`] on every URL before any download.
/// 2. Downloads `.pkg.tar.zst` + `.sig` via [`CommandRunner`] (`/usr/bin/curl`).
/// 3. Verifies SHA-256 of every archive against `.db` metadata.
/// 4. Verifies detached GPG signatures via [`cachyos::verify_package_set_pinned`]
///    (`882DCFE48E2051D48E2562ABF3B607488DB35A47`).
/// 5. Extracts safely in pure Rust inside a private `0700` staging dir (refusing traversal,
///    escaping symlinks, setuid/special files, and Arch metadata).
/// 6. Validates staged release via [`cachyos::verify_staged_release`].
/// 7. Audits kbuild ELF64 ABI via [`cachyos::audit_kbuild_tree`].
/// 8. Relocates `usr/lib/modules/<rel>/vmlinuz` -> `/boot/vmlinuz-<rel>` (plus `config` and
///    `System.map` from headers), builds `.deb` archives via [`DebPackageSpec`], validates EVERY
///    `.deb` via [`footprint::check_deb_with_policy`], and writes the SHA-256 `BundleManifest`.
pub fn stage_cachyos_kernel_bundle(
    runner: &dyn CommandRunner,
    cfg: &KernelStageConfig<'_>,
) -> Result<StagedBundleResult, String> {
    let work = prepare_private_staging_dir(cfg.staging_dir)?;
    let dl_dir = ensure_private_subdir(&work, "downloads")?;
    let ext_dir = ensure_private_subdir(&work, "extracted")?;
    let out_dir = ensure_private_subdir(&work, "debs")?;

    // Collect every package entry to fetch and verify.
    let mut to_fetch: Vec<(&str, &RepoPackageEntry)> = vec![("kernel", &cfg.selected.kernel)];
    if let Some(ref hdr) = cfg.selected.headers {
        to_fetch.push(("headers", hdr));
    }
    if let Some(ref nv_mod) = cfg.selected.nvidia_module {
        to_fetch.push(("nvidia-module", nv_mod));
    }

    // 1. Pre-download tier lock & SHA-256 metadata presence check.
    let mut download_plan: Vec<(&str, String, String, String, PathBuf, PathBuf)> =
        Vec::with_capacity(to_fetch.len());
    for (label, entry) in &to_fetch {
        let sig_url = entry
            .sig_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("{label} package {} is missing .sig URL", entry.name))?;
        validate_https_url(&entry.url)?;
        validate_https_url(sig_url)?;
        cachyos::assert_kernel_tier_lock(cfg.host_level, &entry.url)?;
        cachyos::assert_kernel_tier_lock(cfg.host_level, sig_url)?;

        let expected_sha = cfg
            .expected_sha256
            .get(&entry.url)
            .ok_or_else(|| format!("missing .db SHA-256 metadata for {label} ({})", entry.url))?;
        let norm_sha = validate_and_normalize_sha256(expected_sha)?;
        let fname = url_filename(&entry.url)?;
        let pkg_path = dl_dir.join(&fname);
        let sig_path = dl_dir.join(format!("{fname}.sig"));
        download_plan.push((
            label,
            entry.url.clone(),
            sig_url.to_owned(),
            norm_sha,
            pkg_path,
            sig_path,
        ));
    }

    // 2. Download `.pkg.tar.zst` + `.sig` via curl with silent mirror failover and verify SHA-256.
    for (label, url, sig_url, expected_sha, pkg_path, sig_path) in &download_plan {
        download_cachyos_package_with_failover(
            runner,
            url,
            sig_url,
            expected_sha,
            cfg.host_level,
            &[],
            pkg_path,
            sig_path,
            label,
        )?;
    }

    // 3. Batch-verify pinned GPG signatures before touching any archive content (1-time self-heal).
    let keyring_path = cachyos::resolve_or_materialize_cachyos_keyring(cfg.keyring_path, &work)?;
    let signed_artifacts: Vec<SignedArtifact<'_>> = download_plan
        .iter()
        .map(|(_, _, _, _, pkg_path, sig_path)| SignedArtifact {
            keyring: keyring_path.as_path(),
            sig_path: sig_path.as_path(),
            payload_path: pkg_path.as_path(),
        })
        .collect();
    verify_cachyos_artifacts_with_self_heal(runner, &signed_artifacts, &[], &work)?;

    // 4. Safe pure-Rust extraction inside private 0700 staging subdirs.
    let kernel_root = ensure_private_subdir(&ext_dir, "kernel")?;
    let kernel_pkg_path = download_plan
        .iter()
        .find(|(label, ..)| *label == "kernel")
        .map(|(_, _, _, _, p, _)| p.as_path())
        .ok_or_else(|| "missing downloaded kernel package".to_owned())?;
    extract_arch_package_safely(runner, kernel_pkg_path, &kernel_root, false)?;

    let headers_root = if let Some((_, _, _, _, hdr_pkg_path, _)) =
        download_plan.iter().find(|(label, ..)| *label == "headers")
    {
        let root = ensure_private_subdir(&ext_dir, "headers")?;
        extract_arch_package_safely(runner, hdr_pkg_path, &root, false)?;
        Some(root)
    } else {
        None
    };

    // 5. Discover and verify the single kernel release directory.
    let staged_rel = discover_single_module_release(&kernel_root)?;
    let flavor = track_flavor(&cfg.selected.track)?;
    let verified_rel = cachyos::verify_staged_release(&flavor, &cfg.selected.version, &staged_rel)?;

    if let Some(ref hdr_root) = headers_root {
        let headers_rel = discover_single_module_release(hdr_root)?;
        if headers_rel != verified_rel {
            return Err(format!(
                "headers package release '{headers_rel}' does not match kernel release '{verified_rel}'"
            ));
        }
    }

    let kernel_mod_dir = kernel_root.join("usr/lib/modules").join(&verified_rel);
    let vmlinuz_src = kernel_mod_dir.join("vmlinuz");
    if !is_regular_non_symlink(&vmlinuz_src) {
        return Err(format!(
            "kernel package is missing usr/lib/modules/{verified_rel}/vmlinuz"
        ));
    }

    // 6. Audit kbuild ELF64 ABI compatibility on staged headers (when headers are staged).
    let headers_build_dir = headers_root.as_ref().map(|hdr_root| {
        hdr_root
            .join("usr/lib/modules")
            .join(&verified_rel)
            .join("build")
    });
    let kbuild_audits = if let Some(ref bdir) = headers_build_dir
        && bdir.is_dir()
    {
        cachyos::audit_kbuild_tree(bdir, cfg.host_abi)
    } else {
        Vec::new()
    };
    let mut warnings = Vec::new();
    for audit in &kbuild_audits {
        match &audit.action {
            cachyos::KbuildToolAction::Keep => {}
            cachyos::KbuildToolAction::ReplaceWithDebianKbuild { reason } => {
                warnings.push(format!("kbuild tool {}: {reason}", audit.tool_rel_path));
            }
            cachyos::KbuildToolAction::Unreadable { reason } => {
                warnings.push(format!(
                    "kbuild tool {} unreadable: {reason}",
                    audit.tool_rel_path
                ));
            }
        }
    }

    let deb_ver = cfg.selected.normalized_version.to_string();
    let img_pkg_name = cachyos::image_package_name(&verified_rel)?;
    let hdr_pkg_name = cachyos::headers_package_name(&verified_rel)?;

    // 7. Build `linux-image-<rel>-norse.deb`.
    let mut img_spec = DebPackageSpec::new(
        PackageName::parse(&img_pkg_name).map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        format!("CachyOS Linux kernel image ({flavor}) for {verified_rel}"),
    )
    .map_err(|e| e.to_string())?;
    img_spec.section = "kernel".to_owned();
    img_spec.priority = "optional".to_owned();
    img_spec.pre_depends = Some("linux-base (>= 4.12~)".to_owned());
    img_spec.depends = Some(
        "kmod, linux-base (>= 4.12~), initramfs-tools (>= 0.120+deb8u2) | dracut | linux-initramfs-tool"
            .to_owned(),
    );
    img_spec.recommends = Some("firmware-linux-free".to_owned());
    if headers_root.is_some() {
        img_spec.suggests = Some(format!("{hdr_pkg_name} (= {deb_ver})"));
    }
    img_spec.provides = Some("linux-image, linux-image-generic".to_owned());
    img_spec.description_long = vec![
        "Locally repackaged CachyOS kernel image for Debian.".to_owned(),
        format!(
            "Installs vmlinuz, config, and System.map under /boot and modules under /usr/lib/modules/{verified_rel}."
        ),
    ];

    img_spec
        .add_script(
            MaintainerScript::PostInst,
            cachyos::render_postinst(&verified_rel)?,
        )
        .map_err(|e| e.to_string())?;
    img_spec
        .add_script(
            MaintainerScript::PreRm,
            cachyos::render_prerm(&verified_rel)?,
        )
        .map_err(|e| e.to_string())?;
    img_spec
        .add_script(
            MaintainerScript::PostRm,
            cachyos::render_postrm(&verified_rel)?,
        )
        .map_err(|e| e.to_string())?;

    // Relocate vmlinuz -> /boot/vmlinuz-<rel>, and copy .config + System.map from headers when present.
    let vmlinuz_bytes = fs::read(&vmlinuz_src)
        .map_err(|e| format!("failed to read {}: {e}", vmlinuz_src.display()))?;
    img_spec
        .add_file(
            format!("/boot/vmlinuz-{verified_rel}"),
            vmlinuz_bytes,
            0o644,
        )
        .map_err(|e| e.to_string())?;

    let mut clang_lto = false;
    if let Some(ref bdir) = headers_build_dir {
        let config_src = bdir.join(".config");
        if is_regular_non_symlink(&config_src) {
            let cfg_bytes = fs::read(&config_src)
                .map_err(|e| format!("failed to read {}: {e}", config_src.display()))?;
            if let Ok(cfg_text) = std::str::from_utf8(&cfg_bytes) {
                clang_lto = cachyos::kernel_config_uses_clang_lto(cfg_text);
            }
            img_spec
                .add_file(format!("/boot/config-{verified_rel}"), cfg_bytes, 0o644)
                .map_err(|e| e.to_string())?;
        }
        let sysmap_src = bdir.join("System.map");
        if is_regular_non_symlink(&sysmap_src) {
            let sysmap_bytes = fs::read(&sysmap_src)
                .map_err(|e| format!("failed to read {}: {e}", sysmap_src.display()))?;
            img_spec
                .add_file(
                    format!("/boot/System.map-{verified_rel}"),
                    sysmap_bytes,
                    0o644,
                )
                .map_err(|e| e.to_string())?;
        }
    }

    // Add kernel module tree under /usr/lib/modules/<rel>/** (excluding build/ and source/).
    let mod_prefix = format!("usr/lib/modules/{verified_rel}/");
    let build_prefix = format!("usr/lib/modules/{verified_rel}/build");
    let source_prefix = format!("usr/lib/modules/{verified_rel}/source");
    collect_dir_into_deb(&kernel_root, &mut img_spec, |rel| {
        if !rel.starts_with(&mod_prefix) {
            return None;
        }
        if rel == build_prefix
            || rel.starts_with(&format!("{build_prefix}/"))
            || rel == source_prefix
            || rel.starts_with(&format!("{source_prefix}/"))
        {
            return None;
        }
        Some(PathBuf::from(format!("/{rel}")))
    })?;

    let img_deb_path = out_dir.join(format!("{img_pkg_name}_{deb_ver}_amd64.deb"));
    let img_deb = img_spec
        .write_deb(runner, &img_deb_path, cfg.deb_compression)
        .map_err(|e| format!("failed to build {img_pkg_name}: {e}"))?;
    assert_footprint_clean(
        runner,
        &img_deb.path,
        Some(&img_pkg_name),
        &FootprintPolicy::LocalKernel {
            release: verified_rel.clone(),
        },
    )?;

    let mut built_debs = vec![img_deb];

    // 8. Build `linux-headers-<rel>-norse.deb` (omitted for KernelTrack::Eac to forbid DKMS).
    if let Some(ref hdr_root) = headers_root {
        let mut hdr_spec = DebPackageSpec::new(
            PackageName::parse(&hdr_pkg_name).map_err(|e| e.to_string())?,
            &deb_ver,
            Architecture::amd64(),
            "debian-update local repackager <root@localhost>",
            format!("CachyOS Linux kernel headers ({flavor}) for {verified_rel}"),
        )
        .map_err(|e| e.to_string())?;
        hdr_spec.section = "kernel".to_owned();
        hdr_spec.priority = "optional".to_owned();
        let clang_deps = if clang_lto {
            ", clang, lld, llvm, pahole"
        } else {
            ""
        };
        hdr_spec.depends = Some(format!(
            "{img_pkg_name} (= {deb_ver}), make, bc, gcc | clang{clang_deps}"
        ));
        hdr_spec.provides = Some("linux-headers, linux-headers-generic".to_owned());
        hdr_spec.description_long = vec![
            "Locally repackaged CachyOS kernel headers for Debian module and DKMS builds."
                .to_owned(),
        ];
        hdr_spec
            .add_script(
                MaintainerScript::PostInst,
                cachyos::render_headers_postinst(&verified_rel)?,
            )
            .map_err(|e| e.to_string())?;

        let build_dir_prefix = format!("usr/lib/modules/{verified_rel}/build/");
        collect_dir_into_deb(hdr_root, &mut hdr_spec, |rel| {
            if rel == build_prefix || rel.starts_with(&build_dir_prefix) {
                Some(PathBuf::from(format!("/{rel}")))
            } else {
                None
            }
        })?;
        hdr_spec
            .add_symlink(
                format!("/usr/src/linux-headers-{verified_rel}"),
                format!("/usr/lib/modules/{verified_rel}/build"),
            )
            .map_err(|e| e.to_string())?;
        hdr_spec
            .add_symlink(
                format!("/usr/lib/modules/{verified_rel}/source"),
                format!("/usr/lib/modules/{verified_rel}/build"),
            )
            .map_err(|e| e.to_string())?;

        let hdr_deb_path = out_dir.join(format!("{hdr_pkg_name}_{deb_ver}_amd64.deb"));
        let hdr_deb = hdr_spec
            .write_deb(runner, &hdr_deb_path, cfg.deb_compression)
            .map_err(|e| format!("failed to build {hdr_pkg_name}: {e}"))?;
        assert_footprint_clean(
            runner,
            &hdr_deb.path,
            Some(&hdr_pkg_name),
            &FootprintPolicy::LocalKernel {
                release: verified_rel.clone(),
            },
        )?;
        built_debs.push(hdr_deb);
    }

    // 9. Optional prebuilt NVIDIA kernel module `.deb`.
    if let Some((_, _, _, _, nv_pkg_path, _)) = download_plan
        .iter()
        .find(|(label, ..)| *label == "nvidia-module")
    {
        let nv_branch = cfg.nvidia_branch.unwrap_or(NvidiaDriverBranch::Open620);
        let nv_ver = cfg.nvidia_driver_version.ok_or_else(|| {
            "nvidia_driver_version is required when staging a prebuilt NVIDIA kernel module"
                .to_owned()
        })?;
        let nv_root = ensure_private_subdir(&ext_dir, "nvidia-module")?;
        extract_arch_package_safely(runner, nv_pkg_path, &nv_root, false)?;
        let nv_deb = build_and_check_prebuilt_nvidia_deb(
            runner,
            &nv_root,
            &verified_rel,
            nv_ver,
            nv_branch,
            &out_dir,
            cfg.deb_compression,
        )?;
        built_debs.push(nv_deb);
    }

    // 10. Write SHA-256 BundleManifest for `debian-update-helper apply-cachyos-bundle`.
    let manifest_entries: Vec<BundleArtifactEntry> =
        built_debs.iter().map(BundleArtifactEntry::from).collect();
    let manifest_path = out_dir.join("cachyos-kernel-bundle.manifest.json");
    let manifest = debbuild::write_bundle_manifest(&manifest_path, &manifest_entries)
        .map_err(|e| format!("failed to write bundle manifest: {e}"))?;

    Ok(StagedBundleResult {
        kernel_release: Some(verified_rel),
        built_debs,
        manifest,
        kbuild_audits,
        warnings,
    })
}

/// Renders `Depends:` and `Recommends:` for `cachyos-nvidia-userspace-norse` parameterized by
/// [`crate::distro::DebianBase`].
///
/// On Debian 13 (`Trixie13` — Debian 13 Stable, MX 25, LMDE 7, Devuan 6) and Ubuntu bases
/// (`24.04` / `26.04` / `26.10`), `libnvidia-egl-xlib1` and `libnvidia-egl-xcb1` are moved from
/// `Depends:` to `Recommends:` to keep `cachyos-nvidia-userspace-norse` cleanly installable while
/// preserving full EGL/Wayland/Vulkan support.
#[must_use]
pub fn render_nvidia_userspace_depends_and_recommends(
    base: crate::distro::DebianBase,
    dkms_pkg_name: &str,
    ver: &str,
    deb_ver: &str,
) -> (String, String) {
    if base == crate::distro::DebianBase::Trixie13 || base.is_ubuntu_base() {
        let depends = format!(
            "libglvnd0, libegl1, libvulkan1, libvdpau1, ocl-icd-libopencl1, \
             libnvidia-egl-wayland21 | libnvidia-egl-wayland1, libnvidia-egl-gbm1, \
             nvidia-modprobe, nvidia-vaapi-driver, {dkms_pkg_name} (= {deb_ver}) | cachyos-nvidia-kmod-{ver}"
        );
        let recommends = format!(
            "cachyos-nvidia-libs-norse:i386 (= {deb_ver}), libnvidia-egl-xlib1, libnvidia-egl-xcb1"
        );
        (depends, recommends)
    } else {
        let depends = format!(
            "libglvnd0, libegl1, libvulkan1, libvdpau1, ocl-icd-libopencl1, \
             libnvidia-egl-wayland21 | libnvidia-egl-wayland1, libnvidia-egl-gbm1, \
             libnvidia-egl-xlib1, libnvidia-egl-xcb1, \
             nvidia-modprobe, nvidia-vaapi-driver, {dkms_pkg_name} (= {deb_ver}) | cachyos-nvidia-kmod-{ver}"
        );
        let recommends = format!("cachyos-nvidia-libs-norse:i386 (= {deb_ver})");
        (depends, recommends)
    }
}

/// Stages a complete NVIDIA driver `.deb` bundle completely without root privileges, supporting
/// BOTH standalone Debian-stock hosts (userspace + optional i386 libs + DKMS without any CachyOS
/// kernel) AND hybrid CachyOS + Debian-stock hosts (userspace + optional i386 libs + prebuilt
/// CachyOS kernel modules + DKMS for stock kernels).
pub fn stage_nvidia_bundle(
    runner: &dyn CommandRunner,
    cfg: &NvidiaStageConfig<'_>,
) -> Result<StagedBundleResult, String> {
    let base = crate::distro::DistroProfile::detect(&crate::sysroot::SysRoot::real()).base;
    stage_nvidia_bundle_for_base(runner, cfg, base)
}

/// Same as [`stage_nvidia_bundle`] with an explicit target [`crate::distro::DebianBase`]
/// (parameterizing Trixie vs Forky/Sid `Depends:`/`Recommends:`).
pub fn stage_nvidia_bundle_for_base(
    runner: &dyn CommandRunner,
    cfg: &NvidiaStageConfig<'_>,
    target_base: crate::distro::DebianBase,
) -> Result<StagedBundleResult, String> {
    if cfg.resolved.driver_version != cfg.plan.driver_version {
        return Err(format!(
            "resolved NVIDIA version {} does not match plan version {}",
            cfg.resolved.driver_version, cfg.plan.driver_version
        ));
    }
    if cfg.resolved.branch != cfg.plan.branch {
        return Err(format!(
            "resolved NVIDIA branch {:?} does not match plan branch {:?}",
            cfg.resolved.branch, cfg.plan.branch
        ));
    }

    let work = prepare_private_staging_dir(cfg.staging_dir)?;
    let dl_dir = ensure_private_subdir(&work, "downloads")?;
    let ext_dir = ensure_private_subdir(&work, "extracted")?;
    let out_dir = ensure_private_subdir(&work, "debs")?;

    let all_pkgs = cfg.resolved.all_packages();
    let mut downloaded: BTreeMap<String, (PathBuf, PathBuf)> = BTreeMap::new();

    // 1. Pre-download tier lock & download + SHA-256 verification.
    for pkg in &all_pkgs {
        validate_https_url(&pkg.url)?;
        validate_https_url(&pkg.sig_url)?;
        cachyos::assert_kernel_tier_lock(cfg.host_level, &pkg.url)?;
        cachyos::assert_kernel_tier_lock(cfg.host_level, &pkg.sig_url)?;
        let expected_sha = validate_and_normalize_sha256(&pkg.sha256)?;

        let pkg_path = dl_dir.join(&pkg.filename);
        let sig_path = dl_dir.join(format!("{}.sig", pkg.filename));
        download_cachyos_package_with_failover(
            runner,
            &pkg.url,
            &pkg.sig_url,
            &expected_sha,
            cfg.host_level,
            &[],
            &pkg_path,
            &sig_path,
            &pkg.name,
        )?;
        downloaded.insert(pkg.url.clone(), (pkg_path, sig_path));
    }

    // 2. Batch-verify pinned GPG signatures for the entire NVIDIA suite (1-time self-heal).
    let keyring_path = cachyos::resolve_or_materialize_cachyos_keyring(cfg.keyring_path, &work)?;
    let signed_artifacts: Vec<SignedArtifact<'_>> = downloaded
        .values()
        .map(|(pkg_path, sig_path)| SignedArtifact {
            keyring: keyring_path.as_path(),
            sig_path: sig_path.as_path(),
            payload_path: pkg_path.as_path(),
        })
        .collect();
    verify_cachyos_artifacts_with_self_heal(runner, &signed_artifacts, &[], &work)?;

    let mut built_debs = Vec::new();
    let ver = &cfg.plan.driver_version;
    let deb_ver = format!("{ver}-1norse1");
    let dkms_pkg_name = cfg.plan.branch.local_dkms_deb_name();

    // 3. Build `cachyos-nvidia-userspace-norse` (`amd64`).
    let userspace_root = ensure_private_subdir(&ext_dir, "userspace")?;
    let has_settings = cfg.resolved.settings.is_some();
    let has_egl_wayland2 = cfg.resolved.egl_wayland2.is_some();
    let mut userspace_sources = vec![&cfg.resolved.utils, &cfg.resolved.opencl];
    if let Some(ref s) = cfg.resolved.settings {
        userspace_sources.push(s);
    }
    if let Some(ref e) = cfg.resolved.egl_wayland2 {
        userspace_sources.push(e);
    }
    for src in userspace_sources {
        let (pkg_path, _) = downloaded
            .get(&src.url)
            .ok_or_else(|| format!("missing downloaded archive for {}", src.name))?;
        // Allow dropping setuid `usr/bin/nvidia-modprobe` during extraction (Debian provides native).
        extract_arch_package_safely(runner, pkg_path, &userspace_root, true)?;
    }

    let mut us_spec = DebPackageSpec::new(
        PackageName::parse("cachyos-nvidia-userspace-norse").map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        format!("Repackaged CachyOS NVIDIA userspace driver ({ver})"),
    )
    .map_err(|e| e.to_string())?;
    us_spec.section = "non-free/x11".to_owned();
    us_spec.priority = "optional".to_owned();
    us_spec.multi_arch = Some("allowed".to_owned());
    let (us_depends, us_recommends) =
        render_nvidia_userspace_depends_and_recommends(target_base, dkms_pkg_name, ver, &deb_ver);
    us_spec.depends = Some(us_depends);
    us_spec.recommends = Some(us_recommends);
    let mut ubuntu_userspace_conflicts = BTreeSet::new();
    let mut ubuntu_i386_conflicts = BTreeSet::new();
    let mut ubuntu_dkms_conflicts = BTreeSet::new();
    for pkg in crate::dpkg::installed(runner).unwrap_or_default() {
        if !pkg.is_installed() {
            continue;
        }
        let base_name = pkg.name.split_once(':').map_or(pkg.name.as_str(), |(n, _)| n);
        let Some(role) = nvidia::classify_conflicting_ubuntu_nvidia_pkg(base_name) else {
            continue;
        };
        if pkg.arch == "i386" {
            ubuntu_i386_conflicts.insert(base_name.to_owned());
        } else {
            match role {
                nvidia::UbuntuNvidiaPkgRole::Userspace => {
                    ubuntu_userspace_conflicts.insert(base_name.to_owned());
                }
                nvidia::UbuntuNvidiaPkgRole::KernelDkms => {
                    ubuntu_dkms_conflicts.insert(base_name.to_owned());
                }
            }
        }
    }

    let shared_multiarch_pkgs = [
        "nvidia-driver-libs",
        "libglx-nvidia0",
        "libegl-nvidia0",
        "libgles-nvidia1",
        "libgles-nvidia2",
        "libnvidia-glcore",
        "libnvidia-eglcore",
        "libnvidia-glvkspirv",
        "libnvidia-gpucomp",
        "libnvidia-allocator1",
        "libnvidia-ml1",
        "libnvidia-ptxjitcompiler1",
        "libcuda1",
        "libnvidia-gl",
        "libnvidia-compute",
        "libnvidia-decode",
        "libnvidia-encode",
        "libnvidia-extra",
        "libnvidia-fbc1",
        "nvidia-egl-icd",
        "nvidia-vulkan-icd",
        "nvidia-opencl-icd",
        "nvidia-vdpau-driver",
    ];
    let shared_versioned_cr = shared_multiarch_pkgs
        .iter()
        .map(|p| format!("{p} (<< {deb_ver}), {p} (>> {deb_ver})"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut provides_list = format!(
        "nvidia-driver (= {deb_ver}), nvidia-driver-any, nvidia-driver-binary, nvidia-driver-libs (= {deb_ver}), \
         nvidia-driver-cuda (= {deb_ver}), nvidia-driver-bin (= {deb_ver}), nvidia-kernel-support (= {deb_ver}), \
         libglx-nvidia0 (= {deb_ver}), libegl-nvidia0 (= {deb_ver}), \
         libgles-nvidia1 (= {deb_ver}), libgles-nvidia2 (= {deb_ver}), \
         libnvidia-glcore (= {deb_ver}), libnvidia-eglcore (= {deb_ver}), \
         libnvidia-glvkspirv (= {deb_ver}), libnvidia-gpucomp (= {deb_ver}), \
         libnvidia-allocator1 (= {deb_ver}), libnvidia-api1 (= {deb_ver}), libnvidia-cfg1 (= {deb_ver}), \
         libnvidia-common (= {deb_ver}), libnvidia-gl (= {deb_ver}), libnvidia-compute (= {deb_ver}), \
         libnvidia-decode (= {deb_ver}), libnvidia-encode (= {deb_ver}), libnvidia-extra (= {deb_ver}), \
         libnvidia-encode1 (= {deb_ver}), libnvidia-fbc1 (= {deb_ver}), libnvidia-fmdrv1 (= {deb_ver}), \
         libnvidia-imex1 (= {deb_ver}), libnvidia-ml1 (= {deb_ver}), libnvidia-ngx1 (= {deb_ver}), \
         libnvidia-nvvm4 (= {deb_ver}), libnvidia-nvvm704 (= {deb_ver}), libnvidia-opticalflow1 (= {deb_ver}), \
         libnvidia-pkcs11-openssl3 (= {deb_ver}), libnvidia-present (= {deb_ver}), \
         libnvidia-ptxjitcompiler1 (= {deb_ver}), libnvidia-rtcore (= {deb_ver}), \
         libnvidia-sandboxutils (= {deb_ver}), libnvidia-tileiras (= {deb_ver}), \
         libnvidia-vksc-core (= {deb_ver}), libcuda1 (= {deb_ver}), libcudadebugger1 (= {deb_ver}), \
         libnvcuvid1 (= {deb_ver}), libnvoptix1 (= {deb_ver}), \
         nvidia-utils (= {deb_ver}), nvidia-compute-utils (= {deb_ver}), nvidia-kernel-common (= {deb_ver}), \
         nvidia-egl-icd (= {deb_ver}), nvidia-vulkan-icd (= {deb_ver}), nvidia-opencl-icd (= {deb_ver}), \
         nvidia-vdpau-driver (= {deb_ver}), nvidia-persistenced (= {deb_ver}), nvidia-powerd (= {deb_ver}), \
         xserver-xorg-video-nvidia (= {deb_ver}), firmware-nvidia-gsp (= {deb_ver}), \
         vulkan-icd, libegl-vendor, libglx-vendor, opencl-icd"
    );
    let mut conflicts_and_replaces = format!(
        "nvidia-driver, nvidia-open, nvidia-alternative, glx-alternative-nvidia, \
         nvidia-driver-bin, nvidia-driver-cuda, nvidia-driver-binary, nvidia-kernel-support, \
         nvidia-utils, nvidia-compute-utils, nvidia-kernel-common, nvidia-kernel-source, \
         nvidia-legacy-check, xserver-xorg-video-nvidia, \
         libnvidia-api1, libnvidia-cfg1, libnvidia-common, libnvidia-encode1, \
         libnvidia-fmdrv1, libnvidia-imex1, libnvidia-ngx1, \
         libnvidia-nvvm4, libnvidia-nvvm704, libnvidia-opticalflow1, libnvidia-pkcs11-openssl3, \
         libnvidia-present, libnvidia-rtcore, libnvidia-sandboxutils, \
         libnvidia-tileiras, libnvidia-vksc-core, libcudadebugger1, libnvcuvid1, \
         libnvoptix1, nvidia-persistenced, nvidia-powerd, nvidia-smi, nvidia-cuda-mps, \
         firmware-nvidia-gsp, nvidia-kernel-dkms, nvidia-kernel-open-dkms, \
         {shared_versioned_cr}"
    );
    for pkg_name in &ubuntu_userspace_conflicts {
        conflicts_and_replaces.push_str(", ");
        conflicts_and_replaces.push_str(pkg_name);
    }
    if has_settings {
        provides_list.push_str(&format!(", nvidia-settings (= {deb_ver})"));
        conflicts_and_replaces.push_str(", nvidia-settings");
    }
    if has_egl_wayland2 {
        provides_list.push_str(", libnvidia-egl-wayland21 (= 1.0.2)");
        conflicts_and_replaces.push_str(", libnvidia-egl-wayland21");
    }
    us_spec.provides = Some(provides_list);
    us_spec.conflicts = Some(conflicts_and_replaces.clone());
    us_spec.replaces = Some(conflicts_and_replaces);
    us_spec.description_long = vec![
        "Locally verified CachyOS NVIDIA userspace libraries, Vulkan/EGL/OpenCL ICDs, and GSP firmware."
            .to_owned(),
    ];
    us_spec
        .add_script(MaintainerScript::PostInst, render_nvidia_userspace_postinst())
        .map_err(|e| e.to_string())?;
    us_spec
        .add_script(MaintainerScript::PostRm, render_ldconfig_postrm())
        .map_err(|e| e.to_string())?;

    collect_nvidia_userspace_into_deb(&userspace_root, &mut us_spec, false)?;
    // Xorg / XWayland GLX server symlinks when libglxserver_nvidia.so.<ver> is staged.
    let glx_server_rel = format!("usr/lib/nvidia/xorg/libglxserver_nvidia.so.{ver}");
    if userspace_root.join(&glx_server_rel).exists() {
        let glx_target = format!("/usr/lib/x86_64-linux-gnu/nvidia/xorg/libglxserver_nvidia.so.{ver}");
        us_spec
            .add_symlink(
                "/usr/lib/xorg/modules/extensions/libglxserver_nvidia.so",
                &glx_target,
            )
            .map_err(|e| e.to_string())?;
        us_spec
            .add_symlink(
                "/usr/lib/xorg/modules/extensions/libglxserver_nvidia.so.1",
                &glx_target,
            )
            .map_err(|e| e.to_string())?;
    }
    // Proton / Wine DLSS compatibility symlink when nvidia/wine/*.dll is staged.
    if userspace_root.join("usr/lib/nvidia/wine").is_dir() {
        us_spec
            .add_symlink("/usr/lib/nvidia/wine", "/usr/lib/x86_64-linux-gnu/nvidia/wine")
            .map_err(|e| e.to_string())?;
    }
    let us_deb_path = out_dir.join(format!(
        "cachyos-nvidia-userspace-norse_{deb_ver}_amd64.deb"
    ));
    let us_deb = us_spec
        .write_deb(runner, &us_deb_path, cfg.deb_compression)
        .map_err(|e| format!("failed to build cachyos-nvidia-userspace-norse: {e}"))?;
    assert_footprint_clean(
        runner,
        &us_deb.path,
        Some("cachyos-nvidia-userspace-norse"),
        &FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::Userspace,
        },
    )?;
    built_debs.push(us_deb);

    // 4. Optional `cachyos-nvidia-libs-norse` (`i386`, `Multi-Arch: same`).
    if let Some(ref lib32_utils) = cfg.resolved.lib32_utils {
        let lib32_root = ensure_private_subdir(&ext_dir, "lib32")?;
        let (u32_path, _) = downloaded
            .get(&lib32_utils.url)
            .ok_or_else(|| format!("missing downloaded archive for {}", lib32_utils.name))?;
        extract_arch_package_safely(runner, u32_path, &lib32_root, true)?;
        if let Some(ref ocl32) = cfg.resolved.lib32_opencl {
            let (o32_path, _) = downloaded
                .get(&ocl32.url)
                .ok_or_else(|| format!("missing downloaded archive for {}", ocl32.name))?;
            extract_arch_package_safely(runner, o32_path, &lib32_root, true)?;
        }

        let mut i386_spec = DebPackageSpec::new(
            PackageName::parse("cachyos-nvidia-libs-norse").map_err(|e| e.to_string())?,
            &deb_ver,
            Architecture::i386(),
            "debian-update local repackager <root@localhost>",
            format!("Repackaged CachyOS NVIDIA 32-bit runtime libraries ({ver})"),
        )
        .map_err(|e| e.to_string())?;
        i386_spec.section = "non-free/libs".to_owned();
        i386_spec.priority = "optional".to_owned();
        i386_spec.multi_arch = Some("same".to_owned());
        i386_spec.depends = Some(format!(
            "cachyos-nvidia-userspace-norse:any (= {deb_ver}), libglvnd0:i386, libegl1:i386, libvulkan1:i386"
        ));
        i386_spec.provides = Some(
            shared_multiarch_pkgs
                .iter()
                .map(|p| format!("{p} (= {deb_ver})"))
                .collect::<Vec<_>>()
                .join(", "),
        );
        let mut i386_cr = shared_versioned_cr.clone();
        for pkg_name in &ubuntu_i386_conflicts {
            i386_cr.push_str(", ");
            i386_cr.push_str(pkg_name);
        }
        i386_spec.conflicts = Some(i386_cr.clone());
        i386_spec.replaces = Some(i386_cr);
        i386_spec.description_long = vec![
            "Locally verified 32-bit NVIDIA GLVND, Vulkan, CUDA, and VDPAU runtime libraries for i386 applications."
                .to_owned(),
        ];
        i386_spec
            .add_script(MaintainerScript::PostInst, render_ldconfig_postinst())
            .map_err(|e| e.to_string())?;
        i386_spec
            .add_script(MaintainerScript::PostRm, render_ldconfig_postrm())
            .map_err(|e| e.to_string())?;

        collect_nvidia_userspace_into_deb(&lib32_root, &mut i386_spec, true)?;
        let i386_deb_path = out_dir.join(format!("cachyos-nvidia-libs-norse_{deb_ver}_i386.deb"));
        let i386_deb = i386_spec
            .write_deb(runner, &i386_deb_path, cfg.deb_compression)
            .map_err(|e| format!("failed to build cachyos-nvidia-libs-norse: {e}"))?;
        assert_footprint_clean(
            runner,
            &i386_deb.path,
            Some("cachyos-nvidia-libs-norse"),
            &FootprintPolicy::LocalNvidia {
                role: LocalNvidiaRole::Userspace,
            },
        )?;
        built_debs.push(i386_deb);
    }

    // 5. Optional prebuilt CachyOS kernel module `.deb`s (hybrid / CachyOS kernels only).
    for (idx, (rel, mod_pkg)) in cfg.resolved.prebuilt_by_release.iter().enumerate() {
        let mod_root = ensure_private_subdir(&ext_dir, &format!("prebuilt-{idx}"))?;
        let (mod_path, _) = downloaded
            .get(&mod_pkg.url)
            .ok_or_else(|| format!("missing downloaded archive for {}", mod_pkg.name))?;
        extract_arch_package_safely(runner, mod_path, &mod_root, false)?;
        let mod_deb = build_and_check_prebuilt_nvidia_deb(
            runner,
            &mod_root,
            rel,
            ver,
            cfg.plan.branch,
            &out_dir,
            cfg.deb_compression,
        )?;
        built_debs.push(mod_deb);
    }

    // 6. Optional DKMS source `.deb` (always built for standalone Debian-stock and hybrid hosts).
    if let Some(ref dkms_pkg) = cfg.resolved.dkms {
        let dkms_root = ensure_private_subdir(&ext_dir, "dkms")?;
        let (dkms_path, _) = downloaded
            .get(&dkms_pkg.url)
            .ok_or_else(|| format!("missing downloaded archive for {}", dkms_pkg.name))?;
        extract_arch_package_safely(runner, dkms_path, &dkms_root, false)?;

        let mut dkms_spec = DebPackageSpec::new(
            PackageName::parse(dkms_pkg_name).map_err(|e| e.to_string())?,
            &deb_ver,
            Architecture::amd64(),
            "debian-update local repackager <root@localhost>",
            format!("Repackaged CachyOS NVIDIA DKMS module source ({ver})"),
        )
        .map_err(|e| e.to_string())?;
        dkms_spec.section = "non-free/kernel".to_owned();
        dkms_spec.priority = "optional".to_owned();
        dkms_spec.depends = Some("dkms, make, gcc | clang".to_owned());
        dkms_spec.provides = Some(format!("cachyos-nvidia-kmod-{ver}, nvidia-dkms-kernel"));
        let mut dkms_cr =
            "nvidia-kernel-dkms, nvidia-kernel-open-dkms, nvidia-dkms-kernel, nvidia-kernel-source"
                .to_owned();
        for pkg_name in &ubuntu_dkms_conflicts {
            dkms_cr.push_str(", ");
            dkms_cr.push_str(pkg_name);
        }
        dkms_spec.conflicts = Some(dkms_cr.clone());
        dkms_spec.replaces = Some(dkms_cr);
        dkms_spec.description_long = vec![
            "Locally verified CachyOS NVIDIA DKMS source for Debian stock and fallback kernels."
                .to_owned(),
        ];
        dkms_spec
            .add_script(
                MaintainerScript::PostInst,
                nvidia::render_dkms_postinst(ver)?,
            )
            .map_err(|e| e.to_string())?;
        dkms_spec
            .add_script(MaintainerScript::PreRm, nvidia::render_dkms_prerm(ver)?)
            .map_err(|e| e.to_string())?;
        dkms_spec
            .add_script(MaintainerScript::PostRm, nvidia::render_dkms_postrm(ver)?)
            .map_err(|e| e.to_string())?;

        collect_nvidia_dkms_into_deb(&dkms_root, ver, &mut dkms_spec)?;
        // Install selective Debian kernel hooks so future stock Debian kernel upgrades
        // build matching NVIDIA DKMS modules while strictly skipping prebuilt CachyOS,
        // -rc, and -cachyos-eac kernels.
        dkms_spec
            .add_file(
                "/etc/kernel/postinst.d/95-norse-nvidia-dkms",
                nvidia::render_dkms_kernel_hook(ver)?.into_bytes(),
                0o755,
            )
            .map_err(|e| e.to_string())?;
        dkms_spec
            .add_file(
                "/etc/kernel/prerm.d/95-norse-nvidia-dkms",
                nvidia::render_dkms_kernel_prerm_hook(ver)?.into_bytes(),
                0o755,
            )
            .map_err(|e| e.to_string())?;
        let dkms_deb_path = out_dir.join(format!("{dkms_pkg_name}_{deb_ver}_amd64.deb"));
        let dkms_deb = dkms_spec
            .write_deb(runner, &dkms_deb_path, cfg.deb_compression)
            .map_err(|e| format!("failed to build {dkms_pkg_name}: {e}"))?;
        assert_footprint_clean(
            runner,
            &dkms_deb.path,
            Some(dkms_pkg_name),
            &FootprintPolicy::LocalNvidia {
                role: LocalNvidiaRole::DkmsSource {
                    version: ver.clone(),
                },
            },
        )?;
        built_debs.push(dkms_deb);
    }

    // 7. Write SHA-256 BundleManifest for `debian-update-helper apply-cachyos-bundle`.
    let manifest_entries: Vec<BundleArtifactEntry> =
        built_debs.iter().map(BundleArtifactEntry::from).collect();
    let manifest_path = out_dir.join("cachyos-nvidia-bundle.manifest.json");
    let manifest = debbuild::write_bundle_manifest(&manifest_path, &manifest_entries)
        .map_err(|e| format!("failed to write NVIDIA bundle manifest: {e}"))?;

    Ok(StagedBundleResult {
        kernel_release: None,
        built_debs,
        manifest,
        kbuild_audits: Vec::new(),
        warnings: cfg.plan.warnings.clone(),
    })
}

/// Resolved CachyOS EAC runtime package references from `x86_64/cachyos/cachyos.db`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedEacRuntimePackages {
    /// Upstream `cachyos-eac-signing-key` archive reference.
    pub signing_key: MirrorPackageRef,
    /// Upstream `systemd-boot-cachyos-signed` archive reference.
    pub systemd_boot: MirrorPackageRef,
}

/// Configuration for [`stage_cachyos_eac_runtime_deb`].
#[derive(Clone, Debug)]
pub struct EacRuntimeStageConfig<'a> {
    /// Detected host CPU ISA level (enforced via `assert_kernel_tier_lock`).
    pub host_level: CpuLevel,
    /// Parsed CachyOS repository indexes (must contain the `cachyos` `x86_64` repo).
    pub repos: &'a [MirrorRepoIndex],
    /// Path to the trusted CachyOS OpenPGP keyring file.
    pub keyring_path: &'a Path,
    /// Caller-owned staging directory (a private `0700` workspace is created/enforced inside).
    pub staging_dir: &'a Path,
    /// Compression format for the generated `.deb` archive.
    pub deb_compression: TarCompression,
}

fn normalize_arch_pkg_version_for_deb(raw: &str) -> Option<DebVersion> {
    let cleaned = raw.trim().replace('_', ".");
    cachyos::normalize_arch_kernel_version(&cleaned)
}

fn find_newest_eac_pkg_in_cachyos<'a>(
    repos: &'a [MirrorRepoIndex],
    pkg_name: &str,
) -> Option<(&'a MirrorRepoIndex, &'a PacmanDesc)> {
    let repo = repos.iter().find(|r| r.repo == "cachyos")?;
    let mut best: Option<(&PacmanDesc, Option<DebVersion>)> = None;
    for entry in repo.entries.iter().filter(|e| e.name == pkg_name) {
        let ver = normalize_arch_pkg_version_for_deb(&entry.version);
        let replace = match (&best, &ver) {
            (None, _) => true,
            (Some((_, Some(best_v))), Some(cand_v)) => {
                cachyos::strip_rebuild_suffix(cand_v) > cachyos::strip_rebuild_suffix(best_v)
            }
            (Some((_, None)), Some(_)) => true,
            (Some((best_e, None)), None) => entry.version > best_e.version,
            (Some((_, Some(_))), None) => false,
        };
        if replace {
            best = Some((entry, ver));
        }
    }
    best.map(|(e, _)| (repo, e))
}

/// Locates `cachyos-eac-signing-key` and `systemd-boot-cachyos-signed` inside the
/// `x86_64/cachyos/cachyos.db` repository index and validates their HTTPS URLs, SHA-256 digests,
/// and hardware tier lock.
pub fn resolve_cachyos_eac_runtime_packages(
    host_level: CpuLevel,
    repos: &[MirrorRepoIndex],
) -> Result<ResolvedEacRuntimePackages, String> {
    let (key_repo, key_desc) = find_newest_eac_pkg_in_cachyos(repos, CACHYOS_EAC_SIGNING_KEY_PKG)
        .ok_or_else(|| {
            format!(
                "required EAC package '{CACHYOS_EAC_SIGNING_KEY_PKG}' not found in x86_64/cachyos repository index"
            )
        })?;
    let (boot_repo, boot_desc) =
        find_newest_eac_pkg_in_cachyos(repos, CACHYOS_EAC_SYSTEMD_BOOT_PKG).ok_or_else(|| {
            format!(
                "required EAC package '{CACHYOS_EAC_SYSTEMD_BOOT_PKG}' not found in x86_64/cachyos repository index"
            )
        })?;

    Ok(ResolvedEacRuntimePackages {
        signing_key: key_repo.package_ref(host_level, key_desc)?,
        systemd_boot: boot_repo.package_ref(host_level, boot_desc)?,
    })
}

fn format_eac_runtime_deb_version(sdboot_ver: &str, key_ver: &str) -> Result<String, String> {
    let sanitize_part = |raw: &str| -> String {
        raw.trim()
            .chars()
            .map(|c| match c {
                '_' | '-' => '.',
                c if c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '~') => c,
                _ => '.',
            })
            .collect::<String>()
            .trim_matches('.')
            .to_owned()
    };
    let boot_part = sanitize_part(sdboot_ver);
    let key_part = sanitize_part(key_ver);
    if boot_part.is_empty() || !boot_part.as_bytes()[0].is_ascii_digit() {
        return Err(format!(
            "cannot build valid Debian version from systemd-boot-cachyos-signed version {sdboot_ver:?}"
        ));
    }
    let deb_ver = if key_part.is_empty() {
        format!("{boot_part}-1norse1")
    } else {
        format!("{boot_part}+key{key_part}-1norse1")
    };
    if DebVersion::parse(&deb_ver).is_none() {
        return Err(format!(
            "generated EAC runtime Debian version {deb_ver:?} is invalid"
        ));
    }
    Ok(deb_ver)
}

fn find_extracted_eac_ca_files(
    extracted_root: &Path,
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), String> {
    let items = walk_extracted_sorted(extracted_root)?;
    let mut best_pem: Option<(u8, PathBuf)> = None;
    let mut best_der: Option<(u8, PathBuf)> = None;

    for (rel, full) in items {
        if !is_regular_non_symlink(&full) {
            continue;
        }
        let lower = rel.to_ascii_lowercase();
        if lower.ends_with(".crt") || lower.ends_with(".pem") {
            let priority = if lower == "usr/share/cachyos-eac/cachyos-eac-ca.crt" {
                0
            } else if lower.ends_with("/cachyos-eac-ca.crt") || lower == "cachyos-eac-ca.crt" {
                1
            } else {
                2
            };
            if best_pem.as_ref().is_none_or(|(p, _)| priority < *p) {
                best_pem = Some((priority, full));
            }
        } else if lower.ends_with(".der") {
            let priority = if lower == "usr/share/cachyos-eac/cachyos-eac-ca.der" {
                0
            } else if lower.ends_with("/cachyos-eac-ca.der") || lower == "cachyos-eac-ca.der" {
                1
            } else {
                2
            };
            if best_der.as_ref().is_none_or(|(p, _)| priority < *p) {
                best_der = Some((priority, full));
            }
        }
    }

    let pem_bytes = match best_pem {
        Some((_, p)) => Some(
            fs::read(&p)
                .map_err(|e| format!("failed to read extracted EAC CA PEM {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let der_bytes = match best_der {
        Some((_, p)) => Some(
            fs::read(&p)
                .map_err(|e| format!("failed to read extracted EAC CA DER {}: {e}", p.display()))?,
        ),
        None => None,
    };
    Ok((pem_bytes, der_bytes))
}

fn find_extracted_systemd_boot_efi(extracted_root: &Path) -> Result<PathBuf, String> {
    let items = walk_extracted_sorted(extracted_root)?;
    let mut best: Option<(u8, PathBuf)> = None;

    for (rel, full) in items {
        if !is_regular_non_symlink(&full) {
            continue;
        }
        let fname = full
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !fname.contains("systemd-bootx64.efi") {
            continue;
        }
        let priority = if rel.eq_ignore_ascii_case("usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed")
            || fname == "systemd-bootx64.efi.signed"
        {
            0
        } else if fname == "systemd-bootx64.efi" {
            1
        } else {
            2
        };
        if best.as_ref().is_none_or(|(p, _)| priority < *p) {
            best = Some((priority, full));
        }
    }

    best.map(|(_, p)| p).ok_or_else(|| {
        "extracted systemd-boot-cachyos-signed archive did not contain systemd-bootx64.efi*"
            .to_owned()
    })
}

/// Unprivileged staging of `cachyos-eac-signing-key` and `systemd-boot-cachyos-signed` from
/// `x86_64/cachyos/cachyos.db` into a clean deterministic `.deb` package
/// (`norse-cachyos-eac-runtime_<ver>_amd64.deb`).
///
/// 1. Resolves both packages in `x86_64/cachyos` and enforces HTTPS + hardware tier lock.
/// 2. Downloads `.pkg.tar.zst` + `.sig` into the private `0700` staging workspace.
/// 3. Verifies `.db` SHA-256 digests and pinned CachyOS OpenPGP signatures (`gpgv`).
/// 4. Extracts safely in pure Rust (`extract_arch_package_safely`).
/// 5. Verifies the CachyOS EAC CA DER bytes match [`eac::CACHYOS_EAC_CA_DER_SHA256`] (converting
///    PEM↔DER in pure Rust if only one form is shipped).
/// 6. Verifies the extracted `systemd-bootx64.efi` carries a valid CachyOS signature via
///    `sbverify --cert` when `/usr/bin/sbverify` exists — NEVER re-signing the binary.
/// 7. Builds `norse-cachyos-eac-runtime_<ver>_amd64.deb` (`root:root`, `0644`) shipping
///    `/usr/share/norse-eac/cachyos-eac-ca.crt`, `/usr/share/norse-eac/cachyos-eac-ca.der`, and
///    `/usr/share/norse-eac/systemd-bootx64.efi`, and validates it against
///    [`FootprintPolicy::LocalEacCert`].
pub fn stage_cachyos_eac_runtime_deb(
    runner: &dyn CommandRunner,
    cfg: &EacRuntimeStageConfig<'_>,
) -> Result<BuiltDeb, String> {
    stage_cachyos_eac_runtime_deb_inner(
        runner,
        cfg,
        eac::CACHYOS_EAC_CA_DER_SHA256,
        Path::new(SBVERIFY).is_file(),
    )
}

fn stage_cachyos_eac_runtime_deb_inner(
    runner: &dyn CommandRunner,
    cfg: &EacRuntimeStageConfig<'_>,
    expected_ca_der_sha256: &str,
    run_sbverify: bool,
) -> Result<BuiltDeb, String> {
    let resolved = resolve_cachyos_eac_runtime_packages(cfg.host_level, cfg.repos)?;
    let work = prepare_private_staging_dir(cfg.staging_dir)?;
    let dl_dir = ensure_private_subdir(&work, "downloads")?;
    let ext_dir = ensure_private_subdir(&work, "extracted")?;
    let out_dir = ensure_private_subdir(&work, "debs")?;

    let pkgs = [
        ("eac-signing-key", &resolved.signing_key),
        ("eac-systemd-boot", &resolved.systemd_boot),
    ];

    // 1. Validate URLs, tier lock, download `.pkg.tar.zst` + `.sig`, and check `.db` SHA-256.
    let mut downloaded: Vec<(&str, PathBuf, PathBuf)> = Vec::with_capacity(pkgs.len());
    for (label, pkg) in pkgs {
        validate_https_url(&pkg.url)?;
        validate_https_url(&pkg.sig_url)?;
        cachyos::assert_kernel_tier_lock(cfg.host_level, &pkg.url)?;
        cachyos::assert_kernel_tier_lock(cfg.host_level, &pkg.sig_url)?;
        let expected_sha = validate_and_normalize_sha256(&pkg.sha256)?;

        let pkg_path = dl_dir.join(&pkg.filename);
        let sig_path = dl_dir.join(format!("{}.sig", pkg.filename));
        download_cachyos_package_with_failover(
            runner,
            &pkg.url,
            &pkg.sig_url,
            &expected_sha,
            cfg.host_level,
            &[],
            &pkg_path,
            &sig_path,
            label,
        )?;
        downloaded.push((label, pkg_path, sig_path));
    }

    // 2. Verify pinned CachyOS OpenPGP signatures before extracting any bytes (1-time self-heal).
    let keyring_path = cachyos::resolve_or_materialize_cachyos_keyring(cfg.keyring_path, &work)?;
    let signed_artifacts: Vec<SignedArtifact<'_>> = downloaded
        .iter()
        .map(|(_, pkg_path, sig_path)| SignedArtifact {
            keyring: keyring_path.as_path(),
            sig_path: sig_path.as_path(),
            payload_path: pkg_path.as_path(),
        })
        .collect();
    verify_cachyos_artifacts_with_self_heal(runner, &signed_artifacts, &[], &work)?;

    // 3. Extract both archives safely in pure Rust inside private 0700 subdirs.
    let key_root = ensure_private_subdir(&ext_dir, "signing-key")?;
    let boot_root = ensure_private_subdir(&ext_dir, "systemd-boot")?;
    extract_arch_package_safely(runner, &downloaded[0].1, &key_root, false)?;
    extract_arch_package_safely(runner, &downloaded[1].1, &boot_root, false)?;

    // 4. Verify CachyOS EAC CA certificate (PEM + DER) against pinned DER SHA-256.
    let (raw_pem, raw_der) = find_extracted_eac_ca_files(&key_root)?;
    let (verified_pem, verified_der) = eac::verify_eac_ca_pair_with_sha256(
        raw_pem.as_deref(),
        raw_der.as_deref(),
        expected_ca_der_sha256,
    )?;

    // 5. Locate untouched CachyOS-signed `systemd-bootx64.efi` and verify signature via `sbverify`.
    let efi_path = find_extracted_systemd_boot_efi(&boot_root)?;
    let efi_bytes = fs::read(&efi_path).map_err(|e| {
        format!(
            "failed to read extracted signed systemd-boot EFI {}: {e}",
            efi_path.display()
        )
    })?;
    if efi_bytes.is_empty() {
        return Err(format!(
            "extracted systemd-boot EFI binary {} is empty",
            efi_path.display()
        ));
    }

    if run_sbverify {
        let verified_crt_tmp = ext_dir.join("verified-cachyos-eac-ca.crt");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&verified_crt_tmp)
            .map_err(|e| {
                format!(
                    "failed to write temporary EAC CA PEM {}: {e}",
                    verified_crt_tmp.display()
                )
            })?;
        f.write_all(&verified_pem).map_err(|e| {
            format!(
                "failed to populate temporary EAC CA PEM {}: {e}",
                verified_crt_tmp.display()
            )
        })?;
        drop(f);

        let cert_str = validate_dest_path(&verified_crt_tmp, "EAC CA cert")?;
        let efi_str = validate_dest_path(&efi_path, "systemd-boot EFI")?;
        let verify_cmd = Cmd::parsed(SBVERIFY)
            .args(["--cert", cert_str, efi_str])
            .timeout(SBVERIFY_TIMEOUT);
        run_checked_cmd(
            runner,
            &verify_cmd,
            "sbverify CachyOS signature on systemd-bootx64.efi",
        )?;
    }

    // 6. Repackage untouched assets into `norse-cachyos-eac-runtime_<ver>_amd64.deb` (`0644`, `root:root`).
    let deb_ver = format_eac_runtime_deb_version(
        &resolved.systemd_boot.version,
        &resolved.signing_key.version,
    )?;
    let mut spec = DebPackageSpec::new(
        PackageName::parse(NORSE_EAC_RUNTIME_DEB_NAME).map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        "CachyOS EAC Linux v2 CA certificate and signed systemd-boot EFI runtime",
    )
    .map_err(|e| e.to_string())?;
    spec.section = "misc".to_owned();
    spec.priority = "optional".to_owned();
    spec.description_long = vec![
        "Locally verified CachyOS EAC CA certificate (PEM and DER) and untouched CachyOS-signed systemd-boot EFI loader."
            .to_owned(),
        "Preserves upstream CachyOS Authenticode signatures byte-for-byte without local re-signing."
            .to_owned(),
    ];
    spec.add_file(eac::EAC_CA_CERT_PATH, verified_pem, 0o644)
        .map_err(|e| e.to_string())?;
    spec.add_file(eac::EAC_CA_DER_PATH, verified_der, 0o644)
        .map_err(|e| e.to_string())?;
    spec.add_file(eac::EAC_SYSTEMD_BOOT_EFI_PATH, efi_bytes, 0o644)
        .map_err(|e| e.to_string())?;

    let deb_path = out_dir.join(format!("{NORSE_EAC_RUNTIME_DEB_NAME}_{deb_ver}_amd64.deb"));
    let built = spec
        .write_deb(runner, &deb_path, cfg.deb_compression)
        .map_err(|e| format!("failed to build {NORSE_EAC_RUNTIME_DEB_NAME}: {e}"))?;
    assert_footprint_clean(
        runner,
        &built.path,
        Some(NORSE_EAC_RUNTIME_DEB_NAME),
        &FootprintPolicy::LocalEacCert,
    )?;
    Ok(built)
}

fn build_and_check_prebuilt_nvidia_deb(
    runner: &dyn CommandRunner,
    extracted_root: &Path,
    kernel_release: &str,
    driver_version: &str,
    branch: NvidiaDriverBranch,
    out_dir: &Path,
    compression: TarCompression,
) -> Result<BuiltDeb, String> {
    let pkg_name = branch
        .local_prebuilt_deb_name(kernel_release)
        .ok_or_else(|| {
            format!(
                "branch {} does not support prebuilt kernel modules",
                branch.as_str()
            )
        })?;
    let deb_ver = format!("{driver_version}-1norse1");
    let img_dep = cachyos::image_package_name(kernel_release)?;

    let mut spec = DebPackageSpec::new(
        PackageName::parse(&pkg_name).map_err(|e| e.to_string())?,
        &deb_ver,
        Architecture::amd64(),
        "debian-update local repackager <root@localhost>",
        format!("Prebuilt CachyOS NVIDIA kernel modules ({driver_version}) for {kernel_release}"),
    )
    .map_err(|e| e.to_string())?;
    spec.section = "non-free/kernel".to_owned();
    spec.priority = "optional".to_owned();
    spec.depends = Some(format!("{img_dep}, kmod"));
    spec.provides = Some(format!("cachyos-nvidia-kmod-{driver_version}"));
    spec.description_long = vec![format!(
        "Locally verified prebuilt CachyOS NVIDIA kernel modules matching {img_dep}."
    )];
    spec.add_script(
        MaintainerScript::PostInst,
        nvidia::render_prebuilt_module_postinst(kernel_release)?,
    )
    .map_err(|e| e.to_string())?;
    spec.add_script(
        MaintainerScript::PostRm,
        nvidia::render_prebuilt_module_postrm(kernel_release)?,
    )
    .map_err(|e| e.to_string())?;

    let expected_prefix = format!("usr/lib/modules/{kernel_release}/extramodules/");
    let mut found_modules = 0usize;
    collect_dir_into_deb(extracted_root, &mut spec, |rel| {
        let rest = rel.strip_prefix(&expected_prefix)?;
        if rest.contains('/') || !CORE_NVIDIA_MODULES.contains(&rest) {
            return None;
        }
        found_modules += 1;
        Some(PathBuf::from(format!("/{rel}")))
    })?;
    if found_modules == 0 {
        return Err(format!(
            "prebuilt NVIDIA archive did not contain any core modules under {expected_prefix}"
        ));
    }

    let deb_path = out_dir.join(format!("{pkg_name}_{deb_ver}_amd64.deb"));
    let built = spec
        .write_deb(runner, &deb_path, compression)
        .map_err(|e| format!("failed to build {pkg_name}: {e}"))?;
    assert_footprint_clean(
        runner,
        &built.path,
        Some(&pkg_name),
        &FootprintPolicy::LocalNvidia {
            role: LocalNvidiaRole::PrebuiltModule {
                release: kernel_release.to_owned(),
            },
        },
    )?;
    Ok(built)
}

fn render_nvidia_userspace_postinst() -> String {
    "\
#!/bin/sh
set -eu
if [ \"${1:-}\" = \"configure\" ]; then
    ldconfig
    if [ -d /var/tmp ]; then
        chmod 1777 /var/tmp 2>/dev/null || true
    fi
    if command -v udevadm >/dev/null 2>&1; then
        udevadm control --reload-rules 2>/dev/null || true
    fi
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        for unit in nvidia-suspend.service nvidia-hibernate.service nvidia-resume.service; do
            if [ -f \"/usr/lib/systemd/system/$unit\" ] || [ -f \"/lib/systemd/system/$unit\" ]; then
                systemctl enable \"$unit\" 2>/dev/null || true
            fi
        done
    fi
fi
"
    .to_owned()
}

fn render_ldconfig_postinst() -> String {
    "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = \"configure\" ]; then\n    ldconfig\nfi\n".to_owned()
}

fn render_ldconfig_postrm() -> String {
    "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = \"remove\" ] || [ \"${1:-}\" = \"purge\" ]; then\n    ldconfig\nfi\n"
        .to_owned()
}

fn assert_footprint_clean(
    runner: &dyn CommandRunner,
    deb_path: &Path,
    allowed_self_pkg: Option<&str>,
    policy: &FootprintPolicy,
) -> Result<(), String> {
    match footprint::check_deb_with_policy(runner, deb_path, allowed_self_pkg, policy) {
        FootprintVerdict::Clean { .. } => Ok(()),
        FootprintVerdict::Refused(violations) => {
            let summary = violations
                .iter()
                .map(|v| format!("{}: {}", v.path.display(), v.detail))
                .collect::<Vec<_>>()
                .join("; ");
            Err(format!(
                "Footprint Guard refused {}: {summary}",
                deb_path.display()
            ))
        }
        FootprintVerdict::Failed(reason) => Err(format!(
            "Footprint Guard failed to inspect {}: {reason}",
            deb_path.display()
        )),
    }
}

// ---------------------------------------------------------------------------
// 5. Payload Collectors & Directory Helpers
// ---------------------------------------------------------------------------

fn prepare_private_staging_dir(base: &Path) -> Result<PathBuf, String> {
    if !base.is_absolute() || base.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "staging directory {} must be a clean absolute path",
            base.display()
        ));
    }
    let meta = fs::symlink_metadata(base).map_err(|e| {
        format!(
            "staging directory {} is not accessible: {e}",
            base.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "staging directory {} must be a real non-symlink directory",
            base.display()
        ));
    }
    fs::set_permissions(base, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to enforce 0700 on {}: {e}", base.display()))?;
    Ok(base.to_path_buf())
}

fn ensure_private_subdir(parent: &Path, name: &str) -> Result<PathBuf, String> {
    let dir = parent.join(name);
    if fs::symlink_metadata(&dir).is_ok() {
        let meta = fs::symlink_metadata(&dir)
            .map_err(|e| format!("failed to stat {}: {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "staging path {} exists and is not a real directory",
                dir.display()
            ));
        }
    } else {
        fs::create_dir(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to set 0700 on {}: {e}", dir.display()))?;
    Ok(dir)
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false)
}

fn discover_single_module_release(extracted_root: &Path) -> Result<String, String> {
    let mods_dir = extracted_root.join("usr/lib/modules");
    let entries = fs::read_dir(&mods_dir)
        .map_err(|e| format!("missing usr/lib/modules in extracted archive: {e}"))?;
    let mut releases = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read usr/lib/modules entry: {e}"))?;
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| format!("failed to stat {}: {e}", entry.path().display()))?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            let name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| "module release directory name is not UTF-8".to_owned())?
                .to_owned();
            releases.insert(name);
        }
    }
    if releases.len() != 1 {
        return Err(format!(
            "expected exactly 1 kernel release directory under usr/lib/modules, found {}",
            releases.len()
        ));
    }
    releases
        .into_iter()
        .next()
        .ok_or_else(|| "no kernel release directory found".to_owned())
}

fn walk_extracted_sorted(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = root.join(&rel);
        let mut children: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| format!("failed to read {}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to iterate {}: {e}", dir.display()))?;
        children.sort_by_key(|e| e.file_name());

        for child in children {
            let child_rel = rel.join(child.file_name());
            let full = child.path();
            let meta = fs::symlink_metadata(&full)
                .map_err(|e| format!("failed to stat {}: {e}", full.display()))?;
            let rel_str = child_rel
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 staged path: {}", child_rel.display()))?
                .to_owned();
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                stack.push(child_rel);
            } else {
                out.push((rel_str, full));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_dir_into_deb<F>(
    extracted_root: &Path,
    spec: &mut DebPackageSpec,
    mut map_path: F,
) -> Result<(), String>
where
    F: FnMut(&str) -> Option<PathBuf>,
{
    let items = walk_extracted_sorted(extracted_root)?;
    let mut seen_targets = BTreeSet::new();
    for (rel, full) in items {
        let Some(target_path) = map_path(&rel) else {
            continue;
        };
        if !seen_targets.insert(target_path.clone()) {
            continue;
        }
        let meta = fs::symlink_metadata(&full)
            .map_err(|e| format!("failed to stat {}: {e}", full.display()))?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&full)
                .map_err(|e| format!("failed to read symlink {}: {e}", full.display()))?;
            let target_str = link_target
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 symlink target at {}", full.display()))?;
            spec.add_symlink(&target_path, target_str)
                .map_err(|e| e.to_string())?;
        } else if meta.file_type().is_file() {
            let bytes =
                fs::read(&full).map_err(|e| format!("failed to read {}: {e}", full.display()))?;
            let mode = if meta.permissions().mode() & 0o111 != 0 {
                0o755
            } else {
                0o644
            };
            spec.add_file(&target_path, bytes, mode)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn collect_nvidia_userspace_into_deb(
    extracted_root: &Path,
    spec: &mut DebPackageSpec,
    i386_only: bool,
) -> Result<(), String> {
    let items = walk_extracted_sorted(extracted_root)?;
    let mut seen_targets = BTreeSet::new();
    for (rel, full) in items {
        if i386_only && !rel.starts_with("usr/lib32/") {
            continue;
        }
        let Some(mapped) = nvidia::map_arch_nvidia_path(&rel) else {
            continue;
        };
        let target_path = PathBuf::from(&mapped);
        if !seen_targets.insert(target_path.clone()) {
            continue;
        }
        let meta = fs::symlink_metadata(&full)
            .map_err(|e| format!("failed to stat {}: {e}", full.display()))?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&full)
                .map_err(|e| format!("failed to read symlink {}: {e}", full.display()))?;
            let target_str = link_target
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 symlink target at {}", full.display()))?;
            spec.add_symlink(&target_path, target_str)
                .map_err(|e| e.to_string())?;
        } else if meta.file_type().is_file() {
            let mut bytes =
                fs::read(&full).map_err(|e| format!("failed to read {}: {e}", full.display()))?;
            if rel == "usr/share/X11/xorg.conf.d/10-nvidia-drm-outputclass.conf"
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                bytes = nvidia::rewrite_xorg_outputclass_conf(text).into_bytes();
            }
            let mode = if meta.permissions().mode() & 0o111 != 0 {
                0o755
            } else {
                0o644
            };
            spec.add_file(&target_path, bytes, mode)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn collect_nvidia_dkms_into_deb(
    extracted_root: &Path,
    driver_version: &str,
    spec: &mut DebPackageSpec,
) -> Result<(), String> {
    let expected_prefix = format!("usr/src/nvidia-{driver_version}/");
    let dkms_conf_rel = format!("usr/src/nvidia-{driver_version}/dkms.conf");
    let items = walk_extracted_sorted(extracted_root)?;
    let mut found_any = false;
    for (rel, full) in items {
        if !rel.starts_with(&expected_prefix) {
            continue;
        }
        found_any = true;
        let target_path = PathBuf::from(format!("/{rel}"));
        let meta = fs::symlink_metadata(&full)
            .map_err(|e| format!("failed to stat {}: {e}", full.display()))?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&full)
                .map_err(|e| format!("failed to read symlink {}: {e}", full.display()))?;
            let target_str = link_target
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 symlink target at {}", full.display()))?;
            spec.add_symlink(&target_path, target_str)
                .map_err(|e| e.to_string())?;
        } else if meta.file_type().is_file() {
            let mut bytes =
                fs::read(&full).map_err(|e| format!("failed to read {}: {e}", full.display()))?;
            if rel == dkms_conf_rel
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                bytes = nvidia::rewrite_dkms_conf_no_autoinstall(text).into_bytes();
            }
            let mode = if meta.permissions().mode() & 0o111 != 0 {
                0o755
            } else {
                0o644
            };
            spec.add_file(&target_path, bytes, mode)
                .map_err(|e| e.to_string())?;
        }
    }
    if !found_any {
        return Err(format!(
            "NVIDIA DKMS archive did not contain any files under {expected_prefix}"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Decompression & Pure-Rust Safe Tar Reader / Extractor (Zero `tar -C`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArchiveCompression {
    Zstd,
    Gzip,
    Xz,
    None,
}

fn detect_compression_magic(magic: &[u8]) -> ArchiveCompression {
    if magic.len() >= 4 && magic[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        ArchiveCompression::Zstd
    } else if magic.len() >= 2 && magic[0..2] == [0x1f, 0x8b] {
        ArchiveCompression::Gzip
    } else if magic.len() >= 6 && magic[0..6] == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        ArchiveCompression::Xz
    } else {
        ArchiveCompression::None
    }
}

fn decompress_to_bytes(
    runner: &dyn CommandRunner,
    archive_path: &Path,
    compression: ArchiveCompression,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let path_str = validate_dest_path(archive_path, "archive")?;
    let cmd = match compression {
        ArchiveCompression::Zstd => Cmd::new(ZSTD_BIN)
            .args(["-q", "-d", "-c", "--", path_str])
            .timeout(DECOMPRESS_TIMEOUT),
        ArchiveCompression::Gzip => Cmd::new(GZIP_BIN)
            .args(["-d", "-c", "--", path_str])
            .timeout(DECOMPRESS_TIMEOUT),
        ArchiveCompression::Xz => Cmd::new(XZ_BIN)
            .args(["-d", "-c", "--", path_str])
            .timeout(DECOMPRESS_TIMEOUT),
        ArchiveCompression::None => {
            return fs::read(archive_path)
                .map_err(|e| format!("failed to read {}: {e}", archive_path.display()));
        }
    };
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("failed to execute {}: {e}", cmd.program))?;
    if out.timed_out {
        return Err(format!(
            "{} timed out while decompressing {path_str}",
            cmd.program
        ));
    }
    if !out.success() {
        return Err(format!(
            "{} failed (exit {:?}): {}",
            cmd.program,
            out.code,
            out.stderr_text().trim()
        ));
    }
    if out.stdout.len() as u64 > max_bytes {
        return Err(format!(
            "decompressed archive exceeds limit ({} > {max_bytes} bytes)",
            out.stdout.len()
        ));
    }
    Ok(out.stdout)
}

fn run_checked_cmd(runner: &dyn CommandRunner, cmd: &Cmd, label: &str) -> Result<(), String> {
    let out = runner
        .run(cmd)
        .map_err(|e| format!("{label}: failed to execute {}: {e}", cmd.program))?;
    if out.timed_out {
        return Err(format!("{label}: {} timed out", cmd.program));
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let detail = stderr.trim();
        return Err(format!(
            "{label}: {} exited with {:?}{}",
            cmd.program,
            out.code,
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        ));
    }
    Ok(())
}

/// Safely decompresses and extracts an Arch `.pkg.tar.zst` (or uncompressed `.tar`) archive into
/// `dest_dir` using pure safe Rust tar parsing (never invoking `tar -C`).
///
/// Refuses path traversal (`..`, absolute paths, NUL), escaping symlinks, special files (devices,
/// FIFOs, hardlinks), setuid/setgid binaries, and skips Arch root metadata (`.PKGINFO`,
/// `.BUILDINFO`, `.MTREE`, `.INSTALL`, `.CHANGELOG`). When `drop_nvidia_modprobe` is true, skips
/// `usr/bin/nvidia-modprobe` before mode validation so Debian's native `nvidia-modprobe` is used.
pub fn extract_arch_package_safely(
    runner: &dyn CommandRunner,
    archive_path: &Path,
    dest_dir: &Path,
    drop_nvidia_modprobe: bool,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(archive_path)
        .map_err(|e| format!("failed to stat {}: {e}", archive_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular archive {}",
            archive_path.display()
        ));
    }
    let mut magic = [0u8; 6];
    let n = {
        let mut f = File::open(archive_path)
            .map_err(|e| format!("failed to open {}: {e}", archive_path.display()))?;
        f.read(&mut magic)
            .map_err(|e| format!("failed to read {}: {e}", archive_path.display()))?
    };
    let comp = detect_compression_magic(&magic[..n]);
    let tar_bytes = match comp {
        ArchiveCompression::None => fs::read(archive_path)
            .map_err(|e| format!("failed to read {}: {e}", archive_path.display()))?,
        other => decompress_to_bytes(runner, archive_path, other, MAX_UNPACKED_BYTES)?,
    };

    extract_tar_bytes_safely(&tar_bytes, dest_dir, drop_nvidia_modprobe)
}

/// Pure-Rust safe tar extractor over uncompressed tar bytes.
pub fn extract_tar_bytes_safely(
    tar_bytes: &[u8],
    dest_dir: &Path,
    drop_nvidia_modprobe: bool,
) -> Result<(), String> {
    let mut cursor = io::Cursor::new(tar_bytes);
    let mut total_unpacked = 0u64;

    while let Some(entry) =
        read_next_tar_entry(&mut cursor, MAX_UNPACKED_BYTES, &mut total_unpacked)?
    {
        let Some(rel_path) = sanitize_tar_entry_path(&entry.path)? else {
            continue;
        };
        let rel_str = rel_path
            .to_str()
            .ok_or_else(|| "tar entry path is not valid UTF-8".to_owned())?;

        // Skip Arch package metadata files at archive root.
        if let Some(Component::Normal(first)) = rel_path.components().next()
            && let Some(first_str) = first.to_str()
            && (ARCH_METADATA_FILES.contains(&first_str) || first_str.starts_with('.'))
        {
            continue;
        }
        if drop_nvidia_modprobe && rel_str == "usr/bin/nvidia-modprobe" {
            continue;
        }

        let target = dest_dir.join(&rel_path);
        match entry.kind {
            TarEntryKind::Directory => {
                ensure_no_symlink_ancestors(dest_dir, &rel_path)?;
                fs::create_dir_all(&target)
                    .map_err(|e| format!("failed to create dir {}: {e}", target.display()))?;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("failed to chmod dir {}: {e}", target.display()))?;
            }
            TarEntryKind::File => {
                if entry.mode & 0o6000 != 0 {
                    return Err(format!(
                        "refusing setuid/setgid archive entry {rel_str:?} (mode {:04o})",
                        entry.mode & 0o7777
                    ));
                }
                ensure_no_symlink_ancestors(dest_dir, &rel_path)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("failed to create parent {}: {e}", parent.display())
                    })?;
                }
                let safe_mode = if entry.mode & 0o111 != 0 {
                    0o755
                } else {
                    0o644
                };
                if fs::symlink_metadata(&target).is_ok() {
                    let _ = fs::remove_file(&target);
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(safe_mode)
                    .open(&target)
                    .map_err(|e| format!("failed to create {}: {e}", target.display()))?;
                f.write_all(&entry.data)
                    .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
            }
            TarEntryKind::Symlink(link_target) => {
                validate_extracted_symlink(&rel_path, &link_target)?;
                ensure_no_symlink_ancestors(dest_dir, &rel_path)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("failed to create parent {}: {e}", parent.display())
                    })?;
                }
                if fs::symlink_metadata(&target).is_ok() {
                    let _ = fs::remove_file(&target);
                }
                symlink(&link_target, &target).map_err(|e| {
                    format!(
                        "failed to create symlink {} -> {link_target}: {e}",
                        target.display()
                    )
                })?;
            }
            TarEntryKind::Unsupported(typeflag) => {
                return Err(format!(
                    "refusing unsupported tar entry type {:?} at {rel_str:?}",
                    typeflag as char
                ));
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<(), String> {
    let mut cur = root.to_path_buf();
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    for comp in parent.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "refusing extraction through symlink ancestor {}",
                cur.display()
            ));
        }
    }
    Ok(())
}

fn sanitize_tar_entry_path(raw: &str) -> Result<Option<PathBuf>, String> {
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(format!("tar entry path contains control bytes: {raw:?}"));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    if trimmed.starts_with('/') {
        return Err(format!("refusing absolute tar entry path: {raw:?}"));
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("refusing path traversal in tar entry: {raw:?}"));
            }
        }
    }
    if out.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn validate_extracted_symlink(rel_path: &Path, target: &str) -> Result<(), String> {
    if target.is_empty() || target.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(format!(
            "refusing invalid symlink target {target:?} for {}",
            rel_path.display()
        ));
    }
    let mut depth: isize = if target.starts_with('/') {
        0
    } else {
        rel_path
            .parent()
            .map(|p| {
                p.components()
                    .filter(|c| matches!(c, Component::Normal(_)))
                    .count() as isize
            })
            .unwrap_or(0)
    };
    for comp in Path::new(target).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!(
                        "refusing escaping symlink {} -> {target:?}",
                        rel_path.display()
                    ));
                }
            }
            Component::Prefix(_) => {
                return Err(format!(
                    "refusing symlink with path prefix {} -> {target:?}",
                    rel_path.display()
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Pure-Rust POSIX ustar / PAX / GNU Tar Stream Parser
// ---------------------------------------------------------------------------

const TAR_BLOCK: usize = 512;

enum TarEntryKind {
    File,
    Directory,
    Symlink(String),
    Unsupported(u8),
}

struct TarEntry {
    path: String,
    mode: u32,
    kind: TarEntryKind,
    data: Vec<u8>,
}

fn read_next_tar_entry<R: Read>(
    reader: &mut R,
    max_total_bytes: u64,
    total_read: &mut u64,
) -> Result<Option<TarEntry>, String> {
    let mut pax_path: Option<String> = None;
    let mut pax_linkpath: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut gnu_longname: Option<String> = None;
    let mut gnu_longlink: Option<String> = None;

    loop {
        let mut hdr = [0u8; TAR_BLOCK];
        let mut got = 0usize;
        while got < TAR_BLOCK {
            let n = reader
                .read(&mut hdr[got..])
                .map_err(|e| format!("tar read error: {e}"))?;
            if n == 0 {
                if got == 0 {
                    return Ok(None);
                }
                return Err("truncated tar header block".to_owned());
            }
            got += n;
        }

        if hdr.iter().all(|&b| b == 0) {
            return Ok(None);
        }

        verify_tar_checksum(&hdr)?;

        let typeflag = hdr[156];
        let mode = parse_tar_octal(&hdr[100..108])? as u32;
        let hdr_size = parse_tar_size(&hdr[124..136])?;
        let size = pax_size.take().unwrap_or(hdr_size);

        let next_total = total_read
            .checked_add(size)
            .ok_or_else(|| "tar unpacked size overflow".to_owned())?;
        if next_total > max_total_bytes {
            return Err(format!(
                "tar archive exceeds maximum unpacked size ({next_total} > {max_total_bytes} bytes)"
            ));
        }

        let size_usize =
            usize::try_from(size).map_err(|_| "tar entry size overflows usize".to_owned())?;
        let mut data = vec![0u8; size_usize];
        if size_usize > 0 {
            reader
                .read_exact(&mut data)
                .map_err(|e| format!("truncated tar entry payload: {e}"))?;
            let rem = size_usize % TAR_BLOCK;
            if rem != 0 {
                let mut pad = [0u8; TAR_BLOCK];
                reader
                    .read_exact(&mut pad[..TAR_BLOCK - rem])
                    .map_err(|e| format!("truncated tar block padding: {e}"))?;
            }
        }

        match typeflag {
            b'x' => {
                parse_pax_records(&data, &mut pax_path, &mut pax_linkpath, &mut pax_size)?;
                continue;
            }
            b'g' => {
                // Ignore global PAX extended headers cleanly.
                continue;
            }
            b'L' => {
                let s = trim_cstr_bytes(&data)?;
                gnu_longname = Some(s);
                continue;
            }
            b'K' => {
                let s = trim_cstr_bytes(&data)?;
                gnu_longlink = Some(s);
                continue;
            }
            _ => {}
        }

        *total_read = next_total;

        let path = if let Some(p) = pax_path.take().or_else(|| gnu_longname.take()) {
            p
        } else {
            let name = trim_cstr_bytes(&hdr[0..100])?;
            let is_ustar = &hdr[257..262] == b"ustar";
            let prefix = if is_ustar {
                trim_cstr_bytes(&hdr[345..500])?
            } else {
                String::new()
            };
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };

        let kind = match typeflag {
            b'0' | b'\0' => TarEntryKind::File,
            b'5' => TarEntryKind::Directory,
            b'2' => {
                let target = if let Some(l) = pax_linkpath.take().or_else(|| gnu_longlink.take()) {
                    l
                } else {
                    trim_cstr_bytes(&hdr[157..257])?
                };
                TarEntryKind::Symlink(target)
            }
            other => TarEntryKind::Unsupported(other),
        };

        return Ok(Some(TarEntry {
            path,
            mode,
            kind,
            data,
        }));
    }
}

fn verify_tar_checksum(hdr: &[u8; TAR_BLOCK]) -> Result<(), String> {
    let expected = parse_tar_octal(&hdr[148..156])?;
    let mut unsigned_sum = 0u64;
    for (idx, &b) in hdr.iter().enumerate() {
        let byte = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum += u64::from(byte);
    }
    if unsigned_sum != expected {
        return Err(format!(
            "tar header checksum mismatch (expected {expected:o}, got {unsigned_sum:o})"
        ));
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| "non-UTF-8 tar octal field".to_owned())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|e| format!("invalid tar octal field {s:?}: {e}"))
}

fn parse_tar_size(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        // GNU/POSIX base-256 binary size extension.
        let mut val = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| "tar base-256 size overflow".to_owned())?;
        }
        return Ok(val);
    }
    parse_tar_octal(field)
}

fn trim_cstr_bytes(field: &[u8]) -> Result<String, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| "non-UTF-8 string in tar header".to_owned())?;
    Ok(s.to_owned())
}

fn parse_pax_records(
    data: &[u8],
    pax_path: &mut Option<String>,
    pax_linkpath: &mut Option<String>,
    pax_size: &mut Option<u64>,
) -> Result<(), String> {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            return Err("malformed PAX record: missing length delimiter".to_owned());
        };
        let len_str = std::str::from_utf8(&data[pos..pos + sp_rel])
            .map_err(|_| "malformed PAX length".to_owned())?;
        let rec_len: usize = len_str
            .parse()
            .map_err(|e| format!("invalid PAX record length {len_str:?}: {e}"))?;
        if rec_len <= sp_rel + 1 || pos + rec_len > data.len() {
            return Err("PAX record length out of bounds".to_owned());
        }
        let body = &data[pos + sp_rel + 1..pos + rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = std::str::from_utf8(&body[..eq]).unwrap_or("");
            let val = std::str::from_utf8(&body[eq + 1..])
                .map_err(|_| format!("non-UTF-8 PAX value for {key:?}"))?;
            match key {
                "path" => *pax_path = Some(val.to_owned()),
                "linkpath" => *pax_linkpath = Some(val.to_owned()),
                "size" => {
                    *pax_size = Some(
                        val.parse::<u64>()
                            .map_err(|e| format!("invalid PAX size {val:?}: {e}"))?,
                    );
                }
                _ => {}
            }
        }
        pos += rec_len;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cachyos::{CACHYOS_PRIMARY_GPG_FINGERPRINT, NvidiaModuleRequirement};
    use crate::kernel::KernelRelease;
    use crate::nvidia::{NvidiaGeneration, PciNvidiaGpu};
    use crate::runner::{Output, SystemRunner};
    use crate::testkit::TempDir;
    use std::sync::Mutex;

    /// Minimal pure-Rust tar builder for test fixtures (files, dirs, symlinks, custom modes/types).
    fn build_test_tar(entries: &[(&str, u8, u32, &[u8], &str)]) -> Vec<u8> {
        let mut buf = Vec::new();
        for &(path, typeflag, mode, data, linkname) in entries {
            let mut hdr = [0u8; 512];
            let pbytes = path.as_bytes();
            assert!(pbytes.len() <= 100, "test path too long: {path}");
            hdr[..pbytes.len()].copy_from_slice(pbytes);
            hdr[100..108].copy_from_slice(format!("{:07o}\0", mode & 0o7777).as_bytes());
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            hdr[136..148].copy_from_slice(b"14524701000\0");
            hdr[148..156].fill(b' ');
            hdr[156] = typeflag;
            let lbytes = linkname.as_bytes();
            assert!(lbytes.len() <= 100, "test linkname too long: {linkname}");
            hdr[157..157 + lbytes.len()].copy_from_slice(lbytes);
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let chksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
            hdr[148..156].copy_from_slice(format!("{chksum:06o}\0 ").as_bytes());
            buf.extend_from_slice(&hdr);
            buf.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                buf.resize(buf.len() + (512 - rem), 0);
            }
        }
        buf.resize(buf.len() + 1024, 0);
        buf
    }

    fn make_desc_block(name: &str, version: &str, filename: &str, sha256: &str) -> String {
        format!(
            "%FILENAME%\n{filename}\n\n\
             %NAME%\n{name}\n\n\
             %VERSION%\n{version}\n\n\
             %SHA256SUM%\n{sha256}\n\n\
             %PGPSIG%\niHUEABYKAB0WIQTEST\n\n\
             %DEPENDS%\nkmod\ncoreutils\n\n\
             %PROVIDES%\n{name}-virtual\n"
        )
    }

    /// Hybrid test runner: serves HTTP downloads from an in-memory map, mocks `gpgv` with a
    /// configurable VALIDSIG fingerprint, and delegates `/usr/bin/zstd`, `/usr/bin/gzip`,
    /// `/usr/bin/dpkg-deb`, and `/usr/bin/dpkg-query` to either real `SystemRunner` or fake output.
    struct MockMirrorRunner {
        downloads: BTreeMap<String, Vec<u8>>,
        gpg_fingerprint: String,
        gpg_should_fail: bool,
        sbverify_should_fail: bool,
        use_real_dpkg: bool,
        dpkg_query_stdout: Option<String>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl MockMirrorRunner {
        fn new(use_real_dpkg: bool) -> Self {
            Self {
                downloads: BTreeMap::new(),
                gpg_fingerprint: CACHYOS_PRIMARY_GPG_FINGERPRINT.to_owned(),
                gpg_should_fail: false,
                sbverify_should_fail: false,
                use_real_dpkg,
                dpkg_query_stdout: None,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn register(&mut self, url: impl Into<String>, bytes: Vec<u8>) {
            self.downloads.insert(url.into(), bytes);
        }

        fn recorded_calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().expect("lock calls").clone()
        }
    }

    impl CommandRunner for MockMirrorRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            self.calls.lock().expect("lock calls").push(cmd.argv());

            if cmd.program == CURL_BIN {
                let mut out_path: Option<&str> = None;
                let mut i = 0;
                while i < cmd.args.len() {
                    if cmd.args[i] == "--output" {
                        out_path = cmd.args.get(i + 1).map(String::as_str);
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                let url = cmd.args.last().map(String::as_str).unwrap_or("");
                let Some(bytes) = self.downloads.get(url) else {
                    return Ok(Output {
                        code: Some(22),
                        stdout: Vec::new(),
                        stderr: format!("curl: (22) 404 Not Found: {url}\n").into_bytes(),
                        timed_out: false,
                    });
                };
                if let Some(dest) = out_path {
                    fs::write(dest, bytes)?;
                }
                return Ok(Output {
                    code: Some(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }

            if cmd.program == cachyos::GPGV {
                if self.gpg_should_fail {
                    return Ok(Output {
                        code: Some(1),
                        stdout: b"[GNUPG:] BADSIG DEADBEEF\n".to_vec(),
                        stderr: b"gpgv: BAD signature\n".to_vec(),
                        timed_out: false,
                    });
                }
                let fp = &self.gpg_fingerprint;
                let status =
                    format!("[GNUPG:] VALIDSIG {fp} 2026-11-22 1795300000 0 4 0 22 8 00 {fp}\n");
                return Ok(Output {
                    code: Some(0),
                    stdout: status.into_bytes(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }

            if cmd.program == ZSTD_BIN {
                // In offline sid container where /usr/bin/zstd may be absent, unwrap synthetic
                // zstd-magic-prefixed test payloads ([0x28, 0xb5, 0x2f, 0xfd] + raw tar bytes).
                if let Some(in_path) = cmd.args.last()
                    && let Ok(raw) = fs::read(in_path)
                    && raw.len() >= 4
                    && raw[0..4] == [0x28, 0xb5, 0x2f, 0xfd]
                {
                    return Ok(Output {
                        code: Some(0),
                        stdout: raw[4..].to_vec(),
                        stderr: Vec::new(),
                        timed_out: false,
                    });
                }
                return SystemRunner.run(cmd);
            }

            if cmd.program == SBVERIFY {
                if self.sbverify_should_fail {
                    return Ok(Output {
                        code: Some(1),
                        stdout: Vec::new(),
                        stderr: b"Signature verification failed\n".to_vec(),
                        timed_out: false,
                    });
                }
                return Ok(Output {
                    code: Some(0),
                    stdout: b"Signature verification OK\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }

            if let Some(ref out) = self.dpkg_query_stdout
                && cmd.program == crate::dpkg::DPKG_QUERY
                && cmd.args.first().map(String::as_str) == Some("-W")
            {
                return Ok(Output {
                    code: Some(0),
                    stdout: out.as_bytes().to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }

            if self.use_real_dpkg || matches!(cmd.program.as_str(), GZIP_BIN | XZ_BIN) {
                return SystemRunner.run(cmd);
            }

            if cmd.program == footprint::DPKG_DEB {
                // Fake minimal clean listing when not using real dpkg-deb.
                return Ok(Output {
                    code: Some(0),
                    stdout: b"drwxr-xr-x root/root 0 2023-11-14 22:13 ./\n-rw-r--r-- root/root 10 2023-11-14 22:13 ./usr/share/doc/test\n".to_vec(),
                    stderr: Vec::new(),
                    timed_out: false,
                });
            }

            if cmd.program == footprint::DPKG_QUERY {
                return Ok(Output {
                    code: Some(1),
                    stdout: Vec::new(),
                    stderr: b"dpkg-query: no path found matching pattern\n".to_vec(),
                    timed_out: false,
                });
            }

            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unexpected command in MockMirrorRunner: {}", cmd.program),
            ))
        }
    }

    fn gzip_compress(bytes: &[u8]) -> Vec<u8> {
        let dir = TempDir::new("cachyos-mirror-gzip").expect("tempdir");
        let raw_path = dir.path().join("in.tar");
        fs::write(&raw_path, bytes).expect("write tar");
        let cmd = Cmd::new(GZIP_BIN).args(["-n", "-c", "--", raw_path.to_str().expect("utf8")]);
        let out = SystemRunner.run(&cmd).expect("run gzip");
        assert!(out.success(), "gzip failed: {}", out.stderr_text());
        out.stdout
    }

    fn fake_zstd_wrap(tar_bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + tar_bytes.len());
        out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
        out.extend_from_slice(tar_bytes);
        out
    }

    #[test]
    fn repo_urls_respect_cpu_level_priority_and_fail_closed() {
        assert_eq!(
            kernel_repos_for_cpu(CpuLevel::Znver4),
            &["cachyos-znver4", "cachyos-v4", "cachyos-v3", "cachyos"]
        );
        assert_eq!(
            extra_repos_for_cpu(CpuLevel::Znver4),
            &[
                "cachyos-extra-znver4",
                "cachyos-extra-v4",
                "cachyos-extra-v3",
                "cachyos"
            ]
        );
        assert_eq!(
            extra_repos_for_cpu(CpuLevel::V3),
            &["cachyos-extra-v3", "cachyos"]
        );

        assert_eq!(
            repo_db_url(DEFAULT_CACHYOS_MIRROR, "cachyos-znver4").expect("znver4 db url"),
            "https://cdn77.cachyos.org/repo/x86_64_v4/cachyos-znver4/cachyos-znver4.db"
        );
        assert_eq!(
            repo_db_url(DEFAULT_CACHYOS_MIRROR, "cachyos-extra-v3").expect("extra-v3 db url"),
            "https://cdn77.cachyos.org/repo/x86_64_v3/cachyos-extra-v3/cachyos-extra-v3.db"
        );
        assert_eq!(
            repo_db_url(DEFAULT_CACHYOS_MIRROR, "cachyos").expect("baseline db url"),
            "https://cdn77.cachyos.org/repo/x86_64/cachyos/cachyos.db"
        );

        assert!(repo_db_url("http://mirror.cachyos.org/repo", "cachyos").is_err());
        assert!(repo_db_url(DEFAULT_CACHYOS_MIRROR, "cachyos-v5").is_err());
        assert!(validate_https_url("https://mirror.cachyos.org/repo/../etc/passwd").is_err());
    }

    #[test]
    fn curl_fetch_cmd_enforces_tls_bounds_and_tier_lock() {
        let dest = Path::new("/tmp/cachyos-znver4.db");
        let cmd = fetch_repo_db_cmd(
            DEFAULT_CACHYOS_MIRROR,
            CpuLevel::Znver4,
            "cachyos-znver4",
            dest,
        )
        .expect("znver4 allowed on znver4");
        assert_eq!(cmd.program, CURL_BIN);
        assert!(cmd.args.contains(&"--proto".to_owned()));
        assert!(cmd.args.contains(&"=https".to_owned()));
        assert!(cmd.args.contains(&"--proto-redir".to_owned()));
        assert!(cmd.args.contains(&"--tlsv1.2".to_owned()));
        assert!(cmd.args.contains(&"--max-filesize".to_owned()));
        assert!(cmd.args.contains(&"--fail".to_owned()));

        // Hardware Tier Lock refuses znver4 repo on V3 host before any download!
        let err = fetch_repo_db_cmd(DEFAULT_CACHYOS_MIRROR, CpuLevel::V3, "cachyos-znver4", dest)
            .expect_err("tier lock must refuse znver4 on V3");
        assert!(err.contains("hardware tier lock refused"));
    }

    #[test]
    fn parse_pacman_desc_and_db_entries_feeds_kernel_selector_and_nvidia_planner() {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let sha_d = "d".repeat(64);
        let sha_e = "e".repeat(64);
        let sha_f = "f".repeat(64);

        let desc_k = make_desc_block(
            "linux-cachyos",
            "7.3.5-2",
            "linux-cachyos-7.3.5-2-x86_64_v4.pkg.tar.zst",
            &sha_a,
        );
        let desc_h = make_desc_block(
            "linux-cachyos-headers",
            "7.3.5-2",
            "linux-cachyos-headers-7.3.5-2-x86_64_v4.pkg.tar.zst",
            &sha_b,
        );
        let desc_nv_mod = make_desc_block(
            "linux-cachyos-nvidia-open",
            "7.3.5-2",
            "linux-cachyos-nvidia-open-7.3.5-2-x86_64_v4.pkg.tar.zst",
            &sha_c,
        );
        let desc_nv_utils = make_desc_block(
            "nvidia-utils",
            "620.73.04-1",
            "nvidia-utils-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &sha_d,
        );
        let desc_nv_ocl = make_desc_block(
            "opencl-nvidia",
            "620.73.04-1",
            "opencl-nvidia-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &sha_e,
        );
        let desc_nv_dkms = make_desc_block(
            "nvidia-open-dkms",
            "620.73.04-1",
            "nvidia-open-dkms-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &sha_f,
        );

        let db_tar = build_test_tar(&[
            (
                "linux-cachyos-7.3.5-2/desc",
                b'0',
                0o644,
                desc_k.as_bytes(),
                "",
            ),
            (
                "linux-cachyos-headers-7.3.5-2/desc",
                b'0',
                0o644,
                desc_h.as_bytes(),
                "",
            ),
            (
                "linux-cachyos-nvidia-open-7.3.5-2/desc",
                b'0',
                0o644,
                desc_nv_mod.as_bytes(),
                "",
            ),
            (
                "nvidia-utils-620.73.04-1/desc",
                b'0',
                0o644,
                desc_nv_utils.as_bytes(),
                "",
            ),
            (
                "opencl-nvidia-620.73.04-1/desc",
                b'0',
                0o644,
                desc_nv_ocl.as_bytes(),
                "",
            ),
            (
                "nvidia-open-dkms-620.73.04-1/desc",
                b'0',
                0o644,
                desc_nv_dkms.as_bytes(),
                "",
            ),
        ]);

        let parsed = parse_db_entries(&db_tar).expect("parse db tar");
        assert_eq!(parsed.len(), 6);

        let idx = MirrorRepoIndex::new(DEFAULT_CACHYOS_MIRROR, "cachyos-znver4", parsed)
            .expect("repo index");
        let (catalogs, sha_map) =
            build_kernel_catalogs(std::slice::from_ref(&idx)).expect("build catalogs");
        assert_eq!(sha_map.len(), 6);

        let selected = cachyos::select_best_kernel_set(
            CpuLevel::Znver4,
            &KernelTrack::Standard,
            NvidiaModuleRequirement::Open,
            &catalogs,
        )
        .expect("select kernel set");
        assert_eq!(selected.repo, "cachyos-znver4");
        assert_eq!(selected.version, "7.3.5-2");
        assert!(selected.nvidia_module.is_some());

        let nv_cat = extract_nvidia_suite_descriptors(
            CpuLevel::Znver4,
            NvidiaDriverBranch::Open620,
            std::slice::from_ref(&idx),
        )
        .expect("extract nvidia descriptors");
        assert_eq!(nv_cat.driver_version, "620.73.04");
        assert!(nv_cat.dkms.is_some());
        assert!(
            nv_cat
                .prebuilt_modules
                .contains_key("linux-cachyos-nvidia-open")
        );

        let gpus = vec![PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x2684,
            generation: NvidiaGeneration::ModernOpen,
        }];
        let kernels = vec![KernelRelease::parse("7.3.5+deb14-amd64").expect("stock kernel")];
        let plan = nvidia::plan_approved_nvidia_suite(
            &gpus,
            CpuLevel::Znver4,
            &nv_cat.driver_version,
            &kernels,
            false,
            false,
        )
        .expect("plan standalone nvidia suite");
        let resolved = resolve_nvidia_suite_plan(&plan, &[idx]).expect("resolve suite plan");
        assert!(resolved.dkms.is_some());
        assert!(resolved.prebuilt_by_release.is_empty());
    }

    #[test]
    fn resolve_nvidia_suite_plan_skips_superseded_prebuilt_cachyos_kernel_releases() {
        assert!(prebuilt_mirror_matches_kernel_release(
            "7.3.8-1",
            "7.3.8-1-cachyos-bore"
        ));
        assert!(prebuilt_mirror_matches_kernel_release(
            "1:7.3.8-1",
            "7.3.8-1-cachyos"
        ));
        assert!(!prebuilt_mirror_matches_kernel_release(
            "7.3.8-1",
            "7.3.7-2-cachyos-bore"
        ));

        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let sha_d = "d".repeat(64);

        let desc_bore_mod = make_desc_block(
            "linux-cachyos-bore-nvidia-open",
            "7.3.8-1",
            "linux-cachyos-bore-nvidia-open-7.3.8-1-x86_64_v4.pkg.tar.zst",
            &sha_a,
        );
        let desc_nv_utils = make_desc_block(
            "nvidia-utils",
            "620.73.04-1",
            "nvidia-utils-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &sha_b,
        );
        let desc_nv_ocl = make_desc_block(
            "opencl-nvidia",
            "620.73.04-1",
            "opencl-nvidia-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &sha_c,
        );
        let desc_nv_dkms = make_desc_block(
            "nvidia-open-dkms",
            "620.73.04-1",
            "nvidia-open-dkms-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &sha_d,
        );

        let db_tar = build_test_tar(&[
            (
                "linux-cachyos-bore-nvidia-open-7.3.8-1/desc",
                b'0',
                0o644,
                desc_bore_mod.as_bytes(),
                "",
            ),
            (
                "nvidia-utils-620.73.04-1/desc",
                b'0',
                0o644,
                desc_nv_utils.as_bytes(),
                "",
            ),
            (
                "opencl-nvidia-620.73.04-1/desc",
                b'0',
                0o644,
                desc_nv_ocl.as_bytes(),
                "",
            ),
            (
                "nvidia-open-dkms-620.73.04-1/desc",
                b'0',
                0o644,
                desc_nv_dkms.as_bytes(),
                "",
            ),
        ]);
        let parsed = parse_db_entries(&db_tar).expect("parse db tar");
        let idx = MirrorRepoIndex::new(DEFAULT_CACHYOS_MIRROR, "cachyos-znver4", parsed)
            .expect("repo index");

        let gpus = vec![PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x2684,
            generation: NvidiaGeneration::ModernOpen,
        }];
        let kernels = vec![
            KernelRelease::parse("7.3.7-2-cachyos-bore").expect("older cachyos bore"),
            KernelRelease::parse("7.3.8-1-cachyos-bore").expect("current cachyos bore"),
            KernelRelease::parse("7.3.5+deb14-amd64").expect("stock debian kernel"),
        ];
        let plan = nvidia::plan_approved_nvidia_suite(
            &gpus,
            CpuLevel::Znver4,
            "620.73.04",
            &kernels,
            false,
            false,
        )
        .expect("plan suite");

        let resolved = resolve_nvidia_suite_plan(&plan, &[idx]).expect("resolve suite plan");
        assert!(resolved.dkms.is_some());
        assert!(!resolved.prebuilt_by_release.contains_key("7.3.7-2-cachyos-bore"));
        assert_eq!(
            resolved
                .prebuilt_by_release
                .get("7.3.8-1-cachyos-bore")
                .map(|m| m.version.as_str()),
            Some("7.3.8-1")
        );
        assert_eq!(resolved.prebuilt_by_release.len(), 1);
    }

    #[test]
    fn pure_rust_tar_extractor_rejects_traversal_escaping_symlinks_and_setuid() {
        let dir = TempDir::new("cachyos-mirror-extract-sec").expect("tempdir");

        // 1. Path traversal (`..`) refused.
        let bad_trav = build_test_tar(&[("../escape", b'0', 0o644, b"x", "")]);
        let err = extract_tar_bytes_safely(&bad_trav, dir.path(), false)
            .expect_err("must refuse .. traversal");
        assert!(err.contains("traversal"));

        // 2. Escaping symlink refused.
        let bad_sym = build_test_tar(&[("usr/link", b'2', 0o777, &[], "../../../etc/shadow")]);
        let err = extract_tar_bytes_safely(&bad_sym, dir.path(), false)
            .expect_err("must refuse escaping symlink");
        assert!(err.contains("escaping symlink"));

        // 3. Setuid binary refused.
        let bad_suid = build_test_tar(&[("usr/bin/evil", b'0', 0o4755, b"ELF", "")]);
        let err = extract_tar_bytes_safely(&bad_suid, dir.path(), false)
            .expect_err("must refuse setuid binary");
        assert!(err.contains("setuid"));

        // 4. Arch metadata skipped cleanly.
        let arch_meta = build_test_tar(&[
            (".PKGINFO", b'0', 0o644, b"pkgname = test\n", ""),
            (".BUILDINFO", b'0', 0o644, b"build = 1\n", ""),
            (".MTREE", b'0', 0o644, b"mtree\n", ""),
            (".INSTALL", b'0', 0o644, b"post_install() {}\n", ""),
            ("usr/share/ok.txt", b'0', 0o644, b"hello", ""),
        ]);
        extract_tar_bytes_safely(&arch_meta, dir.path(), false).expect("clean extract");
        assert!(!dir.path().join(".PKGINFO").exists());
        assert!(!dir.path().join(".BUILDINFO").exists());
        assert!(!dir.path().join(".MTREE").exists());
        assert!(!dir.path().join(".INSTALL").exists());
        assert_eq!(
            fs::read(dir.path().join("usr/share/ok.txt")).expect("read ok.txt"),
            b"hello"
        );
    }

    #[test]
    fn stage_cachyos_kernel_bundle_end_to_end_with_real_dpkg_deb() {
        let work = TempDir::new("cachyos-mirror-kernel-e2e").expect("tempdir");
        let keyring = work.path().join("cachyos.gpg");
        fs::write(&keyring, b"dummy-keyring").expect("write keyring");
        let stage_dir = work.path().join("stage");
        fs::create_dir(&stage_dir).expect("mkdir stage");

        let rel = "7.3.5-2-cachyos";
        let kernel_tar = build_test_tar(&[
            (".PKGINFO", b'0', 0o644, b"pkgname = linux-cachyos\n", ""),
            (
                &format!("usr/lib/modules/{rel}/vmlinuz"),
                b'0',
                0o644,
                b"FAKE-VMLINUZ-KERNEL-IMAGE",
                "",
            ),
            (
                &format!("usr/lib/modules/{rel}/kernel/fs/ext4.ko.zst"),
                b'0',
                0o644,
                b"FAKE-MODULE",
                "",
            ),
            (
                &format!("usr/lib/modules/{rel}/modules.order"),
                b'0',
                0o644,
                b"kernel/fs/ext4.ko\n",
                "",
            ),
        ]);
        let headers_tar = build_test_tar(&[
            (
                ".PKGINFO",
                b'0',
                0o644,
                b"pkgname = linux-cachyos-headers\n",
                "",
            ),
            (
                &format!("usr/lib/modules/{rel}/build/Makefile"),
                b'0',
                0o644,
                b"VERSION = 7\n",
                "",
            ),
            (
                &format!("usr/lib/modules/{rel}/build/.config"),
                b'0',
                0o644,
                b"CONFIG_CC_IS_CLANG=y\nCONFIG_LTO_CLANG_THIN=y\n",
                "",
            ),
            (
                &format!("usr/lib/modules/{rel}/build/System.map"),
                b'0',
                0o644,
                b"ffffffff81000000 T _text\n",
                "",
            ),
            (
                "usr/src/linux-cachyos",
                b'2',
                0o777,
                &[],
                &format!("../lib/modules/{rel}/build"),
            ),
        ]);
        let nv_mod_tar = build_test_tar(&[
            (
                &format!("usr/lib/modules/{rel}/extramodules/nvidia.ko.zst"),
                b'0',
                0o644,
                b"FAKE-NV-KO",
                "",
            ),
            (
                &format!("usr/lib/modules/{rel}/extramodules/nvidia-drm.ko.zst"),
                b'0',
                0o644,
                b"FAKE-NV-DRM-KO",
                "",
            ),
        ]);

        let kernel_zst = fake_zstd_wrap(&kernel_tar);
        let headers_zst = fake_zstd_wrap(&headers_tar);
        let nv_mod_zst = fake_zstd_wrap(&nv_mod_tar);

        let k_sha = debbuild::sha256_bytes(&kernel_zst);
        let h_sha = debbuild::sha256_bytes(&headers_zst);
        let nv_sha = debbuild::sha256_bytes(&nv_mod_zst);

        let k_url = "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/linux-cachyos-7.3.5-2-x86_64_v4.pkg.tar.zst";
        let h_url = "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/linux-cachyos-headers-7.3.5-2-x86_64_v4.pkg.tar.zst";
        let nv_url = "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/linux-cachyos-nvidia-open-7.3.5-2-x86_64_v4.pkg.tar.zst";

        let mut runner = MockMirrorRunner::new(true);
        runner.register(k_url, kernel_zst);
        runner.register(format!("{k_url}.sig"), b"SIG-K".to_vec());
        runner.register(h_url, headers_zst);
        runner.register(format!("{h_url}.sig"), b"SIG-H".to_vec());
        runner.register(nv_url, nv_mod_zst);
        runner.register(format!("{nv_url}.sig"), b"SIG-NV".to_vec());

        let selected = SelectedKernelSet {
            repo: "cachyos-znver4".to_owned(),
            repo_tier: CpuLevel::Znver4,
            track: KernelTrack::Standard,
            version: "7.3.5-2".to_owned(),
            normalized_version: cachyos::normalize_arch_kernel_version("7.3.5-2")
                .expect("norm ver"),
            kernel: RepoPackageEntry {
                name: "linux-cachyos".to_owned(),
                version: "7.3.5-2".to_owned(),
                url: k_url.to_owned(),
                sig_url: Some(format!("{k_url}.sig")),
            },
            headers: Some(RepoPackageEntry {
                name: "linux-cachyos-headers".to_owned(),
                version: "7.3.5-2".to_owned(),
                url: h_url.to_owned(),
                sig_url: Some(format!("{h_url}.sig")),
            }),
            nvidia_module: Some(RepoPackageEntry {
                name: "linux-cachyos-nvidia-open".to_owned(),
                version: "7.3.5-2".to_owned(),
                url: nv_url.to_owned(),
                sig_url: Some(format!("{nv_url}.sig")),
            }),
            fallback_used: false,
            reason: "test".to_owned(),
        };

        let mut expected_sha256 = BTreeMap::new();
        expected_sha256.insert(k_url.to_owned(), k_sha);
        expected_sha256.insert(h_url.to_owned(), h_sha);
        expected_sha256.insert(nv_url.to_owned(), nv_sha);

        let host_abi = HostAbiBaseline {
            max_glibc_minor: 43,
            available_sonames: BTreeSet::from(["libc.so.6".to_owned()]),
        };

        let result = stage_cachyos_kernel_bundle(
            &runner,
            &KernelStageConfig {
                host_level: CpuLevel::Znver4,
                selected: &selected,
                expected_sha256: &expected_sha256,
                keyring_path: &keyring,
                staging_dir: &stage_dir,
                host_abi: &host_abi,
                deb_compression: TarCompression::Gzip,
                nvidia_driver_version: Some("620.73.04"),
                nvidia_branch: Some(NvidiaDriverBranch::Open620),
            },
        )
        .expect("stage kernel bundle");

        assert_eq!(result.kernel_release.as_deref(), Some(rel));
        assert_eq!(result.built_debs.len(), 3);
        assert_eq!(result.manifest.artifact_count, 3);
        assert!(result.manifest.path.exists());

        // Verify real `dpkg-deb -I` on headers .deb includes Clang LTO deps!
        let hdr_info = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-f",
                result.built_debs[1].path.to_str().expect("utf8"),
                "Depends",
            ]))
            .expect("dpkg-deb -f");
        assert!(hdr_info.success());
        assert!(hdr_info.stdout_text().contains("clang, lld, llvm, pahole"));

        // Verify `dpkg-deb -c` on kernel image .deb has /boot/vmlinuz-7.3.5-2-cachyos
        let img_list = SystemRunner
            .run(
                &Cmd::parsed(footprint::DPKG_DEB)
                    .args(["-c", result.built_debs[0].path.to_str().expect("utf8")]),
            )
            .expect("dpkg-deb -c");
        assert!(img_list.success());
        let list_txt = img_list.stdout_text();
        assert!(list_txt.contains("./boot/vmlinuz-7.3.5-2-cachyos"));
        assert!(list_txt.contains("./boot/config-7.3.5-2-cachyos"));
        assert!(list_txt.contains("./boot/System.map-7.3.5-2-cachyos"));
        assert!(!list_txt.contains(".PKGINFO"));

        // Verify kernel gate remains untouched (false).
        const { assert!(cachyos::KERNEL_INSTALL_OPEN) };
    }

    #[test]
    fn stage_cachyos_kernel_bundle_refuses_bad_sha256_and_unpinned_gpg() {
        let work = TempDir::new("cachyos-mirror-neg").expect("tempdir");
        let keyring = work.path().join("cachyos.gpg");
        fs::write(&keyring, b"dummy").expect("write keyring");
        let stage_dir = work.path().join("stage");
        fs::create_dir(&stage_dir).expect("mkdir stage");

        let k_url = "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/linux-cachyos-7.3.5-2-x86_64_v4.pkg.tar.zst";
        let h_url = "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/linux-cachyos-headers-7.3.5-2-x86_64_v4.pkg.tar.zst";

        let selected = SelectedKernelSet {
            repo: "cachyos-znver4".to_owned(),
            repo_tier: CpuLevel::Znver4,
            track: KernelTrack::Standard,
            version: "7.3.5-2".to_owned(),
            normalized_version: cachyos::normalize_arch_kernel_version("7.3.5-2").expect("ver"),
            kernel: RepoPackageEntry {
                name: "linux-cachyos".to_owned(),
                version: "7.3.5-2".to_owned(),
                url: k_url.to_owned(),
                sig_url: Some(format!("{k_url}.sig")),
            },
            headers: Some(RepoPackageEntry {
                name: "linux-cachyos-headers".to_owned(),
                version: "7.3.5-2".to_owned(),
                url: h_url.to_owned(),
                sig_url: Some(format!("{h_url}.sig")),
            }),
            nvidia_module: None,
            fallback_used: false,
            reason: "test".to_owned(),
        };

        let host_abi = HostAbiBaseline {
            max_glibc_minor: 43,
            available_sonames: BTreeSet::new(),
        };

        // Case 1: Tier lock fails BEFORE any curl call.
        let mut runner = MockMirrorRunner::new(false);
        let mut sha_map = BTreeMap::new();
        sha_map.insert(k_url.to_owned(), "a".repeat(64));
        sha_map.insert(h_url.to_owned(), "b".repeat(64));

        let err = stage_cachyos_kernel_bundle(
            &runner,
            &KernelStageConfig {
                host_level: CpuLevel::V3,
                selected: &selected,
                expected_sha256: &sha_map,
                keyring_path: &keyring,
                staging_dir: &stage_dir,
                host_abi: &host_abi,
                deb_compression: TarCompression::None,
                nvidia_driver_version: None,
                nvidia_branch: None,
            },
        )
        .expect_err("tier lock must refuse");
        assert!(err.contains("hardware tier lock refused"));
        assert!(runner.recorded_calls().is_empty());

        // Case 2: SHA-256 mismatch refuses before GPG.
        runner.register(k_url, b"corrupted-payload".to_vec());
        runner.register(format!("{k_url}.sig"), b"sig".to_vec());
        runner.register(h_url, b"headers".to_vec());
        runner.register(format!("{h_url}.sig"), b"sig".to_vec());
        let err = stage_cachyos_kernel_bundle(
            &runner,
            &KernelStageConfig {
                host_level: CpuLevel::Znver4,
                selected: &selected,
                expected_sha256: &sha_map,
                keyring_path: &keyring,
                staging_dir: &stage_dir,
                host_abi: &host_abi,
                deb_compression: TarCompression::None,
                nvidia_driver_version: None,
                nvidia_branch: None,
            },
        )
        .expect_err("sha256 mismatch must refuse");
        assert!(err.contains("SHA-256 mismatch"));

        // Case 3: Unpinned GPG fingerprint refuses before extraction.
        sha_map.insert(
            k_url.to_owned(),
            debbuild::sha256_bytes(b"corrupted-payload"),
        );
        sha_map.insert(h_url.to_owned(), debbuild::sha256_bytes(b"headers"));
        runner.gpg_fingerprint = "0000000000000000000000000000000000000000".to_owned();
        let err = stage_cachyos_kernel_bundle(
            &runner,
            &KernelStageConfig {
                host_level: CpuLevel::Znver4,
                selected: &selected,
                expected_sha256: &sha_map,
                keyring_path: &keyring,
                staging_dir: &stage_dir,
                host_abi: &host_abi,
                deb_compression: TarCompression::None,
                nvidia_driver_version: None,
                nvidia_branch: None,
            },
        )
        .expect_err("unpinned gpg must refuse");
        assert!(err.contains("not in pinned allowlist"));
    }

    #[test]
    fn stage_nvidia_bundle_supports_standalone_debian_and_hybrid_with_real_dpkg_deb() {
        let work = TempDir::new("cachyos-mirror-nv-e2e").expect("tempdir");
        let keyring = work.path().join("cachyos.gpg");
        fs::write(&keyring, b"dummy").expect("write keyring");

        let ver = "620.73.04";
        let cachy_rel = "7.3.5-2-cachyos";

        let utils_tar = build_test_tar(&[
            (".PKGINFO", b'0', 0o644, b"pkgname = nvidia-utils\n", ""),
            // Setuid nvidia-modprobe must be dropped cleanly!
            ("usr/bin/nvidia-modprobe", b'0', 0o4755, b"SUID", ""),
            ("usr/bin/nvidia-smi", b'0', 0o755, b"SMI", ""),
            (
                "usr/lib/libGLX_nvidia.so.620.73.04",
                b'0',
                0o644,
                b"GLX",
                "",
            ),
            (
                "usr/share/X11/xorg.conf.d/10-nvidia-drm-outputclass.conf",
                b'0',
                0o644,
                b"Section \"OutputClass\"\n    ModulePath \"/usr/lib/nvidia/xorg\"\nEndSection\n",
                "",
            ),
            (
                "usr/share/glvnd/egl_vendor.d/10_nvidia.json",
                b'0',
                0o644,
                b"{}\n",
                "",
            ),
        ]);
        let opencl_tar = build_test_tar(&[
            (
                "etc/OpenCL/vendors/nvidia.icd",
                b'0',
                0o644,
                b"libnvidia-opencl.so.1\n",
                "",
            ),
            (
                "usr/lib/libnvidia-opencl.so.620.73.04",
                b'0',
                0o644,
                b"OCL",
                "",
            ),
        ]);
        let lib32_tar = build_test_tar(&[(
            "usr/lib32/libGLX_nvidia.so.620.73.04",
            b'0',
            0o644,
            b"GLX32",
            "",
        )]);
        let lib32_ocl_tar = build_test_tar(&[(
            "usr/lib32/libnvidia-opencl.so.620.73.04",
            b'0',
            0o644,
            b"OCL32",
            "",
        )]);
        let dkms_tar = build_test_tar(&[
            (
                &format!("usr/src/nvidia-{ver}/dkms.conf"),
                b'0',
                0o644,
                b"PACKAGE_NAME=\"nvidia\"\nAUTOINSTALL=\"yes\"\n",
                "",
            ),
            (
                &format!("usr/src/nvidia-{ver}/Makefile"),
                b'0',
                0o644,
                b"all:\n",
                "",
            ),
        ]);
        let prebuilt_tar = build_test_tar(&[(
            &format!("usr/lib/modules/{cachy_rel}/extramodules/nvidia.ko.zst"),
            b'0',
            0o644,
            b"PREBUILT-NV",
            "",
        )]);

        let utils_zst = gzip_compress(&utils_tar);
        let ocl_zst = gzip_compress(&opencl_tar);
        let l32_zst = gzip_compress(&lib32_tar);
        let l32_ocl_zst = gzip_compress(&lib32_ocl_tar);
        let dkms_zst = gzip_compress(&dkms_tar);
        let pre_zst = gzip_compress(&prebuilt_tar);

        let base = "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/";
        let mk_ref = |name: &str, pkgver: &str, fname: &str, bytes: &[u8]| MirrorPackageRef {
            repo: "cachyos-znver4".to_owned(),
            name: name.to_owned(),
            version: pkgver.to_owned(),
            filename: fname.to_owned(),
            url: format!("{base}{fname}"),
            sig_url: format!("{base}{fname}.sig"),
            sha256: debbuild::sha256_bytes(bytes),
        };

        let r_utils = mk_ref(
            "nvidia-utils",
            "620.73.04-1",
            "nvidia-utils-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &utils_zst,
        );
        let r_ocl = mk_ref(
            "opencl-nvidia",
            "620.73.04-1",
            "opencl-nvidia-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &ocl_zst,
        );
        let r_l32 = mk_ref(
            "lib32-nvidia-utils",
            "620.73.04-1",
            "lib32-nvidia-utils-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &l32_zst,
        );
        let r_l32_ocl = mk_ref(
            "lib32-opencl-nvidia",
            "620.73.04-1",
            "lib32-opencl-nvidia-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &l32_ocl_zst,
        );
        let r_dkms = mk_ref(
            "nvidia-open-dkms",
            "620.73.04-1",
            "nvidia-open-dkms-620.73.04-1-x86_64_v4.pkg.tar.zst",
            &dkms_zst,
        );
        let r_pre = mk_ref(
            "linux-cachyos-nvidia-open",
            "7.3.5-2",
            "linux-cachyos-nvidia-open-7.3.5-2-x86_64_v4.pkg.tar.zst",
            &pre_zst,
        );

        let mut runner = MockMirrorRunner::new(true);
        for (pkg, bytes) in [
            (&r_utils, &utils_zst),
            (&r_ocl, &ocl_zst),
            (&r_l32, &l32_zst),
            (&r_l32_ocl, &l32_ocl_zst),
            (&r_dkms, &dkms_zst),
            (&r_pre, &pre_zst),
        ] {
            runner.register(&pkg.url, bytes.clone());
            runner.register(&pkg.sig_url, b"SIG".to_vec());
        }

        let gpus = vec![PciNvidiaGpu {
            slot: "0000:01:00.0".to_owned(),
            device_id: 0x2684,
            generation: NvidiaGeneration::ModernOpen,
        }];

        // A. Standalone Debian-stock NVIDIA staging (zero CachyOS kernels!).
        let stock_stage = work.path().join("stage-stock");
        fs::create_dir(&stock_stage).expect("mkdir stage-stock");
        let stock_kernels = vec![KernelRelease::parse("7.3.5+deb14-amd64").expect("stock kernel")];
        let stock_plan = nvidia::plan_approved_nvidia_suite(
            &gpus,
            CpuLevel::Znver4,
            ver,
            &stock_kernels,
            true,
            false,
        )
        .expect("stock plan");
        let stock_resolved = ResolvedNvidiaSuite {
            driver_version: ver.to_owned(),
            branch: NvidiaDriverBranch::Open620,
            utils: r_utils.clone(),
            opencl: r_ocl.clone(),
            lib32_utils: Some(r_l32.clone()),
            lib32_opencl: Some(r_l32_ocl.clone()),
            settings: None,
            egl_wayland2: None,
            dkms: Some(r_dkms.clone()),
            prebuilt_by_release: BTreeMap::new(),
        };
        let stock_res = stage_nvidia_bundle(
            &runner,
            &NvidiaStageConfig {
                host_level: CpuLevel::Znver4,
                plan: &stock_plan,
                resolved: &stock_resolved,
                keyring_path: &keyring,
                staging_dir: &stock_stage,
                deb_compression: TarCompression::Gzip,
            },
        )
        .expect("stage standalone debian nvidia bundle");
        // Userspace + i386 libs + DKMS = 3 .debs (no prebuilt CachyOS module).
        assert_eq!(stock_res.built_debs.len(), 3);
        assert_eq!(stock_res.manifest.artifact_count, 3);

        // B. Hybrid CachyOS + Debian-stock NVIDIA staging.
        let hybrid_stage = work.path().join("stage-hybrid");
        fs::create_dir(&hybrid_stage).expect("mkdir stage-hybrid");
        let hybrid_kernels = vec![
            KernelRelease::parse("7.3.5+deb14-amd64").expect("stock kernel"),
            KernelRelease::parse(cachy_rel).expect("cachy kernel"),
        ];
        let hybrid_plan = nvidia::plan_approved_nvidia_suite(
            &gpus,
            CpuLevel::Znver4,
            ver,
            &hybrid_kernels,
            true,
            false,
        )
        .expect("hybrid plan");
        let mut prebuilt_map = BTreeMap::new();
        prebuilt_map.insert(cachy_rel.to_owned(), r_pre);
        let hybrid_resolved = ResolvedNvidiaSuite {
            driver_version: ver.to_owned(),
            branch: NvidiaDriverBranch::Open620,
            utils: r_utils,
            opencl: r_ocl,
            lib32_utils: Some(r_l32),
            lib32_opencl: Some(r_l32_ocl),
            settings: None,
            egl_wayland2: None,
            dkms: Some(r_dkms),
            prebuilt_by_release: prebuilt_map,
        };
        let hybrid_res = stage_nvidia_bundle(
            &runner,
            &NvidiaStageConfig {
                host_level: CpuLevel::Znver4,
                plan: &hybrid_plan,
                resolved: &hybrid_resolved,
                keyring_path: &keyring,
                staging_dir: &hybrid_stage,
                deb_compression: TarCompression::Xz,
            },
        )
        .expect("stage hybrid nvidia bundle");
        // Userspace + i386 libs + prebuilt CachyOS module + DKMS = 4 .debs!
        assert_eq!(hybrid_res.built_debs.len(), 4);
        assert_eq!(hybrid_res.manifest.artifact_count, 4);

        // Verify userspace .deb mapped multiarch paths and dropped nvidia-modprobe.
        let us_list = SystemRunner
            .run(
                &Cmd::parsed(footprint::DPKG_DEB)
                    .args(["-c", hybrid_res.built_debs[0].path.to_str().expect("utf8")]),
            )
            .expect("dpkg-deb -c userspace");
        assert!(us_list.success());
        let us_txt = us_list.stdout_text();
        assert!(us_txt.contains("./usr/lib/x86_64-linux-gnu/libGLX_nvidia.so.620.73.04"));
        assert!(!us_txt.contains("nvidia-modprobe"));

        // C. Ubuntu base staging: Recommends includes libnvidia-egl-xlib1/xcb1 and virtual Provides/Conflicts.
        for base in [
            crate::distro::DebianBase::UbuntuNoble2404,
            crate::distro::DebianBase::UbuntuResolute2604,
            crate::distro::DebianBase::UbuntuStonking2610,
        ] {
            let (dep, rec) = render_nvidia_userspace_depends_and_recommends(
                base,
                "cachyos-nvidia-open-dkms-norse",
                ver,
                "620.73.04-1norse1",
            );
            assert!(!dep.contains("libnvidia-egl-xlib1"));
            assert!(rec.contains("libnvidia-egl-xlib1"));
            assert!(rec.contains("libnvidia-egl-xcb1"));
        }

        let ubuntu_stage = work.path().join("stage-ubuntu");
        fs::create_dir(&ubuntu_stage).expect("mkdir stage-ubuntu");
        let ubuntu_kernels = vec![KernelRelease::parse("6.8.0-51-generic").expect("ubuntu kernel")];
        let ubuntu_plan = nvidia::plan_approved_nvidia_suite(
            &gpus,
            CpuLevel::Znver4,
            ver,
            &ubuntu_kernels,
            true,
            false,
        )
        .expect("ubuntu plan");
        let ubuntu_res = stage_nvidia_bundle_for_base(
            &runner,
            &NvidiaStageConfig {
                host_level: CpuLevel::Znver4,
                plan: &ubuntu_plan,
                resolved: &stock_resolved,
                keyring_path: &keyring,
                staging_dir: &ubuntu_stage,
                deb_compression: TarCompression::Gzip,
            },
            crate::distro::DebianBase::UbuntuNoble2404,
        )
        .expect("stage ubuntu nvidia bundle");
        let u_us_ctrl = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-f",
                ubuntu_res.built_debs[0].path.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -f ubuntu userspace")
            .stdout_text();
        assert!(u_us_ctrl.contains("nvidia-driver-binary"));
        assert!(u_us_ctrl.contains("libnvidia-gl (= 620.73.04-1norse1)"));
        assert!(u_us_ctrl.contains("libnvidia-egl-xlib1"));
        let u_dkms_ctrl = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-f",
                ubuntu_res.built_debs[2].path.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -f ubuntu dkms")
            .stdout_text();
        assert!(u_dkms_ctrl.contains("nvidia-dkms-kernel"));
        assert!(u_dkms_ctrl.contains("nvidia-kernel-source"));

        // Verify dynamic installed Ubuntu NVIDIA packages are routed to the right Conflicts/Replaces
        // while protected packages are strictly excluded.
        let mut ubuntu_runner = runner;
        ubuntu_runner.dpkg_query_stdout = Some(
            "\
nvidia-driver-550\t550.120-0ubuntu0.24.04.1\tamd64\tii \tnvidia-graphics-drivers-550
libnvidia-gl-550\t550.120-0ubuntu0.24.04.1\tamd64\tii \tnvidia-graphics-drivers-550
libnvidia-gl-550\t550.120-0ubuntu0.24.04.1\ti386\tii \tnvidia-graphics-drivers-550
nvidia-dkms-550\t550.120-0ubuntu0.24.04.1\tamd64\tii \tnvidia-graphics-drivers-550
linux-modules-nvidia-550-generic\t6.8.0-51.52\tamd64\tii \tlinux-restricted-modules
nvidia-modprobe\t550.120-1\tamd64\tii \tnvidia-modprobe
nvidia-vaapi-driver\t0.0.12-1\tamd64\tii \tnvidia-vaapi-driver
libnvidia-egl-wayland1\t1.1.13-1\tamd64\tii \tegl-wayland
libxnvctrl0\t550.120-1\tamd64\tii \tnvidia-settings
firmware-nvidia-graphics\t20240909-1\tall\tii \tfirmware-nonfree
"
            .to_owned(),
        );
        let ubuntu_dyn_stage = work.path().join("stage-ubuntu-dyn");
        fs::create_dir(&ubuntu_dyn_stage).expect("mkdir stage-ubuntu-dyn");
        let ubuntu_dyn_res = stage_nvidia_bundle_for_base(
            &ubuntu_runner,
            &NvidiaStageConfig {
                host_level: CpuLevel::Znver4,
                plan: &ubuntu_plan,
                resolved: &stock_resolved,
                keyring_path: &keyring,
                staging_dir: &ubuntu_dyn_stage,
                deb_compression: TarCompression::Gzip,
            },
            crate::distro::DebianBase::UbuntuNoble2404,
        )
        .expect("stage ubuntu dyn bundle");
        let dyn_us_ctrl = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-f",
                ubuntu_dyn_res.built_debs[0].path.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -f dyn userspace")
            .stdout_text();
        assert!(dyn_us_ctrl.contains("nvidia-driver-550"));
        assert!(dyn_us_ctrl.contains("libnvidia-gl-550"));
        assert!(!dyn_us_ctrl.contains("nvidia-dkms-550"));
        for field_line in dyn_us_ctrl
            .lines()
            .filter(|l| l.starts_with("Conflicts:") || l.starts_with("Replaces:"))
        {
            assert!(!field_line.contains("nvidia-modprobe"));
            assert!(!field_line.contains("nvidia-vaapi-driver"));
            assert!(!field_line.contains("libnvidia-egl-wayland1"));
            assert!(!field_line.contains("libxnvctrl0"));
            assert!(!field_line.contains("firmware-nvidia-graphics"));
        }

        let dyn_i386_ctrl = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-f",
                ubuntu_dyn_res.built_debs[1].path.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -f dyn i386")
            .stdout_text();
        assert!(dyn_i386_ctrl.contains("libnvidia-gl-550"));

        let dyn_dkms_ctrl = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-f",
                ubuntu_dyn_res.built_debs[2].path.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -f dyn dkms")
            .stdout_text();
        assert!(dyn_dkms_ctrl.contains("nvidia-dkms-550"));
        assert!(dyn_dkms_ctrl.contains("linux-modules-nvidia-550-generic"));
    }

    #[test]
    fn extract_nvidia_suite_descriptors_supports_580xx_and_470xx_and_extra_repo() {
        let sha = "1".repeat(64);
        let base_entries = vec![
            parse_pacman_desc(&make_desc_block(
                "nvidia-580xx-utils",
                "580.196.07-2",
                "nvidia-580xx-utils-580.196.07-2-x86_64.pkg.tar.zst",
                &sha,
            ))
            .expect("580xx utils"),
            parse_pacman_desc(&make_desc_block(
                "opencl-nvidia-580xx",
                "580.196.07-2",
                "opencl-nvidia-580xx-580.196.07-2-x86_64.pkg.tar.zst",
                &sha,
            ))
            .expect("580xx ocl"),
            parse_pacman_desc(&make_desc_block(
                "nvidia-580xx-dkms",
                "580.196.07-2",
                "nvidia-580xx-dkms-580.196.07-2-x86_64.pkg.tar.zst",
                &sha,
            ))
            .expect("580xx dkms"),
            parse_pacman_desc(&make_desc_block(
                "nvidia-470xx-utils",
                "470.256.02-22",
                "nvidia-470xx-utils-470.256.02-22-x86_64.pkg.tar.zst",
                &sha,
            ))
            .expect("470xx utils"),
            parse_pacman_desc(&make_desc_block(
                "nvidia-470xx-dkms",
                "470.256.02-22",
                "nvidia-470xx-dkms-470.256.02-22-x86_64.pkg.tar.zst",
                &sha,
            ))
            .expect("470xx dkms"),
        ];
        let znver4_entries = vec![
            parse_pacman_desc(&make_desc_block(
                "linux-cachyos-nvidia-580xx",
                "7.3.5-2",
                "linux-cachyos-nvidia-580xx-7.3.5-2-x86_64_v4.pkg.tar.zst",
                &sha,
            ))
            .expect("580xx prebuilt"),
        ];
        let extra_entries = vec![
            parse_pacman_desc(&make_desc_block(
                "egl-wayland2",
                "1.0.0-1",
                "egl-wayland2-1.0.0-1-x86_64_v4.pkg.tar.zst",
                &sha,
            ))
            .expect("egl-wayland2"),
        ];

        let repos = vec![
            MirrorRepoIndex::new(DEFAULT_CACHYOS_MIRROR, "cachyos", base_entries).expect("base"),
            MirrorRepoIndex::new(DEFAULT_CACHYOS_MIRROR, "cachyos-znver4", znver4_entries)
                .expect("znver4"),
            MirrorRepoIndex::new(
                DEFAULT_CACHYOS_MIRROR,
                "cachyos-extra-znver4",
                extra_entries,
            )
            .expect("extra"),
        ];

        let cat580 = extract_nvidia_suite_descriptors(
            CpuLevel::Znver4,
            NvidiaDriverBranch::Branch580xx,
            &repos,
        )
        .expect("580xx catalog");
        assert_eq!(cat580.driver_version, "580.196.07");
        assert!(cat580.dkms.is_some());
        assert!(cat580.egl_wayland2.is_some());
        assert!(
            cat580
                .prebuilt_modules
                .contains_key("linux-cachyos-nvidia-580xx")
        );

        let cat470 = extract_nvidia_suite_descriptors(
            CpuLevel::Znver4,
            NvidiaDriverBranch::Branch470xx,
            &repos,
        )
        .expect("470xx catalog");
        assert_eq!(cat470.driver_version, "470.256.02");
        assert!(cat470.dkms.is_some());
        assert!(cat470.prebuilt_modules.is_empty());
    }

    #[test]
    fn stage_cachyos_kernel_bundle_refuses_mismatched_staged_release() {
        let work = TempDir::new("cachyos-mirror-rel-mismatch").expect("tempdir");
        let keyring = work.path().join("cachyos.gpg");
        fs::write(&keyring, b"dummy").expect("write keyring");
        let stage_dir = work.path().join("stage");
        fs::create_dir(&stage_dir).expect("mkdir stage");

        // Signed archive claims 7.3.5-2 in filename, but contains older 7.2.1-1-cachyos inside!
        let older_tar = build_test_tar(&[(
            "usr/lib/modules/7.2.1-1-cachyos/vmlinuz",
            b'0',
            0o644,
            b"OLD-KERNEL",
            "",
        )]);
        let headers_tar = build_test_tar(&[(
            "usr/lib/modules/7.2.1-1-cachyos/build/Makefile",
            b'0',
            0o644,
            b"VERSION = 7\n",
            "",
        )]);

        let k_url = "https://mirror.cachyos.org/repo/x86_64/cachyos/linux-cachyos-7.3.5-2-x86_64.pkg.tar.zst";
        let h_url = "https://mirror.cachyos.org/repo/x86_64/cachyos/linux-cachyos-headers-7.3.5-2-x86_64.pkg.tar.zst";

        let mut runner = MockMirrorRunner::new(false);
        runner.register(k_url, older_tar.clone());
        runner.register(format!("{k_url}.sig"), b"SIG".to_vec());
        runner.register(h_url, headers_tar.clone());
        runner.register(format!("{h_url}.sig"), b"SIG".to_vec());

        let selected = SelectedKernelSet {
            repo: "cachyos".to_owned(),
            repo_tier: CpuLevel::Baseline,
            track: KernelTrack::Standard,
            version: "7.3.5-2".to_owned(),
            normalized_version: cachyos::normalize_arch_kernel_version("7.3.5-2").expect("ver"),
            kernel: RepoPackageEntry {
                name: "linux-cachyos".to_owned(),
                version: "7.3.5-2".to_owned(),
                url: k_url.to_owned(),
                sig_url: Some(format!("{k_url}.sig")),
            },
            headers: Some(RepoPackageEntry {
                name: "linux-cachyos-headers".to_owned(),
                version: "7.3.5-2".to_owned(),
                url: h_url.to_owned(),
                sig_url: Some(format!("{h_url}.sig")),
            }),
            nvidia_module: None,
            fallback_used: false,
            reason: "test".to_owned(),
        };

        let mut expected_sha256 = BTreeMap::new();
        expected_sha256.insert(k_url.to_owned(), debbuild::sha256_bytes(&older_tar));
        expected_sha256.insert(h_url.to_owned(), debbuild::sha256_bytes(&headers_tar));

        let host_abi = HostAbiBaseline {
            max_glibc_minor: 43,
            available_sonames: BTreeSet::new(),
        };

        let err = stage_cachyos_kernel_bundle(
            &runner,
            &KernelStageConfig {
                host_level: CpuLevel::Baseline,
                selected: &selected,
                expected_sha256: &expected_sha256,
                keyring_path: &keyring,
                staging_dir: &stage_dir,
                host_abi: &host_abi,
                deb_compression: TarCompression::None,
                nvidia_driver_version: None,
                nvidia_branch: None,
            },
        )
        .expect_err("must refuse rollback release mismatch");
        assert!(err.contains("staged kernel release mismatch"));
    }

    #[test]
    fn fetch_kernel_repo_indexes_reads_zstd_and_gzip_dbs() {
        let work = TempDir::new("cachyos-mirror-fetch-db").expect("tempdir");
        let sha = "2".repeat(64);
        let desc = make_desc_block(
            "linux-cachyos",
            "7.3.5-2",
            "linux-cachyos-7.3.5-2-x86_64.pkg.tar.zst",
            &sha,
        );
        let db_tar = build_test_tar(&[(
            "linux-cachyos-7.3.5-2/desc",
            b'0',
            0o644,
            desc.as_bytes(),
            "",
        )]);

        let mut runner = MockMirrorRunner::new(false);
        runner.register(
            repo_db_url(DEFAULT_CACHYOS_MIRROR, "cachyos-v3").expect("v3 url"),
            fake_zstd_wrap(&db_tar),
        );
        runner.register(
            repo_db_url(DEFAULT_CACHYOS_MIRROR, "cachyos").expect("base url"),
            gzip_compress(&db_tar),
        );

        let indexes =
            fetch_kernel_repo_indexes(&runner, DEFAULT_CACHYOS_MIRROR, CpuLevel::V3, work.path())
                .expect("fetch kernel repo indexes");
        assert_eq!(indexes.len(), 2);
        assert_eq!(indexes[0].repo, "cachyos-v3");
        assert_eq!(indexes[0].entries.len(), 1);
        assert_eq!(indexes[1].repo, "cachyos");
        assert_eq!(indexes[1].entries.len(), 1);
    }

    #[test]
    fn pax_long_path_tar_extraction() {
        let dir = TempDir::new("cachyos-mirror-pax").expect("tempdir");
        let long_path = format!(
            "usr/share/doc/{}/readme.txt",
            "very-long-directory-segment-".repeat(4)
        );
        assert!(long_path.len() > 100);
        // Build a PAX 'x' record manually: "<len> path=<long_path>\n"
        let body = format!(" path={long_path}\n");
        let mut digits = 1usize;
        let pax_record = loop {
            let total = digits + body.len();
            if total.to_string().len() == digits {
                break format!("{total}{body}");
            }
            digits = total.to_string().len();
        };
        let tar = build_test_tar(&[
            ("PaxHeaders.0/long", b'x', 0o644, pax_record.as_bytes(), ""),
            ("truncated_placeholder", b'0', 0o644, b"PAX-OK", ""),
        ]);

        extract_tar_bytes_safely(&tar, dir.path(), false).expect("extract pax tar");
        assert_eq!(
            fs::read(dir.path().join(&long_path)).expect("read long path"),
            b"PAX-OK"
        );
    }

    #[test]
    fn stage_cachyos_eac_runtime_deb_end_to_end_preserves_efi_and_verifies_ca() {
        let work = TempDir::new("cachyos-mirror-eac-runtime").expect("tempdir");
        let keyring = work.path().join("cachyos.gpg");
        fs::write(&keyring, b"dummy-keyring").expect("write keyring");

        let synthetic_der: Vec<u8> = b"SYNTHETIC-CACHYOS-EAC-CA-DER-BYTES-0123456789".to_vec();
        let synthetic_pem = eac::encode_der_certificate_to_pem(&synthetic_der);
        let synthetic_der_sha = debbuild::sha256_bytes(&synthetic_der);
        let untouched_efi = b"MZ\x90\x00UNTOUCHED-CACHYOS-SIGNED-SYSTEMD-BOOTX64-EFI-PAYLOAD";

        let key_tar = build_test_tar(&[
            (".PKGINFO", b'0', 0o644, b"pkgname = cachyos-eac-signing-key\n", ""),
            (
                "usr/share/cachyos-eac/cachyos-eac-ca.crt",
                b'0',
                0o644,
                synthetic_pem.as_bytes(),
                "",
            ),
            (
                "usr/share/cachyos-eac/cachyos-eac-ca.der",
                b'0',
                0o644,
                &synthetic_der,
                "",
            ),
        ]);
        let boot_tar = build_test_tar(&[
            (
                ".PKGINFO",
                b'0',
                0o644,
                b"pkgname = systemd-boot-cachyos-signed\n",
                "",
            ),
            (
                "usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed",
                b'0',
                0o644,
                untouched_efi,
                "",
            ),
        ]);

        let key_zst = fake_zstd_wrap(&key_tar);
        let boot_zst = fake_zstd_wrap(&boot_tar);
        let key_sha = debbuild::sha256_bytes(&key_zst);
        let boot_sha = debbuild::sha256_bytes(&boot_zst);

        let key_fname = "cachyos-eac-signing-key-1-2-any.pkg.tar.zst";
        let boot_fname = "systemd-boot-cachyos-signed-262.2_1-1-x86_64.pkg.tar.zst";
        let base = repo_base_url(DEFAULT_CACHYOS_MIRROR, "cachyos").expect("base");
        let key_url = format!("{base}{key_fname}");
        let boot_url = format!("{base}{boot_fname}");

        let repo_entries = vec![
            parse_pacman_desc(&make_desc_block(
                CACHYOS_EAC_SIGNING_KEY_PKG,
                "1-2",
                key_fname,
                &key_sha,
            ))
            .expect("key desc"),
            parse_pacman_desc(&make_desc_block(
                CACHYOS_EAC_SYSTEMD_BOOT_PKG,
                "262.2_1-1",
                boot_fname,
                &boot_sha,
            ))
            .expect("boot desc"),
        ];
        let repos = vec![
            MirrorRepoIndex::new(DEFAULT_CACHYOS_MIRROR, "cachyos", repo_entries)
                .expect("cachyos repo"),
        ];

        let mut runner = MockMirrorRunner::new(true);
        runner.register(&key_url, key_zst);
        runner.register(format!("{key_url}.sig"), b"SIG-KEY".to_vec());
        runner.register(&boot_url, boot_zst);
        runner.register(format!("{boot_url}.sig"), b"SIG-BOOT".to_vec());

        // 1. Public pinned entry point MUST refuse a synthetic CA whose DER SHA-256 != CACHYOS_EAC_CA_DER_SHA256.
        let stage_fail = work.path().join("stage-pinned-fail");
        fs::create_dir(&stage_fail).expect("mkdir fail");
        let err = stage_cachyos_eac_runtime_deb(
            &runner,
            &EacRuntimeStageConfig {
                host_level: CpuLevel::Znver4,
                repos: &repos,
                keyring_path: &keyring,
                staging_dir: &stage_fail,
                deb_compression: TarCompression::Gzip,
            },
        )
        .expect_err("public stage_cachyos_eac_runtime_deb must enforce official pinned CA DER SHA-256");
        assert!(err.contains("CachyOS EAC CA DER SHA-256 mismatch"), "got: {err}");

        // 2. With matching pinned DER SHA-256 + passing sbverify, builds clean Footprint-verified `.deb`.
        let stage_ok = work.path().join("stage-ok");
        fs::create_dir(&stage_ok).expect("mkdir ok");
        let built = stage_cachyos_eac_runtime_deb_inner(
            &runner,
            &EacRuntimeStageConfig {
                host_level: CpuLevel::Znver4,
                repos: &repos,
                keyring_path: &keyring,
                staging_dir: &stage_ok,
                deb_compression: TarCompression::Gzip,
            },
            &synthetic_der_sha,
            true,
        )
        .expect("stage eac runtime deb");

        assert!(
            built
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "norse-cachyos-eac-runtime_262.2.1.1+key1.2-1norse1_amd64.deb"),
            "unexpected deb filename: {}",
            built.path.display()
        );
        // Verify sbverify was called and sbsign was NEVER called.
        let calls = runner.recorded_calls();
        assert!(
            calls.iter().any(|c| c.first().map(String::as_str) == Some(SBVERIFY)),
            "expected sbverify to be invoked"
        );
        assert!(
            calls.iter().all(|c| !c.iter().any(|a| a.contains("sbsign"))),
            "must never invoke sbsign on EAC EFI binary"
        );

        // Verify exact files and untouched byte-for-byte EFI binary inside the built `.deb` via real dpkg-deb.
        let deb_str = built.path.to_str().expect("utf8");
        let listing = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args(["-c", deb_str]))
            .expect("dpkg-deb -c");
        assert!(listing.success());
        let txt = listing.stdout_text();
        assert!(txt.contains("./usr/share/norse-eac/cachyos-eac-ca.crt"));
        assert!(txt.contains("./usr/share/norse-eac/cachyos-eac-ca.der"));
        assert!(txt.contains("./usr/share/norse-eac/systemd-bootx64.efi"));
        assert!(!txt.contains(".PKGINFO"));

        let inspect_dir = work.path().join("inspect-deb");
        fs::create_dir(&inspect_dir).expect("mkdir inspect");
        let extract = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-x",
                deb_str,
                inspect_dir.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -x");
        assert!(extract.success());
        assert_eq!(
            fs::read(inspect_dir.join("usr/share/norse-eac/systemd-bootx64.efi")).expect("read efi"),
            untouched_efi
        );
        assert_eq!(
            fs::read(inspect_dir.join("usr/share/norse-eac/cachyos-eac-ca.der")).expect("read der"),
            synthetic_der
        );
        assert_eq!(
            fs::read(inspect_dir.join("usr/share/norse-eac/cachyos-eac-ca.crt")).expect("read crt"),
            synthetic_pem.as_bytes()
        );

        // 3. Failing sbverify MUST refuse staging cleanly.
        runner.sbverify_should_fail = true;
        let stage_bad_sig = work.path().join("stage-bad-sbverify");
        fs::create_dir(&stage_bad_sig).expect("mkdir bad sig");
        let err = stage_cachyos_eac_runtime_deb_inner(
            &runner,
            &EacRuntimeStageConfig {
                host_level: CpuLevel::Znver4,
                repos: &repos,
                keyring_path: &keyring,
                staging_dir: &stage_bad_sig,
                deb_compression: TarCompression::Gzip,
            },
            &synthetic_der_sha,
            true,
        )
        .expect_err("failed sbverify must abort staging");
        assert!(err.contains("sbverify"), "got: {err}");
    }

    #[test]
    fn stage_cachyos_eac_runtime_deb_supports_pem_only_package_and_converts_der() {
        let work = TempDir::new("cachyos-mirror-eac-pem-only").expect("tempdir");
        let keyring = work.path().join("cachyos.gpg");
        fs::write(&keyring, b"dummy").expect("write keyring");

        let synthetic_der: Vec<u8> = b"PEM-ONLY-DER-CERT-PAYLOAD-987654321".to_vec();
        let synthetic_pem = eac::encode_der_certificate_to_pem(&synthetic_der);
        let synthetic_sha = debbuild::sha256_bytes(&synthetic_der);

        let key_tar = build_test_tar(&[(
            "usr/share/cachyos-eac/cachyos-eac-ca.crt",
            b'0',
            0o644,
            synthetic_pem.as_bytes(),
            "",
        )]);
        let boot_tar = build_test_tar(&[(
            "usr/lib/systemd/boot/efi/systemd-bootx64.efi",
            b'0',
            0o644,
            b"MZ-SIGNED-EFI",
            "",
        )]);

        let key_fname = "cachyos-eac-signing-key-1-3-any.pkg.tar.zst";
        let boot_fname = "systemd-boot-cachyos-signed-262.3-1-x86_64.pkg.tar.zst";
        let base = repo_base_url(DEFAULT_CACHYOS_MIRROR, "cachyos").expect("base");
        let key_url = format!("{base}{key_fname}");
        let boot_url = format!("{base}{boot_fname}");

        let repos = vec![
            MirrorRepoIndex::new(
                DEFAULT_CACHYOS_MIRROR,
                "cachyos",
                vec![
                    parse_pacman_desc(&make_desc_block(
                        CACHYOS_EAC_SIGNING_KEY_PKG,
                        "1-3",
                        key_fname,
                        &debbuild::sha256_bytes(&key_tar),
                    ))
                    .expect("key desc"),
                    parse_pacman_desc(&make_desc_block(
                        CACHYOS_EAC_SYSTEMD_BOOT_PKG,
                        "262.3-1",
                        boot_fname,
                        &debbuild::sha256_bytes(&boot_tar),
                    ))
                    .expect("boot desc"),
                ],
            )
            .expect("repo"),
        ];

        let mut runner = MockMirrorRunner::new(true);
        runner.register(&key_url, key_tar);
        runner.register(format!("{key_url}.sig"), b"SIG".to_vec());
        runner.register(&boot_url, boot_tar);
        runner.register(format!("{boot_url}.sig"), b"SIG".to_vec());

        let stage_dir = work.path().join("stage");
        fs::create_dir(&stage_dir).expect("mkdir stage");
        let built = stage_cachyos_eac_runtime_deb_inner(
            &runner,
            &EacRuntimeStageConfig {
                host_level: CpuLevel::Baseline,
                repos: &repos,
                keyring_path: &keyring,
                staging_dir: &stage_dir,
                deb_compression: TarCompression::None,
            },
            &synthetic_sha,
            false,
        )
        .expect("stage pem-only eac runtime deb");

        let inspect_dir = work.path().join("inspect");
        fs::create_dir(&inspect_dir).expect("mkdir inspect");
        let extract = SystemRunner
            .run(&Cmd::parsed(footprint::DPKG_DEB).args([
                "-x",
                built.path.to_str().expect("utf8"),
                inspect_dir.to_str().expect("utf8"),
            ]))
            .expect("dpkg-deb -x");
        assert!(extract.success());
        assert_eq!(
            fs::read(inspect_dir.join("usr/share/norse-eac/cachyos-eac-ca.der")).expect("der"),
            synthetic_der
        );
    }

    #[test]
    fn allowlists_enforce_https_curated_mirrors_and_filter_untrusted_entries() {
        assert_eq!(DEFAULT_CACHYOS_MIRROR, "https://cdn77.cachyos.org/repo");
        assert_eq!(
            DEFAULT_ARCH_MULTILIB_MIRROR,
            "https://fastly.mirror.pkgbuild.com/multilib/os/x86_64"
        );
        assert_eq!(CACHYOS_MIRROR_ALLOWLIST.len(), 14);
        assert_eq!(ARCH_MULTILIB_MIRROR_ALLOWLIST.len(), 6);
        assert!(CACHYOS_MIRROR_ALLOWLIST.iter().all(|u| u.starts_with("https://")));
        assert!(ARCH_MULTILIB_MIRROR_ALLOWLIST.iter().all(|u| u.starts_with("https://")));
        assert_eq!(CACHYOS_MIRROR_ALLOWLIST[0], DEFAULT_CACHYOS_MIRROR);
        assert_eq!(
            CACHYOS_MIRROR_ALLOWLIST[CACHYOS_MIRROR_ALLOWLIST.len() - 1],
            "https://mirror.cachyos.org/repo"
        );

        let mixed = vec![
            "https://evil.example.com/repo".to_owned(),
            "http://cdn77.cachyos.org/repo".to_owned(),
            "https://no.mirror.cx/cachyos/repo/".to_owned(),
            "https://no.mirror.cx/cachyos/repo".to_owned(),
            "https://at.cachyos.org/repo".to_owned(),
        ];
        let filtered = filter_allowed_cachyos_mirrors(&mixed);
        assert_eq!(
            filtered,
            vec![
                "https://no.mirror.cx/cachyos/repo".to_owned(),
                "https://at.cachyos.org/repo".to_owned(),
            ]
        );

        let effective = effective_cachyos_mirrors(&filtered);
        assert_eq!(effective.len(), 14);
        assert_eq!(effective[0], "https://no.mirror.cx/cachyos/repo");
        assert_eq!(effective[1], "https://at.cachyos.org/repo");
        assert_eq!(effective[2], "https://cdn77.cachyos.org/repo");

        let mixed_ml = vec![
            "https://attacker.example/multilib/os/x86_64".to_owned(),
            "https://mirror.osbeck.com/archlinux/multilib/os/x86_64/".to_owned(),
        ];
        let filtered_ml = filter_allowed_arch_multilib_mirrors(&mixed_ml);
        assert_eq!(
            filtered_ml,
            vec!["https://mirror.osbeck.com/archlinux/multilib/os/x86_64".to_owned()]
        );
    }

    #[test]
    fn db_sig_verification_and_package_downloads_failover_silently_across_mirrors() {
        let work = TempDir::new("cachyos-mirror-failover").expect("tempdir");
        let keyring = work.path().join("cachyos.gpg");
        fs::write(&keyring, b"dummy-keyring").expect("write keyring");

        let pkg_bytes = b"VALID-CACHYOS-PACKAGE-PAYLOAD".to_vec();
        let pkg_sha = debbuild::sha256_bytes(&pkg_bytes);
        let desc = make_desc_block(
            "linux-cachyos",
            "7.3.5-2",
            "linux-cachyos-7.3.5-2-x86_64_v3.pkg.tar.zst",
            &pkg_sha,
        );
        let db_tar = build_test_tar(&[(
            "linux-cachyos-7.3.5-2/desc",
            b'0',
            0o644,
            desc.as_bytes(),
            "",
        )]);

        let mut runner = MockMirrorRunner::new(false);
        // Mirror #1 (cdn77) is NOT registered -> fails curl 404.
        // Mirror #2 (no.mirror.cx) serves valid `.db` AND `.db.sig`!
        let m2 = "https://no.mirror.cx/cachyos/repo";
        runner.register(repo_db_url(m2, "cachyos-v3").expect("m2 db"), db_tar.clone());
        runner.register(
            repo_db_sig_url(m2, "cachyos-v3").expect("m2 sig"),
            b"SIG-DB".to_vec(),
        );

        let idx = fetch_repo_db_verified_with_failover(
            &runner,
            &[],
            CpuLevel::V3,
            "cachyos-v3",
            &keyring,
            work.path(),
        )
        .expect("must failover from mirror #1 to mirror #2");
        assert!(idx.base_url.starts_with(m2));
        assert_eq!(idx.entries.len(), 1);

        // Package download failover: mirror #1 returns truncated/corrupt bytes (SHA mismatch),
        // mirror #2 returns the valid package!
        let (m1_pkg, m1_sig) = package_urls(
            DEFAULT_CACHYOS_MIRROR,
            "cachyos-v3",
            "linux-cachyos-7.3.5-2-x86_64_v3.pkg.tar.zst",
        )
        .expect("m1 pkg urls");
        let (m2_pkg, m2_sig) = package_urls(
            m2,
            "cachyos-v3",
            "linux-cachyos-7.3.5-2-x86_64_v3.pkg.tar.zst",
        )
        .expect("m2 pkg urls");
        runner.register(&m1_pkg, b"TRUNCATED-CORRUPT".to_vec());
        runner.register(&m1_sig, b"SIG".to_vec());
        runner.register(&m2_pkg, pkg_bytes.clone());
        runner.register(&m2_sig, b"SIG".to_vec());

        let out_pkg = work.path().join("pkg.zst");
        let out_sig = work.path().join("pkg.zst.sig");
        let winner = download_cachyos_package_with_failover(
            &runner,
            &m1_pkg,
            &m1_sig,
            &pkg_sha,
            CpuLevel::V3,
            &[],
            &out_pkg,
            &out_sig,
            "kernel",
        )
        .expect("must failover on corrupt/truncated download");
        assert_eq!(winner, m2_pkg);
        assert_eq!(fs::read(&out_pkg).expect("read pkg"), pkg_bytes);

        // Arch multilib failover: mirror #1 (fastly) 404s, mirror #2 (osbeck) succeeds.
        let ml_m2 = "https://mirror.osbeck.com/archlinux/multilib/os/x86_64";
        runner.register(format!("{ml_m2}/multilib.db"), db_tar);
        runner.register(format!("{ml_m2}/lib32-mangohud.pkg.tar.zst"), pkg_bytes);
        let (ml_winner, ml_entries) = fetch_arch_multilib_db_with_failover(
            &runner,
            &[],
            &work.path().join("multilib.db"),
        )
        .expect("multilib db failover");
        assert_eq!(ml_winner, ml_m2);
        assert_eq!(ml_entries.len(), 1);

        let ml_pkg_url = download_arch_multilib_package_with_failover(
            &runner,
            "lib32-mangohud.pkg.tar.zst",
            &pkg_sha,
            &[],
            &work.path().join("lib32.zst"),
        )
        .expect("multilib pkg failover");
        assert!(ml_pkg_url.starts_with(ml_m2));
    }

    #[test]
    fn parallel_mirror_ranker_rejects_stale_mirrors_and_sorts_fresh_by_rtt() {
        let t_now = parse_http_date_unix("Sat, 05 Dec 2026 12:00:00 GMT").expect("parse date");
        let t_2h_ago = parse_http_date_unix("Sat, 05 Dec 2026 10:00:00 GMT").expect("parse date");
        let t_27d_ago = parse_http_date_unix("Sun, 08 Nov 2026 12:00:00 GMT").expect("parse date");
        assert_eq!(t_now - t_2h_ago, 7200);
        assert!(t_now - t_27d_ago > MIRROR_STALE_MAX_SECS);

        let headers = "HTTP/2 302 \r\nLocation: https://cdn77.cachyos.org/x\r\n\r\n\
                       HTTP/2 200 \r\nLast-Modified: Sat, 05 Dec 2026 12:00:00 GMT\r\n";
        assert_eq!(parse_curl_head_headers(headers), (Some(200), Some(t_now)));

        let mirrors = vec![
            "https://cdn77.cachyos.org/repo".to_owned(),
            "https://no.mirror.cx/cachyos/repo".to_owned(),
            "https://at.cachyos.org/repo".to_owned(),
            "https://mirror.cachyos.org/repo".to_owned(),
        ];

        let report = rank_mirrors_parallel_with_probe(&mirrors, MIRROR_STALE_MAX_SECS, |url| {
            match url {
                // Fast but 27 days stale -> MUST be rejected!
                "https://at.cachyos.org/repo" => RawMirrorProbe {
                    url: url.to_owned(),
                    rtt_ms: Some(15),
                    last_modified_unix: Some(t_27d_ago),
                    error: None,
                },
                "https://no.mirror.cx/cachyos/repo" => RawMirrorProbe {
                    url: url.to_owned(),
                    rtt_ms: Some(82),
                    last_modified_unix: Some(t_2h_ago),
                    error: None,
                },
                "https://cdn77.cachyos.org/repo" => RawMirrorProbe {
                    url: url.to_owned(),
                    rtt_ms: Some(109),
                    last_modified_unix: Some(t_now),
                    error: None,
                },
                _ => RawMirrorProbe {
                    url: url.to_owned(),
                    rtt_ms: None,
                    last_modified_unix: None,
                    error: Some("SSL_ERROR_SYSCALL".to_owned()),
                },
            }
        });

        assert_eq!(report.newest_last_modified_unix, Some(t_now));
        assert_eq!(
            report.ranked_urls,
            vec![
                "https://no.mirror.cx/cachyos/repo".to_owned(),
                "https://cdn77.cachyos.org/repo".to_owned(),
            ]
        );
        assert!(matches!(
            report.probes[2].status,
            MirrorProbeStatus::Stale { behind_hours } if behind_hours >= 600
        ));
        assert!(matches!(
            report.probes[3].status,
            MirrorProbeStatus::Unreachable(_)
        ));
    }
}
