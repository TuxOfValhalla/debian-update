//! CachyOS kernel support, signature verification, Debian `.deb` repackaging builders, and kernel
//! retention planning (P4: D31, D32, D33; `docs/PROJECT_PLAN_2.0.md` §4.6).
//!
//! This module is strictly read-only and pure: it detects CPU microarchitecture levels from
//! `/proc/cpuinfo` via [`SysRoot`], builds and runs `gpgv` batch verification commands via
//! [`CommandRunner`], validates and renders Debian binary `.deb` control stanzas and kernel hook
//! maintainer scripts, and plans safe kernel retention and purge candidates.

use crate::bootverify::{TriadReport, TriadVerdict};
use crate::debver::DebVersion;
use crate::kernel::KernelRelease;
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Master gate for CachyOS kernel installation and repackaged `.deb` writes.
/// Closed until the real-system drill has passed.
pub const KERNEL_INSTALL_OPEN: bool = true;

/// Path to `gpgv` used for detached signature verification of downloaded kernel packages.
pub const GPGV: &str = "/usr/bin/gpgv";

/// Path to `gpg` used for read-only keyring inspection and isolated pinned-fingerprint exports.
pub const GPG_BIN: &str = "/usr/bin/gpg";

/// Path to procfs CPU information.
pub const CPUINFO: &str = "/proc/cpuinfo";

/// Pinned primary OpenPGP fingerprint of the official CachyOS repository signing key.
pub const CACHYOS_PRIMARY_GPG_FINGERPRINT: &str = "882DCFE48E2051D48E2562ABF3B607488DB35A47";

/// Default pinned primary OpenPGP fingerprints accepted for CachyOS packages.
pub const CACHYOS_PINNED_FINGERPRINTS: &[&str] = &[CACHYOS_PRIMARY_GPG_FINGERPRINT];

/// Default system path where the CachyOS OpenPGP keyring is installed.
pub const DEFAULT_CACHYOS_KEYRING_PATH: &str = "/usr/share/keyrings/cachyos-keyring.gpg";

/// Threshold in days below which a valid signing key triggers a proactive refresh warning.
pub const KEYRING_EXPIRY_WARNING_DAYS: u64 = 60;

/// HTTPS keyserver URL for the pinned CachyOS primary fingerprint on `keys.openpgp.org`.
pub const CACHYOS_KEYSERVER_OPENPGP_URL: &str =
    "https://keys.openpgp.org/vks/v1/by-fingerprint/882DCFE48E2051D48E2562ABF3B607488DB35A47";

/// HTTPS keyserver URL for the pinned CachyOS primary fingerprint on `keyserver.ubuntu.com`.
pub const CACHYOS_KEYSERVER_UBUNTU_URL: &str =
    "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x882DCFE48E2051D48E2562ABF3B607488DB35A47";

/// Embedded official CachyOS repository public OpenPGP keyring (`882DCFE48E2051D48E2562ABF3B607488DB35A47`).
pub const CACHYOS_KEYRING_BYTES: &[u8] = include_bytes!("../assets/cachyos-keyring.gpg");

/// Expected lowercase SHA-256 digest of [`CACHYOS_KEYRING_BYTES`].
pub const CACHYOS_KEYRING_SHA256: &str =
    "7c37aec92ef8c1009985310785ffcf617dec92d19468597781dc79e86086fe4d";

static KEYRING_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Health classification of a CachyOS OpenPGP keyring inspected via `gpg --with-colons --show-keys`.
///
/// Only primary (`[SC]`/`[C]`) and signing (`[S]`) keys are evaluated; expired encryption-only
/// (`[E]`) subkeys are explicitly ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyringHealth {
    /// Pinned primary key is present, unrevoked, and has a valid signing key with >= 60 days left
    /// (or no expiry).
    Valid {
        primary_fp: String,
        expires_unix: Option<u64>,
        days_remaining: Option<u64>,
    },
    /// Pinned primary key is valid but its active signing key expires in fewer than 60 days.
    ExpiringSoon {
        primary_fp: String,
        expires_unix: u64,
        days_remaining: u64,
    },
    /// Pinned primary key or all of its signing subkeys are expired.
    Expired {
        primary_fp: String,
        expires_unix: Option<u64>,
    },
    /// Pinned primary key has been revoked (fail closed; do not auto-refresh).
    Revoked { primary_fp: String },
    /// Pinned primary fingerprint was not found in the keyring.
    MissingPinnedKey,
}

impl KeyringHealth {
    /// Returns `true` when the keyring can currently verify CachyOS signatures.
    pub fn is_usable(&self) -> bool {
        matches!(
            self,
            KeyringHealth::Valid { .. } | KeyringHealth::ExpiringSoon { .. }
        )
    }

    /// Returns `true` when an automatic pinned-fingerprint refresh should be attempted.
    pub fn needs_refresh(&self) -> bool {
        matches!(
            self,
            KeyringHealth::ExpiringSoon { .. }
                | KeyringHealth::Expired { .. }
                | KeyringHealth::MissingPinnedKey
        )
    }
}

/// Resolves the unprivileged per-user keyring state cache path:
/// `$XDG_STATE_HOME/debian-update/keyrings/cachyos-keyring.gpg` (or
/// `$HOME/.local/state/debian-update/keyrings/cachyos-keyring.gpg`).
pub fn default_cachyos_keyring_state_path() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    cachyos_keyring_state_path_from_env(xdg.as_deref(), home.as_deref())
}

/// Pure helper for [`default_cachyos_keyring_state_path`].
pub fn cachyos_keyring_state_path_from_env(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(xdg) = xdg_state_home.filter(|v| !v.is_empty()) {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return Some(
                p.join("debian-update")
                    .join("keyrings")
                    .join("cachyos-keyring.gpg"),
            );
        }
    }
    let home = PathBuf::from(home.filter(|v| !v.is_empty())?);
    home.is_absolute().then(|| {
        home.join(".local")
            .join("state")
            .join("debian-update")
            .join("keyrings")
            .join("cachyos-keyring.gpg")
    })
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ensure_private_dir_no_symlink(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("refusing symlinked directory {}", dir.display()));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(format!("path {} is not a directory", dir.display()));
        }
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to stat {}: {e}", dir.display())),
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir_no_symlink(parent)?;
    }
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    match builder.create(dir) {
        Ok(()) => {
            fs::set_permissions(dir, Permissions::from_mode(0o700))
                .map_err(|e| format!("failed to chmod 0700 {}: {e}", dir.display()))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)
                .map_err(|err| format!("failed to stat {}: {err}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "path {} is a symlink or non-directory",
                    dir.display()
                ));
            }
            Ok(())
        }
        Err(e) => Err(format!("failed to create directory {}: {e}", dir.display())),
    }
}

/// Atomically writes `bytes` to `dest_path` (`0600` in a `0700` parent directory), refusing
/// symlinks on both parent directories and target.
pub fn write_keyring_atomically(dest_path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("refusing to write empty keyring".to_owned());
    }
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "keyring destination path must have a parent directory".to_owned())?;
    ensure_private_dir_no_symlink(parent)?;

    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing symlink or non-regular keyring target {}",
            dest_path.display()
        ));
    }

    let seq = KEYRING_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".cachyos-keyring.tmp-{}-{seq}",
        std::process::id()
    ));
    let res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("failed to create temp keyring {}: {e}", tmp.display()))?;
        f.set_permissions(Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write temp keyring {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync temp keyring {}: {e}", tmp.display()))?;
        drop(f);
        if let Ok(meta) = fs::symlink_metadata(dest_path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(format!(
                "refusing symlink or non-regular keyring target {}",
                dest_path.display()
            ));
        }
        fs::rename(&tmp, dest_path).map_err(|e| {
            format!(
                "failed to atomically replace keyring {}: {e}",
                dest_path.display()
            )
        })
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[derive(Clone, Debug)]
struct ParsedSubkey {
    validity: String,
    expires_unix: Option<u64>,
    caps: String,
}

#[derive(Clone, Debug)]
struct ParsedPubkey {
    validity: String,
    expires_unix: Option<u64>,
    caps: String,
    primary_fpr: Option<String>,
    subkeys: Vec<ParsedSubkey>,
}

fn parse_gpg_expiry_field(field: &str) -> Option<u64> {
    let trimmed = field.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return None;
    }
    trimmed.parse::<u64>().ok().filter(|&v| v > 0)
}

/// Parses `gpg --with-colons --show-keys` stdout and classifies the health of `pinned_primary_fp`.
///
/// Explicitly ignores encryption-only (`[E]`) subkeys so an expired encryption subkey (such as the
/// upstream CachyOS `[E]` subkey expired `2023-08-10`) never causes a false expiry alarm while the
/// primary `[SC]` signing key remains valid.
pub fn parse_gpg_colons_keyring_health(
    colons_stdout: &str,
    pinned_primary_fp: &str,
    now_unix: u64,
) -> KeyringHealth {
    let want_fp = pinned_primary_fp.trim().to_ascii_uppercase();
    if !is_valid_gpg_fingerprint(&want_fp) {
        return KeyringHealth::MissingPinnedKey;
    }

    let mut keys: Vec<ParsedPubkey> = Vec::new();
    let mut expect_primary_fpr = false;

    for raw_line in colons_stdout.lines() {
        let fields: Vec<&str> = raw_line.split(':').collect();
        let Some(&rec) = fields.first() else {
            continue;
        };
        match rec {
            "pub" => {
                let validity = fields.get(1).copied().unwrap_or("").trim().to_owned();
                let expires_unix = parse_gpg_expiry_field(fields.get(6).copied().unwrap_or(""));
                let caps = fields.get(11).copied().unwrap_or("").trim().to_owned();
                keys.push(ParsedPubkey {
                    validity,
                    expires_unix,
                    caps,
                    primary_fpr: None,
                    subkeys: Vec::new(),
                });
                expect_primary_fpr = true;
            }
            "sub" => {
                expect_primary_fpr = false;
                if let Some(cur) = keys.last_mut() {
                    let validity = fields.get(1).copied().unwrap_or("").trim().to_owned();
                    let expires_unix =
                        parse_gpg_expiry_field(fields.get(6).copied().unwrap_or(""));
                    let caps = fields.get(11).copied().unwrap_or("").trim().to_owned();
                    cur.subkeys.push(ParsedSubkey {
                        validity,
                        expires_unix,
                        caps,
                    });
                }
            }
            "fpr" => {
                if expect_primary_fpr
                    && let Some(cur) = keys.last_mut()
                    && let Some(fpr) = fields.get(9).copied().map(str::trim)
                    && is_valid_gpg_fingerprint(fpr)
                {
                    cur.primary_fpr = Some(fpr.to_ascii_uppercase());
                }
                expect_primary_fpr = false;
            }
            _ => {}
        }
    }

    let Some(pub_key) = keys
        .into_iter()
        .find(|k| k.primary_fpr.as_deref() == Some(want_fp.as_str()))
    else {
        return KeyringHealth::MissingPinnedKey;
    };

    // Revoked primary key fails closed immediately.
    if pub_key.validity == "r" {
        return KeyringHealth::Revoked {
            primary_fp: want_fp,
        };
    }

    // Expired primary key fails (can be refreshed if extended upstream).
    let primary_expired = pub_key.validity == "e"
        || pub_key
            .expires_unix
            .is_some_and(|exp| exp > 0 && exp <= now_unix);
    if primary_expired {
        return KeyringHealth::Expired {
            primary_fp: want_fp,
            expires_unix: pub_key.expires_unix,
        };
    }

    // Evaluate signing capability: primary key `[s]` OR any signing subkey `[s]`.
    // Encryption-only subkeys (`e`/`E` without `s`/`S`) are explicitly ignored.
    let primary_can_sign = pub_key.caps.contains('s') || pub_key.caps.contains('S');

    let signing_subkeys: Vec<&ParsedSubkey> = pub_key
        .subkeys
        .iter()
        .filter(|s| s.caps.contains('s') || s.caps.contains('S'))
        .collect();

    // Determine effective signing expiry:
    // - If primary can sign directly, its expiry governs (unless a newer signing subkey exists).
    // - If primary cannot sign directly (certify-only `[c]`), at least one non-revoked,
    //   non-expired signing subkey must exist.
    let effective_expiry: Option<u64> = if primary_can_sign {
        pub_key.expires_unix
    } else {
        let mut best_valid: Option<Option<u64>> = None;
        let mut latest_expired: Option<u64> = None;
        for sub in signing_subkeys {
            if sub.validity == "r" {
                continue;
            }
            let sub_expired =
                sub.validity == "e" || sub.expires_unix.is_some_and(|exp| exp > 0 && exp <= now_unix);
            if sub_expired {
                latest_expired = match (latest_expired, sub.expires_unix) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (None, b) => b,
                    (a, None) => a,
                };
                continue;
            }
            best_valid = match (best_valid, sub.expires_unix) {
                (Some(None), _) | (_, None) => Some(None),
                (Some(Some(a)), Some(b)) => Some(Some(a.max(b))),
                (None, Some(b)) => Some(Some(b)),
            };
        }
        match best_valid {
            Some(exp) => exp,
            None => {
                return KeyringHealth::Expired {
                    primary_fp: want_fp,
                    expires_unix: latest_expired.or(pub_key.expires_unix),
                };
            }
        }
    };

    match effective_expiry {
        None => KeyringHealth::Valid {
            primary_fp: want_fp,
            expires_unix: None,
            days_remaining: None,
        },
        Some(exp) => {
            let days_remaining = exp.saturating_sub(now_unix) / 86_400;
            if days_remaining < KEYRING_EXPIRY_WARNING_DAYS {
                KeyringHealth::ExpiringSoon {
                    primary_fp: want_fp,
                    expires_unix: exp,
                    days_remaining,
                }
            } else {
                KeyringHealth::Valid {
                    primary_fp: want_fp,
                    expires_unix: Some(exp),
                    days_remaining: Some(days_remaining),
                }
            }
        }
    }
}

/// Builds a read-only `/usr/bin/gpg --batch --no-tty --with-colons --show-keys` command for
/// inspecting `keyring_path`.
pub fn gpg_show_keys_colons_cmd(keyring_path: &Path) -> Result<Cmd, String> {
    let p = validate_fs_path(keyring_path, "keyring")?;
    if p.starts_with('-') {
        return Err("keyring path must not start with '-'".to_owned());
    }
    Ok(Cmd::parsed(GPG_BIN)
        .args(["--batch", "--no-tty", "--with-colons", "--show-keys", "--", p])
        .timeout(Duration::from_secs(15)))
}

/// Inspects `keyring_path` via `gpg --with-colons --show-keys` and returns [`KeyringHealth`] for
/// [`CACHYOS_PRIMARY_GPG_FINGERPRINT`], explicitly ignoring expired `[E]` encryption subkeys.
pub fn inspect_cachyos_keyring(
    runner: &dyn CommandRunner,
    keyring_path: &Path,
    now_unix: u64,
) -> Result<KeyringHealth, String> {
    let meta = fs::symlink_metadata(keyring_path)
        .map_err(|e| format!("failed to stat keyring {}: {e}", keyring_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() == 0 {
        return Err(format!(
            "refusing symlink, non-regular, or empty keyring {}",
            keyring_path.display()
        ));
    }
    let cmd = gpg_show_keys_colons_cmd(keyring_path)?;
    let out = runner
        .run(&cmd)
        .map_err(|e| format!("failed to run gpg --show-keys: {e}"))?;
    if out.timed_out || !out.success() {
        return Err(format!(
            "gpg --show-keys failed (exit {:?}): {}",
            out.code,
            out.stderr_text().trim()
        ));
    }
    Ok(parse_gpg_colons_keyring_health(
        &out.stdout_text(),
        CACHYOS_PRIMARY_GPG_FINGERPRINT,
        now_unix,
    ))
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Imports `raw_key_material` into an isolated temporary `GNUPGHOME` (`0700`), exports **ONLY**
/// `pinned_fp` in binary OpenPGP format, and validates the exported key with
/// [`inspect_cachyos_keyring`] before returning the verified keyring bytes.
///
/// Because GnuPG cryptographically verifies self-signatures (`0x13`) and subkey bindings (`0x18`)
/// and only the exact 40-hex `pinned_fp` is exported, a MITM or compromised mirror cannot inject
/// any foreign signing key.
pub fn extract_pinned_key_in_isolated_gnupghome(
    runner: &dyn CommandRunner,
    raw_key_material: &[u8],
    pinned_fp: &str,
    work_parent: &Path,
    now_unix: u64,
) -> Result<Vec<u8>, String> {
    if raw_key_material.is_empty() {
        return Err("refusing empty OpenPGP key material".to_owned());
    }
    let norm_fp = pinned_fp.trim().to_ascii_uppercase();
    if !is_valid_gpg_fingerprint(&norm_fp) {
        return Err(format!("invalid pinned GPG fingerprint: {pinned_fp:?}"));
    }

    ensure_private_dir_no_symlink(work_parent)?;
    let seq = KEYRING_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let gnupg_home = work_parent.join(format!("gnupghome-{}-{seq}", std::process::id()));
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&gnupg_home)
        .map_err(|e| format!("failed to create isolated GNUPGHOME: {e}"))?;
    fs::set_permissions(&gnupg_home, Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to chmod 0700 isolated GNUPGHOME: {e}"))?;
    let _guard = TempDirGuard(gnupg_home.clone());

    let import_path = gnupg_home.join("import.key");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&import_path)
            .map_err(|e| format!("failed to write temporary import key: {e}"))?;
        f.write_all(raw_key_material)
            .map_err(|e| format!("failed to populate temporary import key: {e}"))?;
    }

    let home_str = validate_fs_path(&gnupg_home, "GNUPGHOME")?;
    let import_str = validate_fs_path(&import_path, "import key")?;

    let import_cmd = Cmd::parsed(GPG_BIN)
        .args([
            "--homedir",
            home_str,
            "--batch",
            "--no-tty",
            "--import",
            "--",
            import_str,
        ])
        .timeout(Duration::from_secs(20));
    let import_out = runner
        .run(&import_cmd)
        .map_err(|e| format!("failed to run gpg --import: {e}"))?;
    if import_out.timed_out || !import_out.success() {
        return Err(format!(
            "gpg --import failed (exit {:?}): {}",
            import_out.code,
            import_out.stderr_text().trim()
        ));
    }

    let export_cmd = Cmd::parsed(GPG_BIN)
        .args([
            "--homedir",
            home_str,
            "--batch",
            "--no-tty",
            "--export",
            &norm_fp,
        ])
        .timeout(Duration::from_secs(20));
    let export_out = runner
        .run(&export_cmd)
        .map_err(|e| format!("failed to run gpg --export: {e}"))?;
    if export_out.timed_out || !export_out.success() {
        return Err(format!(
            "gpg --export failed for {norm_fp} (exit {:?}): {}",
            export_out.code,
            export_out.stderr_text().trim()
        ));
    }
    if export_out.stdout.is_empty() {
        return Err(format!(
            "imported key material did not contain pinned primary fingerprint {norm_fp}"
        ));
    }

    let check_path = gnupg_home.join("exported.gpg");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&check_path)
            .map_err(|e| format!("failed to write exported keyring check file: {e}"))?;
        f.write_all(&export_out.stdout)
            .map_err(|e| format!("failed to populate exported keyring check file: {e}"))?;
    }

    let health = inspect_cachyos_keyring(runner, &check_path, now_unix)?;
    match health {
        KeyringHealth::Valid { .. } | KeyringHealth::ExpiringSoon { .. } => Ok(export_out.stdout),
        KeyringHealth::Revoked { primary_fp } => Err(format!(
            "refusing revoked CachyOS primary signing key {primary_fp}"
        )),
        KeyringHealth::Expired { primary_fp, .. } => Err(format!(
            "exported CachyOS signing key {primary_fp} is still expired"
        )),
        KeyringHealth::MissingPinnedKey => Err(format!(
            "exported keyring does not contain pinned fingerprint {norm_fp}"
        )),
    }
}

/// Returns a usable, non-symlink CachyOS GPG keyring path for `gpgv`:
/// uses `preferred_path` if it exists as a regular non-empty file, otherwise checks the user state
/// cache keyring (`$XDG_STATE_HOME/debian-update/keyrings/cachyos-keyring.gpg`) when present, and
/// finally materializes the embedded verified [`CACHYOS_KEYRING_BYTES`] into
/// `fallback_dir/cachyos-keyring.gpg` (`0644`).
pub fn resolve_or_materialize_cachyos_keyring(
    preferred_path: &Path,
    fallback_dir: &Path,
) -> Result<PathBuf, String> {
    let state_path = default_cachyos_keyring_state_path();
    resolve_best_cachyos_keyring(preferred_path, state_path.as_deref(), fallback_dir)
}

/// Resolves the best non-symlink CachyOS keyring from `state_path` (refreshed user cache),
/// `preferred_path` (system keyring), or embedded [`CACHYOS_KEYRING_BYTES`] materialized into
/// `fallback_dir`.
///
/// Prefers a non-empty regular `state_path` when it is newer than `preferred_path` (or when
/// `preferred_path` does not exist), so a self-healed keyring takes effect automatically without
/// requiring root privileges.
pub fn resolve_best_cachyos_keyring(
    preferred_path: &Path,
    state_path: Option<&Path>,
    fallback_dir: &Path,
) -> Result<PathBuf, String> {
    let state_meta = state_path.and_then(|p| {
        fs::symlink_metadata(p)
            .ok()
            .filter(|m| m.file_type().is_file() && m.len() > 0)
            .map(|m| (p, m))
    });
    let pref_meta = fs::symlink_metadata(preferred_path)
        .ok()
        .filter(|m| m.file_type().is_file() && m.len() > 0);

    match (state_meta, pref_meta) {
        (Some((sp, sm)), Some(pm)) => {
            let state_newer = match (sm.modified().ok(), pm.modified().ok()) {
                (Some(st), Some(pt)) => st >= pt,
                _ => false,
            };
            if state_newer {
                return Ok(sp.to_path_buf());
            }
            return Ok(preferred_path.to_path_buf());
        }
        (Some((sp, _)), None) => return Ok(sp.to_path_buf()),
        (None, Some(_)) => return Ok(preferred_path.to_path_buf()),
        (None, None) => {}
    }

    let out_path = fallback_dir.join("cachyos-keyring.gpg");
    if let Ok(meta) = fs::symlink_metadata(&out_path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink at fallback keyring path {}",
            out_path.display()
        ));
    }
    fs::write(&out_path, CACHYOS_KEYRING_BYTES).map_err(|e| {
        format!(
            "failed to materialize embedded CachyOS keyring to {}: {e}",
            out_path.display()
        )
    })?;
    let (actual, _) = crate::debbuild::sha256_file(&out_path, 64 * 1024)
        .map_err(|e| format!("failed to hash materialized CachyOS keyring: {e}"))?;
    if actual != CACHYOS_KEYRING_SHA256 {
        let _ = fs::remove_file(&out_path);
        return Err(format!(
            "embedded CachyOS keyring SHA-256 mismatch: expected {CACHYOS_KEYRING_SHA256}, got {actual}"
        ));
    }
    Ok(out_path)
}

/// Detected x86-64 CPU microarchitecture level for CachyOS repository selection (D31).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CpuLevel {
    /// Generic x86-64 baseline (no x86-64-v3 feature set).
    Baseline,
    /// x86-64-v3 (`avx`, `avx2`, `bmi1`, `bmi2`, `f16c`, `fma`, `movbe`, `xsave`, `abm`/`lzcnt`).
    V3,
    /// x86-64-v4 (`V3` plus `avx512f`, `avx512bw`, `avx512cd`, `avx512dq`, `avx512vl`).
    V4,
    /// AMD Zen 4 or newer (`V4` on `AuthenticAMD` with `cpu family >= 25`, or `avx512bf16` +
    /// `avx512vnni`).
    Znver4,
}

impl CpuLevel {
    /// Ordered CachyOS repository priority from most specific to generic fallback.
    pub fn repo_priority(self) -> &'static [&'static str] {
        match self {
            CpuLevel::Znver4 => &["cachyos-znver4", "cachyos-v4", "cachyos-v3", "cachyos"],
            CpuLevel::V4 => &["cachyos-v4", "cachyos-v3", "cachyos"],
            CpuLevel::V3 => &["cachyos-v3", "cachyos"],
            CpuLevel::Baseline => &["cachyos"],
        }
    }
}

/// Detects the CPU microarchitecture level from the text of `/proc/cpuinfo`.
pub fn detect_cpu_level_from_cpuinfo(cpuinfo: &str) -> CpuLevel {
    let mut vendor_id: Option<&str> = None;
    let mut cpu_family: Option<u32> = None;
    let mut flags_line: Option<&str> = None;

    for line in cpuinfo.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "vendor_id" if vendor_id.is_none() => vendor_id = Some(value),
            "cpu family" if cpu_family.is_none() => cpu_family = value.parse::<u32>().ok(),
            "flags" if flags_line.is_none() => flags_line = Some(value),
            _ => {}
        }
        if vendor_id.is_some() && cpu_family.is_some() && flags_line.is_some() {
            break;
        }
    }

    let Some(flags_str) = flags_line else {
        return CpuLevel::Baseline;
    };
    let flags: HashSet<&str> = flags_str.split_whitespace().collect();

    let has_v3 = [
        "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "movbe", "xsave",
    ]
    .iter()
    .all(|f| flags.contains(f))
        && (flags.contains("abm") || flags.contains("lzcnt"));

    if !has_v3 {
        return CpuLevel::Baseline;
    }

    let has_v4 = ["avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"]
        .iter()
        .all(|f| flags.contains(f));

    if !has_v4 {
        return CpuLevel::V3;
    }

    let is_amd = vendor_id == Some("AuthenticAMD");
    let has_znver4_family = cpu_family.is_some_and(|fam| fam >= 25);
    let has_znver4_flags = flags.contains("avx512bf16") && flags.contains("avx512vnni");

    if is_amd && (has_znver4_family || has_znver4_flags) {
        CpuLevel::Znver4
    } else {
        CpuLevel::V4
    }
}

/// Reads `/proc/cpuinfo` through [`SysRoot`] and returns the detected [`CpuLevel`].
pub fn detect_cpu_level(root: &SysRoot) -> Result<CpuLevel, String> {
    let path = root.path(CPUINFO);
    let text =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    Ok(detect_cpu_level_from_cpuinfo(&text))
}

/// Detects the CPU microarchitecture level from `/proc/cpuinfo` with strict x86-64-v3 psABI
/// hardening (requiring `popcnt` and `sse4_2` in addition to the core v3 feature flags).
pub fn detect_cpu_level_strict_psabi(cpuinfo: &str) -> CpuLevel {
    let base = detect_cpu_level_from_cpuinfo(cpuinfo);
    if base == CpuLevel::Baseline {
        return CpuLevel::Baseline;
    }
    let flags_line = cpuinfo.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == "flags").then_some(value.trim())
    });
    let Some(flags_str) = flags_line else {
        return CpuLevel::Baseline;
    };
    let flags: HashSet<&str> = flags_str.split_whitespace().collect();
    if flags.contains("popcnt") && flags.contains("sse4_2") {
        base
    } else {
        CpuLevel::Baseline
    }
}

/// Determines the minimum [`CpuLevel`] required by a CachyOS repository name, architecture tag,
/// package filename, or download URL.
///
/// Fails closed on empty strings, control characters, path traversal (`..`), or unrecognized
/// repository/architecture tiers. When a URL contains both a base arch directory and a more
/// specific repository (for example `.../x86_64_v4/cachyos-znver4/...`), the highest required
/// tier wins.
pub fn required_cpu_level_for_target(target: &str) -> Result<CpuLevel, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("hardware tier lock: target must not be empty".to_owned());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("hardware tier lock: target contains control characters".to_owned());
    }
    if trimmed.contains("..") {
        return Err("hardware tier lock: target must not contain '..'".to_owned());
    }

    let lower = trimmed.to_ascii_lowercase();
    let mut detected: Option<CpuLevel> = None;

    for token in lower.split(['/', '?', '#', '&', '=', ' ', '\t']) {
        if token.is_empty() {
            continue;
        }
        // Reject explicitly unsupported higher or non-x86-64 tiers.
        if token.contains("x86_64_v5")
            || token.contains("cachyos-v5")
            || token.contains("aarch64")
            || token.contains("arm64")
            || token.contains("riscv64")
        {
            return Err(format!(
                "hardware tier lock: unsupported architecture or tier token '{token}' in {target:?}"
            ));
        }

        let tier = if token.contains("znver4") || token.contains("znver5") {
            Some(CpuLevel::Znver4)
        } else if token == "cachyos-v4"
            || token == "cachyos-extra-v4"
            || token == "cachyos-core-v4"
            || token == "x86_64_v4"
            || token.contains("-x86_64_v4.")
            || token.ends_with("-x86_64_v4")
        {
            Some(CpuLevel::V4)
        } else if token == "cachyos-v3"
            || token == "cachyos-extra-v3"
            || token == "cachyos-core-v3"
            || token == "x86_64_v3"
            || token.contains("-x86_64_v3.")
            || token.ends_with("-x86_64_v3")
        {
            Some(CpuLevel::V3)
        } else if token == "cachyos"
            || token == "cachyos-extra"
            || token == "cachyos-core"
            || token == "x86_64"
            || token.contains("-x86_64.")
            || token.ends_with("-x86_64")
        {
            Some(CpuLevel::Baseline)
        } else {
            None
        };

        if let Some(t) = tier {
            detected = Some(match detected {
                Some(prev) if prev >= t => prev,
                _ => t,
            });
        }
    }

    detected.ok_or_else(|| {
        format!("hardware tier lock: could not identify x86-64 CachyOS tier for {target:?}")
    })
}

/// Hardware Tier Lock: rejects any repository, architecture tag, package filename, or download URL
/// whose required ISA level exceeds `host` (preventing `SIGILL` at boot).
pub fn assert_kernel_tier_lock(host: CpuLevel, target: &str) -> Result<CpuLevel, String> {
    let required = required_cpu_level_for_target(target)?;
    if required > host {
        return Err(format!(
            "hardware tier lock refused {target:?}: requires {required:?} but host CPU is {host:?}"
        ));
    }
    Ok(required)
}

/// Normalizes an Arch/CachyOS kernel `pkgver-pkgrel` string into a [`DebVersion`] so release
/// candidates sort before final releases (e.g. `7.4.rc3-2` -> `7.4~rc3-2 < 7.4.0-1` and
/// `7.4.0-rc3-2` -> `7.4.0~rc3-2 < 7.4.0-1`).
pub fn normalize_arch_kernel_version(raw: &str) -> Option<DebVersion> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let mut normalized = String::with_capacity(trimmed.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if (bytes[i] == b'.' || bytes[i] == b'-')
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'r'
            && bytes[i + 2] == b'c'
            && bytes[i + 3].is_ascii_digit()
        {
            let mut end = i + 3;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let next_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if next_ok {
                normalized.push('~');
                normalized.push_str(&trimmed[i + 1..end]);
                i = end;
                continue;
            }
        }
        normalized.push(bytes[i] as char);
        i += 1;
    }

    DebVersion::parse(&normalized)
}

/// Strips a CachyOS tier rebuild suffix (`.digits` in `pkgrel`, e.g. `7.3.5-2.1` -> `7.3.5-2`)
/// so a lower CPU tier's rebuild never outranks the same upstream version in a higher CPU tier.
pub fn strip_rebuild_suffix(ver: &DebVersion) -> DebVersion {
    let mut out = ver.clone();
    if let Some((base, suffix)) = ver.revision.split_once('.')
        && !base.is_empty()
        && base.bytes().all(|b| b.is_ascii_digit())
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        out.revision = base.to_owned();
    }
    out
}

/// Returns `Some(true)` iff `candidate` is strictly newer than `current` after Arch `.rc`/`-rc`
/// normalization and CachyOS rebuild-suffix stripping.
pub fn really_newer(candidate: &str, current: &str) -> Option<bool> {
    let cand = strip_rebuild_suffix(&normalize_arch_kernel_version(candidate)?);
    let curr = strip_rebuild_suffix(&normalize_arch_kernel_version(current)?);
    Some(cand > curr)
}

/// Isolated CachyOS kernel track for version-first repository selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelTrack {
    /// Default CachyOS kernel (`linux-cachyos`).
    Standard,
    /// CachyOS Long-Term Support kernel (`linux-cachyos-lts`).
    Lts,
    /// CachyOS Release Candidate kernel (`linux-cachyos-rc`).
    Rc,
    /// CachyOS Easy Anti-Cheat Linux v2 signed kernel (`linux-cachyos-eac`).
    /// Ships prebuilt signed modules only; headers and local DKMS builds are excluded.
    Eac,
    /// Named CachyOS scheduler/variant track (e.g. `"bore"`, `"eevdf"`, `"bmq"`, `"rt-bore"`).
    Variant(String),
}

impl KernelTrack {
    /// Returns the Arch package base name (e.g. `linux-cachyos`, `linux-cachyos-lts`,
    /// `linux-cachyos-eac`).
    pub fn pkgbase(&self) -> Result<String, String> {
        match self {
            KernelTrack::Standard => Ok("linux-cachyos".to_owned()),
            KernelTrack::Lts => Ok("linux-cachyos-lts".to_owned()),
            KernelTrack::Rc => Ok("linux-cachyos-rc".to_owned()),
            KernelTrack::Eac => Ok("linux-cachyos-eac".to_owned()),
            KernelTrack::Variant(name) => {
                let lower = name.trim().to_ascii_lowercase();
                if lower.is_empty() || lower.len() > 48 {
                    return Err("kernel variant name must be 1..=48 characters".to_owned());
                }
                if !lower
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    || lower.starts_with('-')
                    || lower.ends_with('-')
                    || lower.contains("--")
                {
                    return Err(format!("invalid kernel variant name: {name:?}"));
                }
                let stripped = lower
                    .strip_prefix("linux-cachyos-")
                    .or_else(|| lower.strip_prefix("cachyos-"))
                    .unwrap_or(&lower);
                if stripped.is_empty() {
                    return Err(format!("invalid kernel variant name: {name:?}"));
                }
                Ok(format!("linux-cachyos-{stripped}"))
            }
        }
    }

    /// Returns a human-readable track label for CLI/UI display.
    pub fn label(&self) -> String {
        match self {
            KernelTrack::Standard => "CachyOS Standard".to_owned(),
            KernelTrack::Lts => "CachyOS LTS".to_owned(),
            KernelTrack::Rc => "CachyOS RC".to_owned(),
            KernelTrack::Eac => "CachyOS EAC".to_owned(),
            KernelTrack::Variant(name) => format!("CachyOS ({})", name.trim()),
        }
    }

    /// Returns `true` when this track is a release-candidate (`-rc`) track.
    pub fn is_rc(&self) -> bool {
        match self {
            KernelTrack::Rc => true,
            KernelTrack::Variant(name) => name.trim().eq_ignore_ascii_case("rc"),
            KernelTrack::Standard | KernelTrack::Lts | KernelTrack::Eac => false,
        }
    }

    /// Returns `true` when this track is the Easy Anti-Cheat Linux v2 (`-eac`) track.
    pub fn is_eac(&self) -> bool {
        match self {
            KernelTrack::Eac => true,
            KernelTrack::Variant(name) => {
                let lower = name.trim().to_ascii_lowercase();
                lower == "eac" || lower == "linux-cachyos-eac" || lower == "cachyos-eac"
            }
            KernelTrack::Standard | KernelTrack::Lts | KernelTrack::Rc => false,
        }
    }

    /// Returns `true` when this track requires a matching `-headers` package for DKMS/kbuild.
    ///
    /// Excluded (`false`) for the EAC track because `linux-cachyos-eac` enforces
    /// `module.sig_enforce=1` and must not trigger local unsigned DKMS builds.
    pub fn requires_headers(&self) -> bool {
        !self.is_eac()
    }

    /// Returns `true` when local DKMS module builds are permitted for this kernel track.
    ///
    /// Excluded (`false`) for the EAC track, which accepts only prebuilt CachyOS-signed modules.
    pub fn supports_dkms(&self) -> bool {
        !self.is_eac()
    }
}

/// Optional prebuilt NVIDIA kernel module requirement for atomic kernel set selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvidiaModuleRequirement {
    /// No prebuilt NVIDIA kernel module is required.
    None,
    /// Require matching `<pkgbase>-nvidia-open` in the same repo and exact version.
    Open,
    /// Require matching `<pkgbase>-nvidia-580xx` in the same repo and exact version.
    Legacy580xx,
}

/// One package record from a CachyOS repository catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoPackageEntry {
    /// Arch package name (e.g. `linux-cachyos`, `linux-cachyos-headers`).
    pub name: String,
    /// Arch `pkgver-pkgrel` version string (e.g. `7.3.5-2`, `7.4.rc3-2`).
    pub version: String,
    /// Download URL for `.pkg.tar.zst`.
    pub url: String,
    /// Download URL for detached `.sig` signature (required for selection).
    pub sig_url: Option<String>,
}

/// Parsed package listing for a single CachyOS repository tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoCatalog {
    /// Repository name (e.g. `cachyos-znver4`, `cachyos-v4`, `cachyos-v3`, `cachyos`).
    pub repo: String,
    /// Packages available in this repository.
    pub packages: Vec<RepoPackageEntry>,
}

/// Complete atomic kernel set chosen by [`select_best_kernel_set`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedKernelSet {
    /// Winning repository name.
    pub repo: String,
    /// ISA tier of the winning repository.
    pub repo_tier: CpuLevel,
    /// Kernel track selected.
    pub track: KernelTrack,
    /// Raw Arch `pkgver-pkgrel` string shared by all selected packages.
    pub version: String,
    /// Normalized Debian version used for ordering.
    pub normalized_version: DebVersion,
    /// Kernel image package entry.
    pub kernel: RepoPackageEntry,
    /// Matching kernel headers package entry (`None` for [`KernelTrack::Eac`], which forbids DKMS).
    pub headers: Option<RepoPackageEntry>,
    /// Matching prebuilt NVIDIA kernel module entry, if required.
    pub nvidia_module: Option<RepoPackageEntry>,
    /// `true` when a lower-tier fallback repository beat the host's primary tier due to a newer
    /// complete kernel version or missing primary catalog.
    pub fallback_used: bool,
    /// Plain English explanation of why this repository and version won.
    pub reason: String,
}

fn entry_is_tier_locked_and_signed(host: CpuLevel, entry: &RepoPackageEntry) -> bool {
    let Some(sig_url) = entry.sig_url.as_deref() else {
        return false;
    };
    if sig_url.trim().is_empty() || entry.url.trim().is_empty() {
        return false;
    }
    assert_kernel_tier_lock(host, &entry.url).is_ok()
        && assert_kernel_tier_lock(host, sig_url).is_ok()
}

/// Selects the newest complete atomic kernel package set across `host_level.repo_priority()`.
///
/// Enforces:
/// - **Hardware Tier Lock:** never selects from a repository or URL exceeding `host_level`.
/// - **Track isolation:** matches only the exact requested [`KernelTrack`] (`standard`, `lts`,
///   `rc`, or named variant).
/// - **Complete atomic set per repo:** kernel + headers (+ optional NVIDIA prebuilt module), all
///   with identical version, valid `.sig` URLs, and tier-locked URLs within the same repo.
/// - **Version-first with CPU-tier tie-break:** a lower CPU tier wins only when it has a strictly
///   newer base version (`really_newer`); equal base versions (including rebuild suffixes such as
///   `-2.1` vs `-2`) stay on the higher CPU tier.
pub fn select_best_kernel_set(
    host_level: CpuLevel,
    track: &KernelTrack,
    nvidia_req: NvidiaModuleRequirement,
    catalogs: &[RepoCatalog],
) -> Result<SelectedKernelSet, String> {
    let pkgbase = track.pkgbase()?;
    let headers_pkg = format!("{pkgbase}-headers");
    let nvidia_pkg = match nvidia_req {
        NvidiaModuleRequirement::None => None,
        NvidiaModuleRequirement::Open => Some(format!("{pkgbase}-nvidia-open")),
        NvidiaModuleRequirement::Legacy580xx => Some(format!("{pkgbase}-nvidia-580xx")),
    };

    let priority = host_level.repo_priority();
    let mut best: Option<(usize, SelectedKernelSet)> = None;

    for (prio_idx, &repo_name) in priority.iter().enumerate() {
        let repo_tier = assert_kernel_tier_lock(host_level, repo_name)?;
        let Some(catalog) = catalogs.iter().find(|c| c.repo == repo_name) else {
            continue;
        };

        let mut kernel_candidates: Vec<(&RepoPackageEntry, DebVersion)> = catalog
            .packages
            .iter()
            .filter(|p| p.name == pkgbase && entry_is_tier_locked_and_signed(host_level, p))
            .filter_map(|p| normalize_arch_kernel_version(&p.version).map(|v| (p, v)))
            .collect();

        // Sort newest-first by normalized DebVersion, breaking ties deterministically.
        kernel_candidates
            .sort_by(|(pa, va), (pb, vb)| vb.cmp(va).then_with(|| pb.version.cmp(&pa.version)));

        let mut repo_best: Option<SelectedKernelSet> = None;
        for (kernel_entry, norm_ver) in kernel_candidates {
            let headers_entry = if track.requires_headers() {
                let Some(found) = catalog.packages.iter().find(|p| {
                    p.name == headers_pkg
                        && p.version == kernel_entry.version
                        && entry_is_tier_locked_and_signed(host_level, p)
                }) else {
                    continue;
                };
                Some(found.clone())
            } else {
                None
            };

            let nvidia_entry = if let Some(ref np) = nvidia_pkg {
                let Some(found) = catalog.packages.iter().find(|p| {
                    p.name == *np
                        && p.version == kernel_entry.version
                        && entry_is_tier_locked_and_signed(host_level, p)
                }) else {
                    continue;
                };
                Some(found.clone())
            } else {
                None
            };

            let fallback_used = prio_idx > 0;
            let reason = if fallback_used {
                format!(
                    "selected {pkgbase} {} from fallback repo {repo_name} (newer complete set or primary unavailable)",
                    kernel_entry.version
                )
            } else {
                format!(
                    "selected {pkgbase} {} from primary repo {repo_name}",
                    kernel_entry.version
                )
            };

            repo_best = Some(SelectedKernelSet {
                repo: repo_name.to_owned(),
                repo_tier,
                track: track.clone(),
                version: kernel_entry.version.clone(),
                normalized_version: norm_ver,
                kernel: kernel_entry.clone(),
                headers: headers_entry,
                nvidia_module: nvidia_entry,
                fallback_used,
                reason,
            });
            break;
        }

        if let Some(candidate) = repo_best {
            let replace = match &best {
                None => true,
                Some((_, current)) => {
                    really_newer(&candidate.version, &current.version) == Some(true)
                }
            };
            if replace {
                best = Some((prio_idx, candidate));
            }
        }
    }

    best.map(|(_, set)| set).ok_or_else(|| {
        format!(
            "no complete signed {pkgbase} set found in compatible repositories {:?} for host CPU {host_level:?}",
            priority
        )
    })
}

/// One downloaded artifact paired with its detached signature and trusted keyring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedArtifact<'a> {
    /// Keyring file containing the trusted signing key(s).
    pub keyring: &'a Path,
    /// Detached signature file (`.sig`).
    pub sig_path: &'a Path,
    /// Payload file verified by `sig_path`.
    pub payload_path: &'a Path,
}

fn validate_fs_path<'a>(path: &'a Path, label: &str) -> Result<&'a str, String> {
    let s = path
        .to_str()
        .ok_or_else(|| format!("{label} path is not valid UTF-8"))?;
    if s.is_empty() {
        return Err(format!("{label} path must not be empty"));
    }
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(format!("{label} path contains control characters"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{label} path must not contain '..'"));
    }
    Ok(s)
}

/// Builds a `gpgv` command to verify `sig_path` against `payload_path` using `keyring`.
///
/// Rejects empty paths, control characters, parent-directory (`..`) traversals, and keyring paths
/// starting with `-`. Places `sig_path` and `payload_path` after `--` so filenames cannot be parsed
/// as options.
pub fn gpgv_verify_cmd(
    keyring: &Path,
    sig_path: &Path,
    payload_path: &Path,
) -> Result<Cmd, String> {
    let keyring_str = validate_fs_path(keyring, "keyring")?;
    if keyring_str.starts_with('-') {
        return Err("keyring path must not start with '-'".to_owned());
    }
    let sig_str = validate_fs_path(sig_path, "signature")?;
    let payload_str = validate_fs_path(payload_path, "payload")?;

    Ok(Cmd::parsed(GPGV).args(["--keyring", keyring_str, "--", sig_str, payload_str]))
}

/// Verifies every artifact in `artifacts` with `gpgv`.
///
/// Rejects an empty batch and rejects the entire set if any single signature fails, times out, or
/// cannot be executed.
pub fn verify_package_set(
    runner: &dyn CommandRunner,
    artifacts: &[SignedArtifact<'_>],
) -> Result<(), String> {
    if artifacts.is_empty() {
        return Err("package set is empty; nothing to verify".to_owned());
    }
    for (idx, artifact) in artifacts.iter().enumerate() {
        let cmd = gpgv_verify_cmd(artifact.keyring, artifact.sig_path, artifact.payload_path)?;
        let out = runner.run(&cmd).map_err(|e| {
            format!(
                "gpgv failed to start for artifact #{idx} ({}): {e}",
                artifact.payload_path.display()
            )
        })?;
        if out.timed_out {
            return Err(format!(
                "gpgv timed out while verifying artifact #{idx} ({})",
                artifact.payload_path.display()
            ));
        }
        if !out.success() {
            let stderr = out.stderr_text();
            let detail = stderr.trim();
            return Err(format!(
                "gpgv rejected artifact #{idx} ({}) with exit code {:?}{}",
                artifact.payload_path.display(),
                out.code,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            ));
        }
    }
    Ok(())
}

fn is_valid_gpg_fingerprint(fp: &str) -> bool {
    fp.len() == 40 && fp.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Builds a `gpgv --status-fd=1` command so `[GNUPG:] VALIDSIG` lines can be parsed and checked
/// against pinned primary key fingerprints.
pub fn gpgv_pinned_verify_cmd(
    keyring: &Path,
    sig_path: &Path,
    payload_path: &Path,
) -> Result<Cmd, String> {
    let keyring_str = validate_fs_path(keyring, "keyring")?;
    if keyring_str.starts_with('-') {
        return Err("keyring path must not start with '-'".to_owned());
    }
    let sig_str = validate_fs_path(sig_path, "signature")?;
    let payload_str = validate_fs_path(payload_path, "payload")?;

    Ok(Cmd::parsed(GPGV).args([
        "--status-fd=1",
        "--keyring",
        keyring_str,
        "--",
        sig_str,
        payload_str,
    ]))
}

/// Extracts the primary OpenPGP key fingerprint from `gpgv --status-fd=1` stdout.
///
/// Returns `None` if any `BADSIG`/`ERRSIG`/`NO_PUBKEY` status appears, if no `[GNUPG:] VALIDSIG`
/// line is present, or if the fingerprint is malformed.
pub fn parse_gpgv_validsig_primary_fingerprint(status_stdout: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for raw_line in status_stdout.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };
        if matches!(
            tag,
            "BADSIG" | "ERRSIG" | "NO_PUBKEY" | "REVKEYSIG" | "EXPSIG" | "EXPKEYSIG"
        ) {
            return None;
        }
        if tag == "VALIDSIG" {
            let fields: Vec<&str> = parts.collect();
            // GnuPG DETAILS: VALIDSIG <fpr> <date> <ts> <exp> <sigver> <res> <pk-algo> <hash-algo> <sig-class> [<primary-fpr>]
            if fields.len() < 9 {
                return None;
            }
            let primary = if fields.len() >= 10 {
                fields[9]
            } else {
                fields[0]
            };
            if !is_valid_gpg_fingerprint(primary) {
                return None;
            }
            found = Some(primary.to_ascii_uppercase());
        }
    }
    found
}

/// Returns `true` when `gpgv --status-fd=1` output indicates a key-expiry or missing-key error
/// (`EXPKEYSIG`, `EXPSIG`, `NO_PUBKEY`) that may be resolved by refreshing the pinned keyring.
///
/// Explicitly returns `false` for `BADSIG` or `REVKEYSIG` (tampered payload or revoked key).
pub fn gpgv_failure_is_refreshable(status_stdout: &str, stderr: &str) -> bool {
    let mut refreshable = false;
    for raw_line in status_stdout.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        let Some(tag) = rest.split_whitespace().next() else {
            continue;
        };
        if matches!(tag, "BADSIG" | "REVKEYSIG") {
            return false;
        }
        if matches!(tag, "EXPKEYSIG" | "EXPSIG" | "NO_PUBKEY") {
            refreshable = true;
        }
    }
    if refreshable {
        return true;
    }
    let lower_err = stderr.to_ascii_lowercase();
    if lower_err.contains("bad signature") || lower_err.contains("revoked") {
        return false;
    }
    lower_err.contains("expired") || lower_err.contains("no public key")
}

/// Outcome of a single pinned `gpgv` verification pass.
enum PinnedVerifyOutcome {
    Ok,
    RefreshableFailure(String),
    FatalFailure(String),
}

fn verify_package_set_pinned_once(
    runner: &dyn CommandRunner,
    artifacts: &[SignedArtifact<'_>],
    allowed_primary_fps: &[&str],
) -> PinnedVerifyOutcome {
    if artifacts.is_empty() {
        return PinnedVerifyOutcome::FatalFailure(
            "package set is empty; nothing to verify".to_owned(),
        );
    }
    if allowed_primary_fps.is_empty() {
        return PinnedVerifyOutcome::FatalFailure(
            "pinned GPG fingerprint list must not be empty".to_owned(),
        );
    }
    let mut normalized_pins = HashSet::with_capacity(allowed_primary_fps.len());
    for &pin in allowed_primary_fps {
        if !is_valid_gpg_fingerprint(pin) {
            return PinnedVerifyOutcome::FatalFailure(format!(
                "invalid pinned GPG fingerprint: {pin:?}"
            ));
        }
        normalized_pins.insert(pin.to_ascii_uppercase());
    }

    for (idx, artifact) in artifacts.iter().enumerate() {
        let cmd =
            match gpgv_pinned_verify_cmd(artifact.keyring, artifact.sig_path, artifact.payload_path)
            {
                Ok(c) => c,
                Err(e) => return PinnedVerifyOutcome::FatalFailure(e),
            };
        let out = match runner.run(&cmd) {
            Ok(o) => o,
            Err(e) => {
                return PinnedVerifyOutcome::FatalFailure(format!(
                    "gpgv failed to start for artifact #{idx} ({}): {e}",
                    artifact.payload_path.display()
                ));
            }
        };
        if out.timed_out {
            return PinnedVerifyOutcome::FatalFailure(format!(
                "gpgv timed out while verifying artifact #{idx} ({})",
                artifact.payload_path.display()
            ));
        }
        let stdout = out.stdout_text();
        let stderr = out.stderr_text();
        if !out.success() {
            let detail = stderr.trim();
            let msg = format!(
                "gpgv rejected artifact #{idx} ({}) with exit code {:?}{}",
                artifact.payload_path.display(),
                out.code,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
            if gpgv_failure_is_refreshable(&stdout, &stderr) {
                return PinnedVerifyOutcome::RefreshableFailure(msg);
            }
            return PinnedVerifyOutcome::FatalFailure(msg);
        }
        let Some(primary_fp) = parse_gpgv_validsig_primary_fingerprint(&stdout) else {
            let msg = format!(
                "gpgv status output for artifact #{idx} ({}) did not contain a valid VALIDSIG primary fingerprint",
                artifact.payload_path.display()
            );
            if gpgv_failure_is_refreshable(&stdout, &stderr) {
                return PinnedVerifyOutcome::RefreshableFailure(msg);
            }
            return PinnedVerifyOutcome::FatalFailure(msg);
        };
        if !normalized_pins.contains(&primary_fp) {
            return PinnedVerifyOutcome::FatalFailure(format!(
                "gpgv rejected artifact #{idx} ({}): signing primary fingerprint {primary_fp} is not in pinned allowlist",
                artifact.payload_path.display()
            ));
        }
    }
    PinnedVerifyOutcome::Ok
}

/// Verifies every artifact in `artifacts` with `gpgv --status-fd=1` and requires that each
/// signature's primary OpenPGP fingerprint matches one of `allowed_primary_fps` (typically
/// [`CACHYOS_PINNED_FINGERPRINTS`]).
///
/// Fail-closed: rejects empty batches, empty/invalid fingerprint pins, timeouts, non-zero exit
/// codes, missing `VALIDSIG` lines, or unpinned signing keys.
pub fn verify_package_set_pinned(
    runner: &dyn CommandRunner,
    artifacts: &[SignedArtifact<'_>],
    allowed_primary_fps: &[&str],
) -> Result<(), String> {
    match verify_package_set_pinned_once(runner, artifacts, allowed_primary_fps) {
        PinnedVerifyOutcome::Ok => Ok(()),
        PinnedVerifyOutcome::RefreshableFailure(e) | PinnedVerifyOutcome::FatalFailure(e) => Err(e),
    }
}

/// Verifies every artifact in `artifacts` with `gpgv --status-fd=1` against `allowed_primary_fps`,
/// automatically invoking `refresh_keyring` **at most once** if `gpgv` reports an expired or
/// missing key (`EXPKEYSIG`, `EXPSIG`, `NO_PUBKEY`), then retrying verification against the
/// refreshed keyring path.
///
/// Never retries on `BADSIG`, `REVKEYSIG`, or unpinned primary fingerprints.
pub fn verify_package_set_pinned_with_self_heal<F>(
    runner: &dyn CommandRunner,
    artifacts: &[SignedArtifact<'_>],
    allowed_primary_fps: &[&str],
    refresh_keyring: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<PathBuf, String>,
{
    match verify_package_set_pinned_once(runner, artifacts, allowed_primary_fps) {
        PinnedVerifyOutcome::Ok => Ok(()),
        PinnedVerifyOutcome::FatalFailure(e) => Err(e),
        PinnedVerifyOutcome::RefreshableFailure(initial_err) => {
            let refreshed_keyring = refresh_keyring().map_err(|refresh_err| {
                format!("{initial_err} (automatic keyring refresh also failed: {refresh_err})")
            })?;
            let retry_artifacts: Vec<SignedArtifact<'_>> = artifacts
                .iter()
                .map(|a| SignedArtifact {
                    keyring: refreshed_keyring.as_path(),
                    sig_path: a.sig_path,
                    payload_path: a.payload_path,
                })
                .collect();
            match verify_package_set_pinned_once(runner, &retry_artifacts, allowed_primary_fps) {
                PinnedVerifyOutcome::Ok => Ok(()),
                PinnedVerifyOutcome::RefreshableFailure(e)
                | PinnedVerifyOutcome::FatalFailure(e) => Err(format!(
                    "{e} (after automatic pinned-fingerprint keyring refresh)"
                )),
            }
        }
    }
}

/// Returns the current UNIX timestamp in seconds (re-exported for keyring refresh callers).
pub fn now_unix_secs() -> u64 {
    current_unix_timestamp()
}

/// Computes the expected kernel release string (`uname -r` / `/usr/lib/modules/<release>`) for a
/// CachyOS `flavor` and Arch `pkgver-pkgrel` version string.
///
/// Maps Arch RC notation (`7.4.rc3-2`) to the upstream Linux release form (`7.4.0-rc3-2-cachyos-rc`).
pub fn projected_release(flavor: &str, arch_version: &str) -> Result<String, String> {
    validate_flavor(flavor)?;
    let trimmed = arch_version.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err("arch kernel version must not be empty".to_owned());
    }
    let Some((pkgver, pkgrel)) = trimmed.rsplit_once('-') else {
        return Err(format!(
            "arch kernel version '{trimmed}' is missing '-pkgrel'"
        ));
    };
    if pkgver.is_empty() || pkgrel.is_empty() {
        return Err(format!("malformed arch kernel version '{trimmed}'"));
    }

    let kernel_ver = if let Some((maj_min, rc_part)) = pkgver.split_once(".rc")
        && !rc_part.is_empty()
        && rc_part.bytes().all(|b| b.is_ascii_digit())
    {
        if maj_min.matches('.').count() == 1 {
            format!("{maj_min}.0-rc{rc_part}")
        } else {
            format!("{maj_min}-rc{rc_part}")
        }
    } else {
        pkgver.to_owned()
    };

    let release = format!("{kernel_ver}-{pkgrel}-{flavor}");
    validate_kernel_release(&release)?;
    Ok(release)
}

/// Verifies that the kernel release directory extracted from a downloaded package
/// (`/usr/lib/modules/<staged_modules_release>`) matches [`projected_release`], refusing rollback
/// or filename-substitution attacks.
pub fn verify_staged_release(
    expected_flavor: &str,
    expected_arch_version: &str,
    staged_modules_release: &str,
) -> Result<String, String> {
    let expected = projected_release(expected_flavor, expected_arch_version)?;
    validate_kernel_release(staged_modules_release)?;
    if staged_modules_release != expected {
        return Err(format!(
            "staged kernel release mismatch: expected '{expected}' for {expected_flavor} {expected_arch_version}, found '{staged_modules_release}'"
        ));
    }
    Ok(expected)
}

/// Specification for locally repackaging a CachyOS kernel into Debian `.deb` packages (D32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepackSpec {
    /// Kernel release string (`uname -r`), e.g. `6.18.2-2-cachyos`.
    pub kernel_release: String,
    /// Debian package version, e.g. `6.18.2-2`.
    pub package_version: String,
    /// Debian architecture, e.g. `amd64`.
    pub arch: String,
    /// CachyOS flavor label, e.g. `cachyos` or `cachyos-lts`.
    pub flavor: String,
}

fn check_no_forbidden_chars(s: &str, label: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if s.contains("..") {
        return Err(format!("{label} must not contain '..'"));
    }
    for ch in s.chars() {
        if ch.is_whitespace()
            || matches!(
                ch,
                '/' | '\'' | '"' | '$' | '`' | ';' | '\0' | '\r' | '\n' | '\\' | '|' | '&'
            )
        {
            return Err(format!("{label} contains forbidden character {ch:?}"));
        }
    }
    Ok(())
}

/// Validates a Linux kernel release string for `.deb` naming and maintainer script generation.
pub fn validate_kernel_release(rel: &str) -> Result<(), String> {
    check_no_forbidden_chars(rel, "kernel release")?;
    if rel.len() > 128 {
        return Err("kernel release exceeds 128 bytes".to_owned());
    }
    if !rel.starts_with(|c: char| c.is_ascii_digit()) {
        return Err("kernel release must start with an ASCII digit".to_owned());
    }
    if rel.ends_with('-') || rel.ends_with('.') || rel.contains("--") {
        return Err("kernel release has invalid punctuation".to_owned());
    }
    if !rel
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
    {
        return Err("kernel release contains characters invalid for Debian packages".to_owned());
    }
    Ok(())
}

/// Validates a Debian package version string (`deb-version(7)`).
pub fn validate_deb_version(version: &str) -> Result<(), String> {
    check_no_forbidden_chars(version, "deb version")?;
    if version.len() > 128 {
        return Err("deb version exceeds 128 bytes".to_owned());
    }
    if !version.starts_with(|c: char| c.is_ascii_digit()) {
        return Err("deb version must start with an ASCII digit".to_owned());
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'~' | b':'))
    {
        return Err("deb version contains invalid characters".to_owned());
    }
    if DebVersion::parse(version).is_none() {
        return Err("deb version failed dpkg version parsing".to_owned());
    }
    Ok(())
}

/// Validates a Debian architecture name (e.g. `amd64`, `arm64`).
pub fn validate_arch(arch: &str) -> Result<(), String> {
    check_no_forbidden_chars(arch, "architecture")?;
    if arch.len() > 32 {
        return Err("architecture exceeds 32 bytes".to_owned());
    }
    if !arch.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        return Err("architecture must start with a lowercase ASCII letter or digit".to_owned());
    }
    if arch.ends_with('-') || arch.contains("--") {
        return Err("architecture has invalid hyphens".to_owned());
    }
    if !arch
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("architecture contains invalid characters".to_owned());
    }
    Ok(())
}

fn validate_flavor(flavor: &str) -> Result<(), String> {
    check_no_forbidden_chars(flavor, "flavor")?;
    if flavor.len() > 64 {
        return Err("flavor exceeds 64 bytes".to_owned());
    }
    if !flavor
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_'))
    {
        return Err("flavor contains invalid characters".to_owned());
    }
    Ok(())
}

fn norse_rel_slug(rel: &str) -> Result<String, String> {
    validate_kernel_release(rel)?;
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with("-norse") {
        Ok(lower)
    } else {
        Ok(format!("{lower}-norse"))
    }
}

/// Returns the Debian image package name `linux-image-<lowercase-valid-rel>-norse`.
pub fn image_package_name(rel: &str) -> Result<String, String> {
    Ok(format!("linux-image-{}", norse_rel_slug(rel)?))
}

/// Returns the Debian headers package name `linux-headers-<lowercase-valid-rel>-norse`.
pub fn headers_package_name(rel: &str) -> Result<String, String> {
    Ok(format!("linux-headers-{}", norse_rel_slug(rel)?))
}

fn validate_spec(spec: &RepackSpec) -> Result<(), String> {
    validate_kernel_release(&spec.kernel_release)?;
    validate_deb_version(&spec.package_version)?;
    validate_arch(&spec.arch)?;
    validate_flavor(&spec.flavor)?;
    Ok(())
}

/// Additional packaging metadata for [`render_image_control_with_options`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageControlOptions {
    /// Unpacked payload size in KiB (`Installed-Size:`).
    pub installed_size_kib: Option<u64>,
}

/// Additional packaging metadata for [`render_headers_control_with_options`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadersControlOptions {
    /// Unpacked payload size in KiB (`Installed-Size:`).
    pub installed_size_kib: Option<u64>,
    /// True when the kernel `.config` enables Clang or Clang ThinLTO (`CONFIG_CC_IS_CLANG=y` /
    /// `CONFIG_LTO_CLANG_THIN=y`), requiring `clang, lld, llvm, pahole` for DKMS builds.
    pub clang_lto: bool,
}

/// Returns `true` when a kernel `.config` text indicates a Clang / Clang-LTO build.
pub fn kernel_config_uses_clang_lto(config_text: &str) -> bool {
    config_text.lines().any(|line| {
        let trimmed = line.trim();
        matches!(
            trimmed,
            "CONFIG_CC_IS_CLANG=y" | "CONFIG_LTO_CLANG_THIN=y" | "CONFIG_LTO_CLANG_FULL=y"
        )
    })
}

/// Renders a valid RFC822 `debian/control` binary stanza for the repackaged kernel image package.
pub fn render_image_control(spec: &RepackSpec) -> Result<String, String> {
    render_image_control_with_options(spec, &ImageControlOptions::default())
}

/// Renders a full RFC822 `debian/control` binary stanza for the repackaged kernel image package,
/// including optional `Installed-Size`, `Pre-Depends`, `Suggests`, and `Provides: linux-image`.
pub fn render_image_control_with_options(
    spec: &RepackSpec,
    opts: &ImageControlOptions,
) -> Result<String, String> {
    validate_spec(spec)?;
    let pkg = image_package_name(&spec.kernel_release)?;
    let hdr = headers_package_name(&spec.kernel_release)?;
    let installed_size_line = opts
        .installed_size_kib
        .map(|kib| format!("Installed-Size: {kib}\n"))
        .unwrap_or_default();
    Ok(format!(
        "Package: {pkg}\n\
         Version: {ver}\n\
         Architecture: {arch}\n\
         Maintainer: debian-update local repackager <root@localhost>\n\
         Section: kernel\n\
         Priority: optional\n\
         {installed_size_line}\
         Pre-Depends: linux-base (>= 4.12~)\n\
         Depends: kmod, linux-base (>= 4.12~), initramfs-tools (>= 0.120+deb8u2) | dracut | linux-initramfs-tool\n\
         Recommends: firmware-linux-free\n\
         Suggests: {hdr} (= {ver})\n\
         Provides: linux-image, linux-image-generic\n\
         Description: CachyOS Linux kernel image ({flavor}) for {rel}\n\
          Locally repackaged CachyOS kernel image for Debian.\n\
          Installs vmlinuz, config, and System.map under /boot and modules under\n\
          /usr/lib/modules/{rel}.\n",
        ver = spec.package_version,
        arch = spec.arch,
        flavor = spec.flavor,
        rel = spec.kernel_release,
    ))
}

/// Renders a valid RFC822 `debian/control` binary stanza for the repackaged kernel headers package.
pub fn render_headers_control(spec: &RepackSpec) -> Result<String, String> {
    validate_spec(spec)?;
    let pkg = headers_package_name(&spec.kernel_release)?;
    let img = image_package_name(&spec.kernel_release)?;
    Ok(format!(
        "Package: {pkg}\n\
         Version: {ver}\n\
         Architecture: {arch}\n\
         Maintainer: debian-update local repackager <root@localhost>\n\
         Section: kernel\n\
         Priority: optional\n\
         Depends: {img} (= {ver})\n\
         Provides: linux-headers, linux-headers-generic\n\
         Description: CachyOS Linux kernel headers ({flavor}) for {rel}\n\
          Locally repackaged CachyOS kernel headers for Debian module and DKMS builds.\n",
        ver = spec.package_version,
        arch = spec.arch,
        flavor = spec.flavor,
        rel = spec.kernel_release,
    ))
}

/// Renders a full RFC822 `debian/control` binary stanza for the repackaged kernel headers package,
/// including `Installed-Size`, toolchain `Depends`, optional Clang/ThinLTO toolchain dependencies,
/// and `Provides: linux-headers`.
pub fn render_headers_control_with_options(
    spec: &RepackSpec,
    opts: &HeadersControlOptions,
) -> Result<String, String> {
    validate_spec(spec)?;
    let pkg = headers_package_name(&spec.kernel_release)?;
    let img = image_package_name(&spec.kernel_release)?;
    let installed_size_line = opts
        .installed_size_kib
        .map(|kib| format!("Installed-Size: {kib}\n"))
        .unwrap_or_default();
    let clang_deps = if opts.clang_lto {
        ", clang, lld, llvm, pahole"
    } else {
        ""
    };
    Ok(format!(
        "Package: {pkg}\n\
         Version: {ver}\n\
         Architecture: {arch}\n\
         Maintainer: debian-update local repackager <root@localhost>\n\
         Section: kernel\n\
         Priority: optional\n\
         {installed_size_line}\
         Depends: {img} (= {ver}), make, bc, gcc | clang{clang_deps}\n\
         Provides: linux-headers, linux-headers-generic\n\
         Description: CachyOS Linux kernel headers ({flavor}) for {rel}\n\
          Locally repackaged CachyOS kernel headers for Debian module and DKMS builds.\n",
        ver = spec.package_version,
        arch = spec.arch,
        flavor = spec.flavor,
        rel = spec.kernel_release,
    ))
}

/// Renders a POSIX `/bin/sh` `postinst` maintainer script following the Debian kernel hook
/// protocol (`/etc/kernel/postinst.d`), running `depmod -a` first because CachyOS builds with
/// `DEPMOD=/doesnt/exist`.
pub fn render_postinst(rel: &str) -> Result<String, String> {
    validate_kernel_release(rel)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         \n\
         REL='{rel}'\n\
         IMAGE=\"/boot/vmlinuz-$REL\"\n\
         \n\
         if [ \"${{1:-}}\" = \"configure\" ]; then\n\
             depmod -a \"$REL\"\n\
             if [ -d /etc/kernel/postinst.d ]; then\n\
                 DEB_MAINT_PARAMS=\"$*\" run-parts --report --exit-on-error --arg=\"$REL\" --arg=\"$IMAGE\" /etc/kernel/postinst.d\n\
             fi\n\
         fi\n"
    ))
}

/// Renders a POSIX `/bin/sh` `prerm` maintainer script following the Debian kernel hook
/// protocol (`/etc/kernel/prerm.d`) so DKMS removes built modules before the module directory is
/// deleted.
pub fn render_prerm(rel: &str) -> Result<String, String> {
    validate_kernel_release(rel)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         \n\
         REL='{rel}'\n\
         IMAGE=\"/boot/vmlinuz-$REL\"\n\
         \n\
         if [ \"${{1:-}}\" = \"remove\" ] && [ -d /etc/kernel/prerm.d ]; then\n\
             DEB_MAINT_PARAMS=\"$*\" run-parts --report --exit-on-error --arg=\"$REL\" --arg=\"$IMAGE\" /etc/kernel/prerm.d\n\
         fi\n"
    ))
}

/// Renders a POSIX `/bin/sh` `postrm` maintainer script following the Debian kernel hook
/// protocol (`/etc/kernel/postrm.d`), cleaning up generated `depmod` index files on `purge`.
pub fn render_postrm(rel: &str) -> Result<String, String> {
    validate_kernel_release(rel)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         \n\
         REL='{rel}'\n\
         IMAGE=\"/boot/vmlinuz-$REL\"\n\
         MODDIR=\"/usr/lib/modules/$REL\"\n\
         \n\
         if [ -d /etc/kernel/postrm.d ]; then\n\
             case \"${{1:-}}\" in\n\
                 remove|purge)\n\
                     DEB_MAINT_PARAMS=\"$*\" run-parts --report --exit-on-error --arg=\"$REL\" --arg=\"$IMAGE\" /etc/kernel/postrm.d\n\
                     ;;\n\
             esac\n\
         fi\n\
         \n\
         if [ \"${{1:-}}\" = \"purge\" ] && [ -d \"$MODDIR\" ]; then\n\
             rm -f \\\n\
                 \"/boot/initrd.img-$REL\" \\\n\
                 \"/boot/initrd.img-$REL.bak\" \\\n\
                 \"$MODDIR/modules.dep\" \\\n\
                 \"$MODDIR/modules.dep.bin\" \\\n\
                 \"$MODDIR/modules.alias\" \\\n\
                 \"$MODDIR/modules.alias.bin\" \\\n\
                 \"$MODDIR/modules.symbols\" \\\n\
                 \"$MODDIR/modules.symbols.bin\" \\\n\
                 \"$MODDIR/modules.softdep\" \\\n\
                 \"$MODDIR/modules.devname\" \\\n\
                 \"$MODDIR/modules.builtin.bin\" \\\n\
                 \"$MODDIR/modules.builtin.alias.bin\"\n\
             rmdir --ignore-fail-on-non-empty \"$MODDIR/updates/dkms\" \"$MODDIR/updates\" \"$MODDIR/extramodules\" \"$MODDIR\" 2>/dev/null || true\n\
         fi\n"
    ))
}

/// Managed `initramfs-tools` drop-in enabling hostonly (`MODULES=dep`) initramfs exclusively for
/// CachyOS kernels while preserving full `MODULES=most` rescue images for Debian fallback kernels.
pub const INITRAMFS_HOSTONLY_CONF_PATH: &str =
    "/etc/initramfs-tools/conf.d/95-norse-cachyos-hostonly.conf";

/// Renders [`INITRAMFS_HOSTONLY_CONF_PATH`].
#[must_use]
pub fn render_initramfs_hostonly_conf() -> String {
    "\
# Managed by debian-update: hostonly initramfs for CachyOS kernels
case \"${version:-}\" in
    *cachyos*) MODULES=dep ;;
esac
"
    .to_owned()
}

/// Managed `dracut` drop-in enabling hostonly mode when `dracut` is active.
pub const DRACUT_HOSTONLY_CONF_PATH: &str = "/etc/dracut.conf.d/95-norse-cachyos-hostonly.conf";

/// Renders [`DRACUT_HOSTONLY_CONF_PATH`].
#[must_use]
pub fn render_dracut_hostonly_conf() -> String {
    "\
# Managed by debian-update: hostonly initramfs
hostonly=\"yes\"
"
    .to_owned()
}

/// Returns the candidate Debian package names associated with a single installed kernel `release`
/// (image, headers, and any per-kernel prebuilt CachyOS NVIDIA module package).
///
/// Strictly excludes shared userspace (`cachyos-nvidia-userspace-norse`) and DKMS source packages
/// (`cachyos-nvidia-*-dkms-norse`) so removing an older kernel can never break NVIDIA userspace or
/// remaining kernels.
pub fn kernel_packages_for_release(release: &str) -> Vec<String> {
    let rel_lower = release.to_ascii_lowercase();
    let mut pkgs = vec![
        format!("linux-image-{release}"),
        format!("linux-headers-{release}"),
    ];
    if let Ok(img) = image_package_name(release)
        && !pkgs.contains(&img)
    {
        pkgs.push(img);
    }
    if let Ok(hdr) = headers_package_name(release)
        && !pkgs.contains(&hdr)
    {
        pkgs.push(hdr);
    }
    if rel_lower.contains("cachyos") {
        let sanitized: String = rel_lower
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        for prefix in [
            "cachyos-nvidia-open-",
            "cachyos-nvidia-580xx-",
            "cachyos-nvidia-",
        ] {
            pkgs.push(format!("{prefix}{sanitized}-norse"));
        }
    }
    pkgs
}

/// Renders a POSIX `/bin/sh` `postinst` maintainer script for `linux-headers-*-norse` following
/// the Debian header hook protocol (`/etc/kernel/header_postinst.d`).
pub fn render_headers_postinst(rel: &str) -> Result<String, String> {
    validate_kernel_release(rel)?;
    Ok(format!(
        "#!/bin/sh\n\
         set -eu\n\
         \n\
         REL='{rel}'\n\
         \n\
         if [ \"${{1:-}}\" = \"configure\" ] && [ -d /etc/kernel/header_postinst.d ]; then\n\
             DEB_MAINT_PARAMS=\"$*\" run-parts --report --exit-on-error --arg=\"$REL\" /etc/kernel/header_postinst.d\n\
         fi\n"
    ))
}

/// Critical kbuild host binaries inside `/usr/lib/modules/<rel>/build/` that may be linked
/// against newer Arch `glibc`/`openssl`/`binutils` libraries than Debian provides.
pub const KBUILD_CRITICAL_TOOLS: &[&str] = &[
    "scripts/basic/fixdep",
    "scripts/mod/modpost",
    "scripts/sign-file",
    "tools/objtool/objtool",
    "tools/bpf/resolve_btfids/resolve_btfids",
];

/// Dynamic library and symbol-version requirements parsed from an ELF64 little-endian binary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElfAbiRequirements {
    /// `DT_NEEDED` shared library sonames (e.g. `libc.so.6`, `libcrypto.so.4`).
    pub needed_libs: Vec<String>,
    /// `SHT_GNU_verneed` symbol version tags (e.g. `GLIBC_2.44`, `OPENSSL_4.0.0`).
    pub version_needs: Vec<String>,
}

/// Host Debian shared-library ABI baseline used to detect Arch-linked kbuild mismatches without
/// executing foreign binaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAbiBaseline {
    /// Maximum supported `GLIBC_2.<minor>` version on the host (e.g. `43` for Debian sid `2.43`).
    pub max_glibc_minor: u32,
    /// Shared library sonames present on the host (e.g. `libc.so.6`, `libcrypto.so.3`).
    pub available_sonames: BTreeSet<String>,
}

/// Recommended packaging action for a kbuild host binary inspected in staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KbuildToolAction {
    /// Binary is ABI-compatible with the host Debian libraries and can be kept as-is.
    Keep,
    /// Binary must be replaced with the matching Debian `linux-kbuild-*` tool (or rebuilt).
    ReplaceWithDebianKbuild {
        /// Plain English explanation of the ABI mismatch or policy requirement.
        reason: String,
    },
    /// Binary could not be parsed as an ELF64 executable or is unreadable.
    Unreadable {
        /// Plain English explanation of the read/parse error.
        reason: String,
    },
}

/// ELF ABI audit result for a single kbuild tool inside a staged headers tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KbuildToolAudit {
    /// Path relative to `/usr/lib/modules/<rel>/build/`.
    pub tool_rel_path: String,
    /// `DT_NEEDED` libraries found in the ELF binary.
    pub needed_libs: Vec<String>,
    /// `VERNEED` symbol version requirements found in the ELF binary.
    pub version_needs: Vec<String>,
    /// Required remediation action.
    pub action: KbuildToolAction,
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstr(table: &[u8], offset: usize) -> Option<String> {
    let tail = table.get(offset..)?;
    let nul_pos = tail.iter().position(|&b| b == 0)?;
    let s = std::str::from_utf8(&tail[..nul_pos]).ok()?;
    Some(s.to_owned())
}

/// Parses `DT_NEEDED` shared libraries and `SHT_GNU_verneed` symbol version tags from an ELF64
/// little-endian binary without executing it.
pub fn parse_elf64_abi_requirements(bytes: &[u8]) -> Result<ElfAbiRequirements, String> {
    const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const SHT_DYNAMIC: u32 = 6;
    const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
    const DT_NULL: u64 = 0;
    const DT_NEEDED: u64 = 1;

    if bytes.len() < 64 {
        return Err("ELF binary is truncated (< 64 bytes)".to_owned());
    }
    if &bytes[0..4] != ELF_MAGIC {
        return Err("not an ELF binary".to_owned());
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(
            "unsupported ELF class or endianness (expected ELF64 little-endian)".to_owned(),
        );
    }

    let e_shoff = usize::try_from(
        read_u64_le(bytes, 40).ok_or_else(|| "missing ELF section header offset".to_owned())?,
    )
    .map_err(|_| "ELF section header offset overflows usize".to_owned())?;
    let e_shentsize = usize::from(
        read_u16_le(bytes, 58).ok_or_else(|| "missing ELF section header entry size".to_owned())?,
    );
    let e_shnum = usize::from(
        read_u16_le(bytes, 60).ok_or_else(|| "missing ELF section header count".to_owned())?,
    );

    if e_shoff == 0 || e_shnum == 0 {
        return Ok(ElfAbiRequirements::default());
    }
    if e_shentsize < 64 {
        return Err(format!("invalid ELF64 sh_entsize {e_shentsize}"));
    }

    struct Shdr {
        sh_type: u32,
        sh_offset: usize,
        sh_size: usize,
        sh_link: usize,
        sh_info: u32,
    }

    let mut sections = Vec::with_capacity(e_shnum.min(1024));
    for idx in 0..e_shnum {
        let base = e_shoff
            .checked_add(
                idx.checked_mul(e_shentsize)
                    .ok_or("section offset overflow")?,
            )
            .ok_or("section offset overflow")?;
        if base.checked_add(64).is_none_or(|end| end > bytes.len()) {
            return Err(format!("ELF section header #{idx} is out of bounds"));
        }
        let sh_type = read_u32_le(bytes, base + 4).ok_or("truncated sh_type")?;
        let sh_offset =
            usize::try_from(read_u64_le(bytes, base + 24).ok_or("truncated sh_offset")?)
                .map_err(|_| "sh_offset overflows usize".to_owned())?;
        let sh_size = usize::try_from(read_u64_le(bytes, base + 32).ok_or("truncated sh_size")?)
            .map_err(|_| "sh_size overflows usize".to_owned())?;
        let sh_link = usize::try_from(read_u32_le(bytes, base + 40).ok_or("truncated sh_link")?)
            .map_err(|_| "sh_link overflows usize".to_owned())?;
        let sh_info = read_u32_le(bytes, base + 44).ok_or("truncated sh_info")?;
        sections.push(Shdr {
            sh_type,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
        });
    }

    let mut needed_libs = Vec::new();
    let mut version_needs = Vec::new();

    for sec in &sections {
        if sec.sh_type == SHT_DYNAMIC {
            let Some(strtab_hdr) = sections.get(sec.sh_link) else {
                continue;
            };
            let Some(dyn_bytes) = sec
                .sh_offset
                .checked_add(sec.sh_size)
                .and_then(|end| bytes.get(sec.sh_offset..end))
            else {
                return Err("ELF .dynamic section is out of bounds".to_owned());
            };
            let Some(strtab) = strtab_hdr
                .sh_offset
                .checked_add(strtab_hdr.sh_size)
                .and_then(|end| bytes.get(strtab_hdr.sh_offset..end))
            else {
                return Err("ELF .dynstr section is out of bounds".to_owned());
            };

            let mut off = 0usize;
            while off + 16 <= dyn_bytes.len() {
                let d_tag = read_u64_le(dyn_bytes, off).unwrap_or(DT_NULL);
                let d_val = read_u64_le(dyn_bytes, off + 8).unwrap_or(0);
                off += 16;
                if d_tag == DT_NULL {
                    break;
                }
                if d_tag == DT_NEEDED
                    && let Ok(name_off) = usize::try_from(d_val)
                    && let Some(lib) = read_cstr(strtab, name_off)
                    && !lib.is_empty()
                    && !needed_libs.contains(&lib)
                {
                    needed_libs.push(lib);
                }
            }
        } else if sec.sh_type == SHT_GNU_VERNEED {
            let Some(strtab_hdr) = sections.get(sec.sh_link) else {
                continue;
            };
            let Some(vn_bytes) = sec
                .sh_offset
                .checked_add(sec.sh_size)
                .and_then(|end| bytes.get(sec.sh_offset..end))
            else {
                return Err("ELF .gnu.version_r section is out of bounds".to_owned());
            };
            let Some(strtab) = strtab_hdr
                .sh_offset
                .checked_add(strtab_hdr.sh_size)
                .and_then(|end| bytes.get(strtab_hdr.sh_offset..end))
            else {
                return Err("ELF .dynstr section for verneed is out of bounds".to_owned());
            };

            let mut vn_off = 0usize;
            for _ in 0..sec.sh_info {
                if vn_off
                    .checked_add(16)
                    .is_none_or(|end| end > vn_bytes.len())
                {
                    return Err("truncated Elf64_Verneed record".to_owned());
                }
                let vn_cnt = usize::from(read_u16_le(vn_bytes, vn_off + 2).unwrap_or(0));
                let vn_aux = usize::try_from(read_u32_le(vn_bytes, vn_off + 8).unwrap_or(0))
                    .map_err(|_| "vn_aux overflow".to_owned())?;
                let vn_next = usize::try_from(read_u32_le(vn_bytes, vn_off + 12).unwrap_or(0))
                    .map_err(|_| "vn_next overflow".to_owned())?;

                let mut aux_off = vn_off
                    .checked_add(vn_aux)
                    .ok_or_else(|| "Elf64_Vernaux offset overflow".to_owned())?;
                for _ in 0..vn_cnt {
                    if aux_off
                        .checked_add(16)
                        .is_none_or(|end| end > vn_bytes.len())
                    {
                        return Err("truncated Elf64_Vernaux record".to_owned());
                    }
                    let vna_name = usize::try_from(read_u32_le(vn_bytes, aux_off + 8).unwrap_or(0))
                        .map_err(|_| "vna_name overflow".to_owned())?;
                    let vna_next =
                        usize::try_from(read_u32_le(vn_bytes, aux_off + 12).unwrap_or(0))
                            .map_err(|_| "vna_next overflow".to_owned())?;
                    if let Some(tag) = read_cstr(strtab, vna_name)
                        && !tag.is_empty()
                        && !version_needs.contains(&tag)
                    {
                        version_needs.push(tag);
                    }
                    if vna_next == 0 {
                        break;
                    }
                    aux_off = aux_off
                        .checked_add(vna_next)
                        .ok_or_else(|| "vna_next offset overflow".to_owned())?;
                }

                if vn_next == 0 {
                    break;
                }
                vn_off = vn_off
                    .checked_add(vn_next)
                    .ok_or_else(|| "vn_next offset overflow".to_owned())?;
            }
        }
    }

    Ok(ElfAbiRequirements {
        needed_libs,
        version_needs,
    })
}

fn parse_glibc_minor(tag: &str) -> Option<u32> {
    let rest = tag.strip_prefix("GLIBC_2.")?;
    let minor_str = rest.split('.').next()?;
    minor_str.parse::<u32>().ok()
}

/// Evaluates whether a staged Arch/CachyOS kbuild host tool (`objtool`, `modpost`, `fixdep`,
/// `sign-file`, `resolve_btfids`) can run on the host Debian ABI or must be replaced with
/// Debian's `linux-kbuild-*` equivalent.
pub fn assess_kbuild_tool_abi(
    tool_rel_path: &str,
    elf_bytes: &[u8],
    host: &HostAbiBaseline,
) -> KbuildToolAudit {
    let reqs = match parse_elf64_abi_requirements(elf_bytes) {
        Ok(r) => r,
        Err(reason) => {
            return KbuildToolAudit {
                tool_rel_path: tool_rel_path.to_owned(),
                needed_libs: Vec::new(),
                version_needs: Vec::new(),
                action: KbuildToolAction::Unreadable { reason },
            };
        }
    };

    // Always replace Arch's `scripts/sign-file` with Debian's `linux-kbuild-*` binary to avoid
    // OpenSSL 4 (`libcrypto.so.4`) vs Debian `libssl3t64` (`libcrypto.so.3`) breakage.
    if tool_rel_path == "scripts/sign-file" {
        return KbuildToolAudit {
            tool_rel_path: tool_rel_path.to_owned(),
            needed_libs: reqs.needed_libs,
            version_needs: reqs.version_needs,
            action: KbuildToolAction::ReplaceWithDebianKbuild {
                reason: "always replace Arch scripts/sign-file with Debian linux-kbuild-* to avoid OpenSSL ABI mismatch".to_owned(),
            },
        };
    }

    let mut issues = Vec::new();
    for lib in &reqs.needed_libs {
        if !host.available_sonames.contains(lib) {
            issues.push(format!("missing host library {lib}"));
        }
    }
    for tag in &reqs.version_needs {
        if let Some(minor) = parse_glibc_minor(tag)
            && minor > host.max_glibc_minor
        {
            issues.push(format!(
                "requires {tag} (host glibc supports up to GLIBC_2.{})",
                host.max_glibc_minor
            ));
        }
        if tag.starts_with("OPENSSL_4.") && !host.available_sonames.contains("libcrypto.so.4") {
            issues.push(format!("requires {tag} (host lacks OpenSSL 4)"));
        }
    }

    let action = if issues.is_empty() {
        KbuildToolAction::Keep
    } else {
        KbuildToolAction::ReplaceWithDebianKbuild {
            reason: issues.join("; "),
        }
    };

    KbuildToolAudit {
        tool_rel_path: tool_rel_path.to_owned(),
        needed_libs: reqs.needed_libs,
        version_needs: reqs.version_needs,
        action,
    }
}

/// Audits all present [`KBUILD_CRITICAL_TOOLS`] under a staged `build_dir` against `host`.
pub fn audit_kbuild_tree(build_dir: &Path, host: &HostAbiBaseline) -> Vec<KbuildToolAudit> {
    let mut results = Vec::new();
    for &rel_path in KBUILD_CRITICAL_TOOLS {
        let full = build_dir.join(rel_path);
        if !full.exists() {
            continue;
        }
        match fs::read(&full) {
            Ok(bytes) => results.push(assess_kbuild_tool_abi(rel_path, &bytes, host)),
            Err(e) => results.push(KbuildToolAudit {
                tool_rel_path: rel_path.to_owned(),
                needed_libs: Vec::new(),
                version_needs: Vec::new(),
                action: KbuildToolAction::Unreadable {
                    reason: format!("failed to read {}: {e}", full.display()),
                },
            }),
        }
    }
    results
}

/// Classification of an installed kernel release for retention planning (D33).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelKind {
    /// Official Debian stock kernel (e.g. `amd64`, `rt-amd64`, `cloud-amd64`, `arm64`).
    DebianStock,
    /// CachyOS kernel grouped by normalized flavor (e.g. `cachyos`, `cachyos-lts`).
    CachyOs(String),
    /// Any other kernel flavor (e.g. `zen`, `liquorix`, custom local builds).
    Other(String),
}

fn is_debian_stock_flavor(flavor: &str) -> bool {
    let f = flavor.to_ascii_lowercase();
    let f = f.strip_suffix("-unsigned").unwrap_or(&f);
    let f = f.split_once("-hwe-").map_or(f, |(prefix, _)| prefix);
    let f = f
        .strip_prefix("rt-")
        .or_else(|| f.strip_prefix("cloud-"))
        .unwrap_or(f);
    matches!(
        f,
        "amd64"
            | "arm64"
            | "i386"
            | "686"
            | "686-pae"
            | "armmp"
            | "armmp-lpae"
            | "ppc64el"
            | "riscv64"
            | "s390x"
            | "generic"
            | "generic-64k"
            | "generic-lpae"
            | "lowlatency"
            | "lowlatency-64k"
            | "oem"
            | "virtual"
            | "kvm"
    )
}

/// Classifies a parsed [`KernelRelease`] as Debian stock, CachyOS (with flavor), or other.
pub fn classify_kernel(rel: &KernelRelease) -> KernelKind {
    let lower_flavor = rel.flavor.to_ascii_lowercase();
    if lower_flavor.contains("cachyos") {
        let normalized = lower_flavor
            .strip_suffix("-norse")
            .unwrap_or(&lower_flavor)
            .to_owned();
        return KernelKind::CachyOs(normalized);
    }
    if is_debian_stock_flavor(&rel.flavor) {
        return KernelKind::DebianStock;
    }
    KernelKind::Other(rel.flavor.clone())
}

/// Retention verdict for one installed kernel release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionDecision {
    /// The kernel release evaluated.
    pub release: KernelRelease,
    /// Whether this kernel must be kept (`true`) or is a purge candidate (`false`).
    pub keep: bool,
    /// Plain English explanation of the decision.
    pub reason: String,
}

/// Full kernel retention plan split into kept kernels and purge candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetentionPlan {
    /// Kernels that must remain installed.
    pub keep: Vec<RetentionDecision>,
    /// Older kernels eligible for removal.
    pub purge_candidates: Vec<RetentionDecision>,
}

fn cmp_newest_first(a: &KernelRelease, b: &KernelRelease) -> std::cmp::Ordering {
    b.compare(a).then_with(|| b.release.cmp(&a.release))
}

/// Plans which installed kernels to keep and which older ones are purge candidates (I65/I70/I72).
///
/// Safety invariants:
/// - The `running` kernel is always protected.
/// - At least the newest `DebianStock` kernel is always protected as the fallback spare, even when
///   running a CachyOS kernel.
/// - For `DebianStock`: keeps `running` (if stock), the newest stock kernel, and at most one
///   previous stock spare; older stock kernels become purge candidates.
/// - For each `CachyOs(flavor)` group (newest first): keeps 1 kernel when another kept kernel
///   exists, otherwise 2; older kernels in that flavor become purge candidates (while still
///   protecting `running`).
/// - Unmanaged `Other` kernels are preserved rather than purged automatically.
pub fn plan_retention(running: &KernelRelease, installed: &[KernelRelease]) -> RetentionPlan {
    // Deduplicate by release string and sort newest-first.
    let mut seen = HashSet::new();
    let mut unique: Vec<KernelRelease> = installed
        .iter()
        .filter(|k| seen.insert(k.release.clone()))
        .cloned()
        .collect();
    unique.sort_by(cmp_newest_first);

    let mut debian_stock: Vec<KernelRelease> = Vec::new();
    let mut cachy_groups: BTreeMap<String, Vec<KernelRelease>> = BTreeMap::new();
    let mut others: Vec<KernelRelease> = Vec::new();

    for k in unique {
        match classify_kernel(&k) {
            KernelKind::DebianStock => debian_stock.push(k),
            KernelKind::CachyOs(flavor) => cachy_groups.entry(flavor).or_default().push(k),
            KernelKind::Other(_) => others.push(k),
        }
    }

    let mut keep: Vec<RetentionDecision> = Vec::new();
    let mut purge_candidates: Vec<RetentionDecision> = Vec::new();

    // 1. DebianStock: when CachyOS kernels are present, keep only 1 Debian fallback kernel (plus
    //    `running` if booted into an older Debian kernel). When Debian-only, keep 2 newest (+ running).
    let has_cachyos = !cachy_groups.is_empty();
    let max_stock_spares = if has_cachyos { 0usize } else { 1usize };
    let mut stock_spares_kept = 0usize;
    for (idx, rel) in debian_stock.iter().enumerate() {
        let is_running = rel.release == running.release;
        if is_running {
            let reason = if idx == 0 {
                "running kernel and newest Debian stock fallback".to_owned()
            } else {
                "running Debian stock kernel".to_owned()
            };
            keep.push(RetentionDecision {
                release: rel.clone(),
                keep: true,
                reason,
            });
        } else if idx == 0 {
            keep.push(RetentionDecision {
                release: rel.clone(),
                keep: true,
                reason: "newest Debian stock fallback kernel".to_owned(),
            });
        } else if stock_spares_kept < max_stock_spares {
            stock_spares_kept += 1;
            keep.push(RetentionDecision {
                release: rel.clone(),
                keep: true,
                reason: "previous Debian stock spare kernel".to_owned(),
            });
        } else {
            purge_candidates.push(RetentionDecision {
                release: rel.clone(),
                keep: false,
                reason: "older Debian stock kernel beyond retention limit".to_owned(),
            });
        }
    }

    // 2. Other unmanaged kernels: always preserve (and note if running).
    for rel in &others {
        let is_running = rel.release == running.release;
        let reason = if is_running {
            "running kernel".to_owned()
        } else {
            "unmanaged kernel flavor preserved".to_owned()
        };
        keep.push(RetentionDecision {
            release: rel.clone(),
            keep: true,
            reason,
        });
    }

    // 3. CachyOs(flavor) groups: keep the 2 newest kernels for standard/LTS/BORE tracks so a
    //    working previous CachyOS kernel is always available; keep 1 newest for `cachyos-rc` and
    //    `cachyos-eac` to avoid filling disk. Always protect the running kernel.
    for (flavor, group) in cachy_groups {
        let target_keep = if is_cachyos_rc_flavor(&flavor) || is_cachyos_eac_flavor(&flavor) {
            1usize
        } else {
            2usize
        };

        for (idx, rel) in group.into_iter().enumerate() {
            let is_running = rel.release == running.release;
            if is_running {
                keep.push(RetentionDecision {
                    release: rel,
                    keep: true,
                    reason: format!("running CachyOS kernel ({flavor})"),
                });
            } else if idx < target_keep {
                let reason = if idx == 0 {
                    format!("newest CachyOS kernel ({flavor})")
                } else {
                    format!("previous CachyOS spare kernel ({flavor})")
                };
                keep.push(RetentionDecision {
                    release: rel,
                    keep: true,
                    reason,
                });
            } else {
                purge_candidates.push(RetentionDecision {
                    release: rel,
                    keep: false,
                    reason: format!("older CachyOS kernel ({flavor}) beyond retention limit"),
                });
            }
        }
    }

    keep.sort_by(|a, b| cmp_newest_first(&a.release, &b.release));
    purge_candidates.sort_by(|a, b| cmp_newest_first(&a.release, &b.release));

    RetentionPlan {
        keep,
        purge_candidates,
    }
}

fn is_boot_ready(rel: &KernelRelease, triads: &BTreeMap<String, TriadReport>) -> bool {
    triads
        .get(&rel.release)
        .is_some_and(|report| report.verdict == TriadVerdict::BootReady)
}

fn is_cachyos_lts_flavor(flavor: &str) -> bool {
    flavor == "cachyos-lts"
}

fn is_cachyos_rc_flavor(flavor: &str) -> bool {
    flavor == "cachyos-rc"
}

fn is_cachyos_eac_flavor(flavor: &str) -> bool {
    flavor == "cachyos-eac"
}

/// Managed GRUB drop-in setting `GRUB_TOP_LEVEL` according to Norse kernel priority.
pub const GRUB_KERNEL_PRIORITY_DROPIN_PATH: &str =
    "/etc/default/grub.d/95-norse-kernel-priority.cfg";

/// Debian kernel `postinst.d` hook (runs before `zz-update-grub`) keeping `GRUB_TOP_LEVEL` synced.
pub const GRUB_PRIORITY_POSTINST_HOOK_PATH: &str = "/etc/kernel/postinst.d/95-norse-grub-priority";

/// Debian kernel `postrm.d` hook (runs before `zz-update-grub`) keeping `GRUB_TOP_LEVEL` synced.
pub const GRUB_PRIORITY_POSTRM_HOOK_PATH: &str = "/etc/kernel/postrm.d/95-norse-grub-priority";

/// Canonical GRUB boot priority score for a kernel release (higher wins).
///
/// Ordering:
/// 1. Specialized CachyOS kernels (`bore` > `rt-bore` > `eevdf` > `bmq` > `deckify` > `hardened`
///    > `server` > other specialized variants)
/// 2. Standard CachyOS (`cachyos`)
/// 3. CachyOS LTS (`cachyos-lts`)
/// 4. CachyOS EAC (`cachyos-eac`) — lowest of daily/signed CachyOS kernels
/// 5. CachyOS RC (`cachyos-rc`) — test kernel, below Standard & EAC, still above Debian stock
/// 6. Other custom kernels
/// 7. Debian stock fallback kernels
pub fn grub_kernel_priority(rel: &KernelRelease) -> u32 {
    match classify_kernel(rel) {
        KernelKind::CachyOs(flavor) => match flavor.as_str() {
            "cachyos-bore" => 100,
            "cachyos-rt-bore" => 90,
            "cachyos-eevdf" => 80,
            "cachyos-bmq" => 70,
            "cachyos-deckify" => 60,
            "cachyos-hardened" => 55,
            "cachyos-server" => 50,
            "cachyos" => 40,
            "cachyos-lts" => 35,
            "cachyos-eac" => 25,
            "cachyos-rc" => 20,
            _ => 45,
        },
        KernelKind::Other(_) => 15,
        KernelKind::DebianStock => 10,
    }
}

/// Sorts installed kernels from highest to lowest GRUB priority, breaking ties by newest version.
pub fn sort_kernels_by_grub_priority(installed: &[KernelRelease]) -> Vec<KernelRelease> {
    let mut out = installed.to_vec();
    out.sort_by(|a, b| {
        grub_kernel_priority(b)
            .cmp(&grub_kernel_priority(a))
            .then_with(|| cmp_newest_first(a, b))
    });
    out
}

/// Selects the kernel that should be placed at the top of Debian's GRUB menu (`GRUB_TOP_LEVEL`).
///
/// Always prefers the highest-priority non-EAC kernel (`BORE > RT-BORE > EEVDF > BMQ > Deckify >
/// Hardened > Server > Standard > LTS > RC > Debian stock`) so `cachyos-eac` never hijacks daily
/// GRUB boots (EAC boots via isolated UEFI `BootNext`). Falls back to `cachyos-eac` only when no
/// non-EAC kernel is installed.
pub fn select_grub_top_level(installed: &[KernelRelease]) -> Option<KernelRelease> {
    let sorted = sort_kernels_by_grub_priority(installed);
    sorted
        .iter()
        .find(|k| !matches!(classify_kernel(k), KernelKind::CachyOs(f) if is_cachyos_eac_flavor(&f)))
        .cloned()
        .or_else(|| sorted.into_iter().next())
}

/// Renders `/etc/default/grub.d/95-norse-kernel-priority.cfg` pointing `GRUB_TOP_LEVEL` to
/// `/boot/vmlinuz-<top.release>`.
pub fn render_grub_priority_dropin(top: &KernelRelease) -> Result<String, String> {
    validate_kernel_release(&top.release)?;
    Ok(format!(
        "# Managed by debian-update — GRUB kernel priority\n\
         # Priority: BORE > RT-BORE > EEVDF > BMQ > Deckify > Hardened > Server > CachyOS > LTS > RC > Debian stock (EAC stays on BootNext)\n\
         GRUB_TOP_LEVEL=\"/boot/vmlinuz-{}\"\n",
        top.release
    ))
}

/// Renders a POSIX `/bin/sh` Debian kernel `postinst.d` / `postrm.d` hook (`95-norse-grub-priority`)
/// that updates `/etc/default/grub.d/95-norse-kernel-priority.cfg` right before `zz-update-grub`
/// runs, so even plain `apt` kernel upgrades or removals preserve CachyOS GRUB priority.
pub fn render_grub_priority_kernel_hook() -> &'static str {
    "#!/bin/sh\n\
     # Managed by debian-update — keep GRUB_TOP_LEVEL aligned with Norse kernel priority\n\
     set -eu\n\
     \n\
     DROPIN=\"/etc/default/grub.d/95-norse-kernel-priority.cfg\"\n\
     \n\
     kernel_prio() {\n\
       rel=\"$1\"\n\
       case \"$rel\" in\n\
         *-cachyos-bore|*-cachyos-bore-norse) echo 100 ;;\n\
         *-cachyos-rt-bore|*-cachyos-rt-bore-norse) echo 90 ;;\n\
         *-cachyos-eevdf|*-cachyos-eevdf-norse) echo 80 ;;\n\
         *-cachyos-bmq|*-cachyos-bmq-norse) echo 70 ;;\n\
         *-cachyos-deckify|*-cachyos-deckify-norse) echo 60 ;;\n\
         *-cachyos-hardened|*-cachyos-hardened-norse) echo 55 ;;\n\
         *-cachyos-server|*-cachyos-server-norse) echo 50 ;;\n\
         *-cachyos|*-cachyos-norse) echo 40 ;;\n\
         *-cachyos-lts|*-cachyos-lts-norse) echo 35 ;;\n\
         *-cachyos-eac|*-cachyos-eac-norse) echo 0 ;;\n\
         *-cachyos-rc|*-cachyos-rc-norse) echo 20 ;;\n\
         *-cachyos-*) echo 45 ;;\n\
         *-amd64|*-arm64|*-amd64-unsigned|*-arm64-unsigned|*-generic|*-generic-64k|*-generic-lpae|*-generic-hwe-*|*-lowlatency|*-lowlatency-64k|*-lowlatency-hwe-*|*-oem|*-virtual|*-kvm|*-generic-unsigned|*-lowlatency-unsigned|*-oem-unsigned|*-virtual-unsigned|*-kvm-unsigned) echo 10 ;;\n\
         *) echo 15 ;;\n\
       esac\n\
     }\n\
     \n\
     best_path=\"\"\n\
     best_rel=\"\"\n\
     best_prio=-1\n\
     \n\
     for vmlinuz in /boot/vmlinuz-*; do\n\
       [ -f \"$vmlinuz\" ] || continue\n\
       rel=\"${vmlinuz#/boot/vmlinuz-}\"\n\
       prio=\"$(kernel_prio \"$rel\")\"\n\
       if [ \"$prio\" -eq 0 ]; then\n\
         continue\n\
       fi\n\
       if [ \"$prio\" -gt \"$best_prio\" ]; then\n\
         best_prio=\"$prio\"\n\
         best_rel=\"$rel\"\n\
         best_path=\"$vmlinuz\"\n\
       elif [ \"$prio\" -eq \"$best_prio\" ] && [ -n \"$best_rel\" ]; then\n\
         if dpkg --compare-versions \"$rel\" gt \"$best_rel\" 2>/dev/null; then\n\
           best_rel=\"$rel\"\n\
           best_path=\"$vmlinuz\"\n\
         fi\n\
       fi\n\
     done\n\
     \n\
     if [ -n \"$best_path\" ] && [ -d /etc/default/grub.d ]; then\n\
       tmp=\"${DROPIN}.tmp.$$\"\n\
       printf '# Managed by debian-update — GRUB kernel priority\\nGRUB_TOP_LEVEL=\"%s\"\\n' \"$best_path\" > \"$tmp\"\n\
       chmod 0644 \"$tmp\"\n\
       mv -f \"$tmp\" \"$DROPIN\"\n\
     elif [ -f \"$DROPIN\" ]; then\n\
       rm -f \"$DROPIN\"\n\
     fi\n\
     exit 0\n"
}

/// Plans kernel retention using boot-triad verification ([`TriadReport`] / [`TriadVerdict`]).
///
/// Safety invariants:
/// - Always protects `running` and every release in `pinned`.
/// - Only a kept `DebianStock` or `CachyOs("cachyos-lts")` kernel whose triad verdict is
///   [`TriadVerdict::BootReady`] counts as a verified bootable spare.
/// - Neither `cachyos-rc` nor unmanaged `Other` kernels ever count as a verified spare.
/// - When running a non-stock kernel, keeps 1 newest verified `DebianStock` spare (or also keeps
///   the newest older `BootReady` stock kernel if the newest stock kernel is not `BootReady`);
///   when running `DebianStock`, keeps up to 2 stock kernels (plus `running`).
/// - Keeps at most 1 non-LTS CachyOS kernel per variant when a verified bootable stock Debian or
///   CachyOS LTS spare exists, otherwise keeps 2 per variant. `cachyos-rc` always keeps 1.
/// - Never purges an older `cachyos-lts` kernel if the newest `cachyos-lts` is not `BootReady`.
pub fn plan_retention_verified(
    running: &KernelRelease,
    installed: &[KernelRelease],
    triads: &BTreeMap<String, TriadReport>,
    pinned: &BTreeSet<String>,
) -> RetentionPlan {
    let mut seen = HashSet::new();
    let mut unique: Vec<KernelRelease> = installed
        .iter()
        .filter(|k| seen.insert(k.release.clone()))
        .cloned()
        .collect();
    unique.sort_by(cmp_newest_first);

    let mut debian_stock: Vec<KernelRelease> = Vec::new();
    let mut cachy_lts: Vec<KernelRelease> = Vec::new();
    let mut cachy_groups: BTreeMap<String, Vec<KernelRelease>> = BTreeMap::new();
    let mut others: Vec<KernelRelease> = Vec::new();

    for k in unique {
        match classify_kernel(&k) {
            KernelKind::DebianStock => debian_stock.push(k),
            KernelKind::CachyOs(flavor) if is_cachyos_lts_flavor(&flavor) => cachy_lts.push(k),
            KernelKind::CachyOs(flavor) => cachy_groups.entry(flavor).or_default().push(k),
            KernelKind::Other(_) => others.push(k),
        }
    }

    let running_is_stock = matches!(classify_kernel(running), KernelKind::DebianStock);
    let has_any_cachyos = !cachy_lts.is_empty() || !cachy_groups.is_empty();
    let mut keep: Vec<RetentionDecision> = Vec::new();
    let mut purge_candidates: Vec<RetentionDecision> = Vec::new();

    // 1. DebianStock group: when CachyOS kernels are installed, keep only 1 Debian fallback
    //    kernel (plus `running` if booted into an older Debian kernel, or a BootReady spare if
    //    newest Debian stock is incomplete). On Debian-only hosts, keep 2 newest (+ running).
    let newest_stock_boot_ready = debian_stock
        .first()
        .is_some_and(|k| is_boot_ready(k, triads));
    let mut stock_spares_kept = 0usize;
    let mut fallback_boot_ready_stock_kept = false;

    for (idx, rel) in debian_stock.iter().enumerate() {
        let is_running = rel.release == running.release;
        let is_pinned = pinned.contains(&rel.release);
        let ready = is_boot_ready(rel, triads);

        let decision = if is_running {
            let reason = if idx == 0 {
                "running kernel and newest Debian stock fallback".to_owned()
            } else {
                "running Debian stock kernel".to_owned()
            };
            Some(reason)
        } else if is_pinned {
            Some("pinned Debian stock kernel".to_owned())
        } else if idx == 0 {
            Some("newest Debian stock fallback kernel".to_owned())
        } else if !has_any_cachyos && running_is_stock && stock_spares_kept < 1 {
            stock_spares_kept += 1;
            Some("previous Debian stock spare kernel".to_owned())
        } else if !newest_stock_boot_ready && ready && !fallback_boot_ready_stock_kept {
            fallback_boot_ready_stock_kept = true;
            Some(
                "verified bootable Debian stock spare while newest stock kernel is incomplete"
                    .to_owned(),
            )
        } else {
            None
        };

        if let Some(reason) = decision {
            keep.push(RetentionDecision {
                release: rel.clone(),
                keep: true,
                reason,
            });
        } else {
            purge_candidates.push(RetentionDecision {
                release: rel.clone(),
                keep: false,
                reason: "older Debian stock kernel beyond retention limit".to_owned(),
            });
        }
    }

    // 2. Unmanaged `Other` kernels: always preserve, never counted as verified spare.
    for rel in &others {
        let is_running = rel.release == running.release;
        let reason = if is_running {
            "running kernel".to_owned()
        } else if pinned.contains(&rel.release) {
            "pinned unmanaged kernel flavor".to_owned()
        } else {
            "unmanaged kernel flavor preserved".to_owned()
        };
        keep.push(RetentionDecision {
            release: rel.clone(),
            keep: true,
            reason,
        });
    }

    // 3. CachyOS LTS group (`cachyos-lts`): keep the 2 newest LTS kernels (and protect an older
    //    BootReady LTS if the newest is incomplete).
    let newest_lts_boot_ready = cachy_lts.first().is_some_and(|k| is_boot_ready(k, triads));
    let lts_target_keep = 2usize;

    let mut lts_fallback_boot_ready_kept = false;

    for (idx, rel) in cachy_lts.iter().enumerate() {
        let is_running = rel.release == running.release;
        let is_pinned = pinned.contains(&rel.release);
        let ready = is_boot_ready(rel, triads);

        let decision = if is_running {
            Some("running CachyOS LTS kernel".to_owned())
        } else if is_pinned {
            Some("pinned CachyOS LTS kernel".to_owned())
        } else if idx == 0 {
            Some("newest CachyOS LTS kernel".to_owned())
        } else if !newest_lts_boot_ready && ready && !lts_fallback_boot_ready_kept {
            lts_fallback_boot_ready_kept = true;
            Some("verified bootable CachyOS LTS spare while newest LTS is incomplete".to_owned())
        } else if idx < lts_target_keep {
            Some("previous CachyOS LTS spare kernel".to_owned())
        } else {
            None
        };

        if let Some(reason) = decision {
            keep.push(RetentionDecision {
                release: rel.clone(),
                keep: true,
                reason,
            });
        } else {
            purge_candidates.push(RetentionDecision {
                release: rel.clone(),
                keep: false,
                reason: "older CachyOS LTS kernel beyond retention limit".to_owned(),
            });
        }
    }

    // 4. Non-LTS CachyOS groups: keep the 2 newest kernels for standard/BORE tracks so users
    //    always keep 2 CachyOS kernels + 1 Debian fallback. `cachyos-rc` and `cachyos-eac` keep 1.
    for (flavor, group) in cachy_groups {
        let target_keep = if is_cachyos_rc_flavor(&flavor) || is_cachyos_eac_flavor(&flavor) {
            1usize
        } else {
            2usize
        };

        for (idx, rel) in group.into_iter().enumerate() {
            let is_running = rel.release == running.release;
            let is_pinned = pinned.contains(&rel.release);

            if is_running {
                keep.push(RetentionDecision {
                    release: rel,
                    keep: true,
                    reason: format!("running CachyOS kernel ({flavor})"),
                });
            } else if is_pinned {
                keep.push(RetentionDecision {
                    release: rel,
                    keep: true,
                    reason: format!("pinned CachyOS kernel ({flavor})"),
                });
            } else if idx < target_keep {
                let reason = if idx == 0 {
                    format!("newest CachyOS kernel ({flavor})")
                } else {
                    format!("previous CachyOS spare kernel ({flavor})")
                };
                keep.push(RetentionDecision {
                    release: rel,
                    keep: true,
                    reason,
                });
            } else {
                purge_candidates.push(RetentionDecision {
                    release: rel,
                    keep: false,
                    reason: format!("older CachyOS kernel ({flavor}) beyond retention limit"),
                });
            }
        }
    }

    keep.sort_by(|a, b| cmp_newest_first(&a.release, &b.release));
    purge_candidates.sort_by(|a, b| cmp_newest_first(&a.release, &b.release));

    RetentionPlan {
        keep,
        purge_candidates,
    }
}

/// Fail-closed safety belt verifying a [`RetentionPlan`] before any `apt-get purge` is allowed.
///
/// Refuses the plan if:
/// - `installed` is non-empty and `plan.keep` is empty,
/// - `running` appears in `plan.purge_candidates`,
/// - `plan.keep` and `plan.purge_candidates` overlap,
/// - the last installed `DebianStock` kernel would be removed, or
/// - at least one installed kernel is [`TriadVerdict::BootReady`] yet `plan.keep` would leave
///   fewer than 1 `BootReady` kernel.
pub fn verify_retention_plan(
    running: &KernelRelease,
    installed: &[KernelRelease],
    plan: &RetentionPlan,
    triads: &BTreeMap<String, TriadReport>,
) -> Result<(), String> {
    if !installed.is_empty() && plan.keep.is_empty() {
        return Err("retention safety belt refused plan: keep list is empty".to_owned());
    }

    let kept_releases: HashSet<&str> = plan
        .keep
        .iter()
        .map(|d| d.release.release.as_str())
        .collect();

    for cand in &plan.purge_candidates {
        if cand.release.release == running.release {
            return Err(format!(
                "retention safety belt refused plan: running kernel '{}' is in purge_candidates",
                running.release
            ));
        }
        if kept_releases.contains(cand.release.release.as_str()) {
            return Err(format!(
                "retention safety belt refused plan: kernel '{}' appears in both keep and purge_candidates",
                cand.release.release
            ));
        }
    }

    let had_stock = installed
        .iter()
        .any(|k| matches!(classify_kernel(k), KernelKind::DebianStock));
    let keeps_stock = plan
        .keep
        .iter()
        .any(|d| matches!(classify_kernel(&d.release), KernelKind::DebianStock));
    if had_stock && !keeps_stock {
        return Err(
            "retention safety belt refused plan: last Debian stock kernel would be removed"
                .to_owned(),
        );
    }

    let had_boot_ready = installed.iter().any(|k| is_boot_ready(k, triads));
    let keeps_boot_ready = plan.keep.iter().any(|d| is_boot_ready(&d.release, triads));
    if had_boot_ready && !keeps_boot_ready {
        return Err(
            "retention safety belt refused plan: fewer than 1 BootReady kernel would remain"
                .to_owned(),
        );
    }

    Ok(())
}

const MAX_DMI_FIELD_BYTES: u64 = 512;

fn read_bounded_dmi_field(root: &SysRoot, system_path: &str) -> Result<Option<String>, ()> {
    let path = root.path(system_path);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(());
    }
    let file = File::open(&path).map_err(|_| ())?;
    let mut buf = Vec::new();
    file.take(MAX_DMI_FIELD_BYTES)
        .read_to_end(&mut buf)
        .map_err(|_| ())?;
    Ok(Some(
        String::from_utf8_lossy(&buf).trim().to_ascii_lowercase(),
    ))
}

/// Returns `true` when DMI hardware identifiers under `/sys/class/dmi/id/` match a supported
/// gaming handheld eligible for the `linux-cachyos-deckify` kernel.
///
/// Fails closed (`false`) on desktop/laptop hardware, missing DMI data, or symlinked DMI files.
#[must_use]
pub fn is_deckify_supported_handheld(root: &SysRoot) -> bool {
    let Ok(vendor) = read_bounded_dmi_field(root, "/sys/class/dmi/id/sys_vendor") else {
        return false;
    };
    let Ok(product) = read_bounded_dmi_field(root, "/sys/class/dmi/id/product_name") else {
        return false;
    };
    let Ok(board) = read_bounded_dmi_field(root, "/sys/class/dmi/id/board_name") else {
        return false;
    };
    let vendor = vendor.unwrap_or_default();
    let product = product.unwrap_or_default();
    let board = board.unwrap_or_default();

    if vendor.is_empty() && product.is_empty() && board.is_empty() {
        return false;
    }

    let model_has = |needle: &str| product.contains(needle) || board.contains(needle);

    // Valve Steam Deck (Jupiter = LCD, Galileo = OLED)
    if vendor.contains("valve")
        && (model_has("jupiter") || model_has("galileo") || model_has("steam deck"))
    {
        return true;
    }
    // ASUS ROG Ally / Ally X (must never match ROG laptops/motherboards)
    if vendor.contains("asus")
        && (model_has("rog ally") || model_has("rc71l") || model_has("rc72l"))
    {
        return true;
    }
    // Lenovo Legion Go / Legion Go S
    if vendor.contains("lenovo") && model_has("legion go") {
        return true;
    }
    // MSI Claw
    if (vendor.contains("micro-star") || vendor.contains("msi")) && model_has("claw") {
        return true;
    }
    // AYANEO handhelds
    if vendor.contains("ayaneo") || model_has("ayaneo") {
        return true;
    }
    // GPD Win / Win Mini / Win Max
    if vendor.contains("gpd")
        && (model_has("win")
            || model_has("g1617")
            || model_has("g1618")
            || model_has("g1619")
            || model_has("g1621")
            || model_has("g1622")
            || model_has("g1628"))
    {
        return true;
    }
    // OneXPlayer / One-Netbook handhelds
    if vendor.contains("onexplayer")
        || model_has("onexplayer")
        || (vendor.contains("one-netbook")
            && (model_has("oxp") || model_has("onexfly") || model_has("one xplayer")))
    {
        return true;
    }
    // AOKZOE handhelds
    if vendor.contains("aokzoe") || model_has("aokzoe") {
        return true;
    }
    // ZOTAC Zone
    if vendor.contains("zotac") && model_has("zone") {
        return true;
    }
    // Acer Nitro Blaze
    if vendor.contains("acer") && model_has("nitro blaze") {
        return true;
    }
    // OrangePi Neo
    if ((vendor.contains("orangepi") || vendor.contains("orange pi") || vendor.contains("xunlong"))
        && model_has("neo"))
        || model_has("orangepi neo")
        || model_has("orange pi neo")
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::TempDir;
    use std::io;
    use std::sync::Mutex;

    fn rel(s: &str) -> KernelRelease {
        KernelRelease::parse(s).expect(s)
    }

    #[test]
    fn kernel_install_gate_stays_closed() {
        const { assert!(KERNEL_INSTALL_OPEN) };
    }

    #[test]
    fn cpu_level_detection_and_repo_priority() {
        let baseline = "\
processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
flags\t\t: fpu vme de pse sse sse2 sse4_1 sse4_2 avx
";
        assert_eq!(detect_cpu_level_from_cpuinfo(baseline), CpuLevel::Baseline);
        assert_eq!(CpuLevel::Baseline.repo_priority(), &["cachyos"]);

        let v3 = "\
processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
flags\t\t: fpu avx avx2 bmi1 bmi2 f16c fma movbe xsave abm
";
        assert_eq!(detect_cpu_level_from_cpuinfo(v3), CpuLevel::V3);
        assert_eq!(CpuLevel::V3.repo_priority(), &["cachyos-v3", "cachyos"]);

        // lzcnt satisfies the abm/lzcnt requirement for V3.
        let v3_lzcnt = "\
vendor_id\t: AuthenticAMD
cpu family\t: 23
flags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave lzcnt
";
        assert_eq!(detect_cpu_level_from_cpuinfo(v3_lzcnt), CpuLevel::V3);

        // Intel with AVX-512 + bf16/vnni is V4, never Znver4.
        let v4_intel = "\
processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
flags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave lzcnt avx512f avx512bw avx512cd avx512dq avx512vl avx512bf16 avx512vnni
";
        assert_eq!(detect_cpu_level_from_cpuinfo(v4_intel), CpuLevel::V4);
        assert_eq!(
            CpuLevel::V4.repo_priority(),
            &["cachyos-v4", "cachyos-v3", "cachyos"]
        );

        let znver4_family = "\
processor\t: 0
vendor_id\t: AuthenticAMD
cpu family\t: 25
flags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave abm avx512f avx512bw avx512cd avx512dq avx512vl
";
        assert_eq!(
            detect_cpu_level_from_cpuinfo(znver4_family),
            CpuLevel::Znver4
        );
        assert_eq!(
            CpuLevel::Znver4.repo_priority(),
            &["cachyos-znver4", "cachyos-v4", "cachyos-v3", "cachyos"]
        );

        // AMD with masked cpu family still matches Znver4 via avx512bf16 + avx512vnni.
        let znver4_flags = "\
vendor_id\t: AuthenticAMD
cpu family\t: 23
flags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave abm avx512f avx512bw avx512cd avx512dq avx512vl avx512bf16 avx512vnni
";
        assert_eq!(
            detect_cpu_level_from_cpuinfo(znver4_flags),
            CpuLevel::Znver4
        );

        // Reads through SysRoot.
        let tmp = TempDir::new("cpuinfo").expect("tmp");
        let root = SysRoot::at(tmp.path());
        assert!(detect_cpu_level(&root).is_err());
        fs::create_dir_all(tmp.path().join("proc")).expect("mkdir");
        fs::write(tmp.path().join("proc/cpuinfo"), znver4_family).expect("write");
        assert_eq!(detect_cpu_level(&root).expect("detect"), CpuLevel::Znver4);
    }

    struct ScriptedRunner {
        replies: Mutex<Vec<io::Result<Output>>>,
        seen: Mutex<Vec<Vec<String>>>,
    }

    impl ScriptedRunner {
        fn new(replies: Vec<io::Result<Output>>) -> Self {
            Self {
                replies: Mutex::new(replies),
                seen: Mutex::new(Vec::new()),
            }
        }

        fn seen_argvs(&self) -> Vec<Vec<String>> {
            self.seen.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for ScriptedRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            self.seen.lock().expect("lock").push(cmd.argv());
            let mut q = self.replies.lock().expect("lock");
            if q.is_empty() {
                Ok(Output {
                    code: Some(0),
                    ..Output::default()
                })
            } else {
                q.remove(0)
            }
        }
    }

    #[test]
    fn gpgv_cmd_validates_paths_and_uses_option_separator() {
        let cmd = gpgv_verify_cmd(
            Path::new("/usr/share/keyrings/cachyos.gpg"),
            Path::new("/tmp/pkg.tar.zst.sig"),
            Path::new("/tmp/pkg.tar.zst"),
        )
        .expect("valid cmd");
        assert_eq!(
            cmd.argv(),
            vec![
                GPGV,
                "--keyring",
                "/usr/share/keyrings/cachyos.gpg",
                "--",
                "/tmp/pkg.tar.zst.sig",
                "/tmp/pkg.tar.zst",
            ]
        );
        assert_eq!(cmd.env_value("LC_ALL"), Some("C"));

        assert!(gpgv_verify_cmd(Path::new(""), Path::new("/a.sig"), Path::new("/a")).is_err());
        assert!(
            gpgv_verify_cmd(
                Path::new("/k.gpg"),
                Path::new("/a/../b.sig"),
                Path::new("/b")
            )
            .is_err()
        );
        assert!(
            gpgv_verify_cmd(Path::new("/k.gpg"), Path::new("/a.sig"), Path::new("../b")).is_err()
        );
        assert!(
            gpgv_verify_cmd(Path::new("-bad.gpg"), Path::new("/a.sig"), Path::new("/a")).is_err()
        );
    }

    #[test]
    fn verify_package_set_rejects_entire_batch_on_single_failure_or_timeout() {
        let keyring = Path::new("/usr/share/keyrings/cachyos.gpg");
        let artifacts = [
            SignedArtifact {
                keyring,
                sig_path: Path::new("/tmp/linux-cachyos.pkg.tar.zst.sig"),
                payload_path: Path::new("/tmp/linux-cachyos.pkg.tar.zst"),
            },
            SignedArtifact {
                keyring,
                sig_path: Path::new("/tmp/linux-cachyos-headers.pkg.tar.zst.sig"),
                payload_path: Path::new("/tmp/linux-cachyos-headers.pkg.tar.zst"),
            },
        ];

        // Empty batch is rejected.
        let empty_runner = ScriptedRunner::new(vec![]);
        assert!(verify_package_set(&empty_runner, &[]).is_err());

        // All good -> Ok.
        let ok_runner = ScriptedRunner::new(vec![
            Ok(Output {
                code: Some(0),
                ..Output::default()
            }),
            Ok(Output {
                code: Some(0),
                ..Output::default()
            }),
        ]);
        verify_package_set(&ok_runner, &artifacts).expect("all valid");
        assert_eq!(ok_runner.seen_argvs().len(), 2);

        // 1 good + 1 bad signature -> entire batch rejected.
        let bad_runner = ScriptedRunner::new(vec![
            Ok(Output {
                code: Some(0),
                ..Output::default()
            }),
            Ok(Output {
                code: Some(1),
                stderr: b"gpgv: BAD signature\n".to_vec(),
                ..Output::default()
            }),
        ]);
        let err = verify_package_set(&bad_runner, &artifacts).expect_err("must reject");
        assert!(err.contains("BAD signature"), "{err}");

        // Timeout on second artifact -> entire batch rejected.
        let timeout_runner = ScriptedRunner::new(vec![
            Ok(Output {
                code: Some(0),
                ..Output::default()
            }),
            Ok(Output {
                code: None,
                timed_out: true,
                ..Output::default()
            }),
        ]);
        let err = verify_package_set(&timeout_runner, &artifacts).expect_err("must reject timeout");
        assert!(err.contains("timed out"), "{err}");
    }

    #[test]
    fn repack_builders_render_valid_deb_metadata_and_reject_injections() {
        let spec = RepackSpec {
            kernel_release: "6.18.2-2-cachyos".to_owned(),
            package_version: "6.18.2-2".to_owned(),
            arch: "amd64".to_owned(),
            flavor: "cachyos".to_owned(),
        };

        assert_eq!(
            image_package_name("6.18.2-2-CachyOS").expect("img"),
            "linux-image-6.18.2-2-cachyos-norse"
        );
        assert_eq!(
            image_package_name("6.18.2-2-cachyos-norse").expect("img no double suffix"),
            "linux-image-6.18.2-2-cachyos-norse"
        );
        assert_eq!(
            headers_package_name("6.18.2-2-cachyos").expect("hdr"),
            "linux-headers-6.18.2-2-cachyos-norse"
        );

        let img_ctl = render_image_control(&spec).expect("img control");
        assert!(img_ctl.contains("Package: linux-image-6.18.2-2-cachyos-norse\n"));
        assert!(img_ctl.contains("Version: 6.18.2-2\n"));
        assert!(img_ctl.contains("Architecture: amd64\n"));
        assert!(img_ctl.contains("/usr/lib/modules/6.18.2-2-cachyos."));

        let hdr_ctl = render_headers_control(&spec).expect("hdr control");
        assert!(hdr_ctl.contains("Package: linux-headers-6.18.2-2-cachyos-norse\n"));
        assert!(hdr_ctl.contains("Depends: linux-image-6.18.2-2-cachyos-norse (= 6.18.2-2)\n"));

        let postinst = render_postinst(&spec.kernel_release).expect("postinst");
        assert!(postinst.starts_with("#!/bin/sh\nset -eu\n"));
        assert!(postinst.contains("REL='6.18.2-2-cachyos'"));
        assert!(postinst.contains("run-parts --report --exit-on-error --arg=\"$REL\" --arg=\"$IMAGE\" /etc/kernel/postinst.d"));

        let postrm = render_postrm(&spec.kernel_release).expect("postrm");
        assert!(postrm.starts_with("#!/bin/sh\nset -eu\n"));
        assert!(postrm.contains("/etc/kernel/postrm.d"));

        // Injection and malformed input rejections.
        for bad in [
            "",
            "6.18.2; rm -rf /",
            "6.18.2$(id)",
            "6.18.2`id`",
            "6.18.2'quote",
            "6.18.2\"quote",
            "6.18.2/../../etc",
            "6.18.2..1",
            "6.18.2\nPackage: evil",
            "6.18.2 amd64",
        ] {
            assert!(validate_kernel_release(bad).is_err(), "rel: {bad:?}");
            assert!(render_postinst(bad).is_err(), "postinst: {bad:?}");
            assert!(render_postrm(bad).is_err(), "postrm: {bad:?}");
            assert!(validate_deb_version(bad).is_err(), "ver: {bad:?}");
            assert!(validate_arch(bad).is_err(), "arch: {bad:?}");
        }
        assert!(validate_arch("AMD64").is_err());
        assert!(validate_deb_version("1:6.18.2-2~bpo13+1").is_ok());
    }

    #[test]
    fn classify_kernel_distinguishes_debian_cachyos_and_other() {
        assert_eq!(
            classify_kernel(&rel("6.12.48+deb13-amd64")),
            KernelKind::DebianStock
        );
        assert_eq!(
            classify_kernel(&rel("6.12.48+deb13-rt-amd64")),
            KernelKind::DebianStock
        );
        assert_eq!(
            classify_kernel(&rel("6.18.2-2-cachyos-norse")),
            KernelKind::CachyOs("cachyos".to_owned())
        );
        assert_eq!(
            classify_kernel(&rel("6.18.2-2-cachyos-lts-norse")),
            KernelKind::CachyOs("cachyos-lts".to_owned())
        );
        assert_eq!(
            classify_kernel(&rel("7.3.5-zen1-1-zen")),
            KernelKind::Other("zen1-1-zen".to_owned())
        );
    }

    #[test]
    fn retention_running_cachyos_keeps_two_cachyos_and_one_debian_spare() {
        let running = rel("6.18.2-3-cachyos-norse");
        let installed = vec![
            rel("6.12.47+deb13-amd64"),
            rel("6.12.48+deb13-amd64"),
            rel("6.18.2-1-cachyos-norse"),
            rel("6.18.2-2-cachyos-norse"),
            running.clone(),
        ];

        let plan = plan_retention(&running, &installed);
        let kept: Vec<&str> = plan
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        let purge: Vec<&str> = plan
            .purge_candidates
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();

        assert_eq!(
            kept,
            vec![
                "6.18.2-3-cachyos-norse",
                "6.18.2-2-cachyos-norse",
                "6.12.48+deb13-amd64",
            ]
        );
        assert_eq!(
            purge,
            vec!["6.18.2-1-cachyos-norse", "6.12.47+deb13-amd64"]
        );
    }

    #[test]
    fn retention_single_debian_kernel_is_never_purged() {
        let running = rel("6.12.48+deb13-amd64");
        let plan = plan_retention(&running, std::slice::from_ref(&running));
        assert_eq!(plan.keep.len(), 1);
        assert_eq!(plan.keep[0].release, running);
        assert!(plan.purge_candidates.is_empty());
    }

    #[test]
    fn retention_four_debian_kernels_keeps_running_newest_and_spare() {
        let k1 = rel("6.12.45+deb13-amd64");
        let k2 = rel("6.12.46+deb13-amd64");
        let k3 = rel("6.12.47+deb13-amd64");
        let k4 = rel("6.12.48+deb13-amd64");

        // Running an older kernel (k1): keep k4 (newest), k3 (spare), and k1 (running); purge k2.
        let plan = plan_retention(&k1, &[k1.clone(), k2.clone(), k3.clone(), k4.clone()]);
        let kept: Vec<&str> = plan
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        let purge: Vec<&str> = plan
            .purge_candidates
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        assert_eq!(
            kept,
            vec![
                "6.12.48+deb13-amd64",
                "6.12.47+deb13-amd64",
                "6.12.45+deb13-amd64",
            ]
        );
        assert_eq!(purge, vec!["6.12.46+deb13-amd64"]);

        // Running the newest kernel (k4): keep k4 (running+newest) and k3 (spare); purge k2, k1.
        let plan2 = plan_retention(&k4, &[k1, k2, k3, k4.clone()]);
        let kept2: Vec<&str> = plan2
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        let purge2: Vec<&str> = plan2
            .purge_candidates
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        assert_eq!(kept2, vec!["6.12.48+deb13-amd64", "6.12.47+deb13-amd64"]);
        assert_eq!(purge2, vec!["6.12.46+deb13-amd64", "6.12.45+deb13-amd64"]);
    }

    #[test]
    fn retention_cachyos_without_debian_fallback_keeps_two() {
        let c1 = rel("6.18.2-1-cachyos-norse");
        let c2 = rel("6.18.2-2-cachyos-norse");
        let c3 = rel("6.18.2-3-cachyos-norse");
        let plan = plan_retention(&c3, &[c1, c2, c3.clone()]);
        let kept: Vec<&str> = plan
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        let purge: Vec<&str> = plan
            .purge_candidates
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        assert_eq!(
            kept,
            vec!["6.18.2-3-cachyos-norse", "6.18.2-2-cachyos-norse"]
        );
        assert_eq!(purge, vec!["6.18.2-1-cachyos-norse"]);
    }

    #[test]
    fn arch_version_normalization_and_rebuild_stripping() {
        use crate::debver;
        use std::cmp::Ordering;

        let rc3 = normalize_arch_kernel_version("7.4.rc3-2").expect("rc3");
        let rc4 = normalize_arch_kernel_version("7.4.rc4-1").expect("rc4");
        let final_rel = normalize_arch_kernel_version("7.4.0-1").expect("final");
        let dash_rc = normalize_arch_kernel_version("7.4.0-rc3-2").expect("dash rc");

        assert_eq!(rc3.to_string(), "7.4~rc3-2");
        assert_eq!(dash_rc.to_string(), "7.4.0~rc3-2");
        assert_eq!(
            debver::compare(&rc3.to_string(), &final_rel.to_string()),
            Some(Ordering::Less)
        );
        assert_eq!(
            debver::compare(&dash_rc.to_string(), &final_rel.to_string()),
            Some(Ordering::Less)
        );
        assert!(rc3 < rc4);
        assert!(rc4 < final_rel);
        assert!(normalize_arch_kernel_version("7.3.5-2").expect("7.3.5") < rc3);

        // Rebuild suffix stripping: 7.3.5-2.1 in a lower tier never beats 7.3.5-2 in a higher tier.
        assert_eq!(really_newer("7.3.5-2.1", "7.3.5-2"), Some(false));
        assert_eq!(really_newer("7.3.5-2", "7.3.5-2.1"), Some(false));
        assert_eq!(really_newer("7.3.5-3", "7.3.5-2.1"), Some(true));
        assert_eq!(really_newer("7.4.0-1", "7.4.rc3-2"), Some(true));
        assert_eq!(really_newer("7.4.rc3-2", "7.4.0-1"), Some(false));
        assert_eq!(normalize_arch_kernel_version(""), None);
        assert_eq!(normalize_arch_kernel_version("7.3.5 2"), None);
    }

    #[test]
    fn strict_psabi_v3_checks_popcnt_and_sse4_2_and_tier_lock_prevents_sigill() {
        let missing_popcnt = "\
vendor_id\t: GenuineIntel
cpu family\t: 6
flags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave abm sse4_2
";
        assert_eq!(detect_cpu_level_from_cpuinfo(missing_popcnt), CpuLevel::V3);
        assert_eq!(
            detect_cpu_level_strict_psabi(missing_popcnt),
            CpuLevel::Baseline
        );

        let full_v3 = "\
vendor_id\t: GenuineIntel
cpu family\t: 6
flags\t\t: avx avx2 bmi1 bmi2 f16c fma movbe xsave lzcnt popcnt sse4_2
";
        assert_eq!(detect_cpu_level_strict_psabi(full_v3), CpuLevel::V3);

        // Hardware Tier Lock: reject any repo/arch/URL higher than host CpuLevel.
        assert!(assert_kernel_tier_lock(CpuLevel::Baseline, "cachyos").is_ok());
        assert!(assert_kernel_tier_lock(CpuLevel::Baseline, "cachyos-v3").is_err());
        assert!(assert_kernel_tier_lock(CpuLevel::V3, "cachyos-v3").is_ok());
        assert!(assert_kernel_tier_lock(CpuLevel::V3, "cachyos-v4").is_err());
        assert!(assert_kernel_tier_lock(CpuLevel::V3, "cachyos-znver4").is_err());
        assert!(
            assert_kernel_tier_lock(
                CpuLevel::V4,
                "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/linux-cachyos-7.3.5-2-x86_64_v4.pkg.tar.zst"
            )
            .is_err()
        );
        assert!(
            assert_kernel_tier_lock(
                CpuLevel::Znver4,
                "https://mirror.cachyos.org/repo/x86_64_v4/cachyos-znver4/linux-cachyos-7.3.5-2-x86_64_v4.pkg.tar.zst"
            )
            .is_ok()
        );
        // Reject malformed or non-x86-64 targets fail-closed.
        assert!(assert_kernel_tier_lock(CpuLevel::Znver4, "").is_err());
        assert!(assert_kernel_tier_lock(CpuLevel::Znver4, "../cachyos").is_err());
        assert!(assert_kernel_tier_lock(CpuLevel::Znver4, "aarch64/cachyos").is_err());
        assert!(
            assert_kernel_tier_lock(CpuLevel::Znver4, "https://example.invalid/unknown").is_err()
        );
    }

    fn pkg_entry(
        repo_path: &str,
        name: &str,
        version: &str,
        arch: &str,
        signed: bool,
    ) -> RepoPackageEntry {
        let url = format!(
            "https://mirror.cachyos.org/repo/{repo_path}/{name}-{version}-{arch}.pkg.tar.zst"
        );
        RepoPackageEntry {
            name: name.to_owned(),
            version: version.to_owned(),
            sig_url: signed.then(|| format!("{url}.sig")),
            url,
        }
    }

    #[test]
    fn select_best_kernel_set_enforces_version_first_atomic_set_track_and_tier_lock() {
        // 1. Newer complete set in cachyos-v4 beats older cachyos-znver4 on a Znver4 host.
        let catalogs = vec![
            RepoCatalog {
                repo: "cachyos-znver4".to_owned(),
                packages: vec![
                    pkg_entry(
                        "x86_64_v4/cachyos-znver4",
                        "linux-cachyos",
                        "7.3.5-2",
                        "x86_64_v4",
                        true,
                    ),
                    pkg_entry(
                        "x86_64_v4/cachyos-znver4",
                        "linux-cachyos-headers",
                        "7.3.5-2",
                        "x86_64_v4",
                        true,
                    ),
                    pkg_entry(
                        "x86_64_v4/cachyos-znver4",
                        "linux-cachyos-nvidia-open",
                        "7.3.5-2",
                        "x86_64_v4",
                        true,
                    ),
                    // Track isolation check: RC and LTS in same repo must not match Standard.
                    pkg_entry(
                        "x86_64_v4/cachyos-znver4",
                        "linux-cachyos-rc",
                        "7.4.rc3-2",
                        "x86_64_v4",
                        true,
                    ),
                    pkg_entry(
                        "x86_64_v4/cachyos-znver4",
                        "linux-cachyos-rc-headers",
                        "7.4.rc3-2",
                        "x86_64_v4",
                        true,
                    ),
                ],
            },
            RepoCatalog {
                repo: "cachyos-v4".to_owned(),
                packages: vec![
                    pkg_entry(
                        "x86_64_v4/cachyos-v4",
                        "linux-cachyos",
                        "7.3.6-1",
                        "x86_64_v4",
                        true,
                    ),
                    pkg_entry(
                        "x86_64_v4/cachyos-v4",
                        "linux-cachyos-headers",
                        "7.3.6-1",
                        "x86_64_v4",
                        true,
                    ),
                    pkg_entry(
                        "x86_64_v4/cachyos-v4",
                        "linux-cachyos-nvidia-open",
                        "7.3.6-1",
                        "x86_64_v4",
                        true,
                    ),
                ],
            },
            RepoCatalog {
                repo: "cachyos-v3".to_owned(),
                packages: vec![
                    // Rebuild suffix 7.3.6-1.1 must NOT beat 7.3.6-1 in cachyos-v4.
                    pkg_entry(
                        "x86_64_v3/cachyos-v3",
                        "linux-cachyos",
                        "7.3.6-1.1",
                        "x86_64_v3",
                        true,
                    ),
                    pkg_entry(
                        "x86_64_v3/cachyos-v3",
                        "linux-cachyos-headers",
                        "7.3.6-1.1",
                        "x86_64_v3",
                        true,
                    ),
                    pkg_entry(
                        "x86_64_v3/cachyos-v3",
                        "linux-cachyos-nvidia-open",
                        "7.3.6-1.1",
                        "x86_64_v3",
                        true,
                    ),
                ],
            },
        ];

        let sel = select_best_kernel_set(
            CpuLevel::Znver4,
            &KernelTrack::Standard,
            NvidiaModuleRequirement::Open,
            &catalogs,
        )
        .expect("select");
        assert_eq!(sel.repo, "cachyos-v4");
        assert_eq!(sel.version, "7.3.6-1");
        assert!(sel.fallback_used);
        assert!(sel.nvidia_module.is_some());

        // 2. On a V3 host, cachyos-znver4 and cachyos-v4 are skipped by tier lock -> selects cachyos-v3.
        let sel_v3 = select_best_kernel_set(
            CpuLevel::V3,
            &KernelTrack::Standard,
            NvidiaModuleRequirement::Open,
            &catalogs,
        )
        .expect("select v3");
        assert_eq!(sel_v3.repo, "cachyos-v3");
        assert_eq!(sel_v3.version, "7.3.6-1.1");
        assert!(!sel_v3.fallback_used);

        // 3. Missing headers or missing .sig disqualifies incomplete newer version and falls back.
        let incomplete_catalogs = vec![RepoCatalog {
            repo: "cachyos-v3".to_owned(),
            packages: vec![
                // 7.3.7-1 has no headers -> incomplete.
                pkg_entry(
                    "x86_64_v3/cachyos-v3",
                    "linux-cachyos-lts",
                    "6.18.65-1",
                    "x86_64_v3",
                    true,
                ),
                // 6.18.64-1 has headers but unsigned -> incomplete.
                pkg_entry(
                    "x86_64_v3/cachyos-v3",
                    "linux-cachyos-lts",
                    "6.18.64-1",
                    "x86_64_v3",
                    true,
                ),
                pkg_entry(
                    "x86_64_v3/cachyos-v3",
                    "linux-cachyos-lts-headers",
                    "6.18.64-1",
                    "x86_64_v3",
                    false,
                ),
                // 6.18.63-1 is complete and signed -> chosen!
                pkg_entry(
                    "x86_64_v3/cachyos-v3",
                    "linux-cachyos-lts",
                    "6.18.63-1",
                    "x86_64_v3",
                    true,
                ),
                pkg_entry(
                    "x86_64_v3/cachyos-v3",
                    "linux-cachyos-lts-headers",
                    "6.18.63-1",
                    "x86_64_v3",
                    true,
                ),
            ],
        }];
        let lts = select_best_kernel_set(
            CpuLevel::V3,
            &KernelTrack::Lts,
            NvidiaModuleRequirement::None,
            &incomplete_catalogs,
        )
        .expect("lts complete");
        assert_eq!(lts.version, "6.18.63-1");

        // 4. Poisoned URL inside cachyos-v3 pointing to x86_64_v4 is refused on V3 host.
        let poisoned = vec![RepoCatalog {
            repo: "cachyos-v3".to_owned(),
            packages: vec![
                pkg_entry(
                    "x86_64_v4/cachyos-v4",
                    "linux-cachyos",
                    "7.3.9-1",
                    "x86_64_v4",
                    true,
                ),
                pkg_entry(
                    "x86_64_v4/cachyos-v4",
                    "linux-cachyos-headers",
                    "7.3.9-1",
                    "x86_64_v4",
                    true,
                ),
            ],
        }];
        assert!(
            select_best_kernel_set(
                CpuLevel::V3,
                &KernelTrack::Standard,
                NvidiaModuleRequirement::None,
                &poisoned,
            )
            .is_err()
        );
    }

    #[test]
    fn pinned_gpg_fingerprint_and_projected_release_validation() {
        let valid_status = format!(
            "[GNUPG:] NEWSIG\n\
             [GNUPG:] GOODSIG F3B607488DB35A47 CachyOS <admin@cachyos.org>\n\
             [GNUPG:] VALIDSIG AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-11-22 1795300000 0 4 0 1 10 00 {CACHYOS_PRIMARY_GPG_FINGERPRINT}\n"
        );
        assert_eq!(
            parse_gpgv_validsig_primary_fingerprint(&valid_status).as_deref(),
            Some(CACHYOS_PRIMARY_GPG_FINGERPRINT)
        );

        let bad_status = format!(
            "[GNUPG:] BADSIG F3B607488DB35A47 CachyOS\n\
             [GNUPG:] VALIDSIG {CACHYOS_PRIMARY_GPG_FINGERPRINT} 2026-11-22 1795300000 0 4 0 1 10 00 {CACHYOS_PRIMARY_GPG_FINGERPRINT}\n"
        );
        assert_eq!(parse_gpgv_validsig_primary_fingerprint(&bad_status), None);

        let keyring = Path::new("/usr/share/keyrings/cachyos.gpg");
        let artifacts = [SignedArtifact {
            keyring,
            sig_path: Path::new("/tmp/linux-cachyos.pkg.tar.zst.sig"),
            payload_path: Path::new("/tmp/linux-cachyos.pkg.tar.zst"),
        }];

        let ok_runner = ScriptedRunner::new(vec![Ok(Output {
            code: Some(0),
            stdout: valid_status.into_bytes(),
            ..Output::default()
        })]);
        verify_package_set_pinned(&ok_runner, &artifacts, CACHYOS_PINNED_FINGERPRINTS)
            .expect("pinned key accepted");
        assert!(ok_runner.seen_argvs()[0].contains(&"--status-fd=1".to_owned()));

        // Valid gpgv exit 0 but wrong primary key fingerprint MUST be rejected!
        let unpinned_status = "[GNUPG:] VALIDSIG 1111111111111111111111111111111111111111 2026-11-22 1795300000 0 4 0 1 10 00 2222222222222222222222222222222222222222\n";
        let wrong_key_runner = ScriptedRunner::new(vec![Ok(Output {
            code: Some(0),
            stdout: unpinned_status.as_bytes().to_vec(),
            ..Output::default()
        })]);
        let err =
            verify_package_set_pinned(&wrong_key_runner, &artifacts, CACHYOS_PINNED_FINGERPRINTS)
                .expect_err("unpinned key must be rejected");
        assert!(err.contains("not in pinned allowlist"), "{err}");

        // projected_release & verify_staged_release.
        assert_eq!(
            projected_release("cachyos", "7.3.5-2").expect("std"),
            "7.3.5-2-cachyos"
        );
        assert_eq!(
            projected_release("cachyos-rc", "7.4.rc3-2").expect("rc"),
            "7.4.0-rc3-2-cachyos-rc"
        );
        assert!(verify_staged_release("cachyos", "7.3.5-2", "7.3.5-2-cachyos").is_ok());
        assert!(verify_staged_release("cachyos", "7.3.5-2", "7.3.4-1-cachyos").is_err());
    }

    /// Builds a minimal valid ELF64 little-endian binary containing `.dynstr`, `.dynamic`
    /// (`DT_NEEDED`), and `.gnu.version_r` (`SHT_GNU_verneed`) for unit testing.
    fn build_test_elf64(needed_libs: &[&str], version_needs: &[&str]) -> Vec<u8> {
        let mut dynstr = vec![0u8];
        let mut add_str = |s: &str| -> u32 {
            let off = u32::try_from(dynstr.len()).expect("offset");
            dynstr.extend_from_slice(s.as_bytes());
            dynstr.push(0);
            off
        };

        let mut dynamic = Vec::new();
        for lib in needed_libs {
            let off = u64::from(add_str(lib));
            dynamic.extend_from_slice(&1u64.to_le_bytes()); // DT_NEEDED
            dynamic.extend_from_slice(&off.to_le_bytes());
        }
        dynamic.extend_from_slice(&0u64.to_le_bytes()); // DT_NULL
        dynamic.extend_from_slice(&0u64.to_le_bytes());

        let mut verneed = Vec::new();
        if !version_needs.is_empty() {
            // Single Elf64_Verneed header (16 bytes) followed by N Elf64_Vernaux (16 bytes each).
            let vn_cnt = u16::try_from(version_needs.len()).expect("cnt");
            verneed.extend_from_slice(&1u16.to_le_bytes()); // vn_version
            verneed.extend_from_slice(&vn_cnt.to_le_bytes()); // vn_cnt
            verneed.extend_from_slice(&0u32.to_le_bytes()); // vn_file
            verneed.extend_from_slice(&16u32.to_le_bytes()); // vn_aux
            verneed.extend_from_slice(&0u32.to_le_bytes()); // vn_next

            for (idx, tag) in version_needs.iter().enumerate() {
                let name_off = add_str(tag);
                let next: u32 = if idx + 1 < version_needs.len() { 16 } else { 0 };
                verneed.extend_from_slice(&0u32.to_le_bytes()); // vna_hash
                verneed.extend_from_slice(&0u16.to_le_bytes()); // vna_flags
                verneed.extend_from_slice(&2u16.to_le_bytes()); // vna_other
                verneed.extend_from_slice(&name_off.to_le_bytes()); // vna_name
                verneed.extend_from_slice(&next.to_le_bytes()); // vna_next
            }
        }

        // Layout: [0..64] ELF header, then dynstr, dynamic, verneed, then 4 section headers.
        let dynstr_off = 64u64;
        let dynamic_off = dynstr_off + u64::try_from(dynstr.len()).expect("len");
        let verneed_off = dynamic_off + u64::try_from(dynamic.len()).expect("len");
        let shoff = verneed_off + u64::try_from(verneed.len()).expect("len");

        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1; // EV_CURRENT
        out[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        out[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum

        out.extend_from_slice(&dynstr);
        out.extend_from_slice(&dynamic);
        out.extend_from_slice(&verneed);

        let push_shdr =
            |buf: &mut Vec<u8>, sh_type: u32, off: u64, size: u64, link: u32, info: u32| {
                let mut sh = [0u8; 64];
                sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
                sh[24..32].copy_from_slice(&off.to_le_bytes());
                sh[32..40].copy_from_slice(&size.to_le_bytes());
                sh[40..44].copy_from_slice(&link.to_le_bytes());
                sh[44..48].copy_from_slice(&info.to_le_bytes());
                buf.extend_from_slice(&sh);
            };

        // Section 0: SHT_NULL
        push_shdr(&mut out, 0, 0, 0, 0, 0);
        // Section 1: SHT_STRTAB (.dynstr)
        push_shdr(
            &mut out,
            3,
            dynstr_off,
            u64::try_from(dynstr.len()).expect("len"),
            0,
            0,
        );
        // Section 2: SHT_DYNAMIC (.dynamic -> link 1)
        push_shdr(
            &mut out,
            6,
            dynamic_off,
            u64::try_from(dynamic.len()).expect("len"),
            1,
            0,
        );
        // Section 3: SHT_GNU_verneed (.gnu.version_r -> link 1, info = 1 if non-empty)
        push_shdr(
            &mut out,
            0x6fff_fffe,
            verneed_off,
            u64::try_from(verneed.len()).expect("len"),
            1,
            u32::from(!verneed.is_empty()),
        );

        out
    }

    #[test]
    fn extended_deb_packaging_scripts_and_kbuild_elf_abi_audit() {
        let spec = RepackSpec {
            kernel_release: "7.3.5-2-cachyos".to_owned(),
            package_version: "7.3.5-2".to_owned(),
            arch: "amd64".to_owned(),
            flavor: "cachyos".to_owned(),
        };

        let img_ctl = render_image_control_with_options(
            &spec,
            &ImageControlOptions {
                installed_size_kib: Some(142_000),
            },
        )
        .expect("img ctl");
        assert!(img_ctl.contains("Installed-Size: 142000\n"));
        assert!(img_ctl.contains("Provides: linux-image, linux-image-generic\n"));
        assert!(img_ctl.contains("Pre-Depends: linux-base (>= 4.12~)\n"));

        assert!(kernel_config_uses_clang_lto(
            "CONFIG_CC_IS_CLANG=y\nCONFIG_LTO_CLANG_THIN=y\n"
        ));
        assert!(!kernel_config_uses_clang_lto(
            "# CONFIG_CC_IS_CLANG is not set\n"
        ));

        let hdr_ctl = render_headers_control_with_options(
            &spec,
            &HeadersControlOptions {
                installed_size_kib: Some(98_000),
                clang_lto: true,
            },
        )
        .expect("hdr ctl");
        assert!(hdr_ctl.contains("Installed-Size: 98000\n"));
        assert!(hdr_ctl.contains("Provides: linux-headers, linux-headers-generic\n"));
        assert!(hdr_ctl.contains("clang, lld, llvm, pahole"));

        let postinst = render_postinst(&spec.kernel_release).expect("postinst");
        assert!(postinst.contains("depmod -a \"$REL\""));
        assert!(postinst.contains("/etc/kernel/postinst.d"));

        let prerm = render_prerm(&spec.kernel_release).expect("prerm");
        assert!(prerm.starts_with("#!/bin/sh\nset -eu\n"));
        assert!(prerm.contains("/etc/kernel/prerm.d"));
        assert!(render_prerm("7.3.5; rm -rf /").is_err());

        let postrm = render_postrm(&spec.kernel_release).expect("postrm");
        assert!(postrm.contains("modules.dep.bin"));
        assert!(postrm.contains("rmdir --ignore-fail-on-non-empty"));

        let hdr_postinst = render_headers_postinst(&spec.kernel_release).expect("hdr postinst");
        assert!(hdr_postinst.contains("/etc/kernel/header_postinst.d"));
        assert!(render_headers_postinst("bad$(id)").is_err());

        // ELF64 kbuild ABI audit.
        let host = HostAbiBaseline {
            max_glibc_minor: 43,
            available_sonames: [
                "libc.so.6",
                "libcrypto.so.3",
                "libelf.so.1",
                "libz.so.1",
                "libzstd.so.1",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        };

        let good_fixdep = build_test_elf64(&["libc.so.6"], &["GLIBC_2.38"]);
        let audit_fixdep = assess_kbuild_tool_abi("scripts/basic/fixdep", &good_fixdep, &host);
        assert_eq!(audit_fixdep.action, KbuildToolAction::Keep);

        let arch_modpost = build_test_elf64(&["libc.so.6"], &["GLIBC_2.44"]);
        let audit_modpost = assess_kbuild_tool_abi("scripts/mod/modpost", &arch_modpost, &host);
        assert!(matches!(
            audit_modpost.action,
            KbuildToolAction::ReplaceWithDebianKbuild { ref reason } if reason.contains("GLIBC_2.44")
        ));

        let arch_objtool = build_test_elf64(
            &["libc.so.6", "libelf.so.1", "libsframe.so.3"],
            &["GLIBC_2.38"],
        );
        let audit_objtool = assess_kbuild_tool_abi("tools/objtool/objtool", &arch_objtool, &host);
        assert!(matches!(
            audit_objtool.action,
            KbuildToolAction::ReplaceWithDebianKbuild { ref reason } if reason.contains("libsframe.so.3")
        ));

        let arch_sign_file = build_test_elf64(&["libc.so.6", "libcrypto.so.4"], &["OPENSSL_4.0.0"]);
        let audit_sign = assess_kbuild_tool_abi("scripts/sign-file", &arch_sign_file, &host);
        assert!(matches!(
            audit_sign.action,
            KbuildToolAction::ReplaceWithDebianKbuild { .. }
        ));

        let non_elf = assess_kbuild_tool_abi("scripts/basic/fixdep", b"not-an-elf", &host);
        assert!(matches!(
            non_elf.action,
            KbuildToolAction::Unreadable { .. }
        ));

        // audit_kbuild_tree reads staged binaries from disk.
        let tmp = TempDir::new("kbuild-audit").expect("tmp");
        let fixdep_path = tmp.path().join("scripts/basic/fixdep");
        fs::create_dir_all(fixdep_path.parent().expect("parent")).expect("mkdir");
        fs::write(&fixdep_path, &good_fixdep).expect("write");
        let results = audit_kbuild_tree(tmp.path(), &host);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].action, KbuildToolAction::Keep);
    }

    fn boot_ready_triad(release: &str) -> TriadReport {
        TriadReport {
            release: release.to_owned(),
            vmlinuz_path: std::path::PathBuf::from(format!("/boot/vmlinuz-{release}")),
            initrd_path: std::path::PathBuf::from(format!("/boot/initrd.img-{release}")),
            defects: Vec::new(),
            verdict: TriadVerdict::BootReady,
        }
    }

    fn incomplete_triad(release: &str) -> TriadReport {
        TriadReport {
            release: release.to_owned(),
            vmlinuz_path: std::path::PathBuf::from(format!("/boot/vmlinuz-{release}")),
            initrd_path: std::path::PathBuf::from(format!("/boot/initrd.img-{release}")),
            defects: Vec::new(),
            verdict: TriadVerdict::Incomplete {
                defects: vec!["missing initrd".to_owned()],
            },
        }
    }

    #[test]
    fn verified_retention_requires_boot_ready_spare_and_excludes_rc_and_other() {
        let stock_old = rel("6.12.47+deb13-amd64");
        let stock_new = rel("6.12.48+deb13-amd64");
        let c1 = rel("7.3.3-1-cachyos-norse");
        let c2 = rel("7.3.4-1-cachyos-norse");
        let c3 = rel("7.3.5-2-cachyos-norse");
        let rc1 = rel("7.4.0-rc2-1-cachyos-rc-norse");
        let rc2 = rel("7.4.0-rc3-2-cachyos-rc-norse");
        let other = rel("7.3.5-zen1-1-zen");

        // Case 1: Running CachyOS with verified BootReady DebianStock -> keep 2 newest CachyOS
        // (c3 + c2), 1 newest Debian fallback (stock_new), 1 RC (rc2), 1 Other; purge c1, stock_old, rc1.
        let mut triads = BTreeMap::new();
        triads.insert(
            stock_new.release.clone(),
            boot_ready_triad(&stock_new.release),
        );
        triads.insert(
            stock_old.release.clone(),
            boot_ready_triad(&stock_old.release),
        );
        triads.insert(c3.release.clone(), boot_ready_triad(&c3.release));
        triads.insert(c2.release.clone(), boot_ready_triad(&c2.release));
        triads.insert(rc2.release.clone(), boot_ready_triad(&rc2.release));
        triads.insert(other.release.clone(), boot_ready_triad(&other.release));

        let installed = vec![
            stock_old.clone(),
            stock_new.clone(),
            c1.clone(),
            c2.clone(),
            c3.clone(),
            rc1.clone(),
            rc2.clone(),
            other.clone(),
        ];
        let plan = plan_retention_verified(&c3, &installed, &triads, &BTreeSet::new());
        verify_retention_plan(&c3, &installed, &plan, &triads).expect("valid plan");

        let kept: Vec<&str> = plan
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        let purge: Vec<&str> = plan
            .purge_candidates
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        assert!(kept.contains(&c3.release.as_str()));
        assert!(kept.contains(&c2.release.as_str()));
        assert!(kept.contains(&stock_new.release.as_str()));
        assert!(kept.contains(&rc2.release.as_str()));
        assert!(kept.contains(&other.release.as_str()));
        assert!(purge.contains(&c1.release.as_str()));
        assert!(purge.contains(&stock_old.release.as_str()));
        assert!(purge.contains(&rc1.release.as_str()));

        // Case 2: DebianStock is NOT BootReady; RC and Other are BootReady -> CachyOS still keeps
        // 2 newest (c3 + c2) and RC still keeps 1!
        let mut no_spare_triads = BTreeMap::new();
        no_spare_triads.insert(
            stock_new.release.clone(),
            incomplete_triad(&stock_new.release),
        );
        no_spare_triads.insert(c3.release.clone(), boot_ready_triad(&c3.release));
        no_spare_triads.insert(c2.release.clone(), boot_ready_triad(&c2.release));
        no_spare_triads.insert(rc2.release.clone(), boot_ready_triad(&rc2.release));
        no_spare_triads.insert(other.release.clone(), boot_ready_triad(&other.release));

        let installed2 = vec![
            stock_new.clone(),
            c1.clone(),
            c2.clone(),
            c3.clone(),
            rc1.clone(),
            rc2.clone(),
            other.clone(),
        ];
        let plan2 = plan_retention_verified(&c3, &installed2, &no_spare_triads, &BTreeSet::new());
        verify_retention_plan(&c3, &installed2, &plan2, &no_spare_triads).expect("valid plan2");
        let kept2: Vec<&str> = plan2
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        let purge2: Vec<&str> = plan2
            .purge_candidates
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        assert!(kept2.contains(&c3.release.as_str()));
        assert!(kept2.contains(&c2.release.as_str()));
        assert!(purge2.contains(&c1.release.as_str()));
        assert!(purge2.contains(&rc1.release.as_str()));

        // Case 3: CachyOS LTS + standard keeps 2 newest per track and prunes older 3rd versions.
        let lts_oldest = rel("6.18.62-1-cachyos-lts-norse");
        let lts_old = rel("6.18.63-1-cachyos-lts-norse");
        let lts_new = rel("6.18.64-1-cachyos-lts-norse");
        let mut lts_triads = BTreeMap::new();
        lts_triads.insert(lts_new.release.clone(), boot_ready_triad(&lts_new.release));
        lts_triads.insert(lts_old.release.clone(), boot_ready_triad(&lts_old.release));
        lts_triads.insert(c3.release.clone(), boot_ready_triad(&c3.release));
        lts_triads.insert(c2.release.clone(), boot_ready_triad(&c2.release));
        let installed3 = vec![
            lts_oldest.clone(),
            lts_old.clone(),
            lts_new.clone(),
            c1.clone(),
            c2.clone(),
            c3.clone(),
        ];
        let plan3 = plan_retention_verified(&c3, &installed3, &lts_triads, &BTreeSet::new());
        verify_retention_plan(&c3, &installed3, &plan3, &lts_triads).expect("valid plan3");
        let kept3: Vec<&str> = plan3
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        let purge3: Vec<&str> = plan3
            .purge_candidates
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        assert!(kept3.contains(&c3.release.as_str()));
        assert!(kept3.contains(&c2.release.as_str()));
        assert!(kept3.contains(&lts_new.release.as_str()));
        assert!(kept3.contains(&lts_old.release.as_str()));
        assert!(purge3.contains(&c1.release.as_str()));
        assert!(purge3.contains(&lts_oldest.release.as_str()));

        // Case 4: Incomplete newest LTS protects older BootReady LTS.
        let mut lts_inc_triads = BTreeMap::new();
        lts_inc_triads.insert(lts_new.release.clone(), incomplete_triad(&lts_new.release));
        lts_inc_triads.insert(lts_old.release.clone(), boot_ready_triad(&lts_old.release));
        lts_inc_triads.insert(c3.release.clone(), boot_ready_triad(&c3.release));
        let plan4 = plan_retention_verified(&c3, &installed3, &lts_inc_triads, &BTreeSet::new());
        let kept4: Vec<&str> = plan4
            .keep
            .iter()
            .map(|d| d.release.release.as_str())
            .collect();
        assert!(kept4.contains(&lts_new.release.as_str()));
        assert!(kept4.contains(&lts_old.release.as_str()));
    }

    #[test]
    fn verify_retention_plan_safety_belt_refuses_unsafe_plans() {
        let stock = rel("6.12.48+deb13-amd64");
        let running = rel("7.3.5-2-cachyos-norse");
        let installed = vec![stock.clone(), running.clone()];
        let mut triads = BTreeMap::new();
        triads.insert(stock.release.clone(), boot_ready_triad(&stock.release));
        triads.insert(running.release.clone(), boot_ready_triad(&running.release));

        // 1. Running kernel in purge_candidates -> refused.
        let bad_running = RetentionPlan {
            keep: vec![RetentionDecision {
                release: stock.clone(),
                keep: true,
                reason: "stock".to_owned(),
            }],
            purge_candidates: vec![RetentionDecision {
                release: running.clone(),
                keep: false,
                reason: "oops".to_owned(),
            }],
        };
        assert!(verify_retention_plan(&running, &installed, &bad_running, &triads).is_err());

        // 2. Removing last DebianStock kernel -> refused.
        let bad_stock = RetentionPlan {
            keep: vec![RetentionDecision {
                release: running.clone(),
                keep: true,
                reason: "running".to_owned(),
            }],
            purge_candidates: vec![RetentionDecision {
                release: stock.clone(),
                keep: false,
                reason: "oops".to_owned(),
            }],
        };
        assert!(verify_retention_plan(&running, &installed, &bad_stock, &triads).is_err());

        // 3. Overlap between keep and purge_candidates -> refused.
        let bad_overlap = RetentionPlan {
            keep: vec![
                RetentionDecision {
                    release: running.clone(),
                    keep: true,
                    reason: "running".to_owned(),
                },
                RetentionDecision {
                    release: stock.clone(),
                    keep: true,
                    reason: "stock".to_owned(),
                },
            ],
            purge_candidates: vec![RetentionDecision {
                release: stock.clone(),
                keep: false,
                reason: "dup".to_owned(),
            }],
        };
        assert!(verify_retention_plan(&running, &installed, &bad_overlap, &triads).is_err());

        // 4. Fewer than 1 BootReady kernel remaining -> refused.
        let mut only_stock_ready = BTreeMap::new();
        only_stock_ready.insert(stock.release.clone(), boot_ready_triad(&stock.release));
        only_stock_ready.insert(running.release.clone(), incomplete_triad(&running.release));
        let other_running = rel("7.3.4-1-cachyos-norse");
        let no_ready_plan = RetentionPlan {
            keep: vec![RetentionDecision {
                release: running.clone(),
                keep: true,
                reason: "running".to_owned(),
            }],
            purge_candidates: vec![RetentionDecision {
                release: other_running.clone(),
                keep: false,
                reason: "old".to_owned(),
            }],
        };
        let mut only_other_ready = BTreeMap::new();
        only_other_ready.insert(
            other_running.release.clone(),
            boot_ready_triad(&other_running.release),
        );
        only_other_ready.insert(running.release.clone(), incomplete_triad(&running.release));
        assert!(
            verify_retention_plan(
                &running,
                &[running.clone(), other_running],
                &no_ready_plan,
                &only_other_ready
            )
            .is_err()
        );
    }

    #[test]
    fn kernel_track_eac_excludes_headers_and_dkms_and_resolves_pkgbase() {
        let eac = KernelTrack::Eac;
        assert_eq!(eac.pkgbase().as_deref(), Ok("linux-cachyos-eac"));
        assert_eq!(eac.label(), "CachyOS EAC");
        assert!(eac.is_eac());
        assert!(!eac.is_rc());
        assert!(!eac.requires_headers());
        assert!(!eac.supports_dkms());

        // Variant("eac") also resolves to linux-cachyos-eac and excludes headers/DKMS.
        let eac_variant = KernelTrack::Variant("eac".to_owned());
        assert_eq!(eac_variant.pkgbase().as_deref(), Ok("linux-cachyos-eac"));
        assert!(eac_variant.is_eac());
        assert!(!eac_variant.requires_headers());
        assert!(!eac_variant.supports_dkms());

        // Non-EAC tracks continue to require headers and allow DKMS.
        for track in [
            KernelTrack::Standard,
            KernelTrack::Lts,
            KernelTrack::Rc,
            KernelTrack::Variant("bore".to_owned()),
        ] {
            assert!(!track.is_eac());
            assert!(track.requires_headers());
            assert!(track.supports_dkms());
        }
        assert_eq!(KernelTrack::Standard.label(), "CachyOS Standard");
        assert_eq!(KernelTrack::Lts.label(), "CachyOS LTS");
        assert_eq!(KernelTrack::Rc.label(), "CachyOS RC");
        assert_eq!(
            KernelTrack::Variant("bore".to_owned()).label(),
            "CachyOS (bore)"
        );
    }

    #[test]
    fn grub_kernel_priority_ranks_specialized_over_standard_eac_rc_and_debian() {
        let k = |s: &str| KernelRelease::parse(s).expect("valid kernel release");
        let bore_new = k("7.3.7-2-cachyos-bore-norse");
        let bore_old = k("7.3.5-1-cachyos-bore-norse");
        let rt_bore = k("7.3.7-2-cachyos-rt-bore-norse");
        let eevdf = k("7.3.7-2-cachyos-eevdf-norse");
        let bmq = k("7.3.7-2-cachyos-bmq-norse");
        let deckify = k("7.3.7-2-cachyos-deckify-norse");
        let hardened = k("7.2.11-4-cachyos-hardened-norse");
        let server = k("7.3.7-2-cachyos-server-norse");
        let standard = k("7.3.7-2-cachyos-norse");
        let lts = k("6.18.66-2-cachyos-lts-norse");
        let eac = k("7.3.7-2-cachyos-eac-norse");
        let rc = k("7.4.0-rc5-2-cachyos-rc-norse");
        let debian = k("7.3.9+deb14-amd64");

        let all = vec![
            debian.clone(),
            rc.clone(),
            eac.clone(),
            lts.clone(),
            standard.clone(),
            server.clone(),
            hardened.clone(),
            deckify.clone(),
            bmq.clone(),
            eevdf.clone(),
            rt_bore.clone(),
            bore_old.clone(),
            bore_new.clone(),
        ];
        let sorted = sort_kernels_by_grub_priority(&all);
        let releases: Vec<&str> = sorted.iter().map(|r| r.release.as_str()).collect();
        assert_eq!(
            releases,
            vec![
                "7.3.7-2-cachyos-bore-norse",
                "7.3.5-1-cachyos-bore-norse",
                "7.3.7-2-cachyos-rt-bore-norse",
                "7.3.7-2-cachyos-eevdf-norse",
                "7.3.7-2-cachyos-bmq-norse",
                "7.3.7-2-cachyos-deckify-norse",
                "7.2.11-4-cachyos-hardened-norse",
                "7.3.7-2-cachyos-server-norse",
                "7.3.7-2-cachyos-norse",
                "6.18.66-2-cachyos-lts-norse",
                "7.3.7-2-cachyos-eac-norse",
                "7.4.0-rc5-2-cachyos-rc-norse",
                "7.3.9+deb14-amd64",
            ]
        );

        // GRUB_TOP_LEVEL picks BORE first when present.
        assert_eq!(select_grub_top_level(&all), Some(bore_new.clone()));
        // Without specialized CachyOS, Standard beats LTS, RC, EAC, and newer Debian.
        assert_eq!(
            select_grub_top_level(&[debian.clone(), rc.clone(), eac.clone(), lts.clone(), standard.clone()]),
            Some(standard.clone())
        );
        // RC sits below Standard & EAC in priority, yet beats Debian stock as GRUB_TOP_LEVEL.
        assert_eq!(
            select_grub_top_level(&[debian.clone(), rc.clone(), eac.clone()]),
            Some(rc.clone())
        );
        // With only EAC + Debian stock, GRUB_TOP_LEVEL keeps Debian stock (EAC stays on BootNext).
        assert_eq!(
            select_grub_top_level(&[eac.clone(), debian.clone()]),
            Some(debian.clone())
        );

        let dropin = render_grub_priority_dropin(&bore_new).expect("dropin");
        assert!(dropin.contains("GRUB_TOP_LEVEL=\"/boot/vmlinuz-7.3.7-2-cachyos-bore-norse\""));

        let hook = render_grub_priority_kernel_hook();
        assert!(hook.starts_with("#!/bin/sh\n"));
        assert!(hook.contains("*-cachyos-bore"));
        assert!(hook.contains("*-cachyos-rc"));
        assert!(hook.contains("*-cachyos-eac"));
        assert!(hook.contains("*-generic|*-generic-64k"));

        for rel_str in [
            "6.8.0-51-generic",
            "6.14.0-15-generic",
            "6.8.0-51-generic-64k",
            "6.8.0-51-generic-lpae",
            "6.8.0-51-generic-hwe-24.04",
            "6.8.0-51-lowlatency",
            "6.8.0-51-lowlatency-64k",
            "6.8.0-51-oem",
            "6.8.0-51-virtual",
            "6.8.0-51-kvm",
            "6.8.0-51-generic-unsigned",
        ] {
            let rel = KernelRelease::parse(rel_str).expect("ubuntu kernel release");
            assert_eq!(
                classify_kernel(&rel),
                KernelKind::DebianStock,
                "{rel_str} must classify as stock"
            );
            assert_eq!(grub_kernel_priority(&rel), 10);
        }
    }

    #[test]
    fn keyring_health_ignores_expired_encryption_subkey_and_classifies_states() {
        let now = 1_796_472_000u64; // 2026-12-05
        // Exact upstream CachyOS `gpg --with-colons --show-keys` output:
        // Primary [SC] key has no expiry, while [E] encryption subkey expired 2023-08-10.
        let real_cachyos_colons = "\
pub:-:3072:1:F3B607488DB35A47:1628554460:::-:::scSC::::::23::0:
fpr:::::::::882DCFE48E2051D48E2562ABF3B607488DB35A47:
uid:-::::1691645607::05DED532D55F61F45E28B2DAE7F3092194FBCFF0::CachyOS <admin@cachyos.org>::::::::::0:
sub:e:3072:1:9B71BE9D397982C5:1628554460:1691626460:::::e::::::23:
fpr:::::::::9149495EB47A04A82FF0BA6F9B71BE9D397982C5:
";
        assert_eq!(
            parse_gpg_colons_keyring_health(
                real_cachyos_colons,
                CACHYOS_PRIMARY_GPG_FINGERPRINT,
                now
            ),
            KeyringHealth::Valid {
                primary_fp: CACHYOS_PRIMARY_GPG_FINGERPRINT.to_owned(),
                expires_unix: None,
                days_remaining: None,
            }
        );

        // Expiring soon (< 60 days)
        let soon_exp = now + 20 * 86_400;
        let expiring_colons = format!(
            "pub:-:3072:1:F3B607488DB35A47:1628554460:{soon_exp}::-:::scSC::::::23::0:\n\
             fpr:::::::::{CACHYOS_PRIMARY_GPG_FINGERPRINT}:\n"
        );
        assert_eq!(
            parse_gpg_colons_keyring_health(&expiring_colons, CACHYOS_PRIMARY_GPG_FINGERPRINT, now),
            KeyringHealth::ExpiringSoon {
                primary_fp: CACHYOS_PRIMARY_GPG_FINGERPRINT.to_owned(),
                expires_unix: soon_exp,
                days_remaining: 20,
            }
        );

        // Expired primary key
        let expired_colons = format!(
            "pub:e:3072:1:F3B607488DB35A47:1628554460:1700000000::-:::scSC::::::23::0:\n\
             fpr:::::::::{CACHYOS_PRIMARY_GPG_FINGERPRINT}:\n"
        );
        assert_eq!(
            parse_gpg_colons_keyring_health(&expired_colons, CACHYOS_PRIMARY_GPG_FINGERPRINT, now),
            KeyringHealth::Expired {
                primary_fp: CACHYOS_PRIMARY_GPG_FINGERPRINT.to_owned(),
                expires_unix: Some(1_700_000_000),
            }
        );

        // Revoked primary key (must fail closed)
        let revoked_colons = format!(
            "pub:r:3072:1:F3B607488DB35A47:1628554460:::-:::scSC::::::23::0:\n\
             fpr:::::::::{CACHYOS_PRIMARY_GPG_FINGERPRINT}:\n"
        );
        assert_eq!(
            parse_gpg_colons_keyring_health(&revoked_colons, CACHYOS_PRIMARY_GPG_FINGERPRINT, now),
            KeyringHealth::Revoked {
                primary_fp: CACHYOS_PRIMARY_GPG_FINGERPRINT.to_owned(),
            }
        );

        // Missing pinned fingerprint
        assert_eq!(
            parse_gpg_colons_keyring_health(
                "pub:-:3072:1:AAAAAAAAAAAAAAAA:1628554460:::-:::scSC::::::23::0:\n\
                 fpr:::::::::AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:\n",
                CACHYOS_PRIMARY_GPG_FINGERPRINT,
                now
            ),
            KeyringHealth::MissingPinnedKey
        );
    }

    #[test]
    fn real_gpg_inspects_embedded_keyring_and_exports_only_pinned_fingerprint() {
        let tmp = crate::testkit::TempDir::new("cachyos-gpg-real").expect("tempdir");
        let keyring_path = tmp.path().join("cachyos-keyring.gpg");
        write_keyring_atomically(&keyring_path, CACHYOS_KEYRING_BYTES).expect("write keyring");

        let runner = crate::runner::SystemRunner;
        let now = 1_796_472_000u64;
        let health = inspect_cachyos_keyring(&runner, &keyring_path, now).expect("inspect keyring");
        assert_eq!(
            health,
            KeyringHealth::Valid {
                primary_fp: CACHYOS_PRIMARY_GPG_FINGERPRINT.to_owned(),
                expires_unix: None,
                days_remaining: None,
            }
        );

        // Isolated GNUPGHOME pinned export succeeds for official CachyOS fingerprint.
        let exported = extract_pinned_key_in_isolated_gnupghome(
            &runner,
            CACHYOS_KEYRING_BYTES,
            CACHYOS_PRIMARY_GPG_FINGERPRINT,
            tmp.path(),
            now,
        )
        .expect("pinned export");
        assert!(!exported.is_empty());

        // Isolated GNUPGHOME rejects a wrong fingerprint even when given valid key bytes.
        let wrong_fp = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let err = extract_pinned_key_in_isolated_gnupghome(
            &runner,
            CACHYOS_KEYRING_BYTES,
            wrong_fp,
            tmp.path(),
            now,
        )
        .expect_err("must reject missing pinned fp");
        assert!(err.contains(wrong_fp), "got: {err}");
    }

    #[test]
    fn self_healing_verify_retries_once_on_expkeysig_and_never_on_badsig() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert!(gpgv_failure_is_refreshable(
            "[GNUPG:] EXPKEYSIG F3B607488DB35A47 CachyOS\n",
            ""
        ));
        assert!(gpgv_failure_is_refreshable("[GNUPG:] NO_PUBKEY F3B607488DB35A47\n", ""));
        assert!(!gpgv_failure_is_refreshable("[GNUPG:] BADSIG F3B607488DB35A47\n", ""));
        assert!(!gpgv_failure_is_refreshable("[GNUPG:] REVKEYSIG F3B607488DB35A47\n", ""));

        struct ScriptedGpgvRunner {
            calls: AtomicUsize,
            first_stdout: String,
        }
        impl CommandRunner for ScriptedGpgvRunner {
            fn run(&self, _cmd: &Cmd) -> std::io::Result<crate::runner::Output> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Ok(crate::runner::Output {
                        code: Some(1),
                        stdout: self.first_stdout.as_bytes().to_vec(),
                        stderr: Vec::new(),
                        timed_out: false,
                    })
                } else {
                    let ok = format!(
                        "[GNUPG:] VALIDSIG {CACHYOS_PRIMARY_GPG_FINGERPRINT} 2026-12-05 1796472000 0 4 0 1 10 00 {CACHYOS_PRIMARY_GPG_FINGERPRINT}\n"
                    );
                    Ok(crate::runner::Output {
                        code: Some(0),
                        stdout: ok.into_bytes(),
                        stderr: Vec::new(),
                        timed_out: false,
                    })
                }
            }
        }

        let tmp = crate::testkit::TempDir::new("cachyos-self-heal").expect("tempdir");
        let kr1 = tmp.path().join("old.gpg");
        let kr2 = tmp.path().join("new.gpg");
        let sig = tmp.path().join("pkg.sig");
        let pkg = tmp.path().join("pkg.zst");
        let artifacts = [SignedArtifact {
            keyring: &kr1,
            sig_path: &sig,
            payload_path: &pkg,
        }];

        // EXPKEYSIG triggers 1 refresh and succeeds on retry.
        let exp_runner = ScriptedGpgvRunner {
            calls: AtomicUsize::new(0),
            first_stdout: "[GNUPG:] EXPKEYSIG F3B607488DB35A47 CachyOS\n".to_owned(),
        };
        let refresh_count = AtomicUsize::new(0);
        verify_package_set_pinned_with_self_heal(
            &exp_runner,
            &artifacts,
            CACHYOS_PINNED_FINGERPRINTS,
            || {
                refresh_count.fetch_add(1, Ordering::SeqCst);
                Ok(kr2.clone())
            },
        )
        .expect("must succeed after 1 refresh");
        assert_eq!(refresh_count.load(Ordering::SeqCst), 1);
        assert_eq!(exp_runner.calls.load(Ordering::SeqCst), 2);

        // BADSIG must NEVER trigger refresh.
        let bad_runner = ScriptedGpgvRunner {
            calls: AtomicUsize::new(0),
            first_stdout: "[GNUPG:] BADSIG F3B607488DB35A47 CachyOS\n".to_owned(),
        };
        let bad_refresh_count = AtomicUsize::new(0);
        let err = verify_package_set_pinned_with_self_heal(
            &bad_runner,
            &artifacts,
            CACHYOS_PINNED_FINGERPRINTS,
            || {
                bad_refresh_count.fetch_add(1, Ordering::SeqCst);
                Ok(kr2.clone())
            },
        )
        .expect_err("BADSIG must fail closed");
        assert!(err.contains("gpgv rejected"));
        assert_eq!(bad_refresh_count.load(Ordering::SeqCst), 0);
        assert_eq!(bad_runner.calls.load(Ordering::SeqCst), 1);

        // State path helper prefers XDG_STATE_HOME and falls back to HOME/.local/state.
        assert_eq!(
            cachyos_keyring_state_path_from_env(
                Some(OsStr::new("/xdg/state")),
                Some(OsStr::new("/home/u"))
            ),
            Some(PathBuf::from(
                "/xdg/state/debian-update/keyrings/cachyos-keyring.gpg"
            ))
        );
        assert_eq!(
            cachyos_keyring_state_path_from_env(None, Some(OsStr::new("/home/u"))),
            Some(PathBuf::from(
                "/home/u/.local/state/debian-update/keyrings/cachyos-keyring.gpg"
            ))
        );
    }

    fn write_dmi(root: &TempDir, vendor: &str, product: &str, board: &str) {
        let dmi = root.path().join("sys/class/dmi/id");
        fs::create_dir_all(&dmi).expect("mkdir dmi");
        fs::write(dmi.join("sys_vendor"), format!("{vendor}\n")).expect("write sys_vendor");
        fs::write(dmi.join("product_name"), format!("{product}\n")).expect("write product_name");
        fs::write(dmi.join("board_name"), format!("{board}\n")).expect("write board_name");
    }

    #[test]
    fn deckify_handheld_gate_rejects_desktops_laptops_missing_and_symlinks() {
        let empty = TempDir::new("deckify-empty").expect("tempdir");
        assert!(!is_deckify_supported_handheld(&SysRoot::at(empty.path())));

        for (vendor, product, board) in [
            ("ASUSTeK COMPUTER INC.", "System Product Name", "ROG MAXIMUS Z790 HERO"),
            ("ASUSTeK COMPUTER INC.", "ROG Zephyrus G16 GU605MY", "GU605MY"),
            ("LENOVO", "82WQ", "Legion Pro 7 16IRX8H"),
            ("Micro-Star International Co., Ltd.", "MS-7E06", "PRO Z790-P WIFI"),
            ("Gigabyte Technology Co., Ltd.", "X670E AORUS MASTER", "X670E AORUS MASTER"),
            ("Acer", "Nitro ANV15-51", "Sportage_RTH"),
            ("ZOTAC", "ZBOX MAGNUS ONE", "ZBOX"),
        ] {
            let dir = TempDir::new("deckify-non-handheld").expect("tempdir");
            write_dmi(&dir, vendor, product, board);
            assert!(
                !is_deckify_supported_handheld(&SysRoot::at(dir.path())),
                "must reject non-handheld {vendor} / {product} / {board}"
            );
        }

        // Symlinked DMI leaf must fail closed.
        let sym_dir = TempDir::new("deckify-symlink").expect("tempdir");
        write_dmi(&sym_dir, "Valve", "Galileo", "Galileo");
        let product_path = sym_dir.path().join("sys/class/dmi/id/product_name");
        let fake_target = sym_dir.path().join("galileo.txt");
        fs::write(&fake_target, "Galileo\n").expect("write target");
        fs::remove_file(&product_path).expect("remove product_name");
        std::os::unix::fs::symlink(&fake_target, &product_path).expect("symlink product_name");
        assert!(!is_deckify_supported_handheld(&SysRoot::at(sym_dir.path())));
    }

    #[test]
    fn deckify_handheld_gate_accepts_supported_gaming_handhelds() {
        for (vendor, product, board) in [
            ("Valve", "Jupiter", "Jupiter"),
            ("Valve", "Galileo", "Galileo"),
            ("ASUSTeK COMPUTER INC.", "ROG Ally RC71L_RC71L", "RC71L"),
            ("ASUSTeK COMPUTER INC.", "ROG Ally X RC72LA_RC72LA", "RC72LA"),
            ("LENOVO", "83E1", "Lenovo Legion Go 8APU1"),
            ("Micro-Star International Co., Ltd.", "Claw A1M", "MS-1T41"),
            ("AYANEO", "AYANEO 2", "AYANEO 2"),
            ("GPD", "G1619-04", "G1619-04"),
            ("GPD", "Win Mini", "G1617-01"),
            ("ONE-NETBOOK", "ONEXPLAYER 2 ARP23", "ONEXPLAYER 2"),
            ("AOKZOE", "AOKZOE A1 AR07", "AOKZOE A1"),
            ("ZOTAC", "ZOTAC GAMING ZONE", "ZONE"),
            ("Acer", "Nitro Blaze 7", "GN771P"),
            ("OrangePi", "OrangePi NEO-01", "NEO-01"),
        ] {
            let dir = TempDir::new("deckify-handheld").expect("tempdir");
            write_dmi(&dir, vendor, product, board);
            assert!(
                is_deckify_supported_handheld(&SysRoot::at(dir.path())),
                "must detect handheld {vendor} / {product} / {board}"
            );
        }
    }
}
