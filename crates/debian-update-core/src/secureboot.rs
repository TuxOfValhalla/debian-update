//! Secure Boot state (passive efivar read, zero `mokutil` calls when off), MOK keypair
//! discovery (`/etc/dkms/framework.conf`, `/etc/dkms/framework.conf.d/*.conf`, standard Debian
//! paths), and MOK enrollment state (`docs/PROJECT_PLAN_2.0.md` §4.6, D17).
//!
//! Safety invariants:
//! * When Secure Boot is not [`SecureBoot::Enabled`], **zero** `mokutil` commands are run and
//!   [`mok_state`] returns [`MokState::NotNeeded`].
//! * Anything uncertain (missing `mokutil`, unparseable output, timeout, non-empty `MokNew`
//!   when `--test-key` says not enrolled) returns [`MokState::Unknown`] — never guesses enrolled.

use crate::grub::GrubConfig;
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::{SECURE_BOOT_EFIVAR, SysRoot};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// `mokutil` binary path on Debian.
pub const MOKUTIL: &str = "/usr/bin/mokutil";

/// `dkms` binary path on Debian.
pub const DKMS: &str = "/usr/sbin/dkms";

/// `openssl` binary path on Debian.
pub const OPENSSL: &str = "/usr/bin/openssl";

/// Default Debian DKMS MOK private key path (PEM, mode `0600`).
pub const DEFAULT_MOK_KEY: &str = "/var/lib/dkms/mok.key";

/// Default Debian DKMS MOK DER certificate path (`mokutil` / `sign-file`).
pub const DEFAULT_MOK_DER: &str = "/var/lib/dkms/mok.pub";

/// Default PEM sibling certificate path (`sbsign` / `sbverify`).
pub const DEFAULT_MOK_PEM: &str = "/var/lib/dkms/mok.pem";

/// DKMS main configuration file.
pub const DKMS_FRAMEWORK_CONF: &str = "/etc/dkms/framework.conf";

/// DKMS drop-in configuration directory (`*.conf`, loaded in sorted order).
pub const DKMS_FRAMEWORK_CONF_D: &str = "/etc/dkms/framework.conf.d";

/// Standard Debian MOK `(key, cert)` fallback locations, checked in order when DKMS config does
/// not name an existing pair.
pub const STANDARD_KEYPAIRS: &[(&str, &str)] = &[
    ("/var/lib/dkms/mok.key", "/var/lib/dkms/mok.pub"),
    ("/var/lib/dkms/mok.key", "/var/lib/dkms/mok.der"),
    (
        "/var/lib/shim-signed/mok/MOK.priv",
        "/var/lib/shim-signed/mok/MOK.der",
    ),
    (
        "/var/lib/shim-signed/mok/MOK.priv",
        "/var/lib/shim-signed/mok/MOK.pem",
    ),
    ("/etc/debian-update/mok.key", "/etc/debian-update/mok.pub"),
];

/// Timeout for read-only `mokutil` queries.
const MOKUTIL_TIMEOUT: Duration = Duration::from_secs(10);

/// Firmware Secure Boot state, read passively from efivars.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBoot {
    /// Firmware enforces Secure Boot (`SecureBoot` efivar byte = 1).
    Enabled,
    /// Secure Boot is off, legacy BIOS boot, or EFI firmware without Secure Boot variable.
    Disabled,
    /// The efivar could not be read or contained unexpected bytes.
    Unknown,
}

impl SecureBoot {
    /// Lowercase status string (`enabled`, `disabled`, `unknown`).
    pub fn as_str(self) -> &'static str {
        match self {
            SecureBoot::Enabled => "enabled",
            SecureBoot::Disabled => "disabled",
            SecureBoot::Unknown => "unknown",
        }
    }
}

/// Decodes raw Secure Boot efivar bytes: 4 attribute bytes followed by one data byte (`1` = on,
/// `0` = off). Any other length or data value is [`SecureBoot::Unknown`].
pub fn parse_efivar(bytes: &[u8]) -> SecureBoot {
    match bytes {
        [_, _, _, _, 1] => SecureBoot::Enabled,
        [_, _, _, _, 0] => SecureBoot::Disabled,
        _ => SecureBoot::Unknown,
    }
}

/// Reads the Secure Boot efivar passively through `root` (never runs `mokutil`).
pub fn secure_boot(root: &SysRoot) -> SecureBoot {
    match fs::read(root.path(SECURE_BOOT_EFIVAR)) {
        Ok(bytes) => parse_efivar(&bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let efi = root.path("/sys/firmware/efi");
            if !efi.exists() {
                return SecureBoot::Disabled;
            }
            match fs::read_dir(root.path("/sys/firmware/efi/efivars")) {
                Ok(_) => SecureBoot::Disabled,
                Err(_) => SecureBoot::Unknown,
            }
        }
        Err(_) => SecureBoot::Unknown,
    }
}

/// A discovered MOK private key and public certificate pair (logical system paths).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPair {
    /// Logical path to the private signing key (e.g. `/var/lib/dkms/mok.key`).
    pub key: PathBuf,
    /// Logical path to the certificate (e.g. `/var/lib/dkms/mok.pub` or `.der`/`.pem`).
    pub cert: PathBuf,
}

/// Discovers the system MOK signing keypair under `root`:
/// 1. Parses `/etc/dkms/framework.conf` and sorted `/etc/dkms/framework.conf.d/*.conf` for
///    `mok_signing_key=` and `mok_certificate=`. Both must be safe absolute paths without `..`
///    and exist as files under `root`.
/// 2. Falls back to [`STANDARD_KEYPAIRS`] in order.
pub fn discover_keypair(root: &SysRoot) -> Option<KeyPair> {
    if let Some(pair) = discover_from_dkms_conf(root) {
        return Some(pair);
    }
    for &(key, cert) in STANDARD_KEYPAIRS {
        if root.path(key).is_file() && root.path(cert).is_file() {
            return Some(KeyPair {
                key: PathBuf::from(key),
                cert: PathBuf::from(cert),
            });
        }
    }
    None
}

fn discover_from_dkms_conf(root: &SysRoot) -> Option<KeyPair> {
    let mut conf_files = Vec::new();
    let main_conf = root.path(DKMS_FRAMEWORK_CONF);
    if main_conf.is_file() {
        conf_files.push(main_conf);
    }
    let conf_d = root.path(DKMS_FRAMEWORK_CONF_D);
    if let Ok(rd) = fs::read_dir(&conf_d) {
        let mut dropins: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext == "conf")
            })
            .collect();
        dropins.sort();
        conf_files.extend(dropins);
    }

    let mut key: Option<PathBuf> = None;
    let mut cert: Option<PathBuf> = None;
    for file in conf_files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        parse_dkms_conf_text(&text, &mut key, &mut cert);
    }

    let (key, cert) = (key?, cert?);
    if root.path(&key).is_file() && root.path(&cert).is_file() {
        Some(KeyPair { key, cert })
    } else {
        None
    }
}

fn parse_dkms_conf_text(text: &str, key: &mut Option<PathBuf>, cert: &mut Option<PathBuf>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let var = lhs.trim();
        let var = var.strip_prefix("export ").map_or(var, str::trim);
        match var {
            "mok_signing_key" => *key = parse_conf_path(rhs),
            "mok_certificate" => *cert = parse_conf_path(rhs),
            _ => {}
        }
    }
}

/// Extracts a path from a `key=value` right-hand side: strips surrounding quotes/whitespace and
/// trailing `#` comments, and requires an absolute path with no `..` components or shell
/// metacharacters.
fn parse_conf_path(rhs: &str) -> Option<PathBuf> {
    let rhs = rhs.trim();
    let val = if let Some(rest) = rhs.strip_prefix('"') {
        let (inside, after) = rest.split_once('"')?;
        let after = after.trim();
        if !after.is_empty() && !after.starts_with('#') {
            return None;
        }
        inside.trim()
    } else if let Some(rest) = rhs.strip_prefix('\'') {
        let (inside, after) = rest.split_once('\'')?;
        let after = after.trim();
        if !after.is_empty() && !after.starts_with('#') {
            return None;
        }
        inside.trim()
    } else {
        rhs.split('#').next().unwrap_or("").trim()
    };

    validate_system_path(val)
}

fn validate_system_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.contains('$')
        || raw.contains('`')
        || raw.contains("..")
    {
        return None;
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return None;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(path.to_path_buf())
}

/// Enrollment state of the system MOK key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MokState {
    /// Secure Boot is not enabled; no MOK key is needed.
    NotNeeded,
    /// The MOK certificate is enrolled in firmware.
    Enrolled,
    /// The MOK certificate is queued for enrollment on next boot (`MokManager`).
    Pending,
    /// No keypair was found, or the certificate is neither enrolled nor pending.
    Missing,
    /// Secure Boot is on and a keypair exists, but `mokutil` could not confirm its state.
    Unknown,
}

impl MokState {
    /// Lowercase status string (`not_needed`, `enrolled`, `pending`, `missing`, `unknown`).
    pub fn as_str(self) -> &'static str {
        match self {
            MokState::NotNeeded => "not_needed",
            MokState::Enrolled => "enrolled",
            MokState::Pending => "pending",
            MokState::Missing => "missing",
            MokState::Unknown => "unknown",
        }
    }
}

/// Parsed single-line `mokutil --test-key` output (`LC_ALL=C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestKey {
    /// `"<path> is already enrolled"`.
    Enrolled,
    /// `"<path> is already in the enrollment request"`.
    Pending,
    /// `"<path> is not enrolled"`.
    NotEnrolled,
}

/// Parses `mokutil --test-key` `LC_ALL=C` output. Returns `None` for empty, multi-line, or
/// unrecognised text.
pub fn parse_test_key(text: &str) -> Option<TestKey> {
    let t = text.trim();
    if t.is_empty() || t.lines().count() != 1 {
        return None;
    }
    if t.ends_with("is already enrolled") {
        Some(TestKey::Enrolled)
    } else if t.ends_with("is already in the enrollment request") {
        Some(TestKey::Pending)
    } else if t.ends_with("is not enrolled") {
        Some(TestKey::NotEnrolled)
    } else {
        None
    }
}

/// Extracts the `CN=` (common name) from an OpenSSL one-line distinguished name such as
/// `O=example, CN=DKMS module signing key` or `CN = a, with comma, O = b`.
///
/// Comma-separated segments without an alphanumeric `ATTR=` prefix are treated as continuations of
/// the preceding attribute's value (handling commas inside values).
pub fn common_name(dn: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for segment in dn.split(", ") {
        let is_attr = segment.split_once('=').is_some_and(|(k, _)| {
            let k = k.trim();
            !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric())
        });
        match parts.last_mut() {
            Some(last) if !is_attr => {
                last.push_str(", ");
                last.push_str(segment);
            }
            _ => parts.push(segment.to_owned()),
        }
    }
    parts
        .iter()
        .rev()
        .find_map(|p| {
            let (k, v) = p.split_once('=')?;
            (k.trim() == "CN").then(|| v.trim().to_owned())
        })
        .filter(|v| !v.is_empty())
}

/// Parses `mokutil --list-enrolled` output and returns the set of `CN=` values from all `Subject:`
/// lines. Returns `None` when no subject common names are found.
pub fn parse_enrolled(text: &str) -> Option<BTreeSet<String>> {
    let set: BTreeSet<String> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Subject:"))
        .filter_map(common_name)
        .collect();
    (!set.is_empty()).then_some(set)
}

/// Queries enrolled MOK common names via `mokutil --list-enrolled`.
///
/// Runs **zero** commands and returns `None` whenever `sb != SecureBoot::Enabled`.
pub fn list_enrolled(runner: &dyn CommandRunner, sb: SecureBoot) -> Option<BTreeSet<String>> {
    if sb != SecureBoot::Enabled {
        return None;
    }
    let out = runner
        .run(
            &Cmd::parsed(MOKUTIL)
                .arg("--list-enrolled")
                .timeout(MOKUTIL_TIMEOUT),
        )
        .ok()
        .filter(|o| o.success() && !o.timed_out)?;
    parse_enrolled(&out.stdout_text())
}

/// Probes the MOK enrollment state for `keypair`.
///
/// * If `sb != SecureBoot::Enabled` -> [`MokState::NotNeeded`] with **zero** `mokutil` calls.
/// * If `keypair` is `None` or its certificate does not exist under `root` -> [`MokState::Missing`]
///   with **zero** `mokutil` calls.
/// * Otherwise runs `mokutil --test-key <cert>` (and `mokutil --list-new` when reported not
///   enrolled) to distinguish [`MokState::Enrolled`], [`MokState::Pending`], [`MokState::Missing`],
///   and [`MokState::Unknown`].
pub fn mok_state(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    sb: SecureBoot,
    keypair: Option<&KeyPair>,
) -> MokState {
    if sb != SecureBoot::Enabled {
        return MokState::NotNeeded;
    }
    let Some(kp) = keypair else {
        return MokState::Missing;
    };
    if !root.path(&kp.cert).is_file() {
        return MokState::Missing;
    }

    let run = |args: &[&str]| {
        runner
            .run(
                &Cmd::parsed(MOKUTIL)
                    .args(args.iter().copied())
                    .timeout(MOKUTIL_TIMEOUT),
            )
            .ok()
            .filter(|o| !o.timed_out)
    };

    let cert_arg = kp.cert.to_string_lossy();
    let Some(test_out) = run(&["--test-key", cert_arg.as_ref()]) else {
        return MokState::Unknown;
    };

    match parse_test_key(&test_out.stdout_text()) {
        Some(TestKey::Enrolled) => MokState::Enrolled,
        Some(TestKey::Pending) => MokState::Pending,
        Some(TestKey::NotEnrolled) => match run(&["--list-new"]) {
            Some(o) if o.success() && o.stdout_text().trim().is_empty() => MokState::Missing,
            Some(o)
                if o.stdout_text().trim().is_empty()
                    && o.stderr_text().trim() == "MokNew is empty" =>
            {
                MokState::Missing
            }
            _ => MokState::Unknown,
        },
        None => MokState::Unknown,
    }
}

// ---------------------------------------------------------------------------
// DER vs PEM Certificate Resolution & MOK Enrollment Planner
// ---------------------------------------------------------------------------

/// Encoding format of an X.509 MOK certificate file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertFormat {
    /// Binary DER X.509 certificate (`.pub` / `.der`), used by `mokutil` and `sign-file`.
    Der,
    /// ASCII PEM X.509 certificate (`.pem` / `.crt`), required by `sbsign` and `sbverify`.
    Pem,
    /// Format could not be determined from bytes or filename extension.
    Unknown,
}

/// Classifies an X.509 certificate's encoding from its raw bytes (when available) or filename
/// extension.
pub fn detect_cert_format(path: &Path, bytes: Option<&[u8]>) -> CertFormat {
    if let Some(raw) = bytes {
        if raw
            .windows(b"-----BEGIN CERTIFICATE-----".len())
            .any(|w| w == b"-----BEGIN CERTIFICATE-----")
        {
            return CertFormat::Pem;
        }
        if raw.len() >= 2 && raw[0] == 0x30 {
            return CertFormat::Der;
        }
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("pem" | "crt") => CertFormat::Pem,
        Some("pub" | "der") => CertFormat::Der,
        _ => CertFormat::Unknown,
    }
}

impl KeyPair {
    /// Returns the PEM sibling certificate path for `sbsign`/`sbverify`.
    ///
    /// If `self.cert` already ends with `.pem` or `.crt`, returns it unchanged; otherwise
    /// replaces the extension with `.pem` (e.g. `/var/lib/dkms/mok.pub` ->
    /// `/var/lib/dkms/mok.pem`).
    pub fn pem_sibling(&self) -> PathBuf {
        match self
            .cert
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("pem" | "crt") => self.cert.clone(),
            _ => self.cert.with_extension("pem"),
        }
    }

    /// Returns the DER sibling certificate path for `mokutil --import` and `sign-file`.
    ///
    /// If `self.cert` already ends with `.pub` or `.der`, returns it unchanged; otherwise
    /// replaces the extension with `.der`.
    pub fn der_sibling(&self) -> PathBuf {
        match self
            .cert
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("pub" | "der") => self.cert.clone(),
            _ => self.cert.with_extension("der"),
        }
    }
}

/// Companion signing key set resolving both DER (`.pub`/`.der`) and PEM (`.pem`/`.crt`)
/// certificate paths without altering [`KeyPair`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningKeySet {
    /// Logical path to the PEM private signing key (`0600`).
    pub key: PathBuf,
    /// Logical path to the DER certificate for `mokutil` and `sign-file`.
    pub cert_der: PathBuf,
    /// Logical path to the PEM certificate for `sbsign` and `sbverify`.
    pub cert_pem: PathBuf,
    /// True when `cert_pem` already exists as a regular file under the inspected [`SysRoot`].
    pub pem_exists: bool,
    /// Optional `openssl x509` conversion command to derive `cert_pem` from `cert_der` when
    /// `pem_exists` is `false`.
    pub der_to_pem_cmd: Option<Cmd>,
}

/// Resolves DER and PEM certificate paths for `keypair` under `root`.
///
/// Validates both paths against traversal and inspects whether the PEM sibling already exists.
/// When the PEM file is missing, populates [`SigningKeySet::der_to_pem_cmd`] with the exact
/// `openssl x509 -inform DER -in <der> -outform PEM -out <pem>` command needed to create it.
pub fn resolve_pem_cert(root: &SysRoot, keypair: &KeyPair) -> Result<SigningKeySet, String> {
    let key_str = keypair
        .key
        .to_str()
        .ok_or_else(|| "MOK private key path is not valid UTF-8".to_owned())?;
    let cert_str = keypair
        .cert
        .to_str()
        .ok_or_else(|| "MOK certificate path is not valid UTF-8".to_owned())?;
    let key = validate_system_path(key_str)
        .ok_or_else(|| format!("unsafe MOK private key path: {key_str}"))?;
    let cert = validate_system_path(cert_str)
        .ok_or_else(|| format!("unsafe MOK certificate path: {cert_str}"))?;

    let validated = KeyPair {
        key: key.clone(),
        cert: cert.clone(),
    };

    let cert_bytes = fs::read(root.path(&cert)).ok();
    let format = detect_cert_format(&cert, cert_bytes.as_deref());

    let (cert_der, cert_pem) = match format {
        CertFormat::Pem => (validated.der_sibling(), cert),
        CertFormat::Der | CertFormat::Unknown => (cert, validated.pem_sibling()),
    };

    let pem_exists = fs::symlink_metadata(root.path(&cert_pem))
        .is_ok_and(|m| m.file_type().is_file() && m.len() > 0);

    let der_to_pem_cmd = if pem_exists {
        None
    } else {
        Some(
            Cmd::parsed(OPENSSL)
                .args([
                    "x509",
                    "-inform",
                    "DER",
                    "-in",
                    cert_der.to_string_lossy().as_ref(),
                    "-outform",
                    "PEM",
                    "-out",
                    cert_pem.to_string_lossy().as_ref(),
                ])
                .timeout(MOKUTIL_TIMEOUT),
        )
    };

    Ok(SigningKeySet {
        key,
        cert_der,
        cert_pem,
        pem_exists,
        der_to_pem_cmd,
    })
}

/// Planned one-time MOK key creation and `mokutil --import` enrollment workflow.
///
/// Security invariant: the one-time enrollment passphrase is **never** placed on command-line
/// `argv` (callers supply it interactively or through a closed stdin pipe / hash-file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MokEnrollPlan {
    /// Resolved private key, DER certificate, and PEM certificate paths.
    pub keys: SigningKeySet,
    /// True when no existing MOK keypair was found and a new pair will be created.
    pub needs_key_generation: bool,
    /// Command to generate `/var/lib/dkms/mok.key` + `mok.pub` when `needs_key_generation` is true.
    pub keygen_cmd: Option<Cmd>,
    /// Command to derive the PEM sibling certificate for `sbsign`/`sbverify`, when missing.
    pub pem_convert_cmd: Option<Cmd>,
    /// `mokutil --import <der>` command without any passphrase on CLI argv.
    pub import_cmd: Cmd,
    /// Clear 3-step post-reboot instructions for the blue MOK Manager screen.
    pub reboot_instructions: [String; 3],
}

/// Builds a one-time MOK enrollment plan for Secure Boot systems.
///
/// * Refuses unless `sb == SecureBoot::Enabled`.
/// * Reuses `existing` when supplied (never overwrites an existing keypair).
/// * Otherwise plans creation of `/var/lib/dkms/mok.key` + `mok.pub` via `dkms generate_mok`
///   (when `dkms_available` is true) or `openssl req` fallback, plus DER->PEM conversion.
/// * Never places any password or passphrase on `mokutil --import` CLI arguments.
pub fn plan_mok_enroll(
    root: &SysRoot,
    sb: SecureBoot,
    existing: Option<&KeyPair>,
    dkms_available: bool,
) -> Result<MokEnrollPlan, String> {
    if sb != SecureBoot::Enabled {
        return Err(format!(
            "MOK enrollment is not needed: Secure Boot is {}",
            sb.as_str()
        ));
    }

    let (keys, needs_key_generation, keygen_cmd) = if let Some(kp) = existing {
        let resolved = resolve_pem_cert(root, kp)?;
        (resolved, false, None)
    } else {
        let default_kp = KeyPair {
            key: PathBuf::from(DEFAULT_MOK_KEY),
            cert: PathBuf::from(DEFAULT_MOK_DER),
        };
        let resolved = resolve_pem_cert(root, &default_kp)?;
        let cmd = if dkms_available {
            Cmd::parsed(DKMS)
                .arg("generate_mok")
                .timeout(MOKUTIL_TIMEOUT)
        } else {
            Cmd::parsed(OPENSSL)
                .args([
                    "req",
                    "-new",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "36500",
                    "-subj",
                    "/CN=Debian Update Local MOK/",
                    "-keyout",
                    DEFAULT_MOK_KEY,
                    "-outform",
                    "DER",
                    "-out",
                    DEFAULT_MOK_DER,
                ])
                .timeout(MOKUTIL_TIMEOUT)
        };
        (resolved, true, Some(cmd))
    };

    let pem_convert_cmd = keys.der_to_pem_cmd.clone();
    let import_cmd = Cmd::parsed(MOKUTIL)
        .args(["--import", keys.cert_der.to_string_lossy().as_ref()])
        .timeout(MOKUTIL_TIMEOUT);

    let reboot_instructions = [
        "Reboot your computer; the blue 'Perform MOK management' screen will appear automatically. Select 'Enroll MOK'.".to_owned(),
        "Select 'Continue', then select 'Yes' to confirm enrollment of the local MOK certificate.".to_owned(),
        "Enter the one-time enrollment password you chose and select 'Reboot'.".to_owned(),
    ];

    Ok(MokEnrollPlan {
        keys,
        needs_key_generation,
        keygen_cmd,
        pem_convert_cmd,
        import_cmd,
        reboot_instructions,
    })
}

// ---------------------------------------------------------------------------
// CachyOS Kernel Lockdown / module.sig_enforce Risk Check (# CONFIG_IMA is not set)
// ---------------------------------------------------------------------------

/// Assessment of whether GRUB kernel parameters conflict with CachyOS kernels and DKMS modules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachyOsLockdownRisk {
    /// True when GRUB cmdline forces kernel lockdown (`lockdown=integrity` or `confidentiality`).
    pub has_lockdown_param: bool,
    /// True when GRUB cmdline forces module signature enforcement (`module.sig_enforce=1`).
    pub has_sig_enforce_param: bool,
    /// True when a CachyOS kernel + DKMS modules are combined with `lockdown=` or
    /// `module.sig_enforce=1`.
    pub at_risk: bool,
    /// Exact offending GRUB kernel command-line tokens found.
    pub offending_params: Vec<String>,
    /// Plain English warning explaining the `# CONFIG_IMA is not set` caveat, when `at_risk`.
    pub warning: Option<String>,
}

/// Checks GRUB command-line parameters for `lockdown=` or `module.sig_enforce=1` alongside a
/// CachyOS kernel and DKMS modules.
///
/// CachyOS kernels build with `# CONFIG_IMA is not set`, so `load_uefi_certs()` does not load
/// `MokListRT` into the `.machine` keyring. Under default parameters (`lockdown=none`,
/// `sig_enforce=N`) DKMS modules load normally, but manually forcing `lockdown=integrity` or
/// `module.sig_enforce=1` will cause MOK-signed DKMS modules to fail with `Operation not
/// permitted`.
pub fn check_cachyos_lockdown_risk(
    grub_cfg: &GrubConfig,
    has_cachyos_kernel: bool,
    has_dkms_modules: bool,
) -> CachyOsLockdownRisk {
    let mut has_lockdown_param = false;
    let mut has_sig_enforce_param = false;
    let mut offending_params = Vec::new();

    for token in grub_cfg
        .cmdline_linux
        .split_whitespace()
        .chain(grub_cfg.cmdline_linux_default.split_whitespace())
    {
        if let Some(val) = token.strip_prefix("lockdown=") {
            if !val.eq_ignore_ascii_case("none") && !val.is_empty() {
                has_lockdown_param = true;
                if !offending_params.iter().any(|p| p == token) {
                    offending_params.push(token.to_owned());
                }
            }
        } else if token == "module.sig_enforce" {
            has_sig_enforce_param = true;
            if !offending_params.iter().any(|p| p == token) {
                offending_params.push(token.to_owned());
            }
        } else if let Some(val) = token.strip_prefix("module.sig_enforce=")
            && matches!(val, "1" | "y" | "Y" | "yes" | "true")
        {
            has_sig_enforce_param = true;
            if !offending_params.iter().any(|p| p == token) {
                offending_params.push(token.to_owned());
            }
        }
    }

    let at_risk =
        has_cachyos_kernel && has_dkms_modules && (has_lockdown_param || has_sig_enforce_param);
    let warning = if at_risk {
        Some(format!(
            "GRUB kernel command line sets {} while using a CachyOS kernel with DKMS modules. \
             CachyOS kernels are built with '# CONFIG_IMA is not set', so UEFI MokListRT keys are \
             not loaded into the .machine keyring and MOK-signed DKMS modules will fail to load \
             with 'Operation not permitted'. Remove these parameters for CachyOS kernels or use \
             prebuilt CachyOS modules instead of DKMS.",
            offending_params.join(", ")
        ))
    } else {
        None
    };

    CachyOsLockdownRisk {
        has_lockdown_param,
        has_sig_enforce_param,
        at_risk,
        offending_params,
        warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::SID_CONTAINER_HELD;
    use crate::testkit::{FakeRunner, Fixture, TempDir};

    fn write_file(root: &SysRoot, rel: &str, contents: &[u8]) {
        let p = root.path(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, contents).expect("write");
    }

    fn fixture(stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: "test/mokutil".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    #[test]
    fn efivar_parsing_and_passive_read() {
        assert_eq!(parse_efivar(&[6, 0, 0, 0, 1]), SecureBoot::Enabled);
        assert_eq!(parse_efivar(&[6, 0, 0, 0, 0]), SecureBoot::Disabled);
        assert_eq!(parse_efivar(&[]), SecureBoot::Unknown);
        assert_eq!(parse_efivar(&[6, 0, 0, 0]), SecureBoot::Unknown);
        assert_eq!(parse_efivar(&[6, 0, 0, 0, 2]), SecureBoot::Unknown);
        assert_eq!(parse_efivar(&[6, 0, 0, 0, 1, 0]), SecureBoot::Unknown);

        let tmp = TempDir::new("sb").expect("tmp");
        let root = SysRoot::at(tmp.path());
        // No /sys/firmware/efi -> legacy BIOS -> Disabled.
        assert_eq!(secure_boot(&root), SecureBoot::Disabled);

        // /sys/firmware/efi without readable efivars -> Unknown.
        fs::create_dir_all(root.path("/sys/firmware/efi")).expect("mkdir");
        assert_eq!(secure_boot(&root), SecureBoot::Unknown);

        // Readable efivars without SecureBoot variable -> Disabled.
        fs::create_dir_all(root.path("/sys/firmware/efi/efivars")).expect("mkdir");
        assert_eq!(secure_boot(&root), SecureBoot::Disabled);

        // Enabled byte.
        write_file(&root, SECURE_BOOT_EFIVAR, &[6, 0, 0, 0, 1]);
        assert_eq!(secure_boot(&root), SecureBoot::Enabled);

        // Disabled byte.
        write_file(&root, SECURE_BOOT_EFIVAR, &[6, 0, 0, 0, 0]);
        assert_eq!(secure_boot(&root), SecureBoot::Disabled);

        // Corrupt length -> Unknown.
        write_file(&root, SECURE_BOOT_EFIVAR, &[6, 0]);
        assert_eq!(secure_boot(&root), SecureBoot::Unknown);

        assert_eq!(SecureBoot::Enabled.as_str(), "enabled");
        assert_eq!(SecureBoot::Disabled.as_str(), "disabled");
        assert_eq!(SecureBoot::Unknown.as_str(), "unknown");
    }

    #[test]
    fn discover_keypair_reads_dkms_framework_conf_and_sorted_dropins() {
        let tmp = TempDir::new("kp-dkms").expect("tmp");
        let root = SysRoot::at(tmp.path());

        write_file(&root, "/etc/mok/a.key", b"k");
        write_file(&root, "/etc/mok/a.pub", b"c");
        write_file(&root, "/etc/mok/b.key", b"k2");
        write_file(&root, "/etc/mok/b.der", b"c2");
        write_file(&root, "/var/lib/dkms/mok.key", b"fb-k");
        write_file(&root, "/var/lib/dkms/mok.pub", b"fb-c");

        write_file(
            &root,
            DKMS_FRAMEWORK_CONF,
            b"# commented out\n# mok_signing_key=/no/such\nmok_signing_key=\"/etc/mok/a.key\" # inline\nmok_certificate='/etc/mok/a.pub'\n",
        );
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/etc/mok/a.key"),
                cert: PathBuf::from("/etc/mok/a.pub"),
            })
        );

        // Drop-in files load in sorted order; 20 overrides 10; non-.conf files are ignored.
        write_file(
            &root,
            "/etc/dkms/framework.conf.d/10-first.conf",
            b"mok_certificate=/etc/mok/a.pub\n",
        );
        write_file(
            &root,
            "/etc/dkms/framework.conf.d/20-second.conf",
            b"export mok_signing_key = /etc/mok/b.key\nmok_certificate = \"/etc/mok/b.der\"\n",
        );
        write_file(
            &root,
            "/etc/dkms/framework.conf.d/99-ignored.txt",
            b"mok_signing_key=/etc/mok/a.key\n",
        );
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/etc/mok/b.key"),
                cert: PathBuf::from("/etc/mok/b.der"),
            })
        );
    }

    #[test]
    fn discover_keypair_rejects_relative_and_traversal_paths_and_falls_back() {
        let tmp = TempDir::new("kp-bad").expect("tmp");
        let root = SysRoot::at(tmp.path());

        write_file(&root, "/var/lib/dkms/mok.key", b"k");
        write_file(&root, "/var/lib/dkms/mok.der", b"c");

        // Unsafe traversal and relative paths in framework.conf are rejected, falling back to
        // standard Debian paths.
        write_file(
            &root,
            DKMS_FRAMEWORK_CONF,
            b"mok_signing_key=/var/lib/dkms/../dkms/mok.key\nmok_certificate=var/lib/dkms/mok.der\n",
        );
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/var/lib/dkms/mok.key"),
                cert: PathBuf::from("/var/lib/dkms/mok.der"),
            })
        );

        // Shell variable expansion is rejected too.
        assert_eq!(parse_conf_path("\"$dkms_tree/mok.key\""), None);
        assert_eq!(parse_conf_path("/etc/`id`/mok.key"), None);
        assert_eq!(parse_conf_path("../mok.key"), None);
    }

    #[test]
    fn discover_keypair_follows_standard_fallback_order() {
        let tmp = TempDir::new("kp-std").expect("tmp");
        let root = SysRoot::at(tmp.path());
        assert_eq!(discover_keypair(&root), None);

        // Lowest priority first, then add higher-priority pairs one by one.
        write_file(&root, "/etc/debian-update/mok.key", b"k");
        write_file(&root, "/etc/debian-update/mok.pub", b"c");
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/etc/debian-update/mok.key"),
                cert: PathBuf::from("/etc/debian-update/mok.pub"),
            })
        );

        write_file(&root, "/var/lib/shim-signed/mok/MOK.priv", b"k");
        write_file(&root, "/var/lib/shim-signed/mok/MOK.pem", b"c");
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/var/lib/shim-signed/mok/MOK.priv"),
                cert: PathBuf::from("/var/lib/shim-signed/mok/MOK.pem"),
            })
        );

        write_file(&root, "/var/lib/shim-signed/mok/MOK.der", b"c");
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/var/lib/shim-signed/mok/MOK.priv"),
                cert: PathBuf::from("/var/lib/shim-signed/mok/MOK.der"),
            })
        );

        write_file(&root, "/var/lib/dkms/mok.key", b"k");
        write_file(&root, "/var/lib/dkms/mok.der", b"c");
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/var/lib/dkms/mok.key"),
                cert: PathBuf::from("/var/lib/dkms/mok.der"),
            })
        );

        write_file(&root, "/var/lib/dkms/mok.pub", b"c");
        assert_eq!(
            discover_keypair(&root),
            Some(KeyPair {
                key: PathBuf::from("/var/lib/dkms/mok.key"),
                cert: PathBuf::from("/var/lib/dkms/mok.pub"),
            })
        );
    }

    #[test]
    fn parse_test_key_and_enrolled_subjects() {
        assert_eq!(
            parse_test_key("/var/lib/dkms/mok.pub is already enrolled\n"),
            Some(TestKey::Enrolled)
        );
        assert_eq!(
            parse_test_key("/var/lib/dkms/mok.pub is already in the enrollment request\n"),
            Some(TestKey::Pending)
        );
        assert_eq!(
            parse_test_key("/var/lib/dkms/mok.pub is not enrolled\n"),
            Some(TestKey::NotEnrolled)
        );
        for garbage in [
            "",
            "   ",
            "SecureBoot enabled",
            "a\nis already enrolled",
            "is enrolled",
        ] {
            assert_eq!(parse_test_key(garbage), None, "{garbage:?}");
        }

        assert_eq!(
            common_name("O=Debian, CN=DKMS module signing key"),
            Some("DKMS module signing key".into())
        );
        assert_eq!(
            common_name("CN=a, with comma, O=b"),
            Some("a, with comma".into())
        );
        assert_eq!(
            common_name("C = NO, O = Example, Inc., CN = Custom MOK, Ltd."),
            Some("Custom MOK, Ltd.".into())
        );
        assert_eq!(common_name("O=only-org"), None);
        assert_eq!(common_name("CN="), None);

        let enrolled_text = "\
[key 1]
SHA1 Fingerprint: aa:bb
Subject: CN=DKMS module signing key
Issuer: CN=DKMS module signing key

[key 2]
Subject: C=US, O=Example, Inc., CN=Host, MOK Key
";
        let set = parse_enrolled(enrolled_text).expect("parsed");
        assert!(set.contains("DKMS module signing key"));
        assert!(set.contains("Host, MOK Key"));
        assert_eq!(set.len(), 2);

        assert_eq!(parse_enrolled(""), None);
        assert_eq!(parse_enrolled("Subject: O=no-cn\n"), None);
    }

    #[test]
    fn zero_mokutil_calls_when_secure_boot_is_not_enabled() {
        let tmp = TempDir::new("sb-off").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/var/lib/dkms/mok.key", b"k");
        write_file(&root, "/var/lib/dkms/mok.pub", b"c");
        let kp = discover_keypair(&root).expect("kp");
        let runner = FakeRunner::new();

        for sb in [SecureBoot::Disabled, SecureBoot::Unknown] {
            assert_eq!(
                mok_state(&root, &runner, sb, Some(&kp)),
                MokState::NotNeeded
            );
            assert_eq!(mok_state(&root, &runner, sb, None), MokState::NotNeeded);
            assert_eq!(list_enrolled(&runner, sb), None);
        }
        assert!(runner.calls().is_empty(), "{:?}", runner.calls());
    }

    #[test]
    fn mok_state_transitions_and_missing_keypair() {
        let tmp = TempDir::new("mok-state").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let runner = FakeRunner::new();

        // No keypair -> Missing with zero calls.
        assert_eq!(
            mok_state(&root, &runner, SecureBoot::Enabled, None),
            MokState::Missing
        );
        let ghost = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };
        assert_eq!(
            mok_state(&root, &runner, SecureBoot::Enabled, Some(&ghost)),
            MokState::Missing
        );
        assert!(runner.calls().is_empty());

        // Create keypair files.
        write_file(&root, "/var/lib/dkms/mok.key", b"k");
        write_file(&root, "/var/lib/dkms/mok.pub", b"c");
        let kp = discover_keypair(&root).expect("kp");

        // Enrolled.
        let r_enrolled = FakeRunner::new().on(
            &["mokutil", "--test-key", "/var/lib/dkms/mok.pub"],
            fixture("/var/lib/dkms/mok.pub is already enrolled\n", "", 1),
        );
        assert_eq!(
            mok_state(&root, &r_enrolled, SecureBoot::Enabled, Some(&kp)),
            MokState::Enrolled
        );
        assert_eq!(r_enrolled.calls_to("mokutil").len(), 1);

        // Pending (from --test-key).
        let r_pending = FakeRunner::new().on(
            &["mokutil", "--test-key", "/var/lib/dkms/mok.pub"],
            fixture(
                "/var/lib/dkms/mok.pub is already in the enrollment request\n",
                "",
                0,
            ),
        );
        assert_eq!(
            mok_state(&root, &r_pending, SecureBoot::Enabled, Some(&kp)),
            MokState::Pending
        );

        // NotEnrolled + empty --list-new -> Missing.
        let r_missing = FakeRunner::new()
            .on(
                &["mokutil", "--test-key", "/var/lib/dkms/mok.pub"],
                fixture("/var/lib/dkms/mok.pub is not enrolled\n", "", 0),
            )
            .on(&["mokutil", "--list-new"], fixture("", "", 0));
        assert_eq!(
            mok_state(&root, &r_missing, SecureBoot::Enabled, Some(&kp)),
            MokState::Missing
        );
        assert_eq!(r_missing.calls_to("mokutil").len(), 2);

        // NotEnrolled + "MokNew is empty" on stderr -> Missing.
        let r_moknew_empty = FakeRunner::new()
            .on(
                &["mokutil", "--test-key", "/var/lib/dkms/mok.pub"],
                fixture("/var/lib/dkms/mok.pub is not enrolled\n", "", 0),
            )
            .on(
                &["mokutil", "--list-new"],
                fixture("", "MokNew is empty\n", 255),
            );
        assert_eq!(
            mok_state(&root, &r_moknew_empty, SecureBoot::Enabled, Some(&kp)),
            MokState::Missing
        );

        // NotEnrolled + something in --list-new -> Unknown (cannot tell if it's our key).
        let r_some_new = FakeRunner::new()
            .on(
                &["mokutil", "--test-key", "/var/lib/dkms/mok.pub"],
                fixture("/var/lib/dkms/mok.pub is not enrolled\n", "", 0),
            )
            .on(
                &["mokutil", "--list-new"],
                fixture("Subject: CN=Other Key\n", "", 0),
            );
        assert_eq!(
            mok_state(&root, &r_some_new, SecureBoot::Enabled, Some(&kp)),
            MokState::Unknown
        );

        // Unparseable --test-key output -> Unknown.
        let r_bad = FakeRunner::new().on(
            &["mokutil", "--test-key", "/var/lib/dkms/mok.pub"],
            fixture("", "Failed to read key\n", 1),
        );
        assert_eq!(
            mok_state(&root, &r_bad, SecureBoot::Enabled, Some(&kp)),
            MokState::Unknown
        );

        assert_eq!(MokState::NotNeeded.as_str(), "not_needed");
        assert_eq!(MokState::Enrolled.as_str(), "enrolled");
        assert_eq!(MokState::Pending.as_str(), "pending");
        assert_eq!(MokState::Missing.as_str(), "missing");
        assert_eq!(MokState::Unknown.as_str(), "unknown");
    }

    #[test]
    fn sid_container_held_fixtures_report_unknown_without_mokutil() {
        let tmp = TempDir::new("mok-fix").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/var/lib/dkms/mok.key", b"k");
        write_file(&root, "/var/lib/dkms/mok.pub", b"c");
        let kp = discover_keypair(&root).expect("kp");

        let runner = FakeRunner::from_capture(SID_CONTAINER_HELD)
            .expect("capture")
            .on(
                &["mokutil", "--test-key", "/var/lib/dkms/mok.pub"],
                Fixture::load(SID_CONTAINER_HELD, "root_mokutil_test_key_dkms").expect("fix"),
            )
            .on(
                &["mokutil", "--list-enrolled"],
                Fixture::load(SID_CONTAINER_HELD, "mokutil_enrolled_subjects").expect("fix"),
            );

        // mokutil is not installed in the sid container capture (rc 127) -> Unknown / None.
        assert_eq!(
            mok_state(&root, &runner, SecureBoot::Enabled, Some(&kp)),
            MokState::Unknown
        );
        assert_eq!(list_enrolled(&runner, SecureBoot::Enabled), None);
    }

    #[test]
    fn cert_format_detection_and_pem_resolution() {
        assert_eq!(
            detect_cert_format(
                Path::new("/var/lib/dkms/mok.pub"),
                Some(b"\x30\x82\x03\x00")
            ),
            CertFormat::Der
        );
        assert_eq!(
            detect_cert_format(
                Path::new("/var/lib/dkms/mok.pem"),
                Some(b"-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n")
            ),
            CertFormat::Pem
        );
        assert_eq!(
            detect_cert_format(Path::new("/etc/mok/key.crt"), None),
            CertFormat::Pem
        );
        assert_eq!(
            detect_cert_format(Path::new("/etc/mok/key.der"), None),
            CertFormat::Der
        );

        let kp_pub = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };
        assert_eq!(kp_pub.pem_sibling(), PathBuf::from("/var/lib/dkms/mok.pem"));
        assert_eq!(kp_pub.der_sibling(), PathBuf::from("/var/lib/dkms/mok.pub"));

        let tmp = TempDir::new("pem-res").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/var/lib/dkms/mok.key", b"PRIVATE");
        write_file(&root, "/var/lib/dkms/mok.pub", b"\x30\x82\x01\x02");

        // PEM sibling missing -> der_to_pem_cmd populated.
        let missing_pem = resolve_pem_cert(&root, &kp_pub).expect("resolve");
        assert_eq!(missing_pem.cert_der, PathBuf::from("/var/lib/dkms/mok.pub"));
        assert_eq!(missing_pem.cert_pem, PathBuf::from("/var/lib/dkms/mok.pem"));
        assert!(!missing_pem.pem_exists);
        let cmd = missing_pem.der_to_pem_cmd.expect("convert cmd");
        assert_eq!(cmd.program, OPENSSL);
        assert!(cmd.args.contains(&"-inform".to_owned()));
        assert!(cmd.args.contains(&"DER".to_owned()));
        assert!(cmd.args.contains(&"PEM".to_owned()));

        // Create PEM sibling -> pem_exists true and no conversion needed.
        write_file(
            &root,
            "/var/lib/dkms/mok.pem",
            b"-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n",
        );
        let present_pem = resolve_pem_cert(&root, &kp_pub).expect("resolve with pem");
        assert!(present_pem.pem_exists);
        assert!(present_pem.der_to_pem_cmd.is_none());

        // Traversal path rejected.
        let bad = KeyPair {
            key: PathBuf::from("/var/lib/dkms/../mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };
        assert!(resolve_pem_cert(&root, &bad).is_err());
    }

    #[test]
    fn plan_mok_enroll_refuses_when_sb_off_and_never_puts_password_on_argv() {
        let tmp = TempDir::new("mok-enroll").expect("tmp");
        let root = SysRoot::at(tmp.path());

        assert!(plan_mok_enroll(&root, SecureBoot::Disabled, None, true).is_err());
        assert!(plan_mok_enroll(&root, SecureBoot::Unknown, None, true).is_err());

        // New key with dkms available
        let plan_dkms =
            plan_mok_enroll(&root, SecureBoot::Enabled, None, true).expect("dkms enroll");
        assert!(plan_dkms.needs_key_generation);
        let keygen = plan_dkms.keygen_cmd.expect("keygen");
        assert_eq!(keygen.program, DKMS);
        assert_eq!(keygen.args, vec!["generate_mok"]);
        assert!(plan_dkms.pem_convert_cmd.is_some());
        assert_eq!(plan_dkms.import_cmd.program, MOKUTIL);
        assert_eq!(plan_dkms.import_cmd.args, vec!["--import", DEFAULT_MOK_DER]);
        assert!(
            !plan_dkms
                .import_cmd
                .args
                .iter()
                .any(|a| a.contains("pass") || a.contains("password"))
        );
        assert_eq!(plan_dkms.reboot_instructions.len(), 3);
        assert!(plan_dkms.reboot_instructions[0].contains("Enroll MOK"));

        // New key without dkms -> openssl req fallback
        let plan_ssl =
            plan_mok_enroll(&root, SecureBoot::Enabled, None, false).expect("openssl enroll");
        let ssl_cmd = plan_ssl.keygen_cmd.expect("openssl keygen");
        assert_eq!(ssl_cmd.program, OPENSSL);
        assert!(ssl_cmd.args.contains(&"req".to_owned()));

        // Existing key reused without overwriting
        write_file(&root, "/var/lib/dkms/mok.key", b"k");
        write_file(&root, "/var/lib/dkms/mok.pub", b"\x30\x82");
        write_file(
            &root,
            "/var/lib/dkms/mok.pem",
            b"-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
        );
        let kp = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };
        let reuse = plan_mok_enroll(&root, SecureBoot::Enabled, Some(&kp), true).expect("reuse");
        assert!(!reuse.needs_key_generation);
        assert!(reuse.keygen_cmd.is_none());
        assert!(reuse.pem_convert_cmd.is_none());
    }

    #[test]
    fn check_cachyos_lockdown_risk_flags_ima_caveat() {
        let clean_cfg = GrubConfig {
            cmdline_linux_default: "quiet splash lockdown=none module.sig_enforce=0".to_owned(),
            ..GrubConfig::default()
        };
        let clean = check_cachyos_lockdown_risk(&clean_cfg, true, true);
        assert!(!clean.at_risk);
        assert!(!clean.has_lockdown_param);
        assert!(!clean.has_sig_enforce_param);
        assert!(clean.warning.is_none());

        let risky_cfg = GrubConfig {
            cmdline_linux: "lockdown=integrity".to_owned(),
            cmdline_linux_default: "quiet module.sig_enforce=1".to_owned(),
            ..GrubConfig::default()
        };
        let risky = check_cachyos_lockdown_risk(&risky_cfg, true, true);
        assert!(risky.at_risk);
        assert!(risky.has_lockdown_param);
        assert!(risky.has_sig_enforce_param);
        assert_eq!(
            risky.offending_params,
            vec!["lockdown=integrity", "module.sig_enforce=1"]
        );
        assert!(
            risky
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("CONFIG_IMA is not set") && w.contains("MokListRT"))
        );

        // Not at risk when no CachyOS kernel or no DKMS modules
        assert!(!check_cachyos_lockdown_risk(&risky_cfg, false, true).at_risk);
        assert!(!check_cachyos_lockdown_risk(&risky_cfg, true, false).at_risk);
    }
}
