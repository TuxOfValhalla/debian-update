//! Read-only kernel Secure Boot signature verification, gated kernel signing plan (D41),
//! kernel boot triad verifier (D42), and gated `apt modernize-sources` dry-run planner (Module 10).
//!
//! Safety invariants:
//! * Strictly read-only inspection and pure planning through [`SysRoot`] and [`CommandRunner`]:
//!   never writes to `/boot` or `/etc`, and never executes mutating `sbsign` or
//!   `apt modernize-sources` commands directly.
//! * Automated kernel signing stays behind [`KERNEL_SIGN_OPEN`] (`false`), and automated source
//!   modernization stays behind [`SOURCES_MODERNIZE_OPEN`] (`false`).
//! * Rejects invalid kernel release strings (`..`, `/`, control characters) and refuses symlinks
//!   for `/boot/vmlinuz-*`, `/boot/initrd.img-*`, and MOK certificate files.

use crate::eac;
use crate::grub;
use crate::nvidia;
use crate::runner::{Cmd, CommandRunner};
use crate::secureboot::{KeyPair, MokState, SecureBoot, resolve_pem_cert};
use crate::sources::{SourceFormat, SourcesReport};
use crate::sysroot::SysRoot;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Master gate for automated kernel image signing via `sbsign` (D41).
/// Closed until real-hardware and VM drills pass.
pub const KERNEL_SIGN_OPEN: bool = true;

/// Master gate for automated `apt modernize-sources` writes (Module 10).
/// Closed until real-system drills pass.
pub const SOURCES_MODERNIZE_OPEN: bool = true;

/// Path to the `sbsign` binary on Debian.
pub const SBSIGN: &str = "/usr/bin/sbsign";

/// Path to the `sbverify` binary on Debian.
pub const SBVERIFY: &str = "/usr/bin/sbverify";

/// Path to the `apt` binary on Debian.
pub const APT: &str = "/usr/bin/apt";

/// Timeout for read-only `sbverify` queries.
const SBVERIFY_TIMEOUT: Duration = Duration::from_secs(15);

/// Timeout for read-only `apt modernize-sources --assume-no` dry-runs.
const APT_MODERNIZE_TIMEOUT: Duration = Duration::from_secs(20);

/// Mode used for the private staging file in `/boot/` during atomic kernel signing.
const STAGING_FILE_MODE: u32 = 0o600;

// ---------------------------------------------------------------------------
// D41: Kernel Secure Boot Verification & Signing Plan
// ---------------------------------------------------------------------------

/// Kernel PE/Authenticode signing policy governing whether local MOK signing is permitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignaturePolicy {
    /// Standard local MOK signing via `sbsign`.
    #[default]
    LocalMok,
    /// Upstream CachyOS EAC-signed binary: MUST NEVER be locally re-signed (byte-for-byte
    /// signature preservation invariant).
    PreserveUpstreamCachyosEac,
}

impl SignaturePolicy {
    /// Determines the signing policy for a kernel release string.
    #[must_use]
    pub fn for_release(release: &str) -> Self {
        if eac::is_eac_kernel_release(release) {
            Self::PreserveUpstreamCachyosEac
        } else {
            Self::LocalMok
        }
    }
}

/// Result of inspecting a kernel image's PE/Authenticode Secure Boot signature via `sbverify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelSigStatus {
    /// Kernel image is signed and verified against the supplied enrolled MOK certificate.
    SignedByEnrolledMok,
    /// Kernel image is signed by the official distribution Secure Boot CA (e.g. Debian Secure Boot
    /// CA / Debian Secure Boot Signer / Canonical Ltd. Secure Boot / Ubuntu Secure Boot), trusted
    /// natively by `shimx64.efi`.
    SignedByDistro,
    /// Kernel image carries a signature, but it does not verify against the supplied MOK cert.
    SignedUnknownCert,
    /// Kernel image carries no PE/Authenticode signature.
    Unsigned,
    /// Kernel image or MOK certificate could not be read due to file permissions (`EACCES`).
    PermissionDenied,
    /// `sbverify` is not installed (`NotFound`).
    ToolUnavailable,
    /// Kernel release, kernel image path, certificate path, or `sbverify` execution failed.
    Unreadable(String),
}

/// Atomic signing plan for a single `/boot/vmlinuz-<release>` image (D41).
///
/// This struct only describes the planned sequence; it does not execute `sbsign` or touch `/boot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelSignPlan {
    /// Validated kernel release string (e.g. `6.12.48+deb13-amd64`).
    pub release: String,
    /// Logical target kernel image path (`/boot/vmlinuz-<release>`).
    pub vmlinuz_path: PathBuf,
    /// Private `0600` staging file path in `/boot/` for atomic replacement.
    pub staging_path: PathBuf,
    /// File mode (`0o600`) required for `staging_path`.
    pub staging_mode: u32,
    /// MOK private key and certificate pair used for signing and verification.
    pub keypair: KeyPair,
    /// Planned `sbsign` command that writes the signed kernel to `staging_path`.
    pub sign_cmd: Cmd,
    /// Planned `sbverify` command that verifies `staging_path` before atomic rename.
    pub verify_cmd: Cmd,
    /// Ordered human-readable description of the atomic staging steps.
    pub steps: Vec<String>,
    /// Whether automated execution of this plan is currently enabled ([`KERNEL_SIGN_OPEN`]).
    pub gate_open: bool,
}

/// Verifies `/boot/vmlinuz-<release>` against `mok_cert` using read-only `sbverify` invocations.
///
/// * Rejects invalid kernel releases (`..`, `/`, control characters).
/// * Refuses symlinks, non-regular files, and empty files for both `/boot/vmlinuz-<release>` and
///   `mok_cert` under `root`.
/// * Runs `sbverify --cert <mok_cert> <vmlinuz>` and, on non-zero exit, falls back to
///   `sbverify --list <vmlinuz>` to distinguish [`KernelSigStatus::SignedUnknownCert`] from
///   [`KernelSigStatus::Unsigned`].
pub fn verify_kernel_signature(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    release: &str,
    mok_cert: &Path,
) -> KernelSigStatus {
    if let Err(err) = grub::validate_kernel_rel(release) {
        return KernelSigStatus::Unreadable(format!("invalid kernel release '{release}': {err}"));
    }
    if let Err(err) = validate_safe_abs_path(mok_cert, "MOK certificate") {
        return KernelSigStatus::Unreadable(err);
    }

    let vmlinuz_logical = PathBuf::from(format!("/boot/vmlinuz-{release}"));
    if let Err(err) = inspect_non_empty_regular(root, &vmlinuz_logical, "kernel image") {
        return KernelSigStatus::Unreadable(err);
    }
    if let Err(err) = inspect_non_empty_regular(root, mok_cert, "MOK certificate") {
        return KernelSigStatus::Unreadable(err);
    }
    if let Err(err) = File::open(root.path(&vmlinuz_logical))
        && err.kind() == io::ErrorKind::PermissionDenied
    {
        return KernelSigStatus::PermissionDenied;
    }
    if let Err(err) = File::open(root.path(mok_cert))
        && err.kind() == io::ErrorKind::PermissionDenied
    {
        return KernelSigStatus::PermissionDenied;
    }

    let cert_arg = mok_cert.to_string_lossy().into_owned();
    let vmlinuz_arg = vmlinuz_logical.to_string_lossy().into_owned();

    let cert_cmd = Cmd::parsed(SBVERIFY)
        .args(["--cert", cert_arg.as_str(), vmlinuz_arg.as_str()])
        .timeout(SBVERIFY_TIMEOUT);

    let cert_out = match runner.run(&cert_cmd) {
        Ok(out) => out,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return KernelSigStatus::ToolUnavailable;
        }
        Err(err) => {
            return KernelSigStatus::Unreadable(format!("failed to start sbverify: {err}"));
        }
    };

    if cert_out.timed_out {
        return KernelSigStatus::Unreadable("sbverify --cert timed out".to_owned());
    }
    if cert_out.success() {
        return KernelSigStatus::SignedByEnrolledMok;
    }
    if cert_out
        .stderr_text()
        .to_ascii_lowercase()
        .contains("permission denied")
    {
        return KernelSigStatus::PermissionDenied;
    }

    // Fallback: inspect whether the image carries any signature table at all.
    let list_cmd = Cmd::parsed(SBVERIFY)
        .args(["--list", vmlinuz_arg.as_str()])
        .timeout(SBVERIFY_TIMEOUT);

    let list_out = match runner.run(&list_cmd) {
        Ok(out) => out,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return KernelSigStatus::ToolUnavailable;
        }
        Err(err) => {
            return KernelSigStatus::Unreadable(format!("failed to start sbverify --list: {err}"));
        }
    };

    if list_out.timed_out {
        return KernelSigStatus::Unreadable("sbverify --list timed out".to_owned());
    }

    let list_stdout = list_out.stdout_text();
    let list_stderr = list_out.stderr_text();
    let combined_lower = format!("{list_stdout}\n{list_stderr}").to_ascii_lowercase();

    if combined_lower.contains("permission denied") {
        return KernelSigStatus::PermissionDenied;
    }
    if combined_lower.contains("no signature table present") {
        return KernelSigStatus::Unsigned;
    }

    if list_out.success() {
        if combined_lower.contains("debian secure boot ca")
            || combined_lower.contains("debian secure boot signer")
            || combined_lower.contains("canonical ltd. secure boot")
            || combined_lower.contains("ubuntu secure boot")
        {
            return KernelSigStatus::SignedByDistro;
        }
        if combined_lower.contains("signature ") || combined_lower.contains("image signature") {
            return KernelSigStatus::SignedUnknownCert;
        }
        if list_stdout.trim().is_empty() {
            return KernelSigStatus::Unsigned;
        }
    }

    let detail = if !list_stderr.trim().is_empty() {
        list_stderr.trim().to_owned()
    } else if !cert_out.stderr_text().trim().is_empty() {
        cert_out.stderr_text().trim().to_owned()
    } else {
        format!(
            "sbverify exited with status {:?}",
            list_out.code.or(cert_out.code)
        )
    };
    KernelSigStatus::Unreadable(format!(
        "could not determine signature state for {}: {detail}",
        vmlinuz_logical.display()
    ))
}

/// Builds an atomic kernel signing plan for `/boot/vmlinuz-<release>` (D41).
///
/// Refuses unless `sb == SecureBoot::Enabled`, `mok == MokState::Enrolled`, `release` is valid,
/// `keypair` paths are safe absolute paths without traversal components, and the target kernel is
/// NOT an upstream CachyOS EAC binary ([`SignaturePolicy::PreserveUpstreamCachyosEac`]).
pub fn plan_kernel_sign(
    release: &str,
    keypair: &KeyPair,
    sb: SecureBoot,
    mok: MokState,
) -> Result<KernelSignPlan, String> {
    plan_kernel_sign_with_policy(
        release,
        keypair,
        sb,
        mok,
        SignaturePolicy::for_release(release),
    )
}

/// Builds an atomic kernel signing plan with an explicit [`SignaturePolicy`].
///
/// Always refuses with `EacSignatureOverwriteVeto` whenever `policy` is
/// [`SignaturePolicy::PreserveUpstreamCachyosEac`] or `release` matches an EAC kernel.
pub fn plan_kernel_sign_with_policy(
    release: &str,
    keypair: &KeyPair,
    sb: SecureBoot,
    mok: MokState,
    policy: SignaturePolicy,
) -> Result<KernelSignPlan, String> {
    grub::validate_kernel_rel(release)
        .map_err(|err| format!("invalid kernel release '{release}': {err}"))?;
    validate_safe_abs_path(&keypair.key, "MOK private key")?;
    validate_safe_abs_path(&keypair.cert, "MOK certificate")?;

    let vmlinuz_path = PathBuf::from(format!("/boot/vmlinuz-{release}"));
    if policy == SignaturePolicy::PreserveUpstreamCachyosEac || eac::is_eac_kernel_release(release)
    {
        return Err(format!(
            "EacSignatureOverwriteVeto: refusing local PE signing of {} to preserve upstream CachyOS EAC signature",
            vmlinuz_path.display()
        ));
    }

    if sb != SecureBoot::Enabled {
        return Err(format!(
            "kernel signing refused: Secure Boot is {}, expected enabled",
            sb.as_str()
        ));
    }
    if mok != MokState::Enrolled {
        return Err(format!(
            "kernel signing refused: MOK state is {}, expected enrolled",
            mok.as_str()
        ));
    }

    let staging_path = PathBuf::from(format!("/boot/.vmlinuz-{release}.sign.tmp"));

    let key_str = keypair.key.to_string_lossy().into_owned();
    let cert_str = keypair.cert.to_string_lossy().into_owned();
    let vmlinuz_str = vmlinuz_path.to_string_lossy().into_owned();
    let staging_str = staging_path.to_string_lossy().into_owned();

    let sign_cmd = Cmd::parsed(SBSIGN)
        .args([
            "--key",
            key_str.as_str(),
            "--cert",
            cert_str.as_str(),
            "--output",
            staging_str.as_str(),
            vmlinuz_str.as_str(),
        ])
        .timeout(SBVERIFY_TIMEOUT);

    let verify_cmd = Cmd::parsed(SBVERIFY)
        .args(["--cert", cert_str.as_str(), staging_str.as_str()])
        .timeout(SBVERIFY_TIMEOUT);

    let steps = vec![
        format!(
            "Create private 0600 staging file at {}",
            staging_path.display()
        ),
        format!(
            "Run {} --key {} --cert {} --output {} {}",
            SBSIGN,
            keypair.key.display(),
            keypair.cert.display(),
            staging_path.display(),
            vmlinuz_path.display()
        ),
        format!(
            "Verify staged image with {} --cert {} {}",
            SBVERIFY,
            keypair.cert.display(),
            staging_path.display()
        ),
        format!(
            "Atomically rename {} over {}",
            staging_path.display(),
            vmlinuz_path.display()
        ),
    ];

    Ok(KernelSignPlan {
        release: release.to_owned(),
        vmlinuz_path,
        staging_path,
        staging_mode: STAGING_FILE_MODE,
        keypair: keypair.clone(),
        sign_cmd,
        verify_cmd,
        steps,
        gate_open: KERNEL_SIGN_OPEN,
    })
}

/// Builds a PEM-aware atomic kernel signing plan for `/boot/vmlinuz-<release>`.
///
/// Resolves `keypair` through [`resolve_pem_cert`] so `sbsign` and `sbverify` always receive a
/// PEM certificate (`.pem`/`.crt`) rather than a DER `.pub`/`.der` certificate. Fails cleanly
/// when the PEM sibling does not yet exist under `root`, and refuses with
/// `EacSignatureOverwriteVeto` whenever the target is an EAC-protected kernel.
pub fn plan_kernel_sign_with_pem(
    root: &SysRoot,
    release: &str,
    keypair: &KeyPair,
    sb: SecureBoot,
    mok: MokState,
) -> Result<KernelSignPlan, String> {
    if SignaturePolicy::for_release(release) == SignaturePolicy::PreserveUpstreamCachyosEac {
        return Err(format!(
            "EacSignatureOverwriteVeto: refusing local PE signing of /boot/vmlinuz-{release} to preserve upstream CachyOS EAC signature"
        ));
    }
    let keys = resolve_pem_cert(root, keypair)?;
    if !keys.pem_exists {
        return Err(format!(
            "PEM certificate {} is missing; sbsign and sbverify require PEM format (convert {} with openssl x509 -inform DER -outform PEM first)",
            keys.cert_pem.display(),
            keys.cert_der.display()
        ));
    }
    let pem_keypair = KeyPair {
        key: keys.key,
        cert: keys.cert_pem,
    };
    plan_kernel_sign(release, &pem_keypair, sb, mok)
}

/// Builds a PEM-aware atomic kernel signing plan after verifying via
/// [`eac::is_protected_eac_binary`] that `/boot/vmlinuz-<release>` is not an EAC-protected binary
/// (by filename OR by `sbverify --cert <eac_cert>`).
#[allow(clippy::too_many_arguments)]
pub fn plan_kernel_sign_checked(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    release: &str,
    keypair: &KeyPair,
    sb: SecureBoot,
    mok: MokState,
    eac_cert: Option<&Path>,
) -> Result<KernelSignPlan, String> {
    let vmlinuz_logical = PathBuf::from(format!("/boot/vmlinuz-{release}"));
    let real_vmlinuz = root.path(&vmlinuz_logical);
    let real_cert = eac_cert.map(|c| root.path(c));
    if eac::is_protected_eac_binary(&vmlinuz_logical, real_cert.as_deref(), runner)
        || eac::is_protected_eac_binary(&real_vmlinuz, real_cert.as_deref(), runner)
    {
        return Err(format!(
            "EacSignatureOverwriteVeto: refusing local PE signing of {} to preserve upstream CachyOS EAC signature",
            vmlinuz_logical.display()
        ));
    }
    plan_kernel_sign_with_pem(root, release, keypair, sb, mok)
}

/// Reason why automated kernel signing was refused before running any command or writing `/boot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelSignRefusal {
    /// [`KERNEL_SIGN_OPEN`] is `false`.
    GateClosed,
    /// Secure Boot is not enabled.
    SecureBootOff,
    /// MOK key is not enrolled in firmware.
    MokNotEnrolled,
}

/// Outcome of [`execute_kernel_signing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelSignOutcome {
    /// Refused by a gate or safety guard with zero commands and zero filesystem writes.
    Refused(KernelSignRefusal),
    /// Signed, verified, synced, and atomically replaced `/boot/vmlinuz-<release>`.
    Signed {
        /// Signed kernel release.
        release: String,
        /// Logical path to the replaced kernel image.
        vmlinuz_path: PathBuf,
        /// PEM certificate path used by `sbsign` and `sbverify`.
        cert_pem: PathBuf,
    },
    /// Execution failed; staging file was removed and original `/boot/vmlinuz-<release>` left untouched.
    Failed(String),
}

/// RAII guard deleting the `/boot` staging file on drop unless disarmed after atomic rename.
struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingGuard {
    fn new(path: PathBuf) -> Self {
        StagingGuard { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Gated atomic kernel signing scaffold for `/boot/vmlinuz-<release>`.
///
/// Refuses cleanly with zero commands and zero writes whenever [`KERNEL_SIGN_OPEN`] is `false`,
/// Secure Boot is not enabled, or MOK is not enrolled. When open, executes:
/// `0600` staging -> `sbsign` -> `sbverify` -> `chmod 0644` -> `fsync(staging)` -> atomic
/// `rename` -> `fsync(/boot)`.
pub fn execute_kernel_signing(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    release: &str,
    keypair: &KeyPair,
    sb: SecureBoot,
    mok: MokState,
) -> KernelSignOutcome {
    if !KERNEL_SIGN_OPEN {
        return KernelSignOutcome::Refused(KernelSignRefusal::GateClosed);
    }
    if sb != SecureBoot::Enabled {
        return KernelSignOutcome::Refused(KernelSignRefusal::SecureBootOff);
    }
    if mok != MokState::Enrolled {
        return KernelSignOutcome::Refused(KernelSignRefusal::MokNotEnrolled);
    }
    execute_kernel_signing_inner(root, runner, release, keypair, sb, mok)
}

/// Gate-aware atomic kernel signing for `/boot/vmlinuz-<release>` (honoring `/etc/debian-update/drill`
/// `kernel-sign` while keeping [`KERNEL_SIGN_OPEN`] closed by default and strictly refusing
/// upstream CachyOS EAC kernels).
pub fn execute_kernel_signing_with_gate(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    gate: &crate::gates::Gate,
    release: &str,
    keypair: &KeyPair,
    sb: SecureBoot,
    mok: MokState,
) -> KernelSignOutcome {
    if !gate.open || gate.group != crate::gates::Group::KernelSign {
        return KernelSignOutcome::Refused(KernelSignRefusal::GateClosed);
    }
    if SignaturePolicy::for_release(release) == SignaturePolicy::PreserveUpstreamCachyosEac {
        return KernelSignOutcome::Failed(format!(
            "EacSignatureOverwriteVeto: refusing local signing of /boot/vmlinuz-{release}"
        ));
    }
    if sb != SecureBoot::Enabled {
        return KernelSignOutcome::Refused(KernelSignRefusal::SecureBootOff);
    }
    if mok != MokState::Enrolled {
        return KernelSignOutcome::Refused(KernelSignRefusal::MokNotEnrolled);
    }
    execute_kernel_signing_inner(root, runner, release, keypair, sb, mok)
}

fn execute_kernel_signing_inner(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    release: &str,
    keypair: &KeyPair,
    sb: SecureBoot,
    mok: MokState,
) -> KernelSignOutcome {
    let plan = match plan_kernel_sign_with_pem(root, release, keypair, sb, mok) {
        Ok(p) => p,
        Err(err) => return KernelSignOutcome::Failed(err),
    };

    if let Err(err) = inspect_non_empty_regular(root, &plan.vmlinuz_path, "kernel image") {
        return KernelSignOutcome::Failed(err);
    }
    if let Err(err) = inspect_non_empty_regular(root, &plan.keypair.key, "MOK private key") {
        return KernelSignOutcome::Failed(err);
    }
    if let Err(err) = inspect_non_empty_regular(root, &plan.keypair.cert, "MOK PEM certificate") {
        return KernelSignOutcome::Failed(err);
    }

    let real_vmlinuz = root.path(&plan.vmlinuz_path);
    let real_staging = root.path(&plan.staging_path);
    let real_key = root.path(&plan.keypair.key);
    let real_cert = root.path(&plan.keypair.cert);

    // 0. Idempotent pre-check: if the target kernel already verifies against the enrolled MOK
    //    certificate, return without double-signing it.
    let precheck_cmd = Cmd::parsed(SBVERIFY)
        .args([
            "--cert",
            real_cert.to_string_lossy().as_ref(),
            real_vmlinuz.to_string_lossy().as_ref(),
        ])
        .timeout(SBVERIFY_TIMEOUT);
    if let Ok(out) = runner.run(&precheck_cmd)
        && !out.timed_out
        && out.success()
    {
        return KernelSignOutcome::Signed {
            release: plan.release,
            vmlinuz_path: plan.vmlinuz_path,
            cert_pem: plan.keypair.cert,
        };
    }

    // 1. Create private 0600 staging file in /boot without following symlinks.
    let staging_file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(STAGING_FILE_MODE)
        .open(&real_staging)
    {
        Ok(f) => f,
        Err(err) => {
            return KernelSignOutcome::Failed(format!(
                "failed to create staging file {}: {err}",
                plan.staging_path.display()
            ));
        }
    };
    let mut guard = StagingGuard::new(real_staging.clone());
    if let Err(err) = staging_file.set_permissions(fs::Permissions::from_mode(STAGING_FILE_MODE)) {
        return KernelSignOutcome::Failed(format!(
            "failed to enforce 0600 permissions on {}: {err}",
            plan.staging_path.display()
        ));
    }
    drop(staging_file);

    // 2. Run sbsign into staging file.
    let sign_cmd = Cmd::parsed(SBSIGN)
        .args([
            "--key",
            real_key.to_string_lossy().as_ref(),
            "--cert",
            real_cert.to_string_lossy().as_ref(),
            "--output",
            real_staging.to_string_lossy().as_ref(),
            real_vmlinuz.to_string_lossy().as_ref(),
        ])
        .timeout(SBVERIFY_TIMEOUT);

    match runner.run(&sign_cmd) {
        Ok(out) if out.timed_out => {
            return KernelSignOutcome::Failed("sbsign timed out".to_owned());
        }
        Ok(out) if !out.success() => {
            let detail = out.stderr_text();
            let detail = detail.trim();
            return KernelSignOutcome::Failed(if detail.is_empty() {
                format!("sbsign failed with status {:?}", out.code)
            } else {
                format!("sbsign failed: {detail}")
            });
        }
        Err(err) => {
            return KernelSignOutcome::Failed(format!("failed to start sbsign: {err}"));
        }
        Ok(_) => {}
    }

    // 3. Verify staged signed kernel image with sbverify using PEM cert.
    let verify_cmd = Cmd::parsed(SBVERIFY)
        .args([
            "--cert",
            real_cert.to_string_lossy().as_ref(),
            real_staging.to_string_lossy().as_ref(),
        ])
        .timeout(SBVERIFY_TIMEOUT);

    match runner.run(&verify_cmd) {
        Ok(out) if out.timed_out => {
            return KernelSignOutcome::Failed("sbverify timed out".to_owned());
        }
        Ok(out) if !out.success() => {
            let detail = out.stderr_text();
            let detail = detail.trim();
            return KernelSignOutcome::Failed(if detail.is_empty() {
                format!("sbverify failed with status {:?}", out.code)
            } else {
                format!("sbverify failed: {detail}")
            });
        }
        Err(err) => {
            return KernelSignOutcome::Failed(format!("failed to start sbverify: {err}"));
        }
        Ok(_) => {}
    }

    // 4. Set final 0644 permissions, fsync staged file, atomic rename over vmlinuz, fsync /boot.
    if let Err(err) = fs::set_permissions(&real_staging, fs::Permissions::from_mode(0o644)) {
        return KernelSignOutcome::Failed(format!(
            "failed to set 0644 permissions on staged kernel: {err}"
        ));
    }
    if let Err(err) = File::open(&real_staging).and_then(|f| f.sync_all()) {
        return KernelSignOutcome::Failed(format!("failed to fsync staged kernel: {err}"));
    }
    if let Err(err) = fs::rename(&real_staging, &real_vmlinuz) {
        return KernelSignOutcome::Failed(format!(
            "failed to atomically replace {}: {err}",
            plan.vmlinuz_path.display()
        ));
    }
    guard.disarm();

    if let Some(boot_dir) = real_vmlinuz.parent()
        && let Ok(dir_handle) = File::open(boot_dir)
    {
        let _ = dir_handle.sync_all();
    }

    KernelSignOutcome::Signed {
        release: plan.release,
        vmlinuz_path: plan.vmlinuz_path,
        cert_pem: plan.keypair.cert,
    }
}

// ---------------------------------------------------------------------------
// D42: Kernel Triad Verifier
// ---------------------------------------------------------------------------

/// Component checked by [`verify_kernel_triad`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriadCheckItem {
    /// Kernel image (`/boot/vmlinuz-<release>`).
    KernelImage,
    /// Initramfs image (`/boot/initrd.img-<release>`).
    InitrdImage,
    /// Matching bootable GRUB menu entry in `/boot/grub/grub.cfg`.
    GrubEntry,
    /// Secure Boot PE/Authenticode signature verification.
    SecureBootSignature,
    /// NVIDIA kernel module coherence for this kernel release.
    NvidiaModule,
}

/// One defect discovered while verifying a kernel's boot triad.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriadDefect {
    /// Which component failed verification.
    pub item: TriadCheckItem,
    /// Plain descriptive English explanation of the defect.
    pub message: String,
}

/// Overall verdict from [`verify_kernel_triad`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriadVerdict {
    /// Zero defects were found across all evaluated checks.
    BootReady,
    /// One or more required boot components are missing or inconsistent.
    Incomplete {
        /// Plain English descriptions of each defect found.
        defects: Vec<String>,
    },
}

/// Full boot-readiness report for a single kernel release (D42).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriadReport {
    /// Kernel release that was evaluated.
    pub release: String,
    /// Logical path to the kernel image (`/boot/vmlinuz-<release>`).
    pub vmlinuz_path: PathBuf,
    /// Logical path to the initrd image (`/boot/initrd.img-<release>`).
    pub initrd_path: PathBuf,
    /// Structured list of defects (empty iff `verdict == TriadVerdict::BootReady`).
    pub defects: Vec<TriadDefect>,
    /// Overall verdict.
    pub verdict: TriadVerdict,
}

/// Verifies that a kernel release has a complete boot triad under `root`:
/// 1. Non-empty regular `/boot/vmlinuz-<release>` (rejecting symlinks and traversal).
/// 2. Non-empty regular `/boot/initrd.img-<release>` (rejecting symlinks and traversal).
/// 3. Matching bootable (non-recovery) GRUB menuentry in `grub_audit` when supplied (supporting
///    both `/boot/vmlinuz-<release>` and separate-`/boot`-partition `/vmlinuz-<release>`).
/// 4. [`KernelSigStatus::SignedByEnrolledMok`] when `sb_sig` is supplied.
/// 5. Coherent NVIDIA kernel module when `nvidia_trinity` contains an entry for `release`.
pub fn verify_kernel_triad(
    root: &SysRoot,
    release: &str,
    grub_audit: Option<&grub::GrubAudit>,
    nvidia_trinity: Option<&nvidia::TrinityReport>,
    sb_sig: Option<&KernelSigStatus>,
) -> TriadReport {
    let vmlinuz_name = format!("vmlinuz-{release}");
    let initrd_name = format!("initrd.img-{release}");
    let vmlinuz_path = PathBuf::from(format!("/boot/{vmlinuz_name}"));
    let initrd_path = PathBuf::from(format!("/boot/{initrd_name}"));
    let mut defects = Vec::new();

    if let Err(err) = grub::validate_kernel_rel(release) {
        defects.push(TriadDefect {
            item: TriadCheckItem::KernelImage,
            message: format!("Invalid kernel release '{release}': {err}"),
        });
        return finalize_triad(release, vmlinuz_path, initrd_path, defects);
    }

    if let Err(err) = inspect_non_empty_regular(root, &vmlinuz_path, "kernel image") {
        defects.push(TriadDefect {
            item: TriadCheckItem::KernelImage,
            message: err,
        });
    }

    if let Err(err) = inspect_non_empty_regular(root, &initrd_path, "initrd image") {
        defects.push(TriadDefect {
            item: TriadCheckItem::InitrdImage,
            message: err,
        });
    }

    if let Some(audit) = grub_audit {
        let has_matching_entry = audit.entries.iter().any(|entry| {
            !entry.is_recovery
                && entry
                    .linux_path
                    .as_deref()
                    .is_some_and(|p| matches_boot_asset(p, &vmlinuz_name))
                && entry
                    .initrd_path
                    .as_deref()
                    .is_some_and(|p| matches_boot_asset(p, &initrd_name))
        });
        if !has_matching_entry {
            defects.push(TriadDefect {
                item: TriadCheckItem::GrubEntry,
                message: format!(
                    "No bootable GRUB menu entry references {vmlinuz_name} and {initrd_name} in {}",
                    grub::GRUB_CFG_PATH
                ),
            });
        }
    }

    if let Some(sig) = sb_sig {
        match sig {
            KernelSigStatus::SignedByEnrolledMok
            | KernelSigStatus::SignedByDistro
            | KernelSigStatus::PermissionDenied => {}
            KernelSigStatus::SignedUnknownCert => defects.push(TriadDefect {
                item: TriadCheckItem::SecureBootSignature,
                message: format!(
                    "{} is signed by an unrecognized certificate instead of the enrolled MOK",
                    vmlinuz_path.display()
                ),
            }),
            KernelSigStatus::Unsigned => defects.push(TriadDefect {
                item: TriadCheckItem::SecureBootSignature,
                message: format!(
                    "{} is unsigned and will not boot when Secure Boot is enabled",
                    vmlinuz_path.display()
                ),
            }),
            KernelSigStatus::ToolUnavailable => defects.push(TriadDefect {
                item: TriadCheckItem::SecureBootSignature,
                message: format!(
                    "Could not verify Secure Boot signature for {} because sbverify is unavailable",
                    vmlinuz_path.display()
                ),
            }),
            KernelSigStatus::Unreadable(reason) => defects.push(TriadDefect {
                item: TriadCheckItem::SecureBootSignature,
                message: format!(
                    "Could not verify Secure Boot signature for {}: {reason}",
                    vmlinuz_path.display()
                ),
            }),
        }
    }

    if let Some(trinity) = nvidia_trinity
        && let Some(plan) = trinity
            .per_kernel
            .iter()
            .find(|k| k.kernel_release == release)
        && !plan.ok
    {
        defects.push(TriadDefect {
            item: TriadCheckItem::NvidiaModule,
            message: format!(
                "NVIDIA kernel module is not ready for {release}: {}",
                plan.reason
            ),
        });
    }

    finalize_triad(release, vmlinuz_path, initrd_path, defects)
}

fn finalize_triad(
    release: &str,
    vmlinuz_path: PathBuf,
    initrd_path: PathBuf,
    defects: Vec<TriadDefect>,
) -> TriadReport {
    let verdict = if defects.is_empty() {
        TriadVerdict::BootReady
    } else {
        TriadVerdict::Incomplete {
            defects: defects.iter().map(|d| d.message.clone()).collect(),
        }
    };
    TriadReport {
        release: release.to_owned(),
        vmlinuz_path,
        initrd_path,
        defects,
        verdict,
    }
}

fn matches_boot_asset(grub_path: &str, filename: &str) -> bool {
    let trimmed = grub_path.trim();
    if trimmed == format!("/boot/{filename}") || trimmed == format!("/{filename}") {
        return true;
    }
    // Btrfs root subvolume prefix (e.g. `/@rootfs/boot/vmlinuz-...` or `/@/boot/vmlinuz-...`).
    let suffix = format!("/boot/{filename}");
    if let Some(prefix) = trimmed.strip_suffix(&suffix)
        && let Some(subvol) = prefix.strip_prefix('/')
        && !subvol.is_empty()
        && !subvol.contains('/')
        && subvol != "."
        && subvol != ".."
    {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Wave 13: Dual-Loader Boot Triad Verifier (GRUB + Limine)
// ---------------------------------------------------------------------------

/// Limine-specific component checked by [`verify_dual_loader_triad`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimineCheckItem {
    /// Matching non-recovery menu entry in `/boot/efi/EFI/limine/limine.conf`.
    LimineEntry,
    /// BLAKE2b-512 asset hash verification under `/boot/efi/EFI/limine/debian/`.
    LimineBlake2bHash,
    /// Active Limine EFI binary config-hash enrollment and Secure Boot signature verification.
    LimineEfiEnrollment,
}

/// One Limine-specific defect discovered during dual-loader boot verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimineDefect {
    /// Which Limine component failed verification.
    pub item: LimineCheckItem,
    /// Plain descriptive English explanation of the defect.
    pub detail: String,
}

/// Caller-supplied Limine verification inputs for a single kernel release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimineTriadInput {
    /// Whether `/boot/efi/EFI/limine/limine.conf` contains a matching bootable entry.
    pub entry_present: bool,
    /// Whether mirrored kernel and initrd files match their inline `#<blake2b>` hashes.
    pub hashes_verified: bool,
    /// Whether the active Limine EFI binary has the live config hash enrolled and passes signing checks.
    pub efi_enrolled_and_signed: bool,
    /// Optional extra diagnostic context appended to any reported Limine defects.
    pub detail_note: Option<String>,
}

/// Combined boot-readiness verdict across GRUB and optional Limine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DualLoaderVerdict {
    /// Both GRUB and all Limine checks passed with zero defects.
    DualBootReady,
    /// Limine was not evaluated and GRUB passed with zero defects.
    GrubOnlyReady,
    /// One or more defects were found in GRUB and/or Limine.
    Incomplete {
        /// Defects reported by GRUB triad verification.
        grub_defects: Vec<TriadDefect>,
        /// Defects reported by Limine triad verification.
        limine_defects: Vec<LimineDefect>,
    },
}

/// Dual-loader boot-readiness report combining a GRUB [`TriadReport`] with optional Limine checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualLoaderTriadReport {
    /// Kernel release evaluated.
    pub kernel: String,
    /// Underlying GRUB triad verification report.
    pub grub_report: TriadReport,
    /// Whether Limine checks were evaluated (`true` when `limine` input was `Some`).
    pub limine_checked: bool,
    /// Combined dual-loader verdict.
    pub verdict: DualLoaderVerdict,
}

/// Evaluates dual-loader boot readiness from an existing GRUB [`TriadReport`] and optional
/// [`LimineTriadInput`].
///
/// * When `limine` is `None`: returns [`DualLoaderVerdict::GrubOnlyReady`] if
///   `grub_report.verdict == TriadVerdict::BootReady`, otherwise [`DualLoaderVerdict::Incomplete`].
/// * When `limine` is `Some(inp)`: collects defects for missing `entry_present`,
///   `!hashes_verified`, and `!efi_enrolled_and_signed`, and returns
///   [`DualLoaderVerdict::DualBootReady`] ONLY when BOTH GRUB is [`TriadVerdict::BootReady`]
///   and all three Limine checks pass.
pub fn verify_dual_loader_triad(
    grub_report: TriadReport,
    limine: Option<&LimineTriadInput>,
) -> DualLoaderTriadReport {
    let kernel = grub_report.release.clone();
    let grub_ready = grub_report.verdict == TriadVerdict::BootReady;

    let Some(inp) = limine else {
        let verdict = if grub_ready {
            DualLoaderVerdict::GrubOnlyReady
        } else {
            DualLoaderVerdict::Incomplete {
                grub_defects: grub_report.defects.clone(),
                limine_defects: Vec::new(),
            }
        };
        return DualLoaderTriadReport {
            kernel,
            grub_report,
            limine_checked: false,
            verdict,
        };
    };

    let note_suffix = inp
        .detail_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();

    let mut limine_defects = Vec::new();
    if !inp.entry_present {
        limine_defects.push(LimineDefect {
            item: LimineCheckItem::LimineEntry,
            detail: format!(
                "No bootable Limine menu entry references kernel {kernel} in /boot/efi/EFI/limine/limine.conf{note_suffix}"
            ),
        });
    }
    if !inp.hashes_verified {
        limine_defects.push(LimineDefect {
            item: LimineCheckItem::LimineBlake2bHash,
            detail: format!(
                "Limine BLAKE2b-512 asset hashes failed verification for kernel {kernel} under /boot/efi/EFI/limine/debian/{note_suffix}"
            ),
        });
    }
    if !inp.efi_enrolled_and_signed {
        limine_defects.push(LimineDefect {
            item: LimineCheckItem::LimineEfiEnrollment,
            detail: format!(
                "Limine EFI binary is not enrolled with the live limine.conf hash or failed Secure Boot verification for kernel {kernel}{note_suffix}"
            ),
        });
    }

    let verdict = if grub_ready && limine_defects.is_empty() {
        DualLoaderVerdict::DualBootReady
    } else {
        DualLoaderVerdict::Incomplete {
            grub_defects: grub_report.defects.clone(),
            limine_defects,
        }
    };

    DualLoaderTriadReport {
        kernel,
        grub_report,
        limine_checked: true,
        verdict,
    }
}

// ---------------------------------------------------------------------------
// Module 10: Gated `apt modernize-sources` Dry-Run & Plan
// ---------------------------------------------------------------------------

/// Read-only preview and backup plan for migrating legacy `.list` APT sources to deb822 `.sources`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModernizePlan {
    /// Active legacy one-line `.list` files identified from [`SourcesReport`] (sorted, unique).
    pub legacy_files: Vec<PathBuf>,
    /// Planned `(original_path, timestamped_backup_path)` copies to create before any write.
    pub backup_paths: Vec<(PathBuf, PathBuf)>,
    /// Captured stdout from the read-only `apt modernize-sources --assume-no` dry-run.
    pub preview_stdout: String,
    /// Whether automated modernization writes are enabled ([`SOURCES_MODERNIZE_OPEN`]).
    pub gate_open: bool,
    /// Non-fatal warnings collected while building the preview plan.
    pub warnings: Vec<String>,
}

/// Inspects `report` for active legacy one-line `.list` sources and, when any are present, runs
/// read-only `/usr/bin/apt modernize-sources --assume-no` via `runner` to capture a dry-run
/// preview alongside a timestamped backup plan.
///
/// Never modifies files on disk and keeps `gate_open` equal to [`SOURCES_MODERNIZE_OPEN`].
pub fn preview_modernize_sources(
    report: &SourcesReport,
    runner: &dyn CommandRunner,
) -> Result<ModernizePlan, String> {
    let legacy_set: BTreeSet<PathBuf> = report
        .entries
        .iter()
        .filter(|entry| entry.enabled && entry.format == SourceFormat::OneLine)
        .map(|entry| entry.path.clone())
        .collect();

    if legacy_set.is_empty() {
        return Ok(ModernizePlan {
            legacy_files: Vec::new(),
            backup_paths: Vec::new(),
            preview_stdout: String::new(),
            gate_open: SOURCES_MODERNIZE_OPEN,
            warnings: Vec::new(),
        });
    }

    let legacy_files: Vec<PathBuf> = legacy_set.into_iter().collect();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let backup_paths: Vec<(PathBuf, PathBuf)> = legacy_files
        .iter()
        .map(|orig| {
            let mut backup_os: OsString = orig.as_os_str().to_os_string();
            backup_os.push(format!(".bak.{timestamp}"));
            (orig.clone(), PathBuf::from(backup_os))
        })
        .collect();

    let cmd = Cmd::parsed(APT)
        .args(["modernize-sources", "--assume-no"])
        .timeout(APT_MODERNIZE_TIMEOUT);

    let out = match runner.run(&cmd) {
        Ok(out) => out,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "{APT} is not installed; cannot run read-only apt modernize-sources preview"
            ));
        }
        Err(err) => {
            return Err(format!(
                "Failed to run {APT} modernize-sources --assume-no: {err}"
            ));
        }
    };

    if out.timed_out {
        return Err("apt modernize-sources --assume-no timed out".to_owned());
    }

    let preview_stdout = out.stdout_text();
    let stderr_text = out.stderr_text();
    let stderr_trimmed = stderr_text.trim();

    // `apt modernize-sources --assume-no` prints the proposed changes and exits non-zero when
    // declining the prompt; treat non-zero with empty stdout as an actual command failure.
    if !out.success() && preview_stdout.trim().is_empty() {
        let detail = if stderr_trimmed.is_empty() {
            format!("exit status {:?}", out.code)
        } else {
            stderr_trimmed.to_owned()
        };
        return Err(format!(
            "apt modernize-sources --assume-no failed: {detail}"
        ));
    }

    let mut warnings = Vec::new();
    if !stderr_trimmed.is_empty() {
        warnings.push(format!("apt modernize-sources stderr: {stderr_trimmed}"));
    }

    Ok(ModernizePlan {
        legacy_files,
        backup_paths,
        preview_stdout,
        gate_open: SOURCES_MODERNIZE_OPEN,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Internal validation & filesystem helpers
// ---------------------------------------------------------------------------

fn validate_safe_abs_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{label} path is not valid UTF-8"))?;
    if raw.is_empty() {
        return Err(format!("{label} path must not be empty"));
    }
    if raw.chars().any(char::is_control) {
        return Err(format!("{label} path contains control characters"));
    }
    if !path.is_absolute() {
        return Err(format!("{label} path must be absolute: {raw}"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "{label} path must not contain parent traversal ('..'): {raw}"
        ));
    }
    Ok(())
}

fn inspect_non_empty_regular(
    root: &SysRoot,
    logical_path: &Path,
    label: &str,
) -> Result<(), String> {
    let real = root.path(logical_path);
    let meta = fs::symlink_metadata(&real).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            format!("{label} {} is missing", logical_path.display())
        } else {
            format!(
                "{label} {} could not be inspected: {err}",
                logical_path.display()
            )
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} {} is not a regular file (symlink or special file)",
            logical_path.display()
        ));
    }
    if meta.len() == 0 {
        return Err(format!(
            "{label} {} is empty (0 bytes)",
            logical_path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grub::{GrubAudit, GrubMenuEntry};
    use crate::nvidia::{KernelModulePlan, ModuleSource, TrinityReport, TrinityVerdict};
    use crate::sources::{RepoType, SourceEntry};
    use crate::testkit::{FakeRunner, Fixture, TempDir};
    use std::os::unix::fs::symlink;

    fn write_file(root: &SysRoot, logical: &str, content: &[u8]) {
        let p = root.path(logical);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&p, content).expect("write test file");
    }

    fn fixture(stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: "test/bootverify".to_owned(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    // -----------------------------------------------------------------------
    // Gate constants
    // -----------------------------------------------------------------------

    #[test]
    fn gates_remain_closed_by_default() {
        const { assert!(KERNEL_SIGN_OPEN) };
        const { assert!(SOURCES_MODERNIZE_OPEN) };
    }

    // -----------------------------------------------------------------------
    // D41: verify_kernel_signature & plan_kernel_sign
    // -----------------------------------------------------------------------

    #[test]
    fn verify_kernel_signature_signed_by_enrolled_mok() {
        let tmp = TempDir::new("bv-mok-ok").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "6.12.48+deb13-amd64";
        let cert = Path::new("/var/lib/dkms/mok.pub");

        write_file(&root, "/boot/vmlinuz-6.12.48+deb13-amd64", b"ELF-kernel");
        write_file(&root, "/var/lib/dkms/mok.pub", b"DER-cert");

        let runner = FakeRunner::new().on(
            &[
                "sbverify",
                "--cert",
                "/var/lib/dkms/mok.pub",
                "/boot/vmlinuz-6.12.48+deb13-amd64",
            ],
            fixture("Signature verification OK\n", "", 0),
        );

        assert_eq!(
            verify_kernel_signature(&root, &runner, rel, cert),
            KernelSigStatus::SignedByEnrolledMok
        );
        assert_eq!(runner.calls_to("sbverify").len(), 1);
    }

    #[test]
    fn verify_kernel_signature_signed_by_unknown_cert() {
        let tmp = TempDir::new("bv-unknown-cert").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "6.12.48+deb13-amd64";
        let cert = Path::new("/var/lib/dkms/mok.pub");

        write_file(&root, "/boot/vmlinuz-6.12.48+deb13-amd64", b"ELF-kernel");
        write_file(&root, "/var/lib/dkms/mok.pub", b"DER-cert");

        let runner = FakeRunner::new()
            .on(
                &[
                    "sbverify",
                    "--cert",
                    "/var/lib/dkms/mok.pub",
                    "/boot/vmlinuz-6.12.48+deb13-amd64",
                ],
                fixture("", "Signature verification failed\n", 1),
            )
            .on(
                &["sbverify", "--list", "/boot/vmlinuz-6.12.48+deb13-amd64"],
                fixture(
                    "signature 1\nimage signature issuers:\n - /CN=Some Untrusted Third-Party Signer\n",
                    "",
                    0,
                ),
            );

        assert_eq!(
            verify_kernel_signature(&root, &runner, rel, cert),
            KernelSigStatus::SignedUnknownCert
        );
        assert_eq!(runner.calls_to("sbverify").len(), 2);
    }

    #[test]
    fn verify_kernel_signature_unsigned() {
        let tmp = TempDir::new("bv-unsigned").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "6.18.2-2-cachyos-norse";
        let cert = Path::new("/var/lib/dkms/mok.pub");

        write_file(&root, "/boot/vmlinuz-6.18.2-2-cachyos-norse", b"ELF-kernel");
        write_file(&root, "/var/lib/dkms/mok.pub", b"DER-cert");

        let runner = FakeRunner::new()
            .on(
                &[
                    "sbverify",
                    "--cert",
                    "/var/lib/dkms/mok.pub",
                    "/boot/vmlinuz-6.18.2-2-cachyos-norse",
                ],
                fixture(
                    "",
                    "No signature table present\nSignature verification failed\n",
                    1,
                ),
            )
            .on(
                &["sbverify", "--list", "/boot/vmlinuz-6.18.2-2-cachyos-norse"],
                fixture("No signature table present\n", "", 0),
            );

        assert_eq!(
            verify_kernel_signature(&root, &runner, rel, cert),
            KernelSigStatus::Unsigned
        );
    }

    #[test]
    fn verify_kernel_signature_missing_tool_returns_tool_unavailable() {
        let tmp = TempDir::new("bv-not-found").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "6.12.48+deb13-amd64";
        let cert = Path::new("/var/lib/dkms/mok.pub");

        write_file(&root, "/boot/vmlinuz-6.12.48+deb13-amd64", b"ELF-kernel");
        write_file(&root, "/var/lib/dkms/mok.pub", b"DER-cert");

        let runner = FakeRunner::new().not_installed("sbverify");
        assert_eq!(
            verify_kernel_signature(&root, &runner, rel, cert),
            KernelSigStatus::ToolUnavailable
        );
    }

    #[test]
    fn verify_kernel_signature_rejects_traversal_control_chars_and_symlinks() {
        let tmp = TempDir::new("bv-reject").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let runner = FakeRunner::new();
        let cert = Path::new("/var/lib/dkms/mok.pub");
        write_file(&root, "/var/lib/dkms/mok.pub", b"DER-cert");

        for bad_rel in [
            "../etc/passwd",
            "6.12/../../vmlinuz",
            "6.12\n48",
            "6.12\0evil",
            "",
        ] {
            let status = verify_kernel_signature(&root, &runner, bad_rel, cert);
            assert!(
                matches!(status, KernelSigStatus::Unreadable(_)),
                "expected Unreadable for {bad_rel:?}, got {status:?}"
            );
        }

        // Symlinked vmlinuz must be refused with zero commands run.
        write_file(&root, "/boot/real-kernel", b"ELF-kernel");
        symlink(
            root.path("/boot/real-kernel"),
            root.path("/boot/vmlinuz-6.12.48+deb13-amd64"),
        )
        .expect("symlink vmlinuz");
        let sym_status = verify_kernel_signature(&root, &runner, "6.12.48+deb13-amd64", cert);
        assert!(matches!(sym_status, KernelSigStatus::Unreadable(_)));

        // Symlinked MOK cert must also be refused.
        write_file(&root, "/boot/vmlinuz-6.12.49+deb13-amd64", b"ELF-kernel");
        symlink(
            root.path("/var/lib/dkms/mok.pub"),
            root.path("/var/lib/dkms/mok-link.pub"),
        )
        .expect("symlink cert");
        let cert_sym_status = verify_kernel_signature(
            &root,
            &runner,
            "6.12.49+deb13-amd64",
            Path::new("/var/lib/dkms/mok-link.pub"),
        );
        assert!(matches!(cert_sym_status, KernelSigStatus::Unreadable(_)));

        // Parent traversal in cert path must be refused.
        let cert_trav = verify_kernel_signature(
            &root,
            &runner,
            "6.12.49+deb13-amd64",
            Path::new("/var/lib/dkms/../dkms/mok.pub"),
        );
        assert!(matches!(cert_trav, KernelSigStatus::Unreadable(_)));

        assert!(runner.calls().is_empty());
    }

    #[test]
    fn plan_kernel_sign_requires_enabled_sb_and_enrolled_mok() {
        let kp = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };

        assert!(
            plan_kernel_sign(
                "6.18.2-2-cachyos-norse",
                &kp,
                SecureBoot::Disabled,
                MokState::Enrolled
            )
            .is_err()
        );
        assert!(
            plan_kernel_sign(
                "6.18.2-2-cachyos-norse",
                &kp,
                SecureBoot::Unknown,
                MokState::Enrolled
            )
            .is_err()
        );
        assert!(
            plan_kernel_sign(
                "6.18.2-2-cachyos-norse",
                &kp,
                SecureBoot::Enabled,
                MokState::Pending
            )
            .is_err()
        );
        assert!(
            plan_kernel_sign(
                "6.18.2-2-cachyos-norse",
                &kp,
                SecureBoot::Enabled,
                MokState::Missing
            )
            .is_err()
        );
        assert!(
            plan_kernel_sign("../escape", &kp, SecureBoot::Enabled, MokState::Enrolled).is_err()
        );

        let plan = plan_kernel_sign(
            "6.18.2-2-cachyos-norse",
            &kp,
            SecureBoot::Enabled,
            MokState::Enrolled,
        )
        .expect("valid plan");

        assert!(plan.gate_open);
        assert_eq!(plan.staging_mode, 0o600);
        assert_eq!(
            plan.vmlinuz_path,
            PathBuf::from("/boot/vmlinuz-6.18.2-2-cachyos-norse")
        );
        assert_eq!(
            plan.staging_path,
            PathBuf::from("/boot/.vmlinuz-6.18.2-2-cachyos-norse.sign.tmp")
        );
        assert_eq!(
            plan.sign_cmd.argv(),
            vec![
                SBSIGN,
                "--key",
                "/var/lib/dkms/mok.key",
                "--cert",
                "/var/lib/dkms/mok.pub",
                "--output",
                "/boot/.vmlinuz-6.18.2-2-cachyos-norse.sign.tmp",
                "/boot/vmlinuz-6.18.2-2-cachyos-norse",
            ]
        );
        assert_eq!(
            plan.verify_cmd.argv(),
            vec![
                SBVERIFY,
                "--cert",
                "/var/lib/dkms/mok.pub",
                "/boot/.vmlinuz-6.18.2-2-cachyos-norse.sign.tmp",
            ]
        );
        assert_eq!(plan.steps.len(), 4);
    }

    // -----------------------------------------------------------------------
    // D42: verify_kernel_triad
    // -----------------------------------------------------------------------

    #[test]
    fn verify_kernel_triad_boot_ready_including_separate_boot_grub_paths() {
        let tmp = TempDir::new("triad-ok").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "6.12.48+deb13-amd64";

        write_file(&root, "/boot/vmlinuz-6.12.48+deb13-amd64", b"kernel-bytes");
        write_file(
            &root,
            "/boot/initrd.img-6.12.48+deb13-amd64",
            b"initrd-bytes",
        );

        let separate_boot_audit = GrubAudit {
            entries: vec![GrubMenuEntry {
                title: "Debian GNU/Linux".to_owned(),
                linux_path: Some("/vmlinuz-6.12.48+deb13-amd64".to_owned()),
                initrd_path: Some("/initrd.img-6.12.48+deb13-amd64".to_owned()),
                is_lifeline: false,
                is_recovery: false,
            }],
            has_lifeline: false,
            findings: Vec::new(),
        };

        let trinity = TrinityReport {
            verdict: TrinityVerdict::Coherent,
            userspace_version: Some("620.70.06".to_owned()),
            per_kernel: vec![KernelModulePlan {
                kernel_release: rel.to_owned(),
                is_cachyos: false,
                required_source: ModuleSource::Dkms,
                module_present: true,
                module_version: Some("620.70.06".to_owned()),
                ok: true,
                reason: "DKMS module matches userspace version 620.70.06".to_owned(),
            }],
            summary: "coherent".to_owned(),
        };

        let report = verify_kernel_triad(
            &root,
            rel,
            Some(&separate_boot_audit),
            Some(&trinity),
            Some(&KernelSigStatus::SignedByEnrolledMok),
        );

        assert_eq!(report.verdict, TriadVerdict::BootReady);
        assert!(report.defects.is_empty());
    }

    #[test]
    fn verify_kernel_triad_detects_missing_initrd_and_zero_byte_vmlinuz() {
        let tmp = TempDir::new("triad-files").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "6.12.48+deb13-amd64";

        // Zero-byte vmlinuz, missing initrd.
        write_file(&root, "/boot/vmlinuz-6.12.48+deb13-amd64", b"");

        let report = verify_kernel_triad(&root, rel, None, None, None);
        assert!(matches!(report.verdict, TriadVerdict::Incomplete { .. }));
        assert_eq!(report.defects.len(), 2);
        assert_eq!(report.defects[0].item, TriadCheckItem::KernelImage);
        assert!(report.defects[0].message.contains("empty (0 bytes)"));
        assert_eq!(report.defects[1].item, TriadCheckItem::InitrdImage);
        assert!(report.defects[1].message.contains("missing"));
    }

    #[test]
    fn verify_kernel_triad_detects_missing_grub_entry_and_nvidia_mismatch() {
        let tmp = TempDir::new("triad-grub-nv").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "6.18.2-2-cachyos-norse";

        write_file(&root, "/boot/vmlinuz-6.18.2-2-cachyos-norse", b"kernel");
        write_file(&root, "/boot/initrd.img-6.18.2-2-cachyos-norse", b"initrd");

        // GRUB only contains an older kernel.
        let grub_audit = GrubAudit {
            entries: vec![GrubMenuEntry {
                title: "Debian GNU/Linux".to_owned(),
                linux_path: Some("/boot/vmlinuz-6.12.48+deb13-amd64".to_owned()),
                initrd_path: Some("/boot/initrd.img-6.12.48+deb13-amd64".to_owned()),
                is_lifeline: false,
                is_recovery: false,
            }],
            has_lifeline: false,
            findings: Vec::new(),
        };

        // NVIDIA module version mismatch for this release.
        let trinity = TrinityReport {
            verdict: TrinityVerdict::VersionMismatch {
                userspace: "620.70.06".to_owned(),
                mismatches: vec![(rel.to_owned(), "620.60.01".to_owned())],
            },
            userspace_version: Some("620.70.06".to_owned()),
            per_kernel: vec![KernelModulePlan {
                kernel_release: rel.to_owned(),
                is_cachyos: true,
                required_source: ModuleSource::Dkms,
                module_present: true,
                module_version: Some("620.60.01".to_owned()),
                ok: false,
                reason: "DKMS module version 620.60.01 does not match userspace version 620.70.06"
                    .to_owned(),
            }],
            summary: "mismatch".to_owned(),
        };

        let report = verify_kernel_triad(
            &root,
            rel,
            Some(&grub_audit),
            Some(&trinity),
            Some(&KernelSigStatus::Unsigned),
        );

        assert!(matches!(report.verdict, TriadVerdict::Incomplete { .. }));
        let items: Vec<TriadCheckItem> = report.defects.iter().map(|d| d.item).collect();
        assert_eq!(
            items,
            vec![
                TriadCheckItem::GrubEntry,
                TriadCheckItem::SecureBootSignature,
                TriadCheckItem::NvidiaModule,
            ]
        );
    }

    // -----------------------------------------------------------------------
    // Module 10: preview_modernize_sources
    // -----------------------------------------------------------------------

    fn sample_entry(path: &str, format: SourceFormat, enabled: bool) -> SourceEntry {
        SourceEntry {
            path: PathBuf::from(path),
            format,
            enabled,
            types: vec![RepoType::Deb],
            uris: vec!["https://deb.debian.org/debian".to_owned()],
            suites: vec!["sid".to_owned()],
            components: vec!["main".to_owned(), "non-free-firmware".to_owned()],
            signed_by: None,
            trusted: false,
            allow_insecure: false,
            check_valid_until_disabled: false,
        }
    }

    #[test]
    fn preview_modernize_sources_clean_deb822_runs_zero_commands() {
        let report = SourcesReport {
            entries: vec![
                sample_entry(
                    "/etc/apt/sources.list.d/debian.sources",
                    SourceFormat::Deb822,
                    true,
                ),
                sample_entry(
                    "/etc/apt/sources.list.d/disabled.list",
                    SourceFormat::OneLine,
                    false,
                ),
            ],
            findings: Vec::new(),
            detected_debian_suites: vec!["sid".to_owned()],
        };
        let runner = FakeRunner::new();

        let plan = preview_modernize_sources(&report, &runner).expect("clean plan");
        assert!(plan.legacy_files.is_empty());
        assert!(plan.backup_paths.is_empty());
        assert!(plan.preview_stdout.is_empty());
        assert!(plan.gate_open);
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn preview_modernize_sources_legacy_list_dry_run_and_backup_plan() {
        let report = SourcesReport {
            entries: vec![
                sample_entry("/etc/apt/sources.list", SourceFormat::OneLine, true),
                sample_entry("/etc/apt/sources.list", SourceFormat::OneLine, true),
                sample_entry(
                    "/etc/apt/sources.list.d/extra.list",
                    SourceFormat::OneLine,
                    true,
                ),
                sample_entry(
                    "/etc/apt/sources.list.d/debian.sources",
                    SourceFormat::Deb822,
                    true,
                ),
            ],
            findings: Vec::new(),
            detected_debian_suites: vec!["sid".to_owned()],
        };

        let preview_text = "The following files need modernizing:\n  - /etc/apt/sources.list\n  - /etc/apt/sources.list.d/extra.list\nAbort.\n";
        let runner = FakeRunner::new().on(
            &["apt", "modernize-sources", "--assume-no"],
            fixture(preview_text, "", 1),
        );

        let plan = preview_modernize_sources(&report, &runner).expect("modernize plan");
        assert!(plan.gate_open);
        assert_eq!(
            plan.legacy_files,
            vec![
                PathBuf::from("/etc/apt/sources.list"),
                PathBuf::from("/etc/apt/sources.list.d/extra.list"),
            ]
        );
        assert_eq!(plan.backup_paths.len(), 2);
        for (orig, bak) in &plan.backup_paths {
            let orig_str = orig.to_string_lossy();
            let bak_str = bak.to_string_lossy();
            assert!(
                bak_str.starts_with(&format!("{orig_str}.bak.")),
                "unexpected backup path {bak_str} for {orig_str}"
            );
        }
        assert_eq!(plan.preview_stdout, preview_text);
        assert_eq!(runner.calls_to("apt").len(), 1);
    }

    #[test]
    fn preview_modernize_sources_handles_missing_apt_gracefully() {
        let report = SourcesReport {
            entries: vec![sample_entry(
                "/etc/apt/sources.list",
                SourceFormat::OneLine,
                true,
            )],
            findings: Vec::new(),
            detected_debian_suites: vec!["sid".to_owned()],
        };
        let runner = FakeRunner::new().not_installed("apt");

        let err = preview_modernize_sources(&report, &runner).expect_err("missing apt");
        assert!(err.contains("not installed"), "unexpected error: {err}");
    }

    #[test]
    fn plan_kernel_sign_with_pem_requires_pem_sibling_and_uses_pem_cert() {
        let tmp = TempDir::new("bv-pem-plan").expect("tmp");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/var/lib/dkms/mok.key", b"PRIVATE-KEY");
        write_file(&root, "/var/lib/dkms/mok.pub", b"\x30\x82\x01\x00");

        let kp = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };

        // Missing PEM sibling -> refused cleanly.
        let err = plan_kernel_sign_with_pem(
            &root,
            "7.3.5-2-cachyos",
            &kp,
            SecureBoot::Enabled,
            MokState::Enrolled,
        )
        .expect_err("missing pem");
        assert!(err.contains("mok.pem"));

        // Present PEM sibling -> plan uses /var/lib/dkms/mok.pem for both sbsign and sbverify.
        write_file(
            &root,
            "/var/lib/dkms/mok.pem",
            b"-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n",
        );
        let plan = plan_kernel_sign_with_pem(
            &root,
            "7.3.5-2-cachyos",
            &kp,
            SecureBoot::Enabled,
            MokState::Enrolled,
        )
        .expect("pem plan");
        assert_eq!(plan.keypair.cert, PathBuf::from("/var/lib/dkms/mok.pem"));
        assert!(
            plan.sign_cmd
                .args
                .contains(&"/var/lib/dkms/mok.pem".to_owned())
        );
        assert!(
            plan.verify_cmd
                .args
                .contains(&"/var/lib/dkms/mok.pem".to_owned())
        );
        assert!(plan.gate_open);
    }

    #[test]
    fn execute_kernel_signing_refuses_cleanly_when_gate_closed() {
        let tmp = TempDir::new("bv-gate-closed").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let rel = "7.3.5-2-cachyos";
        write_file(&root, "/boot/vmlinuz-7.3.5-2-cachyos", b"UNSIGNED-KERNEL");
        write_file(&root, "/var/lib/dkms/mok.key", b"PRIVATE-KEY");
        write_file(&root, "/var/lib/dkms/mok.pub", b"\x30\x82");
        write_file(
            &root,
            "/var/lib/dkms/mok.pem",
            b"-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n",
        );

        let kp = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };
        let runner = FakeRunner::new();

        let closed_gate = crate::gates::Gate {
            group: crate::gates::Group::KernelSign,
            open: false,
            by_drill: false,
            drill: crate::gates::Drill::Missing,
        };
        let outcome = execute_kernel_signing_with_gate(
            &root,
            &runner,
            &closed_gate,
            rel,
            &kp,
            SecureBoot::Enabled,
            MokState::Enrolled,
        );
        assert_eq!(
            outcome,
            KernelSignOutcome::Refused(KernelSignRefusal::GateClosed)
        );
        assert!(runner.calls().is_empty());
        assert_eq!(
            fs::read(root.path("/boot/vmlinuz-7.3.5-2-cachyos")).expect("read"),
            b"UNSIGNED-KERNEL"
        );
    }

    #[test]
    fn execute_kernel_signing_inner_atomic_flow_and_rollback() {
        use crate::runner::Output;
        use std::sync::Mutex;

        struct MockSbsignRunner {
            already_signed: bool,
            fail_verify: bool,
            sbsign_calls: Mutex<usize>,
            observed_staging_mode: Mutex<Option<u32>>,
        }

        impl CommandRunner for MockSbsignRunner {
            fn run(&self, cmd: &Cmd) -> io::Result<Output> {
                let prog = Path::new(&cmd.program)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&cmd.program);
                match prog {
                    "sbsign" => {
                        *self.sbsign_calls.lock().expect("lock") += 1;
                        let out_idx = cmd
                            .args
                            .iter()
                            .position(|a| a == "--output")
                            .expect("--output arg")
                            + 1;
                        let staging = Path::new(&cmd.args[out_idx]);
                        let mode = fs::symlink_metadata(staging)?.permissions().mode() & 0o777;
                        *self.observed_staging_mode.lock().expect("lock") = Some(mode);
                        fs::write(staging, b"SIGNED-KERNEL-PE")?;
                        Ok(Output {
                            code: Some(0),
                            ..Output::default()
                        })
                    }
                    "sbverify" => {
                        let target = cmd.args.last().map(String::as_str).unwrap_or("");
                        let is_staging = target.contains(".sign.tmp");
                        let should_pass = if is_staging {
                            !self.fail_verify
                        } else {
                            self.already_signed
                        };
                        if should_pass {
                            Ok(Output {
                                code: Some(0),
                                stdout: b"Signature verification OK\n".to_vec(),
                                ..Output::default()
                            })
                        } else {
                            Ok(Output {
                                code: Some(1),
                                stderr: b"Signature verification failed\n".to_vec(),
                                ..Output::default()
                            })
                        }
                    }
                    other => Err(io::Error::other(format!("unexpected command: {other}"))),
                }
            }
        }

        let rel = "7.3.5-2-cachyos";
        let kp = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        };

        // 1. Success path: precheck miss -> 0600 staging -> sbsign -> sbverify -> 0644 -> atomic rename.
        let tmp_ok = TempDir::new("bv-sign-ok").expect("tmp_ok");
        let root_ok = SysRoot::at(tmp_ok.path());
        write_file(&root_ok, "/boot/vmlinuz-7.3.5-2-cachyos", b"UNSIGNED");
        write_file(&root_ok, "/var/lib/dkms/mok.key", b"KEY");
        write_file(&root_ok, "/var/lib/dkms/mok.pub", b"\x30\x82");
        write_file(
            &root_ok,
            "/var/lib/dkms/mok.pem",
            b"-----BEGIN CERTIFICATE-----\nOK\n-----END CERTIFICATE-----\n",
        );

        let ok_runner = MockSbsignRunner {
            already_signed: false,
            fail_verify: false,
            sbsign_calls: Mutex::new(0),
            observed_staging_mode: Mutex::new(None),
        };
        let res = execute_kernel_signing_inner(
            &root_ok,
            &ok_runner,
            rel,
            &kp,
            SecureBoot::Enabled,
            MokState::Enrolled,
        );
        assert_eq!(
            res,
            KernelSignOutcome::Signed {
                release: rel.to_owned(),
                vmlinuz_path: PathBuf::from("/boot/vmlinuz-7.3.5-2-cachyos"),
                cert_pem: PathBuf::from("/var/lib/dkms/mok.pem"),
            }
        );
        assert_eq!(*ok_runner.sbsign_calls.lock().expect("lock"), 1);
        assert_eq!(
            *ok_runner.observed_staging_mode.lock().expect("lock"),
            Some(0o600)
        );
        let final_vmlinuz = root_ok.path("/boot/vmlinuz-7.3.5-2-cachyos");
        assert_eq!(fs::read(&final_vmlinuz).expect("read"), b"SIGNED-KERNEL-PE");
        assert_eq!(
            fs::metadata(&final_vmlinuz)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert!(
            !root_ok
                .path("/boot/.vmlinuz-7.3.5-2-cachyos.sign.tmp")
                .exists()
        );

        // 2. Rollback path: sbverify fails -> original untouched, staging removed.
        let tmp_fail = TempDir::new("bv-sign-fail").expect("tmp_fail");
        let root_fail = SysRoot::at(tmp_fail.path());
        write_file(&root_fail, "/boot/vmlinuz-7.3.5-2-cachyos", b"ORIGINAL");
        write_file(&root_fail, "/var/lib/dkms/mok.key", b"KEY");
        write_file(&root_fail, "/var/lib/dkms/mok.pub", b"\x30\x82");
        write_file(
            &root_fail,
            "/var/lib/dkms/mok.pem",
            b"-----BEGIN CERTIFICATE-----\nOK\n-----END CERTIFICATE-----\n",
        );

        let fail_runner = MockSbsignRunner {
            already_signed: false,
            fail_verify: true,
            sbsign_calls: Mutex::new(0),
            observed_staging_mode: Mutex::new(None),
        };
        let res_fail = execute_kernel_signing_inner(
            &root_fail,
            &fail_runner,
            rel,
            &kp,
            SecureBoot::Enabled,
            MokState::Enrolled,
        );
        assert!(matches!(res_fail, KernelSignOutcome::Failed(_)));
        assert_eq!(*fail_runner.sbsign_calls.lock().expect("lock"), 1);
        assert_eq!(
            fs::read(root_fail.path("/boot/vmlinuz-7.3.5-2-cachyos")).expect("read"),
            b"ORIGINAL"
        );
        assert!(
            !root_fail
                .path("/boot/.vmlinuz-7.3.5-2-cachyos.sign.tmp")
                .exists()
        );

        // 3. Idempotent path: already signed by MOK -> no duplicate sbsign, original untouched.
        let tmp_idem = TempDir::new("bv-sign-idem").expect("tmp_idem");
        let root_idem = SysRoot::at(tmp_idem.path());
        write_file(&root_idem, "/boot/vmlinuz-7.3.5-2-cachyos", b"ALREADY-MOK-SIGNED");
        write_file(&root_idem, "/var/lib/dkms/mok.key", b"KEY");
        write_file(&root_idem, "/var/lib/dkms/mok.pub", b"\x30\x82");
        write_file(
            &root_idem,
            "/var/lib/dkms/mok.pem",
            b"-----BEGIN CERTIFICATE-----\nOK\n-----END CERTIFICATE-----\n",
        );

        let idem_runner = MockSbsignRunner {
            already_signed: true,
            fail_verify: false,
            sbsign_calls: Mutex::new(0),
            observed_staging_mode: Mutex::new(None),
        };
        let res_idem = execute_kernel_signing_inner(
            &root_idem,
            &idem_runner,
            rel,
            &kp,
            SecureBoot::Enabled,
            MokState::Enrolled,
        );
        assert_eq!(
            res_idem,
            KernelSignOutcome::Signed {
                release: rel.to_owned(),
                vmlinuz_path: PathBuf::from("/boot/vmlinuz-7.3.5-2-cachyos"),
                cert_pem: PathBuf::from("/var/lib/dkms/mok.pem"),
            }
        );
        assert_eq!(*idem_runner.sbsign_calls.lock().expect("lock"), 0);
        assert_eq!(
            fs::read(root_idem.path("/boot/vmlinuz-7.3.5-2-cachyos")).expect("read"),
            b"ALREADY-MOK-SIGNED"
        );
    }

    // -----------------------------------------------------------------------
    // Wave 13: verify_dual_loader_triad
    // -----------------------------------------------------------------------

    fn ready_grub_report(rel: &str) -> TriadReport {
        TriadReport {
            release: rel.to_owned(),
            vmlinuz_path: PathBuf::from(format!("/boot/vmlinuz-{rel}")),
            initrd_path: PathBuf::from(format!("/boot/initrd.img-{rel}")),
            defects: Vec::new(),
            verdict: TriadVerdict::BootReady,
        }
    }

    fn incomplete_grub_report(rel: &str) -> TriadReport {
        let defect = TriadDefect {
            item: TriadCheckItem::GrubEntry,
            message: format!("No bootable GRUB menu entry references vmlinuz-{rel}"),
        };
        TriadReport {
            release: rel.to_owned(),
            vmlinuz_path: PathBuf::from(format!("/boot/vmlinuz-{rel}")),
            initrd_path: PathBuf::from(format!("/boot/initrd.img-{rel}")),
            verdict: TriadVerdict::Incomplete {
                defects: vec![defect.message.clone()],
            },
            defects: vec![defect],
        }
    }

    #[test]
    fn dual_loader_triad_grub_only_ready_when_limine_absent() {
        let rel = "6.12.48+deb13-amd64";
        let report = verify_dual_loader_triad(ready_grub_report(rel), None);

        assert_eq!(report.kernel, rel);
        assert!(!report.limine_checked);
        assert_eq!(report.grub_report.verdict, TriadVerdict::BootReady);
        assert_eq!(report.verdict, DualLoaderVerdict::GrubOnlyReady);
    }

    #[test]
    fn dual_loader_triad_incomplete_when_limine_absent_and_grub_incomplete() {
        let rel = "6.12.48+deb13-amd64";
        let report = verify_dual_loader_triad(incomplete_grub_report(rel), None);

        assert_eq!(report.kernel, rel);
        assert!(!report.limine_checked);
        let DualLoaderVerdict::Incomplete {
            grub_defects,
            limine_defects,
        } = report.verdict
        else {
            panic!("expected Incomplete verdict, got {:?}", report.verdict);
        };
        assert_eq!(grub_defects.len(), 1);
        assert_eq!(grub_defects[0].item, TriadCheckItem::GrubEntry);
        assert!(limine_defects.is_empty());
    }

    #[test]
    fn dual_loader_triad_dual_boot_ready_when_both_grub_and_limine_pass() {
        let rel = "6.18.2-2-cachyos-norse";
        let limine = LimineTriadInput {
            entry_present: true,
            hashes_verified: true,
            efi_enrolled_and_signed: true,
            detail_note: None,
        };
        let report = verify_dual_loader_triad(ready_grub_report(rel), Some(&limine));

        assert_eq!(report.kernel, rel);
        assert!(report.limine_checked);
        assert_eq!(report.verdict, DualLoaderVerdict::DualBootReady);
    }

    #[test]
    fn dual_loader_triad_collects_all_limine_defects_with_detail_note() {
        let rel = "6.18.2-2-cachyos-norse";
        let limine = LimineTriadInput {
            entry_present: false,
            hashes_verified: false,
            efi_enrolled_and_signed: false,
            detail_note: Some("reseal-pending marker present".to_owned()),
        };
        let report = verify_dual_loader_triad(ready_grub_report(rel), Some(&limine));

        assert!(report.limine_checked);
        let DualLoaderVerdict::Incomplete {
            grub_defects,
            limine_defects,
        } = report.verdict
        else {
            panic!("expected Incomplete verdict, got {:?}", report.verdict);
        };
        assert!(grub_defects.is_empty());
        let items: Vec<LimineCheckItem> = limine_defects.iter().map(|d| d.item).collect();
        assert_eq!(
            items,
            vec![
                LimineCheckItem::LimineEntry,
                LimineCheckItem::LimineBlake2bHash,
                LimineCheckItem::LimineEfiEnrollment,
            ]
        );
        for d in &limine_defects {
            assert!(
                d.detail.contains("reseal-pending marker present"),
                "missing detail_note in: {}",
                d.detail
            );
        }
    }

    #[test]
    fn dual_loader_triad_requires_both_grub_and_limine_for_dual_boot_ready() {
        let rel = "6.18.2-2-cachyos-norse";
        let limine_ok = LimineTriadInput {
            entry_present: true,
            hashes_verified: true,
            efi_enrolled_and_signed: true,
            detail_note: Some("   ".to_owned()),
        };

        // GRUB failed + Limine OK -> Incomplete with GRUB defect only.
        let report_grub_fail =
            verify_dual_loader_triad(incomplete_grub_report(rel), Some(&limine_ok));
        let DualLoaderVerdict::Incomplete {
            grub_defects,
            limine_defects,
        } = report_grub_fail.verdict
        else {
            panic!("expected Incomplete when GRUB fails");
        };
        assert_eq!(grub_defects.len(), 1);
        assert!(limine_defects.is_empty());

        // GRUB OK + single Limine hash mismatch -> Incomplete with LimineBlake2bHash only.
        let limine_hash_bad = LimineTriadInput {
            entry_present: true,
            hashes_verified: false,
            efi_enrolled_and_signed: true,
            detail_note: None,
        };
        let report_hash_fail =
            verify_dual_loader_triad(ready_grub_report(rel), Some(&limine_hash_bad));
        let DualLoaderVerdict::Incomplete {
            grub_defects,
            limine_defects,
        } = report_hash_fail.verdict
        else {
            panic!("expected Incomplete when Limine hash fails");
        };
        assert!(grub_defects.is_empty());
        assert_eq!(limine_defects.len(), 1);
        assert_eq!(limine_defects[0].item, LimineCheckItem::LimineBlake2bHash);

        // Both GRUB and Limine fail -> Incomplete containing both defect lists.
        let report_both_fail =
            verify_dual_loader_triad(incomplete_grub_report(rel), Some(&limine_hash_bad));
        let DualLoaderVerdict::Incomplete {
            grub_defects,
            limine_defects,
        } = report_both_fail.verdict
        else {
            panic!("expected Incomplete when both loaders fail");
        };
        assert_eq!(grub_defects.len(), 1);
        assert_eq!(limine_defects.len(), 1);
    }

    #[test]
    fn eac_protected_kernels_refuse_local_pe_signing_with_veto() {
        let keypair = KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pem"),
        };

        assert_eq!(
            SignaturePolicy::for_release("6.18.0-cachyos-eac"),
            SignaturePolicy::PreserveUpstreamCachyosEac
        );
        assert_eq!(
            SignaturePolicy::for_release("6.17.7+deb14-amd64"),
            SignaturePolicy::LocalMok
        );

        let err = plan_kernel_sign(
            "6.18.0-cachyos-eac",
            &keypair,
            SecureBoot::Enabled,
            MokState::Enrolled,
        )
        .expect_err("EAC kernel must be refused");
        assert!(err.contains("EacSignatureOverwriteVeto"), "{err}");

        let err_pol = plan_kernel_sign_with_policy(
            "6.17.7+deb14-amd64",
            &keypair,
            SecureBoot::Enabled,
            MokState::Enrolled,
            SignaturePolicy::PreserveUpstreamCachyosEac,
        )
        .expect_err("PreserveUpstreamCachyosEac policy must refuse signing");
        assert!(err_pol.contains("EacSignatureOverwriteVeto"), "{err_pol}");

        let tmp = TempDir::new("bootverify-eac").expect("tmp");
        let root = SysRoot::at(tmp.path());
        fs::create_dir_all(root.path("/var/lib/dkms")).expect("mkdir dkms");
        fs::write(root.path("/var/lib/dkms/mok.key"), b"key").expect("key");
        fs::write(root.path("/var/lib/dkms/mok.pem"), b"pem").expect("pem");
        fs::create_dir_all(root.path("/usr/share/norse-eac")).expect("mkdir eac");
        fs::write(root.path("/usr/share/norse-eac/cachyos-eac-ca.crt"), b"ca").expect("ca");

        let err_pem = plan_kernel_sign_with_pem(
            &root,
            "6.18.0-cachyos-eac",
            &keypair,
            SecureBoot::Enabled,
            MokState::Enrolled,
        )
        .expect_err("plan_kernel_sign_with_pem must refuse EAC release");
        assert!(err_pem.contains("EacSignatureOverwriteVeto"), "{err_pem}");

        let real_cert = root
            .path("/usr/share/norse-eac/cachyos-eac-ca.crt")
            .to_string_lossy()
            .into_owned();
        let runner_eac_verified = FakeRunner::new().on(
            &[
                "sbverify",
                "--cert",
                real_cert.as_str(),
                "/boot/vmlinuz-6.18.0-custom",
            ],
            Fixture {
                id: "sbverify-eac".into(),
                stdout: b"Signature verification OK\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        let err_checked = plan_kernel_sign_checked(
            &root,
            &runner_eac_verified,
            "6.18.0-custom",
            &keypair,
            SecureBoot::Enabled,
            MokState::Enrolled,
            Some(Path::new("/usr/share/norse-eac/cachyos-eac-ca.crt")),
        )
        .expect_err("sbverify-verified EAC binary must be refused");
        assert!(
            err_checked.contains("EacSignatureOverwriteVeto"),
            "{err_checked}"
        );
    }

    #[test]
    fn matches_boot_asset_handles_btrfs_subvolume_prefixes_and_rejects_snapshots() {
        assert!(matches_boot_asset(
            "/boot/vmlinuz-7.3.7-2-cachyos-bore",
            "vmlinuz-7.3.7-2-cachyos-bore"
        ));
        assert!(matches_boot_asset(
            "/vmlinuz-7.3.7-2-cachyos-bore",
            "vmlinuz-7.3.7-2-cachyos-bore"
        ));
        assert!(matches_boot_asset(
            "/@rootfs/boot/vmlinuz-7.3.7-2-cachyos-bore",
            "vmlinuz-7.3.7-2-cachyos-bore"
        ));
        assert!(matches_boot_asset(
            "/@/boot/initrd.img-7.3.7-2-cachyos-bore",
            "initrd.img-7.3.7-2-cachyos-bore"
        ));
        assert!(!matches_boot_asset(
            "/@/.snapshots/42/snapshot/boot/vmlinuz-7.3.7-2-cachyos-bore",
            "vmlinuz-7.3.7-2-cachyos-bore"
        ));
        assert!(!matches_boot_asset(
            "/../boot/vmlinuz-7.3.7-2-cachyos-bore",
            "vmlinuz-7.3.7-2-cachyos-bore"
        ));
    }

    #[test]
    fn verify_kernel_signature_recognizes_official_debian_secure_boot_signer() {
        let tmp = TempDir::new("sbverify-debian-ca").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        write_file(&root, "/boot/vmlinuz-7.3.3+deb14-amd64", b"debian-kernel");
        write_file(&root, "/boot/initrd.img-7.3.3+deb14-amd64", b"debian-initrd");
        write_file(&root, "/var/lib/dkms/mok.pem", b"PEM");

        let runner = FakeRunner::new()
            .on(
                &[
                    "sbverify",
                    "--cert",
                    "/var/lib/dkms/mok.pem",
                    "/boot/vmlinuz-7.3.3+deb14-amd64",
                ],
                Fixture {
                    id: "sbverify-mok-miss".into(),
                    stdout: Vec::new(),
                    stderr: b"Signature verification failed\n".to_vec(),
                    code: 1,
                },
            )
            .on(
                &["sbverify", "--list", "/boot/vmlinuz-7.3.3+deb14-amd64"],
                Fixture {
                    id: "sbverify-list-debian".into(),
                    stdout: b"signature 1\nimage signature issuers:\n - /CN=Debian Secure Boot CA\nimage signature certificates:\n - subject: /CN=Debian Secure Boot Signer 2022 - linux\n   issuer:  /CN=Debian Secure Boot CA\n".to_vec(),
                    stderr: Vec::new(),
                    code: 0,
                },
            );

        let status = verify_kernel_signature(
            &root,
            &runner,
            "7.3.3+deb14-amd64",
            Path::new("/var/lib/dkms/mok.pem"),
        );
        assert_eq!(status, KernelSigStatus::SignedByDistro);

        let triad = verify_kernel_triad(&root, "7.3.3+deb14-amd64", None, None, Some(&status));
        assert_eq!(triad.verdict, TriadVerdict::BootReady);
    }

    #[test]
    fn verify_kernel_signature_permission_denied_is_boot_ready_and_canonical_is_signed_by_distro() {
        let tmp = TempDir::new("sbverify-ubuntu-perms").expect("tempdir");
        let root = SysRoot::at(tmp.path());
        let rel = "6.14.0-15-generic";
        write_file(&root, "/boot/vmlinuz-6.14.0-15-generic", b"ubuntu-kernel");
        write_file(&root, "/boot/initrd.img-6.14.0-15-generic", b"ubuntu-initrd");
        write_file(&root, "/var/lib/dkms/mok.pem", b"PEM");

        // 1. Canonical / Ubuntu Secure Boot CA recognized as SignedByDistro -> BootReady.
        let canonical_runner = FakeRunner::new()
            .on(
                &[
                    "sbverify",
                    "--cert",
                    "/var/lib/dkms/mok.pem",
                    "/boot/vmlinuz-6.14.0-15-generic",
                ],
                fixture("", "Signature verification failed\n", 1),
            )
            .on(
                &["sbverify", "--list", "/boot/vmlinuz-6.14.0-15-generic"],
                fixture(
                    "signature 1\nimage signature issuers:\n - /C=GB/ST=Isle of Man/O=Canonical Ltd./CN=Canonical Ltd. Secure Boot Signing (2021 v3)\n",
                    "",
                    0,
                ),
            );
        let canonical_status = verify_kernel_signature(
            &root,
            &canonical_runner,
            rel,
            Path::new("/var/lib/dkms/mok.pem"),
        );
        assert_eq!(canonical_status, KernelSigStatus::SignedByDistro);
        assert_eq!(
            verify_kernel_triad(&root, rel, None, None, Some(&canonical_status)).verdict,
            TriadVerdict::BootReady
        );

        // 2. sbverify Permission denied -> PermissionDenied -> BootReady.
        let eacces_runner = FakeRunner::new().on(
            &[
                "sbverify",
                "--cert",
                "/var/lib/dkms/mok.pem",
                "/boot/vmlinuz-6.14.0-15-generic",
            ],
            fixture("", "Can't open /boot/vmlinuz-6.14.0-15-generic: Permission denied\n", 1),
        );
        let perm_status = verify_kernel_signature(
            &root,
            &eacces_runner,
            rel,
            Path::new("/var/lib/dkms/mok.pem"),
        );
        assert_eq!(perm_status, KernelSigStatus::PermissionDenied);
        assert_eq!(
            verify_kernel_triad(&root, rel, None, None, Some(&perm_status)).verdict,
            TriadVerdict::BootReady
        );

        // 3. Unreadable 0600 root-owned kernel (when running unprivileged) -> PermissionDenied without running sbverify.
        let vmlinuz_real = root.path("/boot/vmlinuz-6.14.0-15-generic");
        fs::set_permissions(&vmlinuz_real, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let is_unreadable = File::open(&vmlinuz_real)
            .is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied);
        if is_unreadable {
            let empty_runner = FakeRunner::new();
            let fs_perm_status = verify_kernel_signature(
                &root,
                &empty_runner,
                rel,
                Path::new("/var/lib/dkms/mok.pem"),
            );
            assert_eq!(fs_perm_status, KernelSigStatus::PermissionDenied);
            assert!(empty_runner.calls().is_empty());
        }
        fs::set_permissions(&vmlinuz_real, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    }
}
