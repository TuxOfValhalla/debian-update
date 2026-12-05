//! MOK signing of out-of-tree DKMS kernel modules (`docs/PROJECT_PLAN_2.0.md` §4.6, D17).
//!
//! * Discovery of `sign-file` (preferring Debian's highest-versioned `linux-kbuild-*`, then
//!   running kernel headers, then `kmodsign`).
//! * Scanning `/lib/modules/*/{updates,extra}` (and `/usr/lib/modules/*/{updates,extra}`,
//!   deduplicated) for `.ko`, `.ko.xz`, `.ko.zst`, and `.ko.gz` regular files and verifying their
//!   signer against enrolled MOK common names.
//! * Gated, staged, atomic signing: refuses with zero commands and zero writes unless the
//!   `mok-sign` gate (`gates::MOK_SIGN_OPEN` or drill) is open, Secure Boot is enabled, and the
//!   MOK key is already enrolled. Each module is staged in a private `0600` temp file in the same
//!   directory (never following symlinks), signed, verified, recompressed if needed, and atomically
//!   renamed over the original; any error removes staging files and leaves the original untouched.

use crate::debver;
use crate::gates::{Gate, Group};
use crate::kernel;
use crate::reboot::MODINFO;
use crate::runner::{Cmd, CommandRunner};
use crate::secureboot::{KeyPair, MokState, SecureBoot};
use crate::sysroot::SysRoot;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Linux kernel module signature magic (`include/linux/module_signature.h`).
pub const MODULE_SIG_MAGIC: &[u8] = b"~Module signature appended~\n";

/// Legacy 1.0 shorthand marker (`lib/debian-update-sign`).
const LEGACY_SIG_MARKER: &[u8] = b"~Module signature append~";

/// Compression binaries on Debian.
pub const XZ: &str = "/usr/bin/xz";
pub const ZSTD: &str = "/usr/bin/zstd";
pub const GZIP: &str = "/usr/bin/gzip";

/// Fallback signing tool path on Debian.
pub const KMODSIGN: &str = "/usr/bin/kmodsign";

const MODINFO_TIMEOUT: Duration = Duration::from_secs(15);
const SIGN_TIMEOUT: Duration = Duration::from_secs(30);
const COMPRESS_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_WALK_DEPTH: usize = 16;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Compression format of a kernel module file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleCompression {
    /// Uncompressed `.ko`.
    None,
    /// XZ-compressed `.ko.xz`.
    Xz,
    /// Zstandard-compressed `.ko.zst`.
    Zst,
    /// Gzip-compressed `.ko.gz`.
    Gz,
}

impl ModuleCompression {
    /// Classifies a module filename by its extension. Returns `None` for non-module files.
    pub fn from_path(path: &Path) -> Option<ModuleCompression> {
        let name = path.file_name()?.to_str()?;
        if name.ends_with(".ko") {
            Some(ModuleCompression::None)
        } else if name.ends_with(".ko.xz") {
            Some(ModuleCompression::Xz)
        } else if name.ends_with(".ko.zst") {
            Some(ModuleCompression::Zst)
        } else if name.ends_with(".ko.gz") {
            Some(ModuleCompression::Gz)
        } else {
            None
        }
    }

    /// Canonical filename suffix expected by `kmod`/`modinfo` to treat a path as a module file
    /// rather than a module alias.
    pub fn extension(self) -> &'static str {
        match self {
            ModuleCompression::None => ".ko",
            ModuleCompression::Xz => ".ko.xz",
            ModuleCompression::Zst => ".ko.zst",
            ModuleCompression::Gz => ".ko.gz",
        }
    }
}

/// Signature status of one discovered DKMS kernel module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleStatus {
    /// Signed (and, when enrolled CNs were supplied, signed by an enrolled key).
    Signed { path: PathBuf, signer: String },
    /// Module carries no signature.
    Unsigned { path: PathBuf },
    /// Module is signed, but its signer is not in the enrolled MOK list.
    UntrustedSigner { path: PathBuf, signer: String },
    /// Module or its signature could not be inspected.
    Unreadable { path: PathBuf, reason: String },
}

impl ModuleStatus {
    /// Logical path of the module.
    pub fn path(&self) -> &Path {
        match self {
            ModuleStatus::Signed { path, .. }
            | ModuleStatus::Unsigned { path }
            | ModuleStatus::UntrustedSigner { path, .. }
            | ModuleStatus::Unreadable { path, .. } => path,
        }
    }

    /// True when this module should be signed (`Unsigned` or `UntrustedSigner`).
    pub fn needs_signing(&self) -> bool {
        matches!(
            self,
            ModuleStatus::Unsigned { .. } | ModuleStatus::UntrustedSigner { .. }
        )
    }
}

/// Returns true when `bytes` contains the Linux kernel module signature marker.
pub fn has_signature_marker(bytes: &[u8]) -> bool {
    bytes.ends_with(MODULE_SIG_MAGIC)
        || bytes
            .windows(MODULE_SIG_MAGIC.len())
            .any(|w| w == MODULE_SIG_MAGIC)
        || bytes
            .windows(LEGACY_SIG_MARKER.len())
            .any(|w| w == LEGACY_SIG_MARKER)
}

/// Parses `modinfo -F signer` stdout:
/// * `Ok(Some(signer))` — single non-empty signer line;
/// * `Ok(None)` — empty output (unsigned module);
/// * `Err(())` — unexpected multi-line output.
fn parse_modinfo_signer(text: &str) -> Result<Option<String>, ()> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        return Err(());
    }
    Ok(Some(first.to_owned()))
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Locates the kernel module signing binary under `root`, preferring:
/// 1. `/usr/lib/linux-kbuild-*/scripts/sign-file` (highest Debian version via [`debver::compare`]);
/// 2. `/usr/src/linux-headers-<running>/scripts/sign-file`;
/// 3. `/usr/bin/kmodsign`.
///
/// Returns the logical system path of the first executable match.
pub fn find_sign_file(root: &SysRoot) -> Option<PathBuf> {
    if let Ok(rd) = fs::read_dir(root.path("/usr/lib")) {
        let mut kbuilds: Vec<(String, PathBuf)> = rd
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let ver = name.strip_prefix("linux-kbuild-")?.to_owned();
                if ver.is_empty() {
                    return None;
                }
                let logical = PathBuf::from(format!("/usr/lib/{name}/scripts/sign-file"));
                is_executable(&root.path(&logical)).then_some((ver, logical))
            })
            .collect();

        kbuilds.sort_by(|(a_ver, a_path), (b_ver, b_path)| {
            debver::compare(a_ver, b_ver)
                .unwrap_or_else(|| a_ver.cmp(b_ver))
                .then_with(|| a_path.cmp(b_path))
        });

        if let Some((_, best)) = kbuilds.pop() {
            return Some(best);
        }
    }

    if let Some(running) = kernel::running(root) {
        let candidate = PathBuf::from(format!(
            "/usr/src/linux-headers-{}/scripts/sign-file",
            running.release
        ));
        if is_executable(&root.path(&candidate)) {
            return Some(candidate);
        }
    }

    let kmodsign = PathBuf::from(KMODSIGN);
    if is_executable(&root.path(&kmodsign)) {
        return Some(kmodsign);
    }

    None
}

/// Scans `/lib/modules/*/{updates,extra}` and `/usr/lib/modules/*/{updates,extra}` (deduplicated
/// across merged-`/usr` and hardlinks) for regular `.ko`, `.ko.xz`, `.ko.zst`, and `.ko.gz` files,
/// and inspects each module's signature.
///
/// Uses `/usr/sbin/modinfo -F signer <path>` when available; if `modinfo` is missing (`NotFound`),
/// falls back to checking the raw signature marker on uncompressed `.ko` modules. When
/// `enrolled_cns` is `Some`, a signed module whose signer CN is not in the set is reported as
/// [`ModuleStatus::UntrustedSigner`].
pub fn scan_dkms_modules(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    enrolled_cns: Option<&BTreeSet<String>>,
) -> Vec<ModuleStatus> {
    let paths = discover_dkms_module_paths(root);
    paths
        .into_iter()
        .map(|path| inspect_module(root, runner, &path, enrolled_cns))
        .collect()
}

fn discover_dkms_module_paths(root: &SysRoot) -> Vec<PathBuf> {
    let mut base_dirs: Vec<&str> = Vec::new();
    let mut seen_base_canon: Vec<PathBuf> = Vec::new();
    for base in [kernel::MODULES_DIR, kernel::USR_MODULES_DIR] {
        let real = root.path(base);
        if !real.is_dir() {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(&real) {
            if seen_base_canon.contains(&canon) {
                continue;
            }
            seen_base_canon.push(canon);
        }
        base_dirs.push(base);
    }

    let mut found = Vec::new();
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut seen_rel: BTreeSet<PathBuf> = BTreeSet::new();

    for base in base_dirs {
        let Ok(rd) = fs::read_dir(root.path(base)) else {
            continue;
        };
        let mut kernels: Vec<String> = rd
            .filter_map(Result::ok)
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if ft.is_symlink() || !ft.is_dir() {
                    return None;
                }
                e.file_name().into_string().ok()
            })
            .collect();
        kernels.sort();

        for kver in kernels {
            if crate::eac::is_eac_kernel_release(&kver) {
                continue;
            }
            for subdir in ["updates", "extra"] {
                let rel_root = PathBuf::from(&kver).join(subdir);
                let logical_dir = PathBuf::from(base).join(&rel_root);
                let real_dir = root.path(&logical_dir);
                let Ok(meta) = fs::symlink_metadata(&real_dir) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    continue;
                }
                walk_module_dir(
                    root,
                    &logical_dir,
                    &rel_root,
                    0,
                    &mut seen_inodes,
                    &mut seen_rel,
                    &mut found,
                );
            }
        }
    }

    found.sort();
    found
}

fn walk_module_dir(
    root: &SysRoot,
    logical_dir: &Path,
    rel_dir: &Path,
    depth: usize,
    seen_inodes: &mut BTreeSet<(u64, u64)>,
    seen_rel: &mut BTreeSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(root.path(logical_dir)) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let next_logical = logical_dir.join(&name);
        let next_rel = rel_dir.join(&name);
        if ft.is_dir() {
            walk_module_dir(
                root,
                &next_logical,
                &next_rel,
                depth + 1,
                seen_inodes,
                seen_rel,
                out,
            );
        } else if ft.is_file() && ModuleCompression::from_path(&next_logical).is_some() {
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if seen_rel.insert(next_rel) && seen_inodes.insert((meta.dev(), meta.ino())) {
                out.push(next_logical);
            }
        }
    }
}

fn inspect_module(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    logical_path: &Path,
    enrolled_cns: Option<&BTreeSet<String>>,
) -> ModuleStatus {
    let path_str = logical_path.to_string_lossy();
    let cmd = Cmd::parsed(MODINFO)
        .args(["-F", "signer", path_str.as_ref()])
        .timeout(MODINFO_TIMEOUT);

    match runner.run(&cmd) {
        Ok(out) if out.timed_out => ModuleStatus::Unreadable {
            path: logical_path.to_path_buf(),
            reason: "modinfo timed out".into(),
        },
        Ok(out) if out.success() => match parse_modinfo_signer(&out.stdout_text()) {
            Ok(Some(signer)) => {
                if let Some(enrolled) = enrolled_cns
                    && !enrolled.contains(&signer)
                {
                    ModuleStatus::UntrustedSigner {
                        path: logical_path.to_path_buf(),
                        signer,
                    }
                } else {
                    ModuleStatus::Signed {
                        path: logical_path.to_path_buf(),
                        signer,
                    }
                }
            }
            Ok(None) => ModuleStatus::Unsigned {
                path: logical_path.to_path_buf(),
            },
            Err(()) => ModuleStatus::Unreadable {
                path: logical_path.to_path_buf(),
                reason: "unexpected multi-line modinfo signer output".into(),
            },
        },
        Ok(out) => {
            let err = out.stderr_text();
            let detail = err.trim();
            let reason = if detail.is_empty() {
                format!("modinfo exited with code {:?}", out.code)
            } else {
                detail.to_owned()
            };
            ModuleStatus::Unreadable {
                path: logical_path.to_path_buf(),
                reason,
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            inspect_module_fallback(root, logical_path)
        }
        Err(e) => ModuleStatus::Unreadable {
            path: logical_path.to_path_buf(),
            reason: e.to_string(),
        },
    }
}

fn inspect_module_fallback(root: &SysRoot, logical_path: &Path) -> ModuleStatus {
    if ModuleCompression::from_path(logical_path) != Some(ModuleCompression::None) {
        return ModuleStatus::Unreadable {
            path: logical_path.to_path_buf(),
            reason: "modinfo is not installed; cannot inspect compressed module".into(),
        };
    }
    match fs::read(root.path(logical_path)) {
        Ok(bytes) if has_signature_marker(&bytes) => ModuleStatus::Signed {
            path: logical_path.to_path_buf(),
            signer: String::new(),
        },
        Ok(_) => ModuleStatus::Unsigned {
            path: logical_path.to_path_buf(),
        },
        Err(e) => ModuleStatus::Unreadable {
            path: logical_path.to_path_buf(),
            reason: e.to_string(),
        },
    }
}

/// Why module signing was refused before running any command or modifying any file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The `mok-sign` gate (`gates::MOK_SIGN_OPEN` or drill file) is closed.
    GateClosed,
    /// Secure Boot is not enabled.
    SecureBootOff,
    /// The MOK key is not enrolled (never sign modules before MOK enrollment, plan §4.6).
    MokNotEnrolled,
}

/// A signing plan naming the keypair, `sign-file` tool, and target modules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignPlan {
    /// Signing keypair.
    pub keypair: KeyPair,
    /// Path to `sign-file` (or `kmodsign`).
    pub sign_file: PathBuf,
    /// Logical paths of modules to sign.
    pub modules: Vec<PathBuf>,
}

impl SignPlan {
    /// Builds a plan from [`scan_dkms_modules`] output, selecting every `Unsigned` and
    /// `UntrustedSigner` module.
    pub fn from_scan(keypair: KeyPair, sign_file: PathBuf, scanned: &[ModuleStatus]) -> SignPlan {
        let modules = scanned
            .iter()
            .filter(|m| m.needs_signing())
            .map(|m| m.path().to_path_buf())
            .collect();
        SignPlan {
            keypair,
            sign_file,
            modules,
        }
    }

    /// True when no modules need signing.
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    /// Executes this plan via [`sign_modules`].
    pub fn execute(
        &self,
        root: &SysRoot,
        runner: &dyn CommandRunner,
        gate: &Gate,
        sb: SecureBoot,
        mok_state: MokState,
    ) -> SignReport {
        sign_modules(
            root,
            runner,
            gate,
            sb,
            mok_state,
            &self.keypair,
            &self.sign_file,
            &self.modules,
        )
    }
}

/// One module that could not be signed; its original file was left untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignFailure {
    /// Logical path of the module.
    pub path: PathBuf,
    /// Human-readable failure reason.
    pub reason: String,
}

/// Outcome of [`sign_modules`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignReport {
    /// Set when signing was refused before touching disk or running commands.
    pub refused: Option<Refusal>,
    /// Modules that were signed, verified, and atomically replaced.
    pub signed: Vec<PathBuf>,
    /// Modules that failed (originals untouched, staging files removed).
    pub failed: Vec<SignFailure>,
}

impl SignReport {
    /// Creates a report indicating signing was refused.
    pub fn refused(why: Refusal) -> SignReport {
        SignReport {
            refused: Some(why),
            signed: Vec::new(),
            failed: Vec::new(),
        }
    }

    /// True when signing was refused by a gate or safety guard.
    pub fn is_refused(&self) -> bool {
        self.refused.is_some()
    }

    /// True when signing was allowed and every module succeeded.
    pub fn all_ok(&self) -> bool {
        self.refused.is_none() && self.failed.is_empty()
    }
}

/// Signs `modules` in place via private same-directory staging and atomic rename.
///
/// Safety guards (checked in order before any command or filesystem access):
/// 1. `gate.open && gate.group == Group::MokSign` -> else [`Refusal::GateClosed`];
/// 2. `sb == SecureBoot::Enabled` -> else [`Refusal::SecureBootOff`];
/// 3. `mok_state == MokState::Enrolled` -> else [`Refusal::MokNotEnrolled`].
///
/// Failures are isolated per module: a failed module's temp files are deleted and its original
/// bytes remain untouched while subsequent modules continue.
#[allow(clippy::too_many_arguments)]
pub fn sign_modules(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    gate: &Gate,
    sb: SecureBoot,
    mok_state: MokState,
    keypair: &KeyPair,
    sign_file: &Path,
    modules: &[PathBuf],
) -> SignReport {
    if !gate.open || gate.group != Group::MokSign {
        return SignReport::refused(Refusal::GateClosed);
    }
    if sb != SecureBoot::Enabled {
        return SignReport::refused(Refusal::SecureBootOff);
    }
    if mok_state != MokState::Enrolled {
        return SignReport::refused(Refusal::MokNotEnrolled);
    }

    let mut report = SignReport::default();
    for module in modules {
        match sign_one(root, runner, keypair, sign_file, module) {
            Ok(()) => report.signed.push(module.clone()),
            Err(reason) => report.failed.push(SignFailure {
                path: module.clone(),
                reason,
            }),
        }
    }
    report
}

/// RAII cleanup guard for staging files: removes the file on drop unless disarmed after rename.
struct TempGuard {
    path: PathBuf,
    armed: bool,
}

impl TempGuard {
    fn new(path: PathBuf) -> Self {
        TempGuard { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Creates a private (`0600`) temporary file in `dir` with `O_CREAT | O_EXCL` so symlinks are
/// never followed.
fn create_private_temp(
    dir: &Path,
    base: &str,
    suffix: &str,
    extension: &str,
) -> io::Result<(TempGuard, File)> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for _ in 0..100 {
        let n = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let p = dir.join(format!(
            ".{base}.mok-{suffix}.{}.{nanos:x}.{n}{extension}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
        {
            Ok(file) => {
                // Enforce 0600 regardless of process umask.
                if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                    drop(file);
                    let _ = fs::remove_file(&p);
                    return Err(e);
                }
                return Ok((TempGuard::new(p), file));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a free staging file name",
    ))
}

fn sign_one(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    keypair: &KeyPair,
    sign_file: &Path,
    logical_module: &Path,
) -> Result<(), String> {
    if crate::eac::is_protected_eac_binary(logical_module, None, runner) {
        return Err(format!(
            "EacSignatureOverwriteVeto: refusing to locally MOK-sign protected EAC kernel module {}",
            logical_module.display()
        ));
    }

    let compression = ModuleCompression::from_path(logical_module)
        .ok_or_else(|| format!("unsupported module extension: {}", logical_module.display()))?;

    let real_mod = root.path(logical_module);
    let meta = fs::symlink_metadata(&real_mod)
        .map_err(|e| format!("cannot stat {}: {e}", logical_module.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular module path: {}",
            logical_module.display()
        ));
    }
    let orig_perms = meta.permissions();

    let parent = real_mod.parent().ok_or_else(|| {
        format!(
            "module has no parent directory: {}",
            logical_module.display()
        )
    })?;
    let base = real_mod
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("non-UTF-8 module filename: {}", logical_module.display()))?;

    // 1. Stage uncompressed .ko bytes into a private 0600 temp file in the same directory.
    //    Keep the `.ko` extension so `modinfo` treats the path as a module file, not an alias.
    let (mut tmp_ko, mut tmp_ko_file) = create_private_temp(parent, base, "ko", ".ko")
        .map_err(|e| format!("cannot create staging file: {e}"))?;
    let raw_bytes = decompress_module(runner, &real_mod, compression)?;
    tmp_ko_file
        .write_all(&raw_bytes)
        .map_err(|e| format!("failed to write staged module: {e}"))?;
    tmp_ko_file
        .flush()
        .map_err(|e| format!("failed to flush staged module: {e}"))?;
    drop(tmp_ko_file);

    // 2. Run `<sign_file> sha256 <key> <cert> <tmp_ko>`.
    let real_sign_file = root.path(sign_file);
    let real_key = root.path(&keypair.key);
    let real_cert = root.path(&keypair.cert);
    let sign_out = runner
        .run(
            &Cmd::new(real_sign_file.to_string_lossy())
                .args([
                    "sha256",
                    &real_key.to_string_lossy(),
                    &real_cert.to_string_lossy(),
                    &tmp_ko.path().to_string_lossy(),
                ])
                .timeout(SIGN_TIMEOUT),
        )
        .map_err(|e| format!("failed to start {}: {e}", sign_file.display()))?;
    if sign_out.timed_out {
        return Err(format!("{} timed out", sign_file.display()));
    }
    if !sign_out.success() {
        let stderr = sign_out.stderr_text();
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!(
                "{} failed with code {:?}",
                sign_file.display(),
                sign_out.code
            )
        } else {
            format!("{} failed: {detail}", sign_file.display())
        });
    }

    // 3. Verify signature on `<tmp_ko>` via `modinfo -F signer` (or marker fallback).
    verify_staged_signature(runner, tmp_ko.path())?;

    // 4. Recompress into a second private temp file if the original module was compressed, and
    //    verify the recompressed stream and signature integrity before atomic rename.
    let mut tmp_packed: Option<TempGuard> = match compression {
        ModuleCompression::None => None,
        ModuleCompression::Xz | ModuleCompression::Zst | ModuleCompression::Gz => {
            let (guard, mut packed_file) =
                create_private_temp(parent, base, "packed", compression.extension())
                    .map_err(|e| format!("cannot create recompression staging file: {e}"))?;
            let packed_bytes = recompress_module(runner, tmp_ko.path(), compression)?;
            packed_file
                .write_all(&packed_bytes)
                .map_err(|e| format!("failed to write recompressed module: {e}"))?;
            packed_file
                .flush()
                .map_err(|e| format!("failed to flush recompressed module: {e}"))?;
            drop(packed_file);
            verify_recompressed_module(runner, guard.path(), &packed_bytes, compression)?;
            Some(guard)
        }
    };

    // 5. Restore permissions, fsync staged file, atomically rename over original, fsync parent.
    let final_guard = tmp_packed.as_mut().unwrap_or(&mut tmp_ko);
    fs::set_permissions(final_guard.path(), orig_perms)
        .map_err(|e| format!("failed to set permissions on staged module: {e}"))?;
    File::open(final_guard.path())
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("failed to fsync staged module: {e}"))?;
    fs::rename(final_guard.path(), &real_mod)
        .map_err(|e| format!("failed to replace {}: {e}", logical_module.display()))?;
    final_guard.disarm();
    if let Ok(dir_handle) = File::open(parent) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

fn decompress_module(
    runner: &dyn CommandRunner,
    real_mod: &Path,
    compression: ModuleCompression,
) -> Result<Vec<u8>, String> {
    match compression {
        ModuleCompression::None => {
            fs::read(real_mod).map_err(|e| format!("cannot read module: {e}"))
        }
        ModuleCompression::Xz => run_filter(runner, XZ, &["-dc", "--"], real_mod, "xz decompress"),
        ModuleCompression::Zst => {
            run_filter(runner, ZSTD, &["-dcq", "--"], real_mod, "zstd decompress")
        }
        ModuleCompression::Gz => {
            run_filter(runner, GZIP, &["-dc", "--"], real_mod, "gzip decompress")
        }
    }
}

fn recompress_module(
    runner: &dyn CommandRunner,
    tmp_ko: &Path,
    compression: ModuleCompression,
) -> Result<Vec<u8>, String> {
    match compression {
        ModuleCompression::None => {
            fs::read(tmp_ko).map_err(|e| format!("cannot read signed module: {e}"))
        }
        ModuleCompression::Xz => run_filter(
            runner,
            XZ,
            &["-c", "--check=crc32", "--"],
            tmp_ko,
            "xz compress",
        ),
        ModuleCompression::Zst => run_filter(runner, ZSTD, &["-cq", "--"], tmp_ko, "zstd compress"),
        ModuleCompression::Gz => run_filter(runner, GZIP, &["-9c", "--"], tmp_ko, "gzip compress"),
    }
}

fn run_filter(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    input: &Path,
    label: &str,
) -> Result<Vec<u8>, String> {
    let input_str = input.to_string_lossy();
    let out = runner
        .run(
            &Cmd::new(program)
                .args(args.iter().copied())
                .arg(input_str.as_ref())
                .timeout(COMPRESS_TIMEOUT),
        )
        .map_err(|e| format!("{label} could not start: {e}"))?;
    if out.timed_out {
        return Err(format!("{label} timed out"));
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("{label} failed with code {:?}", out.code)
        } else {
            format!("{label} failed: {detail}")
        });
    }
    if out.stdout.is_empty() {
        return Err(format!("{label} produced empty output"));
    }
    Ok(out.stdout)
}

/// Zstandard frame magic bytes (`0xFD2FB528`, little-endian, RFC 8878 §3.1.1).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Inspects a Zstandard frame header to check whether the uncompressed content size is recorded.
///
/// `libkmod` (`modprobe`/`modinfo`) rejects `.ko.zst` frames that omit the frame content size
/// (`Failed to determine decompression size`). Returns:
/// * `Some(true)` when `bytes` starts with Zstd magic and either `Frame_Content_Size_flag != 0`
///   or `Single_Segment_flag == 1`;
/// * `Some(false)` when `bytes` starts with Zstd magic and omits the content size;
/// * `None` when `bytes` does not start with Zstd magic or is shorter than 5 bytes.
pub fn zstd_frame_has_content_size(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 5 || bytes[..4] != ZSTD_MAGIC {
        return None;
    }
    let fhd = bytes[4];
    let fcs_flag = (fhd >> 6) & 0x03;
    let single_segment = (fhd & 0x20) != 0;
    Some(fcs_flag != 0 || single_segment)
}

fn verify_recompressed_module(
    runner: &dyn CommandRunner,
    packed_path: &Path,
    packed_bytes: &[u8],
    compression: ModuleCompression,
) -> Result<(), String> {
    if compression == ModuleCompression::Zst
        && zstd_frame_has_content_size(packed_bytes) == Some(false)
    {
        return Err(
            "recompressed .ko.zst frame is missing uncompressed content size header (rejected by libkmod)"
                .into(),
        );
    }

    let packed_str = packed_path.to_string_lossy();
    let cmd = Cmd::parsed(MODINFO)
        .args(["-F", "signer", packed_str.as_ref()])
        .timeout(MODINFO_TIMEOUT);
    match runner.run(&cmd) {
        Ok(out) if out.timed_out => Err("modinfo timed out verifying recompressed module".into()),
        Ok(out) if out.success() => match parse_modinfo_signer(&out.stdout_text()) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err("recompressed module has no signer according to modinfo".into()),
            Err(()) => Err("unexpected modinfo output verifying recompressed module".into()),
        },
        Ok(out) => {
            let stderr = out.stderr_text();
            let detail = stderr.trim();
            Err(if detail.is_empty() {
                format!(
                    "modinfo verification of recompressed module failed with code {:?}",
                    out.code
                )
            } else {
                format!("modinfo verification of recompressed module failed: {detail}")
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let roundtrip = decompress_module(runner, packed_path, compression)?;
            if has_signature_marker(&roundtrip) {
                Ok(())
            } else {
                Err(
                    "recompressed module lacks module signature marker after round-trip decompress"
                        .into(),
                )
            }
        }
        Err(e) => Err(format!(
            "modinfo verification of recompressed module failed to start: {e}"
        )),
    }
}

fn verify_staged_signature(runner: &dyn CommandRunner, tmp_ko: &Path) -> Result<(), String> {
    let tmp_str = tmp_ko.to_string_lossy();
    let cmd = Cmd::parsed(MODINFO)
        .args(["-F", "signer", tmp_str.as_ref()])
        .timeout(MODINFO_TIMEOUT);
    match runner.run(&cmd) {
        Ok(out) if out.timed_out => Err("modinfo timed out verifying staged signature".into()),
        Ok(out) if out.success() => match parse_modinfo_signer(&out.stdout_text()) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err("staged module has no signer according to modinfo".into()),
            Err(()) => Err("unexpected modinfo output verifying staged signature".into()),
        },
        Ok(out) => {
            let stderr = out.stderr_text();
            let detail = stderr.trim();
            Err(if detail.is_empty() {
                format!("modinfo verification failed with code {:?}", out.code)
            } else {
                format!("modinfo verification failed: {detail}")
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let bytes = fs::read(tmp_ko).map_err(|read_err| {
                format!("cannot read staged module for marker check: {read_err}")
            })?;
            if has_signature_marker(&bytes) {
                Ok(())
            } else {
                Err("staged module lacks module signature marker".into())
            }
        }
        Err(e) => Err(format!("modinfo verification failed to start: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::Drill;
    use crate::runner::Output;
    use crate::testkit::fixtures::SID_CONTAINER_HELD;
    use crate::testkit::{FakeRunner, Fixture, TempDir};
    use std::sync::Mutex;

    fn write_file(root: &SysRoot, rel: &str, contents: &[u8]) -> PathBuf {
        let p = root.path(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, contents).expect("write");
        p
    }

    fn write_exec(root: &SysRoot, rel: &str) -> PathBuf {
        let p = write_file(root, rel, b"#!/bin/sh\n");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
        p
    }

    fn open_mok_gate() -> Gate {
        Gate {
            group: Group::MokSign,
            open: true,
            by_drill: true,
            drill: Drill::Missing,
        }
    }

    fn closed_mok_gate() -> Gate {
        Gate {
            group: Group::MokSign,
            open: false,
            by_drill: false,
            drill: Drill::Missing,
        }
    }

    fn sample_keypair() -> KeyPair {
        KeyPair {
            key: PathBuf::from("/var/lib/dkms/mok.key"),
            cert: PathBuf::from("/var/lib/dkms/mok.pub"),
        }
    }

    fn fixture(stdout: &str, stderr: &str, code: i32) -> Fixture {
        Fixture {
            id: "test/mok".into(),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
            code,
        }
    }

    #[test]
    fn module_compression_classification() {
        assert_eq!(
            ModuleCompression::from_path(Path::new("/lib/modules/6.12/updates/a.ko")),
            Some(ModuleCompression::None)
        );
        assert_eq!(
            ModuleCompression::from_path(Path::new("/lib/modules/6.12/updates/a.ko.xz")),
            Some(ModuleCompression::Xz)
        );
        assert_eq!(
            ModuleCompression::from_path(Path::new("/lib/modules/6.12/updates/a.ko.zst")),
            Some(ModuleCompression::Zst)
        );
        assert_eq!(
            ModuleCompression::from_path(Path::new("/lib/modules/6.12/updates/a.ko.gz")),
            Some(ModuleCompression::Gz)
        );
        assert_eq!(
            ModuleCompression::from_path(Path::new("/lib/modules/6.12/updates/README")),
            None
        );
        assert_eq!(
            ModuleCompression::from_path(Path::new("/lib/modules/6.12/updates/a.ko.bz2")),
            None
        );
    }

    #[test]
    fn find_sign_file_prefers_highest_debver_kbuild_then_headers_then_kmodsign() {
        let tmp = TempDir::new("sign-file").expect("tmp");
        let root = SysRoot::at(tmp.path());
        assert_eq!(find_sign_file(&root), None);

        // Lowest priority: kmodsign.
        write_exec(&root, KMODSIGN);
        assert_eq!(find_sign_file(&root), Some(PathBuf::from(KMODSIGN)));

        // Next priority: running kernel headers.
        write_file(&root, kernel::OSRELEASE, b"6.12.48+deb13-amd64\n");
        write_exec(
            &root,
            "/usr/src/linux-headers-6.12.48+deb13-amd64/scripts/sign-file",
        );
        assert_eq!(
            find_sign_file(&root),
            Some(PathBuf::from(
                "/usr/src/linux-headers-6.12.48+deb13-amd64/scripts/sign-file"
            ))
        );

        // Highest priority: linux-kbuild-* ordered by Debian version (6.12 > 6.9, unlike ASCII).
        write_exec(&root, "/usr/lib/linux-kbuild-6.9/scripts/sign-file");
        write_exec(&root, "/usr/lib/linux-kbuild-6.12/scripts/sign-file");
        write_exec(
            &root,
            "/usr/lib/linux-kbuild-6.12.48+deb13/scripts/sign-file",
        );
        // Non-executable newer kbuild must be skipped.
        write_file(
            &root,
            "/usr/lib/linux-kbuild-6.19/scripts/sign-file",
            b"not-exec",
        );
        assert_eq!(
            find_sign_file(&root),
            Some(PathBuf::from(
                "/usr/lib/linux-kbuild-6.12.48+deb13/scripts/sign-file"
            ))
        );
    }

    #[test]
    fn scan_dkms_modules_deduplicates_merged_usr_skips_symlinks_and_classifies() {
        let tmp = TempDir::new("scan").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let k = "6.12.48+deb13-amd64";
        write_file(
            &root,
            &format!("/usr/lib/modules/{k}/updates/dkms/nvidia.ko.xz"),
            b"xz",
        );
        write_file(
            &root,
            &format!("/usr/lib/modules/{k}/extra/vboxdrv.ko"),
            b"ko",
        );
        write_file(
            &root,
            &format!("/usr/lib/modules/{k}/updates/untrusted.ko.zst"),
            b"zst",
        );
        write_file(
            &root,
            &format!("/usr/lib/modules/{k}/updates/broken.ko.gz"),
            b"gz",
        );
        write_file(
            &root,
            &format!("/usr/lib/modules/{k}/updates/ignore.txt"),
            b"txt",
        );
        // Merged-/usr symlink: /lib/modules -> ../usr/lib/modules
        fs::create_dir_all(root.path("/lib")).expect("mkdir /lib");
        std::os::unix::fs::symlink(root.path("/usr/lib/modules"), root.path("/lib/modules"))
            .expect("symlink");
        // Symlink inside updates/ must be ignored.
        std::os::unix::fs::symlink(
            root.path(format!("/usr/lib/modules/{k}/extra/vboxdrv.ko")),
            root.path(format!("/usr/lib/modules/{k}/updates/link.ko")),
        )
        .expect("mod symlink");

        let p_nvidia = format!("/lib/modules/{k}/updates/dkms/nvidia.ko.xz");
        let p_vbox = format!("/lib/modules/{k}/extra/vboxdrv.ko");
        let p_untrusted = format!("/lib/modules/{k}/updates/untrusted.ko.zst");
        let p_broken = format!("/lib/modules/{k}/updates/broken.ko.gz");

        let runner = FakeRunner::new()
            .on(
                &["modinfo", "-F", "signer", &p_nvidia],
                fixture("DKMS module signing key\n", "", 0),
            )
            .on(&["modinfo", "-F", "signer", &p_vbox], fixture("", "", 0))
            .on(
                &["modinfo", "-F", "signer", &p_untrusted],
                fixture("Old MOK Key\n", "", 0),
            )
            .on(
                &["modinfo", "-F", "signer", &p_broken],
                fixture("", "modinfo: ERROR: could not get modinfo\n", 1),
            );

        let enrolled: BTreeSet<String> =
            ["DKMS module signing key".to_owned()].into_iter().collect();
        let results = scan_dkms_modules(&root, &runner, Some(&enrolled));

        assert_eq!(
            results,
            vec![
                ModuleStatus::Unsigned {
                    path: PathBuf::from(&p_vbox),
                },
                ModuleStatus::Unreadable {
                    path: PathBuf::from(&p_broken),
                    reason: "modinfo: ERROR: could not get modinfo".into(),
                },
                ModuleStatus::Signed {
                    path: PathBuf::from(&p_nvidia),
                    signer: "DKMS module signing key".into(),
                },
                ModuleStatus::UntrustedSigner {
                    path: PathBuf::from(&p_untrusted),
                    signer: "Old MOK Key".into(),
                },
            ]
        );

        let plan = SignPlan::from_scan(
            sample_keypair(),
            PathBuf::from("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
            &results,
        );
        assert_eq!(
            plan.modules,
            vec![PathBuf::from(&p_vbox), PathBuf::from(&p_untrusted)]
        );
    }

    #[test]
    fn scan_dkms_modules_uses_marker_fallback_when_modinfo_missing_sid_fixture() {
        let tmp = TempDir::new("scan-fallback").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let k = "6.12.48+deb13-amd64";
        let mut signed_bytes = b"ELF-fake-ko".to_vec();
        signed_bytes.extend_from_slice(MODULE_SIG_MAGIC);
        write_file(
            &root,
            &format!("/lib/modules/{k}/updates/signed.ko"),
            &signed_bytes,
        );
        write_file(
            &root,
            &format!("/lib/modules/{k}/updates/legacy.ko"),
            b"ELF-fake~Module signature append~",
        );
        write_file(
            &root,
            &format!("/lib/modules/{k}/updates/unsigned.ko"),
            b"ELF-raw",
        );
        write_file(
            &root,
            &format!("/lib/modules/{k}/updates/comp.ko.xz"),
            b"xz-data",
        );

        // Load real sid-container-held fixture where modinfo is not installed (rc 127).
        let modinfo_missing =
            Fixture::load(SID_CONTAINER_HELD, "modinfo_nvidia_signer").expect("fixture");
        assert_eq!(modinfo_missing.code, 127);

        let runner = FakeRunner::new().not_installed("modinfo");
        let results = scan_dkms_modules(&root, &runner, None);
        assert_eq!(
            results,
            vec![
                ModuleStatus::Unreadable {
                    path: PathBuf::from(format!("/lib/modules/{k}/updates/comp.ko.xz")),
                    reason: "modinfo is not installed; cannot inspect compressed module".into(),
                },
                ModuleStatus::Signed {
                    path: PathBuf::from(format!("/lib/modules/{k}/updates/legacy.ko")),
                    signer: String::new(),
                },
                ModuleStatus::Signed {
                    path: PathBuf::from(format!("/lib/modules/{k}/updates/signed.ko")),
                    signer: String::new(),
                },
                ModuleStatus::Unsigned {
                    path: PathBuf::from(format!("/lib/modules/{k}/updates/unsigned.ko")),
                },
            ]
        );
    }

    #[test]
    fn sign_modules_refuses_when_gate_closed_sb_off_or_mok_not_enrolled() {
        let tmp = TempDir::new("refuse").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let mod_path = PathBuf::from("/lib/modules/6.12/updates/foo.ko");
        let real_mod = write_file(&root, "/lib/modules/6.12/updates/foo.ko", b"original-bytes");
        let kp = sample_keypair();
        let sign_file = PathBuf::from("/usr/lib/linux-kbuild-6.12/scripts/sign-file");
        let runner = FakeRunner::new();

        // 1. Default gate is closed -> Refusal::GateClosed.
        let rep = sign_modules(
            &root,
            &runner,
            &closed_mok_gate(),
            SecureBoot::Enabled,
            MokState::Enrolled,
            &kp,
            &sign_file,
            std::slice::from_ref(&mod_path),
        );
        assert_eq!(rep.refused, Some(Refusal::GateClosed));
        assert!(rep.is_refused() && !rep.all_ok());

        // 1b. Wrong gate group (even if open) -> Refusal::GateClosed.
        let wrong_gate = Gate {
            group: Group::UpdateRun,
            open: true,
            by_drill: true,
            drill: Drill::Missing,
        };
        let rep = sign_modules(
            &root,
            &runner,
            &wrong_gate,
            SecureBoot::Enabled,
            MokState::Enrolled,
            &kp,
            &sign_file,
            std::slice::from_ref(&mod_path),
        );
        assert_eq!(rep.refused, Some(Refusal::GateClosed));

        // 2. Secure Boot off or unknown -> Refusal::SecureBootOff.
        for sb in [SecureBoot::Disabled, SecureBoot::Unknown] {
            let rep = sign_modules(
                &root,
                &runner,
                &open_mok_gate(),
                sb,
                MokState::Enrolled,
                &kp,
                &sign_file,
                std::slice::from_ref(&mod_path),
            );
            assert_eq!(rep.refused, Some(Refusal::SecureBootOff));
        }

        // 3. MOK not enrolled -> Refusal::MokNotEnrolled.
        for state in [
            MokState::NotNeeded,
            MokState::Pending,
            MokState::Missing,
            MokState::Unknown,
        ] {
            let rep = sign_modules(
                &root,
                &runner,
                &open_mok_gate(),
                SecureBoot::Enabled,
                state,
                &kp,
                &sign_file,
                std::slice::from_ref(&mod_path),
            );
            assert_eq!(rep.refused, Some(Refusal::MokNotEnrolled));
        }

        // Zero commands and original file untouched.
        assert!(runner.calls().is_empty(), "{:?}", runner.calls());
        assert_eq!(fs::read(&real_mod).expect("read"), b"original-bytes");
    }

    /// Test runner that simulates `sign-file`, `modinfo`, `xz`, `zstd`, and `gzip` on staged temp
    /// files, recording exact commands and verifying temp file permissions (`0600`).
    #[derive(Default)]
    struct MockSignRunner {
        fail_sign: bool,
        skip_writing_sig: bool,
        fail_compress: bool,
        fail_decompress: bool,
        fail_packed_modinfo: bool,
        emit_streaming_zstd_without_fcs: bool,
        modinfo_missing: bool,
        calls: Mutex<Vec<Vec<String>>>,
        observed_staged_modes: Mutex<Vec<u32>>,
    }

    impl MockSignRunner {
        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().expect("lock").clone()
        }

        fn staged_modes(&self) -> Vec<u32> {
            self.observed_staged_modes.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for MockSignRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            self.calls.lock().expect("lock").push(cmd.argv());
            let prog = Path::new(&cmd.program)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&cmd.program);

            match prog {
                "sign-file" => {
                    let target = Path::new(cmd.args.get(3).expect("target arg"));
                    let mode = fs::symlink_metadata(target)?.permissions().mode() & 0o777;
                    self.observed_staged_modes.lock().expect("lock").push(mode);
                    if self.fail_sign {
                        return Ok(Output {
                            code: Some(1),
                            stdout: Vec::new(),
                            stderr: b"sign-file error\n".to_vec(),
                            timed_out: false,
                        });
                    }
                    if !self.skip_writing_sig {
                        let mut bytes = fs::read(target)?;
                        bytes.extend_from_slice(MODULE_SIG_MAGIC);
                        fs::write(target, bytes)?;
                    }
                    Ok(Output {
                        code: Some(0),
                        ..Output::default()
                    })
                }
                "modinfo" => {
                    if self.modinfo_missing {
                        return Err(io::Error::new(io::ErrorKind::NotFound, "modinfo missing"));
                    }
                    let target = Path::new(cmd.args.get(2).expect("modinfo target"));
                    if self.fail_packed_modinfo && target.to_string_lossy().contains(".mok-packed.")
                    {
                        return Ok(Output {
                            code: Some(1),
                            stderr: b"modinfo: ERROR: Failed to determine decompression size\n"
                                .to_vec(),
                            ..Output::default()
                        });
                    }
                    let bytes = fs::read(target)?;
                    let stdout = if has_signature_marker(&bytes) {
                        b"DKMS module signing key\n".to_vec()
                    } else {
                        Vec::new()
                    };
                    Ok(Output {
                        code: Some(0),
                        stdout,
                        ..Output::default()
                    })
                }
                "xz" | "zstd" | "gzip" => {
                    let is_decompress = cmd.args.iter().any(|a| a.starts_with("-d"));
                    let input = Path::new(cmd.args.last().expect("input arg"));
                    let data = fs::read(input)?;
                    if is_decompress {
                        if self.fail_decompress {
                            return Ok(Output {
                                code: Some(1),
                                stderr: b"corrupt stream\n".to_vec(),
                                ..Output::default()
                            });
                        }
                        let prefix = format!("{prog}:");
                        let raw = data
                            .strip_prefix(prefix.as_bytes())
                            .unwrap_or(&data)
                            .to_vec();
                        Ok(Output {
                            code: Some(0),
                            stdout: raw,
                            ..Output::default()
                        })
                    } else {
                        if self.fail_compress {
                            return Ok(Output {
                                code: Some(1),
                                stderr: b"compress failed\n".to_vec(),
                                ..Output::default()
                            });
                        }
                        if prog == "zstd" && self.emit_streaming_zstd_without_fcs {
                            // Zstd magic + Frame_Header_Descriptor=0x00 (fcs_flag=0, single_segment=0)
                            let mut broken = ZSTD_MAGIC.to_vec();
                            broken.push(0x00);
                            broken.extend_from_slice(&data);
                            return Ok(Output {
                                code: Some(0),
                                stdout: broken,
                                ..Output::default()
                            });
                        }
                        let mut packed = format!("{prog}:").into_bytes();
                        packed.extend_from_slice(&data);
                        Ok(Output {
                            code: Some(0),
                            stdout: packed,
                            ..Output::default()
                        })
                    }
                }
                other => Err(io::Error::other(format!("unexpected command: {other}"))),
            }
        }
    }

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn staged_atomic_signing_succeeds_for_plain_xz_zst_gz_and_cleans_temps() {
        let tmp = TempDir::new("sign-ok").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let dir_rel = "/lib/modules/6.12/updates";

        let f_ko = write_file(&root, &format!("{dir_rel}/a.ko"), b"RAW-KO");
        fs::set_permissions(&f_ko, fs::Permissions::from_mode(0o644)).expect("chmod");
        let f_xz = write_file(&root, &format!("{dir_rel}/b.ko.xz"), b"xz:RAW-XZ");
        let f_zst = write_file(&root, &format!("{dir_rel}/c.ko.zst"), b"zstd:RAW-ZST");
        let f_gz = write_file(&root, &format!("{dir_rel}/d.ko.gz"), b"gzip:RAW-GZ");

        let plan = SignPlan {
            keypair: sample_keypair(),
            sign_file: PathBuf::from("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
            modules: vec![
                PathBuf::from(format!("{dir_rel}/a.ko")),
                PathBuf::from(format!("{dir_rel}/b.ko.xz")),
                PathBuf::from(format!("{dir_rel}/c.ko.zst")),
                PathBuf::from(format!("{dir_rel}/d.ko.gz")),
            ],
        };

        let runner = MockSignRunner::default();
        let report = plan.execute(
            &root,
            &runner,
            &open_mok_gate(),
            SecureBoot::Enabled,
            MokState::Enrolled,
        );
        assert!(report.all_ok(), "{report:?}");
        assert_eq!(report.signed.len(), 4);

        // Every staged file had private 0600 permissions when sign-file ran.
        assert_eq!(runner.staged_modes(), vec![0o600, 0o600, 0o600, 0o600]);

        // Final files contain signed (and recompressed) bytes and preserve mode 0644.
        assert!(has_signature_marker(&fs::read(&f_ko).expect("read ko")));
        assert_eq!(
            fs::metadata(&f_ko).expect("meta").permissions().mode() & 0o777,
            0o644
        );
        let xz_bytes = fs::read(&f_xz).expect("read xz");
        assert!(xz_bytes.starts_with(b"xz:RAW-XZ"));
        assert!(has_signature_marker(&xz_bytes));
        let zst_bytes = fs::read(&f_zst).expect("read zst");
        assert!(zst_bytes.starts_with(b"zstd:RAW-ZST"));
        assert!(has_signature_marker(&zst_bytes));
        let gz_bytes = fs::read(&f_gz).expect("read gz");
        assert!(gz_bytes.starts_with(b"gzip:RAW-GZ"));
        assert!(has_signature_marker(&gz_bytes));

        // No leftover staging temp files.
        assert_eq!(
            dir_entries(&root.path(dir_rel)),
            vec!["a.ko", "b.ko.xz", "c.ko.zst", "d.ko.gz"]
        );

        // Verify xz used --check=crc32 for in-kernel decompression compatibility.
        let calls = runner.calls();
        assert!(calls.iter().any(|argv| {
            argv.first().is_some_and(|p| p == XZ) && argv.iter().any(|a| a == "--check=crc32")
        }));
    }

    #[test]
    fn staged_signing_verifies_via_marker_fallback_when_modinfo_missing() {
        let tmp = TempDir::new("sign-nomodinfo").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let mod_rel = "/lib/modules/6.12/updates/plain.ko";
        let f_ko = write_file(&root, mod_rel, b"RAW-KO");

        let runner = MockSignRunner {
            modinfo_missing: true,
            ..MockSignRunner::default()
        };
        let report = sign_modules(
            &root,
            &runner,
            &open_mok_gate(),
            SecureBoot::Enabled,
            MokState::Enrolled,
            &sample_keypair(),
            Path::new("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
            &[PathBuf::from(mod_rel)],
        );
        assert!(report.all_ok(), "{report:?}");
        assert!(has_signature_marker(&fs::read(&f_ko).expect("read")));
    }

    #[test]
    fn rollback_leaves_original_untouched_and_deletes_temps_on_every_failure() {
        let cases: [(&str, MockSignRunner, &str); 4] = [
            (
                "sign-file failure",
                MockSignRunner {
                    fail_sign: true,
                    ..MockSignRunner::default()
                },
                "mod.ko.xz",
            ),
            (
                "verification failure (no signature written)",
                MockSignRunner {
                    skip_writing_sig: true,
                    ..MockSignRunner::default()
                },
                "mod.ko",
            ),
            (
                "recompression failure",
                MockSignRunner {
                    fail_compress: true,
                    ..MockSignRunner::default()
                },
                "mod.ko.xz",
            ),
            (
                "decompression failure",
                MockSignRunner {
                    fail_decompress: true,
                    ..MockSignRunner::default()
                },
                "mod.ko.zst",
            ),
        ];

        for (label, runner, filename) in cases {
            let tmp = TempDir::new("rollback").expect("tmp");
            let root = SysRoot::at(tmp.path());
            let dir_rel = "/lib/modules/6.12/updates";
            let mod_rel = format!("{dir_rel}/{filename}");
            let orig = b"untouched-original-module-bytes";
            let real_mod = write_file(&root, &mod_rel, orig);

            let rep = sign_modules(
                &root,
                &runner,
                &open_mok_gate(),
                SecureBoot::Enabled,
                MokState::Enrolled,
                &sample_keypair(),
                Path::new("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
                &[PathBuf::from(&mod_rel)],
            );

            assert!(!rep.is_refused(), "{label}");
            assert!(rep.signed.is_empty(), "{label}");
            assert_eq!(rep.failed.len(), 1, "{label}");
            assert_eq!(fs::read(&real_mod).expect("read"), orig, "{label}");
            assert_eq!(
                dir_entries(&root.path(dir_rel)),
                vec![filename],
                "leftover temp files after {label}"
            );
        }
    }

    #[test]
    fn sign_modules_refuses_symlinks_without_touching_target() {
        let tmp = TempDir::new("symlink").expect("tmp");
        let root = SysRoot::at(tmp.path());
        let dir_rel = "/lib/modules/6.12/updates";
        let target = write_file(&root, "/etc/precious.ko", b"precious");
        fs::create_dir_all(root.path(dir_rel)).expect("mkdir");
        let link_rel = format!("{dir_rel}/evil.ko");
        std::os::unix::fs::symlink(&target, root.path(&link_rel)).expect("symlink");

        let runner = MockSignRunner::default();
        let rep = sign_modules(
            &root,
            &runner,
            &open_mok_gate(),
            SecureBoot::Enabled,
            MokState::Enrolled,
            &sample_keypair(),
            Path::new("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
            &[PathBuf::from(&link_rel)],
        );
        assert_eq!(rep.failed.len(), 1);
        assert!(rep.signed.is_empty());
        assert!(runner.calls().is_empty());
        assert_eq!(fs::read(&target).expect("read"), b"precious");
    }

    #[test]
    fn zstd_frame_header_content_size_check_and_recompressed_verification() {
        // Streaming zstd frame (fcs_flag=0, single_segment=0) -> Some(false)
        assert_eq!(
            zstd_frame_has_content_size(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00]),
            Some(false)
        );
        // Single-segment zstd frame (bit 5 set) -> Some(true)
        assert_eq!(
            zstd_frame_has_content_size(&[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00]),
            Some(true)
        );
        // Multi-segment zstd frame with FCS_flag=2 (bit 7 set) -> Some(true)
        assert_eq!(
            zstd_frame_has_content_size(&[0x28, 0xB5, 0x2F, 0xFD, 0x80, 0x00]),
            Some(true)
        );
        // Non-zstd or short buffer -> None
        assert_eq!(zstd_frame_has_content_size(b"not-zstd"), None);
        assert_eq!(zstd_frame_has_content_size(&[0x28, 0xB5, 0x2F, 0xFD]), None);

        // 1. Recompressed .ko.zst missing content size header is rejected before atomic rename.
        let tmp1 = TempDir::new("mok-zst-nofcs").expect("tmp1");
        let root1 = SysRoot::at(tmp1.path());
        let dir_rel = "/lib/modules/6.12/updates";
        let mod_rel = format!("{dir_rel}/nv.ko.zst");
        let orig = b"zstd:ORIGINAL-NV";
        let real1 = write_file(&root1, &mod_rel, orig);

        let runner1 = MockSignRunner {
            emit_streaming_zstd_without_fcs: true,
            ..MockSignRunner::default()
        };
        let rep1 = sign_modules(
            &root1,
            &runner1,
            &open_mok_gate(),
            SecureBoot::Enabled,
            MokState::Enrolled,
            &sample_keypair(),
            Path::new("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
            &[PathBuf::from(&mod_rel)],
        );
        assert!(rep1.signed.is_empty());
        assert_eq!(rep1.failed.len(), 1);
        assert!(rep1.failed[0].reason.contains("content size header"));
        assert_eq!(fs::read(&real1).expect("read"), orig);
        assert_eq!(dir_entries(&root1.path(dir_rel)), vec!["nv.ko.zst"]);

        // 2. Recompressed .ko.xz failing modinfo verification is rejected before atomic rename.
        let tmp2 = TempDir::new("mok-xz-badpack").expect("tmp2");
        let root2 = SysRoot::at(tmp2.path());
        let xz_rel = format!("{dir_rel}/nv.ko.xz");
        let orig_xz = b"xz:ORIGINAL-XZ";
        let real2 = write_file(&root2, &xz_rel, orig_xz);

        let runner2 = MockSignRunner {
            fail_packed_modinfo: true,
            ..MockSignRunner::default()
        };
        let rep2 = sign_modules(
            &root2,
            &runner2,
            &open_mok_gate(),
            SecureBoot::Enabled,
            MokState::Enrolled,
            &sample_keypair(),
            Path::new("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
            &[PathBuf::from(&xz_rel)],
        );
        assert!(rep2.signed.is_empty());
        assert_eq!(rep2.failed.len(), 1);
        assert!(
            rep2.failed[0]
                .reason
                .contains("Failed to determine decompression size")
        );
        assert_eq!(fs::read(&real2).expect("read"), orig_xz);
        assert_eq!(dir_entries(&root2.path(dir_rel)), vec!["nv.ko.xz"]);
    }

    #[test]
    fn eac_kernel_modules_are_excluded_from_scan_and_refused_for_mok_signing() {
        let tmp = TempDir::new("mok-eac-skip").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let normal_mod = "/lib/modules/6.17.7+deb14-amd64/updates/vboxdrv.ko";
        let eac_mod = "/lib/modules/6.18.0-cachyos-eac/updates/nvidia.ko.zst";
        let eac_bytes = b"CACHYOS-SIGNED-EAC-MODULE";
        write_file(&root, normal_mod, b"unsigned-normal-module");
        let real_eac = write_file(&root, eac_mod, eac_bytes);

        let scan_runner = FakeRunner::new().on(
            &["modinfo", "-F", "signer", normal_mod],
            Fixture {
                id: "modinfo-normal".into(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        let scanned = scan_dkms_modules(&root, &scan_runner, None);
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].path(), Path::new(normal_mod));
        assert!(
            !scanned
                .iter()
                .any(|m| m.path().to_string_lossy().contains("cachyos-eac"))
        );

        // Even if passed directly to sign_modules, EAC modules are refused with zero commands and
        // zero filesystem writes.
        let direct_runner = FakeRunner::new();
        let report = sign_modules(
            &root,
            &direct_runner,
            &open_mok_gate(),
            SecureBoot::Enabled,
            MokState::Enrolled,
            &sample_keypair(),
            Path::new("/usr/lib/linux-kbuild-6.12/scripts/sign-file"),
            &[PathBuf::from(eac_mod)],
        );
        assert!(report.signed.is_empty());
        assert_eq!(report.failed.len(), 1);
        assert!(
            report.failed[0]
                .reason
                .contains("EacSignatureOverwriteVeto"),
            "{:?}",
            report.failed[0]
        );
        assert!(direct_runner.calls().is_empty());
        assert_eq!(fs::read(&real_eac).expect("read eac"), eac_bytes);
    }

    #[test]
    fn private_temp_staging_files_preserve_kmod_extensions_for_modinfo() {
        let tmp = TempDir::new("mok-temp-ext").expect("tmp");
        let (ko_guard, _) =
            create_private_temp(tmp.path(), "v4l2loopback.ko.zst", "ko", ".ko").expect("ko temp");
        assert!(
            ko_guard.path().to_string_lossy().ends_with(".ko"),
            "expected .ko suffix, got {}",
            ko_guard.path().display()
        );
        for (comp, want) in [
            (ModuleCompression::None, ".ko"),
            (ModuleCompression::Xz, ".ko.xz"),
            (ModuleCompression::Zst, ".ko.zst"),
            (ModuleCompression::Gz, ".ko.gz"),
        ] {
            let (guard, _) =
                create_private_temp(tmp.path(), "v4l2loopback.ko.zst", "packed", comp.extension())
                    .expect("packed temp");
            let s = guard.path().to_string_lossy();
            assert!(
                s.contains(".mok-packed.") && s.ends_with(want),
                "expected .mok-packed.*{want}, got {s}"
            );
        }
    }
}
