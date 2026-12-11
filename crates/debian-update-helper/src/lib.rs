//! Privileged Polkit helper library for `/usr/libexec/debian-update-helper`.
//!
//! Enforces strict argument parsing via [`debian_update_core::helper`], non-mutating preview and
//! gate enforcement via [`debian_update_core::helper_dispatch`], environment sanitization via
//! [`debian_update_core::helper::SANITIZED_ENV`], and anti-TOCTOU ownership + SHA-256 verification
//! for staged CachyOS/NVIDIA `.deb` bundles.

use debian_update_core::apt;
use debian_update_core::bootverify::{self, KernelSigStatus, KernelSignOutcome, SignaturePolicy, TriadVerdict};
use debian_update_core::cachyos;
use debian_update_core::cachyos_mirror;
use debian_update_core::disks;
use debian_update_core::distro;
use debian_update_core::dpkg;
use debian_update_core::eac;
use debian_update_core::extrepo;
use debian_update_core::flatpak;
use debian_update_core::gates::{self, Context, Group};
use debian_update_core::grub;
use debian_update_core::helper::{self, HelperRequest, HelperVerb, SANITIZED_ENV};
use debian_update_core::helper_dispatch::{self, DispatchOutcome, HelperContext, RUN_JSONL_PATH};
use debian_update_core::jsonl;
use debian_update_core::kernel;
use debian_update_core::limine;
use debian_update_core::mok;
use debian_update_core::nvidia::{self, TrinityVerdict};
use debian_update_core::preflight;
use debian_update_core::progress::{
    End, Event, Failure, Note, Phase, PkgAction, RecordingSink, Sink, Step, StepId, Summary,
    Warning,
};
use debian_update_core::refind::{self, RefindConfig};
use debian_update_core::runner::{Cmd, CommandRunner};
use debian_update_core::sdboot::{self, SdBootConfig, SdBootProfile};
use debian_update_core::secureboot::{self, MokState, SecureBoot};
use debian_update_core::snap;
use debian_update_core::sysroot::SysRoot;
use debian_update_core::txlog;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static LIVE_STDOUT_STREAMING: AtomicBool = AtomicBool::new(false);
static LIVE_EMITTED_ANY: AtomicBool = AtomicBool::new(false);
static STAGE_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Dedicated root-owned `0700` parent directory for staging verified `.deb` and bundle copies.
pub const HELPER_STAGE_ROOT: &str = "/var/lib/debian-update/helper-stage";

/// Forced clean startup environment variables for the privileged helper process itself.
pub const STARTUP_CLEAN_ENV: [(&str, &str); 5] = [
    ("PATH", "/usr/bin:/usr/sbin"),
    ("HOME", "/root"),
    ("LC_ALL", "C"),
    ("LANG", "C"),
    ("DEBIAN_FRONTEND", "noninteractive"),
];

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
))]
const LINUX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)))]
const LINUX_O_NOFOLLOW: i32 = 0o400000;

const LINUX_ELOOP: i32 = 40;

/// Enables real-time JSONL progress streaming on stdout for long-running helper commands
/// (`apt-get` and `flatpak`). Called only by the standalone `debian-update-helper` binary.
pub fn enable_live_stdout_streaming() {
    LIVE_STDOUT_STREAMING.store(true, Ordering::Relaxed);
    LIVE_EMITTED_ANY.store(false, Ordering::Relaxed);
}

/// Returns `true` if at least one JSONL event was already streamed to stdout during this run.
pub fn live_stream_emitted_any() -> bool {
    LIVE_EMITTED_ANY.load(Ordering::Relaxed)
}

fn live_streaming_enabled() -> bool {
    LIVE_STDOUT_STREAMING.load(Ordering::Relaxed)
}

fn emit_live_jsonl(ev: &Event) {
    if live_streaming_enabled() {
        LIVE_EMITTED_ANY.store(true, Ordering::Relaxed);
        let line = jsonl::encode(ev).to_string();
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

/// Absolute path to `dkms` on Debian.
pub const DKMS_BIN: &str = "/usr/sbin/dkms";

/// Absolute path to `depmod` on Debian.
const DEPMOD_BIN: &str = "/usr/sbin/depmod";

/// Absolute path to `update-initramfs` on Debian.
const UPDATE_INITRAMFS_BIN: &str = "/usr/sbin/update-initramfs";

/// Absolute path to `dracut` on Debian.
const DRACUT_BIN: &str = "/usr/bin/dracut";

/// Absolute path to `modinfo` on Debian.
const MODINFO_BIN: &str = "/usr/sbin/modinfo";

/// Absolute path to `grub-install` on Debian.
const GRUB_INSTALL_BIN: &str = "/usr/sbin/grub-install";

/// Absolute path to `sbverify` on Debian.
const SBVERIFY_BIN: &str = "/usr/bin/sbverify";

/// Absolute path to `openssl` on Debian (used to derive `mok.pem` from `mok.pub` for `sbsign`).
const OPENSSL_BIN: &str = "/usr/bin/openssl";

/// Installed binary name.
pub const BIN_NAME: &str = "debian-update-helper";

/// Exit code for success (`--help`, `--version`, or valid `--dry-run`).
pub const EXIT_OK: i32 = 0;

/// Exit code for runtime, safety refusal, or plan-drift failures.
pub const EXIT_ERROR: i32 = 1;

/// Exit code for invalid CLI options or malformed helper protocol arguments.
pub const EXIT_USAGE: i32 = 2;

/// Exit code when execution is requested while `HELPER_EXEC_OPEN` or the verb gate is closed.
pub const EXIT_GATE_CLOSED: i32 = 3;

/// Maximum allowed size of a staged bundle manifest file (256 KiB).
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// Maximum number of `.deb` artifacts permitted in a single staged bundle manifest.
pub const MAX_BUNDLE_ARTIFACTS: usize = 64;

/// Default maximum size of a single `.deb` artifact in a staged bundle (1 GiB).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum allowed size of `/etc/fstab` when read by the disk mount helper (256 KiB).
const MAX_FSTAB_BYTES: u64 = 256 * 1024;

/// Environment variables that are explicitly flagged when auditing caller environments.
const DANGEROUS_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_TRACE",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "TMPDIR",
    "IFS",
    "ENV",
    "BASH_ENV",
    "CDPATH",
    "GLOBIGNORE",
    "PYTHONPATH",
    "PERL5LIB",
    "PERL5OPT",
    "RUBYLIB",
];

/// Parsed top-level CLI action for [`BIN_NAME`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliAction {
    /// Print plain-English usage and supported verbs.
    Help,
    /// Print version string.
    Version,
    /// Validate and dispatch a helper verb request.
    Dispatch {
        /// Preview-only mode (emits JSONL and exits 0 on valid closed-gate dry-run).
        dry_run: bool,
        /// Optional alternate filesystem root for inspection/testing.
        root: Option<PathBuf>,
        /// Remaining `argv` starting with the [`HelperVerb`] wire name.
        verb_argv: Vec<String>,
    },
}

/// Captured result of running [`BIN_NAME`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    /// Process exit code (`EXIT_OK`, `EXIT_ERROR`, `EXIT_USAGE`, or `EXIT_GATE_CLOSED`).
    pub exit_code: i32,
    /// Standard output (help text, version string, or compact JSONL progress events).
    pub stdout: String,
    /// Standard error diagnostics, if any.
    pub stderr: String,
}

/// Parses raw process arguments (excluding `argv[0]`) into a [`CliAction`].
pub fn parse_cli_args(args: &[String]) -> Result<CliAction, String> {
    if args.is_empty() {
        return Err("missing helper verb (run with --help for usage)".to_owned());
    }

    let mut dry_run = false;
    let mut root: Option<PathBuf> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--dry-run" => {
                if dry_run {
                    return Err("duplicate flag '--dry-run'".to_owned());
                }
                dry_run = true;
                i += 1;
            }
            "--root" => {
                if root.is_some() {
                    return Err("duplicate flag '--root'".to_owned());
                }
                let Some(dir) = args.get(i + 1) else {
                    return Err("'--root' requires a directory path".to_owned());
                };
                if dir.is_empty() {
                    return Err("'--root' path must not be empty".to_owned());
                }
                root = Some(PathBuf::from(dir));
                i += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "unknown option {other:?} (run with --help for usage)"
                ));
            }
            _ => break,
        }
    }

    let verb_argv = args[i..].to_vec();
    if verb_argv.is_empty() {
        return Err("missing helper verb (run with --help for usage)".to_owned());
    }

    Ok(CliAction::Dispatch {
        dry_run,
        root,
        verb_argv,
    })
}

/// Renders the plain-English `--version` output.
pub fn render_version() -> String {
    format!("{BIN_NAME} {}\n", debian_update_core::VERSION)
}

/// Renders the plain-English `--help` output listing every supported [`HelperVerb`].
pub fn render_help() -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Usage: {BIN_NAME} [--dry-run] [--root <dir>] <verb> [args...]\n\
         \n\
         Privileged Polkit helper ({}) for debian-update {}.\n\
         \n\
         Options:\n\
           -h, --help       Show this help text and exit\n\
           -V, --version    Show version information and exit\n\
           --dry-run        Validate request and emit JSONL preview events without mutating\n\
           --root <dir>     Inspect an alternate filesystem root (testing/diagnostics)\n\
         \n\
         Exit codes:\n\
           0  Success (help, version, or valid --dry-run)\n\
           1  Safety refusal, plan drift, or runtime error\n\
           2  Invalid CLI option or malformed helper verb arguments\n\
           3  Execution refused because HELPER_EXEC_OPEN or the verb gate is closed\n\
         \n\
         Supported verbs ({}):\n",
        helper::HELPER_BIN,
        debian_update_core::VERSION,
        HelperVerb::ALL.len()
    ));

    for verb in HelperVerb::ALL {
        out.push_str(&format!("  {:<22} {}\n", verb.as_str(), verb.description()));
    }
    out
}

/// Builds the scrubbed process environment for `debian-update-helper` startup: forces
/// [`STARTUP_CLEAN_ENV`] and preserves only a validated decimal `PKEXEC_UID` (if present).
pub fn build_startup_process_env<I>(caller_env: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut env: Vec<(String, String)> = STARTUP_CLEAN_ENV
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    for (k, v) in caller_env {
        if k.to_str() == Some("PKEXEC_UID")
            && let Some(raw) = v.to_str()
            && let Ok(uid) = raw.trim().parse::<u32>()
        {
            env.push(("PKEXEC_UID".to_owned(), uid.to_string()));
            break;
        }
    }
    env
}

/// Returns `true` when `env` already contains exactly [`STARTUP_CLEAN_ENV`] (plus an optional
/// canonical decimal `PKEXEC_UID`) and zero untrusted variables.
pub fn process_env_is_scrubbed<I>(env: I) -> bool
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut matched = 0usize;
    let mut seen_pkexec = false;
    for (k, v) in env {
        let Some(k_str) = k.to_str() else {
            return false;
        };
        let Some(v_str) = v.to_str() else {
            return false;
        };
        if k_str == "PKEXEC_UID" {
            if seen_pkexec {
                return false;
            }
            let Ok(uid) = v_str.parse::<u32>() else {
                return false;
            };
            if uid.to_string() != v_str {
                return false;
            }
            seen_pkexec = true;
            continue;
        }
        if STARTUP_CLEAN_ENV
            .iter()
            .any(|&(ek, ev)| ek == k_str && ev == v_str)
        {
            matched += 1;
        } else {
            return false;
        }
    }
    matched == STARTUP_CLEAN_ENV.len()
}

fn current_effective_uid() -> Option<u32> {
    preflight::effective_uid(&SysRoot::real())
}

fn check_root_flag_allowed(
    has_root_flag: bool,
    effective_uid: Option<u32>,
) -> Result<(), String> {
    if has_root_flag && effective_uid == Some(0) {
        return Err("'--root' is not permitted when running as root".to_owned());
    }
    Ok(())
}

/// Returns the canonical sanitized environment allowlist for child processes spawned by the helper,
/// discarding all untrusted caller environment variables.
pub fn build_sanitized_env<I, K, V>(_caller_env: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    SANITIZED_ENV
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// Identifies any dangerous or untrusted variables present in `caller_env` that will be stripped
/// before any child process is invoked.
pub fn detect_unsafe_env_vars<I, K, V>(caller_env: I) -> Vec<String>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut flagged = Vec::new();
    for (k, _) in caller_env {
        let key = k.as_ref();
        if DANGEROUS_ENV_VARS.contains(&key)
            || key.starts_with("LD_")
            || key.starts_with("BASH_FUNC_")
        {
            flagged.push(key.to_owned());
        }
    }
    flagged.sort();
    flagged.dedup();
    flagged
}

/// Injectable execution configuration for drill-gate checks and file ownership verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecConfig {
    /// Calendar day (UTC) used to validate `/etc/debian-update/drill` expiry dates.
    pub today: gates::Day,
    /// Expected owner UID for drill files and staged `.deb`/bundle artifacts (`0` / root in production).
    pub expected_uid: u32,
}

impl ExecConfig {
    /// Production configuration: UTC today and root UID (`0`).
    pub fn production() -> Self {
        Self {
            today: gates::Day::today(),
            expected_uid: 0,
        }
    }
}

/// Applies [`SANITIZED_ENV`], `NEEDRESTART_SUSPEND=1`, and non-interactive APT hook overrides
/// (`APT_LISTBUGS_FRONTEND=none`, `APT_LISTCHANGES_FRONTEND=none`) so background helper runs never
/// stall or abort on closed stdin prompts.
fn refresh_system_apt_lists(runner: &dyn CommandRunner) -> bool {
    let cmd = sanitize_cmd(
        Cmd::new(apt::APT_GET)
            .args(["-q", "update"])
            .timeout(std::time::Duration::from_secs(300)),
    );
    runner
        .run(&cmd)
        .is_ok_and(|out| out.success() && !out.timed_out)
}

fn resolve_preview_outcome(
    req: &HelperRequest,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    ctx: &HelperContext<'_>,
) -> Result<Vec<helper_dispatch::PlannedCommand>, DispatchOutcome> {
    match helper_dispatch::preview_commands(req, ctx) {
        Err(DispatchOutcome::PlanDrifted { .. })
            if matches!(req, HelperRequest::ApplyPlan { .. })
                && sysroot.base() == Path::new("/")
                && refresh_system_apt_lists(runner) =>
        {
            helper_dispatch::preview_commands(req, ctx)
        }
        other => other,
    }
}

fn sanitize_cmd(mut cmd: Cmd) -> Cmd {
    for (k, v) in SANITIZED_ENV {
        if cmd.env_value(k).is_none() {
            cmd = cmd.env(k, v);
        }
    }
    cmd = cmd.env("NEEDRESTART_SUSPEND", "1");
    cmd = cmd.env("APT_LISTBUGS_FRONTEND", "none");
    cmd = cmd.env("APT_LISTCHANGES_FRONTEND", "none");
    cmd
}

fn step_for_cmd(req: &HelperRequest, cmd: &Cmd) -> Step {
    if cmd.program == flatpak::FLATPAK || cmd.program.ends_with("flatpak") {
        return Step::Flatpak {
            refname: "system".to_owned(),
        };
    }
    if cmd.program == snap::SNAP || cmd.program.ends_with("/snap") {
        return Step::Snap {
            name: "all".to_owned(),
        };
    }
    match req {
        HelperRequest::RestartServices { units } => Step::RestartServices { count: units.len() },
        HelperRequest::Install { packages, .. }
        | HelperRequest::Remove { packages, .. }
        | HelperRequest::SetupMultilib { packages, .. } => Step::Apt {
            packages: packages.len(),
        },
        HelperRequest::InstallHeldSafe {
            with_upgrade: false,
            packages,
            ..
        } => Step::Apt {
            packages: packages.len(),
        },
        HelperRequest::InstallHeldSafe {
            with_upgrade: true, ..
        } => Step::Apt { packages: 0 },
        _ => Step::Apt { packages: 0 },
    }
}

/// Parses an APT `APT::Status-Fd` line (`dlstatus:...` or `pmstatus:...`) into a monotonic
/// `(Phase, percent)` pair. Download maps to `2..=35%` and dpkg install/configure/triggers maps
/// to `35..=98%` so progress reflects real wall-clock work rather than stalling at 97%.
pub(crate) fn parse_apt_status_fd_line(line: &str) -> Option<(Phase, u8)> {
    let trimmed = line.trim();
    let mut parts = trimmed.splitn(4, ':');
    let kind = parts.next()?;
    let _pkg = parts.next()?;
    let raw_pct = parts.next()?.trim();
    let pct_f: f64 = raw_pct.parse().ok()?;
    if !pct_f.is_finite() {
        return None;
    }
    let clamped = pct_f.clamp(0.0, 100.0);
    match kind {
        "dlstatus" => {
            let mapped = (2.0 + clamped * 0.33).round() as u8;
            Some((Phase::Download, mapped.clamp(2, 35)))
        }
        "pmstatus" => {
            let mapped = (35.0 + clamped * 0.63).round() as u8;
            Some((Phase::Install, mapped.clamp(35, 98)))
        }
        _ => None,
    }
}

/// Parses APT's summary line (`"1020 upgraded, 5 newly installed, 0 to remove and 452 not upgraded."`)
/// into the total count of packages that will be downloaded/processed (`upgraded + new + removed`).
pub(crate) fn parse_apt_summary_package_count(line: &str) -> Option<usize> {
    let trimmed = line.trim();
    if !trimmed.contains("upgraded,") || !trimmed.contains("newly installed,") {
        return None;
    }
    let mut total = 0usize;
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.ends_with("upgraded") && !p.ends_with("not upgraded")
            || p.ends_with("newly installed")
            || p.contains("to remove")
        {
            if let Some(num) = p.split_whitespace().next().and_then(|s| s.parse::<usize>().ok()) {
                total = total.saturating_add(num);
            }
        }
    }
    (total > 0).then_some(total)
}

/// Extracts the real Debian package name from an APT `Get:` line (after stripping `"Get:"`).
///
/// Modern Debian APT prints `Get:12 http://deb.debian.org/debian sid/main amd64 libfoo amd64 1.2 [45 kB]`
/// (so token 3 is the architecture `amd64`/`i386`/`all` and token 4 is the actual package name).
pub(crate) fn parse_apt_get_package(rest: &str) -> String {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let is_debian_arch = |s: &str| {
        matches!(
            s,
            "amd64" | "i386" | "all" | "arm64" | "armhf" | "armel" | "ppc64el" | "s390x" | "riscv64"
        )
    };
    if let Some(&tok3) = tokens.get(3) {
        if is_debian_arch(tok3) {
            if let Some(&pkg) = tokens.get(4) {
                return if tok3 == "i386" && !pkg.contains(':') {
                    format!("{pkg}:i386")
                } else {
                    pkg.to_owned()
                };
            }
        }
        return tok3.to_owned();
    }
    "package".to_owned()
}

fn apt_size_unit_multiplier(unit: &str) -> Option<f64> {
    match unit {
        "B" => Some(1.0),
        "kB" | "KB" => Some(1_000.0),
        "KiB" => Some(1_024.0),
        "MB" => Some(1_000_000.0),
        "MiB" => Some(1_048_576.0),
        "GB" => Some(1_000_000_000.0),
        "GiB" => Some(1_073_741_824.0),
        _ => None,
    }
}

fn parse_apt_quantity_with_unit(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let num_str = parts.next()?;
    let unit_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let num: f64 = num_str.parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let mult = apt_size_unit_multiplier(unit_str)?;
    let bytes = (num * mult).round();
    if !bytes.is_finite() || bytes < 0.0 || bytes > (u64::MAX as f64) {
        return None;
    }
    Some(bytes as u64)
}

/// Parses the trailing `[<num> <unit>]` size on an APT `Get:` line into bytes,
/// returning `None` for non-network (`file:`, local `.deb` path, etc.) lines.
pub(crate) fn parse_apt_get_size_bytes(line: &str) -> Option<u64> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("Get:")?;
    let uri = rest.split_whitespace().nth(1)?;
    if !(uri.starts_with("http://") || uri.starts_with("https://") || uri.starts_with("ftp://")) {
        return None;
    }
    let (_, bracketed) = trimmed.rsplit_once('[')?;
    let inner = bracketed.strip_suffix(']')?.trim();
    parse_apt_quantity_with_unit(inner)
}

/// Parses the final transfer rate from an APT `Fetched <size> in <time> (<num> <unit>/s)` line
/// into bytes per second.
pub(crate) fn parse_apt_fetched_speed_bps(line: &str) -> Option<u64> {
    let trimmed = line.trim();
    if !trimmed.starts_with("Fetched ") {
        return None;
    }
    let (_, paren) = trimmed.rsplit_once('(')?;
    let inner = paren.strip_suffix(')')?.trim();
    let rate_part = inner.strip_suffix("/s")?.trim();
    parse_apt_quantity_with_unit(rate_part)
}

fn parse_apt_stream_line(
    line: &str,
    dl_seen: &mut u32,
    unpack_seen: &mut u32,
    setup_seen: &mut u32,
    expected_pkgs: usize,
) -> Vec<Event> {
    let trimmed = line.trim();
    let total = expected_pkgs.max(1) as u32;
    let mut events = Vec::new();
    if let Some(rest) = trimmed.strip_prefix("Get:") {
        *dl_seen = dl_seen.saturating_add(1);
        let pct = (3 + ((*dl_seen).min(total) * 30 / total)).min(34) as u8;
        events.push(Event::Progress {
            phase: Phase::Download,
            percent: pct,
        });
        let pkg = parse_apt_get_package(rest);
        events.push(Event::PackageAction {
            package: pkg,
            action: PkgAction::Other("Downloading".to_owned()),
        });
    } else if trimmed.starts_with("Fetched ") {
        events.push(Event::Progress {
            phase: Phase::Download,
            percent: 35,
        });
    } else if let Some(rest) = trimmed.strip_prefix("Unpacking ") {
        *unpack_seen = unpack_seen.saturating_add(1);
        let pct = (36 + ((*unpack_seen).min(total) * 29 / total)).min(65) as u8;
        let pkg = rest.split_whitespace().next().unwrap_or("package").to_owned();
        events.push(Event::Progress {
            phase: Phase::Install,
            percent: pct,
        });
        events.push(Event::PackageAction {
            package: pkg,
            action: PkgAction::Upgrade,
        });
    } else if let Some(rest) = trimmed.strip_prefix("Setting up ") {
        *setup_seen = setup_seen.saturating_add(1);
        let pct = (66 + ((*setup_seen).min(total) * 29 / total)).min(95) as u8;
        let pkg = rest.split_whitespace().next().unwrap_or("package").to_owned();
        events.push(Event::Progress {
            phase: Phase::Install,
            percent: pct,
        });
        events.push(Event::PackageAction {
            package: pkg,
            action: PkgAction::Configure,
        });
    } else if let Some(rest) = trimmed.strip_prefix("Processing triggers for ") {
        let pkg = rest.split_whitespace().next().unwrap_or("system").to_owned();
        events.push(Event::Progress {
            phase: Phase::Install,
            percent: 97,
        });
        events.push(Event::PackageAction {
            package: pkg,
            action: PkgAction::Trigger,
        });
    }
    events
}

fn try_advance_percent(last_pct: &std::sync::atomic::AtomicU8, next: u8) -> bool {
    let mut cur = last_pct.load(Ordering::Relaxed);
    while next > cur {
        match last_pct.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
    false
}

fn build_live_streaming_args(clean: &Cmd, is_apt: bool) -> Vec<String> {
    let mut args = Vec::with_capacity(clean.args.len() + 2);
    if is_apt && !clean.args.iter().any(|a| a.contains("APT::Status-Fd")) {
        // Must precede any `--` option separator (e.g. `apt-get install -y -- /path/to.deb`).
        args.push("-o".to_owned());
        args.push("APT::Status-Fd=2".to_owned());
    }
    args.extend(clean.args.iter().cloned());
    args
}

fn run_sanitized_step_live_streaming(
    clean: &Cmd,
    id: StepId,
    step: &Step,
    sink: &mut dyn Sink,
) -> Result<(), String> {
    let is_flatpak = clean.program.ends_with("flatpak");
    let is_snap = clean.program == snap::SNAP || clean.program.ends_with("/snap");
    let is_apt = clean.program == apt::APT_GET;
    let mut command = Command::new(&clean.program);
    command.env_clear();
    command.env("HOME", "/root");
    command.env("LANG", "C");
    command.args(build_live_streaming_args(clean, is_apt));
    for (k, v) in &clean.env {
        command.env(k, v);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(err) => {
            let ev = Event::StepFailed {
                id,
                why: Failure::Generic,
            };
            sink.event(&ev);
            emit_live_jsonl(&ev);
            return Err(format!("failed to start {}: {err}", clean.program));
        }
    };

    let status_fd_seen = std::sync::Arc::new(AtomicBool::new(false));
    let last_pct = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));

    let stderr_status_seen = std::sync::Arc::clone(&status_fd_seen);
    let stderr_last_pct = std::sync::Arc::clone(&last_pct);
    let stderr_handle = child.stderr.take().map(|err_pipe| {
        std::thread::spawn(move || {
            let reader = BufReader::new(err_pipe);
            let mut err_lines = String::new();
            for line in reader.lines().map_while(Result::ok) {
                if is_apt {
                    if let Some((phase, pct)) = parse_apt_status_fd_line(&line) {
                        stderr_status_seen.store(true, Ordering::Relaxed);
                        if try_advance_percent(&stderr_last_pct, pct) {
                            emit_live_jsonl(&Event::Progress {
                                phase,
                                percent: pct,
                            });
                        }
                        continue;
                    }
                    if line.trim_start().starts_with("pmconffile:") {
                        continue;
                    }
                }
                err_lines.push_str(&line);
                err_lines.push('\n');
            }
            err_lines
        })
    });

    let mut expected_pkgs = match step {
        Step::Apt { packages } if *packages > 0 => *packages,
        _ => 20,
    };
    if is_flatpak {
        if try_advance_percent(&last_pct, 98) {
            let ev = Event::Progress {
                phase: Phase::Flatpak,
                percent: 98,
            };
            sink.event(&ev);
            emit_live_jsonl(&ev);
        }
    } else if is_snap {
        if try_advance_percent(&last_pct, 98) {
            let ev = Event::Progress {
                phase: Phase::Snap,
                percent: 98,
            };
            sink.event(&ev);
            emit_live_jsonl(&ev);
        }
    } else if try_advance_percent(&last_pct, 2) {
        let ev = Event::Progress {
            phase: Phase::Download,
            percent: 2,
        };
        sink.event(&ev);
        emit_live_jsonl(&ev);
    }

    let mut dl_seen = 0u32;
    let mut unpack_seen = 0u32;
    let mut setup_seen = 0u32;
    let mut dl_started: Option<Instant> = None;
    let mut dl_bytes: u64 = 0;
    let mut last_speed_emit: Option<Instant> = None;
    let mut saw_network_get = false;
    let mut stdout_tail: Vec<String> = Vec::new();

    if let Some(stdout) = child.stdout.take() {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                stdout_tail.push(trimmed.to_owned());
                if stdout_tail.len() > 4 {
                    stdout_tail.remove(0);
                }
            }
            if !is_flatpak && !is_snap {
                if let Some(total_from_summary) = parse_apt_summary_package_count(&line) {
                    expected_pkgs = total_from_summary;
                }
                for ev in parse_apt_stream_line(
                    &line,
                    &mut dl_seen,
                    &mut unpack_seen,
                    &mut setup_seen,
                    expected_pkgs,
                ) {
                    if let Event::Progress { percent, .. } = ev {
                        if status_fd_seen.load(Ordering::Relaxed)
                            || !try_advance_percent(&last_pct, percent)
                        {
                            continue;
                        }
                    }
                    sink.event(&ev);
                    emit_live_jsonl(&ev);
                }
                if trimmed.starts_with("Get:") {
                    if let Some(sz) = parse_apt_get_size_bytes(trimmed) {
                        saw_network_get = true;
                        let start = *dl_started.get_or_insert_with(Instant::now);
                        dl_bytes = dl_bytes.saturating_add(sz);
                        let now = Instant::now();
                        let elapsed = now.duration_since(start);
                        if elapsed >= Duration::from_millis(200)
                            && last_speed_emit
                                .is_none_or(|t| now.duration_since(t) >= Duration::from_millis(250))
                        {
                            let bps = ((dl_bytes as f64) / elapsed.as_secs_f64()).round();
                            if bps.is_finite() && bps >= 1.0 && bps <= (u64::MAX as f64) {
                                let ev = Event::DownloadSpeed {
                                    bytes_per_sec: bps as u64,
                                    final_rate: false,
                                };
                                sink.event(&ev);
                                emit_live_jsonl(&ev);
                                last_speed_emit = Some(now);
                            }
                        }
                    }
                } else if trimmed.starts_with("Fetched ") && saw_network_get {
                    let bps = parse_apt_fetched_speed_bps(trimmed)
                        .filter(|&v| v > 0)
                        .or_else(|| {
                            let start = dl_started?;
                            let elapsed = Instant::now().duration_since(start);
                            if elapsed >= Duration::from_millis(1) && dl_bytes > 0 {
                                let rate = ((dl_bytes as f64) / elapsed.as_secs_f64()).round();
                                (rate.is_finite() && rate >= 1.0 && rate <= (u64::MAX as f64))
                                    .then_some(rate as u64)
                            } else {
                                None
                            }
                        });
                    if let Some(bytes_per_sec) = bps {
                        let ev = Event::DownloadSpeed {
                            bytes_per_sec,
                            final_rate: true,
                        };
                        sink.event(&ev);
                        emit_live_jsonl(&ev);
                    }
                }
            }
        }
    }

    let status = match child.wait() {
        Ok(s) => s,
        Err(err) => {
            let ev = Event::StepFailed {
                id,
                why: Failure::Generic,
            };
            sink.event(&ev);
            emit_live_jsonl(&ev);
            return Err(format!("failed waiting on {}: {err}", clean.program));
        }
    };
    let stderr_text = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !status.success() {
        let failure = if clean.program == apt::APT_GET || clean.program == dpkg::DPKG {
            Failure::AptFailed
        } else {
            Failure::Generic
        };
        let ev = Event::StepFailed { id, why: failure };
        sink.event(&ev);
        emit_live_jsonl(&ev);
        let stderr_trim = stderr_text.trim();
        return Err(if !stderr_trim.is_empty() {
            format!("{} failed: {stderr_trim}", clean.program)
        } else if !stdout_tail.is_empty() {
            format!(
                "{} exited with status {:?}: {}",
                clean.program,
                status.code(),
                stdout_tail.join(" | ")
            )
        } else {
            format!("{} exited with status {:?}", clean.program, status.code())
        });
    }

    let done_ev = Event::StepDone { id };
    sink.event(&done_ev);
    emit_live_jsonl(&done_ev);
    Ok(())
}

fn run_sanitized_step(
    runner: &dyn CommandRunner,
    cmd: Cmd,
    id: StepId,
    step: Step,
    sink: &mut dyn Sink,
) -> Result<(), String> {
    let start_ev = Event::StepStarted {
        id,
        step: step.clone(),
    };
    sink.event(&start_ev);
    emit_live_jsonl(&start_ev);
    let clean = sanitize_cmd(cmd);

    if live_streaming_enabled()
        && (clean.program == apt::APT_GET
            || clean.program.ends_with("flatpak")
            || clean.program == snap::SNAP
            || clean.program.ends_with("/snap"))
    {
        return run_sanitized_step_live_streaming(&clean, id, &step, sink);
    }

    let out = match runner.run(&clean) {
        Ok(o) => o,
        Err(err) => {
            let ev = Event::StepFailed {
                id,
                why: Failure::Generic,
            };
            sink.event(&ev);
            emit_live_jsonl(&ev);
            return Err(format!("failed to start {}: {err}", clean.program));
        }
    };
    if out.timed_out {
        let ev = Event::StepFailed {
            id,
            why: Failure::Generic,
        };
        sink.event(&ev);
        emit_live_jsonl(&ev);
        return Err(format!("command timed out: {}", clean.program));
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let stderr_trim = stderr.trim();
        let stdout = out.stdout_text();
        let stdout_tail: Vec<&str> = stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .rev()
            .take(3)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let failure = if clean.program == apt::APT_GET || clean.program == dpkg::DPKG {
            Failure::AptFailed
        } else {
            Failure::Generic
        };
        let ev = Event::StepFailed { id, why: failure };
        sink.event(&ev);
        emit_live_jsonl(&ev);
        return Err(if !stderr_trim.is_empty() {
            format!("{} failed: {stderr_trim}", clean.program)
        } else if !stdout_tail.is_empty() {
            format!(
                "{} exited with status {:?}: {}",
                clean.program,
                out.code,
                stdout_tail.join(" | ")
            )
        } else {
            format!("{} exited with status {:?}", clean.program, out.code)
        });
    }
    let done_ev = Event::StepDone { id };
    sink.event(&done_ev);
    emit_live_jsonl(&done_ev);
    Ok(())
}

fn is_limine_verb(verb: HelperVerb) -> bool {
    matches!(
        verb,
        HelperVerb::LimineDeploy
            | HelperVerb::LimineCommit
            | HelperVerb::LimineRollbackGrub
            | HelperVerb::LimineSnapperSync
            | HelperVerb::LimineSbctlSetup
            | HelperVerb::LimineCheckHash
            | HelperVerb::LimineApplyConfig
    )
}

fn validate_limine_execution_commands(
    commands: &[helper_dispatch::PlannedCommand],
) -> Result<(), String> {
    for planned in commands {
        for arg in &planned.cmd.args {
            let trimmed = arg.trim();
            if trimmed == "sign-all"
                || trimmed == "--yes-this-might-brick-my-machine"
                || trimmed == "--yolo"
            {
                return Err(format!(
                    "refusing forbidden Limine/sbctl argument {trimmed:?} before execution"
                ));
            }
            let lower = trimmed.to_ascii_lowercase().replace('\\', "/");
            for forbidden in [
                "efi/debian",
                "efi/boot",
                "efi/microsoft",
                "efi/refind",
                "/boot/grub",
            ] {
                if lower == forbidden
                    || lower.contains(&format!("/{forbidden}/"))
                    || lower.ends_with(&format!("/{forbidden}"))
                    || lower.starts_with(&format!("{forbidden}/"))
                {
                    return Err(format!(
                        "refusing foreign ESP or GRUB path {trimmed:?} before execution"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn finish_error(sink: &mut RecordingSink, done: usize, msg: String) -> RunResult {
    sink.event(&Event::RunFinished(Summary {
        end: End::NotComplete {
            log: PathBuf::from(RUN_JSONL_PATH),
        },
        done,
        failed: 1,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_ERROR,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: format!("{BIN_NAME}: {msg}\n"),
    }
}

fn write_cachyos_hostonly_initramfs_conf(sysroot: &SysRoot) {
    let initramfs_conf_dir = sysroot.path("/etc/initramfs-tools/conf.d");
    if initramfs_conf_dir.is_dir() {
        let conf_path = sysroot.path(cachyos::INITRAMFS_HOSTONLY_CONF_PATH);
        let _ = write_atomic_file_0644(
            &initramfs_conf_dir,
            &conf_path,
            cachyos::render_initramfs_hostonly_conf().as_bytes(),
        );
    }
    let dracut_conf_dir = sysroot.path("/etc/dracut.conf.d");
    if dracut_conf_dir.is_dir() {
        let conf_path = sysroot.path(cachyos::DRACUT_HOSTONLY_CONF_PATH);
        let _ = write_atomic_file_0644(
            &dracut_conf_dir,
            &conf_path,
            cachyos::render_dracut_hostonly_conf().as_bytes(),
        );
    }
}

/// Installs the Debian kernel `postinst.d`/`postrm.d` GRUB priority hooks (`95-norse-grub-priority`,
/// running right before `zz-update-grub`) and updates `/etc/default/grub.d/95-norse-kernel-priority.cfg`
/// so `GRUB_TOP_LEVEL` always points to the highest-priority existing kernel.
/// Updates `/etc/kernel/{postinst,postrm}.d/95-norse-grub-priority` (which runs right before
/// `zz-update-grub`) and `/etc/default/grub.d/95-norse-kernel-priority.cfg` so `GRUB_TOP_LEVEL`
/// always points to the highest-priority existing kernel.
///
/// Returns `true` when `/etc/default/grub.d/95-norse-kernel-priority.cfg` was created, modified,
/// or removed.
fn sync_grub_kernel_priority(sysroot: &SysRoot) -> bool {
    use debian_update_core::{distro, shield};

    if sysroot.base() == Path::new("/") || distro::has_os_identity(sysroot) {
        let profile = distro::DistroProfile::detect(sysroot);
        if shield::evaluate_shield::<shield::GrubConfigAndHookWrite>(&profile).is_blocked() {
            return false;
        }
    }

    let hook_bytes = cachyos::render_grub_priority_kernel_hook().as_bytes();
    for hook_rel in [
        cachyos::GRUB_PRIORITY_POSTINST_HOOK_PATH,
        cachyos::GRUB_PRIORITY_POSTRM_HOOK_PATH,
    ] {
        let hook_host = sysroot.path(hook_rel);
        if let Some(parent) = hook_host.parent()
            && (parent.is_dir() || sysroot.path("/etc/kernel").is_dir())
        {
            let _ = fs::create_dir_all(parent);
            if write_atomic_file_0644(parent, &hook_host, hook_bytes).is_ok() {
                let _ = fs::set_permissions(&hook_host, fs::Permissions::from_mode(0o755));
            }
        }
    }

    let dropin_host = sysroot.path(cachyos::GRUB_KERNEL_PRIORITY_DROPIN_PATH);
    let prev = fs::read(&dropin_host).ok();
    let kernels = kernel::installed(sysroot).unwrap_or_default();
    let winner = cachyos::select_grub_top_level(&kernels)
        .filter(|k| sysroot.path(format!("/boot/vmlinuz-{}", k.release)).is_file());
    if let Some(top) = winner
        && let Ok(content) = cachyos::render_grub_priority_dropin(&top)
        && let Some(parent) = dropin_host.parent()
        && (parent.is_dir() || sysroot.path("/etc/default").is_dir())
    {
        if prev.as_deref() == Some(content.as_bytes()) {
            return false;
        }
        let _ = fs::create_dir_all(parent);
        return write_atomic_file_0644(parent, &dropin_host, content.as_bytes()).is_ok();
    } else if dropin_host.is_file() {
        return fs::remove_file(&dropin_host).is_ok();
    }
    false
}

fn ensure_mok_pem_from_der(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    pem_keys: &secureboot::SigningKeySet,
) -> bool {
    if pem_keys.pem_exists {
        return true;
    }
    let der_host = sysroot.path(&pem_keys.cert_der);
    if !der_host.is_file() {
        return false;
    }
    let der_str = der_host.to_string_lossy().into_owned();
    let pem_host = sysroot.path(&pem_keys.cert_pem);
    let pem_str = pem_host.to_string_lossy().into_owned();
    let cmd = sanitize_cmd(Cmd::new(OPENSSL_BIN).args([
        "x509",
        "-inform",
        "DER",
        "-in",
        der_str.as_str(),
        "-out",
        pem_str.as_str(),
    ]));
    if let Ok(out) = runner.run(&cmd)
        && out.success()
        && pem_host.is_file()
    {
        let _ = fs::set_permissions(&pem_host, fs::Permissions::from_mode(0o644));
        return true;
    }
    false
}

fn resolve_eac_esp_root_rel(sysroot: &SysRoot) -> &'static str {
    if sysroot.path("/boot/efi/EFI").is_dir() || sysroot.path("/boot/efi").is_dir() {
        "/boot/efi"
    } else if sysroot.path("/efi/EFI").is_dir() || sysroot.path("/efi").is_dir() {
        "/efi"
    } else {
        "/boot/efi"
    }
}

fn write_nvidia_master_pin_and_depmod(sysroot: &SysRoot, write_depmod: bool) -> Result<(), String> {
    let pin_path = sysroot.path(nvidia::NVIDIA_MASTER_APT_PIN_PATH);
    if let Some(pin_dir) = pin_path.parent() {
        fs::create_dir_all(pin_dir).map_err(|e| {
            format!(
                "failed to create APT preferences dir {}: {e}",
                pin_dir.display()
            )
        })?;
        write_atomic_file_0644(
            pin_dir,
            &pin_path,
            nvidia::render_cachyos_nvidia_master_apt_pin().as_bytes(),
        )?;
    }
    if write_depmod {
        let depmod_path = sysroot.path(nvidia::DEPMOD_PRIORITY_PATH);
        if let Some(depmod_dir) = depmod_path.parent() {
            fs::create_dir_all(depmod_dir).map_err(|e| {
                format!(
                    "failed to create depmod.d dir {}: {e}",
                    depmod_dir.display()
                )
            })?;
            write_atomic_file_0644(
                depmod_dir,
                &depmod_path,
                nvidia::render_depmod_priority_conf().as_bytes(),
            )?;
        }
    }
    Ok(())
}

fn ubuntu_nvidia_bundle_extra_apt_args(sysroot: &SysRoot, runner: &dyn CommandRunner) -> Vec<String> {
    let profile = distro::DistroProfile::detect(sysroot);
    if !profile.kind.is_ubuntu_family() {
        return Vec::new();
    }

    let installed_pkgs = dpkg::installed(runner).unwrap_or_default();
    let mut installed_header_pkgs: BTreeSet<String> = BTreeSet::new();
    let mut removal_args: BTreeSet<String> = BTreeSet::new();
    for pkg in &installed_pkgs {
        if !pkg.is_installed() {
            continue;
        }
        if pkg.name.starts_with("linux-headers-") {
            installed_header_pkgs.insert(pkg.name.clone());
        }
        let base_name = pkg.name.split_once(':').map_or(pkg.name.as_str(), |(n, _)| n);
        if nvidia::classify_conflicting_ubuntu_nvidia_pkg(base_name).is_some() {
            if pkg.arch == "i386" {
                removal_args.insert(format!("{base_name}:i386-"));
            } else {
                removal_args.insert(format!("{base_name}-"));
            }
        }
    }

    let kernels = kernel::installed(sysroot).unwrap_or_default();
    let running_rel = kernel::running(sysroot).map(|k| k.release);
    let mut stock_kernels: Vec<kernel::KernelRelease> = kernels
        .into_iter()
        .filter(|k| matches!(cachyos::classify_kernel(k), cachyos::KernelKind::DebianStock))
        .collect();
    stock_kernels.sort_by(|a, b| b.compare(a).then_with(|| b.release.cmp(&a.release)));

    let mut header_args: BTreeSet<String> = BTreeSet::new();
    for (idx, k) in stock_kernels.iter().enumerate() {
        let is_running = running_rel.as_deref() == Some(k.release.as_str());
        // Ensure headers for the running stock kernel and newest retained stock fallback kernel.
        if !is_running && idx >= 1 {
            continue;
        }
        let hdr_pkg = format!("linux-headers-{}", k.release);
        let has_build_dir = sysroot
            .path(format!("/usr/lib/modules/{}/build", k.release))
            .exists()
            || sysroot
                .path(format!("/lib/modules/{}/build", k.release))
                .exists();
        if !installed_header_pkgs.contains(&hdr_pkg) && !has_build_dir {
            header_args.insert(hdr_pkg);
        }
    }

    let mut out: Vec<String> = header_args.into_iter().collect();
    out.extend(removal_args);
    out
}

fn execute_cachyos_bundle(
    manifest_path: &Path,
    manifest_sha256: &str,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    config: &ExecConfig,
    sink: &mut RecordingSink,
) -> RunResult {
    let hw = nvidia::probe_hardware(sysroot);
    if hw.run_installer_detected {
        return finish_error(
            sink,
            0,
            "Leftover files from NVIDIA's standalone .run installer were detected; remove them before applying a CachyOS kernel and NVIDIA bundle.".to_owned(),
        );
    }

    // 1. Anti-TOCTOU verification of manifest and every staged .deb artifact (accepting root or
    // the invoking pkexec caller UID, copying caller-owned .debs into a root-owned staging dir).
    let (bundle, _staged_guard) = match verify_and_stage_bundle_for_pkexec(
        manifest_path,
        manifest_sha256,
        config.expected_uid,
        DEFAULT_MAX_ARTIFACT_BYTES,
    ) {
        Ok(b) => b,
        Err(err) => {
            return finish_error(sink, 0, format!("staged bundle verification failed: {err}"));
        }
    };

    let mut step_num: u32 = 0;
    let mut done: usize = 0;

    // 1b. Configure hostonly initramfs (`MODULES=dep`) for CachyOS kernels and install GRUB
    // kernel priority hooks (`95-norse-grub-priority`) before apt-get triggers update-initramfs
    // and zz-update-grub.
    write_cachyos_hostonly_initramfs_conf(sysroot);
    sync_grub_kernel_priority(sysroot);

    // 2. Write APT pin & depmod priority BEFORE apt-get install when installing CachyOS as
    //    Master of NVIDIA, and pass inline Ubuntu conflicting-package removals + retained stock
    //    linux-headers-<kver> in the single atomic APT transaction.
    step_num += 1;
    let deb_paths: Vec<String> = bundle
        .artifacts
        .iter()
        .map(|a| a.path.to_string_lossy().into_owned())
        .collect();
    let has_nvidia_userspace_deb = bundle.artifacts.iter().any(|a| {
        a.path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("cachyos-nvidia-userspace-norse"))
    });
    let mut extra_apt_args = Vec::new();
    if has_nvidia_userspace_deb {
        if let Err(err) = write_nvidia_master_pin_and_depmod(sysroot, true) {
            return finish_error(sink, done, err);
        }
        extra_apt_args = ubuntu_nvidia_bundle_extra_apt_args(sysroot, runner);
    }
    let apt_install_cmd = Cmd::new(apt::APT_GET)
        .args(["install", "-y", "-f", "--allow-downgrades", "--"])
        .args(deb_paths)
        .args(extra_apt_args)
        .env("DEBIAN_FRONTEND", "noninteractive");
    if let Err(err) = run_sanitized_step(
        runner,
        apt_install_cmd,
        StepId(step_num),
        Step::Apt {
            packages: bundle.artifacts.len(),
        },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    done += 1;

    // 3. Ensure any pending dependency state is cleanly configured.
    step_num += 1;
    let fix_cmd = Cmd::new(apt::APT_GET)
        .args(["-f", "-y", "install"])
        .env("DEBIAN_FRONTEND", "noninteractive");
    if let Err(err) = run_sanitized_step(
        runner,
        fix_cmd,
        StepId(step_num),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    done += 1;

    // 3c. Clear any RustGuard unified-update DKMS defer flag now that the new NVIDIA DKMS source
    // is installed, so step 4 executes a single consolidated DKMS + MOK + initramfs pass.
    let _ = fs::remove_file(sysroot.path(nvidia::DEFER_DKMS_FLAG_PATH));

    // 4. Selective DKMS:
    // - Always build NVIDIA DKMS for Debian stock fallback kernels (non-CachyOS, non-RC, non-EAC).
    // - For older retained non-EAC CachyOS kernels whose prebuilt `extramodules/nvidia.ko*` no
    //   longer matches the newly installed userspace/DKMS version (and which have headers under
    //   `/usr/lib/modules/<rel>/build`), also rebuild NVIDIA via DKMS (with `LLVM=1` for Clang)
    //   so booting the previous retained CachyOS kernel never suffers an NVIDIA ABI mismatch!
    // - Newest CachyOS kernels whose prebuilt `extramodules/nvidia.ko*` already matches
    //   `dkms_nvidia_ver` skip DKMS completely.
    // - `*-cachyos-eac*` kernels NEVER receive DKMS builds under any circumstances.
    let kernels = kernel::installed(sysroot).unwrap_or_default();
    let dkms_nvidia_ver = discover_dkms_nvidia_version(sysroot);
    let (pre_dkms_prebuilt, _) = probe_kernel_nvidia_versions(sysroot, runner, &kernels);
    let mut touched_kernels: Vec<String> = Vec::new();
    for k in kernels.iter().filter(|k| {
        let lower = k.release.to_ascii_lowercase();
        !lower.contains("-rc") && !eac::is_eac_kernel_release(&k.release)
    }) {
        let is_cachyos = kernel::is_cachyos(k);
        let prebuilt_matches_dkms = dkms_nvidia_ver
            .as_deref()
            .zip(pre_dkms_prebuilt.get(&k.release).map(String::as_str))
            .is_some_and(|(want, have)| want == have);
        let has_build_headers = sysroot
            .path(format!("/usr/lib/modules/{}/build", k.release))
            .exists()
            || sysroot
                .path(format!("/lib/modules/{}/build", k.release))
                .exists();

        let should_build_nvidia_dkms = if is_cachyos {
            dkms_nvidia_ver.is_some()
                && !prebuilt_matches_dkms
                && pre_dkms_prebuilt.contains_key(&k.release)
                && has_build_headers
        } else {
            dkms_nvidia_ver.is_some()
        };

        if should_build_nvidia_dkms
            && let Some(ref nv_ver) = dkms_nvidia_ver
        {
            step_num += 1;
            let mut nv_dkms = Cmd::new(DKMS_BIN).args([
                "install",
                "-m",
                "nvidia",
                "-v",
                nv_ver.as_str(),
                "-k",
                k.release.as_str(),
            ]);
            if nvidia::kernel_uses_clang_cc(sysroot, &k.release) {
                nv_dkms = nv_dkms.env("LLVM", "1");
            }
            if let Err(err) = run_sanitized_step(
                runner,
                nv_dkms,
                StepId(step_num),
                Step::Apt { packages: 0 },
                sink,
            ) {
                return finish_error(sink, done, err);
            }
            done += 1;
            touched_kernels.push(k.release.clone());
        }

        if !is_cachyos {
            step_num += 1;
            let dkms_cmd = Cmd::new(DKMS_BIN).args(["autoinstall", "-k", k.release.as_str()]);
            if let Err(err) = run_sanitized_step(
                runner,
                dkms_cmd,
                StepId(step_num),
                Step::Apt { packages: 0 },
                sink,
            ) {
                return finish_error(sink, done, err);
            }
            done += 1;
        }
    }

    // 5. Safe MOK module signing (decompress -> sign -> recompress -> verify -> atomic rename)
    // and normal CachyOS kernel PE signing when Secure Boot + MOK enrolled and drill gates open.
    // Upstream CachyOS EAC kernels & modules (`*-cachyos-eac*`) are NEVER locally signed.
    let sb = secureboot::secure_boot(sysroot);
    if sb == SecureBoot::Enabled {
        let kp = secureboot::discover_keypair(sysroot);
        let mok_st = secureboot::mok_state(sysroot, runner, sb, kp.as_ref());
        if mok_st == MokState::Enrolled
            && let Some(keypair) = kp
        {
            let mok_gate = gates::decide(Group::MokSign, Context::Explicit, || {
                gates::read_drill_owned_by(sysroot, config.today, config.expected_uid)
            });
            if mok_gate.open {
                let sign_bin = mok::find_sign_file(sysroot)
                    .unwrap_or_else(|| PathBuf::from(mok::KMODSIGN));
                let modules = mok::scan_dkms_modules(sysroot, runner, None);
                let to_sign: Vec<PathBuf> = modules
                    .into_iter()
                    .filter(|m| m.needs_signing())
                    .map(|m| m.path().to_path_buf())
                    .filter(|p| !eac::is_protected_eac_binary(p, None, runner))
                    .collect();
                if !to_sign.is_empty() {
                    let report = mok::sign_modules(
                        sysroot,
                        runner,
                        &mok_gate,
                        sb,
                        mok_st,
                        &keypair,
                        &sign_bin,
                        &to_sign,
                    );
                    if !report.failed.is_empty() {
                        let reasons: Vec<String> = report
                            .failed
                            .iter()
                            .map(|f| format!("{}: {}", f.path.display(), f.reason))
                            .collect();
                        return finish_error(
                            sink,
                            done,
                            format!("MOK module signing failed: {}", reasons.join("; ")),
                        );
                    }
                    for p in &report.signed {
                        if let Some(rel) = kernel_release_from_module_path(p)
                            && !touched_kernels.contains(&rel)
                        {
                            touched_kernels.push(rel);
                        }
                    }
                    done += report.signed.len();
                }
            }

            // Sign unsigned normal CachyOS `/boot/vmlinuz-*-cachyos*` images under Secure Boot
            // (strictly skipping `*-cachyos-eac*` via SignaturePolicy). If `mok.pub` (DER) exists
            // without a sibling `mok.pem`, auto-derive `mok.pem` via `openssl x509 -inform DER`.
            let ksign_gate = gates::decide(Group::KernelSign, Context::Explicit, || {
                gates::read_drill_owned_by(sysroot, config.today, config.expected_uid)
            });
            if ksign_gate.open
                && let Ok(pem_keys) = secureboot::resolve_pem_cert(sysroot, &keypair)
                && ensure_mok_pem_from_der(sysroot, runner, &pem_keys)
            {
                for k in kernels.iter().filter(|k| {
                    k.release.contains("cachyos")
                        && SignaturePolicy::for_release(&k.release) == SignaturePolicy::LocalMok
                }) {
                    let sig_status = bootverify::verify_kernel_signature(
                        sysroot,
                        runner,
                        &k.release,
                        &pem_keys.cert_pem,
                    );
                    if matches!(sig_status, KernelSigStatus::Unsigned) {
                        match bootverify::execute_kernel_signing_with_gate(
                            sysroot,
                            runner,
                            &ksign_gate,
                            &k.release,
                            &keypair,
                            sb,
                            mok_st,
                        ) {
                            KernelSignOutcome::Signed { .. } => {
                                done += 1;
                            }
                            KernelSignOutcome::Failed(err) => {
                                return finish_error(
                                    sink,
                                    done,
                                    format!("kernel signing failed for {}: {err}", k.release),
                                );
                            }
                            KernelSignOutcome::Refused(_) => {}
                        }
                    }
                }
            }
        }
    }

    // 5b. Rebuild depmod + initramfs for every stock kernel whose DKMS modules were built/signed.
    for rel in &touched_kernels {
        if eac::is_eac_kernel_release(rel) {
            continue;
        }
        step_num += 1;
        let depmod_cmd = Cmd::new(DEPMOD_BIN).args(["-a", rel.as_str()]);
        if let Err(err) = run_sanitized_step(
            runner,
            depmod_cmd,
            StepId(step_num),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;

        if sysroot.path(UPDATE_INITRAMFS_BIN).is_file() {
            step_num += 1;
            let initrd_cmd = Cmd::new(UPDATE_INITRAMFS_BIN).args(["-u", "-k", rel.as_str()]);
            if let Err(err) = run_sanitized_step(
                runner,
                initrd_cmd,
                StepId(step_num),
                Step::Apt { packages: 0 },
                sink,
            ) {
                return finish_error(sink, done, err);
            }
            done += 1;
        } else if sysroot.path(DRACUT_BIN).is_file() {
            step_num += 1;
            let initrd_path = format!("/boot/initrd.img-{rel}");
            let dracut_cmd =
                Cmd::new(DRACUT_BIN).args(["--force", initrd_path.as_str(), rel.as_str()]);
            if let Err(err) = run_sanitized_step(
                runner,
                dracut_cmd,
                StepId(step_num),
                Step::Apt { packages: 0 },
                sink,
            ) {
                return finish_error(sink, done, err);
            }
            done += 1;
        }
    }

    // 5c. Ensure GRUB_TOP_LEVEL reflects the newly installed CachyOS kernel priority, and refresh
    // `/boot/grub/grub.cfg` via `/usr/sbin/update-grub` if the drop-in changed or any installed
    // CachyOS kernel is missing from the current GRUB menu (e.g. on retry after a partial run).
    let grub_priority_changed = sync_grub_kernel_priority(sysroot);
    let mut grub_audit = grub::audit_boot(sysroot);
    let any_cachyos_missing_grub = kernels
        .iter()
        .filter(|k| k.release.contains("cachyos"))
        .any(|k| {
            let triad = bootverify::verify_kernel_triad(
                sysroot,
                &k.release,
                Some(&grub_audit),
                None,
                None,
            );
            triad
                .defects
                .iter()
                .any(|d| d.item == bootverify::TriadCheckItem::GrubEntry)
        });
    if (grub_priority_changed || any_cachyos_missing_grub)
        && sysroot.path(helper_dispatch::UPDATE_GRUB_BIN).is_file()
    {
        step_num += 1;
        let grub_cmd = Cmd::new(helper_dispatch::UPDATE_GRUB_BIN);
        if let Err(err) = run_sanitized_step(
            runner,
            grub_cmd,
            StepId(step_num),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
        grub_audit = grub::audit_boot(sysroot);
    }

    // 6. Post-install verification: Kernel Triad + real NVIDIA Holy Trinity using newly installed
    // userspace and per-kernel module versions.
    let installed_pkgs = dpkg::installed(runner).unwrap_or_default();
    let userspace_ver = installed_pkgs
        .iter()
        .find(|p| p.is_installed() && p.name == "cachyos-nvidia-userspace-norse")
        .map(|p| p.version.split('-').next().unwrap_or(&p.version).to_owned())
        .or_else(|| hw.loaded_version.clone());
    let (prebuilt_versions, dkms_versions) = probe_kernel_nvidia_versions(sysroot, runner, &kernels);
    let trinity = nvidia::assess_trinity(
        &hw,
        userspace_ver.as_deref(),
        &kernels,
        &prebuilt_versions,
        &dkms_versions,
    );
    if hw.pci_gpu_present
        && matches!(
            trinity.verdict,
            TrinityVerdict::VersionMismatch { .. } | TrinityVerdict::RunInstallerConflict
        )
    {
        return finish_error(
            sink,
            done,
            format!(
                "NVIDIA Holy Trinity check failed after bundle install: {}",
                trinity.summary
            ),
        );
    }

    for k in kernels.iter().filter(|k| k.release.contains("cachyos")) {
        let triad = bootverify::verify_kernel_triad(
            sysroot,
            &k.release,
            Some(&grub_audit),
            Some(&trinity),
            None,
        );
        if let TriadVerdict::Incomplete { defects } = triad.verdict {
            return finish_error(
                sink,
                done,
                format!(
                    "kernel triad verification failed for {}: {}",
                    k.release,
                    defects.join("; ")
                ),
            );
        }
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn discover_dkms_nvidia_version(sysroot: &SysRoot) -> Option<String> {
    let src_dir = sysroot.path("/usr/src");
    let entries = fs::read_dir(&src_dir).ok()?;
    let mut versions: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let ver = name.strip_prefix("nvidia-")?;
            if !ver.is_empty() && e.path().join("dkms.conf").is_file() {
                Some(ver.to_owned())
            } else {
                None
            }
        })
        .collect();
    versions.sort();
    versions.pop()
}

fn kernel_release_from_module_path(path: &Path) -> Option<String> {
    let s = path.to_string_lossy();
    let rest = s
        .strip_prefix("/usr/lib/modules/")
        .or_else(|| s.strip_prefix("/lib/modules/"))?;
    let rel = rest.split('/').next()?;
    (!rel.is_empty()).then(|| rel.to_owned())
}

fn probe_kernel_nvidia_versions(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    kernels: &[kernel::KernelRelease],
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut prebuilt = BTreeMap::new();
    let mut dkms = BTreeMap::new();
    for k in kernels {
        for ext in ["ko.zst", "ko.xz", "ko.gz", "ko"] {
            let p = sysroot.path(format!("/usr/lib/modules/{}/extramodules/nvidia.{ext}", k.release));
            if p.is_file()
                && let Some(ver) = modinfo_version(runner, &p)
            {
                prebuilt.insert(k.release.clone(), ver);
                break;
            }
        }
        for sub in ["updates/dkms", "updates", "extra"] {
            let mut found = false;
            for ext in ["ko.zst", "ko.xz", "ko.gz", "ko"] {
                let p = sysroot.path(format!("/usr/lib/modules/{}/{sub}/nvidia.{ext}", k.release));
                if p.is_file()
                    && let Some(ver) = modinfo_version(runner, &p)
                {
                    dkms.insert(k.release.clone(), ver);
                    found = true;
                    break;
                }
            }
            if found {
                break;
            }
        }
    }
    (prebuilt, dkms)
}

fn modinfo_version(runner: &dyn CommandRunner, module_path: &Path) -> Option<String> {
    let cmd = Cmd::parsed(MODINFO_BIN).args(["-F", "version", "--", &module_path.to_string_lossy()]);
    let out = runner.run(&cmd).ok()?;
    if out.timed_out || !out.success() {
        return None;
    }
    let ver = out.stdout_text().lines().next()?.trim().to_owned();
    (!ver.is_empty()).then_some(ver)
}

fn write_atomic_file_0644(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp_name = format!(".95-norse-cmdline.cfg.tmp.{}", std::process::id());
    let tmp_path = dir.join(tmp_name);
    let _ = fs::remove_file(&tmp_path);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp file {}: {e}", tmp_path.display()))?;
    if let Err(e) = file.write_all(bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp file {}: {e}",
            tmp_path.display()
        ));
    }
    if let Err(e) = file.sync_all() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to sync temp file {}: {e}",
            tmp_path.display()
        ));
    }
    drop(file);

    if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to set mode 0644 on {}: {e}",
            tmp_path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename {} to {}: {e}",
            tmp_path.display(),
            target.display()
        ));
    }
    Ok(())
}

fn restore_cmdline_drop_in(dir: &Path, target: &Path, prior: Option<&[u8]>) -> Result<(), String> {
    match prior {
        Some(prev_bytes) => write_atomic_file_0644(dir, target, prev_bytes),
        None => match fs::remove_file(target) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("failed to remove {}: {e}", target.display())),
        },
    }
}

fn execute_grub_update_cmdline(
    cmdline: &str,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    // 1. Re-validate cmdline and render the managed drop-in file.
    let tokens = match grub::parse_and_validate_cmdline(cmdline) {
        Ok(t) => t,
        Err(err) => {
            return finish_error(sink, 0, format!("invalid GRUB kernel command line: {err}"));
        }
    };
    let drop_in_content = match grub::render_cmdline_drop_in(&tokens) {
        Ok(c) => c,
        Err(err) => {
            return finish_error(sink, 0, format!("failed to render GRUB drop-in: {err}"));
        }
    };

    // 2. Reject symlinks on /etc, /etc/default, /etc/default/grub.d (creating grub.d 0o755 if missing).
    for dir in ["/etc", "/etc/default", grub::DROP_IN_DIR] {
        let host_dir = sysroot.path(dir);
        match fs::symlink_metadata(&host_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return finish_error(sink, 0, format!("refusing symlink directory at {dir}"));
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return finish_error(sink, 0, format!("expected real directory at {dir}"));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Err(create_err) = fs::create_dir(&host_dir) {
                    return finish_error(
                        sink,
                        0,
                        format!("failed to create directory {dir}: {create_err}"),
                    );
                }
                if let Err(perm_err) =
                    fs::set_permissions(&host_dir, fs::Permissions::from_mode(0o755))
                {
                    return finish_error(
                        sink,
                        0,
                        format!("failed to set mode 0755 on {dir}: {perm_err}"),
                    );
                }
            }
            Err(err) => {
                return finish_error(sink, 0, format!("failed to inspect {dir}: {err}"));
            }
        }
    }

    let drop_in_dir_host = sysroot.path(grub::DROP_IN_DIR);
    let drop_in_host = sysroot.path(grub::CMDLINE_DROP_IN_PATH);

    // Reject symlinks or non-regular files on 95-norse-cmdline.cfg and snapshot prior content.
    let prior_content: Option<Vec<u8>> = match fs::symlink_metadata(&drop_in_host) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return finish_error(
                sink,
                0,
                format!("refusing symlink drop-in at {}", grub::CMDLINE_DROP_IN_PATH),
            );
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return finish_error(
                sink,
                0,
                format!("expected regular file at {}", grub::CMDLINE_DROP_IN_PATH),
            );
        }
        Ok(_) => match fs::read(&drop_in_host) {
            Ok(bytes) => Some(bytes),
            Err(err) => {
                return finish_error(
                    sink,
                    0,
                    format!(
                        "failed to snapshot existing {}: {err}",
                        grub::CMDLINE_DROP_IN_PATH
                    ),
                );
            }
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return finish_error(
                sink,
                0,
                format!("failed to inspect {}: {err}", grub::CMDLINE_DROP_IN_PATH),
            );
        }
    };

    // 3. Atomically write 95-norse-cmdline.cfg (0o644, fsync + rename).
    if let Err(err) =
        write_atomic_file_0644(&drop_in_dir_host, &drop_in_host, drop_in_content.as_bytes())
    {
        return finish_error(sink, 0, err);
    }

    // 4. Execute /usr/sbin/update-grub via sanitized runner.
    let update_res = run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::UPDATE_GRUB_BIN),
        StepId(1),
        Step::Apt { packages: 0 },
        sink,
    );

    // 5. Verify bootability via grub::audit_boot; roll back on update-grub failure OR any Problem.
    let failure_reason: Option<String> = match update_res {
        Err(err) => Some(format!("update-grub failed: {err}")),
        Ok(()) => {
            let audit = grub::audit_boot(sysroot);
            let problems: Vec<String> = audit
                .findings
                .iter()
                .filter(|f| f.severity == grub::BootSeverity::Problem)
                .map(|f| format!("{} ({})", f.summary, f.detail))
                .collect();
            if problems.is_empty() {
                None
            } else {
                Some(format!(
                    "post-update GRUB boot audit reported problem(s): {}",
                    problems.join("; ")
                ))
            }
        }
    };

    if let Some(reason) = failure_reason {
        let mut rollback_notes = Vec::new();
        if let Err(restore_err) =
            restore_cmdline_drop_in(&drop_in_dir_host, &drop_in_host, prior_content.as_deref())
        {
            rollback_notes.push(format!("restore failed: {restore_err}"));
        }
        if let Err(rb_grub_err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::UPDATE_GRUB_BIN),
            StepId(2),
            Step::Apt { packages: 0 },
            sink,
        ) {
            rollback_notes.push(format!("rollback update-grub failed: {rb_grub_err}"));
        }
        let msg = if rollback_notes.is_empty() {
            format!(
                "{reason}; rolled back {} and re-ran update-grub",
                grub::CMDLINE_DROP_IN_PATH
            )
        } else {
            format!(
                "{reason}; rollback attempted with issues: {}",
                rollback_notes.join("; ")
            )
        };
        return finish_error(sink, 0, msg);
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done: 1,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn find_eac_kernel_release(sysroot: &SysRoot) -> Option<String> {
    let mut releases: Vec<String> = fs::read_dir(sysroot.path("/boot"))
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|name| name.strip_prefix("vmlinuz-").map(str::to_owned))
        .filter(|rel| rel.contains("cachyos-eac"))
        .collect();
    releases.sort();
    releases.pop()
}

fn find_non_eac_vmlinuz(sysroot: &SysRoot) -> Option<String> {
    let kernels = kernel::installed(sysroot).unwrap_or_default();
    if let Some(top) = cachyos::select_grub_top_level(&kernels)
        && !eac::is_eac_kernel_release(&top.release)
        && sysroot.path(format!("/boot/vmlinuz-{}", top.release)).is_file()
    {
        return Some(format!("/boot/vmlinuz-{}", top.release));
    }
    let mut paths: Vec<String> = fs::read_dir(sysroot.path("/boot"))
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with("vmlinuz-") && !name.contains("cachyos-eac"))
        .map(|name| format!("/boot/{name}"))
        .collect();
    paths.sort();
    paths.pop()
}

fn has_dkms_modules_in_dir(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if has_dkms_modules_in_dir(&path) {
                return true;
            }
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && (name.ends_with(".ko")
                || name.ends_with(".ko.xz")
                || name.ends_with(".ko.zst")
                || name.ends_with(".ko.gz"))
        {
            return true;
        }
    }
    false
}

fn backup_uefi_secureboot_efivars(sysroot: &SysRoot) {
    let backup_dir = sysroot.path("/var/lib/debian-update/efivars-backup");
    if fs::create_dir_all(&backup_dir).is_err() {
        return;
    }
    let _ = fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700));
    let vars = [
        ("PK", "/sys/firmware/efi/efivars/PK-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
        ("KEK", "/sys/firmware/efi/efivars/KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
        ("db", eac::UEFI_DB_EFIVAR),
        ("dbx", "/sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
    ];
    for (name, src) in vars {
        if let Ok(bytes) = fs::read(sysroot.path(src)) {
            let dest = backup_dir.join(format!("{name}.efivar"));
            let _ = fs::write(&dest, &bytes);
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }
    }
}

fn resolve_sbctl_bin(sysroot: &SysRoot) -> Option<String> {
    for candidate in ["/opt/norse-apps/sbctl/bin/sbctl", limine::SBCTL_BIN] {
        if sysroot.path(candidate).is_file() || Path::new(candidate).is_file() {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn resolve_cachyos_systemd_boot_src(sysroot: &SysRoot) -> Option<PathBuf> {
    for candidate in [
        "/usr/share/norse-eac/systemd-bootx64.efi",
        "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed",
        "/boot/efi/EFI/systemd/systemd-boot-cachyos-signed.efi",
    ] {
        let p = sysroot.path(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn execute_eac_setup_grub(
    manifest_path: &Path,
    manifest_sha256: &str,
    allow_grub_shimless: bool,
    ack_recovery_keys: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    config: &ExecConfig,
    sink: &mut RecordingSink,
) -> RunResult {
    let profile = distro::DistroProfile::detect(sysroot);
    if allow_grub_shimless
        && (profile.boot_governance == distro::BootGovernance::UbuntuCanonicalShim
            || profile.kind.is_ubuntu_family())
    {
        return finish_error(
            sink,
            0,
            format!(
                "Refusing shimless GRUB mode (--bootloader-id=debian) on {} to protect EFI/ubuntu/shimx64.efi.",
                profile.kind.display_name()
            ),
        );
    }

    let hw = nvidia::probe_hardware(sysroot);
    if hw.run_installer_detected {
        return finish_error(
            sink,
            0,
            "Leftover files from NVIDIA's standalone .run installer were detected; remove them before setting up EAC Linux v2.".to_owned(),
        );
    }
    if !sysroot.path("/sys/firmware/efi").exists() {
        return finish_error(
            sink,
            0,
            "System is not booted in UEFI mode (/sys/firmware/efi absent); EAC Linux v2 requires UEFI Secure Boot.".to_owned(),
        );
    }

    let pre_snap = eac::probe_eac_readiness(sysroot, runner);
    if (pre_snap.luks_tpm_pcr_bound.is_some() || pre_snap.windows_bitlocker_risk)
        && !ack_recovery_keys
    {
        return finish_error(
            sink,
            0,
            "LUKS TPM PCR binding or Windows BitLocker detected; confirm recovery keys with --ack-recovery-keys before modifying UEFI/boot setup.".to_owned(),
        );
    }

    let (verified, _staged_guard) = match verify_and_stage_bundle_for_pkexec(
        manifest_path,
        manifest_sha256,
        config.expected_uid,
        DEFAULT_MAX_ARTIFACT_BYTES,
    ) {
        Ok(v) => v,
        Err(err) => {
            return finish_error(
                sink,
                0,
                format!("EAC bundle manifest verification failed: {err}"),
            );
        }
    };

    backup_uefi_secureboot_efivars(sysroot);
    write_cachyos_hostonly_initramfs_conf(sysroot);

    // 1. Write APT pin making CachyOS the master of NVIDIA BEFORE apt-get install, and execute
    //    atomic apt-get install of the verified EAC kernel + NVIDIA + cert .debs (+ Ubuntu removals).
    let mut step_idx = 1u32;
    let mut done = 0usize;
    let deb_args: Vec<String> = verified
        .artifacts
        .iter()
        .map(|a| a.path.to_string_lossy().into_owned())
        .collect();
    let has_cachyos_nvidia_userspace = verified.artifacts.iter().any(|a| {
        a.path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("cachyos-nvidia-userspace"))
    });
    let mut extra_apt_args = Vec::new();
    if has_cachyos_nvidia_userspace {
        if let Err(err) = write_nvidia_master_pin_and_depmod(sysroot, false) {
            return finish_error(
                sink,
                done,
                format!("failed to write CachyOS NVIDIA master APT pin: {err}"),
            );
        }
        extra_apt_args = ubuntu_nvidia_bundle_extra_apt_args(sysroot, runner);
    }

    let apt_cmd = Cmd::new(apt::APT_GET)
        .args(["install", "-y", "-f", "--allow-downgrades", "--"])
        .args(deb_args.iter().cloned())
        .args(extra_apt_args)
        .env("DEBIAN_FRONTEND", "noninteractive");
    if let Err(err) = run_sanitized_step(
        runner,
        apt_cmd,
        StepId(step_idx),
        Step::Apt {
            packages: verified.artifacts.len(),
        },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    // 3. Locate installed EAC kernel and verify ZERO local DKMS modules under its updates/.
    let Some(eac_release) = find_eac_kernel_release(sysroot) else {
        return finish_error(
            sink,
            done,
            "No /boot/vmlinuz-*cachyos-eac* kernel image found after bundle installation.".to_owned(),
        );
    };
    let eac_updates_dir = sysroot.path(format!("/usr/lib/modules/{eac_release}/updates"));
    if has_dkms_modules_in_dir(&eac_updates_dir) {
        return finish_error(
            sink,
            done,
            format!(
                "Refusing EAC setup: local DKMS modules found under /usr/lib/modules/{eac_release}/updates (EAC Linux v2 requires prebuilt CachyOS modules only)."
            ),
        );
    }

    // 4. Stage isolated CachyOS-signed systemd-boot, CachyOS EAC CA cert copy (for BIOS/Arch db
    //    append), EAC vmlinuz/initramfs, loader entry, initramfs hook, and GRUB non-EAC ordering
    //    drop-in on ESP BEFORE the UEFI db check. That way multi-boot hosts with a foreign PK
    //    already have all ESP payloads & `cachyos-eac-ca.der` ready for Arch/BIOS db append + rEFInd!
    //    NEVER re-sign EAC binaries with MOK or sbctl!
    let Some(machine_id) = eac::read_machine_id(sysroot) else {
        return finish_error(
            sink,
            done,
            "Invalid or missing /etc/machine-id (and /var/lib/dbus/machine-id) required to stage EAC kernel on ESP.".to_owned(),
        );
    };

    let esp_rel = resolve_eac_esp_root_rel(sysroot);
    let esp_root = sysroot.path(esp_rel);
    let eac_efi_dir = esp_root.join("EFI/cachyos-eac");
    let eac_kernel_dir = esp_root.join(&machine_id).join("linux-cachyos-eac");
    let loader_entries_dir = esp_root.join("loader/entries");
    for dir in [&eac_efi_dir, &eac_kernel_dir, &loader_entries_dir] {
        if let Err(err) = fs::create_dir_all(dir) {
            return finish_error(
                sink,
                done,
                format!("failed to create ESP directory {}: {err}", dir.display()),
            );
        }
    }

    // Copy CachyOS EAC CA cert(s) onto the ESP alongside systemd-bootx64.efi so users on
    // multi-boot rigs can easily append `cachyos-eac-ca.der` to UEFI db via BIOS or key-owning OS.
    for (src_rel, dst_name) in [
        (eac::EAC_CA_DER_PATH, "cachyos-eac-ca.der"),
        (eac::EAC_CA_CERT_PATH, "cachyos-eac-ca.crt"),
    ] {
        let src = sysroot.path(src_rel);
        if src.is_file() {
            let _ = fs::copy(&src, eac_efi_dir.join(dst_name));
        }
    }

    let Some(sd_boot_src) = resolve_cachyos_systemd_boot_src(sysroot) else {
        return finish_error(
            sink,
            done,
            "Signed CachyOS systemd-boot EFI binary not found on host; refusing to stage unsigned or locally signed bootloader.".to_owned(),
        );
    };
    if let Err(err) = fs::copy(&sd_boot_src, eac_efi_dir.join("systemd-bootx64.efi")) {
        return finish_error(
            sink,
            done,
            format!("failed to stage CachyOS systemd-bootx64.efi on ESP: {err}"),
        );
    }

    let vmlinuz_src = eac::pristine_eac_vmlinuz_source(sysroot, &eac_release);
    let initrd_src = sysroot.path(format!("/boot/initrd.img-{eac_release}"));
    if !initrd_src.is_file() {
        return finish_error(
            sink,
            done,
            format!("Missing /boot/initrd.img-{eac_release}; initramfs must exist before staging EAC boot entry."),
        );
    }
    let dest_vmlinuz = eac_kernel_dir.join("vmlinuz");
    if let Err(err) = fs::copy(&vmlinuz_src, &dest_vmlinuz) {
        return finish_error(
            sink,
            done,
            format!("failed to copy EAC vmlinuz to ESP: {err}"),
        );
    }
    let ca_cert = sysroot.path(eac::EAC_CA_CERT_PATH);
    if sysroot.path(SBVERIFY_BIN).is_file()
        && ca_cert.is_file()
        && let Err(msg) = eac::verify_pristine_eac_vmlinuz(runner, &dest_vmlinuz, &ca_cert)
    {
        let _ = fs::remove_file(&dest_vmlinuz);
        return finish_error(sink, done, msg);
    }
    if let Err(err) = fs::copy(&initrd_src, eac_kernel_dir.join("initramfs")) {
        return finish_error(
            sink,
            done,
            format!("failed to copy EAC initramfs to ESP: {err}"),
        );
    }

    let current_cmdline = fs::read_to_string(sysroot.path("/proc/cmdline")).unwrap_or_default();
    let is_intel_cpu = fs::read_to_string(sysroot.path("/proc/cpuinfo"))
        .map(|s| s.contains("GenuineIntel"))
        .unwrap_or(false);
    let eac_cmdline = eac::derive_eac_cmdline(&current_cmdline, is_intel_cpu, hw.pci_gpu_present);
    let entry_text = match eac::render_eac_loader_entry_for_distro(
        profile.kind,
        &eac_release,
        &machine_id,
        &eac_cmdline,
    ) {
        Ok(text) => text,
        Err(err) => return finish_error(sink, done, err),
    };
    if let Err(err) = fs::write(loader_entries_dir.join("cachyos-eac.conf"), entry_text) {
        return finish_error(
            sink,
            done,
            format!("failed to write /boot/efi/loader/entries/cachyos-eac.conf: {err}"),
        );
    }
    let loader_conf = esp_root.join("loader/loader.conf");
    if !loader_conf.exists() {
        let _ = fs::write(&loader_conf, eac::render_eac_loader_conf());
    }

    // 5. Install Debian initramfs post-update ESP sync hook & GRUB non-EAC ordering drop-in.
    let hook_host = sysroot.path(eac::EAC_INITRAMFS_HOOK_PATH);
    if let Some(parent) = hook_host.parent() {
        let _ = fs::create_dir_all(parent);
        if let Err(err) = write_atomic_file_0644(
            parent,
            &hook_host,
            eac::render_eac_initramfs_post_hook().as_bytes(),
        ) {
            return finish_error(
                sink,
                done,
                format!("failed to write EAC initramfs hook: {err}"),
            );
        }
        let _ = fs::set_permissions(&hook_host, fs::Permissions::from_mode(0o755));
    }

    if let Some(non_eac_vmlinuz) = find_non_eac_vmlinuz(sysroot)
        && let Ok(dropin) = eac::render_eac_grub_order_dropin(&non_eac_vmlinuz)
    {
        let dropin_host = sysroot.path(eac::EAC_GRUB_ORDER_DROPIN_PATH);
        if let Some(parent) = dropin_host.parent() {
            let _ = fs::create_dir_all(parent);
            let _ = write_atomic_file_0644(parent, &dropin_host, dropin.as_bytes());
        }
    }
    sync_grub_kernel_priority(sysroot);

    // 6. Idempotent UEFI db enrollment (never wipe foreign custom PK!).
    let post_snap = eac::probe_eac_readiness(sysroot, runner);
    if !post_snap.eac_cert_trust.is_enrolled() {
        let setup_mode = fs::read(sysroot.path(helper_dispatch::SETUP_MODE_EFIVAR))
            .ok()
            .as_deref()
            .is_some_and(limine::parse_setup_mode_efivar);
        let local_kek = sysroot.path("/var/lib/sbctl/keys/KEK/KEK.key").is_file();

        if !setup_mode && !local_kek {
            return finish_error(
                sink,
                done,
                "EAC kernel and ESP files (/boot/efi/EFI/cachyos-eac/) are staged, but UEFI firmware is in User Mode with a custom PK/KEK not owned by this Debian install. Refusing to reset PK: append CachyOS EAC CA (/boot/efi/EFI/cachyos-eac/cachyos-eac-ca.der or /usr/share/norse-eac/cachyos-eac-ca.der) to UEFI db from your key-owning OS or BIOS Key Management without wiping PK, then re-run (or boot via rEFInd).".to_owned(),
            );
        }

        let Some(sbctl_bin) = resolve_sbctl_bin(sysroot) else {
            return finish_error(
                sink,
                done,
                "EAC kernel and ESP files are staged, but CachyOS EAC CA is not yet enrolled in UEFI db and sbctl was not found (/opt/norse-apps/sbctl/bin/sbctl). Append /boot/efi/EFI/cachyos-eac/cachyos-eac-ca.der to UEFI db via your key-owning OS or BIOS Key Management.".to_owned(),
            );
        };

        if setup_mode {
            if !sysroot.path("/var/lib/sbctl/keys/db/db.key").is_file() {
                if let Err(err) = run_sanitized_step(
                    runner,
                    Cmd::new(sbctl_bin.clone()).arg("create-keys"),
                    StepId(step_idx),
                    Step::Apt { packages: 0 },
                    sink,
                ) {
                    return finish_error(sink, done, err);
                }
                step_idx += 1;
                done += 1;
            }
            let mut enroll_args = vec!["enroll-keys", "--microsoft", "--custom"];
            if !eac::board_omits_firmware_builtin(sysroot) {
                enroll_args.push("--firmware-builtin");
            }
            if let Err(err) = run_sanitized_step(
                runner,
                Cmd::new(sbctl_bin.clone()).args(enroll_args),
                StepId(step_idx),
                Step::Apt { packages: 0 },
                sink,
            ) {
                return finish_error(sink, done, err);
            }
            step_idx += 1;
            done += 1;
        } else {
            if let Err(err) = run_sanitized_step(
                runner,
                Cmd::new(sbctl_bin.clone()).args([
                    "enroll-keys",
                    "--append",
                    "--partial",
                    "db",
                    "--custom",
                    "--ignore-immutable",
                ]),
                StepId(step_idx),
                Step::Apt { packages: 0 },
                sink,
            ) {
                return finish_error(sink, done, err);
            }
            step_idx += 1;
            done += 1;
        }
    }

    // 7. Register isolated UEFI NVRAM entry using --create-only --disk <esp-disk> --part <esp-part>,
    //    append it to the TAIL of BootOrder (never first — required by ASUS firmware & Limine
    //    `efi_boot_entry`), and install `/etc/grub.d/42_norse_eac_bootnext` for GRUB 2.16+ hosts.
    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let efi_before_eac = runner
        .run(&sanitize_cmd(
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v"),
        ))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();
    let mut eac_bootnum = eac::find_eac_bootnum_for_esp(
        &efi_before_eac,
        esp_info.as_ref().and_then(|e| e.partuuid.as_deref()),
    );
    if eac_bootnum.is_none() {
        let Some(esp) = esp_info.as_ref() else {
            return finish_error(
                sink,
                done,
                "Could not resolve /boot/efi disk and partition number via findmnt/lsblk for efibootmgr --create-only.".to_owned(),
            );
        };
        let create_cmd = build_eac_efibootmgr_create_cmd(esp, profile.kind);
        if let Err(err) = run_sanitized_step(
            runner,
            create_cmd,
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;

        let efi_after_create = runner
            .run(&sanitize_cmd(
                Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v"),
            ))
            .ok()
            .filter(|o| o.success())
            .map(|o| o.stdout_text())
            .unwrap_or(efi_before_eac.clone());
        eac_bootnum = eac::find_eac_bootnum_for_esp(
            &efi_after_create,
            esp_info.as_ref().and_then(|e| e.partuuid.as_deref()),
        );
        if let Some(num) = eac_bootnum.as_deref() {
            let current_order = limine::parse_boot_order(&efi_after_create);
            if let Some(appended_order) =
                eac::ensure_eac_appended_to_boot_order(&current_order, num)
            {
                let _ = run_sanitized_step(
                    runner,
                    Cmd::new(helper_dispatch::EFIBOOTMGR_BIN)
                        .args(["--bootorder", appended_order.as_str()]),
                    StepId(step_idx),
                    Step::Apt { packages: 0 },
                    sink,
                );
                step_idx += 1;
                done += 1;
            }
        }
    } else if let Some(num) = eac_bootnum.as_deref() {
        let current_order = limine::parse_boot_order(&efi_before_eac);
        if let Some(appended_order) = eac::ensure_eac_appended_to_boot_order(&current_order, num) {
            let _ = run_sanitized_step(
                runner,
                Cmd::new(helper_dispatch::EFIBOOTMGR_BIN)
                    .args(["--bootorder", appended_order.as_str()]),
                StepId(step_idx),
                Step::Apt { packages: 0 },
                sink,
            );
            step_idx += 1;
            done += 1;
        }
    }

    if let Some(num) = eac_bootnum.as_deref() {
        done += sync_eac_grub_bootnext_for_version(
            sysroot,
            runner,
            Some(num),
            sink,
            &mut step_idx,
            true,
        );
    }

    // 8. Optional shimless GRUB mode (only when explicitly requested).
    if allow_grub_shimless {
        let grub_cmd = Cmd::new(GRUB_INSTALL_BIN).args([
            "--target=x86_64-efi",
            "--efi-directory=/boot/efi",
            "--bootloader-id=debian",
            "--disable-shim-lock",
            "--no-uefi-secure-boot",
            "--no-nvram",
        ]);
        if let Err(err) = run_sanitized_step(
            runner,
            grub_cmd,
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    // 9. Non-systemd EAC socket-activation adapter (MX Linux 25 / Devuan SysVinit).
    //    Gated strictly on !/run/systemd/system AND RustGuard green-light gate.
    if !sysroot.path("/run/systemd/system").is_dir() {
        let adapter_snap = eac::probe_eac_readiness(sysroot, runner);
        match stage_nonsystemd_eac_adapter(sysroot, runner, &adapter_snap, sink, &mut step_idx) {
            Ok(extra_done) => done += extra_done,
            Err(err) => return finish_error(sink, done, err),
        }
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

/// Atomically stages the non-systemd EAC Linux v2 socket-activation adapter under
/// `/usr/libexec/norse-eac/` and `/etc/init.d/norse-eac-service`, gated strictly on
/// `!/run/systemd/system` and [`eac::can_stage_nonsystemd_eac_adapter`].
fn stage_nonsystemd_eac_adapter(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    snap: &eac::EacProbeSnapshot,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
) -> Result<usize, String> {
    if sysroot.path("/run/systemd/system").is_dir() {
        return Err(
            "Refusing to stage non-systemd EAC adapter: /run/systemd/system is present.".to_owned(),
        );
    }
    eac::can_stage_nonsystemd_eac_adapter(snap)?;

    for dir in [
        eac::NORSE_EAC_LIBEXEC_DIR,
        eac::NORSE_EAC_BIN_DIR,
        "/etc/init.d",
    ] {
        let host_dir = sysroot.path(dir);
        fs::create_dir_all(&host_dir)
            .map_err(|e| format!("failed to create directory {}: {e}", host_dir.display()))?;
        let _ = fs::set_permissions(&host_dir, fs::Permissions::from_mode(0o755));
    }

    let staged_files: [(&str, String); 4] = [
        (eac::NORSE_EAC_ACTIVATE_PATH, eac::render_norse_eac_activate_py()),
        (eac::NORSE_EAC_SYSTEMCTL_PATH, eac::render_norse_eac_systemctl_sh()),
        (
            eac::NORSE_EAC_SYSTEMD_RUN_PATH,
            eac::render_norse_eac_systemd_run_stub_sh(),
        ),
        (eac::NORSE_EAC_SYSVINIT_PATH, eac::render_norse_eac_sysvinit_script()),
    ];
    for (rel_path, content) in staged_files {
        let host_path = sysroot.path(rel_path);
        let parent = host_path
            .parent()
            .ok_or_else(|| format!("invalid target path {rel_path}"))?;
        write_atomic_file_0644(parent, &host_path, content.as_bytes())
            .map_err(|e| format!("failed to stage {rel_path}: {e}"))?;
        fs::set_permissions(&host_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to chmod 0755 {rel_path}: {e}"))?;
    }

    // Create private libsystemd.so.0 -> libelogind.so.0 symlink ONLY when system
    // libsystemd.so.0 is absent while libelogind.so.0 is present.
    let has_system_libsystemd = [
        "/usr/lib/x86_64-linux-gnu/libsystemd.so.0",
        "/lib/x86_64-linux-gnu/libsystemd.so.0",
    ]
    .iter()
    .any(|p| sysroot.path(p).exists());
    let elogind_target = [
        "/usr/lib/x86_64-linux-gnu/libelogind.so.0",
        "/lib/x86_64-linux-gnu/libelogind.so.0",
        "/lib64/libelogind.so.0",
        "/usr/lib64/libelogind.so.0",
    ]
    .iter()
    .copied()
    .find(|p| sysroot.path(p).exists());

    let lib_symlink = sysroot.path(eac::NORSE_EAC_LIBSYSTEMD_SYMLINK_PATH);
    if !has_system_libsystemd && let Some(target_abs) = elogind_target {
        let lib_dir = sysroot.path(eac::NORSE_EAC_LIB_DIR);
        fs::create_dir_all(&lib_dir)
            .map_err(|e| format!("failed to create {}: {e}", lib_dir.display()))?;
        let _ = fs::set_permissions(&lib_dir, fs::Permissions::from_mode(0o755));
        if fs::symlink_metadata(&lib_symlink).is_ok() {
            let _ = fs::remove_file(&lib_symlink);
        }
        std::os::unix::fs::symlink(target_abs, &lib_symlink).map_err(|e| {
            format!(
                "failed to create private libsystemd.so.0 symlink -> {target_abs}: {e}"
            )
        })?;
    } else if fs::symlink_metadata(&lib_symlink).is_ok() {
        let _ = fs::remove_file(&lib_symlink);
    }

    let mut done = 0usize;
    let update_rc_cmd =
        Cmd::new(helper_dispatch::UPDATE_RC_D_BIN).args(["norse-eac-service", "defaults"]);
    run_sanitized_step(
        runner,
        update_rc_cmd,
        StepId(*step_idx),
        Step::Apt { packages: 0 },
        sink,
    )?;
    *step_idx += 1;
    done += 1;

    let start_svc_cmd =
        Cmd::new(helper_dispatch::SERVICE_BIN).args(["norse-eac-service", "start"]);
    run_sanitized_step(
        runner,
        start_svc_cmd,
        StepId(*step_idx),
        Step::Apt { packages: 0 },
        sink,
    )?;
    *step_idx += 1;
    done += 1;

    Ok(done)
}

/// Synchronizes GRUB's EAC `BootNext` entry to match the installed GRUB version (ONLY when EAC is
/// installed):
/// - On GRUB 2.16+ (`efibootnext.mod` present): removes any legacy `bootnext-eac.efi` trampoline,
///   ensures `/etc/grub.d/42_norse_eac_bootnext` is in native `efibootnext` mode, and optionally runs
///   `update-grub`.
/// - On GRUB < 2.16 (`2.12`/`2.14`): builds and stages `/boot/efi/EFI/norse-eac/bootnext-eac.efi`
///   (`EfiResetCold` PE32+ trampoline), signs it via `sbctl` (or MOK) when Secure Boot is enabled
///   without ever touching `/EFI/cachyos-eac/`, and writes the adaptive `42_norse_eac_bootnext`.
fn sync_eac_grub_bootnext_for_version(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    eac_bootnum_override: Option<&str>,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
    run_update_grub: bool,
) -> usize {
    if !eac::is_eac_installed_on_root(sysroot) {
        return 0;
    }

    let resolved_bootnum = eac_bootnum_override.map(ToOwned::to_owned).or_else(|| {
        let esp_info = resolve_esp_partition_info(sysroot, runner);
        runner
            .run(&sanitize_cmd(
                Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v"),
            ))
            .ok()
            .filter(|o| o.success())
            .and_then(|o| {
                eac::find_eac_bootnum_for_esp(
                    &o.stdout_text(),
                    esp_info.as_ref().and_then(|e| e.partuuid.as_deref()),
                )
            })
    });
    let Some(num) = resolved_bootnum.as_deref() else {
        return 0;
    };

    let mut done = 0usize;
    let has_native_216 = sysroot.path(eac::GRUB_EFIBOOTNEXT_MOD_PATH).is_file()
        || matches!(
            eac::audit_eac_grub_bootnext(sysroot),
            eac::EacGrubBootnextAudit::NativeGrub216Ready { .. }
                | eac::EacGrubBootnextAudit::NeedsUpgradeToNativeGrub216 { .. }
        );

    let profile = distro::DistroProfile::detect(sysroot);
    let esp_rel = resolve_eac_esp_root_rel(sysroot);
    let trampoline_host = sysroot.path(esp_rel).join(eac::EAC_TRAMPOLINE_ESP_REL);
    let mut changed = false;

    if has_native_216 {
        if trampoline_host.is_file() && fs::remove_file(&trampoline_host).is_ok() {
            if let Some(parent) = trampoline_host.parent() {
                let _ = fs::remove_dir(parent);
            }
            done += 1;
            changed = true;
        }
    } else if let Ok(trampoline_bytes) = eac::build_bootnext_trampoline_efi(num) {
        let current_num = fs::read(&trampoline_host)
            .ok()
            .as_deref()
            .and_then(eac::inspect_bootnext_trampoline_bootnum);
        if current_num.as_deref() != Some(num)
            && let Some(parent) = trampoline_host.parent()
            && fs::create_dir_all(parent).is_ok()
            && write_atomic_file_0644(parent, &trampoline_host, &trampoline_bytes).is_ok()
        {
            done += 1;
            changed = true;
            // Sign our local trampoline (NEVER anything under /EFI/cachyos-eac/) if Secure Boot is on.
            if secureboot::secure_boot(sysroot) == SecureBoot::Enabled {
                let tramp_str = trampoline_host.to_string_lossy().into_owned();
                if let Some(sbctl_bin) = resolve_sbctl_bin(sysroot) {
                    if run_sanitized_step(
                        runner,
                        Cmd::new(sbctl_bin).args(["sign", tramp_str.as_str()]),
                        StepId(*step_idx),
                        Step::Apt { packages: 0 },
                        sink,
                    )
                    .is_ok()
                    {
                        *step_idx += 1;
                        done += 1;
                    }
                } else if let Some(keypair) = secureboot::discover_keypair(sysroot)
                    && let Ok(pem_keys) = secureboot::resolve_pem_cert(sysroot, &keypair)
                    && ensure_mok_pem_from_der(sysroot, runner, &pem_keys)
                {
                    let mok_key = sysroot.path(&pem_keys.key);
                    let mok_pem = sysroot.path(&pem_keys.cert_pem);
                    if mok_key.is_file()
                        && mok_pem.is_file()
                        && run_sanitized_step(
                            runner,
                            Cmd::new(helper_dispatch::SBSIGN_BIN).args([
                                "--key",
                                &mok_key.to_string_lossy(),
                                "--cert",
                                &mok_pem.to_string_lossy(),
                                "--output",
                                tramp_str.as_str(),
                                tramp_str.as_str(),
                            ]),
                            StepId(*step_idx),
                            Step::Apt { packages: 0 },
                            sink,
                        )
                        .is_ok()
                    {
                        *step_idx += 1;
                        done += 1;
                    }
                }
            }
        }
    }

    if let Ok(grub_bn_script) = eac::render_grub_eac_bootnext_script_for_distro(profile.kind, num) {
        let script_host = sysroot.path(eac::EAC_GRUB_BOOTNEXT_SCRIPT_PATH);
        let existing_script = fs::read_to_string(&script_host).ok();
        if existing_script.as_deref() != Some(grub_bn_script.as_str())
            && let Some(parent) = script_host.parent()
        {
            let _ = fs::create_dir_all(parent);
            if write_atomic_file_0644(parent, &script_host, grub_bn_script.as_bytes()).is_ok() {
                let _ = fs::set_permissions(&script_host, fs::Permissions::from_mode(0o755));
                done += 1;
                changed = true;
            }
        }
    }

    if run_update_grub
        && changed
        && run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::UPDATE_GRUB_BIN),
            StepId(*step_idx),
            Step::Apt { packages: 0 },
            sink,
        )
        .is_ok()
    {
        *step_idx += 1;
        done += 1;
    }

    done
}

/// RustGuard post-upgrade self-heal: when EAC is installed and GRUB either upgraded to 2.16+
/// (`efibootnext.mod` now present) or needs trampoline repair on GRUB < 2.16, automatically
/// reconciles `/boot/efi/EFI/norse-eac/bootnext-eac.efi`, `/etc/grub.d/42_norse_eac_bootnext`,
/// and `grub.cfg`. Zero-op whenever EAC is absent or already healthy.
fn auto_repair_eac_grub_bootnext_if_needed(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
) -> usize {
    use debian_update_core::{distro, shield};

    if sysroot.base() == Path::new("/") || distro::has_os_identity(sysroot) {
        let profile = distro::DistroProfile::detect(sysroot);
        let eac_allowed = if profile.init.is_systemd() {
            !shield::evaluate_shield::<shield::EacSystemdSetupWrite>(&profile).is_blocked()
        } else {
            !shield::evaluate_shield::<shield::EacNonSystemdAdapterWrite>(&profile).is_blocked()
        };
        if !eac_allowed
            || shield::evaluate_shield::<shield::GrubConfigAndHookWrite>(&profile).is_blocked()
        {
            return 0;
        }
    }

    match eac::audit_eac_grub_bootnext(sysroot) {
        eac::EacGrubBootnextAudit::NeedsUpgradeToNativeGrub216 { .. }
        | eac::EacGrubBootnextAudit::NeedsTrampolineRepair { .. } => {
            sync_eac_grub_bootnext_for_version(sysroot, runner, None, sink, step_idx, true)
        }
        eac::EacGrubBootnextAudit::NotApplicable
        | eac::EacGrubBootnextAudit::NativeGrub216Ready { .. }
        | eac::EacGrubBootnextAudit::TrampolineReady { .. } => 0,
    }
}

fn resolve_esp_partition_info(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
) -> Option<eac::EspPartitionInfo> {
    let esp_mount = sysroot.path(resolve_eac_esp_root_rel(sysroot));
    let esp_mount_str = esp_mount.to_string_lossy().into_owned();
    let findmnt_out = runner
        .run(&sanitize_cmd(
            Cmd::new(helper_dispatch::FINDMNT_BIN).args([
                "-nr",
                "-o",
                "SOURCE",
                "--target",
                esp_mount_str.as_str(),
            ]),
        ))
        .ok()
        .filter(|o| o.success())?;
    let raw_src = findmnt_out.stdout_text();
    let esp_dev = raw_src
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .map(|s| s.split('[').next().unwrap_or(s))?;
    if !esp_dev.starts_with("/dev/") || esp_dev.contains(char::is_whitespace) {
        return None;
    }
    let lsblk_out = runner
        .run(&sanitize_cmd(Cmd::new(disks::LSBLK_BIN).args([
            "-nr",
            "-o",
            "PKNAME,PARTN,PARTUUID",
            esp_dev,
        ])))
        .ok()
        .filter(|o| o.success())?;
    eac::parse_lsblk_esp_info(&lsblk_out.stdout_text())
}

fn build_eac_efibootmgr_create_cmd(
    esp: &eac::EspPartitionInfo,
    kind: distro::DistroKind,
) -> Cmd {
    Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args([
        "--create-only",
        "--disk",
        esp.disk.as_str(),
        "--part",
        esp.part.as_str(),
        "--label",
        eac::eac_uefi_label_for_distro(kind),
        "--loader",
        r"\EFI\cachyos-eac\systemd-bootx64.efi",
    ])
}

fn execute_eac_boot_next(
    reboot: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    if !sysroot.path("/sys/firmware/efi").exists() {
        return finish_error(
            sink,
            0,
            "System is not booted in UEFI mode (/sys/firmware/efi absent); cannot arm BootNext.".to_owned(),
        );
    }

    let profile = distro::DistroProfile::detect(sysroot);
    let esp_root = sysroot.path(resolve_eac_esp_root_rel(sysroot));
    // Verify CachyOS EAC signature on staged systemd-bootx64.efi before touching UEFI NVRAM.
    let ca_cert = sysroot.path("/usr/share/norse-eac/cachyos-eac-ca.crt");
    let staged_efi = esp_root.join("EFI/cachyos-eac/systemd-bootx64.efi");
    let staged_entry = esp_root.join("loader/entries/cachyos-eac.conf");
    if ca_cert.is_file() && staged_efi.is_file() {
        let cert_str = ca_cert.to_string_lossy().into_owned();
        let efi_str = staged_efi.to_string_lossy().into_owned();
        if let Ok(ver) = runner.run(&sanitize_cmd(
            Cmd::new(SBVERIFY_BIN).args(["--cert", cert_str.as_str(), efi_str.as_str()]),
        )) && !ver.success()
        {
            return finish_error(
                sink,
                0,
                "Staged /boot/efi/EFI/cachyos-eac/systemd-bootx64.efi failed CachyOS EAC CA signature verification.".to_owned(),
            );
        }
    }

    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let esp_partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());

    let efiboot_out = match runner.run(&sanitize_cmd(
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v"),
    )) {
        Ok(o) if o.success() => o.stdout_text(),
        Ok(o) => {
            return finish_error(
                sink,
                0,
                format!("efibootmgr -v failed: {}", o.stderr_text().trim()),
            );
        }
        Err(err) => return finish_error(sink, 0, format!("failed to run efibootmgr -v: {err}")),
    };

    let mut done = 0usize;
    let mut step_idx = 1u32;

    let mut bootnum = eac::find_eac_bootnum_for_esp(&efiboot_out, esp_partuuid);

    // Self-heal if the EAC ESP files are staged and verified, but UEFI NVRAM lost our entry
    // (for example after a motherboard BIOS update or on a multiboot host whose ESP wasn't registered yet).
    if bootnum.is_none()
        && staged_efi.is_file()
        && staged_entry.is_file()
        && let Some(esp) = esp_info.as_ref()
    {
        if let Err(err) = run_sanitized_step(
            runner,
            build_eac_efibootmgr_create_cmd(esp, profile.kind),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;

        if let Ok(refreshed) = runner.run(&sanitize_cmd(
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v"),
        )) && refreshed.success()
        {
            bootnum = eac::find_eac_bootnum_for_esp(&refreshed.stdout_text(), esp_partuuid);
        }
    }

    let Some(bootnum) = bootnum else {
        return finish_error(
            sink,
            done,
            "Debian CachyOS EAC UEFI boot entry not found for /boot/efi in efibootmgr -v; run EAC setup first.".to_owned(),
        );
    };

    let bootnext_cmd =
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--quiet", "--bootnext", bootnum.as_str()]);
    if let Err(err) = run_sanitized_step(
        runner,
        bootnext_cmd,
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    if reboot {
        let reboot_cmd = helper_dispatch::resolve_eac_reboot_cmd(sysroot);
        if let Err(err) = run_sanitized_step(
            runner,
            reboot_cmd,
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            // Safety invariant: never leave UEFI BootNext armed if reboot failed or was inhibited.
            let _ = runner.run(&sanitize_cmd(
                Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--quiet", "--delete-bootnext"]),
            ));
            return finish_error(sink, done, err);
        }
        done += 1;
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_eac_rollback(
    restore_grub_shim: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    if let Some(running) = kernel::running(sysroot)
        && eac::is_eac_kernel_release(&running.release)
    {
        return finish_error(
            sink,
            0,
            "Cannot remove EAC setup while booted into the CachyOS EAC kernel. Reboot into a regular kernel first.".to_owned(),
        );
    }
    let profile = distro::DistroProfile::detect(sysroot);
    if restore_grub_shim
        && (profile.boot_governance == distro::BootGovernance::UbuntuCanonicalShim
            || profile.kind.is_ubuntu_family())
    {
        return finish_error(
            sink,
            0,
            format!(
                "Refusing Debian grub-install --bootloader-id=debian on {} to protect EFI/ubuntu/shimx64.efi.",
                profile.kind.display_name()
            ),
        );
    }

    let mut eac_releases: BTreeSet<String> = kernel::installed(sysroot)
        .unwrap_or_default()
        .into_iter()
        .map(|k| k.release)
        .filter(|r| eac::is_eac_kernel_release(r))
        .collect();
    for mod_base in ["/usr/lib/modules", "/lib/modules"] {
        if let Ok(rd) = fs::read_dir(sysroot.path(mod_base)) {
            for ent in rd.flatten() {
                if let Some(name) = ent.file_name().to_str()
                    && eac::is_eac_kernel_release(name)
                    && grub::validate_kernel_rel(name).is_ok()
                {
                    eac_releases.insert(name.to_owned());
                }
            }
        }
    }

    let esp_root = sysroot.path(resolve_eac_esp_root_rel(sysroot));
    let _ = fs::remove_dir_all(esp_root.join("EFI/cachyos-eac"));
    let _ = fs::remove_file(esp_root.join("loader/entries/cachyos-eac.conf"));
    if let Some(mid) = eac::read_machine_id(sysroot) {
        let _ = fs::remove_dir_all(esp_root.join(mid).join("linux-cachyos-eac"));
    }
    let _ = fs::remove_file(sysroot.path(eac::EAC_INITRAMFS_HOOK_PATH));
    let _ = fs::remove_file(sysroot.path(eac::EAC_GRUB_ORDER_DROPIN_PATH));
    let _ = fs::remove_file(sysroot.path(eac::EAC_GRUB_BOOTNEXT_SCRIPT_PATH));
    let _ = fs::remove_file(esp_root.join(eac::EAC_TRAMPOLINE_ESP_REL));
    let _ = fs::remove_dir(esp_root.join("EFI/norse-eac"));

    // Cleanly stop and remove the non-systemd EAC socket adapter if present.
    if sysroot.path(eac::NORSE_EAC_SYSVINIT_PATH).exists()
        || sysroot.path(eac::NORSE_EAC_LIBEXEC_DIR).exists()
    {
        let _ = runner.run(&sanitize_cmd(
            Cmd::new(helper_dispatch::SERVICE_BIN).args(["norse-eac-service", "stop"]),
        ));
        let _ = runner.run(&sanitize_cmd(
            Cmd::new(helper_dispatch::UPDATE_RC_D_BIN).args(["-f", "norse-eac-service", "remove"]),
        ));
        let _ = fs::remove_file(sysroot.path(eac::NORSE_EAC_SYSVINIT_PATH));
        let _ = fs::remove_dir_all(sysroot.path(eac::NORSE_EAC_LIBEXEC_DIR));
    }

    let mut done = 0usize;
    let mut step_idx = 1u32;

    let esp_partuuid = resolve_esp_partition_info(sysroot, runner).and_then(|e| e.partuuid);
    if let Ok(out) = runner.run(&sanitize_cmd(
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v"),
    )) && out.success()
        && let Some(bootnum) =
            eac::find_eac_bootnum_for_esp(&out.stdout_text(), esp_partuuid.as_deref())
    {
        let del_cmd = Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args([
            "--quiet",
            "--delete-bootnum",
            "--bootnum",
            bootnum.as_str(),
        ]);
        if let Err(err) = run_sanitized_step(
            runner,
            del_cmd,
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    // Purge all installed CachyOS EAC kernel/runtime .deb packages cleanly across distros.
    let installed_pkgs = dpkg::installed(runner).unwrap_or_default();
    let mut to_purge: Vec<String> = installed_pkgs
        .iter()
        .filter(|p| {
            p.is_installed()
                && (p.name == cachyos_mirror::NORSE_EAC_RUNTIME_DEB_NAME
                    || eac::is_eac_kernel_release(&p.name))
        })
        .map(|p| p.name.clone())
        .collect();
    to_purge.sort();
    to_purge.dedup();
    for pkg in &to_purge {
        if let Some(rel) = pkg.strip_prefix("linux-image-")
            && eac::is_eac_kernel_release(rel)
        {
            eac_releases.insert(rel.to_owned());
            if let Some(base_rel) = rel.strip_suffix("-norse") {
                eac_releases.insert(base_rel.to_owned());
            }
        }
    }
    if !to_purge.is_empty() {
        let purge_cmd = Cmd::new(apt::APT_GET)
            .args([
                "purge",
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "--",
            ])
            .args(to_purge.iter().cloned())
            .env("DEBIAN_FRONTEND", "noninteractive");
        if let Err(err) = run_sanitized_step(
            runner,
            purge_cmd,
            StepId(step_idx),
            Step::Apt {
                packages: to_purge.len(),
            },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    for eac_rel in &eac_releases {
        for orphan in [
            format!("/boot/initrd.img-{eac_rel}"),
            format!("/boot/initrd.img-{eac_rel}.bak"),
            format!("/boot/vmlinuz-{eac_rel}.old"),
        ] {
            let p = sysroot.path(&orphan);
            if p.is_file() {
                let _ = fs::remove_file(&p);
            }
        }
        for mod_base in ["/usr/lib/modules", "/lib/modules"] {
            let mod_dir = sysroot.path(format!("{mod_base}/{eac_rel}"));
            if mod_dir.is_dir() {
                for sub in ["updates/dkms", "updates", "extramodules"] {
                    let _ = fs::remove_dir(mod_dir.join(sub));
                }
                let _ = fs::remove_dir(&mod_dir);
            }
        }
    }

    sync_grub_kernel_priority(sysroot);
    if sysroot.path(helper_dispatch::UPDATE_GRUB_BIN).is_file() {
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::UPDATE_GRUB_BIN),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    if restore_grub_shim {
        let grub_cmd = Cmd::new(GRUB_INSTALL_BIN).args([
            "--target=x86_64-efi",
            "--efi-directory=/boot/efi",
            "--bootloader-id=debian",
            "--uefi-secure-boot",
            "--no-nvram",
        ]);
        if let Err(err) = run_sanitized_step(
            runner,
            grub_cmd,
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_kernel_remove(
    release: &str,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    // 1. Hard safety veto: NEVER remove the currently running kernel.
    if let Some(running) = kernel::running(sysroot)
        && running.release == release
    {
        return finish_error(
            sink,
            0,
            format!("Refusing to remove the currently running kernel release {release}."),
        );
    }

    let mut done = 0usize;
    let mut step_idx = 1u32;

    // 2. Remove any DKMS-built NVIDIA module for this specific kernel release only (never removing
    // the shared DKMS source tree or modules built for other kernels).
    let dkms_dir = sysroot.path(format!("/usr/lib/modules/{release}/updates/dkms"));
    if dkms_dir.is_dir()
        && let Some(nv_ver) = discover_dkms_nvidia_version(sysroot)
    {
        let _ = runner.run(&sanitize_cmd(Cmd::new(DKMS_BIN).args([
            "remove",
            "-m",
            "nvidia",
            "-v",
            nv_ver.as_str(),
            "-k",
            release,
        ])));
    }

    // 3. Resolve exact installed package set for this single kernel release (image + headers +
    // per-kernel CachyOS prebuilt NVIDIA module). Never touches shared userspace or DKMS source.
    let candidates = cachyos::kernel_packages_for_release(release);
    let installed_pkgs = dpkg::installed(runner).unwrap_or_default();
    let mut to_purge: Vec<String> = candidates
        .iter()
        .filter(|cand| {
            installed_pkgs
                .iter()
                .any(|p| p.is_installed() && &p.name == *cand)
        })
        .cloned()
        .collect();
    if to_purge.is_empty() {
        if release.to_ascii_lowercase().contains("cachyos")
            && let Ok(img) = cachyos::image_package_name(release)
        {
            to_purge.push(img);
        } else {
            to_purge.push(format!("linux-image-{release}"));
        }
    }

    let purge_cmd = Cmd::new(apt::APT_GET)
        .args([
            "purge",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "--",
        ])
        .args(to_purge.iter().cloned())
        .env("DEBIAN_FRONTEND", "noninteractive");
    if let Err(err) = run_sanitized_step(
        runner,
        purge_cmd,
        StepId(step_idx),
        Step::Apt {
            packages: to_purge.len(),
        },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    // 4. Clean up orphaned initramfs artifacts and empty module directories left behind on /boot
    // or /usr/lib/modules/<release>.
    for orphan in [
        format!("/boot/initrd.img-{release}"),
        format!("/boot/initrd.img-{release}.bak"),
        format!("/boot/vmlinuz-{release}.old"),
    ] {
        let p = sysroot.path(&orphan);
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
    for mod_base in ["/usr/lib/modules", "/lib/modules"] {
        let mod_dir = sysroot.path(format!("{mod_base}/{release}"));
        if mod_dir.is_dir() {
            for sub in ["updates/dkms", "updates", "extramodules"] {
                let _ = fs::remove_dir(mod_dir.join(sub));
            }
            let _ = fs::remove_dir(&mod_dir);
        }
    }

    // 5. Update GRUB_TOP_LEVEL priority drop-in and refresh GRUB menu if update-grub is present.
    sync_grub_kernel_priority(sysroot);
    if sysroot.path(helper_dispatch::UPDATE_GRUB_BIN).is_file() {
        let _ = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::UPDATE_GRUB_BIN),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        );
        done += 1;
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn resolve_desktop_owner_ugid(sysroot: &SysRoot, config: &ExecConfig) -> (u32, u32) {
    let uid = pkexec_caller_uid()
        .filter(|u| (disks::MIN_USER_ID..=disks::MAX_USER_ID).contains(u))
        .or_else(|| {
            (disks::MIN_USER_ID..=disks::MAX_USER_ID)
                .contains(&config.expected_uid)
                .then_some(config.expected_uid)
        })
        .unwrap_or(disks::MIN_USER_ID);

    let mut gid = uid;
    if let Ok(passwd) = fs::read_to_string(sysroot.path("/etc/passwd")) {
        for line in passwd.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = trimmed.split(':').collect();
            if fields.len() >= 4
                && fields[2].parse::<u32>().ok() == Some(uid)
                && let Ok(parsed_gid) = fields[3].parse::<u32>()
                && (disks::MIN_USER_ID..=disks::MAX_USER_ID).contains(&parsed_gid)
            {
                gid = parsed_gid;
                break;
            }
        }
    }
    (uid, gid)
}

#[allow(clippy::too_many_arguments)]
fn resolve_disk_mount_options(
    fs: disks::SupportedFs,
    preset: &str,
    timeout_secs: u8,
    mount_point: &Path,
    custom_options: Option<&str>,
    owner_uid: u32,
    owner_gid: u32,
) -> Result<String, String> {
    if let Some(raw) = custom_options {
        return disks::validate_and_finalize_mount_options(raw, fs, timeout_secs)
            .map_err(|e| e.to_string());
    }
    if preset == "auto" {
        let default_name = mount_point.file_name().and_then(|s| s.to_str());
        return disks::detect_default_mount_options(
            fs,
            timeout_secs,
            owner_uid,
            owner_gid,
            true,
            default_name,
        )
        .map_err(|e| e.to_string());
    }
    let parsed_preset = disks::MountPreset::parse(preset).ok_or_else(|| {
        format!("unsupported disk mount preset: {preset:?}")
    })?;
    disks::render_mount_options(
        parsed_preset,
        fs,
        timeout_secs,
        false,
        fs == disks::SupportedFs::Btrfs,
        None,
        Some(owner_uid),
        Some(owner_gid),
    )
    .map_err(|e| e.to_string())
}

fn read_fstab_bounded(sysroot: &SysRoot) -> Result<Option<String>, String> {
    let etc_host = sysroot.path("/etc");
    match fs::symlink_metadata(&etc_host) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("refusing symlink directory at /etc".to_owned());
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err("expected real directory at /etc".to_owned());
        }
        Ok(_) => {}
        Err(err) => return Err(format!("cannot inspect /etc: {err}")),
    }

    let fstab_host = sysroot.path(helper_dispatch::FSTAB_PATH);
    let meta = match fs::symlink_metadata(&fstab_host) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "cannot inspect {}: {err}",
                helper_dispatch::FSTAB_PATH
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink at {}", helper_dispatch::FSTAB_PATH));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "expected regular file at {}",
            helper_dispatch::FSTAB_PATH
        ));
    }
    if meta.len() > MAX_FSTAB_BYTES {
        return Err(format!(
            "{} exceeds maximum allowed size ({} > {MAX_FSTAB_BYTES} bytes)",
            helper_dispatch::FSTAB_PATH,
            meta.len()
        ));
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(LINUX_O_NOFOLLOW)
        .open(&fstab_host)
        .map_err(|e| format!("failed to open {}: {e}", helper_dispatch::FSTAB_PATH))?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_FSTAB_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read {}: {e}", helper_dispatch::FSTAB_PATH))?;
    if bytes.len() as u64 > MAX_FSTAB_BYTES {
        return Err(format!(
            "{} exceeds maximum allowed size ({MAX_FSTAB_BYTES} bytes)",
            helper_dispatch::FSTAB_PATH
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("{} is not valid UTF-8", helper_dispatch::FSTAB_PATH))?;
    Ok(Some(text))
}

fn write_staged_fstab(etc_dir: &Path, content: &[u8]) -> Result<PathBuf, String> {
    let seq = STAGE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let staged_path = etc_dir.join(format!(".fstab.norse-tmp.{}.{seq}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(LINUX_O_NOFOLLOW)
        .mode(0o644)
        .open(&staged_path)
        .map_err(|e| format!("failed to create staged fstab {}: {e}", staged_path.display()))?;
    if let Err(e) = file.write_all(content) {
        let _ = fs::remove_file(&staged_path);
        return Err(format!(
            "failed to write staged fstab {}: {e}",
            staged_path.display()
        ));
    }
    if let Err(e) = file.sync_all() {
        let _ = fs::remove_file(&staged_path);
        return Err(format!(
            "failed to sync staged fstab {}: {e}",
            staged_path.display()
        ));
    }
    drop(file);
    if let Err(e) = fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o644)) {
        let _ = fs::remove_file(&staged_path);
        return Err(format!(
            "failed to set mode 0644 on staged fstab {}: {e}",
            staged_path.display()
        ));
    }
    Ok(staged_path)
}

fn backup_fstab(etc_dir: &Path, backup_host: &Path, existing_bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(backup_host)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink backup file at {}",
            helper_dispatch::FSTAB_BACKUP_PATH
        ));
    }
    let tmp = write_staged_fstab(etc_dir, existing_bytes)?;
    if let Err(e) = fs::rename(&tmp, backup_host) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "failed to write fstab backup {}: {e}",
            backup_host.display()
        ));
    }
    Ok(())
}

fn restore_fstab_from_backup(
    etc_dir: &Path,
    fstab_host: &Path,
    backup_host: &Path,
    fstab_existed: bool,
) -> Result<(), String> {
    if fstab_existed {
        let bytes = fs::read(backup_host).map_err(|e| {
            format!(
                "failed to read fstab backup {}: {e}",
                backup_host.display()
            )
        })?;
        let tmp = write_staged_fstab(etc_dir, &bytes)?;
        if let Err(e) = fs::rename(&tmp, fstab_host) {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "failed to restore {} from backup: {e}",
                fstab_host.display()
            ));
        }
        Ok(())
    } else {
        match fs::remove_file(fstab_host) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("failed to remove {}: {e}", fstab_host.display())),
        }
    }
}

fn ensure_mount_point_dir(sysroot: &SysRoot, mount_point: &Path) -> Result<bool, String> {
    let mut rel = PathBuf::new();
    let mut created_target = false;
    let components: Vec<_> = mount_point
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let last_idx = components.len().saturating_sub(1);

    for (idx, seg) in components.into_iter().enumerate() {
        rel.push(seg);
        let host_cur = sysroot.path(Path::new("/").join(&rel));
        match fs::symlink_metadata(&host_cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing symlink component in mount point path: /{}",
                    rel.display()
                ));
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(format!(
                    "mount point path component /{} exists and is not a directory",
                    rel.display()
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&host_cur).map_err(|e| {
                    format!("failed to create directory /{}: {e}", rel.display())
                })?;
                fs::set_permissions(&host_cur, fs::Permissions::from_mode(0o755)).map_err(|e| {
                    format!(
                        "failed to set mode 0755 on directory /{}: {e}",
                        rel.display()
                    )
                })?;
                if idx == last_idx {
                    created_target = true;
                }
            }
            Err(err) => {
                return Err(format!("cannot inspect /{}: {err}", rel.display()));
            }
        }
    }
    Ok(created_target)
}

fn is_mount_point_active(sysroot: &SysRoot, mount_point: &str) -> bool {
    let Ok(text) = fs::read_to_string(sysroot.path("/proc/self/mountinfo")) else {
        return false;
    };
    disks::parse_mountinfo(&text)
        .iter()
        .any(|m| m.mount_point == Path::new(mount_point))
}

#[allow(clippy::too_many_arguments)]
fn execute_disk_mount_add(
    identify_as: &str,
    uuid: &str,
    fs_type: &str,
    mount_point: &Path,
    preset: &str,
    timeout_secs: u8,
    custom_mount_options: Option<&str>,
    passno: u8,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    config: &ExecConfig,
    sink: &mut RecordingSink,
) -> RunResult {
    let Some(id_kind) = disks::DeviceIdKind::parse(identify_as) else {
        return finish_error(sink, 0, format!("invalid identify_as kind: {identify_as:?}"));
    };
    let Some(parsed_fs) = disks::SupportedFs::parse(fs_type) else {
        return finish_error(sink, 0, format!("unsupported filesystem type: {fs_type:?}"));
    };
    let (owner_uid, owner_gid) = resolve_desktop_owner_ugid(sysroot, config);
    let mp_str = mount_point.to_string_lossy().into_owned();
    let opts = match resolve_disk_mount_options(
        parsed_fs,
        preset,
        timeout_secs,
        mount_point,
        custom_mount_options,
        owner_uid,
        owner_gid,
    ) {
        Ok(o) => o,
        Err(err) => return finish_error(sink, 0, err),
    };

    let prior_opt = match read_fstab_bounded(sysroot) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, 0, err),
    };
    let fstab_existed = prior_opt.is_some();
    let existing = prior_opt.as_deref().unwrap_or("");

    let is_systemd = debian_update_core::distro::effective_systemd(sysroot);
    let init_for_opts = if is_systemd {
        debian_update_core::distro::InitKind::Systemd
    } else {
        debian_update_core::distro::detect_init_kind(sysroot)
    };
    let (updated, prev_managed_mounts) = match disks::upsert_managed_fstab_stanza_for_init(
        existing,
        id_kind,
        uuid,
        mount_point,
        parsed_fs,
        &opts,
        timeout_secs,
        passno,
        init_for_opts,
    ) {
        Ok(res) => res,
        Err(err) => return finish_error(sink, 0, err.to_string()),
    };

    // 1. Create mount point directory (0755) refusing any symlink component BEFORE findmnt --verify
    //    so util-linux findmnt --verify sees the target directory exists.
    let created_mp = match ensure_mount_point_dir(sysroot, mount_point) {
        Ok(created) => created,
        Err(err) => return finish_error(sink, 0, err),
    };

    let etc_dir = sysroot.path("/etc");
    let fstab_host = sysroot.path(helper_dispatch::FSTAB_PATH);
    let backup_host = sysroot.path(helper_dispatch::FSTAB_BACKUP_PATH);

    // 2. Stage updated fstab and verify offline with findmnt --verify --tab-file <staged> <mp_str>.
    let staged_path = match write_staged_fstab(&etc_dir, updated.as_bytes()) {
        Ok(p) => p,
        Err(err) => {
            if created_mp {
                let _ = fs::remove_dir(sysroot.path(mount_point));
            }
            return finish_error(sink, 0, err);
        }
    };
    let staged_str = staged_path.to_string_lossy().into_owned();
    let verify_cmd = Cmd::new(helper_dispatch::FINDMNT_BIN).args([
        "--verify",
        "--tab-file",
        staged_str.as_str(),
        mp_str.as_str(),
    ]);
    if let Err(err) = run_sanitized_step(
        runner,
        verify_cmd,
        StepId(1),
        Step::Apt { packages: 0 },
        sink,
    ) {
        let _ = fs::remove_file(&staged_path);
        if created_mp {
            let _ = fs::remove_dir(sysroot.path(mount_point));
        }
        return finish_error(
            sink,
            0,
            format!("staged /etc/fstab failed findmnt --verify: {err}"),
        );
    }

    // 3. Back up live /etc/fstab and atomically replace it with the verified staged file.
    if fstab_existed
        && let Err(err) = backup_fstab(&etc_dir, &backup_host, existing.as_bytes())
    {
        let _ = fs::remove_file(&staged_path);
        if created_mp {
            let _ = fs::remove_dir(sysroot.path(mount_point));
        }
        return finish_error(sink, 1, err);
    }
    if let Err(err) = fs::rename(&staged_path, &fstab_host) {
        let _ = fs::remove_file(&staged_path);
        if created_mp {
            let _ = fs::remove_dir(sysroot.path(mount_point));
        }
        return finish_error(
            sink,
            1,
            format!("failed to atomically replace /etc/fstab: {err}"),
        );
    }

    // 4. Unmount any old managed mountpoint if the mountpoint changed, or unmount/remount in place
    //    if the target mountpoint is already active.
    for old_mp in &prev_managed_mounts {
        if old_mp != mount_point {
            let old_str = old_mp.to_string_lossy().into_owned();
            if is_mount_point_active(sysroot, &old_str) {
                let _ = runner.run(&sanitize_cmd(
                    Cmd::new(helper_dispatch::UMOUNT_BIN).args(["--", old_str.as_str()]),
                ));
            }
        }
    }

    let mut remount_in_place = false;
    if is_mount_point_active(sysroot, &mp_str) {
        let umount_res = runner.run(&sanitize_cmd(
            Cmd::new(helper_dispatch::UMOUNT_BIN).args(["--", mp_str.as_str()]),
        ));
        if !umount_res.is_ok_and(|o| o.success()) {
            remount_in_place = true;
        }
    }

    // 5. Reload systemd units (only on systemd hosts) and live-mount the target, rolling back
    //    `/etc/fstab` on any failure. On non-systemd hosts (MX 25 SysVinit, Devuan, OpenRC, runit),
    //    skip `systemctl daemon-reload` so `/etc/fstab` is never falsely rolled back.
    let reload_res = if is_systemd {
        run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::SYSTEMCTL_BIN).arg("daemon-reload"),
            StepId(2),
            Step::Apt { packages: 0 },
            sink,
        )
    } else {
        Ok(())
    };
    let mount_cmd = if remount_in_place {
        Cmd::new(helper_dispatch::MOUNT_BIN).args(["-o", "remount", mp_str.as_str()])
    } else {
        Cmd::new(helper_dispatch::MOUNT_BIN).arg(mp_str.as_str())
    };
    let mount_step_id = if is_systemd { StepId(3) } else { StepId(2) };
    let failure_reason = match reload_res {
        Err(err) => Some(format!("systemctl daemon-reload failed: {err}")),
        Ok(()) => match run_sanitized_step(
            runner,
            mount_cmd,
            mount_step_id,
            Step::Apt { packages: 0 },
            sink,
        ) {
            Ok(()) => None,
            Err(err) => Some(format!("mount {mp_str} failed: {err}")),
        },
    };

    if let Some(reason) = failure_reason {
        let mut rb_notes = Vec::new();
        if let Err(rb_err) =
            restore_fstab_from_backup(&etc_dir, &fstab_host, &backup_host, fstab_existed)
        {
            rb_notes.push(format!("fstab restore failed: {rb_err}"));
        } else if is_systemd {
            let _ = runner.run(&sanitize_cmd(
                Cmd::new(helper_dispatch::SYSTEMCTL_BIN).arg("daemon-reload"),
            ));
        }
        if created_mp {
            let _ = fs::remove_dir(sysroot.path(mount_point));
        }
        let msg = if rb_notes.is_empty() {
            format!("{reason}; rolled back /etc/fstab from backup")
        } else {
            format!("{reason}; rollback issues: {}", rb_notes.join("; "))
        };
        return finish_error(sink, 1, msg);
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done: if is_systemd { 3 } else { 2 },
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_disk_mount_remove(
    identify_as: &str,
    uuid: &str,
    mount_point: &Path,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let Some(id_kind) = disks::DeviceIdKind::parse(identify_as) else {
        return finish_error(sink, 0, format!("invalid identify_as kind: {identify_as:?}"));
    };
    let mp_str = mount_point.to_string_lossy().into_owned();
    let existing = match read_fstab_bounded(sysroot) {
        Ok(Some(text)) => text,
        Ok(None) => {
            return finish_error(
                sink,
                0,
                "Cannot remove managed mount: /etc/fstab does not exist.".to_owned(),
            );
        }
        Err(err) => return finish_error(sink, 0, err),
    };

    let updated = match disks::remove_managed_fstab_stanza(
        &existing,
        Some(id_kind),
        Some(uuid),
        mount_point,
    ) {
        Ok(u) => u,
        Err(_) => {
            return finish_error(
                sink,
                0,
                format!(
                    "Refusing to remove unmanaged or missing /etc/fstab entry for {} at {mp_str} (only entries tagged '{}' may be removed).",
                    id_kind.format_fstab_spec(uuid),
                    disks::FSTAB_GENERATED_MARKER
                ),
            );
        }
    };

    let mut step_idx = 1u32;
    let mut done = 0usize;

    // 1. Unmount first if currently mounted.
    if is_mount_point_active(sysroot, &mp_str) {
        let umount_cmd = Cmd::new(helper_dispatch::UMOUNT_BIN).args(["--", mp_str.as_str()]);
        if let Err(err) = run_sanitized_step(
            runner,
            umount_cmd,
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(
                sink,
                done,
                format!("failed to unmount {mp_str} before updating /etc/fstab: {err}"),
            );
        }
        step_idx += 1;
        done += 1;
    }

    // 2. Stage updated fstab and verify offline with findmnt --verify --tab-file.
    let etc_dir = sysroot.path("/etc");
    let fstab_host = sysroot.path(helper_dispatch::FSTAB_PATH);
    let backup_host = sysroot.path(helper_dispatch::FSTAB_BACKUP_PATH);

    let staged_path = match write_staged_fstab(&etc_dir, updated.as_bytes()) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, done, err),
    };
    let staged_str = staged_path.to_string_lossy().into_owned();
    let verify_cmd = Cmd::new(helper_dispatch::FINDMNT_BIN).args([
        "--verify",
        "--tab-file",
        staged_str.as_str(),
    ]);
    if let Err(err) = run_sanitized_step(
        runner,
        verify_cmd,
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        let _ = fs::remove_file(&staged_path);
        return finish_error(
            sink,
            done,
            format!("staged /etc/fstab failed findmnt --verify: {err}"),
        );
    }
    step_idx += 1;
    done += 1;

    // 3. Back up live /etc/fstab and atomically swap.
    if let Err(err) = backup_fstab(&etc_dir, &backup_host, existing.as_bytes()) {
        let _ = fs::remove_file(&staged_path);
        return finish_error(sink, done, err);
    }
    if let Err(err) = fs::rename(&staged_path, &fstab_host) {
        let _ = fs::remove_file(&staged_path);
        return finish_error(
            sink,
            done,
            format!("failed to atomically replace /etc/fstab: {err}"),
        );
    }

    // 4. Reload systemd units only on systemd hosts; skip gracefully on SysVinit/OpenRC/runit.
    if debian_update_core::distro::effective_systemd(sysroot) {
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::SYSTEMCTL_BIN).arg("daemon-reload"),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            let _ = restore_fstab_from_backup(&etc_dir, &fstab_host, &backup_host, true);
            return finish_error(
                sink,
                done,
                format!("systemctl daemon-reload failed: {err}; rolled back /etc/fstab from backup"),
            );
        }
        done += 1;
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_disk_mount_unmount(
    mount_point: &Path,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let mp_str = mount_point.to_string_lossy().into_owned();
    if !(mp_str.starts_with("/mnt/") || mp_str.starts_with("/media/")) {
        return finish_error(
            sink,
            0,
            format!("Refusing to unmount path outside /mnt/ or /media/: {mp_str}"),
        );
    }
    let umount_cmd = Cmd::new(helper_dispatch::UMOUNT_BIN).args(["--", mp_str.as_str()]);
    if let Err(err) = run_sanitized_step(
        runner,
        umount_cmd,
        StepId(1),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, 0, err);
    }
    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done: 1,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

// ---------------------------------------------------------------------------
// Limine Atomic BootCommit & Mode 2 sbctl Execution Engine (Phase B)
// ---------------------------------------------------------------------------

struct BootCommitOutput {
    esp_root: PathBuf,
    live_conf: PathBuf,
    live_efi: PathBuf,
    conf_hash: String,
    steps_done: usize,
}

fn fsync_file(path: &Path) -> Result<(), String> {
    let f = File::open(path).map_err(|e| format!("open {} for fsync: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync {}: {e}", path.display()))
}

fn fsync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn resolve_limine_esp_for_exec(sysroot: &SysRoot) -> Result<PathBuf, String> {
    let defaults_path = sysroot.path(limine::LIMINE_DEFAULTS_FILE);
    if let Ok(raw) = fs::read_to_string(&defaults_path) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("ESP_PATH=") {
                let candidate = PathBuf::from(val.trim().trim_matches('"').trim_matches('\''));
                let probe_conf = candidate.join(limine::LIMINE_CONF_REL);
                if let Err(err) = limine::validate_foreign_esp_isolation(&probe_conf) {
                    return Err(format!(
                        "Refusing foreign ESP_PATH override in {}: {err}",
                        limine::LIMINE_DEFAULTS_FILE
                    ));
                }
                return Ok(candidate);
            }
        }
    }
    Ok(match limine::probe_esp(sysroot) {
        limine::EspProbe::Present(info) => info.mount_point,
        _ => PathBuf::from("/boot/efi"),
    })
}

fn parse_signer_mode_str(mode: &str) -> limine::SignerMode {
    match mode {
        "sbctl" => limine::SignerMode::Sbctl,
        "unsigned" => limine::SignerMode::Unsigned,
        _ => limine::SignerMode::ShimMok,
    }
}

fn read_configured_signer_mode(sysroot: &SysRoot) -> limine::SignerMode {
    let defaults_path = sysroot.path(limine::LIMINE_DEFAULTS_FILE);
    if let Ok(raw) = fs::read_to_string(&defaults_path) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("SIGNER_MODE=") {
                let cleaned = val.trim().trim_matches('"').trim_matches('\'');
                return parse_signer_mode_str(cleaned);
            }
        }
    }
    limine::SignerMode::ShimMok
}

fn check_limine_exec_preconditions(sysroot: &SysRoot) -> Result<PathBuf, String> {
    let mountinfo = fs::read_to_string(sysroot.path("/proc/self/mountinfo")).ok();
    if let Some(ref mi) = mountinfo {
        let lock = limine::detect_booted_snapshot_or_overlay(mi, "/.snapshots");
        if let Some(why) = lock.reason() {
            return Err(format!("Refusing Limine write while overlay/snapshot lock is active: {why}"));
        }
    }
    let esp_root = resolve_limine_esp_for_exec(sysroot)?;
    // Hard FAT32 (vfat) mount verification: Limine can ONLY load kernels, initrds, and wallpapers
    // from a FAT32 partition — never ext4 or Btrfs.
    if sysroot.base() == Path::new("/") {
        if !limine::is_esp_mounted_fat32(sysroot, &esp_root) {
            return Err(format!(
                "Refusing Limine operation: {} is not mounted as FAT32 (vfat). Limine requires a FAT32 ESP for kernels and images.",
                esp_root.display()
            ));
        }
    } else if let Some(ref mi) = mountinfo {
        let table = limine::parse_mountinfo(mi);
        if let Some(entry) = limine::mount_for_target(&table, &esp_root)
            && entry.target == esp_root
            && entry.fs_type != "vfat"
        {
            return Err(format!(
                "Refusing Limine operation: {} is mounted as {} instead of FAT32 (vfat).",
                esp_root.display(),
                entry.fs_type
            ));
        }
    }
    let host_esp = sysroot.path(&esp_root);
    let shadowing = limine::find_shadowing_menus(&host_esp);
    if !shadowing.is_empty() {
        let joined: Vec<String> = shadowing.iter().map(|p| p.display().to_string()).collect();
        return Err(format!(
            "Conflicting stray limine.conf file(s) found on ESP: {}",
            joined.join(", ")
        ));
    }
    Ok(esp_root)
}

fn cleanup_stale_stage_dirs(host_limine_dir: &Path) {
    if let Ok(entries) = fs::read_dir(host_limine_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(limine::STAGE_PREFIX) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn restore_prev_backup(
    live_conf: &Path,
    conf_prev: &Path,
    live_efi: &Path,
    efi_prev: &Path,
    host_limine_dir: &Path,
) {
    let _hold = limine::SignalHold::acquire();
    if conf_prev.is_file() {
        let _ = fs::copy(conf_prev, live_conf);
        let _ = fsync_file(live_conf);
    }
    if efi_prev.is_file() {
        let _ = fs::copy(efi_prev, live_efi);
        let _ = fsync_file(live_efi);
    }
    fsync_dir(host_limine_dir);
}

fn verify_live_boot_commit(
    live_conf: &Path,
    live_efi: &Path,
    expected_conf_hash: &str,
    real_limine_binary: bool,
) -> Result<(), String> {
    if !live_conf.is_file() {
        return Err(format!(
            "live verification failed: {} is missing",
            live_conf.display()
        ));
    }
    let live_hash = limine::blake2b_512_file(live_conf)
        .map_err(|e| format!("live verification failed reading {}: {e}", live_conf.display()))?;
    if live_hash != expected_conf_hash {
        return Err(format!(
            "live verification failed: {} BLAKE2b mismatch (expected {}, got {})",
            live_conf.display(),
            expected_conf_hash,
            live_hash
        ));
    }
    if !live_efi.is_file() {
        return Err(format!(
            "live verification failed: {} is missing",
            live_efi.display()
        ));
    }
    if real_limine_binary {
        let efi_bytes = fs::read(live_efi)
            .map_err(|e| format!("live verification failed reading {}: {e}", live_efi.display()))?;
        if let limine::Enrollment::Enrolled(enrolled_hex) = limine::inspect_enrollment(&efi_bytes)
            && enrolled_hex != expected_conf_hash
        {
            return Err(format!(
                "live verification failed: enrolled hash in {} ({enrolled_hex}) != limine.conf hash ({expected_conf_hash})",
                live_efi.display()
            ));
        }
    }
    Ok(())
}

fn extract_extra_host_cmdline(proc_cmdline: &str) -> String {
    proc_cmdline
        .split_whitespace()
        .filter(|tok| {
            let t = tok.trim();
            !t.is_empty()
                && !t.starts_with("BOOT_IMAGE=")
                && !t.starts_with("initrd=")
                && !t.starts_with("root=")
                && !t.starts_with("rootflags=")
                && !t.starts_with("systemd.unit=")
                && *tok != "ro"
                && *tok != "rw"
                && *tok != "rd.overlay"
                && *tok != "single"
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_limine_default_kv(raw: &str, key: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == key
        {
            let clean = v.trim().trim_matches('"').trim_matches('\'');
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

struct DiscoveredSnapperContext {
    root_fs: String,
    root_subvol_from_mountinfo: Option<String>,
    policy: String,
    depth: usize,
    menu: Option<limine::SnapshotBootMenu>,
    candidates: Vec<String>,
}

fn discover_limine_snapper_context(
    sysroot: &SysRoot,
    kvers: &[String],
    defaults_raw: &str,
    snapper_depth_override: Option<u8>,
) -> DiscoveredSnapperContext {
    let mountinfo = fs::read_to_string(sysroot.path("/proc/self/mountinfo")).unwrap_or_default();
    let mount_table = limine::parse_mountinfo(&mountinfo);
    let root_mount = limine::mount_for_target(&mount_table, Path::new("/"));
    let root_fs = root_mount
        .map(|m| m.fs_type.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ext4".to_owned());
    let root_subvol_from_mountinfo = root_mount.and_then(|m| {
        if m.fs_type == "btrfs" && !m.fs_root.is_empty() && m.fs_root != "/" {
            Some(m.fs_root.clone())
        } else {
            None
        }
    });

    let policy = parse_limine_default_kv(defaults_raw, "SNAPPER_POLICY")
        .unwrap_or_else(|| "important".to_owned());
    let depth = snapper_depth_override
        .map(usize::from)
        .or_else(|| {
            parse_limine_default_kv(defaults_raw, "SNAPPER_DEPTH")
                .and_then(|s| s.parse::<usize>().ok())
        })
        .unwrap_or(5);

    if root_fs != "btrfs" || depth == 0 {
        return DiscoveredSnapperContext {
            root_fs,
            root_subvol_from_mountinfo,
            policy,
            depth,
            menu: None,
            candidates: Vec::new(),
        };
    }

    let Some(cfg) = limine::discover_root_snapper_config(sysroot) else {
        return DiscoveredSnapperContext {
            root_fs,
            root_subvol_from_mountinfo,
            policy,
            depth,
            menu: None,
            candidates: Vec::new(),
        };
    };
    let snap_dir = cfg.snapshot_dir();
    let Some(subvol_base) = limine::snapshot_subvol_base(&mount_table, &snap_dir) else {
        return DiscoveredSnapperContext {
            root_fs,
            root_subvol_from_mountinfo,
            policy,
            depth,
            menu: None,
            candidates: Vec::new(),
        };
    };

    let all_snaps = limine::read_snapper_snapshots(sysroot, &snap_dir);
    let selected_raw: Vec<limine::SnapperInfoXml> = match policy.as_str() {
        "daily" => {
            let mut seen_days: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            all_snaps
                .into_iter()
                .filter(|s| {
                    let day = s.date.split(' ').next().unwrap_or("").to_owned();
                    day.is_empty() || seen_days.insert(day)
                })
                .take(depth)
                .collect()
        }
        "important" => {
            let important: Vec<_> = all_snaps
                .iter()
                .filter(|s| {
                    let desc_l = s.description.to_ascii_lowercase();
                    s.userdata
                        .iter()
                        .any(|(k, v)| k.eq_ignore_ascii_case("important") && v.eq_ignore_ascii_case("yes"))
                        || desc_l.contains("apt")
                        || desc_l.contains("dpkg")
                        || desc_l.contains("upgrade")
                        || desc_l.contains("update")
                        || desc_l.contains("kernel")
                        || desc_l.contains("norse")
                        || s.snapshot_type.eq_ignore_ascii_case("pre")
                })
                .take(depth)
                .cloned()
                .collect();
            if important.is_empty() {
                all_snaps.into_iter().take(depth).collect()
            } else {
                important
            }
        }
        _ => all_snaps.into_iter().take(depth).collect(),
    };

    let has_dracut_overlay = sysroot
        .path("/usr/lib/dracut/modules.d/70overlayfs")
        .is_dir()
        || sysroot
            .path("/usr/lib/dracut/modules.d/90overlayfs")
            .is_dir();

    let mut entries = Vec::with_capacity(selected_raw.len());
    let mut candidates = Vec::with_capacity(selected_raw.len());
    for snap in selected_raw {
        let snap_root = sysroot
            .path(&snap_dir)
            .join(snap.num.to_string())
            .join("snapshot");
        let mut kernels_with_modules = Vec::new();
        for kver in kvers {
            let has_usr = limine::dir_inside_root(
                &snap_root,
                &format!("usr/lib/modules/{kver}"),
                limine::DEFAULT_SYMLINK_MAX_HOPS,
            );
            let has_lib = !has_usr
                && limine::dir_inside_root(
                    &snap_root,
                    &format!("lib/modules/{kver}"),
                    limine::DEFAULT_SYMLINK_MAX_HOPS,
                );
            if has_usr || has_lib {
                kernels_with_modules.push(kver.clone());
            }
        }
        candidates.push(format!("{}:{}:{}", snap.num, snap.date, snap.description));
        entries.push(limine::SnapshotBootEntry {
            num: snap.num,
            description: snap.description,
            date: snap.date,
            kernels_with_modules,
        });
    }

    let menu = if entries.is_empty() {
        None
    } else {
        Some(limine::SnapshotBootMenu {
            policy: policy.clone(),
            subvol_base,
            has_dracut_overlay,
            snapshots: entries,
        })
    };

    DiscoveredSnapperContext {
        root_fs,
        root_subvol_from_mountinfo,
        policy,
        depth,
        menu,
        candidates,
    }
}

fn collect_boot_file_fingerprints(
    host_boot: &Path,
    found_rels: &[String],
) -> std::collections::BTreeSet<limine::BootFileFingerprint> {
    let mut out = std::collections::BTreeSet::new();
    for rel in found_rels {
        for (prefix, logical_prefix) in [
            ("vmlinuz-", "/boot/vmlinuz-"),
            ("initrd.img-", "/boot/initrd.img-"),
        ] {
            let p = host_boot.join(format!("{prefix}{rel}"));
            if let Ok(md) = fs::metadata(&p)
                && md.is_file()
            {
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| format!("{}.{}", d.as_secs(), d.subsec_nanos()))
                    .unwrap_or_else(|| "0.0".to_owned());
                out.insert(limine::BootFileFingerprint {
                    path: format!("{logical_prefix}{rel}"),
                    size: md.len(),
                    mtime,
                });
            }
        }
    }
    out
}

const LIMINE_FINGERPRINT_FILE: &str = "/var/lib/debian-update/limine/menu-fingerprint";

#[allow(clippy::too_many_arguments)]
fn execute_limine_boot_commit(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    signer_mode: limine::SignerMode,
    kernel_filter: Option<&str>,
    snapper_depth: Option<u8>,
    allow_noop_skip: bool,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
) -> Result<BootCommitOutput, String> {
    let esp_root = check_limine_exec_preconditions(sysroot)?;

    let efi_rel = match signer_mode {
        limine::SignerMode::ShimMok => limine::LIMINE_SHIM_SECOND_STAGE_REL,
        limine::SignerMode::Sbctl | limine::SignerMode::Unsigned => limine::LIMINE_EFI_REL,
    };
    let logical_limine_dir = esp_root.join(limine::LIMINE_ESP_REL_DIR);
    let logical_assets_dir = esp_root.join(limine::LIMINE_DEBIAN_ASSETS_REL);
    let logical_live_conf = esp_root.join(limine::LIMINE_CONF_REL);
    let logical_live_efi = esp_root.join(efi_rel);
    let txid = format!(
        "tx-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1)
    );
    let logical_stage_dir = logical_limine_dir.join(format!("{}{txid}", limine::STAGE_PREFIX));

    for logical in [
        &logical_limine_dir,
        &logical_assets_dir,
        &logical_live_conf,
        &logical_live_efi,
        &logical_stage_dir,
        &PathBuf::from(limine::RESEAL_PENDING_FILE),
    ] {
        limine::validate_foreign_esp_isolation(logical).map_err(|e| e.to_string())?;
    }

    let host_limine_dir = sysroot.path(&logical_limine_dir);
    let host_assets_dir = sysroot.path(&logical_assets_dir);
    let host_live_conf = sysroot.path(&logical_live_conf);
    let host_live_efi = sysroot.path(&logical_live_efi);
    let host_stage_dir = sysroot.path(&logical_stage_dir);
    let host_state_dir = sysroot.path(limine::LIMINE_STATE_DIR);
    let host_reseal_marker = sysroot.path(limine::RESEAL_PENDING_FILE);
    let host_fingerprint_file = sysroot.path(LIMINE_FINGERPRINT_FILE);

    let efi_name = logical_live_efi
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("limine_x64.efi");
    let host_conf_prev = host_limine_dir.join("limine.conf.prev");
    let host_efi_prev = host_limine_dir.join(format!("{efi_name}.prev"));

    // 0. Discover non-EAC candidate kernels, Snapper Btrfs snapshots, and compute
    //    deterministic menu_input_fingerprint BEFORE touching the ESP (0-write no-op sync).
    let host_boot = sysroot.path("/boot");
    let mut candidate_rels: Vec<String> = fs::read_dir(&host_boot)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_prefix("vmlinuz-").map(str::to_owned)
        })
        .filter(|rel| {
            // EAC kernels NEVER boot via Limine protocol: linux and NEVER get signed by sbctl/sbsign.
            !rel.to_ascii_lowercase().contains("cachyos-eac")
                && kernel_filter.is_none_or(|f| f == rel)
        })
        .filter(|rel| {
            let src_vmlinuz = host_boot.join(format!("vmlinuz-{rel}"));
            let src_initrd = host_boot.join(format!("initrd.img-{rel}"));
            src_vmlinuz.is_file()
                && src_initrd.is_file()
                && !limine::is_eac_protected_path(&src_vmlinuz)
                && !eac::is_protected_eac_binary(&src_vmlinuz, None, runner)
        })
        .collect();
    candidate_rels.sort();

    let defaults_raw =
        fs::read_to_string(sysroot.path(limine::LIMINE_DEFAULTS_FILE)).unwrap_or_default();
    let zone1_cfg = limine::LimineZone1Config::parse_defaults(&defaults_raw);
    let has_managed_zone1 = defaults_raw.contains("LIMINE_TITLE=")
        || defaults_raw.contains("LIMINE_TERM_FG=")
        || defaults_raw.contains("LIMINE_TIMEOUT=");
    let existing_conf = fs::read_to_string(&host_live_conf).ok();
    let mut wallpaper_hashes: BTreeMap<String, String> = BTreeMap::new();
    let wallpaper_hash = zone1_cfg.wallpaper_rel.as_deref().and_then(|rel| {
        let wp_host = sysroot.path(&esp_root).join(rel);
        let h = limine::blake2b_512_file(&wp_host).ok()?;
        wallpaper_hashes.insert(rel.to_owned(), h.clone());
        Some(h)
    });
    let preserved_header = if has_managed_zone1 {
        Some(zone1_cfg.render_zone1_header(wallpaper_hash.as_deref()))
    } else {
        existing_conf
            .as_deref()
            .and_then(limine::extract_preserved_header)
    };
    let preserved_foreign_stanzas = existing_conf
        .as_deref()
        .map(limine::extract_preserved_foreign_stanzas)
        .unwrap_or_default();
    let snapper_ctx =
        discover_limine_snapper_context(sysroot, &candidate_rels, &defaults_raw, snapper_depth);
    let boot_files = collect_boot_file_fingerprints(&host_boot, &candidate_rels);
    let machine_id = fs::read_to_string(sysroot.path("/etc/machine-id"))
        .unwrap_or_default()
        .trim()
        .to_owned();
    let proc_cmdline = fs::read_to_string(sysroot.path("/proc/cmdline")).unwrap_or_default();
    let root_param = proc_cmdline
        .split_whitespace()
        .find(|tok| tok.starts_with("root="))
        .unwrap_or("root=UUID=00000000-0000-0000-0000-000000000000")
        .to_owned();
    let root_subvol = proc_cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("rootflags=subvol="))
        .map(str::to_owned)
        .or(snapper_ctx.root_subvol_from_mountinfo.clone());
    let host_cmdline = if !zone1_cfg.cmdline_extra.trim().is_empty() {
        extract_extra_host_cmdline(&zone1_cfg.cmdline_extra)
    } else {
        extract_extra_host_cmdline(&proc_cmdline)
    };
    let grub = if sysroot.path(&esp_root).join("EFI/debian/shimx64.efi").is_file() {
        limine::GrubChainload::DebianShim
    } else if sysroot.path(&esp_root).join("EFI/debian/grubx64.efi").is_file() {
        limine::GrubChainload::DebianGrub
    } else {
        limine::GrubChainload::None
    };
    let windows = sysroot
        .path(&esp_root)
        .join("EFI/Microsoft/Boot/bootmgfw.efi")
        .is_file();
    let include_eac_boot_entry = sysroot
        .path(&esp_root)
        .join("EFI/cachyos-eac/systemd-bootx64.efi")
        .is_file();

    let pre_inputs = limine::LimineInputs {
        machine_id: machine_id.clone(),
        root_param: root_param.clone(),
        root_subvol: root_subvol.clone(),
        host_cmdline: host_cmdline.clone(),
        esp_path: esp_root.to_string_lossy().into_owned(),
        existing_header: preserved_header.clone(),
        wallpaper_hashes: BTreeMap::new(),
        splash_hash: None,
        kvers: candidate_rels.clone(),
        assets: BTreeMap::new(),
        snapshots: snapper_ctx.menu.clone(),
        grub,
        windows,
        include_eac_boot_entry,
        preserved_foreign_stanzas: preserved_foreign_stanzas.clone(),
        root_fs: snapper_ctx.root_fs.clone(),
        snapshot_policy: snapper_ctx.policy.clone(),
        snapshot_depth: snapper_ctx.depth.to_string(),
        snapshot_candidates: snapper_ctx.candidates.clone(),
        boot_files: boot_files.clone(),
        limine_defaults: defaults_raw.clone(),
    };
    let current_fingerprint = limine::menu_input_fingerprint(&pre_inputs);
    if allow_noop_skip
        && kernel_filter.is_none()
        && !host_reseal_marker.is_file()
        && host_live_conf.is_file()
        && host_live_efi.is_file()
        && fs::read_to_string(&host_fingerprint_file)
            .ok()
            .is_some_and(|s| s.trim() == current_fingerprint)
    {
        if let Ok(live_hash) = limine::blake2b_512_file(&host_live_conf) {
            return Ok(BootCommitOutput {
                esp_root,
                live_conf: host_live_conf,
                live_efi: host_live_efi,
                conf_hash: live_hash,
                steps_done: 0,
            });
        }
    }

    // 1. Recover any previously interrupted commit and mark reseal-pending FIRST.
    fs::create_dir_all(&host_state_dir)
        .map_err(|e| format!("mkdir {}: {e}", host_state_dir.display()))?;
    fs::create_dir_all(&host_assets_dir)
        .map_err(|e| format!("mkdir {}: {e}", host_assets_dir.display()))?;
    if host_reseal_marker.is_file() && (!host_live_conf.is_file() || !host_live_efi.is_file()) {
        restore_prev_backup(
            &host_live_conf,
            &host_conf_prev,
            &host_live_efi,
            &host_efi_prev,
            &host_limine_dir,
        );
    }
    cleanup_stale_stage_dirs(&host_limine_dir);
    write_atomic_file_0644(
        &host_state_dir,
        &host_reseal_marker,
        format!("{{\"txid\":\"{txid}\",\"pending\":true}}\n").as_bytes(),
    )?;

    // 2. Create private staging directory.
    fs::create_dir_all(&host_stage_dir)
        .map_err(|e| format!("mkdir {}: {e}", host_stage_dir.display()))?;

    let mut steps_done = 0usize;
    let is_isolated_sysroot = sysroot.base() != Path::new("/");

    // 3. Stage non-EAC kernels from /boot, sign non-in-place, verify with sbverify, then hash.
    let mut kvers: Vec<String> = Vec::new();
    let mut assets: BTreeMap<String, limine::BootAsset> = BTreeMap::new();
    let mut staged_renames: Vec<(PathBuf, PathBuf)> = Vec::new();
    for rel in candidate_rels {
        let src_vmlinuz = host_boot.join(format!("vmlinuz-{rel}"));
        let src_initrd = host_boot.join(format!("initrd.img-{rel}"));

        let vmlinuz_name = format!("vmlinuz-{rel}");
        let initrd_name = format!("initrd.img-{rel}");
        let staged_k_raw = host_stage_dir.join(format!("{vmlinuz_name}.raw"));
        let staged_k_final = host_stage_dir.join(&vmlinuz_name);
        let staged_i_final = host_stage_dir.join(&initrd_name);

        fs::copy(&src_vmlinuz, &staged_k_raw)
            .map_err(|e| format!("stage {}: {e}", src_vmlinuz.display()))?;
        fs::copy(&src_initrd, &staged_i_final)
            .map_err(|e| format!("stage {}: {e}", src_initrd.display()))?;

        if signer_mode != limine::SignerMode::Unsigned {
            let raw_s = staged_k_raw.to_string_lossy().into_owned();
            let fin_s = staged_k_final.to_string_lossy().into_owned();
            let already_mok_signed = signer_mode == limine::SignerMode::ShimMok
                && sysroot.path(SBVERIFY_BIN).is_file()
                && runner
                    .run(&sanitize_cmd(Cmd::new(SBVERIFY_BIN).args([
                        "--cert",
                        "/var/lib/dkms/mok.pem",
                        raw_s.as_str(),
                    ])))
                    .is_ok_and(|out| out.success());
            if already_mok_signed {
                fs::rename(&staged_k_raw, &staged_k_final)
                    .map_err(|e| format!("rename already-MOK-signed staged kernel: {e}"))?;
            } else {
                let sign_cmd = match signer_mode {
                    limine::SignerMode::Sbctl => {
                        let sbctl = resolve_sbctl_bin(sysroot)
                            .unwrap_or_else(|| limine::SBCTL_BIN.to_owned());
                        let argv_check = ["sbctl", "sign", "-o", fin_s.as_str(), raw_s.as_str()];
                        limine::reject_forbidden_signer_argv(&argv_check)
                            .map_err(|e| e.to_string())?;
                        Cmd::new(sbctl).args(["sign", "-o", fin_s.as_str(), raw_s.as_str()])
                    }
                    limine::SignerMode::ShimMok => {
                        let argv_check = ["sbsign", "--output", fin_s.as_str(), raw_s.as_str()];
                        limine::reject_forbidden_signer_argv(&argv_check)
                            .map_err(|e| e.to_string())?;
                        Cmd::new(helper_dispatch::SBSIGN_BIN).args([
                            "--key",
                            "/var/lib/dkms/mok.key",
                            "--cert",
                            "/var/lib/dkms/mok.pem",
                            "--output",
                            fin_s.as_str(),
                            raw_s.as_str(),
                        ])
                    }
                    limine::SignerMode::Unsigned => unreachable!(),
                };
                run_sanitized_step(
                    runner,
                    sign_cmd,
                    StepId(*step_idx),
                    Step::Apt { packages: 0 },
                    sink,
                )?;
                *step_idx += 1;
                steps_done += 1;
                if is_isolated_sysroot && !staged_k_final.is_file() {
                    let _ = fs::copy(&staged_k_raw, &staged_k_final);
                }
                let _ = fs::remove_file(&staged_k_raw);
            }

            run_sanitized_step(
                runner,
                Cmd::new(SBVERIFY_BIN).args(["--list", fin_s.as_str()]),
                StepId(*step_idx),
                Step::Apt { packages: 0 },
                sink,
            )?;
            *step_idx += 1;
            steps_done += 1;
        } else {
            fs::rename(&staged_k_raw, &staged_k_final)
                .map_err(|e| format!("rename staged kernel: {e}"))?;
        }

        let vmlinuz_hash = limine::blake2b_512_file(&staged_k_final)
            .map_err(|e| format!("hash {}: {e}", staged_k_final.display()))?;
        let initrd_hash = limine::blake2b_512_file(&staged_i_final)
            .map_err(|e| format!("hash {}: {e}", staged_i_final.display()))?;

        assets.insert(
            rel.clone(),
            limine::BootAsset {
                vmlinuz: vmlinuz_name.clone(),
                vmlinuz_hash,
                initrd: initrd_name.clone(),
                initrd_hash,
            },
        );
        kvers.push(rel);
        staged_renames.push((staged_k_final, host_assets_dir.join(vmlinuz_name)));
        staged_renames.push((staged_i_final, host_assets_dir.join(initrd_name)));
    }

    // 4. Render limine.conf.next into staging and fsync.
    let conf_contents = if !kvers.is_empty() {
        let inputs = limine::LimineInputs {
            machine_id,
            root_param,
            root_subvol,
            host_cmdline,
            esp_path: esp_root.to_string_lossy().into_owned(),
            existing_header: preserved_header,
            wallpaper_hashes,
            splash_hash: None,
            kvers,
            assets,
            snapshots: snapper_ctx.menu,
            grub,
            windows,
            include_eac_boot_entry,
            preserved_foreign_stanzas,
            root_fs: snapper_ctx.root_fs,
            snapshot_policy: snapper_ctx.policy,
            snapshot_depth: snapper_ctx.depth.to_string(),
            snapshot_candidates: snapper_ctx.candidates,
            boot_files,
            limine_defaults: defaults_raw,
        };
        limine::render_limine_conf_with_order(&inputs, &zone1_cfg.entry_order)
            .map_err(|e| e.to_string())?
    } else if let Some(existing) = existing_conf {
        existing
    } else {
        format!("timeout: 5\n\n{}\n", limine::MATRIX_MARKER)
    };

    let host_staged_conf = host_stage_dir.join("limine.conf.next");
    fs::write(&host_staged_conf, conf_contents.as_bytes())
        .map_err(|e| format!("write {}: {e}", host_staged_conf.display()))?;
    fsync_file(&host_staged_conf)?;

    // 5. Compute 128-hex BLAKE2b-512 of limine.conf.next (NEVER pass a file path to enroll-config!).
    let conf_hash = limine::blake2b_512_file(&host_staged_conf)
        .map_err(|e| format!("blake2b {}: {e}", host_staged_conf.display()))?;
    if !limine::is_valid_blake2b_hex(&conf_hash) {
        return Err("computed limine.conf BLAKE2b digest is invalid".to_owned());
    }

    // 6. Stage clean unenrolled BOOTX64.EFI and enroll 128-hex conf_hash.
    let host_clean_efi = sysroot.path(limine::CLEAN_LIMINE_EFI);
    let host_staged_enrolled = host_stage_dir.join(format!("{efi_name}.enrolled"));
    let real_limine_binary = if host_clean_efi.is_file() {
        let raw_clean = fs::read(&host_clean_efi)
            .map_err(|e| format!("read {}: {e}", host_clean_efi.display()))?;
        if limine::efi_is_limine(&raw_clean)
            && limine::inspect_enrollment(&raw_clean) != limine::Enrollment::Unenrolled
        {
            return Err(format!(
                "clean Limine binary {} is already enrolled; refusing re-enrollment",
                host_clean_efi.display()
            ));
        }
        fs::write(&host_staged_enrolled, &raw_clean)
            .map_err(|e| format!("stage {}: {e}", host_staged_enrolled.display()))?;
        limine::efi_is_limine(&raw_clean)
    } else if is_isolated_sysroot {
        fs::write(&host_staged_enrolled, b"STAGED-LIMINE-EFI-TEST-PLACEHOLDER")
            .map_err(|e| format!("stage test EFI {}: {e}", host_staged_enrolled.display()))?;
        false
    } else {
        return Err(format!(
            "clean Limine EFI binary not found at {}",
            limine::CLEAN_LIMINE_EFI
        ));
    };

    let enrolled_arg = host_staged_enrolled.to_string_lossy().into_owned();
    run_sanitized_step(
        runner,
        Cmd::new(limine::CLEAN_LIMINE_BIN).args([
            "enroll-config",
            enrolled_arg.as_str(),
            conf_hash.as_str(),
        ]),
        StepId(*step_idx),
        Step::Apt { packages: 0 },
        sink,
    )?;
    *step_idx += 1;
    steps_done += 1;

    // 7. Sign enrolled Limine EFI LAST into a separate file (NEVER in-place!), then sbverify.
    let host_staged_final_efi = if signer_mode != limine::SignerMode::Unsigned {
        let host_staged_signed = host_stage_dir.join(format!("{efi_name}.signed"));
        let signed_arg = host_staged_signed.to_string_lossy().into_owned();
        let sign_cmd = match signer_mode {
            limine::SignerMode::Sbctl => {
                let sbctl =
                    resolve_sbctl_bin(sysroot).unwrap_or_else(|| limine::SBCTL_BIN.to_owned());
                let argv_check = ["sbctl", "sign", "-o", signed_arg.as_str(), enrolled_arg.as_str()];
                limine::reject_forbidden_signer_argv(&argv_check).map_err(|e| e.to_string())?;
                Cmd::new(sbctl).args(["sign", "-o", signed_arg.as_str(), enrolled_arg.as_str()])
            }
            limine::SignerMode::ShimMok => {
                let argv_check = [
                    "sbsign",
                    "--output",
                    signed_arg.as_str(),
                    enrolled_arg.as_str(),
                ];
                limine::reject_forbidden_signer_argv(&argv_check).map_err(|e| e.to_string())?;
                Cmd::new(helper_dispatch::SBSIGN_BIN).args([
                    "--key",
                    "/var/lib/dkms/mok.key",
                    "--cert",
                    "/var/lib/dkms/mok.pem",
                    "--output",
                    signed_arg.as_str(),
                    enrolled_arg.as_str(),
                ])
            }
            limine::SignerMode::Unsigned => unreachable!(),
        };
        run_sanitized_step(
            runner,
            sign_cmd,
            StepId(*step_idx),
            Step::Apt { packages: 0 },
            sink,
        )?;
        *step_idx += 1;
        steps_done += 1;
        if is_isolated_sysroot && !host_staged_signed.is_file() {
            let _ = fs::copy(&host_staged_enrolled, &host_staged_signed);
        }
        fsync_file(&host_staged_signed)?;

        run_sanitized_step(
            runner,
            Cmd::new(SBVERIFY_BIN).args(["--list", signed_arg.as_str()]),
            StepId(*step_idx),
            Step::Apt { packages: 0 },
            sink,
        )?;
        *step_idx += 1;
        steps_done += 1;
        host_staged_signed
    } else {
        fsync_file(&host_staged_enrolled)?;
        host_staged_enrolled
    };

    // 8. Backup existing live limine.conf and live EFI to .prev + fsync + read-back confirm.
    if host_live_conf.is_file() {
        let orig = fs::read(&host_live_conf)
            .map_err(|e| format!("read live conf for backup: {e}"))?;
        fs::write(&host_conf_prev, &orig)
            .map_err(|e| format!("write {}: {e}", host_conf_prev.display()))?;
        fsync_file(&host_conf_prev)?;
        let readback = fs::read(&host_conf_prev)
            .map_err(|e| format!("readback {}: {e}", host_conf_prev.display()))?;
        if readback != orig {
            return Err("limine.conf.prev backup read-back verification failed".to_owned());
        }
    }
    if host_live_efi.is_file() {
        let orig = fs::read(&host_live_efi)
            .map_err(|e| format!("read live EFI for backup: {e}"))?;
        fs::write(&host_efi_prev, &orig)
            .map_err(|e| format!("write {}: {e}", host_efi_prev.display()))?;
        fsync_file(&host_efi_prev)?;
        let readback = fs::read(&host_efi_prev)
            .map_err(|e| format!("readback {}: {e}", host_efi_prev.display()))?;
        if readback != orig {
            return Err(format!(
                "{} backup read-back verification failed",
                host_efi_prev.display()
            ));
        }
    }

    // 9. Atomic swap under SignalHold (SIGHUP/SIGINT/SIGTERM blocked), then fsync dirs.
    let swap_res: Result<(), String> = (|| {
        let _hold = limine::SignalHold::acquire();
        for (src, dst) in &staged_renames {
            fs::rename(src, dst).map_err(|e| {
                format!("atomic rename {} -> {}: {e}", src.display(), dst.display())
            })?;
        }
        fs::rename(&host_staged_conf, &host_live_conf).map_err(|e| {
            format!(
                "atomic rename {} -> {}: {e}",
                host_staged_conf.display(),
                host_live_conf.display()
            )
        })?;
        fs::rename(&host_staged_final_efi, &host_live_efi).map_err(|e| {
            format!(
                "atomic rename {} -> {}: {e}",
                host_staged_final_efi.display(),
                host_live_efi.display()
            )
        })?;
        fsync_dir(&host_assets_dir);
        fsync_dir(&host_limine_dir);
        Ok(())
    })();

    if let Err(err) = swap_res {
        restore_prev_backup(
            &host_live_conf,
            &host_conf_prev,
            &host_live_efi,
            &host_efi_prev,
            &host_limine_dir,
        );
        let _ = fs::remove_dir_all(&host_stage_dir);
        return Err(format!("atomic BootCommit swap failed (restored .prev): {err}"));
    }

    // 10. Post-swap verify_live() with automatic .prev restore on any mismatch.
    if let Err(err) =
        verify_live_boot_commit(&host_live_conf, &host_live_efi, &conf_hash, real_limine_binary)
    {
        restore_prev_backup(
            &host_live_conf,
            &host_conf_prev,
            &host_live_efi,
            &host_efi_prev,
            &host_limine_dir,
        );
        let _ = fs::remove_dir_all(&host_stage_dir);
        return Err(format!("{err} (automatically restored .prev backup)"));
    }

    // 11. Clean staging directory, record menu fingerprint, and clear reseal-pending ONLY after live verification succeeds.
    let _ = fs::remove_dir_all(&host_stage_dir);
    let _ = write_atomic_file_0644(
        &host_state_dir,
        &host_fingerprint_file,
        format!("{current_fingerprint}\n").as_bytes(),
    );
    let _ = fs::remove_file(&host_reseal_marker);

    Ok(BootCommitOutput {
        esp_root,
        live_conf: host_live_conf,
        live_efi: host_live_efi,
        conf_hash,
        steps_done,
    })
}

fn install_limine_hooks_and_defaults(
    sysroot: &SysRoot,
    esp_root: &Path,
    signer_mode: &str,
    enabled: bool,
) -> Result<(), String> {
    let kernel_hook = limine::render_limine_kernel_hook();
    for hook_path in [
        limine::LIMINE_KERNEL_POSTINST_HOOK_PATH,
        limine::LIMINE_KERNEL_POSTRM_HOOK_PATH,
    ] {
        let host = sysroot.path(hook_path);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            write_atomic_file_0644(parent, &host, kernel_hook.as_bytes())?;
            let _ = fs::set_permissions(&host, fs::Permissions::from_mode(0o755));
        }
    }

    let initramfs_hook = limine::render_limine_initramfs_hook();
    let host_initramfs_hook = sysroot.path(limine::LIMINE_INITRAMFS_HOOK_PATH);
    if let Some(parent) = host_initramfs_hook.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        write_atomic_file_0644(parent, &host_initramfs_hook, initramfs_hook.as_bytes())?;
        let _ = fs::set_permissions(&host_initramfs_hook, fs::Permissions::from_mode(0o755));
    }

    let defaults_host = sysroot.path(limine::LIMINE_DEFAULTS_FILE);
    if let Some(parent) = defaults_host.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        let enabled_str = if enabled { "yes" } else { "no" };
        let body = format!(
            "# Managed by debian-update (Norse Limine)\n\
             LIMINE_ENABLED={enabled_str}\n\
             SIGNER_MODE={signer_mode}\n\
             ESP_PATH={}\n",
            esp_root.display()
        );
        write_atomic_file_0644(parent, &defaults_host, body.as_bytes())?;
    }
    Ok(())
}

fn execute_limine_set_default(
    efibootmgr_text: &str,
    esp_partuuid: Option<&str>,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
) -> Result<usize, String> {
    let limine_num = limine::find_limine_bootnum_for_esp(efibootmgr_text, esp_partuuid)
        .ok_or_else(|| {
            "Could not find Debian Limine (Norse) UEFI BootNum in efibootmgr -v output".to_owned()
        })?;
    let grub_num = limine::find_grub_bootnum_for_esp(efibootmgr_text, esp_partuuid);
    let current_order = limine::parse_boot_order(efibootmgr_text);
    let new_order =
        limine::compute_limine_first_boot_order(&current_order, &limine_num, grub_num.as_deref());

    run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("--delete-bootnext"),
        StepId(*step_idx),
        Step::Apt { packages: 0 },
        sink,
    )?;
    *step_idx += 1;

    run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootorder", new_order.as_str()]),
        StepId(*step_idx),
        Step::Apt { packages: 0 },
        sink,
    )?;
    *step_idx += 1;
    Ok(2)
}

fn execute_limine_deploy(
    test_once: bool,
    signer_mode_str: &str,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let signer_mode = parse_signer_mode_str(signer_mode_str);
    let mut step_idx = 1u32;
    let commit = match execute_limine_boot_commit(
        sysroot,
        runner,
        signer_mode,
        None,
        None,
        false,
        sink,
        &mut step_idx,
    ) {
        Ok(c) => c,
        Err(err) => return finish_error(sink, 0, err),
    };
    let mut done = commit.steps_done;

    if let Err(err) =
        install_limine_hooks_and_defaults(sysroot, &commit.esp_root, signer_mode_str, true)
    {
        return finish_error(sink, done, err);
    }

    // Snapshot current efibootmgr -v before changing NVRAM.
    let efi_before = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();
    let prev_order_path = sysroot.path(limine::LIMINE_PREV_BOOTORDER_FILE);
    if !prev_order_path.exists()
        && let Some(parent) = prev_order_path.parent()
    {
        let _ = fs::create_dir_all(parent);
        let snap_order = limine::parse_boot_order(&efi_before);
        let snap_json = format!(
            "{{\"boot_order\":{:?},\"captured\":true}}\n",
            snap_order
        );
        let _ = write_atomic_file_0644(parent, &prev_order_path, snap_json.as_bytes());
    }

    // Resolve ESP disk/part/PARTUUID dynamically (reusing commit 5ac9ffa).
    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let esp_partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());
    let existing_limine = limine::find_limine_bootnum_for_esp(&efi_before, esp_partuuid);

    let nvram_loader = if signer_mode == limine::SignerMode::ShimMok {
        r"\EFI\limine\shimx64.efi"
    } else {
        r"\EFI\limine\limine_x64.efi"
    };

    if existing_limine.is_none() {
        let (disk, part) = match &esp_info {
            Some(esp) => (esp.disk.clone(), esp.part.clone()),
            None if sysroot.base() != Path::new("/") => ("/dev/nvme0n1".to_owned(), "1".to_owned()),
            None => {
                return finish_error(
                    sink,
                    done,
                    "Could not resolve /boot/efi disk and partition number via findmnt/lsblk for efibootmgr --create-only.".to_owned(),
                );
            }
        };
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args([
                "--create-only",
                "--disk",
                disk.as_str(),
                "--part",
                part.as_str(),
                "--label",
                limine::LIMINE_UEFI_LABEL,
                "--loader",
                nvram_loader,
            ]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    let efi_after = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or(efi_before);

    if test_once {
        let Some(limine_num) = limine::find_limine_bootnum_for_esp(&efi_after, esp_partuuid) else {
            return finish_error(
                sink,
                done,
                "Created Debian Limine (Norse) entry but could not resolve its UEFI BootNum from efibootmgr -v for --bootnext.".to_owned(),
            );
        };
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootnext", limine_num.as_str()]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
    } else {
        match execute_limine_set_default(&efi_after, esp_partuuid, runner, sink, &mut step_idx) {
            Ok(extra) => done += extra,
            Err(err) => return finish_error(sink, done, err),
        }
    }

    let _ = (&commit.live_conf, &commit.live_efi, &commit.conf_hash);
    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_limine_sync(
    kernel_version: Option<&str>,
    snapper_depth: Option<u8>,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let signer_mode = read_configured_signer_mode(sysroot);
    let mut step_idx = 1u32;
    let commit = match execute_limine_boot_commit(
        sysroot,
        runner,
        signer_mode,
        kernel_version,
        snapper_depth,
        true,
        sink,
        &mut step_idx,
    ) {
        Ok(c) => c,
        Err(err) => return finish_error(sink, 0, err),
    };
    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done: commit.steps_done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_limine_rollback(
    purge_limine_dir: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let esp_root = match resolve_limine_esp_for_exec(sysroot) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, 0, err),
    };
    let logical_limine_dir = esp_root.join(limine::LIMINE_ESP_REL_DIR);
    if let Err(err) = limine::validate_foreign_esp_isolation(&logical_limine_dir) {
        return finish_error(sink, 0, err.to_string());
    }

    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let esp_partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());
    let efi_out = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();

    let mut step_idx = 1u32;
    let mut done = 0usize;

    let Some(grub_num) = limine::find_grub_bootnum_for_esp(&efi_out, esp_partuuid) else {
        return finish_error(
            sink,
            0,
            "Could not resolve Debian GRUB UEFI BootNum from efibootmgr -v; refusing to guess BootOrder.".to_owned(),
        );
    };
    let current_order = limine::parse_boot_order(&efi_out);
    let grub_first = limine::compute_grub_first_boot_order(&current_order, &grub_num);

    if let Err(err) = run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("--delete-bootnext"),
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    if let Err(err) = run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootorder", grub_first.as_str()]),
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    // Disable Limine hooks in /etc/default/norse-limine.
    let defaults_host = sysroot.path(limine::LIMINE_DEFAULTS_FILE);
    if let Some(parent) = defaults_host.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = write_atomic_file_0644(
            parent,
            &defaults_host,
            b"# Managed by debian-update (rolled back to GRUB)\nLIMINE_ENABLED=no\n",
        );
    }

    if purge_limine_dir {
        let host_limine_dir = sysroot.path(&logical_limine_dir);
        if host_limine_dir.exists() {
            if let Err(err) = fs::remove_dir_all(&host_limine_dir) {
                return finish_error(
                    sink,
                    done,
                    format!("failed to purge {}: {err}", host_limine_dir.display()),
                );
            }
        }
        let _ = step_idx;
        done += 1;
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn stage_verified_eac_ca_for_sbctl(sysroot: &SysRoot) -> Result<bool, String> {
    let candidates = [
        sysroot.path("/usr/share/norse-eac/cachyos-eac-ca.der"),
        sysroot.path("/boot/efi/EFI/cachyos-eac/cachyos-eac-ca.der"),
    ];
    for src in candidates {
        if !src.is_file() {
            continue;
        }
        let bytes = fs::read(&src)
            .map_err(|e| format!("failed to read {}: {e}", src.display()))?;
        let (digest, _) = extrepo::sha256_hex_reader(bytes.as_slice(), 64 * 1024)
            .map_err(|e| format!("failed to hash {}: {e}", src.display()))?;
        if digest != eac::CACHYOS_EAC_CA_DER_SHA256 {
            return Err(format!(
                "refusing to stage {}: SHA-256 mismatch (expected {}, got {digest})",
                src.display(),
                eac::CACHYOS_EAC_CA_DER_SHA256
            ));
        }
        let dst = sysroot.path(limine::SBCTL_CUSTOM_EAC_CA_DER);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            write_atomic_file_0644(parent, &dst, &bytes)?;
        }
        return Ok(true);
    }
    Ok(false)
}

fn execute_limine_sbctl_setup(
    include_microsoft: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    if !include_microsoft {
        return finish_error(
            sink,
            0,
            "--microsoft is unconditionally mandatory for sbctl key enrollment to prevent Option ROM lockout.".to_owned(),
        );
    }
    if !sysroot.path("/sys/firmware/efi").exists() {
        return finish_error(
            sink,
            0,
            "System is not booted in UEFI mode (/sys/firmware/efi absent); refusing sbctl setup.".to_owned(),
        );
    }
    let setup_mode_bytes = fs::read(sysroot.path(helper_dispatch::SETUP_MODE_EFIVAR)).ok();
    let in_setup_mode = setup_mode_bytes
        .as_deref()
        .is_some_and(limine::parse_setup_mode_efivar);
    let local_sbctl_keys_present = sysroot.path("/var/lib/sbctl/keys/PK/PK.key").is_file()
        && sysroot.path("/var/lib/sbctl/keys/db/db.key").is_file();
    if !in_setup_mode && !local_sbctl_keys_present {
        return finish_error(
            sink,
            0,
            "UEFI firmware is not in Setup Mode (SetupMode != 1) and no local sbctl PK/db keys exist; clear Secure Boot keys in firmware settings first.".to_owned(),
        );
    }

    let mut step_idx = 1u32;
    let mut done = 0usize;

    // 1. Create root-only 0700 efivars backup dir and back up existing PK/KEK/db/dbx variables.
    let backup_dir = sysroot.path("/var/lib/debian-update/secureboot");
    if let Err(err) = fs::create_dir_all(&backup_dir) {
        return finish_error(
            sink,
            done,
            format!("failed to create {}: {err}", backup_dir.display()),
        );
    }
    let _ = fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700));
    let efivars_dir = sysroot.path("/sys/firmware/efi/efivars");
    if let Ok(entries) = fs::read_dir(&efivars_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("PK-")
                || name.starts_with("KEK-")
                || name.starts_with("db-")
                || name.starts_with("dbx-")
            {
                if let Ok(bytes) = fs::read(entry.path()) {
                    let dst = backup_dir.join(&name);
                    if fs::write(&dst, &bytes).is_ok() {
                        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
                        let _ = fsync_file(&dst);
                    }
                }
            }
        }
    }

    // 2. Stage verified CachyOS EAC CA DER into /var/lib/sbctl/keys/custom/db/ before enrolling.
    if let Err(err) = stage_verified_eac_ca_for_sbctl(sysroot) {
        return finish_error(sink, done, err);
    }

    let sbctl_bin = resolve_sbctl_bin(sysroot).unwrap_or_else(|| limine::SBCTL_BIN.to_owned());

    // 3. Create custom sbctl keys only if they do not already exist (Setup Mode path).
    if in_setup_mode && !sysroot.path("/var/lib/sbctl/keys/db/db.key").is_file() {
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(sbctl_bin.clone()).arg("create-keys"),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    // 4. Enroll keys:
    //    - Setup Mode: full `--microsoft --custom` (+ `--firmware-builtin` unless ASUS/Gigabyte).
    //    - User Mode with existing local sbctl PK/db keys: non-destructive `--append --partial db --custom --ignore-immutable`.
    let mut enroll_args: Vec<&str> = if in_setup_mode {
        let mut args = vec!["enroll-keys", "--microsoft", "--custom"];
        if !eac::board_omits_firmware_builtin(sysroot) {
            args.push("--firmware-builtin");
        }
        args
    } else {
        vec![
            "enroll-keys",
            "--append",
            "--partial",
            "db",
            "--custom",
            "--ignore-immutable",
        ]
    };
    if let Err(err) = limine::reject_forbidden_signer_argv(&enroll_args) {
        return finish_error(sink, done, err.to_string());
    }
    let _ = &mut enroll_args;
    if let Err(err) = run_sanitized_step(
        runner,
        Cmd::new(sbctl_bin).args(enroll_args),
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    done += 1;

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn read_verified_user_file(
    path: &Path,
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if md.file_type().is_symlink() || !md.file_type().is_file() {
        return Err(format!(
            "refusing non-regular or symlink file {}",
            path.display()
        ));
    }
    if md.len() > max_bytes {
        return Err(format!(
            "file {} exceeds maximum size ({} > {max_bytes} bytes)",
            path.display(),
            md.len()
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let (actual_hex, _) = extrepo::sha256_hex_reader(std::io::Cursor::new(&bytes), max_bytes)
        .map_err(|e| format!("hash {}: {e}", path.display()))?;
    if !actual_hex.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "SHA-256 mismatch on {}: expected {}, got {}",
            path.display(),
            expected_sha256,
            actual_hex
        ));
    }
    Ok(bytes)
}

fn execute_configure_readonly_probes(
    categories_csv: &str,
    sysroot: &SysRoot,
    sink: &mut RecordingSink,
) -> RunResult {
    let policy = match debian_update_core::readonly_probes::ProbePolicyConfig::parse_csv(
        categories_csv,
    ) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, 0, err),
    };

    let cfg_path = sysroot.path(debian_update_core::readonly_probes::CONFIG_PATH);
    let rules_path = sysroot.path(debian_update_core::readonly_probes::POLKIT_RULES_PATH);
    let legacy_rules_path =
        sysroot.path(debian_update_core::readonly_probes::LEGACY_POLKIT_RULES_PATH);
    if legacy_rules_path.exists() {
        let _ = fs::remove_file(&legacy_rules_path);
    }

    if let Some(parent) = cfg_path.parent()
        && let Err(err) = fs::create_dir_all(parent)
    {
        return finish_error(
            sink,
            0,
            format!("Failed to create {}: {err}", parent.display()),
        );
    }

    let json = policy.render_config_json();
    if let Err(err) = write_file_atomic_mode(&cfg_path, json.as_bytes(), 0o644) {
        return finish_error(
            sink,
            0,
            format!("Failed to write {}: {err}", cfg_path.display()),
        );
    }

    if let Some(rules_text) = policy.render_polkit_rules() {
        if let Some(parent) = rules_path.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            return finish_error(
                sink,
                0,
                format!("Failed to create {}: {err}", parent.display()),
            );
        }
        if let Err(err) = write_file_atomic_mode(&rules_path, rules_text.as_bytes(), 0o644) {
            return finish_error(
                sink,
                0,
                format!("Failed to write {}: {err}", rules_path.display()),
            );
        }
    } else if rules_path.exists()
        && let Err(err) = fs::remove_file(&rules_path)
    {
        return finish_error(
            sink,
            0,
            format!("Failed to remove {}: {err}", rules_path.display()),
        );
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done: 1,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn write_file_atomic_mode(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlink",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent dir"))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tmp");
    let tmp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)
}

fn execute_limine_check_hash(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let esp_root = match resolve_limine_esp_for_exec(sysroot) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, 0, err),
    };
    let report = limine::verify_limine_blake2b(sysroot, &esp_root, runner);
    if report.ok {
        sink.event(&Event::RunFinished(Summary {
            end: End::Completed,
            done: report.items.len(),
            failed: 0,
            skipped: 0,
        }));
        RunResult {
            exit_code: EXIT_OK,
            stdout: helper_dispatch::format_jsonl_stream(&sink.events),
            stderr: String::new(),
        }
    } else {
        let failed_summary: Vec<String> = report
            .items
            .iter()
            .filter(|i| !i.ok)
            .map(|i| format!("{}: {}", i.target, i.detail))
            .collect();
        finish_error(
            sink,
            0,
            if failed_summary.is_empty() {
                "BLAKE2B NOT OK".to_owned()
            } else {
                format!("BLAKE2B NOT OK — {}", failed_summary.join("; "))
            },
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_limine_apply_config(
    config_path: &Path,
    config_sha256: &str,
    wallpaper_path: Option<&Path>,
    wallpaper_sha256: Option<&str>,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let esp_root = match check_limine_exec_preconditions(sysroot) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, 0, err),
    };

    let cfg_bytes = match read_verified_user_file(config_path, config_sha256, 64 * 1024) {
        Ok(b) => b,
        Err(err) => return finish_error(sink, 0, err),
    };
    let cfg_text = match String::from_utf8(cfg_bytes) {
        Ok(s) => s,
        Err(err) => return finish_error(sink, 0, format!("invalid UTF-8 config: {err}")),
    };
    let mut zone1 = limine::LimineZone1Config::parse_defaults(&cfg_text);

    // Optional wallpaper copy into FAT32 ESP `/EFI/limine/debian/wallpaper.<ext>` (max 16 MiB).
    if let (Some(wp_src), Some(wp_sha)) = (wallpaper_path, wallpaper_sha256) {
        let ext = wp_src
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "bmp") {
            return finish_error(
                sink,
                0,
                format!("Unsupported wallpaper format '.{ext}' (allowed: png, jpg, jpeg, bmp)."),
            );
        }
        let wp_bytes = match read_verified_user_file(wp_src, wp_sha, 16 * 1024 * 1024) {
            Ok(b) => b,
            Err(err) => return finish_error(sink, 0, err),
        };
        let rel = format!("{}/wallpaper.{ext}", limine::LIMINE_DEBIAN_ASSETS_REL);
        let logical_dst = esp_root.join(&rel);
        if let Err(err) = limine::validate_foreign_esp_isolation(&logical_dst) {
            return finish_error(sink, 0, err.to_string());
        }
        let host_dst = sysroot.path(&logical_dst);
        if let Some(parent) = host_dst.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                return finish_error(sink, 0, format!("mkdir {}: {err}", parent.display()));
            }
            if let Err(err) = write_atomic_file_0644(parent, &host_dst, &wp_bytes) {
                return finish_error(sink, 0, err);
            }
        }
        zone1.wallpaper_rel = Some(rel);
    }

    // Preserve LIMINE_ENABLED / SIGNER_MODE / ESP_PATH while updating Zone 1 keys atomically.
    let existing_defaults =
        fs::read_to_string(sysroot.path(limine::LIMINE_DEFAULTS_FILE)).unwrap_or_default();
    let enabled_val = parse_limine_default_kv(&existing_defaults, "LIMINE_ENABLED")
        .unwrap_or_else(|| "yes".to_owned());
    let signer_val = parse_limine_default_kv(&existing_defaults, "SIGNER_MODE")
        .unwrap_or_else(|| "sbctl".to_owned());
    let full_defaults = format!(
        "# Managed by debian-update (Norse Limine)\n\
         LIMINE_ENABLED={enabled_val}\n\
         SIGNER_MODE={signer_val}\n\
         ESP_PATH={}\n\
         {}",
        esp_root.display(),
        zone1.serialize_kv()
    );
    let defaults_host = sysroot.path(limine::LIMINE_DEFAULTS_FILE);
    if let Some(parent) = defaults_host.parent() {
        if let Err(err) = fs::create_dir_all(parent) {
            return finish_error(sink, 0, format!("mkdir {}: {err}", parent.display()));
        }
        if let Err(err) = write_atomic_file_0644(parent, &defaults_host, full_defaults.as_bytes()) {
            return finish_error(sink, 0, err);
        }
    }

    // Run full atomic BootCommit (hashes wallpaper & kernels, enrolls limine.conf, signs EFI).
    let signer_mode = parse_signer_mode_str(&signer_val);
    let mut step_idx = 1u32;
    match execute_limine_boot_commit(
        sysroot,
        runner,
        signer_mode,
        None,
        Some(zone1.snapper_depth),
        false,
        sink,
        &mut step_idx,
    ) {
        Ok(commit) => {
            sink.event(&Event::RunFinished(Summary {
                end: End::Completed,
                done: commit.steps_done + 1,
                failed: 0,
                skipped: 0,
            }));
            RunResult {
                exit_code: EXIT_OK,
                stdout: helper_dispatch::format_jsonl_stream(&sink.events),
                stderr: String::new(),
            }
        }
        Err(err) => finish_error(sink, 0, err),
    }
}

// ---------------------------------------------------------------------------
// Unified systemd-boot Execution Handlers
// ---------------------------------------------------------------------------

struct SdBootSyncResult {
    esp_root: PathBuf,
    steps_done: usize,
}

fn derive_sdboot_base_cmdline(sysroot: &SysRoot) -> String {
    let existing = fs::read_to_string(sysroot.path(sdboot::KERNEL_CMDLINE_PATH))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(cmdline) = existing {
        return cmdline;
    }
    let proc_cmdline = fs::read_to_string(sysroot.path("/proc/cmdline")).unwrap_or_default();
    let kept: Vec<&str> = proc_cmdline
        .split_whitespace()
        .filter(|tok| !tok.starts_with("BOOT_IMAGE=") && !tok.starts_with("initrd="))
        .collect();
    if kept.is_empty() {
        "root=UUID=00000000-0000-0000-0000-000000000000 ro".to_owned()
    } else {
        kept.join(" ")
    }
}

fn install_sdboot_hooks_and_install_conf(sysroot: &SysRoot) -> Result<(), String> {
    let install_conf_host = sysroot.path(sdboot::KERNEL_INSTALL_CONF_PATH);
    if let Some(parent) = install_conf_host.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        write_atomic_file_0644(
            parent,
            &install_conf_host,
            sdboot::render_kernel_install_conf().as_bytes(),
        )?;
    }

    let hooks = [
        (
            sdboot::SDBOOT_KERNEL_POSTINST_HOOK_PATH,
            sdboot::render_sdboot_postinst_hook(),
        ),
        (
            sdboot::SDBOOT_KERNEL_POSTRM_HOOK_PATH,
            sdboot::render_sdboot_postrm_hook(),
        ),
        (
            sdboot::SDBOOT_INITRAMFS_HOOK_PATH,
            sdboot::render_sdboot_initramfs_hook(),
        ),
    ];
    for (path, content) in hooks {
        let host = sysroot.path(path);
        if let Some(parent) = host.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            write_atomic_file_0644(parent, &host, content.as_bytes())?;
            let _ = fs::set_permissions(&host, fs::Permissions::from_mode(0o755));
        }
    }
    Ok(())
}

fn stage_sdboot_efi_binaries(
    sysroot: &SysRoot,
    esp_root: &Path,
    profile: SdBootProfile,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
) -> Result<usize, String> {
    let mut done = 0usize;
    let host_dir = sysroot.path(esp_root.join(sdboot::SDBOOT_ESP_DIR_REL));
    fs::create_dir_all(&host_dir).map_err(|e| format!("mkdir {}: {e}", host_dir.display()))?;

    let copy_first = |candidates: &[&str], dst_rel: &str| -> Result<Option<PathBuf>, String> {
        let logical_dst = esp_root.join(dst_rel);
        sdboot::validate_sdboot_esp_isolation(&logical_dst)?;
        let host_dst = sysroot.path(&logical_dst);
        for cand in candidates {
            let src = sysroot.path(cand);
            if src.is_file() {
                let bytes =
                    fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
                if let Some(parent) = host_dst.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                    write_atomic_file_0644(parent, &host_dst, &bytes)?;
                }
                return Ok(Some(host_dst));
            }
        }
        Ok(None)
    };

    match profile {
        SdBootProfile::StandardShim => {
            if copy_first(
                &[
                    "/usr/lib/shim/shimx64.efi.signed",
                    "/usr/lib/shim/shimx64.efi",
                ],
                sdboot::SDBOOT_SHIM_REL,
            )?
            .is_some()
            {
                done += 1;
            }
            if copy_first(
                &[
                    "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed",
                    "/usr/lib/systemd/boot/efi/systemd-bootx64.efi",
                ],
                sdboot::SDBOOT_SHIM_SECOND_STAGE_REL,
            )?
            .is_some()
            {
                done += 1;
            }
        }
        SdBootProfile::UnifiedEacSbctl => {
            if let Some(host_efi) = copy_first(
                &[
                    "/usr/lib/systemd/boot/efi/systemd-bootx64.efi",
                    "/usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed",
                ],
                sdboot::SDBOOT_EFI_REL,
            )? {
                done += 1;
                if secureboot::secure_boot(sysroot) == SecureBoot::Enabled
                    && !limine::is_eac_protected_path(&host_efi)
                    && !eac::is_protected_eac_binary(&host_efi, None, runner)
                    && sysroot.path(limine::SBCTL_BIN).is_file()
                {
                    let efi_str = host_efi.to_string_lossy().into_owned();
                    run_sanitized_step(
                        runner,
                        Cmd::new(limine::SBCTL_BIN).args(["sign", efi_str.as_str()]),
                        StepId(*step_idx),
                        Step::Apt { packages: 0 },
                        sink,
                    )?;
                    *step_idx += 1;
                    done += 1;
                }
            }
        }
    }
    Ok(done)
}

fn execute_sdboot_sync_commit(
    cfg: &SdBootConfig,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
) -> Result<SdBootSyncResult, String> {
    cfg.validate()?;
    let esp_root = resolve_limine_esp_for_exec(sysroot)?;

    let logical_sdboot_dir = esp_root.join(sdboot::SDBOOT_ESP_DIR_REL);
    let logical_pool_dir = esp_root.join(sdboot::SDBOOT_POOL_REL);
    let logical_loader_conf = esp_root.join(sdboot::SDBOOT_LOADER_CONF_REL);
    let logical_entries_dir = esp_root.join(sdboot::SDBOOT_ENTRIES_DIR_REL);
    for p in [
        &logical_sdboot_dir,
        &logical_pool_dir,
        &logical_loader_conf,
        &logical_entries_dir,
    ] {
        sdboot::validate_sdboot_esp_isolation(p)?;
    }

    let host_pool_dir = sysroot.path(&logical_pool_dir);
    let host_loader_conf = sysroot.path(&logical_loader_conf);
    let host_entries_dir = sysroot.path(&logical_entries_dir);
    fs::create_dir_all(&host_pool_dir)
        .map_err(|e| format!("mkdir {}: {e}", host_pool_dir.display()))?;
    fs::create_dir_all(&host_entries_dir)
        .map_err(|e| format!("mkdir {}: {e}", host_entries_dir.display()))?;

    let mut done = 0usize;

    // 1. Stage EFI binary into isolated EFI/norse-sdboot/.
    done += stage_sdboot_efi_binaries(sysroot, &esp_root, cfg.profile, runner, sink, step_idx)?;

    // 2. Render and atomically write /etc/kernel/cmdline + /etc/kernel/install.conf + hooks.
    let base_cmdline = derive_sdboot_base_cmdline(sysroot);
    let rendered_cmdline = sdboot::render_kernel_cmdline(&base_cmdline, &cfg.cmdline_extra)?;
    let cmdline_host = sysroot.path(sdboot::KERNEL_CMDLINE_PATH);
    if let Some(parent) = cmdline_host.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        write_atomic_file_0644(parent, &cmdline_host, format!("{rendered_cmdline}\n").as_bytes())?;
    }
    install_sdboot_hooks_and_install_conf(sysroot)?;
    done += 1;

    // 3. Discover kernels in /boot (separating non-EAC kernels from CachyOS EAC kernels).
    let host_boot = sysroot.path("/boot");
    let mut all_rels: Vec<String> = fs::read_dir(&host_boot)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_prefix("vmlinuz-").map(str::to_owned)
        })
        .filter(|rel| {
            grub::validate_kernel_rel(rel).is_ok()
                && host_boot.join(format!("vmlinuz-{rel}")).is_file()
                && host_boot.join(format!("initrd.img-{rel}")).is_file()
        })
        .collect();
    all_rels.sort();
    all_rels.reverse();

    // Respect explicit Zone 2 ordering from cfg.entry_order, followed by newest remaining kernels.
    let mut ordered_rels: Vec<String> = Vec::new();
    for pref in &cfg.entry_order {
        if all_rels.contains(pref) && !ordered_rels.contains(pref) {
            ordered_rels.push(pref.clone());
        }
    }
    for rel in &all_rels {
        if !ordered_rels.contains(rel) {
            ordered_rels.push(rel.clone());
        }
    }

    let mut desired_specs: Vec<sdboot::PoolAssetSpec> = Vec::new();
    let mut kernel_pool_paths: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut non_eac_rels: Vec<String> = Vec::new();
    let mut eac_rels: Vec<String> = Vec::new();

    for rel in &ordered_rels {
        let src_vmlinuz = host_boot.join(format!("vmlinuz-{rel}"));
        let src_initrd = host_boot.join(format!("initrd.img-{rel}"));
        let is_eac = rel.to_ascii_lowercase().contains("cachyos-eac")
            || limine::is_eac_protected_path(&src_vmlinuz)
            || eac::is_protected_eac_binary(&src_vmlinuz, None, runner);
        if is_eac {
            eac_rels.push(rel.clone());
            continue;
        }
        let vmlinuz_bytes = fs::read(&src_vmlinuz)
            .map_err(|e| format!("read {}: {e}", src_vmlinuz.display()))?;
        let initrd_bytes = fs::read(&src_initrd)
            .map_err(|e| format!("read {}: {e}", src_initrd.display()))?;
        let vmlinuz_name = sdboot::pool_asset_name("vmlinuz", &vmlinuz_bytes);
        let initrd_name = sdboot::pool_asset_name("initrd", &initrd_bytes);
        desired_specs.push(sdboot::PoolAssetSpec {
            source_path: src_vmlinuz,
            asset_name: vmlinuz_name.clone(),
            size_bytes: vmlinuz_bytes.len() as u64,
        });
        desired_specs.push(sdboot::PoolAssetSpec {
            source_path: src_initrd,
            asset_name: initrd_name.clone(),
            size_bytes: initrd_bytes.len() as u64,
        });
        kernel_pool_paths.insert(
            rel.clone(),
            (
                sdboot::pool_asset_esp_path(&vmlinuz_name),
                sdboot::pool_asset_esp_path(&initrd_name),
            ),
        );
        non_eac_rels.push(rel.clone());
    }

    // 4. Sync deduplicated SHA-256-16 ESP pool (copy only missing assets).
    let existing_pool_names: BTreeSet<String> = fs::read_dir(&host_pool_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let sync_plan = sdboot::plan_esp_pool_sync(&desired_specs, &existing_pool_names);
    let sb_enabled = secureboot::secure_boot(sysroot) == SecureBoot::Enabled;
    let sbctl_available = sysroot.path(limine::SBCTL_BIN).is_file();

    for spec in &sync_plan.to_copy {
        let logical_dst = logical_pool_dir.join(&spec.asset_name);
        sdboot::validate_sdboot_esp_isolation(&logical_dst)?;
        let host_dst = sysroot.path(&logical_dst);
        let bytes = fs::read(&spec.source_path)
            .map_err(|e| format!("read {}: {e}", spec.source_path.display()))?;
        write_atomic_file_0644(&host_pool_dir, &host_dst, &bytes)?;
        done += 1;

        // In Mode 2 (sbctl), sign newly copied non-EAC kernel images — never EAC binaries!
        if cfg.profile == SdBootProfile::UnifiedEacSbctl
            && sb_enabled
            && sbctl_available
            && spec.asset_name.starts_with("vmlinuz-")
            && !limine::is_eac_protected_path(&spec.source_path)
            && !eac::is_protected_eac_binary(&host_dst, None, runner)
        {
            let dst_str = host_dst.to_string_lossy().into_owned();
            run_sanitized_step(
                runner,
                Cmd::new(limine::SBCTL_BIN).args(["sign", dst_str.as_str()]),
                StepId(*step_idx),
                Step::Apt { packages: 0 },
                sink,
            )?;
            *step_idx += 1;
            done += 1;
        }
    }

    // 5. Render managed BLS Type #1 entries (live kernels, untouched EAC, and Snapper snapshots).
    let mut managed_entries: BTreeMap<String, String> = BTreeMap::new();
    let mut first_entry_id: Option<String> = None;

    let machine_id_raw = fs::read_to_string(sysroot.path("/etc/machine-id"))
        .unwrap_or_default()
        .trim()
        .to_owned();
    let machine_id = if !machine_id_raw.is_empty()
        && machine_id_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric())
    {
        machine_id_raw
    } else {
        "debian".to_owned()
    };

    let cpuinfo = fs::read_to_string(sysroot.path("/proc/cpuinfo")).unwrap_or_default();
    let is_intel_cpu = cpuinfo.contains("GenuineIntel");
    let nvidia_present = sysroot.path("/sys/module/nvidia").exists()
        || rendered_cmdline.contains("nvidia-drm.modeset=1");

    for (idx, rel) in ordered_rels.iter().enumerate() {
        let sort_key = format!("norse-{:03}", (idx + 1) * 10);
        if let Some((linux_esp, initrd_esp)) = kernel_pool_paths.get(rel) {
            let entry_name = format!("norse-debian-{rel}.conf");
            let title = format!("Debian GNU/Linux ({rel})");
            let content = sdboot::render_bls_kernel_entry(
                &title,
                rel,
                &sort_key,
                linux_esp,
                initrd_esp,
                &rendered_cmdline,
            )?;
            if first_entry_id.is_none() {
                first_entry_id = Some(entry_name.clone());
            }
            managed_entries.insert(entry_name, content);
        } else if eac_rels.contains(rel) {
            // Copy untouched EAC kernel + initrd into ESP/<machine-id>/linux-cachyos-eac/{vmlinuz,initramfs} (never re-sign!).
            let src_vmlinuz = eac::pristine_eac_vmlinuz_source(sysroot, rel);
            let src_initrd = host_boot.join(format!("initrd.img-{rel}"));
            let eac_esp_dir = sysroot.path(esp_root.join(&machine_id).join("linux-cachyos-eac"));
            fs::create_dir_all(&eac_esp_dir)
                .map_err(|e| format!("mkdir {}: {e}", eac_esp_dir.display()))?;
            let vmlinuz_bytes = fs::read(&src_vmlinuz)
                .map_err(|e| format!("read {}: {e}", src_vmlinuz.display()))?;
            let initrd_bytes = fs::read(&src_initrd)
                .map_err(|e| format!("read {}: {e}", src_initrd.display()))?;
            let dest_vmlinuz = eac_esp_dir.join("vmlinuz");
            write_atomic_file_0644(&eac_esp_dir, &dest_vmlinuz, &vmlinuz_bytes)?;
            let ca_cert = sysroot.path(eac::EAC_CA_CERT_PATH);
            if sysroot.path(SBVERIFY_BIN).is_file()
                && ca_cert.is_file()
                && let Err(msg) = eac::verify_pristine_eac_vmlinuz(runner, &dest_vmlinuz, &ca_cert)
            {
                let _ = fs::remove_file(&dest_vmlinuz);
                return Err(msg);
            }
            write_atomic_file_0644(&eac_esp_dir, &eac_esp_dir.join("initramfs"), &initrd_bytes)?;

            let entry_name = format!("norse-eac-{rel}.conf");
            let content = sdboot::render_bls_eac_entry(
                rel,
                &sort_key,
                &machine_id,
                &rendered_cmdline,
                is_intel_cpu,
                nvidia_present,
            )?;
            if first_entry_id.is_none() {
                first_entry_id = Some(entry_name.clone());
            }
            managed_entries.insert(entry_name, content);
        }
    }

    // Snapper Btrfs snapshots (reusing deduplicated SHA-256-16 pool assets).
    if cfg.snapper_depth > 0
        && let Some(layout) = sdboot::discover_btrfs_snapper_layout(sysroot)
    {
        let host_snap_dir = sysroot.path(&layout.snapshot_dir);
        let mut all_snaps = Vec::new();
        if let Ok(rd) = fs::read_dir(&host_snap_dir) {
            for ent in rd.flatten() {
                let info_xml = ent.path().join("info.xml");
                if let Ok(xml) = fs::read_to_string(&info_xml)
                    && let Some(parsed) = limine::parse_snapper_info_xml(&xml)
                {
                    all_snaps.push(parsed);
                }
            }
        }
        let picked =
            sdboot::filter_snapper_snapshots(&all_snaps, &cfg.snapper_policy, cfg.snapper_depth);
        let overlay_support = sdboot::detect_initramfs_overlay_support(sysroot);

        for (s_idx, snap) in picked.iter().enumerate() {
            let matching_rel = non_eac_rels.iter().find(|rel| {
                sdboot::snapshot_has_kernel_modules(sysroot, &layout.snapshot_dir, snap.num, rel)
            });
            let Some(rel) = matching_rel else {
                continue;
            };
            let Some((linux_esp, initrd_esp)) = kernel_pool_paths.get(rel) else {
                continue;
            };
            let subvol = layout.subvol_for_snapshot(snap.num);
            let sort_key = format!("norse-snap-{:03}", (s_idx + 1) * 10);
            let content = sdboot::render_bls_snapshot_entry(
                snap,
                rel,
                &sort_key,
                linux_esp,
                initrd_esp,
                &rendered_cmdline,
                &subvol,
                overlay_support,
            )?;
            managed_entries.insert(format!("norse-snap-{}.conf", snap.num), content);
        }
    }

    // Write managed `norse-*.conf` entries atomically and prune stale `norse-*.conf` files.
    for (name, content) in &managed_entries {
        let logical_entry = logical_entries_dir.join(name);
        sdboot::validate_sdboot_esp_isolation(&logical_entry)?;
        let host_entry = sysroot.path(&logical_entry);
        write_atomic_file_0644(&host_entries_dir, &host_entry, content.as_bytes())?;
        done += 1;
    }
    if let Ok(rd) = fs::read_dir(&host_entries_dir) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if fname.starts_with("norse-")
                && fname.ends_with(".conf")
                && !managed_entries.contains_key(&fname)
            {
                let _ = fs::remove_file(ent.path());
            }
        }
    }

    // 6. Garbage-collect unreferenced assets in EFI/norse-sdboot/pool/ (preserving all entries).
    let mut all_entries_on_esp: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir(&host_entries_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && p.extension().and_then(|e| e.to_str()) == Some("conf")
                && let Ok(text) = fs::read_to_string(&p)
            {
                all_entries_on_esp.insert(ent.file_name().to_string_lossy().into_owned(), text);
            }
        }
    }
    let current_pool_names: BTreeSet<String> = fs::read_dir(&host_pool_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let referenced = sdboot::referenced_pool_names_from_entries(&all_entries_on_esp);
    let gc_plan = sdboot::plan_esp_pool_gc(&current_pool_names, &referenced);
    for stale in &gc_plan.remove {
        let logical_stale = logical_pool_dir.join(stale);
        sdboot::validate_sdboot_esp_isolation(&logical_stale)?;
        let _ = fs::remove_file(sysroot.path(&logical_stale));
    }

    // 7. Render, validate, and write /loader/loader.conf atomically.
    let loader_conf_text = sdboot::render_loader_conf(cfg, first_entry_id.as_deref());
    sdboot::validate_loader_conf_syntax(&loader_conf_text)?;
    if let Some(parent) = host_loader_conf.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        write_atomic_file_0644(parent, &host_loader_conf, loader_conf_text.as_bytes())?;
    }
    done += 1;

    // 8. Persist /etc/default/norse-sdboot atomically.
    let defaults_host = sysroot.path(sdboot::SDBOOT_DEFAULTS_FILE);
    if let Some(parent) = defaults_host.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        let full_defaults = format!(
            "# Managed by debian-update (Norse systemd-boot)\n\
             SDBOOT_ENABLED=yes\n\
             ESP_PATH={}\n\
             {}",
            esp_root.display(),
            cfg.serialize_kv()
        );
        write_atomic_file_0644(parent, &defaults_host, full_defaults.as_bytes())?;
    }

    Ok(SdBootSyncResult {
        esp_root,
        steps_done: done,
    })
}

fn execute_sdboot_deploy(
    profile_str: &str,
    test_once: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let Some(profile) = SdBootProfile::parse(profile_str) else {
        return finish_error(
            sink,
            0,
            format!("Invalid systemd-boot profile {profile_str:?} (expected 'standard' or 'eac-unified')."),
        );
    };
    let existing_defaults =
        fs::read_to_string(sysroot.path(sdboot::SDBOOT_DEFAULTS_FILE)).unwrap_or_default();
    let mut cfg = SdBootConfig::parse_defaults(&existing_defaults);
    cfg.profile = profile;

    let mut step_idx = 1u32;
    let sync = match execute_sdboot_sync_commit(&cfg, sysroot, runner, sink, &mut step_idx) {
        Ok(s) => s,
        Err(err) => return finish_error(sink, 0, err),
    };
    let mut done = sync.steps_done;

    // Snapshot current efibootmgr -v into previous-bootorder.json before mutating NVRAM.
    let efi_before = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();
    let prev_order_path = sysroot.path(sdboot::SDBOOT_PREV_BOOTORDER_FILE);
    if !prev_order_path.exists()
        && let Some(parent) = prev_order_path.parent()
    {
        let _ = fs::create_dir_all(parent);
        let snap_order = limine::parse_boot_order(&efi_before);
        let snap_json = format!("{{\"boot_order\":{snap_order:?},\"captured\":true}}\n");
        let _ = write_atomic_file_0644(parent, &prev_order_path, snap_json.as_bytes());
    }

    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let esp_partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());
    let existing_sdboot = sdboot::find_sdboot_bootnum_for_esp(&efi_before, esp_partuuid);

    let nvram_loader = match profile {
        SdBootProfile::StandardShim => r"\EFI\norse-sdboot\shimx64.efi",
        SdBootProfile::UnifiedEacSbctl => r"\EFI\norse-sdboot\systemd-bootx64.efi",
    };

    if existing_sdboot.is_none() {
        let (disk, part) = match &esp_info {
            Some(esp) => (esp.disk.clone(), esp.part.clone()),
            None if sysroot.base() != Path::new("/") => ("/dev/nvme0n1".to_owned(), "1".to_owned()),
            None => {
                return finish_error(
                    sink,
                    done,
                    "Could not resolve /boot/efi disk and partition number via findmnt/lsblk for efibootmgr --create-only.".to_owned(),
                );
            }
        };
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args([
                "--create-only",
                "--disk",
                disk.as_str(),
                "--part",
                part.as_str(),
                "--label",
                sdboot::SDBOOT_UEFI_LABEL,
                "--loader",
                nvram_loader,
            ]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    let efi_after = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or(efi_before);

    let Some(sdboot_num) = sdboot::find_sdboot_bootnum_for_esp(&efi_after, esp_partuuid) else {
        return finish_error(
            sink,
            done,
            "Created Debian systemd-boot (Norse) entry but could not resolve its UEFI BootNum from efibootmgr -v.".to_owned(),
        );
    };

    if test_once {
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootnext", sdboot_num.as_str()]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
    } else {
        let grub_num = limine::find_grub_bootnum_for_esp(&efi_after, esp_partuuid);
        let current_order = limine::parse_boot_order(&efi_after);
        let new_order =
            sdboot::compute_sdboot_first_boot_order(&current_order, &sdboot_num, grub_num.as_deref());
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("--delete-bootnext"),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;

        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootorder", new_order.as_str()]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
    }

    let _ = &sync.esp_root;
    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_sdboot_apply_config(
    config_path: &Path,
    config_sha256: &str,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let cfg_bytes = match read_verified_user_file(config_path, config_sha256, 64 * 1024) {
        Ok(b) => b,
        Err(err) => return finish_error(sink, 0, err),
    };
    let cfg_text = match String::from_utf8(cfg_bytes) {
        Ok(s) => s,
        Err(err) => return finish_error(sink, 0, format!("invalid UTF-8 config: {err}")),
    };
    let cfg = SdBootConfig::parse_defaults(&cfg_text);
    let mut step_idx = 1u32;
    match execute_sdboot_sync_commit(&cfg, sysroot, runner, sink, &mut step_idx) {
        Ok(sync) => {
            sink.event(&Event::RunFinished(Summary {
                end: End::Completed,
                done: sync.steps_done,
                failed: 0,
                skipped: 0,
            }));
            RunResult {
                exit_code: EXIT_OK,
                stdout: helper_dispatch::format_jsonl_stream(&sink.events),
                stderr: String::new(),
            }
        }
        Err(err) => finish_error(sink, 0, err),
    }
}

fn execute_sdboot_sync_snapper(
    depth: u8,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let existing_defaults =
        fs::read_to_string(sysroot.path(sdboot::SDBOOT_DEFAULTS_FILE)).unwrap_or_default();
    let mut cfg = SdBootConfig::parse_defaults(&existing_defaults);
    cfg.snapper_depth = depth.min(15);

    let mut step_idx = 1u32;
    match execute_sdboot_sync_commit(&cfg, sysroot, runner, sink, &mut step_idx) {
        Ok(sync) => {
            sink.event(&Event::RunFinished(Summary {
                end: End::Completed,
                done: sync.steps_done,
                failed: 0,
                skipped: 0,
            }));
            RunResult {
                exit_code: EXIT_OK,
                stdout: helper_dispatch::format_jsonl_stream(&sink.events),
                stderr: String::new(),
            }
        }
        Err(err) => finish_error(sink, 0, err),
    }
}

fn execute_sdboot_check(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let esp_root = match resolve_limine_esp_for_exec(sysroot) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, 0, err),
    };
    let report = sdboot::verify_sdboot_state(sysroot, &esp_root, runner);
    if report.ok {
        sink.event(&Event::RunFinished(Summary {
            end: End::Completed,
            done: report.items.len(),
            failed: 0,
            skipped: 0,
        }));
        RunResult {
            exit_code: EXIT_OK,
            stdout: helper_dispatch::format_jsonl_stream(&sink.events),
            stderr: String::new(),
        }
    } else {
        let failed_summary: Vec<String> = report
            .items
            .iter()
            .filter(|i| !i.ok)
            .map(|i| format!("{}: {}", i.target, i.detail))
            .collect();
        finish_error(
            sink,
            0,
            if failed_summary.is_empty() {
                "SDBOOT CHECK FAILED".to_owned()
            } else {
                format!("SDBOOT CHECK FAILED — {}", failed_summary.join("; "))
            },
        )
    }
}

fn execute_sdboot_rollback_grub(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let esp_partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());
    let efi_out = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();

    let Some(grub_num) = limine::find_grub_bootnum_for_esp(&efi_out, esp_partuuid) else {
        return finish_error(
            sink,
            0,
            "Could not resolve Debian GRUB UEFI BootNum from efibootmgr -v; refusing to guess BootOrder.".to_owned(),
        );
    };
    let current_order = limine::parse_boot_order(&efi_out);
    let grub_first = limine::compute_grub_first_boot_order(&current_order, &grub_num);

    let mut step_idx = 1u32;
    let mut done = 0usize;

    if let Err(err) = run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("--delete-bootnext"),
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    if let Err(err) = run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootorder", grub_first.as_str()]),
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    done += 1;

    let defaults_host = sysroot.path(sdboot::SDBOOT_DEFAULTS_FILE);
    if let Some(parent) = defaults_host.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = write_atomic_file_0644(
            parent,
            &defaults_host,
            b"# Managed by debian-update (rolled back to GRUB)\nSDBOOT_ENABLED=no\n",
        );
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

// ---------------------------------------------------------------------------
// rEFInd Boot Manager Execution Handlers (SysRoot-testable)
// ---------------------------------------------------------------------------

struct RefindSyncSummary {
    esp_root: PathBuf,
    steps_done: usize,
}

fn execute_refind_sync_commit(
    cfg: &RefindConfig,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
    step_idx: &mut u32,
) -> Result<RefindSyncSummary, String> {
    cfg.validate()?;
    let esp_root = resolve_limine_esp_for_exec(sysroot)?;

    let logical_refind_dir = esp_root.join(refind::REFIND_ESP_DIR_REL);
    let logical_efi = esp_root.join(refind::REFIND_EFI_REL);
    let logical_conf = esp_root.join(refind::REFIND_CONF_REL);
    let logical_dropin = esp_root.join(refind::REFIND_DROPIN_REL);
    let logical_btrfs = esp_root.join(refind::REFIND_BTRFS_DRIVER_REL);

    for p in [
        &logical_refind_dir,
        &logical_efi,
        &logical_conf,
        &logical_dropin,
        &logical_btrfs,
    ] {
        refind::validate_refind_esp_isolation(p)?;
    }

    let mut done = 0usize;
    let host_refind_dir = sysroot.path(&logical_refind_dir);
    let host_efi = sysroot.path(&logical_efi);
    let host_conf = sysroot.path(&logical_conf);
    let host_dropin = sysroot.path(&logical_dropin);
    let host_btrfs = sysroot.path(&logical_btrfs);
    let host_drivers_dir = host_refind_dir.join("drivers_x64");

    fs::create_dir_all(&host_refind_dir)
        .map_err(|e| format!("create {}: {e}", host_refind_dir.display()))?;

    // 1. Ensure refind package is installed on real host if binary is missing.
    let src_efi_candidates = [
        "/usr/share/refind/refind/refind_x64.efi",
        "/usr/lib/refind/refind/refind_x64.efi",
    ];
    let mut src_efi = src_efi_candidates
        .iter()
        .map(|p| sysroot.path(p))
        .find(|p| p.is_file());

    if src_efi.is_none() && !host_efi.is_file() && sysroot.base() == Path::new("/") {
        run_sanitized_step(
            runner,
            Cmd::new(apt::APT_GET)
                .args([
                    "install",
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "--",
                    "refind",
                ])
                .env("DEBIAN_FRONTEND", "noninteractive"),
            StepId(*step_idx),
            Step::Apt { packages: 1 },
            sink,
        )?;
        *step_idx += 1;
        done += 1;
        src_efi = src_efi_candidates
            .iter()
            .map(|p| sysroot.path(p))
            .find(|p| p.is_file());
    }

    // 2. Sync refind_x64.efi into EFI/refind/refind_x64.efi
    let mut synced_efi = false;
    if let Some(src) = src_efi {
        let bytes = fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
        let existing = fs::read(&host_efi).ok();
        if existing.as_deref() != Some(bytes.as_slice()) {
            write_atomic_file_0644(&host_refind_dir, &host_efi, &bytes)?;
            done += 1;
            synced_efi = true;
        }
    } else if !host_efi.is_file() {
        return Err(
            "rEFInd binary (refind_x64.efi) not found in /usr/share/refind or on ESP.".to_owned(),
        );
    }

    // 3. Sync btrfs_x64.efi driver when enabled
    let mut synced_btrfs = false;
    if cfg.enable_btrfs_driver {
        let src_btrfs_candidates = [
            "/usr/share/refind/refind/drivers_x64/btrfs_x64.efi",
            "/usr/lib/refind/refind/drivers_x64/btrfs_x64.efi",
        ];
        if let Some(src) = src_btrfs_candidates
            .iter()
            .map(|p| sysroot.path(p))
            .find(|p| p.is_file())
        {
            fs::create_dir_all(&host_drivers_dir)
                .map_err(|e| format!("create {}: {e}", host_drivers_dir.display()))?;
            let bytes = fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
            let existing = fs::read(&host_btrfs).ok();
            if existing.as_deref() != Some(bytes.as_slice()) {
                write_atomic_file_0644(&host_drivers_dir, &host_btrfs, &bytes)?;
                done += 1;
                synced_btrfs = true;
            }
        }
    }

    // 4. Sign EFI/refind/refind_x64.efi and btrfs_x64.efi with sbctl if Mode 2 Secure Boot is active
    let sb_enabled = secureboot::secure_boot(sysroot) == SecureBoot::Enabled;
    let sbctl_available = sysroot.path(limine::SBCTL_BIN).is_file();
    if sb_enabled && sbctl_available {
        if synced_efi || host_efi.is_file() {
            let efi_str = host_efi.to_string_lossy().into_owned();
            run_sanitized_step(
                runner,
                Cmd::new(limine::SBCTL_BIN).args(["sign", efi_str.as_str()]),
                StepId(*step_idx),
                Step::Apt { packages: 0 },
                sink,
            )?;
            *step_idx += 1;
            done += 1;
        }
        if cfg.enable_btrfs_driver && (synced_btrfs || host_btrfs.is_file()) {
            let btrfs_str = host_btrfs.to_string_lossy().into_owned();
            run_sanitized_step(
                runner,
                Cmd::new(limine::SBCTL_BIN).args(["sign", btrfs_str.as_str()]),
                StepId(*step_idx),
                Step::Apt { packages: 0 },
                sink,
            )?;
            *step_idx += 1;
            done += 1;
        }
    }

    // 5. Persist /etc/default/norse-refind
    let defaults_host = sysroot.path(refind::REFIND_DEFAULTS_FILE);
    if let Some(parent) = defaults_host.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        write_atomic_file_0644(parent, &defaults_host, cfg.serialize_kv().as_bytes())?;
        done += 1;
    }

    // 6. Render and write EFI/refind/norse-refind.conf drop-in
    let base_root_flags = fs::read_to_string(sysroot.path("/proc/cmdline"))
        .or_else(|_| fs::read_to_string(sysroot.path("/etc/kernel/cmdline")))
        .unwrap_or_else(|_| "root=LABEL=debian ro".to_owned());
    let esp_has_windows = sysroot
        .path(esp_root.join("EFI/Microsoft/Boot/bootmgfw.efi"))
        .is_file();
    let eac_bootnum = if sysroot
        .path(esp_root.join("EFI/cachyos-eac/systemd-bootx64.efi"))
        .is_file()
    {
        let esp_info_for_eac = resolve_esp_partition_info(sysroot, runner);
        runner
            .run(&sanitize_cmd(
                Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v"),
            ))
            .ok()
            .filter(|o| o.success())
            .and_then(|o| {
                eac::find_eac_bootnum_for_esp(
                    &o.stdout_text(),
                    esp_info_for_eac.as_ref().and_then(|e| e.partuuid.as_deref()),
                )
            })
    } else {
        None
    };
    let dropin_text = refind::render_norse_refind_dropin_with_eac(
        cfg,
        &base_root_flags,
        esp_has_windows,
        eac_bootnum.as_deref(),
    );
    write_atomic_file_0644(&host_refind_dir, &host_dropin, dropin_text.as_bytes())?;
    done += 1;

    // 7. Idempotently ensure `include norse-refind.conf` in EFI/refind/refind.conf without
    //    destroying user edits.
    let existing_conf = fs::read_to_string(&host_conf)
        .unwrap_or_else(|_| "# rEFInd configuration\n".to_owned());
    let updated_conf = refind::ensure_include_line(&existing_conf);
    if !host_conf.is_file() || updated_conf != existing_conf {
        write_atomic_file_0644(&host_refind_dir, &host_conf, updated_conf.as_bytes())?;
        done += 1;
    }

    Ok(RefindSyncSummary {
        esp_root,
        steps_done: done,
    })
}

fn execute_refind_deploy(
    test_once: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let existing_defaults =
        fs::read_to_string(sysroot.path(refind::REFIND_DEFAULTS_FILE)).unwrap_or_default();
    let cfg = RefindConfig::parse_defaults(&existing_defaults);

    let mut step_idx = 1u32;
    let sync = match execute_refind_sync_commit(&cfg, sysroot, runner, sink, &mut step_idx) {
        Ok(s) => s,
        Err(err) => return finish_error(sink, 0, err),
    };
    let mut done = sync.steps_done;

    // Snapshot current efibootmgr -v into previous-bootorder.json before mutating NVRAM.
    let efi_before = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();
    let prev_order_path = sysroot.path(refind::REFIND_PREV_BOOTORDER_FILE);
    if !prev_order_path.exists()
        && let Some(parent) = prev_order_path.parent()
    {
        let _ = fs::create_dir_all(parent);
        let snap_order = limine::parse_boot_order(&efi_before);
        let snap_json = format!("{{\"boot_order\":{snap_order:?},\"captured\":true}}\n");
        let _ = write_atomic_file_0644(parent, &prev_order_path, snap_json.as_bytes());
    }

    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let esp_partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());
    let existing_refind = refind::find_refind_bootnum_for_esp(&efi_before, esp_partuuid);

    if existing_refind.is_none() {
        let (disk, part) = match &esp_info {
            Some(esp) => (esp.disk.clone(), esp.part.clone()),
            None if sysroot.base() != Path::new("/") => ("/dev/nvme0n1".to_owned(), "1".to_owned()),
            None => {
                return finish_error(
                    sink,
                    done,
                    "Could not resolve /boot/efi disk and partition number via findmnt/lsblk for efibootmgr --create-only.".to_owned(),
                );
            }
        };
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args([
                "--create-only",
                "--disk",
                disk.as_str(),
                "--part",
                part.as_str(),
                "--label",
                refind::REFIND_UEFI_LABEL,
                "--loader",
                r"\EFI\refind\refind_x64.efi",
            ]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    let efi_after = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or(efi_before);

    let Some(refind_num) = refind::find_refind_bootnum_for_esp(&efi_after, esp_partuuid) else {
        return finish_error(
            sink,
            done,
            "Created rEFInd Boot Manager (Norse) entry but could not resolve its UEFI BootNum from efibootmgr -v.".to_owned(),
        );
    };

    if test_once {
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootnext", refind_num.as_str()]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
    } else {
        let grub_num = limine::find_grub_bootnum_for_esp(&efi_after, esp_partuuid);
        let current_order = limine::parse_boot_order(&efi_after);
        let new_order = refind::compute_refind_first_boot_order(
            &current_order,
            &refind_num,
            grub_num.as_deref(),
        );
        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("--delete-bootnext"),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;

        if let Err(err) = run_sanitized_step(
            runner,
            Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootorder", new_order.as_str()]),
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
    }

    let _ = &sync.esp_root;
    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_refind_apply_config(
    config_path: &Path,
    config_sha256: &str,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let cfg_bytes = match read_verified_user_file(config_path, config_sha256, 64 * 1024) {
        Ok(b) => b,
        Err(err) => return finish_error(sink, 0, err),
    };
    let cfg_text = match String::from_utf8(cfg_bytes) {
        Ok(s) => s,
        Err(err) => return finish_error(sink, 0, format!("invalid UTF-8 config: {err}")),
    };
    let cfg = RefindConfig::parse_defaults(&cfg_text);
    let mut step_idx = 1u32;
    match execute_refind_sync_commit(&cfg, sysroot, runner, sink, &mut step_idx) {
        Ok(sync) => {
            sink.event(&Event::RunFinished(Summary {
                end: End::Completed,
                done: sync.steps_done,
                failed: 0,
                skipped: 0,
            }));
            RunResult {
                exit_code: EXIT_OK,
                stdout: helper_dispatch::format_jsonl_stream(&sink.events),
                stderr: String::new(),
            }
        }
        Err(err) => finish_error(sink, 0, err),
    }
}

fn execute_refind_check(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let esp_root = match resolve_limine_esp_for_exec(sysroot) {
        Ok(p) => p,
        Err(err) => return finish_error(sink, 0, err),
    };
    let report = refind::verify_refind_state(sysroot, &esp_root, runner);
    if report.ok {
        sink.event(&Event::RunFinished(Summary {
            end: End::Completed,
            done: report.items.len(),
            failed: 0,
            skipped: 0,
        }));
        RunResult {
            exit_code: EXIT_OK,
            stdout: helper_dispatch::format_jsonl_stream(&sink.events),
            stderr: String::new(),
        }
    } else {
        let failed_summary: Vec<String> = report
            .items
            .iter()
            .filter(|i| !i.ok)
            .map(|i| format!("{}: {}", i.target, i.detail))
            .collect();
        finish_error(
            sink,
            0,
            if failed_summary.is_empty() {
                "REFIND CHECK FAILED".to_owned()
            } else {
                format!("REFIND CHECK FAILED — {}", failed_summary.join("; "))
            },
        )
    }
}

/// Executes a system-scoped tweak apply or revert atomically under `sysroot` (never writing empty
/// `/dev/stdin` files) and triggers the appropriate Debian runtime reload command so changes apply
/// immediately as well as across reboots.
fn execute_system_tweak(
    tweak: debian_update_core::tweaks::TweakId,
    apply: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    use debian_update_core::tweaks::{self, TweakId};

    let spec = tweaks::spec(tweak);
    let target = sysroot.path(spec.target_path);
    let mut done = 0usize;

    if apply {
        let Some(parent) = target.parent() else {
            return finish_error(
                sink,
                0,
                format!("Invalid target path for tweak '{}'.", spec.key),
            );
        };
        if let Err(err) = fs::create_dir_all(parent) {
            return finish_error(
                sink,
                0,
                format!("Failed to create directory {}: {err}", parent.display()),
            );
        }
        let body = tweaks::render_file(tweak);
        if let Err(err) = write_atomic_file_0644(parent, &target, body.as_bytes()) {
            return finish_error(
                sink,
                0,
                format!("Failed to write {}: {err}", target.display()),
            );
        }
        done += 1;
    } else if target.exists() {
        if let Err(err) = fs::remove_file(&target) {
            return finish_error(
                sink,
                0,
                format!("Failed to remove {}: {err}", target.display()),
            );
        }
        done += 1;
    }

    let is_systemd = debian_update_core::distro::effective_systemd(sysroot);
    let mut reload_cmds: Vec<Cmd> = Vec::new();
    match tweak {
        TweakId::FileLimits | TweakId::ShaderDiskCache | TweakId::PipewireQuantum => {}
        TweakId::TransparentHugepages => {
            if apply && is_systemd {
                reload_cmds.push(
                    Cmd::new("/usr/bin/systemd-tmpfiles").args(["--create", spec.target_path]),
                );
            }
        }
        TweakId::TcpBbr => {
            reload_cmds.push(Cmd::new("/usr/sbin/sysctl").args(["--system"]));
        }
        TweakId::Ntsync => {
            if apply {
                reload_cmds.push(Cmd::new("/usr/sbin/modprobe").args(["ntsync"]));
            }
        }
        TweakId::GamepadForcefield | TweakId::NvmeDirectIo => {
            reload_cmds.push(Cmd::new("/usr/bin/udevadm").args(["control", "--reload-rules"]));
            reload_cmds.push(Cmd::new("/usr/bin/udevadm").args(["trigger"]));
        }
        TweakId::FastBootShutdown => {
            if is_systemd {
                reload_cmds.push(Cmd::new(helper_dispatch::SYSTEMCTL_BIN).args(["daemon-reexec"]));
            }
        }
    }

    for (idx, cmd) in reload_cmds.into_iter().enumerate() {
        let id = StepId(u32::try_from(idx + 2).unwrap_or(u32::MAX));
        if let Err(err) = run_sanitized_step(runner, cmd, id, Step::Apt { packages: 0 }, sink) {
            return finish_error(sink, done, err);
        }
        done += 1;
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_refind_rollback_grub(
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    let esp_info = resolve_esp_partition_info(sysroot, runner);
    let esp_partuuid = esp_info.as_ref().and_then(|e| e.partuuid.as_deref());
    let efi_out = runner
        .run(&sanitize_cmd(Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("-v")))
        .ok()
        .filter(|o| o.success())
        .map(|o| o.stdout_text())
        .unwrap_or_default();

    let Some(grub_num) = limine::find_grub_bootnum_for_esp(&efi_out, esp_partuuid) else {
        return finish_error(
            sink,
            0,
            "Could not resolve Debian GRUB UEFI BootNum from efibootmgr -v; refusing to guess BootOrder.".to_owned(),
        );
    };
    let current_order = limine::parse_boot_order(&efi_out);
    let grub_first = limine::compute_grub_first_boot_order(&current_order, &grub_num);

    let mut step_idx = 1u32;
    let mut done = 0usize;

    if let Err(err) = run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).arg("--delete-bootnext"),
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    if let Err(err) = run_sanitized_step(
        runner,
        Cmd::new(helper_dispatch::EFIBOOTMGR_BIN).args(["--bootorder", grub_first.as_str()]),
        StepId(step_idx),
        Step::Apt { packages: 0 },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    done += 1;

    let defaults_host = sysroot.path(refind::REFIND_DEFAULTS_FILE);
    if let Some(parent) = defaults_host.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = write_atomic_file_0644(
            parent,
            &defaults_host,
            b"# Managed by debian-update (rolled back to GRUB)\nREFIND_ENABLED=no\n",
        );
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

/// Executes `install-held-safe` (`HelperVerb::InstallHeldSafe`) with fail-closed lock-held
/// re-simulation immediately before dpkg execution:
/// 1. Acquires non-blocking `File::try_lock()` on `<sysroot>/var/lib/dpkg/lock-frontend` when present.
/// 2. Checks `dpkg::interrupted`, `apt::held`, and runs a fresh non-locking `apt-get -s` simulation.
/// 3. Enforces `removals == 0`, zero downgrades, zero holds, zero foreign origins, and exact
///    [`update_order::OrderDigest`] match (`PlanDrifted` abort on any mismatch).
/// 4. Drops the frontend lock and runs `apt-get` with `--no-remove`,
///    `-o APT::Get::Remove=false`, `-o APT::Get::Allow-Downgrades=false`, and
///    `-o APT::Get::Allow-Change-Held-Packages=false`.
/// 5. Restores `apt-mark auto` on packages that were auto-installed prior to the run.
fn execute_install_held_safe(
    order_digest: &str,
    with_upgrade: bool,
    packages: &[String],
    include_flatpak: bool,
    include_snap: bool,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    sink: &mut RecordingSink,
) -> RunResult {
    use debian_update_core::apt::AptCheck;
    use debian_update_core::distro::{self, DistroKind, DistroProfile};
    use debian_update_core::dpkg;
    use debian_update_core::plan::PlanFingerprint;
    use debian_update_core::update_order::{
        OrderDigest, OrderExecutionMode, compute_preserve_auto_marks, simulate_install_held_safe,
        simulate_joint_upgrade, validate_zero_removal_simulation,
    };

    // 1. Acquire non-blocking frontend lock if present on sysroot to eliminate TOCTOU drift.
    let lock_path = sysroot.path("/var/lib/dpkg/lock-frontend");
    let frontend_lock = if lock_path.is_file() {
        let file = match OpenOptions::new().read(true).write(true).open(&lock_path) {
            Ok(f) => f,
            Err(err) => {
                return finish_error(
                    sink,
                    0,
                    format!("Cannot open /var/lib/dpkg/lock-frontend: {err}"),
                );
            }
        };
        if let Err(err) = file.try_lock() {
            return finish_error(
                sink,
                0,
                format!(
                    "Package manager lock /var/lib/dpkg/lock-frontend is busy ({err}); aborting safely with zero changes."
                ),
            );
        }
        Some(file)
    } else {
        None
    };

    if dpkg::interrupted(sysroot).unwrap_or(false) {
        drop(frontend_lock);
        return finish_error(
            sink,
            0,
            "An interrupted dpkg run was detected; repair packages before installing held-back packages."
                .to_owned(),
        );
    }

    let distro_kind = if sysroot.base() == Path::new("/") || distro::has_os_identity(sysroot) {
        DistroProfile::detect(sysroot).kind
    } else {
        DistroKind::Debian
    };

    let held_pkgs = match apt::held(runner) {
        Ok(h) => h,
        Err(err) => {
            drop(frontend_lock);
            return finish_error(
                sink,
                0,
                format!("Could not verify apt-mark showhold before execution: {err}"),
            );
        }
    };
    let manual_pkgs = apt::manual_packages(runner).unwrap_or_default();

    let sim = match if with_upgrade {
        simulate_joint_upgrade(runner, packages)
    } else {
        simulate_install_held_safe(runner, packages)
    } {
        AptCheck::Ok(s) => s,
        AptCheck::Failed(msg) | AptCheck::Unknown(msg) => {
            drop(frontend_lock);
            return finish_error(
                sink,
                0,
                format!("Re-simulation failed under dpkg lock: {msg}"),
            );
        }
    };

    if let Err(abort) =
        validate_zero_removal_simulation(&sim, None, packages, &held_pkgs, distro_kind)
    {
        drop(frontend_lock);
        return finish_error(sink, 0, abort.to_string());
    }

    let mode = if with_upgrade {
        OrderExecutionMode::UpgradeWithSafeHeld
    } else {
        OrderExecutionMode::InstallHeldSafeOnly
    };
    let sim_fp = PlanFingerprint::from_simulation(&sim);
    let actual_digest = OrderDigest::compute(distro_kind, mode, &sim_fp, packages);
    if actual_digest.as_str() != order_digest {
        drop(frontend_lock);
        sink.event(&Event::Warning {
            step: None,
            warning: Warning::PlanChanged,
        });
        return finish_error(
            sink,
            0,
            format!(
                "The plan changed since you looked. Look again. (expected {order_digest}, got {})",
                actual_digest.as_str()
            ),
        );
    }

    let preserve_auto = compute_preserve_auto_marks(packages, &manual_pkgs);

    // Drop the frontend lock immediately before spawning `apt-get` (which acquires it itself and
    // enforces hard `--no-remove` / `Allow-Downgrades=false` / `Allow-Change-Held-Packages=false`).
    drop(frontend_lock);

    let mut apt_cmd = Cmd::new(apt::APT_GET).args([
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "-o",
        "APT::Get::Remove=false",
        "-o",
        "APT::Get::Allow-Downgrades=false",
        "-o",
        "APT::Get::Allow-Change-Held-Packages=false",
    ]);
    apt_cmd = if with_upgrade {
        apt_cmd.args(["upgrade", "--with-new-pkgs", "--no-remove", "-y", "--"])
    } else {
        apt_cmd.args(["install", "--no-remove", "-y", "--"])
    };
    apt_cmd = apt_cmd
        .args(packages.iter().cloned())
        .env("DEBIAN_FRONTEND", "noninteractive");

    let mut done = 0usize;
    let mut step_idx = 1u32;
    let apt_pkg_count = sim.changes.len().max(packages.len());
    if let Err(err) = run_sanitized_step(
        runner,
        apt_cmd,
        StepId(step_idx),
        Step::Apt {
            packages: apt_pkg_count,
        },
        sink,
    ) {
        return finish_error(sink, done, err);
    }
    step_idx += 1;
    done += 1;

    if !preserve_auto.is_empty() {
        let mark_cmd = Cmd::new(apt::APT_MARK)
            .args(["auto", "--"])
            .args(preserve_auto.iter().cloned());
        if let Err(err) = run_sanitized_step(
            runner,
            mark_cmd,
            StepId(step_idx),
            Step::Apt { packages: 0 },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    if include_flatpak && sysroot.path(flatpak::FLATPAK).is_file() {
        let flatpak_cmd = Cmd::new(flatpak::FLATPAK)
            .args(["update", "--system", "--noninteractive", "-y"])
            .timeout(flatpak::MUTATE_TIMEOUT);
        if let Err(err) = run_sanitized_step(
            runner,
            flatpak_cmd,
            StepId(step_idx),
            Step::Flatpak {
                refname: "system".to_owned(),
            },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        step_idx += 1;
        done += 1;
    }

    if include_snap
        && !snap::is_nosnap_pinned(sysroot)
        && sysroot.path(snap::SNAP).is_file()
    {
        let snap_cmd = Cmd::new(snap::SNAP).arg("refresh");
        if let Err(err) = run_sanitized_step(
            runner,
            snap_cmd,
            StepId(step_idx),
            Step::Snap {
                name: "all".to_owned(),
            },
            sink,
        ) {
            return finish_error(sink, done, err);
        }
        done += 1;
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

fn execute_open_request(
    req: &HelperRequest,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    config: &ExecConfig,
    by_drill: bool,
) -> RunResult {
    let mut sink = RecordingSink::new();
    sink.event(&Event::RunStarted);
    if by_drill {
        sink.event(&Event::Note {
            step: None,
            note: Note::DrillOpen,
        });
    }

    // Stage 2 fail-closed two-way distro isolation gate before ANY privileged mutation or script write.
    if let Err(reason) = helper_dispatch::enforce_distro_shield(req, sysroot) {
        return finish_error(&mut sink, 0, reason);
    }

    // Special-cased verbs with anti-TOCTOU file verification and multi-stage hooks.
    if let HelperRequest::ApplyCachyosBundle {
        manifest_path,
        manifest_sha256,
    } = req
    {
        return execute_cachyos_bundle(
            manifest_path,
            manifest_sha256,
            sysroot,
            runner,
            config,
            &mut sink,
        );
    }

    if let HelperRequest::InstallLocalDeb {
        deb_path, sha256, ..
    } = req
    {
        let mut allowed_uids = vec![config.expected_uid];
        if config.expected_uid == 0
            && let Some(caller_uid) = pkexec_caller_uid()
            && caller_uid != 0
        {
            allowed_uids.push(caller_uid);
        }
        let staged_copy = match verify_and_stage_local_deb(
            deb_path,
            &allowed_uids,
            config.expected_uid,
            sha256,
            DEFAULT_MAX_ARTIFACT_BYTES,
        ) {
            Ok(staged) => staged,
            Err(err) => {
                return finish_error(
                    &mut sink,
                    0,
                    format!("local .deb verification failed: {err}"),
                );
            }
        };
        let install_target = staged_copy
            .as_ref()
            .map(|(_, file_path)| file_path.as_path())
            .unwrap_or(deb_path.as_path());
        if let Err(reason) = helper_dispatch::validate_local_deb_for_distro(install_target, sysroot, runner) {
            if let Some((stage_dir, _)) = staged_copy {
                let _ = fs::remove_dir_all(stage_dir);
            }
            return finish_error(&mut sink, 0, reason);
        }
        let deb_str = install_target.to_string_lossy().into_owned();
        let cmd = Cmd::new(apt::APT_GET)
            .args(["install", "-y", "--", deb_str.as_str()])
            .env("DEBIAN_FRONTEND", "noninteractive");
        let step_res =
            run_sanitized_step(runner, cmd, StepId(1), Step::Apt { packages: 1 }, &mut sink);
        if let Some((stage_dir, _)) = staged_copy {
            let _ = fs::remove_dir_all(stage_dir);
        }
        if let Err(err) = step_res {
            return finish_error(&mut sink, 0, err);
        }
        sink.event(&Event::RunFinished(Summary {
            end: End::Completed,
            done: 1,
            failed: 0,
            skipped: 0,
        }));
        return RunResult {
            exit_code: EXIT_OK,
            stdout: helper_dispatch::format_jsonl_stream(&sink.events),
            stderr: String::new(),
        };
    }

    if let HelperRequest::GrubUpdateCmdline { cmdline } = req {
        return execute_grub_update_cmdline(cmdline, sysroot, runner, &mut sink);
    }

    if let HelperRequest::EacSetupGrub {
        manifest_path,
        manifest_sha256,
        allow_grub_shimless,
        ack_recovery_keys,
    } = req
    {
        return execute_eac_setup_grub(
            manifest_path,
            manifest_sha256,
            *allow_grub_shimless,
            *ack_recovery_keys,
            sysroot,
            runner,
            config,
            &mut sink,
        );
    }

    if let HelperRequest::EacBootNext { reboot } = req {
        return execute_eac_boot_next(*reboot, sysroot, runner, &mut sink);
    }

    if let HelperRequest::EacRollback { restore_grub_shim } = req {
        return execute_eac_rollback(*restore_grub_shim, sysroot, runner, &mut sink);
    }

    if let HelperRequest::KernelRemove { release } = req {
        return execute_kernel_remove(release, sysroot, runner, &mut sink);
    }

    if let HelperRequest::DiskMountAdd {
        uuid,
        fs_type,
        mount_point,
        preset,
        timeout_secs,
        identify_as,
        mount_options,
        passno,
    } = req
    {
        return execute_disk_mount_add(
            identify_as,
            uuid,
            fs_type,
            mount_point,
            preset,
            *timeout_secs,
            mount_options.as_deref(),
            *passno,
            sysroot,
            runner,
            config,
            &mut sink,
        );
    }

    if let HelperRequest::DiskMountRemove {
        uuid,
        mount_point,
        identify_as,
    } = req
    {
        return execute_disk_mount_remove(
            identify_as,
            uuid,
            mount_point,
            sysroot,
            runner,
            &mut sink,
        );
    }

    if let HelperRequest::DiskMountUnmount { mount_point } = req {
        return execute_disk_mount_unmount(mount_point, runner, &mut sink);
    }

    if let HelperRequest::ConfigureReadonlyProbes { categories } = req {
        return execute_configure_readonly_probes(categories, sysroot, &mut sink);
    }

    if let HelperRequest::LimineDeploy {
        test_once,
        signer_mode,
    } = req
    {
        return execute_limine_deploy(*test_once, signer_mode, sysroot, runner, &mut sink);
    }

    if let HelperRequest::LimineCommit { kernel_version } = req {
        return execute_limine_sync(kernel_version.as_deref(), None, sysroot, runner, &mut sink);
    }

    if let HelperRequest::LimineSnapperSync { depth } = req {
        return execute_limine_sync(None, Some(*depth), sysroot, runner, &mut sink);
    }

    if let HelperRequest::LimineRollbackGrub { purge_limine_dir } = req {
        return execute_limine_rollback(*purge_limine_dir, sysroot, runner, &mut sink);
    }

    if let HelperRequest::LimineSbctlSetup { include_microsoft } = req {
        return execute_limine_sbctl_setup(*include_microsoft, sysroot, runner, &mut sink);
    }

    if let HelperRequest::LimineCheckHash = req {
        return execute_limine_check_hash(sysroot, runner, &mut sink);
    }

    if let HelperRequest::LimineApplyConfig {
        config_path,
        config_sha256,
        wallpaper_path,
        wallpaper_sha256,
    } = req
    {
        return execute_limine_apply_config(
            config_path,
            config_sha256,
            wallpaper_path.as_deref(),
            wallpaper_sha256.as_deref(),
            sysroot,
            runner,
            &mut sink,
        );
    }

    if let HelperRequest::SdbootDeploy { profile, test_once } = req {
        return execute_sdboot_deploy(profile, *test_once, sysroot, runner, &mut sink);
    }

    if let HelperRequest::SdbootApplyConfig {
        config_path,
        config_sha256,
    } = req
    {
        return execute_sdboot_apply_config(config_path, config_sha256, sysroot, runner, &mut sink);
    }

    if let HelperRequest::SdbootSyncSnapper { depth } = req {
        return execute_sdboot_sync_snapper(*depth, sysroot, runner, &mut sink);
    }

    if let HelperRequest::SdbootCheck = req {
        return execute_sdboot_check(sysroot, runner, &mut sink);
    }

    if let HelperRequest::SdbootRollbackGrub = req {
        return execute_sdboot_rollback_grub(sysroot, runner, &mut sink);
    }

    if let HelperRequest::RefindDeploy { test_once } = req {
        return execute_refind_deploy(*test_once, sysroot, runner, &mut sink);
    }

    if let HelperRequest::RefindApplyConfig {
        config_path,
        config_sha256,
    } = req
    {
        return execute_refind_apply_config(config_path, config_sha256, sysroot, runner, &mut sink);
    }

    if let HelperRequest::RefindCheck = req {
        return execute_refind_check(sysroot, runner, &mut sink);
    }

    if let HelperRequest::RefindRollbackGrub = req {
        return execute_refind_rollback_grub(sysroot, runner, &mut sink);
    }

    if let HelperRequest::InstallHeldSafe {
        order_digest,
        with_upgrade,
        packages,
        include_flatpak,
        include_snap,
        ..
    } = req
    {
        return execute_install_held_safe(
            order_digest,
            *with_upgrade,
            packages,
            *include_flatpak,
            *include_snap,
            sysroot,
            runner,
            &mut sink,
        );
    }

    // Enforce all domain safety preconditions (plan drift, desktop veto, sensitive conffiles,
    // unmanaged tweak/firewall conflicts, running kernel guard, NVIDIA .run leftovers).
    let ctx = HelperContext {
        root: sysroot,
        runner,
        user_home: None,
        allow_drill_override: true,
    };
    let commands = match resolve_preview_outcome(req, sysroot, runner, &ctx) {
        Ok(cmds) => cmds,
        Err(DispatchOutcome::PlanDrifted { detail }) => {
            sink.event(&Event::Warning {
                step: None,
                warning: Warning::PlanChanged,
            });
            return finish_error(&mut sink, 0, detail);
        }
        Err(DispatchOutcome::SafetyRefused { reason }) => {
            return finish_error(&mut sink, 0, reason);
        }
        Err(DispatchOutcome::InvalidRequest { reason }) => {
            sink.event(&Event::RunFinished(Summary {
                end: End::NothingChanged,
                done: 0,
                failed: 1,
                skipped: 0,
            }));
            return RunResult {
                exit_code: EXIT_USAGE,
                stdout: helper_dispatch::format_jsonl_stream(&sink.events),
                stderr: format!("{BIN_NAME}: {reason}\n"),
            };
        }
        Err(DispatchOutcome::GateClosed { verb, reason }) => {
            return RunResult {
                exit_code: EXIT_GATE_CLOSED,
                stdout: helper_dispatch::format_jsonl_stream(&sink.events),
                stderr: format!(
                    "{BIN_NAME}: refused to execute '{}': {reason}\n",
                    verb.as_str()
                ),
            };
        }
        Err(DispatchOutcome::PreviewReady { commands, .. }) => commands,
    };

    if let HelperRequest::ApplyTweak { tweak } = req {
        return execute_system_tweak(*tweak, true, sysroot, runner, &mut sink);
    }
    if let HelperRequest::RevertTweak { tweak } = req {
        return execute_system_tweak(*tweak, false, sysroot, runner, &mut sink);
    }

    if is_limine_verb(req.verb())
        && let Err(reason) = validate_limine_execution_commands(&commands)
    {
        return finish_error(&mut sink, 0, reason);
    }

    // When `apply-plan --defer-nvidia-dkms` is requested by RustGuard during a unified update
    // (because a CachyOS NVIDIA bundle follows immediately after APT), write the runtime defer
    // flag so Debian kernel postinst skips building stale NVIDIA DKMS + initramfs twice.
    let defer_flag_written = if matches!(
        req,
        HelperRequest::ApplyPlan {
            defer_nvidia_dkms: true,
            ..
        }
    ) {
        let flag = sysroot.path(nvidia::DEFER_DKMS_FLAG_PATH);
        if let Some(parent) = flag.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&flag, b"deferred-for-cachyos-nvidia-bundle\n").is_ok()
    } else {
        false
    };

    if matches!(req, HelperRequest::ApplyPlan { .. }) {
        let has_cachyos_kernel = kernel::installed(sysroot).unwrap_or_default().iter().any(|k| {
            matches!(
                cachyos::classify_kernel(k),
                cachyos::KernelKind::CachyOs(_)
            )
        });
        if has_cachyos_kernel {
            sync_grub_kernel_priority(sysroot);
        }
    }

    let mut done = 0usize;
    for (idx, planned) in commands.into_iter().enumerate() {
        let id = StepId(u32::try_from(idx + 1).unwrap_or(u32::MAX));
        let step = step_for_cmd(req, &planned.cmd);
        if let Err(err) = run_sanitized_step(runner, planned.cmd, id, step, &mut sink) {
            if defer_flag_written {
                let _ = fs::remove_file(sysroot.path(nvidia::DEFER_DKMS_FLAG_PATH));
            }
            return finish_error(&mut sink, done, err);
        }
        done += 1;
    }

    if matches!(
        req,
        HelperRequest::ApplyPlan { .. } | HelperRequest::Install { .. } | HelperRequest::Repair
    ) {
        let mut repair_step = u32::try_from(done + 1).unwrap_or(u32::MAX);
        done += auto_repair_eac_grub_bootnext_if_needed(sysroot, runner, &mut sink, &mut repair_step);
    }

    sink.event(&Event::RunFinished(Summary {
        end: End::Completed,
        done,
        failed: 0,
        skipped: 0,
    }));
    RunResult {
        exit_code: EXIT_OK,
        stdout: helper_dispatch::format_jsonl_stream(&sink.events),
        stderr: String::new(),
    }
}

/// Returns `true` for package-mutating helper verbs whose package deltas should be recorded into
/// `/var/lib/debian-update/transactions.jsonl`.
pub(crate) fn should_record_txlog(verb: HelperVerb) -> bool {
    matches!(
        verb,
        HelperVerb::ApplyPlan
            | HelperVerb::InstallHeldSafe
            | HelperVerb::Install
            | HelperVerb::Remove
            | HelperVerb::ApplyCachyosBundle
            | HelperVerb::InstallLocalDeb
            | HelperVerb::KernelInstall
            | HelperVerb::KernelRemove
            | HelperVerb::Repair
            | HelperVerb::NvidiaApply
    )
}

fn describe_helper_request(req: &HelperRequest) -> String {
    let suffix = |flatpak: bool, snap: bool| -> &'static str {
        match (flatpak, snap) {
            (true, true) => " + flatpak + snap",
            (true, false) => " + flatpak",
            (false, true) => " + snap",
            (false, false) => "",
        }
    };
    match req {
        HelperRequest::ApplyPlan {
            include_flatpak,
            include_snap,
            ..
        } => format!(
            "debian-update-helper apply-plan{}",
            suffix(*include_flatpak, *include_snap)
        ),
        HelperRequest::InstallHeldSafe {
            with_upgrade: true,
            packages,
            include_flatpak,
            include_snap,
            ..
        } => format!(
            "debian-update-helper install-held-safe --with-upgrade ({}){}",
            packages.join(", "),
            suffix(*include_flatpak, *include_snap)
        ),
        HelperRequest::InstallHeldSafe {
            with_upgrade: false,
            packages,
            include_flatpak,
            include_snap,
            ..
        } => format!(
            "debian-update-helper install-held-safe ({}){}",
            packages.join(", "),
            suffix(*include_flatpak, *include_snap)
        ),
        HelperRequest::Install { packages, .. } => {
            format!("debian-update-helper install ({})", packages.join(", "))
        }
        HelperRequest::Remove { packages, .. } => {
            format!("debian-update-helper remove ({})", packages.join(", "))
        }
        HelperRequest::ApplyCachyosBundle { .. } => {
            "debian-update-helper apply-cachyos-bundle".to_owned()
        }
        HelperRequest::InstallLocalDeb { deb_path, .. } => {
            let name = deb_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("local.deb");
            format!("debian-update-helper install-local-deb ({name})")
        }
        other => format!("debian-update-helper {}", other.verb().as_str()),
    }
}

/// Best-effort transaction recorder: diffs `dpkg::installed` before and after a live mutating
/// helper run and appends a world-readable record to `<sysroot>/var/lib/debian-update/transactions.jsonl`.
///
/// Never fails a completed APT run if recording fails (logs a clean warning to stderr only).
fn record_helper_transaction(
    req: &HelperRequest,
    sysroot: &SysRoot,
    runner: &dyn CommandRunner,
    before: &[dpkg::Package],
    started_utc: &str,
    result: &RunResult,
) {
    let Ok(after) = dpkg::installed(runner) else {
        return;
    };
    let deltas = txlog::diff_installed_packages(before, &after);
    let unified_non_apt_ok = result.exit_code == EXIT_OK
        && matches!(
            req,
            HelperRequest::ApplyPlan {
                include_flatpak: true,
                ..
            } | HelperRequest::ApplyPlan {
                include_snap: true,
                ..
            } | HelperRequest::InstallHeldSafe {
                include_flatpak: true,
                ..
            } | HelperRequest::InstallHeldSafe {
                include_snap: true,
                ..
            }
        );
    if deltas.is_empty() && !unified_non_apt_ok {
        return;
    }

    let finished_utc = Some(txlog::now_utc_iso());
    let status = if result.exit_code == EXIT_OK {
        txlog::TxStatus::Succeeded
    } else {
        txlog::TxStatus::Failed
    };
    let compact_ts: String = started_utc
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let rec = txlog::TransactionRecord {
        id: format!("tx-{compact_ts}-{}", req.verb().as_str()),
        started_utc: started_utc.to_owned(),
        finished_utc,
        status,
        snapshot_note: describe_helper_request(req),
        deltas,
    };

    let tx_dir = sysroot.path("/var/lib/debian-update");
    if let Err(err) = txlog::append_shared_record(&tx_dir, &rec) {
        eprintln!("{BIN_NAME}: warning: could not record transaction history: {err}");
    }
}

/// Returns `true` for mutating helper verbs whose completion changes package, kernel, driver, or
/// reboot state and should immediately refresh `/var/cache/debian-update/status.json` so the tray
/// icon never shows stale counts (zero split-brain between GUI and tray).
pub(crate) fn should_refresh_tray_status(verb: HelperVerb) -> bool {
    matches!(
        verb,
        HelperVerb::ApplyPlan
            | HelperVerb::InstallHeldSafe
            | HelperVerb::ApplyCachyosBundle
            | HelperVerb::Install
            | HelperVerb::Remove
            | HelperVerb::InstallLocalDeb
            | HelperVerb::KernelInstall
            | HelperVerb::KernelRemove
            | HelperVerb::Repair
            | HelperVerb::SetupMultilib
            | HelperVerb::ModernizeSources
            | HelperVerb::ApplyConffile
            | HelperVerb::NvidiaApply
            | HelperVerb::EacSetupGrub
            | HelperVerb::EacRollback
            | HelperVerb::MokEnroll
            | HelperVerb::SignMok
            | HelperVerb::PrinterSetup
    )
}

/// Triggers a non-blocking `debian-update-check.service` run on the real host root so
/// `/var/cache/debian-update/status.json` updates immediately for `debian-update-tray`'s inotify
/// watcher. Never runs against test `--root` sysroots or pollutes JSONL stdout.
fn trigger_status_refresh_if_real_root(sysroot: &SysRoot) {
    if cfg!(test)
        || sysroot.base() != Path::new("/")
        || !debian_update_core::distro::effective_systemd(sysroot)
    {
        return;
    }
    let _ = Command::new(helper_dispatch::SYSTEMCTL_BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .args(["start", "--no-block", "debian-update-check.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Executes the helper CLI logic against `runner` using production drill-gate settings
/// (`Day::today()` and root UID `0`).
pub fn run_with_runner(args: &[String], runner: &dyn CommandRunner) -> RunResult {
    run_with_config(args, runner, &ExecConfig::production())
}

/// Executes the helper CLI logic against `runner` with injectable [`ExecConfig`] (`SysRoot` via
/// `--root`, `today`, and `expected_uid`).
pub fn run_with_config(
    args: &[String],
    runner: &dyn CommandRunner,
    config: &ExecConfig,
) -> RunResult {
    let action = match parse_cli_args(args) {
        Ok(a) => a,
        Err(msg) => {
            return RunResult {
                exit_code: EXIT_USAGE,
                stdout: String::new(),
                stderr: format!("{BIN_NAME}: {msg}\n"),
            };
        }
    };

    match action {
        CliAction::Help => RunResult {
            exit_code: EXIT_OK,
            stdout: render_help(),
            stderr: String::new(),
        },
        CliAction::Version => RunResult {
            exit_code: EXIT_OK,
            stdout: render_version(),
            stderr: String::new(),
        },
        CliAction::Dispatch {
            dry_run,
            root,
            verb_argv,
        } => {
            #[cfg(not(test))]
            if let Err(msg) = check_root_flag_allowed(root.is_some(), current_effective_uid()) {
                return RunResult {
                    exit_code: EXIT_USAGE,
                    stdout: String::new(),
                    stderr: format!("{BIN_NAME}: {msg}\n"),
                };
            }

            // Strict protocol parse + operand validation before touching any context.
            let req = match helper::parse_argv(&verb_argv).and_then(|req| {
                helper::validate_request(&req)?;
                Ok(req)
            }) {
                Ok(req) => req,
                Err(err) => {
                    return RunResult {
                        exit_code: EXIT_USAGE,
                        stdout: String::new(),
                        stderr: format!("{BIN_NAME}: {err}\n"),
                    };
                }
            };

            let sysroot = root.map(SysRoot::at).unwrap_or_else(SysRoot::real);
            let verb = req.verb();
            let group = helper::group_for_verb(verb);
            let gate = gates::decide(group, gates::Context::Explicit, || {
                gates::read_drill_owned_by(&sysroot, config.today, config.expected_uid)
            });

            if !dry_run && gate.open {
                let record_tx = should_record_txlog(verb);
                let tx_started_utc = record_tx.then(txlog::now_utc_iso);
                let before_pkgs = if record_tx {
                    dpkg::installed(runner).ok()
                } else {
                    None
                };

                let result = execute_open_request(&req, &sysroot, runner, config, gate.by_drill);

                if let (Some(before), Some(started)) =
                    (before_pkgs.as_deref(), tx_started_utc.as_deref())
                {
                    record_helper_transaction(&req, &sysroot, runner, before, started, &result);
                }

                // Refresh tray/GUI status after every mutating execution — even if a late
                // post-APT step failed — so `/var/cache/debian-update/status.json` never stays
                // stale after package state changed.
                if should_refresh_tray_status(verb) {
                    trigger_status_refresh_if_real_root(&sysroot);
                }
                return result;
            }

            let ctx = HelperContext {
                root: &sysroot,
                runner,
                user_home: None,
                allow_drill_override: dry_run && gate.open,
            };
            let mut sink = RecordingSink::new();
            let outcome = helper_dispatch::dispatch_preview(&verb_argv, &ctx, &mut sink);
            let jsonl_out = helper_dispatch::format_jsonl_stream(&sink.events);

            match outcome {
                DispatchOutcome::InvalidRequest { reason } => RunResult {
                    exit_code: EXIT_USAGE,
                    stdout: jsonl_out,
                    stderr: format!("{BIN_NAME}: {reason}\n"),
                },
                DispatchOutcome::PlanDrifted { detail } => RunResult {
                    exit_code: EXIT_ERROR,
                    stdout: jsonl_out,
                    stderr: format!("{BIN_NAME}: {detail}\n"),
                },
                DispatchOutcome::SafetyRefused { reason } => RunResult {
                    exit_code: EXIT_ERROR,
                    stdout: jsonl_out,
                    stderr: format!("{BIN_NAME}: {reason}\n"),
                },
                DispatchOutcome::GateClosed { verb, reason } => {
                    if dry_run {
                        RunResult {
                            exit_code: EXIT_OK,
                            stdout: jsonl_out,
                            stderr: String::new(),
                        }
                    } else {
                        RunResult {
                            exit_code: EXIT_GATE_CLOSED,
                            stdout: jsonl_out,
                            stderr: format!(
                                "{BIN_NAME}: refused to execute '{}': {reason}\n",
                                verb.as_str()
                            ),
                        }
                    }
                }
                DispatchOutcome::PreviewReady { .. } => RunResult {
                    exit_code: EXIT_OK,
                    stdout: jsonl_out,
                    stderr: String::new(),
                },
            }
        }
    }
}

/// One `.deb` artifact entry inside a staged bundle manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleArtifact {
    /// Absolute path to the staged `.deb` file.
    pub path: PathBuf,
    /// Expected 64-character lowercase SHA-256 digest of the `.deb` file.
    pub sha256: String,
}

/// Parsed staged bundle manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleManifest {
    /// Manifest schema version (must be `1`).
    pub schema: u32,
    /// Ordered list of `.deb` artifacts to verify and install.
    pub artifacts: Vec<BundleArtifact>,
}

/// Verified artifact metadata produced by [`verify_staged_bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedArtifact {
    /// Verified absolute path to the `.deb` file.
    pub path: PathBuf,
    /// Verified 64-character lowercase SHA-256 digest.
    pub sha256: String,
    /// Verified byte length.
    pub bytes: u64,
}

/// Result of full anti-TOCTOU verification of a staged bundle manifest and all its `.deb` files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBundle {
    /// Verified SHA-256 digest of the manifest file.
    pub manifest_sha256: String,
    /// Verified `.deb` artifacts in manifest order.
    pub artifacts: Vec<VerifiedArtifact>,
}

/// Structured error returned by anti-TOCTOU bundle and artifact verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// A symlink was encountered where a regular file is required.
    SymlinkRejected(PathBuf),
    /// A hard-linked file (`nlink != 1`) was encountered where an unshared regular file is required.
    HardLinkRejected { path: PathBuf, nlink: u64 },
    /// The path is not a regular file (e.g. directory, FIFO, device).
    NotRegularFile(PathBuf),
    /// File owner UID did not match the expected UID.
    UnexpectedOwner {
        path: PathBuf,
        expected: u32,
        actual: u32,
    },
    /// File permissions allow group or other write (`mode & 0o022 != 0`).
    WorldOrGroupWritable { path: PathBuf, mode: u32 },
    /// File inode or device changed between `lstat` and `open` (TOCTOU race detected).
    InodeChanged(PathBuf),
    /// File exceeded the maximum permitted byte size.
    TooLarge {
        path: PathBuf,
        max: u64,
        actual: u64,
    },
    /// Expected SHA-256 digest was not 64 lowercase hexadecimal characters.
    InvalidSha256Format(String),
    /// Computed SHA-256 digest did not match the expected digest.
    Sha256Mismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
    /// Manifest JSON failed strict parsing or schema checks.
    InvalidManifest(String),
    /// Manifest contained zero `.deb` artifacts or exceeded [`MAX_BUNDLE_ARTIFACTS`].
    InvalidArtifactCount(usize),
    /// Artifact path was relative, contained traversal, or did not end with `.deb`.
    InvalidArtifactPath(String),
    /// Underlying filesystem I/O error.
    Io { path: PathBuf, detail: String },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::SymlinkRejected(p) => {
                write!(f, "refusing symlink at {}", p.display())
            }
            VerifyError::HardLinkRejected { path, nlink } => write!(
                f,
                "refusing hard-linked file {} (nlink={nlink}, expected 1)",
                path.display()
            ),
            VerifyError::NotRegularFile(p) => {
                write!(f, "expected regular file at {}", p.display())
            }
            VerifyError::UnexpectedOwner {
                path,
                expected,
                actual,
            } => write!(
                f,
                "unexpected owner on {} (expected uid {expected}, found {actual})",
                path.display()
            ),
            VerifyError::WorldOrGroupWritable { path, mode } => write!(
                f,
                "refusing group/world-writable file {} (mode {:04o})",
                path.display(),
                mode & 0o7777
            ),
            VerifyError::InodeChanged(p) => {
                write!(
                    f,
                    "file identity changed during verification: {}",
                    p.display()
                )
            }
            VerifyError::TooLarge { path, max, actual } => write!(
                f,
                "file {} exceeds maximum size ({actual} > {max} bytes)",
                path.display()
            ),
            VerifyError::InvalidSha256Format(s) => {
                write!(
                    f,
                    "invalid SHA-256 digest {s:?}: must be 64 lowercase hex characters"
                )
            }
            VerifyError::Sha256Mismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch on {}: expected {expected}, got {actual}",
                path.display()
            ),
            VerifyError::InvalidManifest(msg) => write!(f, "invalid bundle manifest: {msg}"),
            VerifyError::InvalidArtifactCount(n) => write!(
                f,
                "invalid bundle artifact count {n} (must be 1..={MAX_BUNDLE_ARTIFACTS})"
            ),
            VerifyError::InvalidArtifactPath(p) => {
                write!(f, "invalid bundle artifact path {p:?}")
            }
            VerifyError::Io { path, detail } => {
                write!(f, "I/O error on {}: {detail}", path.display())
            }
        }
    }
}

impl std::error::Error for VerifyError {}

fn validate_sha256_hex(hex: &str) -> Result<(), VerifyError> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(VerifyError::InvalidSha256Format(hex.to_owned()));
    }
    Ok(())
}

fn validate_deb_artifact_path(path: &Path) -> Result<(), VerifyError> {
    let Some(s) = path.to_str() else {
        return Err(VerifyError::InvalidArtifactPath(
            path.to_string_lossy().into_owned(),
        ));
    };
    if !path.is_absolute() || !s.starts_with('/') || s.contains("//") || s.contains("..") {
        return Err(VerifyError::InvalidArtifactPath(s.to_owned()));
    }
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::Normal(_) => {}
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(VerifyError::InvalidArtifactPath(s.to_owned()));
            }
        }
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(VerifyError::InvalidArtifactPath(s.to_owned()));
    };
    let Some(stem) = file_name.strip_suffix(".deb") else {
        return Err(VerifyError::InvalidArtifactPath(s.to_owned()));
    };
    if stem.is_empty() || stem.starts_with('-') || stem.starts_with('.') {
        return Err(VerifyError::InvalidArtifactPath(s.to_owned()));
    }
    Ok(())
}

fn pkexec_caller_uid() -> Option<u32> {
    std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok())
}

fn open_verified_regular_file_for_owners(
    path: &Path,
    allowed_uids: &[u32],
    max_bytes: u64,
) -> Result<(File, u32), VerifyError> {
    let expected_primary = allowed_uids.first().copied().unwrap_or(0);
    let lmeta = fs::symlink_metadata(path).map_err(|e| VerifyError::Io {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(VerifyError::SymlinkRejected(path.to_path_buf()));
    }
    if !lmeta.file_type().is_file() {
        return Err(VerifyError::NotRegularFile(path.to_path_buf()));
    }
    if lmeta.nlink() != 1 {
        return Err(VerifyError::HardLinkRejected {
            path: path.to_path_buf(),
            nlink: lmeta.nlink(),
        });
    }
    if !allowed_uids.contains(&lmeta.uid()) {
        return Err(VerifyError::UnexpectedOwner {
            path: path.to_path_buf(),
            expected: expected_primary,
            actual: lmeta.uid(),
        });
    }
    if lmeta.mode() & 0o022 != 0 {
        return Err(VerifyError::WorldOrGroupWritable {
            path: path.to_path_buf(),
            mode: lmeta.mode(),
        });
    }
    if lmeta.len() > max_bytes {
        return Err(VerifyError::TooLarge {
            path: path.to_path_buf(),
            max: max_bytes,
            actual: lmeta.len(),
        });
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(LINUX_O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(LINUX_ELOOP) {
                VerifyError::SymlinkRejected(path.to_path_buf())
            } else {
                VerifyError::Io {
                    path: path.to_path_buf(),
                    detail: e.to_string(),
                }
            }
        })?;
    let fmeta = file.metadata().map_err(|e| VerifyError::Io {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })?;

    // Anti-TOCTOU check: ensure the opened descriptor refers to the exact same inode, link count,
    // and owner.
    if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() || !fmeta.file_type().is_file() {
        return Err(VerifyError::InodeChanged(path.to_path_buf()));
    }
    if fmeta.nlink() != 1 {
        return Err(VerifyError::HardLinkRejected {
            path: path.to_path_buf(),
            nlink: fmeta.nlink(),
        });
    }
    if !allowed_uids.contains(&fmeta.uid()) || fmeta.uid() != lmeta.uid() {
        return Err(VerifyError::UnexpectedOwner {
            path: path.to_path_buf(),
            expected: expected_primary,
            actual: fmeta.uid(),
        });
    }
    if fmeta.mode() & 0o022 != 0 {
        return Err(VerifyError::WorldOrGroupWritable {
            path: path.to_path_buf(),
            mode: fmeta.mode(),
        });
    }
    if fmeta.len() > max_bytes {
        return Err(VerifyError::TooLarge {
            path: path.to_path_buf(),
            max: max_bytes,
            actual: fmeta.len(),
        });
    }

    Ok((file, fmeta.uid()))
}

fn open_verified_regular_file(
    path: &Path,
    expected_uid: u32,
    max_bytes: u64,
) -> Result<File, VerifyError> {
    open_verified_regular_file_for_owners(path, &[expected_uid], max_bytes).map(|(f, _)| f)
}

fn ensure_verified_stage_base(base: &Path, expected_uid: u32) -> Result<(), VerifyError> {
    if let Some(parent) = base.parent()
        && parent != Path::new("/")
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(VerifyError::SymlinkRejected(parent.to_path_buf()));
                }
                if !meta.file_type().is_dir() {
                    return Err(VerifyError::Io {
                        path: parent.to_path_buf(),
                        detail: "staging parent is not a directory".to_owned(),
                    });
                }
                if meta.uid() != expected_uid {
                    return Err(VerifyError::UnexpectedOwner {
                        path: parent.to_path_buf(),
                        expected: expected_uid,
                        actual: meta.uid(),
                    });
                }
                if meta.mode() & 0o022 != 0 {
                    return Err(VerifyError::WorldOrGroupWritable {
                        path: parent.to_path_buf(),
                        mode: meta.mode(),
                    });
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new()
                    .mode(0o755)
                    .create(parent)
                    .map_err(|err| VerifyError::Io {
                        path: parent.to_path_buf(),
                        detail: err.to_string(),
                    })?;
            }
            Err(e) => {
                return Err(VerifyError::Io {
                    path: parent.to_path_buf(),
                    detail: e.to_string(),
                });
            }
        }
    }

    match fs::symlink_metadata(base) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .create(base)
                .map_err(|err| VerifyError::Io {
                    path: base.to_path_buf(),
                    detail: err.to_string(),
                })?;
        }
        Err(e) => {
            return Err(VerifyError::Io {
                path: base.to_path_buf(),
                detail: e.to_string(),
            });
        }
    }

    let meta = fs::symlink_metadata(base).map_err(|e| VerifyError::Io {
        path: base.to_path_buf(),
        detail: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(VerifyError::SymlinkRejected(base.to_path_buf()));
    }
    if !meta.file_type().is_dir() {
        return Err(VerifyError::Io {
            path: base.to_path_buf(),
            detail: "staging root is not a directory".to_owned(),
        });
    }
    if meta.uid() != expected_uid {
        return Err(VerifyError::UnexpectedOwner {
            path: base.to_path_buf(),
            expected: expected_uid,
            actual: meta.uid(),
        });
    }
    if meta.mode() & 0o7777 != 0o700 {
        return Err(VerifyError::WorldOrGroupWritable {
            path: base.to_path_buf(),
            mode: meta.mode(),
        });
    }
    Ok(())
}

fn create_private_stage_dir_under(
    base: &Path,
    expected_owner: Option<u32>,
    kind: &str,
) -> Result<PathBuf, VerifyError> {
    if let Some(uid) = expected_owner {
        ensure_verified_stage_base(base, uid)?;
    }

    let pid = std::process::id();
    for _ in 0..16 {
        let seq = STAGE_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!("debian-update-helper-{kind}-{pid}-{nanos:x}-{seq}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&candidate).map_err(|e| VerifyError::Io {
                    path: candidate.clone(),
                    detail: e.to_string(),
                })?;
                if meta.file_type().is_symlink() {
                    return Err(VerifyError::SymlinkRejected(candidate));
                }
                if !meta.file_type().is_dir() {
                    return Err(VerifyError::Io {
                        path: candidate,
                        detail: "created staging path is not a directory".to_owned(),
                    });
                }
                if let Some(uid) = expected_owner
                    && meta.uid() != uid
                {
                    let _ = fs::remove_dir(&candidate);
                    return Err(VerifyError::UnexpectedOwner {
                        path: candidate,
                        expected: uid,
                        actual: meta.uid(),
                    });
                }
                if meta.mode() & 0o7777 != 0o700 {
                    let _ = fs::remove_dir(&candidate);
                    return Err(VerifyError::WorldOrGroupWritable {
                        path: candidate,
                        mode: meta.mode(),
                    });
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(VerifyError::Io {
                    path: candidate,
                    detail: e.to_string(),
                });
            }
        }
    }

    Err(VerifyError::Io {
        path: base.to_path_buf(),
        detail: "exhausted attempts creating unique private staging directory".to_owned(),
    })
}

fn create_private_stage_dir(kind: &str) -> Result<PathBuf, VerifyError> {
    if !cfg!(test) && current_effective_uid() == Some(0) {
        create_private_stage_dir_under(Path::new(HELPER_STAGE_ROOT), Some(0), kind)
    } else {
        create_private_stage_dir_under(&std::env::temp_dir(), None, kind)
    }
}

/// Verifies a local `.deb` against `allowed_uids` and `expected_sha256`.
///
/// When the verified file is owned by a non-root caller UID (`owner_uid != trusted_uid`, such as
/// an unprivileged `pkexec` GUI build), copies the verified bytes from the already-opened file
/// descriptor into a private `0700` staging directory and verifies SHA-256 on the staged open FD
/// so `apt-get install` cannot suffer a TOCTOU swap after SHA-256 verification.
fn verify_and_stage_local_deb(
    path: &Path,
    allowed_uids: &[u32],
    trusted_uid: u32,
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<Option<(PathBuf, PathBuf)>, VerifyError> {
    validate_sha256_hex(expected_sha256)?;
    let (mut file, owner_uid) = open_verified_regular_file_for_owners(path, allowed_uids, max_bytes)?;

    if owner_uid == trusted_uid {
        let (actual_hex, _) =
            extrepo::sha256_hex_reader(file, max_bytes).map_err(|e| match e {
                extrepo::PinCheckError::ExceedsMaxBytes { max, actual } => VerifyError::TooLarge {
                    path: path.to_path_buf(),
                    max,
                    actual,
                },
                other => VerifyError::Io {
                    path: path.to_path_buf(),
                    detail: other.to_string(),
                },
            })?;
        if actual_hex != expected_sha256 {
            return Err(VerifyError::Sha256Mismatch {
                path: path.to_path_buf(),
                expected: expected_sha256.to_owned(),
                actual: actual_hex,
            });
        }
        return Ok(None);
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VerifyError::InvalidArtifactPath(path.display().to_string()))?;
    let stage_dir = create_private_stage_dir("deb")?;
    let staged_deb = stage_dir.join(file_name);
    let mut out = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(LINUX_O_NOFOLLOW)
        .mode(0o644)
        .open(&staged_deb)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(VerifyError::Io {
                path: staged_deb,
                detail: e.to_string(),
            });
        }
    };

    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(VerifyError::Io {
                    path: path.to_path_buf(),
                    detail: e.to_string(),
                });
            }
        };
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(VerifyError::TooLarge {
                path: path.to_path_buf(),
                max: max_bytes,
                actual: total,
            });
        }
        if let Err(e) = out.write_all(&buf[..n]) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(VerifyError::Io {
                path: staged_deb,
                detail: e.to_string(),
            });
        }
    }
    if let Err(e) = out.sync_all() {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(VerifyError::Io {
            path: staged_deb,
            detail: e.to_string(),
        });
    }
    if let Err(e) = out.set_permissions(fs::Permissions::from_mode(0o644)) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(VerifyError::Io {
            path: staged_deb,
            detail: e.to_string(),
        });
    }
    if let Err(e) = out.seek(SeekFrom::Start(0)) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(VerifyError::Io {
            path: staged_deb,
            detail: e.to_string(),
        });
    }

    let (actual_hex, _) = extrepo::sha256_hex_reader(out, max_bytes).map_err(|e| {
        let _ = fs::remove_dir_all(&stage_dir);
        VerifyError::Io {
            path: staged_deb.clone(),
            detail: e.to_string(),
        }
    })?;
    if actual_hex != expected_sha256 {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(VerifyError::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected_sha256.to_owned(),
            actual: actual_hex,
        });
    }
    Ok(Some((stage_dir, staged_deb)))
}

/// Verifies ownership, non-symlink regular file type, non-writable permissions, inode stability,
/// size bound, and streaming SHA-256 digest of `path`. Returns the verified byte length.
pub fn verify_regular_file_integrity(
    path: &Path,
    expected_uid: u32,
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<u64, VerifyError> {
    validate_sha256_hex(expected_sha256)?;
    let file = open_verified_regular_file(path, expected_uid, max_bytes)?;
    let (actual_hex, bytes) = extrepo::sha256_hex_reader(file, max_bytes).map_err(|e| match e {
        extrepo::PinCheckError::ExceedsMaxBytes { max, actual } => VerifyError::TooLarge {
            path: path.to_path_buf(),
            max,
            actual,
        },
        other => VerifyError::Io {
            path: path.to_path_buf(),
            detail: other.to_string(),
        },
    })?;
    if actual_hex != expected_sha256 {
        return Err(VerifyError::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected_sha256.to_owned(),
            actual: actual_hex,
        });
    }
    Ok(bytes)
}

/// Reads a bounded regular file once after anti-TOCTOU checks and verifies its SHA-256 digest,
/// returning the exact verified bytes so callers never re-open the path.
pub fn read_verified_file_bytes(
    path: &Path,
    expected_uid: u32,
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, VerifyError> {
    validate_sha256_hex(expected_sha256)?;
    let file = open_verified_regular_file(path, expected_uid, max_bytes)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| VerifyError::Io {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(VerifyError::TooLarge {
            path: path.to_path_buf(),
            max: max_bytes,
            actual: bytes.len() as u64,
        });
    }
    let (actual_hex, _) =
        extrepo::sha256_hex_reader(io::Cursor::new(&bytes), max_bytes).map_err(|e| {
            VerifyError::Io {
                path: path.to_path_buf(),
                detail: e.to_string(),
            }
        })?;
    if actual_hex != expected_sha256 {
        return Err(VerifyError::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected_sha256.to_owned(),
            actual: actual_hex,
        });
    }
    Ok(bytes)
}

/// Strictly parses a staged bundle manifest JSON document of the form:
///
/// ```json
/// {
///   "schema": 1,
///   "artifacts": [
///     { "path": "/path/to/pkg.deb", "sha256": "<64-lowercase-hex>" }
///   ]
/// }
/// ```
///
/// Implemented without external dependencies to keep `debian-update-helper` dependency-free beyond
/// `debian-update-core`.
pub fn parse_bundle_manifest(text: &str) -> Result<BundleManifest, VerifyError> {
    let mut parser = JsonCursor::new(text);
    parser.expect_char('{')?;
    let mut schema: Option<u32> = None;
    let mut artifacts: Option<Vec<BundleArtifact>> = None;

    parser.skip_ws();
    if !parser.peek_is('}') {
        loop {
            let key = parser.parse_string()?;
            parser.expect_char(':')?;
            match key.as_str() {
                "schema" => {
                    if schema.is_some() {
                        return Err(VerifyError::InvalidManifest(
                            "duplicate 'schema' field".to_owned(),
                        ));
                    }
                    schema = Some(parser.parse_u32()?);
                }
                "artifacts" => {
                    if artifacts.is_some() {
                        return Err(VerifyError::InvalidManifest(
                            "duplicate 'artifacts' field".to_owned(),
                        ));
                    }
                    artifacts = Some(parser.parse_artifacts_array()?);
                }
                other => {
                    return Err(VerifyError::InvalidManifest(format!(
                        "unexpected manifest field {other:?}"
                    )));
                }
            }
            parser.skip_ws();
            if parser.consume_char(',') {
                continue;
            }
            break;
        }
    }
    parser.expect_char('}')?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(VerifyError::InvalidManifest(
            "trailing tokens after manifest object".to_owned(),
        ));
    }

    let Some(schema) = schema else {
        return Err(VerifyError::InvalidManifest(
            "missing required 'schema' field".to_owned(),
        ));
    };
    if schema != 1 {
        return Err(VerifyError::InvalidManifest(format!(
            "unsupported manifest schema {schema} (expected 1)"
        )));
    }
    let Some(artifacts) = artifacts else {
        return Err(VerifyError::InvalidManifest(
            "missing required 'artifacts' field".to_owned(),
        ));
    };
    if artifacts.is_empty() || artifacts.len() > MAX_BUNDLE_ARTIFACTS {
        return Err(VerifyError::InvalidArtifactCount(artifacts.len()));
    }
    for artifact in &artifacts {
        validate_deb_artifact_path(&artifact.path)?;
        validate_sha256_hex(&artifact.sha256)?;
    }

    Ok(BundleManifest { schema, artifacts })
}

/// RAII cleanup guard for root-owned private staging directories created when verifying a bundle
/// produced by an unprivileged `pkexec` caller.
struct StagedBundleGuard(Option<PathBuf>);

impl Drop for StagedBundleGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn read_verified_file_bytes_for_owners(
    path: &Path,
    allowed_uids: &[u32],
    expected_sha256: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, VerifyError> {
    validate_sha256_hex(expected_sha256)?;
    let (file, _) = open_verified_regular_file_for_owners(path, allowed_uids, max_bytes)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| VerifyError::Io {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(VerifyError::TooLarge {
            path: path.to_path_buf(),
            max: max_bytes,
            actual: bytes.len() as u64,
        });
    }
    let (actual_hex, _) =
        extrepo::sha256_hex_reader(io::Cursor::new(&bytes), max_bytes).map_err(|e| {
            VerifyError::Io {
                path: path.to_path_buf(),
                detail: e.to_string(),
            }
        })?;
    if actual_hex != expected_sha256 {
        return Err(VerifyError::Sha256Mismatch {
            path: path.to_path_buf(),
            expected: expected_sha256.to_owned(),
            actual: actual_hex,
        });
    }
    Ok(bytes)
}

fn verify_and_stage_bundle_for_owners(
    manifest_path: &Path,
    expected_manifest_sha256: &str,
    allowed_uids: &[u32],
    trusted_uid: u32,
    max_artifact_bytes: u64,
) -> Result<(VerifiedBundle, StagedBundleGuard), VerifyError> {
    let manifest_bytes = read_verified_file_bytes_for_owners(
        manifest_path,
        allowed_uids,
        expected_manifest_sha256,
        MAX_MANIFEST_BYTES,
    )?;
    let manifest_text = String::from_utf8(manifest_bytes)
        .map_err(|_| VerifyError::InvalidManifest("manifest is not valid UTF-8".to_owned()))?;
    let manifest = parse_bundle_manifest(&manifest_text)?;

    let mut stage_dir: Option<PathBuf> = None;
    let mut verified = Vec::with_capacity(manifest.artifacts.len());

    let result: Result<(), VerifyError> = (|| {
        for (idx, artifact) in manifest.artifacts.into_iter().enumerate() {
            validate_sha256_hex(&artifact.sha256)?;
            let (mut file, owner_uid) =
                open_verified_regular_file_for_owners(&artifact.path, allowed_uids, max_artifact_bytes)?;

            if owner_uid == trusted_uid {
                let (actual_hex, bytes) =
                    extrepo::sha256_hex_reader(file, max_artifact_bytes).map_err(|e| match e {
                        extrepo::PinCheckError::ExceedsMaxBytes { max, actual } => {
                            VerifyError::TooLarge {
                                path: artifact.path.clone(),
                                max,
                                actual,
                            }
                        }
                        other => VerifyError::Io {
                            path: artifact.path.clone(),
                            detail: other.to_string(),
                        },
                    })?;
                if actual_hex != artifact.sha256 {
                    return Err(VerifyError::Sha256Mismatch {
                        path: artifact.path,
                        expected: artifact.sha256,
                        actual: actual_hex,
                    });
                }
                verified.push(VerifiedArtifact {
                    path: artifact.path,
                    sha256: artifact.sha256,
                    bytes,
                });
                continue;
            }

            // Anti-TOCTOU staging: copy the already-opened caller-owned .deb into a private `0700`
            // helper-owned directory and verify SHA-256 directly on the open staged FD so the
            // unprivileged caller cannot tamper with the verified `.deb` during `apt-get install`.
            let dir = match stage_dir.as_ref() {
                Some(d) => d.clone(),
                None => {
                    let d = create_private_stage_dir("bundle")?;
                    stage_dir = Some(d.clone());
                    d
                }
            };

            let file_name = artifact
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    VerifyError::InvalidArtifactPath(artifact.path.display().to_string())
                })?;
            let staged_path = dir.join(format!("{idx:02}-{file_name}"));
            let mut out = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .custom_flags(LINUX_O_NOFOLLOW)
                .mode(0o644)
                .open(&staged_path)
                .map_err(|e| VerifyError::Io {
                    path: staged_path.clone(),
                    detail: e.to_string(),
                })?;

            let mut total = 0u64;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).map_err(|e| VerifyError::Io {
                    path: artifact.path.clone(),
                    detail: e.to_string(),
                })?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > max_artifact_bytes {
                    return Err(VerifyError::TooLarge {
                        path: artifact.path,
                        max: max_artifact_bytes,
                        actual: total,
                    });
                }
                out.write_all(&buf[..n]).map_err(|e| VerifyError::Io {
                    path: staged_path.clone(),
                    detail: e.to_string(),
                })?;
            }
            out.sync_all().map_err(|e| VerifyError::Io {
                path: staged_path.clone(),
                detail: e.to_string(),
            })?;
            out.set_permissions(fs::Permissions::from_mode(0o644))
                .map_err(|e| VerifyError::Io {
                    path: staged_path.clone(),
                    detail: e.to_string(),
                })?;
            out.seek(SeekFrom::Start(0)).map_err(|e| VerifyError::Io {
                path: staged_path.clone(),
                detail: e.to_string(),
            })?;

            let (actual_hex, bytes) =
                extrepo::sha256_hex_reader(out, max_artifact_bytes).map_err(|e| {
                    VerifyError::Io {
                        path: staged_path.clone(),
                        detail: e.to_string(),
                    }
                })?;
            if actual_hex != artifact.sha256 {
                return Err(VerifyError::Sha256Mismatch {
                    path: artifact.path,
                    expected: artifact.sha256,
                    actual: actual_hex,
                });
            }

            verified.push(VerifiedArtifact {
                path: staged_path,
                sha256: artifact.sha256,
                bytes,
            });
        }
        Ok(())
    })();

    if let Err(err) = result {
        if let Some(d) = stage_dir {
            let _ = fs::remove_dir_all(d);
        }
        return Err(err);
    }

    Ok((
        VerifiedBundle {
            manifest_sha256: expected_manifest_sha256.to_owned(),
            artifacts: verified,
        },
        StagedBundleGuard(stage_dir),
    ))
}

fn verify_and_stage_bundle_for_pkexec(
    manifest_path: &Path,
    expected_manifest_sha256: &str,
    expected_uid: u32,
    max_artifact_bytes: u64,
) -> Result<(VerifiedBundle, StagedBundleGuard), VerifyError> {
    let mut allowed_uids = vec![expected_uid];
    if let Some(caller_uid) = pkexec_caller_uid()
        && !allowed_uids.contains(&caller_uid)
    {
        allowed_uids.push(caller_uid);
    }
    verify_and_stage_bundle_for_owners(
        manifest_path,
        expected_manifest_sha256,
        &allowed_uids,
        expected_uid,
        max_artifact_bytes,
    )
}

/// Performs full anti-TOCTOU verification of a staged bundle manifest and every `.deb` artifact it
/// references.
pub fn verify_staged_bundle(
    manifest_path: &Path,
    expected_manifest_sha256: &str,
    expected_uid: u32,
    max_artifact_bytes: u64,
) -> Result<VerifiedBundle, VerifyError> {
    let manifest_bytes = read_verified_file_bytes(
        manifest_path,
        expected_uid,
        expected_manifest_sha256,
        MAX_MANIFEST_BYTES,
    )?;
    let manifest_text = String::from_utf8(manifest_bytes)
        .map_err(|_| VerifyError::InvalidManifest("manifest is not valid UTF-8".to_owned()))?;
    let manifest = parse_bundle_manifest(&manifest_text)?;

    let mut verified = Vec::with_capacity(manifest.artifacts.len());
    for artifact in manifest.artifacts {
        let bytes = verify_regular_file_integrity(
            &artifact.path,
            expected_uid,
            &artifact.sha256,
            max_artifact_bytes,
        )?;
        verified.push(VerifiedArtifact {
            path: artifact.path,
            sha256: artifact.sha256,
            bytes,
        });
    }

    Ok(VerifiedBundle {
        manifest_sha256: expected_manifest_sha256.to_owned(),
        artifacts: verified,
    })
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek_is(&self, ch: char) -> bool {
        self.bytes.get(self.pos).copied() == Some(ch as u8)
    }

    fn consume_char(&mut self, ch: char) -> bool {
        self.skip_ws();
        if self.peek_is(ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_char(&mut self, ch: char) -> Result<(), VerifyError> {
        self.skip_ws();
        if self.peek_is(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(VerifyError::InvalidManifest(format!(
                "expected '{ch}' at byte offset {}",
                self.pos
            )))
        }
    }

    fn parse_u32(&mut self) -> Result<u32, VerifyError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(VerifyError::InvalidManifest(format!(
                "expected unsigned integer at byte offset {start}"
            )));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| VerifyError::InvalidManifest("invalid integer encoding".to_owned()))?;
        s.parse::<u32>()
            .map_err(|_| VerifyError::InvalidManifest(format!("invalid integer {s:?}")))
    }

    fn parse_string(&mut self) -> Result<String, VerifyError> {
        self.expect_char('"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(VerifyError::InvalidManifest(
                            "unterminated escape sequence in string".to_owned(),
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => {
                            return Err(VerifyError::InvalidManifest(
                                "unsupported string escape in manifest".to_owned(),
                            ));
                        }
                    }
                }
                b if b < 0x20 => {
                    return Err(VerifyError::InvalidManifest(
                        "control character inside JSON string".to_owned(),
                    ));
                }
                b => out.push(b as char),
            }
        }
        Err(VerifyError::InvalidManifest(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_artifacts_array(&mut self) -> Result<Vec<BundleArtifact>, VerifyError> {
        self.expect_char('[')?;
        let mut list = Vec::new();
        self.skip_ws();
        if !self.peek_is(']') {
            loop {
                list.push(self.parse_artifact_object()?);
                self.skip_ws();
                if self.consume_char(',') {
                    continue;
                }
                break;
            }
        }
        self.expect_char(']')?;
        Ok(list)
    }

    fn parse_artifact_object(&mut self) -> Result<BundleArtifact, VerifyError> {
        self.expect_char('{')?;
        let mut path: Option<PathBuf> = None;
        let mut sha256: Option<String> = None;
        self.skip_ws();
        if !self.peek_is('}') {
            loop {
                let key = self.parse_string()?;
                self.expect_char(':')?;
                match key.as_str() {
                    "path" => {
                        if path.is_some() {
                            return Err(VerifyError::InvalidManifest(
                                "duplicate artifact 'path' field".to_owned(),
                            ));
                        }
                        path = Some(PathBuf::from(self.parse_string()?));
                    }
                    "sha256" => {
                        if sha256.is_some() {
                            return Err(VerifyError::InvalidManifest(
                                "duplicate artifact 'sha256' field".to_owned(),
                            ));
                        }
                        sha256 = Some(self.parse_string()?);
                    }
                    other => {
                        return Err(VerifyError::InvalidManifest(format!(
                            "unexpected artifact field {other:?}"
                        )));
                    }
                }
                self.skip_ws();
                if self.consume_char(',') {
                    continue;
                }
                break;
            }
        }
        self.expect_char('}')?;
        let Some(path) = path else {
            return Err(VerifyError::InvalidManifest(
                "artifact missing required 'path' field".to_owned(),
            ));
        };
        let Some(sha256) = sha256 else {
            return Err(VerifyError::InvalidManifest(
                "artifact missing required 'sha256' field".to_owned(),
            ));
        };
        Ok(BundleArtifact { path, sha256 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "debian-update-helper-test-{tag}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create test tempdir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod tempdir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sha256_of_bytes(data: &[u8]) -> String {
        extrepo::sha256_hex_reader(io::Cursor::new(data), u64::MAX)
            .expect("sha256")
            .0
    }

    fn current_uid(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").uid()
    }

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn cli_arg_parsing_handles_help_version_dry_run_root_and_errors() {
        assert_eq!(parse_cli_args(&svec(&["--help"])), Ok(CliAction::Help));
        assert_eq!(parse_cli_args(&svec(&["-h"])), Ok(CliAction::Help));
        assert_eq!(
            parse_cli_args(&svec(&["--version"])),
            Ok(CliAction::Version)
        );
        assert_eq!(parse_cli_args(&svec(&["-V"])), Ok(CliAction::Version));

        assert_eq!(
            parse_cli_args(&svec(&[
                "--dry-run",
                "--root",
                "/tmp/r",
                "restart-services",
                "--",
                "ssh.service",
            ])),
            Ok(CliAction::Dispatch {
                dry_run: true,
                root: Some(PathBuf::from("/tmp/r")),
                verb_argv: svec(&["restart-services", "--", "ssh.service"]),
            })
        );

        assert!(parse_cli_args(&[]).is_err());
        assert!(parse_cli_args(&svec(&["--dry-run"])).is_err());
        assert!(parse_cli_args(&svec(&["--root"])).is_err());
        assert!(parse_cli_args(&svec(&["--bogus", "repair"])).is_err());
        assert!(parse_cli_args(&svec(&["--dry-run", "--dry-run", "repair"])).is_err());
    }

    #[test]
    fn help_and_version_render_all_29_verbs() {
        assert_eq!(HelperVerb::ALL.len(), 48);
        let help = render_help();
        for verb in HelperVerb::ALL {
            assert!(
                help.contains(verb.as_str()),
                "help text missing verb {}",
                verb.as_str()
            );
        }
        assert!(render_version().starts_with("debian-update-helper "));
        assert!(render_version().contains(debian_update_core::VERSION));
    }

    #[test]
    fn configure_readonly_probes_writes_allowlist_and_removes_rules_on_revoke() {
        let dir = std::env::temp_dir().join(format!(
            "debian-update-helper-probes-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let sysroot = SysRoot::at(&dir);

        let mut sink = RecordingSink::new();
        let res = execute_configure_readonly_probes("bootloader-esp,firewall", &sysroot, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK);
        let cfg = debian_update_core::readonly_probes::load_from_root(&sysroot);
        assert_eq!(cfg.enabled.len(), 2);
        let rules_path = sysroot.path(debian_update_core::readonly_probes::POLKIT_RULES_PATH);
        let rules = fs::read_to_string(&rules_path).expect("polkit rules written");
        assert!(rules.contains("org.norse.debian-update.probe.bootloader-esp"));
        assert!(rules.contains("org.norse.debian-update.probe.firewall"));

        // Revoke all ("none") must remove the rules file and leave empty JSON.
        let mut sink2 = RecordingSink::new();
        let res2 = execute_configure_readonly_probes("none", &sysroot, &mut sink2);
        assert_eq!(res2.exit_code, EXIT_OK);
        assert!(!rules_path.exists());
        assert!(debian_update_core::readonly_probes::load_from_root(&sysroot).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_sanitization_strips_dangerous_variables() {
        let dirty = vec![
            ("PATH", "/tmp/evil:/usr/bin"),
            ("LD_PRELOAD", "/tmp/hook.so"),
            ("LD_LIBRARY_PATH", "/tmp/libs"),
            ("IFS", ";"),
            ("HOME", "/root"),
            ("DEBIAN_FRONTEND", "readline"),
        ];
        let flagged = detect_unsafe_env_vars(dirty.iter().copied());
        assert_eq!(flagged, vec!["IFS", "LD_LIBRARY_PATH", "LD_PRELOAD"]);

        let clean = build_sanitized_env(dirty);
        assert_eq!(
            clean,
            vec![
                ("PATH".to_owned(), "/usr/bin:/usr/sbin".to_owned()),
                ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
                ("DEBIAN_FRONTEND".to_owned(), "passthrough".to_owned()),
            ]
        );
    }

    #[test]
    fn staged_bundle_verification_passes_for_clean_manifest_and_debs() {
        let td = TestDir::new("bundle-ok");
        let uid = current_uid(td.path());

        let deb1_path = td.path().join("linux-image-7.3.5-cachyos-norse.deb");
        let deb2_path = td.path().join("cachyos-nvidia-open-norse.deb");
        let deb1_bytes = b"synthetic-kernel-deb-payload";
        let deb2_bytes = b"synthetic-nvidia-deb-payload";
        fs::write(&deb1_path, deb1_bytes).expect("write deb1");
        fs::write(&deb2_path, deb2_bytes).expect("write deb2");
        fs::set_permissions(&deb1_path, fs::Permissions::from_mode(0o644)).expect("chmod deb1");
        fs::set_permissions(&deb2_path, fs::Permissions::from_mode(0o600)).expect("chmod deb2");

        let sha1 = sha256_of_bytes(deb1_bytes);
        let sha2 = sha256_of_bytes(deb2_bytes);
        let manifest_json = format!(
            "{{\n  \"schema\": 1,\n  \"artifacts\": [\n    {{ \"path\": \"{}\", \"sha256\": \"{}\" }},\n    {{ \"path\": \"{}\", \"sha256\": \"{}\" }}\n  ]\n}}\n",
            deb1_path.display(),
            sha1,
            deb2_path.display(),
            sha2
        );
        let manifest_path = td.path().join("bundle.json");
        fs::write(&manifest_path, manifest_json.as_bytes()).expect("write manifest");
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))
            .expect("chmod manifest");
        let manifest_sha = sha256_of_bytes(manifest_json.as_bytes());

        let verified = verify_staged_bundle(
            &manifest_path,
            &manifest_sha,
            uid,
            DEFAULT_MAX_ARTIFACT_BYTES,
        )
        .expect("clean bundle must verify");

        assert_eq!(verified.manifest_sha256, manifest_sha);
        assert_eq!(verified.artifacts.len(), 2);
        assert_eq!(verified.artifacts[0].path, deb1_path);
        assert_eq!(verified.artifacts[0].bytes, deb1_bytes.len() as u64);
        assert_eq!(verified.artifacts[1].path, deb2_path);
        assert_eq!(verified.artifacts[1].bytes, deb2_bytes.len() as u64);
    }

    #[test]
    fn staged_bundle_verification_rejects_tampering_symlinks_permissions_and_wrong_owner() {
        let td = TestDir::new("bundle-bad");
        let uid = current_uid(td.path());

        let deb_path = td.path().join("kernel.deb");
        let deb_bytes = b"good-deb";
        fs::write(&deb_path, deb_bytes).expect("write deb");
        fs::set_permissions(&deb_path, fs::Permissions::from_mode(0o644)).expect("chmod deb");
        let deb_sha = sha256_of_bytes(deb_bytes);

        let manifest_json = format!(
            "{{\"schema\":1,\"artifacts\":[{{\"path\":\"{}\",\"sha256\":\"{}\"}}]}}",
            deb_path.display(),
            deb_sha
        );
        let manifest_path = td.path().join("bundle.json");
        fs::write(&manifest_path, manifest_json.as_bytes()).expect("write manifest");
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))
            .expect("chmod manifest");
        let manifest_sha = sha256_of_bytes(manifest_json.as_bytes());

        // 1. Tampered manifest SHA-256.
        let wrong_sha = "f".repeat(64);
        assert!(matches!(
            verify_staged_bundle(&manifest_path, &wrong_sha, uid, DEFAULT_MAX_ARTIFACT_BYTES),
            Err(VerifyError::Sha256Mismatch { .. })
        ));

        // 2. Wrong owner UID.
        let wrong_uid = uid.wrapping_add(1);
        assert!(matches!(
            verify_staged_bundle(
                &manifest_path,
                &manifest_sha,
                wrong_uid,
                DEFAULT_MAX_ARTIFACT_BYTES
            ),
            Err(VerifyError::UnexpectedOwner { .. })
        ));

        // 3. Group-writable .deb file.
        fs::set_permissions(&deb_path, fs::Permissions::from_mode(0o664)).expect("chmod 0664");
        assert!(matches!(
            verify_staged_bundle(
                &manifest_path,
                &manifest_sha,
                uid,
                DEFAULT_MAX_ARTIFACT_BYTES
            ),
            Err(VerifyError::WorldOrGroupWritable { .. })
        ));
        fs::set_permissions(&deb_path, fs::Permissions::from_mode(0o644)).expect("restore 0644");

        // 4. Symlink manifest rejected.
        let link_manifest = td.path().join("link-bundle.json");
        symlink(&manifest_path, &link_manifest).expect("symlink manifest");
        assert!(matches!(
            verify_staged_bundle(
                &link_manifest,
                &manifest_sha,
                uid,
                DEFAULT_MAX_ARTIFACT_BYTES
            ),
            Err(VerifyError::SymlinkRejected(_))
        ));

        // 5. Tampered .deb content after manifest creation.
        fs::write(&deb_path, b"evil-deb").expect("tamper deb");
        assert!(matches!(
            verify_staged_bundle(
                &manifest_path,
                &manifest_sha,
                uid,
                DEFAULT_MAX_ARTIFACT_BYTES
            ),
            Err(VerifyError::Sha256Mismatch { .. })
        ));

        // 6. Oversized .deb rejected.
        fs::write(&deb_path, deb_bytes).expect("restore deb");
        assert!(matches!(
            verify_staged_bundle(&manifest_path, &manifest_sha, uid, 2),
            Err(VerifyError::TooLarge { .. })
        ));
    }

    #[test]
    fn parse_bundle_manifest_rejects_invalid_schemas_empty_lists_and_bad_paths() {
        let sha = "0".repeat(64);
        assert!(matches!(
            parse_bundle_manifest(r#"{"schema":2,"artifacts":[]}"#),
            Err(VerifyError::InvalidManifest(_))
        ));
        assert!(matches!(
            parse_bundle_manifest(r#"{"schema":1,"artifacts":[]}"#),
            Err(VerifyError::InvalidArtifactCount(0))
        ));
        let traversal = format!(
            r#"{{"schema":1,"artifacts":[{{"path":"/tmp/../evil.deb","sha256":"{sha}"}}]}}"#
        );
        assert!(matches!(
            parse_bundle_manifest(&traversal),
            Err(VerifyError::InvalidArtifactPath(_))
        ));
        let non_deb = format!(
            r#"{{"schema":1,"artifacts":[{{"path":"/tmp/notadeb.tar.gz","sha256":"{sha}"}}]}}"#
        );
        assert!(matches!(
            parse_bundle_manifest(&non_deb),
            Err(VerifyError::InvalidArtifactPath(_))
        ));
    }

    #[test]
    fn verify_and_stage_local_deb_copies_caller_owned_deb_and_rejects_bad_sha() {
        let td = TestDir::new("local-deb-stage");
        let uid = current_uid(td.path());
        let deb_path = td.path().join("noctalia_5.6.0-1~norse1_amd64.deb");
        let payload = b"synthetic-noctalia-deb";
        fs::write(&deb_path, payload).expect("write deb");
        fs::set_permissions(&deb_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let sha = sha256_of_bytes(payload);

        // Same owner as trusted_uid: verified in place (no staging copy needed).
        let in_place =
            verify_and_stage_local_deb(&deb_path, &[uid], uid, &sha, DEFAULT_MAX_ARTIFACT_BYTES)
                .expect("trusted owner verifies in place");
        assert!(in_place.is_none());

        // Different trusted_uid (simulating root=0 accepting pkexec caller UID): copies to private staging dir.
        let fake_trusted = uid.wrapping_add(1);
        let staged = verify_and_stage_local_deb(
            &deb_path,
            &[fake_trusted, uid],
            fake_trusted,
            &sha,
            DEFAULT_MAX_ARTIFACT_BYTES,
        )
        .expect("allowed caller uid stages private copy")
        .expect("expected private staged copy");
        assert_eq!(fs::read(&staged.1).expect("read staged copy"), payload);
        let _ = fs::remove_dir_all(&staged.0);

        // Wrong SHA-256 must fail and clean up.
        let bad_sha = "0".repeat(64);
        assert!(matches!(
            verify_and_stage_local_deb(
                &deb_path,
                &[fake_trusted, uid],
                fake_trusted,
                &bad_sha,
                DEFAULT_MAX_ARTIFACT_BYTES
            ),
            Err(VerifyError::Sha256Mismatch { .. })
        ));
    }

    #[test]
    fn apt_status_fd_and_summary_progress_scale_smoothly() {
        assert_eq!(
            parse_apt_status_fd_line("dlstatus:Al:0.0000:Retrieving file 1 of 1020"),
            Some((Phase::Download, 2))
        );
        assert_eq!(
            parse_apt_status_fd_line("dlstatus:Al:100.0000:Retrieved 1020 files"),
            Some((Phase::Download, 35))
        );
        assert_eq!(
            parse_apt_status_fd_line("pmstatus:dpkg-exec:0.0000:Running dpkg"),
            Some((Phase::Install, 35))
        );
        assert_eq!(
            parse_apt_status_fd_line("pmstatus:linux-image:50.0000:Configuring linux-image"),
            Some((Phase::Install, 67))
        );
        assert_eq!(
            parse_apt_status_fd_line("pmstatus:initramfs-tools:100.0000:Installed"),
            Some((Phase::Install, 98))
        );
        assert_eq!(parse_apt_status_fd_line("E: Some real apt error"), None);

        assert_eq!(
            parse_apt_summary_package_count(
                "1020 upgraded, 12 newly installed, 0 to remove and 452 not upgraded."
            ),
            Some(1032)
        );
        assert_eq!(
            parse_apt_summary_package_count(
                "0 upgraded, 0 newly installed, 0 to remove and 452 not upgraded."
            ),
            None
        );

        let mut dl = 0;
        let mut up = 0;
        let mut st = 0;
        let evs = parse_apt_stream_line("Unpacking libc6:amd64 (2.43-1) ...", &mut dl, &mut up, &mut st, 1020);
        assert!(matches!(
            evs.first(),
            Some(Event::Progress {
                phase: Phase::Install,
                percent: 36
            })
        ));
    }

    #[test]
    fn tray_status_refresh_covers_mutating_update_and_kernel_verbs() {
        assert!(should_refresh_tray_status(HelperVerb::ApplyPlan));
        assert!(should_refresh_tray_status(HelperVerb::ApplyCachyosBundle));
        assert!(should_refresh_tray_status(HelperVerb::Install));
        assert!(should_refresh_tray_status(HelperVerb::Remove));
        assert!(should_refresh_tray_status(HelperVerb::InstallLocalDeb));
        assert!(should_refresh_tray_status(HelperVerb::KernelRemove));
        assert!(should_refresh_tray_status(HelperVerb::EacSetupGrub));
        assert!(!should_refresh_tray_status(HelperVerb::RestartServices));
    }

    #[test]
    fn verify_and_stage_bundle_copies_pkexec_caller_debs_and_cleans_up_on_drop() {
        let td = TestDir::new("pkexec-bundle-stage");
        let caller_uid = current_uid(td.path());
        let fake_root_uid = caller_uid.wrapping_add(1);

        let deb_path = td.path().join("cachyos-nvidia-userspace-norse.deb");
        let payload = b"synthetic-cachyos-nvidia-deb";
        fs::write(&deb_path, payload).expect("write deb");
        fs::set_permissions(&deb_path, fs::Permissions::from_mode(0o644)).expect("chmod deb");
        let deb_sha = sha256_of_bytes(payload);

        let manifest_json = format!(
            "{{\"schema\":1,\"artifacts\":[{{\"path\":\"{}\",\"sha256\":\"{}\"}}]}}",
            deb_path.display(),
            deb_sha
        );
        let manifest_path = td.path().join("combined-cachyos-bundle.manifest.json");
        fs::write(&manifest_path, manifest_json.as_bytes()).expect("write manifest");
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))
            .expect("chmod manifest");
        let manifest_sha = sha256_of_bytes(manifest_json.as_bytes());

        let staged_copy_path = {
            let (verified, guard) = verify_and_stage_bundle_for_owners(
                &manifest_path,
                &manifest_sha,
                &[fake_root_uid, caller_uid],
                fake_root_uid,
                DEFAULT_MAX_ARTIFACT_BYTES,
            )
            .expect("caller-owned bundle must verify and stage");
            assert_eq!(verified.artifacts.len(), 1);
            let copy = verified.artifacts[0].path.clone();
            assert_ne!(copy, deb_path);
            assert_eq!(fs::read(&copy).expect("read staged copy"), payload);
            assert!(guard.0.as_ref().is_some_and(|d| d.is_dir()));
            copy
        };
        // Guard dropped: private staging copy must be cleaned up automatically.
        assert!(!staged_copy_path.exists());
    }

    #[test]
    fn apt_status_fd_flag_precedes_double_dash_separator() {
        let cmd = Cmd::new(apt::APT_GET).args([
            "install",
            "-y",
            "--allow-downgrades",
            "--",
            "/tmp/test.deb",
        ]);
        let args = build_live_streaming_args(&cmd, true);
        let dash_pos = args.iter().position(|a| a == "--").expect("--");
        let opt_pos = args.iter().position(|a| a == "-o").expect("-o");
        assert!(opt_pos < dash_pos);
        assert_eq!(args[opt_pos + 1], "APT::Status-Fd=2");
    }

    #[test]
    fn apt_get_line_extracts_real_package_name_not_arch() {
        assert_eq!(
            parse_apt_get_package(
                "12 http://deb.debian.org/debian sid/main amd64 libkf6baloo6 amd64 6.32.0-2 [89.4 kB]"
            ),
            "libkf6baloo6"
        );
        assert_eq!(
            parse_apt_get_package(
                "13 http://deb.debian.org/debian sid/main i386 liblzma5 i386 5.8.5-1 [120 kB]"
            ),
            "liblzma5:i386"
        );
        assert_eq!(
            parse_apt_get_package(
                "14 http://deb.debian.org/debian sid/main all libkf6solid-data all 6.32.0-2 [54 kB]"
            ),
            "libkf6solid-data"
        );
    }

    #[test]
    fn apt_download_size_and_speed_parsers_handle_units_and_invalid_lines() {
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:12 http://deb.debian.org/debian sid/main amd64 foo amd64 1.0 [842 B]"
            ),
            Some(842)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:13 http://deb.debian.org/debian sid/main amd64 bar amd64 1.0 [45.2 kB]"
            ),
            Some(45_200)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:14 http://deb.debian.org/debian sid/main amd64 baz amd64 1.0 [12.4 MB]"
            ),
            Some(12_400_000)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:15 http://deb.debian.org/debian sid/main amd64 qux amd64 1.0 [2 GB]"
            ),
            Some(2_000_000_000)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:16 http://deb.debian.org/debian sid/main amd64 kib amd64 1.0 [4 KiB]"
            ),
            Some(4_096)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:17 http://deb.debian.org/debian sid/main amd64 mib amd64 1.0 [1.5 MiB]"
            ),
            Some(1_572_864)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:18 http://deb.debian.org/debian sid/main amd64 gib amd64 1.0 [1 GiB]"
            ),
            Some(1_073_741_824)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:19 https://pkg.noctalia.dev/deb/trixie/noctalia_5.6.0-1_amd64.deb [12.4 MB]"
            ),
            Some(12_400_000)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:20 ftp://ftp.debian.org/debian/pool/main/f/foo/foo_1.0_amd64.deb [2 kB]"
            ),
            Some(2_000)
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:1 /tmp/noctalia-stage/foo.deb foo amd64 5.6.0-1 [12.4 MB]"
            ),
            None
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:1 /var/cache/apt/archives/foo_1.0_amd64.deb [12.4 MB]"
            ),
            None
        );
        assert_eq!(
            parse_apt_get_size_bytes(
                "Get:1 file:/tmp/noctalia-stage/foo.deb foo amd64 5.6.0-1 [12.4 MB]"
            ),
            None
        );
        assert_eq!(parse_apt_get_size_bytes("Hit:1 http://deb.debian.org InRelease"), None);
        assert_eq!(parse_apt_get_size_bytes("Get:1 http://x [invalid]"), None);
        assert_eq!(parse_apt_get_size_bytes("Get:1 http://x [12 PB]"), None);

        assert_eq!(
            parse_apt_fetched_speed_bps("Fetched 42.8 MB in 1s (42.8 MB/s)"),
            Some(42_800_000)
        );
        assert_eq!(
            parse_apt_fetched_speed_bps("Fetched 850 kB in 1s (850 kB/s)"),
            Some(850_000)
        );
        assert_eq!(
            parse_apt_fetched_speed_bps("Fetched 2.50 GB in 2s (1.25 GB/s)"),
            Some(1_250_000_000)
        );
        assert_eq!(
            parse_apt_fetched_speed_bps("Fetched 512 B in 0s (512 B/s)"),
            Some(512)
        );
        assert_eq!(
            parse_apt_fetched_speed_bps("Fetched 1.5 MiB in 1s (1.5 MiB/s)"),
            Some(1_572_864)
        );
        assert_eq!(parse_apt_fetched_speed_bps("Fetched 10 MB in 1s"), None);
        assert_eq!(
            parse_apt_fetched_speed_bps("Get:1 http://x (42.8 MB/s)"),
            None
        );
        assert_eq!(
            parse_apt_fetched_speed_bps("Fetched 10 MB in 1s (fast)"),
            None
        );
    }

    #[test]
    fn startup_env_scrubbing_preserves_only_allowlist_and_pkexec_uid() {
        let dirty = vec![
            (OsString::from("PATH"), OsString::from("/tmp/evil:/usr/bin")),
            (OsString::from("LD_PRELOAD"), OsString::from("/tmp/pwn.so")),
            (OsString::from("TMPDIR"), OsString::from("/tmp/evil")),
            (OsString::from("HOME"), OsString::from("/home/attacker")),
            (OsString::from("PKEXEC_UID"), OsString::from("1000")),
        ];
        assert!(!process_env_is_scrubbed(dirty.clone()));

        let clean = build_startup_process_env(dirty);
        assert_eq!(
            clean,
            vec![
                ("PATH".to_owned(), "/usr/bin:/usr/sbin".to_owned()),
                ("HOME".to_owned(), "/root".to_owned()),
                ("LC_ALL".to_owned(), "C".to_owned()),
                ("LANG".to_owned(), "C".to_owned()),
                ("DEBIAN_FRONTEND".to_owned(), "noninteractive".to_owned()),
                ("PKEXEC_UID".to_owned(), "1000".to_owned()),
            ]
        );
        let clean_os: Vec<(OsString, OsString)> = clean
            .into_iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect();
        assert!(process_env_is_scrubbed(clean_os));

        // Invalid PKEXEC_UID is dropped.
        let bad_uid = vec![(OsString::from("PKEXEC_UID"), OsString::from("not-a-uid"))];
        let clean_no_uid = build_startup_process_env(bad_uid);
        assert!(!clean_no_uid.iter().any(|(k, _)| k == "PKEXEC_UID"));
    }

    #[test]
    fn root_flag_is_refused_when_effective_uid_is_root() {
        assert!(check_root_flag_allowed(true, Some(0)).is_err());
        assert!(check_root_flag_allowed(false, Some(0)).is_ok());
        assert!(check_root_flag_allowed(true, Some(1000)).is_ok());
        assert!(check_root_flag_allowed(false, Some(1000)).is_ok());
    }

    #[test]
    fn hard_linked_artifact_is_rejected_and_stage_base_enforces_0700_non_symlink() {
        let td = TestDir::new("hardlink-and-stage");
        let uid = current_uid(td.path());

        // 1. Hard-linked file (nlink == 2) must be rejected.
        let orig = td.path().join("orig.deb");
        let hardlink = td.path().join("hardlink.deb");
        fs::write(&orig, b"payload").expect("write orig");
        fs::set_permissions(&orig, fs::Permissions::from_mode(0o644)).expect("chmod");
        fs::hard_link(&orig, &hardlink).expect("hard_link");
        let sha = sha256_of_bytes(b"payload");
        assert!(matches!(
            verify_regular_file_integrity(&orig, uid, &sha, DEFAULT_MAX_ARTIFACT_BYTES),
            Err(VerifyError::HardLinkRejected { nlink: 2, .. })
        ));
        assert!(matches!(
            verify_regular_file_integrity(&hardlink, uid, &sha, DEFAULT_MAX_ARTIFACT_BYTES),
            Err(VerifyError::HardLinkRejected { nlink: 2, .. })
        ));

        // 2. Stage base directory verification: rejects symlink and non-0700 modes; accepts 0700.
        let real_stage = td.path().join("helper-stage");
        let sym_stage = td.path().join("sym-stage");
        symlink(&real_stage, &sym_stage).expect("symlink stage");
        assert!(matches!(
            create_private_stage_dir_under(&sym_stage, Some(uid), "deb"),
            Err(VerifyError::SymlinkRejected(_))
        ));

        fs::create_dir(&real_stage).expect("mkdir real_stage");
        fs::set_permissions(&real_stage, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(matches!(
            create_private_stage_dir_under(&real_stage, Some(uid), "deb"),
            Err(VerifyError::WorldOrGroupWritable { .. })
        ));

        fs::set_permissions(&real_stage, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        let unique1 = create_private_stage_dir_under(&real_stage, Some(uid), "deb")
            .expect("0700 stage base creates unique subdir");
        let unique2 = create_private_stage_dir_under(&real_stage, Some(uid), "deb")
            .expect("second unique subdir");
        assert_ne!(unique1, unique2);
        assert_eq!(
            fs::symlink_metadata(&unique1)
                .expect("meta")
                .mode()
                & 0o7777,
            0o700
        );
    }

    struct QueueRunner {
        recorded: std::sync::Mutex<Vec<Vec<String>>>,
        responses: std::sync::Mutex<std::collections::VecDeque<debian_update_core::runner::Output>>,
    }

    impl QueueRunner {
        fn new(outputs: Vec<debian_update_core::runner::Output>) -> Self {
            Self {
                recorded: std::sync::Mutex::new(Vec::new()),
                responses: std::sync::Mutex::new(outputs.into()),
            }
        }

        fn ok_stdout(text: &str) -> debian_update_core::runner::Output {
            debian_update_core::runner::Output {
                code: Some(0),
                stdout: text.as_bytes().to_vec(),
                stderr: Vec::new(),
                timed_out: false,
            }
        }

        fn recorded_argv(&self) -> Vec<Vec<String>> {
            self.recorded.lock().expect("lock recorded").clone()
        }
    }

    impl CommandRunner for QueueRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<debian_update_core::runner::Output> {
            self.recorded.lock().expect("lock recorded").push(cmd.argv());
            Ok(self
                .responses
                .lock()
                .expect("lock responses")
                .pop_front()
                .unwrap_or_else(|| Self::ok_stdout("")))
        }
    }

    #[test]
    fn eac_boot_next_matches_host_esp_partuuid_on_multiboot() {
        let td = TestDir::new("eac-bootnext-multiboot");
        fs::create_dir_all(td.path().join("sys/firmware/efi")).expect("mkdir efi");
        let sysroot = SysRoot::at(td.path());

        let multiboot_efi = "\
BootCurrent: 0003
BootOrder: 0003,0010
Boot0005* CachyOS EAC\tHD(1,GPT,121a9e5a-cd31-468c-a14a-abd5c445a3af,0x800,0xe8e08000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi
Boot0006* Debian CachyOS EAC\tHD(8,GPT,d6bc1b31-77e8-4808-92dc-cdeac0e8cb80,0x38432800,0x800000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi
";
        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout("/dev/nvme1n1p8\n"),
            QueueRunner::ok_stdout("nvme1n1 8 d6bc1b31-77e8-4808-92dc-cdeac0e8cb80\n"),
            QueueRunner::ok_stdout(multiboot_efi),
            QueueRunner::ok_stdout(""),
        ]);

        let mut sink = RecordingSink::new();
        let res = execute_eac_boot_next(false, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "stdout: {}", res.stdout);

        let calls = runner.recorded_argv();
        let bootnext_call = calls
            .iter()
            .find(|argv| argv.iter().any(|a| a == "--bootnext"))
            .expect("must call efibootmgr --bootnext");
        assert_eq!(
            bootnext_call,
            &vec![
                helper_dispatch::EFIBOOTMGR_BIN.to_owned(),
                "--quiet".to_owned(),
                "--bootnext".to_owned(),
                "0006".to_owned(),
            ]
        );
    }

    #[test]
    fn eac_boot_next_self_heals_missing_nvram_entry_with_disk_and_part() {
        let td = TestDir::new("eac-bootnext-selfheal");
        fs::create_dir_all(td.path().join("sys/firmware/efi")).expect("mkdir efi");
        fs::create_dir_all(td.path().join("boot/efi/EFI/cachyos-eac")).expect("mkdir esp eac");
        fs::create_dir_all(td.path().join("boot/efi/loader/entries")).expect("mkdir entries");
        fs::write(
            td.path().join("boot/efi/EFI/cachyos-eac/systemd-bootx64.efi"),
            b"fake-efi",
        )
        .expect("write efi");
        fs::write(
            td.path().join("boot/efi/loader/entries/cachyos-eac.conf"),
            b"title Debian CachyOS EAC\n",
        )
        .expect("write entry");
        let sysroot = SysRoot::at(td.path());

        let only_arch = "\
BootCurrent: 0003
Boot0005* CachyOS EAC\tHD(1,GPT,121a9e5a-cd31-468c-a14a-abd5c445a3af,0x800,0xe8e08000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi
";
        let after_create = "\
BootCurrent: 0003
Boot0005* CachyOS EAC\tHD(1,GPT,121a9e5a-cd31-468c-a14a-abd5c445a3af,0x800,0xe8e08000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi
Boot0006* Debian CachyOS EAC\tHD(8,GPT,d6bc1b31-77e8-4808-92dc-cdeac0e8cb80,0x38432800,0x800000)/\\EFI\\cachyos-eac\\systemd-bootx64.efi
";
        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout("/dev/nvme1n1p8\n"),
            QueueRunner::ok_stdout("nvme1n1 8 d6bc1b31-77e8-4808-92dc-cdeac0e8cb80\n"),
            QueueRunner::ok_stdout(only_arch),
            QueueRunner::ok_stdout(""),
            QueueRunner::ok_stdout(after_create),
            QueueRunner::ok_stdout(""),
        ]);

        let mut sink = RecordingSink::new();
        let res = execute_eac_boot_next(false, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "stdout: {}", res.stdout);

        let calls = runner.recorded_argv();
        let create_call = calls
            .iter()
            .find(|argv| argv.iter().any(|a| a == "--create-only"))
            .expect("must self-heal NVRAM with --create-only");
        assert_eq!(
            create_call,
            &vec![
                helper_dispatch::EFIBOOTMGR_BIN.to_owned(),
                "--create-only".to_owned(),
                "--disk".to_owned(),
                "/dev/nvme1n1".to_owned(),
                "--part".to_owned(),
                "8".to_owned(),
                "--label".to_owned(),
                eac::EAC_UEFI_LABEL.to_owned(),
                "--loader".to_owned(),
                r"\EFI\cachyos-eac\systemd-bootx64.efi".to_owned(),
            ]
        );
        let bootnext_call = calls
            .iter()
            .find(|argv| argv.iter().any(|a| a == "--bootnext"))
            .expect("must call efibootmgr --bootnext");
        assert_eq!(bootnext_call[3], "0006");
    }

    #[test]
    fn stage_nonsystemd_eac_adapter_stages_scripts_libelogind_symlink_and_registers_service() {
        let td = TestDir::new("eac-nonsystemd-stage");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/sys/firmware/efi")).expect("mkdir efi");
        fs::create_dir_all(sysroot.path("/boot/efi/EFI/debian")).expect("mkdir debian efi");
        fs::write(sysroot.path("/boot/efi/EFI/debian/grubx64.efi"), b"MZ").expect("grub");
        fs::create_dir_all(sysroot.path("/usr/lib/x86_64-linux-gnu")).expect("mkdir lib");
        fs::write(
            sysroot.path("/usr/lib/x86_64-linux-gnu/libelogind.so.0"),
            b"ELF",
        )
        .expect("libelogind");

        let probe_runner = QueueRunner::new(vec![]);
        let snap = eac::probe_eac_readiness(&sysroot, &probe_runner);
        assert_eq!(snap.init_runtime, eac::EacInitRuntime::NonSystemdNeedsAdapter);

        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),
            QueueRunner::ok_stdout(""),
        ]);
        let mut sink = RecordingSink::new();
        let mut step_idx = 1u32;
        let done = stage_nonsystemd_eac_adapter(&sysroot, &runner, &snap, &mut sink, &mut step_idx)
            .expect("stage adapter");
        assert_eq!(done, 2);

        for rel in [
            eac::NORSE_EAC_ACTIVATE_PATH,
            eac::NORSE_EAC_SYSTEMCTL_PATH,
            eac::NORSE_EAC_SYSTEMD_RUN_PATH,
            eac::NORSE_EAC_SYSVINIT_PATH,
        ] {
            let p = sysroot.path(rel);
            assert!(p.is_file(), "expected staged file {rel}");
            let mode = fs::symlink_metadata(&p).expect("meta").mode() & 0o777;
            assert_eq!(mode, 0o755, "expected 0755 on {rel}");
        }

        // Private libsystemd.so.0 symlink created -> /usr/lib/x86_64-linux-gnu/libelogind.so.0
        let sym = sysroot.path(eac::NORSE_EAC_LIBSYSTEMD_SYMLINK_PATH);
        assert_eq!(
            fs::read_link(&sym).expect("read_link"),
            PathBuf::from("/usr/lib/x86_64-linux-gnu/libelogind.so.0")
        );

        let calls = runner.recorded_argv();
        assert_eq!(
            calls[0],
            vec![
                helper_dispatch::UPDATE_RC_D_BIN.to_owned(),
                "norse-eac-service".to_owned(),
                "defaults".to_owned(),
            ]
        );
        assert_eq!(
            calls[1],
            vec![
                helper_dispatch::SERVICE_BIN.to_owned(),
                "norse-eac-service".to_owned(),
                "start".to_owned(),
            ]
        );

        // When system libsystemd.so.0 IS present, private symlink must be removed/absent.
        fs::write(
            sysroot.path("/usr/lib/x86_64-linux-gnu/libsystemd.so.0"),
            b"ELF",
        )
        .expect("libsystemd");
        let runner2 = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),
            QueueRunner::ok_stdout(""),
        ]);
        let _ = stage_nonsystemd_eac_adapter(&sysroot, &runner2, &snap, &mut sink, &mut step_idx)
            .expect("re-stage with system libsystemd");
        assert!(fs::symlink_metadata(&sym).is_err());

        // Refuses on systemd host.
        fs::create_dir_all(sysroot.path("/run/systemd/system")).expect("mkdir systemd");
        let runner3 = QueueRunner::new(vec![]);
        assert!(
            stage_nonsystemd_eac_adapter(&sysroot, &runner3, &snap, &mut sink, &mut step_idx)
                .is_err()
        );
    }

    #[test]
    fn execute_eac_boot_next_clears_bootnext_when_reboot_fails_on_nonsystemd() {
        let td = TestDir::new("eac-bootnext-reboot-fail");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/sys/firmware/efi")).expect("mkdir efi");
        fs::create_dir_all(sysroot.path("/usr/bin")).expect("mkdir usr/bin");
        fs::write(sysroot.path(helper_dispatch::USR_LOGINCTL_BIN), b"elf").expect("loginctl");

        let efiboot_v = "\
BootCurrent: 0003
BootOrder: 0003,0006
Boot0003* debian\tHD(8,GPT,d6bc1b31-77e8-4808-92dc-cdeac0e8cb80,0x1,0x2)/File(\\EFI\\debian\\shimx64.efi)
Boot0006* Debian CachyOS EAC\tHD(8,GPT,d6bc1b31-77e8-4808-92dc-cdeac0e8cb80,0x1,0x2)/File(\\EFI\\cachyos-eac\\systemd-bootx64.efi)
";
        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout("/dev/nvme1n1p8\n"),
            QueueRunner::ok_stdout("nvme1n1 8 d6bc1b31-77e8-4808-92dc-cdeac0e8cb80\n"),
            QueueRunner::ok_stdout(efiboot_v),
            QueueRunner::ok_stdout(""), // efibootmgr --quiet --bootnext 0006
            debian_update_core::runner::Output {
                code: Some(1),
                stdout: Vec::new(),
                stderr: b"Operation inhibited\n".to_vec(),
                timed_out: false,
            }, // loginctl reboot fails
            QueueRunner::ok_stdout(""), // efibootmgr --quiet --delete-bootnext
        ]);

        let mut sink = RecordingSink::new();
        let res = execute_eac_boot_next(true, &sysroot, &runner, &mut sink);
        assert_ne!(res.exit_code, EXIT_OK);

        let calls = runner.recorded_argv();
        assert!(calls.iter().any(|argv| {
            argv == &vec![
                helper_dispatch::USR_LOGINCTL_BIN.to_owned(),
                "reboot".to_owned(),
            ]
        }));
        assert!(calls.iter().any(|argv| {
            argv == &vec![
                helper_dispatch::EFIBOOTMGR_BIN.to_owned(),
                "--quiet".to_owned(),
                "--delete-bootnext".to_owned(),
            ]
        }));
    }

    #[test]
    fn execute_eac_rollback_stops_and_removes_nonsystemd_eac_adapter() {
        let td = TestDir::new("eac-rollback-nonsystemd");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path(eac::NORSE_EAC_BIN_DIR)).expect("mkdir bin");
        fs::create_dir_all(sysroot.path("/etc/init.d")).expect("mkdir init.d");
        fs::write(sysroot.path(eac::NORSE_EAC_ACTIVATE_PATH), b"#!/usr/bin/python3 -I\n")
            .expect("activate");
        fs::write(sysroot.path(eac::NORSE_EAC_SYSVINIT_PATH), b"#!/bin/sh\n").expect("init.d");

        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""), // service norse-eac-service stop
            QueueRunner::ok_stdout(""), // update-rc.d -f norse-eac-service remove
            QueueRunner::ok_stdout(""), // findmnt
            QueueRunner::ok_stdout(""), // efibootmgr -v
            QueueRunner::ok_stdout(""), // dpkg-query
        ]);
        let mut sink = RecordingSink::new();
        let res = execute_eac_rollback(false, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK);
        assert!(!sysroot.path(eac::NORSE_EAC_SYSVINIT_PATH).exists());
        assert!(!sysroot.path(eac::NORSE_EAC_LIBEXEC_DIR).exists());

        let calls = runner.recorded_argv();
        assert!(calls.iter().any(|argv| {
            argv == &vec![
                helper_dispatch::SERVICE_BIN.to_owned(),
                "norse-eac-service".to_owned(),
                "stop".to_owned(),
            ]
        }));
        assert!(calls.iter().any(|argv| {
            argv == &vec![
                helper_dispatch::UPDATE_RC_D_BIN.to_owned(),
                "-f".to_owned(),
                "norse-eac-service".to_owned(),
                "remove".to_owned(),
            ]
        }));
    }

    #[test]
    fn limine_boot_commit_discovers_btrfs_snapper_dracut_overlay_and_skips_noop_sync() {
        let td = TestDir::new("limine-snapper-dracut");
        fs::create_dir_all(td.path().join("sys/firmware/efi")).expect("mkdir efi");
        fs::create_dir_all(td.path().join("boot/efi/EFI/limine")).expect("mkdir limine");
        fs::create_dir_all(td.path().join("etc/snapper/configs")).expect("mkdir snapper");
        fs::create_dir_all(td.path().join("etc/default")).expect("mkdir default");
        fs::create_dir_all(td.path().join("proc/self")).expect("mkdir proc");
        fs::create_dir_all(td.path().join("usr/lib/dracut/modules.d/70overlayfs"))
            .expect("mkdir dracut overlayfs");
        fs::create_dir_all(
            td.path()
                .join(".snapshots/42/snapshot/usr/lib/modules/7.3.7-3-cachyos-bore"),
        )
        .expect("mkdir snap modules");

        fs::write(td.path().join("etc/machine-id"), "0123456789abcdef0123456789abcdef\n")
            .expect("write machine-id");
        fs::write(
            td.path().join("proc/cmdline"),
            "BOOT_IMAGE=/boot/vmlinuz-7.3.7-3-cachyos-bore root=UUID=1111-2222 rootflags=subvol=/@rootfs rw quiet nvidia-drm.modeset=1\n",
        )
        .expect("write cmdline");
        fs::write(
            td.path().join("proc/self/mountinfo"),
            "26 1 0:26 /@rootfs / rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@rootfs\n\
             27 26 0:26 /@snapshots /.snapshots rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@snapshots\n",
        )
        .expect("write mountinfo");
        fs::write(
            td.path().join("etc/snapper/configs/root"),
            "SUBVOLUME=\"/\"\nFSTYPE=\"btrfs\"\n",
        )
        .expect("write snapper cfg");
        fs::write(
            td.path().join(".snapshots/42/info.xml"),
            "<snapshot><type>pre</type><num>42</num><date>2026-12-05 14:00:00</date><description>apt upgrade</description></snapshot>\n",
        )
        .expect("write info.xml");
        fs::write(
            td.path().join("etc/default/norse-limine"),
            "LIMINE_ENABLED=yes\nSIGNER_MODE=unsigned\nSNAPPER_POLICY=important\nSNAPPER_DEPTH=5\n",
        )
        .expect("write defaults");
        fs::write(
            td.path().join("boot/vmlinuz-7.3.7-3-cachyos-bore"),
            b"fake-bore-kernel",
        )
        .expect("write bore");
        fs::write(
            td.path().join("boot/initrd.img-7.3.7-3-cachyos-bore"),
            b"fake-bore-initrd",
        )
        .expect("write bore initrd");
        // EAC kernel must stay strictly excluded from Limine!
        fs::write(
            td.path().join("boot/vmlinuz-7.3.7-3-cachyos-eac"),
            b"fake-eac-kernel",
        )
        .expect("write eac");
        fs::write(
            td.path().join("boot/initrd.img-7.3.7-3-cachyos-eac"),
            b"fake-eac-initrd",
        )
        .expect("write eac initrd");

        let sysroot = SysRoot::at(td.path());
        let runner = QueueRunner::new(vec![]);
        let mut sink = RecordingSink::new();
        let mut step_idx = 1u32;

        let commit = execute_limine_boot_commit(
            &sysroot,
            &runner,
            limine::SignerMode::Unsigned,
            None,
            None,
            false,
            &mut sink,
            &mut step_idx,
        )
        .expect("first limine boot commit succeeds");
        let conf = fs::read_to_string(&commit.live_conf).expect("read limine.conf");
        assert!(conf.contains("//Snapshots"), "expected Snapper submenu:\n{conf}");
        assert!(
            conf.contains("rootflags=subvol=/@snapshots/42/snapshot ro rd.overlay quiet nvidia-drm.modeset=1"),
            "expected clean rd.overlay cmdline without duplicate root/BOOT_IMAGE:\n{conf}"
        );
        assert!(
            !conf.contains("BOOT_IMAGE="),
            "host_cmdline must strip BOOT_IMAGE=:\n{conf}"
        );
        assert!(
            !conf.contains("cachyos-eac"),
            "EAC kernel must never be added to Limine:\n{conf}"
        );

        // Second sync with identical inputs must short-circuit with 0 steps (0 ESP writes).
        let mut sink2 = RecordingSink::new();
        let mut step_idx2 = 1u32;
        let noop = execute_limine_boot_commit(
            &sysroot,
            &runner,
            limine::SignerMode::Unsigned,
            None,
            None,
            true,
            &mut sink2,
            &mut step_idx2,
        )
        .expect("noop sync succeeds");
        assert_eq!(noop.steps_done, 0);
        assert_eq!(noop.conf_hash, commit.conf_hash);
    }

    #[test]
    fn limine_sbctl_setup_appends_custom_db_in_user_mode_when_local_keys_exist() {
        let td = TestDir::new("limine-sbctl-usermode");
        fs::create_dir_all(td.path().join("sys/firmware/efi/efivars")).expect("mkdir efivars");
        fs::create_dir_all(td.path().join("var/lib/sbctl/keys/PK")).expect("mkdir pk");
        fs::create_dir_all(td.path().join("var/lib/sbctl/keys/db")).expect("mkdir db");
        fs::write(td.path().join("var/lib/sbctl/keys/PK/PK.key"), b"pk").expect("write pk");
        fs::write(td.path().join("var/lib/sbctl/keys/db/db.key"), b"db").expect("write db");
        // SetupMode == 0 (User Mode)
        fs::write(
            td.path().join(helper_dispatch::SETUP_MODE_EFIVAR.trim_start_matches('/')),
            [0x06, 0x00, 0x00, 0x00, 0x00],
        )
        .expect("write SetupMode=0");

        let sysroot = SysRoot::at(td.path());
        let runner = QueueRunner::new(vec![QueueRunner::ok_stdout("enrolled")]);
        let mut sink = RecordingSink::new();

        let res = execute_limine_sbctl_setup(true, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "stdout: {}", res.stdout);

        let calls = runner.recorded_argv();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].contains(&"--append".to_owned()));
        assert!(calls[0].contains(&"--partial".to_owned()));
        assert!(calls[0].contains(&"db".to_owned()));
        assert!(calls[0].contains(&"--custom".to_owned()));
        assert!(calls[0].contains(&"--ignore-immutable".to_owned()));
    }

    fn setup_sdboot_sysroot(td: &TestDir) {
        fs::create_dir_all(td.path().join("boot/efi/EFI/debian")).expect("mkdir debian efi");
        fs::write(td.path().join("boot/efi/EFI/debian/grubx64.efi"), b"debian-grub-untouched")
            .expect("write grub");
        fs::create_dir_all(td.path().join("usr/lib/systemd/boot/efi")).expect("mkdir sdboot src");
        fs::write(
            td.path().join("usr/lib/systemd/boot/efi/systemd-bootx64.efi"),
            b"fake-sdboot-efi",
        )
        .expect("write sdboot efi");
        fs::create_dir_all(td.path().join("usr/lib/shim")).expect("mkdir shim");
        fs::write(td.path().join("usr/lib/shim/shimx64.efi.signed"), b"fake-shim")
            .expect("write shim");
        fs::create_dir_all(td.path().join("etc")).expect("mkdir etc");
        fs::write(
            td.path().join("etc/machine-id"),
            "0123456789abcdef0123456789abcdef\n",
        )
        .expect("write machine-id");
        fs::create_dir_all(td.path().join("proc/self")).expect("mkdir proc/self");
        fs::write(
            td.path().join("proc/self/mountinfo"),
            "25 1 0:25 /@rootfs / rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@rootfs\n\
             26 25 0:25 /@snapshots /.snapshots rw,relatime - btrfs /dev/nvme0n1p2 rw,subvol=/@snapshots\n\
             27 25 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
        )
        .expect("write mountinfo");
        fs::write(
            td.path().join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz-6.12.10-amd64 root=UUID=1111-2222 rootflags=subvol=/@rootfs ro quiet\n",
        )
        .expect("write proc/cmdline");
        fs::write(td.path().join("boot/vmlinuz-6.12.10-amd64"), b"debian-kernel-bytes")
            .expect("write vmlinuz");
        fs::write(td.path().join("boot/initrd.img-6.12.10-amd64"), b"debian-initrd-bytes")
            .expect("write initrd");
        // Untouched CachyOS EAC kernel must NEVER be re-signed by sbctl!
        fs::write(
            td.path().join("boot/vmlinuz-7.3.7-3-cachyos-eac"),
            b"cachyos-eac-kernel-bytes",
        )
        .expect("write eac vmlinuz");
        fs::write(
            td.path().join("boot/initrd.img-7.3.7-3-cachyos-eac"),
            b"cachyos-eac-initrd-bytes",
        )
        .expect("write eac initrd");
        // Snapper config + snapshot #42 with modules for 6.12.10-amd64
        fs::create_dir_all(td.path().join("etc/snapper/configs")).expect("mkdir snapper");
        fs::write(
            td.path().join("etc/snapper/configs/root"),
            "SUBVOLUME=\"/\"\nFSTYPE=\"btrfs\"\n",
        )
        .expect("write snapper root");
        fs::create_dir_all(
            td.path()
                .join(".snapshots/42/snapshot/usr/lib/modules/6.12.10-amd64"),
        )
        .expect("mkdir snap modules");
        fs::write(
            td.path().join(".snapshots/42/info.xml"),
            "<snapshot><type>pre</type><num>42</num><date>2026-12-05 12:00:00</date><cleanup>number</cleanup><description>apt upgrade</description></snapshot>",
        )
        .expect("write info.xml");
    }

    #[test]
    fn sdboot_deploy_test_once_writes_pool_bls_hooks_and_saves_bootorder() {
        let td = TestDir::new("sdboot-deploy-test-once");
        setup_sdboot_sysroot(&td);
        let sysroot = SysRoot::at(td.path());

        let efi_before = "BootCurrent: 0001\nBootOrder: 0001,0002\n\
            Boot0001* debian\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\debian\\shimx64.efi)\n";
        let efi_after = "BootCurrent: 0001\nBootOrder: 0001,0002\n\
            Boot0001* debian\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\debian\\shimx64.efi)\n\
            Boot0009* Debian systemd-boot (Norse)\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\norse-sdboot\\systemd-bootx64.efi)\n";

        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(efi_before),  // efibootmgr -v (before)
            QueueRunner::ok_stdout(""),          // findmnt (fallback to /dev/nvme0n1 p1 in sysroot)
            QueueRunner::ok_stdout("created"),   // efibootmgr --create-only
            QueueRunner::ok_stdout(efi_after),   // efibootmgr -v (after)
            QueueRunner::ok_stdout("bootnext"),  // efibootmgr --bootnext 0009
        ]);
        let mut sink = RecordingSink::new();
        let res = execute_sdboot_deploy("eac-unified", true, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "stdout: {}", res.stdout);

        // Verify previous-bootorder.json was captured
        let prev = fs::read_to_string(sysroot.path(sdboot::SDBOOT_PREV_BOOTORDER_FILE))
            .expect("previous-bootorder.json");
        assert!(prev.contains("0001"));
        assert!(prev.contains("captured"));

        // Verify /EFI/debian is completely untouched
        assert_eq!(
            fs::read(td.path().join("boot/efi/EFI/debian/grubx64.efi")).expect("grub"),
            b"debian-grub-untouched"
        );

        // Verify loader.conf, BLS entries, kernel/cmdline, install.conf, hooks
        let loader_conf =
            fs::read_to_string(td.path().join("boot/efi/loader/loader.conf")).expect("loader.conf");
        assert!(sdboot::validate_loader_conf_syntax(&loader_conf).is_ok());
        assert!(td.path().join("boot/efi/loader/entries/norse-debian-6.12.10-amd64.conf").is_file());
        assert!(td.path().join("boot/efi/loader/entries/norse-eac-7.3.7-3-cachyos-eac.conf").is_file());
        assert!(td.path().join("boot/efi/loader/entries/norse-snap-42.conf").is_file());
        assert!(td.path().join("etc/kernel/cmdline").is_file());
        assert!(td.path().join("etc/kernel/install.conf").is_file());
        assert!(td.path().join("etc/kernel/postinst.d/zzz-norse-sdboot").is_file());
        assert!(td.path().join("etc/kernel/postrm.d/zzz-norse-sdboot").is_file());
        assert!(td.path().join("etc/initramfs/post-update.d/zzz-norse-sdboot").is_file());

        // Verify SdbootCheck passes on the deployed sysroot
        let check_runner = QueueRunner::new(vec![]);
        let mut check_sink = RecordingSink::new();
        let check_res = execute_sdboot_check(&sysroot, &check_runner, &mut check_sink);
        assert_eq!(check_res.exit_code, EXIT_OK, "check stdout: {}", check_res.stdout);

        // Verify BootNext was set (not BootOrder)
        let calls = runner.recorded_argv();
        assert!(calls.iter().any(|c| c.contains(&"--bootnext".to_owned()) && c.contains(&"0009".to_owned())));
        assert!(!calls.iter().any(|c| c.contains(&"--bootorder".to_owned())));
    }

    #[test]
    fn sdboot_apply_config_sync_snapper_and_rollback_grub_work_end_to_end() {
        let td = TestDir::new("sdboot-apply-and-rollback");
        setup_sdboot_sysroot(&td);
        let sysroot = SysRoot::at(td.path());

        // Place an orphan file in pool to verify GC cleans it up
        let pool_dir = td.path().join("boot/efi/EFI/norse-sdboot/pool");
        fs::create_dir_all(&pool_dir).expect("mkdir pool");
        fs::write(pool_dir.join("vmlinuz-deadbeefdeadbeef"), b"orphan").expect("write orphan");

        // Write a user config file and compute its SHA-256
        let cfg_text = "SDBOOT_PROFILE=standard\nSDBOOT_TIMEOUT_SECS=8\nSDBOOT_EDITOR=no\nSDBOOT_SNAPPER_DEPTH=3\n";
        let cfg_path = td.path().join("sdboot-user.conf");
        fs::write(&cfg_path, cfg_text).expect("write user cfg");
        let cfg_sha = debian_update_core::debbuild::sha256_bytes(cfg_text.as_bytes());

        let runner = QueueRunner::new(vec![]);
        let mut sink = RecordingSink::new();
        let res = execute_sdboot_apply_config(&cfg_path, &cfg_sha, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "apply stdout: {}", res.stdout);

        // Orphan pool file must be GC'd
        assert!(!pool_dir.join("vmlinuz-deadbeefdeadbeef").exists());
        // loader.conf reflects timeout 8
        let loader_conf =
            fs::read_to_string(td.path().join("boot/efi/loader/loader.conf")).expect("loader.conf");
        assert!(loader_conf.contains("timeout 8"), "loader.conf:\n{loader_conf}");

        // Sync Snapper with depth=0 removes snapshot entry cleanly
        let mut snap_sink = RecordingSink::new();
        let snap_res = execute_sdboot_sync_snapper(0, &sysroot, &runner, &mut snap_sink);
        assert_eq!(snap_res.exit_code, EXIT_OK, "snap stdout: {}", snap_res.stdout);
        assert!(!td.path().join("boot/efi/loader/entries/norse-snap-42.conf").exists());

        // Rollback to GRUB restores BootOrder with GRUB #1 and sets SDBOOT_ENABLED=no
        let efi_v = "BootCurrent: 0009\nBootOrder: 0009,0001\n\
            Boot0001* debian\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\debian\\shimx64.efi)\n\
            Boot0009* Debian systemd-boot (Norse)\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\norse-sdboot\\shimx64.efi)\n";
        let rb_runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),    // findmnt
            QueueRunner::ok_stdout(efi_v), // efibootmgr -v
            QueueRunner::ok_stdout(""),    // --delete-bootnext
            QueueRunner::ok_stdout(""),    // --bootorder 0001,0009
        ]);
        let mut rb_sink = RecordingSink::new();
        let rb_res = execute_sdboot_rollback_grub(&sysroot, &rb_runner, &mut rb_sink);
        assert_eq!(rb_res.exit_code, EXIT_OK, "rollback stdout: {}", rb_res.stdout);

        let rb_calls = rb_runner.recorded_argv();
        assert!(rb_calls.iter().any(|c| c.contains(&"--delete-bootnext".to_owned())));
        assert!(rb_calls.iter().any(|c| c.contains(&"0001,0009".to_owned())));
        let defaults = fs::read_to_string(sysroot.path(sdboot::SDBOOT_DEFAULTS_FILE)).expect("defaults");
        assert!(defaults.contains("SDBOOT_ENABLED=no"));
    }

    fn setup_refind_sysroot(td: &TestDir) {
        fs::create_dir_all(td.path().join("sys/firmware/efi")).expect("mkdir efi");
        fs::create_dir_all(td.path().join("boot/efi/EFI/debian")).expect("mkdir debian");
        fs::write(
            td.path().join("boot/efi/EFI/debian/grubx64.efi"),
            b"debian-grub-untouched",
        )
        .expect("write grub");
        fs::create_dir_all(td.path().join("usr/share/refind/refind/drivers_x64"))
            .expect("mkdir usr refind");
        fs::write(
            td.path().join("usr/share/refind/refind/refind_x64.efi"),
            b"MZ-refind-binary",
        )
        .expect("write refind_x64.efi");
        fs::write(
            td.path().join("usr/share/refind/refind/drivers_x64/btrfs_x64.efi"),
            b"MZ-btrfs-driver",
        )
        .expect("write btrfs_x64.efi");
        fs::create_dir_all(td.path().join("proc")).expect("mkdir proc");
        fs::write(
            td.path().join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz root=UUID=1234-5678 ro quiet\n",
        )
        .expect("write cmdline");
        fs::create_dir_all(td.path().join("proc/self")).expect("mkdir proc/self");
        fs::write(
            td.path().join("proc/self/mountinfo"),
            "30 1 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
        )
        .expect("write mountinfo");
    }

    #[test]
    fn refind_deploy_test_once_syncs_efi_btrfs_dropin_and_sets_bootnext() {
        let td = TestDir::new("refind-deploy-test-once");
        setup_refind_sysroot(&td);
        let sysroot = SysRoot::at(td.path());

        let efi_before = "BootCurrent: 0001\nBootOrder: 0001,0002\n\
            Boot0001* debian\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\debian\\shimx64.efi)\n";
        let efi_after = "BootCurrent: 0001\nBootOrder: 0001,0002\n\
            Boot0001* debian\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\debian\\shimx64.efi)\n\
            Boot000A* rEFInd Boot Manager (Norse)\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\refind\\refind_x64.efi)\n";

        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(efi_before), // efibootmgr -v (before)
            QueueRunner::ok_stdout(""),         // findmnt
            QueueRunner::ok_stdout("created"),  // efibootmgr --create-only
            QueueRunner::ok_stdout(efi_after),  // efibootmgr -v (after)
            QueueRunner::ok_stdout("bootnext"), // efibootmgr --bootnext 000A
        ]);
        let mut sink = RecordingSink::new();
        let res = execute_refind_deploy(true, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "stdout: {}", res.stdout);

        // previous-bootorder.json captured
        let prev = fs::read_to_string(sysroot.path(refind::REFIND_PREV_BOOTORDER_FILE))
            .expect("previous-bootorder.json");
        assert!(prev.contains("0001"));
        assert!(prev.contains("captured"));

        // /EFI/debian untouched
        assert_eq!(
            fs::read(td.path().join("boot/efi/EFI/debian/grubx64.efi")).expect("grub"),
            b"debian-grub-untouched"
        );

        // refind_x64.efi, btrfs_x64.efi, refind.conf, norse-refind.conf present
        assert!(td.path().join("boot/efi/EFI/refind/refind_x64.efi").is_file());
        assert!(td.path().join("boot/efi/EFI/refind/drivers_x64/btrfs_x64.efi").is_file());
        let conf = fs::read_to_string(td.path().join("boot/efi/EFI/refind/refind.conf"))
            .expect("refind.conf");
        assert!(refind::has_norse_include_line(&conf));
        let dropin = fs::read_to_string(td.path().join("boot/efi/EFI/refind/norse-refind.conf"))
            .expect("norse-refind.conf");
        assert!(refind::has_eac_dont_scan_hygiene(&dropin));

        // RefindCheck passes
        let check_runner = QueueRunner::new(vec![]);
        let mut check_sink = RecordingSink::new();
        let check_res = execute_refind_check(&sysroot, &check_runner, &mut check_sink);
        assert_eq!(check_res.exit_code, EXIT_OK, "check stdout: {}", check_res.stdout);

        // BootNext was set (not BootOrder)
        let calls = runner.recorded_argv();
        assert!(calls.iter().any(|c| c.contains(&"--bootnext".to_owned()) && c.contains(&"000A".to_owned())));
        assert!(!calls.iter().any(|c| c.contains(&"--bootorder".to_owned())));
    }

    #[test]
    fn refind_apply_config_preserves_user_conf_and_rollback_restores_grub() {
        let td = TestDir::new("refind-apply-and-rollback");
        setup_refind_sysroot(&td);
        let sysroot = SysRoot::at(td.path());

        // Pre-seed user-edited refind.conf
        let refind_dir = td.path().join("boot/efi/EFI/refind");
        fs::create_dir_all(&refind_dir).expect("mkdir refind");
        fs::write(
            refind_dir.join("refind.conf"),
            "# User custom setting\nbanner my-custom-banner.bmp\n",
        )
        .expect("write user refind.conf");

        let cfg_text = "REFIND_TIMEOUT=15\nREFIND_RESOLUTION=\"2560 1440\"\nREFIND_THEME_PRESET=minimal\nREFIND_HIDE_EAC_ENTRIES=yes\n";
        let cfg_path = td.path().join("refind-user.conf");
        fs::write(&cfg_path, cfg_text).expect("write cfg");
        let cfg_sha = debian_update_core::debbuild::sha256_bytes(cfg_text.as_bytes());

        let runner = QueueRunner::new(vec![]);
        let mut sink = RecordingSink::new();
        let res = execute_refind_apply_config(&cfg_path, &cfg_sha, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "apply stdout: {}", res.stdout);

        // User edits in refind.conf preserved + include line added
        let conf = fs::read_to_string(refind_dir.join("refind.conf")).expect("refind.conf");
        assert!(conf.contains("banner my-custom-banner.bmp"));
        assert!(refind::has_norse_include_line(&conf));

        let dropin = fs::read_to_string(refind_dir.join("norse-refind.conf")).expect("dropin");
        assert!(dropin.contains("timeout 15"));
        assert!(dropin.contains("resolution 2560 1440"));
        assert!(dropin.contains("dont_scan_dirs EFI/cachyos-eac"));

        // Rollback to GRUB restores BootOrder with GRUB #1
        let efi_v = "BootCurrent: 000A\nBootOrder: 000A,0001\n\
            Boot0001* debian\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\debian\\shimx64.efi)\n\
            Boot000A* rEFInd Boot Manager (Norse)\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\refind\\refind_x64.efi)\n";
        let rb_runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),    // findmnt
            QueueRunner::ok_stdout(efi_v), // efibootmgr -v
            QueueRunner::ok_stdout(""),    // --delete-bootnext
            QueueRunner::ok_stdout(""),    // --bootorder 0001,000A
        ]);
        let mut rb_sink = RecordingSink::new();
        let rb_res = execute_refind_rollback_grub(&sysroot, &rb_runner, &mut rb_sink);
        assert_eq!(rb_res.exit_code, EXIT_OK, "rollback stdout: {}", rb_res.stdout);

        let rb_calls = rb_runner.recorded_argv();
        assert!(rb_calls.iter().any(|c| c.contains(&"--delete-bootnext".to_owned())));
        assert!(rb_calls.iter().any(|c| c.contains(&"0001,000A".to_owned())));
        let defaults = fs::read_to_string(sysroot.path(refind::REFIND_DEFAULTS_FILE)).expect("defaults");
        assert!(defaults.contains("REFIND_ENABLED=no"));
    }

    #[test]
    fn eac_grub_bootnext_stages_trampoline_on_214_and_auto_migrates_to_native_on_216() {
        let td = TestDir::new("eac-grub-214-216");
        let sysroot = SysRoot::at(td.path());

        fs::create_dir_all(td.path().join("var/lib/dpkg")).expect("mkdir dpkg");
        fs::create_dir_all(td.path().join("boot/efi/EFI/cachyos-eac")).expect("mkdir eac");
        fs::create_dir_all(td.path().join("etc/grub.d")).expect("mkdir grub.d");
        fs::create_dir_all(td.path().join("opt/norse-apps/sbctl/bin")).expect("mkdir sbctl");
        fs::create_dir_all(td.path().join("sys/firmware/efi/efivars")).expect("mkdir efivars");
        fs::write(
            td.path().join("var/lib/dpkg/status"),
            "Package: grub-efi-amd64-bin\nStatus: install ok installed\nVersion: 2.14-5\n\n",
        )
        .expect("write dpkg status");
        fs::write(
            td.path().join("opt/norse-apps/sbctl/bin/sbctl"),
            b"#!/bin/sh\n",
        )
        .expect("write sbctl");
        // SecureBoot = 1 (4-byte attr + 0x01)
        fs::write(
            td.path()
                .join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            [0x06, 0x00, 0x00, 0x00, 0x01],
        )
        .expect("write SecureBoot");

        // 1. Without EAC installed -> strictly zero-op!
        let empty_runner = QueueRunner::new(vec![]);
        let mut sink = RecordingSink::new();
        let mut step_idx = 1u32;
        assert_eq!(
            auto_repair_eac_grub_bootnext_if_needed(&sysroot, &empty_runner, &mut sink, &mut step_idx),
            0
        );
        assert!(empty_runner.recorded_argv().is_empty());

        // 2. With EAC staged on GRUB 2.14 -> stages PE32+ bootnext-eac.efi, signs via sbctl, writes
        //    adaptive 42_norse_eac_bootnext, and runs update-grub!
        fs::write(
            td.path().join("boot/efi/EFI/cachyos-eac/systemd-bootx64.efi"),
            b"MZ-cachyos",
        )
        .expect("write eac efi");
        let efi_v = "BootCurrent: 0001\nBootOrder: 0001,000B\n\
            Boot0001* debian\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\debian\\shimx64.efi)\n\
            Boot000B* Debian CachyOS EAC\tHD(1,GPT,11111111-1111-1111-1111-111111111111)/File(\\EFI\\cachyos-eac\\systemd-bootx64.efi)\n";
        let r214 = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),    // findmnt
            QueueRunner::ok_stdout(efi_v), // efibootmgr -v
            QueueRunner::ok_stdout(""),    // sbctl sign bootnext-eac.efi
            QueueRunner::ok_stdout(""),    // update-grub
        ]);
        let done_214 =
            auto_repair_eac_grub_bootnext_if_needed(&sysroot, &r214, &mut sink, &mut step_idx);
        assert!(done_214 >= 3);
        let tramp = fs::read(sysroot.path(eac::EAC_TRAMPOLINE_HOST_PATH)).expect("trampoline");
        assert_eq!(
            eac::inspect_bootnext_trampoline_bootnum(&tramp).as_deref(),
            Some("000B")
        );
        let calls_214 = r214.recorded_argv();
        assert!(calls_214.iter().any(|c| c.iter().any(|a| a.contains("bootnext-eac.efi"))));
        assert!(calls_214.iter().any(|c| c.iter().any(|a| a.contains("update-grub"))));
        assert_eq!(
            eac::audit_eac_grub_bootnext(&sysroot),
            eac::EacGrubBootnextAudit::TrampolineReady {
                grub_version: "2.14-5".to_owned(),
                bootnum: "000B".to_owned(),
            }
        );

        // 3. Upgrade GRUB to 2.16-1 + efibootnext.mod -> RustGuard auto-migrates, removes legacy
        //    bootnext-eac.efi trampoline, and runs update-grub!
        fs::write(
            td.path().join("var/lib/dpkg/status"),
            "Package: grub-efi-amd64-bin\nStatus: install ok installed\nVersion: 2.16-1\n\n",
        )
        .expect("upgrade dpkg status");
        fs::create_dir_all(td.path().join("boot/grub/x86_64-efi")).expect("mkdir grub mods");
        fs::write(td.path().join("boot/grub/x86_64-efi/efibootnext.mod"), b"elf")
            .expect("write efibootnext.mod");
        let r216 = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),    // findmnt
            QueueRunner::ok_stdout(efi_v), // efibootmgr -v
            QueueRunner::ok_stdout(""),    // update-grub
        ]);
        let done_216 =
            auto_repair_eac_grub_bootnext_if_needed(&sysroot, &r216, &mut sink, &mut step_idx);
        assert!(done_216 >= 2);
        assert!(!sysroot.path(eac::EAC_TRAMPOLINE_HOST_PATH).exists());
        assert_eq!(
            eac::audit_eac_grub_bootnext(&sysroot),
            eac::EacGrubBootnextAudit::NativeGrub216Ready {
                grub_version: "2.16-1".to_owned(),
            }
        );
    }

    #[test]
    fn install_held_safe_verifies_digest_lock_removals_and_restores_auto_marks() {
        use debian_update_core::distro::DistroKind;
        use debian_update_core::plan::PlanFingerprint;
        use debian_update_core::update_order::{OrderDigest, OrderExecutionMode};

        let td = TestDir::new("install-held-safe");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/etc/default")).expect("mkdir etc/default");
        fs::create_dir_all(sysroot.path("/run/systemd/system")).expect("mkdir systemd");
        fs::write(
            sysroot.path("/etc/os-release"),
            "ID=debian\nVERSION_CODENAME=sid\nPRETTY_NAME=\"Debian Sid\"\n",
        )
        .expect("os-release");
        fs::create_dir_all(sysroot.path("/var/lib/dpkg")).expect("mkdir dpkg");
        let lock_path = sysroot.path("/var/lib/dpkg/lock-frontend");
        fs::write(&lock_path, b"").expect("lock file");

        let sim_stdout = "\
Reading package lists...
Building dependency tree...
Inst mesa-vulkan-drivers [24.2-1] (25.0-1 Debian:unstable [amd64])
Conf mesa-vulkan-drivers (25.0-1 Debian:unstable [amd64])
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
";
        let sim = apt::parse_simulation(sim_stdout).expect("parse sim");
        let fp = PlanFingerprint::from_simulation(&sim);
        let digest = OrderDigest::compute(
            DistroKind::Debian,
            OrderExecutionMode::InstallHeldSafeOnly,
            &fp,
            &["mesa-vulkan-drivers".to_owned()],
        );

        // 1. Contended dpkg lock aborts with zero runner calls!
        let held_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock");
        held_lock.try_lock().expect("lock for test");
        let empty_runner = QueueRunner::new(vec![]);
        let mut sink = RecordingSink::new();
        let locked_res = execute_install_held_safe(
            digest.as_str(),
            false,
            &["mesa-vulkan-drivers".to_owned()],
            false,
            false,
            &sysroot,
            &empty_runner,
            &mut sink,
        );
        assert_ne!(locked_res.exit_code, EXIT_OK);
        assert!(empty_runner.recorded_argv().is_empty());
        drop(held_lock);

        // 2. PlanDrifted abort when digest does not match (zero mutating apt-get calls).
        let bad_digest = "0".repeat(64);
        let r_drift = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),         // apt-mark showhold
            QueueRunner::ok_stdout("curl\n"),   // apt-mark showmanual
            QueueRunner::ok_stdout(sim_stdout), // apt-get -s install --no-remove
        ]);
        let mut sink = RecordingSink::new();
        let drift_res = execute_install_held_safe(
            &bad_digest,
            false,
            &["mesa-vulkan-drivers".to_owned()],
            false,
            false,
            &sysroot,
            &r_drift,
            &mut sink,
        );
        assert_ne!(drift_res.exit_code, EXIT_OK);
        assert_eq!(r_drift.recorded_argv().len(), 3);

        // 3. Removal injected during re-sim aborts with zero mutating apt-get calls!
        let rem_stdout = "\
Inst mesa-vulkan-drivers [24.2-1] (25.0-1 Debian:unstable [amd64])
Remv innocent-app [1.0]
1 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
";
        let r_rem = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),
            QueueRunner::ok_stdout("curl\n"),
            QueueRunner::ok_stdout(rem_stdout),
        ]);
        let mut sink = RecordingSink::new();
        let rem_res = execute_install_held_safe(
            digest.as_str(),
            false,
            &["mesa-vulkan-drivers".to_owned()],
            false,
            false,
            &sysroot,
            &r_rem,
            &mut sink,
        );
        assert_ne!(rem_res.exit_code, EXIT_OK);
        assert_eq!(r_rem.recorded_argv().len(), 3);

        // 4. Happy path enforces --no-remove, Allow-Downgrades=false, Allow-Change-Held-Packages=false,
        //    and restores `apt-mark auto -- mesa-vulkan-drivers`!
        let r_ok = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),         // apt-mark showhold
            QueueRunner::ok_stdout("curl\n"),   // apt-mark showmanual (mesa is auto!)
            QueueRunner::ok_stdout(sim_stdout), // apt-get -s
            QueueRunner::ok_stdout(""),         // apt-get install --no-remove
            QueueRunner::ok_stdout(""),         // apt-mark auto
        ]);
        let mut sink = RecordingSink::new();
        let ok_res = execute_install_held_safe(
            digest.as_str(),
            false,
            &["mesa-vulkan-drivers".to_owned()],
            false,
            false,
            &sysroot,
            &r_ok,
            &mut sink,
        );
        assert_eq!(ok_res.exit_code, EXIT_OK);
        let calls = r_ok.recorded_argv();
        assert_eq!(calls.len(), 5);
        assert!(calls[3].iter().any(|a| a == "--no-remove"));
        assert!(calls[3].iter().any(|a| a == "APT::Get::Remove=false"));
        assert!(calls[3].iter().any(|a| a == "APT::Get::Allow-Downgrades=false"));
        assert!(calls[3].iter().any(|a| a == "APT::Get::Allow-Change-Held-Packages=false"));
        assert_eq!(
            calls[4],
            vec![apt::APT_MARK, "auto", "--", "mesa-vulkan-drivers"]
        );
    }

    #[test]
    fn mx25_sysvinit_disk_mount_add_and_remove_succeed_without_systemctl_daemon_reload() {
        let td = TestDir::new("mx25-sysv-disk");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/etc/default")).expect("mkdir etc/default");
        fs::create_dir_all(sysroot.path("/proc/1")).expect("mkdir proc/1");
        fs::write(
            sysroot.path("/etc/os-release"),
            "ID=mx\nVERSION_ID=\"25\"\nVERSION_CODENAME=trixie\n",
        )
        .expect("os-release");
        fs::write(sysroot.path("/etc/mx-version"), "MX-25_x64 Infinity\n").expect("mx-version");
        fs::write(sysroot.path("/proc/1/comm"), "init\n").expect("proc1");
        fs::write(sysroot.path("/etc/fstab"), "# existing fstab\n").expect("fstab");

        let r_add = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""), // findmnt --verify
            QueueRunner::ok_stdout(""), // mount /mnt/games
        ]);
        let mut sink = RecordingSink::new();
        let res = execute_disk_mount_add(
            "uuid",
            "a1b2c3d4-e5f6-4789-abcd-0123456789ef",
            "ext4",
            Path::new("/mnt/games"),
            "gaming",
            10,
            None,
            0,
            &sysroot,
            &r_add,
            &ExecConfig::production(),
            &mut sink,
        );
        assert_eq!(res.exit_code, EXIT_OK);
        let calls = r_add.recorded_argv();
        assert_eq!(calls.len(), 2);
        assert!(
            calls
                .iter()
                .all(|argv| argv.first().map(String::as_str) != Some(helper_dispatch::SYSTEMCTL_BIN))
        );
        let fstab = fs::read_to_string(sysroot.path("/etc/fstab")).expect("read fstab");
        assert!(fstab.contains("/mnt/games"));
        assert!(fstab.contains("nofail"));
        assert!(!fstab.contains("x-systemd."));
    }

    #[test]
    fn live_upgrade_records_shared_txlog_and_dry_run_skips_it() {
        let td = TestDir::new("helper-txlog-upgrade");
        let sysroot = SysRoot::at(td.path());

        let before_dpkg = "\
pipewire\t1.4.1-1\tamd64\tii \tpipewire
bash\t5.2-1\tamd64\tii \tbash
";
        let after_dpkg = "\
pipewire\t1.4.2-1\tamd64\tii \tpipewire
bash\t5.2-1\tamd64\tii \tbash
libspa-0.2-modules\t1.4.2-1\tamd64\tii \tpipewire
";

        let req = HelperRequest::ApplyPlan {
            fingerprint_hex: "a".repeat(64),
            include_flatpak: false,
            include_snap: false,
            full_upgrade: false,
            defer_nvidia_dkms: false,
            allow_mixed_archives: false,
        };
        let before = dpkg::installed(&QueueRunner::new(vec![QueueRunner::ok_stdout(before_dpkg)]))
            .expect("before");
        let runner = QueueRunner::new(vec![QueueRunner::ok_stdout(after_dpkg)]);
        let ok_result = RunResult {
            exit_code: EXIT_OK,
            stdout: String::new(),
            stderr: String::new(),
        };

        record_helper_transaction(
            &req,
            &sysroot,
            &runner,
            &before,
            "2026-12-06T11:30:00Z",
            &ok_result,
        );

        let tx_dir = sysroot.path("/var/lib/debian-update");
        let tx_file = tx_dir.join(txlog::TXLOG_FILE);
        assert!(tx_file.is_file(), "transactions.jsonl must be written");
        assert_eq!(
            fs::metadata(&tx_dir).expect("dir meta").permissions().mode() & 0o7777,
            txlog::SHARED_DIR_MODE
        );
        assert_eq!(
            fs::metadata(&tx_file)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o7777,
            txlog::SHARED_FILE_MODE
        );

        let history = txlog::load_history(&tx_dir, 10).expect("load history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].status, txlog::TxStatus::Succeeded);
        assert_eq!(history[0].started_utc, "2026-12-06T11:30:00Z");
        assert!(history[0].snapshot_note.contains("apply-plan"));
        assert_eq!(history[0].deltas.len(), 2);
        assert_eq!(history[0].deltas[0].name, "libspa-0.2-modules");
        assert_eq!(history[0].deltas[0].kind, txlog::DeltaKind::Install);
        assert_eq!(history[0].deltas[1].name, "pipewire");
        assert_eq!(history[0].deltas[1].kind, txlog::DeltaKind::Upgrade);
        assert_eq!(history[0].deltas[1].old_version.as_deref(), Some("1.4.1-1"));
        assert_eq!(history[0].deltas[1].new_version.as_deref(), Some("1.4.2-1"));

        // Verify should_record_txlog covers all package-mutating verbs.
        assert!(should_record_txlog(HelperVerb::ApplyPlan));
        assert!(should_record_txlog(HelperVerb::InstallHeldSafe));
        assert!(should_record_txlog(HelperVerb::Install));
        assert!(should_record_txlog(HelperVerb::Remove));
        assert!(should_record_txlog(HelperVerb::ApplyCachyosBundle));
    }

    #[test]
    fn ubuntu_nvidia_bundle_extra_apt_args_removes_conflicts_and_adds_stock_headers() {
        let td = TestDir::new("helper-ubuntu-nv-args");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/etc/default")).expect("mkdir etc/default");
        fs::write(
            sysroot.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        )
        .expect("os-release");
        fs::create_dir_all(sysroot.path("/boot")).expect("mkdir boot");
        fs::write(sysroot.path("/boot/vmlinuz-6.8.0-51-generic"), b"vmlinuz").expect("vmlinuz");
        fs::create_dir_all(sysroot.path("/proc/sys/kernel")).expect("mkdir proc");
        fs::write(sysroot.path("/proc/sys/kernel/osrelease"), b"6.8.0-51-generic\n").expect("osrel");

        let dpkg_out = "\
nvidia-driver-550\t550.120-0ubuntu0.24.04.1\tamd64\tii \tnvidia-graphics-drivers-550
libnvidia-gl-550\t550.120-0ubuntu0.24.04.1\tamd64\tii \tnvidia-graphics-drivers-550
libnvidia-gl-550\t550.120-0ubuntu0.24.04.1\ti386\tii \tnvidia-graphics-drivers-550
nvidia-dkms-550\t550.120-0ubuntu0.24.04.1\tamd64\tii \tnvidia-graphics-drivers-550
linux-modules-nvidia-550-generic\t6.8.0-51.52\tamd64\tii \tlinux-restricted-modules
cachyos-nvidia-userspace-norse\t620.73.04-1norse1\tamd64\tii \tcachyos-nvidia-userspace-norse
nvidia-modprobe\t550.120-1\tamd64\tii \tnvidia-modprobe
nvidia-vaapi-driver\t0.0.12-1\tamd64\tii \tnvidia-vaapi-driver
libnvidia-egl-wayland1\t1.1.13-1\tamd64\tii \tegl-wayland
libxnvctrl0\t550.120-1\tamd64\tii \tnvidia-settings
cuda-toolkit-12-6\t12.6.0-1\tamd64\tii \tcuda
";
        let runner = QueueRunner::new(vec![QueueRunner::ok_stdout(dpkg_out)]);
        let args = ubuntu_nvidia_bundle_extra_apt_args(&sysroot, &runner);
        assert!(args.contains(&"linux-headers-6.8.0-51-generic".to_owned()));
        assert!(args.contains(&"nvidia-driver-550-".to_owned()));
        assert!(args.contains(&"libnvidia-gl-550-".to_owned()));
        assert!(args.contains(&"libnvidia-gl-550:i386-".to_owned()));
        assert!(args.contains(&"nvidia-dkms-550-".to_owned()));
        assert!(args.contains(&"linux-modules-nvidia-550-generic-".to_owned()));
        assert!(!args.iter().any(|a| a.contains("cachyos-nvidia")));
        assert!(!args.iter().any(|a| a.contains("nvidia-modprobe")));
        assert!(!args.iter().any(|a| a.contains("nvidia-vaapi-driver")));
        assert!(!args.iter().any(|a| a.contains("libnvidia-egl")));
        assert!(!args.iter().any(|a| a.contains("libxnvctrl0")));
        assert!(!args.iter().any(|a| a.contains("cuda-toolkit")));
    }

    #[test]
    fn ubuntu_eac_uses_canonical_shim_mok_and_refuses_shimless_grub() {
        let td = TestDir::new("helper-ubuntu-eac");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/etc/default")).expect("mkdir etc/default");
        fs::write(
            sysroot.path("/etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n",
        )
        .expect("os-release");
        fs::create_dir_all(sysroot.path("/sys/firmware/efi")).expect("mkdir efi");

        let runner = QueueRunner::new(vec![]);
        let mut sink = RecordingSink::new();
        let res = execute_eac_setup_grub(
            Path::new("/var/cache/debian-update/eac.json"),
            &"a".repeat(64),
            true,
            true,
            &sysroot,
            &runner,
            &ExecConfig::production(),
            &mut sink,
        );
        assert_eq!(res.exit_code, EXIT_ERROR);
        assert!(
            res.stderr.contains("EFI/ubuntu/shimx64.efi"),
            "stderr: {}",
            res.stderr
        );

        // Verify sync_eac_grub_bootnext_for_version discovers /var/lib/shim-signed/mok/MOK.{priv,der}
        fs::create_dir_all(sysroot.path("/boot")).expect("mkdir boot");
        fs::write(sysroot.path("/boot/vmlinuz-6.18.0-2-cachyos-eac"), b"MZ").expect("eac kernel");
        fs::create_dir_all(sysroot.path("/var/lib/shim-signed/mok")).expect("mkdir mok");
        fs::write(sysroot.path("/var/lib/shim-signed/mok/MOK.priv"), b"PRIV").expect("priv");
        fs::write(sysroot.path("/var/lib/shim-signed/mok/MOK.der"), b"DER").expect("der");
        fs::write(sysroot.path("/var/lib/shim-signed/mok/MOK.pem"), b"PEM").expect("pem");
        fs::create_dir_all(sysroot.path("/sys/firmware/efi/efivars")).expect("mkdir efivars");
        fs::write(
            sysroot.path("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            [0x06, 0x00, 0x00, 0x00, 0x01],
        )
        .expect("sb var");
        fs::create_dir_all(sysroot.path("/var/lib/dpkg")).expect("mkdir dpkg");
        fs::write(
            sysroot.path("/var/lib/dpkg/status"),
            b"Package: grub-efi-amd64-bin\nStatus: install ok installed\nVersion: 2.12-1ubuntu7\n\n",
        )
        .expect("dpkg status");
        fs::create_dir_all(sysroot.path("/boot/efi/EFI/ubuntu")).expect("mkdir ubuntu esp");
        fs::write(sysroot.path("/boot/efi/EFI/ubuntu/shimx64.efi"), b"MZ").expect("shim");

        let sign_runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""), // sbsign
            QueueRunner::ok_stdout(""), // update-grub
        ]);
        let mut step_idx = 1u32;
        let done = sync_eac_grub_bootnext_for_version(
            &sysroot,
            &sign_runner,
            Some("0008"),
            &mut sink,
            &mut step_idx,
            true,
        );
        assert!(done >= 2);
        let calls = sign_runner.recorded_argv();
        let sbsign_call = calls
            .iter()
            .find(|a| a.first().map(String::as_str) == Some(helper_dispatch::SBSIGN_BIN))
            .expect("must sign bootnext-eac.efi with Ubuntu MOK");
        assert!(sbsign_call.iter().any(|a| a.contains("MOK.priv")));
        assert!(sbsign_call.iter().any(|a| a.contains("MOK.pem")));
        let grub_script =
            fs::read_to_string(sysroot.path(eac::EAC_GRUB_BOOTNEXT_SCRIPT_PATH)).expect("42 script");
        assert!(grub_script.contains("Ubuntu (Easy Anti-Cheat)"));
    }

    #[test]
    fn install_held_safe_emits_sim_count_and_runs_flatpak_and_snap() {
        use debian_update_core::distro::DistroKind;
        use debian_update_core::plan::PlanFingerprint;
        use debian_update_core::update_order::{OrderDigest, OrderExecutionMode};

        let td = TestDir::new("install-held-safe-unified");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/etc/default")).expect("mkdir etc/default");
        fs::create_dir_all(sysroot.path("/run/systemd/system")).expect("mkdir systemd");
        fs::write(
            sysroot.path("/etc/os-release"),
            "ID=debian\nVERSION_CODENAME=sid\nPRETTY_NAME=\"Debian Sid\"\n",
        )
        .expect("os-release");
        fs::create_dir_all(sysroot.path("/usr/bin")).expect("mkdir usr/bin");
        fs::write(sysroot.path(flatpak::FLATPAK), b"elf").expect("write flatpak");
        fs::write(sysroot.path(snap::SNAP), b"elf").expect("write snap");

        let sim_stdout = "\
Reading package lists...
Building dependency tree...
Inst mesa-vulkan-drivers [24.2-1] (25.0-1 Debian:unstable [amd64])
Inst libgbm1 [24.2-1] (25.0-1 Debian:unstable [amd64])
Conf mesa-vulkan-drivers (25.0-1 Debian:unstable [amd64])
Conf libgbm1 (25.0-1 Debian:unstable [amd64])
2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
";
        let sim = apt::parse_simulation(sim_stdout).expect("parse sim");
        let fp = PlanFingerprint::from_simulation(&sim);
        let digest = OrderDigest::compute(
            DistroKind::Debian,
            OrderExecutionMode::UpgradeWithSafeHeld,
            &fp,
            &["mesa-vulkan-drivers".to_owned()],
        );

        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),         // apt-mark showhold
            QueueRunner::ok_stdout("mesa-vulkan-drivers\n"), // apt-mark showmanual
            QueueRunner::ok_stdout(sim_stdout), // apt-get -s upgrade
            QueueRunner::ok_stdout(""),         // apt-get upgrade --with-new-pkgs --no-remove
            QueueRunner::ok_stdout(""),         // flatpak update
            QueueRunner::ok_stdout(""),         // snap refresh
        ]);
        let mut sink = RecordingSink::new();
        let res = execute_install_held_safe(
            digest.as_str(),
            true,
            &["mesa-vulkan-drivers".to_owned()],
            true,
            true,
            &sysroot,
            &runner,
            &mut sink,
        );
        assert_eq!(res.exit_code, EXIT_OK, "stderr={}", res.stderr);
        assert!(sink.events.iter().any(|e| matches!(
            e,
            Event::StepStarted {
                step: Step::Apt { packages: 2 },
                ..
            }
        )));
        assert!(sink.events.iter().any(|e| matches!(
            e,
            Event::StepStarted {
                step: Step::Flatpak { refname },
                ..
            } if refname == "system"
        )));
        assert!(sink.events.iter().any(|e| matches!(
            e,
            Event::StepStarted {
                step: Step::Snap { name },
                ..
            } if name == "all"
        )));
        let calls = runner.recorded_argv();
        assert_eq!(
            calls[4],
            vec![
                flatpak::FLATPAK,
                "update",
                "--system",
                "--noninteractive",
                "-y",
            ]
        );
        assert_eq!(calls[5], vec![snap::SNAP, "refresh"]);

        // Verify step_for_cmd maps flatpak + snap + InstallHeldSafe properly.
        let dummy_req = HelperRequest::ApplyPlan {
            fingerprint_hex: "a".repeat(64),
            include_flatpak: true,
            include_snap: true,
            defer_nvidia_dkms: false,
            full_upgrade: false,
            allow_mixed_archives: false,
        };
        assert_eq!(
            step_for_cmd(&dummy_req, &Cmd::new(flatpak::FLATPAK)),
            Step::Flatpak {
                refname: "system".to_owned(),
            }
        );
        assert_eq!(
            step_for_cmd(&dummy_req, &Cmd::new(snap::SNAP)),
            Step::Snap {
                name: "all".to_owned(),
            }
        );
    }

    #[test]
    fn record_helper_transaction_persists_unified_non_apt_run_with_empty_deltas() {
        let td = TestDir::new("helper-txlog-non-apt");
        let sysroot = SysRoot::at(td.path());
        let dpkg_out = "bash\t5.2-1\tamd64\tii \tbash\n";
        let before = dpkg::installed(&QueueRunner::new(vec![QueueRunner::ok_stdout(dpkg_out)]))
            .expect("before");
        let ok_result = RunResult {
            exit_code: EXIT_OK,
            stdout: String::new(),
            stderr: String::new(),
        };

        // 1. Plain ApplyPlan with empty deltas is skipped.
        let apt_only = HelperRequest::ApplyPlan {
            fingerprint_hex: "a".repeat(64),
            include_flatpak: false,
            include_snap: false,
            defer_nvidia_dkms: false,
            full_upgrade: false,
            allow_mixed_archives: false,
        };
        record_helper_transaction(
            &apt_only,
            &sysroot,
            &QueueRunner::new(vec![QueueRunner::ok_stdout(dpkg_out)]),
            &before,
            "2026-12-06T12:00:00Z",
            &ok_result,
        );
        let tx_dir = sysroot.path("/var/lib/debian-update");
        assert!(!tx_dir.join(txlog::TXLOG_FILE).exists());

        // 2. Unified ApplyPlan with include_flatpak/include_snap and empty deltas IS persisted.
        let unified_req = HelperRequest::ApplyPlan {
            fingerprint_hex: "a".repeat(64),
            include_flatpak: true,
            include_snap: true,
            defer_nvidia_dkms: false,
            full_upgrade: false,
            allow_mixed_archives: false,
        };
        record_helper_transaction(
            &unified_req,
            &sysroot,
            &QueueRunner::new(vec![QueueRunner::ok_stdout(dpkg_out)]),
            &before,
            "2026-12-06T12:01:00Z",
            &ok_result,
        );
        let history = txlog::load_history(&tx_dir, 10).expect("load history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].status, txlog::TxStatus::Succeeded);
        assert!(history[0].deltas.is_empty());
        assert!(history[0].snapshot_note.contains("apply-plan"));
        assert!(history[0].snapshot_note.contains("flatpak"));
        assert!(history[0].snapshot_note.contains("snap"));
    }

    #[test]
    fn eac_staging_prefers_pristine_modules_vmlinuz_and_fails_closed_on_verify_error() {
        let td = TestDir::new("eac-pristine-vmlinuz");
        let sysroot = SysRoot::at(td.path());
        let rel = "6.18.0-2-cachyos-eac";
        fs::create_dir_all(sysroot.path(format!("/usr/lib/modules/{rel}"))).expect("mkdir mod");
        fs::write(
            sysroot.path(format!("/usr/lib/modules/{rel}/vmlinuz")),
            b"PRISTINE-MOD-VMLINUZ",
        )
        .expect("write pristine");
        fs::create_dir_all(sysroot.path("/boot/efi/EFI/norse-sdboot")).expect("mkdir sdboot");
        fs::write(sysroot.path("/boot/vmlinuz-6.18.0-2-cachyos-eac"), b"DOUBLE-SIGNED-BOOT")
            .expect("write boot vmlinuz");
        fs::write(
            sysroot.path("/boot/initrd.img-6.18.0-2-cachyos-eac"),
            b"INITRD",
        )
        .expect("write initrd");
        fs::create_dir_all(sysroot.path("/etc/default")).expect("mkdir etc/default");
        fs::write(
            sysroot.path("/etc/machine-id"),
            "0123456789abcdef0123456789abcdef\n",
        )
        .expect("machine-id");
        fs::write(
            sysroot.path("/etc/default/norse-sdboot"),
            "SDBOOT_ENABLED=yes\nSDBOOT_PROFILE=standard\n",
        )
        .expect("sdboot cfg");
        fs::create_dir_all(sysroot.path("/usr/bin")).expect("mkdir usr/bin");
        fs::write(sysroot.path(SBVERIFY_BIN), b"elf").expect("sbverify");
        fs::create_dir_all(sysroot.path("/usr/share/norse-eac")).expect("mkdir norse-eac");
        fs::write(sysroot.path(eac::EAC_CA_CERT_PATH), b"PEM").expect("ca cert");

        // 1. Failing sbverify --list (2 signatures) must remove staged ESP vmlinuz and fail closed.
        let mut cfg = SdBootConfig::parse_defaults("");
        cfg.profile = SdBootProfile::StandardShim;
        cfg.snapper_depth = 0;
        let fail_runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""), // sbverify --cert ok
            QueueRunner::ok_stdout("signature 1\nsignature 2\n"), // sbverify --list reports 2 sigs!
        ]);
        let mut sink = RecordingSink::new();
        let mut step_idx = 1u32;
        let err = execute_sdboot_sync_commit(&cfg, &sysroot, &fail_runner, &mut sink, &mut step_idx)
            .err()
            .expect("double-signed EAC vmlinuz must fail closed");
        assert!(err.contains("signature") || err.contains("pristine") || err.contains("2"));
        assert!(
            !sysroot
                .path("/boot/efi/0123456789abcdef0123456789abcdef/linux-cachyos-eac/vmlinuz")
                .exists(),
            "failed verification must remove staged EAC vmlinuz"
        );

        // 2. Single-signature verification passes and stages the pristine /usr/lib/modules vmlinuz.
        let ok_runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),            // sbverify --cert ok
            QueueRunner::ok_stdout("signature 1\n"), // exactly 1 signature
        ]);
        let mut sink2 = RecordingSink::new();
        let mut step_idx2 = 1u32;
        execute_sdboot_sync_commit(&cfg, &sysroot, &ok_runner, &mut sink2, &mut step_idx2)
            .expect("single-signed pristine EAC vmlinuz succeeds");
        let staged_bytes = fs::read(
            sysroot.path("/boot/efi/0123456789abcdef0123456789abcdef/linux-cachyos-eac/vmlinuz"),
        )
        .expect("read staged vmlinuz");
        assert_eq!(staged_bytes, b"PRISTINE-MOD-VMLINUZ");
    }

    #[test]
    fn limine_shim_mok_skips_sbsign_when_already_mok_signed() {
        let td = TestDir::new("limine-mok-nosign-dup");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/sys/firmware/efi")).expect("mkdir efi");
        fs::create_dir_all(sysroot.path("/boot/efi/EFI/limine")).expect("mkdir limine");
        fs::create_dir_all(sysroot.path("/etc/default")).expect("mkdir default");
        fs::create_dir_all(sysroot.path("/usr/bin")).expect("mkdir usr/bin");
        fs::write(sysroot.path("/etc/machine-id"), "0123456789abcdef0123456789abcdef\n")
            .expect("machine-id");
        fs::write(
            sysroot.path("/etc/default/norse-limine"),
            "LIMINE_ENABLED=yes\nSIGNER_MODE=shim-mok\nSNAPPER_POLICY=important\nSNAPPER_DEPTH=0\n",
        )
        .expect("defaults");
        fs::write(sysroot.path("/boot/vmlinuz-6.12.48+deb13-amd64"), b"MZ-MOK-SIGNED")
            .expect("vmlinuz");
        fs::write(sysroot.path("/boot/initrd.img-6.12.48+deb13-amd64"), b"INITRD")
            .expect("initrd");
        fs::write(sysroot.path(SBVERIFY_BIN), b"elf").expect("sbverify");

        // sbverify --cert /var/lib/dkms/mok.pem succeeds -> sbsign must NOT be invoked!
        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""), // sbverify --cert /var/lib/dkms/mok.pem
            QueueRunner::ok_stdout("signature 1\n"), // sbverify --list
        ]);
        let mut sink = RecordingSink::new();
        let res = execute_limine_sync(None, None, &sysroot, &runner, &mut sink);
        assert_eq!(res.exit_code, EXIT_OK, "stderr={}", res.stderr);
        let calls = runner.recorded_argv();
        assert!(
            !calls.iter().any(|a| {
                a.first().map(String::as_str) == Some(helper_dispatch::SBSIGN_BIN)
                    && a.iter().any(|x| x.contains("vmlinuz-"))
            }),
            "already-MOK-signed kernel must not be double-signed: {calls:?}"
        );
        assert!(calls.iter().any(|a| {
            a.first().map(String::as_str) == Some(SBVERIFY_BIN)
                && a.iter().any(|x| x == "--cert")
                && a.iter().any(|x| x == "/var/lib/dkms/mok.pem")
        }));
    }

    #[test]
    fn eac_rollback_refuses_when_booted_into_eac_and_purges_eac_packages_on_normal_kernel() {
        let td = TestDir::new("eac-rollback-purge");
        let sysroot = SysRoot::at(td.path());
        fs::create_dir_all(sysroot.path("/proc/sys/kernel")).expect("mkdir proc");
        fs::write(
            sysroot.path("/proc/sys/kernel/osrelease"),
            "6.18.0-2-cachyos-eac\n",
        )
        .expect("osrelease eac");

        // 1. Refuses when booted into EAC kernel with zero runner calls.
        let empty_runner = QueueRunner::new(vec![]);
        let mut sink = RecordingSink::new();
        let refused = execute_eac_rollback(false, &sysroot, &empty_runner, &mut sink);
        assert_eq!(refused.exit_code, EXIT_ERROR);
        assert!(refused.stderr.contains("CachyOS EAC kernel"));
        assert!(empty_runner.recorded_argv().is_empty());

        // 2. When booted into a regular kernel, purges all EAC .debs, orphans, and runs update-grub.
        fs::write(
            sysroot.path("/proc/sys/kernel/osrelease"),
            "6.12.48+deb13-amd64\n",
        )
        .expect("osrelease normal");
        fs::create_dir_all(sysroot.path("/boot")).expect("mkdir boot");
        fs::write(sysroot.path("/boot/initrd.img-6.18.0-2-cachyos-eac"), b"initrd")
            .expect("orphan initrd");
        fs::write(
            sysroot.path("/boot/initrd.img-6.18.0-2-cachyos-eac.bak"),
            b"bak",
        )
        .expect("orphan bak");
        fs::write(
            sysroot.path("/boot/vmlinuz-6.18.0-2-cachyos-eac.old"),
            b"old",
        )
        .expect("orphan old");
        fs::create_dir_all(sysroot.path("/usr/lib/modules/6.18.0-2-cachyos-eac/updates/dkms"))
            .expect("mkdir mod");
        fs::create_dir_all(sysroot.path("/usr/sbin")).expect("mkdir usr/sbin");
        fs::write(sysroot.path(helper_dispatch::UPDATE_GRUB_BIN), b"#!/bin/sh\n")
            .expect("update-grub");

        let dpkg_out = "\
linux-image-6.18.0-2-cachyos-eac\t6.18.0-2\tamd64\tii \tkernel
linux-headers-6.18.0-2-cachyos-eac\t6.18.0-2\tamd64\tii \theaders
norse-cachyos-eac-runtime\t1.0-1\tamd64\tii \truntime
linux-image-6.12.48+deb13-amd64\t6.12.48-1\tamd64\tii \tkernel
";
        let runner = QueueRunner::new(vec![
            QueueRunner::ok_stdout(""),       // findmnt
            QueueRunner::ok_stdout(""),       // efibootmgr -v
            QueueRunner::ok_stdout(dpkg_out), // dpkg-query
            QueueRunner::ok_stdout(""),       // apt-get purge
            QueueRunner::ok_stdout(""),       // update-grub
        ]);
        let mut sink2 = RecordingSink::new();
        let res = execute_eac_rollback(false, &sysroot, &runner, &mut sink2);
        assert_eq!(res.exit_code, EXIT_OK, "stderr={}", res.stderr);
        let calls = runner.recorded_argv();
        let purge_call = calls
            .iter()
            .find(|a| a.first().map(String::as_str) == Some(apt::APT_GET))
            .expect("apt-get purge must run");
        assert!(purge_call.contains(&"purge".to_owned()));
        assert!(purge_call.contains(&"linux-image-6.18.0-2-cachyos-eac".to_owned()));
        assert!(purge_call.contains(&"linux-headers-6.18.0-2-cachyos-eac".to_owned()));
        assert!(purge_call.contains(&cachyos_mirror::NORSE_EAC_RUNTIME_DEB_NAME.to_owned()));
        assert!(!purge_call.contains(&"linux-image-6.12.48+deb13-amd64".to_owned()));
        assert!(
            calls
                .iter()
                .any(|a| a.first().map(String::as_str) == Some(helper_dispatch::UPDATE_GRUB_BIN))
        );
        assert!(!sysroot.path("/boot/initrd.img-6.18.0-2-cachyos-eac").exists());
        assert!(!sysroot.path("/boot/initrd.img-6.18.0-2-cachyos-eac.bak").exists());
        assert!(!sysroot.path("/boot/vmlinuz-6.18.0-2-cachyos-eac.old").exists());
        assert!(!sysroot.path("/usr/lib/modules/6.18.0-2-cachyos-eac").exists());
    }
}
