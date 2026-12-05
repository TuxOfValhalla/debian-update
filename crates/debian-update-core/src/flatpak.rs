//! Flatpak: the pending updates of the system installation, ported from the Fedora port
//! (`F/crates/fedora-update-core/src/flatpak.rs`). **Report only**: the checker never runs
//! `flatpak update`, not even `--appstream` (1.0's `check_backend.sh` did).
//!
//! What is proven where: the build container has no flatpak (fixture `flatpak_updates_system`, rc
//! 127), so on Debian only the "not installed" path is proven by a capture. The parser is F's,
//! tested there against Fedora's flatpak, which is the same upstream tool; its tests here are unit
//! tests with made-up output and prove the rules (two columns, plausible ids), not Debian's output.
//! A capture from a Debian machine with flatpak (the owner's, D3) must still confirm it.

use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::fmt;
use std::time::Duration;

/// flatpak on Debian (package `flatpak`).
pub const FLATPAK: &str = "/usr/bin/flatpak";

/// How long `remote-ls --updates` may take: it fetches each remote's summary.
pub const UPDATES_TIMEOUT: Duration = Duration::from_secs(90);

/// How long `flatpak search` or `flatpak list` may take.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

/// How long `flatpak install --system` or `flatpak update --system` may take.
pub const MUTATE_TIMEOUT: Duration = Duration::from_secs(600);

/// The result of a flatpak query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlatpakCheck {
    /// It worked: `application//branch` per pending update.
    Ok(Vec<String>),
    /// flatpak is not installed: nothing to check.
    NotInstalled,
    /// flatpak failed (exit code, time-out).
    Failed(String),
    /// flatpak ran, but the output is not in the requested columns.
    Unknown(String),
}

/// `flatpak remote-ls --system --updates --columns=application,branch` (the command the fixture
/// script captures).
pub fn updates_cmd() -> Cmd {
    Cmd::parsed(FLATPAK)
        .args([
            "remote-ls",
            "--system",
            "--updates",
            "--columns=application,branch",
        ])
        .timeout(UPDATES_TIMEOUT)
}

/// The pending updates of the system installation.
pub fn updates(runner: &dyn CommandRunner) -> FlatpakCheck {
    let out = match runner.run(&updates_cmd()) {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return FlatpakCheck::NotInstalled,
        Err(e) => return FlatpakCheck::Failed(format!("flatpak could not run: {e}")),
    };
    if out.timed_out {
        return FlatpakCheck::Failed("flatpak timed out".into());
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let detail = stderr.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
        return FlatpakCheck::Failed(match out.code {
            Some(c) if detail.is_empty() => format!("flatpak exited with code {c}"),
            Some(c) => format!("flatpak exited with code {c}: {detail}"),
            None => "flatpak was stopped by a signal".into(),
        });
    }
    let mut v = Vec::new();
    for line in out.stdout_text().lines() {
        if line.trim().is_empty() {
            continue;
        }
        // `--columns` output is tab separated; ids and branches never contain white space.
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            [app, branch] if plausible(app) && plausible(branch) => {
                v.push(format!("{app}//{branch}"))
            }
            _ => return FlatpakCheck::Unknown("flatpak output not recognized".into()),
        }
    }
    FlatpakCheck::Ok(v)
}

fn plausible(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._/".contains(c))
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_search_query(query: &str) -> Result<&str, String> {
    if has_control_chars(query) {
        return Err("flatpak search query contains control characters".to_owned());
    }
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("flatpak search query must not be empty".to_owned());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "flatpak search query must not start with '-': {trimmed:?}"
        ));
    }
    Ok(trimmed)
}

fn validate_flatpak_id(label: &str, value: &str, allow_slash: bool) -> Result<(), String> {
    if !plausible(value) {
        return Err(format!("invalid flatpak {label}: {value:?}"));
    }
    if value.starts_with('-') {
        return Err(format!(
            "flatpak {label} must not start with '-': {value:?}"
        ));
    }
    if value.contains("..") {
        return Err(format!("flatpak {label} must not contain '..': {value:?}"));
    }
    if !allow_slash && value.contains('/') {
        return Err(format!("flatpak {label} must not contain '/': {value:?}"));
    }
    Ok(())
}

/// One row from `flatpak search --columns=name,description,application,version,branch,remotes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlatpakSearchEntry {
    pub name: String,
    pub description: String,
    pub application: String,
    pub version: String,
    pub branch: String,
    pub remotes: String,
}

/// One row from `flatpak list --system --app --columns=application,branch,origin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlatpakInstalledEntry {
    pub application: String,
    pub branch: String,
    pub origin: String,
}

/// Error returned by system-scoped Flatpak search, list, install, and update operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlatpakError {
    /// Input validation failed (empty query, flag smuggling, control characters, or bad ID).
    InvalidInput(String),
    /// `/usr/bin/flatpak` is not installed (`ErrorKind::NotFound`).
    NotInstalled,
    /// The `flatpak` command exceeded its timeout.
    TimedOut,
    /// The `flatpak` command failed to start or exited with a non-zero status.
    Failed(String),
    /// `flatpak` succeeded, but its stdout did not match the requested columns.
    ParseError(String),
}

impl fmt::Display for FlatpakError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlatpakError::InvalidInput(msg) => write!(f, "invalid flatpak input: {msg}"),
            FlatpakError::NotInstalled => write!(f, "flatpak is not installed"),
            FlatpakError::TimedOut => write!(f, "flatpak timed out"),
            FlatpakError::Failed(msg) => write!(f, "{msg}"),
            FlatpakError::ParseError(msg) => write!(f, "flatpak output parse error: {msg}"),
        }
    }
}

impl std::error::Error for FlatpakError {}

fn run_flatpak_cmd(
    runner: &dyn CommandRunner,
    cmd: &Cmd,
) -> Result<crate::runner::Output, FlatpakError> {
    let out = match runner.run(cmd) {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(FlatpakError::NotInstalled);
        }
        Err(e) => return Err(FlatpakError::Failed(format!("flatpak could not run: {e}"))),
    };
    if out.timed_out {
        return Err(FlatpakError::TimedOut);
    }
    if !out.success() {
        let stderr = out.stderr_text();
        let detail = stderr.trim();
        let msg = match out.code {
            Some(c) if detail.is_empty() => format!("flatpak exited with code {c}"),
            Some(c) => format!("flatpak exited with code {c}: {detail}"),
            None => "flatpak was stopped by a signal".to_owned(),
        };
        return Err(FlatpakError::Failed(msg));
    }
    Ok(out)
}

/// Builds `flatpak search --columns=name,description,application,version,branch,remotes <query>`.
///
/// Strictly rejects empty/whitespace-only queries, leading `-` (flag smuggling), and control
/// characters.
pub fn search_cmd(query: &str) -> Result<Cmd, String> {
    let cleaned = validate_search_query(query)?;
    Ok(Cmd::parsed(FLATPAK)
        .args([
            "search",
            "--columns=name,description,application,version,branch,remotes",
            cleaned,
        ])
        .timeout(QUERY_TIMEOUT))
}

/// Searches configured Flatpak remotes for `query` and parses the 6-column tabular output.
pub fn search(
    runner: &dyn CommandRunner,
    query: &str,
) -> Result<Vec<FlatpakSearchEntry>, FlatpakError> {
    let cmd = search_cmd(query).map_err(FlatpakError::InvalidInput)?;
    let out = run_flatpak_cmd(runner, &cmd)?;
    parse_search_output(&out.stdout_text())
}

fn parse_search_output(stdout: &str) -> Result<Vec<FlatpakSearchEntry>, FlatpakError> {
    let mut entries = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("no matches found") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, description, application, version, branch, remotes] = cols.as_slice() else {
            return Err(FlatpakError::ParseError(
                "flatpak search output did not have 6 tab-separated columns".to_owned(),
            ));
        };
        let name = name.trim();
        let description = description.trim();
        let application = application.trim();
        let version = version.trim();
        let branch = branch.trim();
        let remotes = remotes.trim();

        let remotes_valid = !remotes.is_empty()
            && remotes
                .split(',')
                .all(|r| plausible(r.trim()) && !r.trim().starts_with('-'));
        if name.is_empty()
            || !plausible(application)
            || application.starts_with('-')
            || !plausible(branch)
            || branch.starts_with('-')
            || !remotes_valid
            || has_control_chars(name)
            || has_control_chars(description)
            || has_control_chars(version)
        {
            return Err(FlatpakError::ParseError(format!(
                "flatpak search row has invalid fields: {line:?}"
            )));
        }

        entries.push(FlatpakSearchEntry {
            name: name.to_owned(),
            description: description.to_owned(),
            application: application.to_owned(),
            version: version.to_owned(),
            branch: branch.to_owned(),
            remotes: remotes.to_owned(),
        });
    }
    Ok(entries)
}

/// Builds `flatpak list --system --app --columns=application,branch,origin`.
pub fn list_installed_cmd() -> Cmd {
    Cmd::parsed(FLATPAK)
        .args([
            "list",
            "--system",
            "--app",
            "--columns=application,branch,origin",
        ])
        .timeout(QUERY_TIMEOUT)
}

/// Lists system-installed Flatpak applications.
pub fn list_installed(
    runner: &dyn CommandRunner,
) -> Result<Vec<FlatpakInstalledEntry>, FlatpakError> {
    let out = run_flatpak_cmd(runner, &list_installed_cmd())?;
    parse_list_installed_output(&out.stdout_text())
}

fn parse_list_installed_output(stdout: &str) -> Result<Vec<FlatpakInstalledEntry>, FlatpakError> {
    let mut entries = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        match cols.as_slice() {
            [app, branch, origin]
                if plausible(app)
                    && !app.starts_with('-')
                    && plausible(branch)
                    && !branch.starts_with('-')
                    && plausible(origin)
                    && !origin.starts_with('-') =>
            {
                entries.push(FlatpakInstalledEntry {
                    application: (*app).to_owned(),
                    branch: (*branch).to_owned(),
                    origin: (*origin).to_owned(),
                });
            }
            _ => {
                return Err(FlatpakError::ParseError(format!(
                    "flatpak list output not recognized: {line:?}"
                )));
            }
        }
    }
    Ok(entries)
}

/// Builds `flatpak install --system --noninteractive -y <remote> <app_id>`.
///
/// Strictly enforces `--system` scope, validates `remote` and `app_id` via `plausible`, and
/// rejects leading `-` or path traversal sequences.
pub fn install_system_cmd(remote: &str, app_id: &str) -> Result<Cmd, String> {
    validate_flatpak_id("remote", remote, false)?;
    validate_flatpak_id("application id", app_id, true)?;
    Ok(Cmd::parsed(FLATPAK)
        .args([
            "install",
            "--system",
            "--noninteractive",
            "-y",
            remote,
            app_id,
        ])
        .timeout(MUTATE_TIMEOUT))
}

/// Installs `app_id` from `remote` into the system Flatpak installation (`--system`).
pub fn install_system(
    runner: &dyn CommandRunner,
    remote: &str,
    app_id: &str,
) -> Result<String, FlatpakError> {
    let cmd = install_system_cmd(remote, app_id).map_err(FlatpakError::InvalidInput)?;
    let out = run_flatpak_cmd(runner, &cmd)?;
    Ok(out.stdout_text())
}

/// Builds `flatpak update --system --noninteractive -y [app_id]`.
///
/// Strictly enforces `--system` scope and validates optional `app_id` against flag smuggling.
pub fn update_system_cmd(app_id: Option<&str>) -> Result<Cmd, String> {
    let mut cmd = Cmd::parsed(FLATPAK)
        .args(["update", "--system", "--noninteractive", "-y"])
        .timeout(MUTATE_TIMEOUT);
    if let Some(id) = app_id {
        validate_flatpak_id("application id", id, true)?;
        cmd = cmd.arg(id);
    }
    Ok(cmd)
}

/// Updates all system Flatpak apps (when `app_id` is `None`) or a specific system Flatpak app.
pub fn update_system(
    runner: &dyn CommandRunner,
    app_id: Option<&str>,
) -> Result<String, FlatpakError> {
    let cmd = update_system_cmd(app_id).map_err(FlatpakError::InvalidInput)?;
    let out = run_flatpak_cmd(runner, &cmd)?;
    Ok(out.stdout_text())
}

/// Builds `flatpak uninstall --system --noninteractive -y <app_id>`.
///
/// Strictly enforces `--system` scope and validates `app_id` against flag smuggling or path
/// traversal.
pub fn uninstall_system_cmd(app_id: &str) -> Result<Cmd, String> {
    validate_flatpak_id("application id", app_id, true)?;
    Ok(Cmd::parsed(FLATPAK)
        .args(["uninstall", "--system", "--noninteractive", "-y", app_id])
        .timeout(MUTATE_TIMEOUT))
}

/// Uninstalls `app_id` from the system Flatpak installation (`--system`).
pub fn uninstall_system(runner: &dyn CommandRunner, app_id: &str) -> Result<String, FlatpakError> {
    let cmd = uninstall_system_cmd(app_id).map_err(FlatpakError::InvalidInput)?;
    let out = run_flatpak_cmd(runner, &cmd)?;
    Ok(out.stdout_text())
}

const SYS_NVIDIA_VERSION: &str = "/sys/module/nvidia/version";
const FLATPAK_SYSTEM_RUNTIME_DIR: &str = "/var/lib/flatpak/runtime";
const NVIDIA_GL_PREFIX: &str = "org.freedesktop.Platform.GL.nvidia-";
const NVIDIA_GL32_PREFIX: &str = "org.freedesktop.Platform.GL32.nvidia-";

/// Converts a loaded NVIDIA kernel driver version (e.g. `620.85.02`) into its expected Flatpak
/// 64-bit GL extension ID (`org.freedesktop.Platform.GL.nvidia-620-85-02`).
pub fn nvidia_gl_extension_id(driver_version: &str) -> Option<String> {
    let v = driver_version.trim();
    if v.is_empty()
        || !v.chars().all(|c| c.is_ascii_digit() || c == '.')
        || !v.chars().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    let dashed = v.replace('.', "-");
    Some(format!("{NVIDIA_GL_PREFIX}{dashed}"))
}

/// Converts a loaded NVIDIA kernel driver version (e.g. `620.85.02`) into its expected Flatpak
/// 32-bit GL extension ID (`org.freedesktop.Platform.GL32.nvidia-620-85-02`).
pub fn nvidia_gl32_extension_id(driver_version: &str) -> Option<String> {
    let v = driver_version.trim();
    if v.is_empty()
        || !v.chars().all(|c| c.is_ascii_digit() || c == '.')
        || !v.chars().any(|c| c.is_ascii_digit())
    {
        return None;
    }
    let dashed = v.replace('.', "-");
    Some(format!("{NVIDIA_GL32_PREFIX}{dashed}"))
}

/// Builds `flatpak list --system --runtime --columns=application`.
pub fn list_system_runtimes_cmd() -> Cmd {
    Cmd::parsed(FLATPAK)
        .args(["list", "--system", "--runtime", "--columns=application"])
        .timeout(QUERY_TIMEOUT)
}

/// Result of checking whether installed Flatpak NVIDIA GL runtimes match the running NVIDIA kernel
/// driver version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NvidiaFlatpakSyncState {
    /// No NVIDIA kernel module is loaded, Flatpak is not installed, or zero system runtimes exist.
    NotApplicable,
    /// Installed Flatpak NVIDIA GL extension(s) already match the running kernel driver.
    Matched { expected_ext: String },
    /// Running NVIDIA kernel driver has no matching Flatpak GL (or GL32) extension installed yet.
    Mismatch {
        driver_version: String,
        expected_ext: String,
        installed_nvidia_exts: Vec<String>,
    },
}

/// Outcome of [`sync_nvidia_gl_if_mismatched`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NvidiaFlatpakSyncOutcome {
    /// No update needed (`NotApplicable` or already `Matched`).
    Skipped(NvidiaFlatpakSyncState),
    /// A mismatch was detected and `flatpak update --system --noninteractive -y` completed cleanly.
    Synced {
        driver_version: String,
        expected_ext: String,
        installed_before: Vec<String>,
    },
}

/// Inspects `/sys/module/nvidia/version` under `root` and compares it against system-installed
/// Flatpak runtimes (`flatpak list --system --runtime --columns=application`).
pub fn detect_nvidia_gl_mismatch(
    root: &SysRoot,
    runner: &dyn CommandRunner,
) -> Result<NvidiaFlatpakSyncState, FlatpakError> {
    let Ok(raw_ver) = std::fs::read_to_string(root.path(SYS_NVIDIA_VERSION)) else {
        return Ok(NvidiaFlatpakSyncState::NotApplicable);
    };
    let driver_version = raw_ver.trim().to_owned();
    let (Some(expected_ext), Some(expected_gl32)) = (
        nvidia_gl_extension_id(&driver_version),
        nvidia_gl32_extension_id(&driver_version),
    ) else {
        return Ok(NvidiaFlatpakSyncState::NotApplicable);
    };

    // Zero-process fast path: inspect `/var/lib/flatpak/runtime` directly on disk before spawning
    // `flatpak list`. Fall back to `list_system_runtimes_cmd()` only when the directory check does
    // not confirm a match (e.g. non-existent runtime dir, custom Flatpak root, or actual mismatch).
    let runtime_dir = root.path(FLATPAK_SYSTEM_RUNTIME_DIR);
    if runtime_dir.is_dir() && runtime_dir.join(&expected_ext).is_dir() {
        let gl32_ok = if runtime_dir.join(&expected_gl32).is_dir() {
            true
        } else if let Ok(entries) = std::fs::read_dir(&runtime_dir) {
            let mut any_gl32 = false;
            let mut clean_scan = true;
            for entry in entries {
                match entry {
                    Ok(e) => {
                        if e.file_name()
                            .to_str()
                            .is_some_and(|name| name.starts_with(NVIDIA_GL32_PREFIX))
                            && e.path().is_dir()
                        {
                            any_gl32 = true;
                            break;
                        }
                    }
                    Err(_) => {
                        clean_scan = false;
                        break;
                    }
                }
            }
            clean_scan && !any_gl32
        } else {
            false
        };
        if gl32_ok {
            return Ok(NvidiaFlatpakSyncState::Matched { expected_ext });
        }
    }

    let out = match run_flatpak_cmd(runner, &list_system_runtimes_cmd()) {
        Ok(o) => o,
        Err(FlatpakError::NotInstalled) => return Ok(NvidiaFlatpakSyncState::NotApplicable),
        Err(err) => return Err(err),
    };

    let runtimes: Vec<String> = out
        .stdout_text()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if runtimes.is_empty() {
        return Ok(NvidiaFlatpakSyncState::NotApplicable);
    }

    let has_expected_gl = runtimes.iter().any(|r| r == &expected_ext);
    let has_any_gl32 = runtimes.iter().any(|r| r.starts_with(NVIDIA_GL32_PREFIX));
    let has_expected_gl32 = !has_any_gl32 || runtimes.iter().any(|r| r == &expected_gl32);

    if has_expected_gl && has_expected_gl32 {
        return Ok(NvidiaFlatpakSyncState::Matched { expected_ext });
    }

    let installed_nvidia_exts = runtimes
        .into_iter()
        .filter(|r| r.starts_with(NVIDIA_GL_PREFIX) || r.starts_with(NVIDIA_GL32_PREFIX))
        .collect();

    Ok(NvidiaFlatpakSyncState::Mismatch {
        driver_version,
        expected_ext,
        installed_nvidia_exts,
    })
}

/// Detects a Flatpak NVIDIA GL runtime mismatch against the loaded kernel driver and, when
/// mismatched, silently runs `flatpak update --system --noninteractive -y` to pull the matching
/// extension(s) in the background.
pub fn sync_nvidia_gl_if_mismatched(
    root: &SysRoot,
    runner: &dyn CommandRunner,
) -> Result<NvidiaFlatpakSyncOutcome, FlatpakError> {
    match detect_nvidia_gl_mismatch(root, runner)? {
        NvidiaFlatpakSyncState::Mismatch {
            driver_version,
            expected_ext,
            installed_nvidia_exts,
        } => {
            update_system(runner, None)?;
            Ok(NvidiaFlatpakSyncOutcome::Synced {
                driver_version,
                expected_ext,
                installed_before: installed_nvidia_exts,
            })
        }
        other => Ok(NvidiaFlatpakSyncOutcome::Skipped(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::{FakeRunner, fixtures::SID_CONTAINER};

    #[test]
    fn the_container_has_no_flatpak() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("runner");
        assert_eq!(updates(&fake), FlatpakCheck::NotInstalled);
        // Report only: no `flatpak update` of any kind.
        let calls = fake.calls_to("flatpak");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].argv[1], "remote-ls");
    }

    /// Made-up output (no Debian capture with flatpak exists yet): proves the parsing rules only.
    struct Says(&'static str, i32);
    impl CommandRunner for Says {
        fn run(&self, _: &Cmd) -> std::io::Result<Output> {
            Ok(Output {
                code: Some(self.1),
                stdout: self.0.as_bytes().to_vec(),
                ..Output::default()
            })
        }
    }

    #[test]
    fn two_columns_become_application_and_branch() {
        assert_eq!(
            updates(&Says("org.gnome.Platform\t49\nio.mpv.Mpv\tstable\n", 0)),
            FlatpakCheck::Ok(vec![
                "org.gnome.Platform//49".into(),
                "io.mpv.Mpv//stable".into()
            ])
        );
        assert_eq!(updates(&Says("", 0)), FlatpakCheck::Ok(vec![]));
    }

    #[test]
    fn garbage_is_unknown_and_an_exit_code_is_failed() {
        for g in [
            "one two three\n",
            "error: what? here\n",
            "a\u{1}b\tc\n",
            "single\n",
        ] {
            assert!(
                matches!(updates(&Says(g, 0)), FlatpakCheck::Unknown(_)),
                "{g:?}"
            );
        }
        assert!(matches!(updates(&Says("", 1)), FlatpakCheck::Failed(_)));
    }

    struct TimedOutRunner;
    impl CommandRunner for TimedOutRunner {
        fn run(&self, _: &Cmd) -> std::io::Result<Output> {
            Ok(Output {
                code: None,
                timed_out: true,
                ..Output::default()
            })
        }
    }

    struct NotFoundRunner;
    impl CommandRunner for NotFoundRunner {
        fn run(&self, _: &Cmd) -> std::io::Result<Output> {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "flatpak not found",
            ))
        }
    }

    struct RecordingRunner {
        output: Output,
        seen: std::sync::Mutex<Vec<Cmd>>,
    }

    impl RecordingRunner {
        fn ok(stdout: &str) -> Self {
            Self {
                output: Output {
                    code: Some(0),
                    stdout: stdout.as_bytes().to_vec(),
                    ..Output::default()
                },
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<Cmd> {
            self.seen.lock().expect("lock").clone()
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, cmd: &Cmd) -> std::io::Result<Output> {
            self.seen.lock().expect("lock").push(cmd.clone());
            Ok(self.output.clone())
        }
    }

    #[test]
    fn search_cmd_validates_query_and_blocks_flag_smuggling() {
        let cmd = search_cmd("firefox").expect("valid query");
        assert_eq!(cmd.program, FLATPAK);
        assert_eq!(
            cmd.args,
            vec![
                "search",
                "--columns=name,description,application,version,branch,remotes",
                "firefox",
            ]
        );
        assert!(!cmd.args.iter().any(|a| a == "--user"));

        for bad in ["", "   ", "-y", "--user", " -v", "fire\nfox", "bad\x00id"] {
            assert!(search_cmd(bad).is_err(), "expected error for {bad:?}");
            assert!(
                matches!(
                    search(&NotFoundRunner, bad),
                    Err(FlatpakError::InvalidInput(_))
                ),
                "expected InvalidInput for {bad:?}"
            );
        }
    }

    #[test]
    fn search_parses_columns_and_handles_empty_or_malformed() {
        let stdout = "\
Firefox\tFast, Private & Safe Web Browser\torg.mozilla.firefox\t132.0\tstable\tflathub
MPV\tA free media player\tio.mpv.Mpv\t\tstable\tflathub,fedora
";
        let runner = RecordingRunner::ok(stdout);
        let entries = search(&runner, "firefox").expect("search ok");
        assert_eq!(
            entries,
            vec![
                FlatpakSearchEntry {
                    name: "Firefox".to_owned(),
                    description: "Fast, Private & Safe Web Browser".to_owned(),
                    application: "org.mozilla.firefox".to_owned(),
                    version: "132.0".to_owned(),
                    branch: "stable".to_owned(),
                    remotes: "flathub".to_owned(),
                },
                FlatpakSearchEntry {
                    name: "MPV".to_owned(),
                    description: "A free media player".to_owned(),
                    application: "io.mpv.Mpv".to_owned(),
                    version: String::new(),
                    branch: "stable".to_owned(),
                    remotes: "flathub,fedora".to_owned(),
                },
            ]
        );
        assert_eq!(runner.calls().len(), 1);

        assert_eq!(
            search(&Says("No matches found\n", 0), "nonexistent").expect("no matches"),
            vec![]
        );
        assert!(matches!(
            search(&Says("too\tfew\tcols\n", 0), "firefox"),
            Err(FlatpakError::ParseError(_))
        ));
        assert!(matches!(
            search(
                &Says("Name\tDesc\t-evil\t1.0\tstable\tflathub\n", 0),
                "firefox"
            ),
            Err(FlatpakError::ParseError(_))
        ));
    }

    #[test]
    fn list_installed_enforces_system_scope_and_parses_rows() {
        let cmd = list_installed_cmd();
        assert_eq!(
            cmd.args,
            vec![
                "list",
                "--system",
                "--app",
                "--columns=application,branch,origin",
            ]
        );
        assert!(!cmd.args.iter().any(|a| a == "--user"));

        let out = "org.mozilla.firefox\tstable\tflathub\nio.mpv.Mpv\tstable\tflathub\n";
        let entries = list_installed(&Says(out, 0)).expect("list ok");
        assert_eq!(
            entries,
            vec![
                FlatpakInstalledEntry {
                    application: "org.mozilla.firefox".to_owned(),
                    branch: "stable".to_owned(),
                    origin: "flathub".to_owned(),
                },
                FlatpakInstalledEntry {
                    application: "io.mpv.Mpv".to_owned(),
                    branch: "stable".to_owned(),
                    origin: "flathub".to_owned(),
                },
            ]
        );

        assert!(matches!(
            list_installed(&Says("only\ttwo\n", 0)),
            Err(FlatpakError::ParseError(_))
        ));
    }

    #[test]
    fn install_and_update_system_enforce_system_scope_and_reject_flag_smuggling() {
        let inst = install_system_cmd("flathub", "org.mozilla.firefox").expect("install cmd");
        assert_eq!(
            inst.args,
            vec![
                "install",
                "--system",
                "--noninteractive",
                "-y",
                "flathub",
                "org.mozilla.firefox",
            ]
        );
        assert!(!inst.args.iter().any(|a| a == "--user"));

        for (remote, app) in [
            ("--user", "org.mozilla.firefox"),
            ("flathub", "--user"),
            ("flathub", "-y"),
            ("", "org.mozilla.firefox"),
            ("flathub/evil", "org.mozilla.firefox"),
            ("flathub", "org.mozilla..firefox"),
            ("flathub", "bad id"),
        ] {
            assert!(
                install_system_cmd(remote, app).is_err(),
                "expected error for ({remote:?}, {app:?})"
            );
        }

        let upd_all = update_system_cmd(None).expect("update all cmd");
        assert_eq!(
            upd_all.args,
            vec!["update", "--system", "--noninteractive", "-y"]
        );

        let upd_one = update_system_cmd(Some("org.mozilla.firefox")).expect("update one cmd");
        assert_eq!(
            upd_one.args,
            vec![
                "update",
                "--system",
                "--noninteractive",
                "-y",
                "org.mozilla.firefox",
            ]
        );
        assert!(update_system_cmd(Some("--user")).is_err());
        assert!(update_system_cmd(Some("")).is_err());

        let runner = RecordingRunner::ok("Installation complete.\n");
        let msg = install_system(&runner, "flathub", "org.mozilla.firefox").expect("install ok");
        assert!(msg.contains("Installation complete"));
        assert_eq!(runner.calls()[0].args[1], "--system");

        let upd_runner = RecordingRunner::ok("Nothing to do.\n");
        let upd_msg = update_system(&upd_runner, None).expect("update ok");
        assert!(upd_msg.contains("Nothing to do"));
        assert_eq!(upd_runner.calls()[0].args[1], "--system");

        let uninst_cmd =
            uninstall_system_cmd("com.vysp3r.ProtonPlus").expect("uninstall cmd");
        assert_eq!(
            uninst_cmd.args,
            vec![
                "uninstall",
                "--system",
                "--noninteractive",
                "-y",
                "com.vysp3r.ProtonPlus",
            ]
        );
        assert!(!uninst_cmd.args.iter().any(|a| a == "--user"));
        for bad in ["", "--user", "-y", "com.vysp3r..ProtonPlus", "bad id"] {
            assert!(
                uninstall_system_cmd(bad).is_err(),
                "expected uninstall error for {bad:?}"
            );
        }
        let uninst_runner = RecordingRunner::ok("Uninstall complete.\n");
        let uninst_msg =
            uninstall_system(&uninst_runner, "com.vysp3r.ProtonPlus").expect("uninstall ok");
        assert!(uninst_msg.contains("Uninstall complete"));
        assert_eq!(uninst_runner.calls()[0].args[1], "--system");
    }

    #[test]
    fn errors_map_not_installed_timeout_and_nonzero_exit() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("runner");
        assert!(matches!(
            list_installed(&fake),
            Err(FlatpakError::Failed(_))
        ));
        let calls = fake.calls_to("flatpak");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].argv[1], "list");
        assert_eq!(calls[0].argv[2], "--system");

        assert_eq!(
            list_installed(&NotFoundRunner),
            Err(FlatpakError::NotInstalled)
        );
        assert_eq!(
            search(&NotFoundRunner, "gimp"),
            Err(FlatpakError::NotInstalled)
        );
        assert_eq!(
            install_system(&NotFoundRunner, "flathub", "org.gimp.GIMP"),
            Err(FlatpakError::NotInstalled)
        );
        assert_eq!(
            update_system(&NotFoundRunner, None),
            Err(FlatpakError::NotInstalled)
        );

        assert_eq!(search(&TimedOutRunner, "gimp"), Err(FlatpakError::TimedOut));
        assert_eq!(list_installed(&TimedOutRunner), Err(FlatpakError::TimedOut));
        assert_eq!(
            install_system(&TimedOutRunner, "flathub", "org.gimp.GIMP"),
            Err(FlatpakError::TimedOut)
        );
        assert_eq!(
            update_system(&TimedOutRunner, Some("org.gimp.GIMP")),
            Err(FlatpakError::TimedOut)
        );

        assert!(matches!(
            search(&Says("", 1), "gimp"),
            Err(FlatpakError::Failed(_))
        ));
        assert!(matches!(
            list_installed(&Says("", 2)),
            Err(FlatpakError::Failed(_))
        ));
        assert!(matches!(
            install_system(&Says("", 1), "flathub", "org.gimp.GIMP"),
            Err(FlatpakError::Failed(_))
        ));
        assert!(matches!(
            update_system(&Says("", 1), None),
            Err(FlatpakError::Failed(_))
        ));
    }

    #[test]
    fn nvidia_gl_extension_id_formats_driver_version_and_rejects_garbage() {
        assert_eq!(
            nvidia_gl_extension_id("620.85.02").as_deref(),
            Some("org.freedesktop.Platform.GL.nvidia-620-85-02")
        );
        assert_eq!(
            nvidia_gl32_extension_id("620.85.02").as_deref(),
            Some("org.freedesktop.Platform.GL32.nvidia-620-85-02")
        );
        assert_eq!(nvidia_gl_extension_id(""), None);
        assert_eq!(nvidia_gl_extension_id("620.85;rm -rf /"), None);
    }

    #[test]
    fn sync_nvidia_gl_runs_update_only_on_mismatch_and_skips_when_matched_or_no_nvidia() {
        use crate::testkit::{Fixture, TempDir};

        let tmp = TempDir::new("flatpak-nv-sync").expect("tmp");
        let root = SysRoot::at(tmp.path());

        // 1. No NVIDIA kernel module loaded -> Skipped(NotApplicable), 0 flatpak calls.
        let idle = FakeRunner::new();
        assert_eq!(
            sync_nvidia_gl_if_mismatched(&root, &idle).expect("no nvidia"),
            NvidiaFlatpakSyncOutcome::Skipped(NvidiaFlatpakSyncState::NotApplicable)
        );
        assert!(idle.calls().is_empty());

        // Write loaded NVIDIA version 620.85.02.
        let ver_path = root.path(SYS_NVIDIA_VERSION);
        std::fs::create_dir_all(ver_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&ver_path, "620.85.02\n").expect("write ver");

        // 2. Matched -> Skipped(Matched), no `flatpak update`.
        let matched_runner = FakeRunner::new().on(
            &[
                "flatpak",
                "list",
                "--system",
                "--runtime",
                "--columns=application",
            ],
            Fixture {
                id: "matched".into(),
                stdout: b"org.freedesktop.Platform\norg.freedesktop.Platform.GL.nvidia-620-85-02\n"
                    .to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        assert_eq!(
            sync_nvidia_gl_if_mismatched(&root, &matched_runner).expect("matched"),
            NvidiaFlatpakSyncOutcome::Skipped(NvidiaFlatpakSyncState::Matched {
                expected_ext: "org.freedesktop.Platform.GL.nvidia-620-85-02".to_owned(),
            })
        );
        assert_eq!(matched_runner.calls().len(), 1);

        // 3. Mismatch (old 620-70-06 installed) -> runs `flatpak update --system --noninteractive -y`.
        let mismatch_runner = FakeRunner::new()
            .on(
                &[
                    "flatpak",
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application",
                ],
                Fixture {
                    id: "stale".into(),
                    stdout: b"org.freedesktop.Platform.GL.nvidia-620-70-06\norg.freedesktop.Platform.VAAPI.nvidia\n".to_vec(),
                    stderr: Vec::new(),
                    code: 0,
                },
            )
            .on(
                &["flatpak", "update", "--system", "--noninteractive", "-y"],
                Fixture {
                    id: "updated".into(),
                    stdout: b"Installing org.freedesktop.Platform.GL.nvidia-620-85-02\n".to_vec(),
                    stderr: Vec::new(),
                    code: 0,
                },
            );
        assert_eq!(
            sync_nvidia_gl_if_mismatched(&root, &mismatch_runner).expect("synced"),
            NvidiaFlatpakSyncOutcome::Synced {
                driver_version: "620.85.02".to_owned(),
                expected_ext: "org.freedesktop.Platform.GL.nvidia-620-85-02".to_owned(),
                installed_before: vec!["org.freedesktop.Platform.GL.nvidia-620-70-06".to_owned()],
            }
        );
        assert_eq!(mismatch_runner.calls().len(), 2);

        // 4. 32-bit GL32 mismatch (64-bit matched, 32-bit stale) -> also triggers silent update.
        let gl32_runner = FakeRunner::new()
            .on(
                &[
                    "flatpak",
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application",
                ],
                Fixture {
                    id: "stale-gl32".into(),
                    stdout: b"org.freedesktop.Platform.GL.nvidia-620-85-02\norg.freedesktop.Platform.GL32.nvidia-620-70-06\n".to_vec(),
                    stderr: Vec::new(),
                    code: 0,
                },
            )
            .on(
                &["flatpak", "update", "--system", "--noninteractive", "-y"],
                Fixture {
                    id: "updated-gl32".into(),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    code: 0,
                },
            );
        assert!(matches!(
            sync_nvidia_gl_if_mismatched(&root, &gl32_runner).expect("gl32 synced"),
            NvidiaFlatpakSyncOutcome::Synced { .. }
        ));
    }

    #[test]
    fn detect_nvidia_gl_fast_path_spawns_zero_commands_on_matched_disk_tree() {
        use crate::testkit::{Fixture, TempDir};

        let tmp = TempDir::new("flatpak-nv-fastpath").expect("tmp");
        let root = SysRoot::at(tmp.path());

        let ver_path = root.path(SYS_NVIDIA_VERSION);
        std::fs::create_dir_all(ver_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&ver_path, "620.85.02\n").expect("write ver");

        let runtime_dir = root.path(FLATPAK_SYSTEM_RUNTIME_DIR);
        let gl64_dir = runtime_dir.join("org.freedesktop.Platform.GL.nvidia-620-85-02");
        std::fs::create_dir_all(&gl64_dir).expect("mkdir gl64");

        // 1. 64-bit GL dir matches and no GL32 dirs exist -> Matched with 0 spawned commands.
        let idle = FakeRunner::new();
        assert_eq!(
            detect_nvidia_gl_mismatch(&root, &idle).expect("fast path 64-bit match"),
            NvidiaFlatpakSyncState::Matched {
                expected_ext: "org.freedesktop.Platform.GL.nvidia-620-85-02".to_owned(),
            }
        );
        assert!(
            idle.calls().is_empty(),
            "matched disk tree must spawn 0 commands, got {:?}",
            idle.calls()
        );

        // 2. Both 64-bit GL and 32-bit GL32 dirs match -> Matched with 0 spawned commands.
        let gl32_dir = runtime_dir.join("org.freedesktop.Platform.GL32.nvidia-620-85-02");
        std::fs::create_dir_all(&gl32_dir).expect("mkdir gl32");
        let idle_both = FakeRunner::new();
        assert_eq!(
            detect_nvidia_gl_mismatch(&root, &idle_both).expect("fast path 64+32 match"),
            NvidiaFlatpakSyncState::Matched {
                expected_ext: "org.freedesktop.Platform.GL.nvidia-620-85-02".to_owned(),
            }
        );
        assert!(
            idle_both.calls().is_empty(),
            "matched 64+32 disk tree must spawn 0 commands"
        );

        // 3. Stale 32-bit GL32 dir without matching 32-bit dir -> falls back to `flatpak list`.
        std::fs::remove_dir(&gl32_dir).expect("rm matching gl32");
        std::fs::create_dir_all(runtime_dir.join("org.freedesktop.Platform.GL32.nvidia-620-70-06"))
            .expect("mkdir stale gl32");
        let fallback_runner = FakeRunner::new().on(
            &[
                "flatpak",
                "list",
                "--system",
                "--runtime",
                "--columns=application",
            ],
            Fixture {
                id: "stale-gl32".into(),
                stdout: b"org.freedesktop.Platform.GL.nvidia-620-85-02\norg.freedesktop.Platform.GL32.nvidia-620-70-06\n".to_vec(),
                stderr: Vec::new(),
                code: 0,
            },
        );
        assert!(matches!(
            detect_nvidia_gl_mismatch(&root, &fallback_runner).expect("fallback mismatch"),
            NvidiaFlatpakSyncState::Mismatch { .. }
        ));
        assert_eq!(fallback_runner.calls().len(), 1);
    }
}
