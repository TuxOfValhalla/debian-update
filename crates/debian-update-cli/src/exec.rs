//! How the update run starts programs (D16), after the Fedora port's `exec.rs`. Four kinds, so a
//! test sees exactly what would have run:
//!
//! * [`Exec::query`]: read-only, as the user, output parsed (`apt-get -s`, `dpkg --audit`, `df`).
//!   Never sudo, except `dpkg --audit` after the install (`run`'s `AsRoot`).
//! * [`Exec::step`]: a root step that does not talk to the user (`apt-get update`,
//!   `--download-only`, `flatpak update`, `snap refresh`): stdin `/dev/null`, stdout and stderr into
//!   the run log ([`RunLog`]), its own process group so the terminal's Ctrl-C never reaches it. The
//!   run stops it itself when the user stops before consent ([`Exec::stop_step`]).
//! * [`Exec::interactive`]: needs the terminal (`sudo -v`, which asks for the password).
//! * [`Exec::foreground`]: the install. apt and dpkg get the terminal (Debian's conffile and debconf
//!   questions reach the user) under the dpkg Ctrl-C lock ([`signals::Foreground`]).
//!
//! **Privilege (the safer of 1.0 and the Fedora port):** the CLI runs as the user and refuses to run
//! as root. Root steps go through [`sudo`] one command at a time: `sudo -n -- <program>`, after one
//! interactive `sudo -v` in the run, so a step can never hang on a password prompt with stdin closed.
//! 1.0 ran `sudo -v` and then plain `sudo apt ...` commands, so a second password prompt could
//! appear inside a step; the Fedora port's `sudo -n` cannot. sudo resets the environment, so the
//! variables a step needs (`NEEDRESTART_SUSPEND=1`) are passed through `/usr/bin/env` after sudo.
//! Every program is named by absolute path, and the variables of [`SCRUBBED_ENV`] are removed
//! before a child starts.

use debian_update_core::runner::{Cmd, CommandRunner, Output, SystemRunner};
use debian_update_core::signals;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// sudo.
pub const SUDO: &str = "/usr/bin/sudo";
/// env (coreutils): carries variables past sudo's `env_reset`.
pub const ENV: &str = "/usr/bin/env";

/// Environment variables a child never gets (RG-9, Slacky `escalate.rs`, as in the Fedora port).
pub const SCRUBBED_ENV: &[&str] = &[
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "TMPDIR",
    "TMP",
    "TEMP",
    "GLIBC_TUNABLES",
    "MALLOC_CHECK_",
    "MALLOC_PERTURB_",
    "GNUPGHOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
];

/// `sudo -n -- [env K=V...] <cmd>`: never asks (the run did `sudo -v` first). The command's own
/// environment goes through `/usr/bin/env`, because sudo resets the environment.
pub fn sudo(cmd: Cmd) -> Cmd {
    let mut c = Cmd::new(SUDO).args(["-n", "--"]);
    if !cmd.env.is_empty() {
        c = c.arg(ENV);
        c.args
            .extend(cmd.env.iter().map(|(k, v)| format!("{k}={v}")));
    }
    c = c.arg(cmd.program);
    c.args.extend(cmd.args);
    c.timeout = cmd.timeout;
    c
}

/// `sudo -v -p <prompt>`: asks for the password at most once per sudo time stamp.
pub fn sudo_validate_cmd(prompt: &str) -> Cmd {
    Cmd::new(SUDO)
        .args(["-v", "-p", prompt])
        .timeout(Duration::from_secs(300))
}

/// `sudo -n -v`: refreshes the time stamp, never asks.
pub fn sudo_refresh_cmd() -> Cmd {
    Cmd::new(SUDO)
        .args(["-n", "-v"])
        .timeout(Duration::from_secs(30))
}

/// Runs programs (see the module text).
pub trait Exec {
    /// A read-only query whose output is parsed.
    fn query(&self, cmd: &Cmd) -> io::Result<Output>;
    /// A step into the run log. `Ok(Some(code))`, or `Ok(None)` when it was ended by a signal or
    /// its time limit.
    fn step(&self, cmd: &Cmd, log: &RunLog) -> io::Result<Option<i32>>;
    /// A command that talks to the user on the terminal (`sudo -v`).
    fn interactive(&self, cmd: &Cmd) -> io::Result<Option<i32>>;
    /// The install in the terminal's foreground under the dpkg Ctrl-C lock. `announce(locked)` is
    /// called once, after the lock was tried and before the command starts.
    fn foreground(&self, cmd: &Cmd, announce: &mut dyn FnMut(bool)) -> io::Result<Option<i32>>;
    /// `sudo -v` worked: keep the time stamp fresh for the rest of the run. Tests do nothing.
    fn keep_sudo_fresh(&self) {}
}

/// [`Exec::query`] as a [`CommandRunner`] for the core probes, with every argv, exit code and output
/// in the run log.
pub struct Queries<'a>(pub &'a dyn Exec, pub &'a RunLog);

impl CommandRunner for Queries<'_> {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        self.1.note(&format!("== {}", cmd.argv().join(" ")));
        let r = self.0.query(cmd);
        match &r {
            Ok(o) => {
                self.1.output(o);
                self.1.note(&format!("== exit {:?}", o.code));
            }
            Err(e) => self.1.note(&format!("== did not run: {e}")),
        }
        r
    }
}

/// The pid of the step that runs now, shared with `main`'s stop hook: a Ctrl-C before consent (the
/// download) ends that step too, not only the CLI.
#[derive(Clone, Debug, Default)]
pub struct Running(Arc<Mutex<Option<u32>>>);

impl Running {
    fn set(&self, pid: Option<u32>) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = pid;
    }

    /// The step's pid, if one runs.
    pub fn pid(&self) -> Option<u32> {
        *self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Sends SIGTERM to the running step (sudo passes it on to apt) and waits up to `grace` for it
    /// to end. Does nothing when no step runs.
    pub fn stop(&self, grace: Duration) {
        use nix::sys::signal::{Signal, kill};
        use nix::unistd::Pid;
        let Some(pid) = self.pid().and_then(|p| i32::try_from(p).ok()) else {
            return;
        };
        if kill(Pid::from_raw(pid), Signal::SIGTERM).is_err() {
            return;
        }
        let t = Instant::now();
        while t.elapsed() < grace && Path::new(&format!("/proc/{pid}")).exists() {
            // A zombie stays in /proc until the run thread reaps it; its state is enough.
            let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if state
                .rsplit(')')
                .next()
                .is_some_and(|r| r.trim_start().starts_with('Z'))
            {
                return;
            }
            std::thread::sleep(POLL);
        }
    }
}

/// The real system.
#[derive(Clone, Debug, Default)]
pub struct SystemExec {
    /// Start every child through this launcher (`/proc/self/exe --internal-launch -- ...`).
    launcher: Option<String>,
    running: Running,
}

impl SystemExec {
    /// Children are started directly (they inherit the caller's signal mask).
    pub fn direct() -> SystemExec {
        SystemExec::default()
    }

    /// Children are started through `launcher` ([`signals::launch_if_asked`]), so they get an empty
    /// signal mask. `main` uses [`signals::SELF_EXE`] once the signals are blocked.
    pub fn launched(launcher: impl Into<String>) -> SystemExec {
        SystemExec {
            launcher: Some(launcher.into()),
            running: Running::default(),
        }
    }

    /// The handle to the running step, for the stop hook.
    pub fn running(&self) -> Running {
        self.running.clone()
    }

    fn foreground_runner(&self) -> signals::Foreground {
        match &self.launcher {
            Some(l) => signals::Foreground::launched(l.clone()),
            None => signals::Foreground::direct(),
        }
    }

    fn prepare(&self, cmd: &Cmd) -> io::Result<Cmd> {
        self.foreground_runner().prepare(cmd)
    }
}

/// How often a step with a time limit is polled.
const POLL: Duration = Duration::from_millis(50);

/// How long a step that ran past its limit gets after SIGTERM before SIGKILL.
pub const TERM_GRACE: Duration = Duration::from_secs(30);

fn wait(child: &mut std::process::Child, limit: Option<Duration>) -> io::Result<Option<i32>> {
    let Some(limit) = limit else {
        return Ok(child.wait()?.code());
    };
    let started = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st.code());
        }
        if started.elapsed() >= limit {
            end(child);
            return Ok(None);
        }
        std::thread::sleep(POLL);
    }
}

/// Ends a step past its limit: SIGTERM first (sudo passes it on), SIGKILL after [`TERM_GRACE`].
fn end(child: &mut std::process::Child) {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    if let Ok(pid) = i32::try_from(child.id())
        && kill(Pid::from_raw(pid), Signal::SIGTERM).is_ok()
    {
        let t = Instant::now();
        while t.elapsed() < TERM_GRACE {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(POLL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn command(cmd: &Cmd) -> Command {
    let mut c = Command::new(&cmd.program);
    c.args(&cmd.args);
    for k in SCRUBBED_ENV {
        c.env_remove(k);
    }
    for (k, v) in &cmd.env {
        c.env(k, v);
    }
    c
}

/// How often the sudo time stamp is refreshed (sudo's default lifetime on Debian is 15 minutes;
/// Slacky and the Fedora port use 50 s).
const SUDO_REFRESH: Duration = Duration::from_secs(50);

impl Exec for SystemExec {
    fn query(&self, cmd: &Cmd) -> io::Result<Output> {
        // SystemRunner starts every command in its own process group with stdin closed.
        SystemRunner.run(&self.prepare(cmd)?)
    }

    fn step(&self, cmd: &Cmd, log: &RunLog) -> io::Result<Option<i32>> {
        let (out, err) = log.handles()?;
        let mut child = command(&self.prepare(cmd)?)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()?;
        self.running.set(Some(child.id()));
        let r = wait(&mut child, cmd.timeout);
        self.running.set(None);
        r
    }

    fn interactive(&self, cmd: &Cmd) -> io::Result<Option<i32>> {
        let mut child = command(&self.prepare(cmd)?)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()?;
        wait(&mut child, cmd.timeout)
    }

    fn foreground(&self, cmd: &Cmd, announce: &mut dyn FnMut(bool)) -> io::Result<Option<i32>> {
        let mut c = cmd.clone();
        // signals::Foreground passes `env` as it is; the scrubbed variables must not reach root.
        c.env.retain(|(k, _)| !SCRUBBED_ENV.contains(&k.as_str()));
        let st = self.foreground_runner().run_announced(&c, announce)?;
        Ok(st.code())
    }

    fn keep_sudo_fresh(&self) {
        static STARTED: OnceLock<()> = OnceLock::new();
        if STARTED.set(()).is_err() {
            return;
        }
        let me = SystemExec {
            launcher: self.launcher.clone(),
            running: Running::default(),
        };
        let _ = std::thread::Builder::new()
            .name("sudo-refresh".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(SUDO_REFRESH);
                    if !me.query(&sudo_refresh_cmd()).is_ok_and(|o| o.success()) {
                        return;
                    }
                }
            });
    }
}

/// Rotate the run log at this size (Slacky `updateui.rs`: 8 MiB).
const ROTATE_AT: u64 = 8 * 1024 * 1024;

/// `update-run.log`: what the root steps print, 0600 in the user's cache folder
/// (`docs/terminal-design.md` D-3). The screen only names its path. apt's install output is not
/// here: it goes to the terminal, where dpkg asks its questions (T-1).
#[derive(Clone, Debug)]
pub struct RunLog {
    path: PathBuf,
}

impl RunLog {
    /// The log at `path`.
    pub fn at(path: impl Into<PathBuf>) -> RunLog {
        RunLog { path: path.into() }
    }

    /// `$XDG_CACHE_HOME/debian-update/update-run.log` (or `~/.cache/...`).
    pub fn default_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|h| !h.is_empty())
                    .map(|h| PathBuf::from(h).join(".cache"))
            })?;
        Some(base.join("debian-update").join("update-run.log"))
    }

    /// The path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open(&self) -> io::Result<File> {
        if let Some(dir) = self.path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        // Never follow a planted symlink.
        if let Ok(m) = std::fs::symlink_metadata(&self.path) {
            if m.file_type().is_symlink() {
                return Err(io::Error::other("the run log is a symbolic link"));
            }
            if m.len() > ROTATE_AT {
                let _ = std::fs::rename(&self.path, self.path.with_extension("log.1"));
            }
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
    }

    /// Appends one line (a step header, a note).
    pub fn note(&self, text: &str) {
        if let Ok(mut f) = self.open() {
            let _ = writeln!(f, "{text}");
        }
    }

    /// Appends what a query printed.
    pub fn output(&self, out: &Output) {
        if let Ok(mut f) = self.open() {
            let _ = f.write_all(&out.stdout);
            let _ = f.write_all(&out.stderr);
        }
    }

    fn handles(&self) -> io::Result<(File, File)> {
        let f = self.open()?;
        let g = f.try_clone()?;
        Ok((f, g))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::testkit::TempDir;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sudo_wraps_without_asking_and_carries_the_environment() {
        let c = sudo(
            Cmd::new("/usr/bin/apt-get")
                .args(["-y", "upgrade"])
                .env("NEEDRESTART_SUSPEND", "1")
                .timeout(Duration::from_secs(9)),
        );
        assert_eq!(
            c.argv(),
            [
                SUDO,
                "-n",
                "--",
                ENV,
                "NEEDRESTART_SUSPEND=1",
                "/usr/bin/apt-get",
                "-y",
                "upgrade"
            ]
        );
        assert!(c.env.is_empty());
        assert_eq!(c.timeout, Some(Duration::from_secs(9)));
        let plain = sudo(Cmd::new("/usr/bin/snap").args(["refresh", "x"]));
        assert_eq!(
            plain.argv(),
            [SUDO, "-n", "--", "/usr/bin/snap", "refresh", "x"]
        );
    }

    #[test]
    fn step_output_goes_to_the_private_log() {
        let t = TempDir::new("runlog").expect("tmp");
        let log = RunLog::at(t.path().join("sub/update-run.log"));
        let code = SystemExec::direct()
            .step(
                &Cmd::new("sh").args(["-c", "echo out; echo err >&2; exit 4"]),
                &log,
            )
            .expect("sh");
        assert_eq!(code, Some(4));
        let text = std::fs::read_to_string(log.path()).expect("log");
        assert!(text.contains("out") && text.contains("err"), "{text}");
        let mode = std::fs::metadata(log.path())
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let dir = std::fs::metadata(t.path().join("sub")).expect("meta");
        assert_eq!(dir.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn a_step_past_its_limit_is_ended() {
        let t = TempDir::new("runlog").expect("tmp");
        let log = RunLog::at(t.path().join("update-run.log"));
        let started = Instant::now();
        let code = SystemExec::direct()
            .step(
                &Cmd::new("sh")
                    .args(["-c", "sleep 20"])
                    .timeout(Duration::from_millis(100)),
                &log,
            )
            .expect("sh");
        assert_eq!(code, None);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_symlinked_log_is_refused() {
        let t = TempDir::new("runlog").expect("tmp");
        let target = t.path().join("elsewhere");
        std::fs::write(&target, "").expect("write");
        let link = t.path().join("update-run.log");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let log = RunLog::at(&link);
        log.note("x");
        assert_eq!(std::fs::read_to_string(&target).expect("read"), "");
        assert!(
            SystemExec::direct()
                .step(&Cmd::new("sh").args(["-c", "true"]), &log)
                .is_err()
        );
    }

    #[test]
    fn the_stop_hook_ends_the_running_step() {
        let t = TempDir::new("runlog").expect("tmp");
        let log = RunLog::at(t.path().join("update-run.log"));
        let exec = SystemExec::direct();
        let running = exec.running();
        let h = std::thread::spawn(move || {
            exec.step(&Cmd::new("sh").args(["-c", "sleep 20"]), &log)
                .expect("sh")
        });
        let t0 = Instant::now();
        while running.pid().is_none() && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(running.pid().is_some());
        running.stop(Duration::from_secs(5));
        let code = h.join().expect("join");
        assert_eq!(code, None, "ended by SIGTERM");
        assert!(t0.elapsed() < Duration::from_secs(10));
        Running::default().stop(Duration::from_millis(1));
    }

    #[test]
    fn the_cache_path_is_under_the_home() {
        // Only the shape: the environment of `cargo test` decides the base.
        if let Some(p) = RunLog::default_path() {
            assert!(
                p.ends_with("debian-update/update-run.log"),
                "{}",
                p.display()
            );
        }
    }
}
