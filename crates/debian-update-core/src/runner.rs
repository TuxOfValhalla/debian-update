//! The seam between debian-update and the programs it runs (`apt-get`, `dpkg`, `mokutil`, `dkms`, ...).
//!
//! Production code describes a command as a [`Cmd`] and hands it to a [`CommandRunner`]. The real
//! runner is [`SystemRunner`]; tests use [`FakeRunner`](crate::testkit::FakeRunner), which replays
//! the captured Debian output in `tests/fixtures/debian/` and records every argv, so a test can say
//! "Secure Boot off ⇒ zero `mokutil` calls".

use std::ffi::OsString;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// One command to run: the program, its arguments, extra environment and an optional time limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cmd {
    /// The program. Production code uses absolute paths (`/usr/bin/apt-get`).
    pub program: String,
    /// The arguments, without the program.
    pub args: Vec<String>,
    /// Environment variables set on top of the inherited environment.
    pub env: Vec<(String, String)>,
    /// Kill the command when it runs longer than this.
    pub timeout: Option<Duration>,
}

impl Cmd {
    /// A command with no arguments, no extra environment and no time limit.
    pub fn new(program: impl Into<String>) -> Self {
        Cmd {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            timeout: None,
        }
    }

    /// A command whose output will be parsed: runs with `LC_ALL=C`, so the text does not depend on the
    /// user's language (the fixtures were captured the same way).
    pub fn parsed(program: impl Into<String>) -> Self {
        Cmd::new(program).env("LC_ALL", "C")
    }

    /// Adds one argument.
    pub fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }

    /// Adds several arguments.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Sets an environment variable for this command (replaces an earlier value of the same key).
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        self.env.retain(|(k, _)| *k != key);
        self.env.push((key, value.into()));
        self
    }

    /// Sets the time limit.
    pub fn timeout(mut self, limit: Duration) -> Self {
        self.timeout = Some(limit);
        self
    }

    /// The program followed by the arguments.
    pub fn argv(&self) -> Vec<String> {
        std::iter::once(self.program.clone())
            .chain(self.args.iter().cloned())
            .collect()
    }

    /// The value this command sets for `key`, if any.
    pub fn env_value(&self, key: &str) -> Option<&str> {
        self.env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// What a finished command left behind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// The exit code; `None` when the command was ended by a signal (also after a time-out).
    pub code: Option<i32>,
    /// Everything it wrote to stdout.
    pub stdout: Vec<u8>,
    /// Everything it wrote to stderr.
    pub stderr: Vec<u8>,
    /// True when the runner killed it because it ran past [`Cmd::timeout`].
    pub timed_out: bool,
}

impl Output {
    /// True when the command exited with code 0.
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// stdout as text (invalid UTF-8 replaced).
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// stderr as text (invalid UTF-8 replaced).
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Runs commands. `Err` means the command could not be started (for example it is not installed);
/// a command that ran and failed is `Ok` with its exit code.
pub trait CommandRunner {
    /// Runs `cmd` to the end (or its time limit) and returns what it printed.
    fn run(&self, cmd: &Cmd) -> io::Result<Output>;
}

impl<R: CommandRunner + ?Sized> CommandRunner for &R {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        (**self).run(cmd)
    }
}

/// The real runner: `std::process::Command`, stdin closed (never waits for input), stdout and
/// stderr captured, in its own process group (`process_group(0)`): nothing it runs reads the
/// terminal, so the terminal's Ctrl-C and HUP must not reach it (RG-26). The CLI decides itself when
/// to stop, between commands.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRunner;

/// How often a command with a time limit is polled.
const POLL: Duration = Duration::from_millis(20);

impl CommandRunner for SystemRunner {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        let mut c = Command::new(&cmd.program);
        c.args(&cmd.args)
            .envs(
                cmd.env
                    .iter()
                    .map(|(k, v)| (OsString::from(k), OsString::from(v))),
            )
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn()?;
        // Read both pipes on their own threads, so a chatty command never blocks on a full pipe.
        let out = child.stdout.take().map(spawn_reader);
        let err = child.stderr.take().map(spawn_reader);

        let started = Instant::now();
        let mut timed_out = false;
        let status = match cmd.timeout {
            None => child.wait()?,
            Some(limit) => loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                if started.elapsed() >= limit {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                thread::sleep(POLL);
            },
        };
        let deadline = Instant::now() + PIPE_GRACE;
        Ok(Output {
            code: status.code(),
            stdout: join_reader(out, deadline),
            stderr: join_reader(err, deadline),
            timed_out,
        })
    }
}

/// How long the pipes may stay open after the command ended. A grandchild that keeps stdout open
/// (or survives a time-out kill) must not hang the runner; whatever was written until then is kept.
const PIPE_GRACE: Duration = Duration::from_secs(2);

struct Reader {
    buf: Arc<Mutex<Vec<u8>>>,
    done: mpsc::Receiver<()>,
}

fn spawn_reader<R: Read + Send + 'static>(mut pipe: R) -> Reader {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let (tx, done) = mpsc::channel();
    let shared = Arc::clone(&buf);
    thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => match shared.lock() {
                    Ok(mut b) => b.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                },
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = tx.send(());
    });
    Reader { buf, done }
}

fn join_reader(r: Option<Reader>, deadline: Instant) -> Vec<u8> {
    let Some(r) = r else {
        return Vec::new();
    };
    let _ = r
        .done
        .recv_timeout(deadline.saturating_duration_since(Instant::now()));
    match r.buf.lock() {
        Ok(mut b) => std::mem::take(&mut *b),
        Err(_) => Vec::new(),
    }
}

/// A runner with one overall time budget (RG-25): every command's own time limit is cut to what is
/// left, a command without one gets the rest, and once the budget is spent nothing more is started
/// (the call returns a timed-out [`Output`] at once). The checker uses it to stay inside the unit's
/// `TimeoutStartSec`, so a hung tool gives `failed` for its part instead of a killed service.
pub struct Budgeted<R> {
    inner: R,
    deadline: Instant,
}

impl<R: CommandRunner> Budgeted<R> {
    /// `inner`, with `budget` from now.
    pub fn new(inner: R, budget: Duration) -> Self {
        Budgeted {
            inner,
            deadline: Instant::now() + budget,
        }
    }

    /// What is left of the budget.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

impl<R: CommandRunner> CommandRunner for Budgeted<R> {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        let left = self.remaining();
        if left.is_zero() {
            return Ok(Output {
                code: None,
                timed_out: true,
                ..Output::default()
            });
        }
        let mut c = cmd.clone();
        c.timeout = Some(c.timeout.map_or(left, |t| t.min(left)));
        self.inner.run(&c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_cuts_time_limits_and_stops_when_spent() {
        let r = Budgeted::new(SystemRunner, Duration::from_millis(150));
        let started = Instant::now();
        let out = r
            .run(
                &Cmd::new("sh")
                    .args(["-c", "sleep 5"])
                    .timeout(Duration::from_secs(60)),
            )
            .expect("sh");
        assert!(out.timed_out);
        assert!(started.elapsed() < Duration::from_secs(4));
        let out = r.run(&Cmd::new("sh").args(["-c", "true"])).expect("spent");
        assert!(out.timed_out);
        assert_eq!(out.code, None);
    }

    #[test]
    fn parsed_commands_run_with_lc_all_c() {
        let c = Cmd::parsed("/usr/bin/apt-get").args(["-s", "upgrade"]);
        assert_eq!(c.env_value("LC_ALL"), Some("C"));
        assert_eq!(c.argv(), ["/usr/bin/apt-get", "-s", "upgrade"]);
    }

    #[test]
    fn env_replaces_an_earlier_value() {
        let c = Cmd::parsed("x").env("LC_ALL", "nb_NO.UTF-8");
        assert_eq!(c.env, [("LC_ALL".to_string(), "nb_NO.UTF-8".to_string())]);
    }

    // The tests below run real programs that every Linux system has (`sh`); they never touch Debian
    // tools, whose output only comes from the fixtures.

    #[test]
    fn system_runner_captures_output_and_exit_code() {
        let out = SystemRunner
            .run(&Cmd::new("sh").args(["-c", "echo out; echo err >&2; exit 3"]))
            .expect("sh runs");
        assert_eq!(out.stdout_text(), "out\n");
        assert_eq!(out.stderr_text(), "err\n");
        assert_eq!(out.code, Some(3));
        assert!(!out.timed_out);
    }

    #[test]
    fn system_runner_kills_a_command_past_its_time_limit() {
        let started = Instant::now();
        let out = SystemRunner
            .run(
                &Cmd::new("sh")
                    // The background `sleep` keeps the pipes open after `sh` is killed.
                    .args(["-c", "sleep 5 & sleep 5"])
                    .timeout(Duration::from_millis(100)),
            )
            .expect("sh runs");
        assert!(out.timed_out);
        assert_eq!(out.code, None);
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn system_runner_starts_commands_in_their_own_process_group() {
        // Field 5 of /proc/<pid>/stat is the process group; `$$` is the shell's pid.
        let out = SystemRunner
            .run(&Cmd::new("sh").args(["-c", "echo $$; cut -d' ' -f5 /proc/$$/stat"]))
            .expect("sh runs");
        let text = out.stdout_text();
        let mut lines = text.lines();
        let (pid, pgrp) = (lines.next(), lines.next());
        assert!(pid.is_some() && pid == pgrp, "{text}");
    }

    #[test]
    fn a_missing_program_is_an_error() {
        let err = SystemRunner
            .run(&Cmd::new("debian-update-no-such-program"))
            .expect_err("not installed");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
