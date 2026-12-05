//! Ctrl-C, TERM, HUP and QUIT (RG-26), and the dpkg Ctrl-C lock (D15, for D16). No `unsafe`.
//!
//! Ported from the Fedora port (`F/crates/fedora-update-cli/src/signals.rs`), moved to core so the
//! CLI (D16) and its tests share it.
//!
//! * **Blocked, then read.** [`block`] runs first in `main`, before any thread exists, and blocks
//!   SIGINT, SIGTERM, SIGHUP and SIGQUIT; threads inherit the mask, so the signals are never
//!   delivered, they wait in the kernel until the watcher thread ([`Blocked::watch`]) reads them from
//!   a `signalfd`. The run decides at its own checkpoints (between steps) what a stop request means
//!   ([`Stop`]).
//! * **Before consent** (plan, download) a stop quits at once: one sentence, exit
//!   [`EXIT_STOPPED`] (130), nothing changed.
//! * **After consent** a stop is honoured between steps, never inside one.
//! * **HUP** (the terminal was closed) is recorded and otherwise ignored.
//! * **Children that do not talk to the user** run in their own process group
//!   ([`SystemRunner`](crate::runner::SystemRunner)), so the terminal's Ctrl-C and HUP never reach
//!   them.
//! * **apt/dpkg in the foreground** ([`Foreground`]): dpkg must be able to ask Debian's own conffile
//!   questions (`docs/PROJECT_PLAN_2.0.md` §9.1 answer 7, §9.2), so apt runs in the terminal's
//!   foreground process group with the terminal attached. While it runs, [`IsigGuard`] turns off
//!   `ISIG` on the terminal: Ctrl-C, Ctrl-\ and Ctrl-Z are then plain bytes, not signals, so nothing
//!   can stop dpkg halfway. The settings are put back when the guard is dropped: after the command,
//!   on an error and while a panic unwinds (both profiles use `panic = "unwind"`). Paths that skip
//!   `Drop` (`std::process::exit`) call [`restore_terminal`] first; the watcher does.
//! * **The signal mask of children.** `std::process::Command` does **not** reset the signal mask
//!   (Rust's `library/std/src/sys/process/unix/unix.rs`: "Inherit the signal mask from the parent
//!   rather than resetting it"). A child would start with INT/TERM/HUP/QUIT blocked, and so would
//!   dpkg's maintainer scripts. The fix without `unsafe` (`pre_exec` is unsafe): every child is
//!   started through our own binary in launcher mode ([`LAUNCH`], [`launch_if_asked`]), a fresh
//!   single-threaded process that unblocks the four signals and then `exec`s the real program (same
//!   pid, process group, descriptors and environment).

use crate::runner::Cmd;
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::termios::{self, FlushArg, LocalFlags, SetArg, Termios};
use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

/// The signals the CLI takes over.
pub const SIGNALS: [Signal; 4] = [
    Signal::SIGINT,
    Signal::SIGTERM,
    Signal::SIGHUP,
    Signal::SIGQUIT,
];

/// The launcher option (internal, not in `--help`): `debian-update --internal-launch -- <program>
/// <args>...` unblocks the signals and `exec`s the program.
pub const LAUNCH: &str = "--internal-launch";

/// The program the launcher is started as: this binary, also after apt replaced it on disk.
pub const SELF_EXE: &str = "/proc/self/exe";

/// The exit code after a stop request (128 + SIGINT, as the shell reports it).
pub const EXIT_STOPPED: i32 = 130;

/// What asked the run to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// SIGINT or SIGQUIT: Ctrl-C (or Ctrl-\) in the terminal.
    Interrupt,
    /// SIGTERM: another program asked us to stop.
    Terminate,
}

impl Why {
    /// The name shown in the stop sentences: `Ctrl-C` or `SIGTERM` (the same in every language).
    pub fn label(self) -> &'static str {
        match self {
            Why::Interrupt => "Ctrl-C",
            Why::Terminate => "SIGTERM",
        }
    }

    fn code(self) -> u8 {
        match self {
            Why::Interrupt => 1,
            Why::Terminate => 2,
        }
    }
}

const BEFORE_CHANGES: u8 = 0;
const CHANGING: u8 = 1;
const QUITTING: u8 = 2;

#[derive(Debug, Default)]
struct Inner {
    phase: AtomicU8,
    why: AtomicU8,
    requests: AtomicU32,
    hung_up: AtomicBool,
}

/// The shared stop state: written by the watcher thread (or a test), read by the run at its
/// checkpoints. Cloning shares it.
#[derive(Clone, Debug, Default)]
pub struct Stop(Arc<Inner>);

impl Stop {
    /// No stop requested, before consent.
    pub fn new() -> Stop {
        Stop::default()
    }

    /// Records a stop request. The first reason is kept; later requests are counted only.
    pub fn request(&self, why: Why) {
        let _ = self
            .0
            .why
            .compare_exchange(0, why.code(), Ordering::SeqCst, Ordering::SeqCst);
        self.0.requests.fetch_add(1, Ordering::SeqCst);
    }

    /// The first stop request, if any. The run checks this between steps.
    pub fn requested(&self) -> Option<Why> {
        match self.0.why.load(Ordering::SeqCst) {
            1 => Some(Why::Interrupt),
            2 => Some(Why::Terminate),
            _ => None,
        }
    }

    /// How many stop requests came so far (a read that waits for an answer ends on a new one).
    pub fn requests(&self) -> u32 {
        self.0.requests.load(Ordering::SeqCst)
    }

    /// Records that the terminal was closed (SIGHUP).
    pub fn hang_up(&self) {
        self.0.hung_up.store(true, Ordering::SeqCst);
    }

    /// True after SIGHUP.
    pub fn hung_up(&self) -> bool {
        self.0.hung_up.load(Ordering::SeqCst)
    }

    /// Consent was given: from now on a stop request no longer quits at once. False when the watcher
    /// is already quitting (a Ctrl-C came first): the caller must change nothing.
    pub fn begin_changes(&self) -> bool {
        match self.0.phase.compare_exchange(
            BEFORE_CHANGES,
            CHANGING,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => true,
            Err(p) => p == CHANGING,
        }
    }

    /// True while nothing has been changed yet (before consent).
    pub fn before_changes(&self) -> bool {
        self.0.phase.load(Ordering::SeqCst) == BEFORE_CHANGES
    }

    /// The watcher's side of [`begin_changes`](Self::begin_changes): true when it may quit now.
    fn quit_before_changes(&self) -> bool {
        self.0
            .phase
            .compare_exchange(BEFORE_CHANGES, QUITTING, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

/// The signal set of [`SIGNALS`].
pub fn set() -> SigSet {
    let mut s = SigSet::empty();
    for sig in SIGNALS {
        s.add(sig);
    }
    s
}

/// The signals are blocked; [`watch`](Self::watch) starts reading them.
#[derive(Debug)]
pub struct Blocked {
    fd: SignalFd,
}

/// Blocks [`SIGNALS`] in the calling thread (and so in every thread it starts later) and opens the
/// `signalfd`. Call it first in `main`, before any thread is spawned. `None`: it did not work, the
/// signals keep their default action (Ctrl-C ends everything, as before).
pub fn block() -> Option<Blocked> {
    let s = set();
    s.thread_block().ok()?;
    match SignalFd::with_flags(&s, SfdFlags::SFD_CLOEXEC) {
        Ok(fd) => Some(Blocked { fd }),
        Err(_) => {
            let _ = s.thread_unblock();
            None
        }
    }
}

/// What the watcher does besides recording.
pub struct Hooks {
    /// A stop request before consent: say the one sentence (and flush the logs). The process then
    /// exits with [`EXIT_STOPPED`].
    pub quit: Box<dyn FnOnce() + Send>,
    /// Every signal, for the run log (`SIGINT`, `SIGHUP`, ...).
    pub noted: Box<dyn Fn(&str) + Send>,
}

impl Blocked {
    /// Starts the watcher thread. It records every signal in `stop`; before consent a stop request
    /// runs `hooks.quit`, puts the terminal back ([`restore_terminal`]) and exits with 130.
    pub fn watch(self, stop: Stop, hooks: Hooks) -> io::Result<()> {
        let Blocked { fd } = self;
        std::thread::Builder::new()
            .name("signals".into())
            .spawn(move || {
                let mut quit = Some(hooks.quit);
                loop {
                    let info = match fd.read_signal() {
                        Ok(Some(i)) => i,
                        Ok(None) => continue,
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(_) => return,
                    };
                    let Ok(sig) = Signal::try_from(info.ssi_signo as i32) else {
                        continue;
                    };
                    (hooks.noted)(sig.as_str());
                    let why = match sig {
                        Signal::SIGHUP => {
                            stop.hang_up();
                            continue;
                        }
                        Signal::SIGTERM => Why::Terminate,
                        _ => Why::Interrupt,
                    };
                    stop.request(why);
                    if stop.quit_before_changes()
                        && let Some(q) = quit.take()
                    {
                        q();
                        restore_terminal();
                        std::process::exit(EXIT_STOPPED);
                    }
                }
            })
            .map(|_| ())
    }
}

/// `argv` of the launcher for `program args...` (see the module text).
pub fn launcher_args(program: &str, args: &[String]) -> Vec<String> {
    let mut v = vec![LAUNCH.to_owned(), "--".to_owned(), program.to_owned()];
    v.extend(args.iter().cloned());
    v
}

/// Launcher mode. `None`: `argv` is not a launcher call, go on with `main`. `Some(code)`: the program
/// could not be started (127 not found, 126 otherwise); on success this never returns, the process
/// becomes the program. Must run first in `main`, before any thread exists.
pub fn launch_if_asked(argv: &[OsString]) -> Option<i32> {
    if argv.get(1).is_none_or(|a| a != LAUNCH) || argv.get(2).is_none_or(|a| a != "--") {
        return None;
    }
    let Some(program) = argv.get(3) else {
        return Some(127);
    };
    // A fresh process: nothing is pending for this thread, so unblocking delivers nothing to the
    // launcher itself; the program gets an empty mask and default actions.
    let _ = set().thread_unblock();
    let err = Command::new(program).args(&argv[4..]).exec();
    eprintln_safe(&format!(
        "debian-update: cannot start {}: {err}",
        program.to_string_lossy()
    ));
    Some(if err.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

fn eprintln_safe(text: &str) {
    use std::io::Write;
    let _ = writeln!(io::stderr(), "{text}");
}

// ---------------------------------------------------------------------------------------------
// The dpkg Ctrl-C lock.

/// The terminal and the settings it had before [`IsigGuard::lock_stdin`] (one at a time). Kept here,
/// not only in the guard, so [`restore_terminal`] can put them back on a path that skips `Drop`.
static STDIN_SAVED: Mutex<Option<Saved>> = Mutex::new(None);

#[derive(Debug)]
struct Saved {
    fd: OwnedFd,
    before: Termios,
}

impl Saved {
    /// Puts the settings back exactly as they were, and throws away what was typed while the lock
    /// held (a Ctrl-C is then a byte in the input queue; it must not become the answer to our next
    /// question).
    fn restore(&self) -> io::Result<()> {
        let _ = termios::tcflush(&self.fd, FlushArg::TCIFLUSH);
        termios::tcsetattr(&self.fd, SetArg::TCSANOW, &self.before).map_err(io::Error::from)
    }
}

#[derive(Debug)]
enum Held {
    /// Nothing was changed: stdin is not a terminal, we are not in its foreground, or a lock is
    /// already held.
    Nothing,
    /// The settings are in [`STDIN_SAVED`].
    Stdin,
    /// A terminal given by the caller (tests); the settings are here.
    Own(Saved),
}

/// While this lives, `ISIG` is off on the terminal: Ctrl-C, Ctrl-\ and Ctrl-Z do not send signals.
/// Dropping it restores the exact settings from before (also during a panic).
#[derive(Debug)]
#[must_use = "the lock ends when the guard is dropped"]
pub struct IsigGuard {
    held: Held,
}

impl IsigGuard {
    /// Locks the terminal on stdin. A no-op guard (`Ok`, [`active`](Self::active) false) when stdin
    /// is not a terminal, when we are not in the terminal's foreground process group (changing it
    /// would stop us with SIGTTOU), or when a lock is already held. `Err` only when reading or
    /// changing the settings failed; then nothing was changed.
    pub fn lock_stdin() -> io::Result<IsigGuard> {
        let nothing = IsigGuard {
            held: Held::Nothing,
        };
        let stdin = io::stdin();
        if !stdin.is_terminal() || !in_foreground(stdin.as_fd()) {
            return Ok(nothing);
        }
        let mut slot = STDIN_SAVED.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_some() {
            return Ok(nothing);
        }
        *slot = Some(isig_off(stdin.as_fd())?);
        Ok(IsigGuard { held: Held::Stdin })
    }

    /// Locks the terminal `fd` (a copy of it is kept). A no-op guard when `fd` is not a terminal.
    /// The foreground check of [`lock_stdin`](Self::lock_stdin) is not made: the caller owns `fd`.
    pub fn lock(fd: BorrowedFd<'_>) -> io::Result<IsigGuard> {
        if termios::tcgetattr(fd).is_err() {
            return Ok(IsigGuard {
                held: Held::Nothing,
            });
        }
        Ok(IsigGuard {
            held: Held::Own(isig_off(fd)?),
        })
    }

    /// True when the settings were changed (and will be restored).
    pub fn active(&self) -> bool {
        !matches!(self.held, Held::Nothing)
    }
}

impl Drop for IsigGuard {
    fn drop(&mut self) {
        match &self.held {
            Held::Nothing => {}
            Held::Stdin => restore_terminal(),
            Held::Own(s) => {
                let _ = s.restore();
            }
        }
    }
}

/// Puts back the terminal settings an active [`IsigGuard::lock_stdin`] changed. Safe to call any
/// time and more than once; does nothing when no lock is held. For paths that skip `Drop`
/// (`std::process::exit`). SIGKILL cannot be caught: then `stty sane` (or `reset`) repairs it.
pub fn restore_terminal() {
    let mut slot = STDIN_SAVED.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(s) = slot.take() {
        let _ = s.restore();
    }
}

fn isig_off(fd: BorrowedFd<'_>) -> io::Result<Saved> {
    let before = termios::tcgetattr(fd)?;
    let mut locked = before.clone();
    locked.local_flags.remove(LocalFlags::ISIG);
    let own = fd.try_clone_to_owned()?;
    termios::tcsetattr(&own, SetArg::TCSANOW, &locked)?;
    Ok(Saved { fd: own, before })
}

/// True when our process group is the terminal's foreground group.
fn in_foreground(fd: BorrowedFd<'_>) -> bool {
    nix::unistd::tcgetpgrp(fd).is_ok_and(|pg| pg == nix::unistd::getpgrp())
}

/// Runs one command in the foreground with the terminal attached, under the dpkg Ctrl-C lock: the
/// counterpart of [`SystemRunner`](crate::runner::SystemRunner) for `apt-get install`/`upgrade`
/// (D16), so dpkg can ask its conffile questions and nothing stops it halfway.
///
/// * stdin, stdout and stderr are inherited; the command stays in our process group, which is the
///   terminal's foreground group, so it may read the terminal.
/// * [`Cmd::timeout`] is **not** applied: dpkg must never be killed halfway, and a conffile question
///   may wait as long as the person needs.
///
/// Measured in the sid container (`tools/drills/dpkg-ctrl-c.sh`, apt 3.3.8, dpkg 1.23.12, sudo
/// 1.9.17): without the lock a Ctrl-C under plain `dpkg -i` or `apt-get -o Dpkg::Use-Pty=0` leaves
/// the package half-installed or half-configured; with the lock dpkg finishes. With apt's own pty
/// (the default when stdout is a terminal) apt puts the terminal in raw mode **with** `ISIG`, so
/// Ctrl-C reaches apt itself, which lets dpkg finish and ends with "W: Operation was interrupted"
/// and exit 0. sudo (`use_pty`) copies the terminal settings when it starts, so the lock must be
/// taken before sudo runs, as here.
#[derive(Clone, Debug, Default)]
pub struct Foreground {
    launcher: Option<String>,
}

impl Foreground {
    /// The command is started directly (it inherits our signal mask: only when nothing is blocked).
    pub fn direct() -> Foreground {
        Foreground::default()
    }

    /// The command is started through `launcher` in launcher mode ([`launch_if_asked`]), so it gets
    /// an empty signal mask although we block INT/TERM/HUP/QUIT. `main` uses [`SELF_EXE`].
    pub fn launched(launcher: impl Into<String>) -> Foreground {
        Foreground {
            launcher: Some(launcher.into()),
        }
    }

    /// The command as it is really started (through the launcher when there is one).
    pub fn prepare(&self, cmd: &Cmd) -> io::Result<Cmd> {
        let Some(l) = &self.launcher else {
            return Ok(cmd.clone());
        };
        if cmd.program.starts_with('/') && !Path::new(&cmd.program).exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} not found", cmd.program),
            ));
        }
        let mut c = cmd.clone();
        c.program = l.clone();
        c.args = launcher_args(&cmd.program, &cmd.args);
        Ok(c)
    }

    /// Locks Ctrl-C ([`IsigGuard::lock_stdin`]), calls `locked` when the lock took hold (say the one
    /// sentence that dpkg finishes first), runs `cmd` to the end and restores the terminal, also when
    /// the command could not be started. Returns how the command ended.
    pub fn run(&self, cmd: &Cmd, locked: impl FnOnce()) -> io::Result<ExitStatus> {
        self.run_announced(cmd, |active| {
            if active {
                locked();
            }
        })
    }

    /// Like [`run`](Self::run), but `announce` is always called once, after the lock was tried and
    /// before the command starts, with whether the lock holds (D16: the open work line is closed and
    /// one sentence says that dpkg now has the terminal, `Event::Handover`). When the lock holds,
    /// what was typed before it (a `y` typed ahead during the download) is thrown away, so it can
    /// never become the answer to a conffile question.
    pub fn run_announced(&self, cmd: &Cmd, announce: impl FnOnce(bool)) -> io::Result<ExitStatus> {
        let c = self.prepare(cmd)?;
        let guard = IsigGuard::lock_stdin()?;
        if guard.active() {
            let _ = termios::tcflush(io::stdin().as_fd(), FlushArg::TCIFLUSH);
        }
        announce(guard.active());
        let status = Command::new(&c.program)
            .args(&c.args)
            .envs(c.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status();
        drop(guard);
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::pty::openpty;
    use std::io::{Read, Write};
    use std::time::Duration;

    #[test]
    fn the_first_reason_is_kept_and_requests_are_counted() {
        let s = Stop::new();
        assert_eq!(s.requested(), None);
        s.request(Why::Terminate);
        s.request(Why::Interrupt);
        assert_eq!(s.requested(), Some(Why::Terminate));
        assert_eq!(s.requests(), 2);
        assert_eq!(Why::Interrupt.label(), "Ctrl-C");
        assert!(!s.hung_up());
        s.hang_up();
        assert!(s.hung_up());
    }

    #[test]
    fn consent_and_the_watcher_race_for_the_phase() {
        let s = Stop::new();
        assert!(s.before_changes());
        assert!(s.begin_changes());
        assert!(s.begin_changes(), "idempotent");
        assert!(
            !s.quit_before_changes(),
            "after consent nobody quits at once"
        );

        let s = Stop::new();
        assert!(s.quit_before_changes());
        assert!(!s.begin_changes(), "the watcher won: change nothing");
    }

    #[test]
    fn launcher_args_keep_the_program_and_its_arguments() {
        assert_eq!(
            launcher_args("/usr/bin/apt-get", &["upgrade".into(), "-y".into()]),
            [LAUNCH, "--", "/usr/bin/apt-get", "upgrade", "-y"]
        );
        let plain: Vec<OsString> = ["debian-update", "--dry-run"]
            .iter()
            .map(OsString::from)
            .collect();
        assert_eq!(launch_if_asked(&plain), None);
        let no_dashes: Vec<OsString> = ["x", LAUNCH, "sh"].iter().map(OsString::from).collect();
        assert_eq!(launch_if_asked(&no_dashes), None);
    }

    #[test]
    fn a_missing_program_gives_127_and_does_not_exec() {
        let argv: Vec<OsString> = ["x", LAUNCH, "--", "/nonexistent/debian-update-test"]
            .iter()
            .map(OsString::from)
            .collect();
        // Unblocking in a test thread is harmless: this thread never blocked anything.
        assert_eq!(launch_if_asked(&argv), Some(127));
    }

    #[test]
    fn foreground_rewrites_for_the_launcher() {
        let cmd = Cmd::new("sh").args(["-c", "true"]).env("LC_ALL", "C");
        assert_eq!(Foreground::direct().prepare(&cmd).expect("direct"), cmd);
        let c = Foreground::launched(SELF_EXE).prepare(&cmd).expect("ok");
        assert_eq!(c.argv(), [SELF_EXE, LAUNCH, "--", "sh", "-c", "true"]);
        assert_eq!(c.env, cmd.env);
        let missing = Cmd::new("/nonexistent/apt-get");
        let err = Foreground::launched(SELF_EXE)
            .prepare(&missing)
            .expect_err("missing");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    fn isig(fd: impl AsFd) -> bool {
        termios::tcgetattr(fd)
            .expect("tcgetattr")
            .local_flags
            .contains(LocalFlags::ISIG)
    }

    #[test]
    fn the_guard_turns_isig_off_and_restores_the_exact_settings() {
        let pty = openpty(None, None).expect("openpty");
        let before = termios::tcgetattr(&pty.slave).expect("tcgetattr");
        assert!(isig(&pty.slave), "a new pty has ISIG on");
        {
            let g = IsigGuard::lock(pty.slave.as_fd()).expect("lock");
            assert!(g.active());
            let now = termios::tcgetattr(&pty.slave).expect("tcgetattr");
            assert!(!now.local_flags.contains(LocalFlags::ISIG));
            // Only ISIG changed. (Compare the public fields: nix's cached libc copy inside a cloned
            // `Termios` is refreshed only when it is passed to libc again.)
            assert_eq!(now.local_flags, before.local_flags - LocalFlags::ISIG);
            assert_eq!(now.input_flags, before.input_flags);
            assert_eq!(now.output_flags, before.output_flags);
            assert_eq!(now.control_flags, before.control_flags);
            assert_eq!(now.control_chars, before.control_chars);
        }
        assert_eq!(termios::tcgetattr(&pty.slave).expect("tcgetattr"), before);
    }

    #[test]
    fn the_guard_undoes_what_the_command_changed_too() {
        // dpkg, debconf or a pager may change the terminal (echo off, raw mode); the guard puts back
        // what was there before the lock, not what it saw last.
        let pty = openpty(None, None).expect("openpty");
        let before = termios::tcgetattr(&pty.slave).expect("tcgetattr");
        {
            let _g = IsigGuard::lock(pty.slave.as_fd()).expect("lock");
            let mut raw = termios::tcgetattr(&pty.slave).expect("tcgetattr");
            termios::cfmakeraw(&mut raw);
            termios::tcsetattr(&pty.slave, SetArg::TCSANOW, &raw).expect("raw");
        }
        assert_eq!(termios::tcgetattr(&pty.slave).expect("tcgetattr"), before);
    }

    #[test]
    fn the_guard_restores_while_a_panic_unwinds() {
        let pty = openpty(None, None).expect("openpty");
        let before = termios::tcgetattr(&pty.slave).expect("tcgetattr");
        let slave = pty.slave.as_fd();
        let r = std::panic::catch_unwind(|| {
            let _g = IsigGuard::lock(slave).expect("lock");
            assert!(!isig(slave));
            panic!("boom while dpkg runs");
        });
        assert!(r.is_err());
        assert_eq!(termios::tcgetattr(&pty.slave).expect("tcgetattr"), before);
    }

    #[test]
    fn the_guard_drops_what_was_typed_while_it_held() {
        let pty = openpty(None, None).expect("openpty");
        {
            let _g = IsigGuard::lock(pty.slave.as_fd()).expect("lock");
            let mut m = std::fs::File::from(pty.master.try_clone().expect("dup"));
            m.write_all(b"\x03y").expect("type");
            std::thread::sleep(Duration::from_millis(50));
        }
        // Nothing left to read: a non-canonical read with VMIN 0 returns at once.
        let mut t = termios::tcgetattr(&pty.slave).expect("tcgetattr");
        termios::cfmakeraw(&mut t);
        t.control_chars[termios::SpecialCharacterIndices::VMIN as usize] = 0;
        t.control_chars[termios::SpecialCharacterIndices::VTIME as usize] = 0;
        termios::tcsetattr(&pty.slave, SetArg::TCSANOW, &t).expect("raw");
        let mut s = std::fs::File::from(pty.slave);
        let mut buf = [0u8; 8];
        assert_eq!(s.read(&mut buf).expect("read"), 0);
    }

    #[test]
    fn not_a_terminal_is_a_no_op() {
        let devnull = std::fs::File::open("/dev/null").expect("/dev/null");
        let g = IsigGuard::lock(devnull.as_fd()).expect("no error");
        assert!(!g.active());
        // `cargo test` in the container has no terminal on stdin.
        if !io::stdin().is_terminal() {
            assert!(!IsigGuard::lock_stdin().expect("no error").active());
        }
        restore_terminal();
    }

    #[test]
    fn foreground_runs_the_command_and_reports_its_exit() {
        let st = Foreground::direct()
            .run(&Cmd::new("sh").args(["-c", "exit 3"]), || {})
            .expect("sh");
        assert_eq!(st.code(), Some(3));
        let mut told = None;
        let st = Foreground::direct()
            .run_announced(&Cmd::new("sh").args(["-c", "exit 0"]), |l| told = Some(l))
            .expect("sh");
        assert!(st.success());
        // `cargo test` in the container has no terminal: announced, but not locked.
        if !io::stdin().is_terminal() {
            assert_eq!(told, Some(false));
        } else {
            assert!(told.is_some());
        }
        let err = Foreground::direct()
            .run(&Cmd::new("debian-update-no-such-program"), || {})
            .expect_err("missing");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// A child in its own session with the pty as controlling terminal (`setsid -c`, util-linux),
    /// sleeping 1 s and then printing `alive` to a pipe. A Ctrl-C byte is typed after 300 ms.
    fn ctrl_c_into_a_session(lock: bool) -> Option<String> {
        let setsid = "/usr/bin/setsid";
        if !Path::new(setsid).exists() {
            return None;
        }
        let pty = openpty(None, None).expect("openpty");
        let guard = lock.then(|| IsigGuard::lock(pty.slave.as_fd()).expect("lock"));
        let mut child = Command::new(setsid)
            .args(["-w", "-c", "sh", "-c", "sleep 1; echo alive"])
            .stdin(Stdio::from(pty.slave.try_clone().expect("dup")))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("setsid");
        std::thread::sleep(Duration::from_millis(300));
        let mut m = std::fs::File::from(pty.master.try_clone().expect("dup"));
        m.write_all(b"\x03").expect("Ctrl-C");
        let mut out = String::new();
        child
            .stdout
            .take()
            .expect("stdout")
            .read_to_string(&mut out)
            .expect("read");
        let _ = child.wait();
        drop(guard);
        Some(out)
    }

    #[test]
    fn a_ctrl_c_byte_does_not_signal_the_foreground_under_the_guard() {
        let Some(unlocked) = ctrl_c_into_a_session(false) else {
            return; // no util-linux setsid on this machine
        };
        assert_eq!(unlocked, "", "without the lock Ctrl-C ends the command");
        assert_eq!(
            ctrl_c_into_a_session(true).as_deref(),
            Some("alive\n"),
            "under the lock it is a plain byte"
        );
    }
}
