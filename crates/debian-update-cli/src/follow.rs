//! **D86, Status-Fd in the run**: apt's `APT::Status-Fd` and dpkg's `--status-fd` during the install
//! step. sudo closes every extra descriptor (spike S5, `docs/research/gui/spike-s4-s5.md`), so a
//! small `sh -c` after sudo opens two plain files in [`STATUS_DIR`] as root ([`wrap`]), and the CLI
//! reads them as they grow ([`follow`]) and feeds `statusfd::Tracker`.
//!
//! The files are named after this process and the run's start, so a file of an earlier run is
//! never read; the wrapper removes the earlier run's files first (`/run` is a tmpfs, nothing else
//! cleans them before the next boot).

use debian_update_core::progress::Event;
use debian_update_core::runner::Cmd;
use debian_update_core::statusfd::Tracker;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Where the wrapper puts the files (root, 0755; files 0644).
pub const STATUS_DIR: &str = "/run/debian-update";

/// `/bin/sh`, for the wrapper.
pub const SH: &str = "/bin/sh";

/// apt's fd 3 and dpkg's fd 4 are opened on `$1` and `$2`; 125 when that failed (apt itself never
/// ends with 125).
pub const WRAPPER: &str = "umask 022; d=/run/debian-update; mkdir -p \"$d\" \
&& rm -f \"$d\"/apt-status.* \"$d\"/dpkg-status.* \
&& exec 3>\"$1\" 4>\"$2\" || exit 125; shift 2; exec \"$@\"";

/// The exit code of the wrapper when it could not make the files.
pub const WRAPPER_FAILED: i32 = 125;

/// The apt options that write to the files: apt's channel on 3, dpkg's on 4 (kept open through apt
/// with the undocumented `APT::Keep-Fds`, which apt 3.3.8 honours, S5).
pub const APT_OPTIONS: [&str; 6] = [
    "-o",
    "APT::Status-Fd=3",
    "-o",
    "APT::Keep-Fds::=4",
    "-o",
    "DPkg::Options::=--status-fd=4",
];

/// The two files of one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusFiles {
    /// apt's `APT::Status-Fd`.
    pub apt: PathBuf,
    /// dpkg's `--status-fd`.
    pub dpkg: PathBuf,
}

impl StatusFiles {
    /// The files of the run of process `pid` that started at `now` (Unix seconds).
    pub fn of_run(pid: u32, now: u64) -> StatusFiles {
        let dir = Path::new(STATUS_DIR);
        StatusFiles {
            apt: dir.join(format!("apt-status.{pid}-{now}")),
            dpkg: dir.join(format!("dpkg-status.{pid}-{now}")),
        }
    }
}

/// `inner` (run as root) with its descriptors 3 and 4 on `files`: `/bin/sh -c WRAPPER sh apt dpkg
/// inner...`. The environment of `inner` stays on `inner`.
pub fn wrap(inner: Cmd, files: &StatusFiles) -> Cmd {
    let mut c = Cmd::new(SH).args([
        "-c".to_owned(),
        WRAPPER.to_owned(),
        "sh".to_owned(),
        files.apt.display().to_string(),
        files.dpkg.display().to_string(),
    ]);
    c.args.extend(inner.argv());
    c.timeout = inner.timeout;
    c
}

/// How often the files are read.
const POLL: Duration = Duration::from_millis(100);

/// One file as it grows: it may not exist yet, and its last line may not be complete yet.
struct Tail {
    path: PathBuf,
    file: Option<File>,
    buf: Vec<u8>,
}

impl Tail {
    fn new(path: PathBuf) -> Tail {
        Tail {
            path,
            file: None,
            buf: Vec::new(),
        }
    }

    /// The complete lines that came since the last call; with `last` also the rest without a line
    /// break.
    fn lines(&mut self, last: bool) -> Vec<String> {
        if self.file.is_none() {
            self.file = File::open(&self.path).ok();
        }
        if let Some(f) = &mut self.file {
            // A read error leaves what came so far; the next call tries again.
            let _ = f.read_to_end(&mut self.buf);
        }
        let mut out = Vec::new();
        while let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=i).collect();
            out.push(String::from_utf8_lossy(&line[..i]).into_owned());
        }
        if last && !self.buf.is_empty() {
            out.push(String::from_utf8_lossy(&self.buf).into_owned());
            self.buf.clear();
        }
        out
    }
}

/// Reads `apt` and `dpkg` (paths as this process sees them) into `tracker` until `stop` is set,
/// then once more to the end. Every event goes to `out`, in the order the tracker made them.
pub fn follow(
    apt: PathBuf,
    dpkg: PathBuf,
    stop: &AtomicBool,
    tracker: &mut Tracker,
    out: &mut dyn FnMut(Event),
) {
    let mut a = Tail::new(apt);
    let mut d = Tail::new(dpkg);
    loop {
        let last = stop.load(Ordering::Acquire);
        for l in a.lines(last) {
            tracker.apt(&l).into_iter().for_each(&mut *out);
        }
        for l in d.lines(last) {
            tracker.dpkg(&l).into_iter().for_each(&mut *out);
        }
        if last {
            return;
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use debian_update_core::progress::{Phase, Warning, Weights};
    use debian_update_core::testkit::fixtures::status_lines;
    use std::io::Write;

    #[test]
    fn the_files_carry_pid_and_start() {
        let f = StatusFiles::of_run(42, 1_795_000_000);
        assert_eq!(
            f.apt,
            PathBuf::from("/run/debian-update/apt-status.42-1795000000")
        );
        assert_eq!(
            f.dpkg,
            PathBuf::from("/run/debian-update/dpkg-status.42-1795000000")
        );
        // The wrapper's `rm` covers both names, and nothing else in the directory.
        assert!(WRAPPER.contains("\"$d\"/apt-status.* \"$d\"/dpkg-status.*"));
    }

    #[test]
    fn wrap_puts_the_files_before_the_command() {
        let inner = Cmd::new("/usr/bin/apt-get").args(["-q", "upgrade"]);
        let f = StatusFiles::of_run(1, 2);
        assert_eq!(
            wrap(inner, &f).argv(),
            [
                SH,
                "-c",
                WRAPPER,
                "sh",
                "/run/debian-update/apt-status.1-2",
                "/run/debian-update/dpkg-status.1-2",
                "/usr/bin/apt-get",
                "-q",
                "upgrade"
            ]
        );
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("du-follow-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    #[test]
    fn a_line_without_its_break_waits_for_the_rest() {
        let d = tmp("partial");
        let p = d.join("f");
        let mut t = Tail::new(p.clone());
        assert!(t.lines(false).is_empty(), "no file yet");
        let mut f = File::create(&p).expect("create");
        f.write_all(b"pmstatus:a:1:x\npmsta").expect("write");
        assert_eq!(t.lines(false), ["pmstatus:a:1:x"]);
        f.write_all(b"tus:b:2:y\nend").expect("write");
        assert_eq!(t.lines(false), ["pmstatus:b:2:y"]);
        assert_eq!(t.lines(true), ["end"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_captured_upgrade_reaches_the_tracker_through_the_files() {
        let d = tmp("upgrade");
        let (ap, dp) = (d.join("apt"), d.join("dpkg"));
        let join = |v: Vec<String>| v.iter().map(|l| format!("{l}\n")).collect::<String>();
        std::fs::write(&ap, join(status_lines("upgrade_statusfd").expect("apt"))).expect("w");
        std::fs::write(&dp, join(status_lines("upgrade_dpkgfd").expect("dpkg"))).expect("w");
        let stop = AtomicBool::new(true);
        let mut t = Tracker::new(Weights::for_plan(Some(0), 7, 0, 0, 0, 0));
        let mut ev = Vec::new();
        follow(ap, dp, &stop, &mut t, &mut |e| ev.push(e));
        assert!(ev.iter().any(|e| matches!(e, Event::PackageAction { .. })));
        assert!(ev.iter().any(|e| matches!(e, Event::Progress { .. })));
        assert!(
            !ev.iter().any(|e| matches!(
                e,
                Event::Warning {
                    warning: Warning::PackageFailed { .. },
                    ..
                }
            )),
            "a clean upgrade has no failed package"
        );
        assert_eq!(t.unknown_lines(), 0);
        assert!(t.percent() < 100, "apt stops short of 100");
        let end = t.finish(Phase::Install);
        assert_eq!(
            end,
            [Event::Progress {
                phase: Phase::Install,
                percent: 100
            }]
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
