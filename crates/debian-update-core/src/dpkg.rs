//! What dpkg knows, read without root: the installed packages (`dpkg-query -W`), `dpkg --audit`,
//! whether a dpkg run was interrupted, and who holds the dpkg/apt locks.
//!
//! **Locks.** dpkg and apt take `fcntl` locks on `lock-frontend`, `lock`, `lists/lock` and
//! `archives/lock`. The files are `0640 root` (fixture `dpkg_locks`), so a normal user cannot open
//! them to test the lock. Instead [`lock_holders`] reads `/proc/locks` (world-readable) and matches
//! the lock files' inode numbers. Only the inode is compared, not the device: on Btrfs (Debian's
//! `@rootfs` layout) `stat` reports a per-subvolume device that differs from the one in
//! `/proc/locks`. A different file with the same inode on another file system can therefore make a
//! free lock look held; that errs on the safe side (wait), never the other.

use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `dpkg-query` on Debian.
pub const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
/// `dpkg` on Debian.
pub const DPKG: &str = "/usr/bin/dpkg";

/// How long a dpkg query may take.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

/// The query format: one tab-separated line per package (fixture `dpkg_query_all`).
pub const QUERY_FORMAT: &str =
    r"-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\n";

/// The lock files, in the order apt takes them.
pub const LOCK_FILES: &[&str] = &[
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
];

/// Where dpkg keeps the journal of an unfinished run. Files named only by digits there mean "dpkg
/// was interrupted, you must manually run 'dpkg --configure -a'".
pub const UPDATES_DIR: &str = "/var/lib/dpkg/updates";

/// `dpkg-query -W` with [`QUERY_FORMAT`].
pub fn query_cmd() -> Cmd {
    Cmd::parsed(DPKG_QUERY)
        .args(["-W", QUERY_FORMAT])
        .timeout(QUERY_TIMEOUT)
}

/// `dpkg --audit`.
pub fn audit_cmd() -> Cmd {
    Cmd::parsed(DPKG).arg("--audit").timeout(QUERY_TIMEOUT)
}

/// One line of `dpkg-query -W`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    /// The package name (without architecture).
    pub name: String,
    /// The version; empty for a package that is only known, not installed.
    pub version: String,
    /// The architecture (`amd64`, `all`).
    pub arch: String,
    /// `db:Status-Abbrev`: wanted state, current state, error flag (`ii `, `hi `, `iU `, `rc `).
    pub status: String,
    /// The source package.
    pub source: String,
}

impl Package {
    fn flag(&self, i: usize) -> char {
        self.status.chars().nth(i).unwrap_or(' ')
    }

    /// Fully installed (`?i?`).
    pub fn is_installed(&self) -> bool {
        self.flag(1) == 'i'
    }

    /// Marked to hold (`h??`).
    pub fn is_held(&self) -> bool {
        self.flag(0) == 'h'
    }

    /// In a state a finished dpkg run never leaves: half-installed, unpacked, half-configured,
    /// triggers awaited or pending (`H`, `U`, `F`, `W`, `t`), or the error flag `R`.
    pub fn is_unfinished(&self) -> bool {
        matches!(self.flag(1), 'H' | 'U' | 'F' | 'W' | 't') || self.flag(2) == 'R'
    }

    /// Removed, with configuration files left (`rc`).
    pub fn has_leftover_config(&self) -> bool {
        self.flag(1) == 'c'
    }
}

/// Parses the output of [`query_cmd`]. Lines that do not have five fields are skipped.
pub fn parse_query(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let p = Package {
                name: f.next()?.to_owned(),
                version: f.next()?.to_owned(),
                arch: f.next()?.to_owned(),
                status: f.next()?.to_owned(),
                source: f.next()?.to_owned(),
            };
            (f.next().is_none() && !p.name.is_empty()).then_some(p)
        })
        .collect()
}

/// Runs [`query_cmd`]. `Err` when it did not run or failed.
pub fn installed(runner: &dyn CommandRunner) -> Result<Vec<Package>, String> {
    let out = runner
        .run(&query_cmd())
        .map_err(|e| format!("dpkg-query could not run: {e}"))?;
    if out.timed_out || !out.success() {
        return Err(format!("dpkg-query failed: {}", out.stderr_text().trim()));
    }
    Ok(parse_query(&out.stdout_text()))
}

/// What `dpkg --audit` said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Audit {
    /// Nothing to report.
    Clean,
    /// dpkg found packages in a broken state; its text, as printed.
    Problems(String),
    /// It did not run or failed in another way.
    Failed(String),
}

/// Runs `dpkg --audit`. dpkg prints nothing (exit 0) when all is well; it prints a report (and
/// exits 1 since dpkg 1.20) when not.
pub fn audit(runner: &dyn CommandRunner) -> Audit {
    let out = match runner.run(&audit_cmd()) {
        Ok(o) => o,
        Err(e) => return Audit::Failed(format!("dpkg could not run: {e}")),
    };
    if out.timed_out {
        return Audit::Failed("dpkg --audit timed out".into());
    }
    let text = out.stdout_text();
    match out.code {
        Some(0) if text.trim().is_empty() => Audit::Clean,
        Some(0 | 1) if !text.trim().is_empty() => Audit::Problems(text.trim_end().to_owned()),
        _ => Audit::Failed(format!("dpkg --audit failed: {}", out.stderr_text().trim())),
    }
}

/// True when dpkg's journal holds an unfinished run (`/var/lib/dpkg/updates/<digits>`), the state in
/// which apt refuses with "dpkg was interrupted". `apt-get -s` does not check this, so the caller must.
pub fn interrupted(root: &SysRoot) -> io::Result<bool> {
    let dir = match std::fs::read_dir(root.path(UPDATES_DIR)) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for e in dir {
        let name = e?.file_name();
        let name = name.to_string_lossy();
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A process that holds one of the lock files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockHolder {
    /// The lock file (as a system path, `/var/lib/dpkg/lock-frontend`).
    pub path: PathBuf,
    /// The process id, when the kernel shows one (not for OFD locks).
    pub pid: Option<u32>,
    /// `/proc/<pid>/comm` (`apt-get`, `unattended-upgr`), when readable.
    pub command: Option<String>,
}

/// One active (not waiting) lock from `/proc/locks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcLock {
    pid: Option<u32>,
    inode: u64,
}

/// Parses `/proc/locks` (`proc(5)`):
/// `1: POSIX  ADVISORY  WRITE 1234 08:02:131081 0 EOF`. Lines with `->` are processes waiting for a
/// lock, not holding one, and are skipped.
fn parse_proc_locks(text: &str) -> Vec<ProcLock> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            f.next()?; // "1:"
            let kind = f.next()?;
            if kind == "->" {
                return None;
            }
            f.next()?; // ADVISORY / MANDATORY
            f.next()?; // READ / WRITE
            let pid = f.next()?.parse::<i64>().ok()?;
            let inode = f.next()?.rsplit(':').next()?.parse::<u64>().ok()?;
            Some(ProcLock {
                pid: u32::try_from(pid).ok().filter(|p| *p > 0),
                inode,
            })
        })
        .collect()
}

/// Who holds `lock` (a system path), from `/proc/locks` under `root`. A lock file that does not
/// exist is not held.
pub fn holders_of(root: &SysRoot, lock: &Path, proc_locks: &str) -> io::Result<Vec<LockHolder>> {
    let meta = match std::fs::metadata(root.path(lock)) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out: Vec<LockHolder> = parse_proc_locks(proc_locks)
        .into_iter()
        .filter(|l| l.inode == meta.ino())
        .map(|l| LockHolder {
            path: lock.to_path_buf(),
            pid: l.pid,
            command: l.pid.and_then(|p| {
                std::fs::read_to_string(root.path(format!("/proc/{p}/comm")))
                    .ok()
                    .map(|c| c.trim().to_owned())
            }),
        })
        .collect();
    out.dedup();
    Ok(out)
}

/// Every holder of every [`LOCK_FILES`] entry. Empty: apt and dpkg are free.
pub fn lock_holders(root: &SysRoot) -> io::Result<Vec<LockHolder>> {
    let text = std::fs::read_to_string(root.path("/proc/locks"))?;
    let mut all = Vec::new();
    for f in LOCK_FILES {
        all.extend(holders_of(root, Path::new(f), &text)?);
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::fixtures::{Fixture, SID_CONTAINER, SID_CONTAINER_HELD};
    use crate::testkit::{FakeRunner, TempDir};

    #[test]
    fn query_reads_the_container_packages() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("fixtures");
        let pkgs = installed(&fake).expect("installed");
        let lines = Fixture::load(SID_CONTAINER, "dpkg_query_all")
            .expect("f")
            .stdout_text()
            .lines()
            .count();
        assert_eq!(pkgs.len(), lines);
        let apt = pkgs.iter().find(|p| p.name == "apt").expect("apt");
        assert_eq!(
            (apt.version.as_str(), apt.arch.as_str(), apt.source.as_str()),
            ("3.3.8", "amd64", "apt")
        );
        assert!(apt.is_installed() && !apt.is_held() && !apt.is_unfinished());
        let utils = pkgs
            .iter()
            .find(|p| p.name == "apt-utils")
            .expect("apt-utils");
        assert_eq!(utils.source, "apt");
        assert!(pkgs.iter().all(|p| !p.is_unfinished()));
        assert_eq!(fake.calls_to("dpkg-query")[0].argv[0], DPKG_QUERY);
    }

    #[test]
    fn held_packages_show_as_held_in_dpkg() {
        let fake = FakeRunner::from_capture(SID_CONTAINER_HELD).expect("fixtures");
        let mut held: Vec<String> = installed(&fake)
            .expect("installed")
            .into_iter()
            .filter(Package::is_held)
            .map(|p| p.name)
            .collect();
        held.sort();
        assert_eq!(held, ["bash", "libsystemd0"]);
    }

    #[test]
    fn status_flags() {
        let p = |s: &str| Package {
            name: "x".into(),
            version: "1".into(),
            arch: "all".into(),
            status: s.into(),
            source: "x".into(),
        };
        assert!(p("iU ").is_unfinished());
        assert!(p("iF ").is_unfinished());
        assert!(p("iiR").is_unfinished());
        assert!(p("rc ").has_leftover_config() && !p("rc ").is_installed());
        assert!(p("hi ").is_held());
        assert_eq!(
            parse_query("a\tb\n\t1\t2\t3\t4\nok\t1\tall\tii \tok\n").len(),
            1
        );
    }

    #[test]
    fn audit_of_the_container_is_clean() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("fixtures");
        assert_eq!(audit(&fake), Audit::Clean);
    }

    #[test]
    fn audit_with_a_report_is_a_problem() {
        let out = Output {
            code: Some(1),
            stdout: b"The following packages are only half configured:\n foo\n".to_vec(),
            ..Output::default()
        };
        let fake = FakeRunner::new().on(
            &["dpkg", "--audit"],
            Fixture {
                id: "test".into(),
                stdout: out.stdout,
                stderr: Vec::new(),
                code: 1,
            },
        );
        assert!(matches!(audit(&fake), Audit::Problems(t) if t.contains("half configured")));
        assert!(matches!(
            audit(&FakeRunner::new().not_installed("dpkg")),
            Audit::Failed(_)
        ));
    }

    #[test]
    fn interrupted_needs_a_numbered_journal_file() {
        let t = TempDir::new("dpkg").expect("tmp");
        let root = SysRoot::at(t.path());
        assert!(!interrupted(&root).expect("missing dir"));
        let dir = root.path(UPDATES_DIR);
        std::fs::create_dir_all(&dir).expect("mkdir");
        assert!(!interrupted(&root).expect("empty"));
        std::fs::write(dir.join("tmp.i"), "").expect("w");
        assert!(!interrupted(&root).expect("tmp.i only"));
        std::fs::write(dir.join("0001"), "").expect("w");
        assert!(interrupted(&root).expect("journal"));
    }

    #[test]
    fn proc_locks_lines() {
        // The format of proc(5); the inode is the last of the three colon fields.
        let text = "\
1: POSIX  ADVISORY  WRITE 4242 00:2a:131081 0 EOF
1: -> POSIX  ADVISORY  WRITE 4343 00:2a:131081 0 EOF
2: OFDLCK ADVISORY  WRITE -1 00:2a:99 0 EOF
3: FLOCK  ADVISORY  WRITE 17 fd:01:5 0 EOF
garbage
";
        let l = parse_proc_locks(text);
        assert_eq!(
            l,
            [
                ProcLock {
                    pid: Some(4242),
                    inode: 131081
                },
                ProcLock {
                    pid: None,
                    inode: 99
                },
                ProcLock {
                    pid: Some(17),
                    inode: 5
                },
            ]
        );
    }

    #[test]
    fn a_held_lock_file_is_found_by_inode() {
        let t = TempDir::new("locks").expect("tmp");
        let root = SysRoot::at(t.path());
        let lock = root.path("/var/lib/dpkg/lock-frontend");
        std::fs::create_dir_all(lock.parent().expect("parent")).expect("mkdir");
        std::fs::write(&lock, "").expect("w");
        let ino = std::fs::metadata(&lock).expect("meta").ino();
        std::fs::create_dir_all(root.path("/proc/4242")).expect("mkdir");
        std::fs::write(root.path("/proc/4242/comm"), "apt-get\n").expect("w");
        std::fs::write(
            root.path("/proc/locks"),
            format!("1: POSIX  ADVISORY  WRITE 4242 00:2a:{ino} 0 EOF\n"),
        )
        .expect("w");
        let h = lock_holders(&root).expect("holders");
        assert_eq!(
            h,
            [LockHolder {
                path: PathBuf::from("/var/lib/dpkg/lock-frontend"),
                pid: Some(4242),
                command: Some("apt-get".into()),
            }]
        );
        std::fs::write(root.path("/proc/locks"), "").expect("w");
        assert!(lock_holders(&root).expect("holders").is_empty());
    }

    /// Against the real kernel: lock a temporary file and find this process in `/proc/locks`.
    #[test]
    fn the_real_kernel_shows_our_own_lock() {
        let t = TempDir::new("reallock").expect("tmp");
        let path = t.path().join("lock");
        let f = std::fs::File::create(&path).expect("create");
        f.lock().expect("flock");
        let text = std::fs::read_to_string("/proc/locks").expect("/proc/locks");
        let h = holders_of(&SysRoot::real(), &path, &text).expect("holders");
        assert!(
            h.iter().any(|h| h.pid == Some(std::process::id())),
            "{h:?}\n{text}"
        );
        f.unlock().expect("unlock");
        let text = std::fs::read_to_string("/proc/locks").expect("/proc/locks");
        let h = holders_of(&SysRoot::real(), &path, &text).expect("holders");
        assert!(h.iter().all(|h| h.pid != Some(std::process::id())), "{h:?}");
    }

    /// The drill for the real dpkg lock, run only on purpose: another process holds an `fcntl` lock
    /// on `/var/lib/dpkg/lock-frontend` (as apt does) and `DEBIAN_UPDATE_DRILL_LOCK_PID` names it.
    /// Run as root in a throwaway sid container, never on the owner's machine.
    #[test]
    #[ignore = "needs a process that holds the real dpkg lock"]
    fn drill_the_real_dpkg_lock_is_found() {
        let pid: u32 = std::env::var("DEBIAN_UPDATE_DRILL_LOCK_PID")
            .expect("DEBIAN_UPDATE_DRILL_LOCK_PID")
            .parse()
            .expect("pid");
        let h = lock_holders(&SysRoot::real()).expect("holders");
        assert!(
            h.iter()
                .any(|h| h.pid == Some(pid) && h.path == Path::new("/var/lib/dpkg/lock-frontend")),
            "{h:?}"
        );
    }
}
