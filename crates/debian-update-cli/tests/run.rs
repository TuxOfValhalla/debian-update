//! The update run (D16) against a fake system: the real apt output of the sid container
//! (`tests/fixtures/debian/`), scripted answers and a recording of every command, so a test can
//! say exactly what would have run as root, and in which order.

use debian_update_cli::answer::Scripted;
use debian_update_cli::exec::{Exec, RunLog, SUDO};
use debian_update_cli::follow::{self, StatusFiles};
use debian_update_cli::run::{self, Ctx, exit};
use debian_update_core::gates::{Day, Drill, Entry, Gate, Group};
use debian_update_core::guard::{self, FakeSystem, Role};
use debian_update_core::progress::{
    Answer, End, Event, Failure, Note, Part, Phase, Question, RecordingSink, RestartWhy, Signal,
    SkipReason, Step, Warning,
};
use debian_update_core::runner::{Cmd, Output};
use debian_update_core::signals::{Stop, Why};
use debian_update_core::sysroot::SysRoot;
use debian_update_core::testkit::fixtures::{SID_CONTAINER, SID_CONTAINER_HELD, status_lines};
use debian_update_core::testkit::{Fixture, TempDir};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// What the fake does for one kind of call.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Query,
    Step,
    Interactive,
    Foreground,
}

#[derive(Default)]
struct Fake {
    /// Every call, in order.
    calls: RefCell<Vec<(Kind, Vec<String>)>>,
    /// The outputs of `apt-get -s upgrade`, one per call (the last one repeats).
    sims: RefCell<VecDeque<Output>>,
    /// stdout of `apt-get --print-uris`.
    uris: String,
    /// stdout of `df`.
    df: String,
    /// stdout and exit code of `dpkg --audit`.
    audit: (String, i32),
    /// Output of `needrestart -b` as root (`None` = NotFound).
    needrestart: Option<Output>,
    /// Output of `modinfo -F version nvidia` (`None` = NotFound).
    modinfo: Option<Output>,
    /// Output of `dpkg-query -W ...` (`None` = NotFound).
    installed: Option<String>,
    /// Exit code of every step whose argv contains this word (else 0).
    step_fails: Vec<(String, i32)>,
    /// `sudo -v` result.
    sudo_ok: bool,
    /// The install's exit code.
    install: i32,
    /// Whether the Ctrl-C lock "holds" in the foreground.
    locked: bool,
    /// A stop request that comes while apt has the terminal (SIGTERM from elsewhere).
    stop_during_install: Option<Stop>,
    /// The fake root and a capture in `sid-container-statusfd` (`upgrade`, `fail`): the install
    /// writes its `<name>_statusfd` and `<name>_dpkgfd` lines into the status files the wrapper
    /// names.
    status: Option<(PathBuf, &'static str)>,
}

fn out(stdout: &str, code: i32) -> Output {
    Output {
        code: Some(code),
        stdout: stdout.as_bytes().to_vec(),
        ..Output::default()
    }
}

fn sim(set: &str) -> Output {
    Fixture::load(set, "apt_sim_upgrade")
        .expect("fixture")
        .output()
}

impl Fake {
    fn new(set: &str) -> Fake {
        Fake {
            sims: RefCell::new(VecDeque::from([sim(set)])),
            uris: "'http://deb.debian.org/debian/pool/main/b/bash/bash_5.3-4%2bb1_amd64.deb' bash_5.3-4+b1_amd64.deb 1581364 MD5Sum:6c\n".into(),
            df: "Avail Mounted on\n187870257152 /\n187870257152 /\n".into(),
            audit: (String::new(), 0),
            sudo_ok: true,
            locked: true,
            ..Fake::default()
        }
    }

    fn then_sim(self, o: Output) -> Fake {
        self.sims.borrow_mut().push_back(o);
        self
    }

    fn record(&self, k: Kind, cmd: &Cmd) {
        self.calls.borrow_mut().push((k, cmd.argv()));
    }

    fn calls(&self) -> Vec<(Kind, Vec<String>)> {
        self.calls.borrow().clone()
    }

    fn root_calls(&self) -> Vec<Vec<String>> {
        self.calls()
            .into_iter()
            .filter(|(_, a)| a[0] == SUDO)
            .map(|(_, a)| a)
            .collect()
    }
}

impl Exec for Fake {
    fn query(&self, cmd: &Cmd) -> io::Result<Output> {
        self.record(Kind::Query, cmd);
        let a = cmd.argv().join(" ");
        // The one query as root: dpkg --audit after the install (as the user dpkg refuses when its
        // journal has entries).
        if a == AUDIT_AS_ROOT {
            return Ok(out(&self.audit.0, self.audit.1));
        }
        if a == NEEDRESTART_AS_ROOT {
            return self
                .needrestart
                .clone()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "needrestart"));
        }
        assert_ne!(
            cmd.program,
            SUDO,
            "a query never runs as root: {:?}",
            cmd.argv()
        );
        if a == "/usr/sbin/modinfo -F version nvidia" {
            return self
                .modinfo
                .clone()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "modinfo"));
        }
        if a.starts_with("/usr/bin/dpkg-query -W ") {
            return self
                .installed
                .as_deref()
                .map(|s| out(s, 0))
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "dpkg-query"));
        }
        if a.starts_with("/usr/bin/apt-get -s ") {
            let mut q = self.sims.borrow_mut();
            let o = if q.len() > 1 {
                q.pop_front()
            } else {
                q.front().cloned()
            };
            return Ok(o.expect("a simulation"));
        }
        if a.starts_with("/usr/bin/apt-get --print-uris") {
            return Ok(out(&self.uris, 0));
        }
        if a.starts_with("/usr/bin/df ") {
            return Ok(out(&self.df, 0));
        }
        if a.starts_with("/usr/bin/systemd-inhibit --list") {
            return Ok(out("", 1));
        }
        // flatpak, snap: not installed here.
        Err(io::Error::new(io::ErrorKind::NotFound, cmd.program.clone()))
    }

    fn step(&self, cmd: &Cmd, _log: &RunLog) -> io::Result<Option<i32>> {
        self.record(Kind::Step, cmd);
        let a = cmd.argv();
        for (word, code) in &self.step_fails {
            if a.iter().any(|x| x == word) {
                return Ok(Some(*code));
            }
        }
        Ok(Some(0))
    }

    fn interactive(&self, cmd: &Cmd) -> io::Result<Option<i32>> {
        self.record(Kind::Interactive, cmd);
        Ok(Some(if self.sudo_ok { 0 } else { 1 }))
    }

    fn foreground(&self, cmd: &Cmd, announce: &mut dyn FnMut(bool)) -> io::Result<Option<i32>> {
        announce(self.locked);
        self.record(Kind::Foreground, cmd);
        if let Some((base, name)) = &self.status {
            let a = cmd.argv();
            let i = a
                .iter()
                .position(|x| x == follow::WRAPPER)
                .expect("wrapper")
                + 2;
            for (path, kind) in [(&a[i], "statusfd"), (&a[i + 1], "dpkgfd")] {
                let lines = status_lines(&format!("{name}_{kind}")).expect("capture");
                let p = base.join(path.trim_start_matches('/'));
                std::fs::create_dir_all(p.parent().expect("dir")).expect("mkdir");
                let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
                std::fs::write(p, text).expect("status file");
            }
        }
        if let Some(s) = &self.stop_during_install {
            s.request(Why::Terminate);
        }
        Ok(Some(self.install))
    }
}

/// A fake root: fresh package lists, an empty `/proc/locks`, a normal user.
struct Root {
    dir: TempDir,
    root: SysRoot,
}

fn root(uid: u32) -> Root {
    let dir = TempDir::new("run").expect("tmp");
    let p = dir.path();
    std::fs::create_dir_all(p.join("var/lib/apt/lists")).expect("mkdir");
    std::fs::write(
        p.join("var/lib/apt/lists/deb.debian.org_debian_dists_sid_InRelease"),
        "x",
    )
    .expect("lists");
    std::fs::create_dir_all(p.join("proc/self")).expect("mkdir");
    std::fs::write(
        p.join("proc/self/status"),
        format!("Name:\tdebian-update\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .expect("status");
    std::fs::create_dir_all(p.join("proc/sys/kernel")).expect("mkdir");
    std::fs::write(p.join("proc/sys/kernel/osrelease"), "6.17.7+deb14-amd64\n").expect("osrelease");
    std::fs::create_dir_all(p.join("boot")).expect("boot");
    std::fs::write(p.join("proc/locks"), "").expect("locks");
    let root = SysRoot::at(p);
    Root { dir, root }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn open_gate() -> Gate {
    Gate {
        group: Group::UpdateRun,
        open: true,
        by_drill: true,
        drill: Drill::Read {
            entries: vec![Entry {
                group: Group::UpdateRun,
                until: Day(i64::MAX),
            }],
            ignored_lines: 0,
        },
    }
}

fn closed_gate() -> Gate {
    Gate {
        group: Group::UpdateRun,
        open: false,
        by_drill: false,
        drill: Drill::Missing,
    }
}

struct Outcome {
    code: i32,
    events: Vec<Event>,
}

fn go(r: &Root, fake: &Fake, input: &mut Scripted, gate: Gate, stop: Stop) -> Outcome {
    let fs = FakeSystem::new();
    let g = guard::start_for_test(Role::Cli, &fs);
    let mut sink = RecordingSink::new();
    let code = {
        let mut ctx = Ctx {
            root: &r.root,
            exec: fake,
            input,
            sink: &mut sink,
            guard: &g,
            log: RunLog::at(r.dir.path().join("cache/update-run.log")),
            gate,
            now: now(),
            stop,
            lock_paths: vec![r.dir.path().join("run.lock")],
            sudo_prompt: "[sudo] password for %p: ".into(),
        };
        run::run(&mut ctx)
    };
    Outcome {
        code,
        events: sink.events,
    }
}

fn steps(events: &[Event]) -> Vec<Step> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::StepStarted { step, .. } => Some(step.clone()),
            _ => None,
        })
        .collect()
}

fn end(events: &[Event]) -> End {
    match events.last() {
        Some(Event::RunFinished(s)) => s.end.clone(),
        other => panic!("no RunFinished at the end: {other:?}"),
    }
}

fn plan_rows(events: &[Event]) -> Vec<(Part, usize)> {
    events
        .iter()
        .find_map(|e| match e {
            Event::PlanShown(p) => Some(p.rows.iter().map(|r| (r.part, r.count)).collect()),
            _ => None,
        })
        .expect("a plan")
}

const AUDIT_AS_ROOT: &str = "/usr/bin/sudo -n -- /usr/bin/env LC_ALL=C /usr/bin/dpkg --audit";
const NEEDRESTART_AS_ROOT: &str =
    "/usr/bin/sudo -n -- /usr/bin/env LC_ALL=C /usr/sbin/needrestart -b";

const APT_FILE: &str = "/run/debian-update/apt-status.1-2";
const DPKG_FILE: &str = "/run/debian-update/dpkg-status.1-2";

/// The install after sudo (and systemd-inhibit): the status wrapper, then apt.
const INSTALL_TAIL: &[&str] = &[
    "/bin/sh",
    "-c",
    follow::WRAPPER,
    "sh",
    APT_FILE,
    DPKG_FILE,
    "/usr/bin/env",
    "NEEDRESTART_SUSPEND=1",
    "APT_LISTBUGS_FRONTEND=none",
    "APT_LISTCHANGES_FRONTEND=none",
    "/usr/bin/apt-get",
    "-q",
    "-y",
    "-o",
    "Dpkg::Use-Pty=0",
    "-o",
    "APT::Status-Fd=3",
    "-o",
    "APT::Keep-Fds::=4",
    "-o",
    "DPkg::Options::=--status-fd=4",
    "--no-download",
    "upgrade",
    "--with-new-pkgs",
];

/// `sudo -n --` and [`INSTALL_TAIL`].
fn install_argv() -> Vec<String> {
    [SUDO, "-n", "--"]
        .iter()
        .chain(INSTALL_TAIL)
        .map(|s| (*s).to_owned())
        .collect()
}

/// `argv` with the run's own status file names as in [`install_argv`] (they carry pid and time).
fn generic(argv: &[String]) -> Vec<String> {
    argv.iter()
        .map(|a| {
            if a.starts_with("/run/debian-update/apt-status.") {
                APT_FILE.to_owned()
            } else if a.starts_with("/run/debian-update/dpkg-status.") {
                DPKG_FILE.to_owned()
            } else {
                a.clone()
            }
        })
        .collect()
}

fn files() -> StatusFiles {
    StatusFiles::of_run(1, 2)
}

#[test]
fn a_closed_gate_shows_the_plan_and_changes_nothing() {
    let r = root(1000);
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, closed_gate(), Stop::new());
    assert_eq!(res.code, exit::OK);
    let plan = res
        .events
        .iter()
        .find_map(|e| match e {
            Event::PlanShown(p) => Some(p.clone()),
            _ => None,
        })
        .expect("plan");
    assert_eq!(plan.rows[0].part, Part::Apt);
    assert_eq!(plan.rows[0].count, 7);
    assert_eq!(plan.switched_off, [Part::Apt]);
    assert_eq!(end(&res.events), End::NothingChanged);
    assert!(fake.root_calls().is_empty(), "{:?}", fake.calls());
    assert!(
        !fake.calls().iter().any(|(k, _)| *k != Kind::Query),
        "only queries: {:?}",
        fake.calls()
    );
    assert_eq!(input.reads, 0, "no question with the gate closed");
    assert!(
        !res.events
            .iter()
            .any(|e| matches!(e, Event::QuestionAsked(_)))
    );
}

/// D86: what apt and dpkg wrote to their status files during a clean install comes out as progress
/// and package actions while apt runs, ends at 100 %, and asks nothing of the terminal.
#[test]
fn the_status_files_become_progress_during_the_install() {
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.status = Some((r.dir.path().to_path_buf(), "upgrade"));
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    let handed = res
        .events
        .iter()
        .position(|e| matches!(e, Event::Handover { .. }))
        .expect("handover");
    let pct: Vec<u8> = res
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Progress {
                phase: Phase::Install,
                percent,
            } => Some(*percent),
            _ => None,
        })
        .collect();
    assert!(pct.len() > 2, "{pct:?}");
    assert!(pct.windows(2).all(|w| w[0] < w[1]), "never back: {pct:?}");
    assert_eq!(pct.last(), Some(&100));
    let acts = res
        .events
        .iter()
        .filter(|e| matches!(e, Event::PackageAction { .. }))
        .count();
    assert!(acts >= 7, "one per package at least: {acts}");
    let first = res
        .events
        .iter()
        .position(|e| matches!(e, Event::Progress { .. } | Event::PackageAction { .. }))
        .expect("progress");
    assert!(first > handed);
    assert!(
        !res.events
            .iter()
            .any(|e| matches!(e, Event::QuestionAsked(Question::Conffile { .. })))
    );
    assert!(
        !res.events
            .iter()
            .any(|e| matches!(e, Event::Warning { .. }))
    );
}

/// D86: a package whose postinst failed is said after apt is done (never inside dpkg's lines),
/// before the step fails, and the install phase does not claim 100 %.
#[test]
fn a_failed_package_is_said_after_apt_and_before_the_step_fails() {
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.status = Some((r.dir.path().to_path_buf(), "fail"));
    fake.install = 100;
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    let at = |f: &dyn Fn(&Event) -> bool| res.events.iter().position(f).expect("event");
    let warn = at(&|e| {
        matches!(
            e,
            Event::Warning {
                warning: Warning::PackageFailed { package, .. },
                ..
            } if package == "dufail"
        )
    });
    let handed = at(&|e| matches!(e, Event::Handover { .. }));
    let failed = at(&|e| matches!(e, Event::StepFailed { .. }));
    let last_live = res
        .events
        .iter()
        .rposition(|e| matches!(e, Event::Progress { .. } | Event::PackageAction { .. }))
        .expect("live");
    assert!(
        handed < last_live && last_live < warn && warn < failed,
        "{:#?}",
        res.events
    );
    assert!(!res.events.contains(&Event::Progress {
        phase: Phase::Install,
        percent: 100
    }));
}

#[test]
fn a_full_run_downloads_first_then_installs_in_the_foreground() {
    let r = root(1000);
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    assert_eq!(end(&res.events), End::Completed);
    assert!(res.events.contains(&Event::Note {
        step: None,
        note: Note::DrillOpen
    }));
    assert_eq!(plan_rows(&res.events), [(Part::Apt, 7)]);
    assert_eq!(
        steps(&res.events),
        [
            Step::ListBugs,
            Step::Download {
                packages: 7,
                bytes: Some(1_581_364)
            },
            Step::Apt { packages: 7 },
            Step::NeedRestart,
            Step::Reboot,
        ]
    );
    // D16a: apt-listbugs is not installed in the fake (its line is taken back), and no downloaded
    // .deb is in the fake root, so apt-listchanges has nothing to read. needrestart is not
    // installed, and /boot is empty so no reboot is needed.
    for (s, why) in [
        (Step::ListBugs, SkipReason::NotInstalled),
        (Step::ListChanges, SkipReason::NothingToDo),
        (Step::NeedRestart, SkipReason::NotInstalled),
        (Step::Reboot, SkipReason::NothingToDo),
    ] {
        assert!(
            res.events.iter().any(|e| matches!(e,
                Event::StepSkipped { step, reason, .. } if *step == s && *reason == why)),
            "{s:?}"
        );
    }
    // The handover comes after the install's StepStarted and before its StepDone.
    let i = |pred: &dyn Fn(&Event) -> bool| res.events.iter().position(pred).expect("event");
    let started = i(&|e| {
        matches!(
            e,
            Event::StepStarted {
                step: Step::Apt { .. },
                ..
            }
        )
    });
    let apt_id = match res.events[started] {
        Event::StepStarted { id, .. } => id,
        _ => unreachable!(),
    };
    let handed = i(&|e| matches!(e, Event::Handover { locked: true, .. }));
    let done = i(&|e| matches!(e, Event::StepDone { id } if *id == apt_id));
    assert!(started < handed && handed < done, "{:#?}", res.events);

    let calls = fake.calls();
    let kinds: Vec<&Kind> = calls
        .iter()
        .filter(|(k, _)| *k != Kind::Query)
        .map(|(k, _)| k)
        .collect();
    assert_eq!(kinds, [&Kind::Interactive, &Kind::Step, &Kind::Foreground]);
    let root = fake.root_calls();
    assert_eq!(root[0][..2], [SUDO, "-v"]);
    assert_eq!(
        root[1],
        [
            SUDO,
            "-n",
            "--",
            "/usr/bin/apt-get",
            "-q",
            "-y",
            "-o",
            "Dpkg::Use-Pty=0",
            "--download-only",
            "upgrade",
            "--with-new-pkgs"
        ]
    );
    assert_eq!(
        generic(&root[2]),
        install_argv(),
        "no --force-confold, no NEEDRESTART_MODE"
    );
    // The order of the queries around the root steps: simulate again after the download, and
    // dpkg --audit after the install.
    let pos = |needle: &str| {
        calls
            .iter()
            .rposition(|(_, a)| a.join(" ").starts_with(needle))
            .expect(needle)
    };
    assert!(
        pos("/usr/bin/apt-get -s")
            > pos("/usr/bin/sudo -n -- /usr/bin/apt-get -q -y -o Dpkg::Use-Pty=0 --download-only")
    );
    assert!(pos(AUDIT_AS_ROOT) > pos("/usr/bin/sudo -n -- /bin/sh -c"));
    assert_eq!(root[3].join(" "), AUDIT_AS_ROOT);
}

#[test]
fn held_packages_are_a_row_and_do_not_make_the_run_incomplete() {
    let r = root(1000);
    let fake = Fake::new(SID_CONTAINER_HELD);
    let mut input = Scripted::typing(&[""]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK);
    assert_eq!(plan_rows(&res.events), [(Part::Apt, 5), (Part::Held, 2)]);
    assert_eq!(end(&res.events), End::Completed);
    assert!(steps(&res.events).contains(&Step::Apt { packages: 5 }));
}

#[test]
fn no_terminal_or_no_means_nothing_changed() {
    for mut input in [
        Scripted::none(),
        Scripted::typing(&["n"]),
        Scripted::default(),
    ] {
        let r = root(1000);
        let fake = Fake::new(SID_CONTAINER);
        let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
        assert_eq!(res.code, exit::NO_CONSENT);
        assert_eq!(end(&res.events), End::NothingChanged);
        assert!(fake.root_calls().is_empty());
    }
}

#[test]
fn choose_asks_per_part() {
    let r = root(1000);
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["c", "n"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NO_CONSENT);
    assert!(res.events.contains(&Event::QuestionAnswered {
        question: Question::Continue,
        answer: Answer::Choose
    }));
    assert!(
        res.events
            .contains(&Event::QuestionAsked(Question::Part(Part::Apt)))
    );
    assert!(fake.root_calls().is_empty());
}

#[test]
fn root_is_refused_in_one_sentence() {
    let r = root(0);
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::ERROR);
    assert!(res.events.contains(&Event::Warning {
        step: None,
        warning: Warning::RunAsRoot
    }));
    assert!(
        fake.calls().is_empty(),
        "not even a query: {:?}",
        fake.calls()
    );
}

#[test]
fn an_interrupted_dpkg_run_is_refused_before_sudo() {
    let r = root(1000);
    std::fs::create_dir_all(r.dir.path().join("var/lib/dpkg/updates")).expect("mkdir");
    std::fs::write(r.dir.path().join("var/lib/dpkg/updates/0001"), "").expect("journal");
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NOT_COMPLETE);
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepFailed {
            why: Failure::DpkgInterrupted,
            ..
        }
    )));
    assert!(fake.root_calls().is_empty(), "no sudo, no repair");
}

#[test]
fn a_held_lock_names_its_holder() {
    let r = root(1000);
    let p = r.dir.path();
    std::fs::create_dir_all(p.join("var/lib/dpkg")).expect("mkdir");
    let lock = p.join("var/lib/dpkg/lock-frontend");
    std::fs::write(&lock, "").expect("lock");
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).expect("meta"));
    std::fs::write(
        p.join("proc/locks"),
        format!("1: POSIX  ADVISORY  WRITE 4242 00:2a:{ino} 0 EOF\n"),
    )
    .expect("locks");
    std::fs::create_dir_all(p.join("proc/4242")).expect("mkdir");
    std::fs::write(p.join("proc/4242/comm"), "unattended-upgr\n").expect("comm");
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert!(res.events.iter().any(|e| matches!(e,
        Event::StepFailed { why: Failure::LockBusy { holder: Some(h) }, .. } if h == "unattended-upgr (pid 4242)")));
    assert!(fake.root_calls().is_empty());
}

#[test]
fn a_low_battery_is_refused() {
    let r = root(1000);
    let ps = r.dir.path().join("sys/class/power_supply");
    std::fs::create_dir_all(ps.join("BAT0")).expect("mkdir");
    std::fs::write(ps.join("BAT0/type"), "Battery\n").expect("w");
    std::fs::write(ps.join("BAT0/capacity"), "12\n").expect("w");
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepFailed {
            why: Failure::OnBattery { percent: 12 },
            ..
        }
    )));
    assert!(fake.root_calls().is_empty());
}

#[test]
fn a_full_disk_stops_before_the_download() {
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.df = "Avail Mounted on\n1000 /\n1000 /\n".into();
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NOT_COMPLETE);
    assert!(res.events.iter().any(|e| matches!(e,
        Event::StepFailed { why: Failure::NoSpace { path, free: 1000, .. }, .. } if path == Path::new("/var/cache/apt/archives"))));
    // sudo -v only: no download, no install.
    assert_eq!(fake.root_calls().len(), 1);
}

#[test]
fn a_changed_plan_after_the_download_installs_nothing() {
    let r = root(1000);
    let fake = Fake::new(SID_CONTAINER).then_sim(sim(SID_CONTAINER_HELD));
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NOT_COMPLETE);
    assert!(res.events.contains(&Event::Warning {
        step: None,
        warning: Warning::PlanChanged
    }));
    assert!(!fake.calls().iter().any(|(k, _)| *k == Kind::Foreground));
}

#[test]
fn old_lists_are_refreshed_and_a_changed_plan_is_asked_again() {
    let r = root(1000);
    let lists = r.dir.path().join("var/lib/apt/lists");
    std::fs::remove_file(lists.join("deb.debian.org_debian_dists_sid_InRelease")).expect("rm");
    // After `apt-get update` the plan is different (two packages held now).
    let fake = Fake::new(SID_CONTAINER).then_sim(sim(SID_CONTAINER_HELD));
    let mut input = Scripted::typing(&["y", "n"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NO_CONSENT, "{:#?}", res.events);
    assert_eq!(steps(&res.events), [Step::Check]);
    assert!(res.events.contains(&Event::Note {
        step: None,
        note: Note::PlanRefreshed
    }));
    let plans = res
        .events
        .iter()
        .filter(|e| matches!(e, Event::PlanShown(_)))
        .count();
    assert_eq!(plans, 2);
    assert_eq!(end(&res.events), End::NothingChanged);
    let root = fake.root_calls();
    assert_eq!(root.len(), 2, "sudo -v and apt-get update only: {root:?}");
    assert_eq!(root[1][3..], ["/usr/bin/apt-get", "-q", "update"]);
}

#[test]
fn a_failed_install_points_at_apts_own_messages_and_audit_problems_win() {
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.install = 100;
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NOT_COMPLETE);
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepFailed {
            why: Failure::AptFailed,
            ..
        }
    )));

    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.install = 100;
    fake.audit = (
        "The following packages are only half configured:\n bash\n".into(),
        1,
    );
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepFailed {
            why: Failure::DpkgAudit,
            ..
        }
    )));
}

#[test]
fn a_failed_sudo_changes_nothing() {
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.sudo_ok = false;
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NOT_COMPLETE);
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepFailed {
            why: Failure::AuthFailed,
            ..
        }
    )));
    assert_eq!(fake.root_calls().len(), 1, "sudo -v only");
}

#[test]
fn a_failed_download_installs_nothing() {
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.step_fails = vec![("--download-only".into(), 100)];
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NOT_COMPLETE);
    assert!(!fake.calls().iter().any(|(k, _)| *k == Kind::Foreground));
    assert!(matches!(end(&res.events), End::NotComplete { .. }));
}

#[test]
fn a_stop_while_dpkg_runs_lets_it_finish_and_skips_the_rest() {
    let r = root(1000);
    let stop = Stop::new();
    let mut fake = Fake::new(SID_CONTAINER);
    fake.stop_during_install = Some(stop.clone());
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), stop);
    assert_eq!(res.code, exit::STOPPED);
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::Note {
            note: Note::DpkgFinishing {
                signal: Signal::Terminate
            },
            ..
        }
    )));
    assert!(matches!(
        end(&res.events),
        End::Stopped {
            signal: Signal::Terminate,
            ..
        }
    ));
}

#[test]
fn an_up_to_date_system_asks_nothing() {
    let r = root(1000);
    let fake = Fake {
        sims: RefCell::new(VecDeque::from([out(
            "Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
            0,
        )])),
        ..Fake::new(SID_CONTAINER)
    };
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK);
    assert_eq!(end(&res.events), End::Completed);
    assert_eq!(input.reads, 0);
    assert!(fake.root_calls().is_empty());
}

#[test]
fn a_broken_simulation_is_one_failed_line() {
    let r = root(1000);
    let fake = Fake {
        sims: RefCell::new(VecDeque::from([Output {
            code: Some(100),
            stderr: b"E: Could not open lock file\n".to_vec(),
            ..Output::default()
        }])),
        ..Fake::new(SID_CONTAINER)
    };
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::ERROR);
    assert_eq!(steps(&res.events), [Step::Check]);
    assert!(fake.root_calls().is_empty());
}

#[test]
fn the_install_command_carries_d16a_and_the_inhibitor() {
    let c = run::install_cmd(&run::ACTION, true, &files());
    let want: Vec<String> = [
        SUDO,
        "-n",
        "--",
        "/usr/bin/systemd-inhibit",
        "--what=sleep:shutdown",
        "--who=debian-update",
        "--why=Installing updates (dpkg)",
        "--mode=block",
    ]
    .iter()
    .chain(INSTALL_TAIL)
    .map(|s| (*s).to_owned())
    .collect();
    assert_eq!(c.argv(), want);
    assert_eq!(c.timeout, None, "dpkg is never killed halfway");
    assert_eq!(
        run::install_cmd(&run::ACTION, false, &files()).argv(),
        install_argv()
    );
    let all: Vec<String> = [
        run::refresh_cmd(),
        run::download_cmd(&run::ACTION),
        run::install_cmd(&run::ACTION, true, &files()),
        run::flatpak_cmd("org.mozilla.firefox//stable"),
        run::snap_cmd("firefox"),
    ]
    .iter()
    .flat_map(|c| c.argv())
    .collect();
    for bad in [
        "--force-confold",
        "--force-confnew",
        "--force-confdef",
        "NEEDRESTART_MODE=a",
    ] {
        assert!(!all.iter().any(|a| a.contains(bad)), "{bad}");
    }
    let _ = PathBuf::new();
}

#[test]
fn needrestart_lists_services_keeps_session_units_out_and_restarts_chosen() {
    let nr_out = "\
NEEDRESTART-VER: 3.11
NEEDRESTART-KSTA: 1
NEEDRESTART-SVC: cups.service
NEEDRESTART-SVC: sddm.service
NEEDRESTART-SVC: ssh.service
";
    // Pick "2" -> restarts only ssh.service.
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.needrestart = Some(out(nr_out, 0));
    let mut input = Scripted::typing(&["y", "2"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    assert!(res.events.contains(&Event::ServicesListed {
        services: vec!["cups.service".into(), "ssh.service".into()],
        kept: vec!["sddm.service".into()],
    }));
    assert!(steps(&res.events).contains(&Step::RestartServices { count: 1 }));
    let restarts: Vec<Vec<String>> = fake
        .root_calls()
        .into_iter()
        .filter(|a| a.contains(&run::SYSTEMCTL.to_owned()))
        .collect();
    assert_eq!(
        restarts,
        vec![vec![
            SUDO.to_owned(),
            "-n".to_owned(),
            "--".to_owned(),
            run::SYSTEMCTL.to_owned(),
            "restart".to_owned(),
            "--".to_owned(),
            "ssh.service".to_owned(),
        ]]
    );

    // Pick "0" -> restarts cups.service and ssh.service, never sddm.service.
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.needrestart = Some(out(nr_out, 0));
    let mut input = Scripted::typing(&["y", "0"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK);
    assert!(steps(&res.events).contains(&Step::RestartServices { count: 2 }));
    let restarts: Vec<Vec<String>> = fake
        .root_calls()
        .into_iter()
        .filter(|a| a.contains(&run::SYSTEMCTL.to_owned()))
        .collect();
    assert_eq!(
        restarts,
        vec![vec![
            SUDO.to_owned(),
            "-n".to_owned(),
            "--".to_owned(),
            run::SYSTEMCTL.to_owned(),
            "restart".to_owned(),
            "--".to_owned(),
            "cups.service".to_owned(),
            "ssh.service".to_owned(),
        ]]
    );
}

#[test]
fn needrestart_bad_choice_restarts_nothing_and_says_so() {
    let r = root(1000);
    let mut fake = Fake::new(SID_CONTAINER);
    fake.needrestart = Some(out(
        "NEEDRESTART-VER: 3.11\nNEEDRESTART-KSTA: 1\nNEEDRESTART-SVC: cups.service\nNEEDRESTART-SVC: ssh.service\n",
        0,
    ));
    let mut input = Scripted::typing(&["y", "99"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    assert!(res.events.contains(&Event::QuestionAnswered {
        question: Question::Services { count: 2 },
        answer: Answer::Choice(vec![]),
    }));
    assert!(res.events.contains(&Event::Note {
        step: None,
        note: Note::ServicesBadChoice,
    }));
    assert!(
        !steps(&res.events)
            .iter()
            .any(|s| matches!(s, Step::RestartServices { .. }))
    );
    assert!(
        !fake
            .root_calls()
            .iter()
            .any(|a| a.contains(&run::SYSTEMCTL.to_owned()))
    );
}

#[test]
fn needrestart_is_skipped_when_reboot_is_advised_anyway() {
    let r = root(1000);
    std::fs::write(r.dir.path().join("boot/vmlinuz-6.17.7+deb14-amd64"), "").expect("w");
    std::fs::write(r.dir.path().join("boot/vmlinuz-6.17.8+deb14-amd64"), "").expect("w");
    let mut fake = Fake::new(SID_CONTAINER);
    fake.needrestart = Some(out(
        "NEEDRESTART-VER: 3.11\nNEEDRESTART-KSTA: 3\nNEEDRESTART-SVC: cups.service\n",
        0,
    ));
    let mut input = Scripted::typing(&["y", ""]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepSkipped {
            step: Step::NeedRestart,
            reason: SkipReason::NothingToDo,
            ..
        }
    )));
    assert!(
        !res.events
            .iter()
            .any(|e| matches!(e, Event::ServicesListed { .. }))
    );
    assert!(
        !res.events
            .iter()
            .any(|e| matches!(e, Event::QuestionAsked(Question::Services { .. })))
    );
    assert!(
        res.events
            .contains(&Event::RestartAdvice(RestartWhy::Kernel {
                newest: "6.17.8+deb14-amd64".into(),
                running: "6.17.7+deb14-amd64".into(),
            }))
    );
}

#[test]
fn reboot_default_is_no_and_yes_runs_sudo_reboot() {
    let setup = || {
        let r = root(1000);
        std::fs::write(r.dir.path().join("boot/vmlinuz-6.17.7+deb14-amd64"), "").expect("w");
        std::fs::write(r.dir.path().join("boot/vmlinuz-6.17.8+deb14-amd64"), "").expect("w");
        (r, Fake::new(SID_CONTAINER))
    };

    // Enter (default) means No: no sudo reboot.
    let (r, fake) = setup();
    let mut input = Scripted::typing(&["y", ""]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK);
    assert!(res.events.contains(&Event::QuestionAnswered {
        question: Question::Restart,
        answer: Answer::No,
    }));
    assert!(
        !fake
            .root_calls()
            .iter()
            .any(|a| a.contains(&run::REBOOT.to_owned()))
    );

    // Yes runs sudo reboot after RunFinished.
    let (r, fake) = setup();
    let mut input = Scripted::typing(&["y", "y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK);
    assert!(res.events.contains(&Event::QuestionAnswered {
        question: Question::Restart,
        answer: Answer::Yes,
    }));
    assert_eq!(end(&res.events), End::Completed);
    assert_eq!(
        fake.root_calls().last().map(Vec::as_slice),
        Some(
            [SUDO, "-n", "--", run::REBOOT]
                .map(str::to_owned)
                .as_slice()
        )
    );

    // When sudo reboot fails, emit Warning::RestartFailed and return exit::NOT_COMPLETE (20).
    let (r, mut fake) = setup();
    fake.step_fails = vec![(run::REBOOT.into(), 1)];
    let mut input = Scripted::typing(&["y", "y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::NOT_COMPLETE);
    assert!(res.events.contains(&Event::Warning {
        step: None,
        warning: Warning::RestartFailed,
    }));
}

#[test]
fn reboot_unknown_warns_when_kernel_state_is_unreadable() {
    let r = root(1000);
    std::fs::remove_file(r.dir.path().join("proc/sys/kernel/osrelease")).expect("rm");
    let fake = Fake::new(SID_CONTAINER);
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepSkipped {
            step: Step::Reboot,
            reason: SkipReason::Unchecked,
            ..
        }
    )));
    assert!(res.events.contains(&Event::Warning {
        step: None,
        warning: Warning::RebootUnknown,
    }));
    assert!(!res.events.iter().any(|e| matches!(
        e,
        Event::RestartAdvice(_) | Event::QuestionAsked(Question::Restart)
    )));
}

#[test]
fn session_package_upgrade_advises_logout_without_reboot() {
    let sim_text = "\
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  kwin-wayland
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst kwin-wayland [6.3.0-1] (6.3.1-1 Debian:unstable [amd64])
Conf kwin-wayland (6.3.1-1 Debian:unstable [amd64])
";
    let r = root(1000);
    let fake = Fake {
        sims: RefCell::new(VecDeque::from([out(sim_text, 0)])),
        ..Fake::new(SID_CONTAINER)
    };
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    assert!(res.events.iter().any(|e| matches!(
        e,
        Event::StepSkipped {
            step: Step::Reboot,
            reason: SkipReason::NothingToDo,
            ..
        }
    )));
    assert!(res.events.contains(&Event::Note {
        step: None,
        note: Note::Logout,
    }));
    assert!(!res.events.iter().any(|e| matches!(
        e,
        Event::RestartAdvice(_) | Event::QuestionAsked(Question::Restart)
    )));
}

#[test]
fn needrestart_sessions_surfaces_open_user_apps_with_deleted_libs() {
    let r = root(1000);
    let p = r.dir.path();
    let app_pid = if std::process::id() == 4242 {
        4243
    } else {
        4242
    };
    let other_pid = app_pid + 1;
    let shell_pid = app_pid + 2;
    let deleted = "7f000000-7f001000 r-xp 00000000 08:01 123 /usr/lib/libfoo.so.1 (deleted)\n";
    for (pid, uid, comm) in [
        (app_pid, 1000, "firefox"),
        (other_pid, 1001, "chromium"),
        (shell_pid, 1000, "bash"),
    ] {
        let d = p.join(format!("proc/{pid}"));
        std::fs::create_dir_all(&d).expect("mkdir");
        std::fs::write(
            d.join("status"),
            format!("Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .expect("status");
        std::fs::write(d.join("comm"), format!("{comm}\n")).expect("comm");
        std::fs::write(d.join("maps"), deleted).expect("maps");
    }

    let mut fake = Fake::new(SID_CONTAINER);
    fake.needrestart = Some(out(
        "NEEDRESTART-VER: 3.11\nNEEDRESTART-KSTA: 1\nNEEDRESTART-SESS: user@1000.service\n",
        0,
    ));
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());
    assert_eq!(res.code, exit::OK, "{:#?}", res.events);
    assert!(res.events.contains(&Event::Note {
        step: None,
        note: Note::AppsRestart {
            apps: vec!["firefox".into()],
        },
    }));
}

#[test]
fn drift_refusal_blocks_root_install_when_approved_plan_changes() {
    let initial_sim = "\
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  bash
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst bash [5.3-4] (5.3-4+b1 Debian:unstable [amd64])
Conf bash (5.3-4+b1 Debian:unstable [amd64])
";
    let drifted_sim = "\
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  bash
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst bash [5.3-4] (5.3-5 Debian:unstable [amd64])
Conf bash (5.3-5 Debian:unstable [amd64])
";
    let r = root(1000);
    let fake = Fake {
        sims: RefCell::new(VecDeque::from([out(initial_sim, 0), out(drifted_sim, 0)])),
        ..Fake::new(SID_CONTAINER)
    };
    let mut input = Scripted::typing(&["y"]);
    let res = go(&r, &fake, &mut input, open_gate(), Stop::new());

    assert_eq!(res.code, exit::NOT_COMPLETE, "{:#?}", res.events);
    assert!(res.events.contains(&Event::Warning {
        step: None,
        warning: Warning::PlanChanged,
    }));
    assert!(
        !fake.calls().iter().any(|(k, _)| *k == Kind::Foreground),
        "install must never run after plan drift"
    );
    assert!(
        !fake
            .root_calls()
            .iter()
            .any(|a| a.join(" ") == AUDIT_AS_ROOT || a.join(" ") == NEEDRESTART_AS_ROOT),
        "post-install root checks must not run after drift refusal"
    );
}

#[test]
fn hyprland_lifeline_guard_refuses_protected_removal_before_sudo() {
    let installed_list = "\
hyprland\t0.50.0-1\tamd64\tii \thyprland
hyprlock\t0.8.0-1\tamd64\tii \thyprlock
noctalia\t5.3.0-1~norse1\tamd64\tii \tnoctalia
xdg-desktop-portal-hyprland\t1.3.9-1\tamd64\tii \txdg-desktop-portal-hyprland
hyprpolkitagent\t0.1.2-1\tamd64\tii \thyprpolkitagent
kitty\t0.40.0-1\tamd64\tii \tkitty
";

    for pkg in [
        "noctalia",
        "xdg-desktop-portal-hyprland",
        "hyprpolkitagent",
        "kitty",
    ] {
        let sim_text = format!(
            "\
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be REMOVED:
  {pkg}
0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.
Remv {pkg} [1.0-1]
"
        );
        let r = root(1000);
        let mut fake = Fake {
            sims: RefCell::new(VecDeque::from([out(&sim_text, 0)])),
            ..Fake::new(SID_CONTAINER)
        };
        fake.installed = Some(installed_list.to_owned());
        let mut input = Scripted::typing(&["y"]);
        let res = go(&r, &fake, &mut input, open_gate(), Stop::new());

        assert_eq!(res.code, exit::NOT_COMPLETE, "pkg={pkg}, {:#?}", res.events);
        assert!(
            fake.root_calls().is_empty(),
            "pkg={pkg}: no sudo or root command may run when Hyprland lifeline guard blocks: {:?}",
            fake.root_calls()
        );
        assert_eq!(
            input.reads, 0,
            "pkg={pkg}: refused before prompting for consent"
        );
        assert!(
            res.events.iter().any(|e| matches!(
                e,
                Event::PlanShown(plan) if plan.rows.iter().any(|row| {
                    row.part == Part::Apt
                        && row
                            .detail
                            .as_deref()
                            .is_some_and(|d| d.contains("Hyprland lifeline guard"))
                })
            )),
            "pkg={pkg}: plan must show Hyprland lifeline guard detail: {:#?}",
            res.events
        );
        assert!(
            res.events
                .iter()
                .any(|e| matches!(e, Event::StepFailed { .. })),
            "pkg={pkg}: step failure event expected"
        );

        let log_text = std::fs::read_to_string(r.dir.path().join("cache/update-run.log"))
            .expect("run log written");
        assert!(
            log_text.contains("Lifeline guard:"),
            "pkg={pkg}: log should record lifeline violation: {log_text}"
        );
        assert!(
            log_text.contains("wait one run"),
            "pkg={pkg}: log should record wait-one-run advice: {log_text}"
        );
    }
}
