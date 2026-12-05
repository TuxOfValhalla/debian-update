//! Golden output of whole runs: events in, the exact terminal text out (`docs/terminal-design.md`
//! §2). The typed answers are not the renderer's (the terminal echoes them), so the tests write
//! them into the same buffer, where a terminal would show them.

use debian_update_cli::ui::{Renderer, TermCaps};
use debian_update_core::progress::{
    Answer, Bug, ConffileAnswer, DebconfKind, DebconfPriority, DebconfQuestion, End, Event,
    Failure, Note, Part, Phase, PkgAction, Plan, PlanRow, Question, RecordingSink, RestartWhy,
    Signal, Sink, SkipReason, Step, StepId, Summary, Warning,
};
use debian_update_i18n::I18n;
use std::cell::RefCell;
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;

/// A writer the test can read back and type into.
#[derive(Clone, Default)]
struct Screen(Rc<RefCell<Vec<u8>>>);

impl Write for Screen {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Screen {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.borrow()).into_owned()
    }
}

/// One step of a scripted run: an event, the user typing, or a clock tick.
enum Do {
    E(Event),
    Type(&'static str),
    Tick(usize),
}

fn run(caps: TermCaps, lang: &str, script: &[Do]) -> String {
    let screen = Screen::default();
    {
        let mut r = Renderer::new(screen.clone(), caps, I18n::new(lang))
            .with_home(Some(PathBuf::from("/home/user")));
        for d in script {
            match d {
                Do::E(e) => r.event(e),
                Do::Type(t) => screen.0.borrow_mut().extend_from_slice(t.as_bytes()),
                Do::Tick(n) => (0..*n).for_each(|_| r.tick()),
            }
        }
    }
    screen.text()
}

/// The text as the eye sees it: no colour codes, taken-back lines gone.
fn strip(t: &str) -> String {
    let mut out = String::new();
    let mut it = t.chars();
    while let Some(c) = it.next() {
        match c {
            '\x1b' => {
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            '\r' => {
                let start = out.rfind('\n').map_or(0, |i| i + 1);
                out.truncate(start);
            }
            _ => out.push(c),
        }
    }
    out
}

fn id(n: u32) -> StepId {
    StepId(n)
}

fn start(n: u32, step: Step) -> Do {
    Do::E(Event::StepStarted { id: id(n), step })
}

fn done(n: u32) -> Do {
    Do::E(Event::StepDone { id: id(n) })
}

fn ask(q: Question) -> Do {
    Do::E(Event::QuestionAsked(q))
}

fn answer(q: Question, a: Answer) -> Do {
    Do::E(Event::QuestionAnswered {
        question: q,
        answer: a,
    })
}

fn finish(end: End) -> Do {
    Do::E(Event::RunFinished(Summary {
        end,
        done: 0,
        failed: 0,
        skipped: 0,
    }))
}

fn row(part: Part, count: usize, detail: Option<&str>) -> PlanRow {
    PlanRow {
        part,
        count,
        detail: detail.map(str::to_owned),
    }
}

fn log() -> PathBuf {
    PathBuf::from("/home/user/.cache/debian-update/update-run.log")
}

/// A full run where everything works: plan, news, APT, Flatpak, an AppImage, needrestart, advice.
fn success() -> Vec<Do> {
    vec![
        Do::E(Event::RunStarted),
        Do::E(Event::PlanShown(Plan {
            rows: vec![
                row(Part::Apt, 7, None),
                row(Part::Kernel, 1, Some("6.17.8+deb14-amd64")),
                row(Part::Held, 2, None),
                row(Part::Flatpak, 1, None),
                row(Part::AppImage, 1, None),
            ],
            switched_off: vec![],
        })),
        ask(Question::Continue),
        Do::Type("y\n"),
        answer(Question::Continue, Answer::Yes),
        start(1, Step::ListBugs),
        Do::Tick(2),
        Do::E(Event::StepSkipped {
            id: id(1),
            step: Step::ListBugs,
            reason: SkipReason::NothingToDo,
        }),
        start(
            2,
            Step::Download {
                packages: 7,
                bytes: Some(54_525_952),
            },
        ),
        Do::E(Event::StepProgress {
            id: id(2),
            done: 3,
            total: Some(7),
        }),
        Do::Tick(3),
        done(2),
        start(3, Step::ListChanges),
        Do::E(Event::NewsShown {
            package: "apt".into(),
            lines: vec![
                "apt (3.3.9) unstable; urgency=medium".into(),
                "".into(),
                "  * The solver now explains kept-back packages.".into(),
            ],
        }),
        done(3),
        start(4, Step::Apt { packages: 7 }),
        Do::Tick(5),
        done(4),
        start(
            5,
            Step::Flatpak {
                refname: "org.mozilla.firefox//stable".into(),
            },
        ),
        done(5),
        start(
            6,
            Step::AppImage {
                name: "CurseForge".into(),
            },
        ),
        done(6),
        start(7, Step::NeedRestart),
        Do::E(Event::ServicesListed {
            services: vec![
                "cups.service".into(),
                "polkit.service".into(),
                "ssh.service".into(),
            ],
            kept: vec!["gdm.service".into()],
        }),
        done(7),
        ask(Question::Services { count: 3 }),
        Do::Type("\n"),
        answer(Question::Services { count: 3 }, Answer::Choice(vec![])),
        start(8, Step::Reboot),
        Do::E(Event::RestartAdvice(RestartWhy::Kernel {
            newest: "6.17.8+deb14-amd64".into(),
            running: "6.17.7+deb14-amd64".into(),
        })),
        done(8),
        ask(Question::Restart),
        Do::Type("\n"),
        answer(Question::Restart, Answer::No),
        finish(End::Completed),
    ]
}

const SUCCESS: &str = "\
Full System Update

Plan
  APT               7   packages
  Kernel            1   6.17.8+deb14-amd64
  Held back         2
  Flatpak           1
  AppImages         1

Continue? [Y/n/c] (c = choose each part) y
Downloading 7 packages (52 MiB)... OK
Reading the news of the new packages (apt-listchanges)... OK
News from apt:
  apt (3.3.9) unstable; urgency=medium

    * The solver now explains kept-back packages.
Installing 7 packages (APT)... OK
Updating Flatpak org.mozilla.firefox//stable... OK
Updating AppImage CurseForge... OK
Looking for services that need a restart (needrestart)... OK
These services need to be restarted:
  1  cups.service    3  ssh.service
  2  polkit.service
Not in 0 = all, because restarting them ends the desktop session: gdm.service.
Restart them? 1-3, a list like 1,3, or 0 for all (Enter = none): \n\
Checking whether a restart is needed... OK
Norse RustGuard: restart to start using the new kernel. The newest kernel (6.17.8+deb14-amd64) is installed but 6.17.7+deb14-amd64 is running.
Restart now? [y/N] (Enter = no) \n\n\
All updates are completed
";

#[test]
fn a_successful_run() {
    assert_eq!(run(TermCaps::plain(), "en", &success()), SUCCESS);
}

#[test]
fn a_successful_run_looks_the_same_on_a_colour_terminal() {
    let raw = run(TermCaps::terminal(120), "en", &success());
    assert!(raw.contains("\x1b[38;2;"), "colour expected");
    // Animated work lines end without a space before OK and grow with the ticks.
    let seen = strip(&raw);
    assert!(
        seen.contains("Downloading 7 packages (52 MiB)......OK\n"),
        "{seen}"
    );
    assert!(seen.contains("Installing 7 packages (APT)........OK\n"));
    // The quiet apt-listbugs line was taken back.
    assert!(!seen.contains("apt-listbugs"), "{seen}");
    assert_eq!(
        seen.replace("........OK", "... OK")
            .replace("......OK", "... OK")
            .replace("...OK", "... OK"),
        SUCCESS
    );
}

#[test]
fn a_failed_step_gets_one_sentence_and_the_run_is_not_complete() {
    let script = vec![
        Do::E(Event::RunStarted),
        Do::E(Event::PlanShown(Plan {
            rows: vec![row(Part::Apt, 3, None), row(Part::Flatpak, 1, None)],
            switched_off: vec![],
        })),
        ask(Question::Continue),
        Do::Type("\n"),
        answer(Question::Continue, Answer::Yes),
        start(1, Step::Apt { packages: 3 }),
        // Comes while the line is open: written after the line and its sentence.
        Do::E(Event::Warning {
            step: Some(id(1)),
            warning: Warning::DpkgInterrupted,
        }),
        Do::E(Event::StepFailed {
            id: id(1),
            why: Failure::Log { path: log() },
        }),
        start(
            2,
            Step::Flatpak {
                refname: "org.kde.Platform//6.9".into(),
            },
        ),
        done(2),
        finish(End::NotComplete { log: log() }),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Full System Update

Plan
  APT               3   packages
  Flatpak           1

Continue? [Y/n/c] (c = choose each part) \n\
Installing 3 packages (APT)... FAILED
This step did not finish. Nothing more was done here; the details are in ~/.cache/debian-update/update-run.log.
An earlier dpkg run was interrupted, so nothing was installed; run `sudo dpkg --configure -a` first.
Updating Flatpak org.kde.Platform//6.9... OK

Some steps did not finish, so the update is not complete; what failed stays waiting for the next run. Details: ~/.cache/debian-update/update-run.log.
"
    );
}

#[test]
fn skipped_parts_are_quiet_except_a_closed_gate() {
    let script = vec![
        Do::E(Event::RunStarted),
        Do::E(Event::PlanShown(Plan {
            rows: vec![
                row(Part::Apt, 2, None),
                row(Part::Flatpak, 1, None),
                row(Part::Snap, 1, None),
            ],
            switched_off: vec![Part::AppImage],
        })),
        ask(Question::Continue),
        Do::Type("c\n"),
        answer(Question::Continue, Answer::Choose),
        ask(Question::Part(Part::Apt)),
        Do::Type("\n"),
        answer(Question::Part(Part::Apt), Answer::Yes),
        ask(Question::Part(Part::Flatpak)),
        Do::Type("n\n"),
        answer(Question::Part(Part::Flatpak), Answer::No),
        start(1, Step::Apt { packages: 2 }),
        done(1),
        Do::E(Event::StepSkipped {
            id: id(2),
            step: Step::Flatpak {
                refname: "org.gimp.GIMP//stable".into(),
            },
            reason: SkipReason::Declined,
        }),
        start(
            3,
            Step::Snap {
                name: "core22".into(),
            },
        ),
        Do::E(Event::StepSkipped {
            id: id(3),
            step: Step::Snap {
                name: "core22".into(),
            },
            reason: SkipReason::NotInstalled,
        }),
        Do::E(Event::StepSkipped {
            id: id(4),
            step: Step::AppImage {
                name: "Obsidian".into(),
            },
            reason: SkipReason::GateClosed,
        }),
        Do::E(Event::Note {
            step: None,
            note: Note::AppImageWaiting {
                name: "Krita".into(),
            },
        }),
        start(5, Step::Reboot),
        Do::E(Event::StepSkipped {
            id: id(5),
            step: Step::Reboot,
            reason: SkipReason::NothingToDo,
        }),
        finish(End::Completed),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Full System Update

Plan
  APT               2   packages
  Flatpak           1
  Snap              1
Switched off in this version, so left out: AppImages.

Continue? [Y/n/c] (c = choose each part) c
You will be asked for each part.
Update APT? [Y/n] \n\
Update Flatpak? [Y/n] n
Installing 2 packages (APT)... OK
Updating AppImage Obsidian: switched off in this version, so nothing was changed.
AppImage Krita could not be verified, so it waits in Debian Power Tools.

All updates are completed
"
    );
}

#[test]
fn a_narrow_terminal_never_wraps_a_work_line() {
    let caps = TermCaps {
        width: 34,
        colour: true,
        tty: true,
    };
    let script = vec![
        start(1, Step::Apt { packages: 12 }),
        Do::Tick(50),
        done(1),
        start(
            2,
            Step::Snap {
                name: "firefox".into(),
            },
        ),
        Do::Tick(50),
        Do::E(Event::StepFailed {
            id: id(2),
            why: Failure::LockBusy {
                holder: Some("snapd (pid 812)".into()),
            },
        }),
    ];
    let seen = strip(&run(caps, "en", &script));
    assert_eq!(
        seen,
        "\
Installing 12 packages (APT)...OK
Updating Snap firefox.......FAILED
snapd (pid 812) is using apt or dpkg, so nothing was changed; try again when it is finished.
"
    );
    for l in seen.lines().take(2) {
        assert!(l.chars().count() <= 34, "{l:?}");
    }
}

#[test]
fn no_colour_means_plain_lines_even_on_a_terminal() {
    let caps = TermCaps {
        width: 120,
        colour: false,
        tty: true,
    };
    let out = run(caps, "en", &success());
    assert!(!out.contains('\x1b'), "{out:?}");
    assert!(!out.contains('\r'), "{out:?}");
    assert_eq!(out, SUCCESS);
}

#[test]
fn no_answer_means_nothing_changed() {
    let script = vec![
        Do::E(Event::RunStarted),
        Do::E(Event::PlanShown(Plan {
            rows: vec![row(Part::Apt, 4, None)],
            switched_off: vec![],
        })),
        ask(Question::Continue),
        answer(Question::Continue, Answer::NoAnswer),
        finish(End::NothingChanged),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Full System Update

Plan
  APT               4   packages

Continue? [Y/n/c] (c = choose each part) \n\
Nothing was changed.
"
    );
}

#[test]
fn an_up_to_date_system_says_almost_nothing() {
    let script = vec![
        Do::E(Event::RunStarted),
        start(1, Step::Check),
        done(1),
        Do::E(Event::PlanShown(Plan::default())),
        finish(End::Completed),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "Full System Update\n\nChecking for updates... OK\n\nAll updates are completed\n"
    );
}

#[test]
fn ctrl_c_while_dpkg_runs_finishes_dpkg_first() {
    let script = vec![
        start(1, Step::Apt { packages: 5 }),
        Do::E(Event::Note {
            step: Some(id(1)),
            note: Note::DpkgFinishing {
                signal: Signal::Interrupt,
            },
        }),
        done(1),
        Do::E(Event::StepSkipped {
            id: id(2),
            step: Step::Flatpak {
                refname: "org.gimp.GIMP//stable".into(),
            },
            reason: SkipReason::Stopped,
        }),
        finish(End::Stopped {
            signal: Signal::Interrupt,
            log: log(),
        }),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Installing 5 packages (APT)... OK
Ctrl-C: dpkg finishes what it has started first; the steps after it are skipped.

Stopped by Ctrl-C; the steps that had not started were skipped. Details: ~/.cache/debian-update/update-run.log.
"
    );
}

#[test]
fn release_critical_bugs_are_listed_after_their_line() {
    let script = vec![
        start(1, Step::ListBugs),
        Do::E(Event::BugsFound(vec![Bug {
            package: "mesa".into(),
            number: 1_101_234,
            title: "GPU hang on resume \u{1F4A5}".into(),
        }])),
        done(1),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Looking for release-critical bugs (apt-listbugs)... OK
Release-critical bugs in the new packages:
  #1101234 mesa: GPU hang on resume
"
    );
}

#[test]
fn the_same_events_give_the_same_bytes() {
    let mut rec = RecordingSink::new();
    for d in success() {
        if let Do::E(e) = d {
            rec.event(&e);
        }
    }
    for caps in [
        TermCaps::plain(),
        TermCaps::terminal(80),
        TermCaps::terminal(30),
    ] {
        let render = || {
            let screen = Screen::default();
            {
                let mut r = Renderer::new(screen.clone(), caps, I18n::new("en"));
                rec.replay(&mut r);
            }
            screen.text()
        };
        let a = render();
        assert!(!a.is_empty());
        assert_eq!(a, render(), "{caps:?}");
    }
}

#[test]
fn norwegian_runs_use_the_catalog() {
    let script = vec![
        Do::E(Event::RunStarted),
        start(1, Step::Apt { packages: 3 }),
        done(1),
        finish(End::Completed),
    ];
    assert_eq!(
        run(TermCaps::plain(), "nb", &script),
        "Full systemoppdatering\n\nInstallerer 3 pakker (APT)... OK\n\nAlle oppdateringer er fullført\n"
    );
    assert_eq!(
        run(TermCaps::plain(), "nn", &script),
        "Full systemoppdatering\n\nInstallerer 3 pakkar (APT)... OK\n\nAlle oppdateringar er fullførte\n"
    );
}

#[test]
fn no_emoji_and_no_basic_ansi_reach_the_screen() {
    let out = run(TermCaps::terminal(100), "en", &success());
    for c in out.chars() {
        let u = u32::from(c);
        assert!(!(0x1F000..=0x1FAFF).contains(&u), "{c:?}");
    }
    for bad in ["\x1b[1;3", "\x1b[0;3", "\x1b[9", "\x1b[1m"] {
        assert!(!out.contains(bad), "{bad:?}");
    }
}

/// What dpkg itself prints at a conffile question (dpkg 1.23.12, the D15 drill), as the terminal
/// shows it while apt has it.
const DPKG_ASKS: &str = "\
Setting up dutest (2) ...

Configuration file '/etc/dutest.conf'
 ==> Modified (by you or by a script) since installation.
 ==> Package distributor has shipped an updated version.
   What would you like to do about it ?  Your options are:
    Y or I  : install the package maintainer's version
    N or O  : keep your currently-installed version
      D     : show the differences between the versions
      Z     : start a shell to examine the situation
 The default action is to keep your current version.
*** dutest.conf (Y/I/N/O/D/Z) [default=N] ? N
";

/// T-1 (`docs/terminal-design.md` §3): apt and dpkg get the terminal on lines of their own, and the
/// step's end is a whole line after them.
#[test]
fn dpkg_gets_the_terminal_on_lines_of_its_own() {
    let script = vec![
        start(1, Step::Apt { packages: 7 }),
        Do::E(Event::Handover {
            id: id(1),
            locked: true,
        }),
        Do::Type(DPKG_ASKS),
        done(1),
    ];
    let expected = format!(
        "\
Installing 7 packages (APT)...
apt and dpkg now use the terminal: answer Debian's own questions here; Ctrl-C waits until dpkg is finished.
{DPKG_ASKS}Installing 7 packages (APT)... OK
"
    );
    assert_eq!(run(TermCaps::plain(), "en", &script), expected);

    // On a colour terminal the dots stop where the line was closed; no dot, no `\r` and no
    // erase-line is written while dpkg has the terminal, so its question is never overwritten.
    let script = vec![
        start(1, Step::Apt { packages: 7 }),
        Do::Tick(2),
        Do::E(Event::Handover {
            id: id(1),
            locked: true,
        }),
        Do::Type(DPKG_ASKS),
        Do::Tick(5),
        done(1),
    ];
    let raw = run(TermCaps::terminal(80), "en", &script);
    let at = raw.find("Setting up dutest").expect("dpkg's text");
    let after = &raw[at + DPKG_ASKS.len()..];
    assert!(
        !after.starts_with('.'),
        "no dot after dpkg's text: {after:?}"
    );
    assert!(!raw.contains('\r'), "nothing taken back: {raw:?}");
    assert_eq!(
        strip(&raw),
        format!(
            "\
Installing 7 packages (APT).....
apt and dpkg now use the terminal: answer Debian's own questions here; Ctrl-C waits until dpkg is finished.
{DPKG_ASKS}Installing 7 packages (APT)... OK
"
        )
    );
}

#[test]
fn a_failed_install_after_the_handover_points_at_apts_messages() {
    let script = vec![
        Do::E(Event::RunStarted),
        start(1, Step::Apt { packages: 2 }),
        Do::E(Event::Handover {
            id: id(1),
            locked: false,
        }),
        Do::Type("E: Sub-process /usr/bin/dpkg returned an error code (1)\n"),
        Do::E(Event::StepFailed {
            id: id(1),
            why: Failure::AptFailed,
        }),
        finish(End::NotComplete { log: log() }),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Full System Update

Installing 2 packages (APT)...
apt and dpkg now use the terminal: answer Debian's own questions here.
E: Sub-process /usr/bin/dpkg returned an error code (1)
Installing 2 packages (APT)... FAILED
apt-get did not finish; its own messages are above, and nothing more was done here.

Some steps did not finish, so the update is not complete; what failed stays waiting for the next run. Details: ~/.cache/debian-update/update-run.log.
"
    );
}

#[test]
fn a_closed_gate_shows_the_plan_and_one_sentence() {
    let script = vec![
        Do::E(Event::RunStarted),
        Do::E(Event::PlanShown(Plan {
            rows: vec![row(Part::Apt, 7, None)],
            switched_off: vec![Part::Apt],
        })),
        finish(End::NothingChanged),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Full System Update

Plan
  APT               7   packages
Switched off in this version, so left out: APT.

Nothing was changed.
"
    );
}

#[test]
fn the_new_sentences_of_d16() {
    let script = vec![
        Do::E(Event::Note {
            step: None,
            note: Note::DrillOpen,
        }),
        start(
            1,
            Step::Download {
                packages: 7,
                bytes: Some(1_700_000),
            },
        ),
        Do::E(Event::StepFailed {
            id: id(1),
            why: Failure::NoSpace {
                path: PathBuf::from("/var/cache/apt/archives"),
                free: 1000,
                need: 69_000_000,
            },
        }),
        start(2, Step::Apt { packages: 7 }),
        Do::E(Event::StepFailed {
            id: id(2),
            why: Failure::OnBattery { percent: 12 },
        }),
        Do::E(Event::Warning {
            step: None,
            warning: Warning::PlanChanged,
        }),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Drill mode: installing updates is switched on for testing.
Downloading 7 packages (1.6 MiB)... FAILED
There is not enough free space in /var/cache/apt/archives (1000 B free, 66 MiB needed), so nothing was changed; make room and try again.
Installing 7 packages (APT)... FAILED
The battery is at 12%, so nothing was installed; plug in the charger and try again.
The updates changed while they were downloaded, so nothing was installed; start the update again.
"
    );
}

// ---- D85: Debian's own questions, the percentage and dpkg's work, as the terminal shows them ----

fn conffile_q() -> Question {
    Question::Conffile {
        path: PathBuf::from("/etc/dutest.conf"),
        new_path: Some(PathBuf::from("/etc/dutest.conf.dpkg-new")),
        package: Some("dutest".into()),
        user_edited: true,
        dist_edited: true,
    }
}

fn debconf_q(default: Option<&str>) -> Question {
    Question::Debconf(Box::new(DebconfQuestion {
        template: "dctest/colour".into(),
        kind: DebconfKind::Select,
        priority: DebconfPriority::High,
        description: "Which colour should dctest use?".into(),
        extended: "dctest is a test package.\nIt asks two questions.".into(),
        choices: vec!["red".into(), "green".into(), "blue".into()],
        default: default.map(str::to_owned),
    }))
}

#[test]
fn conffile_questions_and_their_answers() {
    let backup = PathBuf::from("/var/backups/debian-update/dutest.conf");
    let script = vec![
        start(1, Step::Apt { packages: 1 }),
        Do::E(Event::Handover {
            id: id(1),
            locked: true,
        }),
        ask(conffile_q()),
        Do::Type("n\n"),
        answer(conffile_q(), Answer::Conffile(ConffileAnswer::Keep)),
        ask(conffile_q()),
        Do::Type("y\n"),
        answer(
            conffile_q(),
            Answer::Conffile(ConffileAnswer::Replace {
                backup: Some(backup),
            }),
        ),
        ask(conffile_q()),
        answer(
            conffile_q(),
            Answer::Conffile(ConffileAnswer::Replace { backup: None }),
        ),
        ask(conffile_q()),
        answer(conffile_q(), Answer::Default),
        done(1),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Installing 1 package (APT)...
apt and dpkg now use the terminal: answer Debian's own questions here; Ctrl-C waits until dpkg is finished.
Keep your own version of /etc/dutest.conf? Debian has a new one. [Y/n] n
Your version of /etc/dutest.conf was kept. Debian's new one is beside it as /etc/dutest.conf.dpkg-dist.
Keep your own version of /etc/dutest.conf? Debian has a new one. [Y/n] y
Debian's new /etc/dutest.conf is in place. A copy of yours is in /var/backups/debian-update/dutest.conf.
Keep your own version of /etc/dutest.conf? Debian has a new one. [Y/n] Debian's new /etc/dutest.conf is in place. Yours is beside it as /etc/dutest.conf.dpkg-old.
Keep your own version of /etc/dutest.conf? Debian has a new one. [Y/n] \n\
Nobody was there to answer, so your own version of /etc/dutest.conf was kept.
Installing 1 package (APT)... OK
"
    );
}

#[test]
fn debconf_questions_show_debians_text_and_the_default() {
    let script = vec![
        ask(debconf_q(Some("green"))),
        answer(debconf_q(Some("green")), Answer::Default),
        ask(debconf_q(None)),
        answer(debconf_q(None), Answer::Default),
        ask(debconf_q(Some("green"))),
        Do::Type("blue\n"),
        answer(debconf_q(Some("green")), Answer::Value("blue".into())),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Debian asks: Which colour should dctest use? (recommended: green) \n\
Nobody was there to answer, so Debian's recommended answer was used: green.
Debian asks: Which colour should dctest use? \n\
Nobody was there to answer, so Debian's own default was used.
Debian asks: Which colour should dctest use? (recommended: green) blue
"
    );
    assert_eq!(
        run(TermCaps::plain(), "nb", &script[..2]),
        "\
Debian spør: Which colour should dctest use? (anbefalt: green) \n\
Ingen var der for å svare, så Debians anbefalte svar ble brukt: green.
"
    );
}

#[test]
fn progress_and_dpkgs_work_leave_the_work_line_alone() {
    let mut script = vec![start(1, Step::Apt { packages: 7 })];
    for (percent, package, action) in [
        (12, "bash", PkgAction::Upgrade),
        (40, "bash", PkgAction::Configure),
        (97, "man-db", PkgAction::Trigger),
    ] {
        script.push(Do::E(Event::Progress {
            phase: Phase::Install,
            percent,
        }));
        script.push(Do::E(Event::PackageAction {
            package: package.into(),
            action,
        }));
        script.push(Do::Tick(1));
    }
    script.push(done(1));
    assert_eq!(
        strip(&run(TermCaps::terminal(80), "en", &script)),
        "Installing 7 packages (APT)......OK\n"
    );
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "Installing 7 packages (APT)... OK\n"
    );
}

#[test]
fn package_failures_and_disc_requests_are_one_sentence() {
    let script = vec![
        start(1, Step::Apt { packages: 1 }),
        Do::E(Event::Warning {
            step: Some(id(1)),
            warning: Warning::PackageFailed {
                package: "dufail".into(),
                message: "installed dufail package postinst maintainer script subprocess failed with exit status 1".into(),
            },
        }),
        Do::E(Event::Warning {
            step: Some(id(1)),
            warning: Warning::MediaChange {
                medium: "Debian 13 DVD 1".into(),
            },
        }),
        Do::E(Event::StepFailed {
            id: id(1),
            why: Failure::AptFailed,
        }),
    ];
    let out = run(TermCaps::plain(), "en", &script);
    assert!(
        out.contains("\ndufail could not be set up: installed dufail package postinst maintainer script subprocess failed with exit status 1\n"),
        "{out}"
    );
    assert!(
        out.ends_with("apt asks for the disc \"Debian 13 DVD 1\". debian-update does not change discs, so this part stops here.\n"),
        "{out}"
    );
}

#[test]
fn every_phase_and_action_has_a_text_in_en_nb_and_nn() {
    for lang in ["en", "nb", "nn"] {
        let r = Renderer::new(Vec::new(), TermCaps::plain(), I18n::new(lang));
        let mut seen = std::collections::BTreeSet::new();
        for p in Phase::ALL {
            let t = r.phase_text(p);
            assert!(!t.is_empty() && !t.starts_with("EVT_"), "{lang}: {t}");
            assert!(seen.insert(t), "{lang}: two phases read {t:?}");
            assert!(r.progress_text(p, 42).contains("42"), "{lang}");
        }
        for a in [
            PkgAction::Install,
            PkgAction::Upgrade,
            PkgAction::Configure,
            PkgAction::Trigger,
            PkgAction::Remove,
            PkgAction::Purge,
            PkgAction::Other("disappear".into()),
        ] {
            let t = r.action_text("bash", &a);
            assert!(t.contains("bash") && !t.contains('{'), "{lang}: {t}");
        }
    }
    let en = Renderer::new(Vec::new(), TermCaps::plain(), I18n::new("en"));
    assert_eq!(
        en.progress_text(Phase::Install, 42),
        "Installing: 42 % of the whole update"
    );
    assert_eq!(
        en.action_text("man-db", &PkgAction::Trigger),
        "Finishing up after man-db"
    );
    let nb = Renderer::new(Vec::new(), TermCaps::plain(), I18n::new("nb"));
    assert_eq!(
        nb.action_text("bash", &PkgAction::Configure),
        "Setter opp bash"
    );
}

#[test]
fn d18_and_d19_new_sentences_render_and_clean_app_names() {
    let script = vec![
        start(1, Step::RestartServices { count: 1 }),
        done(1),
        start(2, Step::RestartServices { count: 3 }),
        done(2),
        Do::E(Event::Note {
            step: None,
            note: Note::ServicesBadChoice,
        }),
        Do::E(Event::Note {
            step: None,
            note: Note::AppsRestart {
                apps: vec!["fire\u{1F525}fox".into(), "thunderbird\x1b[31m".into()],
            },
        }),
        Do::E(Event::Warning {
            step: None,
            warning: Warning::RestartFailed,
        }),
    ];
    assert_eq!(
        run(TermCaps::plain(), "en", &script),
        "\
Restarting 1 service... OK
Restarting 3 services... OK
That answer was not understood, so no service was restarted.
These open apps still use older files; close and reopen them when it suits you: firefox, thunderbird[31m.
Could not restart the system automatically; run `sudo reboot` yourself.
"
    );
}
