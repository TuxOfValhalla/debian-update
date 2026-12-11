//! The update run (D16): APT, Flatpak and Snap, as plain logic. It formats no text: everything the
//! user sees goes out as [`Event`]s to a [`Sink`] (the terminal renderer in `main`, a
//! `RecordingSink` in the tests), and every answer comes in through [`Input`].
//!
//! The order (owner decisions, `docs/PROJECT_PLAN_2.0.md` §4.1, D16, D16a):
//!
//! 1. Refuse to run as root (one sentence): the CLI runs as the user and asks for sudo itself.
//! 2. The plan, as the user: `apt-get -s upgrade` (held and kept-back packages are a row of their
//!    own and are not installed), `flatpak remote-ls --updates`, `snap refresh --list` (only when
//!    snap is installed). With the gate closed ([`gates::UPDATE_RUN_OPEN`], plan §3.4) the plan is
//!    shown with "Switched off in this version" and nothing else happens.
//! 3. `Continue? [Y/n/c]` (`c`: `Update {name}? [Y/n]` per part). No, EOF or no terminal: nothing
//!    changes, exit 31.
//! 4. The run lock, then for APT: the checks before dpkg (an interrupted dpkg run, the apt/dpkg
//!    locks, a laptop on a low battery: one sentence each, nothing changed), then `sudo -v`.
//! 5. When the package lists are older than [`LISTS_MAX_AGE`] (the Fedora port's freshness rule for
//!    its plan; `dnf upgrade --refresh` always refreshes): `apt-get update` as root, simulate again,
//!    and when the plan changed, show the new plan and ask `Continue?` once more.
//! 6. D16a: `apt-listbugs` ([`Run::listbugs`]; skipped quietly when not installed or nothing to show).
//! 7. Free space for the download (`/var/cache/apt/archives`, `/`), then **download first**:
//!    `apt-get --download-only` into the run log. Ctrl-C still works normally here: it stops the
//!    download and the run with "Nothing was changed." (exit 130).
//! 8. **Simulate again**: when what apt would install changed, one sentence and nothing installed.
//! 9. D16a: `apt-listchanges` ([`Run::listchanges`]; skipped quietly when not installed or nothing to show).
//! 10. **Install**: `apt-get -q -y -o Dpkg::Use-Pty=0 --no-download upgrade` (with apt's and
//!     dpkg's status channels on two files in `/run/debian-update`, [`crate::follow`], D86) with
//!     `NEEDRESTART_SUSPEND=1` (needrestart's apt hook `/usr/lib/needrestart/apt-pinvoke` then
//!     prints one line and leaves its marker for D18; never `NEEDRESTART_MODE=a`) and [`HOOK_ENV`]
//!     (apt-listbugs' and apt-listchanges' own apt hooks stay quiet: D16a shows both before), wrapped in
//!     `systemd-inhibit` when logind answers, in the terminal's foreground under the dpkg Ctrl-C lock
//!     ([`Exec::foreground`]). Before apt gets the terminal the open work line is closed
//!     ([`Event::Handover`], T-1), so Debian's own conffile and debconf questions reach the user on
//!     lines of their own (owner decision: keep Debian's questions, no `--force-confold`).
//! 11. `dpkg --audit` after the install step, as root (as the user dpkg refuses after an unfinished
//!     run).
//! 12. One `flatpak update --system` per ref (unprivileged), one `snap refresh` per snap as root.
//! 13. D18: `needrestart -b` as root (when reboot is not already advised): numbered service list
//!     (session-killing units kept out of `0 = all`), `systemctl restart -- <units...>`, and I91
//!     open user apps with deleted libraries.
//! 14. D19: `reboot::assess` (kernel, `needrestart`, NVIDIA, `/run/reboot-required`, core vs
//!     session packages); one `RestartAdvice` or `Logout` note, `Restart now? [y/N]` (default No),
//!     then the final line and (if yes) `sudo -n -- /usr/sbin/reboot`. A held package alone does not
//!     make the run incomplete (T-5).
//!
//! Stop requests (RG-26): before the first change (plan, questions, refresh, download) the signal
//! watcher in `main` quits at once (exit 130, nothing changed). From the install on, a stop is
//! honoured between steps; dpkg is never stopped halfway.

use crate::answer::{self, Consent, Input};
use crate::exec::{Exec, Queries, RunLog, sudo, sudo_validate_cmd};
use crate::follow::{self, StatusFiles};
use debian_update_core::apt::{self, Action, AptCheck, Simulation};
use debian_update_core::dpkg::{self, Audit, LockHolder};
use debian_update_core::engine::{
    self, PostRunConfig, PostRunEmitOptions, PreRootCheckError, PreRunConfig, PreRunVerdict,
};
use debian_update_core::flatpak::{self, FlatpakCheck};
use debian_update_core::gates::{Drill, Gate};
use debian_update_core::guard::{self, Guard, Level};
use debian_update_core::listbugs::{self, BugsCheck};
use debian_update_core::listchanges::{self, NewsCheck};
use debian_update_core::plan::PlanFingerprint;
use debian_update_core::preflight;
use debian_update_core::progress::{
    Answer, End, Event, Failure, Note, Part, Phase, Plan, PlanRow, Question, Signal, Sink,
    SkipReason, Step, StepId, Summary, Warning, Weights,
};
use debian_update_core::runner::{Cmd, CommandRunner, Output};
use debian_update_core::signals::{Stop, Why};
use debian_update_core::snap::{self, SnapCheck};
use debian_update_core::statusfd::Tracker;
use debian_update_core::sysroot::SysRoot;
use debian_update_core::{
    check, gates, kernel,
    needrestart::{self, NeedRestartCheck},
};
use std::fs::File;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Exit codes (the Fedora port's, `docs/terminal-design.md` D-17).
pub mod exit {
    /// Completed, nothing to do, or the gate is closed.
    pub const OK: i32 = 0;
    /// An error stopped the run (also: started as root, an unknown option).
    pub const ERROR: i32 = 1;
    /// Not complete: a line ended FAILED.
    pub const NOT_COMPLETE: i32 = 20;
    /// Refused before any change: no consent.
    pub const NO_CONSENT: i32 = 31;
    /// Refused before any change: another run is going on.
    pub const LOCK_BUSY: i32 = 32;
    /// Stopped by Ctrl-C or SIGTERM (RG-26).
    pub const STOPPED: i32 = debian_update_core::signals::EXIT_STOPPED;
}

/// Package lists older than this are refreshed after `Continue?` (the Fedora port's `MAX_AGE_SECS`
/// for its plan; the hourly checker does not refresh them while `check::APT_UPDATE_OPEN` is closed).
pub const LISTS_MAX_AGE: u64 = 2 * 60 * 60;

/// What the run upgrades. `upgrade` never removes a package; what would need one stays kept back.
pub const ACTION: Action = Action::Upgrade;

const REFRESH_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
const FLATPAK_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const SNAP_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Unprivileged background checker binary (writes `$XDG_CACHE_HOME/debian-update/status.json`).
const CHECK_BIN: &str = "/usr/libexec/debian-update-check";
/// `systemctl` on Debian.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// `reboot` on Debian.
pub const REBOOT: &str = "/usr/sbin/reboot";

fn action_arg(action: &Action) -> Vec<String> {
    // The same words as the simulation (`apt::sim_cmd`), without `-s` and its options.
    let sim = apt::sim_cmd(action);
    sim.args.into_iter().skip(3).collect()
}

/// `apt-get update` (as root through [`sudo`]).
pub fn refresh_cmd() -> Cmd {
    sudo(
        Cmd::new(apt::APT_GET)
            .args(["-q", "update"])
            .timeout(REFRESH_TIMEOUT),
    )
}

/// `apt-get --download-only` of `action` (as root).
pub fn download_cmd(action: &Action) -> Cmd {
    sudo(
        Cmd::new(apt::APT_GET)
            .args(["-q", "-y", "-o", "Dpkg::Use-Pty=0", "--download-only"])
            .args(action_arg(action))
            .timeout(DOWNLOAD_TIMEOUT),
    )
}

/// The environment that keeps apt's `Pre-Install-Pkgs` hooks of apt-listbugs and apt-listchanges
/// quiet during the install. Measured by the D16a agent (sid container, apt 3.3.8): with
/// apt-listbugs installed its hook `10apt-listbugs` blocks `apt-get -y ... install` at "Are you sure
/// you want to install/upgrade the above packages? [Y/n/?/...]" despite `-y`; apt-listchanges'
/// `20listchanges` prints the news again, mails root and writes `/var/lib/apt/listchanges`. With
/// both variables set to `none` neither hook prints, mails or writes, and the install runs. Harmless
/// when the tools are not installed. Always set: D16a shows bugs and news itself, before.
pub const HOOK_ENV: [(&str, &str); 2] = [listbugs::HOOK_ENV, listchanges::HOOK_ENV];

/// The install of `action` (as root, no time limit: dpkg is never killed halfway), with apt's and
/// dpkg's status channels on `files` ([`follow::wrap`], D86). `inhibit`: wrap it in
/// `systemd-inhibit`, outermost inside sudo (logind lets root block sleep without asking).
///
/// `sudo -n -- [systemd-inhibit ...] /bin/sh -c WRAPPER sh APT DPKG env K=V... apt-get -q -y -o
/// Dpkg::Use-Pty=0 -o APT::Status-Fd=3 -o APT::Keep-Fds::=4 -o DPkg::Options::=--status-fd=4
/// --no-download upgrade`
pub fn install_cmd(action: &Action, inhibit: bool, files: &StatusFiles) -> Cmd {
    let mut inner = Cmd::new(crate::exec::ENV)
        .arg("NEEDRESTART_SUSPEND=1")
        .args(HOOK_ENV.iter().map(|(k, v)| format!("{k}={v}")))
        .arg(apt::APT_GET)
        .args(["-q", "-y", "-o", "Dpkg::Use-Pty=0"])
        .args(follow::APT_OPTIONS)
        .arg("--no-download");
    inner.args.extend(action_arg(action));
    let mut c = follow::wrap(inner, files);
    if inhibit {
        c = preflight::inhibited(c, "Installing updates (dpkg)");
    }
    sudo(c)
}

/// `flatpak update` of one ref of the system installation (unprivileged; Flatpak uses its own
/// system-helper / Polkit boundary rather than root `sudo`).
pub fn flatpak_cmd(refname: &str) -> Cmd {
    Cmd::new(flatpak::FLATPAK)
        .args(["update", "--system", "--noninteractive", "-y", refname])
        .timeout(FLATPAK_TIMEOUT)
}

/// `snap refresh` of one snap (as root).
pub fn snap_cmd(name: &str) -> Cmd {
    sudo(
        Cmd::new(snap::SNAP)
            .args(["refresh", name])
            .timeout(SNAP_TIMEOUT),
    )
}

/// Runs `/usr/libexec/debian-update-check --no-refresh` unprivileged so the tray sees the new
/// post-upgrade state immediately without requiring root or Polkit.
pub fn check_service_cmd() -> Cmd {
    Cmd::new(CHECK_BIN)
        .args(["--no-refresh"])
        .timeout(Duration::from_secs(30))
}

/// `systemctl restart -- <units...>` (as root).
pub fn systemctl_restart_cmd(units: &[String]) -> Cmd {
    sudo(
        Cmd::new(SYSTEMCTL)
            .args(["restart", "--"])
            .args(units.iter().cloned())
            .timeout(Duration::from_secs(120)),
    )
}

/// `/usr/sbin/reboot` (as root).
pub fn reboot_cmd() -> Cmd {
    sudo(Cmd::new(REBOOT).timeout(Duration::from_secs(60)))
}

/// A Flatpak ref that is safe on a command line (never an option).
fn safe_ref(r: &str) -> bool {
    !r.is_empty()
        && !r.starts_with('-')
        && r.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

/// A snap name (lower-case letters, digits, `-`; never an option).
fn safe_snap(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('-')
        && n.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The pending work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// The apt simulation.
    pub sim: Simulation,
    /// Selected APT upgrade action (`Action::Upgrade` or RustGuard-verified `Action::FullUpgrade`).
    pub action: Action,
    /// Flatpak refs of the system installation.
    pub flatpak: Vec<String>,
    /// Snaps with a refresh.
    pub snap: Vec<String>,
}

impl Default for Pending {
    fn default() -> Self {
        Self {
            sim: Simulation::default(),
            action: ACTION,
            flatpak: Vec::new(),
            snap: Vec::new(),
        }
    }
}

/// The kernel image packages among the changes (`linux-image-6.17.8+deb14-amd64`, not the
/// `linux-image-amd64` meta package).
fn kernels(sim: &Simulation) -> Vec<&str> {
    sim.changes
        .iter()
        .filter_map(|c| c.name.split(':').next()?.strip_prefix("linux-image-"))
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        .collect()
}

impl Pending {
    /// Something can be installed (held packages alone are not).
    pub fn installable(&self) -> bool {
        !self.sim.changes.is_empty() || !self.flatpak.is_empty() || !self.snap.is_empty()
    }

    /// The plan rows, in the order of `docs/terminal-design.md` §2.2.
    pub fn rows(&self) -> Vec<PlanRow> {
        let mut r = Vec::new();
        let mut push = |part, count, detail: Option<String>| {
            if count > 0 {
                r.push(PlanRow {
                    part,
                    count,
                    detail,
                });
            }
        };
        push(Part::Apt, self.sim.changes.len(), None);
        let k = kernels(&self.sim);
        push(Part::Kernel, k.len(), k.last().map(|s| (*s).to_owned()));
        push(Part::Held, self.sim.kept_back.len(), None);
        push(Part::Flatpak, self.flatpak.len(), None);
        push(Part::Snap, self.snap.len(), None);
        r
    }

    /// The parts with something to do.
    pub fn parts(&self) -> Vec<Part> {
        let mut v = Vec::new();
        if !self.sim.changes.is_empty() {
            v.push(Part::Apt);
        }
        if !self.flatpak.is_empty() {
            v.push(Part::Flatpak);
        }
        if !self.snap.is_empty() {
            v.push(Part::Snap);
        }
        v
    }
}

/// What apt would do, as a comparable list (`name old new`, `-name` for a removal), sorted.
pub fn plan_key(sim: &Simulation) -> Vec<String> {
    let mut v: Vec<String> = sim
        .changes
        .iter()
        .map(|c| format!("{} {} {}", c.name, c.old.as_deref().unwrap_or("-"), c.new))
        .chain(sim.removals.iter().map(|r| format!("-{}", r.name)))
        .collect();
    v.sort();
    v
}

/// The parts the user said yes to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Parts {
    /// APT.
    pub apt: bool,
    /// Flatpak.
    pub flatpak: bool,
    /// Snap.
    pub snap: bool,
}

/// Everything one run needs from outside.
pub struct Ctx<'a> {
    /// Where `/proc`, `/sys` and `/var/lib` are read.
    pub root: &'a SysRoot,
    /// How programs run.
    pub exec: &'a dyn Exec,
    /// Where answers come from.
    pub input: &'a mut dyn Input,
    /// Where the events go.
    pub sink: &'a mut (dyn Sink + Send),
    /// The flight recorder.
    pub guard: &'a Guard,
    /// The run log.
    pub log: RunLog,
    /// The update run's gate for this run.
    pub gate: Gate,
    /// Now, Unix seconds.
    pub now: u64,
    /// Stop requests, shared with the signal watcher.
    pub stop: Stop,
    /// The run lock: the first path that can be opened is used.
    pub lock_paths: Vec<PathBuf>,
    /// The `-p` prompt for `sudo -v` (the renderer's grey).
    pub sudo_prompt: String,
}

/// How the APT part ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    /// Go on with the other parts.
    Next,
    /// The user said no when asked again (after a refresh, or in a D16a step): nothing installed.
    Declined,
}

/// Runs one update. Returns the exit code.
pub fn run(c: &mut Ctx<'_>) -> i32 {
    let code = Run {
        c,
        next: 0,
        sudo: None,
        failed: false,
        changed: false,
        done: 0,
        failed_steps: 0,
        skipped: 0,
        stopped: None,
        installed_sim: None,
        running_modules_before: None,
    }
    .main();
    c.guard.flush();
    code
}

struct Run<'c, 'a> {
    c: &'c mut Ctx<'a>,
    next: u32,
    /// `Some(true)` after a good `sudo -v`, `Some(false)` after a failed one.
    sudo: Option<bool>,
    failed: bool,
    changed: bool,
    done: usize,
    failed_steps: usize,
    skipped: usize,
    stopped: Option<Signal>,
    installed_sim: Option<Simulation>,
    running_modules_before: Option<bool>,
}

impl Run<'_, '_> {
    fn emit(&mut self, e: Event) {
        self.c.sink.event(&e);
    }

    fn rec(&self, lvl: Level, ev: &str, msg: impl Into<String>) {
        guard::record(self.c.guard, lvl, ev, msg);
    }

    fn id(&mut self) -> StepId {
        self.next += 1;
        StepId(self.next)
    }

    fn start(&mut self, step: Step) -> StepId {
        let id = self.id();
        self.emit(Event::StepStarted { id, step });
        id
    }

    fn ok(&mut self, id: StepId) {
        self.done += 1;
        self.emit(Event::StepDone { id });
    }

    fn fail(&mut self, id: StepId, why: Failure) {
        self.failed_steps += 1;
        self.failed = true;
        self.emit(Event::StepFailed { id, why });
    }

    fn skip(&mut self, step: Step, reason: SkipReason) {
        let id = self.id();
        self.skipped += 1;
        self.emit(Event::StepSkipped { id, step, reason });
    }

    fn warn(&mut self, warning: Warning) {
        self.emit(Event::Warning {
            step: None,
            warning,
        });
    }

    fn note(&mut self, note: Note) {
        self.emit(Event::Note { step: None, note });
    }

    fn log_failure(&self) -> Failure {
        Failure::Log {
            path: self.c.log.path().to_path_buf(),
        }
    }

    fn queries(&self) -> Queries<'_> {
        Queries(self.c.exec, &self.c.log)
    }

    /// Asks `q`. No terminal or EOF: `None`.
    fn ask(&mut self, q: Question) -> Option<String> {
        self.emit(Event::QuestionAsked(q.clone()));
        let line = if self.c.input.is_terminal() {
            self.c.input.read_line()
        } else {
            None
        };
        let answer = match (&line, &q) {
            (None, _) => Answer::NoAnswer,
            (Some(l), Question::Continue) => match answer::consent(Some(l)) {
                Consent::All => Answer::Yes,
                Consent::Choose => Answer::Choose,
                Consent::No => Answer::No,
            },
            (Some(l), Question::Restart) => {
                if answer::yes_no(Some(l), false) {
                    Answer::Yes
                } else {
                    Answer::No
                }
            }
            (Some(l), _) => {
                if answer::yes_no(Some(l), true) {
                    Answer::Yes
                } else {
                    Answer::No
                }
            }
        };
        self.emit(Event::QuestionAnswered {
            question: q,
            answer,
        });
        line
    }

    /// Asks which services from `needrestart` to restart. `None` means the answer was not
    /// understood (nothing is restarted and the caller notes it); `Some(vec![])` means none
    /// (Enter, no terminal, or EOF).
    fn ask_services(&mut self, count: usize) -> Option<Vec<usize>> {
        let q = Question::Services { count };
        self.emit(Event::QuestionAsked(q.clone()));
        let line = if self.c.input.is_terminal() {
            self.c.input.read_line()
        } else {
            None
        };
        let (parsed, answer) = match &line {
            None => (Some(Vec::new()), Answer::NoAnswer),
            Some(l) => match answer::pick_services(Some(l), count) {
                Some(v) => (Some(v.clone()), Answer::Choice(v)),
                None => (None, Answer::Choice(Vec::new())),
            },
        };
        self.emit(Event::QuestionAnswered {
            question: q,
            answer,
        });
        parsed
    }

    /// A stop request, if one came (between steps).
    fn stop_request(&mut self) -> Option<Signal> {
        if self.stopped.is_none() {
            let why = self.c.stop.requested()?;
            let sig = match why {
                Why::Interrupt => Signal::Interrupt,
                Why::Terminate => Signal::Terminate,
            };
            self.c.log.note(&format!(
                "== stop requested ({}): no new steps",
                why.label()
            ));
            self.rec(Level::Info, "run.stopped", why.label());
            self.stopped = Some(sig);
        }
        self.stopped
    }

    /// The first change. False when the signal watcher is already quitting (it says the sentence
    /// and exits); the run must then change nothing.
    fn begin(&mut self) -> bool {
        self.c.stop.begin_changes()
    }

    /// `sudo -v`, once per run. After a failure every later root step is skipped.
    fn privileged(&mut self) -> bool {
        if let Some(ok) = self.sudo {
            return ok;
        }
        let cmd = sudo_validate_cmd(&self.c.sudo_prompt);
        self.c.log.note("== sudo -v");
        let ok = matches!(self.c.exec.interactive(&cmd), Ok(Some(0)));
        if ok {
            self.c.exec.keep_sudo_fresh();
        } else {
            let id = self.id();
            self.failed_steps += 1;
            self.failed = true;
            self.emit(Event::StepFailed {
                id,
                why: Failure::AuthFailed,
            });
            self.rec(Level::Error, "auth.failed", "sudo -v failed");
        }
        self.sudo = Some(ok);
        ok
    }

    /// Runs a root step into the run log. True on exit code 0.
    fn step(&self, cmd: &Cmd) -> bool {
        self.c.log.note(&format!("== {}", cmd.argv().join(" ")));
        let r = self.c.exec.step(cmd, &self.c.log);
        self.c.log.note(&format!("== exit {r:?}"));
        matches!(r, Ok(Some(0)))
    }

    fn simulate_dynamic(&mut self) -> Result<(Action, Simulation), String> {
        let resolved = debian_update_core::plan::resolve_dynamic_upgrade_plan(&self.queries());
        if let debian_update_core::plan::SafeFullUpgradeVerdict::Safe { ref reason, .. } =
            resolved.verdict
        {
            self.c.log.note(&format!("== rustguard: {reason}"));
            self.rec(Level::Info, "plan.safe-full-upgrade", reason.clone());
        }
        match resolved.apt {
            AptCheck::Ok(s) => Ok((resolved.action, s)),
            AptCheck::Failed(e) | AptCheck::Unknown(e) => Err(e),
        }
    }

    fn main(&mut self) -> i32 {
        self.emit(Event::RunStarted);
        if preflight::effective_uid(self.c.root) == Some(0) {
            self.warn(Warning::RunAsRoot);
            self.rec(Level::Info, "run.refused", "started as root");
            return self.finish_with(End::NothingChanged, exit::ERROR);
        }
        self.c.log.note(&format!(
            "== debian-update {} run at {}",
            debian_update_core::VERSION,
            self.c.now
        ));
        match &self.c.gate.drill {
            Drill::Ignored(why) => {
                let why = format!("{why:?}");
                self.c.log.note(&format!("== drill file ignored: {why}"));
                self.rec(Level::Warn, "gates.drill-ignored", why);
                self.warn(Warning::DrillIgnored);
            }
            Drill::Read { ignored_lines, .. } if *ignored_lines > 0 => {
                self.c.log.note(&format!(
                    "== drill file: {ignored_lines} lines not honoured"
                ));
            }
            _ => {}
        }
        if self.c.gate.by_drill {
            self.rec(
                Level::Info,
                "gates.drill-open",
                self.c.gate.group.name().to_owned(),
            );
            self.note(Note::DrillOpen);
        }

        let pre_cfg = PreRunConfig {
            allow_network_feeds: false,
            ..PreRunConfig::default()
        };
        let assessment = engine::assess_pre_run(self.c.root, &self.queries(), &pre_cfg);
        for warning in &assessment.warnings {
            self.c.log.note(&format!("== pre-run: {warning}"));
        }

        if assessment.verdict == PreRunVerdict::NeedsRepairFirst {
            self.rec(Level::Warn, "update.apt", "refused: DpkgInterrupted");
            let id = self.start(Step::Apt { packages: 0 });
            self.fail(id, Failure::DpkgInterrupted);
            return self.finish(false);
        }

        if assessment.verdict == PreRunVerdict::LockBusy {
            let holder = format_lock_holder(&assessment.lock_holders);
            let why = Failure::LockBusy { holder };
            self.rec(Level::Warn, "update.apt", format!("refused: {why:?}"));
            let id = self.start(Step::Apt { packages: 0 });
            self.fail(id, why);
            return self.finish(false);
        }

        let Some(sim) = assessment.simulation.clone() else {
            let err = assessment
                .warnings
                .last()
                .cloned()
                .unwrap_or_else(|| "apt-get simulation failed".to_owned());
            self.c.log.note(&format!("== update check failed: {err}"));
            self.rec(Level::Error, "plan.apt", err);
            let id = self.start(Step::Check);
            let why = self.log_failure();
            self.fail(id, why);
            return self.finish_with(
                End::NotComplete {
                    log: self.c.log.path().to_path_buf(),
                },
                exit::ERROR,
            );
        };

        let mut pending = pending_from_assessment(&assessment, sim);
        if let debian_update_core::plan::SafeFullUpgradeVerdict::Safe { ref reason, .. } =
            assessment.safe_full_upgrade
        {
            self.c.log.note(&format!("== rustguard: {reason}"));
            self.rec(Level::Info, "plan.safe-full-upgrade", reason.clone());
        }
        self.rec(
            Level::Info,
            "plan.ready",
            format!(
                "apt {} held {} flatpak {} snap {}",
                pending.sim.changes.len(),
                pending.sim.kept_back.len(),
                pending.flatpak.len(),
                pending.snap.len()
            ),
        );

        let mut plan = engine::build_plan(&assessment);
        if !self.c.gate.open {
            plan.switched_off = pending.parts();
            self.emit(Event::PlanShown(plan));
            self.rec(Level::Info, "gates.closed", "update-run");
            let end = if pending.installable() {
                End::NothingChanged
            } else {
                End::Completed
            };
            return self.finish_with(end, exit::OK);
        }

        self.emit(Event::PlanShown(plan));

        if assessment.verdict == PreRunVerdict::BlockedVeto {
            if !assessment.battery_ok {
                let percent = match preflight::power(self.c.root) {
                    preflight::Power::Battery(Some(p)) => p,
                    _ => 0,
                };
                let why = Failure::OnBattery { percent };
                self.rec(Level::Warn, "update.apt", format!("refused: {why:?}"));
                let id = self.start(Step::Apt {
                    packages: pending.sim.changes.len(),
                });
                self.fail(id, why);
                return self.finish(false);
            }

            if let Some(lifeline) = &assessment.hyprland_lifeline
                && lifeline.blocked
            {
                for violation in &lifeline.violations {
                    self.c.log.note(&format!("== {violation}"));
                }
                if let Some(advice) = &lifeline.advice {
                    self.c.log.note(&format!("== {advice}"));
                }
                self.rec(
                    Level::Hold,
                    "plan.hyprland-lifeline",
                    lifeline.affected_protected.join(", "),
                );
            } else if let Some(eval) = &assessment.plan_eval {
                self.c
                    .log
                    .note(&format!("== plan vetoed: {}", eval.summary));
                self.rec(Level::Hold, "plan.veto", eval.summary.clone());
            }

            let id = self.start(Step::Apt {
                packages: pending.sim.changes.len() + pending.sim.removals.len(),
            });
            let why = self.log_failure();
            self.fail(id, why);
            return self.finish(false);
        }

        if !pending.installable() {
            return self.finish(false);
        }
        let Some(mut parts) = self.consent(&pending) else {
            self.rec(Level::Info, "plan.declined", "no consent");
            return self.finish_with(End::NothingChanged, exit::NO_CONSENT);
        };
        if self.stop_request().is_some() {
            return self.finish_with(End::NothingChanged, exit::STOPPED);
        }
        let Ok(_lock) = take_lock(&self.c.lock_paths) else {
            self.warn(Warning::RunBusy);
            return self.finish_with(End::NothingChanged, exit::LOCK_BUSY);
        };

        self.running_modules_before =
            kernel::running(self.c.root).and_then(|r| kernel::modules_exist(self.c.root, &r));

        let approved_fp = assessment
            .fingerprint
            .unwrap_or_else(|| PlanFingerprint::from_simulation(&pending.sim));

        if parts.apt && self.apt(&mut pending, &mut parts, approved_fp) == Flow::Declined {
            if !self.changed {
                self.rec(Level::Info, "plan.declined", "asked again");
                return self.finish_with(End::NothingChanged, exit::NO_CONSENT);
            }
            parts = Parts::default();
        }
        if parts.flatpak {
            self.flatpak(&pending.flatpak.clone());
        }
        if parts.snap {
            self.snap(&pending.snap.clone());
        }
        let wants_reboot =
            if self.changed && self.stop_request().is_none() && self.sudo == Some(true) {
                self.post_install()
            } else {
                false
            };
        self.finish(wants_reboot)
    }

    /// `Continue? [Y/n/c]`, and with `c` one `[Y/n]` per part.
    fn consent(&mut self, p: &Pending) -> Option<Parts> {
        let all = Parts {
            apt: !p.sim.changes.is_empty(),
            flatpak: !p.flatpak.is_empty(),
            snap: !p.snap.is_empty(),
        };
        let a = self.ask(Question::Continue);
        match answer::consent(a.as_deref()) {
            Consent::All => Some(all),
            Consent::No => None,
            Consent::Choose => {
                let mut chosen = Parts::default();
                if all.apt {
                    chosen.apt = self.yes(Question::Part(Part::Apt));
                }
                if all.flatpak {
                    chosen.flatpak = self.yes(Question::Part(Part::Flatpak));
                }
                if all.snap {
                    chosen.snap = self.yes(Question::Part(Part::Snap));
                }
                (chosen.apt || chosen.flatpak || chosen.snap).then_some(chosen)
            }
        }
    }

    fn yes(&mut self, q: Question) -> bool {
        let a = self.ask(q);
        answer::yes_no(a.as_deref(), true)
    }

    /// The reason dpkg must not start now, if any: an interrupted run, a held lock, a low battery.
    fn before_dpkg(&self) -> Option<Failure> {
        match dpkg::interrupted(self.c.root) {
            Ok(true) => return Some(Failure::DpkgInterrupted),
            Ok(false) => {}
            Err(e) => self
                .c
                .log
                .note(&format!("== cannot read the dpkg journal: {e}")),
        }
        match dpkg::lock_holders(self.c.root) {
            Ok(h) if !h.is_empty() => {
                let holder = h.iter().find_map(|l| match (&l.command, l.pid) {
                    (Some(c), Some(p)) => Some(format!("{c} (pid {p})")),
                    (Some(c), None) => Some(c.clone()),
                    (None, Some(p)) => Some(format!("pid {p}")),
                    (None, None) => None,
                });
                return Some(Failure::LockBusy { holder });
            }
            Ok(_) => {}
            Err(e) => self.c.log.note(&format!("== cannot read /proc/locks: {e}")),
        }
        let power = preflight::power(self.c.root);
        if let preflight::Power::Battery(Some(percent)) = power
            && power.too_low()
        {
            return Some(Failure::OnBattery { percent });
        }
        None
    }

    fn lists_old(&self) -> bool {
        check::lists_ts(self.c.root).is_none_or(|ts| ts.saturating_add(LISTS_MAX_AGE) < self.c.now)
    }

    /// The APT part (steps 4 to 11 of the module text).
    fn apt(
        &mut self,
        p: &mut Pending,
        parts: &mut Parts,
        mut approved_fp: PlanFingerprint,
    ) -> Flow {
        let packages = p.sim.changes.len();
        if let Some(why) = self.before_dpkg() {
            self.rec(Level::Warn, "update.apt", format!("refused: {why:?}"));
            let id = self.start(Step::Apt { packages });
            self.fail(id, why);
            return Flow::Next;
        }
        if !self.privileged() {
            return Flow::Next;
        }

        // 5. Fresh lists.
        if self.lists_old() {
            let id = self.start(Step::Check);
            if !self.step(&refresh_cmd()) {
                let why = self.log_failure();
                self.fail(id, why);
                self.rec(Level::Error, "update.apt", "apt-get update failed");
                return Flow::Next;
            }
            self.ok(id);
            let (refreshed_action, sim) = match self.simulate_dynamic() {
                Ok(pair) => pair,
                Err(e) => {
                    self.c.log.note(&format!("== simulation failed: {e}"));
                    let id = self.start(Step::Apt { packages });
                    let why = self.log_failure();
                    self.fail(id, why);
                    return Flow::Next;
                }
            };
            let refreshed_fp = PlanFingerprint::from_simulation(&sim);
            if refreshed_fp != approved_fp
                || sim.kept_back != p.sim.kept_back
                || refreshed_action != p.action
            {
                p.sim = sim;
                p.action = refreshed_action;
                approved_fp = refreshed_fp;
                self.note(Note::PlanRefreshed);
                self.emit(Event::PlanShown(Plan {
                    rows: p.rows(),
                    switched_off: Vec::new(),
                }));
                if !p.installable() {
                    return Flow::Next;
                }
                match self.consent(p) {
                    Some(again) => *parts = again,
                    None => return Flow::Declined,
                }
                if !parts.apt {
                    return Flow::Next;
                }
            }
        }
        if p.sim.changes.is_empty() {
            return Flow::Next;
        }
        let packages = p.sim.changes.len();

        // 6. D16a.
        let bugs = self.listbugs(&p.sim);
        if !bugs.go_on {
            return Flow::Declined;
        }

        // 7. Room, then the download.
        let (files, bytes) = match preflight::download_size(&self.queries(), &p.action) {
            Ok((n, b)) => (n, Some(b)),
            Err(e) => {
                self.c.log.note(&format!("== download size unknown: {e}"));
                (0, None)
            }
        };
        self.c
            .log
            .note(&format!("== {files} files to download, {bytes:?} bytes"));
        match preflight::space(&self.queries(), bytes.unwrap_or(0)) {
            Ok(Some(need)) => {
                let id = self.start(Step::Download { packages, bytes });
                self.fail(
                    id,
                    Failure::NoSpace {
                        path: need.path,
                        free: need.free,
                        need: need.need,
                    },
                );
                return Flow::Next;
            }
            Ok(None) => {}
            Err(e) => self.c.log.note(&format!("== free space unknown: {e}")),
        }
        let id = self.start(Step::Download { packages, bytes });
        if !self.step(&download_cmd(&p.action)) {
            let why = self.log_failure();
            self.fail(id, why);
            self.rec(Level::Error, "update.apt", "download failed");
            return Flow::Next;
        }
        self.ok(id);

        // 8. Pre-root drift check via shared core engine: must match the approved plan fingerprint.
        match engine::verify_before_root_for_action(&approved_fp, &p.action, &self.queries()) {
            Ok(_) => {}
            Err(PreRootCheckError::PlanDrifted { finding, current }) => {
                self.c.log.note(&format!(
                    "== plan changed after the download: {} ({}); {:?} -> {:?}",
                    finding.summary,
                    finding.detail,
                    plan_key(&p.sim),
                    plan_key(&current)
                ));
                self.failed = true;
                self.warn(Warning::PlanChanged);
                self.rec(Level::Warn, "update.apt", "plan changed");
                return Flow::Next;
            }
            Err(PreRootCheckError::SimulationFailed(e)) => {
                self.c.log.note(&format!("== simulation failed: {e}"));
                let id = self.start(Step::Apt { packages });
                let why = self.log_failure();
                self.fail(id, why);
                return Flow::Next;
            }
        }

        // 9. D16a.
        let news = self.listchanges(&p.sim);
        if !news.go_on {
            return Flow::Declined;
        }

        // 10. Install.
        if let Some(why) = self.before_dpkg() {
            let id = self.start(Step::Apt { packages });
            self.fail(id, why);
            return Flow::Next;
        }
        if !self.begin() {
            // The signal watcher won the race: it says the sentence and exits with 130.
            loop {
                std::thread::park();
            }
        }
        let inhibit = preflight::inhibit_available(&self.queries());
        let files = StatusFiles::of_run(std::process::id(), self.c.now);
        let cmd = install_cmd(&p.action, inhibit, &files);
        let id = self.start(Step::Apt { packages });
        self.c.log.note(&format!("== {}", cmd.argv().join(" ")));
        self.changed = true;
        // T-1: the open work line is closed (and the one sentence said) after the lock was tried and
        // before apt starts, so nothing apt or dpkg prints lands inside it.
        let (r, held, tracker) = self.install(&cmd, id, packages, &files);
        if tracker.unknown_lines() > 0 {
            self.c.log.note(&format!(
                "== {} unknown status lines",
                tracker.unknown_lines()
            ));
        }
        for e in held {
            self.emit(e);
        }
        self.c.log.note(&format!("== exit {r:?}"));

        // 11. dpkg --audit after the install step, as root: as the user dpkg 1.23.12 refuses with
        // "cannot check lock file ... Permission denied" (exit 2) exactly when it matters, after
        // an unfinished run left entries in its journal (sid container, 2026-11-21).
        let audit = dpkg::audit(&AsRoot(self.queries()));
        match (&r, &audit) {
            (Ok(Some(0)), Audit::Clean) => {
                self.ok(id);
                self.rec(Level::Info, "update.apt", format!("{packages} packages"));
                self.installed_sim = Some(p.sim.clone());
            }
            (_, Audit::Problems(text)) => {
                self.c.log.note(&format!("== dpkg --audit:\n{text}"));
                self.fail(id, Failure::DpkgAudit);
                self.rec(Level::Hold, "update.apt", "dpkg --audit reports problems");
            }
            (Ok(Some(0)), Audit::Failed(e)) => {
                self.c.log.note(&format!("== {e}"));
                let why = self.log_failure();
                self.fail(id, why);
            }
            (Ok(_), _) => {
                self.fail(id, Failure::AptFailed);
                self.rec(Level::Hold, "update.apt", format!("apt-get ended {r:?}"));
            }
            (Err(e), _) => {
                self.c.log.note(&format!("== apt-get did not start: {e}"));
                let why = self.log_failure();
                self.fail(id, why);
            }
        }
        if let Some(signal) = self.stop_request() {
            self.emit(Event::Note {
                step: Some(id),
                note: Note::DpkgFinishing { signal },
            });
        }
        Flow::Next
    }

    /// Runs the install in the terminal's foreground while a thread follows apt's and dpkg's status
    /// files (D86). Progress and the package dpkg works on go to the sink as they come (the
    /// terminal shows neither; a window does). A package dpkg failed comes back to be said after
    /// apt is done, so it never lands inside dpkg's own lines. A conffile question goes only to the
    /// run log: dpkg asks it on the terminal itself. After a clean exit the install phase ends at
    /// 100 % (apt stops short of it).
    fn install(
        &mut self,
        cmd: &Cmd,
        id: StepId,
        packages: usize,
        files: &StatusFiles,
    ) -> (std::io::Result<Option<i32>>, Vec<Event>, Tracker) {
        let mut tracker =
            Tracker::new(Weights::for_plan(Some(0), packages, 0, 0, 0, 0)).with_step(id);
        let (apt, dpkg) = (self.c.root.path(&files.apt), self.c.root.path(&files.dpkg));
        let exec = self.c.exec;
        let log = &self.c.log;
        let sink = Mutex::new(&mut *self.c.sink);
        let send = |e: &Event| sink.lock().unwrap_or_else(|p| p.into_inner()).event(e);
        let stop = AtomicBool::new(false);
        let mut held = Vec::new();
        let r = std::thread::scope(|s| {
            let follower = s.spawn(|| {
                let mut held = Vec::new();
                follow::follow(apt, dpkg, &stop, &mut tracker, &mut |e| match e {
                    Event::Progress { .. }
                    | Event::PackageAction { .. }
                    | Event::DownloadSpeed { .. } => send(&e),
                    other => held.push(other),
                });
                held
            });
            let r = exec.foreground(cmd, &mut |locked| send(&Event::Handover { id, locked }));
            stop.store(true, Ordering::Release);
            match follower.join() {
                Ok(h) => held = h,
                Err(_) => log.note("== the status follower stopped"),
            }
            r
        });
        log.note(&format!("== exit {r:?}"));
        if matches!(r, Ok(Some(follow::WRAPPER_FAILED))) {
            log.note(&format!(
                "== could not make the status files in {}",
                follow::STATUS_DIR
            ));
        }
        if matches!(r, Ok(Some(0))) {
            held.extend(tracker.finish(Phase::Install));
        }
        let held = held
            .into_iter()
            .filter(|e| match e {
                Event::QuestionAsked(q) => {
                    log.note(&format!("== dpkg asked: {q:?}"));
                    false
                }
                _ => true,
            })
            .collect();
        (r, held, tracker)
    }

    /// **D16a, `apt-listbugs`, before the download** (as the user, read-only): the RC bugs of the
    /// planned versions. Bugs found: they are shown and `Continue?` is asked again. Not installed:
    /// quiet. No network or another failure: one sentence and the run goes on (never "no bugs").
    fn listbugs(&mut self, sim: &Simulation) -> Extra {
        let pkgs: Vec<(String, String)> = sim
            .changes
            .iter()
            .map(|c| (c.name.clone(), c.new.clone()))
            .collect();
        if pkgs.is_empty() {
            self.skip(Step::ListBugs, SkipReason::NothingToDo);
            return Extra::default();
        }
        let id = self.start(Step::ListBugs);
        let result = listbugs::check(&self.queries(), &pkgs);
        match result {
            BugsCheck::Ok(bugs) if bugs.is_empty() => {
                self.ok(id);
                Extra::default()
            }
            BugsCheck::Ok(bugs) => {
                self.rec(
                    Level::Info,
                    "listbugs.found",
                    format!("{} bugs", bugs.len()),
                );
                self.ok(id);
                self.emit(Event::BugsFound(bugs));
                self.go_on_after_reading()
            }
            BugsCheck::NotInstalled => {
                self.emit(Event::StepSkipped {
                    id,
                    step: Step::ListBugs,
                    reason: SkipReason::NotInstalled,
                });
                self.skipped += 1;
                Extra::default()
            }
            BugsCheck::Failed(why) => {
                self.c.log.note(&format!("== apt-listbugs: {why}"));
                self.emit(Event::StepSkipped {
                    id,
                    step: Step::ListBugs,
                    reason: SkipReason::Unchecked,
                });
                self.skipped += 1;
                Extra::default()
            }
        }
    }

    /// **D16a, `apt-listchanges`, after the download, before the install** (as the user, read-only,
    /// no pager, no mail, no seen-database): NEWS.Debian of the downloaded packages. News found: it is
    /// shown and `Continue?` is asked again.
    fn listchanges(&mut self, sim: &Simulation) -> Extra {
        let debs: Vec<PathBuf> = sim
            .changes
            .iter()
            .filter(|c| c.old.is_some())
            .map(|c| PathBuf::from(format!("/var/cache/apt/archives/{}", deb_file_name(c))))
            .filter(|p| self.c.root.path(p).is_file())
            .collect();
        if debs.is_empty() {
            self.skip(Step::ListChanges, SkipReason::NothingToDo);
            return Extra::default();
        }
        let id = self.start(Step::ListChanges);
        let result = listchanges::news(&self.queries(), &debs);
        match result {
            NewsCheck::Ok(news) if news.is_empty() => {
                self.ok(id);
                Extra::default()
            }
            NewsCheck::Ok(news) => {
                self.ok(id);
                for (package, lines) in news {
                    self.emit(Event::NewsShown { package, lines });
                }
                self.go_on_after_reading()
            }
            NewsCheck::NotInstalled => {
                self.emit(Event::StepSkipped {
                    id,
                    step: Step::ListChanges,
                    reason: SkipReason::NotInstalled,
                });
                self.skipped += 1;
                Extra::default()
            }
            NewsCheck::Failed(why) => {
                self.c.log.note(&format!("== apt-listchanges: {why}"));
                self.emit(Event::StepSkipped {
                    id,
                    step: Step::ListChanges,
                    reason: SkipReason::Unchecked,
                });
                self.skipped += 1;
                Extra::default()
            }
        }
    }

    /// After bugs or news were shown: ask `Continue?` again (Choose counts as yes here).
    fn go_on_after_reading(&mut self) -> Extra {
        let a = self.ask(Question::Continue);
        Extra {
            shown: true,
            go_on: !matches!(answer::consent(a.as_deref()), Consent::No),
        }
    }

    fn flatpak(&mut self, refs: &[String]) {
        if self.stop_request().is_some() {
            return;
        }
        for r in refs {
            if self.stop_request().is_some() {
                self.skip(Step::Flatpak { refname: r.clone() }, SkipReason::Stopped);
                continue;
            }
            if !self.begin() {
                loop {
                    std::thread::park();
                }
            }
            let id = self.start(Step::Flatpak { refname: r.clone() });
            self.changed = true;
            if self.step(&flatpak_cmd(r)) {
                self.ok(id);
            } else {
                let why = self.log_failure();
                self.fail(id, why);
                self.rec(
                    Level::Hold,
                    "update.flatpak",
                    format!("flatpak update {r} failed"),
                );
            }
        }
    }

    fn snap(&mut self, names: &[String]) {
        if self.stop_request().is_some() || !self.privileged() {
            return;
        }
        for n in names {
            if self.stop_request().is_some() {
                self.skip(Step::Snap { name: n.clone() }, SkipReason::Stopped);
                continue;
            }
            if !self.begin() {
                loop {
                    std::thread::park();
                }
            }
            let id = self.start(Step::Snap { name: n.clone() });
            self.changed = true;
            if self.step(&snap_cmd(n)) {
                self.ok(id);
            } else {
                let why = self.log_failure();
                self.fail(id, why);
                self.rec(
                    Level::Hold,
                    "update.snap",
                    format!("snap refresh {n} failed"),
                );
            }
        }
    }

    /// D18 + D19 after updates were installed: delegates read-only post-run aggregation and event
    /// emission to [`debian_update_core::engine`], while handling interactive service restarts and
    /// the `Restart now?` prompt. Returns `true` when the user answered yes to `Restart now?`.
    fn post_install(&mut self) -> bool {
        let post_cfg = PostRunConfig {
            tx_id: format!("cli-{}", self.c.now),
            started_utc: self.c.now.to_string(),
            finished_utc: None,
            snapshot_note: String::new(),
            planned_sim: self.installed_sim.clone(),
            running_modules_before: self.running_modules_before,
            run_ok: !self.failed,
        };
        let post = engine::assess_post_run(self.c.root, &PostRunQueries(self.queries()), &post_cfg);

        match &post.needrestart {
            NeedRestartCheck::Ok(r) if !r.rejected_units.is_empty() => {
                let bad = r.rejected_units.join(", ");
                self.c
                    .log
                    .note(&format!("== rejected needrestart units: {bad}"));
                self.rec(
                    Level::Warn,
                    guard::features::UPDATE_NEEDRESTART,
                    format!("rejected units: {bad}"),
                );
            }
            NeedRestartCheck::Failed(why) => {
                self.c.log.note(&format!("== needrestart: {why}"));
                self.rec(
                    Level::Warn,
                    guard::features::UPDATE_NEEDRESTART,
                    why.as_str(),
                );
            }
            NeedRestartCheck::Ok(_) | NeedRestartCheck::NotInstalled => {}
        }

        let opts = PostRunEmitOptions::interactive_cli();
        let (nr_counts, services) = engine::emit_post_run_needrestart_events(
            &post,
            &mut self.next,
            &opts,
            &mut *self.c.sink,
        );
        self.done += nr_counts.done;
        self.skipped += nr_counts.skipped;

        if !services.is_empty() {
            self.restart_chosen_services(&services);
        }
        engine::emit_post_run_apps_restart(&post, &opts, &mut *self.c.sink);

        if self.stop_request().is_some() {
            return false;
        }

        match post.reboot.required {
            None => {
                let why = format!("reboot state unknown: {:?}", post.reboot.signals);
                self.c.log.note(&format!("== {why}"));
                self.rec(Level::Warn, guard::features::UPDATE_REBOOT, why);
            }
            Some(true) => {
                if let Some(why) = post.reboot.primary_why() {
                    self.rec(Level::Info, "reboot.advised", format!("{why:?}"));
                }
            }
            Some(false) => {}
        }

        let rb_counts =
            engine::emit_post_run_reboot_events(&post, &mut self.next, &opts, &mut *self.c.sink);
        self.done += rb_counts.done;
        self.skipped += rb_counts.skipped;

        if post.reboot.required == Some(true) && self.c.input.is_terminal() {
            let a = self.ask(Question::Restart);
            answer::yes_no(a.as_deref(), false)
        } else {
            false
        }
    }

    fn restart_chosen_services(&mut self, services: &[String]) {
        match self.ask_services(services.len()) {
            None => self.note(Note::ServicesBadChoice),
            Some(indices) if !indices.is_empty() => {
                let chosen: Vec<String> = indices
                    .iter()
                    .filter_map(|&i| services.get(i.saturating_sub(1)).cloned())
                    .collect();
                if chosen.is_empty() {
                    return;
                }
                let rs_id = self.start(Step::RestartServices {
                    count: chosen.len(),
                });
                if self.step(&systemctl_restart_cmd(&chosen)) {
                    self.ok(rs_id);
                    self.rec(
                        Level::Info,
                        guard::features::UPDATE_NEEDRESTART,
                        format!("restarted {} services", chosen.len()),
                    );
                } else {
                    let why = self.log_failure();
                    self.fail(rs_id, why);
                    self.rec(
                        Level::Hold,
                        guard::features::UPDATE_NEEDRESTART,
                        format!("systemctl restart failed: {}", chosen.join(", ")),
                    );
                }
            }
            Some(_) => {}
        }
    }

    fn finish(&mut self, wants_reboot: bool) -> i32 {
        let log = self.c.log.path().to_path_buf();
        if self.changed
            && self.sudo == Some(true)
            && self.c.root.path("/run/systemd/system").is_dir()
        {
            // Quiet: the tray reads the new state soon. A failure goes to the run log only.
            let _ = self.step(&check_service_cmd());
        }
        let (end, code) = match self.stop_request() {
            Some(signal) => (End::Stopped { signal, log }, exit::STOPPED),
            None if self.failed => (End::NotComplete { log }, exit::NOT_COMPLETE),
            None => (End::Completed, exit::OK),
        };
        let code = self.finish_with(end, code);
        if wants_reboot && !self.step(&reboot_cmd()) {
            self.warn(Warning::RestartFailed);
            self.rec(
                Level::Error,
                guard::features::UPDATE_REBOOT,
                "sudo reboot failed",
            );
            return exit::NOT_COMPLETE;
        }
        code
    }

    fn finish_with(&mut self, end: End, code: i32) -> i32 {
        self.c.log.note(&format!("== end {end:?}, exit {code}"));
        let summary = Summary {
            end,
            done: self.done,
            failed: self.failed_steps,
            skipped: self.skipped,
        };
        self.emit(Event::RunFinished(summary));
        code
    }
}

/// What a D16a step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extra {
    /// Something was shown (for the flight recorder; apt's own hooks are always quiet, [`HOOK_ENV`]).
    pub shown: bool,
    /// Go on with the install (false: the user said no after reading).
    pub go_on: bool,
}

impl Default for Extra {
    fn default() -> Extra {
        Extra {
            shown: false,
            go_on: true,
        }
    }
}

/// A query that needs root (`dpkg --audit` after the install): the same [`Queries`], every command
/// wrapped in [`sudo`] (`sudo -n`, after the run's `sudo -v`; its environment through `env`).
struct AsRoot<'a>(Queries<'a>);

impl CommandRunner for AsRoot<'_> {
    fn run(&self, cmd: &Cmd) -> std::io::Result<Output> {
        self.0.run(&sudo(cmd.clone()))
    }
}

/// Post-run query adapter for [`engine::assess_post_run`]: routes `dpkg --audit` and
/// `needrestart -b` through [`sudo`] while keeping unprivileged probes (`modinfo`, `dpkg-query`)
/// non-root.
struct PostRunQueries<'a>(Queries<'a>);

impl CommandRunner for PostRunQueries<'_> {
    fn run(&self, cmd: &Cmd) -> std::io::Result<Output> {
        let needs_root = (cmd.program == dpkg::DPKG
            && cmd.args.first().map(String::as_str) == Some("--audit"))
            || cmd.program == needrestart::NEEDRESTART;
        if needs_root {
            self.0.run(&sudo(cmd.clone()))
        } else {
            self.0.run(cmd)
        }
    }
}

fn format_lock_holder(holders: &[LockHolder]) -> Option<String> {
    holders.iter().find_map(|l| match (&l.command, l.pid) {
        (Some(c), Some(p)) => Some(format!("{c} (pid {p})")),
        (Some(c), None) => Some(c.clone()),
        (None, Some(p)) => Some(format!("pid {p}")),
        (None, None) => None,
    })
}

fn pending_from_assessment(assessment: &engine::PreRunAssessment, sim: Simulation) -> Pending {
    let flatpak = match &assessment.flatpak {
        FlatpakCheck::Ok(v) => v.iter().filter(|r| safe_ref(r)).cloned().collect(),
        FlatpakCheck::NotInstalled | FlatpakCheck::Failed(_) | FlatpakCheck::Unknown(_) => {
            Vec::new()
        }
    };
    let snap = match &assessment.snap {
        SnapCheck::Ok(v) | SnapCheck::Unverified(v) => {
            v.iter().filter(|n| safe_snap(n)).cloned().collect()
        }
        SnapCheck::NotInstalled | SnapCheck::Failed(_) => Vec::new(),
    };
    Pending {
        sim,
        action: assessment.upgrade_action.clone(),
        flatpak,
        snap,
    }
}

/// Takes the run lock at the first path that can be opened. `Ok(None)`: no path could be used (the
/// run goes on without one). `Err(())`: another run holds it.
fn take_lock(paths: &[PathBuf]) -> Result<Option<File>, ()> {
    use std::os::unix::fs::OpenOptionsExt;
    for p in paths {
        let Ok(f) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o644)
            .open(p)
        else {
            continue;
        };
        return match f.try_lock() {
            Ok(()) => Ok(Some(f)),
            Err(std::fs::TryLockError::WouldBlock) => Err(()),
            Err(std::fs::TryLockError::Error(_)) => continue,
        };
    }
    Ok(None)
}

/// The gate of the update run for `ctx` (`main` passes the terminals; tests build a [`Gate`]).
pub fn gate(root: &SysRoot, ctx: gates::Context) -> Gate {
    gates::decide(gates::Group::UpdateRun, ctx, || {
        gates::read_drill(root, gates::Day::today())
    })
}

/// The file name apt gives a downloaded package in `/var/cache/apt/archives`: `name_version_arch.deb`,
/// with the epoch colon written as `%3a` (apt's URI quoting).
fn deb_file_name(c: &apt::Change) -> String {
    let name = c.name.split_once(':').map_or(c.name.as_str(), |(n, _)| n);
    let arch = c.arch.as_deref().unwrap_or("all");
    format!("{name}_{}_{arch}.deb", c.new.replace(':', "%3a"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatpak_cmd_runs_unprivileged_without_sudo() {
        let cmd = flatpak_cmd("org.mozilla.firefox//stable");
        assert_eq!(cmd.program, flatpak::FLATPAK);
        assert_eq!(
            cmd.args,
            vec![
                "update",
                "--system",
                "--noninteractive",
                "-y",
                "org.mozilla.firefox//stable",
            ]
        );
        assert!(
            !cmd.argv().iter().any(|a| a.contains("sudo")),
            "flatpak_cmd must not invoke sudo: {:?}",
            cmd.argv()
        );
    }
}
