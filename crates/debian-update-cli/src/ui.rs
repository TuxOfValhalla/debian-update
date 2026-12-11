//! The one renderer of the CLI: progress events in, terminal lines out.
//!
//! Ported from the Fedora port's `fedora-update-cli/src/ui.rs`, which follows Norse-SlackyUpdate
//! (`docs/terminal-design.md`). The difference: Fedora's flow calls the renderer directly; here the
//! run sends [`Event`]s (`debian_update_core::progress`, D15) and [`Renderer`] is one [`Sink`] for
//! them, so a graphical window can take the same events later (P7).
//!
//! The renderer is pure: it writes to any [`Write`], and what the terminal can do comes in as
//! [`TermCaps`]. It reads no environment, no terminal size and no clock; the caller detects the
//! terminal and calls [`Renderer::tick`] every [`DOT_INTERVAL`] while a step runs.
//!
//! The form (`docs/terminal-design.md` §0 and §2):
//! * work lines: the description, three dots at once, one more per tick, then `OK` (muted green) or
//!   `FAILED` (muted orange) and nothing after it; after `FAILED` exactly one plain sentence;
//! * a step that had nothing to do (or was declined) leaves no line: the line is taken back;
//! * without animation (no terminal, `NO_COLOR`) the finished line is written once, `desc... OK`;
//! * only muted 24-bit colours, no emoji, no banners, no white text; text from tools (package
//!   names, news, bug titles) loses control characters and emoji before it reaches the screen;
//! * the headings `Full System Update` and `Plan` in muted cyan, everything else grey, warnings
//!   muted orange, the one RustGuard sentence muted red;
//! * quiet when all is well: heading, plan, questions, one line per step, the final line.

use debian_update_core::progress::{
    Answer, Bug, ConffileAnswer, End, Event, Failure, Note, Part, Phase, PkgAction, Plan, Question,
    RestartWhy, Sink, SkipReason, Step, StepId, Warning,
};
use debian_update_i18n::{I18n, Key};
use std::fmt::Display;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One more dot every 1.5 seconds (Slacky `workline.rs`, owner decision 2026-10-14). The caller's
/// clock calls [`Renderer::tick`] at this interval.
pub const DOT_INTERVAL: Duration = Duration::from_millis(1500);
/// Dots written the moment the work begins.
const START_DOTS: usize = 3;
/// Room kept free at the end of a line for `FAILED`.
const RESERVED_TAIL: usize = 6;
/// The width when the terminal does not say (`script`, no `COLUMNS`).
const DEFAULT_WIDTH: usize = 80;
/// Takes back the current terminal line (carriage return, erase line).
const TAKE_BACK: &str = "\r\x1b[2K";

/// The palette (Slacky `tui/theme.rs`): muted 24-bit colours only.
mod palette {
    pub type Rgb = (u8, u8, u8);
    /// All plain text.
    pub const TEXT: Rgb = (145, 160, 180);
    /// Headings.
    pub const HEADING: Rgb = (110, 160, 172);
    /// `OK`.
    pub const OK: Rgb = (125, 165, 135);
    /// `FAILED` and warnings.
    pub const FAILED: Rgb = (214, 150, 92);
    /// `Norse RustGuard: ...`.
    pub const RUSTGUARD: Rgb = (184, 104, 104);
}
use palette::Rgb;

/// What the terminal can do. Detection (isatty, `NO_COLOR`, the window size) lives elsewhere; the
/// renderer only takes the answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermCaps {
    /// Columns. 0 means unknown and is taken as 80 (`docs/terminal-design.md` D-5).
    pub width: usize,
    /// 24-bit colour codes may be written (a terminal and no `NO_COLOR`).
    pub colour: bool,
    /// stdout is a terminal.
    pub tty: bool,
}

impl TermCaps {
    /// No terminal: no colour, no animation, 80 columns (pipes, logs, tests).
    pub fn plain() -> TermCaps {
        TermCaps {
            width: DEFAULT_WIDTH,
            colour: false,
            tty: false,
        }
    }

    /// A colour terminal `width` columns wide.
    pub fn terminal(width: usize) -> TermCaps {
        TermCaps {
            width,
            colour: true,
            tty: true,
        }
    }

    /// Growing dots and taken-back lines: only on a terminal with colour (D-4: `NO_COLOR` also
    /// means no animation).
    pub fn animate(&self) -> bool {
        self.tty && self.colour
    }

    /// The width to lay out for.
    pub fn columns(&self) -> usize {
        if self.width == 0 {
            DEFAULT_WIDTH
        } else {
            self.width
        }
    }
}

/// A work line that has started and not ended.
#[derive(Debug)]
struct Open {
    id: StepId,
    desc: String,
    dots: usize,
    /// The terminal was handed to the step's command (T-1): the line was closed with a line break,
    /// and the end is written as a whole line of its own (`desc... OK`).
    handed: bool,
}

/// What the last byte on the screen was, for the blank line before the final line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Last {
    /// Nothing written yet, or an empty line.
    Blank,
    /// A line of text.
    Text,
    /// A prompt waiting for its answer (no line break yet).
    Prompt,
}

/// The terminal renderer. Feed it events through [`Sink::event`].
///
/// A line left open when the renderer is dropped (an early return, a panic) ends as `FAILED` with
/// the generic sentence, so a half line is never left behind (Slacky `workline.rs`).
pub struct Renderer<W: Write> {
    out: W,
    caps: TermCaps,
    i18n: I18n,
    home: Option<PathBuf>,
    open: Option<Open>,
    /// Sentences that came while a line was open; written after it ends.
    pending: Vec<(Rgb, String)>,
    last: Last,
    advised: bool,
}

impl<W: Write> Renderer<W> {
    /// A renderer writing to `out`.
    pub fn new(out: W, caps: TermCaps, i18n: I18n) -> Renderer<W> {
        Renderer {
            out,
            caps,
            i18n,
            home: None,
            open: None,
            pending: Vec::new(),
            last: Last::Blank,
            advised: false,
        }
    }

    /// Paths below `home` are shown as `~/...` (the caller passes `$HOME`; the renderer reads no
    /// environment).
    pub fn with_home(mut self, home: Option<PathBuf>) -> Renderer<W> {
        self.home = home.filter(|h| !h.as_os_str().is_empty());
        self
    }

    /// The writer.
    pub fn get_ref(&self) -> &W {
        &self.out
    }

    /// The language in use.
    pub fn i18n(&self) -> I18n {
        self.i18n
    }

    /// One clock tick while a step runs: one more dot, until the line would reach the width.
    /// Does nothing without animation or without an open line.
    pub fn tick(&mut self) {
        if !self.caps.animate() {
            return;
        }
        let max = self.max_dots();
        let Some(open) = &mut self.open else { return };
        if open.handed || open.dots >= max {
            return;
        }
        open.dots += 1;
        let dot = paint(self.caps, palette::TEXT, ".");
        self.write(&dot);
    }

    fn max_dots(&self) -> usize {
        let desc = self.open.as_ref().map_or(0, |o| o.desc.chars().count());
        self.caps
            .columns()
            .saturating_sub(desc + RESERVED_TAIL)
            .max(START_DOTS)
    }

    // ---- writing -------------------------------------------------------------------------------

    fn write(&mut self, s: &str) {
        // Screen writes never fail the run (RG-26): a lost line is better than a stopped update.
        let _ = self.out.write_all(s.as_bytes());
        let _ = self.out.flush();
    }

    fn line(&mut self, rgb: Rgb, text: &str) {
        let text = text.trim_end();
        let s = format!("{}\n", paint(self.caps, rgb, text));
        self.write(&s);
        self.last = if text.is_empty() {
            Last::Blank
        } else {
            Last::Text
        };
    }

    fn blank(&mut self) {
        self.write("\n");
        self.last = Last::Blank;
    }

    /// Lines that must not break an open work line: deferred until it ends.
    fn say(&mut self, rgb: Rgb, text: String) {
        if self.open.is_some() {
            self.pending.push((rgb, text));
        } else {
            self.line(rgb, &text);
        }
    }

    fn flush_pending(&mut self) {
        for (rgb, text) in std::mem::take(&mut self.pending) {
            self.line(rgb, &text);
        }
    }

    /// Ends the open line with `word`, then the sentence (if any), then what was deferred.
    fn end(&mut self, word: &str, rgb: Rgb, sentence: Option<String>) {
        let Some(open) = self.open.take() else { return };
        let text = if self.caps.animate() && !open.handed {
            format!("{}\n", paint(self.caps, rgb, word))
        } else {
            format!(
                "{}{}\n",
                paint(self.caps, palette::TEXT, &format!("{}... ", open.desc)),
                paint(self.caps, rgb, word)
            )
        };
        self.write(&text);
        self.last = Last::Text;
        if let Some(s) = sentence {
            self.line(palette::TEXT, &s);
        }
        self.flush_pending();
    }

    /// An open line where none may be (a new step, a question, the end): `FAILED` with the generic
    /// sentence, as Slacky does for a line that was dropped unfinished.
    fn close_open(&mut self) {
        if self.open.is_some() {
            let g = self.t(Key::UPD_FAILED_GENERIC).to_owned();
            self.end("FAILED", palette::FAILED, Some(g));
        }
    }

    /// Takes back the open line (nothing to do, declined, stopped). A line already handed to dpkg
    /// is left alone: its last screen line is dpkg's.
    fn take_back(&mut self) {
        if let Some(open) = self.open.take()
            && self.caps.animate()
            && !open.handed
        {
            self.write(TAKE_BACK);
        }
        self.flush_pending();
    }

    /// T-1: the step's command gets the terminal. The open line ends with a line break (with
    /// animation the dots stay; without, the description is written once), then the one sentence,
    /// then what was deferred. Nothing more is written into that line.
    fn hand_over(&mut self, id: StepId, locked: bool) {
        let animate = self.caps.animate();
        let Some(open) = self.open.as_mut().filter(|o| o.id == id && !o.handed) else {
            return;
        };
        open.handed = true;
        let text = if animate {
            "\n".to_owned()
        } else {
            format!(
                "{}\n",
                paint(self.caps, palette::TEXT, &format!("{}...", open.desc))
            )
        };
        self.write(&text);
        self.last = Last::Text;
        let key = if locked {
            Key::UPD_HANDOVER
        } else {
            Key::UPD_HANDOVER_UNLOCKED
        };
        self.line(palette::TEXT, self.t(key));
        // While the command has the terminal, sentences may be written: they are not inside a line.
        self.flush_pending();
    }

    /// A stop before consent (the signal watcher, `main`'s quit hook): takes back an open work
    /// line and ends a prompt that waits for its answer, so the sentence that follows starts on a
    /// line of its own.
    pub fn stop_line(&mut self) {
        if self.open.is_some() {
            // The taken-back line is empty now: the sentence goes there.
            self.take_back();
        } else if self.last == Last::Prompt {
            self.blank();
        }
    }

    /// One plain grey line outside a run (`--help`, `--version`, an unknown option).
    pub fn plain(&mut self, text: &str) {
        self.close_open();
        self.line(palette::TEXT, &clean(text));
    }

    /// A grey prompt outside a run's questions (`Press [ENTER] to exit...`), without a line break.
    pub fn prompt(&mut self, text: &str) {
        self.close_open();
        if self.last == Last::Prompt {
            self.blank();
        }
        let s = paint(self.caps, palette::TEXT, &clean(text));
        self.write(&s);
        self.last = Last::Prompt;
    }

    /// The prompt for `sudo -v -p` in the app's grey (Slacky, owner decision 2026-10-18: sudo's own
    /// prompt came out in the terminal's bright white). `%p` is sudo's user name escape; a literal
    /// `%` elsewhere is doubled.
    pub fn sudo_prompt(&self) -> String {
        let text = self
            .t(Key::UPD_SUDO_PROMPT)
            .replace('%', "%%")
            .replace("%%p", "%p");
        paint(self.caps, palette::TEXT, &text)
    }

    fn t(&self, key: Key) -> &'static str {
        self.i18n.get(key)
    }

    fn f(&self, key: Key, args: &[(&str, &dyn Display)]) -> String {
        self.i18n.fmt(key, args)
    }

    // ---- texts ---------------------------------------------------------------------------------

    /// The label of a plan part (also the `{name}` of `Update {name}?`).
    pub fn part_label(&self, p: Part) -> &'static str {
        self.t(match p {
            Part::Apt => Key::UPD_ROW_APT,
            Part::Kernel => Key::UPD_ROW_KERNEL,
            Part::Held => Key::UPD_ROW_HELD,
            Part::Flatpak => Key::UPD_ROW_FLATPAK,
            Part::Snap => Key::UPD_ROW_SNAP,
            Part::AppImage => Key::UPD_ROW_APPIMAGE,
        })
    }

    /// The description of a work line.
    pub fn step_text(&self, s: &Step) -> String {
        match s {
            Step::Check => self.t(Key::UPD_STEP_CHECKING).to_owned(),
            Step::Held => self.t(Key::UPD_STEP_HELD).to_owned(),
            Step::ListBugs => self.t(Key::UPD_STEP_LISTBUGS).to_owned(),
            Step::Download { packages, bytes } => {
                let base = if *packages == 1 {
                    self.t(Key::UPD_STEP_DOWNLOAD_ONE).to_owned()
                } else {
                    self.f(Key::UPD_STEP_DOWNLOAD, &[("n", packages)])
                };
                match bytes {
                    Some(b) => format!("{base} ({})", size(*b)),
                    None => base,
                }
            }
            Step::ListChanges => self.t(Key::UPD_STEP_LISTCHANGES).to_owned(),
            Step::Apt { packages: 1 } => self.t(Key::UPD_STEP_APT_ONE).to_owned(),
            Step::Apt { packages } => self.f(Key::UPD_STEP_APT, &[("n", packages)]),
            Step::Flatpak { refname } => {
                self.f(Key::UPD_STEP_FLATPAK_REF, &[("ref", &clean(refname))])
            }
            Step::Snap { name } => self.f(Key::UPD_STEP_SNAP, &[("name", &clean(name))]),
            Step::AppImage { name } => self.f(Key::UPD_STEP_APPIMAGE, &[("name", &clean(name))]),
            Step::NeedRestart => self.t(Key::UPD_STEP_NEEDRESTART).to_owned(),
            Step::RestartServices { count: 1 } => {
                self.t(Key::UPD_STEP_RESTART_SERVICE_ONE).to_owned()
            }
            Step::RestartServices { count } => {
                self.f(Key::UPD_STEP_RESTART_SERVICES, &[("n", count)])
            }
            Step::Reboot => self.t(Key::UPD_STEP_REBOOT).to_owned(),
        }
    }

    /// The sentence after `FAILED`.
    pub fn failure_text(&self, why: &Failure) -> String {
        match why {
            Failure::Generic => self.t(Key::UPD_FAILED_GENERIC).to_owned(),
            Failure::Log { path } => self.f(Key::UPD_FAILED_LOG, &[("path", &self.path(path))]),
            Failure::LockBusy { holder: None } => self.t(Key::UPD_LOCK_BUSY).to_owned(),
            Failure::LockBusy { holder: Some(h) } => {
                self.f(Key::UPD_LOCK_BUSY_BY, &[("holder", &clean(h))])
            }
            Failure::AuthFailed => self.t(Key::UPD_AUTH_FAILED).to_owned(),
            Failure::DpkgInterrupted => self.t(Key::UPD_DPKG_INTERRUPTED).to_owned(),
            Failure::AptFailed => self.t(Key::UPD_APT_FAILED).to_owned(),
            Failure::DpkgAudit => self.t(Key::UPD_DPKG_AUDIT).to_owned(),
            Failure::NoSpace { path, free, need } => self.f(
                Key::UPD_NO_SPACE,
                &[
                    ("path", &self.path(path)),
                    ("free", &size(*free)),
                    ("need", &size(*need)),
                ],
            ),
            Failure::OnBattery { percent } => self.f(Key::UPD_ON_BATTERY, &[("percent", percent)]),
        }
    }

    /// A plain sentence.
    pub fn note_text(&self, n: &Note) -> String {
        match n {
            Note::DpkgFinishing { signal } => {
                self.f(Key::UPD_DPKG_FINISHING, &[("signal", &signal.name())])
            }
            Note::Logout => self.t(Key::UPD_LOGOUT).to_owned(),
            Note::AppImageWaiting { name } => {
                self.f(Key::UPD_APPIMAGE_WAITING, &[("name", &clean(name))])
            }
            Note::DrillOpen => self.t(Key::UPD_DRILL_OPEN).to_owned(),
            Note::PlanRefreshed => self.t(Key::UPD_PLAN_REFRESHED).to_owned(),
            Note::AppsRestart { apps } => self.f(Key::UPD_APPS_RESTART, &[("apps", &list(apps))]),
            Note::ServicesBadChoice => self.t(Key::UPD_SERVICES_PICK_BAD).to_owned(),
        }
    }

    /// A warning sentence.
    pub fn warning_text(&self, w: &Warning) -> String {
        match w {
            Warning::RebootUnknown => self.t(Key::UPD_REBOOT_UNKNOWN).to_owned(),
            Warning::RestartFailed => self.t(Key::UPD_RESTART_FAILED).to_owned(),
            Warning::FuseMissing => self.t(Key::UPD_FUSE_MISSING).to_owned(),
            Warning::DpkgInterrupted => self.t(Key::UPD_DPKG_INTERRUPTED).to_owned(),
            Warning::PlanChanged => self.t(Key::UPD_PLAN_CHANGED).to_owned(),
            Warning::RunAsRoot => self.t(Key::UPD_RUN_AS_ROOT).to_owned(),
            Warning::RunBusy => self.t(Key::UPD_RUN_BUSY).to_owned(),
            Warning::DrillIgnored => self.t(Key::UPD_DRILL_IGNORED).to_owned(),
            Warning::PackageFailed { package, message } => self.f(
                Key::EVT_PACKAGE_FAILED,
                &[("package", &clean(package)), ("message", &clean(message))],
            ),
            Warning::MediaChange { medium } => {
                self.f(Key::EVT_MEDIA_CHANGE, &[("medium", &clean(medium))])
            }
        }
    }

    /// The prompt of a question.
    pub fn question_text(&self, q: &Question) -> String {
        match q {
            Question::Continue => self.t(Key::UPD_CONTINUE).to_owned(),
            Question::Part(p) => self.f(Key::UPD_ASK_PART, &[("name", &self.part_label(*p))]),
            Question::Services { count } => self.f(Key::UPD_SERVICES_ASK, &[("n", count)]),
            Question::Restart => self.t(Key::UPD_RESTART_ASK).to_owned(),
            Question::Conffile { path, .. } => {
                self.f(Key::EVT_ASK_CONFFILE, &[("path", &self.path(path))])
            }
            Question::Debconf(d) => {
                // Debian's own (translated) short text; the long text is for the window.
                let question = clean(&d.description.replace('\n', " "));
                match &d.default {
                    Some(v) => self.f(
                        Key::EVT_ASK_DEBCONF_DEFAULT,
                        &[("question", &question), ("default", &clean(v))],
                    ),
                    None => self.f(Key::EVT_ASK_DEBCONF, &[("question", &question)]),
                }
            }
        }
    }

    /// The sentence after an answer, when there is one: what happened to a conffile, or that
    /// nobody was there to answer.
    pub fn answer_text(&self, q: &Question, a: &Answer) -> Option<String> {
        match (q, a) {
            (Question::Conffile { path, .. }, Answer::Default) => {
                Some(self.f(Key::EVT_DEFAULT_CONFFILE, &[("path", &self.path(path))]))
            }
            (Question::Debconf(d), Answer::Default) => Some(match &d.default {
                Some(v) => self.f(Key::EVT_DEFAULT_DEBCONF, &[("value", &clean(v))]),
                None => self.t(Key::EVT_DEFAULT_DEBCONF_NONE).to_owned(),
            }),
            (Question::Conffile { path, .. }, Answer::Conffile(c)) => {
                let path = self.path(path);
                Some(match c {
                    ConffileAnswer::Keep => self.f(Key::EVT_CONFFILE_KEPT, &[("path", &path)]),
                    ConffileAnswer::Replace { backup: Some(b) } => self.f(
                        Key::EVT_CONFFILE_REPLACED,
                        &[("path", &path), ("backup", &self.path(b))],
                    ),
                    ConffileAnswer::Replace { backup: None } => {
                        self.f(Key::EVT_CONFFILE_REPLACED_OLD, &[("path", &path)])
                    }
                })
            }
            (_, Answer::Choose) => Some(self.t(Key::UPD_CHOOSE).to_owned()),
            (
                _,
                Answer::Yes
                | Answer::No
                | Answer::Choice(_)
                | Answer::NoAnswer
                | Answer::Value(_)
                | Answer::Default
                | Answer::Conffile(_),
            ) => None,
        }
    }

    /// The name of a phase (a window's progress bar; the terminal shows none).
    pub fn phase_text(&self, p: Phase) -> &'static str {
        self.t(match p {
            Phase::Download => Key::EVT_PHASE_DOWNLOAD,
            Phase::Install => Key::EVT_PHASE_INSTALL,
            Phase::Flatpak => Key::EVT_PHASE_FLATPAK,
            Phase::Snap => Key::EVT_PHASE_SNAP,
            Phase::AppImage => Key::EVT_PHASE_APPIMAGE,
        })
    }

    /// `Installing: 42 % of the whole update`.
    pub fn progress_text(&self, phase: Phase, percent: u8) -> String {
        self.f(
            Key::EVT_PROGRESS,
            &[("phase", &self.phase_text(phase)), ("percent", &percent)],
        )
    }

    /// What dpkg works on (`Setting up bash`).
    pub fn action_text(&self, package: &str, action: &PkgAction) -> String {
        let key = match action {
            PkgAction::Install => Key::EVT_ACT_INSTALL,
            PkgAction::Upgrade => Key::EVT_ACT_UPGRADE,
            PkgAction::Configure => Key::EVT_ACT_CONFIGURE,
            PkgAction::Trigger => Key::EVT_ACT_TRIGGER,
            PkgAction::Remove => Key::EVT_ACT_REMOVE,
            PkgAction::Purge => Key::EVT_ACT_PURGE,
            PkgAction::Other(_) => Key::EVT_ACT_OTHER,
        };
        self.f(key, &[("package", &clean(package))])
    }

    /// `Norse RustGuard: <general part> <reason>`.
    pub fn advice_text(&self, why: &RestartWhy) -> String {
        let (general, reason) = match why {
            RestartWhy::Kernel { newest, running } => (
                Key::UPD_RESTART_KERNEL,
                self.f(
                    Key::UPD_WHY_KERNEL,
                    &[("newest", &clean(newest)), ("running", &clean(running))],
                ),
            ),
            RestartWhy::Driver { version } => (
                Key::UPD_RESTART_DRIVER,
                self.f(Key::UPD_WHY_DRIVER, &[("version", &clean(version))]),
            ),
            RestartWhy::System { packages } if packages.is_empty() => {
                (Key::UPD_RESTART_SYSTEM, String::new())
            }
            RestartWhy::System { packages } => (
                Key::UPD_RESTART_SYSTEM,
                self.f(Key::UPD_WHY_PACKAGES, &[("packages", &list(packages))]),
            ),
        };
        let text = format!(
            "{}{} {reason}",
            self.t(Key::UPD_RUSTGUARD_PREFIX),
            self.t(general)
        );
        text.trim_end().to_owned()
    }

    /// The final line and its colour.
    pub fn final_text(&self, end: &End) -> (String, bool) {
        match end {
            End::Completed => (self.t(Key::UPD_COMPLETED).to_owned(), true),
            End::NotComplete { log } => (
                self.f(Key::UPD_NOT_COMPLETE, &[("path", &self.path(log))]),
                false,
            ),
            End::Stopped { signal, log } => (
                self.f(
                    Key::UPD_STOPPED,
                    &[("signal", &signal.name()), ("path", &self.path(log))],
                ),
                false,
            ),
            End::NothingChanged => (self.t(Key::UPD_NOTHING_CHANGED).to_owned(), true),
        }
    }

    /// A path for a sentence: the home folder as `~`.
    pub fn path(&self, p: &Path) -> String {
        if let Some(home) = &self.home
            && let Ok(rest) = p.strip_prefix(home)
        {
            return clean(&format!("~/{}", rest.display()));
        }
        clean(&p.display().to_string())
    }

    // ---- blocks --------------------------------------------------------------------------------

    /// `Plan`, one row per part (`{label:<18}{count:<4}{unit or detail}`), the switched-off parts.
    /// Nothing when the plan is empty (Slacky: never an empty `Plan`).
    fn plan(&mut self, plan: &Plan) {
        if plan.is_empty() {
            return;
        }
        self.line(palette::HEADING, self.t(Key::UPD_PLAN));
        for r in &plan.rows {
            let tail = match (&r.detail, r.part) {
                (Some(d), _) => clean(d),
                (None, Part::Apt) => self.t(Key::UPD_UNIT_PACKAGES).to_owned(),
                (None, _) => String::new(),
            };
            let row = format!("  {:<18}{:<4}{tail}", self.part_label(r.part), r.count);
            self.line(palette::TEXT, row.trim_end());
        }
        if !plan.switched_off.is_empty() {
            let parts: Vec<&str> = plan
                .switched_off
                .iter()
                .map(|p| self.part_label(*p))
                .collect();
            let text = self.f(Key::UPD_SWITCHED_OFF, &[("parts", &parts.join(", "))]);
            self.line(palette::TEXT, &text);
        }
        self.blank();
    }

    /// The numbered services in one or two columns, filled top to bottom (plan §4.7), then the
    /// services that stay out of `0 = all`.
    fn services(&mut self, services: &[String], kept: &[String]) {
        if services.is_empty() && kept.is_empty() {
            return;
        }
        let mut lines = Vec::new();
        if !services.is_empty() {
            lines.push((palette::TEXT, self.t(Key::UPD_SERVICES_HEADING).to_owned()));
            let numw = services.len().to_string().len();
            let cells: Vec<String> = services
                .iter()
                .enumerate()
                .map(|(i, s)| format!("{:>numw$}  {}", i + 1, clean(s)))
                .collect();
            let cellw = cells.iter().map(|c| c.chars().count()).max().unwrap_or(0) + 2;
            let cols = if services.len() > 1 && 2 + cellw * 2 <= self.caps.columns() {
                2
            } else {
                1
            };
            let rows = services.len().div_ceil(cols);
            for r in 0..rows {
                let mut row = String::from("  ");
                for c in 0..cols {
                    if let Some(cell) = cells.get(c * rows + r) {
                        row.push_str(&format!("{cell:<cellw$}"));
                    }
                }
                lines.push((palette::TEXT, row.trim_end().to_owned()));
            }
        }
        if !kept.is_empty() {
            let names: Vec<String> = kept.iter().map(|k| clean(k)).collect();
            lines.push((
                palette::TEXT,
                self.f(Key::UPD_SERVICES_KEPT, &[("services", &names.join(", "))]),
            ));
        }
        for (rgb, text) in lines {
            self.say(rgb, text);
        }
    }

    fn bugs(&mut self, bugs: &[Bug]) {
        if bugs.is_empty() {
            return;
        }
        self.say(palette::FAILED, self.t(Key::UPD_BUGS_HEADING).to_owned());
        for b in bugs {
            let row = format!("  #{} {}: {}", b.number, clean(&b.package), clean(&b.title));
            self.say(palette::TEXT, row);
        }
    }

    fn news(&mut self, package: &str, lines: &[String]) {
        if lines.iter().all(|l| l.trim().is_empty()) {
            return;
        }
        let head = self.f(Key::UPD_NEWS_HEADING, &[("package", &clean(package))]);
        self.say(palette::TEXT, head);
        for l in lines {
            let row = format!("  {}", clean(l));
            self.say(palette::TEXT, row.trim_end().to_owned());
        }
    }
}

impl<W: Write> Sink for Renderer<W> {
    fn event(&mut self, event: &Event) {
        match event {
            Event::RunStarted => {
                self.close_open();
                self.line(palette::HEADING, self.t(Key::UPD_HEADING));
                self.blank();
            }
            Event::StepStarted { id, step } => {
                self.close_open();
                let desc = self.step_text(step);
                if self.caps.animate() {
                    let text = paint(
                        self.caps,
                        palette::TEXT,
                        &format!("{desc}{}", ".".repeat(START_DOTS)),
                    );
                    self.write(&text);
                    self.last = Last::Prompt;
                }
                self.open = Some(Open {
                    id: *id,
                    desc,
                    dots: START_DOTS,
                    handed: false,
                });
            }
            // Data for a progress bar; the terminal's dots follow the clock (`tick`).
            Event::StepProgress { .. } => {}
            Event::Handover { id, locked } => self.hand_over(*id, *locked),
            Event::StepDone { id } => {
                if self.open.as_ref().is_some_and(|o| o.id == *id) {
                    self.end("OK", palette::OK, None);
                }
            }
            Event::StepFailed { id, why } => {
                let sentence = self.failure_text(why);
                if self.open.as_ref().is_some_and(|o| o.id == *id) {
                    self.end("FAILED", palette::FAILED, Some(sentence));
                } else {
                    self.say(palette::TEXT, sentence);
                }
            }
            Event::StepSkipped { id, step, reason } => {
                if self.open.as_ref().is_some_and(|o| o.id == *id) {
                    self.take_back();
                }
                match reason {
                    SkipReason::GateClosed => {
                        let text = self.f(Key::UPD_GATE_CLOSED, &[("step", &self.step_text(step))]);
                        self.say(palette::TEXT, text);
                    }
                    SkipReason::Unchecked => {
                        let text = self.f(Key::UPD_UNCHECKED, &[("step", &self.step_text(step))]);
                        self.say(palette::TEXT, text);
                    }
                    SkipReason::NothingToDo
                    | SkipReason::Declined
                    | SkipReason::Stopped
                    | SkipReason::NotInstalled => {}
                }
            }
            Event::Note { note, .. } => {
                let text = self.note_text(note);
                self.say(palette::TEXT, text);
            }
            Event::Warning { warning, .. } => {
                let text = self.warning_text(warning);
                self.say(palette::FAILED, text);
            }
            Event::PlanShown(plan) => {
                self.close_open();
                self.plan(plan);
            }
            Event::BugsFound(bugs) => self.bugs(bugs),
            Event::NewsShown { package, lines } => self.news(package, lines),
            Event::ServicesListed { services, kept } => self.services(services, kept),
            Event::QuestionAsked(q) => {
                // Debian's own questions come while apt has the terminal (T-1): that line is
                // already closed and ends later with its own `desc... OK`.
                if !self.open.as_ref().is_some_and(|o| o.handed) {
                    self.close_open();
                }
                let text = paint(self.caps, palette::TEXT, &self.question_text(q));
                self.write(&text);
                self.last = Last::Prompt;
            }
            Event::QuestionAnswered { question, answer } => {
                // A typed answer is echoed by the terminal together with its line break; only EOF
                // and an answer nobody typed leave the prompt's line open.
                if matches!(answer, Answer::NoAnswer | Answer::Default) && self.last == Last::Prompt
                {
                    self.blank();
                }
                self.last = Last::Text;
                if let Some(text) = self.answer_text(question, answer) {
                    self.line(palette::TEXT, &text);
                }
            }
            // Data for a window: the terminal keeps one line per step (its dots follow the clock).
            Event::Progress { .. }
            | Event::PackageAction { .. }
            | Event::DownloadSpeed { .. } => {}
            Event::RestartAdvice(why) => {
                if !self.advised {
                    self.advised = true;
                    let text = self.advice_text(why);
                    self.say(palette::RUSTGUARD, text);
                }
            }
            Event::RunFinished(summary) => {
                self.close_open();
                let (text, calm) = self.final_text(&summary.end);
                if summary.end != End::NothingChanged && self.last != Last::Blank {
                    self.blank();
                }
                let rgb = if calm { palette::TEXT } else { palette::FAILED };
                self.line(rgb, &text);
            }
        }
    }
}

impl<W: Write> Drop for Renderer<W> {
    fn drop(&mut self) {
        self.close_open();
    }
}

/// `text` in a 24-bit colour, or as it is without colour.
fn paint(caps: TermCaps, rgb: Rgb, text: &str) -> String {
    if caps.colour && !text.is_empty() {
        format!("\x1b[38;2;{};{};{}m{text}\x1b[0m", rgb.0, rgb.1, rgb.2)
    } else {
        text.to_owned()
    }
}

/// Text from tools, made safe for the screen: no control characters (so no escape codes of their
/// own) and no emoji (Slacky `sanitize.rs`, owner rule 2026-10-16).
pub fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !is_emoji(*c))
        .collect()
}

fn is_emoji(c: char) -> bool {
    matches!(
        u32::from(c),
        0x1F000..=0x1FAFF   // pictographs, emoticons, transport, flags, symbols
            | 0x2600..=0x27BF // miscellaneous symbols, dingbats
            | 0x2B00..=0x2BFF // arrows and stars used as emoji
            | 0xFE00..=0xFE0F // variation selectors
            | 0x200D          // zero-width joiner
            | 0xE0000..=0xE007F // tags
    )
}

fn list(items: &[String]) -> String {
    items
        .iter()
        .map(|s| clean(s))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A download size the way apt-get says it: binary units, one decimal below 10.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if v < 10.0 {
        format!("{v:.1} {}", UNITS[unit])
    } else {
        format!("{v:.0} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn en(caps: TermCaps) -> Renderer<Vec<u8>> {
        Renderer::new(Vec::new(), caps, I18n::new("en"))
    }

    fn text(r: &Renderer<Vec<u8>>) -> String {
        String::from_utf8_lossy(r.get_ref()).into_owned()
    }

    #[test]
    fn plain_work_line_is_written_once_when_finished() {
        let mut r = en(TermCaps::plain());
        r.event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 42 },
        });
        r.tick();
        assert_eq!(text(&r), "");
        r.event(&Event::StepDone { id: StepId(1) });
        assert_eq!(text(&r), "Installing 42 packages (APT)... OK\n");
    }

    #[test]
    fn one_package_reads_as_one_package() {
        let r = en(TermCaps::plain());
        assert_eq!(
            r.step_text(&Step::Apt { packages: 1 }),
            "Installing 1 package (APT)"
        );
        assert_eq!(
            r.step_text(&Step::Download {
                packages: 1,
                bytes: None
            }),
            "Downloading 1 package"
        );
        assert_eq!(
            r.step_text(&Step::Download {
                packages: 7,
                bytes: Some(1_395_864_371)
            }),
            "Downloading 7 packages (1.3 GiB)"
        );
    }

    #[test]
    fn sizes_use_binary_units() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(4096), "4.0 KiB");
        assert_eq!(size(87 * 1024 * 1024 + 300), "87 MiB");
    }

    #[test]
    fn a_dropped_renderer_ends_the_open_line_failed() {
        let buf = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        struct W(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);
        impl Write for W {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        {
            let mut r = Renderer::new(W(buf.clone()), TermCaps::plain(), I18n::new("en"));
            r.event(&Event::StepStarted {
                id: StepId(1),
                step: Step::Held,
            });
        }
        let t = String::from_utf8_lossy(&buf.borrow()).into_owned();
        assert!(
            t.starts_with("Checking the held-back packages... FAILED\n"),
            "{t:?}"
        );
        assert!(t.contains("debian-update --rustguard-log"), "{t:?}");
        assert_eq!(t.lines().count(), 2);
    }

    #[test]
    fn animated_dots_stop_before_the_width() {
        let mut r = en(TermCaps {
            width: 40,
            colour: true,
            tty: true,
        });
        r.event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 3 },
        });
        for _ in 0..100 {
            r.tick();
        }
        r.event(&Event::StepFailed {
            id: StepId(1),
            why: Failure::AuthFailed,
        });
        let plain = strip(&text(&r));
        let first = plain.lines().next().unwrap_or_default();
        assert!(
            first.starts_with("Installing 3 packages (APT)..."),
            "{first:?}"
        );
        assert!(first.ends_with("FAILED"), "{first:?}");
        assert_eq!(first.chars().count(), 40, "{first:?}");
    }

    #[test]
    fn colour_uses_only_24_bit_codes() {
        let mut r = en(TermCaps::terminal(80));
        r.event(&Event::RunStarted);
        r.event(&Event::RestartAdvice(RestartWhy::System {
            packages: vec!["libc6".into()],
        }));
        let t = text(&r);
        assert!(t.contains("\x1b[38;2;110;160;172m"));
        assert!(t.contains("\x1b[38;2;184;104;104m"));
        for bad in ["\x1b[1;3", "\x1b[0;3", "\x1b[9", "\x1b[1m"] {
            assert!(!t.contains(bad), "{bad:?}");
        }
    }

    #[test]
    fn tool_text_loses_escape_codes_and_emoji() {
        assert_eq!(clean("fire\u{1F525}fox\x1b[31m"), "firefox[31m");
        let r = en(TermCaps::plain());
        assert_eq!(
            r.step_text(&Step::Flatpak {
                refname: "org.example.App\u{2728}\n".into()
            }),
            "Updating Flatpak org.example.App"
        );
    }

    #[test]
    fn home_is_shown_as_a_tilde() {
        let r = en(TermCaps::plain()).with_home(Some(PathBuf::from("/home/user")));
        assert_eq!(
            r.path(Path::new("/home/user/.cache/debian-update/update-run.log")),
            "~/.cache/debian-update/update-run.log"
        );
        assert_eq!(r.path(Path::new("/var/log/x")), "/var/log/x");
    }

    #[test]
    fn rustguard_sentence_has_prefix_and_reason_and_comes_once() {
        let mut r = en(TermCaps::plain());
        let why = RestartWhy::Kernel {
            newest: "6.17.8-amd64".into(),
            running: "6.17.7-amd64".into(),
        };
        r.event(&Event::RestartAdvice(why.clone()));
        r.event(&Event::RestartAdvice(why));
        assert_eq!(
            text(&r),
            "Norse RustGuard: restart to start using the new kernel. The newest kernel (6.17.8-amd64) is installed but 6.17.7-amd64 is running.\n"
        );
    }

    #[test]
    fn norwegian_comes_from_the_catalog() {
        let mut r = Renderer::new(Vec::new(), TermCaps::plain(), I18n::new("nb"));
        r.event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 2 },
        });
        r.event(&Event::StepDone { id: StepId(1) });
        assert_eq!(text(&r), "Installerer 2 pakker (APT)... OK\n");
    }

    /// The text without the colour codes and with taken-back lines removed, as the eye sees it.
    pub(crate) fn strip(t: &str) -> String {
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
}
