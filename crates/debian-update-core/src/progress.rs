//! Progress of an update run as events (D15, `docs/PROJECT_PLAN_2.0.md` §8).
//!
//! The run never writes text to the screen. It says *what* happens as plain data ([`Event`]) and
//! hands it to a [`Sink`]. The terminal renderer (`debian-update-cli`'s `ui`, the rules of
//! `docs/terminal-design.md`) turns the events into Slacky-style work lines; a graphical window (P7)
//! can take the same events. Nothing in this module knows about terminals, colours, widths or
//! languages, and nothing here prints.
//!
//! The order of a run (plan §4.4 point 6, §4.7, D16, D16a):
//!
//! 1. [`Event::RunStarted`];
//! 2. [`Step::Check`] (only when `status.json` is missing or old) and [`Step::Held`];
//! 3. [`Event::PlanShown`], [`Event::QuestionAsked`] `Continue`, [`Event::QuestionAnswered`];
//! 4. [`Step::ListBugs`] (with [`Event::BugsFound`]), [`Step::Download`], [`Step::ListChanges`]
//!    (with [`Event::NewsShown`]), [`Step::Apt`] (with [`Event::Handover`] before apt gets the
//!    terminal);
//! 5. one [`Step::Flatpak`] per ref, one [`Step::Snap`] per snap, one [`Step::AppImage`] per
//!    verified AppImage;
//! 6. [`Step::NeedRestart`] (with [`Event::ServicesListed`] and the `Services` question) and
//!    [`Step::Reboot`] (with at most one [`Event::RestartAdvice`] and the `Restart` question);
//! 7. [`Event::RunFinished`].
//!
//! Every step is started with an id ([`StepId`]) and ends exactly once: done, failed or skipped. A
//! step can also be skipped without having started (declined in the plan, a closed gate).
//!
//! The types are exhaustive on purpose: a new step or sentence is a compile error in every renderer
//! until it has a text there. They stay std-only (no serde derive); the JSON-lines form for a GUI,
//! the tray and the MCP server is written by hand in [`crate::jsonl`] (D85).
//!
//! For a window (P7, D85) there are also Debian's own questions ([`Question::Conffile`],
//! [`Question::Debconf`]), the overall percentage ([`Event::Progress`], weighted by [`Phase`] with
//! [`Weights`] and kept from going back by [`Overall`]) and what dpkg works on
//! ([`Event::PackageAction`]). [`crate::statusfd`] makes them from apt's and dpkg's
//! machine-readable status lines (D86).

use std::path::PathBuf;

/// The id of one step within a run. The run hands them out; they only need to be unique per run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StepId(pub u32);

/// One unit of work: one work line on the terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The update check (`apt-get update` and the simulation) when `status.json` is missing or old.
    Check,
    /// RustGuard's judgement of the held-back packages (D22).
    Held,
    /// `apt-listbugs` before the download (D16a).
    ListBugs,
    /// `apt-get --download-only`.
    Download {
        /// Packages to fetch.
        packages: usize,
        /// Bytes to fetch, when apt said.
        bytes: Option<u64>,
    },
    /// `apt-listchanges` news of the downloaded packages, before `Continue?` (D16a).
    ListChanges,
    /// `apt-get install` / `upgrade` of the plan (D16).
    Apt {
        /// Packages in the plan.
        packages: usize,
    },
    /// `flatpak update <ref>`.
    Flatpak {
        /// `org.mozilla.firefox//stable`.
        refname: String,
    },
    /// `snap refresh <name>`.
    Snap {
        /// The snap.
        name: String,
    },
    /// One verified AppImage, as the user (plan §4.4 point 6).
    AppImage {
        /// The app's name.
        name: String,
    },
    /// `needrestart -b`: which services run old code (plan §4.7).
    NeedRestart,
    /// `systemctl restart -- <units...>`: restarts the chosen services (D18).
    RestartServices {
        /// How many services are restarted.
        count: usize,
    },
    /// Whether a restart is needed (D19).
    Reboot,
}

/// A part of the plan (one plan row, one `Update {name}?` question).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// APT packages.
    Apt,
    /// New kernels (a detail row; part of the APT count).
    Kernel,
    /// Packages apt keeps back (a detail row; not installed).
    Held,
    /// Flatpak refs.
    Flatpak,
    /// Snaps.
    Snap,
    /// Verified AppImages integrated by debian-update.
    AppImage,
}

/// One plan row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanRow {
    /// Which part.
    pub part: Part,
    /// How many packages, refs or apps.
    pub count: usize,
    /// A short detail (`6.17.8-1`), not translated. `None` for most rows.
    pub detail: Option<String>,
}

/// What the run would do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The rows, in the order they are shown.
    pub rows: Vec<PlanRow>,
    /// Parts that have something to do but sit behind a closed gate in this version.
    pub switched_off: Vec<Part>,
}

impl Plan {
    /// True when there is nothing to show.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.switched_off.is_empty()
    }
}

/// The type of a debconf template (`Type:` in `debian/templates`, debconf-devel(7)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebconfKind {
    /// One of the choices.
    Select,
    /// Any number of the choices.
    Multiselect,
    /// `true` or `false`.
    Boolean,
    /// A line of text.
    String,
    /// A secret; never logged or shown again.
    Password,
    /// Text to read; nothing to answer.
    Note,
    /// Text to read; nothing to answer.
    Text,
    /// An error to read; nothing to answer.
    Error,
    /// A type this debconf version does not have: kept as written.
    Other(String),
}

impl DebconfKind {
    /// The kind of the template type `t` (`select`, `boolean`, ...).
    pub fn from_type(t: &str) -> DebconfKind {
        match t {
            "select" => DebconfKind::Select,
            "multiselect" => DebconfKind::Multiselect,
            "boolean" => DebconfKind::Boolean,
            "string" => DebconfKind::String,
            "password" => DebconfKind::Password,
            "note" => DebconfKind::Note,
            "text" => DebconfKind::Text,
            "error" => DebconfKind::Error,
            other => DebconfKind::Other(other.to_owned()),
        }
    }

    /// The template type as debconf writes it.
    pub fn as_type(&self) -> &str {
        match self {
            DebconfKind::Select => "select",
            DebconfKind::Multiselect => "multiselect",
            DebconfKind::Boolean => "boolean",
            DebconfKind::String => "string",
            DebconfKind::Password => "password",
            DebconfKind::Note => "note",
            DebconfKind::Text => "text",
            DebconfKind::Error => "error",
            DebconfKind::Other(t) => t,
        }
    }

    /// True for the kinds that only show text (`note`, `text`, `error`).
    pub fn is_message(&self) -> bool {
        matches!(
            self,
            DebconfKind::Note | DebconfKind::Text | DebconfKind::Error
        )
    }
}

/// The priority a maintainer script asks a debconf question with (`db_input <priority>`). debconf
/// only passes on questions at or above `debconf/priority` (`high` by default).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebconfPriority {
    /// Only for experts.
    Low,
    /// Has a sensible default.
    Medium,
    /// No sensible default.
    High,
    /// The system breaks without an answer.
    Critical,
}

impl DebconfPriority {
    /// `low`, `medium`, `high` or `critical`; anything else is `None`.
    pub fn parse(p: &str) -> Option<DebconfPriority> {
        match p {
            "low" => Some(DebconfPriority::Low),
            "medium" => Some(DebconfPriority::Medium),
            "high" => Some(DebconfPriority::High),
            "critical" => Some(DebconfPriority::Critical),
            _ => None,
        }
    }

    /// The word debconf uses.
    pub fn as_str(self) -> &'static str {
        match self {
            DebconfPriority::Low => "low",
            DebconfPriority::Medium => "medium",
            DebconfPriority::High => "high",
            DebconfPriority::Critical => "critical",
        }
    }
}

/// One debconf question as a maintainer script asked it, with Debian's own (translated) text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebconfQuestion {
    /// The template name (`tzdata/Areas`).
    pub template: String,
    /// The template type.
    pub kind: DebconfKind,
    /// The priority it was asked with.
    pub priority: DebconfPriority,
    /// The short description, in the user's language when the package has it.
    pub description: String,
    /// The long description (paragraphs as debconf gives them), in the user's language when the
    /// package has it.
    pub extended: String,
    /// The choices as shown (translated), for `select` and `multiselect`.
    pub choices: Vec<String>,
    /// The current or default value as shown (for `select`: one of `choices`), if any.
    pub default: Option<String>,
}

/// How a conffile question was answered (dpkg's `Y`/`I` or `N`/`O`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConffileAnswer {
    /// `N`: the user's file stays; Debian's new one is left beside it as `.dpkg-dist`.
    Keep,
    /// `Y`: Debian's new file is installed; dpkg keeps the user's as `.dpkg-old`.
    Replace {
        /// Our own copy of the user's file, made before the answer, when one was made.
        backup: Option<PathBuf>,
    },
}

/// A question to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    /// `Continue? [Y/n/c]` after the plan.
    Continue,
    /// `Update {name}? [Y/n]` after `c`.
    Part(Part),
    /// Which of the listed services to restart (plan §4.7).
    Services {
        /// How many services were listed with a number.
        count: usize,
    },
    /// `Restart now? [y/N]`.
    Restart,
    /// dpkg asks about a configuration file that both the user (or a tool) and Debian changed
    /// (`pmconffile` on `APT::Status-Fd`, `conffile-prompt` on dpkg's `--status-fd`).
    Conffile {
        /// The configuration file (`/etc/ssh/sshd_config`).
        path: PathBuf,
        /// Where dpkg put Debian's new version meanwhile (`<path>.dpkg-new`), when it said.
        new_path: Option<PathBuf>,
        /// The package, when known (the last package apt reported).
        package: Option<String>,
        /// The user's file differs from the one Debian shipped before.
        user_edited: bool,
        /// Debian ships a changed file.
        dist_edited: bool,
    },
    /// A debconf question from a maintainer script (through the passthrough frontend, D88).
    Debconf(Box<DebconfQuestion>),
}

/// The answer to a [`Question`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Yes (also Enter where yes is the default).
    Yes,
    /// No (also Enter where no is the default, and every unknown answer).
    No,
    /// `c`: ask for each part.
    Choose,
    /// The numbers chosen in the services list (1-based; empty for none).
    Choice(Vec<usize>),
    /// EOF or no terminal: counts as No. Nothing was typed, so nothing ended the prompt's line.
    NoAnswer,
    /// The answer to a [`Question::Conffile`].
    Conffile(ConffileAnswer),
    /// The value given to a [`Question::Debconf`] (for `select`: the choice as shown; `true` or
    /// `false` for `boolean`).
    Value(String),
    /// Nobody was there to answer (no window connected): the safe default was used and logged.
    /// For a conffile that is "keep mine"; for debconf the question's default.
    Default,
}

/// Why a step was skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// The step had nothing to do (Slacky's quiet line end: the line is taken back).
    NothingToDo,
    /// The user said no to this part.
    Declined,
    /// The action sits behind a closed gate (`*_OPEN = false`, plan §3.4): one sentence.
    GateClosed,
    /// A stop request came before the step started.
    Stopped,
    /// The tool is not installed (no Flatpak, no snapd).
    NotInstalled,
    /// A read-only check could not run this time (no network, a time-out): one sentence, and the run
    /// goes on. Never read as "nothing found" (D16a).
    Unchecked,
}

/// A stop request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// SIGINT from the keyboard.
    Interrupt,
    /// SIGTERM.
    Terminate,
    /// SIGHUP (the terminal went away).
    Hangup,
}

impl Signal {
    /// The name the user knows (`Ctrl-C`, `SIGTERM`, `SIGHUP`). Not translated.
    pub fn name(self) -> &'static str {
        match self {
            Signal::Interrupt => "Ctrl-C",
            Signal::Terminate => "SIGTERM",
            Signal::Hangup => "SIGHUP",
        }
    }
}

/// Why a step failed: the one sentence after `FAILED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// No known reason; the details are in the flight recorder.
    Generic,
    /// The details are in the run log.
    Log {
        /// The run log.
        path: PathBuf,
    },
    /// Another program holds the apt or dpkg lock.
    LockBusy {
        /// `apt (pid 1234)`, when known.
        holder: Option<String>,
    },
    /// sudo or polkit said no.
    AuthFailed,
    /// An earlier dpkg run was interrupted (`dpkg --configure -a` is needed).
    DpkgInterrupted,
    /// apt-get ended with an error while it had the terminal (D16): its own messages are on the
    /// screen above, not in the run log.
    AptFailed,
    /// `dpkg --audit` reports packages that are not fully installed after the install step.
    DpkgAudit,
    /// Not enough free space for the download and the unpacked packages.
    NoSpace {
        /// The folder that is too full (`/var/cache/apt/archives`, `/`).
        path: PathBuf,
        /// Bytes free there.
        free: u64,
        /// Bytes needed there.
        need: u64,
    },
    /// A laptop on battery with too little charge to finish dpkg safely.
    OnBattery {
        /// The charge in percent.
        percent: u8,
    },
}

/// A plain sentence that is worth saying even when all is well.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// A stop request came while dpkg runs: dpkg finishes first (D16).
    DpkgFinishing {
        /// The request.
        signal: Signal,
    },
    /// Only desktop session packages changed: log out and in.
    Logout,
    /// An AppImage without a verified source waits in Power Tools (plan §4.4 point 6).
    AppImageWaiting {
        /// The app.
        name: String,
    },
    /// A drill entry opened the update run's gate for testing (plan §3.4, `core::gates`).
    DrillOpen,
    /// The package lists were refreshed after `Continue?` and the plan changed; the new plan
    /// follows and the question is asked again.
    PlanRefreshed,
    /// Open user apps still use deleted libraries (I91, D18): advise closing and reopening them.
    AppsRestart {
        /// Deduplicated, sorted app names.
        apps: Vec<String>,
    },
    /// The answer to the services question was not understood, so no service was restarted (D18).
    ServicesBadChoice,
}

/// A sentence about something that is not right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// Whether a restart is needed could not be told.
    RebootUnknown,
    /// `sudo reboot` failed after the user answered yes (D19).
    RestartFailed,
    /// AppImages with the old runtime need `libfuse2t64` (plan §4.4 point 8).
    FuseMissing,
    /// An earlier dpkg run was interrupted.
    DpkgInterrupted,
    /// What apt would install changed between the download and the install: nothing was installed.
    PlanChanged,
    /// The CLI was started as root; it runs as the user and asks for sudo itself.
    RunAsRoot,
    /// Another debian-update run holds the run lock.
    RunBusy,
    /// A drill file exists but was ignored (not a regular file that only root can change).
    DrillIgnored,
    /// dpkg could not install or set up a package (`pmerror` on `APT::Status-Fd`).
    PackageFailed {
        /// The package.
        package: String,
        /// dpkg's own message (in the user's language).
        message: String,
    },
    /// apt asks for another disc (`media-change` on `APT::Status-Fd`).
    MediaChange {
        /// The disc's label.
        medium: String,
    },
}

/// A phase of a run, for the overall percentage (D85). The order is the order of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Phase {
    /// apt fetches the packages (`dlstatus`, by bytes).
    Download,
    /// dpkg unpacks and sets up the packages (`pmstatus`, by actions).
    Install,
    /// Flatpak refs.
    Flatpak,
    /// Snaps.
    Snap,
    /// Verified AppImages.
    AppImage,
}

impl Phase {
    /// All phases, in run order.
    pub const ALL: [Phase; 5] = [
        Phase::Download,
        Phase::Install,
        Phase::Flatpak,
        Phase::Snap,
        Phase::AppImage,
    ];

    fn index(self) -> usize {
        match self {
            Phase::Download => 0,
            Phase::Install => 1,
            Phase::Flatpak => 2,
            Phase::Snap => 3,
            Phase::AppImage => 4,
        }
    }
}

/// What dpkg works on now (`processing: <action>: <package>` on dpkg's `--status-fd`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PkgAction {
    /// A new package is unpacked.
    Install,
    /// A newer version is unpacked.
    Upgrade,
    /// The package is set up (its `postinst`).
    Configure,
    /// Triggers of the package run (`initramfs-tools`, `man-db`): can take long.
    Trigger,
    /// The package is removed.
    Remove,
    /// The package and its configuration files are removed.
    Purge,
    /// A word dpkg uses that this version does not know: kept as written.
    Other(String),
}

impl PkgAction {
    /// The action of dpkg's word (`upgrade`, `trigproc`, ...).
    pub fn from_dpkg(word: &str) -> PkgAction {
        match word {
            "install" => PkgAction::Install,
            "upgrade" => PkgAction::Upgrade,
            "configure" => PkgAction::Configure,
            "trigproc" => PkgAction::Trigger,
            "remove" => PkgAction::Remove,
            "purge" => PkgAction::Purge,
            other => PkgAction::Other(other.to_owned()),
        }
    }

    /// dpkg's word for the action.
    pub fn as_dpkg(&self) -> &str {
        match self {
            PkgAction::Install => "install",
            PkgAction::Upgrade => "upgrade",
            PkgAction::Configure => "configure",
            PkgAction::Trigger => "trigproc",
            PkgAction::Remove => "remove",
            PkgAction::Purge => "purge",
            PkgAction::Other(w) => w,
        }
    }
}

/// How much each phase counts in the overall percentage: an estimate of its seconds (S), so a
/// 2 GiB download does not pass as 1 % and 300 packages do not pass in a moment. Made from the plan
/// before the run; a phase with nothing to do weighs 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Weights {
    /// Download, Install, Flatpak, Snap, AppImage, in [`Phase::ALL`] order.
    pub of: [u64; 5],
}

impl Weights {
    /// Bytes per second taken for the download (a slow home line); a measured speed can replace it.
    pub const DOWNLOAD_BYTES_PER_SECOND: u64 = 2 * 1024 * 1024;
    /// Seconds per package for dpkg (unpack and set up).
    pub const SECONDS_PER_PACKAGE: u64 = 2;
    /// Seconds per known heavy trigger or hook (initramfs, DKMS, `man-db`).
    pub const SECONDS_PER_HEAVY: u64 = 30;
    /// Seconds per Flatpak ref.
    pub const SECONDS_PER_FLATPAK: u64 = 20;
    /// Seconds per snap.
    pub const SECONDS_PER_SNAP: u64 = 30;
    /// Seconds per AppImage.
    pub const SECONDS_PER_APPIMAGE: u64 = 10;

    /// The weights of a plan: `bytes` to download (`None`: apt did not say; then the download
    /// counts as one second, it is never left out), apt `packages`, `heavy` triggers among them,
    /// and the apps.
    pub fn for_plan(
        bytes: Option<u64>,
        packages: usize,
        heavy: usize,
        flatpaks: usize,
        snaps: usize,
        appimages: usize,
    ) -> Weights {
        let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        let download = match bytes {
            Some(0) => 0,
            Some(b) => b.div_ceil(Self::DOWNLOAD_BYTES_PER_SECOND),
            None if packages > 0 => 1,
            None => 0,
        };
        let install = n(packages)
            .saturating_mul(Self::SECONDS_PER_PACKAGE)
            .saturating_add(n(heavy).saturating_mul(Self::SECONDS_PER_HEAVY));
        Weights {
            of: [
                download,
                install,
                n(flatpaks).saturating_mul(Self::SECONDS_PER_FLATPAK),
                n(snaps).saturating_mul(Self::SECONDS_PER_SNAP),
                n(appimages).saturating_mul(Self::SECONDS_PER_APPIMAGE),
            ],
        }
    }

    /// The weight of `phase`.
    pub fn of(&self, phase: Phase) -> u64 {
        self.of[phase.index()]
    }

    /// All weights together.
    pub fn total(&self) -> u64 {
        self.of.iter().fold(0u64, |a, w| a.saturating_add(*w))
    }
}

/// The overall percentage of a run, from the phase that runs and how far it is. It never goes
/// back: a phase that reports less than before (apt starts dpkg again per package group), a phase
/// out of order, or a weight that was too small all keep the last value.
#[derive(Clone, Debug)]
pub struct Overall {
    weights: Weights,
    last: u8,
}

impl Overall {
    /// Starts at 0 %.
    pub fn new(weights: Weights) -> Overall {
        Overall { weights, last: 0 }
    }

    /// The weights in use.
    pub fn weights(&self) -> Weights {
        self.weights
    }

    /// The last percentage given out.
    pub fn percent(&self) -> u8 {
        self.last
    }

    /// `phase` is `fraction` (0.0 to 1.0) done. Returns the new overall percentage when it grew.
    pub fn update(&mut self, phase: Phase, fraction: f64) -> Option<u8> {
        let total = self.weights.total();
        if total == 0 {
            return None;
        }
        let before = Phase::ALL
            .iter()
            .take_while(|p| **p != phase)
            .map(|p| self.weights.of(*p))
            .fold(0u64, u64::saturating_add);
        let f = if fraction.is_finite() {
            fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let done = before as f64 + self.weights.of(phase) as f64 * f;
        // Floor, so 100 only comes when everything is done.
        let p = ((done / total as f64) * 100.0).floor().clamp(0.0, 100.0) as u8;
        if p > self.last {
            self.last = p;
            Some(p)
        } else {
            None
        }
    }

    /// `phase` is done (apt's own percentage stops short of 100: 96.5517 for 7 packages).
    pub fn finish(&mut self, phase: Phase) -> Option<u8> {
        self.update(phase, 1.0)
    }
}

/// A release-critical bug from `apt-listbugs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bug {
    /// The package.
    pub package: String,
    /// The Debian bug number.
    pub number: u32,
    /// The bug's title, as the BTS has it.
    pub title: String,
}

/// Why a restart is advised (always with a concrete reason, Slacky `reboot_rules.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestartWhy {
    /// A newer kernel is installed.
    Kernel {
        /// The newest installed kernel.
        newest: String,
        /// The running kernel.
        running: String,
    },
    /// The NVIDIA driver changed.
    Driver {
        /// The installed driver version.
        version: String,
    },
    /// Core packages changed (libc, systemd, dbus).
    System {
        /// The packages.
        packages: Vec<String>,
    },
}

/// How the run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// Nothing failed and nothing was held: `All updates are completed`.
    Completed,
    /// Something failed or was held.
    NotComplete {
        /// The run log.
        log: PathBuf,
    },
    /// A stop request ended the run early.
    Stopped {
        /// The request.
        signal: Signal,
        /// The run log.
        log: PathBuf,
    },
    /// No consent (no, EOF, no terminal): nothing was changed.
    NothingChanged,
}

/// The end of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// How it ended.
    pub end: End,
    /// Steps that ended done.
    pub done: usize,
    /// Steps that failed.
    pub failed: usize,
    /// Steps that were skipped.
    pub skipped: usize,
}

/// Something that happened during a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The run began.
    RunStarted,
    /// A step began.
    StepStarted {
        /// Its id.
        id: StepId,
        /// What it does.
        step: Step,
    },
    /// A step moved on (a package unpacked, bytes fetched). Data for a progress bar; the terminal
    /// shows none (its dots follow the clock, Slacky D-2).
    StepProgress {
        /// The step.
        id: StepId,
        /// Units done so far.
        done: u64,
        /// Units in all, when known.
        total: Option<u64>,
    },
    /// The step finished.
    StepDone {
        /// The step.
        id: StepId,
    },
    /// The step failed.
    StepFailed {
        /// The step.
        id: StepId,
        /// The one sentence.
        why: Failure,
    },
    /// The step's command now gets the terminal (T-1, `docs/terminal-design.md` §3): apt and dpkg
    /// run in the foreground, so dpkg can ask Debian's own questions. The open work line is closed
    /// first, so nothing is written into it; the step still ends with [`Event::StepDone`] or
    /// [`Event::StepFailed`].
    Handover {
        /// The step.
        id: StepId,
        /// True when the dpkg Ctrl-C lock holds (`ISIG` off), so Ctrl-C waits for dpkg.
        locked: bool,
    },
    /// The step was skipped, started or not.
    StepSkipped {
        /// The step.
        id: StepId,
        /// What it would have done.
        step: Step,
        /// Why.
        reason: SkipReason,
    },
    /// A plain sentence, after the current step's line when it belongs to one.
    Note {
        /// The step it belongs to, if any.
        step: Option<StepId>,
        /// The sentence.
        note: Note,
    },
    /// A warning sentence, after the current step's line when it belongs to one.
    Warning {
        /// The step it belongs to, if any.
        step: Option<StepId>,
        /// The sentence.
        warning: Warning,
    },
    /// The plan was worked out.
    PlanShown(Plan),
    /// `apt-listbugs` found release-critical bugs in the new packages.
    BugsFound(Vec<Bug>),
    /// `apt-listchanges` news of one package.
    NewsShown {
        /// The source package.
        package: String,
        /// The news text, one entry per line.
        lines: Vec<String>,
    },
    /// The services that run old code (`needrestart -b`).
    ServicesListed {
        /// Services offered for a restart, in the order they are numbered.
        services: Vec<String>,
        /// Services that would end the desktop session; listed, never in `0 = all`.
        kept: Vec<String>,
    },
    /// A question is waiting for an answer.
    QuestionAsked(Question),
    /// The answer came.
    QuestionAnswered {
        /// The question.
        question: Question,
        /// The answer.
        answer: Answer,
    },
    /// RustGuard advises a restart (at most one per run).
    RestartAdvice(RestartWhy),
    /// The overall percentage grew (D85): never smaller than the one before. Data for a progress
    /// bar; the terminal shows none (its dots follow the clock).
    Progress {
        /// The phase that runs.
        phase: Phase,
        /// The whole run, 0 to 100.
        percent: u8,
    },
    /// dpkg started on one package (from dpkg's `--status-fd`). Data for a window; the terminal
    /// shows none.
    PackageAction {
        /// The package, without the architecture.
        package: String,
        /// What dpkg does with it.
        action: PkgAction,
    },
    /// Download throughput readout (`bytes_per_sec`) during package downloads (and final average
    /// once downloads complete when `final_rate == true`).
    DownloadSpeed {
        /// Current or final average download speed in bytes per second.
        bytes_per_sec: u64,
        /// `true` once downloads finish and report their final average rate.
        final_rate: bool,
    },
    /// The run ended.
    RunFinished(Summary),
}

/// Where events go: the terminal renderer, a recorder in tests, later a GUI or the MCP server.
pub trait Sink {
    /// Takes one event. Never fails: a broken screen must not stop an update.
    fn event(&mut self, event: &Event);
}

impl<S: Sink + ?Sized> Sink for &mut S {
    fn event(&mut self, event: &Event) {
        (**self).event(event);
    }
}

/// Drops every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSink;

impl Sink for NullSink {
    fn event(&mut self, _event: &Event) {}
}

/// Keeps every event, for tests and for replaying a run into a renderer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingSink {
    /// The events in the order they came.
    pub events: Vec<Event>,
}

impl RecordingSink {
    /// An empty recorder.
    pub fn new() -> RecordingSink {
        RecordingSink::default()
    }

    /// Sends the recorded events, in order, to `sink`.
    pub fn replay(&self, sink: &mut dyn Sink) {
        for e in &self.events {
            sink.event(e);
        }
    }
}

impl Sink for RecordingSink {
    fn event(&mut self, event: &Event) {
        self.events.push(event.clone());
    }
}

/// Sends every event to two sinks (the terminal and the run log, say).
pub struct Tee<A, B>(pub A, pub B);

impl<A: Sink, B: Sink> Sink for Tee<A, B> {
    fn event(&mut self, event: &Event) {
        self.0.event(event);
        self.1.event(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_recorder_keeps_the_order_and_replays_it() {
        let mut r = RecordingSink::new();
        r.event(&Event::RunStarted);
        r.event(&Event::StepStarted {
            id: StepId(1),
            step: Step::Apt { packages: 3 },
        });
        r.event(&Event::StepDone { id: StepId(1) });
        assert_eq!(r.events.len(), 3);
        assert_eq!(r.events[0], Event::RunStarted);

        let mut copy = RecordingSink::new();
        r.replay(&mut copy);
        assert_eq!(copy, r);
    }

    #[test]
    fn tee_feeds_both_sinks() {
        let mut t = Tee(RecordingSink::new(), RecordingSink::new());
        t.event(&Event::QuestionAsked(Question::Continue));
        fn feed(mut s: impl Sink) {
            s.event(&Event::RunStarted);
        }
        feed(&mut t);
        assert_eq!(t.0.events, t.1.events);
        assert_eq!(t.0.events.len(), 2);
        NullSink.event(&Event::RunStarted);
    }

    #[test]
    fn signal_names_are_the_ones_users_know() {
        assert_eq!(Signal::Interrupt.name(), "Ctrl-C");
        assert_eq!(Signal::Terminate.name(), "SIGTERM");
        assert_eq!(Signal::Hangup.name(), "SIGHUP");
    }

    #[test]
    fn an_empty_plan_is_empty() {
        assert!(Plan::default().is_empty());
        let p = Plan {
            rows: Vec::new(),
            switched_off: vec![Part::AppImage],
        };
        assert!(!p.is_empty());
    }

    #[test]
    fn weights_follow_the_plan() {
        // The image's 7 upgrades: 2487 kB to fetch (fixture sid-container-statusfd-20261121).
        let w = Weights::for_plan(Some(2_487_000), 7, 0, 0, 0, 0);
        assert_eq!(w.of(Phase::Download), 2);
        assert_eq!(w.of(Phase::Install), 14);
        assert_eq!(w.total(), 16);
        // Nothing to fetch (D16's --no-download step) weighs nothing; an unknown size weighs 1 s.
        assert_eq!(
            Weights::for_plan(Some(0), 7, 0, 0, 0, 0).of(Phase::Download),
            0
        );
        assert_eq!(
            Weights::for_plan(None, 7, 0, 0, 0, 0).of(Phase::Download),
            1
        );
        let apps = Weights::for_plan(None, 0, 0, 2, 1, 3);
        assert_eq!(apps.of, [0, 0, 40, 30, 30]);
        // A heavy trigger (initramfs) counts for many packages.
        assert_eq!(
            Weights::for_plan(None, 3, 1, 0, 0, 0).of(Phase::Install),
            36
        );
    }

    #[test]
    fn the_overall_percentage_never_goes_back_and_reaches_100_only_at_the_end() {
        let mut o = Overall::new(Weights::for_plan(Some(4 * 1024 * 1024), 10, 0, 2, 0, 0));
        // 2 + 20 + 40 = 62 s.
        assert_eq!(o.update(Phase::Download, 0.5), Some(1));
        assert_eq!(
            o.update(Phase::Download, 0.25),
            None,
            "a smaller value is ignored"
        );
        assert_eq!(o.finish(Phase::Download), Some(3));
        assert_eq!(o.update(Phase::Install, 0.5), Some(19));
        assert_eq!(
            o.update(Phase::Install, 0.0),
            None,
            "apt starts dpkg again: no step back"
        );
        assert_eq!(
            o.update(Phase::Download, 1.0),
            None,
            "an earlier phase cannot pull it back"
        );
        assert_eq!(o.update(Phase::Install, 0.9655), Some(34));
        assert_eq!(o.finish(Phase::Install), Some(35));
        assert_eq!(o.update(Phase::Flatpak, 0.999), Some(99));
        assert_eq!(o.update(Phase::Flatpak, f64::NAN), None);
        assert_eq!(o.finish(Phase::Flatpak), Some(100));
        assert_eq!(o.percent(), 100);
        // Nothing to do: no percentage at all.
        assert_eq!(
            Overall::new(Weights::default()).update(Phase::Install, 1.0),
            None
        );
    }

    #[test]
    fn debconf_and_dpkg_words_go_both_ways() {
        for t in [
            "select",
            "multiselect",
            "boolean",
            "string",
            "password",
            "note",
            "text",
            "error",
            "title-like",
        ] {
            assert_eq!(DebconfKind::from_type(t).as_type(), t);
        }
        assert!(DebconfKind::Note.is_message() && !DebconfKind::Boolean.is_message());
        for p in ["low", "medium", "high", "critical"] {
            assert_eq!(
                DebconfPriority::parse(p).map(DebconfPriority::as_str),
                Some(p)
            );
        }
        assert_eq!(DebconfPriority::parse("urgent"), None);
        assert!(DebconfPriority::High < DebconfPriority::Critical);
        for w in [
            "install",
            "upgrade",
            "configure",
            "trigproc",
            "remove",
            "purge",
            "disappear",
        ] {
            assert_eq!(PkgAction::from_dpkg(w).as_dpkg(), w);
        }
    }
}
