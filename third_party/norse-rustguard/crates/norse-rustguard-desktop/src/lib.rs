//! Finds out which desktop a program runs on and what it offers, as facts for
//! [Norse RustGuard](https://docs.rs/norse-rustguard).
//!
//! ```no_run
//! use norse_rustguard::{Matrix, Require};
//!
//! let guard = norse_rustguard::init!();
//! let desktop = norse_rustguard_desktop::probe_into(&guard); // facts first
//! let matrix = Matrix::from_json(r#"{"rows": [
//!     {"class": "green", "when": ["desktop.compositor == hyprland"], "needs": ["wayland.zwlr_layer_shell_v1"]}
//! ]}"#).expect("the program's own matrix");
//! let overlay = guard
//!     .feature("overlay", "Draws the selection on top of every window")
//!     .requires(Require::known_good(&matrix))
//!     .register();
//! println!("{} session, overlay {}", desktop.session.as_str(), overlay.state());
//! ```
//!
//! The probe is Linux only (elsewhere it finds nothing and says `desktop.session = none`). It reads
//! environment variables, connects to the Wayland socket once and asks the compositor for its list of
//! globals (the protocols it offers), and looks up the process that owns the socket. It never sends a
//! file descriptor, never binds a global, never reads a window title, a window's content or a path,
//! and never uses the network. Every step has a deadline (300 ms in all by default), so it cannot hang
//! the start of a program, and the amounts it reads are capped.
//!
//! # The facts
//!
//! | Key | Value | Source |
//! |---|---|---|
//! | `desktop.session` | `wayland`, `x11` or `none` | `socket` when the Wayland connection worked; `env` when only a variable says so (X11 is not checked yet); `probe` for `none` |
//! | `desktop.compositor` | `hyprland`, `sway`, `kwin`, `gnome-shell`, `niri`, `labwc`, `river`, `wayfire`, `cosmic`, `gamescope`, `weston`, or `unknown:<process name>` | `socket` |
//! | `desktop.identity_confidence` | `high`, `low` (a proxy or sandbox helper owns the socket, or no owner was found) or `unknown` (no Wayland connection) | `probe` |
//! | `desktop.env_mismatch` | the hinted ids that disagree with the compositor, for example `sway` | `probe` |
//! | `desktop.probe_problem` | what went wrong, in a few words (only when something did) | `probe` |
//! | `desktop.hint.*` | `hyprland`, `sway`, `niri`, `i3`, `kde` (`yes` when the variable is set; its value is never copied), `kde_session_version`, `current_desktop`, `desktop_session`, `session_type` | `env` |
//! | `wayland.<interface>` | the version the compositor offers, for example `wayland.zwlr_layer_shell_v1 = 5` | `registry` |
//!
//! No compositor version is reported yet (`desktop.compositor.version` is left out): none is cheap and
//! safe to get from the socket alone.
//!
//! # Optional Cargo feature
//!
//! `peercred` finds the socket's owner with `SO_PEERCRED` (through the `rustix` crate). Without it the
//! probe searches `/proc` for the process of this user that holds the listening socket, which gives the
//! same answer in an ordinary session. Neither works inside a sandbox whose process namespace hides the
//! compositor (Flatpak, containers): then the identity is `low`.
//!
//! `WAYLAND_SOCKET` (a connection handed over by a parent process) is never used: taking it would
//! take it away from the program's own Wayland library.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod hints;
mod identity;
mod wire;

pub use identity::Confidence;

use norse_rustguard::{Fact, Guard, Source};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The default deadline of a probe.
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(300);
/// After the deadline, the probe waits this much longer for its reader thread (which has the same
/// deadline on its own reads) before it gives up on it.
const GRACE: Duration = Duration::from_millis(25);

/// The kind of graphical session.
///
/// ```
/// use norse_rustguard_desktop::Session;
///
/// assert_eq!(Session::Wayland.as_str(), "wayland");
/// assert_eq!(Session::default(), Session::None);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Session {
    /// A Wayland compositor.
    Wayland,
    /// An X11 server.
    X11,
    /// No graphical session found.
    #[default]
    None,
}

impl Session {
    /// `wayland`, `x11` or `none`.
    pub fn as_str(self) -> &'static str {
        match self {
            Session::Wayland => "wayland",
            Session::X11 => "x11",
            Session::None => "none",
        }
    }
}

/// What a probe found. Plain data: [`facts`](Self::facts) turns it into RustGuard facts.
///
/// ```
/// use norse_rustguard_desktop::{Confidence, DesktopFacts, Session};
///
/// let nothing = DesktopFacts::default();
/// assert_eq!((nothing.session, nothing.confidence), (Session::None, Confidence::Unknown));
/// let keys: Vec<&str> = nothing.facts().iter().map(|f| f.key).collect();
/// assert_eq!(keys, ["desktop.session", "desktop.identity_confidence"]);
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopFacts {
    /// The kind of session.
    pub session: Session,
    /// How the session was found: [`Source::Socket`] (connected), [`Source::Env`] (a variable says so)
    /// or [`Source::Probe`] (nothing found).
    pub session_source: Source,
    /// The compositor id, for example `hyprland` or `unknown:mycomp`.
    pub compositor: Option<String>,
    /// The compositor's version; not found by this version of the probe.
    pub compositor_version: Option<String>,
    /// How sure the probe is about [`compositor`](Self::compositor).
    pub confidence: Confidence,
    /// How the compositor was found: `peercred` or `proc`.
    pub identity_method: Option<&'static str>,
    /// The globals the compositor offers, `(interface, highest version)`, sorted by interface.
    pub globals: Vec<(String, u32)>,
    /// The `desktop.hint.*` facts.
    pub hints: Vec<(&'static str, String)>,
    /// Hinted compositor ids that disagree with the identified one.
    pub env_mismatch: Option<String>,
    /// What went wrong, in a few words, when something did.
    pub problem: Option<&'static str>,
    /// How long the probe took.
    pub elapsed: Duration,
}

impl Default for DesktopFacts {
    fn default() -> Self {
        DesktopFacts {
            session: Session::None,
            session_source: Source::Probe,
            compositor: None,
            compositor_version: None,
            confidence: Confidence::Unknown,
            identity_method: None,
            globals: Vec::new(),
            hints: Vec::new(),
            env_mismatch: None,
            problem: None,
            elapsed: Duration::ZERO,
        }
    }
}

/// At most this many distinct `wayland.*` keys exist in a process (each is allocated once and kept,
/// because RustGuard fact keys are `&'static str`); more globals are left out of the facts.
const MAX_KEYS: usize = 1024;

/// The `&'static str` key `wayland.<interface>`, made once per interface name.
fn wayland_key(interface: &str) -> Option<&'static str> {
    static KEYS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let mut keys = KEYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let want = format!("wayland.{interface}");
    if let Some(k) = keys.iter().find(|k| **k == want) {
        return Some(k);
    }
    if keys.len() >= MAX_KEYS {
        return None;
    }
    let k: &'static str = Box::leak(want.into_boxed_str());
    keys.push(k);
    Some(k)
}

impl DesktopFacts {
    /// The version of a global, when the compositor offers it.
    ///
    /// ```
    /// use norse_rustguard_desktop::DesktopFacts;
    ///
    /// let mut d = DesktopFacts::default();
    /// d.globals.push(("wl_shm".into(), 2));
    /// assert_eq!(d.global("wl_shm"), Some(2));
    /// assert_eq!(d.global("zwlr_layer_shell_v1"), None);
    /// ```
    pub fn global(&self, interface: &str) -> Option<u32> {
        self.globals
            .iter()
            .find(|(i, _)| i == interface)
            .map(|(_, v)| *v)
    }

    /// The findings as RustGuard facts, each with its source (see the table in the crate
    /// documentation).
    ///
    /// ```
    /// use norse_rustguard::Source;
    /// use norse_rustguard_desktop::DesktopFacts;
    ///
    /// let mut d = DesktopFacts::default();
    /// d.globals.push(("zwlr_layer_shell_v1".into(), 5));
    /// let facts = d.facts();
    /// let layer = facts.iter().find(|f| f.key == "wayland.zwlr_layer_shell_v1").unwrap();
    /// assert_eq!((layer.value.as_ref(), layer.source), ("5", Source::Registry));
    /// ```
    pub fn facts(&self) -> Vec<Fact> {
        let fact = |key: &'static str, value: String, source: Source| Fact {
            key,
            value: value.into(),
            source,
        };
        let mut out = vec![
            fact(
                "desktop.session",
                self.session.as_str().into(),
                self.session_source,
            ),
            fact(
                "desktop.identity_confidence",
                self.confidence.as_str().into(),
                Source::Probe,
            ),
        ];
        if let Some(c) = &self.compositor {
            out.push(fact("desktop.compositor", c.clone(), Source::Socket));
        }
        if let Some(v) = &self.compositor_version {
            out.push(fact(
                "desktop.compositor.version",
                v.clone(),
                Source::Socket,
            ));
        }
        if let Some(m) = &self.env_mismatch {
            out.push(fact("desktop.env_mismatch", m.clone(), Source::Probe));
        }
        if let Some(p) = self.problem {
            out.push(fact("desktop.probe_problem", p.into(), Source::Probe));
        }
        for (k, v) in &self.hints {
            out.push(fact(k, v.clone(), Source::Env));
        }
        for (i, v) in &self.globals {
            if let Some(k) = wayland_key(i) {
                out.push(fact(k, v.to_string(), Source::Registry));
            }
        }
        out
    }
}

/// Probes the desktop of this process (see the crate documentation). Never fails and never takes
/// much longer than 300 ms; without a display it finds `desktop.session = none`.
///
/// ```no_run
/// let desktop = norse_rustguard_desktop::probe();
/// for f in desktop.facts() {
///     println!("{} = {} ({})", f.key, f.value, f.source);
/// }
/// ```
pub fn probe() -> DesktopFacts {
    Probe::new().run()
}

/// Probes the desktop and gives the guard the facts at once (one re-check of every requirement).
/// Call it before registering the features that depend on them, so they start in the right state.
///
/// ```no_run
/// let guard = norse_rustguard::init!();
/// let desktop = norse_rustguard_desktop::probe_into(&guard);
/// if desktop.global("zwlr_layer_shell_v1").is_none() {
///     println!("no overlay on this desktop");
/// }
/// ```
pub fn probe_into(guard: &Guard) -> DesktopFacts {
    Probe::new().run_into(guard)
}

/// A probe with its own settings: the environment, the root folder (for `/proc`) and the deadline.
/// [`probe`] uses the real ones; tests give their own, so they never touch the real desktop.
///
/// ```
/// use norse_rustguard_desktop::{Probe, Session};
/// use std::time::Duration;
///
/// let empty = std::env::temp_dir().join("rustguard-desktop-doc-probe");
/// let found = Probe::new()
///     .env("XDG_SESSION_TYPE", "tty") // only these variables exist for this probe
///     .root(&empty) // `/proc` is looked for under this folder
///     .timeout(Duration::from_millis(100))
///     .run();
/// assert_eq!(found.session, Session::None);
/// assert_eq!(found.hints, [("desktop.hint.session_type", "tty".to_string())]);
/// ```
#[derive(Clone, Debug)]
pub struct Probe {
    env: Option<HashMap<String, String>>,
    root: PathBuf,
    timeout: Duration,
}

impl Default for Probe {
    fn default() -> Self {
        Probe::new()
    }
}

enum Msg {
    Connected(Option<u32>),
    Failed,
    Finished(wire::Registry),
}

/// Connects, finds the peer with `SO_PEERCRED` when allowed, and reads the registry. Runs on its own
/// thread, so a socket that never accepts cannot hang the caller.
fn worker(path: PathBuf, deadline: Instant, peercred: bool, tx: std::sync::mpsc::SyncSender<Msg>) {
    let s = match std::os::unix::net::UnixStream::connect(&path) {
        Ok(s) => s,
        Err(_) => {
            let _ = tx.send(Msg::Failed);
            return;
        }
    };
    let pid = if peercred {
        identity::peer_pid(&s)
    } else {
        None
    };
    let _ = tx.send(Msg::Connected(pid));
    let _ = tx.send(Msg::Finished(wire::roundtrip(s, deadline)));
}

impl Probe {
    /// A probe of the real environment, root `/`, deadline 300 ms.
    pub fn new() -> Self {
        Probe {
            env: None,
            root: PathBuf::from("/"),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets a variable for this probe. The first call replaces the real environment with an empty
    /// one, so only the variables set this way exist.
    #[must_use]
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.env
            .get_or_insert_with(HashMap::new)
            .insert(key.to_string(), value.to_string());
        self
    }

    /// Replaces the real environment with an empty one (then add variables with [`env`](Self::env)).
    ///
    /// ```
    /// use norse_rustguard_desktop::{Probe, Session};
    ///
    /// let found = Probe::new().empty_env().root("/nonexistent").run();
    /// assert_eq!(found.session, Session::None); // whatever the real desktop is
    /// ```
    #[must_use]
    pub fn empty_env(mut self) -> Self {
        self.env = Some(HashMap::new());
        self
    }

    /// The folder that stands for `/` (the probe reads `<root>/proc`).
    #[must_use]
    pub fn root(mut self, dir: impl AsRef<Path>) -> Self {
        self.root = dir.as_ref().to_path_buf();
        self
    }

    /// The deadline for the whole probe (default 300 ms; kept between 1 ms and 5 s).
    #[must_use]
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = d.clamp(Duration::from_millis(1), Duration::from_secs(5));
        self
    }

    fn var(&self, key: &str) -> Option<String> {
        match &self.env {
            Some(map) => map.get(key).cloned(),
            None => std::env::var(key).ok(),
        }
    }

    /// Runs the probe and gives `guard` the facts (see [`probe_into`]).
    pub fn run_into(&self, guard: &Guard) -> DesktopFacts {
        let found = self.run();
        guard.add_facts(found.facts());
        found
    }

    /// Runs the probe.
    pub fn run(&self) -> DesktopFacts {
        let t0 = Instant::now();
        let mut out = DesktopFacts::default();
        if !cfg!(target_os = "linux") {
            return out;
        }
        let deadline = t0 + self.timeout;
        let var = |k: &str| self.var(k).filter(|v| !v.trim().is_empty());
        let hints = hints::read(&var);
        out.hints = hints.facts.clone();
        self.wayland(&mut out, deadline);
        if out.session != Session::Wayland {
            let (session, source) = if var("DISPLAY").is_some() {
                (Session::X11, Source::Env)
            } else {
                match var("XDG_SESSION_TYPE").as_deref().map(str::trim) {
                    Some("wayland") => (Session::Wayland, Source::Env),
                    Some("x11") => (Session::X11, Source::Env),
                    _ => (Session::None, Source::Probe),
                }
            };
            out.session = session;
            out.session_source = source;
        }
        if let Some(c) = &out.compositor
            && out.confidence == Confidence::High
            && !c.starts_with("unknown:")
        {
            out.env_mismatch = hints::mismatch(&hints, c);
        }
        out.elapsed = t0.elapsed();
        out
    }

    /// Steps 1, 2 and 4: the Wayland connection, the compositor's identity and its globals.
    fn wayland(&self, out: &mut DesktopFacts, deadline: Instant) {
        let var = |k: &str| self.var(k).filter(|v| !v.trim().is_empty());
        let Some(display) = var("WAYLAND_DISPLAY") else {
            if var("WAYLAND_SOCKET").is_some() {
                out.problem = Some("only WAYLAND_SOCKET is set, which the probe does not use");
            }
            return;
        };
        let path = if Path::new(&display).is_absolute() {
            PathBuf::from(&display)
        } else {
            match var("XDG_RUNTIME_DIR").filter(|d| Path::new(d).is_absolute()) {
                Some(dir) => Path::new(&dir).join(&display),
                None => {
                    out.problem =
                        Some("XDG_RUNTIME_DIR is not set, so the Wayland socket cannot be found");
                    return;
                }
            }
        };
        let peercred = cfg!(feature = "peercred") && !identity::sandboxed(&self.root);
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        let (p, t) = (path.clone(), tx.clone());
        if std::thread::Builder::new()
            .name("rustguard-desktop-probe".into())
            .spawn(move || worker(p, deadline, peercred, t))
            .is_err()
        {
            worker(path.clone(), deadline, peercred, tx);
        }
        let wait = || rx.recv_timeout(deadline.saturating_duration_since(Instant::now()) + GRACE);
        let pid = match wait() {
            Ok(Msg::Connected(pid)) => pid,
            Ok(Msg::Failed) => {
                out.problem = Some("the Wayland socket could not be reached");
                return;
            }
            Ok(Msg::Finished(_)) | Err(_) => {
                out.problem = Some("the Wayland socket did not accept the connection in time");
                return;
            }
        };
        out.session = Session::Wayland;
        out.session_source = Source::Socket;
        // Step 2 while the reader thread waits for the globals.
        let proc = self.root.join("proc");
        let names: Vec<String> = match pid.and_then(|p| identity::comm(&proc, p)) {
            Some(c) => {
                out.identity_method = Some("peercred");
                vec![c]
            }
            None => {
                let holders = identity::listener_holders(&proc, &path, deadline);
                let names: Vec<String> = holders
                    .iter()
                    .filter_map(|p| identity::comm(&proc, *p))
                    .collect();
                if !names.is_empty() {
                    out.identity_method = Some("proc");
                }
                names
            }
        };
        (out.compositor, out.confidence) = identity::decide(&names);
        match wait() {
            Ok(Msg::Finished(reg)) => {
                let mut best: BTreeMap<String, u32> = BTreeMap::new();
                for (_, iface, v) in reg.globals {
                    let e = best.entry(iface).or_insert(v);
                    *e = (*e).max(v);
                }
                out.globals = best.into_iter().collect();
                if let Some(p) = reg.problem {
                    out.problem = Some(p.words());
                }
            }
            _ => out.problem = Some(wire::Problem::TimedOut.words()),
        }
    }
}
