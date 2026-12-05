//! Facts about the environment (with where they came from) and requirements on them.

use crate::Text;
use crate::matrix::{Class, Classification, Matrix};
use std::fmt;
use std::sync::Arc;

/// Where a fact came from. A fact seen directly (a socket peer, a registry) is stronger than one
/// guessed from an environment variable; requirements can insist on a source.
///
/// ```
/// use norse_rustguard::Source;
///
/// assert_eq!(Source::Portal.to_string(), "portal");
/// assert_ne!(Source::Env, Source::Registry); // a guess from a variable vs. a direct observation
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// Set by the program itself.
    App,
    /// Read from an environment variable.
    Env,
    /// Seen on a socket (for example the peer process of a display socket).
    Socket,
    /// Announced by a display server registry.
    Registry,
    /// Reported by a desktop portal.
    Portal,
    /// Read from an X11 server.
    X11,
    /// Measured by a probe.
    Probe,
}

impl Source {
    /// Lower-case name used in records and descriptions.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::App => "app",
            Source::Env => "env",
            Source::Socket => "socket",
            Source::Registry => "registry",
            Source::Portal => "portal",
            Source::X11 => "x11",
            Source::Probe => "probe",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One fact: a key, a value and its source.
///
/// ```
/// use norse_rustguard::{GuardBuilder, Source};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-fact");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// guard.fact("desktop", "plasma", Source::Env);
/// let fact = guard.get_fact("desktop").unwrap();
/// assert_eq!((fact.value.as_ref(), fact.source), ("plasma", Source::Env));
/// assert!(fact.is_true());
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fact {
    /// The key, for example `"wayland.screencopy"`.
    pub key: &'static str,
    /// The value. `""`, `"0"`, `"false"`, `"no"` and `"off"` count as "not there".
    pub value: Text,
    /// Where it came from.
    pub source: Source,
}

impl Fact {
    /// True unless the value is empty or one of `0`, `false`, `no`, `off`.
    pub fn is_true(&self) -> bool {
        !matches!(
            self.value.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        )
    }
}

#[derive(Clone, Debug)]
enum Req {
    Fact(&'static str),
    FactEq(&'static str, Text),
    FactFrom(&'static str, Vec<Source>),
    All(Vec<Require>),
    Any(Vec<Require>),
    KnownGood(Arc<Matrix>),
}

/// Why a requirement is not met: a few words (the guard writes `"<feature>" is switched off because
/// <words>.`) or a full sentence (from [`Require::because`] or a matrix row's own text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    Words(String),
    Sentence(String),
}

/// What a requirement is checked against.
pub(crate) struct Cx<'a> {
    pub(crate) facts: &'a [Fact],
    /// The program allows untested combinations (`GuardBuilder::allow_untested`).
    pub(crate) allow_untested: bool,
    /// The crash journal says the feature stopped the program last time.
    pub(crate) crashed: bool,
}

/// The class a feature got from its [`Require::known_good`] matrix (the worst one when it has several).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Known {
    pub(crate) c: Classification,
    /// `Unknown`, but the program allows untested combinations: runs as if `Yellow`.
    pub(crate) allowed: bool,
    /// `Green`, demoted to `Yellow` by a crash in the journal.
    pub(crate) demoted: bool,
}

impl Known {
    /// Runs like a `Yellow` combination: on, with one INFO record and the crash journal.
    pub(crate) fn untested(&self) -> bool {
        self.c.class == Class::Yellow || self.allowed
    }

    /// The class and why, as shown by `describe()`.
    pub(crate) fn show(&self) -> String {
        let mut s = format!("{}: {}", self.c.class, self.c.why);
        if self.allowed {
            s.push_str("; tried because the program allows untested combinations");
        }
        s
    }
}

/// A requirement on facts. A feature whose requirement is not met is switched off with one sentence,
/// and switched on again when the facts change.
///
/// ```
/// use norse_rustguard::{GuardBuilder, Require, Source};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-require");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let direct = guard
///     .feature("capture.direct", "Takes screenshots directly from the compositor")
///     .requires(Require::fact_from("wayland.screencopy", &[Source::Registry]))
///     .register();
/// assert!(!direct.is_enabled()); // not known yet
/// guard.fact("wayland.screencopy", "yes", Source::Registry);
/// assert!(direct.is_enabled());
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Clone, Debug)]
pub struct Require {
    req: Req,
    because: Option<Text>,
}

impl Require {
    /// The fact `key` must exist and be true.
    pub fn fact(key: &'static str) -> Self {
        Require {
            req: Req::Fact(key),
            because: None,
        }
    }

    /// The fact `key` must have exactly this value.
    pub fn fact_eq(key: &'static str, value: impl Into<Text>) -> Self {
        Require {
            req: Req::FactEq(key, value.into()),
            because: None,
        }
    }

    /// The fact `key` must be true and come from one of these sources.
    pub fn fact_from(key: &'static str, sources: &[Source]) -> Self {
        Require {
            req: Req::FactFrom(key, sources.to_vec()),
            because: None,
        }
    }

    /// Both requirements must hold.
    #[must_use]
    pub fn and(self, other: Require) -> Self {
        Require {
            req: Req::All(vec![self, other]),
            because: None,
        }
    }

    /// At least one of the requirements must hold.
    #[must_use]
    pub fn or(self, other: Require) -> Self {
        Require {
            req: Req::Any(vec![self, other]),
            because: None,
        }
    }

    /// The facts must be a known-good combination in `matrix` (see [`Matrix`]): `Green` and `Yellow`
    /// switch the feature on (`Yellow` with one INFO record "untested combination", and a crash in
    /// [`Feature::run`](crate::Feature::run) is remembered for the next start, as with
    /// [`Breaker::remember_crashes`](crate::Breaker::remember_crashes)); `Unknown` and `Red` switch it
    /// off with one sentence: the matching row's own text, [`because`](Self::because), or a generated
    /// one. [`GuardBuilder::allow_untested`](crate::GuardBuilder::allow_untested) lets `Unknown` run
    /// like `Yellow` (never `Red`). A feature that stopped the program last time is `Yellow` at best.
    ///
    /// ```
    /// use norse_rustguard::{Class, GuardBuilder, Matrix, Pattern, Require, Row, Source, testkit::FakeSystem};
    ///
    /// let matrix = Matrix::builder()
    ///     .row(Row::new(Class::Red).when(Pattern::eq("desktop.compositor", "weston"))
    ///         .text("Screenshots do not work on Weston."))
    ///     .row(Row::new(Class::Green).when(Pattern::eq("desktop.compositor", "hyprland")))
    ///     .build();
    /// let fake = FakeSystem::new();
    /// let guard = GuardBuilder::new("demo").testkit(&fake).start_detached();
    /// guard.fact("desktop.compositor", "weston", Source::Socket); // facts first
    /// let direct = guard
    ///     .feature("capture.direct", "Takes screenshots directly from the compositor")
    ///     .requires(Require::known_good(&matrix))
    ///     .register();
    /// assert!(!direct.is_enabled());
    /// assert_eq!(direct.reason().as_deref(), Some("Screenshots do not work on Weston."));
    /// guard.fact("desktop.compositor", "hyprland", Source::Socket);
    /// assert!(direct.is_enabled()); // green: on, silently
    /// ```
    pub fn known_good(matrix: &Matrix) -> Self {
        Require {
            req: Req::KnownGood(Arc::new(matrix.clone())),
            because: None,
        }
    }

    /// The sentence shown when the requirement is not met (replaces the generated one).
    #[must_use]
    pub fn because(mut self, sentence: impl Into<Text>) -> Self {
        self.because = Some(sentence.into());
        self
    }

    /// `Ok` when met; otherwise why not. `known` collects the class of every `known_good` part (the
    /// worst one is kept).
    pub(crate) fn assess(&self, cx: &Cx<'_>, known: &mut Option<Known>) -> Result<(), Why> {
        let find = |k: &str| cx.facts.iter().rev().find(|f| f.key == k);
        let r = match &self.req {
            Req::Fact(k) => match find(k) {
                Some(f) if f.is_true() => Ok(()),
                _ => Err(Why::Words(format!("{k} is not available"))),
            },
            Req::FactEq(k, v) => match find(k) {
                Some(f) if f.value == *v => Ok(()),
                _ => Err(Why::Words(format!("{k} is not {v}"))),
            },
            Req::FactFrom(k, sources) => match find(k) {
                Some(f) if f.is_true() && sources.contains(&f.source) => Ok(()),
                Some(f) if f.is_true() => Err(Why::Words(format!(
                    "{k} was only seen through {}",
                    f.source
                ))),
                _ => Err(Why::Words(format!("{k} is not available"))),
            },
            Req::All(all) => {
                // Every part is assessed (not only up to the first failure), so the class is known.
                let mut first = None;
                for r in all {
                    if let Err(e) = r.assess(cx, known) {
                        first.get_or_insert(e);
                    }
                }
                first.map_or(Ok(()), Err)
            }
            Req::Any(any) => {
                let mut first = None;
                let mut met = false;
                for r in any {
                    match r.assess(cx, known) {
                        Ok(()) => met = true,
                        Err(e) => {
                            first.get_or_insert(e);
                        }
                    }
                }
                if met {
                    Ok(())
                } else {
                    Err(first.unwrap_or(Why::Words(String::new())))
                }
            }
            Req::KnownGood(m) => {
                let mut k = Known {
                    c: m.classify(cx.facts),
                    allowed: false,
                    demoted: false,
                };
                if k.c.class == Class::Green && cx.crashed {
                    k.c.class = Class::Yellow;
                    k.c.why = "it stopped the program last time".into();
                    k.c.own_text = false;
                    k.demoted = true;
                }
                k.allowed = k.c.class == Class::Unknown && cx.allow_untested;
                let r = match k.c.class {
                    Class::Green | Class::Yellow => Ok(()),
                    Class::Unknown if k.allowed => Ok(()),
                    _ if k.c.own_text => Err(Why::Sentence(k.c.why.clone())),
                    _ => Err(Why::Words(k.c.why.clone())),
                };
                if known.as_ref().is_none_or(|old| k.c.class > old.c.class) {
                    *known = Some(k);
                }
                r
            }
        };
        match (r, &self.because) {
            (Err(_), Some(b)) => Err(Why::Sentence(b.to_string())),
            (r, _) => r,
        }
    }
}
