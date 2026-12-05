//! Verdicts: what a check says about the program, and which part of it the verdict affects.
//!
//! Semantics are part of the shared contract (`conformance/verdicts.json`, rules R1-R6):
//! a hold or veto only ever affects its own scope; only guards may hold or veto (anything else is
//! reported as a note); the text of a hold is the reason followed by the fix.

use crate::Text;
use crate::recorder::Level;
use crate::state::FeatureId;
use std::fmt;
use std::time::Duration;

/// The part of the program a hold or veto applies to.
///
/// ```
/// use norse_rustguard::Scope;
///
/// assert!(Scope::group("capture.*").matches("capture.direct"));
/// assert!(Scope::group("capture").matches("capture"));
/// assert!(!Scope::feature("capture").matches("capture.direct"));
/// // A dynamic scope (G2): one kernel, named at run time.
/// let k = Scope::instance("kernel", "7.3.3-300.fc45.x86_64");
/// assert_eq!(k.as_str(), "kernel:7.3.3-300.fc45.x86_64");
/// assert!(Scope::group("kernel").matches(k.as_str()));
/// assert!(!Scope::instance("kernel", "7.2.15-300.fc45.x86_64").matches(k.as_str()));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// One feature, matched by exact name.
    Feature(FeatureId),
    /// A group of features: `"capture"` or `"capture.*"` matches `capture` and every `capture.<x>`,
    /// and every instance `capture:<id>`.
    Group(&'static str),
    /// One instance of a group, named at run time: `kernel:<release>`, `node:<id>` (G2). Matched by
    /// exact name.
    Instance(Instance),
}

/// The longest group name of an [`Instance`], in bytes.
pub const MAX_INSTANCE_GROUP: usize = 64;
/// The longest id of an [`Instance`], in bytes.
pub const MAX_INSTANCE_ID: usize = 128;

/// One instance scope: a group name and an id made at run time, written `group:id` (G2).
///
/// Both parts are plain ASCII, so the name is safe in a record, a file or a command argument: the
/// group uses `a-z 0-9 _ . -`, the id `A-Z a-z 0-9 _ . + ~ ^ -` (enough for kernel releases, package
/// versions and host names). [`Scope::instance`] replaces anything else with `_` and cuts the parts to
/// [`MAX_INSTANCE_GROUP`] and [`MAX_INSTANCE_ID`] bytes; [`Instance::parse`] refuses them instead.
///
/// ```
/// use norse_rustguard::{Instance, Scope};
///
/// let i = Instance::parse("kernel:7.3.3-300.fc45.x86_64").unwrap();
/// assert_eq!((i.group(), i.id()), ("kernel", "7.3.3-300.fc45.x86_64"));
/// assert_eq!(Scope::Instance(i), Scope::instance("kernel", "7.3.3-300.fc45.x86_64"));
/// assert!(Instance::parse("kernel:../../etc").is_none());
/// assert_eq!(Scope::instance("kernel", "a b/c").as_str(), "kernel:a_b_c");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Instance {
    name: Box<str>,
    split: usize,
}

fn group_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-')
}

fn id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '~' | '^' | '-')
}

fn clean(s: &str, ok: fn(char) -> bool, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if ok(c) { c } else { '_' })
        .take(max)
        .collect();
    if out.is_empty() {
        out.push('_');
    }
    out
}

impl Instance {
    fn make(group: &str, id: &str) -> Instance {
        let group = clean(group, group_char, MAX_INSTANCE_GROUP);
        let id = clean(id, id_char, MAX_INSTANCE_ID);
        Instance {
            split: group.len(),
            name: format!("{group}:{id}").into_boxed_str(),
        }
    }

    /// Reads `group:id`. `None` unless both parts are non-empty, within the limits and use only the
    /// allowed characters (nothing is replaced).
    pub fn parse(text: &str) -> Option<Instance> {
        let (group, id) = text.split_once(':')?;
        let valid = |s: &str, ok: fn(char) -> bool, max: usize| {
            !s.is_empty() && s.len() <= max && s.chars().all(ok)
        };
        (valid(group, group_char, MAX_INSTANCE_GROUP) && valid(id, id_char, MAX_INSTANCE_ID))
            .then(|| Instance::make(group, id))
    }

    /// The group (`kernel`).
    pub fn group(&self) -> &str {
        &self.name[..self.split]
    }

    /// The id (`7.3.3-300.fc45.x86_64`).
    pub fn id(&self) -> &str {
        &self.name[self.split + 1..]
    }

    /// The whole name, `group:id`.
    pub fn as_str(&self) -> &str {
        &self.name
    }
}

impl fmt::Display for Instance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

impl Scope {
    /// A scope for one feature.
    pub fn feature(id: &'static str) -> Self {
        Scope::Feature(FeatureId(id))
    }

    /// A scope for a group of features (`"capture"` or `"capture.*"`).
    pub fn group(prefix: &'static str) -> Self {
        Scope::Group(prefix)
    }

    /// A scope for one instance of `group`, named at run time (`Scope::instance("kernel", release)`).
    /// Never fails: characters that are not allowed become `_` and long parts are cut (see
    /// [`Instance`]); [`Instance::parse`] refuses them instead.
    pub fn instance(group: &str, id: &str) -> Self {
        Scope::Instance(Instance::make(group, id))
    }

    /// True when the feature `id` is inside this scope.
    pub fn matches(&self, id: &str) -> bool {
        match self {
            Scope::Feature(f) => f.0 == id,
            Scope::Group(g) => {
                let g = g.strip_suffix(".*").unwrap_or(g);
                id == g
                    || (id.len() > g.len()
                        && id.starts_with(g)
                        && matches!(id.as_bytes()[g.len()], b'.' | b':'))
            }
            Scope::Instance(i) => i.as_str() == id,
        }
    }

    /// The scope as written in a record.
    pub fn as_str(&self) -> &str {
        match self {
            Scope::Feature(f) => f.0,
            Scope::Group(g) => g,
            Scope::Instance(i) => i.as_str(),
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How long a hold lasts.
///
/// ```
/// use norse_rustguard::{Hold, Pressure, Scope, Until};
/// use std::time::Duration;
///
/// let wait = Hold::new([Scope::feature("sync")], "The server asked us to wait.")
///     .until(Until::Duration(Duration::from_secs(30)));
/// let calm = Hold::new([Scope::group("thumbs.*")], "Memory is short.")
///     .until(Until::PressureBelow(Pressure::High));
/// assert_eq!(wait.until, Until::Duration(Duration::from_secs(30)));
/// assert_eq!(calm.until, Until::PressureBelow(Pressure::High));
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Until {
    /// Until the same guard passes again (the default; `until: null` in the log contract).
    #[default]
    CheckPasses,
    /// For a fixed time.
    Duration(Duration),
    /// For the rest of this run.
    Restart,
    /// Until the program calls [`Feature::reset`](crate::Feature::reset).
    Manual,
    /// Until the computer's memory pressure is below this level (and has stayed lower for the
    /// hysteresis time, 5 seconds by default). Needs the sampler; a hold of this kind starts it.
    PressureBelow(crate::Pressure),
}

/// A hold: the scopes wait, everything else goes on, and the previous good state stays.
///
/// ```
/// use norse_rustguard::{Hold, Scope, Verdict};
///
/// let hold = Hold::new([Scope::feature("sync")], "The network is offline.")
///     .fix("Connect to a network; syncing starts again by itself.");
/// assert_eq!(
///     hold.text(),
///     "The network is offline. Connect to a network; syncing starts again by itself."
/// );
/// let _verdict = Verdict::Hold(hold); // returned by a check added with GuardBuilder::guard
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct Hold {
    /// What is held back.
    pub scope: Vec<Scope>,
    /// Why, in one sentence.
    pub reason: Text,
    /// What the user can do about it, in one sentence.
    pub fix: Option<Text>,
    /// How long it lasts.
    pub until: Until,
}

impl Hold {
    /// A hold of the given scopes with a reason; no fix, lasts until the check passes.
    pub fn new(scope: impl IntoIterator<Item = Scope>, reason: impl Into<Text>) -> Self {
        Hold {
            scope: scope.into_iter().collect(),
            reason: reason.into(),
            fix: None,
            until: Until::default(),
        }
    }

    /// Adds the fix sentence.
    #[must_use]
    pub fn fix(mut self, fix: impl Into<Text>) -> Self {
        self.fix = Some(fix.into());
        self
    }

    /// Sets how long the hold lasts.
    #[must_use]
    pub fn until(mut self, until: Until) -> Self {
        self.until = until;
        self
    }

    /// The text shown and logged: the reason, then a space and the fix when there is one (rule R4).
    pub fn text(&self) -> String {
        match &self.fix {
            Some(fix) => format!("{} {}", self.reason, fix),
            None => self.reason.to_string(),
        }
    }
}

/// A veto: the scope is switched off. Never affects anything outside the scope.
///
/// ```
/// use norse_rustguard::{Scope, Verdict, Veto};
///
/// let veto = Veto::new(Scope::feature("capture.direct"), "Direct capture is not offered here.");
/// assert_eq!(veto.scope, Scope::feature("capture.direct"));
/// let _verdict = Verdict::Veto(veto); // returned by a check added with GuardBuilder::guard
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct Veto {
    /// What is switched off.
    pub scope: Scope,
    /// Why, in one sentence.
    pub msg: Text,
}

impl Veto {
    /// A veto of `scope` with a one-sentence message.
    pub fn new(scope: Scope, msg: impl Into<Text>) -> Self {
        Veto {
            scope,
            msg: msg.into(),
        }
    }
}

/// What a check says.
///
/// ```
/// use norse_rustguard::{Level, Scope, Verdict};
///
/// assert_eq!(Verdict::Pass.logged_level(), None); // nothing is logged
/// assert_eq!(Verdict::note("Memory is getting short.").logged_level(), Some(Level::Info));
/// let veto = Verdict::veto(Scope::feature("sound"), "No sound player was found.");
/// assert_eq!(veto.logged_level(), Some(Level::Veto));
/// // From a check that is not a guard, a hold or veto becomes a note.
/// assert_eq!(veto.from_source(false).logged_level(), Some(Level::Info));
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Nothing to say. Nothing is logged (rule R1).
    Pass,
    /// A note for the user; nothing changes. Logged as INFO.
    Note(Text),
    /// Hold the scopes back for a while (guards only). Logged as HOLD.
    Hold(Hold),
    /// Switch the scope off (guards only). Logged as VETO.
    Veto(Veto),
}

impl Verdict {
    /// A note.
    pub fn note(msg: impl Into<Text>) -> Self {
        Verdict::Note(msg.into())
    }

    /// A hold of one scope with a reason.
    pub fn hold(scope: Scope, reason: impl Into<Text>) -> Self {
        Verdict::Hold(Hold::new([scope], reason))
    }

    /// A veto of one scope.
    pub fn veto(scope: Scope, msg: impl Into<Text>) -> Self {
        Verdict::Veto(Veto::new(scope, msg))
    }

    /// The level the verdict is logged with; `None` for `Pass` (not logged).
    pub fn logged_level(&self) -> Option<Level> {
        match self {
            Verdict::Pass => None,
            Verdict::Note(_) => Some(Level::Info),
            Verdict::Hold(_) => Some(Level::Hold),
            Verdict::Veto(_) => Some(Level::Veto),
        }
    }

    /// The one line shown for this verdict, if any.
    pub fn text(&self) -> Option<String> {
        match self {
            Verdict::Pass => None,
            Verdict::Note(m) => Some(m.to_string()),
            Verdict::Hold(h) => Some(h.text()),
            Verdict::Veto(v) => Some(v.msg.to_string()),
        }
    }

    /// Applies rule R3: a hold or veto from something that is not a guard becomes a note with the same
    /// text. Verdicts from guards are kept as they are.
    pub fn from_source(self, is_guard: bool) -> Verdict {
        if is_guard {
            return self;
        }
        match self {
            Verdict::Hold(h) => Verdict::Note(h.text().into()),
            Verdict::Veto(v) => Verdict::Note(v.msg),
            other => other,
        }
    }
}

/// The result of one dispatch: every verdict, in check order, after the guard rules were applied.
///
/// ```
/// use norse_rustguard::Guard;
///
/// let report = Guard::current().tick_now();
/// for (check, hold) in report.holds() {
///     println!("{check} holds {:?}: {}", hold.scope, hold.text());
/// }
/// assert!(report.is_quiet());
/// ```
#[derive(Clone, Debug, Default)]
pub struct EventReport {
    /// `(check name, verdict)` pairs.
    pub verdicts: Vec<(&'static str, Verdict)>,
}

impl EventReport {
    /// Every hold with the check that asked for it.
    pub fn holds(&self) -> impl Iterator<Item = (&'static str, &Hold)> {
        self.verdicts.iter().filter_map(|(n, v)| {
            if let Verdict::Hold(h) = v {
                Some((*n, h))
            } else {
                None
            }
        })
    }

    /// All held scopes, sorted and without duplicates (rule R6).
    pub fn held_scopes(&self) -> Vec<&str> {
        held_scopes(self.holds().map(|(_, h)| h))
    }

    /// True when exactly this scope is held (rule R2: exact match).
    pub fn is_held(&self, scope: &str) -> bool {
        self.holds()
            .any(|(_, h)| h.scope.iter().any(|s| s.as_str() == scope))
    }

    /// Every veto with the check that gave it.
    pub fn vetoes(&self) -> impl Iterator<Item = (&'static str, &Veto)> {
        self.verdicts.iter().filter_map(|(n, v)| {
            if let Verdict::Veto(x) = v {
                Some((*n, x))
            } else {
                None
            }
        })
    }

    /// True when exactly this scope was vetoed.
    pub fn is_stopped(&self, scope: &str) -> bool {
        self.vetoes().any(|(_, v)| v.scope.as_str() == scope)
    }

    /// True when every check passed.
    pub fn is_quiet(&self) -> bool {
        self.verdicts.iter().all(|(_, v)| *v == Verdict::Pass)
    }
}

/// Aggregates the scopes of several holds: sorted, without duplicates (rule R6).
///
/// ```
/// use norse_rustguard::{Hold, Scope, held_scopes};
///
/// let busy = Hold::new([Scope::feature("sync"), Scope::group("thumbs.*")], "Busy.");
/// let offline = Hold::new([Scope::feature("sync")], "Offline.");
/// assert_eq!(held_scopes([&busy, &offline]), ["sync", "thumbs.*"]);
/// ```
pub fn held_scopes<'a>(holds: impl IntoIterator<Item = &'a Hold>) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = holds
        .into_iter()
        .flat_map(|h| h.scope.iter().map(Scope::as_str))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}
