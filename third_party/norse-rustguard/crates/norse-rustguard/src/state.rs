//! Feature identity, state and criticality.

use std::fmt;

/// How a feature is doing right now.
///
/// ```
/// use norse_rustguard::State;
///
/// assert!(State::On.is_enabled());
/// assert!(State::Reduced(1).is_enabled()); // running with less quality
/// assert!(!State::Paused.is_enabled());
/// assert_eq!(State::Reduced(2).to_string(), "Reduced(2)");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    /// Running normally.
    On,
    /// Running with reduced quality or size. The number is the step on the feature's ladder.
    Reduced(u8),
    /// Held back until a condition is met.
    Paused,
    /// Switched off.
    Off,
}

impl State {
    pub(crate) const ON: u16 = 0;
    pub(crate) const OFF: u16 = 1;
    pub(crate) const PAUSED: u16 = 2;
    pub(crate) const REDUCED_BASE: u16 = 0x100;

    /// True when the feature may run (`On` or `Reduced`).
    pub fn is_enabled(self) -> bool {
        matches!(self, State::On | State::Reduced(_))
    }

    pub(crate) fn encode(self) -> u16 {
        match self {
            State::On => Self::ON,
            State::Off => Self::OFF,
            State::Paused => Self::PAUSED,
            State::Reduced(n) => Self::REDUCED_BASE | u16::from(n),
        }
    }

    pub(crate) fn decode(v: u16) -> State {
        match v {
            Self::ON => State::On,
            Self::OFF => State::Off,
            Self::PAUSED => State::Paused,
            v => State::Reduced((v & 0xff) as u8),
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            State::On => f.write_str("On"),
            State::Off => f.write_str("Off"),
            State::Paused => f.write_str("Paused"),
            State::Reduced(n) => write!(f, "Reduced({n})"),
        }
    }
}

/// The name of a feature, for example `"capture.direct"`.
///
/// ```
/// use norse_rustguard::{FeatureId, Guard};
///
/// let sound = Guard::current().feature("sound", "Plays a click").register();
/// assert_eq!(sound.id(), FeatureId("sound"));
/// assert_eq!(sound.id().as_str(), "sound");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FeatureId(pub &'static str);

impl FeatureId {
    /// The name as text.
    pub fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for FeatureId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// How important a feature is to the program.
///
/// ```
/// use norse_rustguard::{Criticality, Guard};
///
/// let guard = Guard::current();
/// let save = guard.feature("save", "Saves the picture").essential().register();
/// let glass = guard
///     .feature("ui.glass", "Draws the frosted-glass effect")
///     .criticality(Criticality::Optional) // the default
///     .register();
/// assert!(save.is_enabled() && glass.is_enabled());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Criticality {
    /// The program works without it; RustGuard may switch it off.
    #[default]
    Optional,
    /// The program needs it. It is never switched off automatically: problems are reported and it may
    /// only be held for a while.
    Essential,
}
