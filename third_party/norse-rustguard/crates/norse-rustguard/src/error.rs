//! Error types returned to the program.

use crate::Text;
use crate::state::FeatureId;
use std::fmt;

/// A feature did not run. The sentence is ready to show to a user.
///
/// ```
/// use norse_rustguard::GuardBuilder;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-refused");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let thumbs = guard.feature("thumbs", "Makes small previews").register();
/// let refused = thumbs.run(|| panic!("broken file")).unwrap_err();
/// assert_eq!(refused.feature.as_str(), "thumbs");
/// println!("{refused}"); // one sentence, ready to show to a user
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The feature that did not run.
    pub feature: FeatureId,
    /// One sentence that says why.
    pub sentence: Text,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.sentence)
    }
}

impl std::error::Error for Refused {}

/// The result of [`Feature::try_run`](crate::Feature::try_run) when it did not succeed.
///
/// ```
/// use norse_rustguard::{Failed, GuardBuilder};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-failed");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let upload = guard.feature("upload", "Uploads the picture").register();
/// match upload.try_run(|| Err::<(), _>("the network is down")) {
///     Ok(()) => println!("uploaded"),
///     Err(Failed::Error(e)) => assert_eq!(e, "the network is down"), // counted against the breaker
///     Err(Failed::Refused(r) | Failed::Panicked(r)) => println!("{r}"),
/// }
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Debug)]
pub enum Failed<E> {
    /// The feature is not enabled, so the closure did not run.
    Refused(Refused),
    /// The closure returned an error. It was counted against the feature's breaker.
    Error(E),
    /// The closure panicked. The panic was caught and the feature is switched off for this run.
    Panicked(Refused),
}

impl<E> Failed<E> {
    /// The program's own error, when the closure returned one.
    pub fn into_error(self) -> Option<E> {
        match self {
            Failed::Error(e) => Some(e),
            _ => None,
        }
    }
}

impl<E: fmt::Display> fmt::Display for Failed<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Refused(r) | Failed::Panicked(r) => r.fmt(f),
            Failed::Error(e) => e.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for Failed<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Failed::Error(e) => Some(e),
            _ => None,
        }
    }
}

/// Why [`GuardBuilder::try_start`](crate::GuardBuilder::try_start) failed.
///
/// ```
/// use norse_rustguard::{GuardBuilder, StartError};
///
/// // A file where the state folder should be: the folder cannot be created.
/// let file = std::env::temp_dir().join("rustguard-doc-start-error");
/// std::fs::write(&file, "")?;
/// match GuardBuilder::new("demo").state_dir(&file).try_start() {
///     Err(StartError::StateDir(e)) => println!("RustGuard has no state folder: {e}"),
///     Err(e) => println!("{e}"),
///     Ok(_guard) => unreachable!(),
/// }
/// # std::fs::remove_file(&file)?;
/// # Ok::<(), std::io::Error>(())
/// ```
#[non_exhaustive]
#[derive(Debug)]
pub enum StartError {
    /// The folder for the log and the crash journal could not be created or written.
    StateDir(std::io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::StateDir(e) => {
                write!(f, "the RustGuard state folder could not be used: {e}")
            }
        }
    }
}

impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StartError::StateDir(e) => Some(e),
        }
    }
}
