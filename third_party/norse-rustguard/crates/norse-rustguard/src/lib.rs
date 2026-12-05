//! Norse RustGuard: a caretaker that lives inside your Rust program.
//!
//! It watches the parts of your program (features), switches off the ones that fail, keeps memory
//! and other resource use within the budgets you set, and writes down what happened in plain
//! language. While everything is fine it stays silent. The core has no dependencies. Work in
//! progress: the API is not stable yet.
//!
//! # Step 0: one line
//!
//! ```no_run
//! # #![allow(clippy::needless_doctest_main)]
//! fn main() {
//!     let _guard = norse_rustguard::init!();
//!     println!("hello");
//! }
//! ```
//!
//! From now on a panic is written to `$XDG_STATE_HOME/<package>/rustguard.log` (normally
//! `~/.local/state/<package>/rustguard.log`) and a crash inside native code is remembered. Nothing is
//! written and no thread is started until something happens. To read the log, let the program handle
//! the `--rustguard-*` options with [`cli::handle`] and run it with `--rustguard-log`.
//!
//! # Step 1: a switch
//!
//! ```
//! # let guard = norse_rustguard::Guard::current();
//! let sound = guard.feature("sound", "Plays a click when a screenshot is taken").register();
//! if sound.is_enabled() {
//!     let _ = sound.run(|| { /* play the click */ });
//! }
//! ```
//!
//! A panic inside [`Feature::run`] is caught, logged, and switches the feature off for the rest of
//! the run. [`Feature::try_run`] counts errors against a [`Breaker`]. [`Feature::enter_native`]
//! protects calls into C libraries: if the process crashes there, the feature starts switched off
//! next time.
//!
//! # Step 2: budgets and a ladder
//!
//! ```no_run
//! use norse_rustguard::Budget;
//!
//! let guard = norse_rustguard::builder!()
//!     .process_budget(Budget::rss_mib(768, 1536)) // starts the sampler: one thread, once a second
//!     .start();
//! let glass = guard
//!     .feature("ui.glass", "Draws the frosted-glass effect")
//!     .ladder(&["no-blur", "single-buffer"])
//!     .register();
//! glass.on_change(|state| { /* State::Reduced(1): draw without blur, ... */ });
//! ```
//!
//! Above the soft limit optional features step down their ladder, above the hard limit they are
//! paused, and they come back when memory use is lower (with hysteresis, so nothing flaps).
//! [`Feature::reserve`] refuses a large allocation before it happens.
//!
//! # Where to go next
//!
//! The guide explains each part with examples that are compiled in CI:
//! [Quick start](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/01-quick-start.md),
//! [features and states](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/02-features-and-states.md),
//! [breakers and the crash journal](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/03-breakers-and-crash-journal.md),
//! [memory](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/04-memory.md),
//! [logs, privacy and bug reports](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/05-logs-privacy-reports.md),
//! [testing](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/06-testing.md),
//! [libraries](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/07-libraries.md),
//! [pitfalls](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/08-pitfalls.md),
//! [the log format](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/09-log-format.md)
//! [the threat model](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/10-threat-model.md)
//! and [desktop environments](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/11-desktop-environments.md).
//! The [cookbook](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/cookbook/README.md)
//! has four complete programs, and the crate's `examples/` folder one small program per topic.
//!
//! # Optional Cargo features
//!
//! Each adds one integration and its dependency; without them the crate has none. None of them
//! changes what RustGuard does at run time.
//!
//! | Feature | Gives |
//! |---|---|
//! | `tracing` | `tracing::layer()`: warnings and errors of every crate go into the log; state changes become `tracing` events |
//! | `log` | `log::tee()`: the same for crates that use `log` |
//! | `clap` | `cli::Args` for `#[command(flatten)]` |
//! | `testkit` | `testkit::FakeSystem`: a fake system for your tests (`[dev-dependencies]`) |
//!
//! # What it does not do
//!
//! It never ends the program, never sends anything over the network, cannot free memory for you,
//! cannot stop a thread, and cannot catch a panic when the program is built with `panic = "abort"`
//! (it still logs it, and the feature starts switched off next time).
//!
//! # Environment
//!
//! `RUSTGUARD=off` makes it do nothing; `RUSTGUARD="sound=off,capture.*=off"` switches features off.
//! The variable can only make things stricter.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod breaker;
mod budget;
mod builder;
mod cell;
mod check;
pub mod cli;
mod describe;
mod doctor;
mod engine;
mod env;
mod error;
mod facts;
mod feature;
mod guard;
pub mod holds;
pub mod journal;
pub mod json;
#[cfg(any(feature = "tracing", feature = "log"))]
mod libmsg;
#[cfg(feature = "log")]
#[cfg_attr(docsrs, doc(cfg(feature = "log")))]
pub mod log;
mod logview;
mod matrix;
mod panic;
mod pressure;
pub mod recorder;
mod report;
mod sampler;
mod state;
mod sys;
#[cfg(any(test, feature = "testkit"))]
#[cfg_attr(docsrs, doc(cfg(feature = "testkit")))]
pub mod testkit;
mod thread;
#[cfg(feature = "tracing")]
#[cfg_attr(docsrs, doc(cfg(feature = "tracing")))]
pub mod tracing;
mod verdict;

// The repository's unit tests; not in the published package (`--cfg rustguard_repo_tests` comes from the
// repository's `.cargo/config.toml`, see Cargo.toml).
#[cfg(all(test, rustguard_repo_tests))]
mod core_tests;
#[cfg(all(test, rustguard_repo_tests))]
mod m3_5_tests;
#[cfg(all(test, rustguard_repo_tests))]
mod m3_tests;
#[cfg(all(test, rustguard_repo_tests))]
mod m4_tests;
#[cfg(all(test, rustguard_repo_tests))]
mod m5_tests;
#[cfg(all(test, rustguard_repo_tests))]
mod sampler_tests;

use std::borrow::Cow;

/// Text that is usually a `&'static str` but may be built at run time.
///
/// ```
/// use norse_rustguard::{Guard, Text};
///
/// let fixed: Text = "Plays a click".into();
/// let built: Text = format!("Plays {} clicks", 2).into();
/// let guard = Guard::current();
/// guard.feature("sound", fixed).register();
/// guard.feature("sound.double", built).register();
/// ```
pub type Text = Cow<'static, str>;

/// The version of Norse RustGuard in this program, for an About box or a bug report.
///
/// ```
/// let about = format!("Norse RustGuard {}", norse_rustguard::VERSION);
/// assert!(about.starts_with("Norse RustGuard 0."));
/// ```
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use breaker::{Breaker, ReEnable, SESSION};
pub use budget::{AtHard, Budget, Resource};
pub use builder::{GuardBuilder, Profile};
pub use check::{Check, Event, EventKind, Snapshot};
pub use describe::{Description, FeatureSummary};
pub use doctor::{Finding, FindingLevel};
pub use error::{Failed, Refused, StartError};
pub use facts::{Fact, Require, Source};
pub use feature::{Feature, FeatureBuilder, MemLease, NativeScope};
pub use guard::Guard;
pub use holds::{DurableHold, HoldStore};
pub use matrix::{Class, Classification, Matrix, MatrixBuilder, MatrixError, Pattern, Row};
pub use pressure::Pressure;
pub use recorder::{Category, Level, LogConfig, Record, Redactor, sensitive};
pub use report::{MAX_REPORT_CHARS, Report};
pub use sampler::{CgroupEvents, Psi, Sample};
pub use state::{Criticality, FeatureId, State};
pub use thread::{Heartbeat, StallGuard};
pub use verdict::{EventReport, Hold, Instance, Scope, Until, Verdict, Veto, held_scopes};

/// A [`GuardBuilder`] filled in with the calling package's name and version. From a library (no
/// binary name at compile time) the guard it starts is detached and says so in `doctor()`.
///
/// ```
/// use norse_rustguard::Profile;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-builder-macro");
/// let guard = norse_rustguard::builder!() // the package name and version from Cargo.toml
///     .profile(Profile::Desktop)
/// #   .state_dir(&dir)
///     .start_detached(); // in main(): .start()
/// println!("{}", guard.describe());
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[macro_export]
macro_rules! builder {
    () => {
        $crate::GuardBuilder::new(::core::env!("CARGO_PKG_NAME"))
            .version(::core::env!("CARGO_PKG_VERSION"))
            .__caller(::core::option_env!("CARGO_BIN_NAME"))
    };
}

/// Starts the guard with the defaults: `builder!().start()`. In debug builds it prints the warnings
/// of `doctor()` to stderr (only when there are any). Release builds never print anything.
///
/// ```no_run
/// # #![allow(clippy::needless_doctest_main)]
/// fn main() {
///     let _guard = norse_rustguard::init!(); // keep it alive until the end of main
///     // the program
/// }
/// ```
#[macro_export]
macro_rules! init {
    () => {{
        let guard = $crate::builder!().start();
        guard.__after_init(::core::cfg!(debug_assertions));
        guard
    }};
}
