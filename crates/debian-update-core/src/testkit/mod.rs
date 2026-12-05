//! The N1 test foundation (`docs/PROJECT_PLAN_2.0.md` §6): everything a test needs to run
//! debian-update logic on any Linux host as if it were on Debian, without inventing Debian output.
//!
//! * [`fixtures`]: the captured command output in `tests/fixtures/debian/<set>/<name>.{out,err,rc}`,
//!   written by `tools/capture-debian-fixtures.sh`.
//! * [`FakeRunner`]: a [`CommandRunner`](crate::runner::CommandRunner) that replays fixtures and
//!   records every argv, so tests can assert which commands *would* have run.
//! * [`TempDir`]: a temporary folder that is removed again (std only, no extra crate).
//!
//! Only available with the Cargo feature `testkit` (and in this crate's own tests).

pub mod fixtures;

mod fake_runner;
mod tempdir;

pub use fake_runner::{Call, FakeRunner};
pub use fixtures::Fixture;
pub use tempdir::TempDir;
