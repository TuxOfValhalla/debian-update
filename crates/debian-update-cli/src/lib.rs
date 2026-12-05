//! `debian-update-cli`: the interactive update runner (`docs/PROJECT_PLAN_2.0.md` §3.1). The binary
//! is `debian-update` (`src/main.rs`); the tray starts it in a terminal window, as in 1.0.
//!
//! * [`run`] (D16, D18, D19): the update run (plan, `Continue?`, refresh, download, install,
//!   `dpkg --audit`, Flatpak, Snap, `needrestart` services and open apps, reboot advice) as plain
//!   logic. It formats no text: it sends progress events to a `Sink`.
//! * [`ui`] (D15): turns the run's progress events (`debian_update_core::progress`) into the
//!   terminal lines of `docs/terminal-design.md`. Every byte the CLI writes to the terminal goes
//!   through it.
//! * [`answer`]: `[Y/n/c]`, `[Y/n]`, `[y/N]`, numbered service choices; EOF and no terminal are No;
//!   answers come through a trait so the tests feed them.
//! * [`exec`]: how programs run (queries, root steps into the run log, interactive, the install in
//!   the foreground under the dpkg Ctrl-C lock), `sudo -n` per command, the run log.
//! * [`follow`] (D86): apt's and dpkg's status channels during the install, through two files that
//!   a small wrapper after sudo opens as root.
//! * [`subcmd`]: read-only subcommands (`mcp`, `doctor`, `sources`, `held`, `conffiles`, `status`,
//!   `repair-check`), with JSON and plain text outputs.

pub mod answer;
pub mod exec;
pub mod follow;
pub mod run;
pub mod subcmd;
pub mod ui;
