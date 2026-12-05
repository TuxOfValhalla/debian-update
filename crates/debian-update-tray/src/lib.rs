//! The tray indicator of debian-update (D14), a StatusNotifierItem in pure Rust.
//!
//! Adapted from the Fedora port's `fedora-update-tray` to Debian (`status.json` v2 and 1.0
//! fallback, APT/Flatpak/Snap/held-back, and configurable CLI/GUI/Both launch mode). Everything
//! that is not D-Bus glue is plain code with unit tests; [`run`] wires it to ksni, zbus and
//! tokio timers.
//!
//! * [`status`]: reads `/var/cache/debian-update/status.json` (trusted files only) into [`status::Summary`].
//! * [`config`]: the tray's switches in `~/.config/debian-update/config.json` (including `tray_launch_mode`).
//! * [`model`]: pure verdict, freshness, pulse/strobe state, notification policy and menu model.
//! * [`icons`]: pure-Rust PNG decoding (with embedded built-in art fallback) and ARGB32 resampling.
//! * [`terminal`]: launches `debian-update --pause-at-exit` in a terminal, `debian-update-gui` directly, or `xdg-open`.
//! * [`systemd`]: next check time and "Check for updates" over D-Bus (never sudo/pkexec).
//! * [`watch`]: inotify watch on the status file directory with polling fallback.
//! * [`lock`]: single-instance lock with graceful `--restart` hand-over.
//! * [`notify`]: desktop notifications over `org.freedesktop.Notifications`.
//! * [`selftest`]: read-only `--self-test` report.
//! * [`run`]: event loop and ksni StatusNotifierItem glue.

pub mod config;
pub mod icons;
pub mod lock;
pub mod model;
pub mod notify;
pub mod run;
pub mod selftest;
pub mod status;
pub mod systemd;
pub mod terminal;
pub mod watch;

/// The SNI `Id` of the item (also the base name of the lock file).
pub const TRAY_ID: &str = "debian-update-tray";
