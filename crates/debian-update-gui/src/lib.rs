//! The window of debian-update (phase P7, D84): the skeleton with the frame of the mockups and
//! three working pages (Overview, Updates in the plan state, Settings) over the same core as
//! the terminal.
//!
//! * [`theme`]: the design tokens (Frost, Skifer, Snø, Kontrast; dark and light), copied from
//!   Norse ParaCAD. No other module writes a colour (`tests/no_colours.rs`).
//! * [`crisp`] and [`icons`]: the Debian logo, the wordmark and our icons at exact pixels.
//! * [`model`]: what the pages show, read once through the core (`apt::simulate`, `dpkg::audit`,
//!   `flatpak::updates`) and its `CommandRunner` seam. Only reads.
//! * [`config`]: persistent GUI settings and shared `language_override` in `config.json` (D103),
//!   preserving unknown keys and refusing symlinks.
//! * [`live`]: read-only live data loader assembling page models from `debian-update-core`.
//! * [`actions`]: non-blocking background action runner and testable command helpers for GUI pages.
//! * [`widgets`] and [`pages`]: the mockups' components and pages.
//! * [`overlays`] and [`progress_bar`]: non-focus-stealing info toasts, floating modal dialogs
//!   (`Esc` cancels safely, structured RustGuard failure view), and unified weighted progress.
//! * [`app`]: the window; [`measure`]: spike S1's timing lines.
//!
//! The window never runs as root, starts nothing in the background and asks for no frame by
//! itself: egui paints on input, and the window repaints only when its own state changed.
//! Everything that would change the system is a button without effect until the helper (D81)
//! exists; its tooltip says so.

pub mod actions;
pub mod app;
pub mod app_icons;
pub mod config;
pub mod crisp;
pub mod help_card;
pub mod icons;
pub mod live;
pub mod measure;
pub mod model;
pub mod overlays;
pub mod pages;
pub mod progress_bar;
pub mod theme;
pub mod widgets;

pub use app::App;
