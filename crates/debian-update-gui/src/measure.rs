//! Spike S1's measurements (`docs/research/gui/spike-s1.md`, `tools/gui/measure.sh`). Only with
//! `DEBIAN_UPDATE_GUI_MEASURE=1`; otherwise the window writes nothing.
//!
//! On stderr, one line each:
//!
//! * `renderer=...`: the renderer, the adapter and its driver, as the graphics stack names them;
//! * `first-ui-ms=N`: from the start of `main` to the end of the first frame's UI pass;
//! * `first-frame-ms=N`: to the start of the second frame, which egui runs only after the first
//!   was handed to the compositor (in this mode the window asks for exactly one extra frame);
//! * `frame=N ms=M`: every later frame. At rest there must be none.

use eframe::egui;
use std::time::Instant;

/// The environment variable that turns the lines on.
pub const ENV: &str = "DEBIAN_UPDATE_GUI_MEASURE";

/// Whether the lines are on.
pub fn on() -> bool {
    std::env::var_os(ENV).is_some_and(|v| !v.is_empty() && v != "0")
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

/// Called before frame `n` (counted from 1) is drawn.
pub fn before(n: u64, start: Instant) {
    match n {
        1 => {}
        2 => eprintln!("first-frame-ms={:.1}", ms(start)),
        n => eprintln!("frame={n} ms={:.1}", ms(start)),
    }
}

/// Called after frame `n` was drawn.
pub fn after(ctx: &egui::Context, n: u64, start: Instant) {
    if n == 1 {
        eprintln!("first-ui-ms={:.1}", ms(start));
        ctx.request_repaint();
    }
}
