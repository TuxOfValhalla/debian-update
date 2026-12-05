//! Budgets and a ladder. Above the soft limit the feature steps down its ladder (the program does the
//! work, here in `on_change`); a reservation over the feature's own limit is refused before anything
//! is allocated; when memory use falls, the feature steps back up. The README shows this program.

use norse_rustguard::Budget;
use std::time::Duration;

fn main() {
    let guard = norse_rustguard::builder!()
        .process_budget(Budget::rss_mib(64, 1024)) // the whole program: soft 64 MiB, hard 1 GiB
        .hysteresis(85, Duration::ZERO) // for the demo only: no waiting between steps
        .start();
    let glass = guard
        .feature("ui.glass", "Draws the frosted-glass effect")
        .ladder(&["no-blur", "single-buffer"])
        .budget(Budget::reserved_mib(64, 128)) // this feature's reservations
        .register();
    glass.on_change(|state| println!("ui.glass is now {state}"));

    if let Err(refused) = glass.reserve(256 << 20) {
        println!("refused: {refused}"); // over the feature's hard limit: nothing was allocated
    }
    let lease = glass.reserve(96 << 20).expect("within the limit");
    let picture = vec![1u8; lease.bytes() as usize]; // memory use goes up by 96 MiB
    guard.tick_now(); // measure and apply the budgets now (a thread does this every second)
    guard.tick_now();
    drop((picture, lease)); // memory use falls again
    guard.tick_now();
    guard.tick_now();
}
