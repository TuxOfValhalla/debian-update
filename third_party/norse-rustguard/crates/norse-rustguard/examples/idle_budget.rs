//! A budget on a value the program measures itself: processor use while the program is idle.
//!
//! RustGuard has no "idle CPU" resource, and needs none: the program knows when it is idle, measures
//! its own processor time over that stretch, and reports it with `Guard::measure`. A budget on
//! `Resource::Custom` with the same name does the rest (ladder, pause, hysteresis, log). Here one idle
//! period wastes processor time on purpose (a busy wait, the kind of bug this budget catches), so the
//! animations step down; when idle use is low again they come back.

use norse_rustguard::{Budget, GuardBuilder};
use std::time::{Duration, Instant};

/// Processor time this process has used so far, in clock ticks (`/proc/self/stat`, utime + stime).
/// `None` where it cannot be read (not Linux); the example then reports nothing.
fn cpu_ticks() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_name = &stat[stat.rfind(')')? + 2..];
    let mut fields = after_name.split_ascii_whitespace().skip(11); // field 14 is utime
    let utime: u64 = fields.next()?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime + stime)
}

/// One idle stretch of `length`; `busy` simulates a bug that spins instead of sleeping. Returns the
/// processor use over the stretch in percent of one core (clock ticks are normally 10 ms).
fn idle_period(length: Duration, busy: bool) -> Option<u64> {
    let start_ticks = cpu_ticks()?;
    let start = Instant::now();
    if busy {
        while start.elapsed() < length {
            std::hint::spin_loop();
        }
    } else {
        std::thread::sleep(length);
    }
    let used_ms = (cpu_ticks()? - start_ticks) * 10;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).ok()?.max(1);
    Some(used_ms * 100 / elapsed_ms)
}

fn main() {
    let guard = GuardBuilder::new("idle-budget-demo")
        // Idle processor use: soft 20 %, hard 60 % of one core.
        .process_budget(Budget::custom("idle_cpu_percent", 20, 60))
        .sampler(Duration::ZERO) // for the demo: the program ticks itself, right after measuring
        .hysteresis(85, Duration::ZERO) // for the demo only: no waiting between steps
        .start();
    let animations = guard
        .feature("ui.animations", "Animates the thumbnails")
        .ladder(&["fewer-frames"])
        .register();
    animations.on_change(|state| println!("  ui.animations is now {state}"));

    for (round, busy) in [false, true, false].into_iter().enumerate() {
        match idle_period(Duration::from_millis(200), busy) {
            Some(percent) => {
                println!("idle period {round}: {percent} % of one core");
                guard.measure("idle_cpu_percent", percent);
            }
            None => println!("idle period {round}: processor time cannot be read here"),
        }
        guard.tick_now(); // the sampler thread would do this every second
    }
    println!("ui.animations ends {}", animations.state());
}
