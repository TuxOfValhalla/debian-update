//! Step 1: a switch. `try_run` counts errors; after two the breaker switches the feature off for the
//! rest of the run, and every later call is refused with one sentence.

use norse_rustguard::Breaker;
use std::time::Duration;

fn main() {
    let guard = norse_rustguard::init!();
    let sound = guard
        .feature("sound", "Plays a click when a screenshot is taken")
        .breaker(Breaker::off_for_session().trips_after(2, Duration::from_secs(60)))
        .register();

    for attempt in 1..=4 {
        match sound.try_run(|| play_click(attempt)) {
            Ok(()) => println!("{attempt}: click"),
            Err(e) => println!("{attempt}: {e}"),
        }
    }
    println!("\n{}", guard.describe());
}

/// Stands in for real work: the first click works, then the sound player disappears.
fn play_click(attempt: u32) -> Result<(), String> {
    if attempt == 1 {
        Ok(())
    } else {
        Err("no sound player was found".into())
    }
}
