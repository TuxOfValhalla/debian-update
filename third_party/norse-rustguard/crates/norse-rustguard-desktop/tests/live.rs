//! The probe against the real desktop of the person running the tests. Ignored by default and only
//! active with `RUSTGUARD_LIVE_DESKTOP=1`:
//!
//! ```sh
//! RUSTGUARD_LIVE_DESKTOP=1 cargo test -p norse-rustguard-desktop --test live -- --ignored --nocapture
//! ```
//!
//! It only reads: environment variables, the compositor's list of globals, and the name of the
//! process that owns the Wayland socket. It never touches a window, the mouse or the keyboard.

use norse_rustguard_desktop::{Confidence, Session};

#[test]
#[ignore = "reads the real desktop; set RUSTGUARD_LIVE_DESKTOP=1 and run with --ignored"]
fn the_real_desktop_is_found() {
    if std::env::var("RUSTGUARD_LIVE_DESKTOP").as_deref() != Ok("1") {
        eprintln!("RUSTGUARD_LIVE_DESKTOP is not 1: nothing checked");
        return;
    }
    let found = norse_rustguard_desktop::probe();
    for f in found.facts() {
        println!("{} = {} ({})", f.key, f.value, f.source);
    }
    println!(
        "elapsed {:?}, identity method {:?}",
        found.elapsed, found.identity_method
    );
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        assert_ne!(found.session, Session::Wayland);
        return;
    }
    assert_eq!(found.session, Session::Wayland, "{:?}", found.problem);
    assert_eq!(found.problem, None);
    assert!(found.global("wl_compositor").is_some());
    assert!(found.globals.len() >= 5, "{:?}", found.globals);
    assert_eq!(found.confidence, Confidence::High);
    if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some() {
        assert_eq!(found.compositor.as_deref(), Some("hyprland"));
        assert_eq!(found.env_mismatch, None);
    }
    assert!(found.elapsed < std::time::Duration::from_millis(300));
}

/// Measurement (not a check): 50 probes of the real desktop. Same switch as above:
/// `RUSTGUARD_LIVE_DESKTOP=1 cargo test --release -p norse-rustguard-desktop --test live -- --ignored --nocapture measure`.
#[test]
#[ignore = "measurement against the real desktop"]
fn measure_live_probe_time() {
    if std::env::var("RUSTGUARD_LIVE_DESKTOP").as_deref() != Ok("1") {
        return;
    }
    let mut times: Vec<_> = (0..50)
        .map(|_| norse_rustguard_desktop::probe().elapsed)
        .collect();
    times.sort();
    println!(
        "live probe, {} runs: min {:?}, median {:?}, max {:?}",
        times.len(),
        times[0],
        times[times.len() / 2],
        times[times.len() - 1]
    );
}
