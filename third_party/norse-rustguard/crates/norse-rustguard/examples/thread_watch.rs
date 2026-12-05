//! Watched threads. A thread that stops beating pauses its feature until it beats again; a thread
//! that panics returns `None` and its feature is switched off. RustGuard never stops a thread.

use norse_rustguard::StallGuard;
use std::thread::sleep;
use std::time::Duration;

fn main() {
    let guard = norse_rustguard::builder!()
        .sampler(Duration::from_millis(100)) // check often for the demo (default: every second)
        .start();
    let uploads = guard
        .feature("uploads", "Uploads finished pictures")
        .register();
    let stall = StallGuard::after(Duration::from_millis(300));
    let worker = guard
        .spawn_watched(&uploads, "uploader", stall, |hb| {
            hb.beat();
            sleep(Duration::from_millis(1500)); // stuck, for example on a server that does not answer
            hb.beat();
            "uploaded"
        })
        .expect("start the thread");
    sleep(Duration::from_millis(1000));
    println!(
        "while stuck: {}: {}",
        uploads.state(),
        uploads.reason().unwrap_or_default()
    );
    println!("thread returned {:?}", worker.join().expect("join"));
    sleep(Duration::from_millis(300));
    println!("afterwards: {}", uploads.state());

    let thumbs = guard.feature("thumbs", "Makes small previews").register();
    let crashed = guard.spawn(&thumbs, "thumbnailer", |_| -> u32 {
        panic!("broken picture")
    });
    println!(
        "thumbnailer returned {:?}",
        crashed.expect("start").join().expect("join")
    );
    println!(
        "thumbs: {}: {}",
        thumbs.state(),
        thumbs.reason().unwrap_or_default()
    );
}
