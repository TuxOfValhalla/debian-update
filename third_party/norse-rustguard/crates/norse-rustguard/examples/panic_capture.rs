//! A panic inside `run` is caught: the feature is switched off for the rest of the run (its state may
//! be broken), one record is written right away, and the program goes on.
//!
//! The usual panic message still appears on stderr: RustGuard calls the panic hook that was there
//! before it.

fn main() {
    let guard = norse_rustguard::init!();
    let thumbs = guard
        .feature("thumbs", "Makes small previews of pictures")
        .register();

    let result = thumbs.run(|| -> u32 { panic!("the picture decoder found a broken file") });
    if let Err(refused) = result {
        println!("{refused}");
    }
    println!("thumbs enabled: {}", thumbs.is_enabled());
    if let Some(log) = guard.log_path() {
        println!("log: {}", log.display());
    }
}
