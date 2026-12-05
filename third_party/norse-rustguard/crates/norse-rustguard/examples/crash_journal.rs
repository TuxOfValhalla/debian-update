//! The crash journal. This example starts itself as a child process that dies inside native code
//! (`abort`, standing in for a segfault in a C library). The next start finds the marker the child
//! left behind and starts the feature switched off, with one sentence.

use std::process::Command;

fn main() {
    if std::env::args().any(|a| a == "--crash") {
        let guard = norse_rustguard::init!();
        let decoder = guard
            .feature("decoder", "Decodes pictures with a C library")
            .register();
        let _native = decoder.enter_native(); // marker on disk while the C code runs
        std::process::abort(); // the C library crashes
    }

    let exe = std::env::current_exe().expect("own path");
    let status = Command::new(exe)
        .arg("--crash")
        .status()
        .expect("start the child");
    println!("child process ended: {status}");

    // The next start of the program.
    let guard = norse_rustguard::init!();
    let decoder = guard
        .feature("decoder", "Decodes pictures with a C library")
        .register();
    println!(
        "decoder is {}: {}",
        decoder.state(),
        decoder.reason().unwrap_or_default()
    );
}
