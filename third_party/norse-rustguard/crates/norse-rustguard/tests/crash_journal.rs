//! The crash journal across processes: a child process aborts inside a native scope, and the next
//! start finds the marker and starts the feature switched off.

use norse_rustguard::{Guard, GuardBuilder, LogConfig, State, recorder};
use std::path::Path;
use std::process::{Command, Stdio};

const CHILD: &str = "NORSE_RUSTGUARD_CRASH_CHILD";
const TEST: &str = "a_crash_inside_native_code_starts_the_feature_off_next_time";

fn guard(dir: &Path) -> Guard {
    GuardBuilder::new("crashtest")
        .log(LogConfig::dir(dir))
        .overrides_from_env(false)
        .start_detached()
}

#[test]
fn a_crash_inside_native_code_starts_the_feature_off_next_time() {
    if let Some(dir) = std::env::var_os(CHILD) {
        // The child: enter native code and die the way a segfault or abort in C would.
        let g = guard(Path::new(&dir));
        let f = g
            .feature("native.decoder", "Decodes images with a C library")
            .register();
        let _n = f.enter_native();
        std::process::abort();
    }

    let dir = std::env::temp_dir().join(format!("norse-rustguard-crash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let exe = std::env::current_exe().unwrap();
    let args = ["--exact", TEST, "--test-threads=1"];
    // `ulimit -c 0` keeps the abort from writing a core dump.
    let mut cmd = if Path::new("/bin/sh").exists() {
        let mut c = Command::new("/bin/sh");
        c.arg("-c")
            .arg("ulimit -c 0 2>/dev/null; exec \"$0\" \"$@\"")
            .arg(&exe)
            .args(args);
        c
    } else {
        let mut c = Command::new(&exe);
        c.args(args);
        c
    };
    let status = cmd
        .env(CHILD, &dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "the child must have aborted");
    let journal = dir.join("journal");
    assert_eq!(
        std::fs::read_dir(&journal).unwrap().count(),
        1,
        "the marker survived the crash"
    );

    // Next start: the feature is off, with one sentence, and the marker is used up.
    let g = guard(&dir);
    assert!(
        g.doctor()
            .iter()
            .any(|f| f.sentence.contains("native.decoder"))
    );
    let f = g
        .feature("native.decoder", "Decodes images with a C library")
        .register();
    assert_eq!(f.state(), State::Off);
    assert_eq!(
        f.reason().as_deref(),
        Some(
            "\"native.decoder\" stopped the program last time, so it is switched off for this run."
        )
    );
    assert_eq!(std::fs::read_dir(&journal).unwrap().count(), 0);
    let recs = recorder::read_records(dir.join("rustguard.log")).unwrap();
    let off = recs.iter().find(|r| r.ev == "feature.off").unwrap();
    assert_eq!(
        off.d
            .as_ref()
            .and_then(|d| d.get("cause"))
            .and_then(|c| c.as_str()),
        Some("crash-journal")
    );
    drop(g);

    // The run after that tries again.
    let g = guard(&dir);
    assert!(
        g.feature("native.decoder", "Decodes images with a C library")
            .register()
            .is_enabled()
    );
    drop(g);
    let _ = std::fs::remove_dir_all(&dir);
}
