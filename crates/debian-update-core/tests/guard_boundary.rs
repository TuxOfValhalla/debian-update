//! `debian-update-core::guard` is the only place that uses NorseRustGuard directly
//! (`docs/PROJECT_PLAN_2.0.md` §3.1). This test reads the workspace sources and fails on any other use.

use std::path::{Path, PathBuf};

const ALLOWED_SOURCE: &str = "crates/debian-update-core/src/guard.rs";
const ALLOWED_MANIFEST: &str = "crates/debian-update-core/Cargo.toml";

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs")
            || p.file_name().is_some_and(|n| n == "Cargo.toml")
        {
            out.push(p);
        }
    }
}

#[test]
fn only_the_guard_module_uses_the_crate_directly() {
    let root = workspace();
    let mut files = Vec::new();
    walk(&root.join("crates"), &mut files);
    assert!(files.len() >= 4, "found too few files under crates/");
    let mut offenders = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap_or(&f)
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let hit = if rel.ends_with("Cargo.toml") {
            text.lines()
                .any(|l| l.trim_start().starts_with(concat!("norse", "-rustguard")))
        } else {
            text.contains(concat!("norse", "_rustguard"))
        };
        if hit && rel != ALLOWED_SOURCE && rel != ALLOWED_MANIFEST {
            offenders.push(rel);
        }
    }
    assert!(
        offenders.is_empty(),
        "use debian_update_core::guard instead of NorseRustGuard directly in: {offenders:?}"
    );
}

#[test]
fn the_boundary_test_sees_the_guard_module() {
    let text = std::fs::read_to_string(workspace().join(ALLOWED_SOURCE)).unwrap_or_default();
    assert!(
        text.contains(concat!("norse", "_rustguard")),
        "the allowed file must exist and use the crate, or the test above proves nothing"
    );
}
