//! Snap: the pending refreshes, from `snap refresh --list`. Snap is supported but fully optional
//! (`docs/PROJECT_PLAN_2.0.md` §9.1, answer 10). **Report only**: never `snap refresh` itself.
//!
//! **Not verified.** No snap output has been captured on Debian: the build container has no snap
//! (fixture `snap_refresh_list`, rc 127), and snapd needs a running systemd, which the container
//! does not have. Only two paths are proven: "not installed" (the capture) and "failed" (exit code,
//! time-out). When snap runs and exits 0, the result is [`SnapCheck::Unverified`]: the names are
//! read the way 1.0 read them (`tail -n +2 | awk '{print $1}'`, that is a heading line, then one
//! snap per line with the name first), so 1.0's behaviour is kept, but the check state stays
//! `unknown` until a capture from a machine with snap (D3, the owner's Debian) confirms the format.
//! Output that does not even fit 1.0's reading gives no names at all.

use crate::runner::{Cmd, CommandRunner};
use std::time::Duration;

/// snap on Debian (package `snapd`).
pub const SNAP: &str = "/usr/bin/snap";

/// How long `snap refresh --list` may take: snapd asks the store.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(60);

/// The result of `snap refresh --list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapCheck {
    /// snap ran and exited 0. The names were read as 1.0 read them; the format is not verified.
    Unverified(Vec<String>),
    /// snap is not installed: nothing to check.
    NotInstalled,
    /// snap failed (exit code, time-out, snapd not reachable).
    Failed(String),
}

/// `snap refresh --list`.
pub fn list_cmd() -> Cmd {
    Cmd::parsed(SNAP)
        .args(["refresh", "--list"])
        .timeout(LIST_TIMEOUT)
}

/// Runs `snap refresh --list`.
pub fn updates(runner: &dyn CommandRunner) -> SnapCheck {
    let out = match runner.run(&list_cmd()) {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SnapCheck::NotInstalled,
        Err(e) => return SnapCheck::Failed(format!("snap could not run: {e}")),
    };
    if out.timed_out {
        return SnapCheck::Failed("snap timed out".into());
    }
    if !out.success() {
        let first = out.stderr_text().lines().next().unwrap_or("").to_owned();
        return SnapCheck::Failed(match out.code {
            Some(c) if first.is_empty() => format!("snap exited with code {c}"),
            Some(c) => format!("snap exited with code {c}: {first}"),
            None => "snap was stopped by a signal".into(),
        });
    }
    SnapCheck::Unverified(names_as_1_0_read_them(&out.stdout_text()))
}

/// 1.0's reading: skip the first line, take the first field of every other line. Any name that is
/// not a plausible snap name (lower-case letters, digits, `-`) makes the whole list empty.
fn names_as_1_0_read_them(text: &str) -> Vec<String> {
    let names: Vec<&str> = text
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    if names.iter().all(|n| plausible(n)) {
        names.into_iter().map(str::to_owned).collect()
    } else {
        Vec::new()
    }
}

fn plausible(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::{FakeRunner, fixtures::SID_CONTAINER};

    #[test]
    fn the_container_has_no_snap() {
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("runner");
        assert_eq!(updates(&fake), SnapCheck::NotInstalled);
        let calls = fake.calls_to("snap");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].argv[1..], ["refresh", "--list"]);
    }

    /// Made-up output: there is no Debian capture with snap. These tests prove the rules (1.0's
    /// reading, exit codes), not the format snap really prints.
    struct Says(&'static str, &'static str, Option<i32>);
    impl CommandRunner for Says {
        fn run(&self, _: &Cmd) -> std::io::Result<Output> {
            Ok(Output {
                code: self.2,
                stdout: self.0.as_bytes().to_vec(),
                stderr: self.1.as_bytes().to_vec(),
                timed_out: self.2.is_none(),
            })
        }
    }

    #[test]
    fn exit_0_is_never_more_than_unverified() {
        assert_eq!(
            updates(&Says("heading\nfirefox 1 2\ncore22 3 4\n", "", Some(0))),
            SnapCheck::Unverified(vec!["firefox".into(), "core22".into()])
        );
        assert_eq!(
            updates(&Says("", "", Some(0))),
            SnapCheck::Unverified(vec![])
        );
        // Not even 1.0's shape: no names rather than wrong ones.
        assert_eq!(
            updates(&Says("heading\nSome Sentence here\n", "", Some(0))),
            SnapCheck::Unverified(vec![])
        );
    }

    #[test]
    fn exit_codes_and_time_outs_fail() {
        assert!(matches!(
            updates(&Says("", "error: something\n", Some(1))),
            SnapCheck::Failed(m) if m.contains("code 1") && m.contains("error: something")
        ));
        assert!(matches!(updates(&Says("", "", None)), SnapCheck::Failed(_)));
    }
}
