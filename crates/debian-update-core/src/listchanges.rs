//! NEWS.Debian of the downloaded packages, before `Continue?` (D16a): `apt-listchanges`, news only,
//! as plain text.
//!
//! The run is read-only and quiet, whatever `/etc/apt/listchanges.conf` says, without touching it:
//!
//! * `--profile=debian-update`: a profile no config file has, so none of its settings apply (the
//!   `[apt]` profile of Debian's file has `frontend=pager`, `email_address=root` and `save_seen`).
//! * `--which=news --frontend=text --headers`: NEWS.Debian only, printed to stdout, with one
//!   `--- News for <package> ---` heading per package. stdout is a pipe and stdin is closed, so
//!   apt-listchanges never opens a pager or asks (`confirm` is off without a profile).
//! * `--email-address=none`: no mail. `--save-seen=none`: the seen database is kept in memory only,
//!   so nothing is written (checked in the capture: `listchanges_writes` lists no file).
//!   `--no-network`: never fetches a changelog.
//!
//! What counts as new is apt-listchanges' own rule: entries that the installed version's
//! NEWS.Debian does not have. A package that is not installed yet gives no news.
//!
//! The headings are translated, so the call runs with `LC_ALL=C` ([`Cmd::parsed`]); the news text
//! itself is the same in every language (captured in `sid-container-listbugs-20261121`).
//!
//! The install hook: Debian's `/etc/apt/apt.conf.d/20listchanges` runs `apt-listchanges --apt`
//! again in `DPkg::Pre-Install-Pkgs`. With `apt-get -y` it prints the news a second time as text,
//! mails root when a `sendmail` is installed and writes `/var/lib/apt/listchanges`. The install
//! step sets [`HOOK_ENV`] for its one run, so the hook exits at once (see [`install_hooks`]).

use crate::runner::{Cmd, CommandRunner};
use std::io;
use std::path::PathBuf;
use std::time::Duration;

/// The program.
pub const APT_LISTCHANGES: &str = "/usr/bin/apt-listchanges";
/// `apt-config`, for [`install_hooks`].
pub const APT_CONFIG: &str = "/usr/bin/apt-config";
/// Time limit for one news run (it unpacks every `.deb`).
pub const TIMEOUT: Duration = Duration::from_secs(120);
/// At most this many packages with news are kept.
pub const MAX_PACKAGES: usize = 100;
/// At most this many lines per package; a longer text ends with [`CUT`].
pub const MAX_LINES: usize = 200;
/// At most this many characters per line (longer lines end with `...`).
pub const MAX_LINE_CHARS: usize = 300;
/// The last line of a text that was cut at [`MAX_LINES`].
pub const CUT: &str = "[...]";

/// The environment variable that makes the `apt-listchanges --apt` hook exit at once, without
/// output, mail or a write to its seen database. The install step sets it for its one run.
pub const HOOK_ENV: (&str, &str) = ("APT_LISTCHANGES_FRONTEND", "none");

/// The result of [`news`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewsCheck {
    /// apt-listchanges ran: (package, plain text lines) for each package with news, in its order.
    /// Empty when there is none.
    Ok(Vec<(String, Vec<String>)>),
    /// `apt-listchanges` is not installed.
    NotInstalled,
    /// It ran but failed or timed out; never read as "no news".
    Failed(String),
}

/// The news call for `debs`: only paths that end in `.deb` and are valid UTF-8 (apt-listchanges
/// stops at the first other one).
pub fn command(debs: &[PathBuf]) -> Cmd {
    Cmd::parsed(APT_LISTCHANGES)
        .args([
            "--profile=debian-update",
            "--which=news",
            "--frontend=text",
            "--email-address=none",
            "--save-seen=none",
            "--no-network",
            "--headers",
        ])
        .args(deb_args(debs))
        .timeout(TIMEOUT)
}

fn deb_args(debs: &[PathBuf]) -> Vec<String> {
    debs.iter()
        .filter_map(|p| p.to_str())
        .filter(|p| p.ends_with(".deb") && !p.starts_with('-'))
        .map(str::to_owned)
        .collect()
}

/// The NEWS.Debian entries of the downloaded `.deb`s (`/var/cache/apt/archives/*.deb`) that are
/// newer than the installed packages, as the normal user. No `.deb`: `Ok` and empty, without a
/// call.
pub fn news(runner: &dyn CommandRunner, debs: &[PathBuf]) -> NewsCheck {
    if deb_args(debs).is_empty() {
        return NewsCheck::Ok(Vec::new());
    }
    let out = match runner.run(&command(debs)) {
        Ok(out) => out,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return NewsCheck::NotInstalled,
        Err(e) => return NewsCheck::Failed(format!("apt-listchanges could not run: {e}")),
    };
    if out.timed_out {
        return NewsCheck::Failed(format!(
            "apt-listchanges timed out after {} s",
            TIMEOUT.as_secs()
        ));
    }
    if !out.success() {
        return NewsCheck::Failed(failure_reason(
            "apt-listchanges",
            out.code,
            &out.stderr_text(),
        ));
    }
    NewsCheck::Ok(parse_news(&out.stdout_text()))
}

/// The last non-empty line of a failed tool's stderr (plain text, without the `tool: ` prefix), or
/// its exit code.
pub(crate) fn failure_reason(tool: &str, code: Option<i32>, stderr: &str) -> String {
    let line = stderr
        .lines()
        .map(|l| plain_text(l, MAX_LINE_CHARS))
        .rfind(|l| !l.is_empty());
    match (line, code) {
        (Some(l), _) => {
            let l = l
                .strip_prefix(&format!("{tool}: "))
                .map(str::to_owned)
                .unwrap_or(l);
            format!("{tool}: {l}")
        }
        (None, Some(c)) => format!("{tool} exited with code {c}"),
        (None, None) => format!("{tool} was stopped by a signal"),
    }
}

/// Reads `apt-listchanges --headers --which=news` output (`LC_ALL=C`): each package starts with
/// `--- News for <package> ---`; what comes before the first heading (progress line, title) is
/// left out. Blank lines at the start and end of a text are dropped, lines are made plain
/// ([`plain_text`]) and sizes are capped.
pub fn parse_news(text: &str) -> Vec<(String, Vec<String>)> {
    let mut all: Vec<(String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        if let Some(pkg) = line
            .strip_prefix("--- News for ")
            .and_then(|r| r.strip_suffix(" ---"))
        {
            all.push((plain_text(pkg, MAX_LINE_CHARS), Vec::new()));
        } else if let Some((_, lines)) = all.last_mut() {
            lines.push(plain_text(line, MAX_LINE_CHARS));
        }
    }
    for (_, lines) in &mut all {
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        let lead = lines.iter().take_while(|l| l.is_empty()).count();
        lines.drain(..lead);
        if lines.len() > MAX_LINES {
            lines.truncate(MAX_LINES - 1);
            lines.push(CUT.to_owned());
        }
    }
    all.retain(|(pkg, lines)| !pkg.is_empty() && !lines.is_empty());
    all.truncate(MAX_PACKAGES);
    all
}

/// Which of the two tools apt runs as a `DPkg::Pre-Install-Pkgs` hook (from `apt-config dump`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstallHooks {
    /// `apt-listbugs apt` (`/etc/apt/apt.conf.d/10apt-listbugs`): asks on the terminal before
    /// the install when a package has a release-critical bug, also with `apt-get -y`.
    pub listbugs: bool,
    /// `apt-listchanges --apt` (`/etc/apt/apt.conf.d/20listchanges`): shows the news again, may
    /// mail root and writes its seen database.
    pub listchanges: bool,
}

impl InstallHooks {
    /// The environment the install step sets so these hooks stay quiet: [`HOOK_ENV`] and
    /// [`listbugs::HOOK_ENV`](crate::listbugs::HOOK_ENV). Both are harmless without the hook, so
    /// the install may also set them always.
    pub fn quiet_env(&self) -> Vec<(&'static str, &'static str)> {
        let mut v = Vec::new();
        if self.listbugs {
            v.push(crate::listbugs::HOOK_ENV);
        }
        if self.listchanges {
            v.push(HOOK_ENV);
        }
        v
    }
}

/// `apt-config dump` as the normal user (`LC_ALL=C`).
pub fn config_dump_cmd() -> Cmd {
    Cmd::parsed(APT_CONFIG)
        .arg("dump")
        .timeout(Duration::from_secs(30))
}

/// The install hooks apt has configured; `None` when `apt-config` did not run.
pub fn install_hooks(runner: &dyn CommandRunner) -> Option<InstallHooks> {
    let out = runner.run(&config_dump_cmd()).ok()?;
    (out.success() && !out.timed_out).then(|| parse_hooks(&out.stdout_text()))
}

/// Reads the `DPkg::Pre-Install-Pkgs::` entries of `apt-config dump`.
pub fn parse_hooks(dump: &str) -> InstallHooks {
    let mut h = InstallHooks::default();
    for line in dump.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        if !key.eq_ignore_ascii_case("DPkg::Pre-Install-Pkgs::") {
            continue;
        }
        let program = value
            .trim()
            .trim_end_matches(';')
            .trim_matches('"')
            .split_whitespace()
            .next()
            .unwrap_or("");
        match program.rsplit('/').next() {
            Some("apt-listbugs") => h.listbugs = true,
            Some("apt-listchanges") => h.listchanges = true,
            _ => {}
        }
    }
    h
}

/// One line of tool text, safe for a terminal: escape sequences (CSI, OSC such as hyperlinks) and
/// other control characters removed, tabs as spaces, emoji and bidirectional overrides removed,
/// trailing space trimmed, and at most `max_chars` characters (a longer line ends with `...`).
pub fn plain_text(line: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(line.len().min(max_chars * 4));
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => match chars.next() {
                // CSI: parameters up to a final byte in @..~.
                Some('[') => {
                    for n in chars.by_ref() {
                        if ('@'..='~').contains(&n) {
                            break;
                        }
                    }
                }
                // OSC (and DCS, APC, PM, SOS): up to BEL or ESC \.
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    while let Some(n) = chars.next() {
                        if n == '\u{7}' {
                            break;
                        }
                        if n == '\u{1b}' {
                            if chars.peek() == Some(&'\\') {
                                chars.next();
                            }
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\t' => out.push(' '),
            c if c.is_control() || is_hidden_or_emoji(c) => {}
            c => out.push(c),
        }
    }
    let trimmed = out.trim_end();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_owned();
    }
    let mut cut: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
    cut.push_str("...");
    cut
}

fn is_hidden_or_emoji(c: char) -> bool {
    matches!(c as u32,
        0x200B..=0x200F      // zero-width space/joiners, LRM/RLM
        | 0x202A..=0x202E    // bidirectional embeddings and overrides
        | 0x2066..=0x2069    // bidirectional isolates
        | 0xFE00..=0xFE0F    // variation selectors
        | 0xFEFF             // byte order mark
        | 0x2600..=0x27BF    // symbols and dingbats
        | 0x1F000..=0x1FAFF  // emoji, pictographs, flags
        | 0xE0000..=0xE007F) // tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::FakeRunner;
    use crate::testkit::fixtures::{Fixture, SID_CONTAINER, SID_CONTAINER_LISTBUGS};

    fn archives() -> Vec<PathBuf> {
        Fixture::load(SID_CONTAINER_LISTBUGS, "archives_debs")
            .expect("archives_debs")
            .stdout_text()
            .lines()
            .map(PathBuf::from)
            .collect()
    }

    fn fake() -> FakeRunner {
        FakeRunner::from_listbugs_capture(SID_CONTAINER_LISTBUGS).expect("listbugs fixtures")
    }

    #[test]
    fn news_of_the_captured_upgrade_from_trixie() {
        let fake = fake();
        let NewsCheck::Ok(news) = news(&fake, &archives()) else {
            panic!("news")
        };
        let pkgs: Vec<&str> = news.iter().map(|(p, _)| p.as_str()).collect();
        // util-linux's news came with libblkid1 (same source, seen first); dash, exim4-config,
        // util-linux and the other libraries have none.
        assert_eq!(
            pkgs,
            [
                "exim4-base",
                "libblkid1",
                "sudo",
                "tzdata",
                "unattended-upgrades"
            ]
        );
        let sudo = &news[2].1;
        assert_eq!(sudo[0], "sudo (1.9.17p2-7) unstable; urgency=medium");
        assert!(sudo.iter().any(|l| l.contains("Defaults secure_path")));
        assert!(!sudo.first().is_some_and(|l| l.is_empty()));
        assert!(!sudo.last().is_some_and(|l| l.is_empty()));
        // The title and progress line before the first heading are not news.
        assert!(
            news.iter()
                .flat_map(|(_, l)| l)
                .all(|l| !l.starts_with("apt-listchanges:"))
        );

        let call = &fake.calls_to("apt-listchanges")[0];
        assert_eq!(call.env, [("LC_ALL".to_string(), "C".to_string())]);
        for flag in [
            "--which=news",
            "--frontend=text",
            "--email-address=none",
            "--save-seen=none",
        ] {
            assert!(call.argv.iter().any(|a| a == flag), "{flag}");
        }
    }

    #[test]
    fn the_news_text_does_not_depend_on_the_language() {
        let c = Fixture::load(SID_CONTAINER_LISTBUGS, "listchanges_news").expect("C");
        let nb = Fixture::load(SID_CONTAINER_LISTBUGS, "nb_listchanges_news").expect("nb");
        assert_eq!(parse_news(&c.stdout_text()), parse_news(&nb.stdout_text()));
    }

    #[test]
    fn the_capture_wrote_no_file() {
        let w = Fixture::load(SID_CONTAINER_LISTBUGS, "listchanges_writes").expect("writes");
        assert_eq!((w.code, w.stdout_text()), (0, String::new()));
    }

    #[test]
    fn a_package_without_news_gives_an_empty_list() {
        let fake = fake();
        let dash: Vec<PathBuf> = archives()
            .into_iter()
            .filter(|p| p.to_string_lossy().contains("/dash_"))
            .collect();
        assert_eq!(news(&fake, &dash), NewsCheck::Ok(Vec::new()));
    }

    #[test]
    fn no_debs_means_no_call() {
        let fake = FakeRunner::new();
        assert_eq!(news(&fake, &[]), NewsCheck::Ok(Vec::new()));
        assert_eq!(
            news(
                &fake,
                &[PathBuf::from("/tmp/x.txt"), PathBuf::from("-v.deb")]
            ),
            NewsCheck::Ok(Vec::new())
        );
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn a_failed_run_is_failed_not_empty() {
        let fake = fake();
        let missing = [PathBuf::from("/var/cache/apt/archives/no-such_1_all.deb")];
        assert_eq!(
            news(&fake, &missing),
            NewsCheck::Failed(
                "apt-listchanges: /var/cache/apt/archives/no-such_1_all.deb does not exist or is not a file"
                    .into()
            )
        );
    }

    #[test]
    fn not_installed() {
        let f = Fixture::load(SID_CONTAINER_LISTBUGS, "listchanges_missing").expect("missing");
        assert_eq!(f.code, 127);
        let fake = FakeRunner::new().not_installed(APT_LISTCHANGES);
        assert_eq!(news(&fake, &archives()), NewsCheck::NotInstalled);
    }

    struct TimedOut;
    impl CommandRunner for TimedOut {
        fn run(&self, _: &Cmd) -> io::Result<Output> {
            Ok(Output {
                code: None,
                timed_out: true,
                ..Output::default()
            })
        }
    }

    #[test]
    fn a_time_out_is_failed() {
        assert!(
            matches!(news(&TimedOut, &archives()), NewsCheck::Failed(m) if m.contains("timed out"))
        );
    }

    #[test]
    fn sizes_are_capped() {
        let mut text = String::from("--- News for big ---\n");
        for i in 0..MAX_LINES * 2 {
            text.push_str(&format!("line {i} {}\n", "x".repeat(MAX_LINE_CHARS)));
        }
        let news = parse_news(&text);
        let lines = &news[0].1;
        assert_eq!(lines.len(), MAX_LINES);
        assert_eq!(lines.last().map(String::as_str), Some(CUT));
        assert!(lines.iter().all(|l| l.chars().count() <= MAX_LINE_CHARS));
        assert!(lines[0].ends_with("..."));
    }

    #[test]
    fn plain_text_removes_escapes_controls_and_emoji() {
        let osc8 = "\u{1b}]8;;https://bugs.debian.org/1\u{1b}\\b1 - #1 - title\u{1b}]8;;\u{1b}\\";
        assert_eq!(plain_text(osc8, 100), "b1 - #1 - title");
        assert_eq!(plain_text("\u{1b}[1;31mred\u{1b}[0m\tok\r", 100), "red ok");
        assert_eq!(
            plain_text("fix \u{1F41B} bug \u{2705}\u{FE0F} \u{202E}evil", 100),
            "fix  bug  evil"
        );
        assert_eq!(plain_text("Ærlig talt, Größe", 100), "Ærlig talt, Größe");
        assert_eq!(plain_text("abcdefgh", 6), "abc...");
    }

    #[test]
    fn hooks_from_the_captured_apt_config() {
        let fake = fake();
        let h = install_hooks(&fake).expect("apt-config");
        assert_eq!(
            h,
            InstallHooks {
                listbugs: true,
                listchanges: true
            }
        );
        assert_eq!(
            h.quiet_env(),
            [
                ("APT_LISTBUGS_FRONTEND", "none"),
                ("APT_LISTCHANGES_FRONTEND", "none")
            ]
        );
        // The plain image has neither.
        let plain = Fixture::load(SID_CONTAINER, "apt_config_dump").expect("dump");
        assert_eq!(parse_hooks(&plain.stdout_text()), InstallHooks::default());
        assert!(install_hooks(&FakeRunner::new()).is_none());
    }

    /// The install with `apt-get -y` through a pty (`script`), as D16 runs it: by default the
    /// listbugs hook stops at its question (cut off after 30 s), the listchanges hook prints the
    /// news again, mails root and writes its database; with both variables set, neither runs.
    #[test]
    fn the_captured_install_hooks_and_their_variables() {
        let load = |n: &str| Fixture::load(SID_CONTAINER_LISTBUGS, n).expect(n);
        let default = load("hook_default");
        assert_eq!(default.code, 124);
        assert!(
            default
                .stdout_text()
                .contains("Are you sure you want to install/upgrade")
        );

        let lb_none = load("hook_listbugs_none");
        assert_eq!(lb_none.code, 0);
        // The `[apt]` profile has `headers=false`: the news a second time, without headings.
        assert!(lb_none.stdout_text().contains("apt-listchanges: News"));
        assert!(lb_none.stdout_text().contains("sudo (1.9.17p2-7) unstable"));
        assert!(
            lb_none
                .stdout_text()
                .contains("apt-listchanges: Mailing root")
        );
        assert!(
            load("hook_listbugs_none_after")
                .stdout_text()
                .contains("/var/lib/apt/listchanges")
        );

        let both = load("hook_both_none");
        assert_eq!(both.code, 0);
        let text = both.stdout_text();
        assert!(!text.contains("apt-listchanges") && !text.contains("Retrieving bug reports"));
        let after = load("hook_both_none_after").stdout_text();
        assert!(after.contains("sudo\t1.9.17p2-11"));
        assert!(!after.contains("-rw-r--r-- 1 root root") && !after.contains("Subject:"));
    }
}
