//! Release-critical bugs of the planned versions, before the download (D16a): `apt-listbugs`.
//!
//! One call as the normal user, read-only and without questions:
//! `apt-listbugs -q -n rss <package>/<new version> ...`
//!
//! * `rss`: one `<item>` per bug, the machine-readable output (the `list` text has OSC 8 links and
//!   one heading per severity). Like `list`, it never pins, writes or asks; `-n` answers "no" to its
//!   only question (retry after a network error) and `-q` drops the progress bar.
//! * No `-s`: apt-listbugs then reads the severities from its own apt setting
//!   (`AptListbugs::Severities`, Debian's default `critical,grave,serious`, through `apt-config`,
//!   read-only), and its ignore lists. Its configuration is never changed.
//! * The labels in the item text are translated, so the call runs with `LC_ALL=C`
//!   ([`Cmd::parsed`]); bug titles stay UTF-8 there (captured in `sid-container-listbugs-20261121`).
//!
//! No network, a time-out or output that cannot be read is [`BugsCheck::Failed`], never "no bugs".
//!
//! The install hook: Debian's `/etc/apt/apt.conf.d/10apt-listbugs` runs `apt-listbugs apt` again
//! before dpkg, and on a terminal it asks "Are you sure you want to install/upgrade the above
//! packages?" even with `apt-get -y`. The install step sets [`HOOK_ENV`] for its one run.

use crate::apt::PackageName;
use crate::distro::{self, DistroProfile};
use crate::listchanges::plain_text;
use crate::progress::Bug;
use crate::runner::{Cmd, CommandRunner};
use crate::shield;
use crate::sysroot::SysRoot;
use std::io;
use std::time::Duration;

/// The program.
pub const APT_LISTBUGS: &str = "/usr/bin/apt-listbugs";
/// Time limit for one call (bugs.debian.org, with apt-listbugs' own retries).
pub const TIMEOUT: Duration = Duration::from_secs(90);
/// At most this many bugs are kept.
pub const MAX_BUGS: usize = 200;
/// At most this many characters of a bug title.
pub const MAX_TITLE_CHARS: usize = 200;

/// The environment variable that makes the `apt-listbugs apt` hook exit at once (checked first
/// thing in `/usr/bin/apt-listbugs`). The install step sets it for its one run, after the person
/// has seen [`check`]'s bugs and answered `Continue?`.
pub const HOOK_ENV: (&str, &str) = ("APT_LISTBUGS_FRONTEND", "none");

/// The result of [`check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BugsCheck {
    /// The BTS answered: the bugs of the configured severities (empty when there are none).
    Ok(Vec<Bug>),
    /// `apt-listbugs` is not installed.
    NotInstalled,
    /// It ran but failed (often: no network), timed out, or its output could not be read.
    Failed(String),
}

/// The `<package>/<version>` arguments: valid package names without `:arch` (apt-listbugs works on
/// package names), valid versions, each package once.
fn pkg_args(pkgs: &[(String, String)]) -> Vec<String> {
    let mut seen: Vec<&str> = Vec::new();
    let mut v = Vec::new();
    for (name, version) in pkgs {
        let name = name.split_once(':').map_or(name.as_str(), |(n, _)| n);
        if PackageName::new(name).is_none() || !valid_version(version) || seen.contains(&name) {
            continue;
        }
        seen.push(name);
        v.push(format!("{name}/{version}"));
    }
    v
}

fn valid_version(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '~' | ':' | '-'))
}

/// The call for `pkgs` ((package, new version)).
pub fn command(pkgs: &[(String, String)]) -> Cmd {
    Cmd::parsed(APT_LISTBUGS)
        .args(["-q", "-n", "rss"])
        .args(pkg_args(pkgs))
        .timeout(TIMEOUT)
}

/// Returns `true` when `apt-listbugs` (`bugs.debian.org`) is appropriate for the host OS under
/// `root`.
///
/// Ubuntu, official Ubuntu flavors, Ubuntu-based Linux Mint, Pop!_OS, Zorin OS, and Devuan do not
/// track package versions against Debian's BTS, so `apt-listbugs` is gated off there.
#[must_use]
pub fn is_supported_on_root(root: &SysRoot) -> bool {
    if !distro::has_os_identity(root) {
        return true;
    }
    let profile = DistroProfile::detect(root);
    shield::allows_apt_listbugs(&profile)
}

/// Checks release-critical bugs using `apt-listbugs` only when `profile` is Debian or an allowed
/// Debian derivative.
///
/// On non-Debian / Ubuntu-family distributions (Linux Mint, Ubuntu, official Ubuntu flavors,
/// Pop!_OS, Zorin OS, etc.), returns [`BugsCheck::NotInstalled`] immediately without running
/// `apt-listbugs` or querying `bugs.debian.org`.
pub fn check_for_profile(
    profile: &DistroProfile,
    runner: &dyn CommandRunner,
    pkgs: &[(String, String)],
) -> BugsCheck {
    if !shield::allows_apt_listbugs(profile) {
        return BugsCheck::NotInstalled;
    }
    check_raw(runner, pkgs)
}

/// Checks release-critical bugs using `apt-listbugs` only when the OS detected under `root` is
/// Debian or an allowed Debian derivative.
///
/// On Ubuntu-family distributions (Linux Mint, Ubuntu, Pop!_OS, etc.), returns
/// [`BugsCheck::NotInstalled`] immediately without invoking `runner`.
pub fn check_for_root(
    root: &SysRoot,
    runner: &dyn CommandRunner,
    pkgs: &[(String, String)],
) -> BugsCheck {
    if !is_supported_on_root(root) {
        return BugsCheck::NotInstalled;
    }
    check_raw(runner, pkgs)
}

/// The release-critical bugs (as apt-listbugs is configured) of the planned new versions, as the
/// normal user. No valid package: `Ok` and empty, without a call.
///
/// On live non-Debian / Ubuntu-family hosts, this gates off cleanly without querying
/// `bugs.debian.org`.
pub fn check(runner: &dyn CommandRunner, pkgs: &[(String, String)]) -> BugsCheck {
    #[cfg(not(test))]
    {
        let host = SysRoot::real();
        if !is_supported_on_root(&host) {
            return BugsCheck::NotInstalled;
        }
    }
    check_raw(runner, pkgs)
}

fn check_raw(runner: &dyn CommandRunner, pkgs: &[(String, String)]) -> BugsCheck {
    if pkg_args(pkgs).is_empty() {
        return BugsCheck::Ok(Vec::new());
    }
    let out = match runner.run(&command(pkgs)) {
        Ok(out) => out,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return BugsCheck::NotInstalled,
        Err(e) => return BugsCheck::Failed(format!("apt-listbugs could not run: {e}")),
    };
    if out.timed_out {
        return BugsCheck::Failed(format!(
            "apt-listbugs timed out after {} s",
            TIMEOUT.as_secs()
        ));
    }
    if !out.success() {
        // `E: getaddrinfo: ...` on stderr says most; the last stdout line is its own summary.
        let stderr = out.stderr_text();
        let reason = stderr
            .lines()
            .find_map(|l| l.strip_prefix("E: "))
            .map(|l| format!("apt-listbugs: {}", plain_text(l, MAX_TITLE_CHARS)))
            .unwrap_or_else(|| {
                crate::listchanges::failure_reason("apt-listbugs", out.code, &out.stdout_text())
            });
        return BugsCheck::Failed(reason);
    }
    match parse_rss(&out.stdout_text()) {
        Ok(bugs) => BugsCheck::Ok(bugs),
        Err(e) => BugsCheck::Failed(format!("apt-listbugs: {e}")),
    }
}

/// Reads `apt-listbugs rss` (`LC_ALL=C`): per `<item>`, the number and title from
/// `<title>#N - title</title>` and the package from the `package: ` line of `<description>`.
/// `Err` when it is not an RSS document or an item lacks one of them.
pub fn parse_rss(text: &str) -> Result<Vec<Bug>, String> {
    if !text.contains("<rss") || !text.contains("</rss>") {
        return Err("the output is not an RSS document".into());
    }
    let mut bugs = Vec::new();
    for item in text.split("<item>").skip(1) {
        let item = item.split("</item>").next().unwrap_or("");
        let title = unescape(between(item, "<title>", "</title>").ok_or("an item has no title")?);
        let (number, title) = title
            .strip_prefix('#')
            .and_then(|t| t.split_once(" - "))
            .and_then(|(n, t)| Some((n.parse::<u32>().ok()?, t)))
            .ok_or_else(|| format!("unreadable bug title {:?}", plain_text(&title, 80)))?;
        let desc = unescape(between(item, "<description>", "</description>").unwrap_or(""));
        let package = desc
            .lines()
            .find_map(|l| l.trim().strip_prefix("<li>package: "))
            .and_then(|l| l.strip_suffix("</li>"))
            .map(|p| plain_text(p, 100))
            .filter(|p| !p.is_empty())
            .ok_or_else(|| format!("bug #{number} has no package"))?;
        if bugs.iter().any(|b: &Bug| b.number == number) {
            continue;
        }
        bugs.push(Bug {
            package,
            number,
            title: plain_text(title, MAX_TITLE_CHARS),
        });
    }
    bugs.truncate(MAX_BUGS);
    Ok(bugs)
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let rest = &s[s.find(start)? + start.len()..];
    Some(&rest[..rest.find(end)?])
}

/// XML character references and the five named entities, decoded once.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|&e| e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::FakeRunner;
    use crate::testkit::fixtures::{Fixture, SID_CONTAINER_LISTBUGS};

    fn plan(pkgs: &[(&str, &str)]) -> Vec<(String, String)> {
        pkgs.iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// The packages of the capture, as the run's plan would give them.
    fn captured_plan() -> Vec<(String, String)> {
        plan(&[
            ("rspamd", "4.1.5-1"),
            ("python3-imath", "3.2.3-5"),
            ("xwrited", "3-3"),
            ("dash", "0.5.12-13"),
            ("sudo", "1.9.17p2-11"),
        ])
    }

    fn fake() -> FakeRunner {
        FakeRunner::from_listbugs_capture(SID_CONTAINER_LISTBUGS).expect("listbugs fixtures")
    }

    fn bug(package: &str, number: u32, title: &str) -> Bug {
        Bug {
            package: package.into(),
            number,
            title: title.into(),
        }
    }

    #[test]
    fn the_captured_rc_bugs() {
        let fake = fake();
        assert_eq!(
            check(&fake, &captured_plan()),
            BugsCheck::Ok(vec![
                bug("rspamd", 1040043, "rspamd on aarch64 produces segfaults"),
                bug("xwrited", 1076333, "xwrited: Silently does not work"),
                bug(
                    "python3-imath",
                    1154004,
                    "python3-imath: Python module not correctly installed into package"
                ),
            ])
        );
        let calls = fake.calls_to("apt-listbugs");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].env, [("LC_ALL".to_string(), "C".to_string())]);
        assert!(
            !calls[0].argv.iter().any(|a| a == "-s"),
            "severities come from its config"
        );
    }

    #[test]
    fn no_rc_bugs_is_an_empty_ok() {
        let p = plan(&[("dash", "0.5.12-13"), ("sudo", "1.9.17p2-11")]);
        assert_eq!(check(&fake(), &p), BugsCheck::Ok(Vec::new()));
    }

    #[test]
    fn the_labels_are_translated_so_parsing_needs_lc_all_c() {
        let nb = Fixture::load(SID_CONTAINER_LISTBUGS, "nb_listbugs_rss").expect("nb");
        assert!(nb.stdout_text().contains("pakke: rspamd"));
        assert!(parse_rss(&nb.stdout_text()).is_err());
    }

    #[test]
    fn without_network_it_is_failed_not_clean() {
        let p = plan(&[("dash", "0.5.12-13"), ("sudo", "1.9.17p2-11")]);
        let argv = command(&p).argv();
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let fake = FakeRunner::new().on(
            &argv,
            Fixture::load(SID_CONTAINER_LISTBUGS, "listbugs_rss_offline").expect("offline"),
        );
        assert_eq!(
            check(&fake, &p),
            BugsCheck::Failed(
                "apt-listbugs: getaddrinfo: Temporary failure in name resolution (bugs.debian.org:443)"
                    .into()
            )
        );
    }

    #[test]
    fn not_installed() {
        let f = Fixture::load(SID_CONTAINER_LISTBUGS, "listbugs_missing").expect("missing");
        assert_eq!(f.code, 127);
        let fake = FakeRunner::new().not_installed(APT_LISTBUGS);
        assert_eq!(check(&fake, &captured_plan()), BugsCheck::NotInstalled);
    }

    struct Reply(Output);
    impl CommandRunner for Reply {
        fn run(&self, _: &Cmd) -> io::Result<Output> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn a_time_out_or_unreadable_output_is_failed() {
        let timed_out = Reply(Output {
            code: None,
            timed_out: true,
            ..Output::default()
        });
        assert!(
            matches!(check(&timed_out, &captured_plan()), BugsCheck::Failed(m) if m.contains("timed out"))
        );
        let empty = Reply(Output {
            code: Some(0),
            ..Output::default()
        });
        assert!(matches!(
            check(&empty, &captured_plan()),
            BugsCheck::Failed(_)
        ));
    }

    #[test]
    fn arguments_are_checked_deduplicated_and_without_arch() {
        let p = plan(&[
            ("libc6:amd64", "2.43-7"),
            ("libc6:i386", "2.43-7"),
            ("-s", "1"),
            ("bash", "--evil"),
            ("Bad", "1.0"),
            ("dash", "1:0.5.12-13"),
        ]);
        assert_eq!(pkg_args(&p), ["libc6/2.43-7", "dash/1:0.5.12-13"]);
        let fake = FakeRunner::new();
        assert_eq!(
            check(&fake, &plan(&[("-x", "1")])),
            BugsCheck::Ok(Vec::new())
        );
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn titles_are_unescaped_and_plain() {
        let rss = "<rss>\n<item>\n<title>#7 - a &amp; b &lt;c&gt; &#39;q&#39; \u{1b}[31m\u{1F41B}x</title>\n\
                   <description>&lt;ul&gt;\n&lt;li&gt;package: foo&lt;/li&gt;\n&lt;/ul&gt;</description>\n\
                   </item>\n</rss>";
        assert_eq!(parse_rss(rss), Ok(vec![bug("foo", 7, "a & b <c> 'q' x")]));
        assert_eq!(unescape("&#x41;&#66;&bogus; & &;"), "AB&bogus; & &;");
    }
}
