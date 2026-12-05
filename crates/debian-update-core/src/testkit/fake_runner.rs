use super::fixtures::{self, Fixture};
use crate::runner::{Cmd, CommandRunner, Output};
use std::io;
use std::path::Path;
use std::sync::Mutex;

/// One command a [`FakeRunner`] was asked to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// Program and arguments, exactly as the code under test gave them.
    pub argv: Vec<String>,
    /// The extra environment it set.
    pub env: Vec<(String, String)>,
}

impl Call {
    /// The program's file name (`apt-get` for `/usr/bin/apt-get`).
    pub fn program_name(&self) -> &str {
        self.argv.first().map(|p| file_name(p)).unwrap_or("")
    }
}

#[derive(Debug)]
enum Reply {
    Fixture(Fixture),
    NotInstalled,
}

#[derive(Debug)]
struct Rule {
    /// File name of the program (matched against the file name of the call's program).
    program: String,
    /// Exact arguments; `None` for "any arguments" (only used by `not_installed`).
    args: Option<Vec<String>>,
    /// `Some(l)`: only calls with `LC_ALL=l`. `None`: calls without `LC_ALL` or with `LC_ALL=C`
    /// (the capture script exports `LC_ALL=C`).
    lc_all: Option<String>,
    reply: Reply,
}

impl Rule {
    fn matches(&self, cmd: &Cmd) -> bool {
        if file_name(&cmd.program) != self.program {
            return false;
        }
        if let Some(args) = &self.args
            && *args != cmd.args
        {
            return false;
        }
        match (&self.lc_all, cmd.env_value("LC_ALL")) {
            (None, None | Some("C")) => true,
            (Some(want), Some(got)) => want == got,
            _ => false,
        }
    }
}

/// A [`CommandRunner`] that replays captured Debian output and records every call.
///
/// A call that matches no rule is recorded and fails with an error naming the argv: the test then
/// needs a fixture that has not been captured yet, and must not make one up.
///
/// ```
/// use debian_update_core::runner::{Cmd, CommandRunner};
/// use debian_update_core::testkit::{FakeRunner, fixtures};
///
/// let fake = FakeRunner::from_capture(fixtures::SID_CONTAINER).unwrap();
/// let out = fake.run(&Cmd::parsed("/usr/bin/dpkg").arg("--print-architecture")).unwrap();
/// assert_eq!(out.stdout_text().trim(), "amd64");
/// assert_eq!(fake.calls_to("mokutil").len(), 0);
/// ```
#[derive(Debug, Default)]
pub struct FakeRunner {
    rules: Vec<Rule>,
    calls: Mutex<Vec<Call>>,
}

/// The commands of `tools/capture-debian-fixtures.sh` that were run directly (no `sh -c` pipeline),
/// with the fixture each one produced. A fixture with exit code 127 means the program was not
/// installed, and is replayed as `NotFound`, as the real runner would report it.
const CAPTURED: &[(&str, &[&str])] = &[
    ("uname_r", &["uname", "-r"]),
    ("apt_version", &["apt", "--version"]),
    ("dpkg_version", &["dpkg", "--version"]),
    ("dpkg_arch", &["dpkg", "--print-architecture"]),
    (
        "dpkg_foreign_arch",
        &["dpkg", "--print-foreign-architectures"],
    ),
    (
        "apt_sim_upgrade",
        &[
            "apt-get",
            "-s",
            "-o",
            "Debug::NoLocking=1",
            "upgrade",
            "--with-new-pkgs",
        ],
    ),
    (
        "apt_sim_full_upgrade",
        &["apt-get", "-s", "-o", "Debug::NoLocking=1", "full-upgrade"],
    ),
    (
        "apt_sim_autoremove",
        &["apt-get", "-s", "-o", "Debug::NoLocking=1", "autoremove"],
    ),
    ("apt_list_upgradable", &["apt", "list", "--upgradable"]),
    ("apt_mark_showhold", &["apt-mark", "showhold"]),
    (
        "dpkg_query_all",
        &[
            "dpkg-query",
            "-W",
            r"-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${source:Package}\n",
        ],
    ),
    ("dpkg_audit", &["dpkg", "--audit"]),
    ("mokutil_sb_state", &["mokutil", "--sb-state"]),
    ("mokutil_list_new", &["mokutil", "--list-new"]),
    (
        "modinfo_nvidia_version",
        &["modinfo", "-F", "version", "nvidia"],
    ),
    ("needrestart_b", &["needrestart", "-b"]),
    ("flatpak_version", &["flatpak", "--version"]),
    (
        "flatpak_updates_system",
        &[
            "flatpak",
            "remote-ls",
            "--system",
            "--updates",
            "--columns=application,branch",
        ],
    ),
    ("snap_version", &["snap", "version"]),
    ("snap_refresh_list", &["snap", "refresh", "--list"]),
];

impl FakeRunner {
    /// A runner with no rules: every call is recorded and fails.
    pub fn new() -> Self {
        FakeRunner::default()
    }

    /// A runner that answers every command `tools/capture-debian-fixtures.sh` ran directly, with the
    /// output captured in `set`. This includes `apt-get -s install <pkg>` for each package the
    /// captured `apt-get -s upgrade` kept back.
    pub fn from_capture(set: &str) -> io::Result<Self> {
        let mut r = FakeRunner::new();
        for (name, argv) in CAPTURED {
            r = r.on(argv, Fixture::load(set, name)?);
        }
        let upgrade = Fixture::load(set, "apt_sim_upgrade")?;
        let sim = crate::apt::parse_simulation(&upgrade.stdout_text()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", upgrade.id))
        })?;
        for p in &sim.kept_back {
            let f = Fixture::load(set, &format!("kept_sim_install_{}", fixtures::safe(p)))?;
            r = r.on(
                &["apt-get", "-s", "-o", "Debug::NoLocking=1", "install", p],
                f,
            );
        }
        Ok(r)
    }

    /// Answers `argv` (program matched by file name, arguments exactly) with `fixture`, for calls
    /// without `LC_ALL` or with `LC_ALL=C`. A later rule for the same argv wins. A fixture with exit
    /// code 127 becomes "not installed".
    pub fn on(mut self, argv: &[&str], fixture: Fixture) -> Self {
        let reply = if fixture.code == 127 {
            Reply::NotInstalled
        } else {
            Reply::Fixture(fixture)
        };
        self.push(argv, None, reply);
        self
    }

    /// Like [`on`](Self::on), for calls made with `LC_ALL=<lc_all>`.
    pub fn on_locale(mut self, argv: &[&str], lc_all: &str, fixture: Fixture) -> Self {
        self.push(argv, Some(lc_all.to_owned()), Reply::Fixture(fixture));
        self
    }

    /// Every call of `program` fails with `NotFound`, as when it is not installed.
    pub fn not_installed(mut self, program: &str) -> Self {
        self.rules.push(Rule {
            program: file_name(program).to_owned(),
            args: None,
            lc_all: None,
            reply: Reply::NotInstalled,
        });
        self
    }

    fn push(&mut self, argv: &[&str], lc_all: Option<String>, reply: Reply) {
        let Some((program, args)) = argv.split_first() else {
            return;
        };
        self.rules.push(Rule {
            program: file_name(program).to_owned(),
            args: Some(args.iter().map(|a| (*a).to_owned()).collect()),
            lc_all,
            reply,
        });
    }

    /// Every call so far, oldest first.
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// The calls of one program (by file name: `apt-get` also counts `/usr/bin/apt-get`).
    pub fn calls_to(&self, program: &str) -> Vec<Call> {
        let want = file_name(program);
        self.calls()
            .into_iter()
            .filter(|c| c.program_name() == want)
            .collect()
    }
}

impl CommandRunner for FakeRunner {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(Call {
                argv: cmd.argv(),
                env: cmd.env.clone(),
            });
        }
        // Program-wide not-installed rules first, then the newest matching rule.
        let rule = self
            .rules
            .iter()
            .find(|r| r.args.is_none() && r.matches(cmd))
            .or_else(|| self.rules.iter().rev().find(|r| r.matches(cmd)));
        match rule.map(|r| &r.reply) {
            Some(Reply::Fixture(f)) => Ok(f.output()),
            Some(Reply::NotInstalled) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not installed (FakeRunner)", cmd.program),
            )),
            None => Err(io::Error::other(format!(
                "FakeRunner has no fixture for {:?} (LC_ALL={:?}); capture it on Debian, do not invent it",
                cmd.argv(),
                cmd.env_value("LC_ALL")
            ))),
        }
    }
}

fn file_name(p: &str) -> &str {
    Path::new(p)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(p)
}

/// The package arguments of `tools/capture-d16a-fixtures.sh` (D16a): `RC_PKGS` had
/// release-critical bugs on the capture day, `OK_PKGS` had none.
const LISTBUGS_RC_PKGS: &[&str] = &["rspamd/4.1.5-1", "python3-imath/3.2.3-5", "xwrited/3-3"];
const LISTBUGS_OK_PKGS: &[&str] = &["dash/0.5.12-13", "sudo/1.9.17p2-11"];
/// The options of its `apt-listchanges` calls.
const LISTCHANGES_ARGS: &[&str] = &[
    "--profile=debian-update",
    "--which=news",
    "--frontend=text",
    "--email-address=none",
    "--save-seen=none",
    "--no-network",
    "--headers",
];

impl FakeRunner {
    /// A runner that answers the calls `tools/capture-d16a-fixtures.sh` made as the normal user with
    /// network (`apt-listbugs -q -n rss`, `apt-listchanges` on the downloaded `.deb`s listed in
    /// `archives_debs`, `apt-config dump`), in `LC_ALL=C` and, where captured, `nb_NO.UTF-8`. The
    /// cases without network or without the tools are plain fixtures (`listbugs_rss_offline`,
    /// `*_missing`) for [`on`](Self::on).
    pub fn from_listbugs_capture(set: &str) -> io::Result<Self> {
        const NB: &str = "nb_NO.UTF-8";
        fn s(v: &[String]) -> Vec<&str> {
            v.iter().map(String::as_str).collect()
        }
        let load = |n: &str| Fixture::load(set, n);
        let join = |head: &[&str], tail: &[&str]| -> Vec<String> {
            head.iter().chain(tail).map(|s| (*s).to_owned()).collect()
        };
        let rss_head = ["apt-listbugs", "-q", "-n", "rss"];
        let all: Vec<&str> = LISTBUGS_RC_PKGS
            .iter()
            .chain(LISTBUGS_OK_PKGS)
            .copied()
            .collect();
        let rss = join(&rss_head, &all);
        let rss_clean = join(&rss_head, LISTBUGS_OK_PKGS);

        let debs_text = load("archives_debs")?.stdout_text();
        let debs: Vec<&str> = debs_text.lines().filter(|l| !l.is_empty()).collect();
        let dash: Vec<&str> = debs
            .iter()
            .copied()
            .filter(|d| d.contains("/dash_"))
            .collect();
        let alc_head: Vec<&str> = std::iter::once("apt-listchanges")
            .chain(LISTCHANGES_ARGS.iter().copied())
            .collect();
        let news = join(&alc_head, &debs);
        let news_none = join(&alc_head, &dash);
        let missing_deb = join(&alc_head, &["/var/cache/apt/archives/no-such_1_all.deb"]);

        Ok(FakeRunner::new()
            .on(&s(&rss), load("listbugs_rss")?)
            .on_locale(&s(&rss), NB, load("nb_listbugs_rss")?)
            .on(&s(&rss_clean), load("listbugs_rss_clean")?)
            .on(&s(&news), load("listchanges_news")?)
            .on_locale(&s(&news), NB, load("nb_listchanges_news")?)
            .on(&s(&news_none), load("listchanges_news_none")?)
            .on(&s(&missing_deb), load("listchanges_missing_deb")?)
            .on(&["apt-config", "dump"], load("apt_config_dump")?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::{SID_CONTAINER, SID_CONTAINER_HELD};

    fn sid() -> FakeRunner {
        FakeRunner::from_capture(SID_CONTAINER).expect("sid fixtures")
    }

    #[test]
    fn replays_the_captured_output_and_exit_code() {
        let out = sid()
            .run(&Cmd::parsed("/usr/bin/apt-get").args([
                "-s",
                "-o",
                "Debug::NoLocking=1",
                "upgrade",
                "--with-new-pkgs",
            ]))
            .expect("fixture");
        assert_eq!(out.code, Some(0));
        assert!(out.stdout_text().contains("\nInst bash [5.3-4] "));
    }

    #[test]
    fn records_argv_and_env_in_order() {
        let fake = sid();
        let _ = fake.run(&Cmd::parsed("/usr/bin/uname").arg("-r"));
        let _ = fake.run(&Cmd::new("/usr/bin/mokutil").arg("--sb-state"));
        let calls = fake.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].argv, ["/usr/bin/uname", "-r"]);
        assert_eq!(calls[0].env, [("LC_ALL".to_string(), "C".to_string())]);
        assert_eq!(fake.calls_to("mokutil").len(), 1);
        assert_eq!(fake.calls_to("/usr/bin/mokutil").len(), 1);
        assert_eq!(fake.calls_to("dkms").len(), 0);
    }

    #[test]
    fn a_program_missing_in_the_capture_is_not_installed() {
        // The container has no mokutil: the capture recorded rc 127.
        let err = sid()
            .run(&Cmd::parsed("/usr/bin/mokutil").arg("--sb-state"))
            .expect_err("not installed");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn unknown_commands_fail_and_are_still_recorded() {
        let fake = sid();
        let err = fake
            .run(&Cmd::new("apt-get").args(["upgrade", "-y"]))
            .expect_err("no fixture");
        assert!(err.to_string().contains("do not invent it"));
        assert_eq!(fake.calls_to("apt-get").len(), 1);
    }

    #[test]
    fn other_locales_do_not_match_c_fixtures() {
        let argv = ["--print-architecture"];
        assert!(sid().run(&Cmd::parsed("dpkg").args(argv)).is_ok());
        assert!(
            sid()
                .run(&Cmd::new("dpkg").args(argv).env("LC_ALL", "nb_NO.UTF-8"))
                .is_err()
        );
    }

    #[test]
    fn kept_back_packages_get_their_install_simulation() {
        let fake = FakeRunner::from_capture(SID_CONTAINER_HELD).expect("held fixtures");
        let out = fake
            .run(&Cmd::parsed("apt-get").args([
                "-s",
                "-o",
                "Debug::NoLocking=1",
                "install",
                "libsystemd0",
            ]))
            .expect("fixture");
        assert!(out.stdout_text().contains("held packages will be changed"));
    }

    #[test]
    fn not_installed_wins_over_fixtures() {
        let fake = sid().not_installed("dpkg");
        let err = fake
            .run(&Cmd::parsed("/usr/bin/dpkg").arg("--print-architecture"))
            .expect_err("not installed");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
