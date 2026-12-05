//! apt's and dpkg's machine-readable progress, turned into progress events (D86).
//!
//! Two channels, both captured for real in `tests/fixtures/debian/sid-container-statusfd-20261121`
//! (apt 3.3.8, dpkg 1.23.12):
//!
//! * `-o APT::Status-Fd=N` ([`AptLine`]): `dlstatus:<item>:<percent>:<text>` while apt downloads
//!   (percent of the bytes), `pmstatus:<package>:<percent>:<text>` per dpkg state change (percent of
//!   all actions; `dpkg-exec` when apt starts dpkg again), `pmconffile:<path>:<percent>:'<current>'
//!   '<new>' <user-edited> <dist-edited>` when dpkg asks about a configuration file, and
//!   `pmerror:<package>:<percent>:<message>`. The text after the percent is apt's own and
//!   translated; only the fields before it are read. With `APT::Status-deb822-Fd` set as well, the
//!   install lines go to that descriptor only, so this module wants the classic one alone.
//! * dpkg's own `--status-fd N` ([`DpkgLine`]), passed through apt with
//!   `-o APT::Keep-Fds::=N -o DPkg::Options::=--status-fd=N` (without `Keep-Fds` apt closes the
//!   descriptor and dpkg stops before it changes anything): `processing: <action>: <package>`,
//!   `status: <package>: <state>`, `status: <path> : conffile-prompt : ...` and
//!   `status: <package> : error : <message>`. Its words are never translated, and it is the only
//!   channel that shows the triggers (`processing: trigproc: man-db`) after apt's last `pmstatus`.
//!
//! [`Tracker`] reads both and gives [`Event`]s: [`Event::Progress`] with an overall percentage
//! that never goes back ([`Overall`]), [`Event::PackageAction`], [`Question::Conffile`] (once per
//! file, whichever channel says it first) and [`Warning::PackageFailed`]. A line it does not know is
//! counted and otherwise ignored: never read as progress (the D10 rule).

use crate::progress::{Event, Overall, Phase, PkgAction, Question, StepId, Warning, Weights};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// One line of `APT::Status-Fd`.
#[derive(Clone, Debug, PartialEq)]
pub enum AptLine {
    /// `dlstatus`: the download, `percent` of the bytes.
    Download {
        /// The item apt fetches now (1-based).
        item: u32,
        /// 0 to 100.
        percent: f64,
        /// apt's text (translated).
        text: String,
    },
    /// `pmstatus` for a package: `percent` of all dpkg actions of the run.
    Install {
        /// The package (as apt writes it).
        package: String,
        /// 0 to 100.
        percent: f64,
        /// apt's text (translated).
        text: String,
    },
    /// `pmstatus:dpkg-exec`: apt starts dpkg (again).
    DpkgExec {
        /// 0 to 100.
        percent: f64,
    },
    /// `pmconffile`: dpkg waits for the answer to a conffile question on its terminal.
    Conffile {
        /// The configuration file.
        path: String,
        /// 0 to 100.
        percent: f64,
        /// The file as it is now (normally `path`).
        current: String,
        /// Debian's new version (`<path>.dpkg-new`).
        new: String,
        /// The user changed the file.
        user_edited: bool,
        /// Debian changed the file.
        dist_edited: bool,
    },
    /// `pmerror`: dpkg failed on a package.
    Error {
        /// The package.
        package: String,
        /// 0 to 100.
        percent: f64,
        /// dpkg's message (translated).
        message: String,
    },
    /// `media-change:<medium>:<drive>:<text>` (apt's `doc/progress-reporting.md`; not captured:
    /// it needs a CD/DVD source).
    MediaChange {
        /// The disc's label.
        medium: String,
        /// The drive.
        drive: String,
    },
    /// Anything else.
    Unknown(String),
}

/// One line of dpkg's `--status-fd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DpkgLine {
    /// `processing: <action>: <package>`.
    Processing {
        /// The action.
        action: PkgAction,
        /// The package (with `:<arch>` when dpkg wrote it).
        package: String,
    },
    /// `status: <package>: <state>` (`half-installed`, `unpacked`, `installed`, ...).
    State {
        /// The package.
        package: String,
        /// dpkg's state word.
        state: String,
    },
    /// `status: <path> : conffile-prompt : '<current>' '<new>' <user-edited> <dist-edited>`.
    Conffile {
        /// The configuration file.
        path: String,
        /// The file as it is now.
        current: String,
        /// Debian's new version.
        new: String,
        /// The user changed the file.
        user_edited: bool,
        /// Debian changed the file.
        dist_edited: bool,
    },
    /// `status: <package> : error : <message>`.
    Error {
        /// The package.
        package: String,
        /// dpkg's message (translated).
        message: String,
    },
    /// Anything else.
    Unknown(String),
}

/// A percent field as apt writes it (`%.4f`): digits, a point, digits.
fn percent(field: &str) -> Option<f64> {
    let (a, b) = field.split_once('.')?;
    if a.is_empty() || b.is_empty() || !(a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())) {
        return None;
    }
    field.parse().ok()
}

/// `<name>:<percent>:<rest>` where the name may hold colons itself (`libc6:i386`, a path): the
/// first field after at least one that is a percent splits it.
fn name_percent_rest(s: &str) -> Option<(String, f64, String)> {
    let fields: Vec<&str> = s.split(':').collect();
    (1..fields.len()).find_map(|i| {
        let p = percent(fields[i])?;
        let name = fields[..i].join(":");
        if name.is_empty() {
            return None;
        }
        Some((name, p, fields[i + 1..].join(":")))
    })
}

/// `'<current>' '<new>' <user-edited> <dist-edited>` (both channels write it the same way, with a
/// space at the end).
fn conffile_details(s: &str) -> Option<(String, String, bool, bool)> {
    let s = s.trim_end();
    let mut it = s.rsplitn(3, ' ');
    let dist = it.next()?;
    let user = it.next()?;
    let files = it.next()?;
    let flag = |f: &str| match f {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    };
    let inner = files.strip_prefix('\'')?.strip_suffix('\'')?;
    let (current, new) = inner.split_once("' '")?;
    Some((current.to_owned(), new.to_owned(), flag(user)?, flag(dist)?))
}

impl AptLine {
    /// Reads one line (without its line break).
    pub fn parse(line: &str) -> AptLine {
        let unknown = || AptLine::Unknown(line.to_owned());
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix("dlstatus:") {
            let mut f = rest.splitn(3, ':');
            let (Some(item), Some(p), Some(text)) = (f.next(), f.next(), f.next()) else {
                return unknown();
            };
            return match (item.parse(), percent(p)) {
                (Ok(item), Some(percent)) => AptLine::Download {
                    item,
                    percent,
                    text: text.to_owned(),
                },
                _ => unknown(),
            };
        }
        if let Some(rest) = line.strip_prefix("pmstatus:") {
            return match name_percent_rest(rest) {
                Some((p, percent, _)) if p == "dpkg-exec" => AptLine::DpkgExec { percent },
                Some((package, percent, text)) => AptLine::Install {
                    package,
                    percent,
                    text,
                },
                None => unknown(),
            };
        }
        if let Some(rest) = line.strip_prefix("pmconffile:") {
            let Some((path, percent, details)) = name_percent_rest(rest) else {
                return unknown();
            };
            return match conffile_details(&details) {
                Some((current, new, user_edited, dist_edited)) => AptLine::Conffile {
                    path,
                    percent,
                    current,
                    new,
                    user_edited,
                    dist_edited,
                },
                None => unknown(),
            };
        }
        if let Some(rest) = line.strip_prefix("pmerror:") {
            return match name_percent_rest(rest) {
                Some((package, percent, message)) => AptLine::Error {
                    package,
                    percent,
                    message,
                },
                None => unknown(),
            };
        }
        if let Some(rest) = line.strip_prefix("media-change:") {
            let mut f = rest.splitn(3, ':');
            return match (f.next(), f.next()) {
                (Some(m), Some(d)) => AptLine::MediaChange {
                    medium: m.trim().to_owned(),
                    drive: d.trim().to_owned(),
                },
                _ => unknown(),
            };
        }
        unknown()
    }
}

impl DpkgLine {
    /// Reads one line (without its line break).
    pub fn parse(line: &str) -> DpkgLine {
        let unknown = || DpkgLine::Unknown(line.to_owned());
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix("processing: ") {
            return match rest.split_once(": ") {
                Some((action, package)) if !package.is_empty() => DpkgLine::Processing {
                    action: PkgAction::from_dpkg(action),
                    package: package.to_owned(),
                },
                _ => unknown(),
            };
        }
        let Some(rest) = line.strip_prefix("status: ") else {
            return unknown();
        };
        if let Some((path, details)) = rest.split_once(" : conffile-prompt : ") {
            return match conffile_details(details) {
                Some((current, new, user_edited, dist_edited)) => DpkgLine::Conffile {
                    path: path.to_owned(),
                    current,
                    new,
                    user_edited,
                    dist_edited,
                },
                None => unknown(),
            };
        }
        if let Some((package, message)) = rest.split_once(" : error : ") {
            return DpkgLine::Error {
                package: package.to_owned(),
                message: message.to_owned(),
            };
        }
        // `<package>: <state>`: the package may carry `:<arch>`, the state has no colon.
        match rest.rsplit_once(": ") {
            Some((package, state))
                if !package.is_empty()
                    && !state.is_empty()
                    && !state.contains(' ')
                    && !package.contains(' ') =>
            {
                DpkgLine::State {
                    package: package.to_owned(),
                    state: state.to_owned(),
                }
            }
            _ => unknown(),
        }
    }
}

/// The package name without `:<arch>`.
pub fn base_name(package: &str) -> &str {
    package.split_once(':').map_or(package, |(n, _)| n)
}

/// Reads apt's and dpkg's status lines of one run and turns them into events.
#[derive(Debug)]
pub struct Tracker {
    overall: Overall,
    step: Option<StepId>,
    package: Option<String>,
    asked: BTreeSet<String>,
    failed: BTreeSet<String>,
    unknown: usize,
}

impl Tracker {
    /// A tracker for a run with these phase weights.
    pub fn new(weights: Weights) -> Tracker {
        Tracker {
            overall: Overall::new(weights),
            step: None,
            package: None,
            asked: BTreeSet::new(),
            failed: BTreeSet::new(),
            unknown: 0,
        }
    }

    /// Warnings belong to this step (the install step's id).
    pub fn with_step(mut self, step: StepId) -> Tracker {
        self.step = Some(step);
        self
    }

    /// The overall percentage so far.
    pub fn percent(&self) -> u8 {
        self.overall.percent()
    }

    /// Lines neither channel's parser knew.
    pub fn unknown_lines(&self) -> usize {
        self.unknown
    }

    fn progress(&mut self, phase: Phase, pct: f64, out: &mut Vec<Event>) {
        if let Some(percent) = self.overall.update(phase, pct / 100.0) {
            out.push(Event::Progress { phase, percent });
        }
    }

    fn conffile(
        &mut self,
        path: String,
        new: String,
        user_edited: bool,
        dist_edited: bool,
        out: &mut Vec<Event>,
    ) {
        if self.asked.insert(path.clone()) {
            out.push(Event::QuestionAsked(Question::Conffile {
                path: PathBuf::from(path),
                new_path: (!new.is_empty()).then(|| PathBuf::from(new)),
                package: self.package.clone(),
                user_edited,
                dist_edited,
            }));
        }
    }

    fn failed(&mut self, package: &str, message: String, out: &mut Vec<Event>) {
        let package = base_name(package).to_owned();
        if self.failed.insert(package.clone()) {
            out.push(Event::Warning {
                step: self.step,
                warning: Warning::PackageFailed { package, message },
            });
        }
    }

    /// One line from `APT::Status-Fd`.
    pub fn apt(&mut self, line: &str) -> Vec<Event> {
        let mut out = Vec::new();
        match AptLine::parse(line) {
            AptLine::Download { percent, .. } => self.progress(Phase::Download, percent, &mut out),
            AptLine::Install {
                package, percent, ..
            } => {
                self.package = Some(base_name(&package).to_owned());
                self.progress(Phase::Install, percent, &mut out);
            }
            AptLine::DpkgExec { percent } => self.progress(Phase::Install, percent, &mut out),
            AptLine::Conffile {
                path,
                percent,
                new,
                user_edited,
                dist_edited,
                ..
            } => {
                self.progress(Phase::Install, percent, &mut out);
                self.conffile(path, new, user_edited, dist_edited, &mut out);
            }
            AptLine::Error {
                package,
                percent,
                message,
            } => {
                self.progress(Phase::Install, percent, &mut out);
                self.failed(&package, message, &mut out);
            }
            AptLine::MediaChange { medium, .. } => out.push(Event::Warning {
                step: self.step,
                warning: Warning::MediaChange { medium },
            }),
            AptLine::Unknown(_) => self.unknown += 1,
        }
        out
    }

    /// One line from dpkg's `--status-fd`.
    pub fn dpkg(&mut self, line: &str) -> Vec<Event> {
        let mut out = Vec::new();
        match DpkgLine::parse(line) {
            DpkgLine::Processing { action, package } => {
                let package = base_name(&package).to_owned();
                self.package = Some(package.clone());
                out.push(Event::PackageAction { package, action });
            }
            DpkgLine::State { .. } => {}
            DpkgLine::Conffile {
                path,
                new,
                user_edited,
                dist_edited,
                ..
            } => self.conffile(path, new, user_edited, dist_edited, &mut out),
            DpkgLine::Error { package, message } => self.failed(&package, message, &mut out),
            DpkgLine::Unknown(_) => self.unknown += 1,
        }
        out
    }

    /// `phase` ended well (apt's percentage stops short of 100).
    pub fn finish(&mut self, phase: Phase) -> Vec<Event> {
        let mut out = Vec::new();
        self.progress(phase, 100.0, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::fixtures::{self, SID_CONTAINER_STATUSFD};

    fn lines(name: &str) -> Vec<String> {
        fixtures::status_lines(name).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    /// Feeds the apt lines, then the dpkg lines (each channel in its own order).
    fn replay(t: &mut Tracker, apt: &str, dpkg: Option<&str>) -> Vec<Event> {
        let mut ev = Vec::new();
        for l in lines(apt) {
            ev.extend(t.apt(&l));
        }
        if let Some(d) = dpkg {
            for l in lines(d) {
                ev.extend(t.dpkg(&l));
            }
        }
        ev
    }

    fn percents(ev: &[Event]) -> Vec<u8> {
        ev.iter()
            .filter_map(|e| match e {
                Event::Progress { percent, .. } => Some(*percent),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn every_captured_line_is_known() {
        for name in fixtures::names(SID_CONTAINER_STATUSFD).expect("names") {
            if name.ends_with("_statusfd") {
                for l in lines(&name) {
                    assert!(
                        !matches!(AptLine::parse(&l), AptLine::Unknown(_)),
                        "{name}: {l:?}"
                    );
                }
            } else if name.ends_with("_dpkgfd") {
                for l in lines(&name) {
                    assert!(
                        !matches!(DpkgLine::parse(&l), DpkgLine::Unknown(_)),
                        "{name}: {l:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn apt_lines_as_captured() {
        let up = lines("upgrade_statusfd");
        assert_eq!(
            AptLine::parse(&up[0]),
            AptLine::Download {
                item: 1,
                percent: 0.0,
                text: "Retrieving file 1 of 7".into()
            }
        );
        let install: Vec<AptLine> = up
            .iter()
            .map(|l| AptLine::parse(l))
            .filter(|l| !matches!(l, AptLine::Download { .. }))
            .collect();
        assert_eq!(install[0], AptLine::DpkgExec { percent: 0.0 });
        assert_eq!(
            install[2],
            AptLine::Install {
                package: "bash".into(),
                percent: 3.4483,
                text: "Unpacking bash (amd64)".into()
            }
        );
        assert_eq!(
            install.last(),
            Some(&AptLine::DpkgExec { percent: 96.5517 })
        );

        let keep = lines("conffile_keep_statusfd");
        let q: Vec<AptLine> = keep
            .iter()
            .map(|l| AptLine::parse(l))
            .filter(|l| matches!(l, AptLine::Conffile { .. }))
            .collect();
        assert_eq!(
            q,
            vec![AptLine::Conffile {
                path: "/etc/dutest.conf".into(),
                percent: 40.0,
                current: "/etc/dutest.conf".into(),
                new: "/etc/dutest.conf.dpkg-new".into(),
                user_edited: true,
                dist_edited: true,
            }]
        );

        let fail = lines("fail_statusfd");
        assert_eq!(
            fail.last().map(|l| AptLine::parse(l)),
            Some(AptLine::Error {
                package: "dufail".into(),
                percent: 60.0,
                message:
                    "installed dufail package postinst maintainer script subprocess failed with exit status 1"
                        .into()
            })
        );
    }

    #[test]
    fn names_and_paths_may_hold_colons() {
        assert_eq!(
            AptLine::parse("pmstatus:libc6:i386:12.5000:Unpacking libc6:i386 (i386)"),
            AptLine::Install {
                package: "libc6:i386".into(),
                percent: 12.5,
                text: "Unpacking libc6:i386 (i386)".into()
            }
        );
        assert!(matches!(
            AptLine::parse("pmconffile:/etc/a:b.conf:3.0000:'/etc/a:b.conf' '/etc/a:b.conf.dpkg-new' 0 1"),
            AptLine::Conffile { ref path, user_edited: false, dist_edited: true, .. } if path == "/etc/a:b.conf"
        ));
        // apt's documented form; not captured (it needs a CD source).
        assert_eq!(
            AptLine::parse("media-change:Debian 13 DVD 1:/media/cdrom:Please insert the disc"),
            AptLine::MediaChange {
                medium: "Debian 13 DVD 1".into(),
                drive: "/media/cdrom".into()
            }
        );
        for bad in [
            "",
            "dlstatus:x:1.0000:a",
            "pmstatus:bash:12:no point",
            "pmconffile:/etc/x:1.0000:no quotes 1 1",
            "Status: progress",
        ] {
            assert!(
                matches!(AptLine::parse(bad), AptLine::Unknown(_)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn dpkg_lines_as_captured() {
        let d = lines("upgrade_dpkgfd");
        assert_eq!(
            DpkgLine::parse(&d[0]),
            DpkgLine::Processing {
                action: PkgAction::Upgrade,
                package: "bash".into()
            }
        );
        assert_eq!(
            DpkgLine::parse(&d[1]),
            DpkgLine::State {
                package: "bash".into(),
                state: "half-configured".into()
            }
        );
        assert!(d.iter().any(|l| DpkgLine::parse(l)
            == DpkgLine::Processing {
                action: PkgAction::Trigger,
                package: "man-db".into()
            }));
        let c = lines("dpkg_conffile_dpkgfd");
        assert!(c.iter().any(|l| DpkgLine::parse(l)
            == DpkgLine::Conffile {
                path: "/etc/dutest.conf".into(),
                current: "/etc/dutest.conf".into(),
                new: "/etc/dutest.conf.dpkg-new".into(),
                user_edited: true,
                dist_edited: true,
            }));
        let f = lines("fail_dpkgfd");
        assert!(matches!(
            DpkgLine::parse(f.last().map_or("", String::as_str)),
            DpkgLine::Error { ref package, .. } if package == "dufail"
        ));
        assert!(matches!(
            DpkgLine::parse("status: a b: c d"),
            DpkgLine::Unknown(_)
        ));
        assert_eq!(base_name("libcap2:amd64"), "libcap2");
    }

    #[test]
    fn the_real_upgrade_gives_a_percentage_that_never_goes_back() {
        // The image's 7 upgrades, 2487 kB (upgrade_apt).
        let mut t = Tracker::new(Weights::for_plan(Some(2_487_000), 7, 0, 0, 0, 0));
        let mut ev = replay(&mut t, "upgrade_statusfd", Some("upgrade_dpkgfd"));
        ev.extend(t.finish(Phase::Install));
        let p = percents(&ev);
        assert!(p.windows(2).all(|w| w[0] < w[1]), "{p:?}");
        assert_eq!(p.last(), Some(&100));
        assert!(p.len() > 10, "{p:?}");
        // Download first, then install.
        let phases: Vec<Phase> = ev
            .iter()
            .filter_map(|e| match e {
                Event::Progress { phase, .. } => Some(*phase),
                _ => None,
            })
            .collect();
        assert!(phases.windows(2).all(|w| w[0] <= w[1]), "{phases:?}");
        let actions: Vec<(String, PkgAction)> = ev
            .iter()
            .filter_map(|e| match e {
                Event::PackageAction { package, action } => Some((package.clone(), action.clone())),
                _ => None,
            })
            .collect();
        let count = |a: PkgAction| actions.iter().filter(|(_, x)| *x == a).count();
        assert_eq!(count(PkgAction::Upgrade), 7);
        assert_eq!(count(PkgAction::Configure), 7);
        assert_eq!(count(PkgAction::Trigger), 3);
        assert!(actions.contains(&("libcap2".into(), PkgAction::Upgrade)));
        assert_eq!(t.unknown_lines(), 0);
        assert!(
            !ev.iter()
                .any(|e| matches!(e, Event::QuestionAsked(_) | Event::Warning { .. }))
        );
    }

    #[test]
    fn the_d16_two_steps_count_into_one_percentage() {
        let mut t = Tracker::new(Weights::for_plan(Some(2_487_000), 7, 0, 0, 0, 0));
        let mut ev = replay(&mut t, "download_statusfd", None);
        ev.extend(t.finish(Phase::Download));
        let after_download = t.percent();
        assert_eq!(after_download, 12, "2 of 16 weighted seconds");
        ev.extend(replay(&mut t, "install_statusfd", Some("install_dpkgfd")));
        ev.extend(t.finish(Phase::Install));
        let p = percents(&ev);
        assert!(p.windows(2).all(|w| w[0] < w[1]), "{p:?}");
        assert_eq!(p.last(), Some(&100));
    }

    #[test]
    fn a_conffile_question_comes_once_with_its_package() {
        let mut t = Tracker::new(Weights::for_plan(Some(0), 1, 0, 0, 0, 0)).with_step(StepId(4));
        let ev = replay(
            &mut t,
            "conffile_keep_statusfd",
            Some("conffile_keep_dpkgfd"),
        );
        let q: Vec<&Event> = ev
            .iter()
            .filter(|e| matches!(e, Event::QuestionAsked(_)))
            .collect();
        assert_eq!(
            q,
            vec![&Event::QuestionAsked(Question::Conffile {
                path: PathBuf::from("/etc/dutest.conf"),
                new_path: Some(PathBuf::from("/etc/dutest.conf.dpkg-new")),
                package: Some("dutest".into()),
                user_edited: true,
                dist_edited: true,
            })]
        );
        // dpkg alone (no apt): the question still comes, from dpkg's own line.
        let mut t = Tracker::new(Weights::default());
        let ev = replay(&mut t, "dpkg_conffile_dpkgfd", None);
        assert!(ev.is_empty(), "these are dpkg's lines, not apt's");
        let mut t = Tracker::new(Weights::default());
        let ev: Vec<Event> = lines("dpkg_conffile_dpkgfd")
            .iter()
            .flat_map(|l| t.dpkg(l))
            .collect();
        assert!(ev.iter().any(|e| matches!(
            e,
            Event::QuestionAsked(Question::Conffile { package: Some(p), .. }) if p == "dutest"
        )));
        // Untouched by the user: no question.
        let mut t = Tracker::new(Weights::default());
        let ev = replay(
            &mut t,
            "conffile_untouched_statusfd",
            Some("conffile_untouched_dpkgfd"),
        );
        assert!(!ev.iter().any(|e| matches!(e, Event::QuestionAsked(_))));
    }

    #[test]
    fn a_failed_postinst_is_one_warning() {
        let mut t = Tracker::new(Weights::for_plan(Some(0), 1, 0, 0, 0, 0)).with_step(StepId(2));
        let ev = replay(&mut t, "fail_statusfd", Some("fail_dpkgfd"));
        let w: Vec<&Event> = ev
            .iter()
            .filter(|e| matches!(e, Event::Warning { .. }))
            .collect();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(matches!(
            w[0],
            Event::Warning { step: Some(StepId(2)), warning: Warning::PackageFailed { package, message } }
                if package == "dufail" && message.contains("exit status 1")
        ));
    }

    #[test]
    fn with_deb822_as_well_the_classic_channel_has_only_the_download() {
        // Why D86 asks for Status-Fd alone (fixture deb822_*).
        let all: Vec<AptLine> = lines("deb822_statusfd")
            .iter()
            .map(|l| AptLine::parse(l))
            .collect();
        assert!(!all.is_empty());
        assert!(all.iter().all(|l| matches!(l, AptLine::Download { .. })));
    }
}
