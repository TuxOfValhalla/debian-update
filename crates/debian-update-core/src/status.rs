//! `status.json`, schema v2: what the background check found, for the tray and the CLI.
//!
//! Every key 1.0's `lib/check_backend.sh` writes is kept with the same meaning, so a 1.0 tray or CLI
//! that is still running during the switch keeps working:
//!
//! | Key (1.0) | Meaning |
//! |---|---|
//! | `apt_updates` | names of the packages `apt-get -s upgrade` would install or upgrade (its `Inst` lines) |
//! | `flatpak_updates` | pending Flatpak updates of the system installation (`application//branch`) |
//! | `snap_updates` | pending Snap refreshes (names) |
//! | `snap_installed` | false when snap is not installed |
//! | `reboot_required` | `/run/reboot-required` exists (`null`: could not be read) |
//! | `nvidia_driver_version` | the loaded NVIDIA module version, empty without one |
//! | `secure_boot` | `{ "state": "enabled" \| "disabled" \| "unknown", "warnings": [] }` (`unknown` is new) |
//! | `last_check`, `last_check_ts` | `2026-11-21T12:00:00Z` and the same in seconds since the epoch |
//!
//! v2 adds:
//!
//! | Key | Meaning |
//! |---|---|
//! | `schema_version` | `2` (a 1.0 file has none) |
//! | `generator` | `debian-update-check <version>` |
//! | `checks.<part>` | `{ "state": "ok" \| "failed" \| "unknown" \| "not_installed" \| "skipped", "reason": "..." }` for `apt`, `apt_refresh`, `held`, `dpkg`, `flatpak`, `snap`, `reboot`, `secureboot`, `nvidia` |
//! | `apt` | `upgrades` (`[{name, old, new}]`), `new_packages`, `kept_back`, `phased`, `held` (`apt-mark showhold`), `not_upgraded`, `lists_ts` |
//! | `dpkg` | `interrupted` and `locked` (each `null` when not readable), `lock_holders` (`[{path, pid, command}]`) |
//! | `flatpak_installed` | false when flatpak is not installed |
//! | `reboot_packages` | the names in `/run/reboot-required.pkgs` |
//!
//! A list that comes with a part in state `failed` or `unknown` is empty or incomplete: readers say
//! "could not check" for that part, never "up to date". [`StatusView`] reads both versions.

use std::collections::BTreeMap;

/// The schema version this build writes.
pub const SCHEMA_VERSION: u32 = 2;

/// The state of one part of the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    /// Worked.
    Ok,
    /// Could not run (exit code, time-out, panic, a file that could not be read).
    Failed,
    /// Ran, but the answer is not certain (output not recognised or not verified).
    Unknown,
    /// The tool is not installed, so there is nothing to check (Flatpak and Snap are optional).
    NotInstalled,
    /// Not done on purpose (for example the list refresh while its gate is closed).
    Skipped,
}

impl CheckState {
    /// The `checks.<part>.state` string.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckState::Ok => "ok",
            CheckState::Failed => "failed",
            CheckState::Unknown => "unknown",
            CheckState::NotInstalled => "not_installed",
            CheckState::Skipped => "skipped",
        }
    }

    /// The state for a `checks.<part>.state` string; anything else is `Unknown`.
    pub fn parse(s: &str) -> CheckState {
        match s {
            "ok" => CheckState::Ok,
            "failed" => CheckState::Failed,
            "not_installed" => CheckState::NotInstalled,
            "skipped" => CheckState::Skipped,
            _ => CheckState::Unknown,
        }
    }
}

/// One entry of `checks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// The state.
    pub state: CheckState,
    /// One sentence when the state is not `ok` (English, for the log and bug reports).
    pub reason: String,
}

impl Check {
    /// `ok`.
    pub fn ok() -> Check {
        Check::new(CheckState::Ok, "")
    }

    /// Any state with a reason.
    pub fn new(state: CheckState, reason: impl Into<String>) -> Check {
        Check {
            state,
            reason: reason.into(),
        }
    }
}

/// One upgrade in `apt.upgrades`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upgrade {
    /// The package.
    pub name: String,
    /// The installed version.
    pub old: String,
    /// The candidate.
    pub new: String,
}

/// `apt`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AptStatus {
    /// Packages `apt-get upgrade` would upgrade.
    pub upgrades: Vec<Upgrade>,
    /// Packages it would install new (new dependencies).
    pub new_packages: Vec<String>,
    /// Packages it keeps back (a removal or a hold would be needed).
    pub kept_back: Vec<String>,
    /// Packages deferred by phased updates.
    pub phased: Vec<String>,
    /// `apt-mark showhold`.
    pub held: Vec<String>,
    /// The summary's "N not upgraded".
    pub not_upgraded: u32,
    /// When apt last got new package lists: the newest `*Release` file in `/var/lib/apt/lists`.
    pub lists_ts: Option<u64>,
}

/// One entry of `dpkg.lock_holders`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    /// The lock file.
    pub path: String,
    /// The process, when the kernel shows one.
    pub pid: Option<u32>,
    /// Its command name, when readable.
    pub command: Option<String>,
}

/// `dpkg`: facts, not judgements. The CLI decides what to do about them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DpkgStatus {
    /// An unfinished dpkg run is in the journal (`dpkg --configure -a` is needed). `None`: unreadable.
    pub interrupted: Option<bool>,
    /// A process holds a dpkg or apt lock right now. `None`: `/proc/locks` unreadable.
    pub locked: Option<bool>,
    /// Who holds them.
    pub lock_holders: Vec<Holder>,
}

/// The whole file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// v2.
    pub schema_version: u32,
    /// v2.
    pub generator: String,
    /// 1.0: the names of the `Inst` lines.
    pub apt_updates: Vec<String>,
    /// 1.0.
    pub flatpak_updates: Vec<String>,
    /// 1.0.
    pub snap_updates: Vec<String>,
    /// 1.0.
    pub snap_installed: bool,
    /// 1.0, `None` (null) when it could not be read.
    pub reboot_required: Option<bool>,
    /// 1.0.
    pub nvidia_driver_version: String,
    /// 1.0: `enabled`, `disabled`, or (v2) `unknown`.
    pub secure_boot: &'static str,
    /// 1.0, seconds since the epoch (`last_check` is derived from it).
    pub last_check_ts: u64,
    /// v2.
    pub checks: BTreeMap<&'static str, Check>,
    /// v2.
    pub apt: AptStatus,
    /// v2.
    pub dpkg: DpkgStatus,
    /// v2.
    pub flatpak_installed: bool,
    /// v2.
    pub reboot_packages: Vec<String>,
    /// Running kernel boot id (`/proc/sys/kernel/random/boot_id`), omitted when empty.
    pub boot_id: String,
}

impl Status {
    /// The status as a JSON object. Keys come out sorted (serde_json's map); order never mattered to
    /// the readers.
    pub fn to_value(&self) -> serde_json::Value {
        use serde_json::json;
        let checks: serde_json::Map<String, serde_json::Value> = self
            .checks
            .iter()
            .map(|(k, c)| {
                let mut o = json!({ "state": c.state.as_str() });
                if !c.reason.is_empty() {
                    o["reason"] = c.reason.clone().into();
                }
                ((*k).to_owned(), o)
            })
            .collect();
        let upgrades: Vec<_> = self
            .apt
            .upgrades
            .iter()
            .map(|u| json!({ "name": u.name, "old": u.old, "new": u.new }))
            .collect();
        let holders: Vec<_> = self
            .dpkg
            .lock_holders
            .iter()
            .map(|h| json!({ "path": h.path, "pid": h.pid, "command": h.command }))
            .collect();
        let mut obj = json!({
            "schema_version": self.schema_version,
            "generator": self.generator,
            "apt_updates": self.apt_updates,
            "flatpak_updates": self.flatpak_updates,
            "snap_updates": self.snap_updates,
            "snap_installed": self.snap_installed,
            "reboot_required": self.reboot_required,
            "nvidia_driver_version": self.nvidia_driver_version,
            "secure_boot": { "state": self.secure_boot, "warnings": [] },
            "last_check": iso8601(self.last_check_ts),
            "last_check_ts": self.last_check_ts,
            "checks": checks,
            "apt": {
                "upgrades": upgrades,
                "new_packages": self.apt.new_packages,
                "kept_back": self.apt.kept_back,
                "phased": self.apt.phased,
                "held": self.apt.held,
                "not_upgraded": self.apt.not_upgraded,
                "lists_ts": self.apt.lists_ts,
            },
            "dpkg": {
                "interrupted": self.dpkg.interrupted,
                "locked": self.dpkg.locked,
                "lock_holders": holders,
            },
            "flatpak_installed": self.flatpak_installed,
            "reboot_packages": self.reboot_packages,
        });
        if !self.boot_id.is_empty() {
            obj["boot_id"] = self.boot_id.clone().into();
        }
        obj
    }

    /// The status as pretty JSON (1.0 used `indent=2`), with a final newline.
    pub fn to_json(&self) -> String {
        let mut s =
            serde_json::to_string_pretty(&self.to_value()).unwrap_or_else(|_| "{}".to_owned());
        s.push('\n');
        s
    }
}

/// What a reader (tray, CLI) needs from a status file of either version. Missing or mistyped keys
/// read as empty, so a 1.0 file, a v2 file and a file from a later version all load.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusView {
    /// `schema_version`; 1 for a 1.0 file, which has none.
    pub schema_version: u32,
    /// `apt_updates`.
    pub apt_updates: Vec<String>,
    /// `flatpak_updates`.
    pub flatpak_updates: Vec<String>,
    /// `snap_updates`.
    pub snap_updates: Vec<String>,
    /// `apt.kept_back` (v2 only).
    pub kept_back: Vec<String>,
    /// `apt.held` (v2 only).
    pub held: Vec<String>,
    /// `reboot_required`.
    pub reboot_required: Option<bool>,
    /// `last_check_ts`.
    pub last_check_ts: Option<u64>,
    /// `checks.<part>.state` (v2 only; a 1.0 file says nothing about failures).
    pub checks: BTreeMap<String, CheckState>,
    /// `apt.upgrades` (`[{name, old, new}]`, v2 only).
    pub apt_upgrades: Vec<Upgrade>,
    /// `apt.new_packages` (v2 only).
    pub apt_new_packages: Vec<String>,
    /// `apt.phased` (v2 only).
    pub apt_phased: Vec<String>,
    /// `apt.not_upgraded` (v2 only).
    pub apt_not_upgraded: u32,
    /// `flatpak_installed` (v2 only).
    pub flatpak_installed: Option<bool>,
    /// `dpkg.interrupted` (v2 only).
    pub dpkg_interrupted: Option<bool>,
    /// Optional `boot_id` emitted by newer checkers.
    pub boot_id: String,
}

impl StatusView {
    /// Reads a status file's text. `Err` only when it is not a JSON object.
    pub fn parse(text: &str) -> Result<StatusView, String> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        if !v.is_object() {
            return Err("not a JSON object".into());
        }
        let strings = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let checks = v["checks"]
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, c)| {
                        let s = c["state"].as_str().unwrap_or("");
                        (k.clone(), CheckState::parse(s))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let apt_upgrades = v["apt"]["upgrades"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|u| {
                        let name = u["name"].as_str()?.to_owned();
                        let new = u["new"].as_str()?.to_owned();
                        if name.is_empty() {
                            return None;
                        }
                        let old = u["old"].as_str().unwrap_or("").to_owned();
                        Some(Upgrade { name, old, new })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let apt_not_upgraded = v["apt"]["not_upgraded"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        Ok(StatusView {
            schema_version: v["schema_version"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(1),
            apt_updates: strings(&v["apt_updates"]),
            flatpak_updates: strings(&v["flatpak_updates"]),
            snap_updates: strings(&v["snap_updates"]),
            kept_back: strings(&v["apt"]["kept_back"]),
            held: strings(&v["apt"]["held"]),
            reboot_required: v["reboot_required"].as_bool(),
            last_check_ts: v["last_check_ts"].as_u64(),
            checks,
            apt_upgrades,
            apt_new_packages: strings(&v["apt"]["new_packages"]),
            apt_phased: strings(&v["apt"]["phased"]),
            apt_not_upgraded,
            flatpak_installed: v["flatpak_installed"].as_bool(),
            dpkg_interrupted: v["dpkg"]["interrupted"].as_bool(),
            boot_id: v["boot_id"].as_str().unwrap_or("").trim().to_owned(),
        })
    }

    /// The state of one part. A 1.0 file has no `checks`: `Unknown`, so a reader never says "up
    /// to date" on a failure it cannot see.
    pub fn state(&self, part: &str) -> CheckState {
        self.checks
            .get(part)
            .copied()
            .unwrap_or(CheckState::Unknown)
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since the epoch (UTC), without a date crate.
pub fn iso8601(ts: u64) -> String {
    let days = ts / 86_400;
    let secs = ts % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::Fixture;
    use crate::testkit::fixtures::LEGACY_STATUS;

    fn sample() -> Status {
        let mut checks = BTreeMap::new();
        checks.insert("apt", Check::ok());
        checks.insert(
            "snap",
            Check::new(CheckState::NotInstalled, "snap is not installed"),
        );
        Status {
            schema_version: SCHEMA_VERSION,
            generator: "debian-update-check 0".into(),
            apt_updates: vec!["bash".into()],
            flatpak_updates: vec![],
            snap_updates: vec![],
            snap_installed: false,
            reboot_required: Some(false),
            nvidia_driver_version: String::new(),
            secure_boot: "disabled",
            last_check_ts: 1_795_274_407,
            checks,
            apt: AptStatus {
                upgrades: vec![Upgrade {
                    name: "bash".into(),
                    old: "5.2-1".into(),
                    new: "5.3-1".into(),
                }],
                kept_back: vec!["libsystemd0".into()],
                held: vec!["libsystemd0".into()],
                ..AptStatus::default()
            },
            dpkg: DpkgStatus {
                interrupted: Some(false),
                locked: None,
                lock_holders: vec![],
            },
            flatpak_installed: false,
            reboot_packages: vec![],
            boot_id: String::new(),
        }
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(1_795_274_407), "2026-11-21T15:20:07Z");
    }

    #[test]
    fn v2_keeps_every_key_of_1_0() {
        let v = sample().to_value();
        // The keys lib/check_backend.sh writes (fixture legacy_status_json).
        let legacy: serde_json::Value = serde_json::from_str(
            &Fixture::load(LEGACY_STATUS, "legacy_status_json")
                .expect("fixture")
                .stdout_text(),
        )
        .expect("1.0 file is JSON");
        for key in legacy.as_object().expect("object").keys() {
            assert!(v.get(key).is_some(), "{key} missing");
        }
        assert_eq!(v["secure_boot"]["warnings"], serde_json::json!([]));
        assert_eq!(v["last_check"], "2026-11-21T15:20:07Z");
        assert_eq!(v["checks"]["apt"], serde_json::json!({ "state": "ok" }));
        assert_eq!(v["checks"]["snap"]["state"], "not_installed");
        assert_eq!(v["dpkg"]["locked"], serde_json::Value::Null);
        assert_eq!(v["apt"]["upgrades"][0]["new"], "5.3-1");
    }

    #[test]
    fn a_v2_file_reads_back() {
        let view = StatusView::parse(&sample().to_json()).expect("parse");
        assert_eq!(view.schema_version, 2);
        assert_eq!(view.apt_updates, ["bash"]);
        assert_eq!(view.kept_back, ["libsystemd0"]);
        assert_eq!(view.held, ["libsystemd0"]);
        assert_eq!(view.reboot_required, Some(false));
        assert_eq!(view.last_check_ts, Some(1_795_274_407));
        assert_eq!(view.state("apt"), CheckState::Ok);
        assert_eq!(view.state("snap"), CheckState::NotInstalled);
        assert_eq!(view.state("flatpak"), CheckState::Unknown);
        assert_eq!(
            view.apt_upgrades,
            [Upgrade {
                name: "bash".into(),
                old: "5.2-1".into(),
                new: "5.3-1".into(),
            }]
        );
        assert_eq!(view.flatpak_installed, Some(false));
        assert_eq!(view.dpkg_interrupted, Some(false));
    }

    #[test]
    fn a_1_0_file_reads_as_schema_1_with_unknown_parts() {
        let f = Fixture::load(LEGACY_STATUS, "legacy_status_json").expect("fixture");
        let view = StatusView::parse(&f.stdout_text()).expect("1.0 file");
        assert_eq!(view.schema_version, 1);
        assert!(view.last_check_ts.is_some());
        assert!(view.checks.is_empty());
        assert_eq!(view.state("apt"), CheckState::Unknown);
        // The captured 1.0 run saw the container's pending upgrades.
        assert!(!view.apt_updates.is_empty());
    }

    #[test]
    fn odd_files_load_or_fail_plainly() {
        let v = StatusView::parse(r#"{"apt_updates": [1, "x"], "schema_version": 9}"#).expect("ok");
        assert_eq!(v.apt_updates, ["x"]);
        assert_eq!(v.schema_version, 9);
        assert!(StatusView::parse("[]").is_err());
        assert!(StatusView::parse("{").is_err());
        assert!(StatusView::parse("").is_err());
    }

    #[test]
    fn boot_id_round_trips_only_when_non_empty() {
        let without = sample();
        assert!(without.to_value().get("boot_id").is_none());
        let mut with_id = sample();
        with_id.boot_id = "11111111-2222-3333-4444-555555555555".into();
        let view = StatusView::parse(&with_id.to_json()).expect("parse");
        assert_eq!(view.boot_id, "11111111-2222-3333-4444-555555555555");
    }
}
