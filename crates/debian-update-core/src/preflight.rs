//! Checks before dpkg starts (D16, part of D21a "safe without snapshots", plan §1): what the
//! download needs, free space, power, and whether sleep can be held off while dpkg runs. Everything
//! here only reads, as the normal user.
//!
//! * **Download size:** `apt-get --print-uris -qq <action>` as the user (`-o Debug::NoLocking=1`)
//!   prints one `'URI' FILE SIZE HASH` line per file apt still has to fetch (sid container, apt
//!   3.3.8, 2026-11-21: seven lines for the seven upgrades). `apt-get -s` prints no sizes.
//! * **Free space:** `df -B1 --output=avail,target` (coreutils) for `/var/cache/apt/archives` and
//!   `/`. The rule ([`needs`]) is a judgement (S): the archives folder needs the download plus
//!   [`ARCHIVES_MARGIN`]; `/` needs three times the download (packages unpack to about three times
//!   their size, and dpkg keeps the old files until the new ones are in place) plus [`ROOT_MARGIN`].
//!   When both are on one file system the needs are added.
//! * **Power:** `/sys/class/power_supply/*`. A battery with `scope` `Device` (a mouse, a headset;
//!   seen in the sid container: the host's `hidpp_battery_0`) is not the machine's. On a machine
//!   battery with no mains online and less than [`LOW_BATTERY`] percent the install is refused.
//! * **Sleep:** `systemd-inhibit --what=sleep:shutdown --who=… --why=… --mode=block` (flags from
//!   `systemd-inhibit --help`, systemd 259 in sid). It needs logind on the system bus, so it is used
//!   only when `systemd-inhibit --list` works (in the container it fails: "Failed to connect to
//!   system scope bus").

use crate::apt::{self, Action};
use crate::runner::{Cmd, CommandRunner};
use crate::sysroot::SysRoot;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `df` (coreutils, Essential).
pub const DF: &str = "/usr/bin/df";
/// `systemd-inhibit` (package `systemd`).
pub const SYSTEMD_INHIBIT: &str = "/usr/bin/systemd-inhibit";
/// Where apt keeps the downloaded packages.
pub const ARCHIVES: &str = "/var/cache/apt/archives";
/// Kept free in the archives folder on top of the download.
pub const ARCHIVES_MARGIN: u64 = 64 * 1024 * 1024;
/// Kept free on `/` on top of three times the download.
pub const ROOT_MARGIN: u64 = 256 * 1024 * 1024;
/// Below this charge, on battery, nothing is installed.
pub const LOW_BATTERY: u8 = 30;

const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

/// `apt-get --print-uris -qq <action>` as the user, no lock, `LC_ALL=C`.
pub fn print_uris_cmd(action: &Action) -> Cmd {
    let sim = apt::sim_cmd(action);
    // sim_cmd is `-s -o Debug::NoLocking=1 <action...>`: swap `-s` for `--print-uris -qq`.
    let mut args = vec!["--print-uris".to_owned(), "-qq".to_owned()];
    args.extend(sim.args.into_iter().skip(1));
    let mut c = Cmd::parsed(apt::APT_GET).timeout(QUERY_TIMEOUT);
    c.args = args;
    c
}

/// The files apt still has to fetch: how many, and their bytes. Lines that are not `'URI' FILE SIZE
/// HASH` are skipped.
pub fn parse_print_uris(text: &str) -> (usize, u64) {
    let mut n = 0;
    let mut bytes = 0u64;
    for l in text.lines() {
        if !l.starts_with('\'') {
            continue;
        }
        let mut f = l.split_whitespace();
        let (Some(_uri), Some(_file), Some(size)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if let Ok(s) = size.parse::<u64>() {
            n += 1;
            bytes = bytes.saturating_add(s);
        }
    }
    (n, bytes)
}

/// Runs [`print_uris_cmd`]: `(files, bytes)` still to download.
pub fn download_size(runner: &dyn CommandRunner, action: &Action) -> Result<(usize, u64), String> {
    let out = runner
        .run(&print_uris_cmd(action))
        .map_err(|e| format!("apt-get could not run: {e}"))?;
    if out.timed_out || !out.success() {
        return Err(format!(
            "apt-get --print-uris failed: {}",
            out.stderr_text().trim()
        ));
    }
    Ok(parse_print_uris(&out.stdout_text()))
}

/// `df -B1 --output=avail,target <paths>`.
pub fn df_cmd(paths: &[&Path]) -> Cmd {
    Cmd::parsed(DF)
        .args(["-B1", "--output=avail,target"])
        .args(paths.iter().map(|p| p.display().to_string()))
        .timeout(QUERY_TIMEOUT)
}

/// The `(avail, mount point)` rows of [`df_cmd`], in the order of the paths.
pub fn parse_df(text: &str) -> Vec<(u64, PathBuf)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let l = l.trim_start();
            let (n, target) = l.split_once(char::is_whitespace)?;
            Some((n.parse().ok()?, PathBuf::from(target.trim())))
        })
        .collect()
}

/// What one file system needs for the download and the install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    /// The folder shown to the user (the first path on that file system).
    pub path: PathBuf,
    /// Its mount point.
    pub mount: PathBuf,
    /// Bytes free.
    pub free: u64,
    /// Bytes needed.
    pub need: u64,
}

impl Need {
    /// True when there is enough room.
    pub fn ok(&self) -> bool {
        self.free >= self.need
    }
}

/// The needs of a download of `bytes` (see the module text), from `df` rows for
/// [`ARCHIVES`] and `/`, in that order.
pub fn needs(bytes: u64, df: &[(u64, PathBuf)]) -> Vec<Need> {
    let wants = [
        (
            PathBuf::from(ARCHIVES),
            bytes.saturating_add(ARCHIVES_MARGIN),
        ),
        (
            PathBuf::from("/"),
            bytes.saturating_mul(3).saturating_add(ROOT_MARGIN),
        ),
    ];
    let mut out: Vec<Need> = Vec::new();
    for ((path, want), (free, mount)) in wants.into_iter().zip(df.iter()) {
        if let Some(n) = out.iter_mut().find(|n| n.mount == *mount) {
            n.need = n.need.saturating_add(want);
        } else {
            out.push(Need {
                path,
                mount: mount.clone(),
                free: *free,
                need: want,
            });
        }
    }
    out
}

/// The first file system without room for a download of `bytes`; `Ok(None)` when all is well.
pub fn space(runner: &dyn CommandRunner, bytes: u64) -> Result<Option<Need>, String> {
    let paths = [Path::new(ARCHIVES), Path::new("/")];
    let out = runner
        .run(&df_cmd(&paths))
        .map_err(|e| format!("df could not run: {e}"))?;
    if out.timed_out || !out.success() {
        return Err(format!("df failed: {}", out.stderr_text().trim()));
    }
    let rows = parse_df(&out.stdout_text());
    if rows.len() != paths.len() {
        return Err(format!("df printed {} rows for 2 folders", rows.len()));
    }
    Ok(needs(bytes, &rows).into_iter().find(|n| !n.ok()))
}

/// Where the machine gets its power.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Power {
    /// Mains (or no battery at all: a desktop).
    Mains,
    /// Only the machine's battery, with this charge (percent), when known.
    Battery(Option<u8>),
}

impl Power {
    /// True when the install should wait for the charger.
    pub fn too_low(self) -> bool {
        matches!(self, Power::Battery(Some(p)) if p < LOW_BATTERY)
    }
}

fn read_trim(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

/// Reads `/sys/class/power_supply` under `root` (see the module text).
pub fn power(root: &SysRoot) -> Power {
    let Ok(dir) = std::fs::read_dir(root.path("/sys/class/power_supply")) else {
        return Power::Mains;
    };
    let mut online = false;
    let mut battery: Option<Option<u8>> = None;
    for e in dir.flatten() {
        let p = e.path();
        let kind = read_trim(&p.join("type")).unwrap_or_default();
        match kind.as_str() {
            "Mains" | "USB" => {
                if read_trim(&p.join("online")).as_deref() == Some("1") {
                    online = true;
                }
            }
            "Battery" => {
                if read_trim(&p.join("scope")).as_deref() == Some("Device") {
                    continue;
                }
                let cap = read_trim(&p.join("capacity"))
                    .and_then(|c| c.parse::<u8>().ok())
                    .filter(|c| *c <= 100);
                // With several batteries the lowest charge counts.
                battery = Some(match (battery.flatten(), cap) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                });
            }
            _ => {}
        }
    }
    match battery {
        Some(cap) if !online => Power::Battery(cap),
        _ => Power::Mains,
    }
}

/// `systemd-inhibit --list --no-pager --no-legend`: works only when logind answers.
pub fn inhibit_probe_cmd() -> Cmd {
    Cmd::parsed(SYSTEMD_INHIBIT)
        .args(["--list", "--no-pager", "--no-legend"])
        .timeout(Duration::from_secs(10))
}

/// True when `systemd-inhibit` can hold off sleep here.
pub fn inhibit_available(runner: &dyn CommandRunner) -> bool {
    runner
        .run(&inhibit_probe_cmd())
        .is_ok_and(|o| o.success() && !o.timed_out)
}

/// `cmd` wrapped in `systemd-inhibit`, so the machine does not sleep or shut down while it runs.
pub fn inhibited(cmd: Cmd, why: &str) -> Cmd {
    let mut c = Cmd::new(SYSTEMD_INHIBIT).args([
        "--what=sleep:shutdown".to_owned(),
        "--who=debian-update".to_owned(),
        format!("--why={why}"),
        "--mode=block".to_owned(),
        cmd.program,
    ]);
    c.args.extend(cmd.args);
    c.env = cmd.env;
    c.timeout = cmd.timeout;
    c
}

/// The effective user id of this process, from `/proc/self/status` under `root` (`Uid:` real,
/// effective, saved, fs). `None` when it cannot be read.
pub fn effective_uid(root: &SysRoot) -> Option<u32> {
    let text = std::fs::read_to_string(root.path("/proc/self/status")).ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::Output;
    use crate::testkit::TempDir;

    #[test]
    fn print_uris_is_the_simulation_without_dash_s() {
        let c = print_uris_cmd(&Action::Upgrade);
        assert_eq!(
            c.argv(),
            [
                "/usr/bin/apt-get",
                "--print-uris",
                "-qq",
                "-o",
                "Debug::NoLocking=1",
                "upgrade",
                "--with-new-pkgs"
            ]
        );
        assert_eq!(c.env_value("LC_ALL"), Some("C"));
    }

    #[test]
    fn print_uris_lines_are_counted() {
        // Three of the seven lines seen in the sid container (2026-11-21).
        let text = "'http://deb.debian.org/debian/pool/main/b/bash/bash_5.3-4%2bb1_amd64.deb' bash_5.3-4+b1_amd64.deb 1581364 MD5Sum:6c2624a2c92df7f3e3b68406c09a1551\n'http://deb.debian.org/debian/pool/main/d/dash/dash_0.5.12-13_amd64.deb' dash_0.5.12-13_amd64.deb 100304 MD5Sum:00ee90f96331f534c67f2940b512d573\n'http://deb.debian.org/debian/pool/main/s/sysvinit/sysvinit-utils_3.18-2_amd64.deb' sysvinit-utils_3.18-2_amd64.deb 29868 MD5Sum:f4a8de8152de591f914b6d7fc72b684a\nnoise\n";
        assert_eq!(parse_print_uris(text), (3, 1_581_364 + 100_304 + 29_868));
        assert_eq!(parse_print_uris(""), (0, 0));
    }

    #[test]
    fn df_rows_and_needs() {
        let text = "       Avail Mounted on\n187870257152 /\n187870257152 /\n";
        let rows = parse_df(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], (187_870_257_152, PathBuf::from("/")));
        // One file system: the needs are added.
        let n = needs(1_000_000, &rows);
        assert_eq!(n.len(), 1);
        assert_eq!(
            n[0].need,
            1_000_000 + ARCHIVES_MARGIN + 3_000_000 + ROOT_MARGIN
        );
        assert!(n[0].ok());
        // Two file systems, the archives one too small.
        let rows = vec![
            (10_000_000, PathBuf::from("/var")),
            (u64::MAX, PathBuf::from("/")),
        ];
        let n = needs(1_000_000, &rows);
        assert_eq!(n.len(), 2);
        assert!(!n[0].ok());
        assert_eq!(n[0].path, PathBuf::from(ARCHIVES));
        assert!(n[1].ok());
    }

    struct Df(&'static str);
    impl CommandRunner for Df {
        fn run(&self, cmd: &Cmd) -> std::io::Result<Output> {
            assert_eq!(cmd.program, DF);
            Ok(Output {
                code: Some(0),
                stdout: self.0.as_bytes().to_vec(),
                ..Output::default()
            })
        }
    }

    #[test]
    fn space_names_the_full_folder() {
        let r = Df("Avail Mounted on\n1000 /var\n999999999999 /\n");
        let full = space(&r, 0).expect("df").expect("too full");
        assert_eq!(full.path, PathBuf::from(ARCHIVES));
        assert_eq!(full.free, 1000);
        let r = Df("Avail Mounted on\n999999999999 /\n");
        assert!(space(&r, 0).is_err(), "one row for two folders");
    }

    fn supply(root: &Path, name: &str, files: &[(&str, &str)]) {
        let d = root.join("sys/class/power_supply").join(name);
        std::fs::create_dir_all(&d).expect("mkdir");
        for (f, v) in files {
            std::fs::write(d.join(f), format!("{v}\n")).expect("write");
        }
    }

    #[test]
    fn power_ignores_device_batteries() {
        let t = TempDir::new("power").expect("tmp");
        let r = SysRoot::at(t.path());
        assert_eq!(power(&r), Power::Mains, "no power_supply folder");
        supply(
            t.path(),
            "hidpp_battery_0",
            &[("type", "Battery"), ("scope", "Device"), ("capacity", "5")],
        );
        assert_eq!(
            power(&r),
            Power::Mains,
            "a mouse battery is not the machine's"
        );
        supply(t.path(), "BAT0", &[("type", "Battery"), ("capacity", "22")]);
        supply(t.path(), "AC", &[("type", "Mains"), ("online", "0")]);
        assert_eq!(power(&r), Power::Battery(Some(22)));
        assert!(power(&r).too_low());
        supply(t.path(), "AC", &[("type", "Mains"), ("online", "1")]);
        assert_eq!(power(&r), Power::Mains);
        assert!(!Power::Battery(Some(30)).too_low());
        assert!(!Power::Battery(None).too_low());
    }

    #[test]
    fn inhibit_wraps_the_command() {
        let c = inhibited(
            Cmd::new("/usr/bin/apt-get")
                .arg("upgrade")
                .env("A", "1")
                .timeout(Duration::from_secs(5)),
            "Installing updates",
        );
        assert_eq!(
            c.argv(),
            [
                SYSTEMD_INHIBIT,
                "--what=sleep:shutdown",
                "--who=debian-update",
                "--why=Installing updates",
                "--mode=block",
                "/usr/bin/apt-get",
                "upgrade"
            ]
        );
        assert_eq!(c.env_value("A"), Some("1"));
        assert_eq!(c.timeout, Some(Duration::from_secs(5)));
    }

    #[test]
    fn the_effective_uid_is_the_second_field() {
        let t = TempDir::new("uid").expect("tmp");
        std::fs::create_dir_all(t.path().join("proc/self")).expect("mkdir");
        std::fs::write(
            t.path().join("proc/self/status"),
            "Name:\tx\nUid:\t1000\t0\t0\t0\n",
        )
        .expect("write");
        assert_eq!(effective_uid(&SysRoot::at(t.path())), Some(0));
        assert!(effective_uid(&SysRoot::real()).is_some());
    }
}
