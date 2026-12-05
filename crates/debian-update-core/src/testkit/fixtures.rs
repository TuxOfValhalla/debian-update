//! The captured Debian output in `tests/fixtures/debian/`. These files are the truth about Debian: a
//! test that needs output that is not captured adds the command to `tools/capture-debian-fixtures.sh`
//! and captures it; it never writes one by hand.

use crate::runner::Output;
use std::io;
use std::path::PathBuf;

/// Debian sid in the build container (`tools/container/sid.sh`), apt 3.3.8, dpkg 1.23.12, as the
/// normal user, with 7 pending upgrades and nothing held. No kernel, MOK or NVIDIA facts.
pub const SID_CONTAINER: &str = "sid-container-20261121";

/// The same image as root, after `apt-mark hold bash libsystemd0`: two packages kept back.
pub const SID_CONTAINER_HELD: &str = "sid-container-held-20261121";

/// The `status.json` 1.0 LTS's `lib/check_backend.sh` wrote as root in the same image (D13), and the
/// folder listing with its 0666 mode.
pub const LEGACY_STATUS: &str = "sid-container-legacy-20261121";

/// apt-listbugs 0.1.49 and apt-listchanges 4.8.1 in throwaway containers of the build image (D16a,
/// `tools/capture-d16a-fixtures.sh`): bugs.debian.org on the capture day, the trixie versions of
/// sudo, tzdata, unattended-upgrades, exim4 and util-linux installed with the sid `.deb`s
/// downloaded, the install hooks through a pty, and the cases without network or without the tools.
pub const SID_CONTAINER_LISTBUGS: &str = "sid-container-listbugs-20261121";

/// apt's `APT::Status-Fd`, dpkg's `--status-fd` and `APT::Status-deb822-Fd` in throwaway containers
/// of the build image (D86, spike S5, `tools/capture-statusfd-fixtures.sh`): the image's 7
/// upgrades in one run and in D16's two steps, a conffile kept, replaced and untouched, a failing
/// postinst, a purge, and whether a descriptor survives sudo. `<name>_statusfd` / `_dpkgfd` hold
/// the raw lines; see [`status_lines`].
pub const SID_CONTAINER_STATUSFD: &str = "sid-container-statusfd-20261121";

/// The lines of the status stream `<name>.out` in [`SID_CONTAINER_STATUSFD`], as apt or dpkg wrote
/// them (without the line breaks, and without the empty end after the last one).
pub fn status_lines(name: &str) -> io::Result<Vec<String>> {
    let f = Fixture::load(SID_CONTAINER_STATUSFD, name)?;
    let text = String::from_utf8(f.stdout)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{name}: {e}")))?;
    Ok(text.lines().map(str::to_owned).collect())
}

/// `tests/fixtures/debian` in this repository.
pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("debian")
}

/// The names of all captured sets, sorted.
pub fn sets() -> io::Result<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(dir())?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    v.sort();
    Ok(v)
}

/// The names of all fixtures in `set` (each has a `.rc` file), sorted.
pub fn names(set: &str) -> io::Result<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(dir().join(set))?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".rc").map(str::to_owned))
        .collect();
    v.sort();
    Ok(v)
}

/// The file-name form the capture script gives a package name (`safe()`: every character that is
/// not an ASCII letter or digit becomes `_`).
pub fn safe(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// One captured command: `<name>.out`, `<name>.err` and `<name>.rc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixture {
    /// Set and name, for messages (`sid-container-20261121/uname_r`).
    pub id: String,
    /// The captured stdout.
    pub stdout: Vec<u8>,
    /// The captured stderr.
    pub stderr: Vec<u8>,
    /// The captured exit code. 127: the program was not installed.
    pub code: i32,
}

impl Fixture {
    /// Loads `set/name`. All three files must exist, and `.rc` must hold one integer.
    pub fn load(set: &str, name: &str) -> io::Result<Fixture> {
        let base = dir().join(set);
        let read = |ext: &str| std::fs::read(base.join(format!("{name}.{ext}")));
        let rc = String::from_utf8_lossy(&read("rc")?).trim().to_owned();
        let code = rc.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{set}/{name}.rc is not an exit code: {rc:?}"),
            )
        })?;
        Ok(Fixture {
            id: format!("{set}/{name}"),
            stdout: read("out")?,
            stderr: read("err")?,
            code,
        })
    }

    /// stdout as text.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// The fixture as the output of a finished command.
    pub fn output(&self) -> Output {
        Output {
            code: Some(self.code),
            stdout: self.stdout.clone(),
            stderr: self.stderr.clone(),
            timed_out: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fixture_in_every_set_loads() {
        let sets = sets().expect("fixture dir");
        assert!(sets.contains(&SID_CONTAINER.to_string()));
        assert!(sets.contains(&SID_CONTAINER_HELD.to_string()));
        for set in sets {
            let names = names(&set).expect("names");
            assert!(!names.is_empty(), "{set} has no fixtures");
            for n in names {
                Fixture::load(&set, &n).unwrap_or_else(|e| panic!("{set}/{n}: {e}"));
            }
        }
    }

    #[test]
    fn known_values_from_the_container_capture() {
        let v = Fixture::load(SID_CONTAINER, "apt_version").expect("apt_version");
        assert!(v.stdout_text().starts_with("apt 3.3.8"));
        assert_eq!(v.code, 0);
    }

    #[test]
    fn safe_matches_the_capture_script() {
        assert_eq!(safe("liblz4-1"), "liblz4_1");
        assert_eq!(safe("libstdc++6:i386"), "libstdc__6_i386");
    }
}
