//! Debian version numbers (`[epoch:]upstream[-revision]`) and their order, as dpkg compares them
//! (`deb-version(7)`, dpkg `lib/dpkg/version.c`, `verrevcmp`).
//!
//! Used to tell an upgrade from a downgrade and to decide "newer than" (1.0 compared with `!=`).
//! The order is checked against `dpkg --compare-versions` in the sid container (the test
//! `agrees_with_dpkg_when_it_is_installed`).

use std::cmp::Ordering;
use std::fmt;

/// One parsed Debian version.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DebVersion {
    /// The epoch; 0 when the version has none.
    pub epoch: u64,
    /// The upstream part.
    pub upstream: String,
    /// The Debian revision; empty for a native package.
    pub revision: String,
}

impl DebVersion {
    /// Parses `text`. `None` for an empty string, an epoch that is not a number, or an empty upstream
    /// part: dpkg rejects those too.
    pub fn parse(text: &str) -> Option<DebVersion> {
        let text = text.trim();
        let (epoch, rest) = match text.split_once(':') {
            Some((e, rest)) => (e.parse::<u64>().ok()?, rest),
            None => (0, text),
        };
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((u, r)) => (u, r),
            None => (rest, ""),
        };
        if upstream.is_empty() || upstream.chars().any(char::is_whitespace) {
            return None;
        }
        Some(DebVersion {
            epoch,
            upstream: upstream.to_owned(),
            revision: revision.to_owned(),
        })
    }
}

impl fmt::Display for DebVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch != 0 {
            write!(f, "{}:", self.epoch)?;
        }
        f.write_str(&self.upstream)?;
        if !self.revision.is_empty() {
            write!(f, "-{}", self.revision)?;
        }
        Ok(())
    }
}

impl Ord for DebVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| verrevcmp(&self.upstream, &other.upstream))
            .then_with(|| verrevcmp(&self.revision, &other.revision))
    }
}

impl PartialOrd for DebVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compares two version strings; `None` when one of them is not a Debian version.
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    Some(DebVersion::parse(a)?.cmp(&DebVersion::parse(b)?))
}

/// The weight of one character in the non-digit part: `~` sorts before everything (even the end),
/// letters before other characters, and the end of the string (or a digit) is 0.
fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

fn is_digit(c: Option<&u8>) -> bool {
    c.is_some_and(u8::is_ascii_digit)
}

/// dpkg's `verrevcmp`: alternating non-digit parts (compared by [`order`]) and digit parts
/// (compared as numbers, of any length).
fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !is_digit(a.get(i))) || (j < b.len() && !is_digit(b.get(j))) {
            let (ac, bc) = (order(a.get(i).copied()), order(b.get(j).copied()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while is_digit(a.get(i)) && is_digit(b.get(j)) {
            if first_diff == Ordering::Equal {
                first_diff = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if is_digit(a.get(i)) {
            return Ordering::Greater;
        }
        if is_digit(b.get(j)) {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{Cmd, CommandRunner, SystemRunner};
    use std::cmp::Ordering::{Equal, Greater, Less};

    /// Pairs whose order is known from `deb-version(7)`, with real versions from sid.
    const PAIRS: &[(&str, &str, Ordering)] = &[
        ("1.0", "1.0", Equal),
        ("1.0", "1.0-0", Equal),
        ("1.0", "1.0-1", Less),
        ("1.0~rc1", "1.0", Less),
        ("1.0~~", "1.0~", Less),
        ("1.0~", "1.0", Less),
        ("1.0", "1.0a", Less),
        ("1.0a", "1.0+", Less),
        ("1.0", "1.0.0", Less),
        ("1.9", "1.10", Less),
        ("1.010", "1.10", Equal),
        ("1:0.1", "2.0", Greater),
        ("0:2.0", "2.0", Equal),
        ("5.3-4", "5.3-4+b1", Less),
        ("1:2.78-1+b1", "1:2.78-1+b2", Less),
        ("1.10.0-10", "1.11.1-2", Less),
        ("262.1-1", "262.2-1", Less),
        ("710+really668-1", "710-1", Greater),
        ("2.36-9+deb12u1", "2.36-9", Greater),
        ("6.12.48+deb13-amd64", "6.12.48-1", Greater),
        ("1.2.3-1~bpo12+1", "1.2.3-1", Less),
        (
            "99999999999999999999999",
            "99999999999999999999998",
            Greater,
        ),
    ];

    #[test]
    fn known_pairs() {
        for (a, b, want) in PAIRS {
            assert_eq!(compare(a, b), Some(*want), "{a} vs {b}");
            assert_eq!(compare(b, a), Some(want.reverse()), "{b} vs {a}");
        }
    }

    #[test]
    fn parse_splits_epoch_upstream_and_revision() {
        let v = DebVersion::parse("1:2.78-1+b2").expect("version");
        assert_eq!(
            (v.epoch, v.upstream.as_str(), v.revision.as_str()),
            (1, "2.78", "1+b2")
        );
        let v = DebVersion::parse("710+really668-1").expect("version");
        assert_eq!(v.upstream, "710+really668");
        let v = DebVersion::parse("1.2-3-4").expect("version");
        assert_eq!((v.upstream.as_str(), v.revision.as_str()), ("1.2-3", "4"));
        assert_eq!(v.to_string(), "1.2-3-4");
        assert_eq!(DebVersion::parse("3.3.8").expect("v").to_string(), "3.3.8");
    }

    #[test]
    fn rejects_what_dpkg_rejects() {
        assert_eq!(DebVersion::parse(""), None);
        assert_eq!(DebVersion::parse("x:1.0"), None);
        assert_eq!(DebVersion::parse("1:"), None);
        assert_eq!(DebVersion::parse("-1"), None);
        assert_eq!(compare("1.0", ""), None);
    }

    /// Runs only where dpkg is installed (the sid container); elsewhere it checks nothing and says so.
    #[test]
    fn agrees_with_dpkg_when_it_is_installed() {
        let mut checked = 0;
        for (a, b, want) in PAIRS {
            for (op, holds) in [
                ("lt", *want == Less),
                ("eq", *want == Equal),
                ("gt", *want == Greater),
            ] {
                let out =
                    SystemRunner.run(&Cmd::parsed("dpkg").args(["--compare-versions", a, op, b]));
                let Ok(out) = out else {
                    eprintln!("dpkg is not installed; skipped");
                    return;
                };
                assert_eq!(out.success(), holds, "dpkg --compare-versions {a} {op} {b}");
                checked += 1;
            }
        }
        assert_eq!(checked, PAIRS.len() * 3);
    }
}
