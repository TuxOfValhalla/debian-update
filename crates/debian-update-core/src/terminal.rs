//! What the terminal can do (D15), as plain data for the renderer.
//!
//! [`TermCaps::detect`] reads the real process once; [`TermCaps::from_parts`] takes everything as
//! arguments, so a test (or the renderer's tests) never depends on how `cargo test` was started.
//! The rules follow the Fedora port (`F/docs/terminal-design.md` D-4, D-5):
//!
//! * **Colour** only when stdout is a terminal, `NO_COLOR` is unset or empty
//!   (<https://no-color.org>) and `TERM` is not `dumb`.
//! * **Width** from the terminal itself (`stty size` on stdout; `unsafe` is forbidden, so no
//!   `TIOCGWINSZ` ioctl), else `COLUMNS`, else [`DEFAULT_WIDTH`]. A value outside
//!   [`MIN_WIDTH`]..=[`MAX_WIDTH`] is not believed. The width is read once; a renderer that wants to
//!   follow a resize calls [`TermCaps::detect`] again.

use std::io::IsTerminal;
use std::os::fd::AsFd;
use std::process::{Command, Stdio};

/// The width when nothing says otherwise (a pipe, `script`, a log).
pub const DEFAULT_WIDTH: usize = 80;
/// Narrower than this is taken as a wrong answer and replaced by [`DEFAULT_WIDTH`].
pub const MIN_WIDTH: usize = 20;
/// Wider than this is taken as a wrong answer and replaced by [`DEFAULT_WIDTH`].
pub const MAX_WIDTH: usize = 1000;

/// `stty`, by absolute path (coreutils, `Essential: yes` on Debian).
const STTY: &str = "/usr/bin/stty";

/// The terminal's capabilities. Plain data: copy it, compare it, build it in a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermCaps {
    /// stdout is a terminal. False for a pipe, a file or the journal: no animation, no colour, every
    /// finished line printed once.
    pub tty: bool,
    /// stderr is a terminal.
    pub stderr_tty: bool,
    /// stdin is a terminal: a question can be asked, and the dpkg Ctrl-C lock
    /// ([`crate::signals::IsigGuard`]) has something to lock.
    pub stdin_tty: bool,
    /// Columns. Always in [`MIN_WIDTH`]..=[`MAX_WIDTH`].
    pub width: usize,
    /// Colour (and other escape sequences) may be written to stdout.
    pub colour: bool,
}

impl TermCaps {
    /// The real process: its stdin, stdout and stderr and its environment.
    pub fn detect() -> TermCaps {
        let tty = std::io::stdout().is_terminal();
        let size = if tty { stty_columns() } else { None };
        TermCaps::from_parts(
            tty,
            std::io::stderr().is_terminal(),
            std::io::stdin().is_terminal(),
            size,
            |k| std::env::var(k).ok(),
        )
    }

    /// From the parts: which streams are terminals, the width the terminal reported (if any) and an
    /// environment lookup (`NO_COLOR`, `TERM`, `COLUMNS`).
    pub fn from_parts(
        tty: bool,
        stderr_tty: bool,
        stdin_tty: bool,
        terminal_width: Option<usize>,
        env: impl Fn(&str) -> Option<String>,
    ) -> TermCaps {
        let no_colour = env("NO_COLOR").is_some_and(|v| !v.is_empty());
        let dumb = env("TERM").is_some_and(|t| t == "dumb");
        let width = terminal_width
            .filter(|w| sane(*w))
            .or_else(|| {
                env("COLUMNS")
                    .and_then(|c| c.trim().parse::<usize>().ok())
                    .filter(|w| sane(*w))
            })
            .unwrap_or(DEFAULT_WIDTH);
        TermCaps {
            tty,
            stderr_tty,
            stdin_tty,
            width,
            colour: tty && !no_colour && !dumb,
        }
    }

    /// No terminal anywhere: no colour, [`DEFAULT_WIDTH`] columns (pipes, logs, tests).
    pub fn plain() -> TermCaps {
        TermCaps {
            tty: false,
            stderr_tty: false,
            stdin_tty: false,
            width: DEFAULT_WIDTH,
            colour: false,
        }
    }
}

fn sane(w: usize) -> bool {
    (MIN_WIDTH..=MAX_WIDTH).contains(&w)
}

/// The columns of the terminal on stdout, from `stty size` (prints `rows cols`). `stty` reads the
/// terminal on its stdin, so it gets a copy of our stdout. `None` when anything fails.
fn stty_columns() -> Option<usize> {
    let fd = std::io::stdout().as_fd().try_clone_to_owned().ok()?;
    let out = Command::new(STTY)
        .arg("size")
        .stdin(Stdio::from(fd))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_stty_size(&String::from_utf8_lossy(&out.stdout))
}

/// The columns from `stty size` output (`24 80`). `0 0` (a terminal that does not know) is `None`.
fn parse_stty_size(text: &str) -> Option<usize> {
    let mut it = text.split_whitespace();
    let _rows = it.next()?;
    let cols = it.next()?.parse::<usize>().ok()?;
    (cols > 0).then_some(cols)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn colour_only_on_a_terminal_without_no_color_or_dumb() {
        let c = TermCaps::from_parts(true, true, true, Some(120), env(&[("TERM", "xterm")]));
        assert!(c.colour && c.tty && c.stderr_tty && c.stdin_tty);
        assert_eq!(c.width, 120);

        assert!(!TermCaps::from_parts(false, true, true, None, env(&[])).colour);
        assert!(!TermCaps::from_parts(true, true, true, None, env(&[("NO_COLOR", "1")])).colour);
        assert!(!TermCaps::from_parts(true, true, true, None, env(&[("TERM", "dumb")])).colour);
        // An empty NO_COLOR does not count (no-color.org).
        assert!(TermCaps::from_parts(true, true, true, None, env(&[("NO_COLOR", "")])).colour);
    }

    #[test]
    fn width_prefers_the_terminal_then_columns_then_80() {
        let cols = env(&[("COLUMNS", " 132 ")]);
        assert_eq!(
            TermCaps::from_parts(true, true, true, Some(100), &cols).width,
            100
        );
        assert_eq!(
            TermCaps::from_parts(true, true, true, None, &cols).width,
            132
        );
        assert_eq!(
            TermCaps::from_parts(true, true, true, Some(0), &cols).width,
            132
        );
        assert_eq!(
            TermCaps::from_parts(true, true, true, None, env(&[])).width,
            80
        );
        for bad in ["0", "5", "abc", "-3", "99999"] {
            let vars = [("COLUMNS", bad)];
            let w = TermCaps::from_parts(false, false, false, None, env(&vars)).width;
            assert_eq!(w, 80, "{bad}");
        }
    }

    #[test]
    fn plain_is_no_terminal() {
        let p = TermCaps::plain();
        assert_eq!(p, TermCaps::from_parts(false, false, false, None, env(&[])));
    }

    #[test]
    fn stty_size_output_is_parsed() {
        assert_eq!(parse_stty_size("24 80\n"), Some(80));
        assert_eq!(parse_stty_size("50 211"), Some(211));
        assert_eq!(parse_stty_size("0 0\n"), None);
        assert_eq!(parse_stty_size(""), None);
        assert_eq!(parse_stty_size("24"), None);
    }

    #[test]
    fn detect_does_not_panic() {
        let c = TermCaps::detect();
        assert!(sane(c.width));
        assert!(!c.colour || c.tty);
    }
}
