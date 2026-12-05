//! Reading answers (`docs/terminal-design.md` D-10, T-2), after the Fedora port's `answer.rs`.
//!
//! * Yes is `y`, `yes`, `j`, `ja`, and the letters 1.0 took (`[YyJjSsOo]`: `s`/`si`/`sí`/`sim`,
//!   `o`/`oui`), in any case. The words are not in the catalogs: they are the same for every language
//!   1.0 shipped, and 1.0 never translated them either.
//! * Enter (an empty answer) takes the question's default.
//! * EOF, no terminal and every other answer are **No**.
//! * `Continue? [Y/n/c]` also knows "choose each part": `c`, `choose`, `custom`, `v`, `velg`.
//!
//! Answers come through [`Input`], so the run's tests feed them and never read a terminal.

use std::io::{IsTerminal, Read};
use std::os::fd::AsFd;

/// Where answers come from.
pub trait Input {
    /// True when answers can be typed (stdin is a terminal). Without one every question is No and
    /// nothing is read.
    fn is_terminal(&self) -> bool;
    /// One line without its line break; `None` at EOF or on a read error.
    fn read_line(&mut self) -> Option<String>;
}

/// The real stdin, read one byte at a time from the file descriptor: no read-ahead buffer, so what
/// the user typed after the answer stays in the terminal (and is thrown away before dpkg gets it,
/// `signals::Foreground::run_announced`), never in ours.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stdin;

impl Input for Stdin {
    fn is_terminal(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn read_line(&mut self) -> Option<String> {
        let fd = std::io::stdin().as_fd().try_clone_to_owned().ok()?;
        let mut f = std::fs::File::from(fd);
        let mut bytes = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match f.read(&mut b) {
                Ok(0) if bytes.is_empty() => return None,
                Ok(0) => break,
                Ok(_) if b[0] == b'\n' => break,
                Ok(_) => bytes.push(b[0]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(
            String::from_utf8_lossy(&bytes)
                .trim_end_matches('\r')
                .to_owned(),
        )
    }
}

/// Answers given in advance, for tests. `None` in the list is EOF; past the end every read is EOF.
#[derive(Clone, Debug, Default)]
pub struct Scripted {
    /// Whether this input counts as a terminal.
    pub terminal: bool,
    answers: std::collections::VecDeque<Option<String>>,
    /// How many lines were read.
    pub reads: usize,
}

impl Scripted {
    /// A terminal that will type `answers` in order.
    pub fn typing<S: AsRef<str>>(answers: &[S]) -> Scripted {
        Scripted {
            terminal: true,
            answers: answers
                .iter()
                .map(|a| Some(a.as_ref().to_owned()))
                .collect(),
            reads: 0,
        }
    }

    /// No terminal at all.
    pub fn none() -> Scripted {
        Scripted::default()
    }
}

impl Input for Scripted {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn read_line(&mut self) -> Option<String> {
        self.reads += 1;
        self.answers.pop_front().flatten()
    }
}

const YES: &[&str] = &[
    "y", "yes", "j", "ja", "s", "si", "sí", "sim", "o", "oui", "yeah",
];
const CHOOSE: &[&str] = &["c", "choose", "custom", "v", "velg", "vel"];

/// True when `answer` is a yes. Empty is not yes (the caller handles Enter).
pub fn is_yes(answer: &str) -> bool {
    let a = answer.trim().to_lowercase();
    YES.contains(&a.as_str())
}

/// True when `answer` means "choose each part".
pub fn is_choose(answer: &str) -> bool {
    let a = answer.trim().to_lowercase();
    CHOOSE.contains(&a.as_str())
}

/// The answer to `Continue? [Y/n/c]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consent {
    /// Every part.
    All,
    /// Ask per part.
    Choose,
    /// Nothing.
    No,
}

/// Reads a `[Y/n]` (`default_yes`) or `[y/N]` answer. `None` (EOF) is No.
pub fn yes_no(line: Option<&str>, default_yes: bool) -> bool {
    match line {
        None => false,
        Some(l) if l.trim().is_empty() => default_yes,
        Some(l) => is_yes(l),
    }
}

/// Reads the answer to `Continue? [Y/n/c]` (Enter = all).
pub fn consent(line: Option<&str>) -> Consent {
    match line {
        None => Consent::No,
        Some(l) if l.trim().is_empty() => Consent::All,
        Some(l) if is_yes(l) => Consent::All,
        Some(l) if is_choose(l) => Consent::Choose,
        Some(_) => Consent::No,
    }
}

/// Parses the answer to the `needrestart` numbered services prompt (`1..=count`, comma or
/// whitespace separated, `0` = all). `None` or blank means none (`Some(vec![])`); any invalid or
/// out-of-range token returns `None` so nothing is restarted.
pub fn pick_services(line: Option<&str>, count: usize) -> Option<Vec<usize>> {
    let Some(raw) = line else {
        return Some(Vec::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let mut saw_zero = false;
    let mut picked = Vec::new();
    let mut any_token = false;
    for tok in trimmed
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        any_token = true;
        if !tok.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: usize = tok.parse().ok()?;
        if n > count {
            return None;
        }
        if n == 0 {
            saw_zero = true;
        } else if !picked.contains(&n) {
            picked.push(n);
        }
    }
    if !any_token {
        return None;
    }
    if saw_zero {
        return Some((1..=count).collect());
    }
    Some(picked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yes_in_the_languages_1_0_took() {
        for a in ["y", "Y", "yes", "YES", " j ", "Ja", "s", "oui", "O"] {
            assert!(is_yes(a), "{a:?}");
        }
        for a in ["", "n", "no", "nei", "q", "yy", "jaa", "x"] {
            assert!(!is_yes(a), "{a:?}");
        }
    }

    #[test]
    fn enter_takes_the_default_and_eof_is_no() {
        assert!(yes_no(Some(""), true));
        assert!(!yes_no(Some(""), false));
        assert!(!yes_no(None, true));
        assert!(yes_no(Some("y"), false));
        assert!(!yes_no(Some("maybe"), true));
    }

    #[test]
    fn continue_knows_choose() {
        assert_eq!(consent(Some("")), Consent::All);
        assert_eq!(consent(Some("J")), Consent::All);
        assert_eq!(consent(Some("c")), Consent::Choose);
        assert_eq!(consent(Some("velg")), Consent::Choose);
        assert_eq!(consent(Some("n")), Consent::No);
        assert_eq!(consent(Some("whatever")), Consent::No);
        assert_eq!(consent(None), Consent::No);
    }

    #[test]
    fn scripted_input_ends_in_eof() {
        let mut s = Scripted::typing(&["y"]);
        assert!(s.is_terminal());
        assert_eq!(s.read_line().as_deref(), Some("y"));
        assert_eq!(s.read_line(), None);
        assert_eq!(s.reads, 2);
        assert!(!Scripted::none().is_terminal());
    }

    #[test]
    fn pick_services_handles_blank_all_lists_and_bad_tokens() {
        assert_eq!(pick_services(None, 3), Some(vec![]));
        assert_eq!(pick_services(Some(""), 3), Some(vec![]));
        assert_eq!(pick_services(Some("   "), 3), Some(vec![]));
        assert_eq!(pick_services(Some("0"), 3), Some(vec![1, 2, 3]));
        assert_eq!(pick_services(Some("0"), 0), Some(vec![]));
        assert_eq!(pick_services(Some("1,3"), 3), Some(vec![1, 3]));
        assert_eq!(pick_services(Some("3 1, 3"), 3), Some(vec![3, 1]));
        assert_eq!(pick_services(Some("0, 2"), 3), Some(vec![1, 2, 3]));
        for bad in ["4", "0, 4", "abc", "1,foo", "+1", "-1", ",", "1"] {
            let count = if bad == "1" { 0 } else { 3 };
            assert_eq!(pick_services(Some(bad), count), None, "{bad:?}");
        }
    }
}
