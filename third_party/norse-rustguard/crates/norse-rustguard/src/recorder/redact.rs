//! Redaction at write time: a log file may be shared, so it never holds home paths, the user name
//! or the host name.
//!
//! Rules, in this order (shared contract, `conformance/expected.json`):
//! 1. the home folder prefix becomes `~`;
//! 2. `/home/<name>/` and `/Users/<name>/` become `~/`;
//! 3. the user name becomes `<user>`;
//! 4. the host name becomes `<host>`.
//!
//! User and host names shorter than three characters, and the host name `localhost`, are left alone:
//! replacing them would mangle ordinary words.
//!
//! The user and host names are replaced as whole words. A word is a run of letters, digits and `_`;
//! every other character is a boundary, including `-`, `.`, `/`, `:`, `=` and a space. So the user
//! name inside `-home-<name>-project` or `<name>-photos` is replaced, and inside `<name>s` it is not.
//! This is pattern matching, not a guarantee: a name written in another form (upper case, inside a
//! longer word, encoded) stays as it is.

/// Replaces home paths, the user name and the host name in text. Every guard applies one to each
/// record before it is written; use your own, for example, for text you show or put in a report.
/// The names are replaced as whole words: letters, digits and `_` belong to a word, every other
/// character (a hyphen too) ends it. Only these patterns are replaced; it is not a guarantee that a
/// text holds nothing private.
///
/// ```
/// use norse_rustguard::Redactor;
///
/// let r = Redactor::new(
///     Some("/home/exampleuser".into()),
///     Some("exampleuser".into()),
///     Some("examplehost".into()),
/// );
/// assert_eq!(
///     r.redact("exampleuser saved /home/exampleuser/shot.png on examplehost"),
///     "<user> saved ~/shot.png on <host>"
/// );
/// assert_eq!(r.redact("/tmp/-home-exampleuser-x"), "/tmp/-home-<user>-x");
/// assert_eq!(r.redact("exampleusers"), "exampleusers");
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redactor {
    home: Option<String>,
    user: Option<String>,
    host: Option<String>,
}

/// A character of a name in a path (`/home/<name>/`): letters, digits, `_` and `-`.
fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

/// A character of a word: letters, digits and `_`. Everything else ends a word, `-` included, so a
/// user name between hyphens (`-home-<name>-project`) is still replaced.
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

impl Redactor {
    /// A redactor for this home folder, user name and host name (each optional).
    pub fn new(home: Option<String>, user: Option<String>, host: Option<String>) -> Self {
        let home = home
            .map(|h| h.trim_end_matches('/').to_string())
            .filter(|h| h.len() > 1 && h.starts_with('/'));
        let user = user
            .map(|u| u.trim().to_string())
            .filter(|u| u.chars().count() >= 3);
        let host = host
            .map(|h| h.trim().to_string())
            .filter(|h| h.chars().count() >= 3 && h != "localhost");
        Redactor { home, user, host }
    }

    /// A redactor that changes nothing.
    pub fn none() -> Self {
        Redactor::default()
    }

    /// The redacted text.
    pub fn redact(&self, s: &str) -> String {
        let mut out = match &self.home {
            Some(home) => replace_bounded(s, home, "~", |c| !is_name_char(c) && c != '.'),
            None => s.to_string(),
        };
        out = replace_home_dirs(&out, "/home/");
        out = replace_home_dirs(&out, "/Users/");
        if let Some(user) = &self.user {
            out = replace_word(&out, user, "<user>");
        }
        if let Some(host) = &self.host {
            out = replace_word(&out, host, "<host>");
        }
        out
    }
}

/// Replaces `pat` where the next character is missing or passes `after_ok`.
fn replace_bounded(s: &str, pat: &str, with: &str, after_ok: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(pat) {
        let after = rest[i + pat.len()..].chars().next();
        out.push_str(&rest[..i]);
        if after.is_none_or(&after_ok) {
            out.push_str(with);
        } else {
            out.push_str(pat);
        }
        rest = &rest[i + pat.len()..];
    }
    out.push_str(rest);
    out
}

/// Replaces `pat` only as a whole word (see [`is_word_char`]): not inside a longer word.
fn replace_word(s: &str, pat: &str, with: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    let mut prev: Option<char> = None;
    while let Some(i) = rest.find(pat) {
        let before = rest[..i]
            .chars()
            .next_back()
            .or(if i == 0 { prev } else { None });
        let after = rest[i + pat.len()..].chars().next();
        let whole = !before.is_some_and(is_word_char) && !after.is_some_and(is_word_char);
        out.push_str(&rest[..i]);
        out.push_str(if whole { with } else { pat });
        prev = pat.chars().next_back();
        rest = &rest[i + pat.len()..];
    }
    out.push_str(rest);
    out
}

/// `<prefix><name>/` becomes `~/` (for example `/home/someone/` or `/Users/someone/`).
fn replace_home_dirs(s: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(prefix) {
        out.push_str(&rest[..i]);
        let tail = &rest[i + prefix.len()..];
        let name_len = tail.find('/').unwrap_or(tail.len());
        let name = &tail[..name_len];
        if name_len < tail.len()
            && !name.is_empty()
            && name.chars().all(|c| is_name_char(c) || c == '.')
        {
            out.push_str("~/");
            rest = &tail[name_len + 1..];
        } else {
            out.push_str(prefix);
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

/// Text that must never reach the log, for example a window title: written as `<hidden len=N>`
/// (N = number of characters).
///
/// ```
/// use norse_rustguard::{Guard, sensitive};
///
/// let title = "Bank statement - Firefox";
/// assert_eq!(sensitive(title), "<hidden len=24>");
/// Guard::current().note("window.picked", format!("Picked the window {}.", sensitive(title)));
/// ```
pub fn sensitive(s: &str) -> String {
    format!("<hidden len={}>", s.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Redactor {
        Redactor::new(
            Some("/home/exampleuser".into()),
            Some("exampleuser".into()),
            Some("examplehost".into()),
        )
    }

    #[test]
    fn follows_the_contract_rules() {
        let r = r();
        assert_eq!(r.redact("/home/exampleuser"), "~");
        assert_eq!(r.redact("at /home/exampleuser/x.png now"), "at ~/x.png now");
        assert_eq!(r.redact("/home/otheruser/.config/a"), "~/.config/a");
        assert_eq!(r.redact("/Users/someone/a"), "~/a");
        assert_eq!(
            r.redact("by exampleuser on examplehost."),
            "by <user> on <host>."
        );
        assert_eq!(
            r.redact("exampleusers and myexamplehost stay"),
            "exampleusers and myexamplehost stay"
        );
        assert_eq!(r.redact("/home/exampleuser2/a"), "~/a");
        assert_eq!(r.redact("/home/ and /home"), "/home/ and /home");
        assert_eq!(r.redact("Bjørn Åse 日本語"), "Bjørn Åse 日本語");
    }

    #[test]
    fn short_names_and_localhost_are_left_alone() {
        let r = Redactor::new(
            Some("/".into()),
            Some("ab".into()),
            Some("localhost".into()),
        );
        assert_eq!(r.redact("ab on localhost at /x"), "ab on localhost at /x");
        assert_eq!(sensitive("Secret title ø"), "<hidden len=14>");
    }

    #[test]
    fn names_between_hyphens_and_other_separators_are_replaced() {
        let r = r();
        // A folder named after a path, outside the home folder.
        assert_eq!(
            r.redact("Log: /tmp/-home-exampleuser-x/state/rustguard.log"),
            "Log: /tmp/-home-<user>-x/state/rustguard.log"
        );
        assert_eq!(r.redact("-exampleuser-"), "-<user>-");
        assert_eq!(r.redact("a-exampleuser-b"), "a-<user>-b");
        assert_eq!(r.redact("my-exampleuser-project"), "my-<user>-project");
        assert_eq!(r.redact("exampleuser-photos"), "<user>-photos");
        assert_eq!(r.redact("photos-exampleuser"), "photos-<user>");
        for sep in [".", "/", ":", "=", " ", ",", "@", "(", "\\"] {
            assert_eq!(
                r.redact(&format!("x{sep}exampleuser{sep}y")),
                format!("x{sep}<user>{sep}y"),
                "separator {sep:?}"
            );
        }
        assert_eq!(
            r.redact("examplehost-old and examplehost.local"),
            "<host>-old and <host>.local"
        );
        // Still not inside a longer word: letters, digits and `_` belong to the word.
        for same in [
            "exampleusers",
            "exampleuser2",
            "exampleuser_x",
            "myexampleuser",
            "myexamplehost",
        ] {
            assert_eq!(r.redact(same), same);
        }
        assert_eq!(r.redact("/home/otheruser/x"), "~/x");
        // Another folder in /home is still a home folder, whatever its name.
        assert_eq!(r.redact("/home/exampleuser-old/x"), "~/x");
    }

    #[test]
    fn a_name_with_a_hyphen_is_replaced_as_a_whole() {
        let r = Redactor::new(None, Some("ex-user".into()), Some("ex-host".into()));
        assert_eq!(r.redact("ex-user on ex-host"), "<user> on <host>");
        assert_eq!(r.redact("/srv/-ex-user-/a"), "/srv/-<user>-/a");
        assert_eq!(r.redact("ex-users ex-hostname"), "ex-users ex-hostname");
        // Short names are never replaced, also between hyphens.
        let short = Redactor::new(None, Some("ed".into()), None);
        assert_eq!(short.redact("-ed- edit red"), "-ed- edit red");
    }
}
