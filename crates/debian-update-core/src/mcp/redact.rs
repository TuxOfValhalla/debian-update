//! Recursive privacy redaction for MCP tool responses (D70-D74).
//!
//! Redacts personal and host-identifying strings (`$HOME`, non-generic usernames, hostnames,
//! 32-hex machine IDs, UUIDs, and email addresses) from both plain strings and nested
//! `serde_json::Value` trees before any response leaves the MCP server.

use crate::sysroot::SysRoot;
use serde_json::Value;
use std::fs;

/// Common system/generic usernames that must not be redacted globally to avoid mangling
/// package names, paths, or technical terms.
const GENERIC_USERNAMES: &[&str] = &[
    "root",
    "debian",
    "localhost",
    "bin",
    "sys",
    "daemon",
    "nobody",
    "user",
    "admin",
    "mail",
    "www-data",
    "man",
    "lp",
    "sync",
    "games",
    "news",
    "uucp",
    "proxy",
    "backup",
    "list",
    "irc",
    "apt",
    "messagebus",
    "systemd-network",
    "systemd-resolve",
];

/// Privacy redactor for MCP text and JSON payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redactor {
    /// Current user's home directory path (redacted to `<HOME>`).
    pub home: Option<String>,
    /// Current user's login name (redacted to `<USER>` when non-generic).
    pub username: Option<String>,
    /// Local machine hostname (redacted to `<HOST>`).
    pub hostname: Option<String>,
    /// 32-hex `/etc/machine-id` value (redacted to `<MACHINE_ID>`).
    pub machine_id: Option<String>,
    /// Master switch; when `false`, values pass through unchanged.
    pub enabled: bool,
}

impl Default for Redactor {
    fn default() -> Self {
        Self {
            home: None,
            username: None,
            hostname: None,
            machine_id: None,
            enabled: true,
        }
    }
}

impl Redactor {
    /// Builds a [`Redactor`] by passively reading environment variables and `/etc/hostname` +
    /// `/etc/machine-id` under `root`.
    pub fn from_system(root: &SysRoot, enabled: bool) -> Self {
        let home = std::env::var("HOME")
            .ok()
            .map(|s| s.trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty());

        let username = std::env::var("USER")
            .or_else(|_| std::env::var("LOGNAME"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && !is_generic_username(s));

        let hostname = fs::read_to_string(root.path("/etc/hostname"))
            .or_else(|_| fs::read_to_string(root.path("/proc/sys/kernel/hostname")))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("localhost"));

        let machine_id = fs::read_to_string(root.path("/etc/machine-id"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()));

        Self {
            home,
            username,
            hostname,
            machine_id,
            enabled,
        }
    }

    /// Redacts sensitive substrings in `s`.
    pub fn redact_str(&self, s: &str) -> String {
        if !self.enabled || s.is_empty() {
            return s.to_owned();
        }

        let mut out = s.to_owned();

        // 1. $HOME path prefix/occurrences.
        if let Some(home) = &self.home {
            let trimmed = home.trim_end_matches('/');
            if !trimmed.is_empty() {
                out = out.replace(trimmed, "<HOME>");
            }
        }

        // 2. Email addresses (before username/hostname so `user@host.tld` becomes `<EMAIL>`).
        out = redact_emails(&out);

        // 3. UUIDs (`8-4-4-4-12` hex).
        out = redact_uuids(&out);

        // 4. Configured machine-id and any standalone 32-hex machine-id tokens.
        if let Some(mid) = &self.machine_id {
            let trimmed = mid.trim();
            if trimmed.len() >= 16 {
                out = out.replace(trimmed, "<MACHINE_ID>");
            }
        }
        out = redact_hex32(&out);

        // 5. Hostname (token-boundary aware).
        if let Some(host) = &self.hostname {
            let trimmed = host.trim();
            if trimmed.len() >= 2 && !trimmed.eq_ignore_ascii_case("localhost") {
                out = replace_bounded(&out, trimmed, "<HOST>");
            }
        }

        // 6. Non-generic username (token-boundary aware).
        if let Some(user) = &self.username {
            let trimmed = user.trim();
            if trimmed.len() >= 3 && !is_generic_username(trimmed) {
                out = replace_bounded(&out, trimmed, "<USER>");
            }
        }

        out
    }

    /// Recursively redacts all strings (and object keys) inside `val` in place.
    pub fn redact_value(&self, val: &mut Value) {
        if !self.enabled {
            return;
        }
        match val {
            Value::String(s) => {
                *s = self.redact_str(s);
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_value(item);
                }
            }
            Value::Object(map) => {
                let entries = std::mem::take(map);
                for (k, mut v) in entries {
                    let new_k = self.redact_str(&k);
                    self.redact_value(&mut v);
                    map.insert(new_k, v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// Returns `true` when `name` is a common system or generic username that should not be redacted.
pub fn is_generic_username(name: &str) -> bool {
    GENERIC_USERNAMES
        .iter()
        .any(|&g| g.eq_ignore_ascii_case(name))
}

/// Replaces `needle` with `replacement` only when neither immediately preceded nor immediately
/// followed by an ASCII alphanumeric character.
fn replace_bounded(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || !input.contains(needle) {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let nlen = needle.len();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;

    while let Some(rel) = input[pos..].find(needle) {
        let start = pos + rel;
        let end = start + nlen;
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            out.push_str(&input[pos..start]);
            out.push_str(replacement);
            pos = end;
        } else {
            // Advance past the first UTF-8 character of the match to avoid infinite loops.
            let step = input[start..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&input[pos..start + step]);
            pos = start + step;
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

/// Replaces email addresses (`local@domain.tld`) with `<EMAIL>`.
fn redact_emails(input: &str) -> String {
    if !input.contains('@') {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut cursor = 0;
    let mut i = 0;

    while i < len {
        if bytes[i] == b'@' {
            let mut l = i;
            while l > cursor && is_email_local(bytes[l - 1]) {
                l -= 1;
            }
            let mut r = i + 1;
            while r < len && is_email_domain(bytes[r]) {
                r += 1;
            }
            // Trim leading/trailing dots from local and domain parts.
            while l < i && bytes[l] == b'.' {
                l += 1;
            }
            while r > i + 1 && bytes[r - 1] == b'.' {
                r -= 1;
            }

            let local = &input[l..i];
            let domain = &input[i + 1..r];
            let valid_domain = domain.contains('.')
                && !domain.starts_with('-')
                && !domain.ends_with('-')
                && !domain.contains("..")
                && domain.rsplit_once('.').is_some_and(|(_, tld)| {
                    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
                });

            if !local.is_empty() && valid_domain {
                out.push_str(&input[cursor..l]);
                out.push_str("<EMAIL>");
                cursor = r;
                i = r;
                continue;
            }
        }
        i += 1;
    }

    out.push_str(&input[cursor..]);
    out
}

/// Replaces canonical `8-4-4-4-12` hexadecimal UUIDs with `<UUID>`.
fn redact_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if len < 36 {
        return input.to_owned();
    }
    let mut out = String::with_capacity(len);
    let mut cursor = 0;
    let mut i = 0;

    while i + 36 <= len {
        if is_uuid_at(bytes, i) {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_hexdigit();
            let right_ok = i + 36 == len || !bytes[i + 36].is_ascii_hexdigit();
            if left_ok && right_ok {
                out.push_str(&input[cursor..i]);
                out.push_str("<UUID>");
                cursor = i + 36;
                i += 36;
                continue;
            }
        }
        i += 1;
    }

    out.push_str(&input[cursor..]);
    out
}

fn is_uuid_at(bytes: &[u8], i: usize) -> bool {
    if bytes[i + 8] != b'-'
        || bytes[i + 13] != b'-'
        || bytes[i + 18] != b'-'
        || bytes[i + 23] != b'-'
    {
        return false;
    }
    for offset in 0..36 {
        if matches!(offset, 8 | 13 | 18 | 23) {
            continue;
        }
        if !bytes[i + offset].is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Replaces standalone 32-character hexadecimal tokens (such as `/etc/machine-id`) with
/// `<MACHINE_ID>`. Longer hex strings (e.g. 64-char SHA-256 digests) are left untouched.
fn redact_hex32(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if len < 32 {
        return input.to_owned();
    }
    let mut out = String::with_capacity(len);
    let mut cursor = 0;
    let mut i = 0;

    while i < len {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < len && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start == 32 {
                let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
                let right_ok = i == len || !bytes[i].is_ascii_alphanumeric();
                if left_ok && right_ok {
                    out.push_str(&input[cursor..start]);
                    out.push_str("<MACHINE_ID>");
                    cursor = i;
                }
            }
        } else {
            i += 1;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_home_user_host_machine_id_uuid_and_email_recursively() {
        let redactor = Redactor {
            home: Some("/home/alice".into()),
            username: Some("alice".into()),
            hostname: Some("workstation".into()),
            machine_id: Some("0123456789abcdef0123456789abcdef".into()),
            enabled: true,
        };

        let mut payload = json!({
            "path": "/home/alice/.config/debian-update/mcp.json",
            "owner": "alice",
            "host": "workstation",
            "machine": "0123456789abcdef0123456789abcdef",
            "boot_id": "8be4df61-93ca-11d2-aa0d-00e098032b8c",
            "contact": "alice.example@example.org",
            "nested": [
                {
                    "alice_note": "Logged on workstation at /home/alice/work for alice"
                }
            ],
            "keep_generic": "debian root localhost",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        });

        redactor.redact_value(&mut payload);

        assert_eq!(payload["path"], "<HOME>/.config/debian-update/mcp.json");
        assert_eq!(payload["owner"], "<USER>");
        assert_eq!(payload["host"], "<HOST>");
        assert_eq!(payload["machine"], "<MACHINE_ID>");
        assert_eq!(payload["boot_id"], "<UUID>");
        assert_eq!(payload["contact"], "<EMAIL>");
        assert_eq!(
            payload["nested"][0]["<USER>_note"],
            "Logged on <HOST> at <HOME>/work for <USER>"
        );
        assert_eq!(payload["keep_generic"], "debian root localhost");
        // 64-char SHA-256 is not a 32-char machine-id.
        assert_eq!(
            payload["sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn generic_usernames_are_not_redacted() {
        let redactor = Redactor {
            home: None,
            username: Some("debian".into()),
            hostname: Some("localhost".into()),
            machine_id: None,
            enabled: true,
        };
        assert_eq!(
            redactor.redact_str("debian-update on localhost for root"),
            "debian-update on localhost for root"
        );
    }

    #[test]
    fn disabled_redactor_leaves_values_unchanged() {
        let redactor = Redactor {
            home: Some("/home/alice".into()),
            username: Some("alice".into()),
            hostname: Some("workstation".into()),
            machine_id: Some("0123456789abcdef0123456789abcdef".into()),
            enabled: false,
        };
        let mut val = json!({"home": "/home/alice", "email": "a@b.org"});
        redactor.redact_value(&mut val);
        assert_eq!(val["home"], "/home/alice");
        assert_eq!(val["email"], "a@b.org");
    }
}
