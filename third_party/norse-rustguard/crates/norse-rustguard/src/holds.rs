//! Durable holds (G3): a hold that outlives the process, kept in a small JSON file with its age.
//!
//! A [`Hold`](crate::Hold) from a guard lasts at most for the run. Some holds are about the machine,
//! not the run: "the NVIDIA module for kernel 7.3.3 was not built" is still true after the program
//! exits, and a later program (a background checker, the next run) has to know it. The rules:
//!
//! * **Recorded with its age.** [`HoldStore::hold`] keeps the time the hold was first seen
//!   (`since`) when the same scope is held again; [`DurableHold::age`] is how long it has stood.
//! * **Re-evaluated at the next run.** [`HoldStore::reevaluate`] asks the program, hold by hold,
//!   whether the condition is still there, and releases the ones that are gone. A hold is never
//!   released by time alone.
//! * **Fail closed.** A file that is not safe to trust (a symlink, a hard link, another owner,
//!   group- or world-writable, larger than [`MAX_FILE_BYTES`]) or that is not exactly the format
//!   below is an error, never an empty store: the caller decides what "not known" means, and an
//!   unreadable store must never read as "nothing is held".
//! * **Written atomically.** [`HoldStore::save`] writes a temporary file created exclusively in the
//!   same folder (`O_CREAT|O_EXCL`, so a planted link is never followed), fsyncs it, renames it over
//!   the old file (a symlink at the path is replaced, not followed) and fsyncs the folder. The mode is
//!   the one asked for with the group and world write bits always taken off.
//!
//! The file (`version` 1; keys in this order, unknown keys are refused):
//!
//! ```json
//! {"format":"norse-rustguard.holds","version":1,"holds":[
//!   {"scope":"kernel:7.3.3-300.fc45.x86_64","reason":"The NVIDIA module was not built.","since":1794400000,"checked":1794403600}
//! ]}
//! ```
//!
//! ```
//! use norse_rustguard::{HoldStore, Scope};
//!
//! let mut store = HoldStore::new();
//! let k = Scope::instance("kernel", "7.3.3-300.fc45.x86_64");
//! store.hold(&k, "The NVIDIA module was not built.", 100);
//! store.hold(&k, "The NVIDIA module was not built.", 200); // the same hold: still since 100
//! assert_eq!(store.get(k.as_str()).unwrap().since, 100);
//! let back = HoldStore::from_json(&store.to_json()).unwrap();
//! assert_eq!(back, store);
//! // The next run: the module is there now, so the hold is released.
//! let released = store.reevaluate(300, |_| false);
//! assert_eq!(released.len(), 1);
//! assert!(store.is_empty());
//! ```

use crate::json::Value;
use crate::verdict::{Instance, Scope};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The `format` value of a hold file.
pub const FORMAT: &str = "norse-rustguard.holds";
/// The `version` this build reads and writes.
pub const VERSION: u64 = 1;
/// The largest hold file that is read, in bytes.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The most holds one file keeps.
pub const MAX_HOLDS: usize = 64;
/// The longest reason, in characters (a longer one is cut when it is recorded).
pub const MAX_REASON_CHARS: usize = 300;
/// The longest scope name, in bytes.
pub const MAX_SCOPE_BYTES: usize = 200;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// One durable hold.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableHold {
    /// The held scope as written in a record (`kernel:7.3.3-300.fc45.x86_64`, `suite:dnf`, `mok`).
    pub scope: String,
    /// Why, in one sentence (English, for the log and bug reports).
    pub reason: String,
    /// When the hold was first recorded, seconds since the epoch.
    pub since: u64,
    /// When it was last recorded or re-evaluated and kept.
    pub checked: u64,
}

impl DurableHold {
    /// How long the hold has stood at `now` (zero when the clock went back).
    pub fn age(&self, now: u64) -> Duration {
        Duration::from_secs(now.saturating_sub(self.since))
    }

    /// The scope as an [`Instance`] when it is one (`kernel:<release>`).
    pub fn instance(&self) -> Option<Instance> {
        Instance::parse(&self.scope)
    }
}

/// The durable holds of a program (see the module text).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HoldStore {
    holds: Vec<DurableHold>,
}

fn valid_scope(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_SCOPE_BYTES
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '~' | '^' | '-' | ':' | '*')
        })
}

fn clean_reason(r: &str) -> String {
    r.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_REASON_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn corrupt(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("hold file: {what}"))
}

fn refuse(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing hold file: {what}"),
    )
}

/// The owners a hold file may have when this process reads it: root and the effective user (from
/// the owner of `/proc/self`). A root program therefore trusts only root's files.
pub fn trusted_owners() -> Vec<u32> {
    let mut v = vec![0];
    if let Ok(m) = fs::metadata("/proc/self")
        && m.uid() != 0
    {
        v.push(m.uid());
    }
    v
}

impl HoldStore {
    /// An empty store.
    pub fn new() -> Self {
        HoldStore::default()
    }

    /// Every hold, in the order they were first recorded.
    pub fn holds(&self) -> &[DurableHold] {
        &self.holds
    }

    /// True when nothing is held.
    pub fn is_empty(&self) -> bool {
        self.holds.is_empty()
    }

    /// The number of holds.
    pub fn len(&self) -> usize {
        self.holds.len()
    }

    /// The hold of exactly this scope.
    pub fn get(&self, scope: &str) -> Option<&DurableHold> {
        self.holds.iter().find(|h| h.scope == scope)
    }

    /// True when exactly this scope is held.
    pub fn is_held(&self, scope: &str) -> bool {
        self.get(scope).is_some()
    }

    /// The ids of every held instance of `group` (`"kernel"` gives the kernel releases).
    pub fn instances<'a>(
        &'a self,
        group: &'a str,
    ) -> impl Iterator<Item = (String, &'a DurableHold)> {
        self.holds.iter().filter_map(move |h| {
            let i = h.instance()?;
            (i.group() == group).then(|| (i.id().to_owned(), h))
        })
    }

    /// Records a hold of `scope` at `now`. Held again: the reason is updated, `since` is kept. False
    /// only when the scope is new and the store already has [`MAX_HOLDS`] holds (or the scope name is
    /// not one a file may hold); nothing is changed then.
    pub fn hold(&mut self, scope: &Scope, reason: &str, now: u64) -> bool {
        let reason = clean_reason(reason);
        let name = scope.as_str();
        if let Some(h) = self.holds.iter_mut().find(|h| h.scope == name) {
            h.reason = reason;
            h.checked = now;
            return true;
        }
        if self.holds.len() >= MAX_HOLDS || !valid_scope(name) {
            return false;
        }
        self.holds.push(DurableHold {
            scope: name.to_owned(),
            reason,
            since: now,
            checked: now,
        });
        true
    }

    /// Releases the hold of exactly this scope and gives it back.
    pub fn release(&mut self, scope: &str) -> Option<DurableHold> {
        let i = self.holds.iter().position(|h| h.scope == scope)?;
        Some(self.holds.remove(i))
    }

    /// Re-evaluates every hold: `still_held` says whether its condition is still there. The ones it
    /// keeps get `checked = now`; the others are released and given back, in order.
    pub fn reevaluate(
        &mut self,
        now: u64,
        mut still_held: impl FnMut(&DurableHold) -> bool,
    ) -> Vec<DurableHold> {
        let mut released = Vec::new();
        let mut kept = Vec::with_capacity(self.holds.len());
        for mut h in self.holds.drain(..) {
            if still_held(&h) {
                h.checked = now;
                kept.push(h);
            } else {
                released.push(h);
            }
        }
        self.holds = kept;
        released
    }

    /// The file contents (compact JSON and a final newline).
    pub fn to_json(&self) -> String {
        let holds: Vec<Value> = self
            .holds
            .iter()
            .map(|h| {
                Value::object()
                    .with("scope", h.scope.as_str())
                    .with("reason", h.reason.as_str())
                    .with("since", h.since)
                    .with("checked", h.checked)
            })
            .collect();
        let v = Value::object()
            .with("format", FORMAT)
            .with("version", VERSION)
            .with("holds", Value::Array(holds));
        let mut out = String::new();
        v.write_to(&mut out);
        out.push('\n');
        out
    }

    /// Reads the file contents. Anything but the exact format is an `InvalidData` error.
    pub fn from_json(text: &str) -> io::Result<HoldStore> {
        let v = Value::parse(text).ok_or_else(|| corrupt("not JSON"))?;
        let Value::Object(top) = &v else {
            return Err(corrupt("not an object"));
        };
        if top
            .iter()
            .any(|(k, _)| !matches!(k.as_str(), "format" | "version" | "holds"))
        {
            return Err(corrupt("unknown key"));
        }
        if v.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Err(corrupt("wrong format"));
        }
        if v.get("version").and_then(Value::as_u64) != Some(VERSION) {
            return Err(corrupt("unknown version"));
        }
        let Some(Value::Array(items)) = v.get("holds") else {
            return Err(corrupt("no hold list"));
        };
        if items.len() > MAX_HOLDS {
            return Err(corrupt("too many holds"));
        }
        let mut store = HoldStore::new();
        for item in items {
            let Value::Object(fields) = item else {
                return Err(corrupt("a hold is not an object"));
            };
            if fields.len() != 4
                || fields
                    .iter()
                    .any(|(k, _)| !matches!(k.as_str(), "scope" | "reason" | "since" | "checked"))
            {
                return Err(corrupt("a hold has other keys"));
            }
            let scope = item.get("scope").and_then(Value::as_str);
            let reason = item.get("reason").and_then(Value::as_str);
            let since = item.get("since").and_then(Value::as_u64);
            let checked = item.get("checked").and_then(Value::as_u64);
            let (Some(scope), Some(reason), Some(since), Some(checked)) =
                (scope, reason, since, checked)
            else {
                return Err(corrupt("a hold is incomplete"));
            };
            if !valid_scope(scope)
                || reason.chars().count() > MAX_REASON_CHARS
                || reason.chars().any(char::is_control)
            {
                return Err(corrupt("a hold has a bad scope or reason"));
            }
            if store.is_held(scope) {
                return Err(corrupt("a scope is held twice"));
            }
            store.holds.push(DurableHold {
                scope: scope.to_owned(),
                reason: reason.to_owned(),
                since,
                checked,
            });
        }
        Ok(store)
    }

    /// Loads the store from `path`. A missing file is an empty store. A file is only read when it is a
    /// regular, singly linked file owned by one of `owners` ([`trusted_owners`] in a program), not
    /// writable by group or others, at most [`MAX_FILE_BYTES`] long, and the path still names the same
    /// file after opening; anything else is a `PermissionDenied` error, and a file in another format
    /// an `InvalidData` error.
    pub fn load(path: &Path, owners: &[u32]) -> io::Result<HoldStore> {
        match fs::symlink_metadata(path) {
            Ok(m) if !m.file_type().is_file() => return Err(refuse("not a regular file")),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HoldStore::new()),
            Err(e) => return Err(e),
        }
        let file = File::open(path)?;
        let m = file.metadata()?;
        let l = fs::symlink_metadata(path)?;
        if !m.file_type().is_file() || l.file_type().is_symlink() {
            return Err(refuse("not a regular file"));
        }
        if m.dev() != l.dev() || m.ino() != l.ino() {
            return Err(refuse("changed while opening"));
        }
        if m.nlink() != 1 {
            return Err(refuse("more than one link"));
        }
        if !owners.contains(&m.uid()) {
            return Err(refuse("owned by another user"));
        }
        if m.mode() & 0o022 != 0 {
            return Err(refuse("writable by others"));
        }
        if m.len() > MAX_FILE_BYTES {
            return Err(refuse("too large"));
        }
        let mut text = String::new();
        file.take(MAX_FILE_BYTES + 1).read_to_string(&mut text)?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err(refuse("too large"));
        }
        HoldStore::from_json(&text)
    }

    /// Writes the store to `path` atomically (see the module text) with `mode` minus the group and
    /// world write bits. The folder must exist.
    pub fn save(&self, path: &Path, mode: u32) -> io::Result<()> {
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let base = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
        let (tmp, mut file) = create_temp(dir, base)?;
        let result = (|| {
            file.set_permissions(fs::Permissions::from_mode(mode & 0o755))?;
            file.write_all(self.to_json().as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)?;
            File::open(dir)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

fn create_temp(dir: &Path, base: &str) -> io::Result<(PathBuf, File)> {
    for _ in 0..100 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = dir.join(format!(".{base}.{}.{n}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let d = std::env::temp_dir().join(format!(
                "norse-rustguard-holds-{}-{name}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).expect("dir");
            Dir(d)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn me(dir: &Path) -> Vec<u32> {
        vec![fs::metadata(dir).expect("meta").uid()]
    }

    fn k(r: &str) -> Scope {
        Scope::instance("kernel", r)
    }

    #[test]
    fn a_hold_keeps_its_age_and_survives_a_save() {
        let d = Dir::new("age");
        let p = d.0.join("holds.json");
        let mut s = HoldStore::new();
        assert!(s.hold(&k("7.3.3"), "Not built.", 100));
        assert!(s.hold(&k("7.3.3"), "Still not built.", 500));
        assert!(s.hold(&Scope::feature("mok"), "Declined.", 600));
        s.save(&p, 0o644).expect("save");
        let back = HoldStore::load(&p, &me(&d.0)).expect("load");
        assert_eq!(back, s);
        let h = back.get("kernel:7.3.3").expect("held");
        assert_eq!((h.since, h.checked), (100, 500));
        assert_eq!(h.reason, "Still not built.");
        assert_eq!(h.age(700), Duration::from_secs(600));
        assert_eq!(h.age(50), Duration::ZERO);
        let mode = fs::metadata(&p).expect("m").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let ids: Vec<String> = back.instances("kernel").map(|(id, _)| id).collect();
        assert_eq!(ids, ["7.3.3"]);
    }

    #[test]
    fn reevaluation_releases_only_what_is_gone() {
        let mut s = HoldStore::new();
        s.hold(&k("a"), "x", 1);
        s.hold(&k("b"), "x", 2);
        let gone = s.reevaluate(10, |h| h.scope == "kernel:b");
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].scope, "kernel:a");
        assert!(s.is_held("kernel:b"));
        assert_eq!(s.get("kernel:b").expect("b").checked, 10);
        assert_eq!(s.get("kernel:b").expect("b").since, 2);
        assert_eq!(s.release("kernel:b").map(|h| h.since), Some(2));
        assert!(s.is_empty());
    }

    #[test]
    fn a_missing_file_is_an_empty_store() {
        let d = Dir::new("missing");
        let s = HoldStore::load(&d.0.join("holds.json"), &me(&d.0)).expect("load");
        assert!(s.is_empty());
    }

    #[test]
    fn a_symlink_a_hard_link_and_another_owner_are_refused() {
        let d = Dir::new("unsafe");
        let real = d.0.join("real.json");
        let mut s = HoldStore::new();
        s.hold(&k("7.3.3"), "x", 1);
        s.save(&real, 0o644).expect("save");
        let link = d.0.join("holds.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let e = HoldStore::load(&link, &me(&d.0)).expect_err("symlink");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        fs::remove_file(&link).expect("rm");
        fs::hard_link(&real, &link).expect("hard link");
        let e = HoldStore::load(&link, &me(&d.0)).expect_err("hard link");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        fs::remove_file(&link).expect("rm");
        let e = HoldStore::load(&real, &[u32::MAX - 1]).expect_err("owner");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        fs::set_permissions(&real, fs::Permissions::from_mode(0o666)).expect("chmod");
        let e = HoldStore::load(&real, &me(&d.0)).expect_err("writable");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let fifo_dir = d.0.join("sub");
        fs::create_dir(&fifo_dir).expect("dir");
        let e = HoldStore::load(&fifo_dir, &me(&d.0)).expect_err("folder");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn save_replaces_a_planted_symlink_instead_of_following_it() {
        let d = Dir::new("plant");
        let victim = d.0.join("victim");
        fs::write(&victim, "precious").expect("w");
        let p = d.0.join("holds.json");
        std::os::unix::fs::symlink(&victim, &p).expect("link");
        HoldStore::new().save(&p, 0o666).expect("save");
        assert_eq!(fs::read_to_string(&victim).expect("r"), "precious");
        let m = fs::symlink_metadata(&p).expect("m");
        assert!(m.file_type().is_file());
        assert_eq!(m.permissions().mode() & 0o777, 0o644);
        let left: Vec<_> = fs::read_dir(&d.0)
            .expect("ls")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(left.is_empty());
    }

    #[test]
    fn too_large_and_corrupt_files_are_errors_never_empty() {
        let d = Dir::new("corrupt");
        let p = d.0.join("holds.json");
        fs::write(&p, " ".repeat(MAX_FILE_BYTES as usize + 1)).expect("w");
        let e = HoldStore::load(&p, &me(&d.0)).expect_err("large");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        for bad in [
            "",
            "{",
            "[]",
            r#"{"format":"norse-rustguard.holds","version":2,"holds":[]}"#,
            r#"{"format":"other","version":1,"holds":[]}"#,
            r#"{"format":"norse-rustguard.holds","version":1}"#,
            r#"{"format":"norse-rustguard.holds","version":1,"holds":[],"x":1}"#,
            r#"{"format":"norse-rustguard.holds","version":1,"holds":[{"scope":"kernel:a","reason":"r","since":1}]}"#,
            r#"{"format":"norse-rustguard.holds","version":1,"holds":[{"scope":"kernel:a b","reason":"r","since":1,"checked":1}]}"#,
            r#"{"format":"norse-rustguard.holds","version":1,"holds":[{"scope":"kernel:a","reason":"r\n","since":1,"checked":1}]}"#,
            r#"{"format":"norse-rustguard.holds","version":1,"holds":[{"scope":"kernel:a","reason":"r","since":-1,"checked":1}]}"#,
            r#"{"format":"norse-rustguard.holds","version":1,"holds":[{"scope":"kernel:a","reason":"r","since":1,"checked":1},{"scope":"kernel:a","reason":"r","since":1,"checked":1}]}"#,
        ] {
            fs::write(&p, bad).expect("w");
            let e = HoldStore::load(&p, &me(&d.0)).expect_err(bad);
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{bad}");
        }
    }

    #[test]
    fn the_store_is_bounded() {
        let mut s = HoldStore::new();
        for i in 0..MAX_HOLDS {
            assert!(s.hold(&k(&i.to_string()), "x", 1));
        }
        assert!(!s.hold(&k("one-more"), "x", 1));
        assert!(s.hold(&k("0"), "again", 2));
        assert_eq!(s.len(), MAX_HOLDS);
        let long = "y".repeat(MAX_REASON_CHARS * 2);
        let mut t = HoldStore::new();
        t.hold(&k("a"), &format!("line\none {long}"), 1);
        let r = &t.get("kernel:a").expect("a").reason;
        assert_eq!(r.chars().count(), MAX_REASON_CHARS);
        assert!(!r.contains('\n'));
        assert!(HoldStore::from_json(&t.to_json()).is_ok());
    }

    #[test]
    fn instance_scopes_are_strict_when_read() {
        assert_eq!(
            Scope::instance("kernel", "7.3.3-300.fc45.x86_64+debug").as_str(),
            "kernel:7.3.3-300.fc45.x86_64+debug"
        );
        assert_eq!(Scope::instance("Kernel", "").as_str(), "_ernel:_");
        let long = "9".repeat(500);
        let s = Scope::instance("kernel", &long);
        assert_eq!(
            s.as_str().len(),
            "kernel:".len() + crate::verdict::MAX_INSTANCE_ID
        );
        for bad in [
            "kernel",
            "kernel:",
            ":x",
            "kernel:a/b",
            "kernel:a b",
            "KERNEL:a",
        ] {
            assert!(Instance::parse(bad).is_none(), "{bad}");
        }
        assert!(Instance::parse(&format!("kernel:{long}")).is_none());
        let i = Instance::parse("node:a:b");
        assert!(i.is_none(), "a colon in the id is not allowed");
        assert!(Scope::group("kernel.*").matches("kernel:7.3.3"));
        assert!(!Scope::group("kernel").matches("kernelx:7.3.3"));
        assert!(!k("7.3.3").matches("kernel:7.3.33"));
    }
}
