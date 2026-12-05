//! Panic capture: a hook that writes one record (synchronously) and then calls the hook that was
//! installed before it, plus a thread-local note of which feature is running so the record (and,
//! with `panic = "abort"`, the crash journal) names the right feature.
//!
//! The hook never waits for a lock without a deadline: a panic can happen while the same thread holds
//! the log lock (inside a write) or the journal lock, and another thread may be stuck holding one. It
//! then writes the record without the lock (the log) or leaves the marker out (the journal).

use crate::cell::Cell;
use crate::guard::{Inner, default_inner};
use crate::json::Value;
use crate::recorder::writer::PANIC_LOCK_WAIT;
use crate::recorder::{Category, Level, Record};
use std::any::Any;
use std::cell::RefCell;
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

thread_local! {
    static CURRENT: RefCell<Vec<Arc<Cell>>> = const { RefCell::new(Vec::new()) };
}

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Marks the feature as running on this thread until dropped.
pub(crate) struct Enter(());

impl Enter {
    pub(crate) fn new(cell: &Arc<Cell>) -> Self {
        let _ = CURRENT.try_with(|c| {
            if let Ok(mut v) = c.try_borrow_mut() {
                v.push(Arc::clone(cell));
            }
        });
        Enter(())
    }
}

impl Drop for Enter {
    fn drop(&mut self) {
        let _ = CURRENT.try_with(|c| {
            if let Ok(mut v) = c.try_borrow_mut() {
                v.pop();
            }
        });
    }
}

fn current_feature() -> Option<Arc<Cell>> {
    CURRENT
        .try_with(|c| c.try_borrow().ok().and_then(|v| v.last().cloned()))
        .ok()
        .flatten()
}

/// True when this process already has a RustGuard panic hook.
pub(crate) fn installed() -> bool {
    INSTALLED.load(Ordering::Relaxed)
}

/// Installs the hook once per process. It calls the previous hook after writing its record, so a hook
/// installed earlier (for example a friendly panic printer) still runs.
pub(crate) fn install() -> bool {
    if INSTALLED.swap(true, Ordering::SeqCst) {
        return false;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        on_panic(info);
        previous(info);
    }));
    true
}

/// The text of a panic payload (`&str` or `String`), shortened.
pub(crate) fn payload_text(p: &(dyn Any + Send)) -> String {
    let s = if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "a panic without a text message".to_string()
    };
    let mut s = s;
    if s.len() > 300 {
        let mut cut = 300;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

/// `src/x.rs` stays as it is; an absolute path keeps only `<crate dir>/src/...`.
pub(crate) fn short_path(file: &str) -> String {
    if !file.starts_with('/') {
        return file.to_string();
    }
    match file.rfind("/src/") {
        Some(i) => {
            let start = file[..i].rfind('/').map_or(0, |j| j + 1);
            file[start..].to_string()
        }
        None => file.rsplit('/').next().unwrap_or(file).to_string(),
    }
}

fn on_panic(info: &PanicHookInfo<'_>) {
    let cell = current_feature();
    let inner: Option<Arc<Inner>> = cell.as_ref().and_then(|c| c.inner()).or_else(default_inner);
    let Some(inner) = inner else { return };
    if inner.is_noop() {
        return;
    }
    let location = info
        .location()
        .map(|l| format!("{}:{}", short_path(l.file()), l.line()));
    let msg = match &cell {
        Some(c) => format!("\"{}\" hit an internal error (a panic).", c.id),
        None => "The program hit an internal error (a panic).".to_string(),
    };
    let mut rec = Record::new(Category::PANIC, Level::Error, "panic", msg);
    let mut d = Value::object().with("message", payload_text(info.payload()));
    if let Some(l) = location {
        d.insert("location", l);
    }
    if let Some(name) = std::thread::current().name() {
        d.insert("thread", name);
    }
    if cfg!(panic = "abort") {
        d.insert("abort", true);
    }
    rec.d = Some(d);
    if let Some(c) = &cell {
        rec.feat = Some(c.id.0.to_string());
        rec.scope = Some(c.id.0.to_string());
        // With panic = "abort" the process ends right after this hook: leave a journal marker so the
        // feature starts switched off next time.
        if cfg!(panic = "abort")
            && let Some(j) = &inner.journal
        {
            let _ = j.mark_within(c.id.0, inner.sys.clock.unix_ms(), PANIC_LOCK_WAIT);
        }
    }
    // Never blocks on the log lock: the panic may have happened while this thread was writing.
    inner.record_panic(rec);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GuardBuilder, LogConfig, recorder};
    use std::time::{Duration, Instant};

    type Hook = dyn Fn(&PanicHookInfo<'_>) + Send + Sync + 'static;

    /// Runs `body` on a new thread whose panics go to the real `on_panic` (the hook of the process
    /// default guard), timed. Other threads keep the previous hook, which is put back afterwards.
    /// Returns how long `on_panic` took, or `None` when the thread did not finish within 5 s (a hook
    /// that hangs).
    fn with_hook_on_thread(
        name: &'static str,
        body: impl FnOnce() + Send + 'static,
    ) -> Option<Duration> {
        let previous: Arc<Hook> = Arc::from(std::panic::take_hook());
        let (tx, rx) = std::sync::mpsc::channel();
        let p = Arc::clone(&previous);
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current().name() == Some(name) {
                let t = Instant::now();
                on_panic(info);
                let _ = tx.send(t.elapsed());
            } else {
                p(info);
            }
        }));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                body();
                let _ = done_tx.send(());
            });
        let finished = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
        let took = rx.try_recv().ok();
        if !finished {
            // A hook that hangs keeps the standard library's hook lock: `set_hook` would wait forever,
            // and so would every later panic in the process. Leave it, so the test fails instead.
            return None;
        }
        std::panic::set_hook(Box::new(move |info| previous(info)));
        took
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "norse-rustguard-panic-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// One test (not two) for both cases: each replaces the process-wide panic hook for a moment.
    #[test]
    fn the_hook_never_hangs_on_the_log_lock() {
        // 1. The panic happens while the same thread holds the log lock (in the middle of a write).
        let dir = temp_dir("own");
        let g = GuardBuilder::new("locktest")
            .log(LogConfig::dir(&dir))
            .overrides_from_env(false)
            .start_detached();
        let f = g.feature("thumbs", "Makes thumbnails").register();
        let g2 = g.clone();
        let took = with_hook_on_thread("rg-lock-test-own", move || {
            let r = f.run(|| {
                let w = g2.inner.writer.as_ref().expect("a writer");
                let _held = w.hold_io();
                panic!("broken while writing");
            });
            assert!(r.is_err());
        })
        .expect("the panic hook waited for a lock its own thread holds");
        assert!(took < Duration::from_millis(50), "{took:?}");
        let recs = recorder::read_records(dir.join("rustguard.log")).unwrap();
        let evs: Vec<&str> = recs.iter().map(|r| r.ev.as_str()).collect();
        // The panic record, and the state change written after the (poisoned) lock was released.
        assert_eq!(evs, ["panic", "feature.off"], "{recs:?}");
        drop(g);
        let _ = std::fs::remove_dir_all(&dir);

        // 2. Another thread holds the log lock and does not let go (a stuck disk).
        let dir = temp_dir("other");
        let g = GuardBuilder::new("locktest")
            .log(LogConfig::dir(&dir))
            .overrides_from_env(false)
            .start_detached();
        let f = g.feature("thumbs", "Makes thumbnails").register();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let g2 = g.clone();
        let holder = std::thread::spawn(move || {
            let w = g2.inner.writer.as_ref().expect("a writer");
            let _held = w.hold_io();
            let _ = held_tx.send(());
            std::thread::sleep(Duration::from_secs(1));
        });
        held_rx.recv().unwrap();
        // After the hook, `run` waits for the lock to write the state change: that is not the hook.
        let took = with_hook_on_thread("rg-lock-test-other", move || {
            let _ = f.run(|| panic!("broken"));
        });
        holder.join().unwrap();
        let took = took.expect("the thread did not finish");
        assert!(took >= PANIC_LOCK_WAIT, "returned early: {took:?}");
        assert!(
            took < Duration::from_millis(500),
            "the hook waited {took:?}"
        );
        let recs = recorder::read_records(dir.join("rustguard.log")).unwrap();
        assert!(recs.iter().any(|r| r.ev == "panic"), "{recs:?}");
        drop(g);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn paths_are_shortened() {
        assert_eq!(short_path("src/main.rs"), "src/main.rs");
        assert_eq!(
            short_path("/x/.cargo/registry/src/index-abc/foo-1.0/src/lib.rs"),
            "foo-1.0/src/lib.rs"
        );
        assert_eq!(short_path("/abs/file.rs"), "file.rs");
        let p: Box<dyn Any + Send> = Box::new("boom");
        assert_eq!(payload_text(p.as_ref()), "boom");
        let p: Box<dyn Any + Send> = Box::new(String::from("x").repeat(400));
        assert_eq!(payload_text(p.as_ref()).len(), 300);
        let p: Box<dyn Any + Send> = Box::new(7u8);
        assert_eq!(payload_text(p.as_ref()), "a panic without a text message");
    }
}
