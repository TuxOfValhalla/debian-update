//! Watched threads: [`Guard::spawn`] catches a panic in a thread and counts it against the feature;
//! a [`Heartbeat`] with a [`StallGuard`] pauses the feature while its thread stops beating.
//!
//! RustGuard cannot stop a stuck thread (nothing can, safely, in Rust). It pauses the feature with
//! one sentence, so the rest of the program knows not to wait for it, and lets it run again as soon
//! as the thread beats again.

use crate::cell::{Cell, Change, lock};
use crate::error::Refused;
use crate::feature::Feature;
use crate::guard::{Guard, Inner};
use crate::panic;
use crate::sys::Clock;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

/// How long a watched thread may go without a heartbeat before its feature is paused.
///
/// ```
/// use norse_rustguard::{GuardBuilder, StallGuard};
/// use std::time::Duration;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-stall-guard");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let uploads = guard.feature("uploads", "Uploads finished pictures").register();
/// let stall = StallGuard::after(Duration::from_secs(30));
/// let worker = guard.spawn_watched(&uploads, "uploader", stall, |hb| {
///     for _chunk in 0..3 {
///         hb.beat(); // alive and making progress
///         // upload one chunk
///     }
///     "uploaded"
/// })?;
/// assert_eq!(worker.join().unwrap(), Some("uploaded"));
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// # Ok::<(), std::io::Error>(())
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StallGuard {
    /// The longest time between two heartbeats.
    pub timeout: Duration,
}

impl StallGuard {
    /// A thread that does not beat within `timeout` counts as stalled.
    pub fn after(timeout: Duration) -> Self {
        StallGuard { timeout }
    }
}

impl Default for StallGuard {
    /// Ten seconds.
    fn default() -> Self {
        StallGuard::after(Duration::from_secs(10))
    }
}

pub(crate) struct Beat {
    last_ms: AtomicU64,
    clock: Arc<dyn Clock>,
}

/// A thread's sign of life: call [`beat`](Self::beat) regularly (for example once per loop). Cheap:
/// one clock read and one atomic store. When every clone is dropped (the thread ended), the thread is
/// no longer watched.
///
/// ```
/// use norse_rustguard::{GuardBuilder, StallGuard};
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-heartbeat");
/// let guard = GuardBuilder::new("demo")
/// #   .state_dir(&dir)
///     .start_detached();
/// let index = guard.feature("index", "Indexes new pictures").register();
/// // A thread the program starts itself: a watched heartbeat for it.
/// let hb = guard.heartbeat(&index, "indexer", StallGuard::default());
/// let indexer = std::thread::spawn(move || {
///     for _file in 0..3 {
///         hb.beat();
///     }
/// });
/// indexer.join().unwrap();
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Clone)]
pub struct Heartbeat {
    beat: Arc<Beat>,
}

impl std::fmt::Debug for Heartbeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Heartbeat")
            .field("last_ms", &self.beat.last_ms.load(Relaxed))
            .finish()
    }
}

impl Heartbeat {
    fn new(clock: Arc<dyn Clock>) -> Self {
        let now = clock.mono_ms();
        Heartbeat {
            beat: Arc::new(Beat {
                last_ms: AtomicU64::new(now),
                clock,
            }),
        }
    }

    /// The thread is alive and making progress.
    #[inline]
    pub fn beat(&self) {
        self.beat.last_ms.store(self.beat.clock.mono_ms(), Relaxed);
    }
}

/// `0.4 seconds`, `11 seconds`, `3 minutes`.
fn how_long(ms: u64) -> String {
    match ms {
        0..=9_999 => format!("{}.{} seconds", ms / 1000, (ms % 1000) / 100),
        10_000..=119_999 => format!("{} seconds", ms / 1000),
        _ => format!("{} minutes", ms / 60_000),
    }
}

/// One watched heartbeat.
pub(crate) struct Watched {
    beat: Weak<Beat>,
    cell: Arc<Cell>,
    name: String,
    timeout_ms: u64,
    stalled: bool,
}

impl Inner {
    fn watch(&self, cell: &Arc<Cell>, hb: &Heartbeat, name: &str, stall: StallGuard) {
        lock(&self.beats).push(Watched {
            beat: Arc::downgrade(&hb.beat),
            cell: Arc::clone(cell),
            name: name.to_string(),
            timeout_ms: u64::try_from(stall.timeout.as_millis())
                .unwrap_or(u64::MAX)
                .max(1),
            stalled: false,
        });
        self.ensure_ticks();
    }

    /// The stall check, once per tick: pauses a feature whose watched thread stopped beating and
    /// releases it when the thread beats again or ends.
    pub(crate) fn check_stalls(&self) {
        let now = self.sys.clock.mono_ms();
        let mut changes: Vec<(Arc<Cell>, Option<String>)> = Vec::new();
        {
            let mut beats = lock(&self.beats);
            if beats.is_empty() {
                return;
            }
            for w in beats.iter_mut() {
                let quiet_ms = w
                    .beat
                    .upgrade()
                    .map(|b| now.saturating_sub(b.last_ms.load(Relaxed)));
                let stalled = quiet_ms.is_some_and(|q| q > w.timeout_ms);
                if stalled != w.stalled {
                    w.stalled = stalled;
                    let sentence = quiet_ms.filter(|_| stalled).map(|q| {
                        format!(
                            "\"{}\" has not answered for {} (thread \"{}\"), so it is paused until it answers again.",
                            w.cell.id,
                            how_long(q),
                            w.name
                        )
                    });
                    changes.push((Arc::clone(&w.cell), sentence));
                }
            }
            beats.retain(|w| w.beat.strong_count() > 0 || w.stalled);
        }
        for (c, sentence) in changes {
            // A feature stays stalled while any of its watched threads is.
            let still = lock(&self.beats)
                .iter()
                .any(|w| Arc::ptr_eq(&w.cell, &c) && w.stalled);
            c.change(|m| m.b.stalled = still, Change::new("stall", sentence));
        }
    }
}

impl Guard {
    /// Starts a thread for `feature`. A panic in `body` is caught, logged and counted against the
    /// feature (which is switched off, like a panic in [`Feature::run`]); the thread then returns
    /// `None`. `body` gets a [`Heartbeat`]; it is not watched for stalls (see
    /// [`spawn_watched`](Self::spawn_watched)).
    ///
    /// Refused (an `io::Error` holding the [`Refused`] sentence) when the feature is not enabled.
    pub fn spawn<T: Send + 'static>(
        &self,
        feature: &Feature,
        name: &str,
        body: impl FnOnce(Heartbeat) -> T + Send + 'static,
    ) -> std::io::Result<JoinHandle<Option<T>>> {
        self.spawn_inner(feature, name, None, body)
    }

    /// Like [`spawn`](Self::spawn), and the thread is watched: when it does not call
    /// [`Heartbeat::beat`] within the [`StallGuard`] timeout, the feature is paused with one sentence
    /// until it beats again (or ends). Checked on every tick of the sampler (once a second by default).
    pub fn spawn_watched<T: Send + 'static>(
        &self,
        feature: &Feature,
        name: &str,
        stall: StallGuard,
        body: impl FnOnce(Heartbeat) -> T + Send + 'static,
    ) -> std::io::Result<JoinHandle<Option<T>>> {
        self.spawn_inner(feature, name, Some(stall), body)
    }

    /// A watched heartbeat for a thread the program started itself. Keep it in that thread and call
    /// [`Heartbeat::beat`]; the watch ends when every clone is dropped.
    pub fn heartbeat(&self, feature: &Feature, name: &str, stall: StallGuard) -> Heartbeat {
        let hb = Heartbeat::new(Arc::clone(&self.inner.sys.clock));
        if let Some(g) = feature.cell.inner().filter(|g| !g.is_noop()) {
            g.watch(&feature.cell, &hb, name, stall);
        }
        hb
    }

    fn spawn_inner<T: Send + 'static>(
        &self,
        feature: &Feature,
        name: &str,
        stall: Option<StallGuard>,
        body: impl FnOnce(Heartbeat) -> T + Send + 'static,
    ) -> std::io::Result<JoinHandle<Option<T>>> {
        let cell = Arc::clone(&feature.cell);
        cell.mark_checked();
        let noop = cell.is_noop();
        if !noop && !feature.is_enabled() {
            let r: Refused = cell.refused();
            return Err(std::io::Error::other(r));
        }
        let hb = Heartbeat::new(Arc::clone(&self.inner.sys.clock));
        if let (Some(stall), Some(g)) = (stall, cell.inner().filter(|g| !g.is_noop())) {
            g.watch(&cell, &hb, name, stall);
        }
        std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                if noop {
                    return Some(body(hb));
                }
                let _current = panic::Enter::new(&cell);
                match catch_unwind(AssertUnwindSafe(|| body(hb))) {
                    Ok(v) => Some(v),
                    Err(payload) => {
                        cell.on_panic(panic::payload_text(payload.as_ref()));
                        None
                    }
                }
            })
    }
}
