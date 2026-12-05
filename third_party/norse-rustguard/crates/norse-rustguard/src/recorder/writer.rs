//! The writer: synchronous for important records, a bounded queue and a lazily started thread for the
//! rest. The log file is opened per write (or per batch), so a rotation by another process never
//! leaves this one writing into a removed file.
//!
//! Order: an important record first waits (at most [`DRAIN_WAIT`]) until the records this process
//! queued before it are written, so the file keeps the order in which records were made. The wait is
//! skipped when nothing is queued (one atomic load), on the writer thread itself, and in a forked child
//! for the parent's queue; it never blocks longer than the deadline, so a panic hook cannot hang on it.
//!
//! The file lock: one lock (`io`) keeps this process's writes and rotations apart. The panic hook takes
//! it with a deadline ([`PANIC_LOCK_WAIT`]) and never when its own thread already holds it (a panic in
//! the middle of a write); then it writes its record without the lock, like a second process sharing
//! the log would. All other writers wait for the lock as before.

use super::read::parse_line;
use super::{Category, FORMAT_VERSION, Level, MAX_RECORD_BYTES, Record, Redactor, file, rotate};
use crate::cell::{lock, lock_within};
use crate::sys::Clock;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

/// Records waiting for the writer thread.
pub(crate) const QUEUE_LEN: usize = 1024;
/// The writer thread does its once-per-run age check after this much idle time.
const IDLE: Duration = Duration::from_secs(5);
/// The longest an important record waits for the queued records before it. Normally the wait is a few
/// microseconds; the deadline only matters when the writer thread is stuck (a hung disk, or a panic on
/// a thread that holds the log open). Then the record is written anyway, possibly before them.
pub(crate) const DRAIN_WAIT: Duration = Duration::from_millis(200);
/// The longest the panic hook waits for the log lock (or the crash journal's lock). A write holds the
/// log lock for microseconds; a rotation of a large log for a few milliseconds. After the deadline the
/// panic record is written without the lock.
pub(crate) const PANIC_LOCK_WAIT: Duration = Duration::from_millis(100);

thread_local! {
    /// True on the writer thread: it never waits for its own queue.
    static ON_WRITER_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// True while this thread holds the log lock: a panic in the middle of a write runs the panic hook
    /// on the same thread, which must not wait for a lock it holds itself.
    static HOLDS_IO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The log lock, or `None` when the record is written without it (see [`Shared::lock_io`]).
pub(crate) struct IoLock<'a>(Option<MutexGuard<'a, ()>>);

impl Drop for IoLock<'_> {
    fn drop(&mut self) {
        if self.0.is_some() {
            let _ = HOLDS_IO.try_with(|c| c.set(false));
        }
    }
}

enum Msg {
    Line(String),
    Flush(SyncSender<()>),
}

/// Settings fixed when the guard starts.
pub(crate) struct WriterConfig {
    pub(crate) path: Option<PathBuf>,
    pub(crate) uid: Option<u32>,
    pub(crate) max_bytes: u64,
    /// `None`: records are never removed by age, only by size.
    pub(crate) retention: Option<Duration>,
    pub(crate) app: String,
    pub(crate) redactor: Redactor,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) threads: bool,
    pub(crate) capture: Option<Arc<Mutex<Vec<Record>>>>,
}

struct Shared {
    cfg: WriterConfig,
    io: Mutex<()>,
    dropped: AtomicU64,
    pruned: AtomicBool,
    failed: AtomicBool,
    writes: AtomicU64,
    /// Lines handed to the queue and not yet written by the writer thread.
    queued: AtomicU64,
}

pub(crate) struct Writer {
    shared: Arc<Shared>,
    /// The queue to the writer thread, with the process id that started the thread.
    tx: Mutex<Option<(SyncSender<Msg>, u32)>>,
    no_thread: AtomicBool,
}

impl Writer {
    pub(crate) fn new(cfg: WriterConfig) -> Self {
        let no_thread = !cfg.threads;
        Writer {
            shared: Arc::new(Shared {
                cfg,
                io: Mutex::new(()),
                dropped: AtomicU64::new(0),
                pruned: AtomicBool::new(false),
                failed: AtomicBool::new(false),
                writes: AtomicU64::new(0),
                queued: AtomicU64::new(0),
            }),
            tx: Mutex::new(None),
            no_thread: AtomicBool::new(no_thread),
        }
    }

    pub(crate) fn path(&self) -> Option<&Path> {
        self.shared.cfg.path.as_deref()
    }

    pub(crate) fn max_bytes(&self) -> u64 {
        self.shared.cfg.max_bytes
    }

    pub(crate) fn retention(&self) -> Option<Duration> {
        self.shared.cfg.retention
    }

    /// True once a write to the log failed.
    pub(crate) fn failed(&self) -> bool {
        self.shared.failed.load(Ordering::Relaxed)
    }

    /// True when queued records go to a writer thread (false: everything is written synchronously).
    #[cfg(all(test, rustguard_repo_tests))]
    pub(crate) fn threaded(&self) -> bool {
        !self.no_thread.load(Ordering::Relaxed)
    }

    /// Number of write calls made to the log file.
    #[cfg(all(test, rustguard_repo_tests))]
    pub(crate) fn writes(&self) -> u64 {
        self.shared.writes.load(Ordering::Relaxed)
    }

    /// Writes now, on this thread (state changes, holds, vetoes, panics), after the records queued
    /// before it.
    pub(crate) fn write_sync(&self, rec: Record) {
        let line = self.shared.finish(rec);
        self.drain();
        self.shared.write_lines(&[line], None);
    }

    /// Like [`write_sync`](Self::write_sync), from the panic hook: waits at most [`PANIC_LOCK_WAIT`]
    /// for the log lock (not at all when this thread holds it), then writes without it.
    pub(crate) fn write_from_panic_hook(&self, rec: Record) {
        let line = self.shared.finish(rec);
        self.drain();
        self.shared.write_lines(&[line], Some(PANIC_LOCK_WAIT));
    }

    /// Unit tests only: takes the log lock the way a write does, as if this thread were writing.
    #[cfg(test)]
    pub(crate) fn hold_io(&self) -> IoLock<'_> {
        self.shared.lock_io(None)
    }

    /// Writes several records now, on this thread, in their order and in one write, after the records
    /// queued before them.
    pub(crate) fn write_sync_all(&self, recs: Vec<Record>) {
        if recs.is_empty() {
            return;
        }
        let lines: Vec<String> = recs.into_iter().map(|r| self.shared.finish(r)).collect();
        self.drain();
        self.shared.write_lines(&lines, None);
    }

    /// Waits until the records this process queued so far are written, at most [`DRAIN_WAIT`]. Never
    /// blocks without a deadline: the queue lock is only tried (the calling thread may hold it, in a
    /// panic hook), a full queue is retried, and the answer is awaited with a timeout.
    fn drain(&self) {
        if self.shared.queued.load(Ordering::Acquire) == 0 {
            return;
        }
        if ON_WRITER_THREAD
            .try_with(std::cell::Cell::get)
            .unwrap_or(true)
        {
            return;
        }
        let deadline = Instant::now() + DRAIN_WAIT;
        let pid = std::process::id();
        let sender = loop {
            let tx = match self.tx.try_lock() {
                Ok(tx) => tx,
                Err(TryLockError::Poisoned(p)) => p.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    std::thread::yield_now();
                    continue;
                }
            };
            break tx
                .as_ref()
                .filter(|(_, p)| *p == pid)
                .map(|(s, _)| s.clone());
        };
        let Some(sender) = sender else { return };
        let (ack_tx, ack_rx) = sync_channel(1);
        let mut msg = Msg::Flush(ack_tx);
        loop {
            match sender.try_send(msg) {
                Ok(()) => break,
                Err(TrySendError::Full(m)) => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    msg = m;
                    std::thread::sleep(Duration::from_micros(50));
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        }
        let _ = ack_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }

    /// Queues the record; never blocks. A full queue drops it and counts it.
    pub(crate) fn enqueue(&self, rec: Record) {
        if self.no_thread.load(Ordering::Relaxed) {
            return self.write_sync(rec);
        }
        let line = self.shared.finish(rec);
        let Ok(mut tx) = self.tx.lock() else { return };
        let pid = std::process::id();
        if tx.as_ref().is_some_and(|(_, p)| *p != pid) {
            // A forked child does not have the parent's writer thread: start its own. The parent's
            // queued lines are not this process's to wait for.
            *tx = None;
            self.shared.queued.store(0, Ordering::Release);
        }
        if tx.is_none() {
            match self.spawn() {
                Some(s) => *tx = Some((s, pid)),
                None => {
                    self.no_thread.store(true, Ordering::Relaxed);
                    drop(tx);
                    return self.shared.write_lines(&[line], None);
                }
            }
        }
        if let Some((sender, _)) = tx.as_ref() {
            // Counted before it is sent, so an important record never sees 0 while it is queued.
            self.shared.queued.fetch_add(1, Ordering::AcqRel);
            match sender.try_send(Msg::Line(line)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    self.shared.queued.fetch_sub(1, Ordering::AcqRel);
                    self.shared.dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(Msg::Line(line))) => {
                    self.shared.queued.fetch_sub(1, Ordering::AcqRel);
                    *tx = None;
                    drop(tx);
                    self.shared.write_lines(&[line], None);
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.shared.queued.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
    }

    fn spawn(&self) -> Option<SyncSender<Msg>> {
        let (tx, rx) = sync_channel(QUEUE_LEN);
        let shared = Arc::clone(&self.shared);
        std::thread::Builder::new()
            .name("rustguard-recorder".into())
            .stack_size(64 * 1024)
            .spawn(move || run(&shared, &rx))
            .ok()
            .map(|_| tx)
    }

    /// Waits (up to two seconds) until queued records are written.
    pub(crate) fn flush(&self) {
        let pid = std::process::id();
        let sender = match self.tx.lock() {
            Ok(tx) => tx
                .as_ref()
                .filter(|(_, p)| *p == pid)
                .map(|(s, _)| s.clone()),
            Err(_) => None,
        };
        if let Some(sender) = sender {
            let (ack_tx, ack_rx) = sync_channel(1);
            if sender.send(Msg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(Duration::from_secs(2));
            }
        } else {
            self.shared.write_dropped_summary();
        }
    }

    /// The once-per-run age check (and size check).
    pub(crate) fn maintain_once(&self) {
        self.shared.maintain_once();
    }

    /// The age check now, when the first (oldest) record of the log is past the retention. Reads
    /// at most one record otherwise; a missing log or no retention does nothing.
    pub(crate) fn maintain_if_old(&self) {
        self.shared.maintain_if_old();
    }
}

fn run(shared: &Shared, rx: &Receiver<Msg>) {
    let _ = ON_WRITER_THREAD.try_with(|c| c.set(true));
    loop {
        match rx.recv_timeout(IDLE) {
            Ok(first) => {
                let mut lines = Vec::new();
                let mut acks = Vec::new();
                let mut next = Some(first);
                while let Some(m) = next.take() {
                    match m {
                        Msg::Line(l) => lines.push(l),
                        Msg::Flush(a) => acks.push(a),
                    }
                    if lines.len() < 256 {
                        next = rx.try_recv().ok();
                    }
                }
                if !lines.is_empty() {
                    shared.write_lines(&lines, None);
                    shared
                        .queued
                        .fetch_sub(lines.len() as u64, Ordering::AcqRel);
                }
                shared.write_dropped_summary();
                for a in acks {
                    let _ = a.send(());
                }
            }
            Err(RecvTimeoutError::Timeout) => shared.maintain_once(),
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

impl Shared {
    /// Stamps (time, app, version, pid), redacts, keeps a copy for the test kit, and encodes.
    fn finish(&self, mut rec: Record) -> String {
        if rec.ts_ms == 0 {
            // Records kept from before the guard started carry their own time.
            rec.ts_ms = self.cfg.clock.unix_ms();
        }
        rec.app = Some(self.cfg.app.clone());
        rec.v = Some(FORMAT_VERSION);
        // Read per record (not once at start), so a forked child writes its own process id.
        rec.pid = Some(std::process::id());
        rec.redact(&self.cfg.redactor);
        let line = rec.to_line();
        if let Some(c) = &self.cfg.capture
            && let Ok(mut v) = c.lock()
        {
            v.push(rec);
        }
        line
    }

    fn write_dropped_summary(&self) {
        let n = self.dropped.swap(0, Ordering::Relaxed);
        if n > 0 {
            let rec = Record::new(
                Category::SYSTEM,
                Level::Warn,
                "recorder.dropped",
                format!("{n} log records were left out because too many arrived at once."),
            );
            let mut rec = rec;
            rec.d = Some(crate::json::Value::object().with("dropped", n));
            let line = self.finish(rec);
            self.write_lines(&[line], None);
        }
    }

    /// The log lock. `wait`: `None` waits as long as it takes, `Some(d)` at most `d`. Never waits when
    /// this thread already holds it. A poisoned lock (a panic while it was held) is used anyway: it
    /// guards no data, only the order of writes. `IoLock(None)`: write without the lock.
    fn lock_io(&self, wait: Option<Duration>) -> IoLock<'_> {
        if HOLDS_IO.try_with(std::cell::Cell::get).unwrap_or(false) {
            return IoLock(None);
        }
        let g = match wait {
            None => Some(lock(&self.io)),
            Some(w) => lock_within(&self.io, w),
        };
        if g.is_some() {
            let _ = HOLDS_IO.try_with(|c| c.set(true));
        }
        IoLock(g)
    }

    /// Appends the lines in one write. Without the lock (see [`lock_io`](Self::lock_io)) the lines are
    /// still appended (one `write` call, as another process sharing the log would), but no rotation
    /// runs.
    fn write_lines(&self, lines: &[String], wait: Option<Duration>) {
        let Some(path) = &self.cfg.path else { return };
        let io = self.lock_io(wait);
        let result = (|| -> std::io::Result<u64> {
            if let Some(dir) = path.parent() {
                file::ensure_dir(dir, self.cfg.uid)?;
            }
            let mut f = file::open_append(path, self.cfg.uid)?;
            let buf: String = lines.concat();
            f.write_all(buf.as_bytes())?;
            self.writes.fetch_add(1, Ordering::Relaxed);
            Ok(f.metadata()?.len())
        })();
        match result {
            Ok(size) if size > self.cfg.max_bytes && io.0.is_some() => {
                let _ = rotate::rotate(
                    path,
                    self.cfg.uid,
                    self.cfg.clock.unix_ms(),
                    self.cfg.retention,
                    self.cfg.max_bytes,
                    self.cfg.max_bytes / 2,
                );
            }
            Ok(_) => {}
            Err(_) => self.failed.store(true, Ordering::Relaxed),
        }
    }

    fn maintain_if_old(&self) {
        let (Some(path), Some(retention)) = (&self.cfg.path, self.cfg.retention) else {
            return;
        };
        let Ok(f) = file::open_read(path, self.cfg.uid) else {
            return;
        };
        let mut head = Vec::new();
        if f.take(MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut head)
            .is_err()
        {
            return;
        }
        let first = head.split(|b| *b == b'\n').next().unwrap_or_default();
        let keep_ms = i64::try_from(retention.as_millis()).unwrap_or(i64::MAX);
        let cutoff = self.cfg.clock.unix_ms().saturating_sub(keep_ms);
        let fresh = std::str::from_utf8(first)
            .ok()
            .and_then(parse_line)
            .is_some_and(|r| r.ts_ms >= cutoff);
        if !fresh {
            self.maintain_once();
        }
    }

    fn maintain_once(&self) {
        let Some(path) = &self.cfg.path else { return };
        if self.pruned.swap(true, Ordering::Relaxed) {
            return;
        }
        let io = self.lock_io(None);
        if io.0.is_none() {
            return;
        }
        let _ = rotate::rotate(
            path,
            self.cfg.uid,
            self.cfg.clock.unix_ms(),
            self.cfg.retention,
            self.cfg.max_bytes,
            self.cfg.max_bytes / 2,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::SystemClock;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "norse-rustguard-writer-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn writer(path: &Path) -> Writer {
        Writer::new(WriterConfig {
            path: Some(path.to_path_buf()),
            uid: None,
            max_bytes: 64 << 20,
            retention: Some(Duration::from_secs(3600)),
            app: "demo".into(),
            redactor: Redactor::none(),
            clock: Arc::new(SystemClock::new()),
            threads: true,
            capture: None,
        })
    }

    #[test]
    fn a_full_queue_never_blocks_and_the_loss_is_reported() {
        let dir = temp_dir("full");
        let log = dir.join("rustguard.log");
        let w = writer(&log);
        let total = QUEUE_LEN + 400;
        let t = std::time::Instant::now();
        {
            let _block = w.shared.io.lock().unwrap(); // the writer thread cannot write meanwhile
            for i in 0..total {
                w.enqueue(Record::new(
                    Category::APP,
                    Level::Info,
                    "n",
                    format!("record {i}"),
                ));
            }
            assert!(
                t.elapsed() < Duration::from_secs(2),
                "enqueue blocked: {:?}",
                t.elapsed()
            );
            assert!(w.shared.dropped.load(Ordering::Relaxed) > 0);
        }
        w.flush();
        let recs = crate::recorder::read_records(&log).unwrap();
        let summaries: Vec<&Record> = recs.iter().filter(|r| r.ev == "recorder.dropped").collect();
        assert!(!summaries.is_empty());
        let dropped: u64 = summaries
            .iter()
            .filter_map(|r| r.d.as_ref()?.get("dropped")?.as_u64())
            .sum();
        let written = recs.iter().filter(|r| r.ev == "n").count() as u64;
        assert_eq!(written + dropped, total as u64);
        assert!(
            summaries[0]
                .msg
                .ends_with("because too many arrived at once.")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn important_records_do_not_wait_for_the_queue() {
        let dir = temp_dir("sync");
        let log = dir.join("rustguard.log");
        let w = writer(&log);
        w.enqueue(Record::new(Category::APP, Level::Info, "queued", "q"));
        w.write_sync(Record::new(
            Category::FEATURE,
            Level::Veto,
            "feature.off",
            "now",
        ));
        let recs = crate::recorder::read_records(&log).unwrap();
        let evs: Vec<&str> = recs.iter().map(|r| r.ev.as_str()).collect();
        // Written before any flush, and after the record queued before it.
        assert_eq!(evs, ["queued", "feature.off"]);
        assert_eq!(w.shared.queued.load(Ordering::Acquire), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stuck_writer_thread_delays_an_important_record_only_until_the_deadline() {
        let dir = temp_dir("stuck");
        let log = dir.join("rustguard.log");
        let w = writer(&log);
        let io = w.shared.io.lock().unwrap(); // the writer thread cannot write meanwhile
        w.enqueue(Record::new(Category::APP, Level::Warn, "queued", "q"));
        let t = Instant::now();
        w.drain();
        let waited = t.elapsed();
        assert!(waited >= DRAIN_WAIT, "returned early: {waited:?}");
        assert!(waited < DRAIN_WAIT * 5, "waited too long: {waited:?}");
        drop(io);
        w.flush();
        assert_eq!(w.shared.queued.load(Ordering::Acquire), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_thread_that_holds_the_queue_lock_is_not_blocked_by_its_own_important_record() {
        // A panic inside `enqueue` runs the panic hook with the queue lock held by the same thread.
        let dir = temp_dir("held");
        let log = dir.join("rustguard.log");
        let w = writer(&log);
        w.enqueue(Record::new(Category::APP, Level::Warn, "queued", "q"));
        let io = w.shared.io.lock().unwrap();
        w.enqueue(Record::new(Category::APP, Level::Warn, "queued2", "q"));
        let held = w.tx.lock().unwrap();
        let t = Instant::now();
        w.drain();
        assert!(t.elapsed() < DRAIN_WAIT * 5, "{:?}", t.elapsed());
        drop(held);
        drop(io);
        w.flush();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_writer_thread_never_waits_for_its_own_queue() {
        let dir = temp_dir("own");
        let log = dir.join("rustguard.log");
        let w = writer(&log);
        let io = w.shared.io.lock().unwrap();
        w.enqueue(Record::new(Category::APP, Level::Warn, "queued", "q"));
        ON_WRITER_THREAD.with(|c| c.set(true));
        let t = Instant::now();
        w.drain();
        ON_WRITER_THREAD.with(|c| c.set(false));
        assert!(t.elapsed() < DRAIN_WAIT / 2, "{:?}", t.elapsed());
        drop(io);
        w.flush();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_queued_means_no_wait() {
        let dir = temp_dir("empty");
        let log = dir.join("rustguard.log");
        let w = writer(&log);
        let io = w.shared.io.lock().unwrap();
        let t = Instant::now();
        w.drain();
        assert!(t.elapsed() < DRAIN_WAIT / 2, "{:?}", t.elapsed());
        drop(io);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn events(log: &Path) -> Vec<String> {
        crate::recorder::read_records(log)
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.ev)
            .collect()
    }

    #[test]
    fn a_panic_record_never_waits_for_the_log_lock_its_own_thread_holds() {
        // A panic in the middle of a write runs the hook on the thread that holds the lock.
        let dir = temp_dir("own-io");
        let log = dir.join("rustguard.log");
        let w = Arc::new(writer(&log));
        let w2 = Arc::clone(&w);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _held = w2.hold_io();
            let t = Instant::now();
            w2.write_from_panic_hook(Record::new(Category::PANIC, Level::Error, "panic", "p"));
            let _ = tx.send(t.elapsed());
        });
        let waited = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the panic record waited for its own thread's lock");
        assert!(waited < PANIC_LOCK_WAIT / 2, "{waited:?}");
        assert_eq!(events(&log), ["panic"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_panic_record_waits_for_another_thread_only_until_the_deadline() {
        let dir = temp_dir("other-io");
        let log = dir.join("rustguard.log");
        let w = Arc::new(writer(&log));
        let w2 = Arc::clone(&w);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _held = w2.hold_io();
            let _ = held_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        held_rx.recv().unwrap();
        let t = Instant::now();
        w.write_from_panic_hook(Record::new(Category::PANIC, Level::Error, "panic", "p"));
        let waited = t.elapsed();
        assert!(waited >= PANIC_LOCK_WAIT, "returned early: {waited:?}");
        assert!(
            waited < Duration::from_secs(1),
            "waited too long: {waited:?}"
        );
        // Written without the lock, while the other thread still holds it.
        assert_eq!(events(&log), ["panic"]);
        let _ = release_tx.send(());
        holder.join().unwrap();
        // Ordinary writers still take the lock and wait for it.
        w.write_sync(Record::new(Category::APP, Level::Error, "after", "a"));
        assert_eq!(events(&log), ["panic", "after"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_panic_while_the_log_lock_is_held_does_not_stop_later_writes() {
        // Unwinding out of a write poisons the lock; the lock guards no data, so it is used anyway.
        let dir = temp_dir("poisoned");
        let log = dir.join("rustguard.log");
        let w = Arc::new(writer(&log));
        let w2 = Arc::clone(&w);
        let r = std::thread::spawn(move || {
            let _held = w2.hold_io();
            panic!("inside a write");
        })
        .join();
        assert!(r.is_err());
        assert!(w.shared.io.is_poisoned());
        w.write_sync(Record::new(Category::APP, Level::Error, "after", "a"));
        assert_eq!(events(&log), ["after"]);
        assert!(!w.failed());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlinked_log_is_refused() {
        let dir = temp_dir("link");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("elsewhere");
        std::fs::write(&target, "").unwrap();
        let log = dir.join("rustguard.log");
        std::os::unix::fs::symlink(&target, &log).unwrap();
        let w = writer(&log);
        w.write_sync(Record::new(Category::APP, Level::Error, "x", "y"));
        assert!(w.failed());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_records_are_shortened() {
        let mut r = Record::new(Category::APP, Level::Info, "big", "m".repeat(5000));
        r.d = Some(crate::json::Value::object().with("blob", "x".repeat(5000)));
        let line = r.to_line();
        assert!(line.len() <= crate::recorder::MAX_RECORD_BYTES);
        let back = crate::recorder::parse_line(&line).unwrap();
        assert_eq!(back.msg.len(), 1000);
        assert_eq!(
            back.d.unwrap().get("truncated"),
            Some(&crate::json::Value::Bool(true))
        );
        let ctl = Record::new(Category::APP, Level::Info, "ctl", "\u{1}".repeat(3000));
        assert!(ctl.to_line().len() <= crate::recorder::MAX_RECORD_BYTES);
    }
}
