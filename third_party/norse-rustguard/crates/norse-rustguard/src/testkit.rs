//! Test kit (Cargo feature `testkit`, for `[dev-dependencies]`): run a guard against a fake system.
//!
//! ```
//! use norse_rustguard::{GuardBuilder, testkit::FakeSystem};
//!
//! let fake = FakeSystem::new();
//! let guard = GuardBuilder::new("demo").testkit(&fake).start_detached();
//! let sound = guard.feature("sound", "Plays a click").register();
//! let _ = sound.run(|| panic!("no speaker"));
//! assert!(!sound.is_enabled());
//! assert!(fake.records().iter().any(|r| r.ev == "feature.off"));
//! ```
//!
//! A [`FakeSystem`] owns a temporary folder (removed when it is dropped) with a fake `/proc` and the
//! state folder, a manual clock that starts at 2026-11-01T12:00:00Z, fake environment variables
//! (`HOME=/home/exampleuser`, `USER=exampleuser`, host name `examplehost`), a fake operating system
//! (`Example Linux 1.0`, kernel `6.1.0-example`, see [`FakeSystem::set_os_release`]) and keeps every
//! record in memory. Guards built with it start no threads: every record is written synchronously, and the
//! sampler runs only when the test calls [`Guard::tick_now`](crate::Guard::tick_now).
//!
//! The fake `/proc` and cgroup describe a quiet program on a quiet computer: 64 MiB resident, one
//! thread, three open files (limit 1024), 8 GiB of 16 GiB free, no pressure, a cgroup using 64 MiB of
//! no limit. Change them with [`FakeSystem::rss_mib`], [`FakeSystem::mem_available_mib`],
//! [`FakeSystem::psi_memory`] and the other setters; remove a source with [`FakeSystem::without`].
//!
//! ```
//! use norse_rustguard::{Budget, GuardBuilder, State, testkit::FakeSystem};
//!
//! let fake = FakeSystem::new().rss_mib(1600);
//! let guard = GuardBuilder::new("demo")
//!     .process_budget(Budget::rss_mib(768, 1536))
//!     .testkit(&fake)
//!     .start_detached();
//! let glass = guard.feature("ui.glass", "Draws the frosted-glass effect").ladder(&["no-blur"]).register();
//! guard.tick_now();
//! assert_eq!(glass.state(), State::Paused);
//! assert!(fake.records().iter().any(|r| r.ev == "budget.hard"));
//! ```

use crate::recorder::Record;
use crate::sys::{Clock, Env, Sys, sanitize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct ManualClock {
    unix_ms: AtomicI64,
    mono_ms: AtomicU64,
}

impl Clock for ManualClock {
    fn unix_ms(&self) -> i64 {
        self.unix_ms.load(Ordering::SeqCst)
    }

    fn mono_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}

/// A fake system for tests. See the module documentation.
///
/// ```
/// use norse_rustguard::{GuardBuilder, State, testkit::FakeSystem};
///
/// let fake = FakeSystem::new();
/// fake.crash_marker("demo", "decoder"); // as if the last run crashed inside the decoder
/// let guard = GuardBuilder::new("demo").testkit(&fake).start_detached();
/// let decoder = guard.feature("decoder", "Decodes pictures with a C library").register();
/// assert_eq!(decoder.state(), State::Off);
/// assert!(!fake.records().is_empty());
/// ```
pub struct FakeSystem {
    root: PathBuf,
    clock: Arc<ManualClock>,
    env: Arc<Mutex<HashMap<String, String>>>,
    records: Arc<Mutex<Vec<Record>>>,
    cpu_ticks: AtomicU64,
    threads: AtomicU64,
}

/// The fake cgroup of the program, relative to the fake root.
const CGROUP: &str = "sys/fs/cgroup/app.slice/demo.scope";

fn psi(some: f64, full: Option<f64>) -> String {
    let mut s = format!("some avg10={some:.2} avg60=0.00 avg300=0.00 total=0\n");
    if let Some(full) = full {
        let _ = writeln!(s, "full avg10={full:.2} avg60=0.00 avg300=0.00 total=0");
    }
    s
}

impl Default for FakeSystem {
    fn default() -> Self {
        Self::new()
    }
}

/// 2026-11-01T12:00:00Z
const START_MS: i64 = 1_793_534_400_000;

impl FakeSystem {
    /// A new fake system in a fresh temporary folder.
    pub fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "norse-rustguard-testkit-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let kernel = root.join("proc/sys/kernel");
        let _ = std::fs::create_dir_all(&kernel);
        let _ = std::fs::create_dir_all(root.join("proc/self"));
        let _ = std::fs::write(kernel.join("hostname"), "examplehost\n");
        let _ = std::fs::write(kernel.join("osrelease"), "6.1.0-example\n");
        let _ = std::fs::create_dir_all(root.join("etc"));
        let _ = std::fs::write(
            root.join("etc/os-release"),
            "NAME=\"Example Linux\"\nID=example\nVERSION_ID=1.0\nPRETTY_NAME=\"Example Linux 1.0\"\n",
        );
        let _ = std::fs::create_dir_all(root.join("state"));
        let _ = std::fs::create_dir_all(root.join("proc/pressure"));
        let _ = std::fs::create_dir_all(root.join("proc/self/fd"));
        let _ = std::fs::create_dir_all(root.join(CGROUP));
        let env: HashMap<String, String> = [("HOME", "/home/exampleuser"), ("USER", "exampleuser")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        FakeSystem {
            root,
            clock: Arc::new(ManualClock {
                unix_ms: AtomicI64::new(START_MS),
                mono_ms: AtomicU64::new(1),
            }),
            env: Arc::new(Mutex::new(env)),
            records: Arc::new(Mutex::new(Vec::new())),
            cpu_ticks: AtomicU64::new(0),
            threads: AtomicU64::new(1),
        }
        .quiet_system()
    }

    fn put(&self, rel: &str, content: &str) {
        // Rewritten in place (same file), so a sampler that already opened it reads the new value.
        let _ = std::fs::write(self.root.join(rel), content);
    }

    fn quiet_system(self) -> Self {
        let _ = std::fs::write(
            self.root.join("proc/self/cgroup"),
            "0::/app.slice/demo.scope\n",
        );
        let _ = std::fs::write(
            self.root.join("proc/self/limits"),
            "Limit                     Soft Limit           Hard Limit           Units\n\
             Max open files            1024                 524288               files\n",
        );
        self.set_rss_mib(64);
        self.write_stat();
        self.set_fds(3);
        self.set_mem_available_mib(8192, 16384);
        self.set_psi_memory(0.0, 0.0);
        self.set_psi_cpu(0.0);
        self.set_psi_io(0.0, 0.0);
        self.set_cgroup_memory(64 << 20, None);
        self.set_cgroup_events(0, 0, 0);
        self
    }

    fn write_stat(&self) {
        let ticks = self.cpu_ticks.load(Ordering::SeqCst);
        let threads = self.threads.load(Ordering::SeqCst);
        // Fields 1-2, then 3.. (state is field 3); utime 14, stime 15, num_threads 20.
        let mut s = String::from("4242 (demo (x) app) S");
        for field in 4..=52u32 {
            let v = match field {
                14 => ticks,
                20 => threads,
                _ => 0,
            };
            let _ = write!(s, " {v}");
        }
        s.push('\n');
        self.put("proc/self/stat", &s);
    }

    /// Memory the program uses (`/proc/self/statm`, 4 KiB pages).
    #[must_use]
    pub fn rss_mib(self, mib: u64) -> Self {
        self.set_rss_mib(mib);
        self
    }

    /// Memory the program uses, in MiB.
    pub fn set_rss_mib(&self, mib: u64) {
        let pages = mib * 256;
        self.put(
            "proc/self/statm",
            &format!("{} {pages} 100 10 0 {pages} 0\n", pages * 2),
        );
    }

    /// Processor time used so far, in clock ticks of 10 ms (utime; stime stays 0). The sampler turns
    /// the difference between two samples into percent: 100 ticks over one second is 100 %.
    pub fn set_cpu_ticks(&self, ticks: u64) {
        self.cpu_ticks.store(ticks, Ordering::SeqCst);
        self.write_stat();
    }

    /// Number of threads.
    #[must_use]
    pub fn threads(self, n: u64) -> Self {
        self.set_threads(n);
        self
    }

    /// Number of threads.
    pub fn set_threads(&self, n: u64) {
        self.threads.store(n, Ordering::SeqCst);
        self.write_stat();
    }

    /// Number of open files (entries in the fake `/proc/self/fd`).
    pub fn set_fds(&self, n: u64) {
        let dir = self.root.join("proc/self/fd");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        for i in 0..n {
            let _ = std::fs::write(dir.join(i.to_string()), "");
        }
    }

    /// Free and total memory of the computer (`/proc/meminfo`).
    #[must_use]
    pub fn mem_available_mib(self, available: u64, total: u64) -> Self {
        self.set_mem_available_mib(available, total);
        self
    }

    /// Free and total memory of the computer, in MiB.
    pub fn set_mem_available_mib(&self, available: u64, total: u64) {
        self.put(
            "proc/meminfo",
            &format!(
                "MemTotal:       {} kB\nMemFree:         1024 kB\nMemAvailable:   {} kB\nBuffers:           0 kB\n",
                total << 10,
                available << 10
            ),
        );
    }

    /// Memory pressure (`avg10` of `some` and `full`, in percent).
    #[must_use]
    pub fn psi_memory(self, some: f64, full: f64) -> Self {
        self.set_psi_memory(some, full);
        self
    }

    /// Memory pressure, in percent.
    pub fn set_psi_memory(&self, some: f64, full: f64) {
        self.put("proc/pressure/memory", &psi(some, Some(full)));
    }

    /// Processor pressure (`some avg10`, in percent).
    pub fn set_psi_cpu(&self, some: f64) {
        self.put("proc/pressure/cpu", &psi(some, None));
    }

    /// Disk pressure, in percent.
    pub fn set_psi_io(&self, some: f64, full: f64) {
        self.put("proc/pressure/io", &psi(some, Some(full)));
    }

    /// The cgroup's memory use and its limit (`None` = no limit, written as `max`).
    pub fn set_cgroup_memory(&self, current: u64, max: Option<u64>) {
        self.put(&format!("{CGROUP}/memory.current"), &format!("{current}\n"));
        let max = max.map_or_else(|| "max".to_string(), |m| m.to_string());
        self.put(&format!("{CGROUP}/memory.max"), &format!("{max}\n"));
    }

    /// The cgroup's `memory.events` counters.
    pub fn set_cgroup_events(&self, high: u64, max: u64, oom_kill: u64) {
        self.put(
            &format!("{CGROUP}/memory.events"),
            &format!("low 0\nhigh {high}\nmax {max}\noom {oom_kill}\noom_kill {oom_kill}\n"),
        );
    }

    /// Removes a fake source before the guard starts, as on a system that lacks it. `what` is a path
    /// relative to the fake root: `"proc/pressure"`, `"proc/self/statm"`, `"proc/self/fd"`,
    /// `"proc/meminfo"`, `"cgroup"` (the whole cgroup), or `"proc"` (no `/proc` at all).
    #[must_use]
    pub fn without(self, what: &str) -> Self {
        let path = if what == "cgroup" {
            self.root.join("sys")
        } else {
            self.root.join(what)
        };
        if path.is_dir() {
            let _ = std::fs::remove_dir_all(&path);
        } else {
            let _ = std::fs::remove_file(&path);
        }
        self
    }

    /// Sets a fake environment variable (for example `RUSTGUARD`).
    #[must_use]
    pub fn env(self, key: &str, value: &str) -> Self {
        self.set_env(key, value);
        self
    }

    /// Sets a fake environment variable.
    pub fn set_env(&self, key: &str, value: &str) {
        if let Ok(mut e) = self.env.lock() {
            e.insert(key.to_string(), value.to_string());
        }
    }

    /// Moves the clock forward.
    pub fn advance(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        self.clock.mono_ms.fetch_add(ms, Ordering::SeqCst);
        self.clock
            .unix_ms
            .fetch_add(i64::try_from(ms).unwrap_or(i64::MAX), Ordering::SeqCst);
    }

    /// Every record written so far (after redaction), oldest first.
    pub fn records(&self) -> Vec<Record> {
        self.records.lock().map(|r| r.clone()).unwrap_or_default()
    }

    /// Forgets the records kept so far.
    pub fn clear_records(&self) {
        if let Ok(mut r) = self.records.lock() {
            r.clear();
        }
    }

    /// The temporary folder.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The state folder a guard for `app` uses.
    pub fn state_dir(&self, app: &str) -> PathBuf {
        self.root.join("state").join(sanitize(app))
    }

    /// The log file a guard for `app` writes.
    pub fn log_path(&self, app: &str) -> PathBuf {
        self.state_dir(app).join(crate::recorder::LOG_FILE)
    }

    /// Leaves a crash-journal marker for `feature`, as if a process of `app` had crashed inside native
    /// code. The next guard for `app` starts the feature switched off.
    pub fn crash_marker(&self, app: &str, feature: &str) {
        let dir = self.state_dir(app).join("journal");
        // Pid 4 000 000 000 is never a running process in the fake /proc.
        crate::journal::write_marker(&dir, 4_000_000_000, feature, START_MS);
    }

    /// The features currently marked in the crash journal of `app` (by any process), sorted.
    pub fn crash_markers(&self, app: &str) -> Vec<String> {
        crate::journal::marked(&self.state_dir(app).join("journal"))
    }

    /// Replaces the fake `os-release` file (the operating system shown in reports).
    pub fn set_os_release(&self, content: &str) {
        self.put("etc/os-release", content);
    }

    /// Replaces the fake kernel release (`/proc/sys/kernel/osrelease`).
    pub fn set_kernel(&self, release: &str) {
        self.put("proc/sys/kernel/osrelease", &format!("{release}\n"));
    }

    /// Makes `pid` count as a running process.
    pub fn running_pid(&self, pid: u32) {
        let _ = std::fs::create_dir_all(self.root.join("proc").join(pid.to_string()));
    }

    pub(crate) fn sys(&self) -> Sys {
        Sys {
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            env: Env::Fake(Arc::clone(&self.env)),
            proc_root: self.root.join("proc"),
            cgroup_root: self.root.join("sys/fs/cgroup"),
            threads: false,
            capture: Some(Arc::clone(&self.records)),
            state_base: Some(self.root.join("state")),
            os_release: Some(self.root.join("etc/os-release")),
        }
    }
}

impl Drop for FakeSystem {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
