//! The sampler: reads how much the program and the computer use, from `/proc` and the cgroup v2 files,
//! always through the [`Sys`] seam (a test kit points it at a fake folder).
//!
//! Every file is opened once and read with `read_at` into one fixed buffer; parsing allocates nothing.
//! The open-file count (a folder listing) is read every tenth sample, or every sample when a budget
//! needs it. A file that is missing (a container without `/proc/pressure`, a system without cgroup v2,
//! a platform without `/proc`) is simply left out: the matching field stays `None`, and `describe()`
//! and `doctor()` say what is missing. Nothing here panics.

use crate::sys::Sys;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

/// Pressure stall information of one resource (`/proc/pressure/<resource>`): the share of the last
/// ten seconds in which some (or all) tasks had to wait, in hundredths of a percent (`235` = 2.35 %).
///
/// ```
/// let guard = norse_rustguard::Guard::current();
/// if let Some(psi) = guard.sample().and_then(|s| s.psi_memory) {
///     let (whole, part) = (psi.some_avg10 / 100, psi.some_avg10 % 100);
///     println!("tasks waited for memory {whole}.{part:02} % of the last ten seconds");
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Psi {
    /// Some tasks waited (`some avg10`).
    pub some_avg10: u32,
    /// All tasks waited (`full avg10`); not reported for every resource.
    pub full_avg10: Option<u32>,
}

/// Counters from the cgroup's `memory.events`: how often the group hit its limits.
///
/// ```
/// let guard = norse_rustguard::Guard::current();
/// if let Some(events) = guard.sample().and_then(|s| s.cgroup_events) {
///     println!("out-of-memory kills in this cgroup so far: {}", events.oom_kill);
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupEvents {
    /// Times memory use went over `memory.high` (the group was slowed down).
    pub high: u64,
    /// Times memory use reached `memory.max`.
    pub max: u64,
    /// Times the group ran out of memory.
    pub oom: u64,
    /// Processes of the group killed by the out-of-memory killer.
    pub oom_kill: u64,
}

/// One set of measurements. A field is `None` when its source cannot be read here.
///
/// ```
/// use norse_rustguard::{Guard, Sample};
///
/// // The latest measurements; None until a budget made the sampler run.
/// if let Some(rss) = Guard::current().sample().and_then(|s| s.rss_bytes) {
///     println!("the program uses {} MiB", rss >> 20);
/// }
/// assert_eq!(Sample::default().mem_available_percent(), None); // nothing measured
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// Memory the program uses (resident set size), in bytes.
    pub rss_bytes: Option<u64>,
    /// Processor time since the previous sample, in percent of one core (`150` = one and a half
    /// cores). `None` on the first sample.
    pub cpu_percent: Option<u64>,
    /// Threads of the program.
    pub threads: Option<u64>,
    /// Open files (file descriptors) of the program, including the one used to count them.
    pub fds: Option<u64>,
    /// The program's limit for open files.
    pub fd_limit: Option<u64>,
    /// Memory the computer can still hand out without swapping (`MemAvailable`), in bytes.
    pub mem_available_bytes: Option<u64>,
    /// Memory of the computer (`MemTotal`), in bytes.
    pub mem_total_bytes: Option<u64>,
    /// Memory pressure.
    pub psi_memory: Option<Psi>,
    /// Processor pressure.
    pub psi_cpu: Option<Psi>,
    /// Disk pressure.
    pub psi_io: Option<Psi>,
    /// Memory used by the program's cgroup, in bytes.
    pub cgroup_memory_current: Option<u64>,
    /// The cgroup's hard memory limit in bytes; `None` when there is none (or it cannot be read).
    pub cgroup_memory_max: Option<u64>,
    /// The cgroup's memory events.
    pub cgroup_events: Option<CgroupEvents>,
}

impl Sample {
    /// Free memory of the computer in percent of all memory.
    pub fn mem_available_percent(&self) -> Option<u64> {
        let (a, t) = (self.mem_available_bytes?, self.mem_total_bytes?);
        (t > 0).then(|| a.saturating_mul(100) / t)
    }

    /// The cgroup's memory use in percent of its hard limit.
    pub fn cgroup_memory_percent(&self) -> Option<u64> {
        let (c, m) = (self.cgroup_memory_current?, self.cgroup_memory_max?);
        (m > 0).then(|| c.saturating_mul(100) / m)
    }
}

/// The files the sampler reads. Shown by `describe()` and `doctor()` under these names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Src {
    Statm,
    Stat,
    Meminfo,
    PsiMemory,
    PsiCpu,
    PsiIo,
    CgroupCurrent,
    CgroupMax,
    CgroupEvents,
    Fd,
}

impl Src {
    const FILES: [Src; 9] = [
        Src::Statm,
        Src::Stat,
        Src::Meminfo,
        Src::PsiMemory,
        Src::PsiCpu,
        Src::PsiIo,
        Src::CgroupCurrent,
        Src::CgroupMax,
        Src::CgroupEvents,
    ];

    /// The logical path (never the real location of a fake root).
    pub(crate) fn path(self) -> &'static str {
        match self {
            Src::Statm => "/proc/self/statm",
            Src::Stat => "/proc/self/stat",
            Src::Meminfo => "/proc/meminfo",
            Src::PsiMemory => "/proc/pressure/memory",
            Src::PsiCpu => "/proc/pressure/cpu",
            Src::PsiIo => "/proc/pressure/io",
            Src::CgroupCurrent => "memory.current (cgroup)",
            Src::CgroupMax => "memory.max (cgroup)",
            Src::CgroupEvents => "memory.events (cgroup)",
            Src::Fd => "/proc/self/fd",
        }
    }
}

/// Size of the read buffer: `/proc/meminfo` is about 1.5 KiB, the rest much smaller.
const BUF: usize = 8192;
/// Without a budget on open files they are counted every this many samples.
const FD_EVERY: u64 = 10;

pub(crate) struct Sampler {
    proc_root: PathBuf,
    cgroup_root: PathBuf,
    pid: u32,
    files: [Option<File>; 9],
    fd_ok: bool,
    page_size: u64,
    clk_tck: u64,
    fd_limit: Option<u64>,
    buf: Vec<u8>,
    last_cpu: Option<(u64, u64)>,
    count: u64,
    last_fds: Option<u64>,
}

impl Sampler {
    /// Opens every source that exists. Costs a few `open` calls; nothing is read yet.
    pub(crate) fn open(sys: &Sys) -> Sampler {
        let mut s = Sampler {
            proc_root: sys.proc_root.clone(),
            cgroup_root: sys.cgroup_root.clone(),
            pid: std::process::id(),
            files: Default::default(),
            fd_ok: false,
            page_size: 4096,
            clk_tck: 100,
            fd_limit: None,
            buf: vec![0; BUF],
            last_cpu: None,
            count: 0,
            last_fds: None,
        };
        s.reopen();
        s
    }

    fn reopen(&mut self) {
        let p = &self.proc_root;
        let cg = cgroup_dir(&self.cgroup_root, p);
        for (i, src) in Src::FILES.iter().enumerate() {
            let path = match src {
                Src::Statm => Some(p.join("self/statm")),
                Src::Stat => Some(p.join("self/stat")),
                Src::Meminfo => Some(p.join("meminfo")),
                Src::PsiMemory => Some(p.join("pressure/memory")),
                Src::PsiCpu => Some(p.join("pressure/cpu")),
                Src::PsiIo => Some(p.join("pressure/io")),
                Src::CgroupCurrent => cg.as_ref().map(|d| d.join("memory.current")),
                Src::CgroupMax => cg.as_ref().map(|d| d.join("memory.max")),
                Src::CgroupEvents => cg.as_ref().map(|d| d.join("memory.events")),
                Src::Fd => None,
            };
            self.files[i] = path.and_then(|p| File::open(p).ok());
        }
        self.fd_ok = std::fs::read_dir(p.join("self/fd")).is_ok();
        if let Ok(aux) = std::fs::read(p.join("self/auxv")) {
            let (page, tck) = parse_auxv(&aux);
            self.page_size = page.unwrap_or(4096);
            self.clk_tck = tck.unwrap_or(100).max(1);
        }
        self.fd_limit = std::fs::read_to_string(p.join("self/limits"))
            .ok()
            .and_then(|t| parse_fd_limit(&t));
        self.last_cpu = None;
    }

    /// True when the source can be read.
    pub(crate) fn has(&self, src: Src) -> bool {
        match src {
            Src::Fd => self.fd_ok,
            _ => Src::FILES
                .iter()
                .position(|s| *s == src)
                .is_some_and(|i| self.files[i].is_some()),
        }
    }

    /// The sources that are missing.
    pub(crate) fn missing(&self) -> Vec<Src> {
        Src::FILES
            .iter()
            .copied()
            .chain([Src::Fd])
            .filter(|s| !self.has(*s))
            .collect()
    }

    fn read(&mut self, i: usize) -> Option<&[u8]> {
        let f = self.files[i].as_ref()?;
        let mut n = 0;
        while n < self.buf.len() {
            match f.read_at(&mut self.buf[n..], n as u64) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(&self.buf[..n])
    }

    /// Takes one sample. `want_fds` counts open files now (otherwise every tenth sample).
    pub(crate) fn sample(&mut self, now_ms: u64, want_fds: bool) -> Sample {
        let pid = std::process::id();
        if pid != self.pid {
            // A forked child: the open files still describe the parent.
            self.pid = pid;
            self.reopen();
        }
        let mut s = Sample {
            fd_limit: self.fd_limit,
            ..Sample::default()
        };
        let page = self.page_size;
        s.rss_bytes = self
            .read(0)
            .and_then(parse_statm)
            .map(|p| p.saturating_mul(page));
        if let Some((ticks, threads)) = self.read(1).and_then(parse_stat) {
            s.threads = Some(threads);
            if let Some((t0, ms0)) = self.last_cpu
                && now_ms > ms0
            {
                let cpu_ms = ticks.saturating_sub(t0).saturating_mul(1000) / self.clk_tck;
                s.cpu_percent = Some(cpu_ms.saturating_mul(100) / (now_ms - ms0));
            }
            self.last_cpu = Some((ticks, now_ms));
        }
        if let Some(b) = self.read(2) {
            s.mem_available_bytes = meminfo_kib(b, b"MemAvailable:").map(|k| k << 10);
            s.mem_total_bytes = meminfo_kib(b, b"MemTotal:").map(|k| k << 10);
        }
        s.psi_memory = self.read(3).and_then(parse_psi);
        s.psi_cpu = self.read(4).and_then(parse_psi);
        s.psi_io = self.read(5).and_then(parse_psi);
        s.cgroup_memory_current = self.read(6).and_then(|b| parse_u64(trim(b)));
        s.cgroup_memory_max = self.read(7).and_then(|b| parse_u64(trim(b)));
        s.cgroup_events = self.read(8).and_then(parse_events);
        if self.fd_ok && (want_fds || self.count.is_multiple_of(FD_EVERY)) {
            self.last_fds = std::fs::read_dir(self.proc_root.join("self/fd"))
                .ok()
                .map(|d| d.count() as u64);
        }
        s.fds = self.last_fds;
        self.count += 1;
        s
    }
}

/// The folder of this process's cgroup (v2): the `0::<path>` line of `/proc/self/cgroup`.
fn cgroup_dir(cgroup_root: &std::path::Path, proc_root: &std::path::Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(proc_root.join("self/cgroup")).ok()?;
    let rel = text.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    Some(cgroup_root.join(rel.trim_start_matches('/')))
}

// ----- parsing (no allocation) -----

fn trim(b: &[u8]) -> &[u8] {
    b.trim_ascii()
}

pub(crate) fn parse_u64(b: &[u8]) -> Option<u64> {
    if b.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(v)
}

fn fields(b: &[u8]) -> impl Iterator<Item = &[u8]> {
    b.split(|c| c.is_ascii_whitespace())
        .filter(|f| !f.is_empty())
}

/// `/proc/self/statm`: the second field is the resident set in pages.
pub(crate) fn parse_statm(b: &[u8]) -> Option<u64> {
    fields(b).nth(1).and_then(parse_u64)
}

/// `/proc/self/stat`: (utime + stime in clock ticks, number of threads). The command name may hold
/// spaces and parentheses, so fields are counted after the last `)`.
pub(crate) fn parse_stat(b: &[u8]) -> Option<(u64, u64)> {
    let close = b.iter().rposition(|c| *c == b')')?;
    // After `)` the first field is field 3 (state): utime is field 14, stime 15, threads 20.
    let mut it = fields(&b[close + 1..]);
    let utime = parse_u64(it.nth(11)?)?;
    let stime = parse_u64(it.next()?)?;
    let threads = parse_u64(it.nth(4)?)?;
    Some((utime.saturating_add(stime), threads))
}

/// A `Key:   12345 kB` line of `/proc/meminfo`, in KiB.
pub(crate) fn meminfo_kib(b: &[u8], key: &[u8]) -> Option<u64> {
    b.split(|c| *c == b'\n')
        .find_map(|l| l.strip_prefix(key))
        .and_then(|rest| fields(rest).next())
        .and_then(parse_u64)
}

/// `0.00`-style percent with two decimals, as hundredths.
fn parse_hundredths(b: &[u8]) -> Option<u32> {
    let (int, frac) = match b.iter().position(|c| *c == b'.') {
        Some(i) => (&b[..i], &b[i + 1..]),
        None => (b, &b""[..]),
    };
    let int = u32::try_from(parse_u64(int)?).ok()?;
    let mut f = 0u32;
    for k in 0..2 {
        f = f * 10
            + match frac.get(k) {
                Some(c) if c.is_ascii_digit() => u32::from(c - b'0'),
                Some(_) => return None,
                None => 0,
            };
    }
    int.checked_mul(100)?.checked_add(f)
}

fn avg10(line: &[u8]) -> Option<u32> {
    fields(line)
        .find_map(|f| f.strip_prefix(b"avg10="))
        .and_then(parse_hundredths)
}

/// `/proc/pressure/<x>`: `some avg10=... ` and (not for every resource) `full avg10=...`.
pub(crate) fn parse_psi(b: &[u8]) -> Option<Psi> {
    let mut some = None;
    let mut full = None;
    for line in b.split(|c| *c == b'\n') {
        if let Some(rest) = line.strip_prefix(b"some ") {
            some = avg10(rest);
        } else if let Some(rest) = line.strip_prefix(b"full ") {
            full = avg10(rest);
        }
    }
    Some(Psi {
        some_avg10: some?,
        full_avg10: full,
    })
}

/// The cgroup's `memory.events` (`low 0`, `high 3`, ...).
pub(crate) fn parse_events(b: &[u8]) -> Option<CgroupEvents> {
    let mut e = CgroupEvents::default();
    let mut any = false;
    for line in b.split(|c| *c == b'\n') {
        let mut it = fields(line);
        let (Some(k), Some(v)) = (it.next(), it.next().and_then(parse_u64)) else {
            continue;
        };
        any = true;
        match k {
            b"high" => e.high = v,
            b"max" => e.max = v,
            b"oom" => e.oom = v,
            b"oom_kill" => e.oom_kill = v,
            _ => {}
        }
    }
    any.then_some(e)
}

/// `/proc/self/auxv`: the page size (`AT_PAGESZ`) and clock ticks per second (`AT_CLKTCK`).
pub(crate) fn parse_auxv(b: &[u8]) -> (Option<u64>, Option<u64>) {
    const AT_PAGESZ: u64 = 6;
    const AT_CLKTCK: u64 = 17;
    let w = std::mem::size_of::<usize>();
    let word = |c: &[u8]| -> u64 {
        let mut v = [0u8; 8];
        if cfg!(target_endian = "little") {
            v[..w].copy_from_slice(c);
            u64::from_le_bytes(v)
        } else {
            v[8 - w..].copy_from_slice(c);
            u64::from_be_bytes(v)
        }
    };
    let (mut page, mut tck) = (None, None);
    for pair in b.chunks_exact(2 * w) {
        let (k, v) = (word(&pair[..w]), word(&pair[w..]));
        match k {
            0 => break,
            AT_PAGESZ if v > 0 => page = Some(v),
            AT_CLKTCK if v > 0 => tck = Some(v),
            _ => {}
        }
    }
    (page, tck)
}

/// `/proc/self/limits`: the soft limit of `Max open files`.
pub(crate) fn parse_fd_limit(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("Max open files"))?;
    line.split_whitespace().nth(3).and_then(|v| v.parse().ok())
}
