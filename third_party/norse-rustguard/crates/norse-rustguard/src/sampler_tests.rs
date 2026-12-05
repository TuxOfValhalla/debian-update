//! Tests of the sampler: parsing and reading a fake /proc and cgroup (never the real ones).

use crate::sampler::*;
use crate::testkit::FakeSystem;

#[test]
fn statm_stat_meminfo_and_limits_are_parsed() {
    assert_eq!(parse_statm(b"1000 250 100 10 0 300 0\n"), Some(250));
    assert_eq!(parse_statm(b"garbage"), None);
    // The command name may contain spaces and parentheses.
    let stat =
        b"4242 (my (odd) prog) S 1 4242 4242 0 -1 4194304 100 0 0 0 30 12 0 0 20 0 7 0 100 0 0";
    assert_eq!(parse_stat(stat), Some((42, 7)));
    assert_eq!(parse_stat(b"4242 (x) S 1"), None);
    let meminfo = b"MemTotal:       16384000 kB\nMemFree:  1 kB\nMemAvailable:    8192000 kB\n";
    assert_eq!(meminfo_kib(meminfo, b"MemAvailable:"), Some(8_192_000));
    assert_eq!(meminfo_kib(meminfo, b"MemTotal:"), Some(16_384_000));
    assert_eq!(meminfo_kib(meminfo, b"SwapTotal:"), None);
    let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                  Max open files            1024                 524288               files\n";
    assert_eq!(parse_fd_limit(limits), Some(1024));
    assert_eq!(
        parse_fd_limit(
            "Max open files            unlimited            unlimited            files\n"
        ),
        None
    );
    assert_eq!(parse_u64(b"18446744073709551616"), None, "overflow");
}

#[test]
fn pressure_and_cgroup_events_are_parsed() {
    let psi = b"some avg10=2.35 avg60=0.10 avg300=0.00 total=12345\nfull avg10=0.5 avg60=0.00 avg300=0.00 total=1\n";
    assert_eq!(
        parse_psi(psi),
        Some(Psi {
            some_avg10: 235,
            full_avg10: Some(50)
        })
    );
    // /proc/pressure/cpu has no `full` line on older kernels.
    let cpu = parse_psi(b"some avg10=100.00 avg60=0 avg300=0 total=0\n").unwrap();
    assert_eq!((cpu.some_avg10, cpu.full_avg10), (10_000, None));
    assert_eq!(parse_psi(b"nonsense"), None);
    let ev = parse_events(b"low 0\nhigh 3\nmax 1\noom 0\noom_kill 2\noom_group_kill 0\n").unwrap();
    assert_eq!((ev.high, ev.max, ev.oom, ev.oom_kill), (3, 1, 0, 2));
    assert_eq!(parse_events(b""), None);
}

#[test]
fn auxv_gives_page_size_and_clock_ticks() {
    let w = std::mem::size_of::<usize>();
    let mut aux = Vec::new();
    for (k, v) in [(6usize, 16384usize), (17, 250), (0, 0)] {
        aux.extend_from_slice(&k.to_ne_bytes()[..w]);
        aux.extend_from_slice(&v.to_ne_bytes()[..w]);
    }
    assert_eq!(parse_auxv(&aux), (Some(16384), Some(250)));
    assert_eq!(parse_auxv(&[]), (None, None));
}

#[test]
fn a_fake_quiet_system_is_read_completely() {
    let fake = FakeSystem::new();
    let mut s = Sampler::open(&fake.sys());
    assert!(s.missing().is_empty(), "{:?}", s.missing());
    let x = s.sample(1000, false);
    assert_eq!(x.rss_bytes, Some(64 << 20));
    assert_eq!(x.threads, Some(1));
    assert_eq!(x.cpu_percent, None, "needs two samples");
    assert_eq!((x.fds, x.fd_limit), (Some(3), Some(1024)));
    assert_eq!(x.mem_available_bytes, Some(8192 << 20));
    assert_eq!(x.mem_available_percent(), Some(50));
    assert_eq!(x.psi_memory.map(|p| p.full_avg10), Some(Some(0)));
    assert_eq!(x.psi_cpu.map(|p| p.full_avg10), Some(None));
    assert_eq!(x.cgroup_memory_current, Some(64 << 20));
    assert_eq!(x.cgroup_memory_max, None, "`max` means no limit");
    assert_eq!(x.cgroup_events, Some(CgroupEvents::default()));
}

#[test]
fn processor_time_is_the_difference_between_two_samples() {
    let fake = FakeSystem::new();
    let mut s = Sampler::open(&fake.sys());
    fake.set_cpu_ticks(1000);
    assert_eq!(s.sample(1_000, false).cpu_percent, None);
    fake.set_cpu_ticks(1150); // 150 ticks of 10 ms in one second = 1.5 cores
    assert_eq!(s.sample(2_000, false).cpu_percent, Some(150));
    assert_eq!(s.sample(3_000, false).cpu_percent, Some(0));
}

#[test]
fn values_written_in_place_are_seen_by_open_files() {
    let fake = FakeSystem::new().rss_mib(100).threads(9);
    let mut s = Sampler::open(&fake.sys());
    assert_eq!(s.sample(1, false).rss_bytes, Some(100 << 20));
    fake.set_rss_mib(2000);
    fake.set_mem_available_mib(100, 16384);
    fake.set_cgroup_memory(900 << 20, Some(1000 << 20));
    let x = s.sample(2, false);
    assert_eq!(x.rss_bytes, Some(2000 << 20));
    assert_eq!(x.threads, Some(9));
    assert_eq!(x.mem_available_percent(), Some(0));
    assert_eq!(x.cgroup_memory_percent(), Some(90));
}

#[test]
fn open_files_are_counted_every_tenth_sample_unless_a_budget_needs_them() {
    let fake = FakeSystem::new();
    let mut s = Sampler::open(&fake.sys());
    assert_eq!(s.sample(1, false).fds, Some(3));
    fake.set_fds(7);
    for _ in 1..10 {
        assert_eq!(s.sample(1, false).fds, Some(3), "kept between counts");
    }
    assert_eq!(
        s.sample(1, false).fds,
        Some(7),
        "the tenth sample counts again"
    );
    fake.set_fds(9);
    assert_eq!(s.sample(1, true).fds, Some(9), "counted now when wanted");
}

#[test]
fn a_system_without_proc_degrades_without_panicking() {
    let fake = FakeSystem::new().without("proc").without("cgroup");
    let mut s = Sampler::open(&fake.sys());
    assert_eq!(s.missing().len(), 10);
    assert_eq!(s.sample(1, true), Sample::default());
    let only_psi = FakeSystem::new().without("proc/pressure");
    let s = Sampler::open(&only_psi.sys());
    assert_eq!(
        s.missing(),
        [Src::PsiMemory, Src::PsiCpu, Src::PsiIo],
        "only pressure is missing"
    );
}

#[test]
fn pressure_levels_follow_free_memory_psi_and_the_cgroup() {
    use crate::Pressure;
    let fake = FakeSystem::new();
    let mut s = Sampler::open(&fake.sys());
    let level = |s: &mut Sampler| Pressure::of(&s.sample(1, false), None);
    assert_eq!(level(&mut s), Pressure::Calm);
    fake.set_mem_available_mib(3000, 16384); // 18 %
    assert_eq!(level(&mut s), Pressure::Elevated);
    fake.set_mem_available_mib(1500, 16384); // 9 %
    assert_eq!(level(&mut s), Pressure::High);
    fake.set_mem_available_mib(500, 16384); // 3 %
    assert_eq!(level(&mut s), Pressure::Critical);
    fake.set_mem_available_mib(8000, 16384);
    fake.set_psi_memory(25.0, 0.0);
    assert_eq!(level(&mut s), Pressure::High);
    fake.set_psi_memory(1.0, 12.0);
    assert_eq!(level(&mut s), Pressure::Critical);
    fake.set_psi_memory(0.0, 0.0);
    fake.set_cgroup_memory(96, Some(100));
    assert_eq!(level(&mut s), Pressure::Critical);
    fake.set_cgroup_memory(10, Some(100));
    let before = s.sample(1, false).cgroup_events;
    fake.set_cgroup_events(1, 0, 0);
    assert_eq!(
        Pressure::of(&s.sample(1, false), before),
        Pressure::High,
        "memory.high was hit since the last sample"
    );
    fake.set_cgroup_events(1, 0, 1);
    let before = Some(CgroupEvents {
        high: 1,
        ..CgroupEvents::default()
    });
    assert_eq!(
        Pressure::of(&s.sample(1, false), before),
        Pressure::Critical,
        "an out-of-memory kill"
    );
}
