//! Warnings and errors from other libraries (through `tracing` or `log`): the rate limit and the
//! record they become. Shared by the `tracing` and `log` features.

use crate::cell::lock;
use crate::guard::Guard;
use crate::json::Value;
use crate::recorder::{Category, Level, Record};
use std::collections::HashMap;
use std::sync::Mutex;

/// At most this many records per call site per minute.
pub(crate) const PER_MINUTE: u32 = 5;
const WINDOW_MS: u64 = 60_000;
/// More call sites than this are forgotten at once (bounded memory).
const MAX_SITES: usize = 1024;

#[derive(Clone, Copy)]
struct Slot {
    start_ms: u64,
    count: u32,
    suppressed: u64,
}

/// Counts records per call site within one-minute windows.
#[derive(Default)]
pub(crate) struct RateLimit {
    sites: Mutex<HashMap<u64, Slot>>,
}

impl RateLimit {
    /// `Some(n)`: write it; `n` records of this call site were left out in the window before.
    /// `None`: over the limit, left out (and counted).
    pub(crate) fn admit(&self, site: u64, now_ms: u64) -> Option<u64> {
        let mut sites = lock(&self.sites);
        if sites.len() >= MAX_SITES && !sites.contains_key(&site) {
            sites.clear();
        }
        let slot = sites.entry(site).or_insert(Slot {
            start_ms: now_ms,
            count: 0,
            suppressed: 0,
        });
        if now_ms.saturating_sub(slot.start_ms) >= WINDOW_MS {
            let before = slot.suppressed;
            *slot = Slot {
                start_ms: now_ms,
                count: 1,
                suppressed: 0,
            };
            return Some(before);
        }
        if slot.count < PER_MINUTE {
            slot.count += 1;
            Some(0)
        } else {
            slot.suppressed += 1;
            None
        }
    }
}

/// True for RustGuard's own events, which must not come back in as library records.
pub(crate) fn is_ours(target: &str) -> bool {
    target == "norse_rustguard" || target.starts_with("norse_rustguard::")
}

/// Writes a library warning or error through `guard` (category `LIB`, event `lib.warn` or
/// `lib.error`, scope = the target), unless the call site is over its limit.
pub(crate) fn write(
    guard: &Guard,
    limit: &RateLimit,
    site: u64,
    error: bool,
    target: &str,
    msg: String,
    mut data: Value,
) {
    let now = guard.inner.sys.clock.mono_ms();
    let Some(suppressed) = limit.admit(site, now) else {
        return;
    };
    if suppressed > 0 {
        data.insert("suppressed", suppressed);
    }
    let (lvl, ev) = if error {
        (Level::Error, "lib.error")
    } else {
        (Level::Warn, "lib.warn")
    };
    let msg = if msg.trim().is_empty() {
        format!("The library {target} reported a problem without a message.")
    } else {
        msg
    };
    guard.write(
        Record::new(Category::LIB, lvl, ev, msg)
            .with_scope(target)
            .with_data(data),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_per_minute_per_site_then_a_count() {
        let l = RateLimit::default();
        for _ in 0..5 {
            assert_eq!(l.admit(1, 1000), Some(0));
        }
        assert_eq!(l.admit(1, 1000), None);
        assert_eq!(l.admit(1, 30_000), None);
        assert_eq!(
            l.admit(2, 30_000),
            Some(0),
            "another site has its own limit"
        );
        assert_eq!(
            l.admit(1, 61_000),
            Some(2),
            "the next window says how many were left out"
        );
        assert_eq!(l.admit(1, 61_001), Some(0));
        assert!(is_ours("norse_rustguard") && is_ours("norse_rustguard::cell"));
        assert!(!is_ours("norse_rustguard_x") && !is_ours("libwayshot"));
    }
}
