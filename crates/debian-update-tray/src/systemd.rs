//! systemd over D-Bus: the next check time and "Check for updates".
//!
//! * Next check: `NextElapseUSecRealtime` and `NextElapseUSecMonotonic` of
//!   `debian-update-check.timer`.
//! * Check now: `StartUnit("debian-update-check.service", "replace")`. The polkit rule
//!   (`polkit/50-debian-update.rules`) allows managing this unit without sudo/pkexec.
//! * Running: `ActiveState` of `debian-update-check.service`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy};

/// The timer that runs the checker.
pub const TIMER: &str = "debian-update-check.timer";
/// The checker service.
pub const SERVICE: &str = "debian-update-check.service";

const DEST: &str = "org.freedesktop.systemd1";
const PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const TIMER_IFACE: &str = "org.freedesktop.systemd1.Timer";
const UNIT_IFACE: &str = "org.freedesktop.systemd1.Unit";

/// How long one D-Bus call may take before the tray gives up on it.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Which bus systemd is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bus {
    /// The system bus (production).
    System,
    /// The session bus (test only).
    Session,
}

/// Connects to the bus.
pub async fn connect(bus: Bus) -> zbus::Result<Connection> {
    match bus {
        Bus::System => Connection::system().await,
        Bus::Session => Connection::session().await,
    }
}

async fn within<T>(f: impl std::future::Future<Output = zbus::Result<T>>) -> zbus::Result<T> {
    tokio::time::timeout(CALL_TIMEOUT, f)
        .await
        .unwrap_or_else(|_| Err(zbus::Error::Failure("no answer from systemd".to_owned())))
}

async fn load_unit(conn: &Connection, name: &str) -> zbus::Result<OwnedObjectPath> {
    let reply = conn
        .call_method(Some(DEST), PATH, Some(MANAGER), "LoadUnit", &(name,))
        .await?;
    reply.body().deserialize::<OwnedObjectPath>()
}

async fn property<T>(
    conn: &Connection,
    unit: &str,
    iface: &'static str,
    name: &str,
) -> zbus::Result<T>
where
    T: TryFrom<zbus::zvariant::OwnedValue>,
    T::Error: Into<zbus::Error>,
{
    let path = load_unit(conn, unit).await?;
    let proxy = Proxy::new(conn, DEST, path.as_str(), iface).await?;
    proxy.get_property::<T>(name).await
}

fn valid(us: u64) -> Option<u64> {
    (us != 0 && us != u64::MAX).then_some(us)
}

/// Time left until the timer fires, from its realtime and monotonic properties.
pub fn remaining(
    realtime_us: u64,
    monotonic_us: u64,
    now: SystemTime,
    now_monotonic_us: u64,
) -> Option<Duration> {
    let now_us = now.duration_since(UNIX_EPOCH).ok()?.as_micros() as u64;
    let real = valid(realtime_us).map(|t| t.saturating_sub(now_us));
    let mono = valid(monotonic_us).map(|t| t.saturating_sub(now_monotonic_us));
    let us = match (real, mono) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return None,
    };
    Some(Duration::from_micros(us))
}

fn monotonic_now_us() -> u64 {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .map(|t| (t.tv_sec() as u64) * 1_000_000 + (t.tv_nsec() as u64) / 1000)
        .unwrap_or(0)
}

/// Time until the next timer run, or `None` when systemd does not say.
pub async fn next_check_in(conn: &Connection) -> Option<Duration> {
    let real = within(property::<u64>(
        conn,
        TIMER,
        TIMER_IFACE,
        "NextElapseUSecRealtime",
    ))
    .await
    .ok()?;
    let mono = within(property::<u64>(
        conn,
        TIMER,
        TIMER_IFACE,
        "NextElapseUSecMonotonic",
    ))
    .await
    .unwrap_or(0);
    remaining(real, mono, SystemTime::now(), monotonic_now_us())
}

/// Time until the next timer run on `conn`, falling back to the system bus when `bus` is
/// [`Bus::Session`] and the session timer is unavailable.
pub async fn next_check_in_with_fallback(conn: Option<&Connection>, bus: Bus) -> Option<Duration> {
    if let Some(c) = conn
        && let Some(next) = next_check_in(c).await
    {
        return Some(next);
    }
    if bus == Bus::Session
        && let Ok(sys_conn) = connect(Bus::System).await
    {
        return next_check_in(&sys_conn).await;
    }
    None
}

/// Starts the checker service (a no-op while it already runs).
pub async fn start_check(conn: &Connection) -> zbus::Result<()> {
    within(async {
        conn.call_method(
            Some(DEST),
            PATH,
            Some(MANAGER),
            "StartUnit",
            &(SERVICE, "replace"),
        )
        .await
        .map(|_| ())
    })
    .await
}

/// True while the checker service is starting or running; `None` when systemd does not answer.
pub async fn check_running(conn: &Connection) -> Option<bool> {
    let state = within(property::<String>(conn, SERVICE, UNIT_IFACE, "ActiveState"))
        .await
        .ok()?;
    Some(is_running_state(&state))
}

/// `activating`, `active`, and `reloading` count as running.
pub fn is_running_state(state: &str) -> bool {
    matches!(state, "activating" | "active" | "reloading")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn remaining_computes_realtime_and_monotonic_triggers() {
        let r = remaining((1_000 + 3600) * 1_000_000, 0, at(1_000), 0);
        assert_eq!(r, Some(Duration::from_secs(3600)));

        let r = remaining(0, 120 * 1_000_000, at(5), 30 * 1_000_000);
        assert_eq!(r, Some(Duration::from_secs(90)));

        let r = remaining(500 * 1_000_000, 100 * 1_000_000, at(0), 40 * 1_000_000);
        assert_eq!(r, Some(Duration::from_secs(60)));

        assert_eq!(remaining(0, 0, at(10), 0), None);
        assert_eq!(remaining(u64::MAX, u64::MAX, at(10), 0), None);
        assert_eq!(remaining(5 * 1_000_000, 0, at(10), 0), Some(Duration::ZERO));
    }

    #[test]
    fn running_states() {
        assert!(is_running_state("activating"));
        assert!(is_running_state("active"));
        assert!(is_running_state("reloading"));
        assert!(!is_running_state("inactive"));
        assert!(!is_running_state("failed"));
        assert!(!is_running_state(""));
    }

    #[test]
    fn the_unit_names_match_the_systemd_timer() {
        assert_eq!(TIMER, "debian-update-check.timer");
        assert_eq!(SERVICE, "debian-update-check.service");
        let timer = include_str!("../../../packaging/2.0/systemd/debian-update-check.timer");
        assert!(timer.contains(SERVICE));
    }
}
