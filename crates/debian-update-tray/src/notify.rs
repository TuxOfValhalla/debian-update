//! Desktop notifications over `org.freedesktop.Notifications` (no `notify-send`).

use futures_core::Stream;
use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;
use zbus::Connection;
use zbus::zvariant::Value;

const DEST: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";

/// Application name sent to the notification server.
pub const APP_NAME: &str = "debian-update";

/// Desktop entry hint matching `debian-update-tray.desktop`.
pub const DESKTOP_ENTRY: &str = "debian-update-tray";

/// Key of the "Restart" action on the reboot notification.
pub const ACTION_RESTART: &str = "restart";

/// Synchronous key for updates / up to date / failed notices.
pub const SYNC_STATE: &str = "debian-update-state";

/// Synchronous key for reboot notices.
pub const SYNC_REBOOT: &str = "debian-update-reboot";

/// Synchronous key for bug report notices.
pub const SYNC_REPORT: &str = "debian-update-report";

/// One notification.
#[derive(Debug, Clone)]
pub struct Notification<'a> {
    /// Summary line.
    pub title: &'a str,
    /// Body text.
    pub body: &'a str,
    /// File path or icon name.
    pub icon: &'a str,
    /// Timeout in milliseconds.
    pub timeout_ms: i32,
    /// `x-canonical-private-synchronous` key.
    pub sync_key: &'a str,
    /// Notification ID to replace (`0` for none).
    pub replaces_id: u32,
    /// `(key, label)` actions.
    pub actions: Vec<(&'a str, &'a str)>,
    /// Transient flag.
    pub transient: bool,
}

/// Sends one notification and returns its server-assigned ID.
pub async fn send(conn: &Connection, n: &Notification<'_>) -> zbus::Result<u32> {
    let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
    hints.insert("desktop-entry", Value::from(DESKTOP_ENTRY));
    hints.insert("x-canonical-private-synchronous", Value::from(n.sync_key));
    if n.transient {
        hints.insert("transient", Value::from(true));
    }
    let actions: Vec<&str> = n.actions.iter().flat_map(|(k, l)| [*k, *l]).collect();
    let args = (
        APP_NAME,
        n.replaces_id,
        n.icon,
        n.title,
        n.body,
        actions,
        hints,
        n.timeout_ms,
    );
    let call = conn.call_method(Some(DEST), PATH, Some(DEST), "Notify", &args);
    let reply = tokio::time::timeout(Duration::from_secs(3), call)
        .await
        .unwrap_or_else(|_| {
            Err(zbus::Error::Failure(
                "no answer from the notification server".to_owned(),
            ))
        })?;
    reply.body().deserialize::<u32>()
}

/// Asks the server to close notification `id`.
pub async fn close(conn: &Connection, id: u32) -> zbus::Result<()> {
    let body = (id,);
    let call = conn.call_method(Some(DEST), PATH, Some(DEST), "CloseNotification", &body);
    tokio::time::timeout(Duration::from_secs(3), call)
        .await
        .unwrap_or_else(|_| {
            Err(zbus::Error::Failure(
                "no answer from the notification server".to_owned(),
            ))
        })
        .map(|_| ())
}

/// Waits for `ActionInvoked` signals and invokes `on_action(id, key)`.
pub async fn watch_actions(conn: Connection, on_action: impl Fn(u32, &str)) {
    let Ok(proxy) = zbus::Proxy::new(&conn, DEST, PATH, DEST).await else {
        return;
    };
    let Ok(mut stream) = proxy.receive_signal("ActionInvoked").await else {
        return;
    };
    while let Some(msg) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await {
        if let Ok((id, key)) = msg.body().deserialize::<(u32, String)>() {
            on_action(id, &key);
        }
    }
}

/// Notification icon argument: file path when on disk, else theme name.
pub fn icon_arg(file: Option<&Path>) -> String {
    file.map_or_else(
        || "debian-update".to_owned(),
        |p| p.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_argument_prefers_file_else_theme_name() {
        assert_eq!(
            icon_arg(Some(Path::new("/usr/share/x.png"))),
            "/usr/share/x.png"
        );
        assert_eq!(icon_arg(None), "debian-update");
    }

    #[test]
    fn stable_notification_constants() {
        assert_eq!(APP_NAME, "debian-update");
        assert_eq!(DESKTOP_ENTRY, "debian-update-tray");
        assert_eq!(ACTION_RESTART, "restart");
    }
}
