//! `tracing` integration (Cargo feature `tracing`).
//!
//! * [`layer()`] is a `tracing_subscriber` layer: every `WARN` and `ERROR` event of every crate goes
//!   into the RustGuard log (category `LIB`, event `lib.warn` / `lib.error`, scope = the event's
//!   target), at most 5 per minute per call site; a later record says how many were left out.
//!   `INFO`, `DEBUG` and `TRACE` are ignored. The fields are kept as data and redacted like
//!   everything else.
//! * RustGuard's own state changes (a feature switched off, held, reduced or on again) are also sent
//!   as `tracing` events with the target `norse_rustguard`, when the program has a subscriber. They
//!   never come back into the log through the layer.
//!
//! ```
//! use tracing_subscriber::layer::SubscriberExt;
//!
//! let subscriber = tracing_subscriber::registry().with(norse_rustguard::tracing::layer());
//! // tracing::subscriber::set_global_default(subscriber)?;
//! # let _ = subscriber;
//! ```
//!
//! The layer never filters what other layers see; it only picks warnings and errors for itself. A
//! program without any subscriber can install just this layer on a registry, so warnings of its
//! libraries no longer disappear.

use crate::guard::Guard;
use crate::json::Value;
use crate::libmsg::{self, RateLimit};
use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};
use tracing_core::field::{Field, Visit};
use tracing_core::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// The layer that writes warnings and errors of other crates into the RustGuard log. Made by
/// [`layer()`] or [`layer_for()`].
///
/// ```
/// use norse_rustguard::tracing::RustGuardLayer;
/// use tracing_subscriber::layer::SubscriberExt;
///
/// let layer: RustGuardLayer = norse_rustguard::tracing::layer();
/// let _subscriber = tracing_subscriber::registry().with(layer);
/// ```
pub struct RustGuardLayer {
    guard: Option<Guard>,
    limit: RateLimit,
}

impl fmt::Debug for RustGuardLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RustGuardLayer")
            .field("guard", &self.guard)
            .finish_non_exhaustive()
    }
}

/// A layer that writes to the process default guard ([`Guard::current`], looked up for each event,
/// so the layer may be installed before the guard is started: early records are kept and written
/// when it starts).
///
/// ```
/// use tracing_subscriber::layer::SubscriberExt;
///
/// let subscriber = tracing_subscriber::registry().with(norse_rustguard::tracing::layer());
/// tracing::subscriber::set_global_default(subscriber)?;
/// tracing::warn!("the cache folder is missing"); // goes into the RustGuard log
/// # Ok::<(), tracing::subscriber::SetGlobalDefaultError>(())
/// ```
pub fn layer() -> RustGuardLayer {
    RustGuardLayer {
        guard: None,
        limit: RateLimit::default(),
    }
}

/// A layer that writes to this guard (for example a detached one, or one in a test).
///
/// ```
/// use norse_rustguard::{GuardBuilder, LogConfig, recorder::read_records};
/// use tracing_subscriber::layer::SubscriberExt;
///
/// # let dir = std::env::temp_dir().join("rustguard-doc-layer-for");
/// let guard = GuardBuilder::new("demo").log(LogConfig::dir(&dir)).start_detached();
/// let subscriber = tracing_subscriber::registry().with(norse_rustguard::tracing::layer_for(&guard));
/// tracing::subscriber::with_default(subscriber, || {
///     tracing::error!(target: "db", "the connection was lost");
/// });
/// assert!(read_records(guard.log_path().unwrap())?.iter().any(|r| r.msg.contains("connection")));
/// # drop(guard); // writes what is still queued
/// # let _ = std::fs::remove_dir_all(&dir);
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn layer_for(guard: &Guard) -> RustGuardLayer {
    RustGuardLayer {
        guard: Some(guard.clone()),
        limit: RateLimit::default(),
    }
}

/// Collects the message and the fields of an event.
#[derive(Default)]
struct Fields {
    message: String,
    data: Vec<(String, Value)>,
}

impl Fields {
    fn put(&mut self, field: &Field, value: Value) {
        if self.data.len() < 32 {
            self.data.push((field.name().to_string(), value));
        }
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.put(field, Value::String(format!("{value:?}")));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.put(field, Value::String(value.to_string()));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, Value::Bool(value));
    }
}

impl<S: Subscriber> Layer<S> for RustGuardLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let error = match *meta.level() {
            Level::ERROR => true,
            Level::WARN => false,
            _ => return,
        };
        if libmsg::is_ours(meta.target()) {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut data = Value::object();
        for (k, v) in fields.data {
            data.insert(&k, v);
        }
        if let (Some(module), Some(line)) = (meta.module_path(), meta.line()) {
            data.insert("at", format!("{module}:{line}"));
        }
        let mut h = DefaultHasher::new();
        meta.callsite().hash(&mut h);
        let site = h.finish();
        let current;
        let guard = match &self.guard {
            Some(g) => g,
            None => {
                current = Guard::current();
                &current
            }
        };
        libmsg::write(
            guard,
            &self.limit,
            site,
            error,
            meta.target(),
            fields.message,
            data,
        );
    }
}

/// RustGuard's own state changes as `tracing` events (target `norse_rustguard`). Cheap when the
/// program has no subscriber: the call site is registered once and then answers "never".
pub(crate) mod emit {
    use tracing_core::callsite::DefaultCallsite;
    use tracing_core::field::Value;
    use tracing_core::{Event, Kind, Level, Metadata};

    const FIELDS: &[&str] = &["message", "feature", "state", "cause"];

    static INFO_CS: DefaultCallsite = DefaultCallsite::new(&INFO_META);
    static INFO_META: Metadata<'static> = tracing_core::metadata! {
        name: "feature state change",
        target: "norse_rustguard",
        level: Level::INFO,
        fields: FIELDS,
        callsite: &INFO_CS,
        kind: Kind::EVENT,
    };
    static WARN_CS: DefaultCallsite = DefaultCallsite::new(&WARN_META);
    static WARN_META: Metadata<'static> = tracing_core::metadata! {
        name: "feature state change",
        target: "norse_rustguard",
        level: Level::WARN,
        fields: FIELDS,
        callsite: &WARN_CS,
        kind: Kind::EVENT,
    };

    /// One event: `warn` for off, held and reduced; info for on again.
    pub(crate) fn state_change(warn: bool, feature: &str, state: &str, cause: &str, msg: &str) {
        let (cs, meta) = if warn {
            (&WARN_CS, &WARN_META)
        } else {
            (&INFO_CS, &INFO_META)
        };
        if cs.interest().is_never() || !tracing_core::dispatcher::get_default(|d| d.enabled(meta)) {
            return;
        }
        let fields = meta.fields();
        let (Some(f_msg), Some(f_feat), Some(f_state), Some(f_cause)) = (
            fields.field("message"),
            fields.field("feature"),
            fields.field("state"),
            fields.field("cause"),
        ) else {
            return;
        };
        let message = format_args!("{msg}");
        let values = [
            (&f_msg, Some(&message as &dyn Value)),
            (&f_feat, Some(&feature as &dyn Value)),
            (&f_state, Some(&state as &dyn Value)),
            (&f_cause, Some(&cause as &dyn Value)),
        ];
        Event::dispatch(meta, &fields.value_set(&values));
    }
}
