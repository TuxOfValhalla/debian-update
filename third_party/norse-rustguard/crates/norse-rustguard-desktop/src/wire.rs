//! A minimal Wayland client: it sends `wl_display.get_registry` and `wl_display.sync`, then reads
//! `wl_registry.global` events until the sync callback says `done`. Nothing else: no file
//! descriptors are sent or received, no other object is bound.
//!
//! Wire format (the Wayland protocol, host byte order): every message starts with the object id
//! (`u32`), then one `u32` holding the message size in bytes (upper 16 bits, header included, a
//! multiple of 4) and the opcode (lower 16 bits). A string is a `u32` length (with the closing NUL,
//! 0 = no string), the bytes and the NUL, padded to 4 bytes.

use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

/// Object ids: the display always exists; the registry and the callback are the ids this client
/// creates with its two requests.
pub(crate) const DISPLAY: u32 = 1;
pub(crate) const REGISTRY: u32 = 2;
pub(crate) const CALLBACK: u32 = 3;

/// The largest message a Wayland peer may send (the limit of libwayland).
pub(crate) const MAX_MESSAGE: usize = 4096;
/// At most this many globals are kept; more are counted and left out.
pub(crate) const MAX_GLOBALS: usize = 512;
/// At most this much is read from the compositor.
pub(crate) const MAX_BYTES: usize = 256 * 1024;
/// Interface names longer than this are left out (real ones are about 40 bytes).
pub(crate) const MAX_INTERFACE: usize = 64;

/// The two requests: `get_registry(new_id 2)` and `sync(new_id 3)`, 12 bytes each.
pub(crate) fn requests() -> [u8; 24] {
    let words: [u32; 6] = [
        DISPLAY,
        (12 << 16) | 1,
        REGISTRY,
        DISPLAY,
        12 << 16,
        CALLBACK,
    ];
    let mut out = [0u8; 24];
    for (chunk, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&w.to_ne_bytes());
    }
    out
}

/// What stopped the reading before (or instead of) `done`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Problem {
    /// The compositor sent `wl_display.error` (the code only; the text is never kept).
    DisplayError(u32),
    /// A message with an impossible size or a body shorter than its arguments.
    Malformed,
    /// More than [`MAX_GLOBALS`] globals: the list is cut.
    TooManyGlobals,
    /// More than [`MAX_BYTES`] bytes.
    TooMuchData,
    /// The connection ended before `done`.
    Closed,
    /// No `done` before the deadline.
    TimedOut,
    /// Reading or writing failed.
    Io(ErrorKind),
}

impl Problem {
    /// A few words for the `desktop.probe_problem` fact.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Problem::DisplayError(_) => "the compositor reported a protocol error",
            Problem::Malformed => "the compositor sent a malformed message",
            Problem::TooManyGlobals => "the compositor announced too many globals",
            Problem::TooMuchData => "the compositor sent too much data",
            Problem::Closed => "the compositor closed the connection early",
            Problem::TimedOut => "the compositor did not answer in time",
            Problem::Io(_) => "the connection to the compositor failed",
        }
    }
}

/// What was read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Registry {
    /// `(global name, interface, version)` in the order announced (removed ones are gone).
    pub(crate) globals: Vec<(u32, String, u32)>,
    /// `wl_callback.done` arrived: the list is complete.
    pub(crate) done: bool,
    pub(crate) problem: Option<Problem>,
    /// Events that were not understood (other objects, other opcodes, bad interface names).
    pub(crate) skipped: u32,
}

/// Turns bytes from the compositor into a [`Registry`]. Never panics, whatever the input.
#[derive(Default)]
pub(crate) struct Parser {
    buf: Vec<u8>,
    total: usize,
    pub(crate) out: Registry,
    finished: bool,
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    let bytes: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

/// A string argument at `at`: `Ok(Some(text))`, `Ok(None)` for a string that is not a usable
/// interface name, `Err(())` when the body is too short. Returns the offset after it.
fn string(b: &[u8], at: usize) -> Result<(Option<String>, usize), ()> {
    let len = word(b, at).ok_or(())? as usize;
    let start = at + 4;
    let padded = len.checked_add(3).ok_or(())? & !3;
    let end = start.checked_add(padded).ok_or(())?;
    if end > b.len() {
        return Err(());
    }
    if len == 0 {
        return Ok((None, end));
    }
    let raw = &b[start..start + len];
    let ok = raw.last() == Some(&0)
        && len - 1 <= MAX_INTERFACE
        && len > 1
        && raw[..len - 1]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_');
    let text = ok.then(|| String::from_utf8_lossy(&raw[..len - 1]).into_owned());
    Ok((text, end))
}

impl Parser {
    /// True once `done`, an error or a limit ended the reading.
    pub(crate) fn finished(&self) -> bool {
        self.finished
    }

    fn stop(&mut self, p: Problem) {
        self.out.problem.get_or_insert(p);
        self.finished = true;
    }

    /// Takes the next bytes. Complete messages are handled; a partial one waits for more bytes.
    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        if self.finished {
            return;
        }
        self.total = self.total.saturating_add(bytes.len());
        if self.total > MAX_BYTES {
            self.stop(Problem::TooMuchData);
            return;
        }
        self.buf.extend_from_slice(bytes);
        let mut pos = 0;
        while !self.finished {
            let rest = &self.buf[pos..];
            let (Some(obj), Some(sz_op)) = (word(rest, 0), word(rest, 4)) else {
                break;
            };
            let size = (sz_op >> 16) as usize;
            let opcode = sz_op & 0xffff;
            if size < 8 || !size.is_multiple_of(4) || size > MAX_MESSAGE {
                self.stop(Problem::Malformed);
                break;
            }
            if rest.len() < size {
                break;
            }
            let body = rest[8..size].to_vec();
            pos += size;
            self.message(obj, opcode, &body);
        }
        self.buf.drain(..pos.min(self.buf.len()));
    }

    fn message(&mut self, obj: u32, opcode: u32, body: &[u8]) {
        match (obj, opcode) {
            (DISPLAY, 0) => {
                // error(object_id, code, message): only the code is kept.
                let code = word(body, 4).unwrap_or(0);
                self.stop(Problem::DisplayError(code));
            }
            (DISPLAY, 1) => {} // delete_id
            (REGISTRY, 0) => {
                // global(name, interface, version)
                let Some(name) = word(body, 0) else {
                    return self.stop(Problem::Malformed);
                };
                let Ok((iface, after)) = string(body, 4) else {
                    return self.stop(Problem::Malformed);
                };
                let Some(version) = word(body, after) else {
                    return self.stop(Problem::Malformed);
                };
                match iface {
                    None => self.out.skipped += 1,
                    Some(_) if self.out.globals.len() >= MAX_GLOBALS => {
                        // Keep reading until `done`, but the list is cut.
                        self.out.problem.get_or_insert(Problem::TooManyGlobals);
                        self.out.skipped += 1;
                    }
                    Some(i) => {
                        self.out.globals.retain(|g| g.0 != name);
                        self.out.globals.push((name, i, version));
                    }
                }
            }
            (REGISTRY, 1) => {
                // global_remove(name)
                if let Some(name) = word(body, 0) {
                    self.out.globals.retain(|g| g.0 != name);
                }
            }
            (CALLBACK, 0) => {
                self.out.done = true;
                self.finished = true;
            }
            _ => self.out.skipped += 1,
        }
    }
}

/// Sends the two requests and reads until `done`, an error, the end of the connection, a limit or
/// the deadline.
pub(crate) fn roundtrip(mut s: impl Read + Write + Timeouts, deadline: Instant) -> Registry {
    let mut p = Parser::default();
    let left = |now: Instant| deadline.saturating_duration_since(now);
    if let Err(e) = s
        .set_write(left(Instant::now()).max(Duration::from_millis(1)))
        .and_then(|()| s.write_all(&requests()))
    {
        p.stop(io_problem(e.kind()));
        return p.out;
    }
    let mut chunk = [0u8; 4096];
    while !p.finished() {
        let wait = left(Instant::now());
        if wait.is_zero() {
            p.stop(Problem::TimedOut);
            break;
        }
        if let Err(e) = s.set_read(wait) {
            p.stop(io_problem(e.kind()));
            break;
        }
        match s.read(&mut chunk) {
            Ok(0) => p.stop(Problem::Closed),
            Ok(n) => p.feed(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => p.stop(io_problem(e.kind())),
        }
    }
    p.out
}

fn io_problem(kind: ErrorKind) -> Problem {
    match kind {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => Problem::TimedOut,
        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof => {
            Problem::Closed
        }
        k => Problem::Io(k),
    }
}

/// Read and write time limits (implemented by `UnixStream`; a test can use its own stream).
pub(crate) trait Timeouts {
    fn set_read(&self, d: Duration) -> std::io::Result<()>;
    fn set_write(&self, d: Duration) -> std::io::Result<()>;
}

impl Timeouts for std::os::unix::net::UnixStream {
    fn set_read(&self, d: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(d.max(Duration::from_millis(1))))
    }
    fn set_write(&self, d: Duration) -> std::io::Result<()> {
        self.set_write_timeout(Some(d.max(Duration::from_millis(1))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(obj: u32, opcode: u32, args: &[u8]) -> Vec<u8> {
        let size = 8 + args.len() as u32;
        let mut m = obj.to_ne_bytes().to_vec();
        m.extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
        m.extend_from_slice(args);
        m
    }

    fn global(name: u32, iface: &str, version: u32) -> Vec<u8> {
        let mut a = name.to_ne_bytes().to_vec();
        let len = iface.len() as u32 + 1;
        a.extend_from_slice(&len.to_ne_bytes());
        a.extend_from_slice(iface.as_bytes());
        a.push(0);
        while !a.len().is_multiple_of(4) {
            a.push(0);
        }
        a.extend_from_slice(&version.to_ne_bytes());
        msg(REGISTRY, 0, &a)
    }

    fn done() -> Vec<u8> {
        msg(CALLBACK, 0, &7u32.to_ne_bytes())
    }

    #[test]
    fn the_requests_are_get_registry_and_sync() {
        let r = requests();
        let w: Vec<u32> = r
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_ne_bytes(*c))
            .collect();
        assert_eq!(w, [1, (12 << 16) | 1, 2, 1, 12 << 16, 3]);
    }

    #[test]
    fn globals_are_read_until_done_also_byte_by_byte() {
        let mut stream = Vec::new();
        stream.extend(global(1, "wl_compositor", 6));
        stream.extend(global(2, "xdg_wm_base", 7)); // 11 + 1 bytes: no padding
        stream.extend(global(3, "a", 1)); // 1 + 1 bytes: two bytes of padding
        stream.extend(global(4, "wl_output", u32::MAX));
        stream.extend(msg(REGISTRY, 1, &3u32.to_ne_bytes())); // global_remove(3)
        stream.extend(done());
        stream.extend(global(5, "after_done", 1)); // ignored
        for step in [1, 3, 4096] {
            let mut p = Parser::default();
            for c in stream.chunks(step) {
                p.feed(c);
            }
            assert!(p.out.done, "step {step}");
            let names: Vec<(&str, u32)> =
                p.out.globals.iter().map(|g| (g.1.as_str(), g.2)).collect();
            assert_eq!(
                names,
                [
                    ("wl_compositor", 6),
                    ("xdg_wm_base", 7),
                    ("wl_output", u32::MAX)
                ]
            );
            assert_eq!(p.out.problem, None);
        }
    }

    #[test]
    fn bad_input_ends_the_reading_without_a_panic() {
        let header = |obj: u32, size: u32| [obj.to_ne_bytes(), (size << 16).to_ne_bytes()].concat();
        let cases: Vec<(&str, Vec<u8>, Option<Problem>, bool)> = vec![
            (
                "size below the header",
                header(9, 4),
                Some(Problem::Malformed),
                false,
            ),
            (
                "size not a multiple of 4",
                header(1, 10),
                Some(Problem::Malformed),
                false,
            ),
            (
                "size over 4096",
                header(1, 4100),
                Some(Problem::Malformed),
                false,
            ),
            (
                "string longer than the body",
                msg(REGISTRY, 0, &[0, 0, 0, 0, 200, 0, 0, 0]),
                Some(Problem::Malformed),
                false,
            ),
            (
                "display error",
                msg(DISPLAY, 0, &[1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]),
                Some(Problem::DisplayError(3)),
                false,
            ),
            (
                "display error without arguments",
                msg(DISPLAY, 0, &[]),
                Some(Problem::DisplayError(0)),
                false,
            ),
            (
                "global without version",
                msg(REGISTRY, 0, &[1, 0, 0, 0, 2, 0, 0, 0, b'a', 0, 0, 0]),
                Some(Problem::Malformed),
                false,
            ),
            (
                "global without anything",
                msg(REGISTRY, 0, &[]),
                Some(Problem::Malformed),
                false,
            ),
        ];
        for (name, bytes, problem, done) in cases {
            let mut p = Parser::default();
            p.feed(&bytes);
            p.feed(&done_bytes());
            assert_eq!((p.out.problem, p.out.done), (problem, done), "{name}");
        }
    }

    fn done_bytes() -> Vec<u8> {
        done()
    }

    #[test]
    fn unusable_names_and_other_objects_are_skipped() {
        let mut stream = Vec::new();
        stream.extend(msg(7, 0, &[1, 2, 3, 4])); // an object the client never made
        stream.extend(msg(REGISTRY, 9, &[])); // an opcode the registry does not have
        stream.extend(msg(CALLBACK, 1, &[])); // likewise
        stream.extend(global(1, "has space", 1));
        stream.extend(global(2, "slash/name", 1));
        stream.extend(global(3, &"x".repeat(65), 1));
        stream.extend(global(4, "wl_shm", 2));
        // A null string (length 0).
        let mut null = 5u32.to_ne_bytes().to_vec();
        null.extend_from_slice(&0u32.to_ne_bytes());
        null.extend_from_slice(&1u32.to_ne_bytes());
        stream.extend(msg(REGISTRY, 0, &null));
        // A string without its closing NUL.
        let mut no_nul = 6u32.to_ne_bytes().to_vec();
        no_nul.extend_from_slice(&4u32.to_ne_bytes());
        no_nul.extend_from_slice(b"abcd");
        no_nul.extend_from_slice(&1u32.to_ne_bytes());
        stream.extend(msg(REGISTRY, 0, &no_nul));
        stream.extend(done());
        let mut p = Parser::default();
        p.feed(&stream);
        assert!(p.out.done);
        assert_eq!(p.out.globals, [(4, "wl_shm".to_string(), 2)]);
        assert_eq!(p.out.skipped, 8);
        assert_eq!(p.out.problem, None);
    }

    #[test]
    fn limits_cut_the_list_and_the_bytes() {
        let mut p = Parser::default();
        for n in 0..(MAX_GLOBALS as u32 + 10) {
            p.feed(&global(n, &format!("iface_{n}"), 1));
        }
        p.feed(&done());
        assert!(p.out.done);
        assert_eq!(p.out.globals.len(), MAX_GLOBALS);
        assert_eq!(p.out.problem, Some(Problem::TooManyGlobals));

        let mut p = Parser::default();
        let one = global(1, "wl_seat", 9);
        let mut sent = 0;
        while !p.finished() && sent <= MAX_BYTES + one.len() {
            p.feed(&one);
            sent += one.len();
        }
        assert_eq!(p.out.problem, Some(Problem::TooMuchData));
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..2000 {
            let len = (next() % 300) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            // Now and then a plausible header, so the parser gets past the size check.
            if len >= 8 && next() % 2 == 0 {
                let obj = (next() % 4) as u32;
                let size = ((next() % 64) as u32 + 2) * 4;
                bytes[..4].copy_from_slice(&obj.to_ne_bytes());
                bytes[4..8].copy_from_slice(&((size << 16) | (next() % 3) as u32).to_ne_bytes());
            }
            let mut p = Parser::default();
            for c in bytes.chunks((next() % 17 + 1) as usize) {
                p.feed(c);
            }
            assert!(p.out.globals.len() <= MAX_GLOBALS);
        }
    }
}
