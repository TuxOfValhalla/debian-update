//! **Spike grade (S4, D88 builds on it).** The other end of debconf's passthrough frontend:
//! `DEBIAN_FRONTEND=passthrough DEBCONF_PIPE=<socket>` makes every debconf process of a run
//! (`dpkg-preconfigure --apt` before the unpack, the maintainer scripts after it) connect to our
//! Unix socket and send its questions there instead of drawing them on a terminal.
//!
//! The protocol, from `/usr/share/perl5/Debconf/FrontEnd/Passthrough.pm` (debconf 1.5.92 in sid):
//! debconf writes one command per line and waits for one reply line, `<code> <text>`
//! (`0` is success). For each question it shows, `go` sends
//!
//! ```text
//! DATA <tag> type <type>
//! DATA <tag> description <short text, translated; newlines as \n>
//! DATA <tag> extended_description <long text, translated>     (when there is one)
//! DATA <tag> choices <choices as shown, ", "-separated>        (select, multiselect)
//! SET <tag> <value as shown>                                  (when there is one)
//! SUBST <tag> <variable> <value>                              (per variable)
//! INPUT <priority> <tag>
//! ```
//!
//! then `GO`, then `GET <tag>` per question; the reply `0 <value>` becomes the answer (debconf
//! itself turns a translated choice back into the C choice, `translate_to_C`). Questions below
//! `debconf/priority` never get here: debconf filters them first. Also `CAPB`, `TITLE`,
//! `SETTITLE`, `PROGRESS` and `STOP` come; they need only `0`.
//!
//! [`Session`] turns `INPUT` into [`Question::Debconf`] events and asks an [`Answerer`] (the
//! window, later through the helper). With nobody to ask ([`NoClient`]) or an answer that is not
//! valid for the question, the question's default is used and [`Answer::Default`] is logged.
//! Passwords never reach an event: the answer is masked.

use crate::progress::{
    Answer, DebconfKind, DebconfPriority, DebconfQuestion, Event, Question, Sink,
};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

/// What a password answer looks like in an event.
pub const MASK: &str = "********";

/// One command line from debconf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `CAPB [capabilities...]`.
    Capb(String),
    /// `TITLE <text>`.
    Title(String),
    /// `SETTITLE <tag>`.
    SetTitle(String),
    /// `DATA <tag> <item> <value>`.
    Data {
        /// The question.
        tag: String,
        /// `type`, `description`, `extended_description`, `choices`.
        item: String,
        /// The value, with `\n` turned back into line breaks.
        value: String,
    },
    /// `SET <tag> <value>`: the value as shown (the default or the current answer).
    Set {
        /// The question.
        tag: String,
        /// The value.
        value: String,
    },
    /// `SUBST <tag> <variable> <value>` (already filled into the texts).
    Subst {
        /// The question.
        tag: String,
    },
    /// `INPUT <priority> <tag>`.
    Input {
        /// The priority (`None` when debconf sent a word this version does not know).
        priority: Option<DebconfPriority>,
        /// The question.
        tag: String,
    },
    /// `GO`: show the questions given since the last `GO`.
    Go,
    /// `GET <tag>`: the answer.
    Get(String),
    /// `PROGRESS ...` (a progress bar: shown as nothing in the spike).
    Progress,
    /// `STOP`.
    Stop,
    /// Anything else.
    Unknown(String),
}

/// `\n` (backslash, n) back to a line break, as `Passthrough.pm` escaped it.
fn unescape(s: &str) -> String {
    s.replace("\\n", "\n")
}

impl Command {
    /// Reads one line (without its line break).
    pub fn parse(line: &str) -> Command {
        let line = line.trim_end_matches(['\n', '\r']);
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        let mut words = rest.splitn(3, ' ');
        match cmd {
            "CAPB" => Command::Capb(rest.to_owned()),
            "TITLE" => Command::Title(rest.to_owned()),
            "SETTITLE" => Command::SetTitle(rest.to_owned()),
            "DATA" => match (words.next(), words.next()) {
                (Some(tag), Some(item)) => Command::Data {
                    tag: tag.to_owned(),
                    item: item.to_owned(),
                    value: unescape(words.next().unwrap_or("")),
                },
                _ => Command::Unknown(line.to_owned()),
            },
            "SET" => match rest.split_once(' ') {
                Some((tag, value)) => Command::Set {
                    tag: tag.to_owned(),
                    value: value.to_owned(),
                },
                None if !rest.is_empty() => Command::Set {
                    tag: rest.to_owned(),
                    value: String::new(),
                },
                None => Command::Unknown(line.to_owned()),
            },
            "SUBST" => match words.next() {
                Some(tag) if !tag.is_empty() => Command::Subst {
                    tag: tag.to_owned(),
                },
                _ => Command::Unknown(line.to_owned()),
            },
            "INPUT" => match (words.next(), words.next()) {
                (Some(p), Some(tag)) => Command::Input {
                    priority: DebconfPriority::parse(p),
                    tag: tag.to_owned(),
                },
                _ => Command::Unknown(line.to_owned()),
            },
            "GO" => Command::Go,
            "GET" if !rest.is_empty() => Command::Get(rest.to_owned()),
            "PROGRESS" => Command::Progress,
            "STOP" => Command::Stop,
            _ => Command::Unknown(line.to_owned()),
        }
    }
}

/// debconf's `choices_split`: items are separated by `,` and white space; `\,` and `\ ` are a
/// literal comma and space inside an item.
pub fn split_choices(choices: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut item = String::new();
    let mut chars = choices.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some(',' | ' ')) => {
                if let Some(n) = chars.next() {
                    item.push(n);
                }
            }
            ',' if chars.peek().is_some_and(|n| n.is_whitespace()) => {
                while chars.peek().is_some_and(|n| n.is_whitespace()) {
                    chars.next();
                }
                items.push(std::mem::take(&mut item));
            }
            _ => item.push(c),
        }
    }
    if !item.is_empty() || !items.is_empty() {
        items.push(item);
    }
    items
}

/// Gives the answer to a debconf question, or `None` when nobody is there.
pub trait Answerer {
    /// The answer: for `select` one of `q.choices`, for `multiselect` some of them joined by `, `,
    /// for `boolean` `true` or `false`.
    fn answer(&mut self, q: &DebconfQuestion) -> Option<String>;
}

/// Nobody is connected: every question gets its default.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoClient;

impl Answerer for NoClient {
    fn answer(&mut self, _q: &DebconfQuestion) -> Option<String> {
        None
    }
}

/// Fixed answers by template name (tests and the drill's stand-in for a window).
#[derive(Clone, Debug, Default)]
pub struct Scripted(pub HashMap<String, String>);

impl Answerer for Scripted {
    fn answer(&mut self, q: &DebconfQuestion) -> Option<String> {
        self.0.get(&q.template).cloned()
    }
}

/// True when `value` is a valid answer to `q`.
pub fn valid(q: &DebconfQuestion, value: &str) -> bool {
    if value.contains('\n') {
        return false;
    }
    match q.kind {
        DebconfKind::Select => q.choices.iter().any(|c| c == value),
        DebconfKind::Multiselect => {
            value.is_empty() || value.split(", ").all(|v| q.choices.iter().any(|c| c == v))
        }
        DebconfKind::Boolean => value == "true" || value == "false",
        _ => true,
    }
}

#[derive(Clone, Debug, Default)]
struct Shown {
    kind: String,
    description: String,
    extended: String,
    choices: String,
    value: Option<String>,
}

/// One connection's state: what debconf described, which questions wait for `GO`, the answers.
pub struct Session<'a> {
    shown: HashMap<String, Shown>,
    inputs: Vec<(DebconfPriority, String)>,
    answers: HashMap<String, String>,
    answerer: &'a mut dyn Answerer,
    sink: &'a mut dyn Sink,
    stopped: bool,
}

impl<'a> Session<'a> {
    /// A session that asks `answerer` and reports to `sink`.
    pub fn new(answerer: &'a mut dyn Answerer, sink: &'a mut dyn Sink) -> Session<'a> {
        Session {
            shown: HashMap::new(),
            inputs: Vec::new(),
            answers: HashMap::new(),
            answerer,
            sink,
            stopped: false,
        }
    }

    /// True after `STOP`.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    fn question(&self, priority: DebconfPriority, tag: &str) -> DebconfQuestion {
        let s = self.shown.get(tag).cloned().unwrap_or_default();
        DebconfQuestion {
            template: tag.to_owned(),
            kind: DebconfKind::from_type(&s.kind),
            priority,
            description: s.description,
            extended: s.extended,
            choices: split_choices(&s.choices),
            default: s.value.filter(|v| !v.is_empty()),
        }
    }

    fn go(&mut self) {
        for (priority, tag) in std::mem::take(&mut self.inputs) {
            let q = self.question(priority, &tag);
            let event_q = Question::Debconf(Box::new(q.clone()));
            self.sink.event(&Event::QuestionAsked(event_q.clone()));
            let given = self.answerer.answer(&q).filter(|v| valid(&q, v));
            let answer = match &given {
                Some(_) if q.kind == DebconfKind::Password => Answer::Value(MASK.to_owned()),
                Some(v) => Answer::Value(v.clone()),
                None => Answer::Default,
            };
            if let Some(v) = given.or(q.default) {
                self.answers.insert(tag, v);
            }
            self.sink.event(&Event::QuestionAnswered {
                question: event_q,
                answer,
            });
        }
    }

    /// The reply line (without the line break) to one command line.
    pub fn reply(&mut self, line: &str) -> String {
        match Command::parse(line) {
            Command::Data { tag, item, value } => {
                let s = self.shown.entry(tag).or_default();
                match item.as_str() {
                    "type" => s.kind = value,
                    "description" => s.description = value,
                    "extended_description" => s.extended = value,
                    "choices" => s.choices = value,
                    _ => {}
                }
                "0 ok".into()
            }
            Command::Set { tag, value } => {
                self.shown.entry(tag).or_default().value = Some(value);
                "0 ok".into()
            }
            Command::Input { priority, tag } => {
                self.inputs
                    .push((priority.unwrap_or(DebconfPriority::High), tag));
                "0 ok".into()
            }
            Command::Go => {
                self.go();
                "0 ok".into()
            }
            Command::Get(tag) => match self
                .answers
                .get(&tag)
                .or_else(|| self.shown.get(&tag).and_then(|s| s.value.as_ref()))
            {
                Some(v) => format!("0 {v}"),
                None => "10 no value".into(),
            },
            Command::Capb(_) => "0".into(),
            Command::Stop => {
                self.stopped = true;
                "0 ok".into()
            }
            Command::Title(_)
            | Command::SetTitle(_)
            | Command::Subst { .. }
            | Command::Progress
            | Command::Unknown(_) => "0 ok".into(),
        }
    }
}

/// Serves one debconf connection until it closes. `transcript`, when given, gets every command
/// (`C: ...`) and reply (`R: ...`), for the drill.
pub fn serve(
    reader: impl BufRead,
    mut writer: impl Write,
    answerer: &mut dyn Answerer,
    sink: &mut dyn Sink,
    mut transcript: Option<&mut dyn Write>,
) -> io::Result<()> {
    let mut session = Session::new(answerer, sink);
    for line in reader.lines() {
        let line = line?;
        let reply = session.reply(&line);
        if let Some(t) = transcript.as_mut() {
            writeln!(t, "C: {line}")?;
            writeln!(t, "R: {reply}")?;
        }
        writeln!(writer, "{reply}")?;
        writer.flush()?;
    }
    Ok(())
}

/// The socket for `DEBCONF_PIPE`: a stale socket at `path` is removed, the new one is 0600 (only
/// root, who runs apt, may connect).
pub fn listen(path: &Path) -> io::Result<UnixListener> {
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

/// Serves one accepted connection (see [`serve`]).
pub fn serve_stream(
    stream: UnixStream,
    answerer: &mut dyn Answerer,
    sink: &mut dyn Sink,
    transcript: Option<&mut dyn Write>,
) -> io::Result<()> {
    let reader = BufReader::new(stream.try_clone()?);
    serve(reader, stream, answerer, sink, transcript)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::RecordingSink;
    use crate::testkit::TempDir;

    /// What `Passthrough.pm`'s `go` sends for one `select` and one `boolean` (the drill's dctest
    /// templates), then the two `GET`s.
    const GO: &[&str] = &[
        "CAPB backup",
        "DATA dctest/colour type select",
        "DATA dctest/colour description Which colour should dctest use?",
        "DATA dctest/colour extended_description dctest is a test package.\\nIt asks two questions.",
        "DATA dctest/colour choices red, green, blue\\, dark",
        "SET dctest/colour green",
        "INPUT high dctest/colour",
        "DATA dctest/enable type boolean",
        "DATA dctest/enable description Enable dctest?",
        "SET dctest/enable true",
        "INPUT critical dctest/enable",
        "GO",
        "GET dctest/colour",
        "GET dctest/enable",
        "STOP",
    ];

    fn run(answerer: &mut dyn Answerer) -> (Vec<String>, RecordingSink) {
        let mut sink = RecordingSink::new();
        let mut s = Session::new(answerer, &mut sink);
        let replies = GO.iter().map(|l| s.reply(l)).collect();
        assert!(s.stopped());
        (replies, sink)
    }

    #[test]
    fn commands_are_read_as_passthrough_writes_them() {
        assert_eq!(
            Command::parse("DATA a/b description Line one\\nLine two"),
            Command::Data {
                tag: "a/b".into(),
                item: "description".into(),
                value: "Line one\nLine two".into()
            }
        );
        assert_eq!(
            Command::parse("SET a/b value with spaces"),
            Command::Set {
                tag: "a/b".into(),
                value: "value with spaces".into()
            }
        );
        assert_eq!(
            Command::parse("INPUT urgent a/b"),
            Command::Input {
                priority: None,
                tag: "a/b".into()
            }
        );
        assert_eq!(Command::parse("GO\n"), Command::Go);
        assert_eq!(Command::parse("GET"), Command::Unknown("GET".into()));
        assert_eq!(
            Command::parse("X_LOADTEMPLATEFILE f"),
            Command::Unknown("X_LOADTEMPLATEFILE f".into())
        );
    }

    #[test]
    fn choices_split_like_debconf() {
        assert_eq!(split_choices("red, green, blue"), ["red", "green", "blue"]);
        assert_eq!(split_choices("a\\, b, c\\ d"), ["a, b", "c d"]);
        assert_eq!(split_choices("one"), ["one"]);
        assert!(split_choices("").is_empty());
        // A comma without white space after it belongs to the item.
        assert_eq!(split_choices("1,5, 2"), ["1,5", "2"]);
    }

    #[test]
    fn a_client_answers_and_the_answers_go_back_to_debconf() {
        let mut a = Scripted(HashMap::from([
            ("dctest/colour".to_owned(), "blue, dark".to_owned()),
            ("dctest/enable".to_owned(), "false".to_owned()),
        ]));
        let (replies, sink) = run(&mut a);
        assert_eq!(replies[0], "0");
        assert_eq!(replies[12], "0 blue, dark");
        assert_eq!(replies[13], "0 false");
        let asked: Vec<&DebconfQuestion> = sink
            .events
            .iter()
            .filter_map(|e| match e {
                Event::QuestionAsked(Question::Debconf(q)) => Some(q.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(asked.len(), 2);
        assert_eq!(
            asked[0],
            &DebconfQuestion {
                template: "dctest/colour".into(),
                kind: DebconfKind::Select,
                priority: DebconfPriority::High,
                description: "Which colour should dctest use?".into(),
                extended: "dctest is a test package.\nIt asks two questions.".into(),
                choices: vec!["red".into(), "green".into(), "blue, dark".into()],
                default: Some("green".into()),
            }
        );
        assert_eq!(asked[1].kind, DebconfKind::Boolean);
        assert_eq!(asked[1].priority, DebconfPriority::Critical);
        assert!(sink.events.contains(&Event::QuestionAnswered {
            question: Question::Debconf(Box::new(asked[1].clone())),
            answer: Answer::Value("false".into())
        }));
    }

    #[test]
    fn without_a_client_the_default_is_used_and_said() {
        let (replies, sink) = run(&mut NoClient);
        assert_eq!(replies[12], "0 green");
        assert_eq!(replies[13], "0 true");
        let defaults = sink
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    Event::QuestionAnswered {
                        answer: Answer::Default,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(defaults, 2);
    }

    #[test]
    fn an_answer_that_does_not_fit_gets_the_default() {
        let mut a = Scripted(HashMap::from([
            ("dctest/colour".to_owned(), "purple".to_owned()),
            ("dctest/enable".to_owned(), "yes".to_owned()),
        ]));
        let (replies, _) = run(&mut a);
        assert_eq!(replies[12], "0 green");
        assert_eq!(replies[13], "0 true");
    }

    #[test]
    fn a_password_never_reaches_an_event() {
        let mut a = Scripted(HashMap::from([("p/pw".to_owned(), "hunter2".to_owned())]));
        let mut sink = RecordingSink::new();
        let mut s = Session::new(&mut a, &mut sink);
        for l in ["DATA p/pw type password", "INPUT high p/pw", "GO"] {
            s.reply(l);
        }
        assert_eq!(s.reply("GET p/pw"), "0 hunter2");
        assert_eq!(s.reply("GET p/none"), "10 no value");
        let line: String = sink.events.iter().map(crate::jsonl::to_line).collect();
        assert!(!line.contains("hunter2"), "{line}");
        assert!(line.contains(MASK));
    }

    /// The real protocol of the S4 drill (debconf 1.5.92 in sid, fixture set
    /// sid-container-statusfd-20261121): every recorded command gets the recorded reply, and the
    /// events are the ones the drill's endpoint printed.
    #[test]
    fn the_captured_passthrough_sessions_replay_exactly() {
        use crate::testkit::fixtures::{Fixture, SID_CONTAINER_STATUSFD, status_lines};
        let answers = |pairs: &[(&str, &str)]| {
            Scripted(
                pairs
                    .iter()
                    .map(|(t, v)| ((*t).to_owned(), (*v).to_owned()))
                    .collect(),
            )
        };
        for (scenario, mut answerer) in [
            (
                "client",
                answers(&[("dctest/colour", "blue"), ("dctest/enable", "false")]),
            ),
            ("noclient", answers(&[])),
            (
                "nb",
                answers(&[("dctest/colour", "blå"), ("dctest/enable", "false")]),
            ),
            (
                "nbascii",
                answers(&[("dctest/colour", "blå"), ("dctest/enable", "false")]),
            ),
        ] {
            let transcript =
                status_lines(&format!("s4_{scenario}_transcript")).expect("transcript");
            assert_eq!(
                Fixture::load(SID_CONTAINER_STATUSFD, &format!("s4_{scenario}_transcript"))
                    .expect("rc")
                    .code,
                0
            );
            let mut sink = RecordingSink::new();
            // One session per connection, as the endpoint serves them.
            let mut connections: Vec<Vec<&str>> = Vec::new();
            for line in &transcript {
                if line.starts_with("== connection") {
                    connections.push(Vec::new());
                } else if let Some(c) = connections.last_mut() {
                    c.push(line);
                }
            }
            assert_eq!(
                connections.len(),
                2,
                "{scenario}: dpkg-preconfigure, then the postinst"
            );
            for lines in &connections {
                let mut s = Session::new(&mut answerer, &mut sink);
                let mut pending: Option<String> = None;
                for line in lines {
                    if let Some(c) = line.strip_prefix("C: ") {
                        pending = Some(s.reply(c));
                    } else if let Some(r) = line.strip_prefix("R: ") {
                        assert_eq!(pending.take().as_deref(), Some(r), "{scenario}: {line}");
                    }
                }
            }
            let recorded: Vec<Event> = status_lines(&format!("s4_{scenario}_events"))
                .expect("events")
                .iter()
                .map(|l| crate::jsonl::from_line(l).expect("event line"))
                .collect();
            assert_eq!(sink.events, recorded, "{scenario}");
            assert_eq!(recorded.len(), 4, "{scenario}: two questions, two answers");
        }
    }

    #[test]
    fn the_socket_serves_one_connection_after_another() {
        let dir = TempDir::new("debconf").expect("tempdir");
        let path = dir.path().join("debconf.sock");
        let listener = listen(&path).expect("listen");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let client = std::thread::spawn({
            let path = path.clone();
            move || -> io::Result<Vec<String>> {
                let mut out = Vec::new();
                for _ in 0..2 {
                    let mut s = UnixStream::connect(&path)?;
                    let mut r = BufReader::new(s.try_clone()?);
                    for l in GO {
                        writeln!(s, "{l}")?;
                        let mut reply = String::new();
                        r.read_line(&mut reply)?;
                        out.push(reply.trim_end().to_owned());
                    }
                }
                Ok(out)
            }
        });
        let mut sink = RecordingSink::new();
        let mut transcript = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().expect("accept");
            serve_stream(stream, &mut NoClient, &mut sink, Some(&mut transcript)).expect("serve");
        }
        let replies = client.join().expect("join").expect("client");
        assert_eq!(replies.len(), GO.len() * 2);
        assert_eq!(replies[12], "0 green");
        let t = String::from_utf8(transcript).expect("utf-8");
        assert!(t.contains("C: GET dctest/enable\nR: 0 true\n"), "{t}");
        // A second listen replaces the stale socket; a regular file is never removed.
        drop(listener);
        listen(&path).expect("again");
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x").expect("write");
        assert!(listen(&file).is_err());
        assert!(file.exists());
    }
}
