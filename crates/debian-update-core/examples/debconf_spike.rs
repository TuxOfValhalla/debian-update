//! Spike S4 (D88): debconf's passthrough frontend talking to `debian_update_core::debconf`.
//!
//! Listens on a Unix socket for `DEBCONF_PIPE`, serves one debconf connection after another, and
//! prints every progress event as a JSON line on stdout (`debian_update_core::jsonl`). Answers
//! come from `--answer <template>=<value>` (a stand-in for the window); without one, the
//! question's default is used and said on stderr. Run by `tools/drills/debconf-passthrough.sh` in a
//! throwaway container, as root.
//!
//! Usage: debconf_spike --socket PATH [--answer TEMPLATE=VALUE]... [--transcript FILE]
//!        [--connections N]

use debian_update_core::debconf::{self, Answerer, NoClient, Scripted};
use debian_update_core::jsonl::JsonLines;
use debian_update_core::progress::{Answer, Event, Question, Sink};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Prints the events and says on stderr when a default was used for the user.
struct Report(JsonLines<std::io::Stdout>);

impl Sink for Report {
    fn event(&mut self, event: &Event) {
        self.0.event(event);
        if let Event::QuestionAnswered {
            question: Question::Debconf(q),
            answer: Answer::Default,
        } = event
        {
            eprintln!(
                "debconf_spike: nobody answered {}: the default ({}) was used",
                q.template,
                q.default.as_deref().unwrap_or("none")
            );
        }
    }
}

fn main() -> ExitCode {
    let mut socket = None;
    let mut answers = HashMap::new();
    let mut transcript = None;
    let mut connections: Option<u32> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let value = args.next();
        match (a.as_str(), value) {
            ("--socket", Some(v)) => socket = Some(PathBuf::from(v)),
            ("--answer", Some(v)) => match v.split_once('=') {
                Some((t, val)) => {
                    answers.insert(t.to_owned(), val.to_owned());
                }
                None => return usage(&format!("--answer {v}: TEMPLATE=VALUE")),
            },
            ("--transcript", Some(v)) => transcript = Some(PathBuf::from(v)),
            ("--connections", Some(v)) => match v.parse() {
                Ok(n) => connections = Some(n),
                Err(_) => return usage(&format!("--connections {v}")),
            },
            (other, _) => return usage(other),
        }
    }
    let Some(socket) = socket else {
        return usage("--socket is missing");
    };
    let listener = match debconf::listen(&socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("debconf_spike: {}: {e}", socket.display());
            return ExitCode::FAILURE;
        }
    };
    let mut log: Option<std::fs::File> = match transcript.as_ref().map(std::fs::File::create) {
        None => None,
        Some(Ok(f)) => Some(f),
        Some(Err(e)) => {
            eprintln!("debconf_spike: transcript: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut scripted = Scripted(answers);
    let mut none = NoClient;
    let answerer: &mut dyn Answerer = if scripted.0.is_empty() {
        &mut none
    } else {
        &mut scripted
    };
    let mut sink = Report(JsonLines(std::io::stdout()));
    let mut served = 0u32;
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("debconf_spike: accept: {e}");
                continue;
            }
        };
        if let Some(f) = log.as_mut() {
            let _ = writeln!(f, "== connection {}", served + 1);
        }
        let t = log.as_mut().map(|f| f as &mut dyn Write);
        if let Err(e) = debconf::serve_stream(stream, answerer, &mut sink, t) {
            eprintln!("debconf_spike: connection: {e}");
        }
        served += 1;
        if connections.is_some_and(|n| served >= n) {
            break;
        }
    }
    ExitCode::SUCCESS
}

fn usage(what: &str) -> ExitCode {
    eprintln!(
        "debconf_spike: {what}\nusage: debconf_spike --socket PATH [--answer TEMPLATE=VALUE]... [--transcript FILE] [--connections N]"
    );
    ExitCode::from(2)
}
