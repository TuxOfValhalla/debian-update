//! Integration tests for the read-only CLI subcommands (`mcp`, `doctor`, `sources`, `held`,
//! `conffiles`, `status`, `repair-check`, `plan`, `tweaks`, `appimages`, `nvidia`, `amd`,
//! `sysadmin`, `boot-check`, `bootloader`) and CLI dispatch in `debian-update`.

use debian_update_cli::subcmd::{Command, run_diagnostic_with, run_diagnostic_with_home};
use debian_update_core::limine;
use debian_update_core::runner::Output;
use debian_update_core::sysroot::SysRoot;
use debian_update_core::testkit::{FakeRunner, TempDir};
use debian_update_core::tweaks::{self, TweakId};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command as ProcCommand, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_debian-update");

// ---------------------------------------------------------------------------
// Minimal strict RFC 8259 JSON parser (zero extra dependencies, zero unwrap)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    fn as_obj(&self) -> Option<&BTreeMap<String, JVal>> {
        match self {
            JVal::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(a) => Some(a),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JVal> {
        self.as_obj()?.get(key)
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected EOF".into());
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JVal::Str),
            b't' => self.expect_lit(b"true").map(|()| JVal::Bool(true)),
            b'f' => self.expect_lit(b"false").map(|()| JVal::Bool(false)),
            b'n' => self.expect_lit(b"null").map(|()| JVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte {other:?} at {}", self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JVal, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JVal::Obj(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JVal, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JVal::Arr(arr));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.src.get(self.pos) else {
                        return Err("unterminated escape".into());
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.src.len() {
                                return Err("truncated \\u escape".into());
                            }
                            let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
                                .map_err(|e| e.to_string())?;
                            let code = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid escape \\{}", other as char)),
                    }
                }
                0x00..=0x1F => return Err(format!("unescaped control byte {b:#x}")),
                _ => {
                    let rest = std::str::from_utf8(&self.src[self.pos..])
                        .map_err(|e| format!("invalid utf-8: {e}"))?;
                    let ch = rest.chars().next().ok_or("eof")?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated string".into())
    }

    fn parse_number(&mut self) -> Result<JVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
            return Err(format!("invalid number at {}", self.pos));
        }
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("invalid fraction at {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("invalid exponent at {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos]).map_err(|e| e.to_string())?;
        Ok(JVal::Num(s.to_owned()))
    }
}

fn parse_json(input: &str) -> Result<JVal, String> {
    let mut p = Parser::new(input);
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err(format!("trailing bytes at {}", p.pos));
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// Integration tests spawning the real `debian-update` binary
// ---------------------------------------------------------------------------

#[test]
fn mcp_stdio_roundtrip_has_zero_stray_stdout() {
    let home = TempDir::new("mcp-bin-home").expect("tempdir");

    let mut child = ProcCommand::new(BIN)
        .arg("mcp")
        .env("HOME", home.path())
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn debian-update mcp");

    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .expect("write initialize");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .expect("write initialized");
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#)
            .expect("write tools/list");
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":"p1","method":"ping"}}"#).expect("write ping");
        stdin.flush().expect("flush stdin");
    }

    let output = child.wait_with_output().expect("wait for mcp");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
    assert!(
        output.status.success(),
        "mcp exited with {:?}, stderr: {stderr}",
        output.status.code()
    );

    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected exactly 3 JSON-RPC response lines (zero stray stdout), got: {stdout:?}"
    );

    // 1. initialize
    let init = parse_json(lines[0]).expect("valid JSON for initialize");
    assert_eq!(init.get("jsonrpc").and_then(JVal::as_str), Some("2.0"));
    assert_eq!(init.get("id"), Some(&JVal::Num("1".into())));
    let init_res = init.get("result").expect("initialize result");
    assert_eq!(
        init_res.get("protocolVersion").and_then(JVal::as_str),
        Some("2024-11-05")
    );
    assert_eq!(
        init_res
            .get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(JVal::as_str),
        Some("norse-rustguard")
    );

    // 2. tools/list
    let list = parse_json(lines[1]).expect("valid JSON for tools/list");
    assert_eq!(list.get("jsonrpc").and_then(JVal::as_str), Some("2.0"));
    assert_eq!(list.get("id"), Some(&JVal::Num("2".into())));
    let tools = list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JVal::as_arr)
        .expect("tools array");
    assert_eq!(tools.len(), 12, "expected 12 read-only MCP tools");

    // 3. ping
    let ping = parse_json(lines[2]).expect("valid JSON for ping");
    assert_eq!(ping.get("jsonrpc").and_then(JVal::as_str), Some("2.0"));
    assert_eq!(ping.get("id").and_then(JVal::as_str), Some("p1"));
    assert_eq!(
        ping.get("result").and_then(JVal::as_obj).map(BTreeMap::len),
        Some(0)
    );
}

#[test]
fn sources_json_outputs_valid_json() {
    let output = ProcCommand::new(BIN)
        .args(["sources", "--json"])
        .output()
        .expect("run debian-update sources --json");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let val = parse_json(&stdout).expect("valid JSON from sources --json");
    assert!(
        val.get("detected_debian_suites")
            .and_then(JVal::as_arr)
            .is_some()
    );
    assert!(val.get("entries").and_then(JVal::as_arr).is_some());
    assert!(val.get("findings").and_then(JVal::as_arr).is_some());
}

#[test]
fn doctor_json_outputs_valid_json() {
    let output = ProcCommand::new(BIN)
        .args(["doctor", "--json"])
        .output()
        .expect("run debian-update doctor --json");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let val = parse_json(&stdout).expect("valid JSON from doctor --json");
    assert!(val.get("overall").and_then(JVal::as_str).is_some());
    let findings = val
        .get("findings")
        .and_then(JVal::as_arr)
        .expect("findings array");
    assert!(!findings.is_empty(), "expected at least one doctor finding");
}

#[test]
fn conffiles_json_outputs_valid_json() {
    let output = ProcCommand::new(BIN)
        .args(["conffiles", "--json"])
        .output()
        .expect("run debian-update conffiles --json");
    assert!(
        output.status.success(),
        "conffiles --json exited with {:?}",
        output.status.code()
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let val = parse_json(&stdout).expect("valid JSON from conffiles --json");
    assert!(val.get("entries").and_then(JVal::as_arr).is_some());
    assert!(val.get("warnings").and_then(JVal::as_arr).is_some());
}

#[test]
fn repair_check_json_outputs_valid_json() {
    let output = ProcCommand::new(BIN)
        .args(["repair-check", "--json"])
        .output()
        .expect("run debian-update repair-check --json");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let val = parse_json(&stdout).expect("valid JSON from repair-check --json");
    assert!(
        val.get("risk")
            .and_then(|r| r.get("kind"))
            .and_then(JVal::as_str)
            .is_some()
    );
    assert!(
        val.get("interrupted_journal")
            .and_then(JVal::as_bool)
            .is_some()
    );
    assert!(val.get("steps").and_then(JVal::as_arr).is_some());
    assert!(val.get("summary").and_then(JVal::as_str).is_some());
}

#[test]
fn status_json_help_version_and_invalid_args() {
    let status_out = ProcCommand::new(BIN)
        .args(["status", "--json"])
        .output()
        .expect("run status --json");
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8(status_out.stdout).expect("utf-8");
    let status_val = parse_json(&status_stdout).expect("valid JSON from status --json");
    assert!(
        status_val
            .get("available")
            .and_then(JVal::as_bool)
            .is_some()
    );
    assert!(status_val.get("dpkg").and_then(JVal::as_obj).is_some());

    let ver_out = ProcCommand::new(BIN)
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(ver_out.status.success());
    let ver_stdout = String::from_utf8(ver_out.stdout).expect("utf-8");
    assert!(ver_stdout.contains("debian-update "), "{ver_stdout}");

    let help_out = ProcCommand::new(BIN)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help_out.status.success());
    let help_stdout = String::from_utf8(help_out.stdout).expect("utf-8");
    for needle in [
        "mcp",
        "doctor",
        "sources",
        "held",
        "conffiles",
        "status",
        "repair-check",
        "plan",
        "tweaks",
        "appimages",
        "nvidia",
        "amd",
        "sysadmin",
        "boot-check",
        "bootloader",
        "eac",
    ] {
        assert!(
            help_stdout.contains(needle),
            "missing {needle} in --help: {help_stdout}"
        );
    }

    let bad_mcp = ProcCommand::new(BIN)
        .args(["mcp", "--json"])
        .output()
        .expect("run mcp --json");
    assert_eq!(bad_mcp.status.code(), Some(1));

    let bad_combo = ProcCommand::new(BIN)
        .args(["--pause-at-exit", "doctor"])
        .output()
        .expect("run --pause-at-exit doctor");
    assert_eq!(bad_combo.status.code(), Some(1));
}

#[test]
fn conffiles_diagnostic_never_leaks_sensitive_file_contents() {
    let dir = TempDir::new("conffiles-secret").expect("tempdir");
    let etc = dir.path().join("etc");
    std::fs::create_dir_all(&etc).expect("mkdir etc");
    std::fs::write(etc.join("shadow"), "root:SUPER_SECRET_HASH:0:0\n").expect("write shadow");
    std::fs::write(etc.join("shadow.dpkg-dist"), "root:SUPER_SECRET_DIST:0:0\n")
        .expect("write shadow.dpkg-dist");

    let root = SysRoot::at(dir.path());
    let fake = FakeRunner::new();

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with(&Command::Conffiles { json }, &root, &fake, None, &mut buf);
        assert_eq!(code, 0);
        let text = String::from_utf8(buf).expect("utf-8");
        assert!(text.contains("/etc/shadow.dpkg-dist"), "{text}");
        assert!(!text.contains("SUPER_SECRET_HASH"), "leaked shadow: {text}");
        assert!(!text.contains("SUPER_SECRET_DIST"), "leaked dist: {text}");
        if json {
            let parsed = parse_json(&text).expect("valid JSON");
            let entries = parsed
                .get("entries")
                .and_then(JVal::as_arr)
                .expect("entries");
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].get("sensitive").and_then(JVal::as_bool),
                Some(true)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Stub CommandRunner for deterministic fixture tests of the 6 new subcommands
// ---------------------------------------------------------------------------

struct StubRunner {
    replies: Vec<(String, Vec<String>, Result<Output, std::io::ErrorKind>)>,
}

impl StubRunner {
    fn new() -> Self {
        Self {
            replies: Vec::new(),
        }
    }

    fn ok(mut self, program: &str, args: &[&str], stdout: &str) -> Self {
        self.replies.push((
            program.to_owned(),
            args.iter().map(|s| (*s).to_owned()).collect(),
            Ok(Output {
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
                code: Some(0),
                timed_out: false,
            }),
        ));
        self
    }

    fn not_found(mut self, program: &str) -> Self {
        self.replies.push((
            program.to_owned(),
            Vec::new(),
            Err(std::io::ErrorKind::NotFound),
        ));
        self
    }
}

impl debian_update_core::runner::CommandRunner for StubRunner {
    fn run(&self, cmd: &debian_update_core::runner::Cmd) -> std::io::Result<Output> {
        let prog = std::path::Path::new(&cmd.program)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&cmd.program);
        for (p, args, res) in &self.replies {
            if p == prog && (args.is_empty() || *args == cmd.args) {
                return match res {
                    Ok(out) => Ok(out.clone()),
                    Err(kind) => Err(std::io::Error::new(*kind, format!("{prog} unavailable"))),
                };
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no stub for {prog} {:?}", cmd.args),
        ))
    }
}

// ---------------------------------------------------------------------------
// Binary integration tests for the 6 new read-only subcommands
// ---------------------------------------------------------------------------

#[test]
fn new_six_subcommands_binary_json_output_is_valid() {
    let home = TempDir::new("new-subcmds-home").expect("tempdir");

    // 1. plan --json and plan --expert --json
    for (args, expected_mode) in [
        (vec!["plan", "--json"], "simple"),
        (vec!["plan", "--expert", "--json"], "expert"),
    ] {
        let out = ProcCommand::new(BIN)
            .args(&args)
            .env("HOME", home.path())
            .output()
            .expect("run debian-update plan");
        let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
        let val = parse_json(&stdout).expect("valid JSON from plan --json");
        assert!(val.get("verdict").and_then(JVal::as_str).is_some());
        assert_eq!(val.get("mode").and_then(JVal::as_str), Some(expected_mode));
        assert!(val.get("upgradable").and_then(JVal::as_arr).is_some());
        assert!(val.get("kept_back").and_then(JVal::as_arr).is_some());
        assert!(val.get("findings").and_then(JVal::as_arr).is_some());
    }

    // 2. tweaks --json
    let tweaks_out = ProcCommand::new(BIN)
        .args(["tweaks", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update tweaks --json");
    assert!(tweaks_out.status.success());
    let tweaks_stdout = String::from_utf8(tweaks_out.stdout).expect("utf-8 stdout");
    let tweaks_val = parse_json(&tweaks_stdout).expect("valid JSON from tweaks --json");
    assert_eq!(
        tweaks_val.get("system_write_open").and_then(JVal::as_bool),
        Some(true)
    );
    assert_eq!(
        tweaks_val
            .get("tweaks")
            .and_then(JVal::as_arr)
            .map(<[JVal]>::len),
        Some(TweakId::ALL.len())
    );

    // 3. appimages --json
    let appimg_out = ProcCommand::new(BIN)
        .args(["appimages", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update appimages --json");
    assert!(appimg_out.status.success());
    let appimg_stdout = String::from_utf8(appimg_out.stdout).expect("utf-8 stdout");
    let appimg_val = parse_json(&appimg_stdout).expect("valid JSON from appimages --json");
    assert!(appimg_val.get("fuse").and_then(JVal::as_obj).is_some());
    assert!(appimg_val.get("appimages").and_then(JVal::as_arr).is_some());

    // 4. nvidia --json
    let nv_out = ProcCommand::new(BIN)
        .args(["nvidia", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update nvidia --json");
    let nv_stdout = String::from_utf8(nv_out.stdout).expect("utf-8 stdout");
    let nv_val = parse_json(&nv_stdout).expect("valid JSON from nvidia --json");
    assert!(nv_val.get("hardware").and_then(JVal::as_obj).is_some());
    assert!(nv_val.get("i386").and_then(JVal::as_obj).is_some());
    assert!(nv_val.get("trinity").and_then(JVal::as_obj).is_some());

    // 5. sysadmin --json
    let sys_out = ProcCommand::new(BIN)
        .args(["sysadmin", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update sysadmin --json");
    assert!(sys_out.status.success());
    let sys_stdout = String::from_utf8(sys_out.stdout).expect("utf-8 stdout");
    let sys_val = parse_json(&sys_stdout).expect("valid JSON from sysadmin --json");
    assert!(sys_val.get("firewall").and_then(JVal::as_obj).is_some());
    assert!(
        sys_val
            .get("failed_services")
            .and_then(JVal::as_obj)
            .is_some()
    );
    assert!(
        sys_val
            .get("protected_core_units")
            .and_then(JVal::as_arr)
            .is_some()
    );
    assert!(sys_val.get("groups").and_then(JVal::as_arr).is_some());

    // 6. boot-check --json (minimal container has no /boot/vmlinuz-* -> exit 0)
    let boot_out = ProcCommand::new(BIN)
        .args(["boot-check", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update boot-check --json");
    assert!(
        boot_out.status.success(),
        "boot-check --json exited with {:?}",
        boot_out.status.code()
    );
    let boot_stdout = String::from_utf8(boot_out.stdout).expect("utf-8 stdout");
    let boot_val = parse_json(&boot_stdout).expect("valid JSON from boot-check --json");
    assert_eq!(
        boot_val.get("all_boot_ready").and_then(JVal::as_bool),
        Some(true)
    );
    assert!(boot_val.get("grub_config").and_then(JVal::as_obj).is_some());
    assert!(boot_val.get("grub_audit").and_then(JVal::as_obj).is_some());
    assert!(boot_val.get("kernels").and_then(JVal::as_arr).is_some());
}

// ---------------------------------------------------------------------------
// Deterministic fixture tests for plan, tweaks, appimages, nvidia, sysadmin, boot-check
// ---------------------------------------------------------------------------

#[test]
fn plan_fixture_covers_ready_veto_and_needs_repair_exit_codes() {
    let dir = TempDir::new("plan-fixture").expect("tempdir");
    let root = SysRoot::at(dir.path());

    // Case 1: Ready (1 upgradable package) -> exit 0
    let ready_sim = "\
Inst curl [8.10.0-1] (8.11.0-1 Debian:unstable [amd64])\n\
Conf curl (8.11.0-1 Debian:unstable [amd64])\n\
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n";
    let runner_ready = StubRunner::new()
        .ok(
            "apt-get",
            &["-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
            ready_sim,
        )
        .ok("dpkg-query", &[], "curl\t8.10.0-1\tamd64\tii \tcurl\n")
        .not_found("flatpak")
        .not_found("snap");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Plan {
                expert: false,
                json,
            },
            &root,
            &runner_ready,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 0, "Ready plan should exit 0");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(val.get("verdict").and_then(JVal::as_str), Some("ready"));
            assert!(val.get("fingerprint").and_then(JVal::as_str).is_some());
            assert_eq!(
                val.get("upgradable")
                    .and_then(JVal::as_arr)
                    .map(<[JVal]>::len),
                Some(1)
            );
        } else {
            assert!(text.contains("Verdict: ready to update"), "{text}");
            assert!(text.contains("Plan fingerprint:"), "{text}");
            assert!(text.contains("curl"), "{text}");
        }
    }

    // Case 2: Desktop metapackage removal -> BlockedVeto -> exit 1
    let veto_sim = "\
Remv plasma-desktop [4:6.2.0-1]\n\
0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n";
    let runner_veto = StubRunner::new()
        .ok(
            "apt-get",
            &["-s", "-o", "Debug::NoLocking=1", "upgrade", "--with-new-pkgs"],
            veto_sim,
        )
        .ok(
            "dpkg-query",
            &[],
            "plasma-desktop\t4:6.2.0-1\tamd64\tii \tplasma-desktop\n",
        )
        .not_found("flatpak")
        .not_found("snap");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Plan { expert: true, json },
            &root,
            &runner_veto,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 1, "BlockedVeto plan should exit 1");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("verdict").and_then(JVal::as_str),
                Some("blocked_veto")
            );
            assert_eq!(val.get("mode").and_then(JVal::as_str), Some("expert"));
            let findings = val
                .get("findings")
                .and_then(JVal::as_arr)
                .expect("findings");
            assert!(
                findings.iter().any(|f| {
                    f.get("category").and_then(JVal::as_str) == Some("desktop_metapackage_removal")
                }),
                "expected desktop_metapackage_removal finding: {text}"
            );
        } else {
            assert!(text.contains("blocked by safety veto"), "{text}");
            assert!(text.contains("desktop_metapackage_removal"), "{text}");
        }
    }

    // Case 3: Interrupted dpkg journal -> NeedsRepairFirst -> exit 1
    let updates_dir = dir.path().join("var/lib/dpkg/updates");
    std::fs::create_dir_all(&updates_dir).expect("mkdir updates");
    std::fs::write(updates_dir.join("0001"), "status: half-installed\n").expect("write journal");

    let mut buf = Vec::new();
    let code = run_diagnostic_with_home(
        &Command::Plan {
            expert: false,
            json: true,
        },
        &root,
        &runner_ready,
        None,
        None,
        &mut buf,
    );
    assert_eq!(code, 1, "NeedsRepairFirst should exit 1");
    let val = parse_json(&String::from_utf8(buf).expect("utf-8")).expect("valid JSON");
    assert_eq!(
        val.get("verdict").and_then(JVal::as_str),
        Some("needs_repair_first")
    );
}

#[test]
fn tweaks_fixture_reports_states_and_gate() {
    let dir = TempDir::new("tweaks-fixture").expect("tempdir");
    let home = TempDir::new("tweaks-home").expect("tempdir");
    let root = SysRoot::at(dir.path());
    let fake = FakeRunner::new();

    // Applied user tweak: shader-disk-cache
    let shader_spec = tweaks::spec(TweakId::ShaderDiskCache);
    let shader_path = home.path().join(shader_spec.target_path);
    std::fs::create_dir_all(shader_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&shader_path, tweaks::render_file(TweakId::ShaderDiskCache))
        .expect("write shader");

    // UnmanagedConflict system tweak: tcp-bbr
    let bbr_spec = tweaks::spec(TweakId::TcpBbr);
    let bbr_path = root.path(bbr_spec.target_path);
    std::fs::create_dir_all(bbr_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&bbr_path, "net.ipv4.tcp_congestion_control = cubic\n").expect("write bbr");

    // ModifiedByUsOutdated system tweak: ntsync
    let ntsync_spec = tweaks::spec(TweakId::Ntsync);
    let ntsync_path = root.path(ntsync_spec.target_path);
    std::fs::create_dir_all(ntsync_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&ntsync_path, format!("{}\n# old\n", tweaks::MARKER_LINE))
        .expect("write ntsync");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Tweaks { json },
            &root,
            &fake,
            Some(home.path()),
            None,
            &mut buf,
        );
        assert_eq!(code, 0);
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("system_write_open").and_then(JVal::as_bool),
                Some(true)
            );
            let list = val.get("tweaks").and_then(JVal::as_arr).expect("tweaks");
            assert_eq!(list.len(), TweakId::ALL.len());
            let state_of = |key: &str| {
                list.iter()
                    .find(|t| t.get("key").and_then(JVal::as_str) == Some(key))
                    .and_then(|t| t.get("state"))
                    .and_then(JVal::as_str)
                    .map(str::to_owned)
            };
            assert_eq!(state_of("shader-disk-cache").as_deref(), Some("applied"));
            assert_eq!(state_of("tcp-bbr").as_deref(), Some("unmanaged_conflict"));
            assert_eq!(
                state_of("ntsync").as_deref(),
                Some("modified_by_us_outdated")
            );
            assert_eq!(state_of("file-limits").as_deref(), Some("not_applied"));
        } else {
            assert!(text.contains("System and User Tweaks"), "{text}");
            assert!(text.contains("shader-disk-cache"), "{text}");
            assert!(text.contains("unmanaged conflict"), "{text}");
        }
    }
}

#[test]
fn appimages_fixture_reports_discovered_prev_bytes_manager_and_fuse() {
    let dir = TempDir::new("appimg-root").expect("tempdir");
    let home = TempDir::new("appimg-home").expect("tempdir");
    let root = SysRoot::at(dir.path());

    // Create /dev/fuse in root
    let dev = dir.path().join("dev");
    std::fs::create_dir_all(&dev).expect("mkdir dev");
    std::fs::write(dev.join("fuse"), b"").expect("write fuse");

    // Create AppImage + .prev + Gear Lever desktop file
    let apps = home.path().join("Applications");
    std::fs::create_dir_all(&apps).expect("mkdir Applications");
    let app_path = apps.join("Demo.AppImage");
    std::fs::write(&app_path, vec![0u8; 128]).expect("write appimage");
    std::fs::write(apps.join("Demo.AppImage.prev"), vec![0u8; 64]).expect("write prev");

    let desktop_dir = home.path().join(".local/share/applications");
    std::fs::create_dir_all(&desktop_dir).expect("mkdir desktop");
    std::fs::write(
        desktop_dir.join("gearlever_demo.desktop"),
        format!("[Desktop Entry]\nName=Demo\nExec={}\n", app_path.display()),
    )
    .expect("write desktop");

    let runner = StubRunner::new().ok(
        "dpkg-query",
        &[],
        "libfuse2t64\t2.9.9-8\tamd64\tii \tfuse\n",
    );

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::AppImages { json },
            &root,
            &runner,
            Some(home.path()),
            None,
            &mut buf,
        );
        assert_eq!(code, 0);
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("total_prev_bytes"),
                Some(&JVal::Num("64".to_owned()))
            );
            assert_eq!(
                val.get("fuse")
                    .and_then(|f| f.get("ready"))
                    .and_then(JVal::as_bool),
                Some(true)
            );
            let list = val.get("appimages").and_then(JVal::as_arr).expect("arr");
            assert_eq!(list.len(), 1);
            assert_eq!(
                list[0].get("manager").and_then(JVal::as_str),
                Some("gear_lever")
            );
        } else {
            assert!(text.contains("FUSE readiness: ready"), "{text}");
            assert!(text.contains("Demo.AppImage"), "{text}");
            assert!(text.contains("Gear Lever"), "{text}");
            assert!(text.contains("64 bytes"), "{text}");
        }
    }
}

#[test]
fn nvidia_fixture_reports_coherent_and_run_conflict() {
    let dir = TempDir::new("nvidia-fixture").expect("tempdir");
    let root = SysRoot::at(dir.path());

    // PCI NVIDIA GPU + loaded module + modeset=Y + installed kernel + matching DKMS dir
    let pci = dir.path().join("sys/bus/pci/devices/0000:01:00.0");
    std::fs::create_dir_all(&pci).expect("mkdir pci");
    std::fs::write(pci.join("vendor"), "0x10de\n").expect("write vendor");
    std::fs::write(pci.join("class"), "0x030000\n").expect("write class");

    let mod_nv = dir.path().join("sys/module/nvidia");
    std::fs::create_dir_all(&mod_nv).expect("mkdir mod");
    std::fs::write(mod_nv.join("version"), "580.95.05\n").expect("write version");

    let mod_drm = dir.path().join("sys/module/nvidia_drm/parameters");
    std::fs::create_dir_all(&mod_drm).expect("mkdir drm");
    std::fs::write(mod_drm.join("modeset"), "Y\n").expect("write modeset");

    let boot = dir.path().join("boot");
    std::fs::create_dir_all(&boot).expect("mkdir boot");
    std::fs::write(boot.join("vmlinuz-6.12.48+deb13-amd64"), b"kernel").expect("write vmlinuz");

    let dkms_dir = dir
        .path()
        .join("var/lib/dkms/nvidia-current/580.95.05/6.12.48+deb13-amd64");
    std::fs::create_dir_all(&dkms_dir).expect("mkdir dkms");

    let runner = StubRunner::new()
        .ok(
            "dpkg-query",
            &[],
            "nvidia-driver\t580.95.05-1\tamd64\tii \tnvidia-graphics-drivers\n\
             nvidia-driver-libs\t580.95.05-1\ti386\tii \tnvidia-graphics-drivers\n",
        )
        .ok("dpkg", &["--print-foreign-architectures"], "i386\n");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Nvidia { json },
            &root,
            &runner,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 0, "coherent NVIDIA setup should exit 0");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("hardware")
                    .and_then(|h| h.get("pci_gpu_present"))
                    .and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                val.get("hardware")
                    .and_then(|h| h.get("modeset_enabled"))
                    .and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                val.get("i386")
                    .and_then(|i| i.get("i386_enabled"))
                    .and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                val.get("trinity")
                    .and_then(|t| t.get("verdict"))
                    .and_then(|v| v.get("kind"))
                    .and_then(JVal::as_str),
                Some("coherent")
            );
        } else {
            assert!(text.contains("PCI GPU present: yes"), "{text}");
            assert!(text.contains("DRM modeset: enabled"), "{text}");
            assert!(text.contains("Holy Trinity coherence: coherent"), "{text}");
        }
    }

    // Add standalone .run installer conflict -> exit 1
    let usr_bin = dir.path().join("usr/bin");
    std::fs::create_dir_all(&usr_bin).expect("mkdir usr/bin");
    std::fs::write(usr_bin.join("nvidia-uninstall"), b"#!/bin/sh\n").expect("write uninstall");

    let mut buf = Vec::new();
    let code = run_diagnostic_with_home(
        &Command::Nvidia { json: true },
        &root,
        &runner,
        None,
        None,
        &mut buf,
    );
    assert_eq!(code, 1, ".run conflict should exit 1");
    let val = parse_json(&String::from_utf8(buf).expect("utf-8")).expect("valid JSON");
    assert_eq!(
        val.get("trinity")
            .and_then(|t| t.get("verdict"))
            .and_then(|v| v.get("kind"))
            .and_then(JVal::as_str),
        Some("run_installer_conflict")
    );
}

#[test]
fn sysadmin_fixture_handles_firewall_services_groups_and_missing_systemctl() {
    let dir = TempDir::new("sysadmin-fixture").expect("tempdir");
    let root = SysRoot::at(dir.path());

    let ufw_dir = dir.path().join("etc/ufw");
    std::fs::create_dir_all(&ufw_dir).expect("mkdir ufw");
    std::fs::write(ufw_dir.join("ufw.conf"), "ENABLED=yes\n").expect("write ufw.conf");

    let ssh_dir = dir.path().join("etc/ssh");
    std::fs::create_dir_all(&ssh_dir).expect("mkdir ssh");
    std::fs::write(ssh_dir.join("sshd_config"), "Port 22\n").expect("write sshd_config");

    let etc = dir.path().join("etc");
    std::fs::write(
        etc.join("group"),
        "sudo:x:27:alice\nvideo:x:44:alice\nrender:x:992:\n",
    )
    .expect("write group");

    let runner_ok = StubRunner::new()
        .ok(
            "systemctl",
            &["--failed", "--plain", "--no-legend", "--no-pager"],
            "dbus.service loaded failed failed D-Bus System Message Bus\n\
             cups.service loaded failed failed CUPS Scheduler\n",
        )
        .not_found("ufw")
        .not_found("nft");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Sysadmin { json },
            &root,
            &runner_ok,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 0);
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("firewall")
                    .and_then(|f| f.get("backend"))
                    .and_then(JVal::as_str),
                Some("ufw")
            );
            assert_eq!(
                val.get("firewall")
                    .and_then(|f| f.get("ssh_detected"))
                    .and_then(JVal::as_bool),
                Some(true)
            );
            let units = val
                .get("failed_services")
                .and_then(|f| f.get("units"))
                .and_then(JVal::as_arr)
                .expect("units");
            assert_eq!(units.len(), 2);
            assert_eq!(
                units[0].get("is_protected_core").and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                units[1].get("is_protected_core").and_then(JVal::as_bool),
                Some(false)
            );
        } else {
            assert!(text.contains("Firewall: UFW"), "{text}");
            assert!(text.contains("dbus.service [protected core]"), "{text}");
            assert!(text.contains("cups.service"), "{text}");
        }
    }

    // Graceful degradation when systemctl is absent
    let runner_missing = StubRunner::new()
        .not_found("systemctl")
        .not_found("ufw")
        .not_found("nft");
    let mut buf = Vec::new();
    let code = run_diagnostic_with_home(
        &Command::Sysadmin { json: true },
        &root,
        &runner_missing,
        None,
        None,
        &mut buf,
    );
    assert_eq!(code, 0);
    let val = parse_json(&String::from_utf8(buf).expect("utf-8")).expect("valid JSON");
    assert_eq!(
        val.get("failed_services")
            .and_then(|f| f.get("available"))
            .and_then(JVal::as_bool),
        Some(false)
    );
}

#[test]
fn boot_check_fixture_distinguishes_boot_ready_from_incomplete() {
    let dir = TempDir::new("boot-check-fixture").expect("tempdir");
    let root = SysRoot::at(dir.path());
    let fake = FakeRunner::new();

    let rel = "6.12.48+deb13-amd64";
    let boot_grub = dir.path().join("boot/grub");
    std::fs::create_dir_all(&boot_grub).expect("mkdir boot/grub");
    let etc_default = dir.path().join("etc/default");
    std::fs::create_dir_all(&etc_default).expect("mkdir etc/default");
    let proc_kernel = dir.path().join("proc/sys/kernel");
    std::fs::create_dir_all(&proc_kernel).expect("mkdir proc");

    std::fs::write(proc_kernel.join("osrelease"), format!("{rel}\n")).expect("write osrelease");
    std::fs::write(
        etc_default.join("grub"),
        "GRUB_DEFAULT=0\nGRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\n",
    )
    .expect("write grub defaults");
    std::fs::write(dir.path().join(format!("boot/vmlinuz-{rel}")), b"vmlinuz")
        .expect("write vmlinuz");
    std::fs::write(dir.path().join(format!("boot/initrd.img-{rel}")), b"initrd")
        .expect("write initrd");
    std::fs::write(
        boot_grub.join("grub.cfg"),
        format!(
            "# norse-lifeline\n\
             menuentry 'Debian GNU/Linux ({rel})' {{\n\
                 linux /boot/vmlinuz-{rel} root=UUID=1234 ro quiet\n\
                 initrd /boot/initrd.img-{rel}\n\
             }}\n"
        ),
    )
    .expect("write grub.cfg");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::BootCheck { json },
            &root,
            &fake,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 0, "complete kernel triad should exit 0");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("all_boot_ready").and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                val.get("grub_audit")
                    .and_then(|g| g.get("has_lifeline"))
                    .and_then(JVal::as_bool),
                Some(true)
            );
            let kernels = val.get("kernels").and_then(JVal::as_arr).expect("kernels");
            assert_eq!(kernels.len(), 1);
            assert_eq!(
                kernels[0].get("verdict").and_then(JVal::as_str),
                Some("boot_ready")
            );
        } else {
            assert!(text.contains("Boot Check"), "{text}");
            assert!(text.contains("boot ready"), "{text}");
        }
    }

    // Remove initrd -> Incomplete -> exit 1
    std::fs::remove_file(dir.path().join(format!("boot/initrd.img-{rel}"))).expect("remove initrd");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::BootCheck { json },
            &root,
            &fake,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 1, "missing initrd should exit 1");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("all_boot_ready").and_then(JVal::as_bool),
                Some(false)
            );
            let kernels = val.get("kernels").and_then(JVal::as_arr).expect("kernels");
            assert_eq!(
                kernels[0].get("verdict").and_then(JVal::as_str),
                Some("incomplete")
            );
        } else {
            assert!(text.contains("incomplete"), "{text}");
            assert!(text.contains("Defect (initrd_image)"), "{text}");
        }
    }
}

// ---------------------------------------------------------------------------
// Integration & fixture tests for `amd` and `bootloader`
// ---------------------------------------------------------------------------

#[test]
fn amd_and_bootloader_binary_json_output_is_valid() {
    let home = TempDir::new("amd-boot-bin-home").expect("tempdir");

    let amd_out = ProcCommand::new(BIN)
        .args(["amd", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update amd --json");
    let amd_stdout = String::from_utf8(amd_out.stdout).expect("utf-8 stdout");
    let amd_val = parse_json(&amd_stdout).expect("valid JSON from amd --json");
    assert_eq!(
        amd_val.get("schema_version"),
        Some(&JVal::Num("2".to_owned()))
    );
    assert_eq!(
        amd_val.get("rocm_install_open").and_then(JVal::as_bool),
        Some(true)
    );
    assert!(amd_val.get("gpus").and_then(JVal::as_arr).is_some());
    assert!(
        amd_val
            .get("recommendation")
            .and_then(JVal::as_str)
            .is_some()
    );

    let boot_out = ProcCommand::new(BIN)
        .args(["bootloader", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update bootloader --json");
    let boot_stdout = String::from_utf8(boot_out.stdout).expect("utf-8 stdout");
    let boot_val = parse_json(&boot_stdout).expect("valid JSON from bootloader --json");
    assert_eq!(
        boot_val.get("limine_write_open").and_then(JVal::as_bool),
        Some(true)
    );
    assert_eq!(
        boot_val.get("limine_sbctl_open").and_then(JVal::as_bool),
        Some(true)
    );
    assert_eq!(
        boot_val.get("dracut_migrate_open").and_then(JVal::as_bool),
        Some(true)
    );
    assert!(boot_val.get("esp_probe").and_then(JVal::as_obj).is_some());
    assert!(
        boot_val
            .get("overlay_boot_lock")
            .and_then(JVal::as_obj)
            .is_some()
    );
    assert!(
        boot_val
            .get("dual_loader_verdict")
            .and_then(JVal::as_str)
            .is_some()
    );
}

#[test]
fn amd_fixture_covers_clean_rdna3_dkms_conflict_and_non_amd_host() {
    // Case 1: Clean AMD RDNA3 host (0x744c, amdgpu, /dev/kfd, firmware-amd-graphics, dmem active)
    let dir_rdna3 = TempDir::new("amd-rdna3").expect("tempdir");
    let root_rdna3 = SysRoot::at(dir_rdna3.path());

    let pci = dir_rdna3.path().join("sys/bus/pci/devices/0000:03:00.0");
    std::fs::create_dir_all(&pci).expect("mkdir pci");
    std::fs::write(pci.join("vendor"), "0x1002\n").expect("write vendor");
    std::fs::write(pci.join("device"), "0x744c\n").expect("write device");
    std::fs::write(pci.join("class"), "0x030000\n").expect("write class");
    std::fs::write(pci.join("uevent"), "DRIVER=amdgpu\n").expect("write uevent");

    let dev_dir = dir_rdna3.path().join("dev");
    std::fs::create_dir_all(&dev_dir).expect("mkdir dev");
    std::fs::write(dev_dir.join("kfd"), b"").expect("write kfd");

    let cg_dir = dir_rdna3.path().join("sys/fs/cgroup");
    std::fs::create_dir_all(&cg_dir).expect("mkdir cgroup");
    std::fs::write(cg_dir.join("cgroup.controllers"), "cpu memory dmem\n")
        .expect("write controllers");

    let runner_clean = StubRunner::new().ok(
        "dpkg-query",
        &[],
        "firmware-amd-graphics\t20250410-2\tall\tii \tfirmware-nonfree\n\
         mesa-vulkan-drivers\t25.0.4-1\tamd64\tii \tmesa\n",
    );

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Amd { json },
            &root_rdna3,
            &runner_clean,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 0, "clean AMD RDNA3 host should exit 0");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(val.get("schema_version"), Some(&JVal::Num("2".to_owned())));
            assert_eq!(
                val.get("rocm_install_open").and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(val.get("kfd_present").and_then(JVal::as_bool), Some(true));
            assert_eq!(
                val.get("firmware_installed").and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                val.get("amdgpu_dkms_installed").and_then(JVal::as_bool),
                Some(false)
            );
            assert_eq!(
                val.get("dmem_cgroup_active").and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                val.get("recommendation").and_then(JVal::as_str),
                Some("pure_debian_mesa_gaming_default")
            );
            let gpus = val.get("gpus").and_then(JVal::as_arr).expect("gpus");
            assert_eq!(gpus.len(), 1);
            assert_eq!(
                gpus[0].get("device_id").and_then(JVal::as_str),
                Some("0x744c")
            );
            assert_eq!(
                gpus[0].get("kernel_driver").and_then(JVal::as_str),
                Some("amdgpu")
            );
        } else {
            assert!(text.contains("0x744c"), "{text}");
            assert!(text.contains("driver: amdgpu"), "{text}");
            assert!(text.contains("KFD (/dev/kfd): present"), "{text}");
            assert!(
                text.contains("dmem VRAM cgroup controller: active"),
                "{text}"
            );
        }
    }

    // Case 2: amdgpu-dkms conflict -> ProhibitForeignRepoOrDkms -> exit 1
    let runner_dkms = StubRunner::new().ok(
        "dpkg-query",
        &[],
        "firmware-amd-graphics\t20250410-2\tall\tii \tfirmware-nonfree\n\
         amdgpu-dkms\t1:6.10.5-1\tall\tii \tamdgpu-dkms\n",
    );

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Amd { json },
            &root_rdna3,
            &runner_dkms,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 1, "amdgpu-dkms conflict should exit 1");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("amdgpu_dkms_installed").and_then(JVal::as_bool),
                Some(true)
            );
            assert_eq!(
                val.get("recommendation").and_then(JVal::as_str),
                Some("prohibit_foreign_repo_or_dkms")
            );
        } else {
            assert!(text.contains("installed (conflict)"), "{text}");
            assert!(
                text.contains("prohibited foreign AMD repository or amdgpu-dkms"),
                "{text}"
            );
        }
    }

    // Case 3: Non-AMD host -> 0 GPUs, exit 0
    let dir_none = TempDir::new("amd-none").expect("tempdir");
    let root_none = SysRoot::at(dir_none.path());
    let runner_none = StubRunner::new().ok("dpkg-query", &[], "bash\t5.2-1\tamd64\tii \tbash\n");

    for json in [false, true] {
        let mut buf = Vec::new();
        let code = run_diagnostic_with_home(
            &Command::Amd { json },
            &root_none,
            &runner_none,
            None,
            None,
            &mut buf,
        );
        assert_eq!(code, 0, "non-AMD host should exit 0");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("gpus").and_then(JVal::as_arr).map(<[JVal]>::len),
                Some(0)
            );
            assert_eq!(val.get("kfd_present").and_then(JVal::as_bool), Some(false));
        } else {
            assert!(text.contains("AMD PCI GPUs: none detected"), "{text}");
        }
    }
}

#[test]
fn bootloader_fixture_covers_grub_only_dual_loader_shadowing_and_overlay_lock() {
    let rel = "6.12.48+deb13-amd64";
    let kernel_bytes = b"fake-vmlinuz-bytes";
    let initrd_bytes = b"fake-initrd-bytes";

    // Helper to build a baseline GRUB-only SysRoot with an ESP mounted at /boot/efi
    let make_base = |tag: &str| {
        let dir = TempDir::new(tag).expect("tempdir");
        let boot_grub = dir.path().join("boot/grub");
        let esp_dir = dir.path().join("boot/efi");
        let proc_self = dir.path().join("proc/self");
        std::fs::create_dir_all(&boot_grub).expect("mkdir boot/grub");
        std::fs::create_dir_all(&esp_dir).expect("mkdir boot/efi");
        std::fs::create_dir_all(&proc_self).expect("mkdir proc/self");

        std::fs::write(
            proc_self.join("mountinfo"),
            "20 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw\n\
             21 20 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
        )
        .expect("write mountinfo");

        std::fs::write(dir.path().join(format!("boot/vmlinuz-{rel}")), kernel_bytes)
            .expect("write vmlinuz");
        std::fs::write(
            dir.path().join(format!("boot/initrd.img-{rel}")),
            initrd_bytes,
        )
        .expect("write initrd");
        std::fs::write(
            boot_grub.join("grub.cfg"),
            format!(
                "# norse-lifeline\n\
                 menuentry 'Debian GNU/Linux ({rel})' {{\n\
                     linux /boot/vmlinuz-{rel} root=UUID=1234 ro quiet\n\
                     initrd /boot/initrd.img-{rel}\n\
                 }}\n"
            ),
        )
        .expect("write grub.cfg");
        dir
    };

    let df_512m_runner = StubRunner::new().ok(
        "df",
        &[],
        "1B-blocks Avail Mounted on\n536870912 419430400 /boot/efi\n",
    );

    // Case 1: GRUB-only host -> grub_only_ready, exit 0
    {
        let dir = make_base("boot-grub-only");
        let root = SysRoot::at(dir.path());
        for json in [false, true] {
            let mut buf = Vec::new();
            let code = run_diagnostic_with_home(
                &Command::Bootloader { json },
                &root,
                &df_512m_runner,
                None,
                None,
                &mut buf,
            );
            assert_eq!(code, 0, "GRUB-only ready host should exit 0");
            let text = String::from_utf8(buf).expect("utf-8");
            if json {
                let val = parse_json(&text).expect("valid JSON");
                assert_eq!(
                    val.get("limine_write_open").and_then(JVal::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("limine_sbctl_open").and_then(JVal::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("dracut_migrate_open").and_then(JVal::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("esp_capacity_tier").and_then(JVal::as_str),
                    Some("standard_512_to_1023_mib")
                );
                assert_eq!(val.get("grub_present").and_then(JVal::as_bool), Some(true));
                assert_eq!(
                    val.get("limine_deployed").and_then(JVal::as_bool),
                    Some(false)
                );
                assert_eq!(
                    val.get("dual_loader_verdict").and_then(JVal::as_str),
                    Some("grub_only_ready")
                );
            } else {
                assert!(text.contains("GRUB present: yes"), "{text}");
                assert!(text.contains("Limine deployed: no"), "{text}");
                assert!(
                    text.contains("Dual-loader verdict: grub_only_ready"),
                    "{text}"
                );
            }
        }
    }

    // Case 2: GRUB + Limine coexistence -> dual_boot_ready, exit 0
    {
        let dir = make_base("boot-dual-loader");
        let root = SysRoot::at(dir.path());

        let etc_default = dir.path().join("etc/default");
        std::fs::create_dir_all(&etc_default).expect("mkdir etc/default");
        std::fs::write(
            etc_default.join("norse-limine"),
            "LIMINE_ENABLED=true\nSIGNER_MODE=shim_mok\n",
        )
        .expect("write norse-limine");

        let limine_debian = dir.path().join("boot/efi/EFI/limine/debian");
        std::fs::create_dir_all(&limine_debian).expect("mkdir limine/debian");
        std::fs::write(limine_debian.join(format!("vmlinuz-{rel}")), kernel_bytes)
            .expect("write mirrored vmlinuz");
        std::fs::write(
            limine_debian.join(format!("initrd.img-{rel}")),
            initrd_bytes,
        )
        .expect("write mirrored initrd");

        let k_hash = limine::blake2b_512_hex(kernel_bytes);
        let i_hash = limine::blake2b_512_hex(initrd_bytes);
        let limine_conf = format!(
            "timeout: 5\n\
             /Debian Linux\n\
               protocol: linux\n\
               path: boot():/EFI/limine/debian/vmlinuz-{rel}#{k_hash}\n\
               module_path: boot():/EFI/limine/debian/initrd.img-{rel}#{i_hash}\n\
               cmdline: root=UUID=1234 rw\n"
        );
        let conf_hash = limine::blake2b_512_hex(limine_conf.as_bytes());
        std::fs::write(
            dir.path().join("boot/efi/EFI/limine/limine.conf"),
            &limine_conf,
        )
        .expect("write limine.conf");

        let mut efi_bytes = Vec::from(b"MZ-stub-limine-efi");
        efi_bytes.extend_from_slice(limine::ENROLL_SIG_MARKER);
        efi_bytes.extend_from_slice(conf_hash.as_bytes());
        std::fs::write(
            dir.path().join("boot/efi/EFI/limine/grubx64.efi"),
            &efi_bytes,
        )
        .expect("write grubx64.efi");

        for json in [false, true] {
            let mut buf = Vec::new();
            let code = run_diagnostic_with_home(
                &Command::Bootloader { json },
                &root,
                &df_512m_runner,
                None,
                None,
                &mut buf,
            );
            assert_eq!(code, 0, "valid GRUB+Limine dual-loader host should exit 0");
            let text = String::from_utf8(buf).expect("utf-8");
            if json {
                let val = parse_json(&text).expect("valid JSON");
                assert_eq!(
                    val.get("limine_deployed").and_then(JVal::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("limine_enabled_in_default").and_then(JVal::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("signer_mode").and_then(JVal::as_str),
                    Some("shim_mok")
                );
                assert_eq!(
                    val.get("dual_loader_verdict").and_then(JVal::as_str),
                    Some("dual_boot_ready")
                );
            } else {
                assert!(text.contains("Limine deployed: yes"), "{text}");
                assert!(
                    text.contains("Dual-loader verdict: dual_boot_ready"),
                    "{text}"
                );
            }
        }

        // Case 3: Shadowing /boot/efi/limine.conf detected -> exit 1
        std::fs::write(dir.path().join("boot/efi/limine.conf"), "timeout: 3\n")
            .expect("write shadowing limine.conf");

        for json in [false, true] {
            let mut buf = Vec::new();
            let code = run_diagnostic_with_home(
                &Command::Bootloader { json },
                &root,
                &df_512m_runner,
                None,
                None,
                &mut buf,
            );
            assert_eq!(code, 1, "shadowing /limine.conf should exit 1");
            let text = String::from_utf8(buf).expect("utf-8");
            if json {
                let val = parse_json(&text).expect("valid JSON");
                let shadows = val
                    .get("shadowing_menus")
                    .and_then(JVal::as_arr)
                    .expect("shadowing_menus");
                assert_eq!(shadows.len(), 1);
                assert_eq!(shadows[0].as_str(), Some("/boot/efi/limine.conf"));
            } else {
                assert!(text.contains("/boot/efi/limine.conf"), "{text}");
            }
        }
    }

    // Case 4: LiveOS_rootfs overlay lock detection -> exit 1
    {
        let dir = make_base("boot-overlay-lock");
        std::fs::write(
            dir.path().join("proc/self/mountinfo"),
            "20 1 0:42 / / rw,relatime - overlay LiveOS_rootfs rw,lowerdir=/run/rootfsbase\n\
             21 20 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
        )
        .expect("write overlay mountinfo");

        let root = SysRoot::at(dir.path());
        for json in [false, true] {
            let mut buf = Vec::new();
            let code = run_diagnostic_with_home(
                &Command::Bootloader { json },
                &root,
                &df_512m_runner,
                None,
                None,
                &mut buf,
            );
            assert_eq!(code, 1, "LiveOS_rootfs overlay lock should exit 1");
            let text = String::from_utf8(buf).expect("utf-8");
            if json {
                let val = parse_json(&text).expect("valid JSON");
                assert_eq!(
                    val.get("overlay_boot_lock")
                        .and_then(|o| o.get("status"))
                        .and_then(JVal::as_str),
                    Some("ephemeral_overlay")
                );
                assert_eq!(
                    val.get("overlay_boot_lock")
                        .and_then(|o| o.get("locked"))
                        .and_then(JVal::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("overlay_boot_lock")
                        .and_then(|o| o.get("source"))
                        .and_then(JVal::as_str),
                    Some("LiveOS_rootfs")
                );
            } else {
                assert!(
                    text.contains("Overlay/snapshot boot lock: LOCKED"),
                    "{text}"
                );
                assert!(text.contains("LiveOS_rootfs"), "{text}");
            }
        }
    }
}

#[test]
fn eac_binary_json_output_is_valid() {
    let home = TempDir::new("eac-bin-home").expect("tempdir");
    let out = ProcCommand::new(BIN)
        .args(["eac", "--json"])
        .env("HOME", home.path())
        .output()
        .expect("run debian-update eac --json");
    let stdout = String::from_utf8(out.stdout).expect("utf-8");
    let val = parse_json(&stdout).expect("valid JSON from eac --json");
    assert_eq!(
        val.get("eac_write_open").and_then(JVal::as_bool),
        Some(true)
    );
    assert!(val.get("verdict").and_then(JVal::as_str).is_some());
    assert!(val.get("bootloader_tier").and_then(JVal::as_str).is_some());
    assert!(val.get("readiness").and_then(JVal::as_obj).is_some());
    assert!(val.get("nvidia").and_then(JVal::as_obj).is_some());
    assert!(val.get("recovery_risks").and_then(JVal::as_obj).is_some());
}

#[test]
fn eac_fixture_covers_ready_and_blocked_states() {
    let dir = TempDir::new("eac-cli-ready").expect("tempdir");
    let root = SysRoot::at(dir.path());
    let write = |rel: &str, bytes: &[u8]| {
        let p = root.path(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(p, bytes).expect("write");
    };

    std::fs::create_dir_all(root.path("/sys/firmware/efi/efivars")).expect("efi");
    write(
        debian_update_core::sysroot::SECURE_BOOT_EFIVAR,
        &[0x06, 0, 0, 0, 1],
    );
    write(
        debian_update_core::eac::SETUP_MODE_EFIVAR,
        &[0x06, 0, 0, 0, 0],
    );
    write(
        debian_update_core::eac::UEFI_DB_EFIVAR,
        b"\x06\x00\x00\x00CachyOS-EAC-CA",
    );
    write("/usr/share/norse-eac/cachyos-eac-ca.crt", b"PEM");
    write("/sys/class/tpm/tpm0/tpm_version_major", b"2\n");
    write("/sys/kernel/security/tpm0/binary_bios_measurements", b"log");
    std::fs::create_dir_all(root.path("/sys/kernel/iommu_groups/0")).expect("iommu");
    write(
        "/proc/cmdline",
        b"BOOT_IMAGE=/boot/vmlinuz-6.18.0-cachyos-eac lockdown=integrity module.sig_enforce=1\n",
    );
    write(
        "/sys/kernel/security/lockdown",
        b"none [integrity] confidentiality\n",
    );
    write("/sys/kernel/security/lsm", b"lockdown,yama,apparmor,bpf\n");
    write("/proc/sys/kernel/kexec_load_disabled", b"1\n");
    std::fs::create_dir_all(root.path("/run/systemd/system")).expect("systemd");
    write(
        "/proc/self/mountinfo",
        b"21 20 259:1 / /boot/efi rw,relatime - vfat /dev/nvme0n1p1 rw\n",
    );
    write("/boot/efi/EFI/limine/limine.conf", b"timeout: 3\n");
    write("/proc/sys/kernel/osrelease", b"6.18.0-cachyos-eac\n");
    write("/boot/vmlinuz-6.18.0-cachyos-eac", b"signed-kernel");

    let runner = FakeRunner::new().on(
        &["df"],
        debian_update_core::testkit::Fixture {
            id: "df-eac".into(),
            stdout:
                b"     1B-blocks         Avail Mounted on\n    536870912     429496729 /boot/efi\n"
                    .to_vec(),
            stderr: Vec::new(),
            code: 0,
        },
    );

    // Ready host -> exit 0 in both plain and JSON modes.
    for json in [false, true] {
        let mut buf = Vec::new();
        let code =
            run_diagnostic_with_home(&Command::Eac { json }, &root, &runner, None, None, &mut buf);
        assert_eq!(code, 0, "ready EAC host should exit 0 (json={json})");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(val.get("verdict").and_then(JVal::as_str), Some("ready"));
            assert_eq!(
                val.get("bootloader_tier").and_then(JVal::as_str),
                Some("tier1_supported")
            );
            assert_eq!(
                val.get("eac_write_open").and_then(JVal::as_bool),
                Some(true)
            );
        } else {
            assert!(text.contains("Verdict: ready"), "{text}");
            assert!(text.contains("Bootloader: limine"), "{text}");
        }
    }

    // Remove systemd + add LUKS/BitLocker indicators -> Blocked (exit 1) with recovery warnings.
    std::fs::remove_dir_all(root.path("/run/systemd/system")).expect("rm systemd");
    write(
        "/etc/crypttab",
        b"cryptroot UUID=1234 none luks,tpm2-device=auto,tpm2-pcrs=7\n",
    );
    write("/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi", b"MZ-windows");

    // Non-systemd without adapter staged now yields `needs_setup` (with community warning + adapter step)
    // rather than hard `blocked`.
    for json in [false, true] {
        let mut buf = Vec::new();
        let code =
            run_diagnostic_with_home(&Command::Eac { json }, &root, &runner, None, None, &mut buf);
        assert_eq!(code, 1, "needs_setup EAC host should exit 1 (json={json})");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(
                val.get("verdict").and_then(JVal::as_str),
                Some("needs_setup")
            );
            assert_eq!(
                val.get("readiness")
                    .and_then(|h| h.get("init_runtime"))
                    .and_then(JVal::as_str),
                Some("non_systemd_needs_adapter")
            );
            assert_eq!(
                val.get("recovery_risks")
                    .and_then(|r| r.get("windows_bitlocker_risk"))
                    .and_then(JVal::as_bool),
                Some(true)
            );
        } else {
            assert!(text.contains("Verdict: needs_setup"), "{text}");
            assert!(text.contains("stage-nonsystemd-eac-adapter"), "{text}");
            assert!(text.contains("LUKS TPM2 recovery warning"), "{text}");
            assert!(
                text.contains("Windows BitLocker recovery warning"),
                "{text}"
            );
        }
    }

    // Legacy BIOS (removing /sys/firmware/efi) still hard-blocks EAC.
    std::fs::remove_dir_all(root.path("/sys/firmware/efi")).expect("rm efi");
    for json in [false, true] {
        let mut buf = Vec::new();
        let code =
            run_diagnostic_with_home(&Command::Eac { json }, &root, &runner, None, None, &mut buf);
        assert_eq!(code, 1, "blocked EAC host should exit 1 (json={json})");
        let text = String::from_utf8(buf).expect("utf-8");
        if json {
            let val = parse_json(&text).expect("valid JSON");
            assert_eq!(val.get("verdict").and_then(JVal::as_str), Some("blocked"));
        } else {
            assert!(text.contains("Verdict: blocked"), "{text}");
        }
    }
}
