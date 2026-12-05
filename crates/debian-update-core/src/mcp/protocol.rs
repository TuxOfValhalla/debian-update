//! Line-delimited JSON-RPC 2.0 stdio transport for the MCP server (D70-D74).
//!
//! Pure `serde_json` + stdlib implementation (no `rmcp`, no network sockets). Caps incoming
//! request lines at [`MAX_LINE_BYTES`] (1 MiB) without unbounded allocation.

use crate::mcp::tools;
use crate::mcp::{McpServer, SERVER_NAME};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

/// MCP protocol version advertised by `initialize`.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

/// Maximum accepted JSON-RPC request line length in bytes (1 MiB).
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// JSON-RPC 2.0 Parse Error (`-32700`).
pub const ERR_PARSE: i64 = -32700;
/// JSON-RPC 2.0 Invalid Request (`-32600`).
pub const ERR_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 Method Not Found (`-32601`).
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 Invalid Params (`-32602`).
pub const ERR_INVALID_PARAMS: i64 = -32602;

/// Serves line-delimited JSON-RPC 2.0 messages from `reader` and writes responses to `writer`
/// until EOF.
pub fn serve<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    server: &McpServer<'_>,
) -> io::Result<()> {
    let mut line_buf = Vec::new();
    loop {
        match read_bounded_line(&mut reader, &mut line_buf, MAX_LINE_BYTES)? {
            LineRead::Eof => break,
            LineRead::TooLong => {
                let err = error_response(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "request line exceeds maximum size",
                );
                writeln!(writer, "{err}")?;
                writer.flush()?;
            }
            LineRead::Line => {
                // Trim trailing CR/LF.
                while line_buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
                    line_buf.pop();
                }
                if line_buf.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                let reply = match std::str::from_utf8(&line_buf) {
                    Ok(text) => handle_line(server, text),
                    Err(e) => Some(error_response(
                        Value::Null,
                        ERR_PARSE,
                        &format!("invalid UTF-8 in JSON-RPC request: {e}"),
                    )),
                };
                if let Some(resp) = reply {
                    writeln!(writer, "{resp}")?;
                    writer.flush()?;
                }
            }
        }
    }
    Ok(())
}

enum LineRead {
    Line,
    TooLong,
    Eof,
}

/// Reads one newline-terminated line into `out`, capping buffered memory at `limit` bytes.
/// If a line exceeds `limit`, discards the remainder until `\n` or EOF and returns
/// [`LineRead::TooLong`].
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> io::Result<LineRead> {
    out.clear();
    let mut overflow = false;
    let mut saw_any = false;

    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if !saw_any {
                return Ok(LineRead::Eof);
            }
            return Ok(if overflow {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
        saw_any = true;

        let nl_pos = avail.iter().position(|&b| b == b'\n');
        let take_len = nl_pos.map_or(avail.len(), |i| i + 1);

        if !overflow {
            let content_len = nl_pos.unwrap_or(avail.len());
            if out.len().saturating_add(content_len) > limit {
                overflow = true;
                out.clear();
            } else {
                out.extend_from_slice(&avail[..take_len]);
            }
        }

        reader.consume(take_len);
        if nl_pos.is_some() {
            return Ok(if overflow {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
    }
}

/// Handles a single JSON-RPC 2.0 request or notification line.
///
/// Returns `None` for notifications (messages without an `"id"` field), or `Some(json_line)` for
/// requests and protocol errors.
pub fn handle_line(server: &McpServer<'_>, line: &str) -> Option<String> {
    if line.len() > MAX_LINE_BYTES {
        return Some(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "request line exceeds maximum size",
        ));
    }

    let val: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                Value::Null,
                ERR_PARSE,
                &format!("parse error: {e}"),
            ));
        }
    };

    let Some(obj) = val.as_object() else {
        return Some(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "request must be a JSON object",
        ));
    };

    let id_field = obj.get("id");
    let reply_id = id_field.cloned().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(error_response(
            reply_id,
            ERR_INVALID_REQUEST,
            "missing or invalid jsonrpc version (expected \"2.0\")",
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
    else {
        return Some(error_response(
            reply_id,
            ERR_INVALID_REQUEST,
            "missing or invalid method",
        ));
    };

    // JSON-RPC 2.0 notifications omit `id` and must receive no response.
    let id = id_field.cloned()?;

    if !matches!(id, Value::String(_) | Value::Number(_) | Value::Null) {
        return Some(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "invalid request id type",
        ));
    }

    let params = obj.get("params");
    let response = match method {
        "initialize" => ok_response(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": crate::VERSION,
                }
            }),
        ),
        "ping" => ok_response(id, json!({})),
        "tools/list" => ok_response(
            id,
            json!({
                "tools": tools::list_tools(server),
            }),
        ),
        "tools/call" => handle_tools_call(server, id, params),
        _ => error_response(
            id,
            ERR_METHOD_NOT_FOUND,
            &format!("method not found: {method}"),
        ),
    };

    Some(response)
}

fn handle_tools_call(server: &McpServer<'_>, id: Value, params: Option<&Value>) -> String {
    let Some(obj) = params.and_then(Value::as_object) else {
        return error_response(
            id,
            ERR_INVALID_PARAMS,
            "tools/call requires a params object",
        );
    };

    let Some(name) = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return error_response(
            id,
            ERR_INVALID_PARAMS,
            "tools/call requires a non-empty string 'name'",
        );
    };

    let empty = json!({});
    let arguments = obj.get("arguments").unwrap_or(&empty);
    if !arguments.is_object() && !arguments.is_null() {
        return error_response(
            id,
            ERR_INVALID_PARAMS,
            "tools/call 'arguments' must be a JSON object",
        );
    }

    let result = tools::call_tool(server, name, arguments);
    ok_response(
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": result.text,
                }
            ],
            "isError": result.is_error,
        }),
    )
}

fn ok_response(id: Value, result: Value) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization failed"}}"#
            .to_owned()
    })
}

fn error_response(id: Value, code: i64, message: &str) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    }))
    .unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization failed"}}"#
            .to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::McpConfig;
    use crate::mcp::redact::Redactor;
    use crate::mcp::tools::TOOL_NAMES;
    use crate::sysroot::SysRoot;
    use crate::testkit::fixtures::SID_CONTAINER;
    use crate::testkit::{FakeRunner, TempDir};
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Cursor;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, (bool, u64, Option<SystemTime>)> {
        fn walk(
            base: &Path,
            dir: &Path,
            out: &mut BTreeMap<PathBuf, (bool, u64, Option<SystemTime>)>,
        ) {
            let entries = fs::read_dir(dir).expect("read_dir");
            for entry in entries {
                let entry = entry.expect("entry");
                let path = entry.path();
                let meta = fs::symlink_metadata(&path).expect("metadata");
                let rel = path.strip_prefix(base).expect("strip").to_path_buf();
                let is_dir = meta.is_dir();
                out.insert(rel, (is_dir, meta.len(), meta.modified().ok()));
                if is_dir && !meta.file_type().is_symlink() {
                    walk(base, &path, out);
                }
            }
        }
        let mut map = BTreeMap::new();
        walk(root, root, &mut map);
        map
    }

    fn write_fixture_file(root: &Path, rel: &str, contents: &[u8]) {
        let p = root.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&p, contents).expect("write");
    }

    #[test]
    fn no_tool_changes_anything() {
        let dir = TempDir::new("mcp-readonly").expect("tempdir");
        let root_path = dir.path();

        // Populate a realistic fake Debian root so every tool exercises real read paths.
        write_fixture_file(
            root_path,
            "/var/cache/debian-update/status.json",
            br#"{"schema_version":2,"apt_updates":["bash"],"reboot_required":false}"#,
        );
        write_fixture_file(
            root_path,
            "/proc/sys/kernel/osrelease",
            b"6.17.8+deb14-amd64\n",
        );
        write_fixture_file(root_path, "/boot/vmlinuz-6.17.8+deb14-amd64", b"kernel");
        write_fixture_file(root_path, "/boot/initrd.img-6.17.8+deb14-amd64", b"initrd");
        write_fixture_file(
            root_path,
            "/etc/apt/sources.list.d/debian.sources",
            b"Types: deb\nURIs: https://deb.debian.org/debian\nSuites: sid\nComponents: main non-free-firmware\n",
        );
        write_fixture_file(root_path, "/etc/foo.conf", b"a=1\n");
        write_fixture_file(root_path, "/etc/foo.conf.dpkg-dist", b"a=2\n");
        write_fixture_file(root_path, "/etc/shadow", b"root:secret:0:0\n");
        write_fixture_file(root_path, "/etc/shadow.dpkg-dist", b"root:secret2:0:0\n");
        write_fixture_file(
            root_path,
            "/var/lib/dpkg/status",
            b"Package: bash\nStatus: install ok installed\nPriority: required\nEssential: yes\nSection: shells\nArchitecture: amd64\nVersion: 5.3-4\n\n",
        );
        write_fixture_file(
            root_path,
            "/var/log/debian-update/rustguard.log",
            b"2026-11-22T12:00:00Z INFO started\n2026-11-22T12:00:01Z INFO ok\n",
        );
        fs::create_dir_all(root_path.join("var/cache/feeds")).expect("feeds dir");

        let before = snapshot_tree(root_path);

        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("sid fixtures");
        let server = McpServer::new(
            SysRoot::at(root_path),
            &fake,
            McpConfig::default(),
            Redactor::default(),
        )
        .with_cache_dir(root_path.join("var/cache/feeds"));

        for (idx, &tool_name) in TOOL_NAMES.iter().enumerate() {
            let args = match tool_name {
                "explain" => json!({ "package": "bash" }),
                "rustguard_log" => json!({ "lines": 10 }),
                _ => json!({}),
            };
            let req = json!({
                "jsonrpc": "2.0",
                "id": idx + 1,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": args,
                }
            })
            .to_string();

            let resp_line = handle_line(&server, &req).expect("response");
            let resp: Value = serde_json::from_str(&resp_line).expect("json response");
            assert!(
                resp.get("error").is_none(),
                "tool {tool_name} returned protocol error: {resp}"
            );
            assert_eq!(
                resp["result"]["isError"],
                Value::Bool(false),
                "tool {tool_name} returned isError=true: {resp}"
            );
            let text = resp["result"]["content"][0]["text"]
                .as_str()
                .expect("content text");
            // Ensure conffiles never leaks /etc/shadow contents.
            assert!(
                !text.contains("root:secret"),
                "tool {tool_name} leaked sensitive file content!"
            );
        }

        let after = snapshot_tree(root_path);
        assert_eq!(
            before, after,
            "filesystem tree or mtimes changed during read-only MCP tool execution"
        );
    }

    #[test]
    fn protocol_initialize_ping_notifications_list_call_and_errors() {
        let dir = TempDir::new("mcp-proto").expect("tempdir");
        let fake = FakeRunner::from_capture(SID_CONTAINER).expect("fixtures");
        let mut cfg = McpConfig::default();
        cfg.disabled_tools.insert("doctor".to_owned());

        let server = McpServer::new(
            SysRoot::at(dir.path()),
            &fake,
            cfg,
            Redactor {
                home: Some("/home/alice".into()),
                username: Some("alice".into()),
                hostname: Some("workstation".into()),
                machine_id: None,
                enabled: true,
            },
        );

        // 1. initialize
        let init_resp = handle_line(
            &server,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .expect("init reply");
        let init_val: Value = serde_json::from_str(&init_resp).expect("json");
        assert_eq!(init_val["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(init_val["result"]["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(init_val["result"]["serverInfo"]["version"], crate::VERSION);
        assert!(init_val["result"]["capabilities"]["tools"].is_object());

        // 2. notifications/initialized -> None (no response)
        assert_eq!(
            handle_line(
                &server,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            ),
            None
        );

        // 3. ping -> {}
        let ping_resp = handle_line(&server, r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#)
            .expect("ping reply");
        let ping_val: Value = serde_json::from_str(&ping_resp).expect("json");
        assert_eq!(ping_val["id"], "p1");
        assert_eq!(ping_val["result"], json!({}));

        // 4. tools/list excludes disabled tool "doctor"
        let list_resp = handle_line(&server, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("list reply");
        let list_val: Value = serde_json::from_str(&list_resp).expect("json");
        let tools_arr = list_val["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools_arr.len(), 11);
        assert!(!tools_arr.iter().any(|t| t["name"] == "doctor"));

        // 5. tools/call on disabled tool returns isError=true
        let disabled_resp = handle_line(
            &server,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"doctor","arguments":{}}}"#,
        )
        .expect("disabled reply");
        let disabled_val: Value = serde_json::from_str(&disabled_resp).expect("json");
        assert_eq!(disabled_val["result"]["isError"], Value::Bool(true));

        // 6. parse error (-32700)
        let parse_resp = handle_line(&server, "{not valid json").expect("parse error");
        let parse_val: Value = serde_json::from_str(&parse_resp).expect("json");
        assert_eq!(parse_val["error"]["code"], ERR_PARSE);

        // 7. unknown method (-32601)
        let method_resp = handle_line(
            &server,
            r#"{"jsonrpc":"2.0","id":4,"method":"no/such/method"}"#,
        )
        .expect("method error");
        let method_val: Value = serde_json::from_str(&method_resp).expect("json");
        assert_eq!(method_val["error"]["code"], ERR_METHOD_NOT_FOUND);

        // 8. invalid params (-32602)
        let params_resp = handle_line(
            &server,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"arguments":{}}}"#,
        )
        .expect("params error");
        let params_val: Value = serde_json::from_str(&params_resp).expect("json");
        assert_eq!(params_val["error"]["code"], ERR_INVALID_PARAMS);

        // 9. oversized line via serve() -> -32600 without panic
        let mut oversized = vec![b'a'; MAX_LINE_BYTES + 64];
        oversized.push(b'\n');
        oversized.extend_from_slice(br#"{"jsonrpc":"2.0","id":6,"method":"ping"}"#);
        oversized.push(b'\n');

        let mut output = Vec::new();
        serve(Cursor::new(oversized), &mut output, &server).expect("serve ok");
        let out_str = String::from_utf8(output).expect("utf8");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: Value = serde_json::from_str(lines[0]).expect("first json");
        assert_eq!(first["error"]["code"], ERR_INVALID_REQUEST);
        let second: Value = serde_json::from_str(lines[1]).expect("second json");
        assert_eq!(second["id"], 6);
        assert_eq!(second["result"], json!({}));
    }
}
