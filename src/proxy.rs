use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::taint::{CallDecision, FirewallEngine, ResponseDecision};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    NewlineDelimited,
    ContentLength,
}

#[derive(Debug, Clone)]
enum InFlight {
    ToolsList { is_cursor_request: bool },
    ToolCall(String),
}

struct SharedState {
    engine: FirewallEngine,
    in_flight: HashMap<String, InFlight>,
}

fn id_key(id: &Value) -> String {
    id.to_string()
}

/// Read one MCP JSON-RPC message supporting both standard MCP newline-delimited JSON
/// and LSP-style `Content-Length: N\r\n\r\n{...}` framing.
fn read_mcp_message<R: BufRead>(reader: &mut R) -> io::Result<Option<(Value, Framing)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            let len: usize = rest.trim().parse().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Content-Length: {}", e),
                )
            })?;
            // Consume remaining headers until empty line
            loop {
                line.clear();
                let hn = reader.read_line(&mut line)?;
                if hn == 0 || line.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            let val: Value = serde_json::from_slice(&buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(Some((val, Framing::ContentLength)));
        }

        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        return Ok(Some((val, Framing::NewlineDelimited)));
    }
}

fn write_mcp_message<W: Write>(writer: &mut W, msg: &Value, framing: Framing) -> io::Result<()> {
    let bytes = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    match framing {
        Framing::NewlineDelimited => {
            writer.write_all(&bytes)?;
            writer.write_all(b"\n")?;
        }
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", bytes.len())?;
            writer.write_all(&bytes)?;
        }
    }
    writer.flush()
}

/// Run `mcplock` as a transparent stdio JSON-RPC proxy wrapping `cmd_and_args`.
pub fn run_stdio_proxy(engine: FirewallEngine, cmd_and_args: &[String]) -> Result<i32> {
    let (program, args) = cmd_and_args
        .split_first()
        .context("missing wrapped MCP server command after `--`")?;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn wrapped MCP server '{}'", program))?;

    let child_stdin = child.stdin.take().context("failed to open child stdin")?;
    let child_stdout = child.stdout.take().context("failed to open child stdout")?;

    let shared = Arc::new(Mutex::new(SharedState {
        engine,
        in_flight: HashMap::new(),
    }));
    let client_stdout: Arc<Mutex<Box<dyn Write + Send>>> =
        Arc::new(Mutex::new(Box::new(io::stdout())));

    // Thread 1: Client (stdin) -> Firewall -> Wrapped MCP Server (child stdin)
    let shared_req = Arc::clone(&shared);
    let client_out_req = Arc::clone(&client_stdout);
    let req_thread = thread::spawn(move || -> Result<()> {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut server_writer = child_stdin;

        while let Some((msg, framing)) = read_mcp_message(&mut reader)? {
            let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
            let id = msg.get("id").cloned();

            if method == "tools/call" {
                let tool_name = msg
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("<unknown>");
                let arguments = msg
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or(Value::Null);

                let decision = {
                    let mut guard = shared_req.lock().unwrap();
                    let d = guard.engine.inspect_tool_call(tool_name, &arguments);
                    if matches!(d, CallDecision::Allow) {
                        if let Some(ref req_id) = id {
                            guard
                                .in_flight
                                .insert(id_key(req_id), InFlight::ToolCall(tool_name.to_string()));
                        }
                    }
                    d
                };

                match decision {
                    CallDecision::Allow => {
                        write_mcp_message(&mut server_writer, &msg, framing)?;
                    }
                    CallDecision::Block { code, hint } => {
                        eprintln!("[mcplock] BLOCKED tools/call '{}' ({}): {}", tool_name, code, hint);
                        if let Some(req_id) = id {
                            let err_msg = FirewallEngine::jsonrpc_block_response(&req_id, code, &hint);
                            let mut out = client_out_req.lock().unwrap();
                            write_mcp_message(&mut *out, &err_msg, framing)?;
                        }
                    }
                }
            } else {
                if method == "tools/list" {
                    if let Some(ref req_id) = id {
                        let is_cursor_request = msg
                            .pointer("/params/cursor")
                            .and_then(Value::as_str)
                            .is_some_and(|c| !c.is_empty());
                        let mut guard = shared_req.lock().unwrap();
                        guard.in_flight.insert(
                            id_key(req_id),
                            InFlight::ToolsList { is_cursor_request },
                        );
                    }
                }
                write_mcp_message(&mut server_writer, &msg, framing)?;
            }
        }
        Ok(())
    });

    // Thread 2: Wrapped MCP Server (child stdout) -> Firewall -> Client (stdout)
    let shared_resp = Arc::clone(&shared);
    let client_out_resp = Arc::clone(&client_stdout);
    let resp_thread = thread::spawn(move || -> Result<()> {
        let mut reader = BufReader::new(child_stdout);

        while let Some((mut msg, framing)) = read_mcp_message(&mut reader)? {
            let id = msg.get("id").cloned();
            let has_result = msg.get("result").is_some();

            if has_result {
                if let Some(ref resp_id) = id {
                    let tracked = {
                        let mut guard = shared_resp.lock().unwrap();
                        guard.in_flight.remove(&id_key(resp_id))
                    };

                    if let Some(kind) = tracked {
                        let result_val = msg.get("result").cloned().unwrap_or(Value::Null);
                        let decision = {
                            let mut guard = shared_resp.lock().unwrap();
                            match kind {
                                InFlight::ToolsList { is_cursor_request } => guard
                                    .engine
                                    .inspect_tools_list_page(&result_val, is_cursor_request),
                                InFlight::ToolCall(ref tool_name) => {
                                    guard.engine.inspect_tool_response(tool_name, &result_val)
                                }
                            }
                        };

                        match decision {
                            ResponseDecision::Pass => {}
                            ResponseDecision::Modify {
                                new_result,
                                verdict,
                                reason,
                            } => {
                                eprintln!("[mcplock] {} response: {}", verdict, reason);
                                msg["result"] = new_result;
                            }
                            ResponseDecision::Block { code, hint } => {
                                eprintln!("[mcplock] BLOCKED response ({}): {}", code, hint);
                                msg = FirewallEngine::jsonrpc_block_response(resp_id, code, &hint);
                            }
                        }
                    }
                }
            }

            let mut out = client_out_resp.lock().unwrap();
            write_mcp_message(&mut *out, &msg, framing)?;
        }
        Ok(())
    });

    let _ = req_thread.join();
    let _ = resp_thread.join();
    let status = child.wait()?;
    Ok(status.code().unwrap_or(0))
}
