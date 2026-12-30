use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Response, Server, StatusCode};

use crate::taint::{CallDecision, FirewallEngine, ResponseDecision};

/// Run `mcplock` as a Streamable HTTP / JSON-RPC MCP reverse proxy.
/// Intercepts `POST` JSON-RPC payloads (`tools/list`, `tools/call`) before forwarding
/// to `upstream_url`, enforcing the exact same lockfile, scanner, taint, and budget rules.
pub fn run_http_proxy(
    engine: FirewallEngine,
    listen_addr: &str,
    upstream_url: &str,
) -> Result<()> {
    let server = Server::http(listen_addr)
        .map_err(|e| anyhow::anyhow!("failed to bind HTTP proxy on {}: {}", listen_addr, e))?;
    let engine = Arc::new(Mutex::new(engine));
    let upstream = upstream_url.to_string();

    eprintln!(
        "[mcplock] Streamable HTTP MCP firewall listening on http://{} -> {}",
        listen_addr, upstream
    );

    for mut req in server.incoming_requests() {
        let path = req.url().to_string();

        // Health check endpoint
        if *req.method() == Method::Get && (path == "/health" || path == "/healthz") {
            let guard = engine.lock().unwrap();
            let body = json!({
                "status": "ok",
                "server": guard.server_name,
                "session_id": guard.session_id,
                "tainted": guard.state.tainted,
                "total_calls": guard.state.total_calls,
            })
            .to_string();
            let resp = json_response(200, body);
            let _ = req.respond(resp);
            continue;
        }

        if *req.method() != Method::Post {
            let _ = req.respond(json_response(
                405,
                json!({"error": "Method not allowed; send MCP JSON-RPC POST requests"}).to_string(),
            ));
            continue;
        }

        // Read incoming JSON-RPC body
        let mut body_str = String::new();
        if let Err(err) = req.as_reader().read_to_string(&mut body_str) {
            let _ = req.respond(json_response(
                400,
                json!({"error": format!("failed to read request body: {}", err)}).to_string(),
            ));
            continue;
        }

        let msg: Value = match serde_json::from_str(&body_str) {
            Ok(v) => v,
            Err(err) => {
                let _ = req.respond(json_response(
                    400,
                    json!({"error": format!("invalid JSON-RPC body: {}", err)}).to_string(),
                ));
                continue;
            }
        };

        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let req_id = msg.get("id").cloned().unwrap_or(Value::Null);
        let tool_name_opt = if method == "tools/call" {
            Some(
                msg.pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("<unknown>")
                    .to_string(),
            )
        } else {
            None
        };

        // Pre-call firewall check
        if let Some(ref tool_name) = tool_name_opt {
            let arguments = msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or(Value::Null);
            let decision = {
                let mut guard = engine.lock().unwrap();
                guard.inspect_tool_call(tool_name, &arguments)
            };
            if let CallDecision::Block { code, hint } = decision {
                eprintln!(
                    "[mcplock] BLOCKED HTTP tools/call '{}' ({}): {}",
                    tool_name, code, hint
                );
                let blocked = FirewallEngine::jsonrpc_block_response(&req_id, code, &hint);
                let _ = req.respond(json_response(200, blocked.to_string()));
                continue;
            }
        }

        // Forward to upstream MCP server, preserving auth & MCP session headers
        let mut upstream_req = ureq::post(&upstream).set("Content-Type", "application/json");
        for h in req.headers() {
            let name = h.field.as_str().as_str();
            if name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("mcp-session-id")
                || name.eq_ignore_ascii_case("accept")
            {
                upstream_req = upstream_req.set(name, h.value.as_str());
            }
        }

        let upstream_resp = match upstream_req.send_string(&body_str) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let txt = r.into_string().unwrap_or_default();
                let _ = req.respond(json_response(code, txt));
                continue;
            }
            Err(err) => {
                let _ = req.respond(json_response(
                    502,
                    json!({"error": format!("upstream MCP request failed: {}", err)}).to_string(),
                ));
                continue;
            }
        };

        let upstream_status = upstream_resp.status();
        let resp_text = match upstream_resp.into_string().context("read upstream body") {
            Ok(s) => s,
            Err(err) => {
                let _ = req.respond(json_response(
                    502,
                    json!({"error": err.to_string()}).to_string(),
                ));
                continue;
            }
        };

        // Inspect JSON-RPC response payload if valid JSON with a `result`
        let final_body = match serde_json::from_str::<Value>(&resp_text) {
            Ok(mut resp_json) if resp_json.get("result").is_some() => {
                let result_val = resp_json.get("result").cloned().unwrap_or(Value::Null);
                let decision = {
                    let mut guard = engine.lock().unwrap();
                    if method == "tools/list" {
                        let is_cursor_request = msg
                            .pointer("/params/cursor")
                            .and_then(Value::as_str)
                            .is_some_and(|c| !c.is_empty());
                        guard.inspect_tools_list_page(&result_val, is_cursor_request)
                    } else if let Some(ref tool_name) = tool_name_opt {
                        guard.inspect_tool_response(tool_name, &result_val)
                    } else {
                        ResponseDecision::Pass
                    }
                };

                match decision {
                    ResponseDecision::Pass => resp_json.to_string(),
                    ResponseDecision::Modify {
                        new_result,
                        verdict,
                        reason,
                    } => {
                        eprintln!("[mcplock] {} HTTP response: {}", verdict, reason);
                        resp_json["result"] = new_result;
                        resp_json.to_string()
                    }
                    ResponseDecision::Block { code, hint } => {
                        eprintln!("[mcplock] BLOCKED HTTP response ({}): {}", code, hint);
                        FirewallEngine::jsonrpc_block_response(&req_id, code, &hint).to_string()
                    }
                }
            }
            _ => resp_text,
        };

        let _ = req.respond(json_response(upstream_status, final_body));
    }

    Ok(())
}

fn json_response(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let header = Header::from_bytes("Content-Type", "application/json").unwrap();
    Response::from_string(body)
        .with_status_code(StatusCode(status))
        .with_header(header)
}
