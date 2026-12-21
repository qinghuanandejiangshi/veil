use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::apply::{ApplyOptions, apply_transaction, discard_transaction, undo_transaction};
use crate::error::Result;
use crate::model::TxStatus;
use crate::runner::{
    ExecOptions, RunOptions, exec_in_transaction, load_transaction_diff, run_transaction,
};
use crate::sandbox::SandboxProfile;
use crate::store::VeilStore;

/// 启动零依赖标准 JSON-RPC 2.0 stdio MCP Server
/// 供 Claude Code / Cursor / Codex 等 AI Agent 在影子里安全试跑、审计 Diff、按需合入与原子回滚
pub fn run_mcp_server() -> Result<()> {
    let store = VeilStore::open_default()?;
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Invalid JSON: {e}") }
                });
                writeln!(stdout, "{err_resp}")?;
                stdout.flush()?;
                continue;
            }
        };

        // 忽略无 id 的 JSON-RPC notification
        if req.get("id").is_none() {
            continue;
        }

        let resp = handle_rpc_request(&store, &req);
        writeln!(stdout, "{resp}")?;
        stdout.flush()?;
    }

    Ok(())
}

/// 处理单条 JSON-RPC 2.0 请求（公开导出以便集成测试直接断言协议行为）
pub fn handle_rpc_request(store: &VeilStore, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "veil",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match dispatch_tool(store, tool_name, &args) {
                Ok(payload) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                        }]
                    }
                }),
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": msg }]
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {other}")
            }
        }),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "veil_run",
            "description": "Execute a shell command inside a zero-copy Copy-on-Write shadow clone of the workspace with OS kernel write-jail isolation. Returns transaction ID, exit code, stdout/stderr, file change summary, and security risk alerts without modifying the real workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "workspace": { "type": "string", "description": "Absolute path to the target workspace directory." },
                    "command": { "type": "string", "description": "Shell command to execute inside the shadow (run via /bin/sh -c on Unix)." },
                    "no_net": { "type": "boolean", "description": "Block outbound network access inside the sandbox (default: false)." },
                    "deny_secrets": { "type": "boolean", "description": "Block reading ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube credentials (default: true)." },
                    "profile": { "type": "string", "description": "Optional sandbox profile: strict | claude | codex | cargo | node." }
                },
                "required": ["workspace", "command"]
            }
        },
        {
            "name": "veil_exec",
            "description": "Run a follow-up verification command (e.g., cargo test or pytest) inside an existing pending shadow transaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": { "type": "string", "description": "Pending transaction ID returned by veil_run." },
                    "command": { "type": "string", "description": "Shell command to execute inside the existing shadow." },
                    "no_net": { "type": "boolean", "description": "Block outbound network access (default: false)." }
                },
                "required": ["tx_id", "command"]
            }
        },
        {
            "name": "veil_diff",
            "description": "Inspect the full unified diff and risk radar alerts of a pending shadow transaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": { "type": "string", "description": "Transaction ID (defaults to latest pending transaction)." },
                    "include_patch": { "type": "boolean", "description": "Include line-by-line unified diff patches (default: true)." }
                }
            }
        },
        {
            "name": "veil_apply",
            "description": "Atomically apply all or selected files from a pending shadow transaction into the real workspace with 3-way drift guard and BLAKE3 undo journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": { "type": "string", "description": "Transaction ID to apply." },
                    "files": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of relative file paths to selectively apply (empty applies all)."
                    },
                    "exclude": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of relative file paths to exclude."
                    },
                    "force": { "type": "boolean", "description": "Ignore concurrent drift conflicts (default: false)." }
                },
                "required": ["tx_id"]
            }
        },
        {
            "name": "veil_undo",
            "description": "Atomically roll back an applied transaction to its exact pre-apply byte state using the BLAKE3 undo journal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": { "type": "string", "description": "Applied transaction ID (defaults to latest applied)." },
                    "force": { "type": "boolean", "description": "Force rollback even if files changed after apply (default: false)." }
                }
            }
        },
        {
            "name": "veil_discard",
            "description": "Discard a pending shadow transaction and clean up its shadow copy without touching the real workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_id": { "type": "string", "description": "Pending transaction ID to discard." }
                },
                "required": ["tx_id"]
            }
        },
        {
            "name": "veil_list",
            "description": "List recent veil shadow transactions and their statuses (pending, applied, rolled_back, discarded).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "Maximum number of transactions to return (default: 20)." }
                }
            }
        }
    ])
}

fn dispatch_tool(
    store: &VeilStore,
    name: &str,
    args: &Value,
) -> std::result::Result<Value, String> {
    match name {
        "veil_run" => {
            let workspace = args
                .get("workspace")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument `workspace`".to_string())?;
            let command_str = args
                .get("command")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument `command`".to_string())?;
            let no_net = args.get("no_net").and_then(Value::as_bool).unwrap_or(false);
            let deny_secrets = args
                .get("deny_secrets")
                .and_then(Value::as_bool)
                .unwrap_or(cfg!(target_os = "macos"));
            let profile = match args.get("profile").and_then(Value::as_str) {
                Some(p) => Some(SandboxProfile::parse(p).map_err(|e| e.to_string())?),
                None => None,
            };

            let cmd = wrap_shell_command(command_str);
            let outcome = run_transaction(
                store,
                &RunOptions {
                    workspace: PathBuf::from(workspace),
                    command: cmd,
                    sandbox_enabled: true,
                    network_disabled: no_net,
                    deny_secrets,
                    profile,
                    allow_write: Vec::new(),
                    include_ignored: false,
                    capture_output: true,
                },
            )
            .map_err(|e| e.to_string())?;

            Ok(json!({
                "tx_id": outcome.meta.id,
                "status": outcome.meta.status,
                "exit_code": outcome.exit_code,
                "clone_strategy": outcome.meta.clone_strategy,
                "clone_elapsed_ms": outcome.meta.clone_elapsed_ms,
                "sandbox_engine": outcome.meta.sandbox_engine,
                "stdout": outcome.stdout.unwrap_or_default(),
                "stderr": outcome.stderr.unwrap_or_default(),
                "stats": outcome.diff.stats,
                "risks": outcome.diff.risks,
                "changed_files": outcome.diff.changes.iter().map(|c| json!({
                    "path": c.path,
                    "kind": c.kind,
                    "lines_added": c.lines_added,
                    "lines_removed": c.lines_removed,
                    "is_binary": c.is_binary
                })).collect::<Vec<_>>()
            }))
        }
        "veil_exec" => {
            let tx_id = args
                .get("tx_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument `tx_id`".to_string())?;
            let command_str = args
                .get("command")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument `command`".to_string())?;
            let no_net = args.get("no_net").and_then(Value::as_bool).unwrap_or(false);
            let resolved = store
                .resolve_tx_id(Some(tx_id), Some(TxStatus::Pending))
                .map_err(|e| e.to_string())?;

            let outcome = exec_in_transaction(
                store,
                &resolved,
                &ExecOptions {
                    command: wrap_shell_command(command_str),
                    sandbox_enabled: true,
                    network_disabled: no_net,
                    deny_secrets: cfg!(target_os = "macos"),
                    allow_write: Vec::new(),
                    capture_output: true,
                },
            )
            .map_err(|e| e.to_string())?;

            Ok(json!({
                "tx_id": outcome.meta.id,
                "exit_code": outcome.exit_code,
                "stdout": outcome.stdout.unwrap_or_default(),
                "stderr": outcome.stderr.unwrap_or_default(),
                "stats": outcome.diff.stats,
                "risks": outcome.diff.risks
            }))
        }
        "veil_diff" => {
            let raw_id = args.get("tx_id").and_then(Value::as_str);
            let include_patch = args
                .get("include_patch")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let resolved = store
                .resolve_tx_id(raw_id, Some(TxStatus::Pending))
                .map_err(|e| e.to_string())?;
            let (_, diff) = load_transaction_diff(store, &resolved, include_patch)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(diff).map_err(|e| e.to_string())
        }
        "veil_apply" => {
            let tx_id = args
                .get("tx_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument `tx_id`".to_string())?;
            let resolved = store
                .resolve_tx_id(Some(tx_id), Some(TxStatus::Pending))
                .map_err(|e| e.to_string())?;
            let include_paths = read_string_array(args, "files");
            let exclude_paths = read_string_array(args, "exclude");
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);

            let res = apply_transaction(
                store,
                &resolved,
                &ApplyOptions {
                    include_paths,
                    exclude_paths,
                    force,
                    keep_shadow: false,
                },
            )
            .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "veil_undo" => {
            let raw_id = args.get("tx_id").and_then(Value::as_str);
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let resolved = store
                .resolve_tx_id(raw_id, Some(TxStatus::Applied))
                .map_err(|e| e.to_string())?;
            let res = undo_transaction(store, &resolved, force).map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "veil_discard" => {
            let tx_id = args
                .get("tx_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument `tx_id`".to_string())?;
            let resolved = store
                .resolve_tx_id(Some(tx_id), Some(TxStatus::Pending))
                .map_err(|e| e.to_string())?;
            discard_transaction(store, &resolved).map_err(|e| e.to_string())?;
            Ok(json!({ "tx_id": resolved, "status": "discarded" }))
        }
        "veil_list" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(20, |n| usize::try_from(n).unwrap_or(20));
            let list: Vec<_> = store
                .list_transactions()
                .map_err(|e| e.to_string())?
                .into_iter()
                .take(limit)
                .collect();
            serde_json::to_value(list).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn read_string_array(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn wrap_shell_command(cmd: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        vec!["cmd".to_string(), "/C".to_string(), cmd.to_string()]
    }
    #[cfg(not(windows))]
    {
        vec!["/bin/sh".to_string(), "-c".to_string(), cmd.to_string()]
    }
}
