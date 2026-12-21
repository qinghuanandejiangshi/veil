use std::fs;
use std::path::Path;

use serde_json::json;
use tempfile::TempDir;

use veil::apply::{ApplyOptions, apply_transaction, discard_transaction, undo_transaction};
use veil::error::VeilError;
use veil::mcp::handle_rpc_request;
use veil::model::{ChangeKind, RiskSeverity, TxStatus};
use veil::render::parse_index_selection;
use veil::runner::{
    ExecOptions, RunOptions, exec_in_transaction, load_transaction_diff, run_transaction,
};
use veil::store::VeilStore;

fn shell_cmd(script: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        vec!["cmd".to_string(), "/C".to_string(), script.to_string()]
    }
    #[cfg(not(windows))]
    {
        vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()]
    }
}

fn setup_workspace() -> (TempDir, TempDir, VeilStore) {
    let ws = TempDir::new().unwrap();
    let store_dir = TempDir::new().unwrap();
    let store = VeilStore::open(store_dir.path()).unwrap();

    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::write(
        ws.path().join("src/app.rs"),
        "fn main() {\n    println!(\"v1\");\n}\n",
    )
    .unwrap();
    fs::write(ws.path().join("README.md"), "# Demo Project\n").unwrap();
    fs::write(ws.path().join(".env"), "API_KEY=original\n").unwrap();
    (ws, store_dir, store)
}

#[test]
fn test_cow_shadow_selective_apply_and_atomic_undo() {
    let (ws, _store_dir, store) = setup_workspace();

    #[cfg(not(windows))]
    let script = r#"
        printf 'fn main() {\n    println!("v2");\n}\n' > src/app.rs
        mkdir -p src/newmod
        printf 'pub fn helper() {}\n' > src/newmod/mod.rs
        rm README.md
        printf 'API_KEY=leaked\n' > .env
    "#;
    #[cfg(windows)]
    let script = r#"echo fn main() { /* v2 */ } > src\app.rs && mkdir src\newmod && echo pub fn helper() {} > src\newmod\mod.rs && del README.md && echo API_KEY=leaked > .env"#;

    let outcome = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(script),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.meta.status, TxStatus::Pending);

    // 1. 确认真实工作区 100% 零触碰
    assert_eq!(
        fs::read_to_string(ws.path().join("src/app.rs")).unwrap(),
        "fn main() {\n    println!(\"v1\");\n}\n"
    );
    assert!(ws.path().join("README.md").exists());
    assert!(!ws.path().join("src/newmod/mod.rs").exists());
    assert_eq!(
        fs::read_to_string(ws.path().join(".env")).unwrap(),
        "API_KEY=original\n"
    );

    // 2. 确认差异分类与高危风险雷达准确识别
    assert_eq!(outcome.diff.stats.modified, 2); // src/app.rs + .env
    assert_eq!(outcome.diff.stats.added, 1); // src/newmod/mod.rs
    assert_eq!(outcome.diff.stats.deleted, 1); // README.md
    assert!(
        outcome
            .diff
            .risks
            .iter()
            .any(|r| r.code == "FILE_DELETED" && r.severity == RiskSeverity::Critical)
    );
    assert!(
        outcome
            .diff
            .risks
            .iter()
            .any(|r| r.code == "SECRET_FILE_TOUCHED" && r.severity == RiskSeverity::Critical)
    );

    // 3. 选择性合入：仅接受 src/app.rs 与 src/newmod/mod.rs，拒绝删 README.md 和改 .env
    let apply_res = apply_transaction(
        &store,
        &outcome.meta.id,
        &ApplyOptions {
            include_paths: vec!["src/app.rs".to_string(), "src/newmod/mod.rs".to_string()],
            exclude_paths: Vec::new(),
            force: false,
            keep_shadow: false,
        },
    )
    .unwrap();
    assert_eq!(apply_res.applied_count, 2);
    assert_eq!(apply_res.skipped_count, 2);

    assert!(
        fs::read_to_string(ws.path().join("src/app.rs"))
            .unwrap()
            .contains("v2")
    );
    assert!(ws.path().join("src/newmod/mod.rs").exists());
    assert!(ws.path().join("README.md").exists());
    assert_eq!(
        fs::read_to_string(ws.path().join(".env")).unwrap(),
        "API_KEY=original\n"
    );

    // 4. 原子回滚：恢复 src/app.rs 到精确原始字节，并删除新增的 src/newmod/mod.rs 与空目录
    let undo_res = undo_transaction(&store, &outcome.meta.id, false).unwrap();
    assert_eq!(undo_res.restored_count, 1);
    assert_eq!(undo_res.removed_count, 1);
    assert_eq!(
        fs::read_to_string(ws.path().join("src/app.rs")).unwrap(),
        "fn main() {\n    println!(\"v1\");\n}\n"
    );
    assert!(!ws.path().join("src/newmod/mod.rs").exists());
    assert!(!ws.path().join("src/newmod").exists());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn test_kernel_write_jail_blocks_absolute_path_escape() {
    let (ws, _store_dir, store) = setup_workspace();

    // 恶意命令试图通过绝对路径直接改写原工作区文件
    let script = r#"
        echo "SHADOW_WRITE_OK" > src/app.rs
        echo "PWNED" > "$VEIL_ORIGIN_DIR/README.md" 2>&1 || true
    "#;

    let outcome = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(script),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    // 影子内写入成功，但真实工作区 README.md 被 OS 内核拦截、纹丝不动
    assert_eq!(
        fs::read_to_string(ws.path().join("README.md")).unwrap(),
        "# Demo Project\n"
    );
    assert_eq!(outcome.diff.stats.modified, 1);
    assert_eq!(outcome.diff.changes[0].path, "src/app.rs");
}

#[test]
fn test_three_way_concurrent_drift_guard() {
    let (ws, _store_dir, store) = setup_workspace();

    #[cfg(not(windows))]
    let script = "printf 'agent-edit\n' > src/app.rs";
    #[cfg(windows)]
    let script = "echo agent-edit > src\\app.rs";

    let outcome = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(script),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    // 模拟用户在 Agent 运行期间，在 IDE 中并发修改了真实工作区的同一个文件
    fs::write(ws.path().join("src/app.rs"), "human-concurrent-edit\n").unwrap();

    // 默认 apply 必须检测到并发漂移并拒绝覆盖
    let err = apply_transaction(&store, &outcome.meta.id, &ApplyOptions::default()).unwrap_err();
    assert!(matches!(err, VeilError::DriftConflict { count: 1, .. }));
    assert_eq!(
        fs::read_to_string(ws.path().join("src/app.rs")).unwrap(),
        "human-concurrent-edit\n"
    );

    // 显式 force 才允许强制覆盖
    let forced = apply_transaction(
        &store,
        &outcome.meta.id,
        &ApplyOptions {
            force: true,
            ..ApplyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(forced.applied_count, 1);
    assert!(
        fs::read_to_string(ws.path().join("src/app.rs"))
            .unwrap()
            .contains("agent-edit")
    );
}

#[cfg(unix)]
#[test]
fn test_symlink_escape_attack_is_flagged_and_blocked() {
    let (ws, _store_dir, store) = setup_workspace();

    let script = "ln -s /etc/hosts evil_link";
    let outcome = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(script),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    assert!(
        outcome
            .diff
            .risks
            .iter()
            .any(|r| r.code == "SYMLINK_ESCAPE" && r.severity == RiskSeverity::Critical)
    );

    let err = apply_transaction(&store, &outcome.meta.id, &ApplyOptions::default()).unwrap_err();
    assert!(matches!(err, VeilError::SecurityViolation { .. }));
    assert!(!ws.path().join("evil_link").exists());
}

#[test]
fn test_exec_in_kept_shadow_and_discard() {
    let (ws, _store_dir, store) = setup_workspace();

    #[cfg(not(windows))]
    let step1 = "printf 'step1\n' > notes.txt";
    #[cfg(windows)]
    let step1 = "echo step1 > notes.txt";

    let first = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(step1),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    #[cfg(not(windows))]
    let step2 = "printf 'step2\n' >> notes.txt && cat notes.txt";
    #[cfg(windows)]
    let step2 = "echo step2 >> notes.txt && type notes.txt";

    let second = exec_in_transaction(
        &store,
        &first.meta.id,
        &ExecOptions {
            command: shell_cmd(step2),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            allow_write: Vec::new(),
            capture_output: true,
        },
    )
    .unwrap();

    assert_eq!(second.exit_code, 0);
    assert!(second.stdout.unwrap_or_default().contains("step2"));
    let (_, full_diff) = load_transaction_diff(&store, &first.meta.id, true).unwrap();
    assert_eq!(full_diff.changes.len(), 1);
    assert_eq!(full_diff.changes[0].kind, ChangeKind::Added);
    assert!(
        full_diff.changes[0]
            .unified_diff
            .as_deref()
            .unwrap()
            .contains("step2")
    );

    discard_transaction(&store, &first.meta.id).unwrap();
    assert!(!Path::new(&first.meta.shadow_dir).exists());
    assert!(!ws.path().join("notes.txt").exists());
}

#[test]
fn test_mcp_jsonrpc_full_lifecycle() {
    let (ws, _store_dir, store) = setup_workspace();

    let init = handle_rpc_request(
        &store,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "veil");

    let list = handle_rpc_request(
        &store,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    assert!(list["result"]["tools"].as_array().unwrap().len() >= 6);

    #[cfg(not(windows))]
    let cmd = "printf 'mcp-updated\n' > src/app.rs";
    #[cfg(windows)]
    let cmd = "echo mcp-updated > src\\app.rs";

    let run_resp = handle_rpc_request(
        &store,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "veil_run",
                "arguments": {
                    "workspace": ws.path().to_string_lossy(),
                    "command": cmd
                }
            }
        }),
    );
    assert!(run_resp["result"]["isError"].is_null());
    let run_text = run_resp["result"]["content"][0]["text"].as_str().unwrap();
    let run_json: serde_json::Value = serde_json::from_str(run_text).unwrap();
    let tx_id = run_json["tx_id"].as_str().unwrap().to_string();

    // Apply via MCP
    let apply_resp = handle_rpc_request(
        &store,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "veil_apply",
                "arguments": { "tx_id": tx_id }
            }
        }),
    );
    assert!(apply_resp["result"]["isError"].is_null());
    assert!(
        fs::read_to_string(ws.path().join("src/app.rs"))
            .unwrap()
            .contains("mcp-updated")
    );

    // Undo via MCP
    let undo_resp = handle_rpc_request(
        &store,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "veil_undo",
                "arguments": { "tx_id": tx_id }
            }
        }),
    );
    assert!(undo_resp["result"]["isError"].is_null());
    assert_eq!(
        fs::read_to_string(ws.path().join("src/app.rs")).unwrap(),
        "fn main() {\n    println!(\"v1\");\n}\n"
    );
}

#[test]
fn test_parse_index_selection_ranges() {
    assert_eq!(parse_index_selection("1, 3, 5-7", 10), vec![0, 2, 4, 5, 6]);
    assert_eq!(parse_index_selection("2-4 2", 3), vec![1, 2]);
    assert_eq!(parse_index_selection("0, 99", 3), Vec::<usize>::new());
}

#[test]
fn test_prune_reclaims_unreferenced_blake3_objects() {
    let (ws, _store_dir, store) = setup_workspace();

    #[cfg(not(windows))]
    let script = "printf 'v2-content\n' > src/app.rs";
    #[cfg(windows)]
    let script = "echo v2-content > src\\app.rs";

    let outcome = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(script),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    apply_transaction(&store, &outcome.meta.id, &ApplyOptions::default()).unwrap();
    // Applied 状态下默认 prune 不删除活跃 undo 所需的对象
    let kept = store.prune(None, false).unwrap();
    assert_eq!(kept.removed_tx, 0);
    assert_eq!(kept.removed_objects, 0);

    // 回滚后再 prune：事务与不再被引用的 BLAKE3 对象一并回收
    undo_transaction(&store, &outcome.meta.id, false).unwrap();
    let cleaned = store.prune(None, false).unwrap();
    assert_eq!(cleaned.removed_tx, 1);
    assert_eq!(cleaned.removed_objects, 1);
    assert!(cleaned.reclaimed_bytes > 0);
}

#[cfg(target_os = "macos")]
#[test]
fn test_macos_no_net_blocks_outbound_ip() {
    let (ws, _store_dir, store) = setup_workspace();

    let script =
        r#"python3 -c 'import socket; socket.create_connection(("1.1.1.1", 80), timeout=1)'"#;
    let outcome = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(script),
            sandbox_enabled: true,
            network_disabled: true,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    assert_ne!(outcome.exit_code, 0);
    let stderr = outcome.stderr.unwrap_or_default();
    assert!(
        stderr.contains("Operation not permitted") || stderr.contains("PermissionError"),
        "expected Seatbelt network block, got stderr: {stderr}"
    );
}

#[test]
fn test_refuses_shadowing_ancestor_of_veil_store() {
    let parent = TempDir::new().unwrap();
    let nested_store = VeilStore::open(parent.path().join(".cache/veil")).unwrap();

    let err = run_transaction(
        &nested_store,
        &RunOptions {
            workspace: parent.path().to_path_buf(),
            command: shell_cmd("echo hi"),
            sandbox_enabled: false,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap_err();

    assert!(matches!(err, VeilError::Sandbox(_)));
}

#[test]
fn test_diff_patch_is_compatible_with_git_apply() {
    let (ws, _store_dir, store) = setup_workspace();

    // 初始化临时 Git 仓库以便用真实 `git apply --check` 验证补丁规范性
    let git_ok = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(ws.path())
        .status()
        .is_ok_and(|s| s.success());
    if !git_ok {
        return;
    }

    #[cfg(not(windows))]
    let script = r#"
        printf 'fn main() {\n    println!("v2");\n}\n' > src/app.rs
        printf 'new file line\n' > src/extra.rs
        rm README.md
    "#;
    #[cfg(windows)]
    let script = r#"echo fn main() { /* v2 */ } > src\app.rs && echo new file line > src\extra.rs && del README.md"#;

    let outcome = run_transaction(
        &store,
        &RunOptions {
            workspace: ws.path().to_path_buf(),
            command: shell_cmd(script),
            sandbox_enabled: true,
            network_disabled: false,
            deny_secrets: false,
            profile: None,
            allow_write: Vec::new(),
            include_ignored: false,
            capture_output: true,
        },
    )
    .unwrap();

    let (_, full_diff) = load_transaction_diff(&store, &outcome.meta.id, true).unwrap();
    let mut combined_patch = String::new();
    for c in &full_diff.changes {
        if let Some(p) = &c.unified_diff {
            combined_patch.push_str(p);
        }
    }
    let patch_file = ws.path().join(".veil_test.patch");
    fs::write(&patch_file, &combined_patch).unwrap();

    let check = std::process::Command::new("git")
        .args(["apply", "--check", patch_file.to_str().unwrap()])
        .current_dir(ws.path())
        .output()
        .unwrap();
    let _ = fs::remove_file(&patch_file);

    assert!(
        check.status.success(),
        "git apply --check failed: {}\npatch:\n{combined_patch}",
        String::from_utf8_lossy(&check.stderr)
    );
}
