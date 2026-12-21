use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Utc;

use crate::cow::clone_workspace;
use crate::diff::compute_diff;
use crate::error::{Result, VeilError};
use crate::model::{CommandExecution, DiffSummary, TransactionMeta, TxStatus};
use crate::sandbox::{SandboxConfig, SandboxProfile, execute_in_shadow};
use crate::snapshot::scan_workspace;
use crate::store::VeilStore;

/// 新建并执行影子事务的配置
#[derive(Debug, Clone)]
pub struct RunOptions {
    pub workspace: PathBuf,
    pub command: Vec<String>,
    pub sandbox_enabled: bool,
    pub network_disabled: bool,
    pub deny_secrets: bool,
    pub profile: Option<SandboxProfile>,
    pub allow_write: Vec<PathBuf>,
    pub include_ignored: bool,
    pub capture_output: bool,
}

/// 单次影子事务执行结果
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub meta: TransactionMeta,
    pub diff: DiffSummary,
    pub exit_code: i32,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

/// 完整执行一次影子事务：CoW 克隆 -> 采集 BLAKE3 基线 -> OS 内核写隔离执行 -> 结构化差异审计
pub fn run_transaction(store: &VeilStore, opts: &RunOptions) -> Result<RunOutcome> {
    if opts.command.is_empty() {
        return Err(VeilError::EmptyCommand);
    }

    let workspace = opts
        .workspace
        .canonicalize()
        .map_err(|_| VeilError::InvalidWorkspace(opts.workspace.clone()))?;
    if !workspace.is_dir() || workspace.parent().is_none() {
        return Err(VeilError::InvalidWorkspace(workspace));
    }

    // 禁止对包含 veil 自身存储目录（如 $HOME）的祖先目录建影子，防止自递归拷贝
    let canon_store = store
        .root()
        .canonicalize()
        .unwrap_or_else(|_| store.root().to_path_buf());
    if canon_store.starts_with(&workspace) {
        return Err(VeilError::Sandbox(format!(
            "refusing to shadow `{}` because it contains veil's own store `{}`; run inside a project directory or set VEIL_HOME outside this directory",
            workspace.display(),
            canon_store.display()
        )));
    }

    let tx_id = VeilStore::generate_tx_id();
    let shadow_dir = store.shadow_dir(&tx_id);

    // 1. 瞬时 CoW 克隆工作区到影子目录
    let (clone_strategy, clone_elapsed_ms) = clone_workspace(&workspace, &shadow_dir)?;

    // 2. 直接对刚克隆出的 shadow_dir 并行扫描 BLAKE3 基线，确保基线与影子快照 100% 同一时间点一致
    let baseline = scan_workspace(&shadow_dir, opts.include_ignored)?;
    store.save_baseline(&tx_id, &baseline)?;

    // 3. 在 OS 内核写监狱中执行目标命令（真实工作区 100% 只读保护）
    let profile = opts
        .profile
        .unwrap_or_else(|| SandboxProfile::infer_from_command(&opts.command));
    let sandbox_cfg = SandboxConfig {
        origin_dir: workspace.clone(),
        shadow_dir: shadow_dir.clone(),
        enabled: opts.sandbox_enabled,
        network_disabled: opts.network_disabled,
        deny_secrets: opts.deny_secrets,
        profile,
        extra_allow_write: opts.allow_write.clone(),
        capture_output: opts.capture_output,
    };

    let exec_start = Instant::now();
    let spawn = execute_in_shadow(&opts.command, &sandbox_cfg)?;
    let elapsed_ms = exec_start.elapsed().as_millis();

    let now = Utc::now();
    let execution = CommandExecution {
        command: opts.command.clone(),
        exit_code: spawn.exit_code,
        elapsed_ms,
        executed_at: now,
        stdout_preview: spawn.stdout.as_deref().map(|s| truncate_preview(s, 4000)),
        stderr_preview: spawn.stderr.as_deref().map(|s| truncate_preview(s, 4000)),
    };

    let meta = TransactionMeta {
        id: tx_id.clone(),
        status: TxStatus::Pending,
        workspace: workspace.clone(),
        shadow_dir: shadow_dir.clone(),
        created_at: now,
        updated_at: now,
        clone_strategy,
        clone_elapsed_ms,
        sandbox_engine: spawn.engine,
        network_disabled: opts.network_disabled,
        secrets_denied: opts.deny_secrets,
        profile: profile.name().to_string(),
        include_ignored: opts.include_ignored,
        executions: vec![execution],
        applied_files: None,
    };
    store.save_meta(&meta)?;

    // 4. 计算结构化 Diff 与风险雷达
    let diff = compute_diff(&tx_id, &workspace, &shadow_dir, &baseline, false)?;

    Ok(RunOutcome {
        meta,
        diff,
        exit_code: spawn.exit_code,
        stdout: spawn.stdout,
        stderr: spawn.stderr,
    })
}

/// 在已有 Pending 影子事务中追加执行命令的配置
#[derive(Debug, Clone)]
pub struct ExecOptions {
    pub command: Vec<String>,
    pub sandbox_enabled: bool,
    pub network_disabled: bool,
    pub deny_secrets: bool,
    pub allow_write: Vec<PathBuf>,
    pub capture_output: bool,
}

/// 在一个已保留的 Pending 影子事务中追加执行验证命令（例如先 `veil run --keep -- claude ...`，再 `veil exec tx_... -- cargo test`）
pub fn exec_in_transaction(
    store: &VeilStore,
    tx_id: &str,
    opts: &ExecOptions,
) -> Result<RunOutcome> {
    if opts.command.is_empty() {
        return Err(VeilError::EmptyCommand);
    }

    let mut meta = store.load_meta(tx_id)?;
    if meta.status != TxStatus::Pending {
        return Err(VeilError::InvalidTxState {
            id: meta.id,
            status: meta.status.to_string(),
            expected: TxStatus::Pending.to_string(),
        });
    }
    if !meta.shadow_dir.exists() {
        return Err(VeilError::InvalidWorkspace(meta.shadow_dir));
    }

    let profile = SandboxProfile::infer_from_command(&opts.command);
    let sandbox_cfg = SandboxConfig {
        origin_dir: meta.workspace.clone(),
        shadow_dir: meta.shadow_dir.clone(),
        enabled: opts.sandbox_enabled,
        network_disabled: opts.network_disabled,
        deny_secrets: opts.deny_secrets,
        profile,
        extra_allow_write: opts.allow_write.clone(),
        capture_output: opts.capture_output,
    };

    let exec_start = Instant::now();
    let spawn = execute_in_shadow(&opts.command, &sandbox_cfg)?;
    let elapsed_ms = exec_start.elapsed().as_millis();

    let now = Utc::now();
    meta.executions.push(CommandExecution {
        command: opts.command.clone(),
        exit_code: spawn.exit_code,
        elapsed_ms,
        executed_at: now,
        stdout_preview: spawn.stdout.as_deref().map(|s| truncate_preview(s, 4000)),
        stderr_preview: spawn.stderr.as_deref().map(|s| truncate_preview(s, 4000)),
    });
    meta.updated_at = now;
    store.save_meta(&meta)?;

    let baseline = store.load_baseline(&meta.id)?;
    let diff = compute_diff(
        &meta.id,
        &meta.workspace,
        &meta.shadow_dir,
        &baseline,
        false,
    )?;

    Ok(RunOutcome {
        meta,
        diff,
        exit_code: spawn.exit_code,
        stdout: spawn.stdout,
        stderr: spawn.stderr,
    })
}

/// 查询指定事务的完整差异报告（支持是否携带 unified patch）
pub fn load_transaction_diff(
    store: &VeilStore,
    tx_id: &str,
    include_patch: bool,
) -> Result<(TransactionMeta, DiffSummary)> {
    let meta = store.load_meta(tx_id)?;
    if !meta.shadow_dir.exists() {
        return Err(VeilError::InvalidTxState {
            id: meta.id,
            status: meta.status.to_string(),
            expected: "pending (shadow still present)".to_string(),
        });
    }
    let baseline = store.load_baseline(&meta.id)?;
    let diff = compute_diff(
        &meta.id,
        &meta.workspace,
        &meta.shadow_dir,
        &baseline,
        include_patch,
    )?;
    Ok((meta, diff))
}

fn truncate_preview(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    format!("{}...\n[truncated {} bytes]", &s[..end], s.len() - end)
}

/// 将相对工作路径解析为绝对目录
pub fn resolve_workspace(dir: Option<&Path>) -> Result<PathBuf> {
    let raw = match dir {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir()?,
    };
    raw.canonicalize()
        .map_err(|_| VeilError::InvalidWorkspace(raw))
}
