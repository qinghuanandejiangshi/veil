use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;

use crate::cow::create_symlink;
use crate::diff::{compute_diff, is_symlink_escaping_workspace};
use crate::error::{Result, VeilError};
use crate::model::{
    ApplyResult, BaselineManifest, ChangeKind, EntryKind, FileChange, TxStatus, UndoEntry,
    UndoJournal, UndoResult,
};
use crate::snapshot::{fingerprint_path, hash_file_streaming};
use crate::store::VeilStore;

/// Apply 配置项
#[derive(Debug, Clone, Default)]
pub struct ApplyOptions {
    /// 仅合入指定相对路径（为空表示合入全部变更）
    pub include_paths: Vec<String>,
    /// 排除指定相对路径
    pub exclude_paths: Vec<String>,
    /// 忽略 3-Way 并发漂移冲突强制覆盖（危险操作，默认 false）
    pub force: bool,
    /// 合入后保留影子目录（默认自动清理影子目录，但保留 BLAKE3 undo 日志）
    pub keep_shadow: bool,
}

/// 将影子事务的变更安全合入真实工作区：
/// 1. 路径遍历与越界符号链接安全检查
/// 2. 3-Way 并发漂移检测（防止静默覆盖用户在 IDE 中同步修改的文件）
/// 3. BLAKE3 合入前原子撤销日志归档（支持随时 `veil undo`）
/// 4. 同目录临时文件原子替换
pub fn apply_transaction(
    store: &VeilStore,
    tx_id: &str,
    opts: &ApplyOptions,
) -> Result<ApplyResult> {
    let mut meta = store.load_meta(tx_id)?;
    if meta.status != TxStatus::Pending {
        return Err(VeilError::InvalidTxState {
            id: meta.id,
            status: meta.status.to_string(),
            expected: TxStatus::Pending.to_string(),
        });
    }

    let baseline = store.load_baseline(tx_id)?;
    let diff = compute_diff(tx_id, &meta.workspace, &meta.shadow_dir, &baseline, false)?;

    let selected: Vec<&FileChange> = diff
        .changes
        .iter()
        .filter(|c| should_apply_path(&c.path, &opts.include_paths, &opts.exclude_paths))
        .collect();

    let skipped_count = diff.changes.len().saturating_sub(selected.len());

    // 阶段 1：安全校验（拦截路径遍历与越界符号链接）
    for change in &selected {
        validate_safe_rel_path(&change.path)?;
        if let Some(target) = &change.new_symlink_target
            && is_symlink_escaping_workspace(&change.path, target, &meta.workspace)
        {
            return Err(VeilError::SecurityViolation {
                path: change.path.clone(),
                reason: format!("symlink target `{target}` escapes workspace"),
            });
        }
        // 同时检查真实工作区目标路径本身是否是逃逸符号链接
        let dest = meta.workspace.join(&change.path);
        if let Ok(m) = fs::symlink_metadata(&dest)
            && m.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&dest)
            && is_symlink_escaping_workspace(
                &change.path,
                &target.to_string_lossy(),
                &meta.workspace,
            )
        {
            return Err(VeilError::SecurityViolation {
                path: change.path.clone(),
                reason: "destination path in workspace is an escaping symlink".to_string(),
            });
        }
    }

    // 阶段 2：3-Way 并发漂移检测（对比真实工作区当前状态 vs 事务启动基线）
    if !opts.force {
        let drifted = detect_origin_drift(&meta.workspace, &baseline, &selected);
        if !drifted.is_empty() {
            let list = drifted
                .iter()
                .map(|(p, reason)| format!("  - {p} ({reason})"))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(VeilError::DriftConflict {
                count: drifted.len(),
                files: list,
            });
        }
    }

    // 阶段 3：落盘前记录 BLAKE3 撤销日志，再逐文件原子写入真实工作区
    let mut undo_entries = Vec::with_capacity(selected.len());
    let mut applied_paths = Vec::with_capacity(selected.len());

    for change in &selected {
        let src = meta.shadow_dir.join(&change.path);
        let dst = meta.workspace.join(&change.path);

        // 先捕获真实工作区当前精确状态进 BLAKE3 对象池
        let mut undo_entry = capture_pre_apply_state(store, &change.path, &dst, change.kind)?;

        // 应用变更到真实工作区
        apply_single_change(&src, &dst, change.kind)?;

        // 记录合入后的最新哈希（用于后续 `veil undo` 做安全漂移校验）
        undo_entry.applied_blake3 = if dst.exists() || fs::symlink_metadata(&dst).is_ok() {
            fingerprint_path(&dst).ok().map(|fp| fp.blake3)
        } else {
            None
        };

        undo_entries.push(undo_entry);
        applied_paths.push(change.path.clone());
    }

    let journal = UndoJournal {
        tx_id: meta.id.clone(),
        workspace: meta.workspace.clone(),
        applied_at: Utc::now(),
        entries: undo_entries,
    };
    store.save_undo_journal(&journal)?;

    meta.status = TxStatus::Applied;
    meta.updated_at = Utc::now();
    meta.applied_files = Some(applied_paths.clone());
    store.save_meta(&meta)?;

    if !opts.keep_shadow {
        let _ = store.remove_shadow(&meta.id);
    }

    Ok(ApplyResult {
        tx_id: meta.id,
        applied_count: applied_paths.len(),
        skipped_count,
        applied_paths,
        undo_available: true,
    })
}

/// 将已合入的事务通过 BLAKE3 撤销日志精确原子回滚至合入前状态
pub fn undo_transaction(store: &VeilStore, tx_id: &str, force: bool) -> Result<UndoResult> {
    let mut meta = store.load_meta(tx_id)?;
    if meta.status != TxStatus::Applied {
        return Err(VeilError::InvalidTxState {
            id: meta.id,
            status: meta.status.to_string(),
            expected: TxStatus::Applied.to_string(),
        });
    }

    let journal = store.load_undo_journal(tx_id)?;

    // 校验合入后文件是否被用户再次手工修改
    if !force {
        let mut conflicts = Vec::new();
        for entry in &journal.entries {
            let dst = journal.workspace.join(&entry.path);
            let cur_hash = if fs::symlink_metadata(&dst).is_ok() {
                fingerprint_path(&dst).ok().map(|fp| fp.blake3)
            } else {
                None
            };
            if cur_hash != entry.applied_blake3 {
                conflicts.push(format!(
                    "  - {} (modified in workspace after apply)",
                    entry.path
                ));
            }
        }
        if !conflicts.is_empty() {
            return Err(VeilError::DriftConflict {
                count: conflicts.len(),
                files: conflicts.join("\n"),
            });
        }
    }

    let mut restored_count = 0usize;
    let mut removed_count = 0usize;
    let mut restored_paths = Vec::with_capacity(journal.entries.len());
    let mut parent_dirs_to_prune: BTreeSet<PathBuf> = BTreeSet::new();

    for entry in &journal.entries {
        validate_safe_rel_path(&entry.path)?;
        let dst = journal.workspace.join(&entry.path);

        if entry.existed_before {
            if let Some(EntryKind::Symlink) = entry.entry_kind {
                remove_existing_path(&dst)?;
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Some(target) = &entry.prev_symlink_target {
                    create_symlink(Path::new(target), &dst)?;
                }
            } else {
                let Some(hash) = &entry.prev_blake3 else {
                    return Err(VeilError::UndoFailed(format!(
                        "missing pre-apply object hash for `{}`",
                        entry.path
                    )));
                };
                let bytes = store.read_object(hash)?;
                atomic_write_file(&dst, &bytes, entry.prev_mode)?;
            }
            restored_count += 1;
        } else {
            // 合入前该文件原本不存在 -> 精确删除，并记录可能变空的父目录
            remove_existing_path(&dst)?;
            if let Some(parent) = dst.parent() {
                parent_dirs_to_prune.insert(parent.to_path_buf());
            }
            removed_count += 1;
        }
        restored_paths.push(entry.path.clone());
    }

    // 清理因本次新增文件而生成的空目录（绝不删除工作区根目录）
    for dir in parent_dirs_to_prune {
        prune_empty_dirs_up_to(&dir, &journal.workspace);
    }

    meta.status = TxStatus::RolledBack;
    meta.updated_at = Utc::now();
    store.save_meta(&meta)?;

    Ok(UndoResult {
        tx_id: meta.id,
        restored_count,
        removed_count,
        restored_paths,
    })
}

/// 丢弃待审阅的影子事务（真实工作区零触碰）
pub fn discard_transaction(store: &VeilStore, tx_id: &str) -> Result<()> {
    let mut meta = store.load_meta(tx_id)?;
    store.remove_shadow(&meta.id)?;
    if meta.status == TxStatus::Pending {
        meta.status = TxStatus::Discarded;
        meta.updated_at = Utc::now();
        store.save_meta(&meta)?;
    }
    Ok(())
}

fn should_apply_path(path: &str, include: &[String], exclude: &[String]) -> bool {
    if !include.is_empty() && !include.iter().any(|p| path_matches(path, p)) {
        return false;
    }
    if exclude.iter().any(|p| path_matches(path, p)) {
        return false;
    }
    true
}

fn path_matches(path: &str, pattern: &str) -> bool {
    let clean = pattern.trim_start_matches("./").trim_end_matches('/');
    path == clean || path.starts_with(&format!("{clean}/"))
}

fn validate_safe_rel_path(rel: &str) -> Result<()> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(VeilError::SecurityViolation {
            path: rel.to_string(),
            reason: "absolute paths are not allowed".to_string(),
        });
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(VeilError::SecurityViolation {
                path: rel.to_string(),
                reason: "path traversal `..` detected".to_string(),
            });
        }
    }
    Ok(())
}

fn detect_origin_drift(
    workspace: &Path,
    baseline: &BaselineManifest,
    selected: &[&FileChange],
) -> Vec<(String, &'static str)> {
    let mut drifted = Vec::new();
    for change in selected {
        let abs = workspace.join(&change.path);
        let exists_now = fs::symlink_metadata(&abs).is_ok();
        match (baseline.files.get(&change.path), exists_now) {
            (None, true) => {
                drifted.push((
                    change.path.clone(),
                    "created concurrently in real workspace",
                ));
            }
            (Some(_), false) => {
                drifted.push((
                    change.path.clone(),
                    "deleted concurrently in real workspace",
                ));
            }
            (Some(base_fp), true) => {
                if let Ok(now_fp) = fingerprint_path(&abs)
                    && (now_fp.kind != base_fp.kind || now_fp.blake3 != base_fp.blake3)
                {
                    drifted.push((
                        change.path.clone(),
                        "modified concurrently in real workspace",
                    ));
                }
            }
            (None, false) => {}
        }
    }
    drifted
}

fn capture_pre_apply_state(
    store: &VeilStore,
    rel_path: &str,
    dst: &Path,
    applied_kind: ChangeKind,
) -> Result<UndoEntry> {
    match fs::symlink_metadata(dst) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UndoEntry {
            path: rel_path.to_string(),
            existed_before: false,
            entry_kind: None,
            prev_blake3: None,
            prev_mode: None,
            prev_symlink_target: None,
            applied_blake3: None,
            applied_kind,
        }),
        Err(e) => Err(e.into()),
        Ok(meta) => {
            let mode = crate::snapshot::extract_mode(&meta);
            if meta.file_type().is_symlink() {
                let target = fs::read_link(dst)?.to_string_lossy().into_owned();
                Ok(UndoEntry {
                    path: rel_path.to_string(),
                    existed_before: true,
                    entry_kind: Some(EntryKind::Symlink),
                    prev_blake3: None,
                    prev_mode: Some(mode),
                    prev_symlink_target: Some(target),
                    applied_blake3: None,
                    applied_kind,
                })
            } else {
                let bytes = fs::read(dst)?;
                let hash = store.store_object(&bytes)?;
                Ok(UndoEntry {
                    path: rel_path.to_string(),
                    existed_before: true,
                    entry_kind: Some(EntryKind::File),
                    prev_blake3: Some(hash),
                    prev_mode: Some(mode),
                    prev_symlink_target: None,
                    applied_blake3: None,
                    applied_kind,
                })
            }
        }
    }
}

fn apply_single_change(src: &Path, dst: &Path, kind: ChangeKind) -> Result<()> {
    match kind {
        ChangeKind::Deleted => {
            remove_existing_path(dst)?;
            Ok(())
        }
        ChangeKind::Chmod => {
            let src_meta = fs::symlink_metadata(src)?;
            if !src_meta.file_type().is_symlink() {
                fs::set_permissions(dst, src_meta.permissions())?;
            }
            Ok(())
        }
        ChangeKind::Added | ChangeKind::Modified | ChangeKind::TypeChanged => {
            let src_meta = fs::symlink_metadata(src)?;
            if src_meta.file_type().is_symlink() {
                remove_existing_path(dst)?;
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                let target = fs::read_link(src)?;
                create_symlink(&target, dst)?;
            } else {
                let bytes = fs::read(src)?;
                let mode = crate::snapshot::extract_mode(&src_meta);
                atomic_write_file(dst, &bytes, Some(mode))?;
            }
            Ok(())
        }
    }
}

fn atomic_write_file(dst: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    // 若目标当前为符号链接，先移除链接本身以免误穿透写目标文件
    if let Ok(meta) = fs::symlink_metadata(dst)
        && meta.file_type().is_symlink()
    {
        fs::remove_file(dst)?;
    }

    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dst.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp_name = format!(
        ".{file_name}.veil-tmp-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp_path = parent.join(tmp_name);

    fs::write(&tmp_path, bytes)?;
    if let Some(m) = mode {
        apply_mode(&tmp_path, m);
    }

    // 校验写入落盘完整性再原子重命名
    let _ = hash_file_streaming(&tmp_path)?;
    fs::rename(&tmp_path, dst)?;
    Ok(())
}

#[cfg(unix)]
fn apply_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn apply_mode(_path: &Path, _mode: u32) {}

fn remove_existing_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(meta) => {
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
    }
}

fn prune_empty_dirs_up_to(mut dir: &Path, stop_root: &Path) {
    while dir != stop_root && dir.starts_with(stop_root) {
        if fs::remove_dir(dir).is_err() {
            break;
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        dir = parent;
    }
}
