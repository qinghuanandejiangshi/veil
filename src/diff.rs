use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path};

use similar::{ChangeTag, TextDiff};

use crate::error::Result;
use crate::model::{
    BaselineManifest, ChangeKind, DiffStats, DiffSummary, EntryKind, FileChange, FileFingerprint,
    RiskAlert, RiskSeverity,
};
use crate::snapshot::scan_workspace;

/// 超过 1 MB 的单文件仅汇报元数据与哈希变更，避免终端卡顿
const MAX_TEXT_DIFF_BYTES: u64 = 1024 * 1024;

/// 对比事务启动基线与当前影子目录，生成结构化差异报告与高危风险雷达
pub fn compute_diff(
    tx_id: &str,
    workspace: &Path,
    shadow_dir: &Path,
    baseline: &BaselineManifest,
    include_patch: bool,
) -> Result<DiffSummary> {
    let current = scan_workspace(shadow_dir, baseline.include_ignored)?;
    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    for k in baseline.files.keys() {
        all_paths.insert(k.as_str());
    }
    for k in current.files.keys() {
        all_paths.insert(k.as_str());
    }

    let mut changes = Vec::new();
    let mut stats = DiffStats::default();
    let mut risks = Vec::new();

    for rel in all_paths {
        let old_fp = baseline.files.get(rel);
        let new_fp = current.files.get(rel);

        let Some(kind) = classify_change(old_fp, new_fp) else {
            continue;
        };

        let old_abs = workspace.join(rel);
        let new_abs = shadow_dir.join(rel);

        let (is_binary, lines_added, lines_removed, unified_diff) =
            compute_file_patch(kind, rel, old_fp, new_fp, &old_abs, &new_abs, include_patch);

        match kind {
            ChangeKind::Added => stats.added += 1,
            ChangeKind::Modified => stats.modified += 1,
            ChangeKind::Deleted => stats.deleted += 1,
            ChangeKind::Chmod => stats.chmod += 1,
            ChangeKind::TypeChanged => stats.type_changed += 1,
        }
        stats.lines_added += lines_added;
        stats.lines_removed += lines_removed;
        if is_binary {
            stats.binary_changes += 1;
        }

        let change = FileChange {
            path: rel.to_string(),
            kind,
            old_size: old_fp.map(|f| f.size),
            new_size: new_fp.map(|f| f.size),
            old_mode: old_fp.map(|f| f.mode),
            new_mode: new_fp.map(|f| f.mode),
            is_binary,
            lines_added,
            lines_removed,
            old_symlink_target: old_fp.and_then(|f| f.symlink_target.clone()),
            new_symlink_target: new_fp.and_then(|f| f.symlink_target.clone()),
            unified_diff,
        };

        collect_file_risks(&change, workspace, &mut risks);
        changes.push(change);
    }

    // 全局爆炸半径风险提示
    let total_lines = stats.lines_added + stats.lines_removed;
    if stats.total_files() >= 15 || total_lines >= 500 {
        risks.push(RiskAlert {
            severity: RiskSeverity::Medium,
            code: "LARGE_BLAST_RADIUS".to_string(),
            path: None,
            message: format!(
                "Large blast radius: {} files changed (+{} / -{} lines); review carefully before applying",
                stats.total_files(),
                stats.lines_added,
                stats.lines_removed
            ),
        });
    }

    // 风险按严重程度倒序排列（Critical -> High -> Medium）
    risks.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.code.cmp(&b.code))
    });

    Ok(DiffSummary {
        tx_id: tx_id.to_string(),
        workspace: workspace.to_path_buf(),
        stats,
        changes,
        risks,
    })
}

fn classify_change(
    old_fp: Option<&FileFingerprint>,
    new_fp: Option<&FileFingerprint>,
) -> Option<ChangeKind> {
    match (old_fp, new_fp) {
        (None, Some(_)) => Some(ChangeKind::Added),
        (Some(_), None) => Some(ChangeKind::Deleted),
        (Some(o), Some(n)) => {
            if o.kind != n.kind {
                Some(ChangeKind::TypeChanged)
            } else if o.blake3 != n.blake3 {
                Some(ChangeKind::Modified)
            } else if (o.mode & 0o111) != (n.mode & 0o111) || o.mode != n.mode {
                Some(ChangeKind::Chmod)
            } else {
                None
            }
        }
        (None, None) => None,
    }
}

fn compute_file_patch(
    kind: ChangeKind,
    rel: &str,
    old_fp: Option<&FileFingerprint>,
    new_fp: Option<&FileFingerprint>,
    old_abs: &Path,
    new_abs: &Path,
    include_patch: bool,
) -> (bool, usize, usize, Option<String>) {
    // 符号链接或仅权限变更不走文本 diff
    if matches!(kind, ChangeKind::Chmod | ChangeKind::TypeChanged)
        || old_fp.is_some_and(|f| f.kind == EntryKind::Symlink)
        || new_fp.is_some_and(|f| f.kind == EntryKind::Symlink)
    {
        return (false, 0, 0, None);
    }

    let old_too_large = old_fp.is_some_and(|f| f.size > MAX_TEXT_DIFF_BYTES);
    let new_too_large = new_fp.is_some_and(|f| f.size > MAX_TEXT_DIFF_BYTES);
    if old_too_large || new_too_large {
        return (true, 0, 0, None);
    }

    let old_bytes = if old_fp.is_some() {
        fs::read(old_abs).unwrap_or_default()
    } else {
        Vec::new()
    };
    let new_bytes = if new_fp.is_some() {
        fs::read(new_abs).unwrap_or_default()
    } else {
        Vec::new()
    };

    if looks_binary(&old_bytes) || looks_binary(&new_bytes) {
        return (true, 0, 0, None);
    }

    let old_text = String::from_utf8_lossy(&old_bytes);
    let new_text = String::from_utf8_lossy(&new_bytes);
    let diff = TextDiff::from_lines(old_text.as_ref(), new_text.as_ref());

    let mut added = 0usize;
    let mut removed = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            ChangeTag::Insert => added += 1,
            ChangeTag::Delete => removed += 1,
            ChangeTag::Equal => {}
        }
    }

    let patch = if include_patch {
        let mut buf = String::new();
        let _ = writeln!(buf, "diff --git a/{rel} b/{rel}");
        if old_fp.is_none() {
            let mode = new_fp.map_or(0o100_644, |f| 0o100_000 | (f.mode & 0o777));
            let _ = writeln!(buf, "new file mode {mode:06o}");
        } else if new_fp.is_none() {
            let mode = old_fp.map_or(0o100_644, |f| 0o100_000 | (f.mode & 0o777));
            let _ = writeln!(buf, "deleted file mode {mode:06o}");
        }
        let old_header = if old_fp.is_some() {
            format!("a/{rel}")
        } else {
            "/dev/null".to_string()
        };
        let new_header = if new_fp.is_some() {
            format!("b/{rel}")
        } else {
            "/dev/null".to_string()
        };
        let _ = writeln!(buf, "--- {old_header}");
        let _ = writeln!(buf, "+++ {new_header}");
        let unified = diff.unified_diff().context_radius(3).to_string();
        buf.push_str(&unified);
        Some(buf)
    } else {
        None
    };

    (false, added, removed, patch)
}

fn looks_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0) {
        return true;
    }
    std::str::from_utf8(sample).is_err() && sample.len() > 64
}

fn collect_file_risks(change: &FileChange, workspace: &Path, risks: &mut Vec<RiskAlert>) {
    let lower = change.path.to_ascii_lowercase();
    let file_name = Path::new(&change.path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // 1. 符号链接逃逸检测（严重安全隐患：防止 Agent 构造指向工作区外的 symlink 诱导 apply 越权写）
    if let Some(target) = &change.new_symlink_target
        && is_symlink_escaping_workspace(&change.path, target, workspace)
    {
        risks.push(RiskAlert {
            severity: RiskSeverity::Critical,
            code: "SYMLINK_ESCAPE".to_string(),
            path: Some(change.path.clone()),
            message: format!(
                "Escaping symlink `{}` -> `{target}` points outside the workspace and will be blocked on apply",
                change.path
            ),
        });
    }

    // 2. 文件删除告警
    if change.kind == ChangeKind::Deleted {
        risks.push(RiskAlert {
            severity: RiskSeverity::Critical,
            code: "FILE_DELETED".to_string(),
            path: Some(change.path.clone()),
            message: format!("File will be deleted: `{}`", change.path),
        });
    }

    // 3. 敏感凭据 / 环境配置改动
    let ext = Path::new(&file_name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if file_name.starts_with(".env")
        || file_name.contains("secret")
        || ext.eq_ignore_ascii_case("pem")
        || ext.eq_ignore_ascii_case("key")
        || file_name == "id_rsa"
        || file_name == "id_ed25519"
    {
        risks.push(RiskAlert {
            severity: RiskSeverity::Critical,
            code: "SECRET_FILE_TOUCHED".to_string(),
            path: Some(change.path.clone()),
            message: format!("Sensitive env/credential file modified: `{}`", change.path),
        });
    }

    // 4. CI/CD、构建脚本与自动化钩子改动
    if lower.starts_with(".github/workflows/")
        || lower.starts_with(".gitlab-ci")
        || file_name == "dockerfile"
        || file_name == "makefile"
        || file_name == "justfile"
    {
        risks.push(RiskAlert {
            severity: RiskSeverity::High,
            code: "BUILD_OR_CI_MODIFIED".to_string(),
            path: Some(change.path.clone()),
            message: format!("CI/CD or build entrypoint modified: `{}`", change.path),
        });
    }

    // 5. 依赖清单/锁文件改动（供应链审计）
    if matches!(
        file_name.as_str(),
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "pyproject.toml"
            | "requirements.txt"
            | "go.mod"
            | "go.sum"
    ) {
        risks.push(RiskAlert {
            severity: RiskSeverity::High,
            code: "DEPENDENCY_MODIFIED".to_string(),
            path: Some(change.path.clone()),
            message: format!(
                "Dependency manifest or lockfile modified: `{}`",
                change.path
            ),
        });
    }

    // 6. 可执行权限提权 (+x)
    if let (Some(old_m), Some(new_m)) = (change.old_mode, change.new_mode) {
        if (old_m & 0o111) == 0 && (new_m & 0o111) != 0 {
            risks.push(RiskAlert {
                severity: RiskSeverity::High,
                code: "EXEC_BIT_ADDED".to_string(),
                path: Some(change.path.clone()),
                message: format!(
                    "Executable bit added ({old_m:04o} -> {new_m:04o}): `{}`",
                    change.path
                ),
            });
        }
    } else if change.kind == ChangeKind::Added && change.new_mode.is_some_and(|m| (m & 0o111) != 0)
    {
        risks.push(RiskAlert {
            severity: RiskSeverity::High,
            code: "NEW_EXECUTABLE_FILE".to_string(),
            path: Some(change.path.clone()),
            message: format!("New executable file added: `{}`", change.path),
        });
    }

    // 7. 数据库 / Office / 二进制文件变更
    if change.is_binary
        || matches!(
            Path::new(&lower).extension().and_then(|s| s.to_str()),
            Some("db" | "sqlite" | "sqlite3" | "xlsx" | "docx" | "pptx")
        )
    {
        let hint = if matches!(
            Path::new(&lower).extension().and_then(|s| s.to_str()),
            Some("xlsx" | "docx" | "pptx")
        ) {
            " (inspect semantically with `oxdiff`)"
        } else {
            ""
        };
        risks.push(RiskAlert {
            severity: RiskSeverity::Medium,
            code: "BINARY_OR_DB_CHANGED".to_string(),
            path: Some(change.path.clone()),
            message: format!("Binary or data file modified: `{}`{hint}", change.path),
        });
    }
}

/// 判断影子中创建的符号链接目标是否逃逸出工作区根目录
pub fn is_symlink_escaping_workspace(rel_link: &str, target: &str, workspace: &Path) -> bool {
    let target_path = Path::new(target);
    if target_path.is_absolute() {
        let canon_ws = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        return !target_path.starts_with(&canon_ws) && !target_path.starts_with(workspace);
    }

    // 规范化计算相对路径深度，若出现逃逸工作区顶层的 `..` 则判为越界
    let mut depth: i32 = 0;
    if let Some(parent) = Path::new(rel_link).parent() {
        for comp in parent.components() {
            if matches!(comp, Component::Normal(_)) {
                depth += 1;
            }
        }
    }
    for comp in target_path.components() {
        match comp {
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}
