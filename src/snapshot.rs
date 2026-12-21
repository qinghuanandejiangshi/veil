use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::error::Result;
use crate::model::{BaselineManifest, EntryKind, FileFingerprint};

/// 默认噪声目录（即使目录未配置 `.gitignore`，也不把巨型构建缓存混入业务 diff；可通过 `--include-ignored` 开启）
const DEFAULT_NOISE_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
];

/// 并行扫描工作目录并计算 BLAKE3 基线指纹清单
pub fn scan_workspace(root: &Path, include_ignored: bool) -> Result<BaselineManifest> {
    let paths = collect_entries(root, include_ignored);
    let pairs: Vec<(String, FileFingerprint)> = paths
        .into_par_iter()
        .filter_map(|(rel, abs)| {
            let fp = fingerprint_path(&abs).ok()?;
            Some((rel, fp))
        })
        .collect();

    let mut files = BTreeMap::new();
    for (rel, fp) in pairs {
        files.insert(rel, fp);
    }

    Ok(BaselineManifest {
        include_ignored,
        files,
    })
}

/// 计算单个路径（文件或符号链接）的元数据与 BLAKE3 指纹
pub fn fingerprint_path(path: &Path) -> Result<FileFingerprint> {
    let meta = fs::symlink_metadata(path)?;
    let mode = extract_mode(&meta);
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| i128::try_from(d.as_nanos()).unwrap_or(0));

    if meta.file_type().is_symlink() {
        let target = fs::read_link(path)?;
        let target_str = target.to_string_lossy().into_owned();
        let hash = blake3::hash(target_str.as_bytes()).to_hex().to_string();
        return Ok(FileFingerprint {
            kind: EntryKind::Symlink,
            size: target_str.len() as u64,
            mtime_ns,
            mode,
            blake3: hash,
            symlink_target: Some(target_str),
        });
    }

    let hash = hash_file_streaming(path)?;
    Ok(FileFingerprint {
        kind: EntryKind::File,
        size: meta.len(),
        mtime_ns,
        mode,
        blake3: hash,
        symlink_target: None,
    })
}

/// 流式计算文件 BLAKE3 哈希（大文件零全量加载，64KB 缓冲）
pub fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 65536].into_boxed_slice();
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn collect_entries(root: &Path, include_ignored: bool) -> Vec<(String, PathBuf)> {
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .follow_links(false)
        .parents(false)
        .git_global(false)
        .git_exclude(false);

    if include_ignored {
        builder.git_ignore(false).ignore(false);
    } else {
        builder.git_ignore(true).ignore(true);
    }

    let root_owned = root.to_path_buf();
    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        // 永远跳过 .git 内部对象与 macOS 元数据垃圾文件
        if name == ".git" || name == ".DS_Store" {
            return false;
        }
        if !include_ignored
            && entry.file_type().is_some_and(|ft| ft.is_dir())
            && DEFAULT_NOISE_DIRS.contains(&name.as_ref())
        {
            return false;
        }
        // 防止意外遍历到父级或符号链接死循环
        entry.path().starts_with(&root_owned)
    });

    let mut collected = Vec::new();
    for entry in builder.build().flatten() {
        if entry.depth() == 0 {
            continue;
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(root) {
            let norm = normalize_rel_path(rel);
            collected.push((norm, entry.into_path()));
        }
    }

    // 即使 `.gitignore` 忽略了 `.env*`，也要额外显式纳入审计，防止 Agent 静默篡改密钥配置
    if !include_ignored && let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".env")
                && let Ok(meta) = fs::symlink_metadata(entry.path())
                && !meta.file_type().is_dir()
                && !collected.iter().any(|(r, _)| r == &name)
            {
                collected.push((name, entry.path()));
            }
        }
    }

    collected
}

/// 将相对路径统一转换为 POSIX `/` 分隔形式，保证跨平台一致
pub fn normalize_rel_path(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(unix)]
pub fn extract_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
pub fn extract_mode(meta: &fs::Metadata) -> u32 {
    if meta.permissions().readonly() {
        0o444
    } else {
        0o644
    }
}
