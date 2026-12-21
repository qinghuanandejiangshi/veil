use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Result, VeilError};
use crate::model::{BaselineManifest, TransactionMeta, TxStatus, UndoJournal};

/// 本地事务与 BLAKE3 撤销日志存储管理器
/// 默认目录：`$VEIL_HOME` 或系统缓存目录 `~/.cache/veil`（与工作目录位于同一 APFS/系统卷以保证零拷贝 `CoW`）
#[derive(Debug, Clone)]
pub struct VeilStore {
    root: PathBuf,
}

impl VeilStore {
    pub fn open_default() -> Result<Self> {
        let root = if let Ok(custom) = std::env::var("VEIL_HOME") {
            PathBuf::from(custom)
        } else if let Some(cache) = dirs::cache_dir() {
            cache.join("veil")
        } else {
            std::env::temp_dir().join("veil")
        };
        Self::open(root)
    }

    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("tx"))?;
        fs::create_dir_all(root.join("shadows"))?;
        fs::create_dir_all(root.join("objects"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn tx_dir(&self, tx_id: &str) -> PathBuf {
        self.root.join("tx").join(tx_id)
    }

    pub fn shadow_dir(&self, tx_id: &str) -> PathBuf {
        self.root.join("shadows").join(tx_id)
    }

    pub fn object_path(&self, blake3_hex: &str) -> PathBuf {
        let prefix = blake3_hex.get(..2).unwrap_or("00");
        self.root.join("objects").join(prefix).join(blake3_hex)
    }

    /// 生成紧凑有序且人类友好的事务 ID（如 `tx_20261220_223015_a1b2`）
    pub fn generate_tx_id() -> String {
        let now = chrono::Utc::now();
        let nanos = now.timestamp_subsec_nanos();
        let pid = std::process::id();
        let hash = blake3::hash(
            format!(
                "{}-{}-{}",
                now.timestamp_nanos_opt().unwrap_or(0),
                pid,
                nanos
            )
            .as_bytes(),
        );
        let short = &hash.to_hex()[..4];
        format!("tx_{}_{}", now.format("%Y%m%d_%H%M%S"), short)
    }

    pub fn save_meta(&self, meta: &TransactionMeta) -> Result<()> {
        let dir = self.tx_dir(&meta.id);
        fs::create_dir_all(&dir)?;
        let json = serde_json::to_string_pretty(meta)?;
        fs::write(dir.join("meta.json"), json)?;
        Ok(())
    }

    pub fn load_meta(&self, tx_id: &str) -> Result<TransactionMeta> {
        let path = self.tx_dir(tx_id).join("meta.json");
        if !path.exists() {
            return Err(VeilError::TxNotFound(tx_id.to_string()));
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_baseline(&self, tx_id: &str, manifest: &BaselineManifest) -> Result<()> {
        let dir = self.tx_dir(tx_id);
        fs::create_dir_all(&dir)?;
        let json = serde_json::to_string(manifest)?;
        fs::write(dir.join("baseline.json"), json)?;
        Ok(())
    }

    pub fn load_baseline(&self, tx_id: &str) -> Result<BaselineManifest> {
        let path = self.tx_dir(tx_id).join("baseline.json");
        if !path.exists() {
            return Err(VeilError::TxNotFound(tx_id.to_string()));
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_undo_journal(&self, journal: &UndoJournal) -> Result<()> {
        let dir = self.tx_dir(&journal.tx_id);
        fs::create_dir_all(&dir)?;
        let json = serde_json::to_string_pretty(journal)?;
        fs::write(dir.join("undo.json"), json)?;
        Ok(())
    }

    pub fn load_undo_journal(&self, tx_id: &str) -> Result<UndoJournal> {
        let path = self.tx_dir(tx_id).join("undo.json");
        if !path.exists() {
            return Err(VeilError::UndoFailed(format!(
                "no undo journal available for transaction `{tx_id}`"
            )));
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// 将文件内容写入 BLAKE3 内容寻址对象池（自动去重）
    pub fn store_object(&self, bytes: &[u8]) -> Result<String> {
        let hex = blake3::hash(bytes).to_hex().to_string();
        let path = self.object_path(&hex);
        if !path.exists() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, bytes)?;
        }
        Ok(hex)
    }

    pub fn read_object(&self, blake3_hex: &str) -> Result<Vec<u8>> {
        let path = self.object_path(blake3_hex);
        if !path.exists() {
            return Err(VeilError::UndoFailed(format!(
                "missing content-addressed object: {blake3_hex}"
            )));
        }
        Ok(fs::read(path)?)
    }

    /// 列出所有事务（按创建时间倒序）
    pub fn list_transactions(&self) -> Result<Vec<TransactionMeta>> {
        let tx_root = self.root.join("tx");
        if !tx_root.exists() {
            return Ok(Vec::new());
        }
        let mut items = Vec::new();
        for entry in fs::read_dir(tx_root)? {
            let entry = entry?;
            let meta_path = entry.path().join("meta.json");
            if meta_path.exists()
                && let Ok(raw) = fs::read_to_string(&meta_path)
                && let Ok(meta) = serde_json::from_str::<TransactionMeta>(&raw)
            {
                items.push(meta);
            }
        }
        items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(items)
    }

    /// 解析用户输入的事务 ID（支持精确匹配、前缀匹配，或省略时取最近一条匹配状态的事务）
    pub fn resolve_tx_id(
        &self,
        input: Option<&str>,
        preferred_status: Option<TxStatus>,
    ) -> Result<String> {
        let all = self.list_transactions()?;
        if let Some(query) = input {
            if let Some(exact) = all.iter().find(|t| t.id == query) {
                return Ok(exact.id.clone());
            }
            let prefix_matches: Vec<&TransactionMeta> =
                all.iter().filter(|t| t.id.starts_with(query)).collect();
            if prefix_matches.len() == 1 {
                return Ok(prefix_matches[0].id.clone());
            }
            return Err(VeilError::TxNotFound(query.to_string()));
        }

        if let Some(status) = preferred_status
            && let Some(found) = all.iter().find(|t| t.status == status)
        {
            return Ok(found.id.clone());
        }

        all.first()
            .map(|t| t.id.clone())
            .ok_or_else(|| VeilError::TxNotFound("no transactions recorded yet".to_string()))
    }

    /// 安全删除影子目录
    pub fn remove_shadow(&self, tx_id: &str) -> Result<()> {
        let dir = self.shadow_dir(tx_id);
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    /// 垃圾回收（Mark-and-Sweep GC）：
    /// 清理已丢弃/已回滚（或超过保留天数的历史记录）事务元数据与孤儿影子目录，并回收未被引用的 BLAKE3 对象
    pub fn prune(
        &self,
        older_than_days: Option<i64>,
        include_applied: bool,
    ) -> Result<PruneReport> {
        use std::collections::HashSet;

        let now = chrono::Utc::now();
        let all = self.list_transactions()?;
        let mut removed_tx = 0usize;
        let mut kept_ids: HashSet<String> = HashSet::new();

        for tx in &all {
            let age_days = (now - tx.updated_at).num_days();
            let expired = older_than_days.is_none_or(|d| age_days >= d);
            let eligible_status = match tx.status {
                TxStatus::Discarded | TxStatus::RolledBack => true,
                TxStatus::Applied => include_applied,
                TxStatus::Pending => false,
            };

            if eligible_status && expired {
                let _ = self.remove_shadow(&tx.id);
                let tx_dir = self.tx_dir(&tx.id);
                if tx_dir.exists() {
                    fs::remove_dir_all(tx_dir)?;
                }
                removed_tx += 1;
            } else {
                kept_ids.insert(tx.id.clone());
            }
        }

        // 清理孤儿 shadow 目录（对应 tx 已不存在或不再是 Pending）
        let mut removed_shadows = 0usize;
        let shadows_root = self.root.join("shadows");
        if shadows_root.exists() {
            for entry in fs::read_dir(&shadows_root)?.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !kept_ids.contains(&name) && entry.path().is_dir() {
                    fs::remove_dir_all(entry.path())?;
                    removed_shadows += 1;
                }
            }
        }

        // Mark 阶段：收集所有保留事务的 undo.json 仍在引用的 BLAKE3 对象
        let mut live_objects: HashSet<String> = HashSet::new();
        for tx_id in &kept_ids {
            if let Ok(journal) = self.load_undo_journal(tx_id) {
                for e in journal.entries {
                    if let Some(h) = e.prev_blake3 {
                        live_objects.insert(h);
                    }
                }
            }
        }

        // Sweep 阶段：回收孤立的 BLAKE3 对象文件
        let mut removed_objects = 0usize;
        let mut reclaimed_bytes = 0u64;
        let objects_root = self.root.join("objects");
        if objects_root.exists() {
            for bucket in fs::read_dir(&objects_root)?.flatten() {
                if !bucket.path().is_dir() {
                    continue;
                }
                for obj in fs::read_dir(bucket.path())?.flatten() {
                    let hash = obj.file_name().to_string_lossy().into_owned();
                    if !live_objects.contains(&hash) {
                        if let Ok(meta) = obj.metadata() {
                            reclaimed_bytes += meta.len();
                        }
                        if fs::remove_file(obj.path()).is_ok() {
                            removed_objects += 1;
                        }
                    }
                }
                let _ = fs::remove_dir(bucket.path());
            }
        }

        Ok(PruneReport {
            removed_tx,
            removed_shadows,
            removed_objects,
            reclaimed_bytes,
        })
    }
}

/// 垃圾回收统计报告
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PruneReport {
    pub removed_tx: usize,
    pub removed_shadows: usize,
    pub removed_objects: usize,
    pub reclaimed_bytes: u64,
}
