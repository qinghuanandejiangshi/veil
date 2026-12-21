use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Copy-on-Write 克隆策略
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CloneStrategy {
    /// macOS APFS 原生目录级 `clonefile`（零额外数据块，毫秒级）
    ApfsClonefile,
    /// Linux Btrfs/XFS 或支持 reflink 的文件系统逐文件写时复制
    Reflink,
    /// 跨卷或 ext4/NTFS 等不支持 reflink 时的并行拷贝回退
    StandardCopy,
}

impl std::fmt::Display for CloneStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApfsClonefile => write!(f, "APFS clonefile (zero-copy CoW)"),
            Self::Reflink => write!(f, "reflink (zero-copy CoW)"),
            Self::StandardCopy => write!(f, "parallel copy fallback"),
        }
    }
}

/// 操作系统内核写隔离模式
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEngine {
    /// macOS Seatbelt (`sandbox-exec`) 内核强制拦截
    MacosSeatbelt,
    /// Linux Landlock LSM 内核强制拦截
    LinuxLandlock,
    /// 未启用内核写监狱（显式 `--no-sandbox` 或当前内核不支持）
    Disabled,
}

impl std::fmt::Display for SandboxEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MacosSeatbelt => write!(f, "macOS Seatbelt (kernel write-jail)"),
            Self::LinuxLandlock => write!(f, "Linux Landlock LSM (kernel write-jail)"),
            Self::Disabled => write!(f, "disabled (CoW shadow only)"),
        }
    }
}

/// 事务生命周期状态
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    /// 影子执行完成，等待审阅（可 `diff` / `exec` / `apply` / `discard`）
    Pending,
    /// 已合入真实工作区，且保留完整 BLAKE3 撤销日志（可 `undo`）
    Applied,
    /// 已通过 `undo` 原子回滚至合入前状态
    RolledBack,
    /// 已丢弃影子，真实工作区零触碰
    Discarded,
}

impl std::fmt::Display for TxStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Applied => write!(f, "applied"),
            Self::RolledBack => write!(f, "rolled_back"),
            Self::Discarded => write!(f, "discarded"),
        }
    }
}

/// 文件条目类型
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Symlink,
}

/// 单个工作区文件的基线指纹（用于 O(1) 快速比对、3-Way 并发漂移检测与精确 Diff）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileFingerprint {
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ns: i128,
    pub mode: u32,
    pub blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

/// 事务启动瞬间采集的基线清单（相对路径到 `FileFingerprint` 的映射）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaselineManifest {
    pub include_ignored: bool,
    pub files: BTreeMap<String, FileFingerprint>,
}

/// 文件变更类型
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Chmod,
    TypeChanged,
}

impl ChangeKind {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Added => "A",
            Self::Modified => "M",
            Self::Deleted => "D",
            Self::Chmod => "P",
            Self::TypeChanged => "T",
        }
    }
}

/// 风险等级
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RiskSeverity {
    Medium,
    High,
    Critical,
}

/// 自动高危风险雷达告警
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAlert {
    pub severity: RiskSeverity,
    pub code: String,
    pub path: Option<String>,
    pub message: String,
}

/// 单个文件的结构化变更明细
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub kind: ChangeKind,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
    pub old_mode: Option<u32>,
    pub new_mode: Option<u32>,
    pub is_binary: bool,
    pub lines_added: usize,
    pub lines_removed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_symlink_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_symlink_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_diff: Option<String>,
}

/// 汇总统计
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiffStats {
    pub added: usize,
    pub modified: usize,
    pub deleted: usize,
    pub chmod: usize,
    pub type_changed: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub binary_changes: usize,
}

impl DiffStats {
    pub fn total_files(&self) -> usize {
        self.added + self.modified + self.deleted + self.chmod + self.type_changed
    }
}

/// 完整差异审阅报告
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffSummary {
    pub tx_id: String,
    pub workspace: PathBuf,
    pub stats: DiffStats,
    pub changes: Vec<FileChange>,
    pub risks: Vec<RiskAlert>,
}

/// 单条命令执行记录（支持 `veil run` 及后续多次 `veil exec`）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandExecution {
    pub command: Vec<String>,
    pub exit_code: i32,
    pub elapsed_ms: u128,
    pub executed_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_preview: Option<String>,
}

/// 合入前的撤销日志条目（用于 `veil undo` 精确原子回滚）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoEntry {
    pub path: String,
    /// 合入前该路径在真实工作区是否原本存在
    pub existed_before: bool,
    pub entry_kind: Option<EntryKind>,
    /// 合入前文件原始内容对应的 BLAKE3 对象哈希（存放于 journal/objects/）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_symlink_target: Option<String>,
    /// 合入后文件在真实工作区的 BLAKE3 哈希（供 `undo` 时做漂移校验）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_blake3: Option<String>,
    pub applied_kind: ChangeKind,
}

/// 撤销日志清单
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoJournal {
    pub tx_id: String,
    pub workspace: PathBuf,
    pub applied_at: DateTime<Utc>,
    pub entries: Vec<UndoEntry>,
}

/// 事务完整元数据
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionMeta {
    pub id: String,
    pub status: TxStatus,
    pub workspace: PathBuf,
    pub shadow_dir: PathBuf,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub clone_strategy: CloneStrategy,
    pub clone_elapsed_ms: u128,
    pub sandbox_engine: SandboxEngine,
    pub network_disabled: bool,
    pub secrets_denied: bool,
    pub profile: String,
    pub include_ignored: bool,
    pub executions: Vec<CommandExecution>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_files: Option<Vec<String>>,
}

/// Apply 操作结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyResult {
    pub tx_id: String,
    pub applied_count: usize,
    pub skipped_count: usize,
    pub applied_paths: Vec<String>,
    pub undo_available: bool,
}

/// Undo 操作结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoResult {
    pub tx_id: String,
    pub restored_count: usize,
    pub removed_count: usize,
    pub restored_paths: Vec<String>,
}
