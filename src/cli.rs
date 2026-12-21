use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// veil — Zero-copy Copy-on-Write transaction sandbox for any command or AI coding agent
#[derive(Debug, Parser)]
#[command(
    name = "veil",
    version,
    about = "--dry-run + git diff + atomic undo for any shell command or AI coding agent",
    long_about = "Give claude, codex, aider, migration scripts, or any shell command an instant Copy-on-Write shadow workspace, OS kernel write-jail (macOS Seatbelt / Linux Landlock), risk-audited diff, selective apply with 3-way drift guard, and atomic BLAKE3 undo."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run any command or AI agent inside an instant Copy-on-Write shadow + OS kernel write-jail
    Run {
        /// Target workspace directory (defaults to current working directory)
        #[arg(short = 'C', long = "dir")]
        dir: Option<PathBuf>,

        /// Block outbound/inbound IP networking inside the sandbox (macOS Seatbelt)
        #[arg(long)]
        no_net: bool,

        /// Block reading local credential directories (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, ~/.netrc)
        #[arg(long)]
        deny_secrets: bool,

        /// Sandbox write-allowlist profile: strict | claude | codex | cargo | node (auto-inferred by default)
        #[arg(long)]
        profile: Option<String>,

        /// Additional writable path outside the shadow (repeatable)
        #[arg(long = "allow-write")]
        allow_write: Vec<PathBuf>,

        /// Disable OS kernel write-jail (keeps Copy-on-Write shadow, diff, and undo)
        #[arg(long)]
        no_sandbox: bool,

        /// Include .gitignore-ignored files and build caches in diff auditing
        #[arg(long)]
        include_ignored: bool,

        /// Skip interactive prompt and keep the shadow transaction for `veil exec/diff/apply`
        #[arg(short = 'k', long)]
        keep: bool,

        /// Automatically apply all changes on exit (keeps 3-way drift guard & BLAKE3 undo journal)
        #[arg(long)]
        auto_apply: bool,

        /// Automatically discard the shadow on exit (pure dry-run preview)
        #[arg(long)]
        dry_run: bool,

        /// Output machine-readable JSON (keeps transaction and captures stdout/stderr)
        #[arg(long)]
        json: bool,

        /// Command and arguments to run inside the shadow (place after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Run a follow-up command (e.g. cargo test) inside an existing pending shadow transaction
    Exec {
        /// Pending transaction ID (prefix matching supported)
        tx_id: String,

        /// Block IP networking inside the sandbox
        #[arg(long)]
        no_net: bool,

        /// Block reading local credential directories
        #[arg(long)]
        deny_secrets: bool,

        /// Additional writable path outside the shadow (repeatable)
        #[arg(long = "allow-write")]
        allow_write: Vec<PathBuf>,

        /// Disable OS kernel write-jail
        #[arg(long)]
        no_sandbox: bool,

        /// Output JSON
        #[arg(long)]
        json: bool,

        /// Verification command to execute inside the shadow
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Inspect file changes, Risk Radar alerts, and unified diffs for a transaction
    Diff {
        /// Transaction ID (defaults to latest pending transaction)
        tx_id: Option<String>,

        /// Show summary and file table only without line-level patches
        #[arg(long)]
        stat: bool,

        /// Emit plain unified diff compatible with `git apply` or `patch -p1`
        #[arg(long)]
        patch: bool,

        /// Filter diff output to specific relative path(s) or directory prefix(es)
        #[arg(short = 'f', long = "file")]
        files: Vec<String>,

        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Apply all or selected shadow changes to the real workspace (3-way drift guard + BLAKE3 undo)
    Apply {
        /// Transaction ID (defaults to latest pending transaction)
        tx_id: Option<String>,

        /// Selectively apply only specified relative path(s) or directory prefix(es)
        #[arg(short = 'i', long = "include")]
        include: Vec<String>,

        /// Exclude specified relative path(s) or directory prefix(es)
        #[arg(short = 'e', long = "exclude")]
        exclude: Vec<String>,

        /// Override 3-way concurrent drift conflicts
        #[arg(long)]
        force: bool,

        /// Keep the shadow directory on disk after applying
        #[arg(long)]
        keep_shadow: bool,

        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Atomically roll back an applied transaction to exact pre-apply bytes via BLAKE3 journal
    Undo {
        /// Applied transaction ID (defaults to latest applied transaction)
        tx_id: Option<String>,

        /// Override post-apply drift conflicts
        #[arg(long)]
        force: bool,

        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Discard pending shadow transaction(s) without touching the real workspace
    Discard {
        /// Transaction ID (omit with `--all` to discard all pending transactions)
        tx_id: Option<String>,

        /// Discard all pending shadow transactions
        #[arg(long)]
        all: bool,
    },

    /// List transaction history and statuses (pending / applied / rolled-back / discarded)
    List {
        /// Maximum number of transactions to display
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,

        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Garbage-collect expired transactions and unreferenced BLAKE3 undo objects
    Prune {
        /// Only prune transactions older than N days (omit to prune all eligible)
        #[arg(long)]
        days: Option<i64>,

        /// Also prune applied undo journals (disables future `veil undo` for pruned entries)
        #[arg(long)]
        all: bool,

        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Start zero-dependency JSON-RPC 2.0 stdio MCP server for Claude Code / Cursor / Codex
    Mcp,

    /// Inspect local Copy-on-Write filesystem and OS kernel sandbox capabilities
    Doctor {
        /// Target workspace directory (defaults to current working directory)
        #[arg(short = 'C', long = "dir")]
        dir: Option<PathBuf>,

        /// Output JSON
        #[arg(long)]
        json: bool,
    },
}
