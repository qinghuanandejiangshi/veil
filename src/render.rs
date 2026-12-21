use std::io::{self, BufRead, Write};

use owo_colors::OwoColorize;

use crate::apply::{ApplyOptions, apply_transaction, discard_transaction};
use crate::error::Result;
use crate::model::{
    ApplyResult, ChangeKind, DiffSummary, RiskSeverity, TransactionMeta, TxStatus, UndoResult,
};
use crate::runner::{ExecOptions, exec_in_transaction, load_transaction_diff};
use crate::store::VeilStore;

/// 打印命令结束后的结构化交易摘要 + 文件变更表 + 风险雷达
pub fn print_diff_summary(meta: &TransactionMeta, diff: &DiffSummary) {
    let last_exec = meta.executions.last();
    let exit_str = last_exec.map_or_else(
        || "-".to_string(),
        |e| {
            if e.exit_code == 0 {
                format!("exit 0 ({}ms)", e.elapsed_ms).green().to_string()
            } else {
                format!("exit {} ({}ms)", e.exit_code, e.elapsed_ms)
                    .red()
                    .bold()
                    .to_string()
            }
        },
    );

    println!();
    println!(
        "{} {}  {}  {}",
        "VEIL TX".bold().cyan(),
        meta.id.bold(),
        exit_str,
        format!(
            "[clone: {} {}ms | sandbox: {}]",
            meta.clone_strategy, meta.clone_elapsed_ms, meta.sandbox_engine
        )
        .dimmed()
    );
    println!("{}", "─".repeat(78).dimmed());

    if diff.changes.is_empty() {
        println!(
            "  {} No file changes detected in shadow. Real workspace untouched.",
            "CLEAN".green().bold()
        );
        return;
    }

    // 汇总数字行
    let meta_part = if diff.stats.chmod + diff.stats.type_changed > 0 {
        format!(
            " {}",
            format!("{} meta", diff.stats.chmod + diff.stats.type_changed).magenta()
        )
    } else {
        String::new()
    };
    println!(
        "  Files: {}  ({} {} {}{})   Lines: {} {}",
        diff.stats.total_files().to_string().bold(),
        format!("+{} added", diff.stats.added).green(),
        format!("~{} modified", diff.stats.modified).yellow(),
        format!("-{} deleted", diff.stats.deleted).red(),
        meta_part,
        format!("+{}", diff.stats.lines_added).green(),
        format!("-{}", diff.stats.lines_removed).red(),
    );

    // 高危风险雷达
    if !diff.risks.is_empty() {
        println!();
        println!("  {}", "RISK RADAR".bold().red());
        for risk in &diff.risks {
            let badge = match risk.severity {
                RiskSeverity::Critical => "CRITICAL".red().bold().to_string(),
                RiskSeverity::High => "HIGH    ".yellow().bold().to_string(),
                RiskSeverity::Medium => "MEDIUM  ".cyan().to_string(),
            };
            println!("    [{badge}] {} — {}", risk.code.dimmed(), risk.message);
        }
    }

    // 编号变更清单
    println!();
    for (idx, c) in diff.changes.iter().enumerate() {
        let num = format!("{:>2}", idx + 1);
        let tag = match c.kind {
            ChangeKind::Added => "A".green().bold().to_string(),
            ChangeKind::Modified => "M".yellow().bold().to_string(),
            ChangeKind::Deleted => "D".red().bold().to_string(),
            ChangeKind::Chmod => "P".magenta().bold().to_string(),
            ChangeKind::TypeChanged => "T".magenta().bold().to_string(),
        };

        let detail = if let Some(target) = &c.new_symlink_target {
            format!("-> {target}").magenta().to_string()
        } else if c.kind == ChangeKind::Chmod {
            format!(
                "{:04o} -> {:04o}",
                c.old_mode.unwrap_or(0),
                c.new_mode.unwrap_or(0)
            )
            .magenta()
            .to_string()
        } else if c.is_binary {
            format!(
                "[binary {} -> {}]",
                format_bytes(c.old_size.unwrap_or(0)),
                format_bytes(c.new_size.unwrap_or(0))
            )
            .dimmed()
            .to_string()
        } else {
            format!(
                "{} {}",
                format!("+{}", c.lines_added).green(),
                format!("-{}", c.lines_removed).red()
            )
        };

        println!("  {}  [{}] {:<48} {}", num.dimmed(), tag, c.path, detail);
    }
    println!("{}", "─".repeat(78).dimmed());
}

/// 打印彩色 Unified Diff 补丁
pub fn print_unified_patches(diff: &DiffSummary) {
    for c in &diff.changes {
        println!(
            "\n{} [{}] {}",
            "===".dimmed(),
            c.kind.symbol().bold(),
            c.path.bold()
        );
        if let Some(patch) = &c.unified_diff {
            for line in patch.lines() {
                if line.starts_with("+++") || line.starts_with("---") {
                    println!("{}", line.bold());
                } else if line.starts_with("@@") {
                    println!("{}", line.cyan());
                } else if line.starts_with('+') {
                    println!("{}", line.green());
                } else if line.starts_with('-') {
                    println!("{}", line.red());
                } else {
                    println!("{}", line.dimmed());
                }
            }
        } else if c.is_binary {
            println!("  (binary file changed)");
        } else if let Some(target) = &c.new_symlink_target {
            println!("  symlink -> {target}");
        } else if c.kind == ChangeKind::Chmod {
            println!(
                "  mode {:04o} -> {:04o}",
                c.old_mode.unwrap_or(0),
                c.new_mode.unwrap_or(0)
            );
        }
    }
}

/// 方案 A 核心交互审阅循环：
/// `[a] apply all · [s] select · [d] diff · [x] exec · [k] keep · [q] discard`
pub fn interactive_review_loop(store: &VeilStore, tx_id: &str) -> Result<()> {
    let (_, mut current_diff) = load_transaction_diff(store, tx_id, false)?;
    if current_diff.changes.is_empty() {
        discard_transaction(store, tx_id)?;
        return Ok(());
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!(
            "\n{} [{}] apply all · [{}] select · [{}] diff · [{}] exec · [{}] keep · [{}] discard > ",
            "ACTION".bold().cyan(),
            "a".green().bold(),
            "s".yellow().bold(),
            "d".cyan().bold(),
            "x".magenta().bold(),
            "k".white().bold(),
            "q".red().bold()
        );
        stdout.flush()?;

        let mut line = String::new();
        let n = stdin.lock().read_line(&mut line)?;
        if n == 0 {
            // EOF 时默认保留事务以免丢失工作
            println!(
                "\nKept transaction {} (`veil diff {0}` | `veil apply {0}` | `veil discard {0}`).",
                tx_id.bold()
            );
            return Ok(());
        }

        match line.trim().to_ascii_lowercase().as_str() {
            "a" | "apply" => {
                let res = apply_transaction(store, tx_id, &ApplyOptions::default())?;
                print_apply_result(&res);
                return Ok(());
            }
            "s" | "select" => {
                print!("Select file numbers (e.g. `1,3` or `1-3`, `c` to cancel) > ");
                stdout.flush()?;
                let mut sel_line = String::new();
                stdin.lock().read_line(&mut sel_line)?;
                let trimmed = sel_line.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("c") {
                    continue;
                }
                let indices = parse_index_selection(trimmed, current_diff.changes.len());
                if indices.is_empty() {
                    println!(
                        "  {} No valid file numbers matched; try again.",
                        "!".yellow()
                    );
                    continue;
                }
                let chosen: Vec<String> = indices
                    .into_iter()
                    .map(|i| current_diff.changes[i].path.clone())
                    .collect();
                let res = apply_transaction(
                    store,
                    tx_id,
                    &ApplyOptions {
                        include_paths: chosen,
                        ..ApplyOptions::default()
                    },
                )?;
                print_apply_result(&res);
                return Ok(());
            }
            "d" | "diff" => {
                let (_, full_diff) = load_transaction_diff(store, tx_id, true)?;
                print_unified_patches(&full_diff);
            }
            "x" | "exec" => {
                print!("Run command inside shadow (e.g. `cargo test`, `c` to cancel) > ");
                stdout.flush()?;
                let mut cmd_line = String::new();
                stdin.lock().read_line(&mut cmd_line)?;
                let trimmed = cmd_line.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("c") {
                    continue;
                }
                let meta = store.load_meta(tx_id)?;
                let shell_cmd = wrap_interactive_shell(trimmed);
                let outcome = exec_in_transaction(
                    store,
                    tx_id,
                    &ExecOptions {
                        command: shell_cmd,
                        sandbox_enabled: meta.sandbox_engine
                            != crate::model::SandboxEngine::Disabled,
                        network_disabled: meta.network_disabled,
                        deny_secrets: meta.secrets_denied,
                        allow_write: Vec::new(),
                        capture_output: false,
                    },
                )?;
                print_diff_summary(&outcome.meta, &outcome.diff);
                current_diff = outcome.diff;
            }
            "k" | "keep" => {
                println!(
                    "  {} Transaction {} kept. Next steps:",
                    "KEPT".cyan().bold(),
                    tx_id.bold()
                );
                println!("    veil exec {tx_id} -- <verify_cmd>   # run tests inside the shadow");
                println!("    veil diff {tx_id}                   # inspect full unified diff");
                println!("    veil apply {tx_id}                  # promote into real workspace");
                println!("    veil discard {tx_id}                # discard shadow");
                return Ok(());
            }
            "q" | "discard" => {
                discard_transaction(store, tx_id)?;
                println!(
                    "  {} Discarded shadow {}; real workspace untouched (0 bytes written).",
                    "DISCARDED".red().bold(),
                    tx_id.bold()
                );
                return Ok(());
            }
            _ => {
                println!("  Enter a / s / d / x / k / q.");
            }
        }
    }
}

fn wrap_interactive_shell(cmd: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        vec!["cmd".to_string(), "/C".to_string(), cmd.to_string()]
    }
    #[cfg(not(windows))]
    {
        vec!["/bin/sh".to_string(), "-c".to_string(), cmd.to_string()]
    }
}

pub fn print_apply_result(res: &ApplyResult) {
    println!(
        "\n  {} {} applied {} file(s){}.",
        "APPLIED".green().bold(),
        res.tx_id.bold(),
        res.applied_count.to_string().green().bold(),
        if res.skipped_count > 0 {
            format!(" (skipped {} unselected)", res.skipped_count)
        } else {
            String::new()
        }
    );
    if res.undo_available {
        println!(
            "  {} Roll back anytime with: {}",
            "UNDO".cyan().bold(),
            format!("veil undo {}", res.tx_id).bold()
        );
    }
}

pub fn print_undo_result(res: &UndoResult) {
    println!(
        "\n  {} {} restored {} file(s), removed {} added file(s) (BLAKE3 verified).",
        "ROLLED BACK".green().bold(),
        res.tx_id.bold(),
        res.restored_count,
        res.removed_count
    );
}

pub fn print_tx_list(items: &[TransactionMeta]) {
    if items.is_empty() {
        println!("No veil transactions yet. Try: veil run -- <command>");
        return;
    }

    println!(
        "{:<24} {:<12} {:<16} {:<26} {}",
        "TX ID".bold(),
        "STATUS".bold(),
        "SANDBOX".bold(),
        "CREATED (UTC)".bold(),
        "LAST COMMAND".bold()
    );
    println!("{}", "─".repeat(100).dimmed());

    for tx in items {
        let status = match tx.status {
            TxStatus::Pending => format!("{:<12}", "pending").yellow().bold().to_string(),
            TxStatus::Applied => format!("{:<12}", "applied").green().bold().to_string(),
            TxStatus::RolledBack => format!("{:<12}", "rolled_back").cyan().to_string(),
            TxStatus::Discarded => format!("{:<12}", "discarded").dimmed().to_string(),
        };
        let cmd = tx
            .executions
            .last()
            .map(|e| e.command.join(" "))
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let short_cmd = if cmd.chars().count() > 42 {
            let cut: String = cmd.chars().take(39).collect();
            format!("{cut}...")
        } else {
            cmd
        };
        let sb = match tx.sandbox_engine {
            crate::model::SandboxEngine::MacosSeatbelt => "seatbelt",
            crate::model::SandboxEngine::LinuxLandlock => "landlock",
            crate::model::SandboxEngine::Disabled => "off",
        };
        println!(
            "{:<24} {} {:<16} {:<26} {}",
            tx.id,
            status,
            sb,
            tx.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
            short_cmd
        );
    }
}

/// 解析形如 `1,3,5-7` 的 1-based 编号输入为去重后的 0-based 索引列表
pub fn parse_index_selection(input: &str, max_len: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for token in input.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>())
                && start >= 1
                && end >= start
            {
                for idx in start..=end.min(max_len) {
                    if !out.contains(&(idx - 1)) {
                        out.push(idx - 1);
                    }
                }
            }
        } else if let Ok(n) = t.parse::<usize>()
            && n >= 1
            && n <= max_len
            && !out.contains(&(n - 1))
        {
            out.push(n - 1);
        }
    }
    out
}

fn format_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    }
}
