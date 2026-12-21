use std::io::IsTerminal;
use std::process::ExitCode;

use clap::Parser;
use owo_colors::OwoColorize;
use serde_json::json;

use veil::apply::{ApplyOptions, apply_transaction, discard_transaction, undo_transaction};
use veil::cli::{Cli, Commands};
use veil::cow::probe_cow_capability;
use veil::error::Result;
use veil::mcp::run_mcp_server;
use veil::model::TxStatus;
use veil::render::{
    interactive_review_loop, print_apply_result, print_diff_summary, print_tx_list,
    print_undo_result, print_unified_patches,
};
use veil::runner::{
    ExecOptions, RunOptions, exec_in_transaction, load_transaction_diff, resolve_workspace,
    run_transaction,
};
use veil::sandbox::{SandboxProfile, probe_sandbox_engine};
use veil::store::VeilStore;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{} {err}", "veil error:".red().bold());
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Commands::Mcp => {
            run_mcp_server()?;
            Ok(0)
        }
        Commands::Doctor { dir, json: as_json } => {
            let store = VeilStore::open_default()?;
            let ws = resolve_workspace(dir.as_deref())?;
            let cow = probe_cow_capability(&ws);
            let sb = probe_sandbox_engine();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "os": std::env::consts::OS,
                        "arch": std::env::consts::ARCH,
                        "workspace": ws,
                        "store_root": store.root(),
                        "cow_strategy": cow,
                        "sandbox_engine": sb
                    }))?
                );
            } else {
                println!(
                    "{} v{}",
                    "VEIL DOCTOR".bold().cyan(),
                    env!("CARGO_PKG_VERSION")
                );
                println!(
                    "  OS / Arch       : {} / {}",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
                println!("  Workspace       : {}", ws.display());
                println!("  Store Root      : {}", store.root().display());
                println!("  CoW Capability  : {}", cow.to_string().green().bold());
                println!("  Kernel Sandbox  : {}", sb.to_string().green().bold());
            }
            Ok(0)
        }
        Commands::Run {
            dir,
            no_net,
            deny_secrets,
            profile,
            allow_write,
            no_sandbox,
            include_ignored,
            keep,
            auto_apply,
            dry_run,
            json: as_json,
            command,
        } => {
            let store = VeilStore::open_default()?;
            let workspace = resolve_workspace(dir.as_deref())?;
            let parsed_profile = match profile.as_deref() {
                Some(p) => Some(SandboxProfile::parse(p)?),
                None => None,
            };

            let outcome = run_transaction(
                &store,
                &RunOptions {
                    workspace,
                    command: command.clone(),
                    sandbox_enabled: !no_sandbox,
                    network_disabled: no_net,
                    deny_secrets,
                    profile: parsed_profile,
                    allow_write,
                    include_ignored,
                    capture_output: as_json,
                },
            )?;

            if as_json {
                if dry_run {
                    discard_transaction(&store, &outcome.meta.id)?;
                } else if auto_apply && !outcome.diff.changes.is_empty() {
                    let _ = apply_transaction(&store, &outcome.meta.id, &ApplyOptions::default())?;
                }
                let latest_meta = store.load_meta(&outcome.meta.id)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "transaction": latest_meta,
                        "exit_code": outcome.exit_code,
                        "stdout": outcome.stdout,
                        "stderr": outcome.stderr,
                        "diff": outcome.diff
                    }))?
                );
                return Ok(exit_code_to_u8(outcome.exit_code));
            }

            print_diff_summary(&outcome.meta, &outcome.diff);

            if dry_run {
                discard_transaction(&store, &outcome.meta.id)?;
                println!(
                    "  {} --dry-run discarded shadow automatically; real workspace untouched.",
                    "DRY-RUN".cyan().bold()
                );
            } else if auto_apply {
                if outcome.diff.changes.is_empty() {
                    discard_transaction(&store, &outcome.meta.id)?;
                } else {
                    let res =
                        apply_transaction(&store, &outcome.meta.id, &ApplyOptions::default())?;
                    print_apply_result(&res);
                }
            } else if keep || !std::io::stdin().is_terminal() {
                if outcome.diff.changes.is_empty() && !keep {
                    discard_transaction(&store, &outcome.meta.id)?;
                } else {
                    println!(
                        "  {} Transaction {} kept. Next: `veil diff {}` | `veil apply {}` | `veil discard {}`",
                        "KEPT".cyan().bold(),
                        outcome.meta.id.bold(),
                        outcome.meta.id,
                        outcome.meta.id,
                        outcome.meta.id
                    );
                }
            } else {
                interactive_review_loop(&store, &outcome.meta.id)?;
            }

            Ok(exit_code_to_u8(outcome.exit_code))
        }
        Commands::Exec {
            tx_id,
            no_net,
            deny_secrets,
            allow_write,
            no_sandbox,
            json: as_json,
            command,
        } => {
            let store = VeilStore::open_default()?;
            let resolved = store.resolve_tx_id(Some(&tx_id), Some(TxStatus::Pending))?;
            let outcome = exec_in_transaction(
                &store,
                &resolved,
                &ExecOptions {
                    command,
                    sandbox_enabled: !no_sandbox,
                    network_disabled: no_net,
                    deny_secrets,
                    allow_write,
                    capture_output: as_json,
                },
            )?;

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "transaction": outcome.meta,
                        "exit_code": outcome.exit_code,
                        "stdout": outcome.stdout,
                        "stderr": outcome.stderr,
                        "diff": outcome.diff
                    }))?
                );
            } else {
                print_diff_summary(&outcome.meta, &outcome.diff);
            }
            Ok(exit_code_to_u8(outcome.exit_code))
        }
        Commands::Diff {
            tx_id,
            stat,
            patch,
            files,
            json: as_json,
        } => {
            let store = VeilStore::open_default()?;
            let resolved = store.resolve_tx_id(tx_id.as_deref(), Some(TxStatus::Pending))?;
            let (meta, mut diff) = load_transaction_diff(&store, &resolved, !stat || patch)?;
            if !files.is_empty() {
                diff.changes.retain(|c| {
                    files.iter().any(|f| {
                        let clean = f.trim_start_matches("./").trim_end_matches('/');
                        c.path == clean || c.path.starts_with(&format!("{clean}/"))
                    })
                });
            }
            if patch {
                for c in &diff.changes {
                    if let Some(p) = &c.unified_diff {
                        print!("{p}");
                    }
                }
            } else if as_json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                print_diff_summary(&meta, &diff);
                if !stat && !diff.changes.is_empty() {
                    print_unified_patches(&diff);
                }
            }
            Ok(0)
        }
        Commands::Apply {
            tx_id,
            include,
            exclude,
            force,
            keep_shadow,
            json: as_json,
        } => {
            let store = VeilStore::open_default()?;
            let resolved = store.resolve_tx_id(tx_id.as_deref(), Some(TxStatus::Pending))?;
            let res = apply_transaction(
                &store,
                &resolved,
                &ApplyOptions {
                    include_paths: include,
                    exclude_paths: exclude,
                    force,
                    keep_shadow,
                },
            )?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                print_apply_result(&res);
            }
            Ok(0)
        }
        Commands::Undo {
            tx_id,
            force,
            json: as_json,
        } => {
            let store = VeilStore::open_default()?;
            let resolved = store.resolve_tx_id(tx_id.as_deref(), Some(TxStatus::Applied))?;
            let res = undo_transaction(&store, &resolved, force)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                print_undo_result(&res);
            }
            Ok(0)
        }
        Commands::Discard { tx_id, all } => {
            let store = VeilStore::open_default()?;
            if all {
                let pending: Vec<_> = store
                    .list_transactions()?
                    .into_iter()
                    .filter(|t| t.status == TxStatus::Pending)
                    .collect();
                for tx in &pending {
                    discard_transaction(&store, &tx.id)?;
                }
                println!("Discarded {} pending shadow transaction(s).", pending.len());
            } else {
                let resolved = store.resolve_tx_id(tx_id.as_deref(), Some(TxStatus::Pending))?;
                discard_transaction(&store, &resolved)?;
                println!("Discarded shadow transaction {}.", resolved.bold());
            }
            Ok(0)
        }
        Commands::List {
            limit,
            json: as_json,
        } => {
            let store = VeilStore::open_default()?;
            let items: Vec<_> = store.list_transactions()?.into_iter().take(limit).collect();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                print_tx_list(&items);
            }
            Ok(0)
        }
        Commands::Prune {
            days,
            all,
            json: as_json,
        } => {
            let store = VeilStore::open_default()?;
            let report = store.prune(days, all)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{} removed {} tx(s), {} orphan shadow(s), {} BLAKE3 object(s) (reclaimed {:.1} KB).",
                    "PRUNED".green().bold(),
                    report.removed_tx,
                    report.removed_shadows,
                    report.removed_objects,
                    report.reclaimed_bytes as f64 / 1024.0
                );
            }
            Ok(0)
        }
    }
}

fn exit_code_to_u8(code: i32) -> u8 {
    if code == 0 {
        0
    } else if (1..=255).contains(&code) {
        u8::try_from(code).unwrap_or(1)
    } else {
        1
    }
}
