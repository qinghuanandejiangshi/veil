# Changelog

All notable changes to `veil` will be documented in this file.

## [0.1.0] - 2026-12-21

### Added
- **Zero-copy CoW shadow runner** (`veil run`): macOS APFS directory-level `clonefile`, Linux `FICLONE` reflink, and parallel-copy fallback.
- **Unprivileged OS kernel write-jail**: macOS Seatbelt (`sandbox-exec`) with `--no-net` and `--deny-secrets`, plus Linux Landlock LSM (`Linux 5.13+`), with smart auto-inferred profiles (`strict`, `claude`, `codex`, `cargo`, `node`).
- **Shadow follow-up execution** (`veil exec <tx_id> -- <cmd>`): verify edits with test suites inside the shadow before touching the real workspace.
- **Risk Radar & Symlink Escape Defense**: flags deletions, `.env`/secret edits, CI/build/dependency changes, `+x` escalations, binary/SQLite mutations, large blast radii, and blocks workspace-escaping symlinks.
- **Interactive terminal review & selective apply** (`veil diff`, `veil apply`) with **3-way concurrent drift guard**.
- **Atomic BLAKE3 undo journal** (`veil undo`) restoring exact pre-apply bytes, permissions, symlinks, and pruning newly created empty directories.
- **Zero-dependency MCP Server** (`veil mcp`) exposing 7 transaction tools over JSON-RPC 2.0 stdio.
- **Environment diagnostics** (`veil doctor`) and transaction history (`veil list`, `veil discard`).
