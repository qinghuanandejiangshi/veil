<div align="center">

<img src="./docs/images/banner.svg" alt="veil — --dry-run + git diff + atomic undo for ANY command or AI coding agent" width="880" />

<br/>
<br/>

[![CI](https://github.com/qinghuanandejiangshi/veil/actions/workflows/ci.yml/badge.svg)](https://github.com/qinghuanandejiangshi/veil/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/qinghuanandejiangshi/veil)](https://github.com/qinghuanandejiangshi/veil/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](./LICENSE-MIT)

[English](./README.md) · [简体中文](./README_ZH.md) · [Architecture](./docs/ARCHITECTURE.md) · [MCP Guide](./docs/MCP.md) · [Security](./SECURITY.md)

<br/>

<img src="./docs/images/terminal-demo.svg" alt="veil terminal review & rollback demo" width="880" />

</div>

---

## Install in 5 Seconds

**macOS & Linux** (auto-detects architecture & verifies SHA256):
```bash
curl -fsSL https://raw.githubusercontent.com/qinghuanandejiangshi/veil/main/install.sh | sh
```

**Windows (PowerShell)**:
```powershell
irm https://raw.githubusercontent.com/qinghuanandejiangshi/veil/main/install.ps1 | iex
```

**Cargo (Rust 1.85+)** or [GitHub Releases](https://github.com/qinghuanandejiangshi/veil/releases):
```bash
cargo install --git https://github.com/qinghuanandejiangshi/veil
```

Verify your OS CoW & kernel sandbox support:
```bash
veil doctor
```

---

## 3 Everyday Workflows

### 1. Put a real safety net in front of Claude Code / Codex / Aider
```bash
veil run -- claude -p "refactor auth middleware and remove unused routes"

# Pro tip: add shell aliases so it becomes muscle memory
alias vclaude='veil run -- claude'
alias vcodex='veil run -- codex'
```
Your real directory stays **100% untouched** while the agent runs. On exit, press **`s`** to cherry-pick only the files you want, **`d`** to inspect unified diffs, **`x`** to run tests right inside the shadow, or **`q`** to drop everything cleanly.

### 2. Give ANY risky script an instant `--dry-run` + network/secret lock
```bash
veil run --no-net --deny-secrets -- python scripts/batch_migrate.py
```
Blocks outbound IP connections and hides `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, and `~/.netrc` at the OS kernel level — even works in **non-Git folders** with binaries or SQLite databases.

### 3. Test the agent's edits INSIDE the shadow before touching your repo
```bash
veil run --keep -- claude -p "upgrade router to axum 0.8"
veil exec tx_20261221 -- cargo test      # runs inside the exact shadow with warm target/ cache!
veil apply tx_20261221                   # promote only after tests pass
veil undo  tx_20261221                   # changed your mind later? atomic BLAKE3 rollback
```

---

## Why Not Existing Tools?

<p align="center">
  <img src="./docs/images/isolation-compare.svg" alt="Traditional in-place sandbox vs veil CoW shadow + kernel write-jail" width="880" />
</p>

| Approach | What breaks in daily use | How `veil` differs |
| :--- | :--- | :--- |
| **Claude `/rewind` / Watchers** | **Blind to Bash commands** (`rm`, `mv`, `sed -i`, scripts); damage already happened in-place. | Isolates **before** a single byte hits your real directory; captures every subprocess and script. |
| **OS Sandbox Only** (`nono`, `srt`) | Protects `~/.ssh`, but **still lets the agent wreck your real `$PWD` in-place**. | Jails writes inside a **CoW shadow** (macOS Seatbelt / Linux Landlock); your real workspace is **hard-denied** for writes. |
| **Docker / MicroVMs** (`Microsandbox`, `E2B`) | Drops local macOS tools, uncommitted edits, `.env`, and warm `node_modules` / `target/` caches. | Clones your **live dirty directory** in milliseconds via APFS `clonefile` / `reflink` with **0 extra disk blocks**. |
| **`git worktree`** | Requires Git and checks out clean `HEAD` (loses unstaged work & triggers cold rebuilds). | Zero Git dependency; preserves uncommitted edits, `.env`, SQLite DBs, and build caches natively. |

---

## How It Works

<p align="center">
  <img src="./docs/images/architecture.svg" alt="veil zero-copy CoW transaction lifecycle" width="900" />
</p>

### Built-in Safety Guarantees
- **OS Kernel Write-Jail (Zero Root, Zero Docker)**: macOS Seatbelt (`sandbox-exec`) + Linux Landlock LSM (`5.13+`). Auto-infers `--profile claude | codex | cargo | node | strict` so tool caches work while `$HOME` and your real workspace stay locked down.
- **Automatic Risk Radar**: flags file deletions, `.env`/key edits, CI/build entry changes, dependency manifest/lockfile changes, `+x` escalations, binary/SQLite mutations, and large blast radii.
- **Symlink Escape Defense**: detects and blocks symlinks pointing outside the workspace so an agent cannot trick `veil apply` into overwriting system files.
- **3-Way Concurrent Drift Guard**: if you edit a file in your IDE while an agent runs in the shadow, `veil apply` detects the drift via BLAKE3 baseline fingerprints and refuses to silently clobber your work.
- **Atomic Post-Apply Undo + GC**: pre-apply bytes, modes, and symlinks are archived into a deduplicated BLAKE3 object store (`veil undo` restores everything; `veil prune` garbage-collects old blobs).
- **Native MCP Server (`veil mcp`)**: zero-dependency stdio JSON-RPC 2.0 server so AI agents can speculatively dry-run commands themselves. See [MCP Guide](./docs/MCP.md).

---

## Platform Support Matrix

| Capability | macOS (APFS) | Linux (5.13+) | Windows |
| :--- | :---: | :---: | :---: |
| **Zero-copy CoW shadow** | APFS `clonefile` | `FICLONE` (Btrfs/XFS) / fast copy + `.git/objects` hardlink (ext4) | Parallel copy fallback |
| **OS kernel write-jail** | Seatbelt (`sandbox-exec`) | Landlock LSM (zero root) | Shadow isolation only |
| **`--no-net` / `--deny-secrets`** | Seatbelt enforced | Fails closed (error, never silently ignored) | Fails closed |
| **Risk Radar, 3-Way Drift Guard, Symlink Defense, BLAKE3 Undo, MCP** | Full | Full | Full |

---

## Command Reference

| Command | Description |
| :--- | :--- |
| `veil run [FLAGS] -- <CMD...>` | Run any command or AI agent inside a CoW shadow + kernel write-jail |
| `veil exec <TX_ID> -- <CMD...>` | Run follow-up commands (e.g. `cargo test`) inside an existing pending shadow |
| `veil diff [TX_ID] [--stat\|--patch\|-f PATH\|--json]` | Inspect file table, Risk Radar, filtered diffs, or `git apply`-compatible patch |
| `veil apply [TX_ID] [-i PATH] [-e PATH] [--force]` | Apply all or selected files with 3-way drift guard and BLAKE3 undo journal |
| `veil undo [TX_ID] [--force]` | Atomically roll back an applied transaction to exact pre-apply bytes |
| `veil discard [TX_ID \| --all]` | Delete pending shadow(s) with zero impact on your real workspace |
| `veil list [-n 20] [--json]` | View recent transaction history and statuses |
| `veil prune [--days N] [--all]` | Garbage-collect expired transactions and unreferenced BLAKE3 blobs |
| `veil mcp` | Start stdio MCP Server for Claude Code / Cursor / Codex |
| `veil doctor` | Inspect local APFS/reflink CoW and Seatbelt/Landlock kernel support |

---

## License

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE), at your option.
