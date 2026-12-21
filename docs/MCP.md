# MCP Server Integration (`veil mcp`)

`veil` ships with a built-in, zero-dependency JSON-RPC 2.0 **Model Context Protocol (MCP)** stdio server. Connecting `veil` as an MCP server gives Claude Code, Cursor, Codex, or custom AI agents the ability to **speculatively dry-run risky shell commands, migrations, or refactors inside a CoW shadow**, verify with tests, inspect exact diffs and risk alerts, and only apply (or undo) with full auditability.

## Speculative Agent Workflow

```mermaid
sequenceDiagram
    participant Agent as AI Coding Agent
    participant Veil as veil mcp (CoW + Kernel Jail)
    participant Shadow as Zero-Copy Shadow
    participant Repo as Real Workspace

    Agent->>Veil: veil_run(workspace, "python migrate.py")
    Veil->>Shadow: APFS clonefile / reflink + Seatbelt/Landlock
    Shadow-->>Veil: exit 0 + Diff + Risk Radar
    Veil-->>Agent: tx_id, changed_files, risks (Repo untouched!)
    Agent->>Veil: veil_exec(tx_id, "pytest")
    Shadow-->>Veil: all tests passed
    Agent->>Veil: veil_apply(tx_id, files=[...])
    Veil->>Repo: 3-Way Drift Guard + BLAKE3 Undo Journal + Atomic rename
    Note over Agent,Repo: Need to revert later? veil_undo(tx_id) restores exact bytes.
```

## Configuration

### Claude Code (`~/.claude.json` or project `.mcp.json`)
```json
{
  "mcpServers": {
    "veil": {
      "command": "veil",
      "args": ["mcp"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "veil": {
      "command": "veil",
      "args": ["mcp"]
    }
  }
}
```

## Exposed MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `veil_run` | Run a shell command in a zero-copy CoW shadow (`deny_secrets: true` by default on macOS). Returns `tx_id`, `exit_code`, `stdout`/`stderr`, changed file stats, and Risk Radar alerts. |
| `veil_exec` | Run follow-up verification commands (e.g., `cargo test`, `pytest`) inside an existing pending shadow transaction. |
| `veil_diff` | Fetch full unified diffs and risk alerts for a pending transaction. |
| `veil_apply` | Atomically apply all or selected files (`files` / `exclude`) with 3-way drift guard and BLAKE3 undo journal. |
| `veil_undo` | Atomically roll back an applied transaction to exact pre-apply bytes. |
| `veil_discard` | Delete a pending shadow transaction without touching the real workspace. |
| `veil_list` | List recent transactions and their lifecycle statuses. |
