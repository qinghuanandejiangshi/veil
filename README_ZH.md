<div align="center">

<img src="./docs/images/banner.svg" alt="veil — 给任意 Shell 命令和 AI Coding Agent 强行加上 --dry-run + git diff + 原子 undo" width="880" />

<br/>
<br/>

**给任意 Shell 命令和 AI Coding Agent 强行加上 `--dry-run` + `git diff` + 原子 `undo` —— 无需 Docker、无需 FUSE、不依赖 Git。**

[![CI](https://github.com/qinghuanandejiangshi/veil/actions/workflows/ci.yml/badge.svg)](https://github.com/qinghuanandejiangshi/veil/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/qinghuanandejiangshi/veil)](https://github.com/qinghuanandejiangshi/veil/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](./LICENSE-MIT)

[English](./README.md) · [简体中文](./README_ZH.md) · [架构设计](./docs/ARCHITECTURE.md) · [MCP 接入指南](./docs/MCP.md) · [安全策略](./SECURITY.md)

<br/>

<img src="./docs/images/terminal-demo.svg" alt="veil 终端审阅与回滚演示" width="880" />

</div>

---

## 5 秒一键安装

**macOS & Linux**（自动识别架构并校验 SHA256）：
```bash
curl -fsSL https://raw.githubusercontent.com/qinghuanandejiangshi/veil/main/install.sh | sh
```

**Windows (PowerShell)**：
```powershell
irm https://raw.githubusercontent.com/qinghuanandejiangshi/veil/main/install.ps1 | iex
```

**Cargo (Rust 1.85+)** 或 [GitHub Releases](https://github.com/qinghuanandejiangshi/veil/releases)：
```bash
cargo install --git https://github.com/qinghuanandejiangshi/veil
```

运行环境体检，确认本机 CoW 与内核沙箱已就绪：
```bash
veil doctor
```

---

## 3 个最高频的日常用法

### 1. 给 Claude Code / Codex / Aider 套上真正防破坏的安全网
```bash
veil run -- claude -p "refactor auth middleware and remove unused routes"

# 推荐加入 ~/.zshrc，形成肌肉记忆：
alias vclaude='veil run -- claude'
alias vcodex='veil run -- codex'
```
Agent 运行期间你的真实目录**一字节都不会被碰到**。退出后按 `s` 只勾选要合入的文件、按 `d` 看完整补丁、按 `x` 直接在影子内跑测试验证、按 `q` 一键丢弃。

### 2. 给任何高危脚本强行加 `--dry-run` + 断网 + 屏蔽密钥
```bash
veil run --no-net --deny-secrets -- python scripts/batch_migrate.py
```
操作系统内核级拦截 IP 外网请求，并屏蔽 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube`、`~/.netrc` 读取；**非 Git 目录**、二进制与 SQLite 数据库同样完整受控。

### 3. 先在影子里跑通测试，确认全绿再合入真实目录
```bash
veil run --keep -- claude -p "upgrade router to axum 0.8"
veil exec tx_20261221 -- cargo test      # 直接在影子内复用热 target/ 缓存跑测试
veil apply tx_20261221                   # 测试全绿再落盘
veil undo  tx_20261221                   # 事后反悔？BLAKE3 日志一键原子回滚
```

---

## 和现有方案有什么本质区别？

<p align="center">
  <img src="./docs/images/isolation-compare.svg" alt="传统原地沙箱与 veil CoW 影子 + 内核写监狱对比" width="880" />
</p>

| 现有方案 | 日常使用中的硬伤 | `veil` 的解法 |
| :--- | :--- | :--- |
| **Claude `/rewind` / 文件监听** | **对 Bash 命令盲区**（`rm`、`mv`、`sed -i`、脚本都撤不回），且属于写后补救 | **写前隔离**，覆盖所有子进程与 Shell 脚本，非 Git 目录同样生效 |
| **纯权限沙箱**（`nono`、`srt`） | 保护了 `~/.ssh`，但**仍允许 Agent 在真实 `$PWD` 上改废/删光代码** | 把内核写监狱套在 **CoW 影子**上（macOS Seatbelt / Linux Landlock），真实工作区**硬拒绝写入** |
| **Docker / MicroVM**（`Microsandbox`、`E2B`） | 丢失本机工具链、未提交修改、`.env` 与热构建缓存 | APFS `clonefile` / `reflink` 毫秒克隆**当前实时目录**，零额外磁盘占用 |
| **`git worktree`** | 强依赖 Git 且只能检出干净 `HEAD`（丢未提交代码 + 触发冷编译） | 零 Git 依赖，保留全部脏改动、`.env`、SQLite 与热构建缓存 |

---

## 工作原理

<p align="center">
  <img src="./docs/images/architecture.svg" alt="veil 事务生命周期架构图" width="900" />
</p>

### 内置安全保障
- **零 root 内核写监狱**：macOS Seatbelt + Linux Landlock LSM (`5.13+`)，自动按命令识别 `claude` / `codex` / `cargo` / `node` / `strict` 预设，既不破坏工具缓存又锁死真实目录。
- **高危风险雷达（Risk Radar）**：自动标记文件删除、`.env`/密钥改动、CI/构建入口变更、依赖锁文件变动、`+x` 提权、二进制/数据库修改及大爆炸半径。
- **越界符号链接逃逸防御**：自动检测并拒绝指向工作区外部的符号链接，防止诱导 `apply` 覆盖系统文件。
- **3-Way 并发漂移保护（Drift Guard）**：Agent 在影子跑任务期间如果你在 IDE 改过同一文件，`apply` 会通过 BLAKE3 基线指纹拦截冲突，绝不静默覆盖手工代码。
- **事后原子回滚 + 垃圾回收**：合入前自动归档 BLAKE3 撤销日志（`veil undo` 精确还原，`veil prune` 标记-清除回收孤立对象）。
- **原生 MCP Server（`veil mcp`）**：零依赖 JSON-RPC 2.0 stdio 服务，让 AI Agent 自己就能先在影子试跑命令。详见 [MCP 接入指南](./docs/MCP.md)。

---

## 平台能力矩阵（透明说明，安全参数绝不静默失效）

| 能力 | macOS (APFS) | Linux (5.13+) | Windows |
| :--- | :---: | :---: | :---: |
| **零拷贝 CoW 影子克隆** | APFS 原生 `clonefile` | `FICLONE`（Btrfs/XFS）/ ext4 自动对 `.git/objects` 硬链接加速 | 并行复制回退 |
| **OS 内核写隔离** | Seatbelt (`sandbox-exec`) | Landlock LSM（零 root） | 仅影子目录隔离 |
| **`--no-net` / `--deny-secrets`** | Seatbelt 内核强制拦截 | Fail-Closed 显式报错（绝不静默放行） | Fail-Closed 显式报错 |
| **风险雷达、3-Way 漂移拦截、越界符号链接防御、BLAKE3 回滚、MCP** | 完整支持 | 完整支持 | 完整支持 |

---

## 命令速查表

| 命令 | 说明 |
| :--- | :--- |
| `veil run [FLAGS] -- <CMD...>` | 在瞬时 CoW 影子 + OS 内核写监狱中运行任意命令或 AI Agent |
| `veil exec <TX_ID> -- <CMD...>` | 在已保留的 Pending 影子中追加执行测试/校验命令（如 `cargo test`） |
| `veil diff [TX_ID] [--stat\|--patch\|-f PATH\|--json]` | 查看变更表、风险雷达、按文件过滤或导出 `git apply` 兼容补丁 |
| `veil apply [TX_ID] [-i PATH] [-e PATH] [--force]` | 全部或选择性合入真实工作区（带 3-Way 漂移保护与 BLAKE3 撤销日志） |
| `veil undo [TX_ID] [--force]` | 通过 BLAKE3 对象池将已合入事务精确原子回滚至合入前字节 |
| `veil discard [TX_ID \| --all]` | 丢弃待审阅影子事务，真实工作区零触碰 |
| `veil list [-n 20] [--json]` | 查看历史事务记录与状态 |
| `veil prune [--days N] [--all]` | 垃圾回收过期事务记录与孤立的 BLAKE3 对象 |
| `veil mcp` | 启动零依赖 stdio MCP Server（供 Claude Code / Cursor / Codex 调用） |
| `veil doctor` | 检测本机 APFS/reflink CoW 与 Seatbelt/Landlock 内核能力 |

---

## 开源协议

本项目采用 [MIT](./LICENSE-MIT) / [Apache-2.0](./LICENSE-APACHE) 双协议开源。
