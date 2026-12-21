# Security Policy

## Scope & Threat Model

`veil` is designed to protect local developer workspaces from accidental or untrusted mutations by AI coding agents, scripts, and CLI tools using:
- Copy-on-Write filesystem shadow isolation (`clonefile` / `reflink`).
- Unprivileged OS kernel write-jail enforcement (macOS Seatbelt / Linux Landlock LSM).
- Symlink escape and path traversal checks before applying changes back to the real workspace.
- Optional network blocking (`--no-net`) and local credential read denial (`--deny-secrets`).

### Known Boundaries
- `veil` is a **local developer safety and transaction tool**, not a multi-tenant adversarial VM hypervisor. For executing actively hostile untrusted binaries from unknown attackers, pair `veil` with hardware virtualization (e.g., KVM / Apple Hypervisor).
- On Windows, OS kernel write-jail is currently disabled; `veil` provides CoW/copy shadow isolation, Risk Radar, 3-way drift guard, and BLAKE3 undo journaling.
- Out-of-machine side effects (remote HTTP API calls, cloud deployments) cannot be rolled back locally; pass `--no-net` when auditing untrusted scripts.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories at `https://github.com/qinghuanandejiangshi/veil/security/advisories/new`.
