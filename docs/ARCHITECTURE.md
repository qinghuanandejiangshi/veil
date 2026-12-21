# `veil` Architecture & Security Model

`veil` treats arbitrary shell commands and AI coding agent sessions as **local ACID-style filesystem transactions**:

<p align="center">
  <img src="./images/architecture.svg" alt="veil zero-copy CoW transaction lifecycle" width="900" />
</p>

## Why CoW Shadow + Kernel Write-Jail?

<p align="center">
  <img src="./images/isolation-compare.svg" alt="Traditional in-place sandbox vs veil CoW shadow + kernel write-jail" width="880" />
</p>

### 1. Why CoW Clone + BaselineManifest Instead of `notify` Watchers?
Filesystem event watchers (`FSEvents` / `inotify`) are inherently **post-hoc** and suffer race conditions under burst agent edits (e.g., `rm -rf` deletes files before the watcher reads their pre-delete bytes). By cloning into a zero-copy CoW shadow and scanning the freshly cloned `shadow_dir` into a deterministic BLAKE3 `BaselineManifest`, `veil` guarantees:
- **Point-in-time snapshot consistency**: baseline fingerprints reflect the exact moment the shadow was created.
- **Zero race conditions**: every subprocess, shell redirect, or script is captured deterministically.
- **True 3-way concurrency protection**: edits you make manually in your IDE while an agent runs inside the shadow neither pollute the agent's diff nor get silently overwritten on `apply`.

### 2. Why Native Seatbelt / Landlock Instead of Docker or FUSE?
- **No cold builds**: your existing `target/`, `node_modules/`, `.venv/`, and local macOS/Linux binaries are cloned in milliseconds with zero extra disk blocks (on Linux ext4, immutable `.git/objects` are automatically hardlinked).
- **Zero privilege escalation**: works for any unprivileged developer without Docker Desktop, root, or macFUSE kernel extensions.
- **Hard origin deny rule**: on macOS Seatbelt, `veil` emits `(deny file-write* (subpath "<origin>"))` *after* all allow rules, guaranteeing that even custom `--allow-write` flags cannot accidentally unlock your real workspace.
- **Fail-closed security flags**: `--no-net` and `--deny-secrets` explicitly return an error on platforms where they cannot be enforced by the OS kernel, never silently failing open.

### 3. On-Disk Storage Layout (`$VEIL_HOME` or `~/.cache/veil`)

```text
~/.cache/veil/
├── shadows/
│   └── tx_20261221_063259_5b07/     # Active zero-copy CoW shadow (removed on apply/discard)
├── tx/
│   └── tx_20261221_063259_5b07/
│       ├── meta.json                # Status, clone strategy, sandbox engine, execution log
│       ├── baseline.json            # BLAKE3 + mode + symlink BaselineManifest
│       └── undo.json                # Pre-apply rollback manifest (created on apply)
└── objects/
    └── 9a/
        └── 9a4f8c...                # Deduplicated BLAKE3 pre-apply file blobs (GC'd by `veil prune`)
```

### 4. Security Gates Executed Before `veil apply`
1. **Path & Symlink Escape Defense**: rejects absolute paths, `..` traversal, and any symlink in the shadow (or destination) whose resolved target escapes the workspace root.
2. **3-Way Concurrent Drift Guard**: compares real workspace files against `baseline.json`; refuses to overwrite if any file changed concurrently (unless `--force`).
3. **Atomic Write + Undo Journal**: stores original file contents in `objects/`, writes new contents to a sibling temp file, verifies stream integrity, and atomically `rename()`s into place.
