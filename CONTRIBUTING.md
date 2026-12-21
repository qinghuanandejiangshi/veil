# Contributing to `veil`

Contributions are welcome!

## Local Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## Guidelines
- One Pull Request per Issue or focused feature.
- Keep platform-specific unsafe FFI strictly minimal, isolated, and documented with `// SAFETY:` comments.
- Add integration tests under `tests/integration.rs` for any new transaction, sandbox, diff, or undo behavior.
