# AGENTS.md — SigmaOS-vpn-manager

## Build & Test

```sh
cargo build
cargo test
```

## Rules

- No unsafe code.
- No hardcoded secrets — key material via `key_ref` paths only.
- GPL-3.0-or-later.
- SigmaOS identity only.
- Docs live in the GitHub Wiki.
