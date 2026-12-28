# AGENTS.md — nodus-aio

All-in-one master container orchestrator (Rust **edition 2024**). Owns the Docker socket, serves the setup wizard/API, and manages sibling containers (`postgres`, `api`, `media`, `feed`, `scan`, `prune`, `calc`, `web`, `caddy`).

## Key Rules & Invariants

- **Warnings & CI**: `warnings = { level = "deny", priority = -1 }` in `Cargo.toml` and `RUSTFLAGS: -D warnings` in `.github/workflows/ci.yml` and `.github/workflows/docker.yml`.
- **Rust 1.101 lint hygiene**: keep `#[cfg(test)] mod tests` at the **bottom** of source files (`clippy::items_after_test_module`).
- **Version tags only**: pin GitHub Actions and Docker base images to verified latest version tags (never commit hashes or `@sha256:` digests) with `Swatinem/rust-cache`.

## Local Checks

```bash
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```
