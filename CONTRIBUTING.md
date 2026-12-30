# Contributing

Thank you for helping improve Network Scanner. Focused bug fixes, reproducible reports, documentation improvements, and small, well-scoped feature changes are welcome.

## Responsible use

Only scan networks and devices that you own or are explicitly authorized to assess. Network Scanner is an inventory and diagnostics tool, not a vulnerability scanner or permission to probe third-party systems.

Do not include real credentials, public target lists, private packet captures, or sensitive customer/network details in issues, pull requests, fixtures, or screenshots.

For security-sensitive findings, follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

## Prerequisites

- Node.js `^20.19.0` or `>=22.12.0` (Vite 8 requirement).
- npm (use the committed `package-lock.json` and `npm ci`).
- Rust stable with `rustfmt` and `clippy`.
- Tauri platform prerequisites for your operating system; see the [Tauri prerequisites guide](https://v2.tauri.app/start/prerequisites/).

## Setup and frontend checks

From the repository root:

```bash
npm ci
npm run dev
npm run build
npm test
```

## Rust checks

From the repository root:

```bash
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --locked
```

Run the checks relevant to the files you changed. CI runs frontend checks, Rust tests, Windows platform checks, and a separate macOS check/test workflow.

## Pull requests

- Explain the problem and the expected behaviour.
- Include reproduction steps for bug fixes.
- Add regression tests for parser, validation, concurrency, persistence, and platform-specific changes.
- Keep changes scoped; avoid unrelated formatting or dependency churn.
- Update the README, changelog, or relevant docs when user-visible behaviour or requirements change.
- Never weaken security checks or CI gates merely to make a workflow green; use a narrow, documented exception only when the lint is intentionally inapplicable.
