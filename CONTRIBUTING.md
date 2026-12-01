# Contributing to Wisp

Thanks for helping test and improve **Wisp (`v0.1.0-beta.1`)**! Because Wisp is in public beta, bug reports, benchmark runs on varied hardware, and focused pull requests are all huge helps.

---

## Development Prerequisites (Windows 10 / 11 `x64`)

1. **Rust Toolchain**: Stable Rust (`2021` edition) with the MSVC target (`x86_64-pc-windows-msvc`) via [rustup](https://rustup.rs/).
2. **Microsoft Edge WebView2 Evergreen Runtime**: Pre-installed on Windows 11.
3. **Node.js 20+** *(tested with Node 26)*: Required for running the `tests-rust/*.test.mjs` integration tests and benchmark scripts.

In PowerShell, make sure `cargo` is on your `PATH`:

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo --version
node --version
```

---

## Building & Testing

```powershell
# Build debug binaries (required by tests-rust/*.test.mjs)
cargo build --manifest-path rust\Cargo.toml --workspace

# Build release binaries (used for daily use & bench:compare)
cargo build --manifest-path rust\Cargo.toml --release --workspace

# Run all Rust unit & integration tests (must finish with 0 compiler warnings)
cargo test --manifest-path rust\Cargo.toml --workspace

# Run all 11 end-to-end WebView2 + ControlServer suites sequentially
node --test --test-concurrency=1 tests-rust/*.test.mjs
```

> **Note on running screenshot tests:** By default, E2E UI tests save screenshots to `%TEMP%\wisp-test-artifacts` (override with `$env:WISP_TEST_ARTIFACTS_DIR`).

---

## Code & Hygiene Expectations

* **Keep CI green & warning-free**: `cargo test --workspace` should compile with **zero warnings** (`0` warnings policy).
* **No personal paths or secrets**: Never commit user-specific paths (`C:\Users\<name>\...`), local credentials, `.env` files, `credentials.enc.json`, `control-endpoint.json`, or `passwords-meta.json`.
* **Respect security invariants**: Preserve `UNTRUSTED_WEBPAGE_CONTENT` boundary framing, scoped agent profile/URL/action isolation, DPAPI encryption for secrets, and admin-only guards on sensitive routes.
* **No silent UI freezes or background leaks**: Ensure test harnesses tear down only their own spawned PIDs cleanly (never run global `taskkill /IM msedgewebview2.exe` or `chrome.exe`).

---

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Add or update tests (`cargo test` and/or `tests-rust/*.test.mjs`) covering your change.
3. Run the relevant build and tests locally and note the exact results in your PR description using [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
4. Keep documentation (`README.md`, `rust/README.md`, `CHANGELOG.md`) updated when adding CLI flags, MCP tools, or UI features.
