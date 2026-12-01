# Changelog

All notable changes to **Wisp** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Wisp uses [Semantic Versioning](https://semver.org/) with pre-release beta tags.

## [0.1.0-beta.1] - 2026-12-01 (First Public Beta)

### Highlights
- **Pure-Rust + WebView2 Chromium Host (`rust/`)**: 7-crate Rust workspace producing `ai-browser.exe` (`20.22 MB`), `ai-browser-cli.exe` (`10.27 MB`), and `ai-browser-mcp.exe` (`8.18 MB`), reusing Windows EdgeWebView2 (`158.0.4370.45`) with `< 7 MB` native host private RAM.
- **Cross-Browser Benchmark Suite (`scripts/bench-compare-browsers.mjs`)**: Verified 5-suite benchmark vs Google Chrome `158.0.8127.38` and Microsoft Edge `158.0.4370.45` (`31.1` Speedometer 3.1, `171.31 MB` idle RAM, `207.24 MB` 10-tab hibernated RAM, `-99.07%` Data Saver wire transfer).

### Added
- **Multi-Profile Isolation**: Dedicated per-profile `ICoreWebView2Environment` storage partitions (cookies, `localStorage`, IndexedDB, HTTP cache).
- **Wisp Branding, Personal Start Page & Themes**: Custom Wisp branding, 7 Will-o'-the-Wisp themes (`ignis_fatuus`, `lantern_marsh`, `foxfire_glade`, `kitsunebi_violet`, `fen_mist`, `peat_ember`, `beacon_contrast`) with full-resolution wallpapers, thumbnail cards, `Dark`/`Light`/`System` modes (14 palettes), custom wallpaper upload, and native OS/WebView2 theme sync.
- **Wisp AI Assistant & Dedicated AI Chat Window**: Startup auto-connect across Desktop AI CLIs (`Claude Code`, `OpenAI Codex`, `Antigravity`, `Gemini CLI`, custom CLIs), Ollama, OpenAI/Anthropic APIs, and web subscriptions (`Claude.ai`, `ChatGPT`, `Gemini`); live quota rings and 14-day `Measured` vs. `Estimated` usage telemetry; Split View docking and toggleable AI-Assisted Web Search (`AI Search`).
- **Autonomous Bots, "The Wisp" Master Orchestrator, Scheduler & Swarms**: Non-deletable `"The Wisp"` master orchestrator with subordinate reporting (`bot-reports.jsonl`), 16 built-in skills, 8 editable/resettable personalities, 4 tool backends (`builtin_browser`, `http_webhook`, `local_cli`, `mcp_reference`), 1-second interval/5-field cron/one-shot scheduler, and multi-bot Swarm Board (`parallel_fanout`, `sequential_pipeline`, `coordinator_workers`).
- **External MCP & CLI Connectors + 36-Tool MCP Server + AI Skill Exporter**: Settings → Tools & MCP server manager with Win32 DPAPI-encrypted `env`/`headers` secrets, 36 scoped MCP tools in `ai-browser-mcp.exe`, and 6-target sanitized AI Skill Exporter (`universal_skill_md`, `antigravity`, `claude_code`, `codex`, `hermes`, `json_manifest`).
- **Security Governance & Native Win32 DPAPI Password Vault**: Salted SHA-256 scoped agent tokens, one-time human approval gates (`send_message`, `submit_payment`, `delete_account_data`), `UNTRUSTED_WEBPAGE_CONTENT` prompt-injection boundary defense, redacted JSONL audit logs, and profile-isolated DPAPI Password Vault with `BCryptGenRandom` generator, CDP autofill, and CSV/JSON/DPAPI import/export.
- **Efficiency & Network Protection**: Brave `adblock-rust` enabled by default, Data Saver (`Save-Data: on`, prefetch & autoplay media blocking with 128-bit gesture nonce), audible & dirty-form-safe idle tab hibernation, and in-process `ProfileEgressProxy` with `tokio-rustls` HTTPS proxies, SOCKS5 remote DNS, `boringtun` WireGuard validation, WebRTC leak mitigation, and fail-closed `HTTP 503` kill switch.
- **QA & Testing**: 57 Cargo workspace tests (`0` warnings) and 67 Node end-to-end tests across 11 suites (`9.55 / 10` Round 4 QA score, `0` P0/P1 defects).
