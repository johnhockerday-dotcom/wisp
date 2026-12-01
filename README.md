<div align="center">
  <img src="assets/branding/wisp-logo.png" alt="Wisp Browser Logo" width="128" />
  <h1>Wisp</h1>
  <p><strong>A fast, pure-Rust, Windows-native AI Chromium browser inspired by the open-source ArtCraft Suite — designed for both headless AI automation and desktop GUI browsing with your own AI subscriptions.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/release-v0.1.0--beta.1-0ea5e9?style=flat-square" alt="Release Beta" />
    <img src="https://img.shields.io/badge/status-Public%20Beta-f59e0b?style=flat-square" alt="Public Beta" />
    <img src="https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0078d4?style=flat-square" alt="Windows 10/11" />
    <img src="https://img.shields.io/badge/engine-WebView2%20Chromium%20158-4285F4?style=flat-square" alt="WebView2 Chromium" />
    <img src="https://img.shields.io/badge/built%20with-Rust%202021%20%2B%20Win32-dea584?style=flat-square" alt="Rust 2021" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="#about-wisp">About</a> •
    <a href="#screenshots">Screenshots</a> •
    <a href="#features">Features</a> •
    <a href="#benchmarks-vs-chrome--edge">Benchmarks</a> •
    <a href="#quick-start">Quick Start</a> •
    <a href="#cli-http-api--mcp-36-tools">CLI &amp; MCP</a> •
    <a href="#roadmap">Roadmap</a> •
    <a href="#beta-status--verification">Beta Status</a>
  </p>
</div>

---

> [!IMPORTANT]
> **Public Beta (`v0.1.0-beta.1`)**: Wisp is in active public beta on Windows 10/11 (`x86_64`). Core subsystems pass **57/57 Cargo workspace tests** (`0` compiler warnings) and **67/67 Node end-to-end tests across 11 suites** (`9.55 / 10` QA audit, `0` P0/P1 issues). Current binaries are unsigned source builds; please review [Beta Status & Verification](#beta-status--verification) and [SECURITY.md](SECURITY.md) before daily-driving sensitive accounts.

---

## About Wisp

**Wisp** is a personal AI Chromium browser written from the ground up in **Rust** (`tao` + `webview2-com` + `tokio` + `axum` + `boringtun` + Brave `adblock-rust` + native Win32 DPAPI) around Microsoft's **Edge WebView2 (Chromium)** runtime.

> **Inspiration:** Wisp is inspired by the **[ArtCraft Suite](https://github.com/storytold)** and its open-source, local-first native Rust desktop and MCP automation philosophy — bringing that same spirit of fast, subscription-free software and AI-controllable workflows to everyday browsing and personal productivity.

It is purpose-built for **both** interactive **desktop GUI browsing** and **`--headless` AI automation**: external AI agents, scripts, and orchestrators can control isolated tabs and DOM workflows via Chrome DevTools Protocol, the JSON CLI, or **36 stdio MCP tools** without even opening a window — while humans get a responsive, themed Chromium browser with a custom Start Page, AI sidebar, and full-screen Wisp AI workspace.

**Bring Your Own AI Subscriptions — Zero Lock-In:** Rather than forcing you onto a separate proprietary subscription, Wisp connects directly to the **AI subscriptions and models you already use**:
* **Desktop AI CLIs**: Claude Code CLI, OpenAI Codex CLI, Antigravity CLI, Gemini CLI, or custom CLI binaries
* **Web Subscriptions**: Sign in inside your isolated profile to Claude.ai, ChatGPT, or Gemini
* **APIs & Local Models**: DPAPI-encrypted OpenAI / Anthropic API keys, Ollama, or local OpenAI-compatible servers

Instead of bundling another 500+ MB Electron/Node shell, Wisp compiles to a **`20.22 MB`** native Windows executable (`38.67 MB` full standalone bundle including CLI, MCP server, and theme assets) whose Rust host process consumes just **`6.1–6.8 MB` of Private Working Set RAM** while pairing modern Chromium speed (`31.1` on Speedometer 3.1) with:

* **Dual Headless & GUI Architecture** (`ai-browser.exe` headed desktop UI + `--headless` STA Chromium host)
* True OS-enforced **multi-profile storage isolation**
* Zero-step **local AI CLI, API & web-subscription connections** with live usage rings
* **"The Wisp"** master orchestrator, **autonomous bots**, **cron/interval schedules**, and **multi-bot swarms**
* **36-tool stdio MCP server**, **JSON CLI**, **external MCP/CLI connectors**, and an **AI Skill Exporter**
* Built-in **AdBlock** (`adblock-rust` ON by default), **Data Saver**, **Tab Hibernation**, **DPAPI Password Vault**, and a **fail-closed VPN kill switch**

---

## Screenshots

| Personal Start Page (Dark — *Ignis Fatuus*) | Will-o'-the-Wisp Themes & Light Mode (*Lantern Marsh*) |
| :---: | :---: |
| <img src="docs/screenshots/wisp-start-dark.png" alt="Wisp Start Page Dark" /> | <img src="docs/screenshots/wisp-themes-light.png" alt="Wisp Lantern Marsh Light Theme" /> |
| **Dedicated Wisp AI Chat Window & Live Quotas** | **Bots, Master Orchestrator & Multi-Bot Swarm Board** |
| <img src="docs/screenshots/wisp-ai-chat.png" alt="Wisp AI Chat Window" /> | <img src="docs/screenshots/wisp-bots-swarms.png" alt="Wisp Bots and Swarms" /> |
| **Win32 DPAPI Password Vault & Generator** | **Built-in AI Skill Exporter (6 Targets)** |
| <img src="docs/screenshots/wisp-vault-light.png" alt="Wisp Password Vault" /> | <img src="docs/screenshots/wisp-skill-exporter.png" alt="Wisp Skill Exporter" /> |

---

## Features

### 1. Personal Start Page, 7 Will-o'-the-Wisp Themes & Dark/Light Modes
* **7 Will-o'-the-Wisp Themes** with matching custom wallpaper artwork and visual theme cards: `Ignis Fatuus` *(default)*, `Lantern Marsh`, `Foxfire Glade`, `Kitsunebi Violet`, `Fen Mist`, `Peat Ember`, and `Wisp Beacon` (plus 1-to-1 legacy theme aliases).
* **14 Theme × Mode Palettes (`Dark` | `Light` | `System`)**: Top-bar quick toggle (`Mode`) syncs both the native Win32 title bar (`tao`) and embedded Chromium `prefers-color-scheme` across all open tabs.
* **Personalized Start Page**: Custom greeting name, quick-launch tiles (`DuckDuckGo`, `Wikipedia`, `GitHub`, `Wisp AI`), uploadable custom wallpaper with adaptive dim slider (`0–85%`), configurable accent colors, UI density (`comfortable` / `compact`), drawer width (`300–720 px`), and font scale.

### 2. Wisp AI Assistant, Auto-Connect & Real Usage Telemetry
* **Dedicated Wisp AI Window & Split View**: Launch from the Start Page **Wisp AI** tile or expand from the right-hand **AI Assistant** drawer; switch between `Chat only`, `Selected`, and `Page` context modes, or dock alongside live search/browse tabs in Split View.
* **Zero-Step Auto-Connect (`auto_connect_ai_on_startup`)**: Automatically detects and probes local Desktop AI CLIs (**Claude Code CLI**, **OpenAI Codex CLI**, **Antigravity CLI**, **Gemini CLI**, custom CLIs), local servers (**Ollama**, OpenAI-compatible endpoints), DPAPI-encrypted **OpenAI / Anthropic API keys**, and profile-logged **Web Subscriptions** (**Claude.ai**, **ChatGPT**, **Gemini**), populating live 2026 models with one-click error recovery (`Switch & Retry`).
* **Toggleable AI-Assisted Web Search (`AI Search`)**: Off by default for crisp native omnibox browsing; toggle on to get a live AI search overview + clickable citations docked beside your browser search results.
* **Real Usage & Live Quota Rings**: Inline `#wisp-ai-usage-strip` and **Usage** view render live SVG donut rings and reset countdowns from local **Codex** (`rate_limits` 5h/7d JSONL), **Claude Code** local session logs, **OpenAI/Anthropic** rate-limit headers, and 14-day request/token history — explicitly labeling **`Measured`** vs. **`Estimated`** metrics.

### 3. Autonomous Bots, "The Wisp" Orchestrator, Schedules & Multi-Bot Swarms
* **"The Wisp" Master Orchestrator (`bot_the_wisp`)**: Non-deletable coordinator bot that subordinate bots report back to (`bot-reports.jsonl`) and `coordinator_workers` swarms default to.
* **16 Built-In Skills + 8 Editable Personalities + 4 Tool Backends**:
  * **16 Skills**: Web Research & Citation, Executive Page Summarizer, Price & Change Monitor, Careful Form Operator, Privacy & Security Auditor, Shopping & Deal Finder, UI/UX & Brand Design, Video Editing & Post-Production, Video Publication & SEO, Software Engineering & Coding, QA & Verification, Idea Generator & Brainstorming, Workflow Automation, Marketing & Growth, Data & Financial Analysis, Content Writing & Copyediting (plus custom skills).
  * **8 Personalities**: Editable and resettable presets (`Concise Analyst`, `Thorough Researcher`, `Cautious Operator`, `Executive Briefer`, `Creative Strategist`, `Friendly Assistant`, `Strict QA Verifier`, `Code Architect`).
  * **4 Tool Backends**: Built-in browser actions (`builtin_browser`: Read Page, Navigate, Click, Type, Wait, Screenshot, Extract Links, Save Note), `http_webhook`, `local_cli`, and `mcp_reference`, enforced by strict per-bot `toolIds` allowlists.
* **Task Scheduler**: Always-on 1-second Tokio scheduler supporting **interval**, **5-field cron** (`min hour dom month dow`), and **one-shot RFC 3339** targets for both bots and swarms.
* **Multi-Bot Swarms**: Heterogeneous bots collaborating over a shared **Swarm Board** in `parallel_fanout`, `sequential_pipeline`, or `coordinator_workers` modes with live run cancellation.

### 4. External MCP/CLI Connectors, 36 MCP Tools & AI Skill Exporter
* **Settings → Tools & MCP**: Register external `stdio` or `http` MCP servers (one-click `Filesystem MCP`, `GitHub MCP`, `Fetch MCP` presets) and OS CLI tools (`FFmpeg`, `Python`, `Node.js`, `GitHub CLI`), sync JSON-RPC `tools/list` directly into bot-usable `mcp_reference` tools, and keep server `env`/`headers` secrets encrypted in Win32 DPAPI.
* **AI Skill Exporter (`#skill-exporter-card`, CLI, & MCP)**: Generate sanitized integration bundles for **Universal `SKILL.md`**, **Antigravity**, **Claude Code**, **OpenAI Codex**, **Hermes**, and **JSON Manifest** (`36` MCP tools + CLI bindings + security invariants) with zero exported API keys, tokens, or passwords.

### 5. Security Isolation, Governance & Native Win32 DPAPI Vault
* **True Profile Isolation**: Dedicated per-profile `ICoreWebView2Environment` data directories isolate cookies, `localStorage`, IndexedDB, and HTTP cache (`Personal` vs. `Work`).
* **Scoped Agents & Human Approval Gates**: Salted SHA-256 bearer tokens restrict automated callers by profile and action scope (`authorize_agent_url` blocks `file://`/`javascript:`/`data:` for agents; `filter_snapshot_for_auth` hides unpermitted profiles), pausing for one-time human approval on `send_message`, `submit_payment`, `delete_account_data`, or approval-flagged tools.
* **Prompt-Injection Defense**: Extracted page text and interactive element snapshots are wrapped in `UNTRUSTED_WEBPAGE_CONTENT` boundary markers alongside injection signal detection.
* **Win32 DPAPI Password Vault**: Encrypts credentials cleanly with native `CryptProtectData`/`CryptUnprotectData` (`credentials.enc.json` — zero plaintext passwords on disk), includes a `BCryptGenRandom` password/passphrase generator with entropy scoring, CDP autofill, and Chrome/Edge CSV + JSON + DPAPI `encrypted_json` import/export.

### 6. Speed, Privacy & Bandwidth Efficiency
* **Brave `adblock-rust` (ON by default)**: Sub-millisecond Rust request filtering with serialized engine caching (`engine.dat`) and per-profile site allowlists.
* **Data Saver**: Injects `Save-Data: on`, strips speculative `<link rel="prefetch">`, holds autoplay `<video>`/`<audio>` behind a 128-bit gesture nonce click-to-play bridge, preserves HTTP caching/compression, and separates direct wire-byte telemetry from heuristic estimates.
* **Idle Tab Suspension (Tab Hibernation)**: Automatically suspends idle background tabs while protecting audible tabs (`IsDocumentPlayingAudioChanged`), active agent tabs, and tabs with unsaved form inputs.
* **In-Process Rust Egress Proxy & Fail-Closed VPN Kill Switch**: Per-profile HTTP/CONNECT proxy supporting `tokio-rustls` HTTPS proxies, RFC 1928 SOCKS5 remote DNS (`ATYP=0x03`), `boringtun` WireGuard key/CIDR validation (`wireproxy.exe` / WireGuard for Windows helpers), WebRTC non-proxied UDP blocking, and an automatic `HTTP 503` fail-closed kill switch on tunnel drop.

---

## Benchmarks: Wisp vs. Chrome & Edge

Measured sequentially on **Windows 11 Pro (`26200`) · AMD Ryzen 9 5950X (16C/32T) · 63.9 GB RAM · RTX 5060 Ti** in isolated temporary profiles at `1400×900` using [`scripts/bench-compare-browsers.mjs`](scripts/bench-compare-browsers.mjs). See the full methodology, charts, and all 20 Speedometer sub-suites in **[docs/BENCHMARKS.md](docs/BENCHMARKS.md)**.

| Metric | Wisp `v0.1.0-beta.1` *(WebView2 158.0.4370.45)* | Google Chrome *(158.0.8127.38)* | Microsoft Edge *(158.0.4370.45)* | Result Summary |
| :--- | :---: | :---: | :---: | :--- |
| **Speedometer 3.1** *(higher = better)* | **31.1 ± 1.6** | 28.0 ± 1.4 | **31.7 ± 1.8** | Within 1.9% of Edge, **+11.1% vs Chrome** |
| **Local Engine Suite** *(6 workloads, higher = better)* | 465.03 *(21.50 ms)* | 476.98 *(20.97 ms)* | **491.53 *(20.34 ms)*** | Within ~5.4% across all 3 engines |
| **1 Idle Tab RAM** *(Private Working Set)* | **171.31 MB** *(13 procs)* | 195.03 MB *(13 procs)* | 227.42 MB *(16 procs)* | **Wisp lowest** (-12.2% Chrome / -24.7% Edge) |
| **5 Heavy Tabs RAM** *(Private Working Set)* | **279.81 MB** *(17 procs)* | 297.44 MB *(17 procs)* | 325.25 MB *(20 procs)* | **Wisp lowest** (-5.9% Chrome / -14.0% Edge) |
| **10 Heavy Tabs RAM** *(Private WS — Active)* | 391.13 MB *(22 procs)* | 413.14 MB *(22 procs)* | **379.55 MB** *(20 procs)* | Edge lowest un-hibernated; **Wisp -5.3% vs Chrome** |
| **10 Tabs w/ Wisp Hibernation** *(9 suspended)* | **207.24 MB** *(13 procs)* | *—* | *—* | **-47.0% vs active**, -49.8% Chrome, -45.4% Edge |
| **Cold Startup** *(First HTTP / First Paint)* | 403.0 ms / 599.5 ms | **241.6 ms / 384.8 ms** | 317.1 ms / 446.1 ms | Chrome fastest to launch |
| **Warm Startup** *(First HTTP / First Paint)* | 341.8 ms / 586.2 ms | **236.1 ms / 379.7 ms** | 273.9 ms / 411.3 ms | Chrome fastest to warm-launch |
| **Page Wire Bytes (`/benchmark`)** | **4.27 KB** *(Data Saver ON)* / 458.83 KB *(OFF)* | 458.83 KB | 458.83 KB | **-99.07% transfer** with Wisp Data Saver |
| **Built-in AdBlock (`/ads`)** | **`ADS_BLOCKED`** | `ADS_LOADED` | `ADS_LOADED` | Blocked out-of-the-box by `adblock-rust` |
| **App Footprint** *(single version)* | **20.22 MB** exe / **38.67 MB** bundle *(reuses OS WebView2)* | 512.38 MB | 1,163.04 MB | **~13× smaller** than Chrome bundle |

> **Honest Trade-off Note:** Because Wisp initializes `adblock-rust`, its per-profile egress proxy, HTTP `ControlServer`, `TaskScheduler`, background AI CLI auto-connect, and dual WebView2 controllers (shell + content) on startup, cold/warm launch takes ~0.59–0.60s vs Chrome's ~0.38s — in exchange for lower idle/light-tab RAM, built-in adblocking, `-47%` 10-tab hibernation savings, and full local AI/MCP automation.

---

## Quick Start

### Prerequisites
* **OS**: Windows 10 or Windows 11 (`x86_64`)
* **WebView2 Runtime**: Microsoft Edge WebView2 Evergreen Runtime *(pre-installed on Windows 11)*
* **Rust Toolchain**: Stable Rust (`2021` edition, MSVC toolchain)
* **Node.js 20+** *(optional — only needed to run E2E test suites and benchmarks)*

### Build & Launch Wisp

```powershell
# 1. Ensure Cargo is on PATH in PowerShell (if needed)
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

# 2. Build Wisp in release mode (outputs to rust/target/release/)
cargo build --manifest-path rust\Cargo.toml --release --workspace

# 3. Launch Wisp desktop browser
.\rust\target\release\ai-browser.exe

# Or launch headless (1280x800 hidden WebView2 host + 127.0.0.1 ControlServer)
.\rust\target\release\ai-browser.exe --headless
```

### Optional: Create a Windows Desktop Shortcut (`Wisp.lnk`)

```powershell
$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut("$env:USERPROFILE\Desktop\Wisp.lnk")
$lnk.TargetPath = (Resolve-Path ".\rust\target\release\ai-browser.exe").Path
$lnk.WorkingDirectory = (Get-Location).Path
$lnk.IconLocation = (Resolve-Path ".\assets\branding\wisp.ico").Path
$lnk.Description = "Wisp — Personal AI Chromium Browser (Beta)"
$lnk.Save()
```

---

## CLI, HTTP API & MCP (36 Tools)

* **`ai-browser-cli.exe`**: Full JSON CLI covering profiles, sessions (`--attach` / auto-spawn), ARIA role/name navigation & clicking, approvals, audit logs, VPN, Data Saver, AdBlock, bots, skills, personalities, tools, external MCP servers, schedules, swarms, settings/themes, AI usage, DPAPI password vault, and AI Skill Export.
* **`ai-browser-mcp.exe`**: Pure-Rust stdio JSON-RPC 2.0 MCP server exposing **36 tools** strictly scoped via `AIBROWSER_TOKEN` (`never` accepts `adminToken`). See [`rust/mcp-client-config.rust.example.json`](rust/mcp-client-config.rust.example.json) and the complete reference in [`rust/README.md`](rust/README.md).

```powershell
# Quick CLI examples
.\rust\target\release\ai-browser-cli.exe ai detect-clis
.\rust\target\release\ai-browser-cli.exe ai export-skill --target universal_skill_md --name wisp-browser
.\rust\target\release\ai-browser-cli.exe settings set --theme foxfire_glade --color-mode light
```

---

## Repository Structure

```text
.
├── rust/                          # PRIMARY Wisp implementation (7-crate Rust workspace)
│   ├── crates/
│   │   ├── browser-core/          # Protocol, profiles, agents, approvals, prompt defense, domain models
│   │   ├── browser-platform/      # Win32 DPAPI, ToolHelp/PSAPI memory, CLI discovery, boringtun VPN
│   │   ├── browser-services/      # Proxy, AdBlock, Data Saver, Bots, Swarms, Scheduler, AI, Vault, SkillExporter
│   │   ├── browser-client/        # Async localhost ControlClient + auto-spawn
│   │   ├── browser-cli/           # ai-browser-cli.exe
│   │   ├── browser-mcp/           # ai-browser-mcp.exe (36 MCP tools)
│   │   └── browser-app/           # ai-browser.exe (tao + webview2-com + ui/chrome.html + axum ControlServer)
│   └── README.md                  # Deep technical architecture & CLI/MCP reference
├── assets/                        # Wisp icons, branding artwork, 7 theme wallpapers + thumbs, filter lists
├── docs/
│   ├── BENCHMARKS.md              # Full Wisp vs Chrome vs Edge benchmark methodology & results
│   └── screenshots/               # Verified UI screenshots
├── scripts/
│   ├── bench-compare-browsers.mjs # Reproducible Wisp vs Chrome vs Edge 5-suite benchmark runner
│   ├── bench-datasaver-rust.mjs   # Data Saver wire-byte & Win32 memory benchmark
│   └── test-vpn-proxy.mjs         # Local RFC 1928 SOCKS5 & HTTP tunnel test harness
├── test-site/                     # Deterministic offline test & benchmark HTTP server
├── tests-rust/                    # 11 Node end-to-end integration test suites (67 tests)
└── src/ & tests/                  # Earlier Electron 45 prototype kept for reference
```

---

## Roadmap

Planned milestones on the path from Public Beta (`v0.1.0-beta.1`) to a full personal AI workspace:

| Milestone | Status | Planned Capabilities |
| :--- | :---: | :--- |
| **1. Office Apps** | Planned | Built-in documents, spreadsheets, and presentations workspace integrated cleanly into isolated profiles |
| **2. Cloud Storage** | Planned | Integrated personal cloud drive and encrypted file sync accessible to you and permitted bots |
| **3. E-mail** | Planned | Privacy-first integrated email client with per-profile isolation and optional AI triage & drafting |
| **4. Calendar** | Planned | Unified calendar and reminders connected directly with Wisp's autonomous bots and Task Scheduler |
| **5. Private Search Engine** | Planned | Zero-tracking private search experience built natively into Wisp without third-party profiling |
| **6. Basic Integrated AI Assistant** | Planned | Lightweight built-in out-of-the-box assistant alongside your own connected AI subscriptions |
| **7. Token Usage Reduction ("Token Saver")** | Planned | Compact page distillation & indexed refs, DOM diff/delta reads for headless & bot loops, 0-token deterministic macro replay for repeat schedules, tiered local-first model routing, prompt-cache prefix ordering + content-hash caching, automatic chat/swarm compaction, and navbar Token Saver / quota guardrails |

### Additional Planned Enhancements

| Enhancement | Summary |
| :--- | :--- |
| **Encrypted Local Knowledge Base & Local RAG** | Index saved web clips, Office docs, emails, and notes locally so connected AI models and bots can search with citations privately |
| **Visual Bot Macro & Action Recorder** | Record live browser clicks, form inputs, and waits in the GUI and compile them into deterministic reusable Skills & Bot workflows |
| **End-to-End Encrypted Cross-Device Sync** | Zero-knowledge encrypted sync for isolated profiles, themes, bookmarks, vault credentials, bots, and schedules |
| **Workspace Profiles & Session Snapshots** | One-click task workspaces with pinned tab groups, dedicated VPN/proxy rules, and isolated Office/Mail/Storage scopes |
| **Signed Installers, Auto-Updater & Winget** | Authenticode-signed MSI/MSIX installers, automatic delta updates, and `winget install` packaging |
| **RSS / Read-Later & Clean Reader Mode** | Distraction-free reader view plus offline RSS/Atom digests that `"The Wisp"` can summarize on schedule |
| **Playwright / WebDriver Compatibility Mode** | Optional Playwright-compatible WebSocket / WebDriver endpoint alongside Wisp's 36 native MCP tools |
| **Sandboxed Plugin / Extension SDK** | Community UI panel & bot-skill SDK with declarative permission manifests enforced like scoped agents |

---

## Beta Status & Verification

| Check | Command | Latest Result |
| :--- | :--- | :--- |
| **Rust Unit & Integration Tests** | `cargo test --manifest-path rust\Cargo.toml --workspace` | **57 passed, 0 failed, 0 warnings** |
| **End-to-End WebView2 + Control Suites** | `node --test --test-concurrency=1 tests-rust/*.test.mjs` *(requires debug build)* | **67 passed, 0 failed** across **11 suites** |
| **Cross-Browser Benchmark** | `npm.cmd run bench:compare` *(requires release build)* | **All 5 suites passed** (`Chrome 158`, `Edge 158`, `Wisp`) |

**Beta Scope & External Verification Caveats:**
* **Windows 10/11 (`x64`) only**: Platform adapters rely on EdgeWebView2 COM, Win32 DPAPI, and Win32 ToolHelp/PSAPI.
* **Unsigned Beta Binaries**: Build from source via Cargo until signed release installers/auto-updaters are added.
* **Offline vs. Live External Integrations**: Local HTTP/SOCKS5 tunnels (`boringtun` validation), bundled `adblock-rust` rules, `local_demo`/mock AI providers, DPAPI storage, CDP autofill, and AI Skill Export are 100% verified offline; live WireGuard kernel/service tunnels (`wireproxy.exe` / elevated `wireguard.exe`), live third-party OAuth/MFA logins, and remote OpenAI/Anthropic/CLI quota billing limits depend on your external environment.

---

## Contributing & Security

* **Bug Reports & Feature Requests**: Open an issue using our Beta templates in [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE).
* **Contributing**: Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
* **Security Disclosure**: Please report vulnerabilities privately per [SECURITY.md](SECURITY.md) — never open public issues for security bugs.
* **Changelog**: See [CHANGELOG.md](CHANGELOG.md).
* **License**: Released under the [MIT License](LICENSE).
