# Wisp — Pure-Rust + WebView2 Personal AI Browser

**Wisp** is a pure-Rust, Windows-native personal AI Chromium browser built on **Microsoft Edge WebView2 (Chromium)**, **`tao`**, **`boringtun`**, **Brave `adblock-rust`**, and **Win32 DPAPI**.

It combines isolated multi-profile browsing, a personalized **Wisp Start Page** with custom theme artwork and visual theme cards, scoped agent authentication (`ai-browser-cli.exe` & `ai-browser-mcp.exe`), human-in-the-loop approval gates, `UNTRUSTED_WEBPAGE_CONTENT` prompt-injection defense, fail-closed VPN kill switch, Data Saver bandwidth telemetry, idle tab suspension, AI sidebar assistant (including Desktop AI CLIs & Web Subscriptions), autonomous bots, scheduled automations, multi-bot swarms, and a DPAPI-encrypted password vault—without requiring Node.js or Electron at runtime.

---

## 1. Rust + WebView2 Chromium Architecture

### Workspace Layout

The Rust workspace (`rust/Cargo.toml`) is organized into 7 crates producing 3 Windows executables:

| Crate | Role |
| :--- | :--- |
| `browser-core` | Shared protocol routes (`ControlRoutes`), domain models (profiles, agents, approvals, VPN, Data Saver, AdBlock, AI providers/CLIs, usage, settings/themes, DPAPI password vault, bots, skills, personalities, bot tools, schedules, swarms, AI skill export targets), `ProfileManager`, `AgentRegistry`, `ApprovalManager`, `AuditLogger` (secret redaction), `classify_action_risk`, and `UNTRUSTED_WEBPAGE_CONTENT` prompt-injection analysis |
| `browser-platform` | Windows-isolated platform layer: `PlatformPaths`, `localhost`-guarded `control-endpoint.json`, native Win32 DPAPI (`WindowsDpapiCredentialStore`), Win32 ToolHelp/PSAPI process-tree memory telemetry, Desktop AI CLI discovery (`cli_detect.rs`), and VPN adapter/probing (`boringtun`, SOCKS5/HTTP probes, `wireproxy.exe` / `wireguard.exe` helpers) |
| `browser-services` | In-process `ProfileEgressProxyManager`, `VpnManager`, `AdblockManager` (`adblock-rust`), `DataSaverManager`, `TelemetryStore`, `TabSuspender`, `AssistantService` (HTTP APIs, Desktop CLI subprocess runner, Web Subscription helper, `local_demo`), `AiUsageTracker`, `SettingsManager`, `PasswordVault`, `BotCatalog` (skills/personalities/tools), `BotManager` (with `"The Wisp"` master orchestrator), `McpServerManager`, `TaskScheduler` (`cron_expr.rs`), `SwarmOrchestrator`, and `SkillExporter` |
| `browser-client` | Async `ControlClient` over `127.0.0.1` (`reqwest` with `.no_proxy()`), auto-discovery via `control-endpoint.json`, strict agent-vs-admin token isolation, and `ai-browser.exe` process spawning (`ensure_running` / `open_session`) |
| `browser-cli` | `ai-browser-cli.exe` — `clap`-based JSON CLI client |
| `browser-mcp` | `ai-browser-mcp.exe` — stdio JSON-RPC 2.0 Model Context Protocol (MCP) server (36 tools) |
| `browser-app` | `ai-browser.exe` — desktop & headless host combining a Win32 STA UI loop (`tao` + `webview2-com`), embedded `ui/chrome.html`, CDP automation (`CallDevToolsProtocolMethod`), and the `axum` `127.0.0.1` ControlServer |

### Why This Stack

- **Native Windowing + Chromium (`tao` + `webview2-com`)**:
  - `ai-browser.exe` runs a Windows Single-Threaded Apartment (`CoInitializeEx(..., COINIT_APARTMENTTHREADED)`) event loop via `tao` (`0.38`) and embeds Chromium via `webview2-com` (`0.39`).
  - Each profile receives a separate `ICoreWebView2Environment` backed by its own user data directory (`<dataDir>/profiles/<profileId>/webview2`), isolating cookies, `localStorage`, IndexedDB, and HTTP cache at the Chromium storage boundary.
  - Headed mode opens a `1400x900` window hosting the embedded browser chrome (`ui/chrome.html` via `NavigateToString`, `window.chrome.webview.postMessage` RPC, `ResizeObserver` `setContentBounds`, and `HWND_BOTTOM` Z-order management), using a debounced `state_dirty` signal for efficient UI updates.
  - `--headless` mode initializes a hidden, taskbar-skipped `1280x800` Win32 STA host window (`with_visible(false)`, `with_skip_taskbar(true)`) so WebView2 COM, `WebResourceRequested`, `IsDocumentPlayingAudioChanged`, and Chrome DevTools Protocol (`Page`, `DOM`, `Runtime`, `Accessibility`, `Page.captureScreenshot`) operate identically without showing a window.
  - Dynamic per-tab script injection enforces WebRTC protection and Data Saver flags with a per-tab 128-bit `media_gesture_nonce` bridge (`wisp_user_media_gesture`), while `IsDocumentPlayingAudioChanged` and conservative CDP `has_dirty_form_inputs` checks (`input`/`textarea`/`select`/`contenteditable`/same-origin `iframe`) protect audible or unsaved tabs from background suspension.
- **In-Process Rust `ProfileEgressProxy`**:
  - Each profile is assigned an ephemeral loopback `ProfileEgressProxy` (`127.0.0.1:<port>`) passed to `CoreWebView2EnvironmentOptions` (`--proxy-server=http://127.0.0.1:<port> --proxy-bypass-list=<-loopback> --force-webrtc-ip-handling-policy=...`), with opt-in per-profile Basic Auth (`HTTP 407 Proxy Authentication Required`) handled exclusively for `127.0.0.1:<port>` via WebView2's `BasicAuthenticationRequested` event.
  - The proxy handles HTTP requests, HTTPS `CONNECT` tunnels, and TLS-encrypted `VpnProtocol::Https` upstreams (`tokio-rustls` + `webpki-roots`) in Tokio, enforces dynamic `ProxyRouteMode` (`Direct`, `Socks5` with RFC 1928 remote DNS `ATYP=0x03`, `HttpProxy`, `HttpsProxy`, or `KillSwitchBlocked` returning `HTTP 503`), exempts the ControlServer port while respecting `bypass_localhost=false` for local tunnel testing, and records exact observed `bytesReceived`, `bytesSent`, cache hits, and compressed responses in `TelemetryStore`.
- **Pure-Rust WireGuard Validation (`boringtun`)**:
  - `browser-platform` uses `boringtun` (`0.7`) (`x25519::StaticSecret` / `PublicKey` and `noise::Tunn`) to validate WireGuard private/peer/preshared keys, endpoints, and allowed CIDRs before generating configs for browser-scoped `wireproxy.exe` or device-scoped WireGuard for Windows (`wireguard.exe` / `sc.exe`), paired with async SOCKS5/HTTP tunnel probes and background health monitoring in `VpnManager`.
- **Brave `adblock-rust` (`adblock` crate `0.13`)**:
  - Compiles bundled filter lists (`assets/filters/default-lists.txt`) into an `adblock::Engine` (`embedded-domain-resolver` + `full-regex-handling`), caches serialized engine state (`<dataDir>/adblock-cache/engine.dat` + `engine-meta.json`), enforces per-profile enablement and host allowlists inside `WebResourceRequested` (`HTTP 403`), and supports remote EasyList/EasyPrivacy updates (`POST /adblock/update`).
- **Native Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`)**:
  - `WindowsDpapiCredentialStore` calls Win32 `CryptProtectData` and `CryptUnprotectData` (`CRYPTPROTECT_UI_FORBIDDEN`) directly via `windows` (`0.62`), persisting base64-encoded DPAPI ciphertext (`"engine": "win-dpapi-native"`) in `<dataDir>/credentials.enc.json` with zero plaintext secrets on disk and no PowerShell fallback overhead.
- **Win32 Process-Tree Memory Telemetry**:
  - `browser-platform::windows::memory` walks the process tree via `CreateToolhelp32Snapshot` (`Process32FirstW` / `Process32NextW`) and queries `K32GetProcessMemoryInfo` (`PROCESS_MEMORY_COUNTERS.WorkingSetSize`) to measure combined memory across `ai-browser.exe` and spawned `msedgewebview2.exe` processes.

---

## 2. Prerequisites & Build Instructions

### Prerequisites

- **OS**: Windows 10 / Windows 11 (`x86_64`)
- **WebView2 Runtime**: Microsoft Edge WebView2 Evergreen Runtime (pre-installed on Windows 11)
- **Rust Toolchain**: `cargo` / `rustc` (Rust 2021 edition) with MSVC build tools
- **Node.js**: Node.js 20+ (only required to run the `tests-rust/*.test.mjs` integration suite and benchmark script)

### Windows PowerShell PATH Note

If Cargo is installed under `%USERPROFILE%\.cargo\bin` and is not in your current shell `PATH`, prepend it before invoking `cargo`:

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo --version
```

### Build Workspace

```powershell
# Debug build (outputs to rust/target/debug/)
cargo build --manifest-path rust\Cargo.toml --workspace

# Release build (outputs to rust/target/release/)
cargo build --manifest-path rust\Cargo.toml --release --workspace
```

Compiled binaries:
- `rust\target\debug\ai-browser.exe` (or `rust\target\release\ai-browser.exe`)
- `rust\target\debug\ai-browser-cli.exe` (or `rust\target\release\ai-browser-cli.exe`)
- `rust\target\debug\ai-browser-mcp.exe` (or `rust\target\release\ai-browser-mcp.exe`)

### Windows Desktop Shortcut (`Wisp.lnk` — Release Build)

After building `--release`, create the **Wisp** Windows Desktop shortcut (`Wisp.lnk`) pointing directly to `rust\target\release\ai-browser.exe` with the custom Wisp icon (`assets\branding\wisp.ico`):

```powershell
$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut("$env:USERPROFILE\Desktop\Wisp.lnk")
$lnk.TargetPath = (Resolve-Path ".\rust\target\release\ai-browser.exe").Path
$lnk.WorkingDirectory = (Get-Location).Path
$lnk.IconLocation = (Resolve-Path ".\assets\branding\wisp.ico").Path
$lnk.Description = "Wisp — Personal AI Chromium Browser (Rust + WebView2)"
$lnk.Save()
```

---

## 3. Launch Instructions

### `ai-browser.exe` (Browser Host)

```powershell
# Launch headed desktop browser UI
.\rust\target\debug\ai-browser.exe

# Launch in headless mode (1280x800 hidden STA WebView2 host + 127.0.0.1 ControlServer)
.\rust\target\debug\ai-browser.exe --headless

# Launch with isolated data directory, explicit port, initial profile, and URL
.\rust\target\debug\ai-browser.exe --headless --data-dir C:\Temp\aibrowser-rust --control-port 47831 --profile Personal --url https://example.com
```

`ai-browser.exe` also respects `AIBROWSER_DATA_DIR` (defaults to `%APPDATA%\ai-chromium-browser`) and writes `control-endpoint.json` with the bound `127.0.0.1` port and per-session `adminToken`.

### `ai-browser-cli.exe` (CLI Client)

```powershell
# Local admin command (reads control-endpoint.json adminToken automatically)
.\rust\target\debug\ai-browser-cli.exe profiles list

# Scoped agent command (explicit --token or AIBROWSER_TOKEN; never falls back to adminToken)
.\rust\target\debug\ai-browser-cli.exe --token "<agent-token>" page read --profile prof_personal

# Override data dir or port explicitly
.\rust\target\debug\ai-browser-cli.exe --data-dir C:\Temp\aibrowser-rust --port 47831 session status
```

All CLI responses are emitted as structured JSON (`{"ok": true, "data": ...}` or `{"ok": false, "error": ...}`). Pass `--no-admin` to forbid falling back to `adminToken`.

### `ai-browser-mcp.exe` (MCP Stdio Server)

```powershell
$env:AIBROWSER_TOKEN = "<paste-agent-token>"
$env:AIBROWSER_PORT = "47831"
# Optional: $env:AIBROWSER_DATA_DIR = "C:\Temp\aibrowser-rust"
.\rust\target\debug\ai-browser-mcp.exe
```

> **Security & Protocol Note**: `ai-browser-mcp.exe` reads `AIBROWSER_TOKEN` exclusively (`allow_admin_token: false`) and never falls back to `adminToken`. Diagnostic messages go strictly to `stderr`; `stdout` is reserved exclusively for single-line MCP JSON-RPC 2.0 frames.

---

## 4. Desktop AI CLIs, Web Subscriptions, Bots, Schedules & Swarms

### Desktop AI CLIs & Web Subscriptions

In addition to `local_demo`, OpenAI API, Anthropic API, OpenAI-compatible local servers, and Ollama, `AssistantService` supports subscription-backed local CLIs and browser-profile web subscriptions:

- **Auto-Detected Desktop AI CLIs** (`browser-platform/src/windows/cli_detect.rs`):
  On startup and on `GET /ai/clis` (`ai detect-clis` / MCP `detect_ai_clis`), the browser scans standard Windows install locations and `PATH` for:
  - **Claude Code CLI** (`cli_claude`: `claude.exe` / `claude.cmd`, invoked non-interactively with `--output-format json -p` for exact measured token telemetry)
  - **OpenAI Codex CLI** (`cli_codex`: `codex.exe` / `codex.cmd`, invoked in read-only ephemeral mode `exec --skip-git-repo-check --ephemeral -s read-only --color never --json -o <tmp> -`)
  - **Antigravity CLI** (`cli_antigravity`: `agy.exe` / `agy.cmd`, invoked with `--input-format stream-json --output-format stream-json --disable-slash-commands --sandbox`, streaming a JSON `user` event over stdin)
  - **Gemini CLI** (`cli_gemini`: `gemini.exe` / `gemini.cmd`, invoked with `-p ""`)
  - **Custom Desktop CLI** (`cli_custom`): User-configured binary path (`cliCommand`) and argument list (`cliArgs`, supporting `{model}` substitution).
  Prompts are piped directly over `stdin` (`tokio::process::Command`, no shell invocation, 90-second timeout) with `UNTRUSTED_WEBPAGE_CONTENT` boundary framing preserved.
- **Zero-Step Startup Auto-Connect & Live 2026 Models**:
  - On headed startup (unless `AIBROWSER_DISABLE_AI_AUTOCONNECT=1`), `ai-browser.exe` runs `auto_connect_ai_on_startup` -> `AssistantService::auto_connect_all()` in the background; you can also refresh on demand via `POST /ai/connect`, `ai-browser-cli.exe ai connect`, or the UI **Refresh** button.
  - Concurrently probes local CLIs and endpoints—`agy models` (`cli_antigravity`), `codex login status` + `~/.codex/models_cache.json` (`cli_codex`), non-secret model keys in `~/.claude/settings.json` (`cli_claude`), Ollama `/api/tags`, and local OpenAI-compatible `/v1/models`—plus DPAPI API key presence for cloud providers, populating `connectionStatus` (`connected`, `ready`, `needs_setup`, `offline`, `error`) and `availableModels` in the Chat model picker (with `Custom model...` fallback).
  - **Automatic Legacy Model Migration**: Automatically upgrades outdated 2024/2025 built-in defaults (`gemini-2.5-pro`, `gpt-5.3-codex`, `claude-sonnet-4-5`, `gpt-4.1-mini`, `claude-3-5-sonnet-latest`, `gemini-2.5-flash`) to current 2026 defaults (`gemini-4-hydrogen-high`, `gpt-6.2-astra`, `claude-sonnet-5-5`, `gemini-3.8-flash-high`).
  - **Preferred Provider & Model Persistence**: Automatically selects the first connected provider (`cli_antigravity` -> `cli_codex` -> `cli_claude` -> `cli_gemini` -> DPAPI cloud -> local server -> `local_demo`) when unconfigured, and persists `defaultAiProviderId` / `defaultAiModel` in `<dataDir>/settings.json`.
- **Web Subscriptions (Profile Login)**:
  - Built-in presets for **Claude.ai** (`sub_claude` -> `https://claude.ai`), **ChatGPT** (`sub_chatgpt` -> `https://chatgpt.com`), and **Gemini** (`sub_gemini` -> `https://gemini.google.com`), plus `subscription_custom`.
  - `POST /ai/subscription/open` (CLI `ai open-subscription` or the UI **Open Sign-In Tab** button) opens the subscription URL in the active isolated browser profile so you sign in with your own session—never bypassing authentication or CAPTCHAs—and formats ready-to-paste `UNTRUSTED_WEBPAGE_CONTENT` prompts when selected as a chat provider.

### Autonomous Bots, Scheduled Automations & Multi-Bot Swarms

All three subsystems are accessible from the **Bots** drawer in `chrome.html`, the HTTP ControlServer, `ai-browser-cli.exe`, and `ai-browser-mcp.exe`:

- **"The Wisp" Master Orchestrator (`bot_the_wisp`) & Subordinate Reporting**:
  - `BotManager` seeds **`The Wisp`** (`id: "bot_the_wisp"`, `isMaster: true`, role `master_coordinator`, avatar `/assets/branding/the-wisp-bot.png`, `pers_executive_briefer`, starter skills, and enabled browser/local tools) first in `GET /bots`. It cannot be deleted (`DELETE /bots/bot_the_wisp` is rejected).
  - Subordinate bots default `reportsToBotId` to `bot_the_wisp`; when a subordinate run finishes (`completed` or `failed`), a `BotReportRecord` summary is appended to `<dataDir>/bot-reports.jsonl` (`GET /bots/reports` / `ai-browser-cli.exe bot reports`).
  - `coordinator_workers` swarms default `coordinatorBotId` to `bot_the_wisp` when omitted.
- **Autonomous Bots (`BotManager`)**:
  - A bot binds a `name`, `role`, `systemPrompt`, **any** AI provider (`providerId` + optional `model` override), an isolated browser `profileId`, optional `personalityId`, `skillIds`, `toolIds`, `reportsToBotId`, `allowedActions`, `requiresApprovalFor`, `maxSteps`, and an optional `defaultUrl`.
  - Each bot is backed by a dedicated scoped `AgentPrincipal` (`bot_agent_<botId>`) enforced on its `profileId` and action permissions.
  - During `run_bot`, `BotManager` composes the effective system prompt with `[BOT PERSONALITY]`, `[ACTIVE SKILLS]`, and `[AVAILABLE TOOLS]` sections, locks the target tab against idle suspension (`set_tab_agent_active`), reads page state wrapped in `UNTRUSTED_WEBPAGE_CONTENT`, executes multi-step `ACTION_REQUEST` click/type or catalog `tool` calls up to `maxSteps`, records `appliedPersonality`, `appliedSkills`, and `appliedTools` on `BotRunRecord`, and pauses with `status: "waiting_approval"` + `pendingApprovalId` whenever an action matches `send_message`, `submit_payment`, `delete_account_data`, `requiresApprovalFor`, or a tool's `requiresApproval: true` flag.
  - Persisted in `<dataDir>/bots.json`, `<dataDir>/bot-runs.json`, and `<dataDir>/bot-reports.jsonl`.
- **Bot Skills, Personalities & Tools (`BotCatalog`)**:
  - **16 Built-In Skills (`SkillConfig` in `<dataDir>/skills.json`)**: Reusable instruction modules (`instructions`, `recommendedTools`, `tags`) seeded with 16 built-in skills—`skill_web_research`, `skill_page_summarizer`, `skill_price_monitor`, `skill_form_operator`, `skill_security_auditor`, `skill_shopping`, `skill_design`, `skill_video_editing`, `skill_video_publication`, `skill_coding`, `skill_qa`, `skill_idea_generator`, `skill_automation`, `skill_marketing`, `skill_data_analysis`, and `skill_content_writing`—plus custom skills.
  - **Personalities (`PersonalityConfig` in `<dataDir>/personalities.json`)**: Reusable behavior profiles (`tone`, `communicationStyle`, `decisionStyle`, `traits`, `systemPromptFragment`). Seeded with **8 editable built-in preset personalities** (`pers_concise_analyst`, `pers_thorough_researcher`, `pers_cautious_operator`, `pers_executive_briefer`, `pers_creative_strategist`, `pers_friendly_assistant`, `pers_strict_qa_verifier`, `pers_code_architect`) plus custom personalities. Built-in presets can be edited in place, cloned, or restored to factory defaults via **Reset Preset** (`POST /personalities/:id/reset`, `personality reset`, or MCP `reset_personality_preset`).
  - **Tools (`BotToolConfig` in `<dataDir>/bot-tools.json`)**: Attachable capabilities across four `BotToolKind` backends: `builtin_browser` (8 seeded built-in tools: `tool_read_page`, `tool_navigate`, `tool_click`, `tool_type`, `tool_wait`, `tool_screenshot`, `tool_extract_links`, `tool_save_note`), `http_webhook` (outbound HTTP POST/GET webhook calls), `local_cli` (non-shell local subprocess execution, configurable with presets in **Settings -> Tools & MCP**), and `mcp_reference`.
  - **Strict `toolIds` Allowlists & Approval Gating**: When a bot attempts a catalog tool outside its `toolIds` allowlist, execution is denied with `ACTION_NOT_ALLOWED` and audit-logged; tools marked `requiresApproval: true` (or high-risk `actionCategory`) create a pending human approval before running.
- **External MCP Server & CLI Tool Connectors (`McpServerManager` & Settings -> Tools & MCP)**:
  - Add external MCP servers (`stdio` with `command`, `args`, and optional `env`, or `http` with `url` and optional `headers`) in **Settings -> Tools & MCP** (`#mcp-servers-card` with `Filesystem MCP`, `GitHub MCP`, `Fetch MCP` presets), HTTP (`GET/POST /mcp/servers`, `POST /mcp/servers/:id/sync`, `DELETE /mcp/servers/:id`), or CLI (`ai-browser-cli.exe mcp-servers ...` with `--env-json` / `--headers-json`). Non-secret server metadata lives in `<dataDir>/mcp-servers.json`, while `env` and `headers` secrets are stored separately in Win32 DPAPI under `mcp_server_secrets:{id}` (never leaked in `GET` responses or tool configs).
  - Syncing a server performs JSON-RPC `initialize` -> `notifications/initialized` -> `tools/list` discovery and auto-registers each tool as a `BotToolConfig` (`kind: "mcp_reference"`, inheriting the server's `requiresApproval` flag). Deleting an MCP server cleans up both the server and its synced tools.
  - Bots with a synced `mcp_reference` tool in their `toolIds` execute real live JSON-RPC `tools/call` invocations during `run_bot`. Open **Bots** and **Security** drawers preserve scroll/focus during background refreshes (`_lastBotsDataKey`/`_lastSecDataKey` diffing + active-edit guards), with a 1-column skills checklist for clean readability.
- **Scheduled Automations (`TaskScheduler`)**:
  - Background 1-second tokio tick loop checking enabled schedules in `<dataDir>/schedules.json`.
  - Targets either a `bot` or a `swarm` (`targetKind`: `"bot" | "swarm"`) using one of three timing modes:
    - `interval` (`intervalSeconds`)
    - `cron` (5-field expression `min hour dom month dow` validated by `cron_expr.rs`)
    - `once` (RFC 3339 `runAt` timestamp; automatically disables after firing on its scheduled tick)
  - Supports `toggle` (pause/resume) and `run-now` (immediate manual trigger).
- **Multi-Bot Swarms (`SwarmOrchestrator`)**:
  - Coordinates heterogeneous bots (mixing providers such as `local_demo`, `cli_custom`, `cli_claude`, OpenAI-compatible endpoints, and different isolated profiles) over a shared **Swarm Message Board** (`SwarmBoardMessage` entries with `#seq`, sender name/role, `providerId`, and text).
  - Three execution modes:
    - `parallel_fanout`: Runs all `workerBotIds` concurrently via `JoinSet`, posts outputs to the board, and optionally runs `verifierBotId`.
    - `sequential_pipeline`: Runs `workerBotIds` in order, feeding cumulative board context into each stage, followed by optional `verifierBotId`.
    - `coordinator_workers`: Runs up to `maxRounds` cycles of `coordinatorBotId` -> concurrent `workerBotIds` -> optional `verifierBotId`, finishing with coordinator synthesis into `finalSummary`.
  - Persisted in `<dataDir>/swarms.json` and `<dataDir>/swarm-runs.json`, with live cancellation via `POST /swarms/runs/:id/cancel` / `swarm cancel`.

### Wisp Branding, Personal Start Page, 7 Will-o'-the-Wisp Themes & Light/Dark Mode

`SettingsManager` persists full browser and Start Page customization in `<dataDir>/settings.json` (`GET /settings`, `POST /settings`, `POST /settings/reset`) and serves static brand & theme artwork from `assets/branding/` and `assets/themes/` via the local ControlServer:

- **Wisp Custom Branding**:
  - Embedded Win32 window icon (`assets/branding/wisp-icon-64.rgba`), Windows shortcut icon (`assets/branding/wisp.ico`), navbar mini-icon (`GET /assets/branding/wisp-icon.png`), and hero logo (`GET /assets/branding/wisp-logo.png`), with headed window title **`Wisp`**.
- **Personal Wisp Start Page (`#wisp-start-page`)**:
  - Rendered automatically whenever the active tab is on `about:blank` or an empty URL (hiding the content WebView bounds cleanly until navigation).
  - Features the Wisp hero mark, time-of-day personal greeting (`userDisplayName`), active profile badge, omnibox search/URL bar, 4 quick-launch tiles (including **`Wisp AI`** `#wisp-tile-ai`), bottom-right quick theme switcher pill, and full-bleed theme or custom wallpaper with an adjustable background dim overlay (`wallpaperDimPercent`, default `38%`, using adaptive dark/light scrims).
  - **Custom Picture Upload**: Upload a custom Start Page wallpaper (`POST /settings/wallpaper`, served at `GET /assets/custom-wallpaper`) or revert to the theme's built-in artwork (`DELETE /settings/wallpaper`), plus toggle wallpaper visibility (`showStartPageWallpaper`) under **Settings -> Appearance -> Personalize Start Page**.
- **Dedicated Wisp AI Chat Window (`#wisp-ai-window`) & Browser Search Integration**:
  - Clicking **`Wisp AI`** (`#wisp-tile-ai`) on the Start Page—or **`Expand Window`** (`#btn-ai-expand`) inside the AI Assistant sidebar—opens a full-viewport **Wisp AI Chat Window** (`#wisp-ai-window`) with the active theme/color mode backdrop while keeping WebView2 bounds hidden cleanly.
  - Includes the live **Provider** and **Available Models** selector (with `Custom model...` fallback), single-row inline **Available Usage** strip (`#wisp-ai-usage-strip` showing mini SVG quota rings, `Resets in ...` countdowns, and measured token counts), context scope selector (`Chat only` | `Selected` | `Page`), **`Dock to Sidebar`** (`#btn-wisp-ai-dock`), **`Manage Connections`**, **`Full Usage`**, and **`Back to Start Page`** (`#btn-wisp-ai-close`).
  - **Safe Rich Markdown, Clickable Links & Error Recovery**: Assistant replies render via DOM-safe `renderRichAiText` (supporting `**bold**`, `` `code` ``, bullet lists, and clickable `http://`/`https://` links without `innerHTML`), alongside `Open <host> ↗` and `Search Web 🔎` quick-action pills. When an AI request fails, one-click recovery chips (`Switch to <alt> & Retry` for connected providers and `Manage Connections`) let you switch providers and retry immediately.
  - **Show Search Questions in Browser (`Show search in browser` + `ACTION_REQUEST` `navigate`/`search`)**:
    - When **`Show search in browser`** is enabled, `extractSearchIntent` detects explicit web lookup/navigation prompts (e.g., `find me ...`, `search for ...`, `open <domain>`, local/shopping queries—while excluding greetings and page-local tasks), opens the configured search engine or `http://`/`https://` URL in the active tab, and transitions cleanly into **Split View** (closing `#wisp-ai-window` and docking the **AI Assistant** drawer on the right alongside the live webpage).
    - Models can also emit low-risk `ACTION_REQUEST: {"action":"navigate","url":"..."}` or `{"action":"search","query":"..."}` actions, which strip raw `ACTION_REQUEST:` lines from the reply, enforce strict `http://`/`https://` scheme validation (rejecting `javascript:` or malformed URLs) and `1..=500`-char query bounds, navigate the active tab without an extra approval modal, and auto-transition from `#wisp-ai-window` into Split View.
- **7 Will-o'-the-Wisp Themes & Visual Theme Cards**:
  - `ignis_fatuus` (**Ignis Fatuus**, default — blue-cyan marsh ghost-flame), `lantern_marsh` (**Lantern Marsh** — golden-amber bog lantern), `foxfire_glade` (**Foxfire Glade** — emerald fairy-fire marsh), `kitsunebi_violet` (**Kitsunebi Violet** — violet foxfire over bamboo marsh), `fen_mist` (**Fen Mist** — pale silvery dawn highland fen), `peat_ember` (**Peat Ember** — coral-crimson marsh-gas ember), and `beacon_contrast` (**Wisp Beacon** — high-contrast beacon).
  - Each theme includes matching full-resolution Start Page artwork (`GET /assets/themes/<id>.jpg`) and visual preview thumbnail cards (`GET /assets/themes/thumbs/<id>.jpg`) in **Settings -> Appearance**.
  - **Legacy Theme Aliases**: Stored configs, `POST /settings` payloads, CLI `--theme` flags, and theme artwork paths (`/assets/themes/<legacy>.jpg`, `/assets/themes/thumbs/<legacy>.jpg`) remain backward-compatible via 1-to-1 aliases (`midnight_slate` -> `ignis_fatuus`, `sunset_amber` -> `lantern_marsh`, `emerald_forest` -> `foxfire_glade`, `obsidian_carbon` -> `kitsunebi_violet`, `arctic_light` -> `fen_mist`, `nord_frost` -> `peat_ember`, `high_contrast` -> `beacon_contrast`).
- **Color Mode (`dark`, `light`, `system`) Across 14 Theme+Mode Palettes**:
  - `ColorMode` (`dark` default, `light`, `system`) pairs with all 7 Will-o'-the-Wisp themes to provide **14 `[data-theme][data-color-mode]` palettes** (dual dark and light surface/text/accent tokens per theme).
  - Switch modes from the top-bar quick toggle (`#btn-color-mode-toggle`: `☀ Mode` / `🌙 Mode`), the **Settings -> Appearance** segmented control (`Dark` | `Light` | `System`), CLI (`--color-mode`), or MCP `update_settings` (`colorMode`).
  - **Native OS & WebView2 Sync**: Changing `colorMode` updates the native Win32 window frame via `tao` (`window.set_theme`) and propagates to embedded Chromium tabs via `ICoreWebView2Profile::SetPreferredColorScheme` (`DARK` / `LIGHT` / `AUTO`) so webpages honor CSS `prefers-color-scheme`.
- **Toggleable AI-Assisted Web Search (`aiAssistedSearch`)**:
  - Off (`false`) by default so normal omnibox searches stay fast and browser-only; toggle on/off via **`✨ AI Search`** on the Start Page (`#btn-start-ai-search`), **`✨ AI Search`** in the top navbar (`#btn-nav-ai-search`), **Settings -> General**, CLI (`--ai-assisted-search true|false`), or MCP `update_settings` (`aiAssistedSearch`).
  - When enabled, submitting a web search query from the Start Page or top omnibox opens search results in the active tab AND keeps the **AI Assistant** drawer open in **Split View** with a structured AI search overview and clickable `http://`/`https://` links (`submitAiSearchAssist`).
- **Layout, Omnibox, Privacy & AI Defaults**:
  - Custom `accentColor` override, `density` (`compact` | `comfortable`), `drawerWidth` (`300`–`720` px, default `390`), `fontScale` (`"0.9"`, `"1.0"`, `"1.1"`).
  - `homepageUrl`, omnibox `searchEngine` (`duckduckgo`, `google`, `bing`, `brave`, `kagi`, `custom` with `customSearchUrl`), `restoreTabsOnStartup`, `openLinksInNewTab`, `aiAssistedSearch`.
  - `defaultWebrtcPolicy`, default approval toggles (`requireApprovalSendMessage`, `requireApprovalSubmitPayment`, `requireApprovalDeleteData`), `clipboardClearSeconds`, `passwordAutoLockMinutes`, `idleTabSuspendMinutes`, `autoSuspendBackgroundTabs`, `defaultDataSaverEnabled`, `defaultAdblockEnabled`, `defaultAiContextScope`, `defaultAiProviderId`, `defaultAiModel`, `defaultBotMaxSteps`, `schedulerEnabled`, `aiCliTimeoutSeconds`, and `trackAiUsage`.

### Real AI Usage & Live Quota Rings

`AiUsageTracker` records every inference call in `<dataDir>/ai-usage.json` and merges local/HTTP quota telemetry in `summary_with_live_quotas` (`GET /ai/usage`, `POST /ai/usage/reset`), visualized in the AI Assistant drawer **Usage** sub-tab:

- **Live Quotas & Usage (`providerQuotas`)**:
  - **OpenAI Codex CLI (`cli_codex`)**: Reads the latest `token_count` `rate_limits` snapshot from `~/.codex/sessions/**/*.jsonl` (`read_codex_live_quota_snapshot`) to display **Weekly limit** and **5h limit** remaining-percentage SVG donut rings, `Resets in ...` countdowns, `planType`, and measured tokens.
  - **Claude Code CLI (`cli_claude`)**: Reads local `~/.claude/projects/**/*.jsonl` session logs (`read_claude_local_usage_snapshot`) to report measured `5h`, `7d`, and `total` token usage plus `7d` request counts (explicitly noting that remaining `%` is not exposed locally).
  - **Antigravity CLI (`cli_antigravity`)**: Displays an honest **Connected** card with Wisp's tracked requests/tokens for `cli_antigravity` without fabricating quota percentages.
  - **OpenAI & Anthropic HTTP APIs**: `record_rate_limit_snapshot` captures live `x-ratelimit-*-requests` / `x-ratelimit-*-tokens` and `anthropic-ratelimit-*-requests` / `anthropic-ratelimit-*-tokens` response headers into quota ring cards.
- **Per-Model Breakdown**: Aggregates `requestsCount`, `successCount`, `errorCount`, `promptTokens`, `completionTokens`, `totalTokens`, `avgLatencyMs`, `estimatedCostUsd`, and source counts (`sidebar`, `bots`, `swarms`) keyed by `providerId:model`.
- **Measured vs. Estimated Indicators**: Badges distinguish **`Measured`** (`estimatedTokensOnly: false`, exact token counts from OpenAI/Anthropic APIs or CLI `--output-format json` / `--json` streams) from **`Estimated`** (`estimatedTokensOnly: true`, character/4 heuristic when token metadata is omitted, alongside `estimatedCostUsd`).
- **14-Day History**: Maintains rolling 14-day `daily` buckets (`date`, `requests`, `totalTokens`) rendered as a daily activity chart in the UI.

### DPAPI Password Manager, Generator & Import/Export

`PasswordVault` provides a profile-isolated credential manager backed by native Win32 DPAPI (`<dataDir>/passwords-meta.json` + `<dataDir>/credentials.enc.json`), accessible via the **🔑 Vault** drawer, HTTP ControlServer, and `ai-browser-cli.exe`:

- **Profile-Isolated Vault & Zero-Plaintext Storage**: Entries are scoped to `profileId` and normalized `origin`. Metadata (`siteName`, `url`, `origin`, `username`, `notes`, `tags`, `favorite`, `strength`) lives in `passwords-meta.json`, while secrets are encrypted under `vault_pw:<id>` in Win32 DPAPI (`CryptProtectData`)—plaintext passwords are never written to disk.
- **Explicit Reveal & CDP Autofill**: `reveal` (`POST /passwords/:id/reveal` / `password reveal`) decrypts a single secret on demand with a redacted `vault:reveal` audit entry; `autofill` (`POST /passwords/:id/autofill` / `password autofill`) injects username and password into matching inputs on the active WebView2 tab (with optional `submit`).
- **CSPRNG Password Generator**: Uses Windows `BCryptGenRandom` (`POST /passwords/generate`, `password generate`, and MCP `generate_password`) in two modes: `random` (configurable `length`, `uppercase`, `lowercase`, `numbers`, `symbols`, `excludeAmbiguous`) and `passphrase` (`wordCount`, `separator`, `capitalize`, `includeNumber`), returning `entropyBits` and `strength` (`weak`, `fair`, `good`, `strong`).
- **Import / Export**: Supports Chrome/Edge `csv` (`name,url,username,password,note` with deduplication on `(profileId, origin, username)`), plaintext `json` (with explicit security warning), and DPAPI-encrypted `encrypted_json` (`ai_browser_dpapi_vault_v1`, with optional SHA-256 passphrase verification).
- **MCP Safety Boundary**: `ai-browser-mcp.exe` exposes `generate_password` only and intentionally omits `reveal_password` and `export_passwords`.

### AI Skill Exporter (`SkillExporter`)

Wisp includes a built-in **AI Skill Exporter** (`browser-services/src/skill_export.rs`) so external AI agents can discover and use Wisp's capabilities safely. Access it from **Settings -> AI & Bots -> Export Wisp AI Skill** (`#skill-exporter-card`) or via the shortcut in **Bots -> Skills**, over HTTP (`POST /ai/export-skill` and `POST /ai/export-skill/write`), `ai-browser-cli.exe ai export-skill`, or MCP `export_agent_skill`:

- **6 Export Targets**:
  - `universal_skill_md` (aliases: `universal`, `skill_md`, `skill-md`): `SKILL.md` + `references/tools-reference.md` (recommended install dir: `~/.agents/skills/<skill-name>`)
  - `antigravity` (alias: `agy`): `SKILL.md` + `references/mcp-and-cli.md` + `mcp_config.json` (recommended install dir: `~/.gemini/config/skills/<skill-name>`)
  - `claude_code` (aliases: `claude-code`, `claude`): `SKILL.md` + `references/commands-and-tools.md` + `.mcp.json` (recommended install dir: `~/.claude/skills/<skill-name>`)
  - `codex`: `SKILL.md` + `agents/openai.yaml` + `references/tools.md` (recommended install dir: `~/.codex/skills/<skill-name>`)
  - `hermes`: `SKILL.md` + `hermes-toolset.json` mapping all 36 MCP tools and CLI bindings (recommended install dir: `~/.hermes/skills/<skill-name>`)
  - `json_manifest` (aliases: `json-manifest`, `json`): machine-readable `wisp-capabilities.json` + `SKILL.md` summary
- **Configurable Scope Flags**: Filter exported sections with `includeProfiles`, `includeBotsAndSwarms`, `includeCatalog`, `includeCliReference`, and `includeMcpReference`.
- **Security Guarantees**:
  - **Zero Exported Secrets**: Never exports `adminToken`, agent bearer tokens, AI provider API keys, VPN credentials, or DPAPI password vault entries (uses `<paste-agent-token>` placeholders and regex-scrubs secret-like values).
  - **Prompt-Injection Rules Included**: Exported skills embed Wisp's `UNTRUSTED_WEBPAGE_CONTENT` boundary rules and high-risk approval requirements.
  - **Safe Disk Writes**: `POST /ai/export-skill/write` requires an admin token (rejected for scoped agents), rejects `..` parent traversal segments and protected system directories, honors `overwrite: false`, and writes atomically. (MCP `export_agent_skill` is strictly read-only in memory.)

---

## 5. Rust CLI Usage Examples

### Profiles & Sessions (`--attach` and Auto-Spawn)

```powershell
# List isolated profiles
.\rust\target\debug\ai-browser-cli.exe profiles list

# Create a new isolated profile
.\rust\target\debug\ai-browser-cli.exe profiles create --name Work

# Auto-spawn ai-browser.exe in headed or headless mode for a profile
.\rust\target\debug\ai-browser-cli.exe session open --profile Work --headed
.\rust\target\debug\ai-browser-cli.exe session open --profile Work --headless --url http://127.0.0.1:47900/login

# Attach strictly to an already-running browser session and switch active profile
.\rust\target\debug\ai-browser-cli.exe session open --profile Personal --attach
.\rust\target\debug\ai-browser-cli.exe session switch-profile --profile Work
.\rust\target\debug\ai-browser-cli.exe session status --profile Work
```

### Navigation & Accessibility-First Automation

```powershell
# Navigate and read accessibility summary + UNTRUSTED_WEBPAGE_CONTENT framed text
.\rust\target\debug\ai-browser-cli.exe navigate --profile Work --url http://127.0.0.1:47900/login
.\rust\target\debug\ai-browser-cli.exe page read --profile Work

# Type into labeled fields (--secret redacts sensitive values from audit logs)
.\rust\target\debug\ai-browser-cli.exe type --profile Work --label "Email" --text "bob@work.test"
.\rust\target\debug\ai-browser-cli.exe type --profile Work --label "Password" --text "s3cr3t" --secret --submit

# Click by ARIA role + accessible name (preferred), or --text / --selector fallback
.\rust\target\debug\ai-browser-cli.exe click --profile Work --role button --name "Sign In"

# Wait for URL/text/selector and save a PNG screenshot
.\rust\target\debug\ai-browser-cli.exe wait --profile Work --url-includes /dashboard
.\rust\target\debug\ai-browser-cli.exe screenshot --profile Work --out .\artifacts\dashboard.png
```

### Scoped Agents, Approvals & Audit Logs

```powershell
# Create a scoped agent (plaintext token is returned once; salted SHA-256 hash is persisted)
.\rust\target\debug\ai-browser-cli.exe agent create --name research-bot --profiles prof_personal --actions low_risk,send_message --requires-approval send_message

# Run strictly as that scoped agent
.\rust\target\debug\ai-browser-cli.exe --token "<agent-token>" page read --profile prof_personal

# List and resolve one-time human approval requests
.\rust\target\debug\ai-browser-cli.exe approvals list --status pending
.\rust\target\debug\ai-browser-cli.exe approvals approve --id <approvalId>
.\rust\target\debug\ai-browser-cli.exe approvals deny --id <approvalId> --reason "Not authorized"

# Replay an approved high-risk action with its one-time approval ID
.\rust\target\debug\ai-browser-cli.exe --token "<agent-token>" click --profile prof_personal --role button --name "Send Message" --approval-id <approvalId>

# Query audit logs and manage/revoke agents
.\rust\target\debug\ai-browser-cli.exe logs list --profile prof_personal --limit 25
.\rust\target\debug\ai-browser-cli.exe agent list
.\rust\target\debug\ai-browser-cli.exe agent revoke --id <agentId>
```

### VPN, Data Saver & AdBlock

```powershell
# Configure VPN (note: --vpn-port sets the tunnel port; --port is reserved for the control server)
.\rust\target\debug\ai-browser-cli.exe vpn configure --protocol socks5 --scope browser --host 127.0.0.1 --vpn-port 10800 --killswitch --dns-leak-protection
.\rust\target\debug\ai-browser-cli.exe vpn on
.\rust\target\debug\ai-browser-cli.exe vpn status
.\rust\target\debug\ai-browser-cli.exe vpn killswitch on
.\rust\target\debug\ai-browser-cli.exe vpn off

# Data Saver (Save-Data header, prefetch/autoplay/tracker blocking, measured vs estimated telemetry)
.\rust\target\debug\ai-browser-cli.exe datasaver on --profile prof_personal
.\rust\target\debug\ai-browser-cli.exe datasaver status --profile prof_personal
.\rust\target\debug\ai-browser-cli.exe datasaver reset --profile prof_personal
.\rust\target\debug\ai-browser-cli.exe datasaver off --profile prof_personal

# AdBlock (Brave adblock-rust engine + per-profile allowlists)
.\rust\target\debug\ai-browser-cli.exe adblock on --profile prof_personal
.\rust\target\debug\ai-browser-cli.exe adblock status --profile prof_personal
.\rust\target\debug\ai-browser-cli.exe adblock allow-site --host example.com --profile prof_personal
.\rust\target\debug\ai-browser-cli.exe adblock remove-allow-site --host example.com --profile prof_personal
.\rust\target\debug\ai-browser-cli.exe adblock update
.\rust\target\debug\ai-browser-cli.exe adblock off --profile prof_personal
```

### Desktop AI CLIs, Web Subscriptions, Bots, Skills, Personalities, Tools, Schedules & Swarms

```powershell
# Detect installed desktop AI CLIs, auto-connect & probe live 2026 models, list providers, and open a web subscription tab
.\rust\target\debug\ai-browser-cli.exe ai detect-clis
.\rust\target\debug\ai-browser-cli.exe ai connect
.\rust\target\debug\ai-browser-cli.exe ai providers
.\rust\target\debug\ai-browser-cli.exe ai open-subscription --provider-id sub_claude --profile prof_personal

# Manage reusable Skills, Personalities (including Reset Preset), and Tools
.\rust\target\debug\ai-browser-cli.exe skill list
.\rust\target\debug\ai-browser-cli.exe skill create --name "Web Audit" --description "Check page security" --instructions "Inspect DOM and forms carefully" --tags "security,audit" --recommended-tools "tool_read_page,tool_extract_links"
.\rust\target\debug\ai-browser-cli.exe skill delete --id <skillId>

.\rust\target\debug\ai-browser-cli.exe personality list
.\rust\target\debug\ai-browser-cli.exe personality create --name "Sharp Auditor" --tone "concise" --style "bullet points" --decision-style "evidence_first" --fragment "Cite exact selectors and URLs." --traits "accurate,brief"
.\rust\target\debug\ai-browser-cli.exe personality reset --id pers_concise_analyst
.\rust\target\debug\ai-browser-cli.exe personality delete --id <personalityId>

.\rust\target\debug\ai-browser-cli.exe tool list
.\rust\target\debug\ai-browser-cli.exe tool create --name "Alert Hook" --kind http_webhook --description "Post summary to local webhook" --action-category send_message --requires-approval --config-json "{\"url\":\"http://127.0.0.1:48000/hook\"}"
.\rust\target\debug\ai-browser-cli.exe tool delete --id <toolId>

# Create, run, and inspect isolated autonomous bots, plus subordinate reports to "The Wisp"
.\rust\target\debug\ai-browser-cli.exe bot create --name Scout --provider cli_claude --profile prof_personal --role researcher --personality pers_concise_analyst --skills skill_web_research,skill_page_summarizer --tools tool_read_page,tool_extract_links,tool_save_note --actions low_risk --max-steps 5
.\rust\target\debug\ai-browser-cli.exe bot run --id bot_scout --prompt "Summarize the dashboard metrics" --url http://127.0.0.1:47900/dashboard
.\rust\target\debug\ai-browser-cli.exe bot runs --bot bot_scout --limit 10
.\rust\target\debug\ai-browser-cli.exe bot reports --limit 15
.\rust\target\debug\ai-browser-cli.exe bot list
.\rust\target\debug\ai-browser-cli.exe bot delete --id bot_scout

# Connect, sync, and manage external MCP servers (stdio & HTTP, with DPAPI-encrypted env/headers)
.\rust\target\debug\ai-browser-cli.exe mcp-servers list
.\rust\target\debug\ai-browser-cli.exe mcp-servers add --name filesystem --transport stdio --command npx --args "-y,@modelcontextprotocol/server-filesystem" --env-json "{\"API_TOKEN\":\"secret\"}" --requires-approval true
.\rust\target\debug\ai-browser-cli.exe mcp-servers add --name remote-mcp --transport http --url http://127.0.0.1:4000/mcp --headers-json "{\"Authorization\":\"Bearer secret\"}"
.\rust\target\debug\ai-browser-cli.exe mcp-servers sync --id <serverId>
.\rust\target\debug\ai-browser-cli.exe mcp-servers delete --id <serverId>

# Create, toggle, manually trigger, and manage scheduled automations (interval, 5-field cron, or one-shot)
.\rust\target\debug\ai-browser-cli.exe schedule create --name "Hourly Check" --target-kind bot --target-id bot_scout --prompt "Check page status" --every-seconds 3600
.\rust\target\debug\ai-browser-cli.exe schedule create --name "Cron Digest" --target-kind swarm --target-id swarm_crew --prompt "Audit site" --cron "*/15 * * * *"
.\rust\target\debug\ai-browser-cli.exe schedule create --name "One-Shot Run" --target-kind bot --target-id bot_scout --prompt "Run once" --run-at "2026-12-01T09:00:00Z"
.\rust\target\debug\ai-browser-cli.exe schedule toggle --id <scheduleId> --enabled false
.\rust\target\debug\ai-browser-cli.exe schedule run-now --id <scheduleId>
.\rust\target\debug\ai-browser-cli.exe schedule list

# Create, launch, inspect, and cancel multi-bot swarms
.\rust\target\debug\ai-browser-cli.exe swarm create --name Crew --mode coordinator_workers --workers bot_a,bot_b --coordinator bot_coord --verifier bot_ver --goal "Audit dashboard and summarize findings" --max-rounds 2
.\rust\target\debug\ai-browser-cli.exe swarm run --id swarm_crew --goal "Inspect dashboard and verify metrics"
.\rust\target\debug\ai-browser-cli.exe swarm status --run-id <swarmRunId>
.\rust\target\debug\ai-browser-cli.exe swarm runs --swarm swarm_crew --limit 10
.\rust\target\debug\ai-browser-cli.exe swarm cancel --run-id <swarmRunId>
```

### Settings, Themes, AI Usage & Password Vault

```powershell
# Inspect, update, and reset browser settings, Will-o'-the-Wisp themes, Light/Dark/System color mode, and default AI provider/model
.\rust\target\debug\ai-browser-cli.exe settings get
.\rust\target\debug\ai-browser-cli.exe settings set --theme foxfire_glade --color-mode light --accent-color "#047857" --density compact --drawer-width 420 --homepage "https://duckduckgo.com" --search-engine brave
.\rust\target\debug\ai-browser-cli.exe settings set --color-mode system --default-ai-provider cli_codex --default-ai-model gpt-6.2-astra --ai-assisted-search true
.\rust\target\debug\ai-browser-cli.exe settings reset

# Query or reset AI usage telemetry
.\rust\target\debug\ai-browser-cli.exe ai usage
.\rust\target\debug\ai-browser-cli.exe ai usage-reset

# Export Wisp AI Skill bundle (in-memory JSON preview or write bundle to disk)
.\rust\target\debug\ai-browser-cli.exe ai export-skill --target universal_skill_md --name wisp-browser
.\rust\target\debug\ai-browser-cli.exe ai export-skill --target antigravity --no-bots --json
.\rust\target\debug\ai-browser-cli.exe ai export-skill --target claude_code --out-dir "$env:USERPROFILE\.claude\skills\wisp-browser" --no-overwrite

# DPAPI Password Manager, CSPRNG Generator, Autofill & Import/Export
.\rust\target\debug\ai-browser-cli.exe password add --profile prof_personal --site "Example" --url "https://example.com/login" --username "alice@example.com" --password "s3cr3t-password" --notes "Work account"
.\rust\target\debug\ai-browser-cli.exe password list --profile prof_personal --query example
.\rust\target\debug\ai-browser-cli.exe password reveal --id <passwordId>
.\rust\target\debug\ai-browser-cli.exe password autofill --id <passwordId> --profile prof_personal --submit
.\rust\target\debug\ai-browser-cli.exe password generate --mode passphrase --word-count 5 --separator "-"
.\rust\target\debug\ai-browser-cli.exe password export --profile prof_personal --format encrypted_json --out .\vault-backup.dpapi.json
.\rust\target\debug\ai-browser-cli.exe password import --profile prof_work --format csv --file .\chrome-passwords.csv
.\rust\target\debug\ai-browser-cli.exe password delete --id <passwordId>
```

---

## 6. Rust MCP Client Setup

1. Create a scoped agent token in the browser UI (**Security** drawer) or via `ai-browser-cli.exe agent create ...`.
2. Configure your MCP host using [mcp-client-config.rust.example.json](mcp-client-config.rust.example.json):

```json
{
  "mcpServers": {
    "ai-chromium-browser": {
      "_note": "For release builds, point command to rust/target/release/ai-browser-mcp.exe",
      "command": "rust/target/debug/ai-browser-mcp.exe",
      "args": [],
      "env": {
        "AIBROWSER_TOKEN": "<paste-agent-token>",
        "AIBROWSER_PORT": "47831"
      }
    }
  }
}
```

### Exposed MCP Tools (36)

| # | Tool | Description |
| :--- | :--- | :--- |
| 1 | `list_profiles` | List isolated browser profiles (each with its own cookies, `localStorage`, and partition) |
| 2 | `open_session` | Open (headed or `headless: true`) or strictly `attach` to a browser session for an explicit profile |
| 3 | `switch_profile` | Switch the active isolated browser profile by ID or name |
| 4 | `session_status` | Read active profile, tabs, VPN, Data Saver, AdBlock, and pending approvals |
| 5 | `list_tabs` | List open tabs for a specified profile |
| 6 | `open_tab` | Open a new tab in a specified profile (optional `url`, `activate`) |
| 7 | `close_tab` | Close a tab by `tabId` in a specified profile |
| 8 | `focus_tab` | Focus/activate an existing tab by `tabId` in a specified profile |
| 9 | `navigate` | Navigate a tab in a specified profile to a URL |
| 10 | `read_page` | Read accessibility summary, interactive elements, and `UNTRUSTED_WEBPAGE_CONTENT`-framed page text |
| 11 | `click` | Click an element by ARIA `role` + `name` (preferred), `text`, or CSS `selector` (supports one-time `approvalId`) |
| 12 | `type` | Type into a field by accessible `label` (preferred) or `selector` (supports `clear`, `submit`, `isSecret`, `approvalId`) |
| 13 | `wait_for` | Wait for `text`, CSS `selector`, or `urlIncludes` substring |
| 14 | `screenshot` | Capture a PNG screenshot (JSON metadata + optional MCP `image` content block) |
| 15 | `list_approvals` | List human approval requests filtered by `status` (`pending`, `approved`, `denied`, `expired`) |
| 16 | `detect_ai_clis` | Scan the local PC for installed desktop AI CLIs (Claude Code, OpenAI Codex, Antigravity, Gemini CLI) |
| 17 | `list_bots` | List configured autonomous browser bots and their AI provider/profile bindings |
| 18 | `create_bot` | Create or update a scoped browser bot bound to an AI provider, isolated profile, personality, skills, and tools |
| 19 | `run_bot` | Execute a configured bot with a prompt inside its isolated browser profile |
| 20 | `list_schedules` | List recurring interval, 5-field cron, and one-shot scheduled bot/swarm tasks |
| 21 | `create_schedule` | Create or update a scheduled task targeting a bot or swarm (`interval`, `cron`, or `once`) |
| 22 | `list_swarms` | List configured multi-bot swarms |
| 23 | `run_swarm` | Launch a multi-bot swarm run (`parallel_fanout`, `sequential_pipeline`, or `coordinator_workers`) |
| 24 | `get_swarm_run` | Get status, shared Swarm Board messages, and `finalSummary` for a swarm run |
| 25 | `list_skills` | List reusable bot skills (built-in and custom) |
| 26 | `create_skill` | Create or update a reusable skill attachable to bots |
| 27 | `list_personalities` | List reusable bot personalities (built-in and custom) |
| 28 | `create_personality` | Create or update a reusable bot personality |
| 29 | `list_bot_tools` | List custom and built-in tools available to attach to bots |
| 30 | `create_bot_tool` | Create or update a custom tool (`builtin_browser`, `http_webhook`, `local_cli`, `mcp_reference`) attachable to bots |
| 31 | `get_settings` | Get current browser appearance, theme, privacy, performance, and AI/bot settings |
| 32 | `update_settings` | Update browser appearance, Will-o'-the-Wisp `themeId`, `colorMode` (`dark`, `light`, `system`), density, drawer width, homepage, search engine, `defaultAiProviderId`, `defaultAiModel`, `aiAssistedSearch`, or usage tracking settings |
| 33 | `get_ai_usage` | Get AI usage telemetry aggregated across models, tokens, latency, sources, and 14-day history |
| 34 | `generate_password` | Generate a strong CSPRNG random password or diceware-style passphrase with entropy estimate |
| 35 | `reset_personality_preset` | Restore a built-in personality preset back to its factory defaults |
| 36 | `export_agent_skill` | Read-only in-memory export of Wisp capabilities, CLI commands, 36 MCP tools, and sanitized context (`SKILL.md` / manifest) with zero secrets and no disk writes |

---

## 7. Test & Benchmark Commands

### Rust Unit & Integration Tests

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test --manifest-path rust\Cargo.toml --workspace
```

### End-to-End WebView2 & Control Integration Tests

```powershell
# Full Rust end-to-end suite (11 suites against local test-site/server.mjs and scripts/test-vpn-proxy.mjs)
node --test --test-concurrency=1 tests-rust/*.test.mjs

# Individual suites (11):
node --test tests-rust/m1.test.mjs
node --test tests-rust/security.test.mjs
node --test tests-rust/vpn.test.mjs
node --test tests-rust/efficiency.test.mjs
node --test tests-rust/ai.test.mjs
node --test tests-rust/bots-cli-swarm.test.mjs
node --test tests-rust/skills-personas-tools.test.mjs
node --test tests-rust/settings-themes-usage-passwords.test.mjs
node --test tests-rust/wisp-branding-themes.test.mjs
node --test tests-rust/skill-exporter.test.mjs
node --test tests-rust/qa-full-audit.test.mjs
```

> **Round 4 QA Hardening Summary**: `57/57` Cargo workspace tests (`0` compiler warnings), `67/67` Node end-to-end tests across **11 suites** (including `tests-rust/qa-full-audit.test.mjs`), and `9.55 / 10` average across all 9 functional, security, and performance QA categories (`0` P0/P1 defects).

### Data Saver Benchmark (Measured Wire Bytes & Win32 Process Memory vs. Estimates)

```powershell
node scripts/bench-datasaver-rust.mjs
```

---

## 8. Verified Locally vs. Requires Live External Verification

| Capability | Verified Offline / Locally | Requires Live External Verification |
| :--- | :--- | :--- |
| **Multi-profile isolation & WebView2 automation** | Per-profile `ICoreWebView2Environment` storage isolation (`Personal` vs `Work`), headed & `--headless` launch, `--attach`, CDP `Accessibility`/DOM automation, and stdio `ai-browser-mcp.exe` tested against local `test-site/server.mjs` | Live login flows on external third-party sites (e.g., live Gmail / Microsoft accounts with MFA, CAPTCHAs, and anti-bot protections) |
| **Security governance & native Win32 DPAPI** | Profile/action scoping (`filter_snapshot_for_auth` across `/session`, `/profiles`, `/tabs/suspended`; `authorize_agent_url` blocking `file://`/`javascript:`/`data:` across `/session`, `/tabs`, `/navigate`), admin guards (`require_admin` on `/passwords/:id/autofill`, `/swarms/:id/run`, `/bots/runs`, `/bots/reports`, `/logs`, `/ai/connect`), one-time approval gates (`send_message`, `submit_payment`, `delete_account_data`), `UNTRUSTED_WEBPAGE_CONTENT` prompt-injection detection, salted SHA-256 agent tokens, audit secret redaction, and Win32 `CryptProtectData`/`CryptUnprotectData` (`credentials.enc.json` + `mcp_server_secrets:{id}`) tested locally | Enterprise policy audits, Authenticode code signing, and signed auto-update rollout |
| **VPN, Kill-Switch, `boringtun` & Leak Protection** | `ProfileEgressProxy` dynamic routing, real TLS (`tokio-rustls` + `webpki-roots`) for `VpnProtocol::Https`, opt-in per-profile local proxy Basic Auth (`407`) + `BasicAuthenticationRequested`, RFC 1928 remote DNS (`ATYP=0x03`), dynamic per-tab WebRTC script enforcement (`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`), fail-closed `HTTP 503` kill switch & auto-reconnect against `scripts/test-vpn-proxy.mjs` + `/privacy-test`, and `boringtun` key/CIDR validation tested locally | Live WireGuard server handshakes and external binaries (`wireproxy.exe` / elevated `wireguard.exe` service installation) + external IP/DNS leak probes |
| **Data Saver, Tab Suspension, `adblock-rust` & Memory** | Dynamic per-tab Data Saver flags (`Save-Data: on`, prefetch/autoplay/tracker blocking, 128-bit `media_gesture_nonce` `wisp_user_media_gesture` playback bridge), gzip/brotli + ETag caching, debounced `state_dirty`, Win32 ToolHelp/PSAPI working-set telemetry (`ai-browser.exe` + `msedgewebview2.exe`), `IsDocumentPlayingAudio` + conservative `has_dirty_form_inputs` (`contenteditable` + same-origin `iframe`) background tab-suspension guards, and Brave `adblock-rust` + allowlisting verified against `test-site/server.mjs` and bundled `assets/filters/default-lists.txt` | Remote EasyList/EasyPrivacy downloads (`adblock update`) and bandwidth/memory savings across live third-party websites |
| **AI Sidebar, Wisp AI Window, Desktop CLIs, Auto-Connect & Live Quotas** | `local_demo`, mock OpenAI-compatible HTTP server with DPAPI key storage, `contextScope` (`none`/`selection`/`page`), approval-gated `agent_builtin_sidebar` click/type actions, low-risk `ACTION_REQUEST` `navigate`/`search` (`http://`/`https://` validated, `javascript:` rejected), `#wisp-ai-window` (`Available Models`, single-row `#wisp-ai-usage-strip`, one-click error recovery chips `Switch to ... & Retry` / `Manage Connections`, `Dock to Sidebar`, `Expand Window`, `Back to Start Page`, `Show search in browser` Split View transition), toggleable `aiAssistedSearch` (`#btn-start-ai-search` / `#btn-nav-ai-search`), binary detection of `claude.exe`/`codex.exe`/`agy.exe`, `auto_connect_ai_on_startup` / `POST /ai/connect` / `ai connect`, live model discovery (`agy models`, `~/.codex/models_cache.json`, `~/.claude/settings.json`, Ollama `/api/tags`), legacy 2024/2025 model migration, `defaultAiProviderId`/`defaultAiModel` persistence, deterministic `cli_custom` subprocess piping, `POST /ai/subscription/open`, and `GET /ai/usage` `providerQuotas` (`cli_codex` `rate_limits`, `cli_claude` JSONL usage, `cli_antigravity` card, HTTP `x-ratelimit-*`/`anthropic-ratelimit-*` headers) tested locally | Live authenticated runs of `claude.exe`, `codex.exe`, `agy.exe`, `gemini.cmd`, live OpenAI/Anthropic/Ollama inference, real account quota windows against remote servers, live external search-engine result pages in Split View, and interactive sign-in to `claude.ai`/`chatgpt.com`/`gemini.google.com` |
| **Autonomous Bots, Master Orchestrator, Scheduler & Swarms** | Non-deletable `"The Wisp"` (`bot_the_wisp`) master orchestrator, subordinate `reportsToBotId` + `bot-reports.jsonl` (`GET /bots/reports` / `bot reports`), bot creation & profile-scoped execution, `waiting_approval` gating on `delete_account_data`, interval/cron/once scheduling (`cron_expr.rs` + `TaskScheduler` auto-execution, `toggle`, `run-now`), and `parallel_fanout` / `sequential_pipeline` / `coordinator_workers` (defaulting coordinator to `bot_the_wisp`) swarms with shared Swarm Board tested locally via CLI & MCP | Long-running unattended multi-hour cron schedules and live external-site multi-bot workflows |
| **Bot Skills, Personalities, Tools & External MCP Connectors** | Seeded built-in catalog (**16** skills, 8 editable preset personalities, 8 browser tools), 1-column skills checklist, stable scroll/focus preservation across open drawers, custom CRUD + preset edit/clone/reset via CLI/MCP/UI, prompt composition (`[BOT PERSONALITY]`, `[ACTIVE SKILLS]`, `[AVAILABLE TOOLS]`), local `http_webhook` & `local_cli` tool execution, `McpServerManager` stdio/HTTP `initialize` + `tools/list` sync -> live JSON-RPC `tools/call` bot execution + DPAPI `mcp_server_secrets:{id}` (`--env-json`, `--headers-json`) + cleanup on delete (`Settings -> Tools & MCP`, CLI `mcp-servers`), strict `toolIds` allowlists (`ACTION_NOT_ALLOWED`), and `requiresApproval` gating tested locally | External production HTTP webhooks, third-party production stdio/HTTP MCP servers (e.g., GitHub / remote SaaS MCP), and custom OS CLI tools hitting live external APIs |
| **Wisp Branding, Start Page, Themes & Color Mode** | Wisp branding assets (`wisp.ico`, `wisp-icon.png`, `wisp-logo.png`), all 7 Will-o'-the-Wisp themes (`ignis_fatuus`..`beacon_contrast`) + legacy `ThemeId` and `/assets/themes/<legacy>.jpg` filename aliases, 14 `[data-theme][data-color-mode]` palettes (`dark`/`light`/`system`), `#btn-color-mode-toggle`, visual thumbnail cards (`GET /assets/themes/...`), native Windows title bar + WebView2 `SetPreferredColorScheme` sync, Personal Wisp Start Page (`userDisplayName`, `wallpaperDimPercent`, custom wallpaper upload/clear), settings persistence/reset, and `AiUsageTracker` per-model token/latency/source aggregation (`Measured` vs `Estimated`) + 14-day buckets tested locally | Multi-week live production cost reconciliation against OpenAI / Anthropic billing dashboards, Windows shell shortcut icon caching across user profiles, and OS-level Windows Light/Dark switch events during `colorMode: system` |
| **DPAPI Password Manager & Generator** | Profile-isolated vault (`Personal` vs `Work`), zero plaintext secrets in `passwords-meta.json` / `credentials.enc.json`, Win32 DPAPI encryption, redacted `reveal`, CDP `/login` autofill, `BCryptGenRandom` random/passphrase generator, and Chrome/Edge CSV + JSON + DPAPI `encrypted_json` import/export tested locally | Autofill across arbitrary live third-party login forms (e.g., Shadow DOM / cross-origin SSO / MFA flows) and cross-machine DPAPI recovery |
| **AI Skill Exporter** | All 6 targets (`universal_skill_md`, `antigravity`, `claude_code`, `codex`, `hermes`, `json_manifest`), 36-tool MCP catalog, include-flag filtering, zero-secret scrubbing, admin-only disk writes with traversal/`overwrite: false` guards, CLI `ai export-skill`, MCP `export_agent_skill`, and `#skill-exporter-card` UI tested locally | Installing exported bundles into external live agent runtimes (Claude Code, OpenAI Codex, Antigravity, Hermes) and executing live multi-site workflows |
