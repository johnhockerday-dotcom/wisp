# Architecture (Legacy Electron Prototype)

> **Note:** This document describes the earlier **Electron 45 + TypeScript** prototype under [`src/`](../src/). **Wisp's primary browser implementation** is the pure-Rust + WebView2 Chromium workspace under [`rust/`](../rust/) — see [`rust/README.md`](../rust/README.md) and the root [`README.md`](../README.md) for current architecture details.

`ai-chromium-browser` is a local, AI-native desktop browser built on **Electron 45 (Chromium)**, **TypeScript**, and **Vite**, with Windows OS-specific integration isolated behind `src/platform/`.

## High-Level Component Diagram

```mermaid
flowchart TB
  subgraph External["External Automation & AI Clients"]
    CLI["CLI (`dist/cli/cli.js`)\nAdmin or Agent Token"]
    MCP["MCP Server (`dist/mcp/server.js`)\nStdio JSON-RPC (`AIBROWSER_TOKEN` only)"]
  end

  subgraph Renderer["Renderer Process (Sandboxed BrowserWindow Chrome)"]
    UI["Vite + TypeScript Chrome\nTabBar / NavBar / ApprovalBanner\nSide Drawer: Profiles, AI, VPN, AdBlock, Saver, Security"]
    Preload["`dist/main/preload.cjs`\n`contextBridge` -> `window.browserApi`"]
    UI <--> Preload
  end

  subgraph Main["Electron Main Process (`src/main/`)"]
    IPC["Electron `ipcMain` Handlers (`main.ts`)"]
    CS["`ControlServer` (`127.0.0.1` HTTP + Bearer Auth)"]
    BM["`BrowserManager`\nTab lifecycle, `WebContentsView` bounds & swapping,\nWebRTC IP policy, `agentActiveTabIds`"]
    PM["`ProfileManager`\n`profiles.json` + `persist:profile-<id>` partitions"]
    PC["`PageController`\nCDP 1.3 AXTree + `sendInputEvent` + `UNTRUSTED_WEBPAGE_CONTENT`"]

    subgraph Security["Security & Governance (`src/main/security/`)"]
      AR["`AgentRegistry` (SHA-256 salted tokens, profile & action scopes)"]
      RC["`RiskClassifier` (`low_risk`, `send_message`, `submit_payment`, `delete_account_data`)"]
      AM["`ApprovalManager` (One-time human approval gates)"]
      AL["`AuditLogger` (Redacted JSONL audit trail)"]
      PD["`PromptDefense` (`sanitizePageForAgent` + injection signal flags)"]
    end

    subgraph Network["Session Network & AI Services"]
      SRP["`SessionRequestPipeline`\nUnified `webRequest` hooks per `Session`"]
      VPN["`VpnManager` (`VpnSessionHook`)"]
      ADB["`AdblockManager` (`AdblockSessionHook` / `@ghostery/adblocker`)"]
      DS["`DataSaverManager` + `TabSuspender` (`DataSaverSessionHook`)"]
      AI["`AssistantService`\nLocal Demo / Ollama / OpenAI / Anthropic"]
    end
  end

  subgraph Views["Isolated Chromium Partitions (`WebContentsView`)"]
    V1["Profile 1 (`persist:profile-prof_personal`)\n`sandbox: true`, `contextIsolation: true`, `site-per-process`"]
    V2["Profile 2 (`persist:profile-prof_work`)\nIsolated cookies, IndexedDB, localStorage, HTTP cache"]
  end

  subgraph Platform["OS Platform Boundary (`src/platform/`)"]
    PI["`src/platform/index.ts` -> `PlatformAdapter`"]
    WP["`src/platform/windows/paths.ts`\n`%APPDATA%/ai-chromium-browser` or `AIBROWSER_DATA_DIR`"]
    WC["`src/platform/windows/credentialStore.ts`\nElectron `safeStorage` / Windows DPAPI (`credentials.enc.json`)"]
    WI["`src/platform/windows/ipcTransport.ts`\nLoopback `127.0.0.1` validation + `control-endpoint.json`"]
    WV["`src/platform/windows/vpnAdapter.ts`\n`wireproxy` (browser) / WireGuard for Windows (device) / SOCKS5"]
    PI --> WP
    PI --> WC
    PI --> WI
    PI --> WV
  end

  CLI -->|"HTTP + Bearer"| CS
  MCP -->|"HTTP + Bearer (`AIBROWSER_TOKEN`)"| CS
  Preload <-->|"ipcRenderer / ipcMain"| IPC
  IPC --> BM
  CS --> Security
  CS --> BM
  BM --> PM
  BM --> PC
  BM --> Views
  BM --> SRP
  SRP --> VPN
  SRP --> ADB
  SRP --> DS
  SRP <-->|"webRequest interception"| Views
  IPC --> AI
  CS --> AI
  Main --> PI
```

## Core Architectural Boundaries

### 1. Chromium Process & Partition Isolation
- **Pre-ready hardening** (`src/main/main.ts`): `app.enableSandbox()` and `app.commandLine.appendSwitch('site-per-process')` are applied before `app.whenReady()`.
- **Sandboxed chrome**: The `BrowserWindow` shell runs with `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, exposing only the typed `window.browserApi` bridge from `dist/main/preload.cjs`.
- **Isolated `WebContentsView` tabs**: Each browser profile binds to a distinct persistent Chromium session partition (`persist:profile-<id>` via `session.fromPartition(...)`) with `sandbox: true`, `contextIsolation: true`, `nodeIntegration: false`, `webSecurity: true`, `allowRunningInsecureContent: false`, `webviewTag: false`, and `navigateOnDragDrop: false`. Cookies, `localStorage`, session storage, and cache cannot cross profile boundaries.
- **View attachment**: `BrowserManager` manages `WebContentsView` instances per profile/tab and swaps the active view into `mainWindow.contentView` using `addChildView`, `removeChildView`, and `setBounds`.

### 2. Unified `SessionRequestPipeline`
Electron's `session.webRequest` allows only one listener per event per session. `SessionRequestPipeline` (`src/main/sessionPipeline.ts`) registers a single set of `onBeforeRequest`, `onBeforeSendHeaders`, `onHeadersReceived`, `onCompleted`, and `onErrorOccurred` listeners per profile partition and coordinates all network subsystems in strict order:
1. **VPN Kill-Switch (`VpnSessionHook`)**: Evaluated first in `onBeforeRequest`. When the VPN is disconnected or unhealthy with kill switch enabled, non-exempt requests fail closed (`{ cancel: true }`).
2. **AdBlock (`AdblockSessionHook`)**: Evaluates `@ghostery/adblocker` `FiltersEngine` rules (respecting per-profile enablement and allowlisted source hostnames) without overwriting Electron's `webRequest` hooks.
3. **Data Saver (`DataSaverSessionHook`)**: Blocks speculative prefetch/prerender requests and configured autoplay/tracker payloads, injects `Save-Data: on` and `Accept-Encoding: br, gzip, deflate`, and records measured HTTP telemetry separately from heuristic savings estimates.

### 3. Authenticated Control Server & Agent Governance
- `ControlServer` (`src/main/controlServer.ts`) listens exclusively on `127.0.0.1` (default port `47831` or `--control-port 0` for ephemeral test runs) and writes `control-endpoint.json` with a per-launch `adminToken`.
- External automation clients authenticate via `Authorization: Bearer <token>`:
  - **CLI (`dist/cli/cli.js`)**: Uses `--token` / `AIBROWSER_TOKEN` for scoped agent execution, or falls back to `adminToken` for local administrative commands unless `--no-admin` is passed.
  - **MCP Server (`dist/mcp/server.js`)**: Uses `AIBROWSER_TOKEN` exclusively (`allowAdminToken: false`) and never escalates to `adminToken`.
- Every agent request requires an explicit profile selector (`--profile` / `profileId` / `x-profile-id`), verifies `AgentRegistry.canAccessProfile`, classifies risk via `RiskClassifier`, gates `send_message`, `submit_payment`, and `delete_account_data` through one-time `ApprovalManager` tokens, and writes a redacted entry to `AuditLogger`.
- Page text returned by `PageController.readPage` and fed into `AssistantService` is wrapped in `UNTRUSTED_WEBPAGE_CONTENT` boundary markers (`<<<BEGIN_UNTRUSTED_WEBPAGE_CONTENT>>>` / `<<<END_UNTRUSTED_WEBPAGE_CONTENT>>>`) with prompt-injection signal detection.

### 4. Windows Platform Boundary (`src/platform/`)
All OS-specific logic is isolated under `src/platform/windows/` behind the `PlatformAdapter` interface (`src/platform/types.ts`):
- `paths.ts`: Resolves `%APPDATA%/ai-chromium-browser` (overridable via `AIBROWSER_DATA_DIR` or `--data-dir` for isolated test and benchmark runs).
- `credentialStore.ts`: Encrypts agent token metadata (for local verification), VPN credentials/WireGuard keys, and AI provider API keys via Electron `safeStorage` (Windows DPAPI) with a PowerShell `[System.Security.Cryptography.ProtectedData]` DPAPI fallback for standalone Node processes, persisting ciphertext to `credentials.enc.json`.
- `ipcTransport.ts`: Enforces loopback-only (`127.0.0.1` / `localhost` / `::1`) endpoint validation and atomic temp-file writes for `control-endpoint.json`.
- `vpnAdapter.ts`: Encapsulates `wireproxy`, WireGuard for Windows (`wireguard.exe` + `sc query`), and SOCKS5/HTTP tunnel probing.
