# Security Policy

## Beta Status & Supported Versions

Wisp is currently in **Public Beta (`0.1.0-beta.1`)**. Security fixes are applied on the latest beta release branch (`main`).

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `0.1.0-beta.1` | :white_check_mark: | Active public beta (Windows 10/11 `x64`, source build) |
| Legacy `src/` Electron prototype | :x: | Archived prototype; no longer receiving updates |

---

## Security Architecture Invariants

Wisp is built around several core isolation boundaries — please let us know immediately if you find any way to bypass them:

1. **Profile & Process Isolation**: Each browser profile binds to an independent WebView2 user data directory (`ICoreWebView2Environment`). Cookies, `localStorage`, IndexedDB, and HTTP cache must never cross profiles.
2. **Scoped Agent Authority**:
   - External automation clients (`ai-browser-mcp.exe`, `ai-browser-cli.exe --token ...`) authenticate using salted SHA-256 scoped agent bearer tokens, never inheriting `adminToken`.
   - Scoped agents are restricted to their allowlisted profiles, action categories, allowed tools (`toolIds`), and safe schemes (`file://`, `javascript:`, `data:` URLs are rejected for agent navigation/tab creation).
3. **Human-in-the-Loop Approvals**: High-risk actions (`send_message`, `submit_payment`, `delete_account_data`) and tools flagged `requiresApproval: true` must halt until resolved via one-time approval IDs.
4. **Prompt-Injection Defense**: Extracted page text returned to AI providers, bots, or MCP callers must stay framed inside `UNTRUSTED_WEBPAGE_CONTENT` boundaries.
5. **Localhost Control & Zero Plaintext Secrets**:
   - `ControlServer` binds exclusively to `127.0.0.1` (`control-endpoint.json`).
   - Sensitive secrets (API keys, VPN credentials, MCP server `env`/`headers`, Password Vault entries) are encrypted with native Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`) and redacted from audit logs and exported AI skills.
6. **Fail-Closed Network Protection**: When VPN kill switch is engaged and the tunnel is disconnected or unhealthy, `ProfileEgressProxy` fails closed (`HTTP 503`).

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, please report security issues privately using **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability** on this repository), including:
* Affected Wisp version / commit SHA and Windows OS build
* Component involved (e.g., `browser-app` ControlServer, `browser-services` Proxy/Vault/Bots, `browser-mcp`, `chrome.html` UI)
* Minimal reproduction steps or proof-of-concept
* Potential security impact

We aim to acknowledge reports promptly, validate fixes with regression tests, and credit reporters in release advisories (unless anonymity is requested).
