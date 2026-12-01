# VPN, Kill-Switch & Leak Protection Guide

`ai-chromium-browser` provides built-in tunnel orchestration, explicit traffic-scope visibility, fail-closed kill-switch enforcement, remote DNS resolution, and WebRTC leak protection.

## 1. Required Endpoint & Credentials

Configure a VPN endpoint either in the **VPN** side-drawer panel (`src/renderer/components/VpnPanel.ts`) or via the CLI (`vpn configure`):

| Field | Description | Storage Location |
| :--- | :--- | :--- |
| **Protocol** | `wireguard`, `socks5`, `http`, `https`, `openvpn`, or `system` | `vpn-config.json` |
| **Scope** | `browser` (browser traffic only) or `device` (entire Windows OS) | `vpn-config.json` |
| **Host / Gateway** | Tunnel gateway or local proxy host (e.g., `127.0.0.1` or VPN gateway IP) | `vpn-config.json` |
| **Port** | Gateway or local SOCKS5/HTTP proxy port (e.g., `1080`, `10800`, `51820`) | `vpn-config.json` |
| **Username / Password** | Optional proxy auth credentials | Username in config; **Password encrypted via Windows DPAPI** (`credentials.enc.json`) |
| **WireGuard Secrets** | Private key, optional preshared key, peer public key, endpoint, allowed IPs, DNS | **Encrypted via Windows DPAPI** (`credentials.enc.json`), never plaintext on disk |

## 2. Browser-Scoped (`wireproxy`) vs. Device-Wide (`WireGuard for Windows`)

| Mode | Scope Value | UI Badge | How It Works | Requirements & Trade-offs |
| :--- | :--- | :--- | :--- | :--- |
| **`wireproxy` (Userspace WireGuard -> SOCKS5)** | `browser` | **Browser Traffic Only** | Spawns `wireproxy.exe` with an ephemeral WireGuard config and routes Chromium's `Session` (`session.setProxy`) through its local SOCKS5 listener. | Does **not** require Windows Administrator elevation; protects only traffic inside `ai-chromium-browser`. Requires `wireproxy.exe` on `PATH` or configured binary path. |
| **WireGuard for Windows (`wireguard.exe`)** | `device` | **Entire Device** | Installs/starts a Windows tunnel service via `C:\Program Files\WireGuard\wireguard.exe /installtunnelservice` and verifies service state (`sc query WireGuardTunnel$<name>`). | Protects all Windows OS traffic (not only the browser). Requires **WireGuard for Windows** installed and Windows UAC/Administrator privileges to install/remove tunnel services. |
| **Explicit SOCKS5 / HTTP Tunnel** | `browser` | **Browser Traffic Only** | Connects Chromium `session.setProxy` directly to an existing local or remote SOCKS5/HTTP gateway (including local test harnesses). | No external WireGuard binary needed; routes only browser profile sessions. |

> **Scope Visibility**: Both the top status card in the **VPN** drawer and `GET /vpn/status` (`vpn.scope`) explicitly surface whether traffic protection is **`Browser Traffic Only`** (`scope: 'browser'`) or **`Entire Device`** (`scope: 'device'`), so users never mistake a browser-scoped proxy for a system-wide OS VPN.

## 3. Fail-Closed Kill-Switch Semantics

When `killSwitch` is enabled (`vpn killswitch on` or the **Kill Switch** toggle in the VPN panel):

1. **Verified Probe Required Before `connected`**:
   - Connecting transitions state through `connecting` and runs an active tunnel health probe (`probeTunnelHealth`) before reporting `connected`.
   - If the endpoint is unreachable or the tunnel process fails to start, the state transitions to `blocked_killswitch` (or `error` when kill switch is off) — never falsely reporting `connected`.
2. **Continuous Health Monitoring**:
   - While `connected`, a periodic health-check monitor probes the active tunnel.
   - If the tunnel drops, the proxy socket closes, or the WireGuard service/process exits unexpectedly while `enabled === true` and `killSwitch === true`, `VpnManager` immediately transitions to **`blocked_killswitch`**.
3. **Fail-Closed Request Blocking**:
   - In `blocked_killswitch` state, `VpnManager.shouldBlockRequest(...)` returns `{ cancel: true }` inside `SessionRequestPipeline.onBeforeRequest`, and `BrowserManager.navigate(...)` rejects with `VPN_BLOCKED` (`ERR_BLOCKED_BY_CLIENT`).
   - No fallback to direct clearnet egress occurs until the tunnel probe succeeds again or the user explicitly disconnects the VPN (`vpn off`).
4. **Loopback Exemption (`bypassLocalhost`)**:
   - `bypassLocalhost: true` (default for normal desktop use) exempts `127.0.0.1` / `localhost` so local services and the browser's local `ControlServer` remain reachable.
   - `bypassLocalhost: false` routes even `127.0.0.1` test-site traffic through the proxy and subjects it to kill-switch blocking (while keeping Electron internal pages and the `ControlServer` port accessible), enabling deterministic local SOCKS5 and kill-switch testing.

## 4. DNS & WebRTC Leak Protection Verification

### DNS Leak Protection (`socks5h` / Remote DNS Resolution)
- When `dnsLeakProtection` is enabled, Chromium proxy rules use `socks5://host:port` (in Chromium/Electron, `socks5://` performs **remote DNS resolution** through the SOCKS5 proxy, equivalent to `socks5h://` in `curl`).
- Combined with `proxyBypassRules` and `ses.closeAllConnections()` on state transitions, domain names are sent to the SOCKS5 proxy (`ATYP = 0x03` DOMAINNAME) instead of being resolved via the local ISP DNS resolver.
- **How to verify locally**:
  1. Start `scripts/test-vpn-proxy.mjs` (or configure `bypassLocalhost: false` with a local SOCKS5 proxy).
  2. Navigate to a domain or inspect `GET http://127.0.0.1:10801/stats` on the test proxy.
  3. Confirm `hosts[]` entries show `atyp: "domain"` (remote hostname passed inside the SOCKS5 `CONNECT` request rather than pre-resolved locally to `ipv4`).
- **How to verify against a live external VPN**:
  1. Connect to a live WireGuard/SOCKS5 endpoint with `dnsLeakProtection: true`.
  2. Visit a DNS leak test site (e.g., `dnsleaktest.com` or `ipleak.net`) inside the browser and confirm only the VPN provider's DNS resolvers appear.

### WebRTC Leak Protection (`disable_non_proxied_udp`)
- `BrowserManager` calls `webContents.setWebRTCIPHandlingPolicy(effectivePolicy)` on every `WebContentsView` tab and whenever the VPN configuration updates.
- When VPN is active with leak protection enabled, the policy is set to **`disable_non_proxied_udp`**, preventing WebRTC ICE from probing or leaking local LAN (`host`) or direct public (`srflx`) IP addresses over unproxied UDP sockets.
- **How to verify locally**:
  1. Connect VPN (or configure `webrtcPolicy: 'disable_non_proxied_udp'`).
  2. Navigate to `test-site/server.mjs`'s `/privacy-test` page (`RTCPeerConnection` ICE candidate probe).
  3. Confirm `#webrtc-result` reports **zero** `host` or `srflx` local/ISP IP candidates.

## 5. Local Automated Testing (`scripts/test-vpn-proxy.mjs`)

Real WireGuard kernel/userspace binaries and remote VPN servers are not assumed on developer/CI machines. To test real Chromium SOCKS5 proxying, remote DNS (`atyp: "domain"`), WebRTC leak prevention, and abrupt tunnel-drop kill-switch behavior offline:

- `scripts/test-vpn-proxy.mjs` runs a real **RFC 1928 SOCKS5 TCP proxy** on `127.0.0.1:<port>` (default `10800`) paired with an HTTP control plane on `127.0.0.1:<port + 1>` (default `10801`):
  - `GET /stats`: Returns `{ running, port, controlPort, connections, hosts }` (including `atyp` for every proxied `CONNECT`).
  - `POST /reset`: Clears connection counters and recorded hosts.
  - `POST /shutdown`: Abruptly closes the SOCKS5 listener and destroys all active sockets to simulate a sudden VPN tunnel drop.
  - `POST /restart`: Rebinds the SOCKS5 listener to verify tunnel recovery.
- `npm.cmd run test:vpn` (`tests/vpn.test.mjs`) drives `test-vpn-proxy.mjs` + `test-site/server.mjs` + headless Electron end-to-end:
  1. Configures SOCKS5 tunnel (`bypassLocalhost: false`, `killSwitch: true`, `dnsLeakProtection: true`, `webrtcPolicy: 'disable_non_proxied_udp'`).
  2. Verifies `/api/client-ip` and `/privacy-test` route through the proxy with zero non-proxied WebRTC candidates.
  3. Calls `POST /shutdown` on the proxy control port, waits for the kill switch to transition to `blocked_killswitch`, and verifies subsequent navigation fails closed (`VPN_BLOCKED`).
  4. Calls `POST /restart` and verifies navigation recovers only after the tunnel probe succeeds.
