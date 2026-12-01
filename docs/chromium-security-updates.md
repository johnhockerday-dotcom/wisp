# Chromium Security Updates & Release Operations Plan

Because `ai-chromium-browser` embeds Chromium via **Electron** (`"electron": "^45.5.0"` in `package.json`), browser engine CVEs (V8, Blink, Mojo, Skia, WebRTC, network stack, sandbox escapes) are remediated by shipping timely Electron bumps and signed desktop updates.

## 1. Advisory Monitoring & Intake

Track upstream security feeds continuously (automated daily feed polling + security mailing list subscriptions):
- **Chromium Releases Blog / Chrome Releases**: Stable and Extended Stable channel security advisories (`CVE-*`, severity ratings, and "exploited in the wild" notices).
- **Electron Security Advisories & Releases**: GitHub Security Advisories (`electron/electron`) and Electron release notes mapping Chromium patch versions to Electron builds (e.g., Electron 45.x point releases).
- **npm Audit & Dependabot**: Alerts on `@modelcontextprotocol/sdk`, `@ghostery/adblocker`, and Electron build/runtime dependencies.

## 2. SLA Tiers by Severity

| Severity Tier | Trigger Criteria | Triage SLA | Build & Canary Target | Full Rollout Target |
| :--- | :--- | :--- | :--- | :--- |
| **P0 — Critical / Zero-Day** | Chromium/Electron CVE marked **actively exploited in the wild**, renderer-to-browser sandbox escape, or remote code execution in default config | **<= 2 hours** | **<= 12 hours** | **<= 24 hours** |
| **P1 — High** | High-severity Chromium memory safety, site-isolation bypass, or IPC/Origin check CVE (no active exploit reported) | **<= 1 business day** | **<= 3 days** | **<= 7 days** |
| **P2 — Medium / Low** | Medium/low engine hardening fixes, non-exploitable DoS, or minor dependency patches | **<= 3 business days** | **<= 5 days** | **<= 7 days** (or bundled into weekly maintenance release) |

## 3. Reproducible Dependency Update Workflow

1. **Pin exact Electron patch version**:
   - Bump `electron` in `package.json` and update `package-lock.json` cleanly:
     ```powershell
     & "C:\Program Files\nodejs\npm.cmd" install --save-exact electron@<new-version>
     ```
   - Verify the Electron binary checksum/version reported by `process.versions.electron` and `process.versions.chrome`.
2. **TypeScript & Build verification**:
   ```powershell
   & "C:\Program Files\nodejs\npx.cmd" tsc -p tsconfig.main.json --noEmit
   & "C:\Program Files\nodejs\npx.cmd" tsc -p tsconfig.preload.json --noEmit
   & "C:\Program Files\nodejs\npm.cmd" run build
   ```
3. **API & Sandbox Compatibility Audit**:
   - Inspect `node_modules/electron/electron.d.ts` if crossing a major Electron boundary to verify `WebContentsView`, `safeStorage`, `session.setProxy`, `webContents.setWebRTCIPHandlingPolicy`, `app.enableSandbox()`, and `session.webRequest` signatures remain unchanged.

## 4. Automated CI Security Regression Gates

Every Electron bump PR and release tag **must** pass the full local verification suite on a clean Windows runner before signing or publishing artifacts:
- `npm.cmd run test:security` (`tests/security.test.mjs`):
  - Verifies unscoped requests fail with `PROFILE_REQUIRED`.
  - Verifies agent profile-scope enforcement (`PROFILE_ACCESS_DENIED`), action-scope enforcement (`ACTION_NOT_ALLOWED`), and approval gating (`APPROVAL_REQUIRED` / `APPROVAL_DENIED`) for `send_message`, `submit_payment`, and `delete_account_data`.
  - Verifies `UNTRUSTED_WEBPAGE_CONTENT` boundary framing and prompt-injection resistance.
  - Verifies secret redaction in `AuditLogger` and DPAPI encryption in `WindowsCredentialStore`.
- `npm.cmd run test:m1` (`tests/m1.test.mjs`):
  - Verifies headed/headless startup, profile storage partition isolation (`persist:profile-*`), CLI attach flows, and MCP stdio isolation (`AIBROWSER_TOKEN` only).
- `npm.cmd run test:all`:
  - Runs `test:m1`, `test:security`, `test:vpn`, `test:efficiency`, and `test:ai` together.

## 5. Signed Windows Installer & Auto-Update Pipeline

1. **Packaging & Code Signing**:
   - Package Windows NSIS/MSI installer artifacts with **electron-builder**.
   - Sign both the application binary (`ai-chromium-browser.exe`) and the installer with an **EV / Organization-Validated Authenticode certificate** (timestamped via RFC 3161 TSA so signatures remain valid after certificate expiration).
   - Generate SHA-256 checksums (`latest.yml`) alongside the signed `.exe` installer.
2. **Auto-Update Delivery (`electron-updater`)**:
   - Configure `electron-updater` in the main process to check the release manifest (`latest.yml`) over HTTPS with strict certificate validation.
   - Verify Authenticode publisher identity and SHA-512 blockmap/installer hash before staging updates.
   - Apply updates on restart (or prompt immediately with a non-dismissible banner for P0 zero-day updates).

## 6. Staged Canary Rollout (5% -> 25% -> 100%)

Release channels use deterministic cohort bucketing (per-installation anonymous update bucket ID) on the update server:

1. **Stage 1 — Canary (5%)**:
   - Roll out to internal dogfood + 5% canary cohort.
   - Bake time: **4 hours** for P0 zero-days; **24 hours** for P1/P2 releases.
   - Monitor crash-free session rate (`>= 99.5%`), renderer process crash count, `safeStorage` decryption success, and VPN/control-server startup health.
2. **Stage 2 — Early Adopter (25%)**:
   - Promote to 25% if Stage 1 metrics stay green.
   - Bake time: **6 hours** for P0; **24 hours** for P1/P2.
3. **Stage 3 — General Availability (100%)**:
   - Promote to 100% of installations.
   - Keep the prior signed `N-1` installer manifest available for rapid rollback if an unforeseen startup or GPU regression appears in Stage 1 or 2.
