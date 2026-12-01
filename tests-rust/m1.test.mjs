import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { createTestSiteServer } from '../test-site/server.mjs';

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const RUST_TARGET_DEBUG = path.join(PROJECT_ROOT, 'rust', 'target', 'debug');
const BROWSER_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser.exe');
const CLI_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser-cli.exe');
const MCP_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser-mcp.exe');

const ARTIFACT_DIR =
  process.env.WISP_TEST_ARTIFACTS_DIR || path.join(os.tmpdir(), 'wisp-test-artifacts');

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to resolve ephemeral port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function killProcessTree(pid) {
  if (!pid || typeof pid !== 'number') return;
  if (process.platform === 'win32') {
    await execFileAsync('taskkill', ['/PID', String(pid), '/T', '/F'], {
      windowsHide: true,
    }).catch(() => undefined);
    await sleep(250);
  } else {
    try {
      process.kill(pid, 'SIGTERM');
    } catch {
      // Ignore if already exited
    }
  }
}

async function cleanupDir(dirPath) {
  for (let attempt = 0; attempt < 10; attempt += 1) {
    try {
      fs.rmSync(dirPath, {
        recursive: true,
        force: true,
        maxRetries: 5,
        retryDelay: 100,
      });
      return;
    } catch {
      await sleep(200);
    }
  }
}

async function waitForControlEndpoint(dataDir, timeoutMs = 25000) {
  const endpointFile = path.join(dataDir, 'control-endpoint.json');
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (fs.existsSync(endpointFile)) {
      try {
        const raw = fs.readFileSync(endpointFile, 'utf8');
        const endpoint = JSON.parse(raw);
        if (endpoint && typeof endpoint.port === 'number' && endpoint.adminToken) {
          const res = await fetch(`http://127.0.0.1:${endpoint.port}/health`);
          if (res.ok) {
            const payload = await res.json();
            if (payload?.ok && payload?.data?.status === 'ok') {
              return { endpoint, health: payload.data };
            }
          }
        }
      } catch {
        // File might still be written or server still binding
      }
    }
    await sleep(200);
  }

  throw new Error(`Timed out waiting for control-endpoint.json and /health in ${dataDir}`);
}

async function launchRustBrowser({ dataDir, headless, controlPort = 0 }) {
  const args = [`--control-port=${controlPort}`, `--data-dir=${dataDir}`];
  if (headless) {
    args.push('--headless');
  }

  const child = spawn(BROWSER_BIN, args, {
    cwd: PROJECT_ROOT,
    env: {
      ...process.env,
      AIBROWSER_DATA_DIR: dataDir,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: Boolean(headless),
  });

  let stderr = '';
  child.stderr?.on('data', (chunk) => {
    stderr += chunk.toString('utf8');
  });

  try {
    const { endpoint, health } = await waitForControlEndpoint(dataDir);
    return {
      child,
      pid: endpoint.pid || child.pid,
      port: endpoint.port,
      adminToken: endpoint.adminToken,
      health,
      stop: async () => {
        await killProcessTree(endpoint.pid || child.pid);
        if (child.exitCode === null) {
          await new Promise((resolve) => {
            child.once('exit', resolve);
            setTimeout(resolve, 2000);
          });
        }
      },
    };
  } catch (err) {
    await killProcessTree(child.pid);
    throw new Error(`${err.message}\nai-browser.exe stderr:\n${stderr}`);
  }
}

async function captureHeadedWindowScreenshot(pid, outPath) {
  if (process.platform !== 'win32' || !pid) return false;
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const escapedOut = outPath.replace(/'/g, "''");
  const psScript = `
    Add-Type -AssemblyName System.Drawing
    Add-Type @"
    using System;
    using System.Runtime.InteropServices;
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    public static class WinCapture {
      [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
      [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
      [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
      [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
    }
"@
    $p = Get-Process -Id ${Number(pid)} -ErrorAction Stop
    $hwnd = [IntPtr]::Zero
    for ($i = 0; $i -lt 20; $i++) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $p.MainWindowHandle; break }
      Start-Sleep -Milliseconds 150
    }
    if ($hwnd -eq [IntPtr]::Zero) { throw "No MainWindowHandle for PID ${Number(pid)}" }
    [WinCapture]::ShowWindow($hwnd, 9) | Out-Null
    [WinCapture]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 350
    $r = New-Object RECT
    [WinCapture]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    $w = [Math]::Max(1, $r.Right - $r.Left)
    $h = [Math]::Max(1, $r.Bottom - $r.Top)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [WinCapture]::PrintWindow($hwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if (-not $ok) {
      $g.CopyFromScreen($r.Left, $r.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
    }
    $g.Dispose()
    $bmp.Save('${escapedOut}', [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    [PSCustomObject]@{ width = $w; height = $h; printWindowOk = $ok } | ConvertTo-Json -Compress
  `;
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', psScript],
    { windowsHide: true, timeout: 15000 },
  );
  const info = JSON.parse(stdout.trim());
  return info.width > 100 && info.height > 100 && fs.existsSync(outPath);
}

async function runCli(args, { dataDir, port, token, expectOk = true } = {}) {
  const fullArgs = [...args];
  if (dataDir && !args.includes('--data-dir')) {
    fullArgs.push('--data-dir', dataDir);
  }
  if (port && !args.includes('--port')) {
    fullArgs.push('--port', String(port));
  }
  if (token && !args.includes('--token')) {
    fullArgs.push('--token', token);
  }

  const env = { ...process.env };
  if (dataDir) env.AIBROWSER_DATA_DIR = dataDir;
  if (port) env.AIBROWSER_PORT = String(port);
  if (token) {
    env.AIBROWSER_TOKEN = token;
  } else {
    delete env.AIBROWSER_TOKEN;
  }

  let stdout = '';
  let stderr = '';
  let exitCode = 0;

  try {
    const res = await execFileAsync(CLI_BIN, fullArgs, {
      cwd: PROJECT_ROOT,
      env,
      timeout: 30000,
      windowsHide: true,
    });
    stdout = res.stdout;
    stderr = res.stderr;
  } catch (err) {
    stdout = err.stdout || '';
    stderr = err.stderr || '';
    exitCode = typeof err.code === 'number' ? err.code : 1;
  }

  let parsed;
  try {
    parsed = JSON.parse(stdout.trim());
  } catch {
    throw new Error(
      `CLI output was not valid JSON (exit=${exitCode}):\nargs=${JSON.stringify(args)}\nstdout=${stdout}\nstderr=${stderr}`,
    );
  }

  if (expectOk && !parsed.ok) {
    throw new Error(
      `Expected CLI command ${JSON.stringify(args)} to succeed, got error: ${JSON.stringify(parsed)}`,
    );
  }
  if (!expectOk && parsed.ok) {
    throw new Error(
      `Expected CLI command ${JSON.stringify(args)} to fail, but succeeded: ${JSON.stringify(parsed)}`,
    );
  }

  return parsed;
}

async function createMcpClient({ dataDir, port, token }) {
  const env = {
    ...process.env,
    AIBROWSER_DATA_DIR: dataDir,
    AIBROWSER_PORT: String(port),
    AIBROWSER_TOKEN: token,
  };
  const transport = new StdioClientTransport({
    command: MCP_BIN,
    args: [],
    cwd: PROJECT_ROOT,
    env,
    stderr: 'pipe',
  });
  const client = new Client({
    name: 'm1-rust-test-client',
    version: '1.0.0',
  });
  await client.connect(transport);
  return {
    client,
    transport,
    close: async () => {
      await client.close().catch(() => undefined);
      await transport.close().catch(() => undefined);
    },
  };
}

async function callMcpTool(client, name, args = {}, { expectOk = true } = {}) {
  const result = await client.callTool({ name, arguments: args });
  const textPart = result.content?.find((c) => c.type === 'text');
  assert.ok(textPart, `MCP tool ${name} did not return text content`);
  const parsed = JSON.parse(textPart.text);
  if (expectOk && !parsed.ok) {
    throw new Error(
      `Expected MCP tool ${name} to succeed, got: ${JSON.stringify(parsed)}`,
    );
  }
  if (!expectOk && parsed.ok) {
    throw new Error(
      `Expected MCP tool ${name} to fail, but succeeded: ${JSON.stringify(parsed)}`,
    );
  }
  return { parsed, raw: result };
}

async function ensurePersonalAndWorkProfiles({ dataDir, port }) {
  const initialList = await runCli(['profiles', 'list'], { dataDir, port });
  let personal = initialList.data.find((p) => p.name === 'Personal');
  if (!personal) {
    const created = await runCli(['profiles', 'create', '--name', 'Personal'], {
      dataDir,
      port,
    });
    personal = created.data;
  }

  let work = initialList.data.find((p) => p.name === 'Work');
  if (!work) {
    const created = await runCli(['profiles', 'create', '--name', 'Work'], {
      dataDir,
      port,
    });
    work = created.data;
  }

  const listRes = await runCli(['profiles', 'list'], { dataDir, port });
  const listedPersonal = listRes.data.find((p) => p.name === 'Personal');
  const listedWork = listRes.data.find((p) => p.name === 'Work');
  assert.ok(listedPersonal, 'Personal profile missing from profiles list');
  assert.ok(listedWork, 'Work profile missing from profiles list');
  assert.notEqual(listedPersonal.id, listedWork.id, 'Profile IDs must be distinct');
  assert.notEqual(
    listedPersonal.partition,
    listedWork.partition,
    'Profile partitions must be distinct',
  );
  assert.match(listedPersonal.partition, /^persist:profile-/);
  assert.match(listedWork.partition, /^persist:profile-/);

  return { personal: listedPersonal, work: listedWork };
}

async function signInAndVerifyIsolation({
  siteBaseUrl,
  dataDir,
  port,
  mcpClient,
  isHeaded,
  browserPid,
}) {
  // Sign in Personal as alice@personal.test via CLI
  await runCli(['session', 'open', '--profile', 'Personal', '--attach'], {
    dataDir,
    port,
  });
  await runCli(
    ['navigate', '--profile', 'Personal', '--url', `${siteBaseUrl}/login`],
    { dataDir, port },
  );
  await runCli(
    ['type', '--profile', 'Personal', '--label', 'Email', '--text', 'alice@personal.test'],
    { dataDir, port },
  );
  await runCli(
    [
      'type',
      '--profile',
      'Personal',
      '--label',
      'Password',
      '--text',
      'alice-pass-123',
      '--secret',
    ],
    { dataDir, port },
  );
  await runCli(
    [
      'click',
      '--profile',
      'Personal',
      '--role',
      'button',
      '--name',
      'Sign In',
    ],
    { dataDir, port },
  );
  await runCli(
    ['wait', '--profile', 'Personal', '--url-includes', '/dashboard'],
    { dataDir, port },
  );
  await runCli(
    [
      'wait',
      '--profile',
      'Personal',
      '--text',
      'Signed in as alice@personal.test',
    ],
    { dataDir, port },
  );

  // Sign in Work as bob@work.test via MCP
  await callMcpTool(mcpClient, 'open_session', {
    profile: 'Work',
    attach: true,
  });
  await callMcpTool(mcpClient, 'navigate', {
    profile: 'Work',
    url: `${siteBaseUrl}/login`,
  });
  await callMcpTool(mcpClient, 'type', {
    profile: 'Work',
    label: 'Email',
    text: 'bob@work.test',
  });
  await callMcpTool(mcpClient, 'type', {
    profile: 'Work',
    label: 'Password',
    text: 'bob-pass-456',
    isSecret: true,
  });
  await callMcpTool(mcpClient, 'click', {
    profile: 'Work',
    role: 'button',
    name: 'Sign In',
  });
  await callMcpTool(mcpClient, 'wait_for', {
    profile: 'Work',
    urlIncludes: '/dashboard',
    text: 'Signed in as bob@work.test',
  });

  // Verify isolation on /dashboard via BOTH CLI and MCP simultaneously
  const cliReadPersonal = await runCli(
    ['page', 'read', '--profile', 'Personal'],
    { dataDir, port },
  );
  const cliReadWork = await runCli(['page', 'read', '--profile', 'Work'], {
    dataDir,
    port,
  });
  const { parsed: mcpReadPersonal } = await callMcpTool(
    mcpClient,
    'read_page',
    { profile: 'Personal' },
  );
  const { parsed: mcpReadWork } = await callMcpTool(mcpClient, 'read_page', {
    profile: 'Work',
  });

  for (const res of [cliReadPersonal, mcpReadPersonal]) {
    const text = res.data.content.framedText;
    assert.match(text, /UNTRUSTED_WEBPAGE_CONTENT/);
    assert.match(text, /Server Email:\s*alice@personal\.test/);
    assert.match(text, /Local Storage Email:\s*alice@personal\.test/);
    assert.match(text, /Signed in as alice@personal\.test/);
    assert.doesNotMatch(text, /bob@work\.test/);
  }

  for (const res of [cliReadWork, mcpReadWork]) {
    const text = res.data.content.framedText;
    assert.match(text, /UNTRUSTED_WEBPAGE_CONTENT/);
    assert.match(text, /Server Email:\s*bob@work\.test/);
    assert.match(text, /Local Storage Email:\s*bob@work\.test/);
    assert.match(text, /Signed in as bob@work\.test/);
    assert.doesNotMatch(text, /alice@personal\.test/);
  }

  const aliceSidMatch = /Session ID:\s*([a-f0-9]+)/i.exec(
    cliReadPersonal.data.content.framedText,
  );
  const bobSidMatch = /Session ID:\s*([a-f0-9]+)/i.exec(
    cliReadWork.data.content.framedText,
  );
  assert.ok(aliceSidMatch?.[1], 'Expected valid session ID for Personal');
  assert.ok(bobSidMatch?.[1], 'Expected valid session ID for Work');
  assert.notEqual(
    aliceSidMatch[1],
    bobSidMatch[1],
    'Personal and Work must have distinct server session IDs',
  );

  if (isHeaded) {
    // Capture headed tab screenshot via MCP (verifies image block) and save PNG via CLI
    const { parsed: shotMeta, raw: shotRaw } = await callMcpTool(
      mcpClient,
      'screenshot',
      { profile: 'Work', includeImageBlock: true },
    );
    assert.equal(shotMeta.data.mimeType, 'image/png');
    assert.ok(shotMeta.data.width > 0 && shotMeta.data.height > 0);
    const imgBlock = shotRaw.content.find((c) => c.type === 'image');
    assert.ok(imgBlock, 'MCP screenshot should return image content block');
    const pngBuf = Buffer.from(imgBlock.data, 'base64');
    assert.equal(
      pngBuf.subarray(0, 8).toString('hex'),
      '89504e470d0a1a0a',
      'Screenshot must be a valid PNG',
    );

    const tmpShotPath = path.join(dataDir, 'm1-rust-headed.png');
    const cliShot = await runCli(
      ['screenshot', '--profile', 'Work', '--out', tmpShotPath],
      { dataDir, port },
    );
    assert.ok(fs.existsSync(tmpShotPath), 'CLI screenshot file must exist');
    assert.ok(cliShot.data.bytes > 0, 'CLI screenshot file must be non-empty');

    // Capture full-window screenshot of the headed Rust browser UI
    const chromeOverviewPath = path.join(ARTIFACT_DIR, 'chrome-rust-overview.png');
    const capturedWindow = await captureHeadedWindowScreenshot(browserPid, chromeOverviewPath);
    assert.ok(capturedWindow, 'Expected headed Rust browser full-window screenshot');
    const overviewHeader = fs.readFileSync(chromeOverviewPath).subarray(0, 8).toString('hex');
    assert.equal(overviewHeader, '89504e470d0a1a0a', 'Window screenshot must be a valid PNG');

    if (fs.existsSync(ARTIFACT_DIR)) {
      fs.copyFileSync(tmpShotPath, path.join(ARTIFACT_DIR, 'm1-rust-headed.png'));
    }
  }
}

test('Rust Milestone 1 End-to-End Verification', async (t) => {
  assert.ok(fs.existsSync(BROWSER_BIN), `Missing ${BROWSER_BIN}. Run cargo build --workspace first.`);
  assert.ok(fs.existsSync(CLI_BIN), `Missing ${CLI_BIN}. Run cargo build --workspace first.`);
  assert.ok(fs.existsSync(MCP_BIN), `Missing ${MCP_BIN}. Run cargo build --workspace first.`);

  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const siteAddr = siteServer.address();
  assert.ok(siteAddr && typeof siteAddr !== 'string');
  const siteBaseUrl = `http://127.0.0.1:${siteAddr.port}`;

  t.after(async () => {
    await new Promise((resolve) => siteServer.close(resolve));
  });

  await t.test(
    'Headed mode: profiles, CLI + MCP login, session isolation, tab & window screenshots',
    async () => {
      const dataDir = fs.mkdtempSync(
        path.join(os.tmpdir(), 'aibrowser-rust-m1-headed-'),
      );
      let browser = null;
      let mcp = null;

      try {
        browser = await launchRustBrowser({ dataDir, headless: false, controlPort: 0 });
        assert.equal(browser.health.headless, false);

        await ensurePersonalAndWorkProfiles({
          dataDir,
          port: browser.port,
        });

        mcp = await createMcpClient({
          dataDir,
          port: browser.port,
          token: browser.adminToken,
        });

        await signInAndVerifyIsolation({
          siteBaseUrl,
          dataDir,
          port: browser.port,
          mcpClient: mcp.client,
          isHeaded: true,
          browserPid: browser.pid,
        });
      } finally {
        if (mcp) await mcp.close();
        if (browser) await browser.stop();
        await cleanupDir(dataDir);
      }
    },
  );

  await t.test(
    'Headless mode: auto-spawn --headless, profiles, CLI + MCP login, session isolation',
    async () => {
      const dataDir = fs.mkdtempSync(
        path.join(os.tmpdir(), 'aibrowser-rust-m1-headless-'),
      );
      const headlessPort = await getFreePort();
      let spawnedPid = null;
      let mcp = null;

      try {
        // Auto-spawn headless Rust browser via CLI `session open --headless`
        const opened = await runCli(
          ['session', 'open', '--profile', 'Personal', '--headless'],
          { dataDir, port: headlessPort },
        );
        assert.equal(opened.data.profile.name, 'Personal');

        const { endpoint, health } = await waitForControlEndpoint(dataDir);
        spawnedPid = endpoint.pid;
        assert.equal(health.headless, true);
        assert.equal(endpoint.port, headlessPort);

        await ensurePersonalAndWorkProfiles({
          dataDir,
          port: headlessPort,
        });

        mcp = await createMcpClient({
          dataDir,
          port: headlessPort,
          token: endpoint.adminToken,
        });

        await signInAndVerifyIsolation({
          siteBaseUrl,
          dataDir,
          port: headlessPort,
          mcpClient: mcp.client,
          isHeaded: false,
          browserPid: spawnedPid,
        });
      } finally {
        if (mcp) await mcp.close();
        if (spawnedPid) await killProcessTree(spawnedPid);
        await cleanupDir(dataDir);
      }
    },
  );

  await t.test(
    'Profile Access Control, Error Handling (PROFILE_ACCESS_DENIED, PROFILE_REQUIRED, AMBIGUOUS_PROFILE), and Audit Log',
    async () => {
      const dataDir = fs.mkdtempSync(
        path.join(os.tmpdir(), 'aibrowser-rust-m1-acl-'),
      );
      let browser = null;
      let scopedMcp = null;

      try {
        browser = await launchRustBrowser({ dataDir, headless: true, controlPort: 0 });
        const { personal, work } = await ensurePersonalAndWorkProfiles({
          dataDir,
          port: browser.port,
        });

        // Create scoped agent limited to Personal + low_risk actions
        const agentCreate = await runCli(
          [
            'agent',
            'create',
            '--name',
            'personal-only',
            '--profiles',
            personal.id,
            '--actions',
            'low_risk',
          ],
          { dataDir, port: browser.port },
        );
        const agent = agentCreate.data.agent;
        const agentToken = agentCreate.data.token;
        assert.match(agentToken, /^agtok_/);

        scopedMcp = await createMcpClient({
          dataDir,
          port: browser.port,
          token: agentToken,
        });

        // 1. Scoped agent succeeds on Personal via CLI and MCP
        await runCli(
          ['session', 'open', '--profile', 'Personal', '--attach'],
          { dataDir, port: browser.port, token: agentToken },
        );
        await runCli(
          ['navigate', '--profile', 'Personal', '--url', `${siteBaseUrl}/`],
          { dataDir, port: browser.port, token: agentToken },
        );
        const cliAllowedRead = await runCli(
          ['page', 'read', '--profile', 'Personal'],
          { dataDir, port: browser.port, token: agentToken },
        );
        assert.match(
          cliAllowedRead.data.content.framedText,
          /AI Browser Test Site/,
        );

        await callMcpTool(scopedMcp.client, 'open_session', {
          profile: 'Personal',
          attach: true,
        });
        await callMcpTool(scopedMcp.client, 'navigate', {
          profile: 'Personal',
          url: `${siteBaseUrl}/login`,
        });
        const { parsed: mcpAllowedRead } = await callMcpTool(
          scopedMcp.client,
          'read_page',
          { profile: 'Personal' },
        );
        assert.match(mcpAllowedRead.data.content.framedText, /Sign In/);

        // 2. Scoped agent denied on Work via CLI and MCP -> PROFILE_ACCESS_DENIED
        for (const args of [
          ['session', 'open', '--profile', 'Work', '--attach'],
          ['session', 'switch-profile', '--profile', 'Work'],
          ['navigate', '--profile', 'Work', '--url', `${siteBaseUrl}/login`],
        ]) {
          const denied = await runCli(args, {
            dataDir,
            port: browser.port,
            token: agentToken,
            expectOk: false,
          });
          assert.equal(denied.error.code, 'PROFILE_ACCESS_DENIED');
        }

        for (const [toolName, toolArgs] of [
          ['open_session', { profile: 'Work', attach: true }],
          ['switch_profile', { profile: 'Work' }],
          ['navigate', { profile: 'Work', url: `${siteBaseUrl}/login` }],
        ]) {
          const { parsed: denied } = await callMcpTool(
            scopedMcp.client,
            toolName,
            toolArgs,
            { expectOk: false },
          );
          assert.equal(denied.error.code, 'PROFILE_ACCESS_DENIED');
        }

        // 3. Missing profile -> PROFILE_REQUIRED (CLI & MCP)
        const cliMissing = await runCli(['session', 'open', '--attach'], {
          dataDir,
          port: browser.port,
          token: agentToken,
          expectOk: false,
        });
        assert.equal(cliMissing.error.code, 'PROFILE_REQUIRED');

        const { parsed: mcpMissing } = await callMcpTool(
          scopedMcp.client,
          'open_session',
          { attach: true },
          { expectOk: false },
        );
        assert.equal(mcpMissing.error.code, 'PROFILE_REQUIRED');

        // 4. Create Work Client alongside Work and verify ambiguous query returns AMBIGUOUS_PROFILE
        await runCli(['profiles', 'create', '--name', 'Work Client'], {
          dataDir,
          port: browser.port,
        });

        const cliAmbiguous = await runCli(
          ['session', 'open', '--profile', 'Wor', '--attach'],
          { dataDir, port: browser.port, expectOk: false },
        );
        assert.equal(cliAmbiguous.error.code, 'AMBIGUOUS_PROFILE');

        const { parsed: mcpAmbiguous } = await callMcpTool(
          scopedMcp.client,
          'open_session',
          { profile: 'Wor', attach: true },
          { expectOk: false },
        );
        assert.equal(mcpAmbiguous.error.code, 'AMBIGUOUS_PROFILE');

        // 5. Verify audit log records PROFILE_ACCESS_DENIED entries for personal-only on Work
        const logsRes = await runCli(
          ['logs', 'list', '--agent', agent.id, '--limit', '50'],
          { dataDir, port: browser.port },
        );
        const deniedEntries = logsRes.data.filter(
          (entry) =>
            entry.actorId === agent.id &&
            entry.status === 'denied' &&
            entry.errorCode === 'PROFILE_ACCESS_DENIED' &&
            JSON.stringify(entry.details || {}).includes('Work'),
        );
        assert.ok(
          deniedEntries.length >= 6,
          `Expected at least 6 PROFILE_ACCESS_DENIED audit entries for ${agent.id} on Work (${work.id}), found ${deniedEntries.length}`,
        );
      } finally {
        if (scopedMcp) await scopedMcp.close();
        if (browser) await browser.stop();
        await cleanupDir(dataDir);
      }
    },
  );
});
