import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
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
const WAVE_M_ARTIFACT_DIR = ARTIFACT_DIR;
fs.mkdirSync(ARTIFACT_DIR, { recursive: true });

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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
      // Ignore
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
        const endpoint = JSON.parse(fs.readFileSync(endpointFile, 'utf8'));
        if (endpoint?.port && endpoint?.adminToken) {
          const res = await fetch(`http://127.0.0.1:${endpoint.port}/health`);
          if (res.ok) {
            const payload = await res.json();
            if (payload?.ok && payload?.data?.status === 'ok') {
              return endpoint;
            }
          }
        }
      } catch {
        // Retry
      }
    }
    await sleep(200);
  }
  throw new Error(`Timed out waiting for control-endpoint.json in ${dataDir}`);
}

async function launchRustBrowser({ dataDir, headless = true }) {
  const child = spawn(
    BROWSER_BIN,
    [...(headless ? ['--headless'] : []), '--control-port=0', `--data-dir=${dataDir}`],
    {
      cwd: PROJECT_ROOT,
      env: { ...process.env, AIBROWSER_DATA_DIR: dataDir },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: Boolean(headless),
    },
  );
  let stderr = '';
  child.stderr?.on('data', (c) => {
    stderr += c.toString('utf8');
  });

  try {
    const endpoint = await waitForControlEndpoint(dataDir);
    return {
      pid: endpoint.pid || child.pid,
      port: endpoint.port,
      adminToken: endpoint.adminToken,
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
    throw new Error(`Failed launching ai-browser.exe: ${err.message}\nstderr=${stderr}`);
  }
}

async function runCli(args, { dataDir, port, expectOk = true } = {}) {
  const env = { ...process.env };
  if (dataDir) env.AIBROWSER_DATA_DIR = dataDir;
  if (port) env.AIBROWSER_PORT = String(port);

  let stdout = '';
  let stderr = '';
  let exitCode = 0;
  try {
    const res = await execFileAsync(CLI_BIN, args, {
      cwd: PROJECT_ROOT,
      env,
      windowsHide: true,
      timeout: 30000,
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
      `Invalid CLI JSON (exit=${exitCode}) for ${JSON.stringify(args)}:\nstdout=${stdout}\nstderr=${stderr}`,
    );
  }
  if (expectOk && !parsed.ok) {
    throw new Error(`CLI ${JSON.stringify(args)} failed: ${JSON.stringify(parsed)}`);
  }
  if (!expectOk && parsed.ok) {
    throw new Error(`CLI ${JSON.stringify(args)} unexpectedly succeeded: ${JSON.stringify(parsed)}`);
  }
  return parsed;
}

async function callControl(port, token, method, route, body, profileId) {
  const headers = {
    authorization: `Bearer ${token}`,
    accept: 'application/json',
  };
  if (profileId) headers['x-profile-id'] = profileId;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`http://127.0.0.1:${port}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return res.json();
}

async function createMcpClient({ dataDir, port, token }) {
  const transport = new StdioClientTransport({
    command: MCP_BIN,
    args: [],
    cwd: PROJECT_ROOT,
    env: {
      ...process.env,
      AIBROWSER_DATA_DIR: dataDir,
      AIBROWSER_PORT: String(port),
      AIBROWSER_TOKEN: token,
    },
    stderr: 'pipe',
  });
  const client = new Client({ name: 'settings-usage-passwords-mcp', version: '1.0.0' });
  await client.connect(transport);
  return {
    client,
    close: async () => {
      await client.close().catch(() => undefined);
      await transport.close().catch(() => undefined);
    },
  };
}

async function callMcpTool(client, name, args = {}, { expectOk = true } = {}) {
  const res = await client.callTool({ name, arguments: args });
  const textPart = res.content?.find((c) => c.type === 'text');
  assert.ok(textPart, `MCP tool ${name} missing text part`);
  const parsed = JSON.parse(textPart.text);
  if (expectOk && !parsed.ok) {
    throw new Error(`MCP ${name} failed: ${JSON.stringify(parsed)}`);
  }
  if (!expectOk && parsed.ok) {
    throw new Error(`MCP ${name} unexpectedly succeeded: ${JSON.stringify(parsed)}`);
  }
  return parsed;
}

function createMockOpenAiServer() {
  const recorded = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    recorded.push({ url: req.url, body });
    const payload = JSON.stringify({
      id: 'chatcmpl-p3-mock',
      model: body.model || 'gpt-4o-mini',
      choices: [
        {
          index: 0,
          message: {
            role: 'assistant',
            content: `MOCK_OPENAI_P3_REPLY: model=${body.model || 'gpt-4o-mini'}`,
          },
        },
      ],
      usage: { prompt_tokens: 42, completion_tokens: 18, total_tokens: 60 },
    });
    res.writeHead(200, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(payload, 'utf8'),
    });
    res.end(payload);
  });
  return {
    recorded,
    async start() {
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      return server.address().port;
    },
    async close() {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function invokeUiaStepsAndCaptureWindow(pid, steps, outPath) {
  if (process.platform !== 'win32' || !pid) return false;
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const stepsB64 = Buffer.from(JSON.stringify(steps), 'utf8').toString('base64');
  const outB64 = Buffer.from(outPath, 'utf8').toString('base64');
  const psScript = `
    Add-Type -AssemblyName System.Drawing
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    Add-Type @"
    using System;
    using System.Collections.Generic;
    using System.Runtime.InteropServices;
    using System.Text;
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    public struct POINT { public int X; public int Y; }
    public static class WinUiCaptureP3 {
      public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
      [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
      [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
      [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
      [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
      [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);
      [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
      [DllImport("user32.dll", CharSet = CharSet.Auto)] public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);
      [DllImport("user32.dll")] public static extern bool ScreenToClient(IntPtr hWnd, ref POINT lpPoint);
      [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
      public static string ClickChildAtScreenPoint(IntPtr topHwnd, int sx, int sy) {
        var matches = new List<IntPtr>();
        EnumChildWindows(topHwnd, (h, lp) => {
          if (!IsWindowVisible(h)) return true;
          RECT r;
          if (!GetWindowRect(h, out r)) return true;
          if (sx >= r.Left && sx < r.Right && sy >= r.Top && sy < r.Bottom) {
            var sb = new StringBuilder(128);
            GetClassName(h, sb, sb.Capacity);
            if (sb.ToString() == "Chrome_RenderWidgetHostHWND") {
              matches.Add(h);
            }
          }
          return true;
        }, IntPtr.Zero);
        if (matches.Count == 0) return "no-rwh";
        var sent = new List<string>();
        foreach (var h in matches) {
          POINT pt = new POINT { X = sx, Y = sy };
          ScreenToClient(h, ref pt);
          IntPtr lp = (IntPtr)(((pt.Y & 0xFFFF) << 16) | (pt.X & 0xFFFF));
          PostMessage(h, 0x0200, IntPtr.Zero, lp);
          PostMessage(h, 0x0201, (IntPtr)1, lp);
          PostMessage(h, 0x0202, IntPtr.Zero, lp);
          sent.Add(pt.X + "," + pt.Y);
        }
        return string.Join("|", sent);
      }
    }
"@
    [WinUiCaptureP3]::SetProcessDPIAware() | Out-Null
    $p = Get-Process -Id ${Number(pid)} -ErrorAction Stop
    $hwnd = [IntPtr]::Zero
    for ($i = 0; $i -lt 30; $i++) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $p.MainWindowHandle; break }
      Start-Sleep -Milliseconds 150
    }
    if ($hwnd -eq [IntPtr]::Zero) { throw "No MainWindowHandle for PID ${Number(pid)}" }
    [WinUiCaptureP3]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 400
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $btnCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::Button
    )
    $stepsJson = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${stepsB64}'))
    $outPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${outB64}'))
    $steps = $stepsJson | ConvertFrom-Json
    $stepLogs = @()
    foreach ($st in $steps) {
      $target = $null
      for ($attempt = 0; $attempt -lt 25; $attempt++) {
        $allBtns = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
        foreach ($b in $allBtns) {
          $bName = $b.Current.Name
          $matched = if ($st.contains) { $bName -and $bName.Contains($st.contains) } else { $bName -eq $st.name }
          if ($matched) {
            $br = $b.Current.BoundingRectangle
            if ([double]::IsNaN($br.Left) -or [double]::IsNaN($br.Top) -or $br.Width -le 0) { continue }
            if ($st.minY -and $br.Top -lt $st.minY) { continue }
            $target = $b
            break
          }
        }
        if ($target) { break }
        Start-Sleep -Milliseconds 150
      }
      if (-not $target) { throw "UIA button not found: $($st.name)$($st.contains)" }
      $rect = $target.Current.BoundingRectangle
      $stepLogs += "$($target.Current.Name)@$($rect.Left),$($rect.Top),$($rect.Width)x$($rect.Height)"
      if ($st.action -eq 'scrollIntoView') {
        try {
          $sip = $target.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern)
          $sip.ScrollIntoView()
        } catch {}
      } elseif ($st.action -eq 'mouse') {
        try {
          $sip = $target.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern)
          $sip.ScrollIntoView()
          Start-Sleep -Milliseconds 250
          $r2 = $target.Current.BoundingRectangle
          if (-not [double]::IsNaN($r2.Left) -and -not [double]::IsNaN($r2.Top) -and $r2.Width -gt 0) {
            $rect = $r2
          }
        } catch {}
        $cx = [int]($rect.Left + ($rect.Width / 2))
        $cy = [int]($rect.Top + ($rect.Height / 2))
        $clickRes = [WinUiCaptureP3]::ClickChildAtScreenPoint($hwnd, $cx, $cy)
        $stepLogs += "click=$clickRes"
      } else {
        $invoke = $target.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $invoke.Invoke()
      }
      if ($st.expectButton) {
        $foundExpected = $false
        for ($wAttempt = 0; $wAttempt -lt 20; $wAttempt++) {
          $btnsAfter = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
          foreach ($ba in $btnsAfter) {
            $baName = $ba.Current.Name
            if ($baName -and ($baName -eq $st.expectButton -or $baName.Contains($st.expectButton))) {
              $foundExpected = $true
              break
            }
          }
          if ($foundExpected) { break }
          Start-Sleep -Milliseconds 150
        }
        if (-not $foundExpected) {
          throw "Expected UIA button '$($st.expectButton)' after '$($target.Current.Name)' (logs=$($stepLogs -join ';'))"
        }
      }
      Start-Sleep -Milliseconds 700
    }
    $r = New-Object RECT
    [WinUiCaptureP3]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    $w = [Math]::Max(1, $r.Right - $r.Left)
    $h = [Math]::Max(1, $r.Bottom - $r.Top)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [WinUiCaptureP3]::PrintWindow($hwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if (-not $ok) {
      $g.CopyFromScreen($r.Left, $r.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
    }
    $g.Dispose()
    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    [PSCustomObject]@{ width = $w; height = $h; ok = $ok; stepLogs = $stepLogs } | ConvertTo-Json -Compress
  `;
  const encodedPs = Buffer.from(psScript, 'utf16le').toString('base64');
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodedPs],
    { windowsHide: true, timeout: 30000 },
  );
  const info = JSON.parse(stdout.trim());
  console.log('[UIA capture]', path.basename(outPath), JSON.stringify(info));
  return info.width > 100 && info.height > 100 && fs.existsSync(outPath);
}

test('Rust Settings & Themes, AI Usage Dashboard, DPAPI Password Manager/Autofill & Editable Personalities', async (t) => {
  assert.ok(fs.existsSync(BROWSER_BIN), `Missing ${BROWSER_BIN}`);
  assert.ok(fs.existsSync(CLI_BIN), `Missing ${CLI_BIN}`);
  assert.ok(fs.existsSync(MCP_BIN), `Missing ${MCP_BIN}`);

  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const sitePort = siteServer.address().port;
  const siteBaseUrl = `http://127.0.0.1:${sitePort}`;

  const mockOpenAi = createMockOpenAiServer();
  const mockOpenAiPort = await mockOpenAi.start();

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-p3-'));
  const cliSpyScript = path.join(dataDir, 'p3-cli-spy.mjs');
  const cliSpyLog = path.join(dataDir, 'p3-cli-stdin.txt');
  fs.writeFileSync(
    cliSpyScript,
    `
import fs from 'node:fs';
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (c) => { input += c; });
process.stdin.on('end', () => {
  fs.writeFileSync(${JSON.stringify(cliSpyLog)}, input, 'utf8');
  const hasEditedFrag = input.includes('EDITED_PRESET_P3_MARKER');
  const hasDefaultFrag = input.includes('crisp, factual bullet points');
  process.stdout.write('CLI_SPY_P3: edited=' + hasEditedFrag + ' default=' + hasDefaultFrag + '\\n');
});
`,
    'utf8',
  );

  let browser = null;
  let mcp = null;
  let workProfile = null;
  let targetImportProfile = null;
  let personalLoginId = null;

  t.after(async () => {
    if (mcp) await mcp.close();
    if (browser) await browser.stop();
    await mockOpenAi.close();
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(dataDir);
  });

  browser = await launchRustBrowser({ dataDir, headless: true });
  mcp = await createMcpClient({
    dataDir,
    port: browser.port,
    token: browser.adminToken,
  });

  const workRes = await callControl(browser.port, browser.adminToken, 'POST', '/profiles', {
    name: 'Work',
  });
  assert.equal(workRes.ok, true);
  workProfile = workRes.data;

  const targetProfRes = await callControl(browser.port, browser.adminToken, 'POST', '/profiles', {
    name: 'VaultTarget',
  });
  assert.equal(targetProfRes.ok, true);
  targetImportProfile = targetProfRes.data;

  await t.test('MCP exposes 36 tools and omits raw reveal_password/export_passwords', async () => {
    const toolsList = await mcp.client.listTools();
    const names = toolsList.tools.map((x) => x.name);
    assert.equal(
      names.length,
      36,
      `Expected 36 MCP tools, got ${names.length}: ${names.join(', ')}`,
    );
    for (const required of [
      'get_settings',
      'update_settings',
      'get_ai_usage',
      'generate_password',
      'reset_personality_preset',
      'export_agent_skill',
    ]) {
      assert.ok(names.includes(required), `Missing Wave P2/E2 MCP tool: ${required}`);
    }
    assert.equal(names.includes('reveal_password'), false);
    assert.equal(names.includes('export_passwords'), false);
  });

  await t.test('Settings & Themes: HTTP, CLI, MCP updates, disk persistence, and reset', async () => {
    const initial = await callControl(browser.port, browser.adminToken, 'GET', '/settings');
    assert.equal(initial.ok, true);
    assert.equal(initial.data.themeId, 'ignis_fatuus');
    assert.equal(initial.data.colorMode, 'dark');
    assert.equal(initial.data.density, 'comfortable');
    assert.equal(initial.data.drawerWidth, 390);
    assert.equal(initial.data.searchEngine, 'duckduckgo');

    const lightUpd = await callControl(browser.port, browser.adminToken, 'POST', '/settings', {
      themeId: 'fen_mist',
      colorMode: 'light',
      drawerWidth: 440,
      searchEngine: 'brave',
    });
    assert.equal(lightUpd.ok, true);
    assert.equal(lightUpd.data.themeId, 'fen_mist');
    assert.equal(lightUpd.data.colorMode, 'light');
    assert.equal(lightUpd.data.drawerWidth, 440);
    assert.equal(lightUpd.data.searchEngine, 'brave');

    const cliSet = await runCli(
      ['settings', 'set', '--theme', 'foxfire_glade', '--color-mode', 'system', '--density', 'compact', '--drawer-width', '460', '--search-engine', 'google'],
      { dataDir, port: browser.port },
    );
    assert.equal(cliSet.data.themeId, 'foxfire_glade');
    assert.equal(cliSet.data.colorMode, 'system');
    assert.equal(cliSet.data.density, 'compact');
    assert.equal(cliSet.data.drawerWidth, 460);
    assert.equal(cliSet.data.searchEngine, 'google');

    const cliColorLight = await runCli(
      ['settings', 'set', '--color-mode', 'light'],
      { dataDir, port: browser.port },
    );
    assert.equal(cliColorLight.data.colorMode, 'light');

    const mcpUpd = await callMcpTool(mcp.client, 'update_settings', {
      themeId: 'ignis_fatuus',
      colorMode: 'dark',
      accentColor: '#38bdf8',
      searchEngine: 'kagi',
    });
    assert.equal(mcpUpd.data.themeId, 'ignis_fatuus');
    assert.equal(mcpUpd.data.colorMode, 'dark');
    assert.equal(mcpUpd.data.accentColor, '#38bdf8');
    assert.equal(mcpUpd.data.searchEngine, 'kagi');

    const cliGet = await runCli(['settings', 'get'], { dataDir, port: browser.port });
    assert.equal(cliGet.data.themeId, 'ignis_fatuus');
    assert.equal(cliGet.data.colorMode, 'dark');
    assert.equal(cliGet.data.drawerWidth, 460);
    assert.equal(cliGet.data.searchEngine, 'kagi');

    const mcpGet = await callMcpTool(mcp.client, 'get_settings');
    assert.equal(mcpGet.data.searchEngine, 'kagi');

    const settingsFile = path.join(dataDir, 'settings.json');
    assert.ok(fs.existsSync(settingsFile), 'Expected settings.json on disk');
    const diskJson = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
    assert.equal(diskJson.settings.searchEngine, 'kagi');

    const resetHttp = await callControl(browser.port, browser.adminToken, 'POST', '/settings/reset', {});
    assert.equal(resetHttp.ok, true);
    assert.equal(resetHttp.data.themeId, 'ignis_fatuus');
    assert.equal(resetHttp.data.colorMode, 'dark');
    assert.equal(resetHttp.data.drawerWidth, 390);
    assert.equal(resetHttp.data.searchEngine, 'duckduckgo');

    const cliSet2 = await runCli(
      ['settings', 'set', '--theme', 'peat_ember'],
      { dataDir, port: browser.port },
    );
    assert.equal(cliSet2.data.themeId, 'peat_ember');
    const cliReset = await runCli(['settings', 'reset'], { dataDir, port: browser.port });
    assert.equal(cliReset.data.themeId, 'ignis_fatuus');
    assert.equal(cliReset.data.colorMode, 'dark');

    // defaultAiProviderId & defaultAiModel persistence across HTTP, CLI, MCP, settings.json, and reset
    const aiDefHttp = await callControl(browser.port, browser.adminToken, 'POST', '/settings', {
      defaultAiProviderId: 'cli_codex',
      defaultAiModel: 'gpt-6.2-astra',
    });
    assert.equal(aiDefHttp.ok, true);
    assert.equal(aiDefHttp.data.defaultAiProviderId, 'cli_codex');
    assert.equal(aiDefHttp.data.defaultAiModel, 'gpt-6.2-astra');

    const aiDefCli = await runCli(
      ['settings', 'set', '--default-ai-provider', 'cli_claude', '--default-ai-model', 'claude-sonnet-5-5'],
      { dataDir, port: browser.port },
    );
    assert.equal(aiDefCli.data.defaultAiProviderId, 'cli_claude');
    assert.equal(aiDefCli.data.defaultAiModel, 'claude-sonnet-5-5');

    const aiDefMcp = await callMcpTool(mcp.client, 'update_settings', {
      defaultAiProviderId: 'cli_antigravity',
      defaultAiModel: 'gemini-4-hydrogen-high',
    });
    assert.equal(aiDefMcp.data.defaultAiProviderId, 'cli_antigravity');
    assert.equal(aiDefMcp.data.defaultAiModel, 'gemini-4-hydrogen-high');

    const diskAfterAiDef = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
    assert.equal(diskAfterAiDef.settings.defaultAiProviderId, 'cli_antigravity');
    assert.equal(diskAfterAiDef.settings.defaultAiModel, 'gemini-4-hydrogen-high');

    const resetAiDef = await callControl(browser.port, browser.adminToken, 'POST', '/settings/reset', {});
    assert.equal(resetAiDef.ok, true);
    assert.equal(resetAiDef.data.defaultAiProviderId ?? null, null);
    assert.equal(resetAiDef.data.defaultAiModel ?? null, null);
  });

  await t.test('AI Auto-Connect (/ai/connect & ai connect) discovers 11 providers, live models, and zero outdated defaults', async () => {
    const outdatedModels = ['gemini-2.5-pro', 'gpt-5.3-codex', 'claude-sonnet-4-5', 'gpt-4.1-mini'];
    const connectHttp = await callControl(browser.port, browser.adminToken, 'POST', '/ai/connect', {});
    assert.equal(connectHttp.ok, true);
    assert.equal(connectHttp.data.length, 11, `Expected 11 built-in/CLI/subscription providers, got ${connectHttp.data.length}`);

    const connectCli = await runCli(['ai', 'connect'], { dataDir, port: browser.port });
    assert.equal(connectCli.ok, true);
    assert.equal(connectCli.data.length, 11);

    for (const p of connectCli.data) {
      assert.ok(p.connectionStatus, `Provider ${p.id} missing connectionStatus`);
      assert.equal(
        outdatedModels.includes(p.model),
        false,
        `Provider ${p.id} still uses outdated default model: ${p.model}`,
      );
      if (p.detected && (p.id === 'cli_codex' || p.id === 'cli_antigravity' || p.id === 'cli_claude')) {
        assert.ok(
          Array.isArray(p.availableModels) && p.availableModels.length > 0,
          `Detected CLI provider ${p.id} should populate availableModels`,
        );
      }
    }
  });

  await t.test('AI Usage Tracking across local_demo, cli_custom, and mock OpenAI + reset', async () => {
    const cliProvRes = await callControl(browser.port, browser.adminToken, 'POST', '/ai/providers', {
      id: 'p3_cli_spy',
      name: 'P3 CLI Spy',
      provider: 'cli_custom',
      endpoint: '',
      model: 'spy-cli-v1',
      isLocal: true,
      enabled: true,
      authMode: 'desktop_cli',
      cliCommand: process.execPath,
      cliArgs: [cliSpyScript],
    });
    assert.equal(cliProvRes.ok, true, `cliProvRes failed: ${JSON.stringify(cliProvRes)}`);

    const openAiRes = await callControl(browser.port, browser.adminToken, 'POST', '/ai/providers', {
      id: 'p3_openai_mock',
      name: 'P3 OpenAI Mock',
      provider: 'local_openai_compat',
      endpoint: `http://127.0.0.1:${mockOpenAiPort}/v1`,
      model: 'gpt-4o-mini',
      apiKey: 'sk-p3-usage-secret-999',
      isLocal: true,
      enabled: true,
    });
    assert.equal(openAiRes.ok, true, `openAiRes failed: ${JSON.stringify(openAiRes)}`);

    // 1) Sidebar chat on local_demo
    const chatLocal = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      '/ai/chat',
      {
        profileId: 'prof_personal',
        providerId: 'local_demo',
        messages: [{ role: 'user', content: 'Summarize page telemetry' }],
        contextScope: 'none',
      },
      'prof_personal',
    );
    assert.equal(chatLocal.ok, true, `chatLocal failed: ${JSON.stringify(chatLocal)}`);

    // 2) Sidebar chat on mock OpenAI (measured prompt/completion tokens)
    const chatOpenAi = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      '/ai/chat',
      {
        profileId: 'prof_personal',
        providerId: 'p3_openai_mock',
        messages: [{ role: 'user', content: 'Check token accounting' }],
        contextScope: 'none',
      },
      'prof_personal',
    );
    assert.equal(chatOpenAi.ok, true, `chatOpenAi failed: ${JSON.stringify(chatOpenAi)}`);

    // 3) Bot run on cli_custom
    const botCli = (
      await callControl(browser.port, browser.adminToken, 'POST', '/bots', {
        name: 'Usage CLI Bot',
        role: 'worker',
        systemPrompt: 'Summarize usage concisely.',
        providerId: 'p3_cli_spy',
        profileId: 'prof_personal',
        personalityId: 'pers_concise_analyst',
        skillIds: ['skill_page_summarizer'],
        toolIds: ['tool_read_page'],
        maxSteps: 1,
      })
    ).data;
    const botRun = await callControl(browser.port, browser.adminToken, 'POST', `/bots/${botCli.id}/run`, {
      prompt: 'Run spy usage check',
      maxSteps: 1,
    });
    assert.equal(botRun.ok, true);
    assert.equal(botRun.data.status, 'completed');

    const usageHttp = await callControl(browser.port, browser.adminToken, 'GET', '/ai/usage');
    assert.equal(usageHttp.ok, true);
    assert.ok(usageHttp.data.totalRequests >= 3, `Expected >=3 requests, got ${usageHttp.data.totalRequests}`);
    assert.ok(usageHttp.data.totalTokens > 0);
    assert.ok(
      usageHttp.data.daily.length >= 1 && usageHttp.data.daily.length <= 14,
      `Expected 1..14 daily buckets within 14-day window, got ${usageHttp.data.daily.length}`,
    );
    const todayBucket = usageHttp.data.daily[usageHttp.data.daily.length - 1];
    assert.ok(todayBucket.requests >= 3);
    assert.ok(todayBucket.totalTokens > 0);
    assert.ok(usageHttp.data.models.length >= 3, `Expected >=3 tracked models, got ${usageHttp.data.models.length}`);

    const openAiModel = usageHttp.data.models.find((m) => m.providerId === 'p3_openai_mock');
    assert.ok(openAiModel, 'Expected mock OpenAI model in usage summary');
    assert.equal(openAiModel.promptTokens, 42);
    assert.equal(openAiModel.completionTokens, 18);
    assert.equal(openAiModel.totalTokens, 60);
    assert.equal(openAiModel.estimatedTokensOnly, false);
    assert.ok(openAiModel.sources.sidebar >= 1);

    const cliModel = usageHttp.data.models.find((m) => m.providerId === 'p3_cli_spy');
    assert.ok(cliModel, 'Expected CLI spy model in usage summary');
    assert.ok(cliModel.sources.bots >= 1);

    assert.ok(Array.isArray(usageHttp.data.providerQuotas), 'Expected providerQuotas array on /ai/usage');
    for (const q of usageHttp.data.providerQuotas) {
      assert.ok(q.providerId && q.providerName && q.groupLabel && q.source && q.status);
      assert.ok(Array.isArray(q.windows));
      for (const w of q.windows) {
        assert.ok(w.label);
        if (w.remainingPercent !== undefined) {
          assert.ok(w.remainingPercent >= 0 && w.remainingPercent <= 100);
        }
        if (w.usedPercent !== undefined) {
          assert.ok(w.usedPercent >= 0 && w.usedPercent <= 100);
        }
        if (w.resetText !== undefined) {
          assert.equal(typeof w.resetText, 'string');
        }
      }
    }

    const usageCli = await runCli(['ai', 'usage'], { dataDir, port: browser.port });
    assert.ok(usageCli.data.totalRequests >= 3);
    assert.ok(Array.isArray(usageCli.data.providerQuotas));
    const usageMcp = await callMcpTool(mcp.client, 'get_ai_usage');
    assert.ok(usageMcp.data.totalRequests >= 3);
    assert.ok(Array.isArray(usageMcp.data.providerQuotas));

    const resetHttp = await callControl(browser.port, browser.adminToken, 'POST', '/ai/usage/reset', {});
    assert.equal(resetHttp.ok, true);
    assert.equal(resetHttp.data.totalRequests, 0);
    assert.equal(resetHttp.data.models.length, 0);
  });

  await t.test('Password Manager: DPAPI zero-plaintext storage, profile isolation, reveal + audit redaction, and /login autofill', async () => {
    const personalPw = 'PersonalVaultPass!2026#XYZ';
    const workPw = 'WorkVaultPass!2026#ABC';

    const addPersonal = await callControl(browser.port, browser.adminToken, 'POST', '/passwords', {
      profileId: 'prof_personal',
      siteName: 'Test Site Personal',
      url: `${siteBaseUrl}/login`,
      username: 'alice@personal.test',
      password: personalPw,
      notes: 'Personal login entry',
      tags: ['personal', 'test'],
      favorite: true,
    });
    assert.equal(addPersonal.ok, true);
    personalLoginId = addPersonal.data.id;
    assert.equal(addPersonal.data.profileId, 'prof_personal');
    assert.equal('password' in addPersonal.data, false);

    const addWork = await runCli(
      [
        'password',
        'add',
        '--profile',
        workProfile.id,
        '--site',
        'Test Site Work',
        '--url',
        `${siteBaseUrl}/login`,
        '--username',
        'bob@work.test',
        '--password',
        workPw,
        '--notes',
        'Work login entry',
      ],
      { dataDir, port: browser.port },
    );
    assert.equal(addWork.data.profileId, workProfile.id);

    // Profile isolation
    const listPersonal = await callControl(
      browser.port,
      browser.adminToken,
      'GET',
      '/passwords?profileId=prof_personal',
    );
    assert.ok(listPersonal.data.every((e) => e.profileId === 'prof_personal'));
    assert.ok(listPersonal.data.some((e) => e.username === 'alice@personal.test'));

    const listWorkCli = await runCli(
      ['password', 'list', '--profile', workProfile.id],
      { dataDir, port: browser.port },
    );
    assert.ok(listWorkCli.data.every((e) => e.profileId === workProfile.id));
    assert.ok(listWorkCli.data.some((e) => e.username === 'bob@work.test'));

    // Zero plaintext secrets on disk (passwords-meta.json & credentials.enc.json)
    const metaRaw = fs.readFileSync(path.join(dataDir, 'passwords-meta.json'), 'utf8');
    assert.equal(metaRaw.includes(personalPw), false, 'Plaintext personal password leaked to passwords-meta.json');
    assert.equal(metaRaw.includes(workPw), false, 'Plaintext work password leaked to passwords-meta.json');

    const credRaw = fs.readFileSync(path.join(dataDir, 'credentials.enc.json'), 'utf8');
    assert.equal(credRaw.includes(personalPw), false, 'Plaintext personal password leaked to credentials.enc.json');
    assert.equal(credRaw.includes(workPw), false, 'Plaintext work password leaked to credentials.enc.json');

    // Reveal via HTTP and CLI + audit redaction
    const revealHttp = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      `/passwords/${personalLoginId}/reveal`,
      {},
    );
    assert.equal(revealHttp.ok, true);
    assert.equal(revealHttp.data.password, personalPw);

    const revealCli = await runCli(
      ['password', 'reveal', '--id', addWork.data.id],
      { dataDir, port: browser.port },
    );
    assert.equal(revealCli.data.password, workPw);

    const logsRes = await callControl(browser.port, browser.adminToken, 'GET', '/logs?action=vault:reveal');
    assert.equal(logsRes.ok, true);
    assert.ok(logsRes.data.length >= 2);
    const logsText = JSON.stringify(logsRes.data);
    assert.equal(logsText.includes(personalPw), false);
    assert.equal(logsText.includes(workPw), false);

    // Navigate Personal tab to /login and autofill (HTTP fill then CLI fill + submit -> /dashboard)
    await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      '/navigate',
      { profileId: 'prof_personal', url: `${siteBaseUrl}/login` },
      'prof_personal',
    );
    await sleep(600);

    // Cross-profile autofill must be denied
    const crossDenied = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      `/passwords/${personalLoginId}/autofill`,
      { profileId: workProfile.id },
      workProfile.id,
    );
    assert.equal(crossDenied.ok, false);
    assert.equal(crossDenied.error.code, 'PROFILE_ACCESS_DENIED');

    // Valid autofill without submit first
    const autofillHttp = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      `/passwords/${personalLoginId}/autofill`,
      { profileId: 'prof_personal', submit: false },
      'prof_personal',
    );
    assert.equal(autofillHttp.ok, true);
    assert.equal(autofillHttp.data.filledUsername, true);
    assert.equal(autofillHttp.data.filledPassword, true);
    assert.equal(autofillHttp.data.submitted, false);

    // CLI autofill with --submit logs into test-site /dashboard (requires valid email & password in DOM)
    const autofillCli = await runCli(
      ['password', 'autofill', '--id', personalLoginId, '--profile', 'prof_personal', '--submit'],
      { dataDir, port: browser.port },
    );
    assert.equal(autofillCli.data.filledUsername, true);
    assert.equal(autofillCli.data.filledPassword, true);
    assert.equal(autofillCli.data.submitted, true);
    await sleep(800);

    const pageAfter = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      '/page/read',
      { profileId: 'prof_personal' },
      'prof_personal',
    );
    assert.equal(pageAfter.ok, true);
    assert.match(pageAfter.data.url, /\/dashboard/);
    assert.match(pageAfter.data.content.framedText, /alice@personal\.test/);
  });

  await t.test('Password Generator (random & passphrase) via HTTP, CLI, and MCP', async () => {
    const genRandHttp = await callControl(browser.port, browser.adminToken, 'POST', '/passwords/generate', {
      mode: 'random',
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    assert.equal(genRandHttp.ok, true);
    assert.equal(genRandHttp.data.password.length, 24);
    assert.ok(genRandHttp.data.entropyBits > 0);
    assert.ok(['good', 'strong'].includes(genRandHttp.data.strength));

    const genPhraseCli = await runCli(
      ['password', 'generate', '--mode', 'passphrase', '--word-count', '5', '--separator', '.'],
      { dataDir, port: browser.port },
    );
    assert.equal(genPhraseCli.data.password.split('.').length, 5);
    assert.ok(genPhraseCli.data.entropyBits > 0);

    const genMcp = await callMcpTool(mcp.client, 'generate_password', {
      mode: 'passphrase',
      wordCount: 4,
      separator: '-',
      includeNumber: true,
    });
    assert.ok(genMcp.data.password.includes('-'));
    assert.ok(genMcp.data.entropyBits > 0);
  });

  await t.test('Password Import / Export (CSV dedupe, JSON, and DPAPI encrypted_json round-trip)', async () => {
    const csvPath = path.join(dataDir, 'chrome-import.csv');
    const csvContent = [
      'name,url,username,password,note',
      `Imported App,${siteBaseUrl}/login,carol@work.test,CarolCsvPass!889,Imported from Chrome CSV`,
      `Second App,https://example.org/signin,dave@work.test,DaveCsvPass!774,Second CSV login`,
    ].join('\n');
    fs.writeFileSync(csvPath, csvContent, 'utf8');

    const imp1 = await runCli(
      ['password', 'import', '--profile', workProfile.id, '--format', 'csv', '--file', csvPath],
      { dataDir, port: browser.port },
    );
    assert.equal(imp1.data.imported, 2);
    assert.equal(imp1.data.skipped, 0);

    // Dedupe check on second import
    const imp2 = await callControl(browser.port, browser.adminToken, 'POST', '/passwords/import', {
      profileId: workProfile.id,
      format: 'csv',
      content: csvContent,
    });
    assert.equal(imp2.ok, true);
    assert.equal(imp2.data.imported, 0);
    assert.equal(imp2.data.skipped, 2);

    // Export CSV & JSON
    const expCsv = await callControl(browser.port, browser.adminToken, 'POST', '/passwords/export', {
      profileId: workProfile.id,
      format: 'csv',
    });
    assert.equal(expCsv.ok, true);
    assert.match(expCsv.data.content, /carol@work\.test/);
    assert.match(expCsv.data.content, /CarolCsvPass!889/);

    const expJson = await callControl(browser.port, browser.adminToken, 'POST', '/passwords/export', {
      profileId: workProfile.id,
      format: 'json',
    });
    assert.equal(expJson.ok, true);
    const parsedExport = JSON.parse(expJson.data.content);
    assert.ok(Array.isArray(parsedExport.entries) && parsedExport.entries.length >= 3);

    // Export DPAPI Encrypted Backup & verify zero plaintext inside envelope
    const encFile = path.join(dataDir, 'vault-backup.enc.json');
    const expEncCli = await runCli(
      [
        'password',
        'export',
        '--profile',
        workProfile.id,
        '--format',
        'encrypted_json',
        '--out',
        encFile,
      ],
      { dataDir, port: browser.port },
    );
    assert.equal(expEncCli.data.encrypted, true);
    const encRaw = fs.readFileSync(encFile, 'utf8');
    const encEnvelope = JSON.parse(encRaw);
    assert.equal(encEnvelope.format, 'ai_browser_dpapi_vault_v1');
    assert.equal(encEnvelope.encrypted, true);
    assert.equal(encRaw.includes('CarolCsvPass!889'), false, 'Plaintext leaked in DPAPI backup');

    // Re-import DPAPI encrypted_json into fresh profile VaultTarget
    const reimp = await callControl(browser.port, browser.adminToken, 'POST', '/passwords/import', {
      profileId: targetImportProfile.id,
      format: 'encrypted_json',
      content: encRaw,
    });
    assert.equal(reimp.ok, true);
    assert.ok(reimp.data.imported >= 3, `Expected >=3 entries re-imported, got ${reimp.data.imported}`);

    const targetEntries = await callControl(
      browser.port,
      browser.adminToken,
      'GET',
      `/passwords?profileId=${targetImportProfile.id}`,
    );
    assert.ok(targetEntries.data.some((e) => e.username === 'carol@work.test'));
  });

  await t.test('8 Editable Preset Personalities: edit in place, verify bot prompt applies, and reset to factory default', async () => {
    const expectedIds = [
      'pers_concise_analyst',
      'pers_thorough_researcher',
      'pers_cautious_operator',
      'pers_executive_briefer',
      'pers_creative_strategist',
      'pers_friendly_assistant',
      'pers_strict_qa_verifier',
      'pers_code_architect',
    ];
    const persList = await callControl(browser.port, browser.adminToken, 'GET', '/personalities');
    assert.equal(persList.ok, true);
    for (const pid of expectedIds) {
      assert.ok(
        persList.data.some((p) => p.id === pid && p.builtIn === true),
        `Missing built-in personality preset: ${pid}`,
      );
    }

    // Edit pers_concise_analyst in place
    const edited = await callControl(browser.port, browser.adminToken, 'POST', '/personalities', {
      id: 'pers_concise_analyst',
      name: 'Concise Analyst (Custom P3)',
      tone: 'ultra-direct and forensic',
      communicationStyle: 'one-line JSON metrics',
      decisionStyle: 'strict zero-guesswork',
      traits: ['forensic', 'direct'],
      systemPromptFragment: 'Always include EDITED_PRESET_P3_MARKER in analysis.',
    });
    assert.equal(edited.ok, true);
    assert.equal(edited.data.id, 'pers_concise_analyst');
    assert.match(edited.data.systemPromptFragment, /EDITED_PRESET_P3_MARKER/);

    // Run bot using pers_concise_analyst and verify edited prompt applies on stdin
    const presetBot = (
      await callControl(browser.port, browser.adminToken, 'POST', '/bots', {
        name: 'Preset Check Bot',
        role: 'worker',
        systemPrompt: 'Verify active personality prompt.',
        providerId: 'p3_cli_spy',
        profileId: 'prof_personal',
        personalityId: 'pers_concise_analyst',
        skillIds: ['skill_page_summarizer'],
        toolIds: ['tool_read_page'],
        maxSteps: 1,
      })
    ).data;

    const runEdited = await callControl(browser.port, browser.adminToken, 'POST', `/bots/${presetBot.id}/run`, {
      prompt: 'Check edited preset',
      maxSteps: 1,
    });
    assert.equal(runEdited.ok, true);
    assert.match(runEdited.data.output, /CLI_SPY_P3: edited=true default=false/);
    assert.equal(runEdited.data.appliedPersonality, 'Concise Analyst (Custom P3)');

    // Reset via HTTP
    const resetHttp = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      '/personalities/pers_concise_analyst/reset',
      {},
    );
    assert.equal(resetHttp.ok, true);
    assert.equal(resetHttp.data.name, 'Concise Analyst');
    assert.match(resetHttp.data.systemPromptFragment, /crisp, factual bullet points/);

    // Edit again and reset via MCP reset_personality_preset + run bot to confirm restored default
    await callControl(browser.port, browser.adminToken, 'POST', '/personalities', {
      id: 'pers_concise_analyst',
      name: 'Concise Analyst (Before MCP Reset)',
      tone: 'temporary',
      communicationStyle: 'temporary',
      decisionStyle: 'temporary',
      traits: ['temp'],
      systemPromptFragment: 'EDITED_PRESET_P3_MARKER',
    });
    const resetMcp = await callMcpTool(mcp.client, 'reset_personality_preset', {
      id: 'pers_concise_analyst',
    });
    assert.equal(resetMcp.data.name, 'Concise Analyst');

    const runRestored = await callControl(browser.port, browser.adminToken, 'POST', `/bots/${presetBot.id}/run`, {
      prompt: 'Check restored preset',
      maxSteps: 1,
    });
    assert.equal(runRestored.ok, true);
    assert.match(runRestored.data.output, /CLI_SPY_P3: edited=false default=true/);
    assert.equal(runRestored.data.appliedPersonality, 'Concise Analyst');
  });

  await t.test('Headed UI screenshots: Settings (arctic_light), AI Usage, Password Vault, and Personas', async () => {
    const headedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-p3-ui-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: headedDir, headless: false });
      await callControl(
        headed.port,
        headed.adminToken,
        'POST',
        '/navigate',
        { profileId: 'prof_personal', url: `${siteBaseUrl}/` },
        'prof_personal',
      );

      // Seed AI Usage across local_demo + mock OpenAI + cli_custom
      await callControl(headed.port, headed.adminToken, 'POST', '/ai/providers', {
        id: 'ui_openai_mock',
        name: 'OpenAI Mock',
        provider: 'local_openai_compat',
        endpoint: `http://127.0.0.1:${mockOpenAiPort}/v1`,
        model: 'gpt-4o-mini',
        apiKey: 'sk-ui-demo-key',
        isLocal: true,
        enabled: true,
      });
      await callControl(headed.port, headed.adminToken, 'POST', '/ai/providers', {
        id: 'ui_cli_spy',
        name: 'Desktop Spy CLI',
        provider: 'cli_custom',
        endpoint: '',
        model: 'spy-cli-v1',
        isLocal: true,
        enabled: true,
        authMode: 'desktop_cli',
        cliCommand: process.execPath,
        cliArgs: [cliSpyScript],
      });
      await callControl(
        headed.port,
        headed.adminToken,
        'POST',
        '/ai/chat',
        {
          profileId: 'prof_personal',
          providerId: 'local_demo',
          messages: [{ role: 'user', content: 'Hello local demo' }],
          contextScope: 'none',
        },
        'prof_personal',
      );
      await callControl(
        headed.port,
        headed.adminToken,
        'POST',
        '/ai/chat',
        {
          profileId: 'prof_personal',
          providerId: 'ui_openai_mock',
          messages: [{ role: 'user', content: 'Show token bar' }],
          contextScope: 'none',
        },
        'prof_personal',
      );
      const uiBot = (
        await callControl(headed.port, headed.adminToken, 'POST', '/bots', {
          name: 'UI Usage Bot',
          role: 'worker',
          systemPrompt: 'Summarize telemetry.',
          providerId: 'ui_cli_spy',
          profileId: 'prof_personal',
          personalityId: 'pers_code_architect',
          skillIds: ['skill_web_research'],
          toolIds: ['tool_read_page'],
          maxSteps: 1,
        })
      ).data;
      await callControl(headed.port, headed.adminToken, 'POST', `/bots/${uiBot.id}/run`, {
        prompt: 'Usage check',
        maxSteps: 1,
      });

      // Seed Password Vault entries
      await callControl(headed.port, headed.adminToken, 'POST', '/passwords', {
        profileId: 'prof_personal',
        siteName: 'Test Site Portal',
        url: `${siteBaseUrl}/login`,
        username: 'alice@personal.test',
        password: 'UiVaultStrong!2026#99',
        notes: 'Primary personal account',
        tags: ['personal', 'sso'],
        favorite: true,
      });
      await callControl(headed.port, headed.adminToken, 'POST', '/passwords', {
        profileId: 'prof_personal',
        siteName: 'GitHub Enterprise',
        url: 'https://github.com/login',
        username: 'alice-dev',
        password: 'DevStrongPassword!900',
        tags: ['code'],
      });

      const settingsLightShot = path.join(ARTIFACT_DIR, 'chrome-rust-settings-light.png');
      const aiUsageShot = path.join(ARTIFACT_DIR, 'chrome-rust-ai-usage.png');
      const passwordsShot = path.join(ARTIFACT_DIR, 'chrome-rust-passwords.png');
      const personasShot = path.join(ARTIFACT_DIR, 'chrome-rust-personas-edit.png');

      // 1) Settings -> Appearance -> Fen Mist + Light mode
      const okSettings = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { contains: 'Settings', expectButton: 'Fen Mist' },
          { name: 'Light', action: 'mouse' },
          { name: 'Fen Mist', action: 'mouse' },
        ],
        settingsLightShot,
      );
      assert.ok(okSettings, 'Expected chrome-rust-settings-light.png');
      const settingsAfter = await callControl(headed.port, headed.adminToken, 'GET', '/settings');
      assert.equal(settingsAfter.data.themeId, 'fen_mist', 'Expected UI click to persist fen_mist theme');
      assert.equal(settingsAfter.data.colorMode, 'light', 'Expected UI click to persist light colorMode');

      // 2) Switch back to Ignis Fatuus + Dark mode in UI, then AI Assistant -> Usage sub-tab
      const okUsage = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Dark', action: 'mouse' },
          { name: 'Ignis Fatuus', action: 'mouse' },
          { name: 'AI Assistant', expectButton: 'Usage' },
          { name: 'Usage', action: 'mouse', expectButton: 'Reset Usage' },
        ],
        aiUsageShot,
      );
      assert.ok(okUsage, 'Expected chrome-rust-ai-usage.png');

      // 3) Vault drawer -> Logins
      const okVault = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [{ contains: 'Vault', expectButton: 'Filter' }],
        passwordsShot,
      );
      assert.ok(okVault, 'Expected chrome-rust-passwords.png');

      // 4) Bots drawer -> Personas sub-tab
      const okPersonas = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Bots', expectButton: 'Personas' },
          { name: 'Personas', minY: 110, action: 'mouse', expectButton: 'Reset Preset' },
        ],
        personasShot,
      );
      assert.ok(okPersonas, 'Expected chrome-rust-personas-edit.png');
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(headedDir);
    }
  });

  await t.test('Wave M Headed UI screenshots: Startup Auto-Connect Live Models & Live Quotas Donut Rings', async () => {
    const waveMDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-m3-ui-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: waveMDir, headless: false });
      // Wait for background startup auto_connect_ai_on_startup to populate live models & connectionStatus
      await sleep(3200);

      const autoConnectShot = path.join(WAVE_M_ARTIFACT_DIR, 'wisp-ai-autoconnect-models.png');
      const realUsageShot = path.join(WAVE_M_ARTIFACT_DIR, 'wisp-ai-real-usage.png');

      // 1) Open AI Assistant -> Chat showing auto-connected CLI + Connected badge + live 2026 model selector
      const okAuto = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [{ name: 'AI Assistant', expectButton: 'Usage' }],
        autoConnectShot,
      );
      assert.ok(okAuto, `Expected ${autoConnectShot}`);

      // 2) Switch to AI Assistant -> Usage showing Live Quotas & Usage donut rings + Resets in countdown + measured tokens
      const okUsage = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [{ name: 'Usage', action: 'mouse', expectButton: 'Reset Usage' }],
        realUsageShot,
      );
      assert.ok(okUsage, `Expected ${realUsageShot}`);
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(waveMDir);
    }
  });
});
