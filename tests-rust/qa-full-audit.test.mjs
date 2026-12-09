import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { createTestSiteServer } from '../test-site/server.mjs';
import { createVpnTestProxy } from '../scripts/test-vpn-proxy.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const RUST_TARGET_DEBUG = path.join(PROJECT_ROOT, 'rust', 'target', 'debug');
const BROWSER_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser.exe');
const CLI_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser-cli.exe');
const MCP_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser-mcp.exe');

const ARTIFACT_DIR =
  process.env.WISP_TEST_ARTIFACTS_DIR || path.join(os.tmpdir(), 'wisp-test-artifacts');

const EXPECTED_7_WISP_THEMES = [
  'ignis_fatuus',
  'lantern_marsh',
  'foxfire_glade',
  'kitsunebi_violet',
  'fen_mist',
  'peat_ember',
  'beacon_contrast',
];

const EXPECTED_16_SKILL_IDS = [
  'skill_web_research',
  'skill_page_summarizer',
  'skill_price_monitor',
  'skill_form_operator',
  'skill_security_auditor',
  'skill_shopping',
  'skill_design',
  'skill_video_editing',
  'skill_video_publication',
  'skill_coding',
  'skill_qa',
  'skill_idea_generator',
  'skill_automation',
  'skill_marketing',
  'skill_data_analysis',
  'skill_content_writing',
];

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
      await sleep(150);
    }
  }
}

async function waitForControlInfo(dataDir, childProc, logs, timeoutMs = 20000) {
  const controlPath = path.join(dataDir, 'control-endpoint.json');
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (childProc && childProc.exitCode !== null) {
      throw new Error(`ai-browser.exe exited early (${childProc.exitCode}): ${logs.join('')}`);
    }
    if (fs.existsSync(controlPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(controlPath, 'utf8'));
        if (parsed && parsed.port && parsed.adminToken) {
          const res = await fetch(`http://127.0.0.1:${parsed.port}/health`);
          if (res.ok) {
            const payload = await res.json();
            if (payload?.ok && payload?.data?.status === 'ok') return parsed;
          }
        }
      } catch {
        // Retry
      }
    }
    await sleep(150);
  }
  throw new Error(`Timed out waiting for control-endpoint.json: ${logs.join('')}`);
}

async function launchRustBrowser({ dataDir, headless = true }) {
  fs.mkdirSync(dataDir, { recursive: true });
  const logs = [];
  const args = [...(headless ? ['--headless'] : []), '--control-port=0', `--data-dir=${dataDir}`];

  const child = spawn(BROWSER_BIN, args, {
    cwd: PROJECT_ROOT,
    env: { ...process.env, AIBROWSER_DATA_DIR: dataDir },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: Boolean(headless),
  });
  child.stdout?.on('data', (d) => logs.push(d.toString()));
  child.stderr?.on('data', (d) => logs.push(d.toString()));

  try {
    const info = await waitForControlInfo(dataDir, child, logs);
    return {
      pid: info.pid || child.pid,
      port: info.port,
      adminToken: info.adminToken,
      async stop() {
        await killProcessTree(info.pid || child.pid);
      },
    };
  } catch (err) {
    await killProcessTree(child.pid);
    throw err;
  }
}

async function callControlWithStatus(port, token, method, route, body = undefined, profileId = undefined) {
  const headers = { Authorization: `Bearer ${token}` };
  if (profileId) headers['x-profile-id'] = profileId;
  let payload;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(`http://127.0.0.1:${port}${route}`, {
    method,
    headers,
    body: payload,
  });
  const text = await res.text();
  try {
    return { status: res.status, body: JSON.parse(text) };
  } catch {
    return { status: res.status, body: { ok: res.ok, status: res.status, raw: text } };
  }
}

async function callControl(port, token, method, route, body = undefined, profileId = undefined) {
  return (await callControlWithStatus(port, token, method, route, body, profileId)).body;
}

async function runCli(args, { dataDir, port, token, expectOk = true } = {}) {
  const fullArgs = ['--data-dir', dataDir];
  if (port) fullArgs.push('--control-port', String(port));
  if (token) fullArgs.push('--token', token);
  fullArgs.push(...args);

  let stdout = '';
  let stderr = '';
  let code = 0;
  try {
    const res = await execFileAsync(CLI_BIN, fullArgs, {
      env: { ...process.env, AIBROWSER_DATA_DIR: dataDir },
      windowsHide: true,
      timeout: 30000,
    });
    stdout = res.stdout;
    stderr = res.stderr;
  } catch (err) {
    stdout = err.stdout || '';
    stderr = err.stderr || '';
    code = typeof err.code === 'number' ? err.code : 1;
  }
  const parsed = JSON.parse((stdout || '').trim());
  if (expectOk) {
    assert.equal(code, 0, `CLI exited ${code}: ${stdout} ${stderr}`);
    assert.equal(parsed.ok, true, `CLI returned error: ${stdout}`);
  }
  return { code, parsed, data: parsed.data, error: parsed.error };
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
  const client = new Client({ name: 'qa-full-audit-client', version: '1.0.0' }, { capabilities: {} });
  await client.connect(transport);
  return {
    client,
    async close() {
      await client.close().catch(() => undefined);
      await transport.close().catch(() => undefined);
    },
  };
}

async function callMcpTool(client, name, args = {}) {
  const result = await client.callTool({ name, arguments: args });
  const text = result.content?.find((c) => c.type === 'text')?.text || '{}';
  return JSON.parse(text);
}

function createMockOpenAiServer({ mode = 'ok', replyPrefix = 'QA_WORKING_OPENAI_OK' } = {}) {
  let server = null;
  let chatCalls = 0;
  let currentMode = mode;
  const sockets = new Set();

  return {
    getChatCalls: () => chatCalls,
    setMode: (nextMode) => {
      currentMode = nextMode;
    },
    async start() {
      server = http.createServer((req, res) => {
        if (req.url === '/v1/models' && req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              object: 'list',
              data: [{ id: currentMode === 'flaky' ? 'qa-flaky-model' : 'qa-working-model', object: 'model' }],
            }),
          );
          return;
        }
        if (req.url === '/v1/chat/completions' && req.method === 'POST') {
          let raw = '';
          req.on('data', (c) => {
            raw += c.toString();
          });
          req.on('end', () => {
            chatCalls += 1;
            if (currentMode === 'flaky') {
              res.writeHead(502, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  error: {
                    message: 'Simulated upstream 502 outage for QA recovery check',
                    type: 'upstream_error',
                  },
                }),
              );
              return;
            }
            const parsed = JSON.parse(raw || '{}');
            const msgs = parsed.messages || [];
            const lastUser = [...msgs].reverse().find((m) => m.role === 'user')?.content || '';
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                id: `chatcmpl-${chatCalls}`,
                model: parsed.model || 'qa-working-model',
                choices: [
                  {
                    index: 0,
                    message: {
                      role: 'assistant',
                      content: `${replyPrefix}: ${String(lastUser).slice(0, 60)}`,
                    },
                    finish_reason: 'stop',
                  },
                ],
                usage: { prompt_tokens: 18, completion_tokens: 12, total_tokens: 30 },
              }),
            );
          });
          return;
        }
        res.writeHead(404);
        res.end('Not found');
      });
      server.on('connection', (s) => {
        sockets.add(s);
        s.on('close', () => sockets.delete(s));
      });
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
      });
      return server.address().port;
    },
    async close() {
      for (const s of sockets) s.destroy();
      if (server) {
        await new Promise((resolve) => server.close(resolve));
      }
    },
  };
}

async function runUiaPowershell(pid, bodyPs, timeoutMs = 45000) {
  const psScript = `
    $ErrorActionPreference = 'Stop'
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    Add-Type -AssemblyName System.Drawing
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type @"
      using System;
      using System.Collections.Generic;
      using System.Runtime.InteropServices;
      public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
      public struct POINT { public int X; public int Y; }
      public class WinQaUia {
        public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
        [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
        [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
        [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
        [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
        [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
        [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
        [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
        [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
        [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
        [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
        [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr hWndParent, EnumProc lpEnumFunc, IntPtr lParam);
        [DllImport("user32.dll", CharSet = CharSet.Auto)] public static extern int GetClassName(IntPtr hWnd, System.Text.StringBuilder lpClassName, int nMaxCount);
        [DllImport("user32.dll")] public static extern bool ScreenToClient(IntPtr hWnd, ref POINT lpPoint);
        [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

        public static string ClickChildAtScreenPoint(IntPtr rootHwnd, int sx, int sy) {
          var matches = new List<IntPtr>();
          EnumChildWindows(rootHwnd, (h, lp) => {
            var sb = new System.Text.StringBuilder(128);
            GetClassName(h, sb, sb.Capacity);
            if (sb.ToString() == "Chrome_RenderWidgetHostHWND") matches.Add(h);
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

        public static void SendTextToChild(IntPtr rootHwnd, string text, bool pressEnter, int backspaces) {
          var matches = new List<IntPtr>();
          EnumChildWindows(rootHwnd, (h, lp) => {
            var sb = new System.Text.StringBuilder(128);
            GetClassName(h, sb, sb.Capacity);
            if (sb.ToString() == "Chrome_RenderWidgetHostHWND") matches.Add(h);
            return true;
          }, IntPtr.Zero);
          foreach (var h in matches) {
            for (int b = 0; b < backspaces; b++) {
              PostMessage(h, 0x0100, (IntPtr)0x08, IntPtr.Zero);
              PostMessage(h, 0x0101, (IntPtr)0x08, IntPtr.Zero);
            }
            if (!string.IsNullOrEmpty(text)) {
              foreach (char ch in text) {
                PostMessage(h, 0x0102, (IntPtr)ch, IntPtr.Zero);
              }
            }
            if (pressEnter) {
              PostMessage(h, 0x0100, (IntPtr)0x0D, IntPtr.Zero);
              PostMessage(h, 0x0101, (IntPtr)0x0D, IntPtr.Zero);
            }
          }
        }
      }
"@
    function CapturePng($targetHwnd, $outPath) {
      $r = New-Object RECT
      [WinQaUia]::GetWindowRect($targetHwnd, [ref]$r) | Out-Null
      $w = [Math]::Max(1, $r.Right - $r.Left)
      $h = [Math]::Max(1, $r.Bottom - $r.Top)
      $bmp = New-Object System.Drawing.Bitmap($w, $h)
      $g = [System.Drawing.Graphics]::FromImage($bmp)
      $hdc = $g.GetHdc()
      [WinQaUia]::PrintWindow($targetHwnd, $hdc, 2) | Out-Null
      $g.ReleaseHdc($hdc)
      $g.Dispose()
      $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
      $bmp.Dispose()
    }
    [WinQaUia]::SetProcessDPIAware() | Out-Null
    $p = Get-Process -Id ${Number(pid)} -ErrorAction Stop
    $hwnd = [IntPtr]::Zero
    for ($i = 0; $i -lt 40; $i++) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $p.MainWindowHandle; break }
      Start-Sleep -Milliseconds 150
    }
    if ($hwnd -eq [IntPtr]::Zero) { throw "No MainWindowHandle for PID ${Number(pid)}" }
    $fg = [WinQaUia]::GetForegroundWindow()
    $fgPid = [uint32]0
    $fgThread = if ($fg -ne [IntPtr]::Zero) { [WinQaUia]::GetWindowThreadProcessId($fg, [ref]$fgPid) } else { [uint32]0 }
    $curThread = [WinQaUia]::GetCurrentThreadId()
    $attached = $false
    if ($fgThread -ne 0 -and $fgThread -ne $curThread) {
      $attached = [WinQaUia]::AttachThreadInput($curThread, $fgThread, $true)
    }
    [WinQaUia]::ShowWindow($hwnd, 9) | Out-Null
    [WinQaUia]::SetWindowPos($hwnd, [IntPtr](-1), 0, 0, 0, 0, 0x0043) | Out-Null
    [WinQaUia]::BringWindowToTop($hwnd) | Out-Null
    [WinQaUia]::SetForegroundWindow($hwnd) | Out-Null
    if ($attached) {
      [WinQaUia]::AttachThreadInput($curThread, $fgThread, $false) | Out-Null
    }
    Start-Sleep -Milliseconds 450
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $btnCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::Button
    )
    $cbCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::CheckBox
    )
    $editCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::Edit
    )
    function ClickElMouse($el) {
      try {
        $sip = $el.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern)
        $sip.ScrollIntoView()
        Start-Sleep -Milliseconds 220
      } catch {}
      $rect = $el.Current.BoundingRectangle
      $cx = [int]($rect.Left + ($rect.Width / 2))
      $cy = [int]($rect.Top + ($rect.Height / 2))
      [WinQaUia]::ClickChildAtScreenPoint($hwnd, $cx, $cy) | Out-Null
      Start-Sleep -Milliseconds 350
      return $rect
    }
    function FindBtn($name, $contains, $minY, $scopeEl) {
      $base = if ($scopeEl) { $scopeEl } else { $root }
      for ($a = 0; $a -lt 25; $a++) {
        $all = $base.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
        foreach ($b in $all) {
          $bn = $b.Current.Name
          $ok = if ($contains) { $bn -and $bn.Contains($contains) } else { $bn -eq $name }
          if ($ok) {
            $r = $b.Current.BoundingRectangle
            if ([double]::IsNaN($r.Left) -or [double]::IsNaN($r.Top) -or $r.Width -le 0) { continue }
            if ($minY -and $r.Top -lt $minY) { continue }
            return $b
          }
        }
        Start-Sleep -Milliseconds 150
      }
      throw "UIA button not found: $name$contains"
    }
    ${bodyPs}
  `;
  const psFile = path.join(os.tmpdir(), `qa-uia-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.ps1`);
  fs.writeFileSync(psFile, '\uFEFF' + psScript, 'utf8');
  try {
    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', psFile],
      { windowsHide: true, timeout: timeoutMs },
    );
    return JSON.parse(stdout.trim());
  } finally {
    fs.rmSync(psFile, { force: true });
  }
}

async function invokeUiaStepsAndCapture(pid, steps, outPath) {
  const stepsB64 = Buffer.from(JSON.stringify(steps), 'utf8').toString('base64');
  const outB64 = Buffer.from(outPath, 'utf8').toString('base64');
  const res = await runUiaPowershell(
    pid,
    `
    $stepsJson = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${stepsB64}'))
    $outPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${outB64}'))
    $steps = $stepsJson | ConvertFrom-Json
    $logs = @()
    foreach ($st in $steps) {
      if ($st.action -eq 'setValue') {
        $idCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          $st.automationId
        )
        $target = $null
        for ($a = 0; $a -lt 25; $a++) {
          $target = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $idCond)
          if ($target) { break }
          Start-Sleep -Milliseconds 150
        }
        if (-not $target) { throw "UIA edit not found: $($st.automationId)" }
        $vp = $target.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
        $vp.SetValue($st.text)
        $logs += "setValue:$($st.automationId)"
        Start-Sleep -Milliseconds 300
        continue
      }
      $b = FindBtn $st.name $st.contains $st.minY $null
      $r = $b.Current.BoundingRectangle
      $logs += "$($b.Current.Name)@$([int]$r.Left),$([int]$r.Top)"
      if ($st.action -eq 'scrollIntoView') {
        try {
          $sip = $b.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern)
          $sip.ScrollIntoView()
        } catch {}
      } elseif ($st.action -eq 'mouse') {
        ClickElMouse $b | Out-Null
      } else {
        $inv = $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $inv.Invoke()
      }
      if ($st.expectButton) {
        $null = FindBtn $st.expectButton $null $null $null
      }
      Start-Sleep -Milliseconds ${Number(steps[0]?.waitMs || 700)}
    }
    CapturePng $hwnd $outPath
    $wr = New-Object RECT
    [WinQaUia]::GetWindowRect($hwnd, [ref]$wr) | Out-Null
    @{ ok = $true; width = ($wr.Right - $wr.Left); height = ($wr.Bottom - $wr.Top); logs = $logs } | ConvertTo-Json -Compress
    `,
  );
  console.log('[QA capture]', path.basename(outPath), JSON.stringify(res));
  assert.ok(res.width > 100 && res.height > 100 && fs.existsSync(outPath), `Screenshot missing: ${outPath}`);
  return res;
}

test('Phase 2 Round 1 Full QA Verification: Scroll-Stability, AI Recovery, Feature Sweep & 12-Screenshot Matrix', async (t) => {
  assert.ok(fs.existsSync(BROWSER_BIN), `Missing ${BROWSER_BIN}`);
  assert.ok(fs.existsSync(CLI_BIN), `Missing ${CLI_BIN}`);
  assert.ok(fs.existsSync(MCP_BIN), `Missing ${MCP_BIN}`);
  fs.mkdirSync(ARTIFACT_DIR, { recursive: true });

  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const sitePort = siteServer.address().port;
  const siteBaseUrl = `http://127.0.0.1:${sitePort}`;

  const workingAiServer = createMockOpenAiServer({ mode: 'ok', replyPrefix: 'QA_WORKING_OPENAI_OK' });
  const flakyAiServer = createMockOpenAiServer({ mode: 'flaky' });
  const workingAiPort = await workingAiServer.start();
  const flakyAiPort = await flakyAiServer.start();

  const vpnProxyPort = await new Promise((resolve, reject) => {
    const tryPort = (attempt) => {
      if (attempt >= 25) return reject(new Error('Could not find free port pair for VPN proxy'));
      const s1 = net.createServer();
      s1.once('error', () => tryPort(attempt + 1));
      s1.listen(0, '127.0.0.1', () => {
        const p = s1.address().port;
        s1.close(() => {
          const s2 = net.createServer();
          s2.once('error', () => tryPort(attempt + 1));
          s2.listen(p + 1, '127.0.0.1', () => s2.close(() => resolve(p)));
        });
      });
    };
    tryPort(0);
  });
  const vpnProxy = createVpnTestProxy({ port: vpnProxyPort, host: '127.0.0.1' });
  await vpnProxy.start();

  const sharedTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-qa-r1-'));
  const mockMcpScript = path.join(sharedTmpDir, 'qa-mock-mcp-stdio.mjs');
  fs.writeFileSync(
    mockMcpScript,
    `import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch { return; }
  if (msg.method === 'initialize') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'QaMockMcp', version: '1.0.0' },
      },
    }) + '\\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        tools: [{ name: 'qa_echo', description: 'QA stdio MCP echo tool' }],
      },
    }) + '\\n');
  } else if (msg.method === 'tools/call') {
    const val = msg.params?.arguments?.text ?? '';
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: { content: [{ type: 'text', text: 'QA_MCP_RESULT:' + String(val) }] },
    }) + '\\n');
  }
});
`,
    'utf8',
  );

  const cliStubFlagFile = path.join(sharedTmpDir, 'cli-stub-mode.txt');
  fs.writeFileSync(cliStubFlagFile, 'fail', 'utf8');
  const cliStubScript = path.join(sharedTmpDir, 'qa-cli-stub.mjs');
  fs.writeFileSync(
    cliStubScript,
    `import fs from 'node:fs';
const mode = fs.existsSync(${JSON.stringify(cliStubFlagFile)})
  ? fs.readFileSync(${JSON.stringify(cliStubFlagFile)}, 'utf8').trim()
  : 'fail';
fs.readFileSync(0, 'utf8');
if (mode === 'fail') {
  process.stderr.write('Simulated CLI failure line 1\\nAdditional noisy line\\n');
  process.exit(1);
}
process.stdout.write('QA_CLI_STUB_RECOVERED_OK\\n');
`,
    'utf8',
  );

  t.after(async () => {
    await workingAiServer.close().catch(() => undefined);
    await flakyAiServer.close().catch(() => undefined);
    await vpnProxy.close().catch(() => undefined);
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(sharedTmpDir);
  });

  await t.test('Test A — Scroll-Stability Regression (Headed UIA): .skills-scroll-grid & Filter Skills across >3.2s state_changed ticks', async () => {
    const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-qa-a-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: dirA, headless: false });
      await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        userDisplayName: 'Alex',
        themeId: 'foxfire_glade',
        colorMode: 'light',
      });
      // Seed a subordinate bot + completed run so The Wisp Master Orchestrator card & Reports to The Wisp feed render cleanly
      const subBotA = (
        await callControl(headed.port, headed.adminToken, 'POST', '/bots', {
          name: 'QA Master Report Scout',
          role: 'researcher',
          systemPrompt: 'Report site links to The Wisp.',
          providerId: 'local_demo',
          profileId: 'prof_personal',
          toolIds: ['tool_read_page', 'tool_extract_links'],
          defaultUrl: `${siteBaseUrl}/`,
          maxSteps: 1,
        })
      ).data;
      await callControl(headed.port, headed.adminToken, 'POST', `/bots/${subBotA.id}/run`, {
        prompt: 'use tool tool_extract_links {}',
        targetUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      });

      const masterShotPath = path.join(ARTIFACT_DIR, 'qa_r4_bots_master_wisp_light.png');
      const shotPath = path.join(ARTIFACT_DIR, 'qa_r4_bots_skills_scrolled_light.png');
      const masterB64 = Buffer.from(masterShotPath, 'utf8').toString('base64');
      const shotB64 = Buffer.from(shotPath, 'utf8').toString('base64');

      const res = await runUiaPowershell(
        headed.pid,
        `
        $masterPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${masterB64}'))
        $shotPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${shotB64}'))
        $botsBtn = FindBtn 'Bots' $null $null $null
        $inv = $botsBtn.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $inv.Invoke()
        $null = FindBtn 'Create Bot' $null $null $null
        Start-Sleep -Milliseconds 500
        CapturePng $hwnd $masterPath

        # Round 3 P1 UI Layout Regression: verify Bots subtab Refresh button is completely unclipped inside drawer bounds
        $idCloseCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          'drawer-close-btn'
        )
        $closeBtnEl = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $idCloseCond)
        if (-not $closeBtnEl) { throw "drawer-close-btn not found in Bots drawer" }
        $closeRect = $closeBtnEl.Current.BoundingRectangle
        $swarmsBtnEl = FindBtn 'Swarms' $null $null $null
        $swarmsRect = $swarmsBtnEl.Current.BoundingRectangle
        $botsRefreshEl = $null
        $allBtnsBots = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
        foreach ($b in $allBtnsBots) {
          if ($b.Current.Name -eq 'Refresh') {
            $br = $b.Current.BoundingRectangle
            if (-not [double]::IsNaN($br.Top) -and [Math]::Abs($br.Top - $swarmsRect.Top) -le 18) {
              $botsRefreshEl = $b
              break
            }
          }
        }
        if (-not $botsRefreshEl) { throw "Bots subtab Refresh button not found" }
        $botsRefreshRect = $botsRefreshEl.Current.BoundingRectangle

        $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
        $textCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
          [System.Windows.Automation.ControlType]::Text
        )
        function FindCb($cbName) {
          for ($a = 0; $a -lt 25; $a++) {
            $cbs = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cbCond)
            foreach ($c in $cbs) {
              $nm = $c.Current.Name
              if ($nm -eq $cbName -or ($nm -and $nm.Contains($cbName))) { return $c }
              try {
                $par = $walker.GetParent($c)
                if ($par) {
                  $tns = $par.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textCond)
                  foreach ($tn in $tns) {
                    if ($tn.Current.Name -eq $cbName -or ($tn.Current.Name -and $tn.Current.Name.Contains($cbName))) {
                      return $c
                    }
                  }
                }
              } catch {}
            }
            Start-Sleep -Milliseconds 150
          }
          throw "CheckBox not found: $cbName"
        }

        $topCb = FindCb 'Web Research & Citation'
        $midBottomCb = FindCb 'Video Publication & SEO'
        $bottomCb = FindCb 'Workflow & Browser Automation'

        try {
          $midBottomCb.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
          Start-Sleep -Milliseconds 250
        } catch {}
        try {
          $bottomCb.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()
          Start-Sleep -Milliseconds 300
        } catch {}

        # Toggle bottom skill checkbox ON
        $tp = $bottomCb.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
        if ($tp.Current.ToggleState.ToString() -ne 'On') { $tp.Toggle() }
        Start-Sleep -Milliseconds 200
        $tpMid = $midBottomCb.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
        if ($tpMid.Current.ToggleState.ToString() -ne 'On') { $tpMid.Toggle() }
        Start-Sleep -Milliseconds 250

        $topBefore = $bottomCb.Current.BoundingRectangle.Top
        $firstBefore = $topCb.Current.BoundingRectangle.Top

        Start-Sleep -Milliseconds 3200

        $topAfter = $bottomCb.Current.BoundingRectangle.Top
        $firstAfter = $topCb.Current.BoundingRectangle.Top
        $toggleStateAfter = $bottomCb.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState.ToString()

        CapturePng $hwnd $shotPath

        # Now test Filter Skills... input focus + persistence over 2,000ms
        $filterEdit = $null
        $edits = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $editCond)
        foreach ($ed in $edits) {
          $nm = $ed.Current.Name
          $ht = $ed.Current.HelpText
          if (($nm -and $nm.Contains('Filter Skills')) -or ($ht -and $ht.Contains('Filter Skills'))) {
            $filterEdit = $ed
            break
          }
        }
        if (-not $filterEdit) { throw "Filter Skills edit control not found" }
        try { $filterEdit.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() } catch {}
        Start-Sleep -Milliseconds 200
        ClickElMouse $filterEdit | Out-Null
        $filterEdit.SetFocus()
        Start-Sleep -Milliseconds 150
        [WinQaUia]::SendTextToChild($hwnd, 'Video', $false, 0)
        Start-Sleep -Milliseconds 2000

        $filterValAfter = ''
        try {
          $filterValAfter = $filterEdit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
        } catch {}
        $filterFocusedAfter = [bool]$filterEdit.Current.HasKeyboardFocus

        $videoMatches = 0
        $cbsAfterFilter = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cbCond)
        $nonMatchFound = $false
        foreach ($c in $cbsAfterFilter) {
          $labelTxt = $c.Current.Name
          if (-not $labelTxt) {
            try {
              $par = $walker.GetParent($c)
              if ($par) {
                $tn = $par.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $textCond)
                if ($tn) { $labelTxt = $tn.Current.Name }
              }
            } catch {}
          }
          if ($labelTxt -and $labelTxt.Contains('Video')) { $videoMatches++ }
          if ($labelTxt -eq 'Web Research & Citation') { $nonMatchFound = $true }
        }

        [WinQaUia]::SendTextToChild($hwnd, '', $false, 8)
        Start-Sleep -Milliseconds 350
        $restoredCount = 0
        $cbsRestored = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cbCond)
        foreach ($c in $cbsRestored) {
          $labelTxt = $c.Current.Name
          if (-not $labelTxt) {
            try {
              $par = $walker.GetParent($c)
              if ($par) {
                $tn = $par.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $textCond)
                if ($tn) { $labelTxt = $tn.Current.Name }
              }
            } catch {}
          }
          if ($labelTxt -eq 'Web Research & Citation') { $restoredCount++ }
        }

        @{
          topBefore = [Math]::Round($topBefore, 2)
          topAfter = [Math]::Round($topAfter, 2)
          deltaTop = [Math]::Round([Math]::Abs($topAfter - $topBefore), 2)
          firstBefore = [Math]::Round($firstBefore, 2)
          firstAfter = [Math]::Round($firstAfter, 2)
          firstDelta = [Math]::Round([Math]::Abs($firstAfter - $firstBefore), 2)
          toggleStateAfter = $toggleStateAfter
          filterValAfter = $filterValAfter
          filterFocusedAfter = $filterFocusedAfter
          videoMatches = $videoMatches
          nonMatchFound = $nonMatchFound
          restoredCount = $restoredCount
          botsRefreshLeft = [Math]::Round($botsRefreshRect.Left, 2)
          botsRefreshRight = [Math]::Round($botsRefreshRect.Right, 2)
          botsRefreshWidth = [Math]::Round($botsRefreshRect.Width, 2)
          botsRefreshHeight = [Math]::Round($botsRefreshRect.Height, 2)
          swarmsRight = [Math]::Round($swarmsRect.Right, 2)
          closeRight = [Math]::Round($closeRect.Right, 2)
        } | ConvertTo-Json -Compress
        `,
        60000,
      );

      console.log('[QA Test A scroll-stability]', JSON.stringify(res));
      assert.ok(res.deltaTop <= 4, `Expected deltaTop <= 4px after 3.2s, got ${res.deltaTop}px`);
      assert.equal(res.toggleStateAfter, 'On', 'Expected bottom skill checkbox to remain checked');
      assert.ok(
        res.firstDelta <= 4 && res.firstAfter < res.topAfter - 50,
        `Expected top skill to stay scrolled above bottom skill without snap-back: ${JSON.stringify(res)}`,
      );
      assert.equal(res.filterValAfter, 'Video', 'Expected Filter Skills text to persist across 2s tick');
      assert.equal(res.filterFocusedAfter, true, 'Expected Filter Skills input to stay focused across 2s tick');
      assert.ok(res.videoMatches >= 2, `Expected >=2 Video skills when filtered, got ${res.videoMatches}`);
      assert.equal(res.nonMatchFound, false, 'Non-matching skill should be filtered out');
      assert.ok(res.restoredCount >= 1, 'Expected all skills restored after clearing Filter Skills');
      assert.ok(
        res.botsRefreshWidth >= 18 &&
          res.botsRefreshHeight >= 14 &&
          res.botsRefreshLeft >= res.swarmsRight - 1 &&
          res.botsRefreshRight <= res.closeRight + 6,
        `Bots subtab Refresh button must be unclipped inside drawer: ${JSON.stringify(res)}`,
      );
      assert.ok(fs.existsSync(masterShotPath), `Expected ${masterShotPath}`);
      assert.ok(fs.existsSync(shotPath), `Expected ${shotPath}`);
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(dirA);
    }
  });

  await t.test('Test B — Friendly Claude Labels, Error State Transition & Light Mode #wisp-ai-window Recovery', async () => {
    const dirBHeadless = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-qa-b1-'));
    let headless = null;
    try {
      headless = await launchRustBrowser({ dataDir: dirBHeadless, headless: true });

      const connectRes = await callControl(headless.port, headless.adminToken, 'POST', '/ai/connect', {});
      assert.equal(connectRes.ok, true);
      const claudeProv = connectRes.data.find((p) => p.id === 'cli_claude');
      assert.ok(claudeProv, 'Expected cli_claude provider entry');
      if (claudeProv.detected) {
        assert.notEqual(
          claudeProv.connectionStatus,
          'connected',
          'cli_claude must NOT blindly report connected on auto_connect_all before verified chat',
        );
        for (const m of claudeProv.availableModels || []) {
          assert.ok(m.label && !m.label.startsWith('claude-'), `Expected friendly Claude label, got ${m.label}`);
        }
        const usageAfterConnect = await callControl(headless.port, headless.adminToken, 'GET', '/ai/usage');
        assert.equal(usageAfterConnect.ok, true);
        const claudeQuotaCard = (usageAfterConnect.data?.providerQuotas || []).find(
          (q) => q.providerId === 'cli_claude',
        );
        if (claudeQuotaCard) {
          assert.notEqual(
            claudeQuotaCard.status,
            'connected',
            `Expected ai_usage Claude quota card status to match CliClaude (${claudeProv.connectionStatus}), not connected`,
          );
        }
      }

      // Unreachable OpenAI-compat provider -> chat fails -> connectionStatus becomes 'error'
      const addBroken = await callControl(headless.port, headless.adminToken, 'POST', '/ai/providers', {
        id: 'qa_unreachable_ai',
        name: 'QA Unreachable OpenAI',
        provider: 'local_openai_compat',
        endpoint: 'http://127.0.0.1:1/v1',
        model: 'qa-broken',
        apiKey: 'sk-qa-dummy-not-leaked',
        isLocal: false,
        enabled: true,
      });
      assert.equal(addBroken.ok, true, `Failed adding qa_unreachable_ai: ${JSON.stringify(addBroken)}`);
      const failChat = await callControl(headless.port, headless.adminToken, 'POST', '/ai/chat', {
        providerId: 'qa_unreachable_ai',
        messages: [{ role: 'user', content: 'ping' }],
        contextScope: 'none',
        profileId: 'prof_personal',
      });
      assert.equal(failChat.ok, false);
      const provsAfterFail = await callControl(headless.port, headless.adminToken, 'GET', '/ai/providers');
      const brokenProv = provsAfterFail.data.find((p) => p.id === 'qa_unreachable_ai');
      assert.equal(brokenProv.connectionStatus, 'error', 'Failed chat must flip provider to error');
      assert.ok(brokenProv.statusDetail && brokenProv.statusDetail.length > 0, 'Expected concise statusDetail on error');
      assert.ok(!brokenProv.statusDetail.includes('sk-qa-dummy-not-leaked'), 'statusDetail must not leak API key');

      // CLI custom stub failing -> error, then recovering on success -> connected
      await callControl(headless.port, headless.adminToken, 'POST', '/ai/providers', {
        id: 'qa_cli_stub',
        name: 'QA CLI Stub',
        provider: 'cli_custom',
        endpoint: '',
        model: 'stub-v1',
        isLocal: true,
        enabled: true,
        authMode: 'desktop_cli',
        cliCommand: process.execPath,
        cliArgs: [cliStubScript],
      });
      const stubFail = await callControl(headless.port, headless.adminToken, 'POST', '/ai/chat', {
        providerId: 'qa_cli_stub',
        messages: [{ role: 'user', content: 'fail now' }],
        contextScope: 'none',
        profileId: 'prof_personal',
      });
      assert.equal(stubFail.ok, false);
      const provStubErr = (await callControl(headless.port, headless.adminToken, 'GET', '/ai/providers')).data.find(
        (p) => p.id === 'qa_cli_stub',
      );
      assert.equal(provStubErr.connectionStatus, 'error');
      assert.match(provStubErr.statusDetail || '', /Simulated CLI failure/i);

      fs.writeFileSync(cliStubFlagFile, 'ok', 'utf8');
      const stubOk = await callControl(headless.port, headless.adminToken, 'POST', '/ai/chat', {
        providerId: 'qa_cli_stub',
        messages: [{ role: 'user', content: 'recover now' }],
        contextScope: 'none',
        profileId: 'prof_personal',
      });
      assert.equal(stubOk.ok, true);
      const provStubOk = (await callControl(headless.port, headless.adminToken, 'GET', '/ai/providers')).data.find(
        (p) => p.id === 'qa_cli_stub',
      );
      assert.equal(provStubOk.connectionStatus, 'connected');
    } finally {
      if (headless) await headless.stop();
      await cleanupDir(dirBHeadless);
    }

    // Headed Light Mode #wisp-ai-window check: Refresh alignment + error recovery + Switch & Retry -> Dark Mode chat
    const dirBHeaded = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-qa-b2-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: dirBHeaded, headless: false });

      // Disable built-in host CLIs in dirBHeaded so Test B deterministically exercises qa_flaky_openai -> qa_working_openai
      const existingProvs = (await callControl(headed.port, headed.adminToken, 'GET', '/ai/providers')).data || [];
      for (const p of existingProvs) {
        if (p.id !== 'local_demo' && p.enabled) {
          await callControl(headed.port, headed.adminToken, 'POST', '/ai/providers', {
            id: p.id,
            name: p.name,
            provider: p.provider,
            endpoint: p.endpoint || '',
            model: p.model,
            isLocal: Boolean(p.isLocal),
            enabled: false,
          });
        }
      }

      await callControl(headed.port, headed.adminToken, 'POST', '/ai/providers', {
        id: 'qa_flaky_openai',
        name: 'QA Flaky OpenAI',
        provider: 'local_openai_compat',
        endpoint: `http://127.0.0.1:${flakyAiPort}/v1`,
        model: 'qa-flaky-model',
        apiKey: 'sk-flaky-secret',
        isLocal: true,
        enabled: true,
      });
      await callControl(headed.port, headed.adminToken, 'POST', '/ai/providers', {
        id: 'qa_working_openai',
        name: 'QA Working OpenAI',
        provider: 'local_openai_compat',
        endpoint: `http://127.0.0.1:${workingAiPort}/v1`,
        model: 'qa-working-model',
        apiKey: 'sk-working-secret',
        isLocal: true,
        enabled: true,
      });

      const conn = await callControl(headed.port, headed.adminToken, 'POST', '/ai/connect', {});
      assert.equal(conn.ok, true);
      const flakyBefore = conn.data.find((p) => p.id === 'qa_flaky_openai');
      const workBefore = conn.data.find((p) => p.id === 'qa_working_openai');
      assert.equal(flakyBefore.connectionStatus, 'connected');
      assert.equal(workBefore.connectionStatus, 'connected');

      await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        userDisplayName: 'Alex',
        themeId: 'foxfire_glade',
        colorMode: 'light',
        defaultAiProviderId: 'qa_flaky_openai',
        defaultAiModel: 'qa-flaky-model',
      });
      const clearDisabledStatuses = () => {
        const provFile = path.join(dirBHeaded, 'ai-providers.json');
        if (fs.existsSync(provFile)) {
          const parsed = JSON.parse(fs.readFileSync(provFile, 'utf8'));
          for (const p of parsed.providers || []) {
            if (p.id !== 'local_demo' && p.enabled === false) {
              p.connectionStatus = 'offline';
              p.statusDetail = 'Disabled for QA Test B';
            }
          }
          fs.writeFileSync(provFile, JSON.stringify(parsed, null, 2), 'utf8');
        }
      };

      // Relaunch on the same dirBHeaded so startup picks defaultAiProviderId='qa_flaky_openai' deterministically
      await headed.stop();
      clearDisabledStatuses();
      headed = await launchRustBrowser({ dataDir: dirBHeaded, headless: false });
      await sleep(2500);
      const provsAfterRelaunch = (await callControl(headed.port, headed.adminToken, 'GET', '/ai/providers')).data;
      const workRelaunch = provsAfterRelaunch.find((p) => p.id === 'qa_working_openai');
      const flakyRelaunch = provsAfterRelaunch.find((p) => p.id === 'qa_flaky_openai');
      assert.equal(
        workRelaunch?.connectionStatus,
        'connected',
        `Expected qa_working_openai connected after relaunch, got ${JSON.stringify(workRelaunch)}`,
      );
      assert.equal(
        flakyRelaunch?.connectionStatus,
        'connected',
        `Expected qa_flaky_openai connected after relaunch, got ${JSON.stringify(flakyRelaunch)}`,
      );

      const lightAiShot = path.join(ARTIFACT_DIR, 'qa_r4_wisp_ai_light.png');
      const darkAiShot = path.join(ARTIFACT_DIR, 'qa_r4_wisp_ai_dark.png');
      const lightB64 = Buffer.from(lightAiShot, 'utf8').toString('base64');
      const darkB64 = Buffer.from(darkAiShot, 'utf8').toString('base64');

      const uiMetrics = await runUiaPowershell(
        headed.pid,
        `
        $lightShot = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${lightB64}'))
        $wispBtn = FindBtn $null 'Wisp AI' $null $null
        ClickElMouse $wispBtn | Out-Null
        $dockBtn = FindBtn 'Dock to Sidebar' $null $null $null
        $idPrompt = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          'wisp-ai-prompt-input'
        )
        $promptEl = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $idPrompt)
        if (-not $promptEl) { throw "wisp-ai-prompt-input not found" }
        $promptEl.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('Trigger failing provider recovery')
        Start-Sleep -Milliseconds 250
        $sendBtn = FindBtn 'Send' $null $null $null
        ClickElMouse $sendBtn | Out-Null

        # Wait for Refresh in usage strip, Switch to QA Working OpenAI & Retry, and Manage Connections inside chat thread (below Refresh)
        $refreshBtn = FindBtn 'Refresh' $null ([int]$dockBtn.Current.BoundingRectangle.Bottom) $null
        $refreshRect = $refreshBtn.Current.BoundingRectangle

        $switchInThread = $null
        $manageInThread = $null
        for ($w = 0; $w -lt 45; $w++) {
          $allBtns = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
          foreach ($tb in $allBtns) {
            $bn = $tb.Current.Name
            $br = $tb.Current.BoundingRectangle
            if ([double]::IsNaN($br.Top) -or $br.Width -le 0) { continue }
            if ($bn -eq 'Manage Connections' -and $br.Top -gt ($refreshRect.Bottom + 5)) { $manageInThread = $tb }
            if ($bn -and $bn.StartsWith('Switch to ') -and $bn.EndsWith('& Retry')) { $switchInThread = $tb }
          }
          if ($manageInThread -and $switchInThread) { break }
          Start-Sleep -Milliseconds 200
        }

        $textCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
          [System.Windows.Automation.ControlType]::Text
        )
        $promptRect = $promptEl.Current.BoundingRectangle
        $allTexts = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textCond)
        $allThreadText = @()
        $chipLefts = @()
        $chipTops = @()
        $threadTop = [double]$manageInThread.Current.BoundingRectangle.Top
        foreach ($tn in $allTexts) {
          $nm = $tn.Current.Name
          $tr = $tn.Current.BoundingRectangle
          if (-not $nm -or [double]::IsNaN($tr.Top) -or $tr.Width -le 0) { continue }
          if ([Math]::Abs($tr.Top - $refreshRect.Top) -le 22 -and $tr.Right -lt $refreshRect.Left) {
            $chipLefts += $tr.Left
            $chipTops += $tr.Top
          } elseif ($tr.Top -gt ($refreshRect.Bottom + 5) -and $tr.Bottom -lt $promptRect.Top) {
            $allThreadText += $nm
            if ($tr.Top -lt $threadTop) { $threadTop = $tr.Top }
          }
        }
        if (-not $manageInThread) { throw "Manage Connections recovery chip missing; threadText=$($allThreadText -join ' | ')" }
        if (-not $switchInThread) {
          $btnNames = ($root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond) | ForEach-Object { $_.Current.Name }) -join ', '
          throw "Switch to QA Working OpenAI & Retry chip missing; btns=[$btnNames]; threadText=$($allThreadText -join ' | ')"
        }

        $firstChipLeft = if ($chipLefts.Count -gt 0) { ($chipLefts | Measure-Object -Minimum).Minimum } else { $dockBtn.Current.BoundingRectangle.Left }
        $firstChipTop = if ($chipTops.Count -gt 0) { ($chipTops | Measure-Object -Minimum).Minimum } else { $refreshRect.Top }

        CapturePng $hwnd $lightShot

        @{
          firstChipLeft = [Math]::Round($firstChipLeft, 2)
          stripTop = [Math]::Round($firstChipTop, 2)
          refreshLeft = [Math]::Round($refreshRect.Left, 2)
          refreshTop = [Math]::Round($refreshRect.Top, 2)
          refreshBottom = [Math]::Round($refreshRect.Bottom, 2)
          threadTop = [Math]::Round($threadTop, 2)
          hasInternalErrorPrefix = (($allThreadText -join ' ') -match 'INTERNAL_ERROR:')
          hasManageConnections = [bool]$manageInThread
          hasSwitchAndRetry = [bool]$switchInThread
          threadPreview = ($allThreadText -join ' | ')
        } | ConvertTo-Json -Compress
        `,
        60000,
      );

      console.log('[QA Test B #wisp-ai-window metrics]', JSON.stringify(uiMetrics));
      assert.equal(uiMetrics.hasInternalErrorPrefix, false, 'Error bubble must strip INTERNAL_ERROR: prefix');
      assert.equal(uiMetrics.hasManageConnections, true, 'Expected Manage Connections recovery chip');
      assert.equal(uiMetrics.hasSwitchAndRetry, true, 'Expected Switch to ... & Retry recovery chip');
      assert.ok(
        uiMetrics.refreshLeft > uiMetrics.firstChipLeft + 80,
        `Expected Refresh to sit to the right of usage chips: ${JSON.stringify(uiMetrics)}`,
      );
      assert.ok(
        uiMetrics.refreshTop < uiMetrics.threadTop &&
          Math.abs(uiMetrics.refreshTop - uiMetrics.stripTop) <= 20,
        `Expected Refresh inline in usage strip above chat thread: ${JSON.stringify(uiMetrics)}`,
      );

      const flakyAfter = (
        await callControl(headed.port, headed.adminToken, 'GET', '/ai/providers')
      ).data.find((p) => p.id === 'qa_flaky_openai');
      assert.equal(flakyAfter.connectionStatus, 'error', 'Failed #wisp-ai-window chat must flip qa_flaky_openai to error');
      assert.ok(flakyAfter.statusDetail && flakyAfter.statusDetail.length > 0);
      assert.ok(fs.existsSync(lightAiShot));

      // Switch to Dark Mode + defaultAiProviderId='qa_working_openai' on relaunch -> capture clean qa_r1_wisp_ai_dark.png
      await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        themeId: 'ignis_fatuus',
        colorMode: 'dark',
        defaultAiProviderId: 'qa_working_openai',
        defaultAiModel: 'qa-working-model',
      });
      await headed.stop();
      clearDisabledStatuses();
      headed = await launchRustBrowser({ dataDir: dirBHeaded, headless: false });
      await sleep(2200);
      const darkRes = await runUiaPowershell(
        headed.pid,
        `
        $darkShot = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${darkB64}'))
        $wispBtn = FindBtn $null 'Wisp AI' $null $null
        ClickElMouse $wispBtn | Out-Null
        $null = FindBtn 'Dock to Sidebar' $null $null $null

        $idPrompt = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          'wisp-ai-prompt-input'
        )
        $promptEl = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $idPrompt)
        if (-not $promptEl) { throw "wisp-ai-prompt-input not found for Dark Mode shot" }
        $promptEl.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue('Verify Dark Mode clean Wisp AI reply')
        Start-Sleep -Milliseconds 200
        $sendBtn = FindBtn 'Send' $null $null $null
        ClickElMouse $sendBtn | Out-Null

        $textCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
          [System.Windows.Automation.ControlType]::Text
        )
        $gotOk = $false
        for ($i = 0; $i -lt 30; $i++) {
          $allTexts2 = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textCond)
          foreach ($tn in $allTexts2) {
            if ($tn.Current.Name -and $tn.Current.Name.Contains('QA_WORKING_OPENAI_OK')) {
              $gotOk = $true
              break
            }
          }
          if ($gotOk) { break }
          Start-Sleep -Milliseconds 200
        }
        CapturePng $hwnd $darkShot

        # Verify Provider dropdown change immediately updates Available Models in #wisp-ai-toolbar
        $idToolbar = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          'wisp-ai-toolbar'
        )
        $toolbarEl = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $idToolbar)
        $comboCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
          [System.Windows.Automation.ControlType]::ComboBox
        )
        $combos = if ($toolbarEl) { $toolbarEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $comboCond) } else { $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $comboCond) }
        $modelBefore = ''
        $modelAfter = ''
        $provBefore = ''
        $provAfter = ''
        if ($combos.Count -ge 2) {
          $provCb = $combos[0]
          $modelCb = $combos[1]
          try { $provBefore = $provCb.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value } catch {}
          try { $modelBefore = $modelCb.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value } catch {}
          try {
            $ecp = $provCb.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
            $ecp.Expand()
            Start-Sleep -Milliseconds 300
          } catch {}
          $liCond = New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
            [System.Windows.Automation.ControlType]::ListItem
          )
          $items = $provCb.FindAll([System.Windows.Automation.TreeScope]::Descendants, $liCond)
          if (-not $items -or $items.Count -eq 0) {
            $items = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $liCond)
          }
          $targetItem = $null
          foreach ($it in $items) {
            $nm = $it.Current.Name
            if ($nm -and ($nm.Contains('Local Demo') -or $nm.Contains('Anthropic')) -and $nm -ne $provBefore) {
              $targetItem = $it
              if ($nm.Contains('Local Demo')) { break }
            }
          }
          if ($targetItem) {
            try {
              $sip = $targetItem.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
              $sip.Select()
            } catch {
              try {
                $inv = $targetItem.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
                $inv.Invoke()
              } catch {}
            }
          }
          Start-Sleep -Milliseconds 150
          try {
            $ecp = $provCb.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
            if ($ecp.Current.ExpandCollapseState -eq [System.Windows.Automation.ExpandCollapseState]::Expanded) {
              $ecp.Collapse()
            }
          } catch {}
          Start-Sleep -Milliseconds 500
          $toolbarElAfter = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $idToolbar)
          $combosAfter = if ($toolbarElAfter) { $toolbarElAfter.FindAll([System.Windows.Automation.TreeScope]::Descendants, $comboCond) } else { $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $comboCond) }
          if ($combosAfter.Count -ge 2) {
            try { $provAfter = $combosAfter[0].GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value } catch {}
            try { $modelAfter = $combosAfter[1].GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value } catch {}
          }
        }
        @{ ok = $gotOk; provBefore = $provBefore; provAfter = $provAfter; modelBefore = $modelBefore; modelAfter = $modelAfter } | ConvertTo-Json -Compress
        `,
        45000,
      );
      console.log('[QA Test B provider switch]', JSON.stringify(darkRes));
      assert.equal(darkRes.ok, true, 'Dark Mode #wisp-ai-window chat must complete cleanly with QA_WORKING_OPENAI_OK');
      if (darkRes.modelBefore && darkRes.modelAfter) {
        assert.notEqual(
          darkRes.modelAfter,
          darkRes.modelBefore,
          `Expected Provider change to update Available Models immediately (before=${darkRes.modelBefore}, after=${darkRes.modelAfter})`,
        );
      }
      assert.ok(fs.existsSync(darkAiShot));
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(dirBHeaded);
    }
  });

  await t.test('Test C — Core, Privacy, Performance, Security, Bots/Swarms, Tools & MCP, Skill Exporter, CLI & 36-Tool MCP Sweep', async () => {
    const dirC = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-qa-c-'));
    let browser = null;
    let mcp = null;
    try {
      browser = await launchRustBrowser({ dataDir: dirC, headless: true });
      const { port, adminToken } = browser;
      mcp = await createMcpClient({ dataDir: dirC, port, token: adminToken });

      // 1) Profiles create/list/select/delete guard
      const profWork = (await callControl(port, adminToken, 'POST', '/profiles', { name: 'QA Work' })).data;
      assert.ok(profWork.id && profWork.name === 'QA Work');
      const profList = await callControl(port, adminToken, 'GET', '/profiles');
      assert.ok(profList.data.some((p) => p.id === 'prof_personal') && profList.data.some((p) => p.id === profWork.id));
      const switchProf = await callControl(port, adminToken, 'POST', '/profiles/select', { profileId: profWork.id });
      assert.equal(switchProf.ok, true);
      const delPersonal = await callControl(port, adminToken, 'DELETE', '/profiles/prof_personal');
      assert.equal(delPersonal.ok, false, 'Built-in Personal profile must not be deleted');

      // 2) Tabs open/navigate/hibernate/close
      const openedTab = (
        await callControl(port, adminToken, 'POST', '/tabs', {
          profileId: 'prof_personal',
          url: `${siteBaseUrl}/`,
        }, 'prof_personal')
      ).data;
      const navTab = await callControl(port, adminToken, 'POST', '/navigate', {
        profileId: 'prof_personal',
        tabId: openedTab.id,
        url: `${siteBaseUrl}/actions`,
      }, 'prof_personal');
      assert.equal(navTab.ok, true);
      const suspTab = await callControl(port, adminToken, 'POST', '/tabs', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/benchmark`,
      }, 'prof_personal');
      const susp = await callControl(port, adminToken, 'POST', '/tabs/suspend-idle', {
        profileId: 'prof_personal',
        idleThresholdMs: 0,
      }, 'prof_personal');
      assert.equal(susp.ok, true);
      const closed = await callControl(port, adminToken, 'DELETE', `/tabs/${suspTab.data.id}`, undefined, 'prof_personal');
      assert.equal(closed.ok, true);

      // 3) 7 Wisp themes + dark/light/system + aiAssistedSearch + reset
      const brandAssetRes = await fetch(`http://127.0.0.1:${port}/assets/branding/the-wisp-bot.png`);
      assert.equal(brandAssetRes.status, 200);
      const themeAssetRes = await fetch(`http://127.0.0.1:${port}/assets/themes/ignis_fatuus.jpg`);
      assert.equal(themeAssetRes.status, 200);
      for (const tid of EXPECTED_7_WISP_THEMES) {
        const s = await callControl(port, adminToken, 'POST', '/settings', { themeId: tid });
        assert.equal(s.ok, true);
        assert.equal(s.data.themeId, tid);
      }
      for (const cm of ['light', 'system', 'dark']) {
        const s = await callControl(port, adminToken, 'POST', '/settings', { colorMode: cm });
        assert.equal(s.data.colorMode, cm);
      }
      const aiSearchOn = await callControl(port, adminToken, 'POST', '/settings', { aiAssistedSearch: true });
      assert.equal(aiSearchOn.data.aiAssistedSearch, true);
      const resetSettings = await callControl(port, adminToken, 'POST', '/settings/reset', {});
      assert.equal(resetSettings.data.themeId, 'ignis_fatuus');
      assert.equal(resetSettings.data.aiAssistedSearch, false);

      // 4) Master Bot bot_the_wisp, 16 skills, Personas, Schedules, Swarms
      const botsRes = await callControl(port, adminToken, 'GET', '/bots');
      assert.equal(botsRes.data[0].id, 'bot_the_wisp');
      assert.equal(botsRes.data[0].isMaster, true);
      const delMaster = await callControl(port, adminToken, 'DELETE', '/bots/bot_the_wisp');
      assert.equal(delMaster.ok, false);

      const skillsRes = await callControl(port, adminToken, 'GET', '/skills');
      const builtInSkillIds = skillsRes.data.filter((s) => s.builtIn).map((s) => s.id);
      assert.ok(builtInSkillIds.length >= 16);
      for (const sid of EXPECTED_16_SKILL_IDS) assert.ok(builtInSkillIds.includes(sid), `Missing ${sid}`);

      const persRes = await callControl(port, adminToken, 'GET', '/personalities');
      assert.ok(persRes.data.length >= 8);

      // 5) Settings -> Tools & MCP live stdio server add/sync/bot-exec/delete
      const srv = (
        await callControl(port, adminToken, 'POST', '/mcp/servers', {
          name: 'QA Stdio MCP',
          transport: 'stdio',
          command: process.execPath,
          args: [mockMcpScript],
          enabled: true,
          requiresApproval: false,
        })
      ).data;
      const syncSrv = await callControl(port, adminToken, 'POST', `/mcp/servers/${srv.id}/sync`, {});
      const mcpTool = syncSrv.data.syncedTools.find((tl) => tl.config?.mcpToolName === 'qa_echo');
      assert.ok(mcpTool, 'Expected synced qa_echo tool');

      const qaBot = (
        await callControl(port, adminToken, 'POST', '/bots', {
          name: 'QA Subordinate Worker',
          role: 'worker',
          systemPrompt: 'Execute QA MCP echo cleanly.',
          providerId: 'local_demo',
          profileId: 'prof_personal',
          personalityId: 'pers_concise_analyst',
          skillIds: ['skill_qa'],
          toolIds: [mcpTool.id],
          defaultUrl: `${siteBaseUrl}/`,
          maxSteps: 1,
        })
      ).data;
      assert.equal(qaBot.reportsToBotId, 'bot_the_wisp');
      const botRun = await callControl(port, adminToken, 'POST', `/bots/${qaBot.id}/run`, {
        prompt: `use tool ${mcpTool.id} {"text":"round1-qa"}`,
        targetUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      });
      assert.equal(botRun.data.status, 'completed');
      assert.match(JSON.stringify(botRun.data), /QA_MCP_RESULT:round1-qa/);

      const reportsRes = await callControl(port, adminToken, 'GET', '/bots/reports');
      assert.ok(reportsRes.data.some((r) => r.botId === qaBot.id && r.reportsToBotId === 'bot_the_wisp'));

      const schedRes = await callControl(port, adminToken, 'POST', '/schedules', {
        name: 'QA Interval Check',
        targetKind: 'bot',
        targetId: qaBot.id,
        schedule: { kind: 'interval', intervalSeconds: 3600 },
        prompt: `use tool ${mcpTool.id} {"text":"sched"}`,
        targetUrl: `${siteBaseUrl}/`,
        enabled: true,
      });
      assert.equal(schedRes.ok, true, `Failed creating schedule: ${JSON.stringify(schedRes)}`);
      const sched = schedRes.data;
      const schedRun = await callControl(port, adminToken, 'POST', `/schedules/${sched.id}/run-now`, {});
      assert.equal(schedRun.ok, true);

      const swarm = (
        await callControl(port, adminToken, 'POST', '/swarms', {
          name: 'QA Round1 Swarm',
          mode: 'coordinator_workers',
          coordinatorBotId: 'bot_the_wisp',
          workerBotIds: [qaBot.id],
          maxRounds: 1,
        })
      ).data;
      const swarmRun = await callControl(port, adminToken, 'POST', `/swarms/${swarm.id}/run`, {
        goal: 'Verify swarm coordination',
        targetUrl: `${siteBaseUrl}/`,
      });
      assert.equal(swarmRun.data.status, 'completed');

      // MCP Hardening (Round 2): disabled MCP server refuses execution & empty toolIds refuses external tools
      const disableSrv = await callControl(port, adminToken, 'POST', '/mcp/servers', {
        id: srv.id,
        name: 'QA Stdio MCP',
        transport: 'stdio',
        command: process.execPath,
        args: [mockMcpScript],
        enabled: false,
        requiresApproval: false,
      });
      assert.equal(disableSrv.ok, true);
      const disabledRun = await callControl(port, adminToken, 'POST', `/bots/${qaBot.id}/run`, {
        prompt: `use tool ${mcpTool.id} {"text":"must-not-run-disabled"}`,
        targetUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      });
      assert.ok(
        !disabledRun.ok || disabledRun.data?.status === 'failed',
        `Disabled MCP server must fail execution: ${JSON.stringify(disabledRun)}`,
      );
      assert.ok(!JSON.stringify(disabledRun).includes('QA_MCP_RESULT:must-not-run-disabled'));

      const reenableSrv = await callControl(port, adminToken, 'POST', '/mcp/servers', {
        id: srv.id,
        name: 'QA Stdio MCP',
        transport: 'stdio',
        command: process.execPath,
        args: [mockMcpScript],
        enabled: true,
        requiresApproval: false,
      });
      assert.equal(reenableSrv.ok, true);

      const cliHardeningTool = (
        await callControl(port, adminToken, 'POST', '/tools', {
          name: 'QA LocalCli Guard Check',
          kind: 'local_cli',
          description: 'Must not run for empty toolIds bot',
          actionCategory: 'low_risk',
          requiresApproval: false,
          config: { command: process.execPath, args: ['-e', 'process.stdout.write("CLI_RAN")'] },
        })
      ).data;
      const emptyToolsBot = (
        await callControl(port, adminToken, 'POST', '/bots', {
          name: 'QA Empty ToolIds Bot',
          role: 'worker',
          systemPrompt: 'Should only run built-in browser tools.',
          providerId: 'local_demo',
          profileId: 'prof_personal',
          toolIds: [],
          defaultUrl: `${siteBaseUrl}/`,
          maxSteps: 1,
        })
      ).data;
      const blockedMcpRun = await callControl(port, adminToken, 'POST', `/bots/${emptyToolsBot.id}/run`, {
        prompt: `use tool ${mcpTool.id} {"text":"empty-toolids-blocked"}`,
        targetUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      });
      assert.equal(blockedMcpRun.ok, false, 'Bot with empty toolIds must reject McpReference');
      const blockedCliRun = await callControl(port, adminToken, 'POST', `/bots/${emptyToolsBot.id}/run`, {
        prompt: `use tool ${cliHardeningTool.id} {}`,
        targetUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      });
      assert.equal(blockedCliRun.ok, false, 'Bot with empty toolIds must reject LocalCli');

      const delSrv = await callControl(port, adminToken, 'DELETE', `/mcp/servers/${srv.id}`);
      assert.equal(delSrv.ok, true);
      const toolsAfterDel = await callControl(port, adminToken, 'GET', '/tools');
      assert.ok(!toolsAfterDel.data.some((tl) => tl.id === mcpTool.id));

      // 6) Skill Exporter (all 6 targets + zero-secret guarantee)
      const sentinelSecret = 'sk-qa-sentinel-987654321';
      await callControl(port, adminToken, 'POST', '/ai/providers', {
        id: 'qa_secret_prov',
        name: 'QA Secret Prov',
        provider: 'local_openai_compat',
        endpoint: 'http://127.0.0.1:1/v1',
        model: 'gpt-4o-mini',
        apiKey: sentinelSecret,
        isLocal: true,
        enabled: true,
      });
      for (const target of [
        'antigravity',
        'claude_code',
        'codex',
        'hermes',
        'universal_skill_md',
        'json_manifest',
      ]) {
        const exp = await callControl(port, adminToken, 'POST', '/ai/export-skill', {
          target,
          skillName: 'wisp-browser',
        });
        assert.equal(exp.ok, true, `Export failed for ${target}`);
        const blob = JSON.stringify(exp.data);
        assert.ok(!blob.includes(sentinelSecret) && !blob.includes(adminToken), `Secret leaked in ${target}`);
      }

      // 7) Vault DPAPI save/reveal/export/delete + zero plaintext on disk
      const pwSecret = 'QaVaultSecret#2026!';
      const pw = (
        await callControl(port, adminToken, 'POST', '/passwords', {
          profileId: 'prof_personal',
          siteName: 'QA Vault Site',
          url: `${siteBaseUrl}/login`,
          username: 'qa@wisp.test',
          password: pwSecret,
        })
      ).data;
      const rev = await callControl(port, adminToken, 'POST', `/passwords/${pw.id}/reveal`, {});
      assert.equal(rev.data.password, pwSecret);
      const vaultEncPath = path.join(dirC, 'passwords.enc.json');
      if (fs.existsSync(vaultEncPath)) {
        assert.ok(!fs.readFileSync(vaultEncPath, 'utf8').includes(pwSecret), 'Vault file leaked plaintext!');
      }
      const expEnc = await callControl(port, adminToken, 'POST', '/passwords/export', {
        profileId: 'prof_personal',
        format: 'encrypted_json',
      });
      assert.equal(expEnc.ok, true);
      const delPw = await callControl(port, adminToken, 'DELETE', `/passwords/${pw.id}`);
      assert.equal(delPw.ok, true);

      // 8) VPN + AdBlock + DataSaver
      const vpnCfg = await callControl(port, adminToken, 'POST', '/vpn/configure', {
        enabled: false,
        scope: 'browser',
        protocol: 'socks5',
        host: '127.0.0.1',
        port: vpnProxyPort,
        bypassLocalhost: false,
        killSwitch: true,
        dnsLeakProtection: true,
        webrtcPolicy: 'disable_non_proxied_udp',
      });
      assert.equal(vpnCfg.ok, true);
      const vpnConn = await callControl(port, adminToken, 'POST', '/vpn/connect', {});
      assert.equal(vpnConn.ok, true);
      assert.equal(vpnConn.data.status, 'connected');
      await callControl(port, adminToken, 'POST', '/vpn/disconnect', {});

      const abCfg = await callControl(port, adminToken, 'POST', '/adblock/configure', {
        profileId: 'prof_personal',
        enabled: true,
        allowlistHost: '127.0.0.1',
      });
      assert.equal(abCfg.ok, true);

      const dsCfg = await callControl(port, adminToken, 'POST', '/datasaver/configure', {
        profileId: 'prof_personal',
        enabled: true,
        blockPrefetch: true,
      });
      assert.equal(dsCfg.ok, true);
      const dsReset = await callControl(port, adminToken, 'POST', '/datasaver/reset', {});
      assert.equal(dsReset.ok, true);

      // 9) Security: scoped agent + high-risk approval + audit query
      await callControl(port, adminToken, 'POST', '/profiles/select', { profileId: 'prof_personal' });
      const agent = (
        await callControl(port, adminToken, 'POST', '/agents', {
          name: 'qa-scoped-agent',
          allowedProfileIds: ['prof_personal'],
          allowedActions: ['low_risk', 'send_message'],
        })
      ).data;
      const navActions = await callControl(
        port,
        agent.token,
        'POST',
        '/navigate',
        { profileId: 'prof_personal', url: `${siteBaseUrl}/actions` },
        'prof_personal',
      );
      assert.equal(navActions.ok, true);
      const deniedMsg = await callControl(
        port,
        agent.token,
        'POST',
        '/page/click',
        {
          profileId: 'prof_personal',
          role: 'button',
          name: 'Send Message',
        },
        'prof_personal',
      );
      assert.equal(deniedMsg.ok, false);
      assert.equal(deniedMsg.error.code, 'APPROVAL_REQUIRED');
      const apprId = deniedMsg.error.details.approvalId;
      const resolved = await callControl(port, adminToken, 'POST', `/approvals/${apprId}/resolve`, {
        decision: 'approved',
      });
      assert.equal(resolved.ok, true);
      console.log('[QA Test C] approval resolved, executing /page/click...');
      const allowedMsg = await callControl(
        port,
        agent.token,
        'POST',
        '/page/click',
        {
          profileId: 'prof_personal',
          role: 'button',
          name: 'Send Message',
          approvalId: apprId,
        },
        'prof_personal',
      );
      assert.equal(allowedMsg.ok, true);

      console.log('[QA Test C] querying logs + Round 2 P0/P1 authz + password leak + CLI + MCP 36 tools...');
      const logs = await callControl(port, adminToken, 'GET', '/logs?limit=20');
      assert.ok(logs.data.length >= 1);

      // Round 2 P0/P1 Agent Authz Regressions (must return HTTP 403, ok: false)
      const pwGuard = (
        await callControl(port, adminToken, 'POST', '/passwords', {
          profileId: 'prof_personal',
          siteName: 'Authz Autofill Guard',
          url: `${siteBaseUrl}/login`,
          username: 'guard@wisp.test',
          password: 'GuardSecretPassword#99',
        })
      ).data;
      const agentDenials = [
        ['POST /session file://', await callControlWithStatus(port, agent.token, 'POST', '/session', { profileId: 'prof_personal', url: 'file:///C:/control-endpoint.json' }, 'prof_personal')],
        ['POST /tabs file://', await callControlWithStatus(port, agent.token, 'POST', '/tabs', { profileId: 'prof_personal', url: 'file:///C:/control-endpoint.json' }, 'prof_personal')],
        ['POST /navigate file://', await callControlWithStatus(port, agent.token, 'POST', '/navigate', { profileId: 'prof_personal', url: 'file:///C:/control-endpoint.json' }, 'prof_personal')],
        ['POST /passwords/{id}/autofill', await callControlWithStatus(port, agent.token, 'POST', `/passwords/${pwGuard.id}/autofill`, { profileId: 'prof_personal' }, 'prof_personal')],
        ['POST /swarms/{id}/run', await callControlWithStatus(port, agent.token, 'POST', `/swarms/${swarm.id}/run`, { goal: 'agent blocked' })],
        ['POST /swarms/runs/{id}/cancel', await callControlWithStatus(port, agent.token, 'POST', `/swarms/runs/${swarmRun.data.id}/cancel`, {})],
        ['GET /bots/runs', await callControlWithStatus(port, agent.token, 'GET', '/bots/runs')],
        ['GET /bots/reports', await callControlWithStatus(port, agent.token, 'GET', '/bots/reports')],
        ['GET /swarms/runs', await callControlWithStatus(port, agent.token, 'GET', '/swarms/runs')],
        ['GET /swarms/runs/{id}', await callControlWithStatus(port, agent.token, 'GET', `/swarms/runs/${swarmRun.data.id}`)],
        ['GET /logs', await callControlWithStatus(port, agent.token, 'GET', '/logs?limit=5')],
        ['POST /ai/connect', await callControlWithStatus(port, agent.token, 'POST', '/ai/connect', {})],
      ];
      for (const [label, res] of agentDenials) {
        assert.equal(res.status, 403, `${label} expected HTTP 403, got ${res.status}: ${JSON.stringify(res.body)}`);
        assert.equal(res.body.ok, false, `${label} expected ok=false`);
      }
      await callControl(port, adminToken, 'DELETE', `/passwords/${pwGuard.id}`);

      // Round 4 P1 #1 Scoped Agent Profile Isolation check across GET /profiles, GET /session, POST /session
      const isolatedProf = (await callControl(port, adminToken, 'POST', '/profiles', { name: 'QA Isolated' })).data;
      assert.ok(isolatedProf && isolatedProf.id);
      const isolatedTab = (
        await callControl(port, adminToken, 'POST', '/tabs', {
          profileId: isolatedProf.id,
          url: `${siteBaseUrl}/dashboard`,
        }, isolatedProf.id)
      ).data;
      assert.ok(isolatedTab && isolatedTab.id);

      const agentProfs = await callControl(port, agent.token, 'GET', '/profiles');
      assert.equal(agentProfs.ok, true);
      assert.deepEqual(agentProfs.data.map((p) => p.id), ['prof_personal'], 'GET /profiles for scoped agent must return ONLY allowed profiles');

      const agentGetSession = await callControl(port, agent.token, 'GET', '/session', undefined, 'prof_personal');
      assert.equal(agentGetSession.ok, true);
      assert.deepEqual(
        agentGetSession.data.profiles.map((p) => p.id),
        ['prof_personal'],
        'GET /session must filter profiles to allowedProfileIds',
      );
      assert.ok(
        agentGetSession.data.tabs.every((tb) => tb.profileId === 'prof_personal') &&
          !JSON.stringify(agentGetSession.data).includes(isolatedProf.id) &&
          !JSON.stringify(agentGetSession.data).includes('/dashboard'),
        'GET /session must NOT leak QA Isolated profile, tab, or /dashboard URL',
      );

      const agentPostSession = await callControl(port, agent.token, 'POST', '/session', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/`,
      }, 'prof_personal');
      assert.equal(agentPostSession.ok, true);
      assert.deepEqual(
        agentPostSession.data.profiles.map((p) => p.id),
        ['prof_personal'],
        'POST /session must filter profiles to allowedProfileIds',
      );
      assert.ok(
        agentPostSession.data.tabs.every((tb) => tb.profileId === 'prof_personal') &&
          !JSON.stringify(agentPostSession.data).includes(isolatedProf.id) &&
          !JSON.stringify(agentPostSession.data).includes('/dashboard'),
        'POST /session must NOT leak QA Isolated profile, tab, or /dashboard URL',
      );

      // Round 3 P1 Bot WebSubscription Non-Execution check
      await callControl(port, adminToken, 'POST', '/navigate', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/`,
      }, 'prof_personal');
      const subBot = (
        await callControl(port, adminToken, 'POST', '/bots', {
          name: 'QA Subscription Echo Guard Bot',
          role: 'worker',
          systemPrompt: 'Summarize only.',
          providerId: 'sub_chatgpt',
          profileId: 'prof_personal',
          toolIds: ['tool_read_page'],
          defaultUrl: `${siteBaseUrl}/`,
          maxSteps: 1,
        })
      ).data;
      const subBotRun = await callControl(port, adminToken, 'POST', `/bots/${subBot.id}/run`, {
        prompt: `ACTION_REQUEST: {"action":"navigate","url":"${siteBaseUrl}/actions"}`,
        targetUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      });
      assert.equal(subBotRun.ok, true);
      const tabsAfterSubBot = await callControl(port, adminToken, 'GET', '/tabs?profileId=prof_personal');
      const activeUrlAfterSubBot = tabsAfterSubBot.data?.find((x) => x.isActive)?.url || '';
      assert.ok(
        !activeUrlAfterSubBot.includes('/actions'),
        `WebSubscription bot must NEVER execute ACTION_REQUEST navigate: activeUrl=${activeUrlAfterSubBot}`,
      );

      // Round 2 Password Leak Prevention on /login
      const navLogin = await callControl(port, adminToken, 'POST', '/navigate', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/login`,
      }, 'prof_personal');
      assert.equal(navLogin.ok, true);
      const pwSentinel = 'UltraSecretPass#99';
      const typedPw = await callControl(port, adminToken, 'POST', '/page/type', {
        profileId: 'prof_personal',
        selector: '#password',
        text: pwSentinel,
        isSecret: true,
      }, 'prof_personal');
      assert.equal(typedPw.ok, true);
      const readLogin = await callControl(port, adminToken, 'POST', '/page/read', {
        profileId: 'prof_personal',
      }, 'prof_personal');
      assert.equal(readLogin.ok, true);
      const readBlob = JSON.stringify(readLogin.data);
      assert.ok(!readBlob.includes(pwSentinel), 'Password input value leaked via /page/read content or interactiveElements!');

      // Round 2 Omnibox localhost:PORT normalization check (backend + chrome.html helpers)
      const navLocalhost = await callControl(port, adminToken, 'POST', '/navigate', {
        profileId: 'prof_personal',
        url: `localhost:${sitePort}/`,
      }, 'prof_personal');
      assert.equal(navLocalhost.ok, true);
      const personalTabsAfterNav = await callControl(port, adminToken, 'GET', '/tabs?profileId=prof_personal');
      const resolvedLocalhostUrl = navLocalhost.data?.finalUrl || navLocalhost.data?.url || navLocalhost.data?.tab?.url || personalTabsAfterNav.data?.find((x) => x.isActive)?.url || '';
      assert.match(resolvedLocalhostUrl, new RegExp(`^http://localhost:${sitePort}/`));

      const chromeHtmlRaw = fs.readFileSync(
        path.join(PROJECT_ROOT, 'rust', 'crates', 'browser-app', 'ui', 'chrome.html'),
        'utf8',
      );
      const scriptOpen = '<script>';
      const scriptStart = chromeHtmlRaw.indexOf(scriptOpen);
      const scriptEnd =
        scriptStart >= 0 ? chromeHtmlRaw.indexOf('</script>', scriptStart + scriptOpen.length) : -1;
      assert.ok(scriptStart >= 0 && scriptEnd > scriptStart, 'Expected <script> block in chrome.html');
      const scriptBody = chromeHtmlRaw.slice(scriptStart + scriptOpen.length, scriptEnd);
      const helperSnippet = scriptBody.match(/const NON_WEB_DOC_EXTS[\s\S]*?function isWebSearchQuery[\s\S]*?function normalizeUrlInput[\s\S]*?\n\s{8}\}/);
      assert.ok(helperSnippet, 'Expected NON_WEB_DOC_EXTS + isWebSearchQuery + normalizeUrlInput helpers in chrome.html');
      const fnFactory = new Function(`${helperSnippet[0]}; return { isWebSearchQuery, normalizeUrlInput };`);
      const { isWebSearchQuery, normalizeUrlInput } = fnFactory();
      assert.equal(isWebSearchQuery('about:blank'), false);
      assert.equal(normalizeUrlInput('about:blank', { searchEngine: 'duckduckgo' }), 'about:blank');
      const mailtoNormalized = normalizeUrlInput('mailto:a@b.com', { searchEngine: 'duckduckgo' });
      assert.ok(
        !mailtoNormalized.startsWith('https://mailto:'),
        `mailto:a@b.com must never normalize to https://mailto:..., got ${mailtoNormalized}`,
      );
      assert.equal(isWebSearchQuery('README.md'), true);
      assert.match(normalizeUrlInput('README.md', { searchEngine: 'duckduckgo' }), /duckduckgo\.com\/\?q=README\.md/);
      assert.equal(isWebSearchQuery('config.json'), true);
      assert.match(normalizeUrlInput('config.json', { searchEngine: 'duckduckgo' }), /duckduckgo\.com\/\?q=config\.json/);
      assert.equal(isWebSearchQuery('example.com/report.pdf'), false);
      assert.equal(normalizeUrlInput('example.com/report.pdf', { searchEngine: 'duckduckgo' }), 'https://example.com/report.pdf');
      assert.equal(isWebSearchQuery('localhost:3000'), false);
      assert.equal(normalizeUrlInput('localhost:3000', { searchEngine: 'duckduckgo' }), 'http://localhost:3000');
      assert.equal(isWebSearchQuery('node.js tutorial'), true);
      assert.match(
        normalizeUrlInput('node.js tutorial', { searchEngine: 'duckduckgo' }),
        /duckduckgo\.com\/\?q=node\.js/,
      );

      // 10) CLI subcommands + 36-tool MCP sweep (plus zero stray stdout verified by StdioClientTransport)
      const cliProfs = await runCli(['profiles', 'list'], { dataDir: dirC, port });
      assert.equal(cliProfs.parsed.ok, true);
      const cliSet = await runCli(['settings', 'get'], { dataDir: dirC, port });
      assert.equal(cliSet.parsed.ok, true);
      const cliRep = await runCli(['bot', 'reports', '--limit', '10'], { dataDir: dirC, port });
      assert.equal(cliRep.parsed.ok, true);
      const cliExp = await runCli(['ai', 'export-skill', '--target', 'antigravity', '--json'], {
        dataDir: dirC,
        port,
      });
      assert.equal(cliExp.parsed.ok, true);
      const cliMcp = await runCli(['mcp-servers', 'list'], { dataDir: dirC, port });
      assert.equal(cliMcp.parsed.ok, true);

      const mcpList = await mcp.client.listTools();
      assert.equal(mcpList.tools.length, 36, `Expected 36 MCP tools, got ${mcpList.tools.length}`);
      const mcpProfiles = await callMcpTool(mcp.client, 'list_profiles', {});
      assert.equal(mcpProfiles.ok, true, `MCP list_profiles failed: ${JSON.stringify(mcpProfiles)}`);
      console.log('[QA Test C] complete, entering finally cleanup...');
    } finally {
      if (mcp) await mcp.close();
      if (browser) await browser.stop();
      await cleanupDir(dirC);
    }
  });

  await t.test('Test D — Full Round 2 Visual Screenshot Matrix (remaining 10 of 14 screenshots + Vault Generator slider)', async () => {
    const dirD = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-qa-d-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: dirD, headless: false });
      await sleep(2800); // Allow startup auto-connect + live quotas to populate

      // Seed data for screenshots: custom AI server (for Tools & MCP), Vault entry, Bot + Swarm run
      const uiMcpSrv = (
        await callControl(headed.port, headed.adminToken, 'POST', '/mcp/servers', {
          name: 'QA Stdio MCP',
          transport: 'stdio',
          command: process.execPath,
          args: [mockMcpScript],
          enabled: true,
          requiresApproval: false,
        })
      ).data;
      await callControl(headed.port, headed.adminToken, 'POST', `/mcp/servers/${uiMcpSrv.id}/sync`, {});

      await callControl(headed.port, headed.adminToken, 'POST', '/passwords', {
        profileId: 'prof_personal',
        siteName: 'Wisp Demo Vault',
        url: `${siteBaseUrl}/login`,
        username: 'alex@wisp.test',
        password: 'DemoPassword#2026',
      });

      const uiBot = (
        await callControl(headed.port, headed.adminToken, 'POST', '/bots', {
          name: 'QA Research Scout',
          role: 'researcher',
          systemPrompt: 'Summarize links cleanly.',
          providerId: 'local_demo',
          profileId: 'prof_personal',
          personalityId: 'pers_concise_analyst',
          skillIds: ['skill_web_research', 'skill_qa'],
          toolIds: ['tool_read_page', 'tool_extract_links'],
          defaultUrl: `${siteBaseUrl}/`,
          maxSteps: 1,
        })
      ).data;
      const uiSwarm = (
        await callControl(headed.port, headed.adminToken, 'POST', '/swarms', {
          name: 'Wisp QA Swarm',
          mode: 'coordinator_workers',
          coordinatorBotId: 'bot_the_wisp',
          workerBotIds: [uiBot.id],
          maxRounds: 1,
        })
      ).data;
      await callControl(headed.port, headed.adminToken, 'POST', `/swarms/${uiSwarm.id}/run`, {
        goal: 'Verify Round 1 Swarm Board & Master Bot Reports',
        targetUrl: `${siteBaseUrl}/`,
      });

      // Seed a scoped agent & audit entry so Security drawer shows live Agents + Audit Log entries
      await callControl(headed.port, headed.adminToken, 'POST', '/agents', {
        name: 'qa-ui-auditor-agent',
        allowedProfileIds: ['prof_personal'],
        allowedActions: ['low_risk'],
      });

      // Round 3 P1 computeDrawerStateKey Data Saver Reset Counters check in headed Saver drawer
      await callControl(headed.port, headed.adminToken, 'POST', '/datasaver/configure', {
        profileId: 'prof_personal',
        enabled: true,
        blockPrefetch: true,
      });
      await callControl(headed.port, headed.adminToken, 'POST', '/navigate', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/benchmark`,
      }, 'prof_personal');
      await sleep(700);
      const saverRes = await runUiaPowershell(
        headed.pid,
        `
        $saverBtn = FindBtn $null 'Saver' $null $null
        ClickElMouse $saverBtn | Out-Null
        $resetBtn = FindBtn 'Reset Counters' $null $null $null
        $textCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
          [System.Windows.Automation.ControlType]::Text
        )
        function ReadMetricVal($lbl) {
          $texts = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $textCond)
          for ($idx = 1; $idx -lt $texts.Count; $idx++) {
            if ($texts[$idx].Current.Name -eq $lbl) {
              $prev = $texts[$idx - 1].Current.Name
              if ($prev) { return $prev }
            }
          }
          return ''
        }
        $reqBefore = ''
        for ($i = 0; $i -lt 15; $i++) {
          $reqBefore = ReadMetricVal 'Requests'
          if ($reqBefore -and $reqBefore -ne '0') { break }
          Start-Sleep -Milliseconds 150
        }
        ClickElMouse $resetBtn | Out-Null
        $reqAfter = ''
        for ($i = 0; $i -lt 20; $i++) {
          Start-Sleep -Milliseconds 150
          $reqAfter = ReadMetricVal 'Requests'
          if ($reqAfter -eq '0') { break }
        }
        $closeCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          'drawer-close-btn'
        )
        $closeEl = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $closeCond)
        if ($closeEl) { ClickElMouse $closeEl | Out-Null }
        @{ reqBefore = $reqBefore; reqAfter = $reqAfter } | ConvertTo-Json -Compress
        `,
        30000,
      );
      console.log('[QA Test D datasaver reset]', JSON.stringify(saverRes));
      assert.ok(saverRes.reqBefore && saverRes.reqBefore !== '0', `Expected non-zero Requests before reset, got ${saverRes.reqBefore}`);
      assert.equal(saverRes.reqAfter, '0', `Expected Requests to update to '0' in Saver drawer after Reset Counters, got ${saverRes.reqAfter}`);
      await callControl(headed.port, headed.adminToken, 'POST', '/datasaver/configure', {
        profileId: 'prof_personal',
        enabled: false,
      });

      // Open a fresh about:blank tab so Start Page (#wisp-start-page) is active for Start Dark / Start Light / Wisp AI shots
      await callControl(
        headed.port,
        headed.adminToken,
        'POST',
        '/tabs',
        { profileId: 'prof_personal', url: 'about:blank' },
        'prof_personal',
      );

      // 1) qa_r4_start_dark.png (Ignis Fatuus Dark Start Page)
      await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        userDisplayName: 'Alex',
        themeId: 'ignis_fatuus',
        colorMode: 'dark',
        showStartPageWallpaper: true,
        wallpaperDimPercent: 38,
        searchEngine: 'custom',
        customSearchUrl: `${siteBaseUrl}/?q={q}`,
      });
      await sleep(700);
      await invokeUiaStepsAndCapture(
        headed.pid,
        [],
        path.join(ARTIFACT_DIR, 'qa_r4_start_dark.png'),
      );

      // 2) qa_r4_start_light.png (Foxfire Glade Light Start Page)
      await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        themeId: 'foxfire_glade',
        colorMode: 'light',
      });
      await sleep(700);
      await invokeUiaStepsAndCapture(
        headed.pid,
        [],
        path.join(ARTIFACT_DIR, 'qa_r4_start_light.png'),
      );

      // 9) qa_r4_settings_appearance_light.png (Settings -> Appearance Light Mode with 7 Wisp thumbnails)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [{ contains: 'Settings', expectButton: 'Ignis Fatuus' }],
        path.join(ARTIFACT_DIR, 'qa_r4_settings_appearance_light.png'),
      );

      // Round 4 Settings Sub-tabs Fit Check: verify 'AI & Bots' fits visibly inside drawer right edge
      const settingsSubGeom = await runUiaPowershell(
        headed.pid,
        `
        $closeCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          'drawer-close-btn'
        )
        $closeEl = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $closeCond)
        if (-not $closeEl) { throw "drawer-close-btn not found in Settings drawer" }
        $closeRect = $closeEl.Current.BoundingRectangle
        $aiBotsBtn = FindBtn 'AI & Bots' $null $null $null
        $aiBotsRect = $aiBotsBtn.Current.BoundingRectangle
        @{
          aiBotsLeft = [Math]::Round($aiBotsRect.Left, 2)
          aiBotsRight = [Math]::Round($aiBotsRect.Right, 2)
          aiBotsWidth = [Math]::Round($aiBotsRect.Width, 2)
          closeRight = [Math]::Round($closeRect.Right, 2)
        } | ConvertTo-Json -Compress
        `,
        20000,
      );
      console.log('[QA Test D settings subtab geometry]', JSON.stringify(settingsSubGeom));
      assert.ok(
        settingsSubGeom.aiBotsWidth >= 40 && settingsSubGeom.aiBotsRight <= settingsSubGeom.closeRight + 6,
        `Expected 'AI & Bots' sub-tab to fit unclipped inside Settings drawer: ${JSON.stringify(settingsSubGeom)}`,
      );

      // 12) qa_r4_vault_light.png (Vault drawer in Light Mode)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [{ contains: 'Vault', expectButton: 'Filter' }],
        path.join(ARTIFACT_DIR, 'qa_r4_vault_light.png'),
      );

      // Verify Vault Generator slider adjustment stays responsive without throwing or resetting
      const sliderRes = await runUiaPowershell(
        headed.pid,
        `
        $genTab = FindBtn 'Generator' $null $null $null
        ClickElMouse $genTab | Out-Null
        $null = FindBtn 'Regenerate' $null $null $null
        $sliderCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
          [System.Windows.Automation.ControlType]::Slider
        )
        $slider = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $sliderCond)
        if (-not $slider) { throw "Vault Generator slider not found" }
        $rvp = $slider.GetCurrentPattern([System.Windows.Automation.RangeValuePattern]::Pattern)
        $rvp.SetValue(28)
        Start-Sleep -Milliseconds 650
        $valAfter = $slider.GetCurrentPattern([System.Windows.Automation.RangeValuePattern]::Pattern).Current.Value
        @{ sliderVal = $valAfter } | ConvertTo-Json -Compress
        `,
        30000,
      );
      assert.equal(sliderRes.sliderVal, 28, `Expected Vault Generator slider to stay at 28, got ${sliderRes.sliderVal}`);

      // 13) qa_r4_security_light.png (Security drawer Light Mode: Scoped Agents, Approvals & Audit Log)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [{ name: 'Security', expectButton: 'Create Token' }],
        path.join(ARTIFACT_DIR, 'qa_r4_security_light.png'),
      );

      // Round 3 P1 UI Layout Regression: verify drawer close '×' does not overlap Security tab
      const secGeom = await runUiaPowershell(
        headed.pid,
        `
        $closeCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          'drawer-close-btn'
        )
        $closeEl = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $closeCond)
        if (-not $closeEl) { throw "drawer-close-btn not found in Security drawer" }
        $closeRect = $closeEl.Current.BoundingRectangle
        $secTabRect = $null
        $allBtns = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
        foreach ($b in $allBtns) {
          if ($b.Current.Name -eq 'Security') {
            $br = $b.Current.BoundingRectangle
            if (-not [double]::IsNaN($br.Top) -and [Math]::Abs($br.Top - $closeRect.Top) -le 18) {
              $secTabRect = $br
              break
            }
          }
        }
        if (-not $secTabRect) { throw "Security tab inside #drawer-tabs not found" }
        @{
          closeLeft = [Math]::Round($closeRect.Left, 2)
          closeRight = [Math]::Round($closeRect.Right, 2)
          securityLeft = [Math]::Round($secTabRect.Left, 2)
          securityRight = [Math]::Round($secTabRect.Right, 2)
        } | ConvertTo-Json -Compress
        `,
        20000,
      );
      console.log('[QA Test D drawer-close-btn geometry]', JSON.stringify(secGeom));
      assert.ok(
        secGeom.closeLeft >= secGeom.securityRight - 2,
        `Expected drawer-close-btn Left >= Security tab Right - 2, got ${JSON.stringify(secGeom)}`,
      );

      // Switch back to Dark Mode Ignis Fatuus for Dark shots (7, 8, 10, 11, 14)
      await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        themeId: 'ignis_fatuus',
        colorMode: 'dark',
      });
      await sleep(700);

      // 8) qa_r4_ai_usage_dark.png (AI Assistant -> Usage Live Quota Donut Rings)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [
          { name: 'AI Assistant', expectButton: 'Usage' },
          { name: 'Usage', action: 'mouse', expectButton: 'Reset Usage' },
        ],
        path.join(ARTIFACT_DIR, 'qa_r4_ai_usage_dark.png'),
      );

      // 7) qa_r4_bots_swarms_dark.png (Bots -> Swarms)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [
          { name: 'Bots', expectButton: 'Swarms' },
          { name: 'Swarms', action: 'mouse', expectButton: 'Create Swarm' },
        ],
        path.join(ARTIFACT_DIR, 'qa_r4_bots_swarms_dark.png'),
      );

      // 10) qa_r4_settings_tools_mcp_dark.png (Settings -> Tools & MCP)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [
          { contains: 'Settings', expectButton: 'Tools & MCP' },
          { name: 'Tools & MCP', action: 'mouse', expectButton: 'Add MCP Server' },
        ],
        path.join(ARTIFACT_DIR, 'qa_r4_settings_tools_mcp_dark.png'),
      );

      // 11) qa_r4_settings_skill_exporter_dark.png (Settings -> AI & Bots -> Skill Exporter)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [
          { name: 'AI & Bots', action: 'mouse', expectButton: 'Generate Skill Preview' },
          { name: 'Generate Skill Preview', action: 'mouse', expectButton: 'Copy SKILL.md' },
          { name: 'Write Bundle to Folder', action: 'scrollIntoView' },
        ],
        path.join(ARTIFACT_DIR, 'qa_r4_settings_skill_exporter_dark.png'),
      );

      // 14) qa_r4_split_search_dark.png (Open Wisp AI -> search question -> Split View)
      await invokeUiaStepsAndCapture(
        headed.pid,
        [
          { contains: 'Wisp AI', action: 'mouse', expectButton: 'Dock to Sidebar' },
          { automationId: 'wisp-ai-prompt-input', action: 'setValue', text: 'find me wisp products' },
          { name: 'Send', action: 'mouse', expectButton: 'Expand Window' },
        ],
        path.join(ARTIFACT_DIR, 'qa_r4_split_search_dark.png'),
      );
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(dirD);
    }
  });
});
