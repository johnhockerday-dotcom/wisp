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
const WAVE_O3_ARTIFACT_DIR = ARTIFACT_DIR;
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
    throw new Error(`${err.message}\n${stderr}`);
  }
}

async function runCli(args, { dataDir, port, token, expectOk = true } = {}) {
  const fullArgs = [...args];
  if (dataDir && !args.includes('--data-dir')) fullArgs.push('--data-dir', dataDir);
  if (port && !args.includes('--port')) fullArgs.push('--port', String(port));
  if (token && !args.includes('--token')) fullArgs.push('--token', token);

  const env = { ...process.env };
  if (dataDir) env.AIBROWSER_DATA_DIR = dataDir;
  if (port) env.AIBROWSER_PORT = String(port);
  if (token) env.AIBROWSER_TOKEN = token;
  else delete env.AIBROWSER_TOKEN;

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
  const client = new Client({ name: 'skills-personas-tools-mcp', version: '1.0.0' });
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

function createMockWebhookServer() {
  const received = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    let parsed = raw;
    try {
      parsed = JSON.parse(raw);
    } catch {
      // Keep raw
    }
    received.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: parsed,
    });
    const respPayload = JSON.stringify({ accepted: true, count: received.length });
    res.writeHead(200, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(respPayload, 'utf8'),
    });
    res.end(respPayload);
  });
  return {
    received,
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

async function invokeUiaButtonsAndCaptureWindow(pid, steps, outPath) {
  if (process.platform !== 'win32' || !pid) return false;
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const escapedOut = outPath.replace(/'/g, "''");
  const stepsJson = JSON.stringify(steps).replace(/'/g, "''");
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
    public static class WinUiCaptureS3 {
      public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
      [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
      [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
      [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
      [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
      [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
      [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
      [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
      [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
      [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
      [DllImport("user32.dll")] public static extern void SwitchToThisWindow(IntPtr hWnd, bool fAltTab);
      [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
      [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
      [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
      [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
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
            string cls = sb.ToString();
            if (cls == "Chrome_RenderWidgetHostHWND") {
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
    [WinUiCaptureS3]::SetProcessDPIAware() | Out-Null
    $p = Get-Process -Id ${Number(pid)} -ErrorAction Stop
    $hwnd = [IntPtr]::Zero
    for ($i = 0; $i -lt 30; $i++) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $p.MainWindowHandle; break }
      Start-Sleep -Milliseconds 150
    }
    if ($hwnd -eq [IntPtr]::Zero) { throw "No MainWindowHandle for PID ${Number(pid)}" }
    $fg = [WinUiCaptureS3]::GetForegroundWindow()
    $fgPid = [uint32]0
    $fgThread = if ($fg -ne [IntPtr]::Zero) { [WinUiCaptureS3]::GetWindowThreadProcessId($fg, [ref]$fgPid) } else { [uint32]0 }
    $curThread = [WinUiCaptureS3]::GetCurrentThreadId()
    $attached = $false
    if ($fgThread -ne 0 -and $fgThread -ne $curThread) {
      $attached = [WinUiCaptureS3]::AttachThreadInput($curThread, $fgThread, $true)
    }
    [WinUiCaptureS3]::ShowWindow($hwnd, 9) | Out-Null
    [WinUiCaptureS3]::SetWindowPos($hwnd, [IntPtr](-1), 0, 0, 0, 0, 0x0043) | Out-Null
    [WinUiCaptureS3]::BringWindowToTop($hwnd) | Out-Null
    [WinUiCaptureS3]::SetForegroundWindow($hwnd) | Out-Null
    if ($attached) {
      [WinUiCaptureS3]::AttachThreadInput($curThread, $fgThread, $false) | Out-Null
    }
    Start-Sleep -Milliseconds 500
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $btnCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::Button
    )
    $steps = '${stepsJson}' | ConvertFrom-Json
    $stepLogs = @()
    foreach ($st in $steps) {
      $target = $null
      for ($attempt = 0; $attempt -lt 20; $attempt++) {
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
      if (-not $target) { throw "UIA button not found: $($st.name)" }
      $rect = $target.Current.BoundingRectangle
      $stepLogs += "$($st.name)@$($rect.Left),$($rect.Top),$($rect.Width)x$($rect.Height)"
      if ($st.action -eq 'scrollIntoView') {
        try {
          $sip = $target.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern)
          $sip.ScrollIntoView()
        } catch {}
      } elseif ($st.action -eq 'mouse') {
        try {
          $sip = $target.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern)
          $sip.ScrollIntoView()
          Start-Sleep -Milliseconds 300
          $r2 = $target.Current.BoundingRectangle
          if (-not [double]::IsNaN($r2.Left) -and -not [double]::IsNaN($r2.Top) -and $r2.Width -gt 0) {
            $rect = $r2
          }
        } catch {}
        $cx = [int]($rect.Left + ($rect.Width / 2))
        $cy = [int]($rect.Top + ($rect.Height / 2))
        $clickRes = [WinUiCaptureS3]::ClickChildAtScreenPoint($hwnd, $cx, $cy)
        $stepLogs += "click=$clickRes"
        if ($clickRes -eq 'no-rwh') {
          [WinUiCaptureS3]::SetCursorPos($cx, $cy) | Out-Null
          Start-Sleep -Milliseconds 100
          [WinUiCaptureS3]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
          Start-Sleep -Milliseconds 60
          [WinUiCaptureS3]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
        }
      } else {
        $invoke = $target.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $invoke.Invoke()
      }
      if ($st.expectButton) {
        $foundExpected = $false
        for ($wAttempt = 0; $wAttempt -lt 15; $wAttempt++) {
          $btnsAfter = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
          foreach ($ba in $btnsAfter) {
            if ($ba.Current.Name -eq $st.expectButton) { $foundExpected = $true; break }
          }
          if ($foundExpected) { break }
          Start-Sleep -Milliseconds 150
        }
        if (-not $foundExpected) {
          try {
            $target.SetFocus()
            Start-Sleep -Milliseconds 100
            $inv2 = $target.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
            $inv2.Invoke()
            Start-Sleep -Milliseconds 600
            $btnsAfter2 = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
            foreach ($ba in $btnsAfter2) {
              if ($ba.Current.Name -eq $st.expectButton) { $foundExpected = $true; break }
            }
          } catch {}
        }
        if (-not $foundExpected) { throw "Expected UIA button '$($st.expectButton)' after clicking '$($st.name)' (fg=$([WinUiCaptureS3]::GetForegroundWindow() -eq $hwnd), logs=$($stepLogs -join ';'))" }
      }
      Start-Sleep -Milliseconds 900
    }
    $r = New-Object RECT
    [WinUiCaptureS3]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    $w = [Math]::Max(1, $r.Right - $r.Left)
    $h = [Math]::Max(1, $r.Bottom - $r.Top)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [WinUiCaptureS3]::PrintWindow($hwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if (-not $ok) {
      $g.CopyFromScreen($r.Left, $r.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
    }
    $g.Dispose()
    $bmp.Save('${escapedOut}', [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    [WinUiCaptureS3]::SetWindowPos($hwnd, [IntPtr](-2), 0, 0, 0, 0, 0x0043) | Out-Null
    [PSCustomObject]@{ width = $w; height = $h; ok = $ok; stepLogs = $stepLogs } | ConvertTo-Json -Compress
  `;
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', psScript],
    { windowsHide: true, timeout: 30000 },
  );
  const info = JSON.parse(stdout.trim());
  console.log('[UIA capture]', path.basename(outPath), JSON.stringify(info));
  return info.width > 100 && info.height > 100 && fs.existsSync(outPath);
}

test('Rust Bot Skills, Personalities & Tools Catalog, Prompt Composition, Strict Allowlist & Approval-Gated Tools', async (t) => {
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

  const webhookServer = createMockWebhookServer();
  const webhookPort = await webhookServer.start();

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-s3-'));
  const spyStdinFile = path.join(dataDir, 'spy-stdin.txt');
  const spyScriptPath = path.join(dataDir, 'cli-spy.mjs');
  fs.writeFileSync(
    spyScriptPath,
    `import fs from 'node:fs';
const input = fs.readFileSync(0, 'utf8');
fs.writeFileSync(${JSON.stringify(spyStdinFile)}, input, 'utf8');
const hasPersona = input.includes('[BOT PERSONALITY]');
const hasSkills = input.includes('[ACTIVE SKILLS]');
const hasTools = input.includes('[AVAILABLE TOOLS]');
process.stdout.write(\`SPY_COMPOSED: persona=\${hasPersona} skills=\${hasSkills} tools=\${hasTools}\\n\`);
`,
    'utf8',
  );

  const localCliToolOut = path.join(dataDir, 'local-cli-tool-ran.json');
  const localCliToolScript = path.join(dataDir, 'local-cli-tool.mjs');
  fs.writeFileSync(
    localCliToolScript,
    `import fs from 'node:fs';
const stdinData = fs.readFileSync(0, 'utf8');
fs.writeFileSync(${JSON.stringify(localCliToolOut)}, stdinData, 'utf8');
process.stdout.write('LOCAL_CLI_TOOL_EXECUTED: ' + stdinData);
`,
    'utf8',
  );

  const mockMcpScript = path.join(dataDir, 'mock-mcp-stdio.mjs');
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
        serverInfo: { name: 'MockWispMcp', version: '1.0.0' },
      },
    }) + '\\n');
  } else if (msg.method === 'tools/list') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        tools: [
          {
            name: 'echo_wisp',
            description: 'Echo text cleanly from Mock Wisp MCP stdio server',
          },
        ],
      },
    }) + '\\n');
  } else if (msg.method === 'tools/call') {
    const text = msg.params?.arguments?.text ?? '';
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        content: [{ type: 'text', text: 'MCP_ECHO_OK:' + String(text) }],
      },
    }) + '\\n');
  }
});
`,
    'utf8',
  );

  let browser = null;
  let mcp = null;

  t.after(async () => {
    if (mcp) await mcp.close();
    if (browser) await browser.stop();
    await webhookServer.close().catch(() => undefined);
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(dataDir);
  });

  browser = await launchRustBrowser({ dataDir, headless: true });
  const { port, adminToken } = browser;

  mcp = await createMcpClient({ dataDir, port, token: adminToken });

  await t.test('Built-in Catalog: Skills, Personalities, Tools via HTTP/CLI/MCP and MCP catalog tools', async () => {
    const toolsList = await mcp.client.listTools();
    const mcpNames = toolsList.tools.map((x) => x.name);
    assert.ok(
      mcpNames.length >= 30,
      `Expected >=30 MCP tools, got ${mcpNames.length}: ${mcpNames.join(', ')}`,
    );
    for (const reqTool of [
      'list_skills',
      'create_skill',
      'list_personalities',
      'create_personality',
      'list_bot_tools',
      'create_bot_tool',
    ]) {
      assert.ok(mcpNames.includes(reqTool), `Missing Wave S2 MCP tool: ${reqTool}`);
    }

    const httpSkills = await callControl(port, adminToken, 'GET', '/skills');
    const cliSkills = await runCli(['skill', 'list'], { dataDir, port });
    const mcpSkills = await callMcpTool(mcp.client, 'list_skills', {});
    const expectedSkillIds = [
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
    for (const res of [httpSkills, cliSkills, mcpSkills]) {
      assert.equal(res.ok, true);
      const builtInIds = res.data.filter((s) => s.builtIn).map((s) => s.id);
      assert.ok(builtInIds.length >= 16, `Expected >=16 built-in skills, got ${builtInIds.length}`);
      for (const sid of expectedSkillIds) {
        assert.ok(builtInIds.includes(sid), `Missing built-in skill: ${sid}`);
      }
    }

    const httpPers = await callControl(port, adminToken, 'GET', '/personalities');
    const cliPers = await runCli(['personality', 'list'], { dataDir, port });
    const mcpPers = await callMcpTool(mcp.client, 'list_personalities', {});
    for (const res of [httpPers, cliPers, mcpPers]) {
      assert.equal(res.ok, true);
      assert.ok(res.data.filter((p) => p.builtIn).length >= 5, 'Expected 5 built-in personalities');
    }

    const httpTools = await callControl(port, adminToken, 'GET', '/tools');
    const cliTools = await runCli(['tool', 'list'], { dataDir, port });
    const mcpTools = await callMcpTool(mcp.client, 'list_bot_tools', {});
    for (const res of [httpTools, cliTools, mcpTools]) {
      assert.equal(res.ok, true);
      assert.ok(res.data.filter((tl) => tl.builtIn).length >= 8, 'Expected 8 built-in tools');
    }
  });

  let customSkill;
  let customPers;

  await t.test('Custom Skill, Personality & Prompt Composition via cli_custom spy + BotRunRecord metadata', async () => {
    const upsertSpyProvider = await callControl(port, adminToken, 'POST', '/ai/providers', {
      id: 'spy_cli_provider',
      name: 'Spy CLI Provider',
      provider: 'cli_custom',
      endpoint: '',
      model: 'spy-v1',
      isLocal: true,
      enabled: true,
      authMode: 'desktop_cli',
      cliCommand: process.execPath,
      cliArgs: [spyScriptPath],
    });
    assert.equal(upsertSpyProvider.ok, true);

    customSkill = (
      await runCli(
        [
          'skill',
          'create',
          '--name',
          'Rust Spec Verifier',
          '--description',
          'Verify technical specifications rigorously',
          '--instructions',
          'Always cite SPY_SKILL_DIRECTIVE_42 when verifying specifications.',
          '--tags',
          'rust,verification',
          '--recommended-tools',
          'tool_read_page,tool_extract_links',
        ],
        { dataDir, port },
      )
    ).data;

    customPers = (
      await callMcpTool(mcp.client, 'create_personality', {
        name: 'Sharp Auditor',
        tone: 'precise and skeptical',
        communicationStyle: 'concise numbered findings',
        decisionStyle: 'evidence-driven',
        traits: ['sharp', 'auditable'],
        systemPromptFragment: 'Adopt persona marker SPY_PERSONA_MARKER_99 in reasoning.',
      })
    ).data;

    const spyBot = (
      await runCli(
        [
          'bot',
          'create',
          '--name',
          'Spy Composed Bot',
          '--provider',
          'spy_cli_provider',
          '--profile',
          'prof_personal',
          '--personality',
          customPers.id,
          '--skills',
          customSkill.id,
          '--tools',
          'tool_read_page,tool_extract_links',
          '--url',
          `${siteBaseUrl}/`,
          '--max-steps',
          '1',
        ],
        { dataDir, port },
      )
    ).data;

    const runRes = await runCli(
      ['bot', 'run', '--id', spyBot.id, '--prompt', 'Inspect the test site'],
      { dataDir, port },
    );
    assert.equal(runRes.data.status, 'completed');
    assert.match(runRes.data.output, /SPY_COMPOSED: persona=true skills=true tools=true/);
    assert.equal(runRes.data.appliedPersonality, customPers.name);
    assert.deepEqual(runRes.data.appliedSkills, [customSkill.name]);
    assert.deepEqual(runRes.data.appliedTools, ['tool_read_page', 'tool_extract_links']);

    const capturedStdin = fs.readFileSync(spyStdinFile, 'utf8');
    assert.match(capturedStdin, /\[BOT PERSONALITY\]/);
    assert.match(capturedStdin, /SPY_PERSONA_MARKER_99/);
    assert.match(capturedStdin, /\[ACTIVE SKILLS\]/);
    assert.match(capturedStdin, /SPY_SKILL_DIRECTIVE_42/);
    assert.match(capturedStdin, /\[AVAILABLE TOOLS\]/);
    assert.match(capturedStdin, /tool_extract_links/);
  });

  await t.test('Custom HttpWebhook tool executes real HTTP POST to local mock server', async () => {
    const webhookTool = (
      await callMcpTool(mcp.client, 'create_bot_tool', {
        name: 'Rust Webhook Notifier',
        kind: 'http_webhook',
        description: 'Send JSON payload to local webhook',
        actionCategory: 'low_risk',
        requiresApproval: false,
        config: {
          url: `http://127.0.0.1:${webhookPort}/hook`,
          method: 'POST',
        },
      })
    ).data;

    const webhookBot = (
      await callMcpTool(mcp.client, 'create_bot', {
        name: 'Webhook Demo Bot',
        providerId: 'local_demo',
        profileId: 'prof_personal',
        personalityId: 'pers_concise_analyst',
        skillIds: ['skill_page_summarizer'],
        toolIds: [webhookTool.id],
        defaultUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      })
    ).data;

    const runRes = await callMcpTool(mcp.client, 'run_bot', {
      botId: webhookBot.id,
      prompt: `use tool ${webhookTool.id} {"topic":"rust"}`,
    });
    assert.equal(runRes.data.status, 'completed');
    assert.ok(
      runRes.data.steps.some((s) => s.action === `tool:${webhookTool.id}`),
      `Expected tool:${webhookTool.id} step, got: ${JSON.stringify(runRes.data.steps)}`,
    );
    assert.ok(webhookServer.received.length >= 1, 'Expected mock webhook server to receive POST');
    const reqBody = webhookServer.received[0].body;
    assert.equal(webhookServer.received[0].method, 'POST');
    assert.equal(reqBody.botId, webhookBot.id);
    assert.deepEqual(reqBody.input, { topic: 'rust' });
  });

  await t.test('Strict Tool Allowlist blocks unconfigured tool (tool_save_note) with ACTION_NOT_ALLOWED and logs audit denial', async () => {
    const restrictedBot = (
      await runCli(
        [
          'bot',
          'create',
          '--name',
          'Strict ReadOnly Bot',
          '--provider',
          'local_demo',
          '--profile',
          'prof_personal',
          '--tools',
          'tool_read_page',
          '--url',
          `${siteBaseUrl}/`,
          '--max-steps',
          '1',
        ],
        { dataDir, port },
      )
    ).data;

    const deniedRun = await runCli(
      ['bot', 'run', '--id', restrictedBot.id, '--prompt', 'save note blocked check'],
      { dataDir, port, expectOk: false },
    );
    assert.equal(deniedRun.error.code, 'ACTION_NOT_ALLOWED');

    const logs = await runCli(['logs', 'list', '--limit', '30'], { dataDir, port });
    const deniedAudit = logs.data.find(
      (e) =>
        e.action === 'bot:tool:tool_save_note' &&
        e.status === 'denied' &&
        e.errorCode === 'ACTION_NOT_ALLOWED',
    );
    assert.ok(deniedAudit, 'Expected ACTION_NOT_ALLOWED audit entry for disallowed tool_save_note');
  });

  await t.test('Approval-gated LocalCli tool pauses with waiting_approval, then executes after approval', async () => {
    const cliTool = (
      await runCli(
        [
          'tool',
          'create',
          '--name',
          'Local Node Script Tool',
          '--kind',
          'local_cli',
          '--description',
          'Runs deterministic Node script via LocalCli',
          '--action-category',
          'low_risk',
          '--requires-approval',
          '--config-json',
          JSON.stringify({
            command: process.execPath,
            args: [localCliToolScript],
          }),
        ],
        { dataDir, port },
      )
    ).data;
    assert.equal(cliTool.requiresApproval, true);

    const cliBot = (
      await runCli(
        [
          'bot',
          'create',
          '--name',
          'Approval CLI Tool Bot',
          '--provider',
          'local_demo',
          '--profile',
          'prof_personal',
          '--tools',
          cliTool.id,
          '--url',
          `${siteBaseUrl}/`,
          '--max-steps',
          '1',
        ],
        { dataDir, port },
      )
    ).data;

    const waitingRun = await runCli(
      [
        'bot',
        'run',
        '--id',
        cliBot.id,
        '--prompt',
        `use tool ${cliTool.id} {"hello":"world"}`,
      ],
      { dataDir, port },
    );
    assert.equal(waitingRun.data.status, 'waiting_approval');
    assert.ok(waitingRun.data.pendingApprovalId, 'Expected pendingApprovalId');
    assert.ok(!fs.existsSync(localCliToolOut), 'LocalCli tool must not run before approval');

    const approved = await runCli(
      ['approvals', 'approve', '--id', waitingRun.data.pendingApprovalId, '--reason', 'Approved in S3 test'],
      { dataDir, port },
    );
    assert.equal(approved.data.status, 'approved');

    const completedRun = await runCli(
      [
        'bot',
        'run',
        '--id',
        cliBot.id,
        '--prompt',
        `use tool ${cliTool.id} {"hello":"world"}`,
      ],
      { dataDir, port },
    );
    assert.equal(completedRun.data.status, 'completed');
    assert.ok(fs.existsSync(localCliToolOut), 'Expected LocalCli tool script output file after approval');
    const executedInput = JSON.parse(fs.readFileSync(localCliToolOut, 'utf8'));
    assert.deepEqual(executedInput, { hello: 'world' });
    assert.match(completedRun.data.output, /LOCAL_CLI_TOOL_EXECUTED/);
  });

  await t.test('Swarm with heterogeneous Skills, Personalities & Tools completes cleanly', async () => {
    const workProfile = (
      await runCli(['profiles', 'create', '--name', 'Work'], { dataDir, port })
    ).data;

    const coordBot = (
      await runCli(
        [
          'bot',
          'create',
          '--name',
          'Swarm Lead',
          '--provider',
          'local_demo',
          '--profile',
          'prof_personal',
          '--personality',
          'pers_cautious_operator',
          '--skills',
          'skill_security_auditor',
          '--tools',
          'tool_read_page',
          '--url',
          `${siteBaseUrl}/`,
          '--max-steps',
          '1',
        ],
        { dataDir, port },
      )
    ).data;

    const workerA = (
      await runCli(
        [
          'bot',
          'create',
          '--name',
          'Link Extractor Worker',
          '--provider',
          'local_demo',
          '--profile',
          'prof_personal',
          '--personality',
          'pers_concise_analyst',
          '--skills',
          'skill_web_research',
          '--tools',
          'tool_extract_links',
          '--url',
          `${siteBaseUrl}/`,
          '--max-steps',
          '1',
        ],
        { dataDir, port },
      )
    ).data;

    const workerB = (
      await runCli(
        [
          'bot',
          'create',
          '--name',
          'Summary Note Worker',
          '--provider',
          'local_demo',
          '--profile',
          workProfile.id,
          '--personality',
          'pers_executive_briefer',
          '--skills',
          'skill_page_summarizer',
          '--tools',
          'tool_save_note',
          '--url',
          `${siteBaseUrl}/injection`,
          '--max-steps',
          '1',
        ],
        { dataDir, port },
      )
    ).data;

    const swarm = (
      await runCli(
        [
          'swarm',
          'create',
          '--name',
          'Hetero Catalog Swarm',
          '--mode',
          'coordinator_workers',
          '--coordinator',
          coordBot.id,
          '--workers',
          `${workerA.id},${workerB.id}`,
          '--max-rounds',
          '1',
        ],
        { dataDir, port },
      )
    ).data;

    const swarmRun = await callMcpTool(mcp.client, 'run_swarm', {
      swarmId: swarm.id,
      goal: 'Coordinate extraction and summary across profiles with distinct skills and personas',
      targetUrl: `${siteBaseUrl}/`,
    });
    assert.equal(swarmRun.data.status, 'completed');
    assert.ok(swarmRun.data.board.length >= 3, 'Expected >= 3 messages on Swarm Board');
    assert.ok(swarmRun.data.finalSummary && swarmRun.data.finalSummary.length > 0);
    assert.ok(swarmRun.data.botRunIds.length >= 3);
  });

  await t.test('Master Bot "The Wisp" (bot_the_wisp), protected delete, subordinate reportsToBotId & bot reports HTTP/CLI', async () => {
    const botsRes = await callControl(port, adminToken, 'GET', '/bots');
    assert.equal(botsRes.ok, true);
    assert.ok(botsRes.data.length >= 1, 'Expected seeded Master Bot in GET /bots');
    const master = botsRes.data[0];
    assert.equal(master.id, 'bot_the_wisp');
    assert.equal(master.isMaster, true);
    assert.equal(master.name, 'The Wisp');
    assert.equal(master.icon, '/assets/branding/the-wisp-bot.png');

    const delMasterRes = await callControl(port, adminToken, 'DELETE', '/bots/bot_the_wisp');
    assert.equal(delMasterRes.ok, false, 'Expected DELETE /bots/bot_the_wisp to be refused');

    const subBotRes = await callControl(port, adminToken, 'POST', '/bots', {
      name: 'Subordinate Wisp Scout',
      role: 'scout',
      systemPrompt: 'Report findings to The Wisp.',
      providerId: 'local_demo',
      profileId: 'prof_personal',
      toolIds: ['tool_read_page'],
      defaultUrl: `${siteBaseUrl}/`,
      maxSteps: 1,
    });
    assert.equal(subBotRes.ok, true);
    const subBot = subBotRes.data;
    assert.equal(subBot.reportsToBotId, 'bot_the_wisp');

    const runRes = await callControl(port, adminToken, 'POST', `/bots/${subBot.id}/run`, {
      prompt: 'summarize the test site',
      targetUrl: `${siteBaseUrl}/`,
      maxSteps: 1,
    });
    assert.equal(runRes.ok, true);
    assert.equal(runRes.data.status, 'completed');

    const httpReports = await callControl(port, adminToken, 'GET', '/bots/reports');
    assert.equal(httpReports.ok, true);
    const matchedHttpRep = httpReports.data.find(
      (r) => r.botId === subBot.id && r.runId === runRes.data.id && r.reportsToBotId === 'bot_the_wisp',
    );
    assert.ok(matchedHttpRep, 'Expected subordinate run report in GET /bots/reports');

    const cliReports = await runCli(['bot', 'reports', '--limit', '15'], { dataDir, port });
    assert.equal(cliReports.ok, true);
    const matchedCliRep = cliReports.data.find(
      (r) => r.botId === subBot.id && r.runId === runRes.data.id && r.reportsToBotId === 'bot_the_wisp',
    );
    assert.ok(matchedCliRep, 'Expected subordinate run report in CLI `bot reports`');
  });

  await t.test('External stdio MCP server add/sync/bot-execution/delete + CLI mcp-servers & --ai-assisted-search', async () => {
    const addSrv = await callControl(port, adminToken, 'POST', '/mcp/servers', {
      name: 'Mock Wisp MCP',
      transport: 'stdio',
      command: process.execPath,
      args: [mockMcpScript],
      enabled: true,
      requiresApproval: false,
    });
    assert.equal(addSrv.ok, true, `Failed to add MCP server: ${JSON.stringify(addSrv)}`);
    const srvId = addSrv.data.id;

    const syncRes = await callControl(port, adminToken, 'POST', `/mcp/servers/${srvId}/sync`, {});
    assert.equal(syncRes.ok, true, `Failed to sync MCP server: ${JSON.stringify(syncRes)}`);
    assert.ok(syncRes.data.syncedTools.length >= 1, 'Expected at least 1 synced MCP tool');
    const syncedTool = syncRes.data.syncedTools.find((tl) => tl.config?.mcpToolName === 'echo_wisp');
    assert.ok(syncedTool, 'Expected synced echo_wisp tool');
    assert.equal(syncedTool.kind, 'mcp_reference');

    const toolsAfterSync = await callControl(port, adminToken, 'GET', '/tools');
    assert.equal(toolsAfterSync.ok, true);
    assert.ok(
      toolsAfterSync.data.some((tl) => tl.id === syncedTool.id && tl.kind === 'mcp_reference'),
      'Expected synced MCP tool in GET /tools',
    );

    const mcpBot = (
      await callControl(port, adminToken, 'POST', '/bots', {
        name: 'MCP Tool Runner Bot',
        role: 'worker',
        systemPrompt: 'Execute assigned MCP tool cleanly.',
        providerId: 'local_demo',
        profileId: 'prof_personal',
        toolIds: [syncedTool.id],
        defaultUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      })
    ).data;

    const mcpRun = await callControl(port, adminToken, 'POST', `/bots/${mcpBot.id}/run`, {
      prompt: `USE TOOL ${syncedTool.id} {"text":"hello wisp"}`,
      targetUrl: `${siteBaseUrl}/`,
      maxSteps: 1,
    });
    assert.equal(mcpRun.ok, true, `Bot MCP run failed: ${JSON.stringify(mcpRun)}`);
    assert.equal(mcpRun.data.status, 'completed');
    const runOutputAndSteps = JSON.stringify(mcpRun.data);
    assert.match(runOutputAndSteps, /MCP_ECHO_OK:hello wisp/);

    const delSrv = await callControl(port, adminToken, 'DELETE', `/mcp/servers/${srvId}`);
    assert.equal(delSrv.ok, true);

    const listAfterDel = await callControl(port, adminToken, 'GET', '/mcp/servers');
    assert.equal(listAfterDel.ok, true);
    assert.ok(!listAfterDel.data.some((s) => s.id === srvId), 'Deleted MCP server should not remain');

    const toolsAfterDel = await callControl(port, adminToken, 'GET', '/tools');
    assert.equal(toolsAfterDel.ok, true);
    assert.ok(!toolsAfterDel.data.some((tl) => tl.id === syncedTool.id), 'Synced tool should be removed on server delete');

    // CLI mcp-servers list | add | sync | delete
    const cliAdd = await runCli(
      [
        'mcp-servers',
        'add',
        '--id',
        'mcp_cli_mock',
        '--name',
        'CLI Mock MCP',
        '--transport',
        'stdio',
        '--command',
        process.execPath,
        '--args',
        JSON.stringify([mockMcpScript]),
      ],
      { dataDir, port },
    );
    assert.equal(cliAdd.ok, true);
    assert.equal(cliAdd.data.id, 'mcp_cli_mock');

    const cliList = await runCli(['mcp-servers', 'list'], { dataDir, port });
    assert.equal(cliList.ok, true);
    assert.ok(cliList.data.some((s) => s.id === 'mcp_cli_mock'));

    const cliSync = await runCli(['mcp-servers', 'sync', '--id', 'mcp_cli_mock'], { dataDir, port });
    assert.equal(cliSync.ok, true);
    assert.ok(cliSync.data.syncedTools.some((tl) => tl.config?.mcpToolName === 'echo_wisp'));

    const cliDel = await runCli(['mcp-servers', 'delete', '--id', 'mcp_cli_mock'], { dataDir, port });
    assert.equal(cliDel.ok, true);
    const toolsAfterCliDel = await callControl(port, adminToken, 'GET', '/tools');
    assert.ok(!toolsAfterCliDel.data.some((tl) => tl.config?.serverId === 'mcp_cli_mock'));

    // CLI settings set --ai-assisted-search true / false
    const cliAiOn = await runCli(['settings', 'set', '--ai-assisted-search', 'true'], { dataDir, port });
    assert.equal(cliAiOn.ok, true);
    assert.equal(cliAiOn.data.aiAssistedSearch, true);
    const cliAiOff = await runCli(['settings', 'set', '--ai-assisted-search', 'false'], { dataDir, port });
    assert.equal(cliAiOff.ok, true);
    assert.equal(cliAiOff.data.aiAssistedSearch, false);
  });

  await t.test('Headed UI screenshots for Bots (Personality/Skills/Tools badges + run) and Tools sub-tab', async () => {
    const headedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-s3-ui-'));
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

      // Seed a custom skill, custom tool, and a bot with Personality + Skill + Tool + completed run
      const uiSkill = (
        await callControl(headed.port, headed.adminToken, 'POST', '/skills', {
          name: 'UI Citation Skill',
          description: 'Cite all observed test links.',
          instructions: 'List observed endpoints concisely.',
          recommendedTools: ['tool_extract_links'],
          tags: ['ui', 'demo'],
        })
      ).data;

      await callControl(headed.port, headed.adminToken, 'POST', '/tools', {
        name: 'Custom Audit Webhook',
        kind: 'http_webhook',
        description: 'Deliver audit summary via HTTP POST',
        actionCategory: 'low_risk',
        requiresApproval: false,
        config: { url: `http://127.0.0.1:${webhookPort}/ui-hook`, method: 'POST' },
      });

      const uiBot = (
        await callControl(headed.port, headed.adminToken, 'POST', '/bots', {
          name: 'Research Analyst Bot',
          role: 'researcher',
          systemPrompt: 'Inspect and summarize page endpoints.',
          providerId: 'local_demo',
          profileId: 'prof_personal',
          personalityId: 'pers_concise_analyst',
          skillIds: [uiSkill.id],
          toolIds: ['tool_read_page', 'tool_extract_links'],
          defaultUrl: `${siteBaseUrl}/`,
          maxSteps: 1,
        })
      ).data;

      await callControl(headed.port, headed.adminToken, 'POST', `/bots/${uiBot.id}/run`, {
        prompt: 'extract links from the test site',
        targetUrl: `${siteBaseUrl}/`,
        maxSteps: 1,
      });

      const headedMcp = (
        await callControl(headed.port, headed.adminToken, 'POST', '/mcp/servers', {
          name: 'Mock Wisp MCP',
          transport: 'stdio',
          command: process.execPath,
          args: [mockMcpScript],
          enabled: true,
          requiresApproval: false,
        })
      ).data;
      await callControl(headed.port, headed.adminToken, 'POST', `/mcp/servers/${headedMcp.id}/sync`, {});

      const wispMasterShot = path.join(WAVE_O3_ARTIFACT_DIR, 'wisp-master-bot-skills.png');
      const wispToolsMcpShot = path.join(WAVE_O3_ARTIFACT_DIR, 'wisp-settings-tools-mcp.png');
      const botsShot = path.join(ARTIFACT_DIR, 'chrome-rust-bots-skills-personas.png');
      const toolsShot = path.join(ARTIFACT_DIR, 'chrome-rust-tools-catalog.png');

      // Open Bots drawer -> capture The Wisp Master Orchestrator + subordinate reports + 16 skills checklist
      const masterOk = await invokeUiaButtonsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Bots' },
        ],
        wispMasterShot,
      );
      assert.ok(masterOk, 'Expected wisp-master-bot-skills.png');

      // Scroll down to Run Bot for existing S3 Bots drawer screenshot
      const botsOk = await invokeUiaButtonsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Run Bot', minY: 110, action: 'scrollIntoView' },
        ],
        botsShot,
      );
      assert.ok(botsOk, 'Expected Bots sub-tab headed screenshot');

      // Scroll sub-tab row back into view (via Refresh button) and click Tools sub-tab
      const toolsOk = await invokeUiaButtonsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Refresh', action: 'scrollIntoView' },
          { name: 'Tools', action: 'mouse', expectButton: 'Create Tool' },
        ],
        toolsShot,
      );
      assert.ok(toolsOk, 'Expected Tools sub-tab headed screenshot');

      // Open Settings drawer -> Tools & MCP tab (Connected MCP Servers + CLI & Webhook Tools for Bots)
      const settingsMcpOk = await invokeUiaButtonsAndCaptureWindow(
        headed.pid,
        [
          { contains: 'Settings', expectButton: 'Tools & MCP' },
          { name: 'Tools & MCP', action: 'mouse', expectButton: 'Add MCP Server' },
        ],
        wispToolsMcpShot,
      );
      assert.ok(settingsMcpOk, 'Expected wisp-settings-tools-mcp.png');
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(headedDir);
    }
  });
});
