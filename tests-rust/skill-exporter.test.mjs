import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const RUST_TARGET_DEBUG = path.join(PROJECT_ROOT, 'rust', 'target', 'debug');
const BROWSER_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser.exe');
const CLI_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser-cli.exe');
const MCP_BIN = path.join(RUST_TARGET_DEBUG, 'ai-browser-mcp.exe');

const SKILL_EXPORTER_SCREENSHOT = path.join(
  process.env.WISP_TEST_ARTIFACTS_DIR || path.join(os.tmpdir(), 'wisp-test-artifacts'),
  'wisp-skill-exporter.png',
);
fs.mkdirSync(path.dirname(SKILL_EXPORTER_SCREENSHOT), { recursive: true });

const SENTINEL_API_KEY = 'wisp-super-secret-api-key-9999';
const SENTINEL_VAULT_PW = 'wisp-vault-secret-do-not-export-8888';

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

async function callControlRaw(port, token, method, route, body) {
  const headers = {
    authorization: `Bearer ${token}`,
    accept: 'application/json',
  };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`http://127.0.0.1:${port}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // Non-JSON response
  }
  return { status: res.status, json, text };
}

async function callControl(port, token, method, route, body) {
  const { json } = await callControlRaw(port, token, method, route, body);
  return json;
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
  const client = new Client({ name: 'skill-exporter-mcp-test', version: '1.0.0' });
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

function assertZeroSecretsInBundle(bundle, secrets) {
  const haystack = [
    bundle.skillMarkdown || '',
    bundle.mcpConfigSnippet || '',
    ...(bundle.files || []).map((f) => `${f.relativePath}\n${f.content}`),
  ].join('\n');
  for (const secret of secrets) {
    assert.equal(
      haystack.includes(secret),
      false,
      `Exported bundle leaked secret material (${secret.slice(0, 6)}...)!`,
    );
  }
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
    public static class WinUiCaptureE3 {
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
    [WinUiCaptureE3]::SetProcessDPIAware() | Out-Null
    $p = Get-Process -Id ${Number(pid)} -ErrorAction Stop
    $hwnd = [IntPtr]::Zero
    for ($i = 0; $i -lt 30; $i++) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $p.MainWindowHandle; break }
      Start-Sleep -Milliseconds 150
    }
    if ($hwnd -eq [IntPtr]::Zero) { throw "No MainWindowHandle for PID ${Number(pid)}" }
    [WinUiCaptureE3]::ShowWindow($hwnd, 9) | Out-Null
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
        $clickRes = [WinUiCaptureE3]::ClickChildAtScreenPoint($hwnd, $cx, $cy)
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
      Start-Sleep -Milliseconds 800
    }
    $r = New-Object RECT
    [WinUiCaptureE3]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    $w = [Math]::Max(1, $r.Right - $r.Left)
    $h = [Math]::Max(1, $r.Bottom - $r.Top)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [WinUiCaptureE3]::PrintWindow($hwnd, $hdc, 2)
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

test('Wisp AI Skill Exporter: 6 Targets, Zero-Secret Guarantee, Write Safety, CLI/MCP & Headed UI', async (t) => {
  assert.ok(fs.existsSync(BROWSER_BIN), `Missing ${BROWSER_BIN}`);
  assert.ok(fs.existsSync(CLI_BIN), `Missing ${CLI_BIN}`);
  assert.ok(fs.existsSync(MCP_BIN), `Missing ${MCP_BIN}`);

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-e3-'));
  let browser = null;
  let mcp = null;
  let agentToken = null;

  t.after(async () => {
    if (mcp) await mcp.close();
    if (browser) await browser.stop();
    await cleanupDir(dataDir);
  });

  browser = await launchRustBrowser({ dataDir, headless: true });
  mcp = await createMcpClient({
    dataDir,
    port: browser.port,
    token: browser.adminToken,
  });

  // Seed sensitive secrets (provider API key, vault login password, scoped agent token) to verify zero-secret invariant
  const seededProvider = await callControl(browser.port, browser.adminToken, 'POST', '/ai/providers', {
    id: 'e3_secret_openai',
    name: 'E3 Secret OpenAI',
    provider: 'local_openai_compat',
    endpoint: 'http://127.0.0.1:19999/v1',
    model: 'gpt-4o-mini',
    apiKey: SENTINEL_API_KEY,
    isLocal: true,
    enabled: true,
  });
  assert.equal(seededProvider.ok, true);

  const seededPw = await callControl(browser.port, browser.adminToken, 'POST', '/passwords', {
    profileId: 'prof_personal',
    siteName: 'Secret Test Portal',
    url: 'https://secret.example.test/login',
    username: 'secret-user@example.test',
    password: SENTINEL_VAULT_PW,
  });
  assert.equal(seededPw.ok, true);

  const agentRes = await callControl(browser.port, browser.adminToken, 'POST', '/agents', {
    name: 'e3-scoped-agent',
    allowedProfileIds: ['prof_personal'],
    allowedActions: ['low_risk'],
  });
  assert.equal(agentRes.ok, true);
  agentToken = agentRes.data.token;
  assert.ok(agentToken && agentToken.length > 10);

  const secretsToGuard = [
    browser.adminToken,
    agentToken,
    SENTINEL_API_KEY,
    SENTINEL_VAULT_PW,
  ];

  await t.test('POST /ai/export-skill generates valid bundles across all 6 targets with toolCount === 36 and zero secrets', async () => {
    const expectations = [
      { target: 'universal_skill_md', primary: 'SKILL.md', extraFiles: ['references/tools-reference.md'], frontmatter: true },
      { target: 'antigravity', primary: 'SKILL.md', extraFiles: ['references/mcp-and-cli.md', 'mcp_config.json'], frontmatter: true },
      { target: 'claude_code', primary: 'SKILL.md', extraFiles: ['references/commands-and-tools.md', '.mcp.json'], frontmatter: true },
      { target: 'codex', primary: 'SKILL.md', extraFiles: ['agents/openai.yaml', 'references/tools.md'], frontmatter: true },
      { target: 'hermes', primary: 'SKILL.md', extraFiles: ['hermes-toolset.json'], frontmatter: true },
      { target: 'json_manifest', primary: 'wisp-capabilities.json', extraFiles: ['SKILL.md'], frontmatter: false },
    ];

    for (const exp of expectations) {
      const res = await callControl(browser.port, browser.adminToken, 'POST', '/ai/export-skill', {
        target: exp.target,
        skillName: 'wisp-browser',
      });
      assert.equal(res.ok, true, `Export failed for ${exp.target}: ${JSON.stringify(res)}`);
      const d = res.data;
      assert.equal(d.target, exp.target);
      assert.equal(d.toolCount, 36, `Expected toolCount=36 for ${exp.target}`);
      assert.equal(d.primaryFilename, exp.primary);
      assert.ok(d.skillMarkdown && d.skillMarkdown.length > 100);
      assert.ok(d.mcpConfigSnippet && d.mcpConfigSnippet.includes('ai-browser-mcp'));
      assert.ok(d.securityNotice && d.securityNotice.length > 10);

      const relPaths = d.files.map((f) => f.relativePath);
      assert.ok(relPaths.includes(exp.primary), `Missing ${exp.primary} for ${exp.target}`);
      for (const extra of exp.extraFiles) {
        assert.ok(relPaths.includes(extra), `Missing ${extra} in ${exp.target}: ${relPaths.join(', ')}`);
      }
      if (exp.frontmatter) {
        assert.match(d.skillMarkdown, /^---\r?\nname:\s*wisp-browser\r?\ndescription:/);
      } else {
        const manifestFile = d.files.find((f) => f.relativePath === 'wisp-capabilities.json');
        const parsed = JSON.parse(manifestFile.content);
        assert.equal(parsed.toolCount, 36);
        assert.equal(parsed.mcpTools.length, 36);
      }

      assertZeroSecretsInBundle(d, secretsToGuard);
    }

    // Verify include-flag filtering
    const filtered = await callControl(browser.port, browser.adminToken, 'POST', '/ai/export-skill', {
      target: 'universal_skill_md',
      includeProfiles: false,
      includeBotsAndSwarms: false,
      includeCatalog: false,
      includeCliReference: false,
      includeMcpReference: false,
    });
    assert.equal(filtered.ok, true);
    assert.equal(filtered.data.skillMarkdown.includes('prof_personal'), false);
    assert.equal(filtered.data.skillMarkdown.includes('## MCP Tools'), false);
    assertZeroSecretsInBundle(filtered.data, secretsToGuard);
  });

  await t.test('POST /ai/export-skill/write enforces admin auth, path-traversal guard, overwrite=false, and writes files safely', async () => {
    const outDir = path.join(dataDir, 'written-bundle-http');

    // Non-admin agent token must be rejected
    const agentWrite = await callControlRaw(
      browser.port,
      agentToken,
      'POST',
      '/ai/export-skill/write',
      {
        target: 'claude_code',
        outputDir: outDir,
      },
    );
    assert.ok(
      agentWrite.status === 401 || agentWrite.status === 403,
      `Expected 401/403 for non-admin write, got ${agentWrite.status}: ${agentWrite.text}`,
    );
    assert.equal(agentWrite.json?.ok, false);

    // Path traversal must be rejected (keep literal '..' segment un-normalized)
    const traversalWrite = await callControlRaw(
      browser.port,
      browser.adminToken,
      'POST',
      '/ai/export-skill/write',
      {
        target: 'universal_skill_md',
        outputDir: `${dataDir}${path.sep}..${path.sep}escaped-dir`,
      },
    );
    assert.equal(traversalWrite.json?.ok, false);

    // Valid admin write
    const adminWrite = await callControl(
      browser.port,
      browser.adminToken,
      'POST',
      '/ai/export-skill/write',
      {
        target: 'claude_code',
        skillName: 'wisp-browser',
        outputDir: outDir,
        overwrite: true,
      },
    );
    assert.equal(adminWrite.ok, true, `Admin write failed: ${JSON.stringify(adminWrite)}`);
    assert.ok(fs.existsSync(path.join(outDir, 'SKILL.md')));
    assert.ok(fs.existsSync(path.join(outDir, 'references', 'commands-and-tools.md')));
    assert.ok(fs.existsSync(path.join(outDir, '.mcp.json')));

    const diskContent = fs.readFileSync(path.join(outDir, 'SKILL.md'), 'utf8');
    for (const secret of secretsToGuard) {
      assert.equal(diskContent.includes(secret), false, 'Secret leaked to written SKILL.md');
    }

    // overwrite: false must reject clobbering existing files
    const noOverwrite = await callControlRaw(
      browser.port,
      browser.adminToken,
      'POST',
      '/ai/export-skill/write',
      {
        target: 'claude_code',
        skillName: 'wisp-browser',
        outputDir: outDir,
        overwrite: false,
      },
    );
    assert.equal(noOverwrite.json?.ok, false);
  });

  await t.test('CLI ai export-skill (--json and --out-dir) round-trip', async () => {
    const cliJson = await runCli(
      ['ai', 'export-skill', '--target', 'claude_code', '--json'],
      { dataDir, port: browser.port },
    );
    assert.equal(cliJson.ok, true);
    assert.equal(cliJson.data.target, 'claude_code');
    assert.equal(cliJson.data.toolCount, 36);
    assertZeroSecretsInBundle(cliJson.data, secretsToGuard);

    const cliOutDir = path.join(dataDir, 'written-bundle-cli');
    const cliWrite = await runCli(
      ['ai', 'export-skill', '--target', 'antigravity', '--out-dir', cliOutDir],
      { dataDir, port: browser.port },
    );
    assert.equal(cliWrite.ok, true);
    assert.ok(fs.existsSync(path.join(cliOutDir, 'SKILL.md')));
    assert.ok(fs.existsSync(path.join(cliOutDir, 'mcp_config.json')));

    const cliNoOverwrite = await runCli(
      ['ai', 'export-skill', '--target', 'antigravity', '--out-dir', cliOutDir, '--no-overwrite'],
      { dataDir, port: browser.port, expectOk: false },
    );
    assert.equal(cliNoOverwrite.ok, false);
  });

  await t.test('MCP listTools() exposes 36 tools including export_agent_skill (read-only, zero secrets)', async () => {
    const list = await mcp.client.listTools();
    const names = list.tools.map((x) => x.name);
    assert.equal(names.length, 36, `Expected 36 MCP tools, got ${names.length}`);
    assert.ok(names.includes('export_agent_skill'), 'Missing export_agent_skill in MCP tools');

    const res = await callMcpTool(mcp.client, 'export_agent_skill', {
      target: 'codex',
      skillName: 'wisp-browser',
    });
    assert.equal(res.ok, true);
    assert.equal(res.data.target, 'codex');
    assert.equal(res.data.toolCount, 36);
    assert.ok(res.data.files.some((f) => f.relativePath === 'agents/openai.yaml'));
    assertZeroSecretsInBundle(res.data, secretsToGuard);
  });

  await t.test('Headed UI: Settings -> AI & Bots -> #skill-exporter-card generates preview & captures screenshot', async () => {
    const headedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-e3-ui-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: headedDir, headless: false });

      const okShot = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { contains: 'Settings', expectButton: 'AI & Bots' },
          { name: 'AI & Bots', action: 'mouse', expectButton: 'Generate Skill Preview' },
          { name: 'Generate Skill Preview', action: 'mouse', expectButton: 'Copy SKILL.md' },
          { name: 'Write Bundle to Folder', action: 'scrollIntoView' },
        ],
        SKILL_EXPORTER_SCREENSHOT,
      );
      assert.ok(okShot, `Expected screenshot at ${SKILL_EXPORTER_SCREENSHOT}`);
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(headedDir);
    }
  });
});
