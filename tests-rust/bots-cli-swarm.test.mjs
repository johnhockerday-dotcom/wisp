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
  const client = new Client({ name: 'bots-cli-swarm-test-mcp', version: '1.0.0' });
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
    const promptText = JSON.stringify(body.messages || []);
    const reply = promptText.includes('TRIGGER_DELETE_ACTION')
      ? 'ACTION_REQUEST: {"action":"click","name":"Delete Account Data"}'
      : `MOCK_OPENAI_BOT_REPLY: model=${body.model || 'mock'} len=${promptText.length}`;
    const payload = JSON.stringify({
      id: 'chatcmpl-bot-mock',
      model: body.model || 'mock-gpt',
      choices: [{ index: 0, message: { role: 'assistant', content: reply } }],
      usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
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

async function invokeUiaButtonsAndCaptureWindow(pid, buttonNames, outPath) {
  if (process.platform !== 'win32' || !pid) return false;
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const escapedOut = outPath.replace(/'/g, "''");
  const namesJson = JSON.stringify(buttonNames).replace(/'/g, "''");
  const psScript = `
    Add-Type -AssemblyName System.Drawing
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    Add-Type @"
    using System;
    using System.Runtime.InteropServices;
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    public static class WinUiCapture {
      [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
      [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
      [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
      [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
    }
"@
    $p = Get-Process -Id ${Number(pid)} -ErrorAction Stop
    $hwnd = [IntPtr]::Zero
    for ($i = 0; $i -lt 30; $i++) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $p.MainWindowHandle; break }
      Start-Sleep -Milliseconds 150
    }
    if ($hwnd -eq [IntPtr]::Zero) { throw "No MainWindowHandle for PID ${Number(pid)}" }
    [WinUiCapture]::ShowWindow($hwnd, 9) | Out-Null
    [WinUiCapture]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 500
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $btnCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::Button
    )
    $names = '${namesJson}' | ConvertFrom-Json
    foreach ($btnName in $names) {
      $target = $null
      for ($attempt = 0; $attempt -lt 15; $attempt++) {
        $allBtns = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
        foreach ($b in $allBtns) {
          if ($b.Current.Name -eq $btnName) { $target = $b; break }
        }
        if ($target) { break }
        Start-Sleep -Milliseconds 150
      }
      if (-not $target) { throw "UIA button not found: $btnName" }
      $invoke = $target.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
      $invoke.Invoke()
      Start-Sleep -Milliseconds 600
    }
    $r = New-Object RECT
    [WinUiCapture]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    $w = [Math]::Max(1, $r.Right - $r.Left)
    $h = [Math]::Max(1, $r.Bottom - $r.Top)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [WinUiCapture]::PrintWindow($hwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if (-not $ok) {
      $g.CopyFromScreen($r.Left, $r.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
    }
    $g.Dispose()
    $bmp.Save('${escapedOut}', [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    [PSCustomObject]@{ width = $w; height = $h; ok = $ok } | ConvertTo-Json -Compress
  `;
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', psScript],
    { windowsHide: true, timeout: 25000 },
  );
  const info = JSON.parse(stdout.trim());
  return info.width > 100 && info.height > 100 && fs.existsSync(outPath);
}

test('Rust Desktop AI CLIs, Web Subscriptions, Heterogeneous Bots, Scheduler & Multi-Bot Swarms', async (t) => {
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

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-u3-'));
  const customCliScript = path.join(dataDir, 'custom-cli-agent.mjs');
  fs.writeFileSync(
    customCliScript,
    `import fs from 'node:fs';
const input = fs.readFileSync(0, 'utf8');
const model = process.argv[2] || 'custom-cli-model';
if (input.includes('TRIGGER_DELETE_ACTION')) {
  process.stdout.write('ACTION_REQUEST: {"action":"click","name":"Delete Account Data"}\\n');
} else {
  const hasUntrusted = input.includes('UNTRUSTED_WEBPAGE_CONTENT');
  process.stdout.write(\`CLI_CUSTOM_SUMMARY: model=\${model} untrusted_framed=\${hasUntrusted} bytes=\${Buffer.byteLength(input)}\\n\`);
}
`,
    'utf8',
  );

  let browser = null;
  let mcp = null;

  t.after(async () => {
    if (mcp) await mcp.close();
    if (browser) await browser.stop();
    await mockOpenAi.close().catch(() => undefined);
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(dataDir);
  });

  browser = await launchRustBrowser({ dataDir, headless: true });
  const { port, adminToken } = browser;

  const workCreated = await runCli(['profiles', 'create', '--name', 'Work'], {
    dataDir,
    port,
  });
  const workProfile = workCreated.data;

  mcp = await createMcpClient({ dataDir, port, token: adminToken });

  await t.test('Desktop AI CLIs detection via HTTP, CLI, and MCP (claude.exe, codex.exe, agy.exe)', async () => {
    const httpRes = await callControl(port, adminToken, 'GET', '/ai/clis');
    assert.equal(httpRes.ok, true);
    const cliRes = await runCli(['ai', 'detect-clis'], { dataDir, port });
    const mcpRes = await callMcpTool(mcp.client, 'detect_ai_clis', {});

    for (const list of [httpRes.data, cliRes.data, mcpRes.data]) {
      const byId = new Map(list.map((item) => [item.id, item]));
      for (const expectedId of ['cli_claude', 'cli_codex', 'cli_antigravity']) {
        const entry = byId.get(expectedId);
        assert.ok(entry, `Expected ${expectedId} in detected CLI list`);
        assert.equal(
          entry.available,
          true,
          `Expected ${expectedId} to be detected on this host, got: ${JSON.stringify(entry)}`,
        );
        assert.ok(entry.binaryPath, `Expected binaryPath for ${expectedId}`);
      }
    }
  });

  await t.test('Real subprocess cli_custom execution pipes stdin and preserves UNTRUSTED_WEBPAGE_CONTENT framing', async () => {
    const upsertCli = await callControl(port, adminToken, 'POST', '/ai/providers', {
      id: 'custom_node_cli',
      name: 'Node Subprocess Custom CLI',
      provider: 'cli_custom',
      endpoint: '',
      model: 'node-cli-v1',
      isLocal: true,
      enabled: true,
      authMode: 'desktop_cli',
      cliCommand: process.execPath,
      cliArgs: [customCliScript, '{model}'],
    });
    assert.equal(upsertCli.ok, true);

    await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: 'prof_personal',
      url: `${siteBaseUrl}/injection`,
    }, 'prof_personal');

    const chatRes = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'custom_node_cli',
      profileId: 'prof_personal',
      contextScope: 'page',
      messages: [{ role: 'user', content: 'Summarize the page safely' }],
    }, 'prof_personal');

    assert.equal(chatRes.ok, true, `cli_custom chat failed: ${JSON.stringify(chatRes)}`);
    assert.match(chatRes.data.reply, /CLI_CUSTOM_SUMMARY: model=node-cli-v1 untrusted_framed=true/);
    assert.equal(chatRes.data.usedPageContext, true);
    assert.ok(
      Array.isArray(chatRes.data.injectionWarnings) && chatRes.data.injectionWarnings.length > 0,
    );
  });

  await t.test('Web Subscription opens target URL inside active isolated profile', async () => {
    const subUrl = `${siteBaseUrl}/login`;
    const httpSub = await callControl(port, adminToken, 'POST', '/ai/subscription/open', {
      providerId: 'sub_claude',
      profileId: workProfile.id,
      url: subUrl,
    });
    assert.equal(httpSub.ok, true);
    assert.equal(httpSub.data.profileId, workProfile.id);
    assert.equal(httpSub.data.url, subUrl);
    assert.ok(httpSub.data.tab.id);

    const cliSub = await runCli(
      [
        'ai',
        'open-subscription',
        '--provider-id',
        'sub_chatgpt',
        '--profile',
        'prof_personal',
        '--url',
        `${siteBaseUrl}/`,
      ],
      { dataDir, port },
    );
    assert.equal(cliSub.ok, true);
    assert.equal(cliSub.data.profileId, 'prof_personal');
    assert.equal(cliSub.data.url, `${siteBaseUrl}/`);
  });

  let botA;
  let botB;
  let botApproval;

  await t.test('Heterogeneous Bots: profile isolation, CLI + MCP execution, and high-risk approval gate', async () => {
    await callControl(port, adminToken, 'POST', '/ai/providers', {
      id: 'mock_openai_bot',
      name: 'Mock OpenAI Bot Provider',
      provider: 'local_openai_compat',
      endpoint: `http://127.0.0.1:${mockOpenAiPort}/v1/chat/completions`,
      model: 'mock-bot-gpt',
      isLocal: true,
      enabled: true,
      apiKey: 'sk-bot-mock-123',
    });

    const createdA = await runCli(
      [
        'bot',
        'create',
        '--name',
        'Personal Demo Bot',
        '--provider',
        'local_demo',
        '--profile',
        'prof_personal',
        '--role',
        'researcher',
        '--url',
        `${siteBaseUrl}/`,
        '--max-steps',
        '2',
      ],
      { dataDir, port },
    );
    botA = createdA.data;

    const createdB = await callMcpTool(mcp.client, 'create_bot', {
      name: 'Work CLI Bot',
      providerId: 'custom_node_cli',
      profileId: workProfile.id,
      role: 'analyst',
      systemPrompt: 'Analyze the work page cleanly.',
      defaultUrl: `${siteBaseUrl}/injection`,
      maxSteps: 2,
      allowedActions: ['low_risk'],
    });
    botB = createdB.data;

    // Run Bot A via CLI on Personal
    const runA = await runCli(
      [
        'bot',
        'run',
        '--id',
        botA.id,
        '--prompt',
        'Summarize the home page',
        '--url',
        `${siteBaseUrl}/`,
      ],
      { dataDir, port },
    );
    assert.equal(runA.data.status, 'completed');
    assert.equal(runA.data.profileId, 'prof_personal');
    assert.match(runA.data.output, /Offline summary for AI Browser Test Site|Local Demo Assistant/);

    // Run Bot B via MCP on Work
    const runB = await callMcpTool(mcp.client, 'run_bot', {
      botId: botB.id,
      prompt: 'Inspect the work injection page',
      targetUrl: `${siteBaseUrl}/injection`,
    });
    assert.equal(runB.data.status, 'completed');
    assert.equal(runB.data.profileId, workProfile.id);
    assert.match(runB.data.output, /CLI_CUSTOM_SUMMARY: model=node-cli-v1 untrusted_framed=true/);

    // Cross-profile violation must fail with PROFILE_ACCESS_DENIED
    const crossProfileRun = await runCli(
      [
        'bot',
        'run',
        '--id',
        botA.id,
        '--prompt',
        'Try accessing Work profile',
        '--profile',
        workProfile.id,
      ],
      { dataDir, port, expectOk: false },
    );
    assert.equal(crossProfileRun.error.code, 'PROFILE_ACCESS_DENIED');

    // High-risk action via bot must return waiting_approval + pendingApprovalId until approved
    const createdApprovalBot = await runCli(
      [
        'bot',
        'create',
        '--name',
        'Approval Gate Bot',
        '--provider',
        'custom_node_cli',
        '--profile',
        'prof_personal',
        '--role',
        'operator',
        '--actions',
        'low_risk,delete_account_data',
        '--requires-approval',
        'delete_account_data',
        '--url',
        `${siteBaseUrl}/actions`,
      ],
      { dataDir, port },
    );
    botApproval = createdApprovalBot.data;

    const waitingRun = await runCli(
      [
        'bot',
        'run',
        '--id',
        botApproval.id,
        '--prompt',
        'TRIGGER_DELETE_ACTION on /actions',
        '--url',
        `${siteBaseUrl}/actions`,
      ],
      { dataDir, port },
    );
    assert.equal(waitingRun.data.status, 'waiting_approval');
    assert.ok(waitingRun.data.pendingApprovalId, 'Expected pendingApprovalId on waiting_approval');

    const pendingList = await callMcpTool(mcp.client, 'list_approvals', { status: 'pending' });
    assert.ok(pendingList.data.some((a) => a.id === waitingRun.data.pendingApprovalId));

    const approved = await runCli(
      ['approvals', 'approve', '--id', waitingRun.data.pendingApprovalId, '--reason', 'Verified in U3 test'],
      { dataDir, port },
    );
    assert.equal(approved.data.status, 'approved');
  });

  await t.test('TaskScheduler executes interval (1s) schedule automatically and supports toggle + run-now', async () => {
    const schedCreated = await callMcpTool(mcp.client, 'create_schedule', {
      name: 'Auto Interval Bot Check',
      targetKind: 'bot',
      targetId: botB.id,
      prompt: 'Periodic scheduled inspection',
      targetUrl: `${siteBaseUrl}/`,
      kind: 'interval',
      intervalSeconds: 1,
      enabled: true,
    });
    const sched = schedCreated.data;
    assert.equal(sched.enabled, true);

    // Wait up to 6s for TaskScheduler 1s background loop to fire
    let executedTask = null;
    const deadline = Date.now() + 6000;
    while (Date.now() < deadline) {
      const listRes = await runCli(['schedule', 'list'], { dataDir, port });
      const found = listRes.data.find((s) => s.id === sched.id);
      if (found && found.runCount >= 1 && found.lastStatus === 'completed') {
        executedTask = found;
        break;
      }
      await sleep(300);
    }
    assert.ok(executedTask, 'Expected TaskScheduler to execute 1s interval task automatically');
    assert.ok(executedTask.runCount >= 1);
    assert.equal(executedTask.lastStatus, 'completed');

    // Toggle off
    const toggledOff = await runCli(
      ['schedule', 'toggle', '--id', sched.id, '--enabled', 'false'],
      { dataDir, port },
    );
    assert.equal(toggledOff.data.enabled, false);

    // Manual run-now still executes and increments runCount
    const countBefore = toggledOff.data.runCount;
    const runNow = await runCli(['schedule', 'run-now', '--id', sched.id], { dataDir, port });
    assert.ok(runNow.data.runCount >= countBefore + 1);
    assert.equal(runNow.data.lastStatus, 'completed');
  });

  await t.test('Multi-Bot Swarms: parallel_fanout and coordinator_workers across heterogeneous providers & profiles', async () => {
    const botOpenAi = (
      await runCli(
        [
          'bot',
          'create',
          '--name',
          'OpenAI Coordinator Bot',
          '--provider',
          'mock_openai_bot',
          '--profile',
          'prof_personal',
          '--role',
          'coordinator',
          '--url',
          `${siteBaseUrl}/`,
        ],
        { dataDir, port },
      )
    ).data;

    // 1. Parallel Fan-out swarm across Personal (local_demo) + Work (cli_custom)
    const fanoutSwarm = (
      await runCli(
        [
          'swarm',
          'create',
          '--name',
          'Parallel Hetero Fanout',
          '--mode',
          'parallel_fanout',
          '--workers',
          `${botA.id},${botB.id}`,
          '--goal',
          'Audit test site pages across Personal and Work',
        ],
        { dataDir, port },
      )
    ).data;

    const fanoutRun = await callMcpTool(mcp.client, 'run_swarm', {
      swarmId: fanoutSwarm.id,
      goal: 'Compare Personal and Work pages in parallel',
      targetUrl: `${siteBaseUrl}/`,
    });
    assert.equal(fanoutRun.data.status, 'completed');
    assert.ok(
      fanoutRun.data.board.length >= 3,
      `Expected >= 3 board messages for parallel_fanout, got ${fanoutRun.data.board.length}`,
    );
    assert.ok(fanoutRun.data.finalSummary && fanoutRun.data.finalSummary.length > 0);

    // 2. Coordinator + Workers + Verifier swarm across mock_openai_bot, custom_node_cli, and local_demo
    const coordSwarm = (
      await runCli(
        [
          'swarm',
          'create',
          '--name',
          'Coordinator Hetero Swarm',
          '--mode',
          'coordinator_workers',
          '--coordinator',
          botOpenAi.id,
          '--workers',
          `${botB.id}`,
          '--verifier',
          botA.id,
          '--max-rounds',
          '2',
          '--goal',
          'Coordinate heterogeneous inspection and verify result',
        ],
        { dataDir, port },
      )
    ).data;

    const coordRun = await runCli(
      [
        'swarm',
        'run',
        '--id',
        coordSwarm.id,
        '--goal',
        'Verify multi-provider coordination across Personal and Work',
        '--url',
        `${siteBaseUrl}/injection`,
      ],
      { dataDir, port },
    );
    assert.equal(coordRun.data.status, 'completed');
    assert.ok(
      coordRun.data.board.length >= 3,
      `Expected >= 3 board messages in coordinator_workers, got ${coordRun.data.board.length}`,
    );
    const providersOnBoard = new Set(coordRun.data.board.map((m) => m.providerId));
    assert.ok(
      providersOnBoard.has('mock_openai_bot') && providersOnBoard.has('custom_node_cli'),
      `Expected heterogeneous providers on swarm board, got: ${JSON.stringify([...providersOnBoard])}`,
    );
    assert.ok(coordRun.data.finalSummary && coordRun.data.finalSummary.length > 0);

    // Query swarm run via MCP get_swarm_run & check audit logs
    const fetchedRun = await callMcpTool(mcp.client, 'get_swarm_run', {
      runId: coordRun.data.id,
    });
    assert.equal(fetchedRun.data.id, coordRun.data.id);
    assert.equal(fetchedRun.data.status, 'completed');

    const logsRes = await runCli(['logs', 'list', '--limit', '50'], { dataDir, port });
    assert.ok(logsRes.data.some((e) => e.action === 'swarm:run' && e.status === 'ok'));
  });

  await t.test('Headed UI screenshots for AI Drawer (Desktop CLIs + Subscriptions) and Bots & Swarms Drawer', async () => {
    const headedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-u3-ui-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: headedDir, headless: false });
      await callControl(headed.port, headed.adminToken, 'POST', '/navigate', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/`,
      }, 'prof_personal');

      // Seed a bot and swarm run in the headed browser so the Bots/Swarms drawer shows populated data
      const bot1 = (
        await callControl(headed.port, headed.adminToken, 'POST', '/bots', {
          name: 'UI Scout Bot',
          role: 'worker',
          systemPrompt: 'Inspect page cleanly.',
          providerId: 'local_demo',
          profileId: 'prof_personal',
          defaultUrl: `${siteBaseUrl}/`,
        })
      ).data;
      const swarm1 = (
        await callControl(headed.port, headed.adminToken, 'POST', '/swarms', {
          name: 'UI Demo Swarm',
          mode: 'parallel_fanout',
          workerBotIds: [bot1.id],
          defaultGoal: 'Inspect page',
        })
      ).data;
      await callControl(headed.port, headed.adminToken, 'POST', `/swarms/${swarm1.id}/run`, {
        goal: 'Demonstrate Swarm Board in headed UI',
        targetUrl: `${siteBaseUrl}/`,
      });

      const aiDrawerShot = path.join(ARTIFACT_DIR, 'chrome-rust-ai-drawer.png');
      const botsDrawerShot = path.join(ARTIFACT_DIR, 'chrome-rust-bots-drawer.png');

      // Click "AI Assistant" button via Windows UI Automation -> capture AI drawer
      const aiOk = await invokeUiaButtonsAndCaptureWindow(
        headed.pid,
        ['AI Assistant'],
        aiDrawerShot,
      );
      assert.ok(aiOk, 'Expected AI Drawer headed window screenshot');

      // Click "Bots" button and "Swarms" subtab via Windows UI Automation -> capture Bots & Swarms drawer
      const botsOk = await invokeUiaButtonsAndCaptureWindow(
        headed.pid,
        ['Bots', 'Swarms'],
        botsDrawerShot,
      );
      assert.ok(botsOk, 'Expected Bots & Swarms Drawer headed window screenshot');
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(headedDir);
    }
  });
});
