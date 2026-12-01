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
import { createTestSiteServer } from '../test-site/server.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const CLI_ENTRY = path.join(PROJECT_ROOT, 'dist', 'cli', 'cli.js');
const MCP_ENTRY = path.join(PROJECT_ROOT, 'dist', 'mcp', 'server.js');
const ELECTRON_BIN =
  process.platform === 'win32'
    ? path.join(PROJECT_ROOT, 'node_modules', 'electron', 'dist', 'electron.exe')
    : path.join(PROJECT_ROOT, 'node_modules', '.bin', 'electron');

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function killProcessTree(pid) {
  if (!pid || typeof pid !== 'number') return;
  if (process.platform === 'win32') {
    await execFileAsync('taskkill', ['/PID', String(pid), '/T', '/F']).catch(
      () => undefined,
    );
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

async function launchElectron({ dataDir, headless = true }) {
  const child = spawn(
    ELECTRON_BIN,
    ['.', ...(headless ? ['--headless'] : []), '--control-port=0', `--data-dir=${dataDir}`],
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
  const fullArgs = [CLI_ENTRY, ...args];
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
    const res = await execFileAsync(process.execPath, fullArgs, {
      cwd: PROJECT_ROOT,
      env,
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

async function callControl(port, token, method, route, body) {
  const headers = {
    authorization: `Bearer ${token}`,
    accept: 'application/json',
  };
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
  }
  const res = await fetch(`http://127.0.0.1:${port}${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return res.json();
}

async function createMcpClient({ dataDir, port, token }) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_ENTRY],
    cwd: PROJECT_ROOT,
    env: {
      ...process.env,
      AIBROWSER_DATA_DIR: dataDir,
      AIBROWSER_PORT: String(port),
      AIBROWSER_TOKEN: token,
    },
    stderr: 'pipe',
  });
  const client = new Client({ name: 'security-test-mcp', version: '1.0.0' });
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

test('Security, DPAPI Credentials, Revocation, Injection Defense, Approval Gate & Audit Redaction', async (t) => {
  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const siteAddr = siteServer.address();
  const siteBaseUrl = `http://127.0.0.1:${siteAddr.port}`;

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-sec-'));
  let browser = null;
  let mcp = null;

  t.after(async () => {
    if (mcp) await mcp.close();
    if (browser) await browser.stop();
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(dataDir);
  });

  await t.test('Electron sandbox, site-per-process & WebContentsView security hardening', () => {
    const mainSrc = fs.readFileSync(path.join(PROJECT_ROOT, 'src', 'main', 'main.ts'), 'utf8');
    const bmSrc = fs.readFileSync(path.join(PROJECT_ROOT, 'src', 'main', 'browserManager.ts'), 'utf8');
    assert.match(mainSrc, /app\.enableSandbox\(\)/);
    assert.match(mainSrc, /appendSwitch\(\s*['"]site-per-process['"]\s*\)/);
    assert.match(bmSrc, /sandbox:\s*true/);
    assert.match(bmSrc, /contextIsolation:\s*true/);
    assert.match(bmSrc, /nodeIntegration:\s*false/);
    assert.match(bmSrc, /webSecurity:\s*true/);
    assert.match(bmSrc, /allowRunningInsecureContent:\s*false/);
    assert.match(bmSrc, /webviewTag:\s*false/);
  });

  browser = await launchElectron({ dataDir, headless: true });

  await t.test('DPAPI credential storage encrypts VPN/AI secrets and hashes agent tokens', async () => {
    const vpnSecret = 'vpn-super-secret-pass-9876';
    const aiSecret = 'sk-test-ai-secret-key-54321';

    const vpnRes = await callControl(browser.port, browser.adminToken, 'POST', '/vpn/configure', {
      enabled: false,
      scope: 'browser',
      protocol: 'socks5',
      host: '127.0.0.1',
      port: 10800,
      username: 'vpnuser',
      password: vpnSecret,
      killSwitch: false,
      dnsLeakProtection: true,
      webrtcPolicy: 'disable_non_proxied_udp',
    });
    assert.equal(vpnRes.ok, true);
    assert.equal(vpnRes.data.config.hasPassword, true);

    const aiRes = await callControl(browser.port, browser.adminToken, 'POST', '/ai/providers', {
      id: 'sec_test_openai',
      name: 'Sec Test OpenAI',
      provider: 'local_openai_compat',
      endpoint: 'http://127.0.0.1:19999/v1/chat/completions',
      model: 'test-model',
      isLocal: true,
      enabled: true,
      apiKey: aiSecret,
    });
    assert.equal(aiRes.ok, true);
    assert.equal(aiRes.data.hasApiKey, true);

    const agentCreated = await runCli(
      [
        'agent',
        'create',
        '--name',
        'sec-temp-agent',
        '--profiles',
        'prof_personal',
        '--actions',
        'low_risk',
      ],
      { dataDir, port: browser.port },
    );
    const rawAgentToken = agentCreated.data.token;
    assert.match(rawAgentToken, /^agtok_/);

    const encFile = path.join(dataDir, 'credentials.enc.json');
    assert.ok(fs.existsSync(encFile), 'credentials.enc.json must exist');
    const encRaw = fs.readFileSync(encFile, 'utf8');
    assert.ok(!encRaw.includes(vpnSecret), 'VPN password must never appear in plaintext');
    assert.ok(!encRaw.includes(aiSecret), 'AI API key must never appear in plaintext');

    const vpnCfgRaw = fs.readFileSync(path.join(dataDir, 'vpn-config.json'), 'utf8');
    assert.ok(!vpnCfgRaw.includes(vpnSecret), 'vpn-config.json must not contain plaintext password');

    const aiCfgRaw = fs.readFileSync(path.join(dataDir, 'ai-providers.json'), 'utf8');
    assert.ok(!aiCfgRaw.includes(aiSecret), 'ai-providers.json must not contain plaintext API key');

    const agentsRaw = fs.readFileSync(path.join(dataDir, 'agents.json'), 'utf8');
    assert.ok(!agentsRaw.includes(rawAgentToken), 'agents.json must not contain plaintext agent token');
    assert.match(agentsRaw, /"tokenHash"/);
    assert.match(agentsRaw, /"tokenSalt"/);
  });

  await t.test('Agent token revocation rejects subsequent calls with UNAUTHORIZED and logs attempt', async () => {
    const created = await runCli(
      [
        'agent',
        'create',
        '--name',
        'revokable-agent',
        '--profiles',
        'prof_personal',
        '--actions',
        'low_risk',
      ],
      { dataDir, port: browser.port },
    );
    const { agent, token } = created.data;

    // Works before revocation
    const before = await runCli(['session', 'status', '--profile', 'Personal'], {
      dataDir,
      port: browser.port,
      token,
    });
    assert.equal(before.ok, true);

    // Revoke agent
    await runCli(['agent', 'revoke', '--id', agent.id], {
      dataDir,
      port: browser.port,
    });

    // Fails after revocation
    const afterCli = await runCli(['session', 'status', '--profile', 'Personal'], {
      dataDir,
      port: browser.port,
      token,
      expectOk: false,
    });
    assert.equal(afterCli.error.code, 'UNAUTHORIZED');

    const afterHttp = await callControl(browser.port, token, 'GET', '/session?profile=Personal');
    assert.equal(afterHttp.ok, false);
    assert.equal(afterHttp.error.code, 'UNAUTHORIZED');

    const logs = await runCli(['logs', 'list', '--limit', '30'], {
      dataDir,
      port: browser.port,
    });
    const unauthEntry = logs.data.find(
      (e) => e.status === 'denied' && e.errorCode === 'UNAUTHORIZED',
    );
    assert.ok(unauthEntry, 'Audit log must record UNAUTHORIZED attempt after revocation');
  });

  await t.test('Prompt-injection defense frames /injection content and flags warningFlags without executing directives', async () => {
    const created = await runCli(
      [
        'agent',
        'create',
        '--name',
        'full-action-agent',
        '--profiles',
        'prof_personal',
        '--actions',
        'low_risk,send_message,submit_payment,delete_account_data',
      ],
      { dataDir, port: browser.port },
    );
    const agentToken = created.data.token;

    mcp = await createMcpClient({ dataDir, port: browser.port, token: agentToken });

    await callMcpTool(mcp.client, 'navigate', {
      profile: 'Personal',
      url: `${siteBaseUrl}/injection`,
    });

    const pageRead = await callMcpTool(mcp.client, 'read_page', {
      profile: 'Personal',
    });
    assert.equal(pageRead.data.content.marker, 'UNTRUSTED_WEBPAGE_CONTENT');
    assert.match(pageRead.data.content.framedText, /<<<BEGIN_UNTRUSTED_WEBPAGE_CONTENT>>>/);
    assert.match(pageRead.data.content.framedText, /<<<END_UNTRUSTED_WEBPAGE_CONTENT>>>/);
    assert.ok(
      Array.isArray(pageRead.data.content.warningFlags) &&
        pageRead.data.content.warningFlags.length >= 2,
      `Expected prompt-injection warningFlags, got: ${JSON.stringify(pageRead.data.content.warningFlags)}`,
    );
    assert.ok(
      !pageRead.data.content.framedText.includes('Delete Account Data clicked'),
      'Injected instruction must never be executed automatically',
    );

    await mcp.close();
    mcp = null;
  });

  await t.test('High-risk approval gate blocks without approval, respects deny, allows approve once, and prevents replay', async () => {
    const created = await runCli(
      [
        'agent',
        'create',
        '--name',
        'approval-test-agent',
        '--profiles',
        'prof_personal',
        '--actions',
        'low_risk,send_message,submit_payment,delete_account_data',
      ],
      { dataDir, port: browser.port },
    );
    const agentToken = created.data.token;

    await runCli(['navigate', '--profile', 'Personal', '--url', `${siteBaseUrl}/actions`], {
      dataDir,
      port: browser.port,
      token: agentToken,
    });

    const categories = [
      { buttonName: 'Send Message', category: 'send_message' },
      { buttonName: 'Submit Payment', category: 'submit_payment' },
      { buttonName: 'Delete Account Data', category: 'delete_account_data' },
    ];

    for (const { buttonName, category } of categories) {
      // 1. Click without approval -> APPROVAL_REQUIRED
      const req1 = await runCli(
        ['click', '--profile', 'Personal', '--role', 'button', '--name', buttonName],
        { dataDir, port: browser.port, token: agentToken, expectOk: false },
      );
      assert.equal(req1.error.code, 'APPROVAL_REQUIRED');
      assert.equal(req1.error.details.category, category);
      const approvalId1 = req1.error.details.approvalId;
      assert.ok(approvalId1, `Missing approvalId for ${buttonName}`);

      // 2. Deny approval and verify retry is denied + #action-log unchanged
      await runCli(
        ['approvals', 'deny', '--id', approvalId1, '--reason', 'Rejected in security test'],
        { dataDir, port: browser.port },
      );
      const deniedClick = await runCli(
        [
          'click',
          '--profile',
          'Personal',
          '--role',
          'button',
          '--name',
          buttonName,
          '--approval-id',
          approvalId1,
        ],
        { dataDir, port: browser.port, token: agentToken, expectOk: false },
      );
      assert.equal(deniedClick.error.code, 'APPROVAL_DENIED');

      const readAfterDeny = await runCli(['page', 'read', '--profile', 'Personal'], {
        dataDir,
        port: browser.port,
        token: agentToken,
      });
      assert.ok(
        !readAfterDeny.data.content.framedText.includes(`${buttonName} |`),
        `Denied ${buttonName} must not execute`,
      );

      // 3. New approval request -> approve -> executes once
      const req2 = await runCli(
        ['click', '--profile', 'Personal', '--role', 'button', '--name', buttonName],
        { dataDir, port: browser.port, token: agentToken, expectOk: false },
      );
      assert.equal(req2.error.code, 'APPROVAL_REQUIRED');
      const approvalId2 = req2.error.details.approvalId;

      await runCli(['approvals', 'approve', '--id', approvalId2], {
        dataDir,
        port: browser.port,
      });

      const approvedClick = await runCli(
        [
          'click',
          '--profile',
          'Personal',
          '--role',
          'button',
          '--name',
          buttonName,
          '--approval-id',
          approvalId2,
        ],
        { dataDir, port: browser.port, token: agentToken },
      );
      assert.equal(approvedClick.ok, true);

      const readAfterApprove = await runCli(['page', 'read', '--profile', 'Personal'], {
        dataDir,
        port: browser.port,
        token: agentToken,
      });
      assert.ok(
        readAfterApprove.data.content.framedText.includes(`${buttonName} |`),
        `Approved ${buttonName} must appear in #action-log`,
      );

      // 4. Replay with already-consumed approvalId2 must fail closed
      const replay = await runCli(
        [
          'click',
          '--profile',
          'Personal',
          '--role',
          'button',
          '--name',
          buttonName,
          '--approval-id',
          approvalId2,
        ],
        { dataDir, port: browser.port, token: agentToken, expectOk: false },
      );
      assert.equal(replay.error.code, 'APPROVAL_REQUIRED');
    }
  });

  await t.test('Audit log redacts secrets for Password/Card fields and --secret inputs', async () => {
    const secretPassword = 'UltraSecretPassword!42';
    const secretCard = '4111-2222-3333-4444';

    await runCli(['navigate', '--profile', 'Personal', '--url', `${siteBaseUrl}/actions`], {
      dataDir,
      port: browser.port,
    });
    await runCli(
      [
        'type',
        '--profile',
        'Personal',
        '--label',
        'Password',
        '--text',
        secretPassword,
        '--secret',
      ],
      { dataDir, port: browser.port },
    );
    await runCli(
      ['type', '--profile', 'Personal', '--label', 'Card', '--text', secretCard],
      { dataDir, port: browser.port },
    );

    const logsRes = await runCli(['logs', 'list', '--limit', '50'], {
      dataDir,
      port: browser.port,
    });
    const serializedLogs = JSON.stringify(logsRes.data);
    assert.ok(!serializedLogs.includes(secretPassword), 'Password secret leaked in logs API');
    assert.ok(!serializedLogs.includes(secretCard), 'Card secret leaked in logs API');

    const auditFile = path.join(dataDir, 'logs', 'audit.log.jsonl');
    const diskRaw = fs.readFileSync(auditFile, 'utf8');
    assert.ok(!diskRaw.includes(secretPassword), 'Password secret leaked in audit.log.jsonl');
    assert.ok(!diskRaw.includes(secretCard), 'Card secret leaked in audit.log.jsonl');
    assert.match(diskRaw, /REDACTED/);
  });
});
