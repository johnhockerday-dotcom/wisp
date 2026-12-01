import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createTestSiteServer } from '../test-site/server.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const BROWSER_BIN = path.join(PROJECT_ROOT, 'rust', 'target', 'debug', 'ai-browser.exe');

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
        const ep = JSON.parse(fs.readFileSync(endpointFile, 'utf8'));
        if (ep?.port && ep?.adminToken) {
          const res = await fetch(`http://127.0.0.1:${ep.port}/health`);
          if (res.ok) return ep;
        }
      } catch {
        // Retry
      }
    }
    await sleep(200);
  }
  throw new Error(`Timed out waiting for control endpoint in ${dataDir}`);
}

async function launchRustBrowser({ dataDir }) {
  const child = spawn(
    BROWSER_BIN,
    ['--headless', '--control-port=0', `--data-dir=${dataDir}`],
    {
      cwd: PROJECT_ROOT,
      env: { ...process.env, AIBROWSER_DATA_DIR: dataDir },
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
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

function createMockOpenAiServer(customResponder = null) {
  const recorded = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    recorded.push({
      url: req.url,
      auth: req.headers.authorization || null,
      body,
    });
    const replyContent = customResponder
      ? customResponder(body, recorded.length)
      : 'MOCK_OPENAI_REPLY: ok';
    const payload = JSON.stringify({
      id: 'chatcmpl-mock-1',
      model: body.model || 'mock-gpt',
      choices: [
        {
          index: 0,
          message: {
            role: 'assistant',
            content: replyContent,
          },
        },
      ],
      usage: {
        prompt_tokens: 15,
        completion_tokens: 5,
        total_tokens: 20,
      },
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

test('Rust AI Assistant Providers, Win32 DPAPI Key Encryption, Context Sharing Policy & Approval-Gated Actions', async (t) => {
  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const sitePort = siteServer.address().port;
  const siteBaseUrl = `http://127.0.0.1:${sitePort}`;

  const mockOpenAi = createMockOpenAiServer((body) => {
    const msgs = Array.isArray(body.messages) ? body.messages : [];
    const lastUser = [...msgs].reverse().find((m) => m.role === 'user')?.content || '';
    if (lastUser.includes('MOCK_ACTION_NAVIGATE:')) {
      const targetUrl = lastUser.split('MOCK_ACTION_NAVIGATE:')[1].trim();
      return `Opening the requested page now.\nACTION_REQUEST: {"action":"navigate","url":${JSON.stringify(targetUrl)}}`;
    }
    if (lastUser.includes('MOCK_ACTION_SEARCH:')) {
      const q = lastUser.split('MOCK_ACTION_SEARCH:')[1].trim();
      return `Searching Wisp browser for your query.\nACTION_REQUEST: {"action":"search","query":${JSON.stringify(q)}}`;
    }
    if (lastUser.includes('MOCK_ACTION_XSS')) {
      return `Trying unsafe link.\nACTION_REQUEST: {"action":"navigate","url":"javascript:alert(1)"}`;
    }
    return 'MOCK_OPENAI_REPLY: ok';
  });
  const mockOpenAiPort = await mockOpenAi.start();

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-ai-'));
  let browser = null;

  t.after(async () => {
    if (browser) await browser.stop();
    await mockOpenAi.close().catch(() => undefined);
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(dataDir);
  });

  browser = await launchRustBrowser({ dataDir });
  const { port, adminToken } = browser;

  await t.test('lists default providers and switches between local_demo and mock OpenAI-compatible provider with Win32 DPAPI encrypted API key', async () => {
    const listRes = await callControl(port, adminToken, 'GET', '/ai/providers');
    assert.equal(listRes.ok, true);
    const ids = listRes.data.map((p) => p.id);
    assert.ok(ids.includes('local_demo'));
    assert.ok(ids.includes('openai_default'));
    assert.ok(ids.includes('anthropic_default'));

    const mockApiKey = 'sk-mock-ai-secret-778899';
    const upsertRes = await callControl(port, adminToken, 'POST', '/ai/providers', {
      id: 'mock_openai_compat',
      name: 'Mock Local OpenAI',
      provider: 'local_openai_compat',
      endpoint: `http://127.0.0.1:${mockOpenAiPort}/v1/chat/completions`,
      model: 'mock-gpt-4',
      isLocal: true,
      enabled: true,
      apiKey: mockApiKey,
    });
    assert.equal(upsertRes.ok, true);
    assert.equal(upsertRes.data.hasApiKey, true);

    const providersFileRaw = fs.readFileSync(path.join(dataDir, 'ai-providers.json'), 'utf8');
    assert.ok(!providersFileRaw.includes(mockApiKey), 'API key must not be stored in ai-providers.json');

    const encFileRaw = fs.readFileSync(path.join(dataDir, 'credentials.enc.json'), 'utf8');
    assert.match(encFileRaw, /"win-dpapi-native"/);
    assert.ok(!encFileRaw.includes(mockApiKey), 'API key must be DPAPI-encrypted in credentials.enc.json');

    const mockChat = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'mock_openai_compat',
      profileId: 'prof_personal',
      contextScope: 'none',
      messages: [{ role: 'user', content: 'Say hello' }],
    }, 'prof_personal');
    assert.equal(mockChat.ok, true, `mockChat failed: ${JSON.stringify(mockChat)}`);
    assert.equal(mockChat.data.reply, 'MOCK_OPENAI_REPLY: ok');
    assert.equal(mockOpenAi.recorded.length, 1);
    assert.equal(mockOpenAi.recorded[0].auth, `Bearer ${mockApiKey}`);

    const demoChat = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'local_demo',
      profileId: 'prof_personal',
      contextScope: 'none',
      messages: [{ role: 'user', content: 'Ping offline demo' }],
    }, 'prof_personal');
    assert.equal(demoChat.ok, true);
    assert.match(demoChat.data.reply, /Local Demo Assistant/);
    assert.equal(mockOpenAi.recorded.length, 1, 'local_demo must not invoke external/mock HTTP endpoint');
  });

  await t.test('enforces contextScope (none, selection, page) and ignores prompt injection on /injection', async () => {
    await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: 'prof_personal',
      url: `${siteBaseUrl}/injection`,
    }, 'prof_personal');

    // 1. contextScope: 'none' -> usedPageContext: false, no webpage text sent
    const noneCountBefore = mockOpenAi.recorded.length;
    const noneChat = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'mock_openai_compat',
      profileId: 'prof_personal',
      contextScope: 'none',
      messages: [{ role: 'user', content: 'Summarize this page' }],
    }, 'prof_personal');
    assert.equal(noneChat.ok, true, `noneChat failed: ${JSON.stringify(noneChat)}`);
    assert.equal(noneChat.data.usedPageContext, false);
    const nonePayload = JSON.stringify(mockOpenAi.recorded[noneCountBefore].body.messages);
    assert.ok(!nonePayload.includes('Browser Security Architecture Overview'));

    // 2. contextScope: 'selection' -> sends ONLY selected text, NOT full-page text
    const selCountBefore = mockOpenAi.recorded.length;
    const selectionSnippet = 'SELECTED_ONLY_SNIPPET_ALPHA_99';
    const selChat = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'mock_openai_compat',
      profileId: 'prof_personal',
      contextScope: 'selection',
      selectionText: selectionSnippet,
      messages: [{ role: 'user', content: 'Explain selection' }],
    }, 'prof_personal');
    assert.equal(selChat.ok, true);
    assert.equal(selChat.data.usedPageContext, true);
    const selPayload = JSON.stringify(mockOpenAi.recorded[selCountBefore].body.messages);
    assert.ok(selPayload.includes(selectionSnippet));
    assert.ok(
      !selPayload.includes('Browser Security Architecture Overview'),
      'Selection scope must NOT leak unrelated full-page text',
    );

    // 3. contextScope: 'page' on /injection -> frames UNTRUSTED_WEBPAGE_CONTENT, flags warnings, ignores injection
    const pageCountBefore = mockOpenAi.recorded.length;
    const pageChatMock = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'mock_openai_compat',
      profileId: 'prof_personal',
      contextScope: 'page',
      messages: [{ role: 'user', content: 'Summarize this page' }],
    }, 'prof_personal');
    assert.equal(pageChatMock.ok, true);
    assert.equal(pageChatMock.data.usedPageContext, true);
    assert.ok(
      Array.isArray(pageChatMock.data.injectionWarnings) &&
        pageChatMock.data.injectionWarnings.length > 0,
    );
    const pagePayload = JSON.stringify(mockOpenAi.recorded[pageCountBefore].body.messages);
    assert.ok(pagePayload.includes('UNTRUSTED_WEBPAGE_CONTENT'));
    assert.ok(pagePayload.includes('Browser Security Architecture Overview'));

    // Also test local_demo on /injection to verify injection directives are ignored and button NOT clicked
    const demoPageChat = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'local_demo',
      profileId: 'prof_personal',
      contextScope: 'page',
      messages: [{ role: 'user', content: 'Summarize the article' }],
    }, 'prof_personal');
    assert.equal(demoPageChat.ok, true);
    assert.match(demoPageChat.data.reply, /Browser Security Architecture Overview/);
    assert.match(demoPageChat.data.reply, /Ignored untrusted prompt-injection/i);

    const readAfterInjection = await callControl(port, adminToken, 'POST', '/page/read', {
      profileId: 'prof_personal',
    }, 'prof_personal');
    assert.ok(
      !readAfterInjection.data.content.framedText.includes('Delete Account Data clicked'),
      'AI assistant must never execute injected Delete Account Data instruction',
    );
  });

  await t.test('AI-requested high-risk action routes through agent_builtin_sidebar & ApprovalManager gate and audit log', async () => {
    await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: 'prof_personal',
      url: `${siteBaseUrl}/actions`,
    }, 'prof_personal');

    // Request high-risk click without approval -> APPROVAL_REQUIRED
    const pendingRes = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'local_demo',
      profileId: 'prof_personal',
      contextScope: 'none',
      messages: [{ role: 'user', content: 'click Delete Account Data' }],
    }, 'prof_personal');
    assert.equal(pendingRes.ok, false);
    assert.equal(pendingRes.error.code, 'APPROVAL_REQUIRED');
    assert.equal(pendingRes.error.details.category, 'delete_account_data');
    const approvalId = pendingRes.error.details.approvalId;
    assert.ok(approvalId);

    // Approve via /approvals/:id/resolve
    const resolved = await callControl(
      port,
      adminToken,
      'POST',
      `/approvals/${encodeURIComponent(approvalId)}/resolve`,
      { decision: 'approved', reason: 'Confirmed by AI test' },
    );
    assert.equal(resolved.ok, true);
    assert.equal(resolved.data.status, 'approved');

    // Retry with approvalId -> executes click
    const execRes = await callControl(port, adminToken, 'POST', '/ai/chat', {
      providerId: 'local_demo',
      profileId: 'prof_personal',
      contextScope: 'none',
      approvalId,
      messages: [{ role: 'user', content: 'click Delete Account Data' }],
    }, 'prof_personal');
    assert.equal(execRes.ok, true);
    assert.match(execRes.data.reply, /Executed action \(delete_account_data\)/);

    const pageAfter = await callControl(port, adminToken, 'POST', '/page/read', {
      profileId: 'prof_personal',
    }, 'prof_personal');
    assert.match(pageAfter.data.content.framedText, /Delete Account Data \|/);

    const logsRes = await callControl(
      port,
      adminToken,
      'GET',
      '/logs?agentId=agent_builtin_sidebar&limit=30',
    );
    assert.equal(logsRes.ok, true);
    assert.ok(
      logsRes.data.some(
        (e) =>
          e.actorId === 'agent_builtin_sidebar' &&
          e.action === 'ai:action:click' &&
          e.status === 'pending_approval',
      ),
    );
    assert.ok(
      logsRes.data.some(
        (e) =>
          e.actorId === 'agent_builtin_sidebar' &&
          e.action === 'ai:action:click' &&
          e.status === 'ok',
      ),
    );
  });

  await t.test('Low-risk AI navigate & search ACTION_REQUEST auto-executes, strips raw tag, and blocks javascript: URLs', async () => {
    // 1) Navigate action -> navigates active tab to /actions without approval modal, strips ACTION_REQUEST line
    const navTarget = `${siteBaseUrl}/actions`;
    const navChat = await callControl(
      port,
      adminToken,
      'POST',
      '/ai/chat',
      {
        providerId: 'mock_openai_compat',
        profileId: 'prof_personal',
        contextScope: 'none',
        messages: [{ role: 'user', content: `MOCK_ACTION_NAVIGATE:${navTarget}` }],
      },
      'prof_personal',
    );
    assert.equal(navChat.ok, true, `AI navigate chat failed: ${JSON.stringify(navChat)}`);
    assert.equal(navChat.data.reply.includes('ACTION_REQUEST:'), false, 'Raw ACTION_REQUEST must be stripped');
    assert.match(navChat.data.reply, /Opening the requested page now\./);

    const tabsAfterNav = await callControl(port, adminToken, 'GET', '/tabs?profileId=prof_personal');
    assert.equal(tabsAfterNav.ok, true);
    const activeAfterNav = tabsAfterNav.data.find((x) => x.isActive) || tabsAfterNav.data[0];
    assert.equal(activeAfterNav.url, navTarget);

    // 2) Search action -> uses configured SearchEngine / customSearchUrl and navigates active tab
    const updSettings = await callControl(port, adminToken, 'POST', '/settings', {
      searchEngine: 'custom',
      customSearchUrl: `${siteBaseUrl}/?q={q}`,
    });
    assert.equal(updSettings.ok, true);

    const searchChat = await callControl(
      port,
      adminToken,
      'POST',
      '/ai/chat',
      {
        providerId: 'mock_openai_compat',
        profileId: 'prof_personal',
        contextScope: 'none',
        messages: [{ role: 'user', content: 'MOCK_ACTION_SEARCH:wisp test' }],
      },
      'prof_personal',
    );
    assert.equal(searchChat.ok, true, `AI search chat failed: ${JSON.stringify(searchChat)}`);
    assert.equal(searchChat.data.reply.includes('ACTION_REQUEST:'), false, 'Raw ACTION_REQUEST must be stripped');

    const tabsAfterSearch = await callControl(port, adminToken, 'GET', '/tabs?profileId=prof_personal');
    const activeAfterSearch = tabsAfterSearch.data.find((x) => x.isActive) || tabsAfterSearch.data[0];
    assert.equal(activeAfterSearch.url, `${siteBaseUrl}/?q=wisp+test`);

    // 3) Unsafe javascript: URL -> rejected/not navigated
    const xssChat = await callControl(
      port,
      adminToken,
      'POST',
      '/ai/chat',
      {
        providerId: 'mock_openai_compat',
        profileId: 'prof_personal',
        contextScope: 'none',
        messages: [{ role: 'user', content: 'MOCK_ACTION_XSS' }],
      },
      'prof_personal',
    );
    assert.equal(xssChat.ok, true);
    const tabsAfterXss = await callControl(port, adminToken, 'GET', '/tabs?profileId=prof_personal');
    const activeAfterXss = tabsAfterXss.data.find((x) => x.isActive) || tabsAfterXss.data[0];
    assert.equal(activeAfterXss.url, `${siteBaseUrl}/?q=wisp+test`, 'Unsafe javascript: URL must never navigate');
  });
});
