import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createTestSiteServer } from '../test-site/server.mjs';
import { createVpnTestProxy } from '../scripts/test-vpn-proxy.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const ELECTRON_BIN =
  process.platform === 'win32'
    ? path.join(PROJECT_ROOT, 'node_modules', 'electron', 'dist', 'electron.exe')
    : path.join(PROJECT_ROOT, 'node_modules', '.bin', 'electron');

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function getFreePortPair() {
  for (let attempt = 0; attempt < 25; attempt += 1) {
    const port = await new Promise((resolve, reject) => {
      const s1 = net.createServer();
      s1.once('error', reject);
      s1.listen(0, '127.0.0.1', () => {
        const p = s1.address().port;
        s1.close(() => resolve(p));
      });
    });
    const nextFree = await new Promise((resolve) => {
      const s2 = net.createServer();
      s2.once('error', () => resolve(false));
      s2.listen(port + 1, '127.0.0.1', () => s2.close(() => resolve(true)));
    });
    if (nextFree) {
      return { proxyPort: port, controlPort: port + 1 };
    }
  }
  throw new Error('Could not allocate free adjacent port pair for VPN proxy');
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

async function launchElectron({ dataDir }) {
  const child = spawn(
    ELECTRON_BIN,
    ['.', '--headless', '--control-port=0', `--data-dir=${dataDir}`],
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

async function callControl(port, token, method, route, body) {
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
  return res.json();
}

async function waitForVpnStatus(port, token, expectedStatus, timeoutMs = 12000) {
  const deadline = Date.now() + timeoutMs;
  let lastState = null;
  while (Date.now() < deadline) {
    const res = await callControl(port, token, 'GET', '/vpn/status');
    assert.equal(res.ok, true);
    lastState = res.data;
    if (lastState.status === expectedStatus) {
      return lastState;
    }
    await sleep(200);
  }
  throw new Error(
    `Timed out waiting for VPN status "${expectedStatus}"; last state: ${JSON.stringify(lastState)}`,
  );
}

test('VPN Tunnel Routing, Remote DNS (ATYP=0x03), WebRTC Leak Protection & Fail-Closed Kill Switch', async (t) => {
  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const sitePort = siteServer.address().port;

  const { proxyPort, controlPort: proxyControlPort } = await getFreePortPair();
  const proxy = createVpnTestProxy({ port: proxyPort, host: '127.0.0.1' });
  await proxy.start();

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-vpn-'));
  let browser = null;

  t.after(async () => {
    if (browser) await browser.stop();
    await proxy.close().catch(() => undefined);
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(dataDir);
  });

  browser = await launchElectron({ dataDir });
  const { port, adminToken } = browser;

  // 1. Initial status is 'off'
  const initialStatus = await callControl(port, adminToken, 'GET', '/vpn/status');
  assert.equal(initialStatus.ok, true);
  assert.equal(initialStatus.data.status, 'off');

  // 2. Configure SOCKS5 VPN pointing at test-vpn-proxy; verify still 'off' before connect
  const configured = await callControl(port, adminToken, 'POST', '/vpn/configure', {
    enabled: false,
    scope: 'browser',
    protocol: 'socks5',
    host: '127.0.0.1',
    port: proxyPort,
    killSwitch: true,
    dnsLeakProtection: true,
    webrtcPolicy: 'disable_non_proxied_udp',
    bypassLocalhost: false,
    healthCheckIntervalMs: 400,
  });
  assert.equal(configured.ok, true);
  assert.equal(configured.data.status, 'off');

  // 3. Connect and verify 'connected' only after tunnel verification
  const connected = await callControl(port, adminToken, 'POST', '/vpn/connect', {});
  assert.equal(connected.ok, true);
  assert.equal(connected.data.status, 'connected');
  assert.equal(connected.data.webrtcPolicy, 'disable_non_proxied_udp');
  assert.match(connected.data.activeEndpoint, /^socks5h:\/\//);

  // Reset proxy stats after connect probe so we cleanly observe browser page traffic
  await fetch(`http://127.0.0.1:${proxyControlPort}/reset`, { method: 'POST' });

  // 4. Navigate to http://localhost:<sitePort>/privacy-test and verify remote DNS ATYP=0x03
  const navPrivacy = await callControl(port, adminToken, 'POST', '/navigate', {
    profileId: 'prof_personal',
    url: `http://localhost:${sitePort}/privacy-test`,
  });
  assert.equal(navPrivacy.ok, true);

  // Wait for WebRTC probe inside /privacy-test to finish
  const waitDone = await callControl(port, adminToken, 'POST', '/page/wait', {
    profileId: 'prof_personal',
    text: '"done": true',
    timeoutMs: 8000,
  });
  assert.equal(waitDone.ok, true);

  const proxyStats = await (await fetch(`http://127.0.0.1:${proxyControlPort}/stats`)).json();
  assert.ok(proxyStats.connections > 0, 'Expected connections routed through SOCKS5 proxy');
  const remoteDnsMatch = proxyStats.hosts.find(
    (h) => h.host === 'localhost' && h.port === sitePort && h.atyp === 'domain',
  );
  assert.ok(
    remoteDnsMatch,
    `Expected SOCKS5 ATYP=0x03 (domain) for localhost:${sitePort}, got hosts: ${JSON.stringify(proxyStats.hosts)}`,
  );

  // 5. Verify WebRTC leak protection (no unproxied host/local IP candidates)
  const readPrivacy = await callControl(port, adminToken, 'POST', '/page/read', {
    profileId: 'prof_personal',
  });
  assert.equal(readPrivacy.ok, true);
  const framed = readPrivacy.data.content.framedText;
  const jsonMatch = /\{[\s\S]*"done":\s*true[\s\S]*\}/.exec(framed);
  assert.ok(jsonMatch, `Expected WebRTC JSON result in /privacy-test, got:\n${framed}`);
  const webrtcResult = JSON.parse(jsonMatch[0]);
  assert.equal(webrtcResult.done, true);
  assert.ok(
    !webrtcResult.types.includes('host'),
    `WebRTC must not expose host ICE candidates when disable_non_proxied_udp is active, got: ${JSON.stringify(webrtcResult)}`,
  );
  assert.equal(
    webrtcResult.ips.length,
    0,
    `Expected zero unproxied local/host IP leaks, got: ${JSON.stringify(webrtcResult.ips)}`,
  );

  // 6. Simulate abrupt tunnel drop -> kill switch engages -> navigation blocked with VPN_BLOCKED
  await fetch(`http://127.0.0.1:${proxyControlPort}/shutdown`, { method: 'POST' });
  const blockedState = await waitForVpnStatus(port, adminToken, 'blocked_killswitch');
  assert.equal(blockedState.status, 'blocked_killswitch');

  const blockedNav = await callControl(port, adminToken, 'POST', '/navigate', {
    profileId: 'prof_personal',
    url: `http://localhost:${sitePort}/`,
  });
  assert.equal(blockedNav.ok, false);
  assert.equal(blockedNav.error.code, 'VPN_BLOCKED');

  // 7. Restart proxy -> VPN auto-reconnects -> navigation works again
  await fetch(`http://127.0.0.1:${proxyControlPort}/restart`, { method: 'POST' });
  const reconnected = await waitForVpnStatus(port, adminToken, 'connected');
  assert.equal(reconnected.status, 'connected');

  const recoveredNav = await callControl(port, adminToken, 'POST', '/navigate', {
    profileId: 'prof_personal',
    url: `http://localhost:${sitePort}/`,
  });
  assert.equal(recoveredNav.ok, true);

  // 8. Drop proxy again -> blocked_killswitch -> explicit disconnect -> 'off' -> direct navigation allowed
  await fetch(`http://127.0.0.1:${proxyControlPort}/shutdown`, { method: 'POST' });
  await waitForVpnStatus(port, adminToken, 'blocked_killswitch');

  const disconnected = await callControl(port, adminToken, 'POST', '/vpn/disconnect', {});
  assert.equal(disconnected.ok, true);
  assert.equal(disconnected.data.status, 'off');

  const directNav = await callControl(port, adminToken, 'POST', '/navigate', {
    profileId: 'prof_personal',
    url: `http://127.0.0.1:${sitePort}/`,
  });
  assert.equal(directNav.ok, true);
});
