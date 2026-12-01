import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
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

async function getWin32ProcessTreeMemoryMb(rootPid) {
  if (process.platform !== 'win32' || !rootPid) {
    return { totalWorkingSetMb: null, processCount: 0, webview2Count: 0 };
  }
  const psScript = `
    $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, WorkingSetSize
    $byParent = @{}
    foreach ($p in $all) {
      $ppid = [int]$p.ParentProcessId
      if (-not $byParent.ContainsKey($ppid)) { $byParent[$ppid] = @() }
      $byParent[$ppid] += $p
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    $queue.Enqueue(${Number(rootPid)})
    $sum = [int64]0
    $count = 0
    $wv2 = 0
    $byId = @{}
    foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
    while ($queue.Count -gt 0) {
      $cur = $queue.Dequeue()
      if ($seen.Add($cur) -and $byId.ContainsKey($cur)) {
        $sum += [int64]$byId[$cur].WorkingSetSize
        $count++
        if ($byId[$cur].Name -ieq 'msedgewebview2.exe') { $wv2++ }
        if ($byParent.ContainsKey($cur)) {
          foreach ($child in $byParent[$cur]) { $queue.Enqueue([int]$child.ProcessId) }
        }
      }
    }
    [PSCustomObject]@{ bytes = $sum; count = $count; webview2Count = $wv2 } | ConvertTo-Json -Compress
  `;
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', psScript],
    { windowsHide: true, timeout: 10000 },
  );
  const parsed = JSON.parse(stdout.trim() || '{}');
  return {
    totalWorkingSetMb:
      typeof parsed.bytes === 'number' ? Number((parsed.bytes / (1024 * 1024)).toFixed(2)) : null,
    processCount: Number(parsed.count || 0),
    webview2Count: Number(parsed.webview2Count || 0),
  };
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

test('Rust Data Saver, Idle Tab Suspension (with agentActiveTabIds protection), and Brave adblock-rust', async (t) => {
  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const sitePort = siteServer.address().port;
  const siteBaseUrl = `http://127.0.0.1:${sitePort}`;

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-eff-'));
  let browser = null;

  t.after(async () => {
    if (browser) await browser.stop();
    await new Promise((resolve) => siteServer.close(resolve));
    await cleanupDir(dataDir);
  });

  browser = await launchRustBrowser({ dataDir });
  const { port, adminToken } = browser;

  const workRes = await callControl(port, adminToken, 'POST', '/profiles', { name: 'Work' });
  assert.equal(workRes.ok, true);
  const workProfile = workRes.data;

  await t.test('Data Saver ON vs OFF against /benchmark (Save-Data, prefetch block, compression, ETag cache, Win32 memory, measured vs estimated)', async () => {
    const benchUrl = `${siteBaseUrl}/benchmark`;

    // Baseline OFF on Personal
    await callControl(port, adminToken, 'POST', '/datasaver/configure', {
      profileId: 'prof_personal',
      enabled: false,
      sendSaveDataHeader: false,
      blockPrefetch: false,
      blockAutoplayMedia: false,
      blockThirdPartyTrackers: false,
    }, 'prof_personal');
    await callControl(port, adminToken, 'POST', '/datasaver/reset', { profileId: 'prof_personal' }, 'prof_personal');
    await fetch(`${siteBaseUrl}/api/bench-reset`, { method: 'POST' });

    const navOff = await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: 'prof_personal',
      url: benchUrl,
    }, 'prof_personal');
    assert.equal(navOff.ok, true);
    await callControl(port, adminToken, 'POST', '/page/wait', {
      profileId: 'prof_personal',
      text: 'Loaded 600 items',
      timeoutMs: 12000,
    }, 'prof_personal');
    await sleep(600);

    const offServerStats = await (await fetch(`${siteBaseUrl}/api/bench-stats`)).json();
    const offStatus = await callControl(
      port,
      adminToken,
      'GET',
      '/datasaver/status?profileId=prof_personal',
      undefined,
      'prof_personal',
    );
    const offMem = await getWin32ProcessTreeMemoryMb(browser.pid);
    assert.equal(offStatus.ok, true);
    assert.equal(offStatus.data.config.enabled, false);
    assert.ok(offMem.totalWorkingSetMb > 0, 'Expected Win32 process tree memory > 0 MB');
    assert.ok(
      (offServerStats.byPath['/benchmark/prefetch-payload.bin']?.requests || 0) >= 1,
      'Prefetch should load when Data Saver is OFF',
    );

    // Enable Data Saver ON on Work (cold cache)
    await callControl(port, adminToken, 'POST', '/profiles/select', { profileId: workProfile.id }, workProfile.id);
    await callControl(port, adminToken, 'POST', '/datasaver/configure', {
      profileId: workProfile.id,
      enabled: true,
      sendSaveDataHeader: true,
      blockPrefetch: true,
      blockAutoplayMedia: true,
      blockThirdPartyTrackers: true,
    }, workProfile.id);
    await callControl(port, adminToken, 'POST', '/datasaver/reset', { profileId: workProfile.id }, workProfile.id);
    await fetch(`${siteBaseUrl}/api/bench-reset`, { method: 'POST' });

    const navOn = await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: workProfile.id,
      url: benchUrl,
    }, workProfile.id);
    assert.equal(navOn.ok, true);
    await callControl(port, adminToken, 'POST', '/page/wait', {
      profileId: workProfile.id,
      text: 'Loaded 600 items',
      timeoutMs: 12000,
    }, workProfile.id);
    await sleep(600);

    const onColdServerStats = await (await fetch(`${siteBaseUrl}/api/bench-stats`)).json();
    const onColdStatus = await callControl(
      port,
      adminToken,
      'GET',
      `/datasaver/status?profileId=${encodeURIComponent(workProfile.id)}`,
      undefined,
      workProfile.id,
    );
    const onColdPage = await callControl(port, adminToken, 'POST', '/page/read', {
      profileId: workProfile.id,
      maxChars: 2000,
    }, workProfile.id);

    assert.equal(onColdStatus.ok, true);
    assert.equal(onColdStatus.data.config.enabled, true);
    assert.match(onColdPage.data.content.framedText, /Save-Data header:\s*on/i);

    const measured = onColdStatus.data.metrics.measured;
    const estimated = onColdStatus.data.metrics.estimated;
    assert.ok(measured.saveDataHeaderSentCount > 0, 'Expected Save-Data header count > 0');
    assert.ok(measured.requestsBlockedBySaver > 0, 'Expected prefetch/media blocked by Data Saver');
    assert.ok(measured.compressedResponses > 0, 'Expected compressed responses > 0');
    assert.equal(
      onColdServerStats.byPath['/benchmark/prefetch-payload.bin']?.requests || 0,
      0,
      'Prefetch payload must be blocked on server when Data Saver is ON',
    );
    assert.ok(
      onColdServerStats.totalBytesSent < offServerStats.totalBytesSent,
      `Expected Data Saver ON bytes (${onColdServerStats.totalBytesSent}) < OFF bytes (${offServerStats.totalBytesSent})`,
    );
    assert.ok(typeof estimated.totalEstimatedBytesSaved === 'number');
    assert.ok(typeof estimated.estimationNote === 'string' && estimated.estimationNote.length > 0);
    assert.ok(measured.bytesReceived > 0);

    // Reload /benchmark -> verify ETag / HTTP cache respected
    await fetch(`${siteBaseUrl}/api/bench-reset`, { method: 'POST' });
    await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: workProfile.id,
      url: benchUrl,
    }, workProfile.id);
    await callControl(port, adminToken, 'POST', '/page/wait', {
      profileId: workProfile.id,
      text: 'Loaded 600 items',
      timeoutMs: 12000,
    }, workProfile.id);
    await sleep(300);

    const onReloadStatus = await callControl(
      port,
      adminToken,
      'GET',
      `/datasaver/status?profileId=${encodeURIComponent(workProfile.id)}`,
      undefined,
      workProfile.id,
    );
    assert.ok(
      onReloadStatus.data.metrics.measured.requestsCached > 0,
      'Expected cached responses on reload when Data Saver preserves cache headers',
    );
  });

  await t.test('Idle Tab Suspension suspends ordinary background tab, protects active & agent-locked tabs, and restores on activation', async () => {
    await callControl(port, adminToken, 'POST', '/profiles/select', { profileId: 'prof_personal' }, 'prof_personal');

    // Open ordinary background tab A -> /actions
    const tabA = (
      await callControl(port, adminToken, 'POST', '/tabs', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/actions`,
        activate: false,
      }, 'prof_personal')
    ).data;

    // Open background tab B -> /login (will be locked by active agent /page/wait)
    const tabB = (
      await callControl(port, adminToken, 'POST', '/tabs', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/login`,
        activate: false,
      }, 'prof_personal')
    ).data;

    // Open & activate foreground tab C -> /
    const tabC = (
      await callControl(port, adminToken, 'POST', '/tabs', {
        profileId: 'prof_personal',
        url: `${siteBaseUrl}/`,
        activate: true,
      }, 'prof_personal')
    ).data;

    // Keep an in-flight /page/wait on tabB so tabB is registered in SharedTabs agent_active_tabs
    const inFlightWait = callControl(port, adminToken, 'POST', '/page/wait', {
      profileId: 'prof_personal',
      tabId: tabB.id,
      selector: '#never-appears-agent-lock',
      timeoutMs: 2500,
    }, 'prof_personal');

    await sleep(300);

    const suspendRes = await callControl(port, adminToken, 'POST', '/tabs/suspend-idle', {
      maxIdleMs: 0,
    });
    assert.equal(suspendRes.ok, true);

    const suspendedIds = suspendRes.data.suspended.map((s) => s.tabId);
    assert.ok(suspendedIds.includes(tabA.id), `Ordinary background tab ${tabA.id} should suspend`);
    assert.ok(!suspendedIds.includes(tabB.id), `Agent-active tab ${tabB.id} must NOT suspend`);
    assert.ok(!suspendedIds.includes(tabC.id), `Active foreground tab ${tabC.id} must NOT suspend`);

    const listedSuspended = await callControl(port, adminToken, 'GET', '/tabs/suspended');
    assert.equal(listedSuspended.ok, true);
    assert.ok(listedSuspended.data.some((s) => s.tabId === tabA.id));

    await inFlightWait;

    // Activate tabA -> restores cleanly and loads /actions
    const activated = await callControl(
      port,
      adminToken,
      'POST',
      `/tabs/${encodeURIComponent(tabA.id)}/activate`,
      { profileId: 'prof_personal' },
      'prof_personal',
    );
    assert.equal(activated.ok, true);

    await callControl(port, adminToken, 'POST', '/page/wait', {
      profileId: 'prof_personal',
      tabId: tabA.id,
      urlIncludes: '/actions',
      text: 'Actions & Approval Test Page',
      timeoutMs: 8000,
    }, 'prof_personal');

    const suspendedAfterRestore = await callControl(port, adminToken, 'GET', '/tabs/suspended');
    assert.ok(!suspendedAfterRestore.data.some((s) => s.tabId === tabA.id));
  });

  await t.test('Brave adblock-rust blocks /ads trackers, isolates per-profile toggles, and allows per-site allowlist exception', async () => {
    await callControl(port, adminToken, 'POST', '/profiles/select', { profileId: 'prof_personal' }, 'prof_personal');

    // Ensure AdBlock ON for both Personal and Work
    await callControl(port, adminToken, 'POST', '/adblock/configure', {
      profileId: 'prof_personal',
      enabled: true,
    }, 'prof_personal');
    await callControl(port, adminToken, 'POST', '/adblock/configure', {
      profileId: workProfile.id,
      enabled: true,
    }, workProfile.id);

    await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: 'prof_personal',
      url: `${siteBaseUrl}/ads`,
    }, 'prof_personal');

    await callControl(port, adminToken, 'POST', '/page/wait', {
      profileId: 'prof_personal',
      text: 'ADS_BLOCKED',
      timeoutMs: 8000,
    }, 'prof_personal');

    const adStatusOn = await callControl(
      port,
      adminToken,
      'GET',
      '/adblock/status?profileId=prof_personal',
      undefined,
      'prof_personal',
    );
    assert.equal(adStatusOn.data.enabled, true);
    assert.equal(adStatusOn.data.engineReady, true);
    assert.ok(adStatusOn.data.blockedRequests > 0, 'Expected blockedRequests > 0 on /ads');

    // Per-profile toggle isolation: disabling Personal leaves Work enabled
    await callControl(port, adminToken, 'POST', '/adblock/configure', {
      profileId: 'prof_personal',
      enabled: false,
    }, 'prof_personal');
    const personalDisabled = await callControl(
      port,
      adminToken,
      'GET',
      '/adblock/status?profileId=prof_personal',
      undefined,
      'prof_personal',
    );
    const workStillEnabled = await callControl(
      port,
      adminToken,
      'GET',
      `/adblock/status?profileId=${encodeURIComponent(workProfile.id)}`,
      undefined,
      workProfile.id,
    );
    assert.equal(personalDisabled.data.enabled, false);
    assert.equal(workStillEnabled.data.enabled, true);

    // Re-enable Personal and verify per-site allowlist loads ADS_LOADED
    await callControl(port, adminToken, 'POST', '/adblock/configure', {
      profileId: 'prof_personal',
      enabled: true,
      allowlistHost: '127.0.0.1',
    }, 'prof_personal');

    await callControl(port, adminToken, 'POST', '/navigate', {
      profileId: 'prof_personal',
      url: `${siteBaseUrl}/ads`,
    }, 'prof_personal');
    await callControl(port, adminToken, 'POST', '/page/wait', {
      profileId: 'prof_personal',
      text: 'ADS_LOADED',
      timeoutMs: 8000,
    }, 'prof_personal');

    const readAllowlisted = await callControl(port, adminToken, 'POST', '/page/read', {
      profileId: 'prof_personal',
    }, 'prof_personal');
    assert.match(readAllowlisted.data.content.framedText, /ADS_LOADED/);
  });
});
