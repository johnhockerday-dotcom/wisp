import { spawn, execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createTestSiteServer } from '../test-site/server.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function resolveElectronBinary() {
  if (process.platform === 'win32') {
    const winBin = path.join(PROJECT_ROOT, 'node_modules', 'electron', 'dist', 'electron.exe');
    if (fs.existsSync(winBin)) return winBin;
  }
  const unixBin = path.join(PROJECT_ROOT, 'node_modules', '.bin', 'electron');
  if (fs.existsSync(unixBin)) return unixBin;
  throw new Error('Electron binary not found under node_modules. Run `npm.cmd install` first.');
}

async function getElectronProcessTreeMemoryMb(rootPid) {
  if (!rootPid) return { totalWorkingSetMb: null, processCount: 0 };

  if (process.platform === 'win32') {
    const psScript = `
      $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, WorkingSetSize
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
      $byId = @{}
      foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
      while ($queue.Count -gt 0) {
        $cur = $queue.Dequeue()
        if ($seen.Add($cur) -and $byId.ContainsKey($cur)) {
          $sum += [int64]$byId[$cur].WorkingSetSize
          $count++
          if ($byParent.ContainsKey($cur)) {
            foreach ($child in $byParent[$cur]) { $queue.Enqueue([int]$child.ProcessId) }
          }
        }
      }
      [PSCustomObject]@{ bytes = $sum; count = $count } | ConvertTo-Json -Compress
    `;
    try {
      const { stdout } = await execFileAsync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', psScript],
        { windowsHide: true, timeout: 8000 },
      );
      const parsed = JSON.parse(stdout.trim() || '{}');
      if (typeof parsed.bytes === 'number') {
        return {
          totalWorkingSetMb: Number((parsed.bytes / (1024 * 1024)).toFixed(2)),
          processCount: Number(parsed.count || 0),
        };
      }
    } catch {
      return { totalWorkingSetMb: null, processCount: 0 };
    }
  }

  return { totalWorkingSetMb: null, processCount: 0 };
}

async function waitForControlServer(dataDir, child, timeoutMs = 25000) {
  const endpointFile = path.join(dataDir, 'control-endpoint.json');
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Electron exited prematurely with code ${child.exitCode}`);
    }
    if (fs.existsSync(endpointFile)) {
      try {
        const raw = fs.readFileSync(endpointFile, 'utf8');
        const endpoint = JSON.parse(raw);
        if (endpoint?.port && endpoint?.adminToken) {
          const res = await fetch(`http://127.0.0.1:${endpoint.port}/health`);
          if (res.ok) {
            return endpoint;
          }
        }
      } catch {
        // Endpoint file may still be initializing
      }
    }
    await sleep(200);
  }
  throw new Error(`Timed out waiting for Electron control server after ${timeoutMs}ms`);
}

function createControlCaller(endpoint) {
  const baseUrl = `http://127.0.0.1:${endpoint.port}`;
  return async function callControl(method, route, body, profileId) {
    const headers = {
      authorization: `Bearer ${endpoint.adminToken}`,
      accept: 'application/json',
    };
    if (profileId) {
      headers['x-profile-id'] = profileId;
    }
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
    }
    const res = await fetch(`${baseUrl}${route}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = await res.json();
    if (!json?.ok) {
      const code = json?.error?.code || res.status;
      const msg = json?.error?.message || 'Control request failed';
      throw new Error(`${method} ${route} failed (${code}): ${msg}`);
    }
    return json.data;
  };
}

async function fetchJson(url, method = 'GET') {
  const res = await fetch(url, { method });
  if (!res.ok) {
    throw new Error(`${method} ${url} returned HTTP ${res.status}`);
  }
  return res.json();
}

async function killProcessTree(child) {
  if (!child || child.exitCode !== null) return;
  try {
    if (process.platform === 'win32' && child.pid) {
      await execFileAsync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], {
        windowsHide: true,
      }).catch(() => undefined);
    } else {
      child.kill('SIGTERM');
    }
  } catch {
    // Ignore cleanup errors
  }
}

async function main() {
  const mainEntry = path.join(PROJECT_ROOT, 'dist', 'main', 'main.js');
  if (!fs.existsSync(mainEntry)) {
    throw new Error('Built output dist/main/main.js not found. Run `npm.cmd run build` first.');
  }

  const electronBin = resolveElectronBinary();
  const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-bench-'));
  const siteServer = createTestSiteServer();

  let electronChild = null;

  try {
    await new Promise((resolve, reject) => {
      siteServer.once('error', reject);
      siteServer.listen(0, '127.0.0.1', resolve);
    });
    const siteAddr = siteServer.address();
    const sitePort = typeof siteAddr === 'object' && siteAddr ? siteAddr.port : 47900;
    const siteBase = `http://127.0.0.1:${sitePort}`;
    const benchUrl = `${siteBase}/benchmark`;

    electronChild = spawn(
      electronBin,
      ['.', '--headless', '--control-port=0', `--data-dir=${tempDataDir}`],
      {
        cwd: PROJECT_ROOT,
        env: {
          ...process.env,
          AIBROWSER_DATA_DIR: tempDataDir,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      },
    );

    let stderrLog = '';
    electronChild.stderr?.on('data', (chunk) => {
      stderrLog += chunk.toString('utf8');
    });

    const endpoint = await waitForControlServer(tempDataDir, electronChild);
    const control = createControlCaller(endpoint);

    // ------------------------------------------------------------------
    // Phase 1: Baseline with Data Saver OFF (default prof_personal)
    // ------------------------------------------------------------------
    const offProfileId = 'prof_personal';
    await control(
      'POST',
      '/datasaver/configure',
      {
        profileId: offProfileId,
        enabled: false,
        sendSaveDataHeader: false,
        blockPrefetch: false,
        blockAutoplayMedia: false,
        blockThirdPartyTrackers: false,
      },
      offProfileId,
    );
    await control('POST', '/datasaver/reset', { profileId: offProfileId }, offProfileId);
    await fetchJson(`${siteBase}/api/bench-reset`, 'POST');

    await control('POST', '/navigate', { profileId: offProfileId, url: benchUrl }, offProfileId);
    await control(
      'POST',
      '/page/wait',
      { profileId: offProfileId, text: 'Loaded 600 items', timeoutMs: 12000 },
      offProfileId,
    );
    await sleep(800); // allow prefetch + media requests to settle

    const offServerStats = await fetchJson(`${siteBase}/api/bench-stats`);
    const offBrowserStatus = await control(
      'GET',
      `/datasaver/status?profileId=${encodeURIComponent(offProfileId)}`,
      undefined,
      offProfileId,
    );
    const offPageRead = await control(
      'POST',
      '/page/read',
      { profileId: offProfileId, maxChars: 2000 },
      offProfileId,
    );
    const offMemory = await getElectronProcessTreeMemoryMb(electronChild.pid);

    // ------------------------------------------------------------------
    // Phase 2: Data Saver ON on a fresh isolated profile (true cold cache)
    // ------------------------------------------------------------------
    const onProfile = await control('POST', '/profiles', { name: 'BenchDataSaverOn' });
    const onProfileId = onProfile.id;
    await control('POST', '/profiles/select', { profileId: onProfileId }, onProfileId);

    await control(
      'POST',
      '/datasaver/configure',
      {
        profileId: onProfileId,
        enabled: true,
        sendSaveDataHeader: true,
        blockPrefetch: true,
        blockAutoplayMedia: true,
        blockThirdPartyTrackers: true,
      },
      onProfileId,
    );
    await control('POST', '/datasaver/reset', { profileId: onProfileId }, onProfileId);
    await fetchJson(`${siteBase}/api/bench-reset`, 'POST');

    const onTab = await control(
      'POST',
      '/tabs',
      { profileId: onProfileId, url: benchUrl, activate: true },
      onProfileId,
    );
    await control(
      'POST',
      '/page/wait',
      { profileId: onProfileId, tabId: onTab.id, text: 'Loaded 600 items', timeoutMs: 12000 },
      onProfileId,
    );
    await sleep(600);

    const onColdServerStats = await fetchJson(`${siteBase}/api/bench-stats`);
    const onColdBrowserStatus = await control(
      'GET',
      `/datasaver/status?profileId=${encodeURIComponent(onProfileId)}`,
      undefined,
      onProfileId,
    );
    const onColdPageRead = await control(
      'POST',
      '/page/read',
      { profileId: onProfileId, tabId: onTab.id, maxChars: 2000 },
      onProfileId,
    );

    // ------------------------------------------------------------------
    // Phase 3: Reload / ETag 304 Cache & Compression Verification
    // ------------------------------------------------------------------
    await fetchJson(`${siteBase}/api/bench-reset`, 'POST');
    await control(
      'POST',
      '/navigate',
      { profileId: onProfileId, tabId: onTab.id, url: benchUrl },
      onProfileId,
    );
    await control(
      'POST',
      '/page/wait',
      { profileId: onProfileId, tabId: onTab.id, text: 'Loaded 600 items', timeoutMs: 12000 },
      onProfileId,
    );
    await sleep(400);

    const onReloadServerStats = await fetchJson(`${siteBase}/api/bench-stats`);
    const onReloadBrowserStatus = await control(
      'GET',
      `/datasaver/status?profileId=${encodeURIComponent(onProfileId)}`,
      undefined,
      onProfileId,
    );
    const onMemory = await getElectronProcessTreeMemoryMb(electronChild.pid);

    // ------------------------------------------------------------------
    // Phase 4: Background / Idle Tab Check
    // ------------------------------------------------------------------
    const bgTab = await control(
      'POST',
      '/tabs',
      { profileId: onProfileId, url: `${siteBase}/`, activate: false },
      onProfileId,
    );
    await control(
      'POST',
      `/tabs/${encodeURIComponent(onTab.id)}/activate`,
      { profileId: onProfileId },
      onProfileId,
    );
    const tabsList = await control(
      'GET',
      `/tabs?profileId=${encodeURIComponent(onProfileId)}`,
      undefined,
      onProfileId,
    );
    const sessionAfterTabs = await control(
      'GET',
      `/session?profileId=${encodeURIComponent(onProfileId)}`,
      undefined,
      onProfileId,
    );

    // Build structured comparison distinguishing Measured vs Estimated
    const offMeasured = offBrowserStatus.metrics.measured;
    const onColdMeasured = onColdBrowserStatus.metrics.measured;
    const onReloadMeasured = onReloadBrowserStatus.metrics.measured;
    const onEstimated = onReloadBrowserStatus.metrics.estimated;

    const serverBytesSavedCold =
      offServerStats.totalBytesSent - onColdServerStats.totalBytesSent;
    const serverPctSavedCold =
      offServerStats.totalBytesSent > 0
        ? Number(((serverBytesSavedCold / offServerStats.totalBytesSent) * 100).toFixed(1))
        : 0;

    const reload304Hits = Object.values(onReloadServerStats.byPath || {}).reduce(
      (sum, entry) => sum + (entry.cacheHits304 || 0),
      0,
    );

    const prefetchRequestsOff =
      offServerStats.byPath?.['/benchmark/prefetch-payload.bin']?.requests || 0;
    const prefetchRequestsOn =
      onColdServerStats.byPath?.['/benchmark/prefetch-payload.bin']?.requests || 0;

    const videoBytesOff =
      offServerStats.byPath?.['/benchmark/video-chunk.bin']?.bytesSent || 0;
    const videoBytesOn =
      onColdServerStats.byPath?.['/benchmark/video-chunk.bin']?.bytesSent || 0;

    const report = {
      benchmark: 'ai-chromium-browser Data Saver Benchmark',
      timestamp: new Date().toISOString(),
      environment: {
        platform: process.platform,
        nodeVersion: process.version,
        electronPid: electronChild.pid,
        headless: true,
        stderrBytes: stderrLog.length,
      },
      measured: {
        dataSaverOff: {
          serverTotalBytesSent: offServerStats.totalBytesSent,
          serverTotalRequests: offServerStats.totalRequests,
          prefetchRequests: prefetchRequestsOff,
          videoBytesSent: videoBytesOff,
          browserRequestsTotal: offMeasured.requestsTotal,
          browserBytesReceived: offMeasured.bytesReceived,
          compressedResponses: offMeasured.compressedResponses,
          saveDataHeaderSentCount: offMeasured.saveDataHeaderSentCount,
          saveDataModeInDom: (offPageRead.content?.framedText || '').includes('Save-Data header: on')
            ? 'on'
            : 'off',
          electronMemoryMB:
            offBrowserStatus.metrics?.processMemory?.totalWorkingSetMb ??
            offMemory.totalWorkingSetMb,
          electronProcessCount: offMemory.processCount,
        },
        dataSaverOnColdLoad: {
          serverTotalBytesSent: onColdServerStats.totalBytesSent,
          serverTotalRequests: onColdServerStats.totalRequests,
          prefetchRequests: prefetchRequestsOn,
          videoBytesSent: videoBytesOn,
          browserRequestsTotal: onColdMeasured.requestsTotal,
          browserBytesReceived: onColdMeasured.bytesReceived,
          browserRequestsBlockedBySaver: onColdMeasured.requestsBlockedBySaver,
          compressedResponses: onColdMeasured.compressedResponses,
          saveDataHeaderSentCount: onColdMeasured.saveDataHeaderSentCount,
          saveDataModeInDom: (onColdPageRead.content?.framedText || '').includes('Save-Data header: on')
            ? 'on'
            : 'off',
        },
        dataSaverOnReload: {
          serverTotalBytesSent: onReloadServerStats.totalBytesSent,
          serverTotalRequests: onReloadServerStats.totalRequests,
          serverCacheHits304: reload304Hits,
          cumulativeBrowserRequestsTotal: onReloadMeasured.requestsTotal,
          cumulativeBrowserRequestsCached: onReloadMeasured.requestsCached,
          cumulativeBrowserBytesReceived: onReloadMeasured.bytesReceived,
          cumulativeCompressedResponses: onReloadMeasured.compressedResponses,
          electronMemoryMB:
            onReloadBrowserStatus.metrics?.processMemory?.totalWorkingSetMb ??
            onMemory.totalWorkingSetMb,
          electronProcessCount: onMemory.processCount,
        },
        measuredComparisonCold: {
          serverBytesSaved: serverBytesSavedCold,
          serverBytesSavedPercent: serverPctSavedCold,
          prefetchBlocked: prefetchRequestsOff > 0 && prefetchRequestsOn === 0,
          autoplayMediaBytesReduced: videoBytesOn < videoBytesOff,
        },
        idleTabCheck: {
          activeTabId: onTab.id,
          backgroundTabId: bgTab.id,
          totalTabsInProfile: tabsList.length,
          suspendedTabsReported: Array.isArray(sessionAfterTabs.tabs)
            ? sessionAfterTabs.tabs.filter((t) => Boolean(t.suspended)).length
            : 0,
        },
      },
      estimated: {
        bytesSavedByAdblock: onEstimated.bytesSavedByAdblock,
        bytesSavedBySaver: onEstimated.bytesSavedBySaver,
        bytesSavedByCache: onEstimated.bytesSavedByCache,
        bytesSavedByCompression: onEstimated.bytesSavedByCompression,
        totalEstimatedBytesSaved: onEstimated.totalEstimatedBytesSaved,
        estimationNote: onEstimated.estimationNote,
      },
    };

    console.log('==============================================================');
    console.log(' AI Chromium Browser — Data Saver Benchmark Summary');
    console.log('==============================================================');
    console.log('MEASURED (Direct Server + Browser HTTP & Memory Telemetry):');
    console.log(
      `  Data Saver OFF (Cold)  : server=${formatBytes(report.measured.dataSaverOff.serverTotalBytesSent)} (${report.measured.dataSaverOff.serverTotalRequests} reqs), browserRx=${formatBytes(report.measured.dataSaverOff.browserBytesReceived)}, prefetchReqs=${prefetchRequestsOff}, videoBytes=${formatBytes(videoBytesOff)}, Save-Data=${report.measured.dataSaverOff.saveDataModeInDom}, mem=${report.measured.dataSaverOff.electronMemoryMB ?? 'n/a'} MB (${report.measured.dataSaverOff.electronProcessCount} procs)`,
    );
    console.log(
      `  Data Saver ON  (Cold)  : server=${formatBytes(report.measured.dataSaverOnColdLoad.serverTotalBytesSent)} (${report.measured.dataSaverOnColdLoad.serverTotalRequests} reqs), browserRx=${formatBytes(report.measured.dataSaverOnColdLoad.browserBytesReceived)}, blockedBySaver=${onColdMeasured.requestsBlockedBySaver}, compressed=${onColdMeasured.compressedResponses}, prefetchReqs=${prefetchRequestsOn}, videoBytes=${formatBytes(videoBytesOn)}, Save-Data=${report.measured.dataSaverOnColdLoad.saveDataModeInDom}`,
    );
    console.log(
      `  Data Saver ON  (Reload): server=${formatBytes(report.measured.dataSaverOnReload.serverTotalBytesSent)} (${report.measured.dataSaverOnReload.serverTotalRequests} reqs, 304s=${reload304Hits}), cumulativeCached=${onReloadMeasured.requestsCached}, mem=${report.measured.dataSaverOnReload.electronMemoryMB ?? 'n/a'} MB`,
    );
    console.log(
      `  Cold Transfer Delta    : ${formatBytes(serverBytesSavedCold)} saved on server wire (${serverPctSavedCold}%)`,
    );
    console.log(
      `  Idle Tab Check         : ${report.measured.idleTabCheck.totalTabsInProfile} tabs in profile (active=${onTab.id}, bg=${bgTab.id}, suspended=${report.measured.idleTabCheck.suspendedTabsReported})`,
    );
    console.log('');
    console.log('ESTIMATED (Heuristic Savings Reported by Browser):');
    console.log(`  By Data Saver          : ${formatBytes(report.estimated.bytesSavedBySaver)}`);
    console.log(`  By Cache               : ${formatBytes(report.estimated.bytesSavedByCache)}`);
    console.log(`  By Compression         : ${formatBytes(report.estimated.bytesSavedByCompression)}`);
    console.log(`  By AdBlock             : ${formatBytes(report.estimated.bytesSavedByAdblock)}`);
    console.log(`  Total Estimated Saved  : ${formatBytes(report.estimated.totalEstimatedBytesSaved)}`);
    console.log(`  Note                   : ${report.estimated.estimationNote}`);
    console.log('');
    console.log('STRUCTURED JSON REPORT:');
    console.log(JSON.stringify(report, null, 2));
  } finally {
    await killProcessTree(electronChild);
    await new Promise((resolve) => siteServer.close(() => resolve()));
    try {
      fs.rmSync(tempDataDir, { recursive: true, force: true });
    } catch {
      // Ignore temp cleanup locks on Windows
    }
  }
}

main().catch((err) => {
  console.error('[bench-datasaver] Failed:', err);
  process.exit(1);
});
