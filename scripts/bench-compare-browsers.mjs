import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { createTestSiteServer } from '../test-site/server.mjs';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PROJECT_ROOT = path.resolve(__dirname, '..');

const WISP_BIN = path.join(PROJECT_ROOT, 'rust', 'target', 'release', 'ai-browser.exe');
const WISP_CLI_BIN = path.join(PROJECT_ROOT, 'rust', 'target', 'release', 'ai-browser-cli.exe');
const WISP_MCP_BIN = path.join(PROJECT_ROOT, 'rust', 'target', 'release', 'ai-browser-mcp.exe');
const WISP_ASSETS_DIR = path.join(PROJECT_ROOT, 'rust', 'assets');

function parseCliArgs(argv) {
  let outPath = null;
  let skipSpeedometer = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out' && argv[i + 1]) {
      outPath = path.resolve(argv[++i]);
    } else if (a.startsWith('--out=')) {
      outPath = path.resolve(a.slice('--out='.length));
    } else if (a === '--skip-speedometer') {
      skipSpeedometer = true;
    }
  }
  return { outPath, skipSpeedometer };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function median(nums) {
  if (!Array.isArray(nums) || nums.length === 0) return null;
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function geomean(nums) {
  const valid = nums.filter((n) => Number.isFinite(n) && n > 0);
  if (valid.length === 0) return null;
  const logSum = valid.reduce((acc, n) => acc + Math.log(n), 0);
  return Math.exp(logSum / valid.length);
}

function round(n, decimals = 2) {
  if (!Number.isFinite(n)) return null;
  const factor = 10 ** decimals;
  return Math.round(n * factor) / factor;
}

function dirSizeBytes(dirPath) {
  if (!fs.existsSync(dirPath)) return 0;
  let total = 0;
  const stack = [dirPath];
  while (stack.length > 0) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        stack.push(full);
      } else if (ent.isFile()) {
        try {
          total += fs.statSync(full).size;
        } catch {
          // Ignore unreadable file
        }
      }
    }
  }
  return total;
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function cleanupDir(dirPath) {
  for (let attempt = 0; attempt < 12; attempt += 1) {
    try {
      fs.rmSync(dirPath, {
        recursive: true,
        force: true,
        maxRetries: 5,
        retryDelay: 120,
      });
      return;
    } catch {
      await sleep(250);
    }
  }
}

async function runPowerShellJson(psScript) {
  const encoded = Buffer.from(psScript, 'utf16le').toString('base64');
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
    { windowsHide: true, timeout: 25000, maxBuffer: 10 * 1024 * 1024 },
  );
  const trimmed = stdout.trim();
  if (!trimmed) return {};
  return JSON.parse(trimmed);
}

/**
 * Resolve ONLY the PIDs belonging to a specific benchmark run (rootPid tree union uniqueDirToken command line match),
 * then inspect Win32_PerfRawData_PerfProc_Process + Win32_Process for exact Private Working Set & Private Commit.
 */
async function measureProcessTreeMemory(rootPid, uniqueDirToken) {
  if (process.platform !== 'win32' || (!rootPid && !uniqueDirToken)) {
    return {
      processCount: 0,
      privateWorkingSetMb: null,
      totalWorkingSetMb: null,
      privateCommitMb: null,
      breakdownByExe: {},
      pids: [],
    };
  }

  const safeRoot = Number(rootPid) || 0;
  const safeToken = String(uniqueDirToken || '').replace(/'/g, "''");
  const psScript = `
    $procs = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, WorkingSetSize, PrivatePageCount, CommandLine
    $byParent = @{}
    $byId = @{}
    foreach ($p in $procs) {
      $pidInt = [int]$p.ProcessId
      $ppidInt = [int]$p.ParentProcessId
      $byId[$pidInt] = $p
      if (-not $byParent.ContainsKey($ppidInt)) { $byParent[$ppidInt] = New-Object 'System.Collections.Generic.List[int]' }
      $byParent[$ppidInt].Add($pidInt)
    }

    $matched = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'

    if (${safeRoot} -gt 0 -and $byId.ContainsKey(${safeRoot})) {
      $queue.Enqueue(${safeRoot})
    }

    $token = '${safeToken}'
    if ($token.Length -gt 0) {
      foreach ($p in $procs) {
        if ([int]$p.ProcessId -eq $PID -or [int]$p.ParentProcessId -eq $PID) { continue }
        if ($p.CommandLine -and $p.CommandLine.IndexOf($token, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
          $queue.Enqueue([int]$p.ProcessId)
        }
      }
    }

    while ($queue.Count -gt 0) {
      $cur = $queue.Dequeue()
      if ($matched.Add($cur) -and $byParent.ContainsKey($cur)) {
        foreach ($child in $byParent[$cur]) {
          $queue.Enqueue($child)
        }
      }
    }

    $pidArr = @($matched | Sort-Object)
    $perfMap = @{}
    if ($pidArr.Count -gt 0) {
      $filter = ($pidArr | ForEach-Object { "IDProcess = $_" }) -join " OR "
      $perfRows = Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter $filter | Select-Object IDProcess, WorkingSet, WorkingSetPrivate, PrivateBytes
      foreach ($r in $perfRows) {
        $perfMap[[int]$r.IDProcess] = $r
      }
    }

    $totalWs = [int64]0
    $totalPrivWs = [int64]0
    $totalPrivCommit = [int64]0
    $byExe = @{}

    foreach ($pidVal in $pidArr) {
      $p = $byId[$pidVal]
      if (-not $p) { continue }
      $perf = $perfMap[$pidVal]
      $ws = if ($perf -and $perf.WorkingSet -gt 0) { [int64]$perf.WorkingSet } else { [int64]$p.WorkingSetSize }
      $privWs = if ($perf -and $perf.WorkingSetPrivate -ge 0) { [int64]$perf.WorkingSetPrivate } else { [int64]$p.WorkingSetSize }
      $privCommit = if ($perf -and $perf.PrivateBytes -gt 0) { [int64]$perf.PrivateBytes } else { [int64]$p.PrivatePageCount }

      $totalWs += $ws
      $totalPrivWs += $privWs
      $totalPrivCommit += $privCommit

      $name = [string]$p.Name
      if (-not $byExe.ContainsKey($name)) {
        $byExe[$name] = @{ count = 0; privateWsBytes = [int64]0; workingSetBytes = [int64]0 }
      }
      $byExe[$name].count += 1
      $byExe[$name].privateWsBytes += $privWs
      $byExe[$name].workingSetBytes += $ws
    }

    [PSCustomObject]@{
      processCount = $pidArr.Count
      pids = $pidArr
      privateWorkingSetBytes = $totalPrivWs
      totalWorkingSetBytes = $totalWs
      privateCommitBytes = $totalPrivCommit
      byExe = $byExe
    } | ConvertTo-Json -Depth 4 -Compress
  `;

  const parsed = await runPowerShellJson(psScript);
  const mb = (bytes) => (typeof bytes === 'number' ? round(bytes / (1024 * 1024), 2) : null);
  const breakdown = {};
  if (parsed.byExe && typeof parsed.byExe === 'object') {
    for (const [exe, info] of Object.entries(parsed.byExe)) {
      breakdown[exe] = {
        count: Number(info.count || 0),
        privateWorkingSetMb: mb(Number(info.privateWsBytes || 0)),
        totalWorkingSetMb: mb(Number(info.workingSetBytes || 0)),
      };
    }
  }
  return {
    processCount: Number(parsed.processCount || 0),
    pids: Array.isArray(parsed.pids) ? parsed.pids : [],
    privateWorkingSetMb: mb(Number(parsed.privateWorkingSetBytes || 0)),
    totalWorkingSetMb: mb(Number(parsed.totalWorkingSetBytes || 0)),
    privateCommitMb: mb(Number(parsed.privateCommitBytes || 0)),
    breakdownByExe: breakdown,
  };
}

/**
 * Surgically kills ONLY processes belonging to this benchmark run (matched by rootPid tree + uniqueDirToken).
 * Never kills global browser instances.
 */
async function killMatchedProcesses(rootPid, uniqueDirToken) {
  if (process.platform !== 'win32') return;
  if (!rootPid && (!uniqueDirToken || uniqueDirToken.length < 10)) return;

  try {
    const snap = await measureProcessTreeMemory(rootPid, uniqueDirToken);
    const pids = new Set(snap.pids || []);
    if (rootPid) pids.add(Number(rootPid));

    for (const pid of pids) {
      if (!pid || !Number.isInteger(pid)) continue;
      await execFileAsync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
      }).catch(() => undefined);
    }
    await sleep(300);

    // Second pass in case a child was spawning mid-teardown
    if (uniqueDirToken && uniqueDirToken.length >= 10) {
      const snap2 = await measureProcessTreeMemory(0, uniqueDirToken);
      for (const pid of snap2.pids || []) {
        await execFileAsync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], {
          windowsHide: true,
        }).catch(() => undefined);
      }
      if ((snap2.pids || []).length > 0) await sleep(200);
    }
  } catch {
    if (rootPid) {
      await execFileAsync('taskkill.exe', ['/PID', String(rootPid), '/T', '/F'], {
        windowsHide: true,
      }).catch(() => undefined);
    }
  }
}

async function detectEnvironment() {
  const chromeCandidates = [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    path.join(process.env.LOCALAPPDATA || '', 'Google\\Chrome\\Application\\chrome.exe'),
  ];
  const edgeCandidates = [
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    path.join(process.env.LOCALAPPDATA || '', 'Microsoft\\Edge\\Application\\msedge.exe'),
  ];

  const chromeBin = chromeCandidates.find((p) => p && fs.existsSync(p));
  const edgeBin = edgeCandidates.find((p) => p && fs.existsSync(p));

  if (!chromeBin) throw new Error('Google Chrome executable not found');
  if (!edgeBin) throw new Error('Microsoft Edge executable not found');
  if (!fs.existsSync(WISP_BIN)) {
    throw new Error(`Wisp release binary not found at ${WISP_BIN}`);
  }

  const psInfo = await runPowerShellJson(`
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed
    $cs = Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory
    $os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
    $gpu = Get-CimInstance Win32_VideoController | Select-Object -First 1 Name, DriverVersion
    $cVi = (Get-Item '${chromeBin.replace(/'/g, "''")}').VersionInfo
    $eVi = (Get-Item '${edgeBin.replace(/'/g, "''")}').VersionInfo
    $wv2Root = 'C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application'
    $wv2Latest = $null
    if (Test-Path $wv2Root) {
      $wv2Latest = (Get-ChildItem $wv2Root -Directory | Where-Object { $_.Name -match '^\\d+\\.' } | Sort-Object Name -Descending | Select-Object -First 1).FullName
    }
    [PSCustomObject]@{
      cpuName = ($cpu.Name -replace '\\s+', ' ').Trim()
      cores = [int]$cpu.NumberOfCores
      threads = [int]$cpu.NumberOfLogicalProcessors
      maxClockMhz = [int]$cpu.MaxClockSpeed
      ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
      osCaption = $os.Caption
      osVersion = "$($os.Version) (Build $($os.BuildNumber))"
      gpuName = $gpu.Name
      gpuDriver = $gpu.DriverVersion
      chromeVersion = $cVi.ProductVersion
      edgeVersion = $eVi.ProductVersion
      webview2Path = $wv2Latest
      webview2Version = if ($wv2Latest) { Split-Path $wv2Latest -Leaf } else { $null }
    } | ConvertTo-Json -Compress
  `);

  const chromeAppDir = path.dirname(chromeBin);
  const edgeAppDir = path.dirname(edgeBin);

  const chromeVerDir = path.join(chromeAppDir, psInfo.chromeVersion || '');
  const edgeVerDir = path.join(edgeAppDir, psInfo.edgeVersion || '');

  const wispExeBytes = fs.statSync(WISP_BIN).size;
  const wispCliBytes = fs.existsSync(WISP_CLI_BIN) ? fs.statSync(WISP_CLI_BIN).size : 0;
  const wispMcpBytes = fs.existsSync(WISP_MCP_BIN) ? fs.statSync(WISP_MCP_BIN).size : 0;
  const wispAssetsBytes = dirSizeBytes(WISP_ASSETS_DIR);

  return {
    timestamp: new Date().toISOString(),
    hardware: {
      cpu: psInfo.cpuName,
      cores: psInfo.cores,
      threads: psInfo.threads,
      maxClockMhz: psInfo.maxClockMhz,
      ramGb: psInfo.ramGb,
      os: `${psInfo.osCaption} ${psInfo.osVersion}`,
      gpu: `${psInfo.gpuName} (${psInfo.gpuDriver})`,
    },
    browsers: {
      chrome: {
        name: 'Google Chrome',
        bin: chromeBin,
        version: psInfo.chromeVersion,
        singleVersionInstallMb: round(dirSizeBytes(chromeVerDir) / (1024 * 1024), 2),
        totalInstallDirMb: round(dirSizeBytes(chromeAppDir) / (1024 * 1024), 2),
      },
      edge: {
        name: 'Microsoft Edge',
        bin: edgeBin,
        version: psInfo.edgeVersion,
        singleVersionInstallMb: round(dirSizeBytes(edgeVerDir) / (1024 * 1024), 2),
        totalInstallDirMb: round(dirSizeBytes(edgeAppDir) / (1024 * 1024), 2),
      },
      wisp: {
        name: 'Wisp (Release)',
        bin: WISP_BIN,
        engine: `WebView2 ${psInfo.webview2Version || 'unknown'}`,
        mainExeMb: round(wispExeBytes / (1024 * 1024), 2),
        standaloneBundleMb: round((wispExeBytes + wispCliBytes + wispMcpBytes + wispAssetsBytes) / (1024 * 1024), 2),
        sharedWebView2VersionMb: psInfo.webview2Path
          ? round(dirSizeBytes(psInfo.webview2Path) / (1024 * 1024), 2)
          : null,
      },
    },
  };
}

/**
 * Lightweight Chrome DevTools Protocol WebSocket client using Node 26 built-in WebSocket.
 */
class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.ws = null;
  }

  async connect(timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error(`Timed out connecting CDP WebSocket ${this.wsUrl}`));
      }, timeoutMs);

      ws.addEventListener('open', () => {
        clearTimeout(timer);
        this.ws = ws;
        resolve();
      });

      ws.addEventListener('error', (err) => {
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket error: ${err?.message || 'connection failed'}`));
      });

      ws.addEventListener('message', (evt) => {
        let msg;
        try {
          msg = JSON.parse(typeof evt.data === 'string' ? evt.data : String(evt.data));
        } catch {
          return;
        }
        if (msg.id && this.pending.has(msg.id)) {
          const { resolve: res, reject: rej } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) {
            rej(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
          } else {
            res(msg.result);
          }
        }
      });

      ws.addEventListener('close', () => {
        for (const [, { reject: rej }] of this.pending) {
          rej(new Error('CDP WebSocket closed'));
        }
        this.pending.clear();
      });
    });
  }

  send(method, params = {}, timeoutMs = 20000) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(`CDP WebSocket not open for ${method}`));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP command ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      this.pending.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res?.exceptionDetails) {
      const desc = res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'JS error';
      throw new Error(desc);
    }
    return res?.result?.value;
  }

  close() {
    try {
      this.ws?.close();
    } catch {
      // Ignore
    }
  }
}

async function launchCdpBrowser(kind, binPath, { tempDir, uniqueToken, initialUrl = 'about:blank' }) {
  const debugPort = await getFreePort();
  const baseArgs = [
    `--user-data-dir=${tempDir}`,
    `--remote-debugging-port=${debugPort}`,
    '--remote-allow-origins=*',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-sync',
    '--window-size=1400,900',
  ];
  if (kind === 'edge') {
    baseArgs.push('--disable-fre');
  }
  baseArgs.push(initialUrl);

  const tLaunch = performance.now();
  const child = spawn(binPath, baseArgs, {
    cwd: PROJECT_ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: false,
  });

  let stderr = '';
  child.stderr?.on('data', (c) => {
    stderr += c.toString('utf8');
  });

  try {
    const deadline = Date.now() + 25000;
    let target = null;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
        if (res.ok) {
          const list = await res.json();
          const pageTarget = list.find((t) => {
            const u = String(t.url || '');
            return (
              t.type === 'page' &&
              t.webSocketDebuggerUrl &&
              !u.startsWith('devtools://') &&
              !u.startsWith('edge://') &&
              !u.startsWith('chrome://') &&
              !u.startsWith('chrome-extension://')
            );
          });
          if (pageTarget) {
            target = pageTarget;
            break;
          }
        }
      } catch {
        // Retry until port binds
      }
      await sleep(100);
    }
    if (!target) {
      throw new Error(`Timed out waiting for CDP target on ${kind} port ${debugPort}\n${stderr.slice(0, 600)}`);
    }

    const browserWsInfoRes = await fetch(`http://127.0.0.1:${debugPort}/json/version`);
    const browserWsInfo = browserWsInfoRes.ok ? await browserWsInfoRes.json() : {};

    const cdp = new CdpClient(target.webSocketDebuggerUrl);
    await cdp.connect();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Page.bringToFront').catch(() => undefined);

    return {
      kind,
      pid: child.pid,
      uniqueToken,
      tempDir,
      tLaunch,
      debugPort,
      browserVersionString: browserWsInfo.Browser || null,
      cdp,
      async navigate(url) {
        await cdp.send('Page.navigate', { url });
      },
      async newTab(url) {
        return cdp.send('Target.createTarget', { url });
      },
      async evalJs(expr) {
        return cdp.evalJs(expr);
      },
      async close() {
        cdp.close();
        await killMatchedProcesses(child.pid, uniqueToken);
      },
    };
  } catch (err) {
    await killMatchedProcesses(child.pid, uniqueToken);
    throw err;
  }
}

async function launchWispBrowser({ tempDir, uniqueToken, initialUrl = 'about:blank' }) {
  const args = ['--control-port=0', `--data-dir=${tempDir}`];
  if (initialUrl) {
    args.push(`--url=${initialUrl}`);
  }

  const tLaunch = performance.now();
  const child = spawn(WISP_BIN, args, {
    cwd: PROJECT_ROOT,
    env: {
      ...process.env,
      AIBROWSER_DATA_DIR: tempDir,
      AIBROWSER_DISABLE_AI_AUTOCONNECT: '0',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: false,
  });

  let stderr = '';
  child.stderr?.on('data', (c) => {
    stderr += c.toString('utf8');
  });

  const endpointFile = path.join(tempDir, 'control-endpoint.json');

  try {
    const deadline = Date.now() + 30000;
    let endpoint = null;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error(`ai-browser.exe exited prematurely (${child.exitCode})\n${stderr.slice(0, 600)}`);
      }
      if (fs.existsSync(endpointFile)) {
        try {
          const ep = JSON.parse(fs.readFileSync(endpointFile, 'utf8'));
          if (ep?.port && ep?.adminToken) {
            const res = await fetch(`http://127.0.0.1:${ep.port}/health`);
            if (res.ok) {
              endpoint = ep;
              break;
            }
          }
        } catch {
          // Retry
        }
      }
      await sleep(100);
    }

    if (!endpoint) {
      throw new Error(`Timed out waiting for Wisp control server in ${tempDir}\n${stderr.slice(0, 600)}`);
    }

    const baseUrl = `http://127.0.0.1:${endpoint.port}`;
    async function callControl(method, route, body, profileId = 'prof_personal') {
      const headers = {
        authorization: `Bearer ${endpoint.adminToken}`,
        accept: 'application/json',
      };
      if (profileId) headers['x-profile-id'] = profileId;
      if (body !== undefined) headers['content-type'] = 'application/json';
      const res = await fetch(`${baseUrl}${route}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const json = await res.json();
      if (!json?.ok) {
        throw new Error(`Wisp ${method} ${route} failed: ${json?.error?.code} ${json?.error?.message}`);
      }
      return json.data;
    }

    // Ensure initial active tab exists
    const tabDeadline = Date.now() + 15000;
    let activeTab = null;
    while (Date.now() < tabDeadline) {
      const tabs = await callControl('GET', '/tabs?profileId=prof_personal');
      if (Array.isArray(tabs) && tabs.length > 0) {
        activeTab = tabs.find((t) => t.active) || tabs[0];
        break;
      }
      await sleep(150);
    }
    if (!activeTab) {
      activeTab = await callControl('POST', '/tabs', {
        profileId: 'prof_personal',
        url: initialUrl || 'about:blank',
        activate: true,
      });
    }

    return {
      kind: 'wisp',
      pid: endpoint.pid || child.pid,
      uniqueToken,
      tempDir,
      tLaunch,
      port: endpoint.port,
      activeTabId: activeTab.id,
      callControl,
      async navigate(url, tabId = null) {
        return callControl('POST', '/navigate', {
          profileId: 'prof_personal',
          tabId: tabId || this.activeTabId,
          url,
        });
      },
      async newTab(url, activate = false) {
        return callControl('POST', '/tabs', {
          profileId: 'prof_personal',
          url,
          activate,
        });
      },
      async readPage({ includeHtml = false, maxChars = 12000, tabId = null } = {}) {
        return callControl('POST', '/page/read', {
          profileId: 'prof_personal',
          tabId: tabId || this.activeTabId,
          includeHtml,
          maxChars,
        });
      },
      async waitPage(params) {
        return callControl('POST', '/page/wait', {
          profileId: 'prof_personal',
          tabId: this.activeTabId,
          ...params,
        });
      },
      async close() {
        await killMatchedProcesses(endpoint.pid || child.pid, uniqueToken);
      },
    };
  } catch (err) {
    await killMatchedProcesses(child.pid, uniqueToken);
    throw err;
  }
}

/**
 * Self-hosted HTTP server for deterministic Startup, Multi-Tab Memory, and Local Engine Micro-Benchmark Suite.
 */
function createLocalBenchServer() {
  const startupEvents = new Map(); // id -> { tHttp, tPaint }
  const tabLoadedEvents = new Map(); // tabKey -> Set(tabs)
  const suiteResults = new Map(); // runId -> payload

  const SUITE_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Wisp Deterministic Web Engine Suite</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 16px; background: #0b1117; color: #e2e8f0; }
    #stage { display: grid; grid-template-columns: repeat(10, minmax(40px, 1fr)); gap: 4px; max-width: 1200px; }
    .card { padding: 4px 6px; border: 1px solid #334155; border-radius: 4px; font-size: 11px; background: #16202a; }
    .card.alt { background: #1e293b; border-color: #38bdf8; }
  </style>
</head>
<body>
  <h1 id="status">Running Engine Benchmark...</h1>
  <canvas id="bench-canvas" width="1024" height="768" style="width:320px;height:240px;border:1px solid #334155"></canvas>
  <div id="stage"></div>
  <script>
  (async function runSuite() {
    const params = new URLSearchParams(location.search);
    const runId = params.get('runId') || 'default';
    const nextTick = () => new Promise((r) => setTimeout(r, 15));

    // Seeded PRNG (Mulberry32)
    function makeRng(seed) {
      let s = seed >>> 0;
      return () => {
        s = (s + 0x6d2b79f5) | 0;
        let t = Math.imul(s ^ (s >>> 15), 1 | s);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
    }

    async function benchDomLayout() {
      const stage = document.getElementById('stage');
      const t0 = performance.now();
      const frag = document.createDocumentFragment();
      for (let i = 0; i < 4000; i++) {
        const div = document.createElement('div');
        div.className = 'card';
        div.textContent = 'Item ' + i;
        frag.appendChild(div);
      }
      stage.appendChild(frag);
      const h1 = stage.offsetHeight;
      const cards = stage.querySelectorAll('.card');
      for (let i = 0; i < cards.length; i += 2) {
        cards[i].classList.add('alt');
        cards[i].style.paddingLeft = ((i % 7) + 4) + 'px';
      }
      const h2 = stage.offsetHeight;
      const alts = stage.querySelectorAll('.card.alt').length;
      stage.textContent = '';
      const t1 = performance.now();
      if (h1 + h2 + alts < 0) throw new Error('impossible');
      return t1 - t0;
    }

    async function benchJsCompute() {
      const t0 = performance.now();
      // 1. Sieve up to 500,000
      const N = 500000;
      const flags = new Uint8Array(N + 1);
      flags.fill(1);
      flags[0] = 0;
      flags[1] = 0;
      for (let p = 2; p * p <= N; p++) {
        if (flags[p]) {
          for (let m = p * p; m <= N; m += p) flags[m] = 0;
        }
      }
      let primes = 0;
      for (let i = 2; i <= N; i++) if (flags[i]) primes++;

      // 2. 200x200 Matrix multiply
      const M = 200;
      const a = new Float64Array(M * M);
      const b = new Float64Array(M * M);
      const c = new Float64Array(M * M);
      for (let i = 0; i < M * M; i++) {
        a[i] = ((i % 17) + 1) * 0.125;
        b[i] = ((i % 13) + 1) * 0.25;
      }
      for (let i = 0; i < M; i++) {
        const rowA = i * M;
        for (let k = 0; k < M; k++) {
          const aik = a[rowA + k];
          const rowB = k * M;
          for (let j = 0; j < M; j++) {
            c[rowA + j] += aik * b[rowB + j];
          }
        }
      }

      // 3. Quicksort 100,000 floats
      const rng = makeRng(424242);
      const arr = new Float64Array(100000);
      for (let i = 0; i < arr.length; i++) arr[i] = rng();
      arr.sort();

      const t1 = performance.now();
      if (primes < 1000 || c[0] < 0 || arr[0] > arr[arr.length - 1]) throw new Error('checksum fail');
      return t1 - t0;
    }

    async function benchJsonThroughput() {
      const records = new Array(25000);
      for (let i = 0; i < records.length; i++) {
        records[i] = {
          id: i,
          uid: 'user-' + (i * 7919),
          active: (i & 1) === 0,
          score: (i * 13.37) % 1000,
          tags: ['alpha', 'beta', i % 3 === 0 ? 'gamma' : 'delta'],
          meta: { nested: i % 97, label: 'deterministic-payload-entry' },
        };
      }
      const t0 = performance.now();
      const s = JSON.stringify(records);
      const parsed = JSON.parse(s);
      let acc = 0;
      for (let i = 0; i < parsed.length; i += 250) acc += parsed[i].score;
      const t1 = performance.now();
      if (s.length === 0 || acc === 0) throw new Error('json fail');
      return t1 - t0;
    }

    async function benchRegexText() {
      const chunk = '2026-12-01T08:15:30Z GET /api/v2/items/48291?q=wisp+browser&mode=turbo 200 1842ms [ip=10.24.18.9] ua="Mozilla/5.0 Chromium"\\n';
      const text = chunk.repeat(4200); // ~520 KB
      const t0 = performance.now();
      const ids = text.match(/\\/items\\/(\\d+)/g);
      const ips = text.match(/ip=(\\d+\\.\\d+\\.\\d+\\.\\d+)/g);
      const replaced = text.replace(/(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}:\\d{2}:\\d{2})Z/g, '$1/$2/$3 $4');
      const t1 = performance.now();
      if (!ids || !ips || replaced.length < text.length / 2) throw new Error('regex fail');
      return t1 - t0;
    }

    async function benchWebCrypto() {
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const iv = new Uint8Array(12);
      for (let i = 0; i < iv.length; i++) iv[i] = i + 1;
      const chunk = new Uint8Array(4 * 1024 * 1024); // 4 MB
      for (let i = 0; i < chunk.length; i++) chunk[i] = (i * 29 + 7) & 0xff;

      const t0 = performance.now();
      // 4 iterations x 4 MB = 16 MB SHA-256 + AES-GCM encrypt/decrypt
      let totalPlain = 0;
      for (let r = 0; r < 4; r++) {
        await crypto.subtle.digest('SHA-256', chunk);
        const enc = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, chunk);
        const dec = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, enc);
        totalPlain += dec.byteLength;
      }
      const t1 = performance.now();
      if (totalPlain !== 16 * 1024 * 1024) throw new Error('crypto fail');
      return t1 - t0;
    }

    async function benchCanvas2d() {
      const canvas = document.getElementById('bench-canvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      const rng = makeRng(1337);
      const t0 = performance.now();
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      const grad = ctx.createLinearGradient(0, 0, canvas.width, canvas.height);
      grad.addColorStop(0, '#0f172a');
      grad.addColorStop(1, '#0d9488');
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.shadowBlur = 4;
      ctx.shadowColor = 'rgba(0,0,0,0.45)';
      ctx.font = '13px sans-serif';
      for (let i = 0; i < 6000; i++) {
        const x = rng() * 980;
        const y = rng() * 720;
        const r = 4 + rng() * 24;
        ctx.fillStyle = 'hsla(' + Math.floor(rng() * 360) + ',75%,55%,0.45)';
        ctx.beginPath();
        if ((i & 1) === 0) {
          ctx.arc(x, y, r, 0, Math.PI * 2);
          ctx.fill();
        } else {
          ctx.fillRect(x, y, r * 1.4, r);
        }
        if (i % 60 === 0) {
          ctx.fillStyle = '#f8fafc';
          ctx.fillText('Wisp #' + i, x, y);
        }
      }
      // Synchronous readback ensures rasterization pipeline is flushed
      const px = ctx.getImageData(0, 0, 64, 64).data;
      const t1 = performance.now();
      if (px.length === 0) throw new Error('canvas fail');
      return t1 - t0;
    }

    const workloads = [
      ['domLayout', benchDomLayout],
      ['jsCompute', benchJsCompute],
      ['jsonThroughput', benchJsonThroughput],
      ['regexText', benchRegexText],
      ['webCrypto', benchWebCrypto],
      ['canvas2d', benchCanvas2d],
    ];

    const runs = {
      domLayout: [],
      jsCompute: [],
      jsonThroughput: [],
      regexText: [],
      webCrypto: [],
      canvas2d: [],
    };

    try {
      // 1 warmup iteration + 5 measured iterations
      for (let iter = 0; iter < 6; iter++) {
        for (const [name, fn] of workloads) {
          document.getElementById('status').textContent =
            (iter === 0 ? 'Warmup: ' : 'Iter ' + iter + '/5: ') + name;
          await nextTick();
          const ms = await fn();
          if (iter > 0) runs[name].push(ms);
        }
      }

      const med = (arr) => {
        const s = [...arr].sort((a, b) => a - b);
        const m = Math.floor(s.length / 2);
        return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
      };

      const medians = {};
      for (const [k, vals] of Object.entries(runs)) {
        medians[k] = Number(med(vals).toFixed(2));
      }
      const gmMs = Math.exp(
        Object.values(medians).reduce((sum, v) => sum + Math.log(Math.max(v, 0.01)), 0) /
          Object.keys(medians).length
      );
      const compositeScore = Number((10000 / gmMs).toFixed(2));

      const payload = {
        runId,
        ok: true,
        iterations: 5,
        mediansMs: medians,
        rawRunsMs: runs,
        geomeanMs: Number(gmMs.toFixed(2)),
        compositeScore,
      };
      document.getElementById('status').textContent = 'DONE score=' + compositeScore;
      await fetch('/api/suite-result?runId=' + encodeURIComponent(runId), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      });
    } catch (err) {
      document.getElementById('status').textContent = 'ERROR: ' + err.message;
      await fetch('/api/suite-result?runId=' + encodeURIComponent(runId), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ runId, ok: false, error: err.message }),
      });
    }
  })();
  </script>
</body>
</html>`;

  const IDLE_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Idle Tab</title></head><body><h1>Idle Tab</h1><p>Baseline clean tab.</p></body></html>`;

  function buildHeavyTabHtml(tabNum) {
    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Heavy Tab #${tabNum}</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 12px; background: #0f172a; color: #e2e8f0; }
    .grid { display: grid; grid-template-columns: repeat(8, 1fr); gap: 6px; }
    .tile { background: #1e293b; border: 1px solid #334155; padding: 6px; border-radius: 6px; font-size: 11px; }
  </style>
</head>
<body>
  <h1>Heavy Workload Tab #${tabNum}</h1>
  <svg id="chart" width="600" height="80" viewBox="0 0 600 80"></svg>
  <div id="grid" class="grid"></div>
  <script>
    (function initHeavyTab() {
      const grid = document.getElementById('grid');
      const frag = document.createDocumentFragment();
      for (let i = 0; i < 800; i++) {
        const el = document.createElement('div');
        el.className = 'tile';
        el.textContent = 'Card ' + ${Number(tabNum)} + '-' + i;
        frag.appendChild(el);
      }
      grid.appendChild(frag);

      const svg = document.getElementById('chart');
      for (let i = 0; i < 120; i++) {
        const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        rect.setAttribute('x', String(i * 5));
        rect.setAttribute('y', String(80 - ((i * 13) % 70)));
        rect.setAttribute('width', '4');
        rect.setAttribute('height', String((i * 13) % 70));
        rect.setAttribute('fill', '#38bdf8');
        svg.appendChild(rect);
      }

      // Retain deterministic memory per tab (~4 MB typed array + 2,500 objects)
      const buf = new Uint8Array(4 * 1024 * 1024);
      for (let i = 0; i < buf.length; i += 64) buf[i] = (i + ${Number(tabNum)}) & 0xff;
      const objects = Array.from({ length: 2500 }, (_, i) => ({
        tab: ${Number(tabNum)},
        id: i,
        payload: 'tab-state-record-' + i + '-' + (i * 17),
      }));
      window.__retainedState = { buf, objects };

      fetch('/api/tab-loaded?group=' + encodeURIComponent(new URLSearchParams(location.search).get('group') || 'default') + '&tab=${Number(tabNum)}')
        .catch(() => {});
    })();
  </script>
</body>
</html>`;
  }

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    if (req.method === 'GET' && u.pathname === '/bench/startup') {
      const id = u.searchParams.get('id') || 'default';
      startupEvents.set(id, { tHttp: performance.now(), tPaint: null });
      const html = `<!doctype html><html><head><meta charset="utf-8"><title>Startup Probe</title></head><body><h1>Startup Ready</h1><script>
        requestAnimationFrame(() => requestAnimationFrame(() => {
          fetch('/bench/startup-painted?id=${encodeURIComponent(id)}', { keepalive: true }).catch(() => {});
        }));
      </script></body></html>`;
      const body = Buffer.from(html, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }

    if (req.method === 'GET' && u.pathname === '/bench/startup-painted') {
      const id = u.searchParams.get('id') || 'default';
      const entry = startupEvents.get(id) || { tHttp: null, tPaint: null };
      entry.tPaint = performance.now();
      startupEvents.set(id, entry);
      res.writeHead(204, { 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    if (req.method === 'GET' && u.pathname === '/bench/idle') {
      const body = Buffer.from(IDLE_HTML, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }

    if (req.method === 'GET' && u.pathname === '/bench/heavy-tab') {
      const tabNum = Number(u.searchParams.get('tab') || 1);
      const body = Buffer.from(buildHeavyTabHtml(tabNum), 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }

    if (req.method === 'GET' && u.pathname === '/api/tab-loaded') {
      const group = u.searchParams.get('group') || 'default';
      const tabNum = Number(u.searchParams.get('tab') || 0);
      if (!tabLoadedEvents.has(group)) tabLoadedEvents.set(group, new Set());
      tabLoadedEvents.get(group).add(tabNum);
      res.writeHead(204, { 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    if (req.method === 'GET' && u.pathname === '/bench/suite') {
      const body = Buffer.from(SUITE_HTML, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
      });
      res.end(body);
      return;
    }

    if (req.method === 'POST' && u.pathname === '/api/suite-result') {
      const runId = u.searchParams.get('runId') || 'default';
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try {
          suiteResults.set(runId, JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch (err) {
          suiteResults.set(runId, { ok: false, error: err.message });
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  return {
    server,
    startupEvents,
    tabLoadedEvents,
    suiteResults,
    async waitForStartup(id, timeoutMs = 30000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const ev = startupEvents.get(id);
        if (ev?.tHttp && ev?.tPaint) return ev;
        await sleep(30);
      }
      const ev = startupEvents.get(id);
      if (ev?.tHttp) return ev;
      throw new Error(`Timed out waiting for startup beacon ${id}`);
    },
    async waitForTabsLoaded(group, expectedCount, timeoutMs = 45000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const set = tabLoadedEvents.get(group);
        if (set && set.size >= expectedCount) return;
        await sleep(100);
      }
      const got = tabLoadedEvents.get(group)?.size || 0;
      throw new Error(`Timed out waiting for ${expectedCount} heavy tabs in ${group} (got ${got})`);
    },
    async waitForSuiteResult(runId, timeoutMs = 120000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (suiteResults.has(runId)) return suiteResults.get(runId);
        await sleep(200);
      }
      throw new Error(`Timed out waiting for local suite result ${runId}`);
    },
  };
}

function parseSpeedometerSummaryHtml(html) {
  const resultMatch = /id="result-number"[^>]*>([^<]*)</i.exec(html);
  const confMatch = /id="confidence-number"[^>]*>([^<]*)</i.exec(html);
  const summaryClassMatch = /<section[^>]*id="summary"[^>]*class="([^"]*)"/i.exec(html) ||
    /<section[^>]*class="([^"]*)"[^>]*id="summary"/i.exec(html);

  const scoreText = resultMatch ? resultMatch[1].trim() : '';
  const confText = confMatch ? confMatch[1].trim() : '';
  const valid = summaryClassMatch ? /\bvalid\b/i.test(summaryClassMatch[1]) : false;

  const suites = {};
  const chartIdx = html.indexOf('id="tests-chart"');
  if (chartIdx !== -1) {
    const metricsIdx = html.indexOf('id="metrics-results"', chartIdx);
    const chartSlice = metricsIdx !== -1 ? html.slice(chartIdx, metricsIdx) : html.slice(chartIdx, chartIdx + 12000);
    const rowRe = /<tr\b[^>]*>[\s\S]*?<td\s+class="label"[^>]*>([^<]+)<\/td>[\s\S]*?<td\s+class="number"[^>]*>([^<]+)<\/td>/gi;
    let m;
    while ((m = rowRe.exec(chartSlice)) !== null) {
      const label = m[1].trim();
      const val = Number.parseFloat(m[2].trim());
      if (label && Number.isFinite(val)) {
        suites[label] = val;
      }
    }
  }

  return {
    scoreText,
    score: Number.parseFloat(scoreText),
    confidenceText: confText,
    valid,
    suites,
  };
}

// =========================================================================
// Suite 1: Speedometer 3.1
// =========================================================================
async function runSpeedometerSuite(env) {
  console.log('\n[Suite 1] Running Speedometer 3.1 (https://browserbench.org/Speedometer3.1/?startAutomatically)...');
  const speedoUrl = 'https://browserbench.org/Speedometer3.1/?startAutomatically';
  const results = {};

  for (const key of ['chrome', 'edge', 'wisp']) {
    const info = env.browsers[key];
    const uniqueToken = `wisp-bench-speedo-${key}-${crypto.randomBytes(4).toString('hex')}`;
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `${uniqueToken}-`));
    console.log(`  -> Launching ${info.name} (isolated profile)...`);

    let browser = null;
    try {
      browser =
        key === 'wisp'
          ? await launchWispBrowser({ tempDir, uniqueToken, initialUrl: 'about:blank' })
          : await launchCdpBrowser(key, info.bin, { tempDir, uniqueToken, initialUrl: 'about:blank' });

      // Settle browser before benchmark start
      await sleep(5000);

      await browser.navigate(speedoUrl);
      console.log(`  -> ${info.name}: Speedometer 3.1 started, polling every 4s...`);

      const deadline = Date.now() + 300000;
      let parsed = null;
      let lastProgress = '';
      let lastSection = '';

      while (Date.now() < deadline) {
        await sleep(4000);
        if (key === 'wisp') {
          const read = await browser.readPage({ includeHtml: true, maxChars: 12000 });
          const html = read.html || '';
          const sectionMatch = /data-visible-section="([^"]+)"/i.exec(html);
          const progMatch = /id="info-progress"[^>]*>([^<]*)</i.exec(html);
          if (progMatch && progMatch[1].trim() && progMatch[1].trim() !== lastProgress) {
            lastProgress = progMatch[1].trim();
            process.stdout.write(`     [${info.name}] progress: ${lastProgress}\r`);
          }
          if (sectionMatch && sectionMatch[1] === 'summary') {
            const p = parseSpeedometerSummaryHtml(html);
            if (p.scoreText && p.scoreText !== '...') {
              parsed = p;
              const adStatus = await browser.callControl('GET', '/adblock/status?profileId=prof_personal');
              parsed.adblockBlockedRequests = adStatus.blockedRequests || 0;
              break;
            }
          }
        } else {
          const snap = await browser.evalJs(`(() => {
            const sec = document.documentElement.getAttribute('data-visible-section');
            const prog = document.getElementById('info-progress')?.textContent?.trim() || '';
            const resNum = document.getElementById('result-number')?.textContent?.trim() || '';
            if (sec !== 'summary' || !resNum) return { done: false, sec, prog };
            const conf = document.getElementById('confidence-number')?.textContent?.trim() || '';
            const valid = document.getElementById('summary')?.classList.contains('valid') || false;
            const suites = {};
            const rows = document.querySelectorAll('#tests-chart table.chart-legend tr');
            for (const row of rows) {
              const lbl = row.querySelector('td.label')?.textContent?.trim();
              const num = parseFloat(row.querySelector('td.number')?.textContent?.trim() || '');
              if (lbl && !Number.isNaN(num)) suites[lbl] = num;
            }
            return {
              done: true,
              scoreText: resNum,
              score: parseFloat(resNum),
              confidenceText: conf,
              valid,
              suites,
            };
          })()`);
          if (snap?.done) {
            parsed = snap;
            break;
          }
          if (snap?.prog && snap.prog !== lastProgress) {
            lastProgress = snap.prog;
            process.stdout.write(`     [${info.name}] progress: ${lastProgress}\r`);
          }
        }
      }
      process.stdout.write('\n');

      if (!parsed || !parsed.valid || !Number.isFinite(parsed.score)) {
        throw new Error(`Speedometer 3.1 failed or returned invalid result for ${info.name}: ${JSON.stringify(parsed)}`);
      }
      console.log(
        `  -> ${info.name}: Score = ${parsed.score} ${parsed.confidenceText} (valid=${parsed.valid}, suites=${Object.keys(parsed.suites).length})`,
      );
      results[key] = {
        browser: info.name,
        score: parsed.score,
        scoreText: parsed.scoreText,
        confidenceText: parsed.confidenceText,
        valid: parsed.valid,
        suiteCount: Object.keys(parsed.suites).length,
        suitesMs: parsed.suites,
        ...(parsed.adblockBlockedRequests !== undefined
          ? { adblockBlockedRequests: parsed.adblockBlockedRequests }
          : {}),
      };
    } finally {
      if (browser) await browser.close();
      await cleanupDir(tempDir);
      await sleep(2000);
    }
  }
  return results;
}

// =========================================================================
// Suite 2: Local Deterministic Engine Micro-Benchmark
// =========================================================================
async function runLocalEngineSuite(env, benchServer, benchBaseUrl) {
  console.log('\n[Suite 2] Running Local Deterministic Engine Micro-Benchmark (6 workloads x 5 measured runs)...');
  const results = {};

  for (const key of ['chrome', 'edge', 'wisp']) {
    const info = env.browsers[key];
    const runId = `${key}-${crypto.randomBytes(4).toString('hex')}`;
    const uniqueToken = `wisp-bench-engine-${runId}`;
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `${uniqueToken}-`));
    console.log(`  -> Running ${info.name}...`);

    let browser = null;
    try {
      browser =
        key === 'wisp'
          ? await launchWispBrowser({ tempDir, uniqueToken, initialUrl: 'about:blank' })
          : await launchCdpBrowser(key, info.bin, { tempDir, uniqueToken, initialUrl: 'about:blank' });

      await sleep(3000);
      await browser.navigate(`${benchBaseUrl}/bench/suite?runId=${encodeURIComponent(runId)}`);
      const res = await benchServer.waitForSuiteResult(runId, 120000);
      if (!res?.ok) {
        throw new Error(`Engine suite failed on ${info.name}: ${res?.error}`);
      }
      console.log(`  -> ${info.name}: composite=${res.compositeScore} (geomean=${res.geomeanMs} ms) | medians=${JSON.stringify(res.mediansMs)}`);
      results[key] = {
        browser: info.name,
        ...res,
      };
    } finally {
      if (browser) await browser.close();
      await cleanupDir(tempDir);
      await sleep(2000);
    }
  }
  return results;
}

// =========================================================================
// Suite 3: Cold & Warm Startup Latency
// =========================================================================
async function runStartupSuite(env, benchServer, benchBaseUrl) {
  console.log('\n[Suite 3] Running Cold & Warm Startup Latency (3 trials each)...');
  const results = {};

  for (const key of ['chrome', 'edge', 'wisp']) {
    const info = env.browsers[key];
    const coldTrials = [];
    const warmTrials = [];

    // 3 Cold trials (fresh profile per trial)
    for (let i = 1; i <= 3; i++) {
      const runId = `cold-${key}-${i}-${crypto.randomBytes(3).toString('hex')}`;
      const uniqueToken = `wisp-bench-start-${runId}`;
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `${uniqueToken}-`));
      const url = `${benchBaseUrl}/bench/startup?id=${encodeURIComponent(runId)}`;

      let browser = null;
      try {
        const t0 = performance.now();
        browser =
          key === 'wisp'
            ? await launchWispBrowser({ tempDir, uniqueToken, initialUrl: url })
            : await launchCdpBrowser(key, info.bin, { tempDir, uniqueToken, initialUrl: url });
        const beacon = await benchServer.waitForStartup(runId, 30000);
        const httpMs = round(beacon.tHttp - t0, 1);
        const paintMs = beacon.tPaint ? round(beacon.tPaint - t0, 1) : httpMs;
        coldTrials.push({ httpMs, paintMs });
        console.log(`  -> ${info.name} Cold #${i}: firstHttp=${httpMs} ms, firstPaint=${paintMs} ms`);
      } finally {
        if (browser) await browser.close();
        await cleanupDir(tempDir);
        await sleep(1500);
      }
    }

    // 3 Warm trials (pre-warm shared profile once, then measure 3 launches)
    const warmToken = `wisp-bench-warm-${key}-${crypto.randomBytes(4).toString('hex')}`;
    const warmDir = fs.mkdtempSync(path.join(os.tmpdir(), `${warmToken}-`));
    try {
      // Pre-warm profile initialization
      const initId = `warminit-${key}`;
      let initBrowser = null;
      try {
        initBrowser =
          key === 'wisp'
            ? await launchWispBrowser({
                tempDir: warmDir,
                uniqueToken: warmToken,
                initialUrl: `${benchBaseUrl}/bench/startup?id=${initId}`,
              })
            : await launchCdpBrowser(key, info.bin, {
                tempDir: warmDir,
                uniqueToken: warmToken,
                initialUrl: `${benchBaseUrl}/bench/startup?id=${initId}`,
              });
        await benchServer.waitForStartup(initId, 30000);
        await sleep(1000);
      } finally {
        if (initBrowser) await initBrowser.close();
        await sleep(1500);
      }

      for (let i = 1; i <= 3; i++) {
        const runId = `warm-${key}-${i}-${crypto.randomBytes(3).toString('hex')}`;
        const url = `${benchBaseUrl}/bench/startup?id=${encodeURIComponent(runId)}`;
        let browser = null;
        try {
          const t0 = performance.now();
          browser =
            key === 'wisp'
              ? await launchWispBrowser({ tempDir: warmDir, uniqueToken: warmToken, initialUrl: url })
              : await launchCdpBrowser(key, info.bin, { tempDir: warmDir, uniqueToken: warmToken, initialUrl: url });
          const beacon = await benchServer.waitForStartup(runId, 30000);
          const httpMs = round(beacon.tHttp - t0, 1);
          const paintMs = beacon.tPaint ? round(beacon.tPaint - t0, 1) : httpMs;
          warmTrials.push({ httpMs, paintMs });
          console.log(`  -> ${info.name} Warm #${i}: firstHttp=${httpMs} ms, firstPaint=${paintMs} ms`);
        } finally {
          if (browser) await browser.close();
          await sleep(1500);
        }
      }
    } finally {
      await cleanupDir(warmDir);
    }

    const summarize = (trials) => {
      const https = trials.map((t) => t.httpMs);
      const paints = trials.map((t) => t.paintMs);
      return {
        trials,
        medianHttpMs: round(median(https), 1),
        minHttpMs: Math.min(...https),
        maxHttpMs: Math.max(...https),
        medianPaintMs: round(median(paints), 1),
        minPaintMs: Math.min(...paints),
        maxPaintMs: Math.max(...paints),
      };
    };

    results[key] = {
      browser: info.name,
      cold: summarize(coldTrials),
      warm: summarize(warmTrials),
    };
  }
  return results;
}

// =========================================================================
// Suite 4: Multi-Tab Memory Footprint (1 / 5 / 10 Tabs + Wisp Hibernation)
// =========================================================================
async function runMemorySuite(env, benchServer, benchBaseUrl) {
  console.log('\n[Suite 4] Running Multi-Tab Memory Footprint (1, 5, 10 tabs + Wisp Tab Hibernation)...');
  const results = {};

  for (const key of ['chrome', 'edge', 'wisp']) {
    const info = env.browsers[key];
    const uniqueToken = `wisp-bench-mem-${key}-${crypto.randomBytes(4).toString('hex')}`;
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `${uniqueToken}-`));
    const group = `mem-${key}-${crypto.randomBytes(3).toString('hex')}`;
    console.log(`  -> Measuring ${info.name}...`);

    let browser = null;
    try {
      browser =
        key === 'wisp'
          ? await launchWispBrowser({
              tempDir,
              uniqueToken,
              initialUrl: `${benchBaseUrl}/bench/idle`,
            })
          : await launchCdpBrowser(key, info.bin, {
              tempDir,
              uniqueToken,
              initialUrl: `${benchBaseUrl}/bench/idle`,
            });

      // 1 idle tab
      await sleep(5000);
      const snap1 = await measureProcessTreeMemory(browser.pid, uniqueToken);
      console.log(
        `     [${info.name}] 1 idle tab: privWS=${snap1.privateWorkingSetMb} MB, totalWS=${snap1.totalWorkingSetMb} MB, commit=${snap1.privateCommitMb} MB (${snap1.processCount} procs)`,
      );

      // 5 heavy tabs (navigate tab 1 + open 4 tabs)
      await browser.navigate(`${benchBaseUrl}/bench/heavy-tab?group=${group}&tab=1`);
      for (let t = 2; t <= 5; t++) {
        await browser.newTab(`${benchBaseUrl}/bench/heavy-tab?group=${group}&tab=${t}`);
      }
      await benchServer.waitForTabsLoaded(group, 5, 45000);
      await sleep(5000);
      const snap5 = await measureProcessTreeMemory(browser.pid, uniqueToken);
      console.log(
        `     [${info.name}] 5 heavy tabs: privWS=${snap5.privateWorkingSetMb} MB, totalWS=${snap5.totalWorkingSetMb} MB, commit=${snap5.privateCommitMb} MB (${snap5.processCount} procs)`,
      );

      // 10 heavy tabs (open 5 more tabs)
      for (let t = 6; t <= 10; t++) {
        await browser.newTab(`${benchBaseUrl}/bench/heavy-tab?group=${group}&tab=${t}`);
      }
      await benchServer.waitForTabsLoaded(group, 10, 45000);
      await sleep(5000);
      const snap10 = await measureProcessTreeMemory(browser.pid, uniqueToken);
      console.log(
        `     [${info.name}] 10 heavy tabs: privWS=${snap10.privateWorkingSetMb} MB, totalWS=${snap10.totalWorkingSetMb} MB, commit=${snap10.privateCommitMb} MB (${snap10.processCount} procs)`,
      );

      let hibernation = null;
      if (key === 'wisp') {
        const suspendRes = await browser.callControl('POST', '/tabs/suspend-idle', {
          maxIdleMs: 0,
        });
        const suspendedList = await browser.callControl('GET', '/tabs/suspended');
        await sleep(4000);
        const snapHibernated = await measureProcessTreeMemory(browser.pid, uniqueToken);
        const savedPrivMb = round(snap10.privateWorkingSetMb - snapHibernated.privateWorkingSetMb, 2);
        const savedPct = round((savedPrivMb / snap10.privateWorkingSetMb) * 100, 1);
        console.log(
          `     [${info.name}] 10 tabs w/ Hibernation (${suspendedList.length} suspended): privWS=${snapHibernated.privateWorkingSetMb} MB (-${savedPrivMb} MB / -${savedPct}%), commit=${snapHibernated.privateCommitMb} MB (${snapHibernated.processCount} procs)`,
        );
        hibernation = {
          suspendedCount: suspendedList.length,
          newlySuspendedCount: Array.isArray(suspendRes?.suspended) ? suspendRes.suspended.length : suspendedList.length,
          snapshot: snapHibernated,
          privateWsSavedMb: savedPrivMb,
          privateWsSavedPercent: savedPct,
        };
      }

      results[key] = {
        browser: info.name,
        tabs1Idle: snap1,
        tabs5Heavy: snap5,
        tabs10Heavy: snap10,
        ...(hibernation ? { tabs10Hibernated: hibernation } : {}),
      };
    } finally {
      if (browser) await browser.close();
      await cleanupDir(tempDir);
      await sleep(2000);
    }
  }
  return results;
}

// =========================================================================
// Suite 5: Network Efficiency, AdBlock & Data Saver (test-site/server.mjs)
// =========================================================================
async function runNetworkEfficiencySuite(env) {
  console.log('\n[Suite 5] Running Network Efficiency, AdBlock & Data Saver Benchmark (test-site/server.mjs)...');
  const siteServer = createTestSiteServer();
  await new Promise((resolve, reject) => {
    siteServer.once('error', reject);
    siteServer.listen(0, '127.0.0.1', resolve);
  });
  const sitePort = siteServer.address().port;
  const siteBase = `http://127.0.0.1:${sitePort}`;

  const configs = [
    { id: 'chrome', label: 'Google Chrome (Default)', kind: 'chrome', dataSaver: false, adblock: false },
    { id: 'edge', label: 'Microsoft Edge (Default)', kind: 'edge', dataSaver: false, adblock: false },
    { id: 'wispDefault', label: 'Wisp (Default: AdBlock ON, Saver OFF)', kind: 'wisp', dataSaver: false, adblock: true },
    { id: 'wispSaver', label: 'Wisp (Efficiency: AdBlock ON + Saver ON)', kind: 'wisp', dataSaver: true, adblock: true },
  ];

  const results = {};

  try {
    for (const cfg of configs) {
      const uniqueToken = `wisp-bench-net-${cfg.id}-${crypto.randomBytes(4).toString('hex')}`;
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), `${uniqueToken}-`));
      console.log(`  -> Testing ${cfg.label}...`);

      let browser = null;
      try {
        browser =
          cfg.kind === 'wisp'
            ? await launchWispBrowser({ tempDir, uniqueToken, initialUrl: 'about:blank' })
            : await launchCdpBrowser(cfg.kind, env.browsers[cfg.kind].bin, {
                tempDir,
                uniqueToken,
                initialUrl: 'about:blank',
              });

        await sleep(2500);

        if (cfg.kind === 'wisp') {
          await browser.callControl('POST', '/adblock/configure', {
            profileId: 'prof_personal',
            enabled: cfg.adblock,
          });
          await browser.callControl('POST', '/datasaver/configure', {
            profileId: 'prof_personal',
            enabled: cfg.dataSaver,
            sendSaveDataHeader: cfg.dataSaver,
            blockPrefetch: cfg.dataSaver,
            blockAutoplayMedia: cfg.dataSaver,
            blockThirdPartyTrackers: cfg.dataSaver,
          });
          await browser.callControl('POST', '/datasaver/reset', { profileId: 'prof_personal' });
        }

        // 5A. /benchmark workload
        await fetch(`${siteBase}/api/bench-reset`, { method: 'POST' });
        await browser.navigate(`${siteBase}/benchmark`);

        let saveDataMode = 'unknown';
        if (cfg.kind === 'wisp') {
          await browser.waitPage({ text: 'Loaded 600 items', timeoutMs: 15000 });
          await sleep(800);
          const page = await browser.readPage({ maxChars: 2000 });
          const m = /Save-Data header:\s*(on|off)/i.exec(page.content?.framedText || '');
          saveDataMode = m ? m[1].toLowerCase() : 'unknown';
        } else {
          const deadline = Date.now() + 15000;
          while (Date.now() < deadline) {
            const st = await browser.evalJs(`(() => {
              const s = document.getElementById('bench-json-status')?.textContent || '';
              const m = document.getElementById('save-data-mode')?.textContent || '';
              return { s, m };
            })()`);
            if (st?.s?.includes('Loaded 600 items')) {
              const m = /Save-Data header:\s*(on|off)/i.exec(st.m || '');
              saveDataMode = m ? m[1].toLowerCase() : 'unknown';
              break;
            }
            await sleep(100);
          }
          await sleep(800);
        }

        const benchStats = await (await fetch(`${siteBase}/api/bench-stats`)).json();

        // 5B. /ads verification
        await browser.navigate(`${siteBase}/ads`);
        let adStatusText = 'UNKNOWN';
        if (cfg.kind === 'wisp') {
          const deadline = Date.now() + 12000;
          while (Date.now() < deadline) {
            const read = await browser.readPage({ includeHtml: true, maxChars: 2000 });
            const m = /id="ad-status"[^>]*>([^<]+)</i.exec(read.html || '');
            if (m && m[1].trim() !== 'CHECKING') {
              adStatusText = m[1].trim();
              break;
            }
            await sleep(150);
          }
        } else {
          const deadline = Date.now() + 12000;
          while (Date.now() < deadline) {
            const val = await browser.evalJs(`document.getElementById('ad-status')?.textContent?.trim() || ''`);
            if (val && val !== 'CHECKING') {
              adStatusText = val;
              break;
            }
            await sleep(150);
          }
        }

        let wispMetrics = null;
        if (cfg.kind === 'wisp') {
          const ds = await browser.callControl('GET', '/datasaver/status?profileId=prof_personal');
          const ab = await browser.callControl('GET', '/adblock/status?profileId=prof_personal');
          wispMetrics = {
            adblockBlockedRequests: ab.blockedRequests,
            dataSaverBlocked: ds.metrics.measured.requestsBlockedBySaver,
            saveDataHeadersSent: ds.metrics.measured.saveDataHeaderSentCount,
          };
        }

        console.log(
          `     [${cfg.label}] wireBytes=${benchStats.totalBytesSent} (${(benchStats.totalBytesSent / 1024).toFixed(1)} KB), reqs=${benchStats.totalRequests}, prefetchReqs=${benchStats.byPath?.['/benchmark/prefetch-payload.bin']?.requests || 0}, videoBytes=${benchStats.byPath?.['/benchmark/video-chunk.bin']?.bytesSent || 0}, Save-Data=${saveDataMode}, Ads=${adStatusText}`,
        );

        results[cfg.id] = {
          label: cfg.label,
          serverTotalBytesSent: benchStats.totalBytesSent,
          serverTotalKbSent: round(benchStats.totalBytesSent / 1024, 2),
          serverTotalRequests: benchStats.totalRequests,
          prefetchRequests: benchStats.byPath?.['/benchmark/prefetch-payload.bin']?.requests || 0,
          prefetchBytes: benchStats.byPath?.['/benchmark/prefetch-payload.bin']?.bytesSent || 0,
          videoBytes: benchStats.byPath?.['/benchmark/video-chunk.bin']?.bytesSent || 0,
          saveDataMode,
          adStatus: adStatusText,
          ...(wispMetrics ? { wispMetrics } : {}),
        };
      } finally {
        if (browser) await browser.close();
        await cleanupDir(tempDir);
        await sleep(1500);
      }
    }
  } finally {
    await new Promise((resolve) => siteServer.close(() => resolve()));
  }

  return results;
}

async function runAll() {
  const args = parseCliArgs(process.argv.slice(2));
  const env = await detectEnvironment();

  console.log('==================================================================');
  console.log(' Cross-Browser Benchmark: Wisp vs Google Chrome vs Microsoft Edge');
  console.log('==================================================================');
  console.log(`Host CPU : ${env.hardware.cpu} (${env.hardware.cores}C/${env.hardware.threads}T @ ${env.hardware.maxClockMhz} MHz)`);
  console.log(`Host RAM : ${env.hardware.ramGb} GB | OS: ${env.hardware.os}`);
  console.log(`Host GPU : ${env.hardware.gpu}`);
  console.log(`Chrome   : v${env.browsers.chrome.version} (${env.browsers.chrome.singleVersionInstallMb} MB single-ver install)`);
  console.log(`Edge     : v${env.browsers.edge.version} (${env.browsers.edge.singleVersionInstallMb} MB single-ver install)`);
  console.log(`Wisp     : ai-browser.exe ${env.browsers.wisp.mainExeMb} MB (bundle ${env.browsers.wisp.standaloneBundleMb} MB) + ${env.browsers.wisp.engine}`);

  const benchServer = createLocalBenchServer();
  await new Promise((resolve, reject) => {
    benchServer.server.once('error', reject);
    benchServer.server.listen(0, '127.0.0.1', resolve);
  });
  const benchPort = benchServer.server.address().port;
  const benchBaseUrl = `http://127.0.0.1:${benchPort}`;

  try {
    const speedometer = args.skipSpeedometer ? null : await runSpeedometerSuite(env);
    const localEngine = await runLocalEngineSuite(env, benchServer, benchBaseUrl);
    const startup = await runStartupSuite(env, benchServer, benchBaseUrl);
    const memory = await runMemorySuite(env, benchServer, benchBaseUrl);
    const network = await runNetworkEfficiencySuite(env);

    const report = {
      benchmark: 'Wisp vs Google Chrome vs Microsoft Edge',
      environment: env,
      suites: {
        speedometer31: speedometer,
        localEngine,
        startup,
        memory,
        network,
      },
    };

    if (args.outPath) {
      fs.mkdirSync(path.dirname(args.outPath), { recursive: true });
      fs.writeFileSync(args.outPath, JSON.stringify(report, null, 2), 'utf8');
      console.log(`\nSaved structured benchmark JSON to: ${args.outPath}`);
    } else {
      console.log('\nSTRUCTURED JSON REPORT:');
      console.log(JSON.stringify(report, null, 2));
    }
  } finally {
    await new Promise((resolve) => benchServer.server.close(() => resolve()));
  }
}

runAll().catch((err) => {
  console.error('\n[bench-compare-browsers] FAILED:', err);
  process.exit(1);
});
