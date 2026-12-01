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

const ARTIFACT_DIR =
  process.env.WISP_TEST_ARTIFACTS_DIR || path.join(os.tmpdir(), 'wisp-test-artifacts');
fs.mkdirSync(ARTIFACT_DIR, { recursive: true });

const THEME_IDS = [
  'ignis_fatuus',
  'lantern_marsh',
  'foxfire_glade',
  'kitsunebi_violet',
  'fen_mist',
  'peat_ember',
  'beacon_contrast',
];

const LEGACY_THEME_ALIASES = [
  ['midnight_slate', 'ignis_fatuus'],
  ['sunset_amber', 'lantern_marsh'],
  ['emerald_forest', 'foxfire_glade'],
  ['obsidian_carbon', 'kitsunebi_violet'],
  ['arctic_light', 'fen_mist'],
  ['nord_frost', 'peat_ember'],
  ['high_contrast', 'beacon_contrast'],
];

// Minimal valid 1x1 PNG bytes
const SAMPLE_PNG_BYTES = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
  'base64',
);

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

async function invokeUiaStepsAndCaptureWindow(pid, steps, outPath) {
  if (process.platform !== 'win32' || !pid) return false;
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const stepsB64 = Buffer.from(JSON.stringify(steps), 'utf8').toString('base64');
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
    public static class WinUiCaptureW3 {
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
    [WinUiCaptureW3]::SetProcessDPIAware() | Out-Null
    $p = Get-Process -Id ${Number(pid)} -ErrorAction Stop
    $hwnd = [IntPtr]::Zero
    for ($i = 0; $i -lt 30; $i++) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $p.MainWindowHandle; break }
      Start-Sleep -Milliseconds 150
    }
    if ($hwnd -eq [IntPtr]::Zero) { throw "No MainWindowHandle for PID ${Number(pid)}" }
    [WinUiCaptureW3]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 400
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $btnCond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
      [System.Windows.Automation.ControlType]::Button
    )
    $stepsJson = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${stepsB64}'))
    $steps = $stepsJson | ConvertFrom-Json
    $stepLogs = @()
    foreach ($st in $steps) {
      if ($st.action -eq 'setValue') {
        $editCond = New-Object System.Windows.Automation.PropertyCondition(
          [System.Windows.Automation.AutomationElement]::AutomationIdProperty,
          $st.automationId
        )
        $target = $null
        for ($attempt = 0; $attempt -lt 25; $attempt++) {
          $target = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $editCond)
          if ($target) { break }
          Start-Sleep -Milliseconds 150
        }
        if (-not $target) { throw "UIA element not found by AutomationId: $($st.automationId)" }
        $valPat = $target.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
        $valPat.SetValue($st.text)
        $stepLogs += "setValue:$($st.automationId)"
        Start-Sleep -Milliseconds 300
        continue
      }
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
      if ($st.action -eq 'mouse') {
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
        $clickRes = [WinUiCaptureW3]::ClickChildAtScreenPoint($hwnd, $cx, $cy)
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
      Start-Sleep -Milliseconds 1100
    }
    $r = New-Object RECT
    [WinUiCaptureW3]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    $w = [Math]::Max(1, $r.Right - $r.Left)
    $h = [Math]::Max(1, $r.Bottom - $r.Top)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [WinUiCaptureW3]::PrintWindow($hwnd, $hdc, 2)
    $g.ReleaseHdc($hdc)
    if (-not $ok) {
      $g.CopyFromScreen($r.Left, $r.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
    }
    $g.Dispose()
    $outPath = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(outPath, 'utf8').toString('base64')}'))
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

test('Wisp Branding, Static Theme Assets, Custom Wallpaper Upload/Clear & Personal Start Page UI', async (t) => {
  assert.ok(fs.existsSync(BROWSER_BIN), `Missing ${BROWSER_BIN}`);

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-w3-'));
  let browser = null;

  t.after(async () => {
    if (browser) await browser.stop();
    await cleanupDir(dataDir);
  });

  browser = await launchRustBrowser({ dataDir, headless: true });

  await t.test('Static brand & theme assets return 200 with valid magic bytes and reject traversal', async () => {
    for (const brandFile of ['wisp-icon.png', 'wisp-logo.png', 'the-wisp-bot.png']) {
      const res = await fetch(`http://127.0.0.1:${browser.port}/assets/branding/${brandFile}`);
      assert.equal(res.status, 200, `Expected 200 for ${brandFile}`);
      assert.match(res.headers.get('content-type') || '', /image\/png/);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.ok(buf.length > 100, `Expected non-empty PNG for ${brandFile}`);
      assert.equal(buf[0], 0x89);
      assert.equal(buf[1], 0x50);
      assert.equal(buf[2], 0x4e);
      assert.equal(buf[3], 0x47);
    }

    for (const id of THEME_IDS) {
      for (const route of [`/assets/themes/${id}.jpg`, `/assets/themes/thumbs/${id}.jpg`]) {
        const res = await fetch(`http://127.0.0.1:${browser.port}${route}`);
        assert.equal(res.status, 200, `Expected 200 for ${route}`);
        assert.match(res.headers.get('content-type') || '', /image\/jpeg/);
        const buf = Buffer.from(await res.arrayBuffer());
        assert.ok(buf.length > 500, `Expected non-empty JPEG for ${route}`);
        assert.equal(buf[0], 0xff, `Expected JPEG SOI[0] for ${route}`);
        assert.equal(buf[1], 0xd8, `Expected JPEG SOI[1] for ${route}`);
        assert.equal(buf[2], 0xff, `Expected JPEG marker[2] for ${route}`);
      }
    }

    for (const [legacyId] of LEGACY_THEME_ALIASES) {
      for (const route of [`/assets/themes/${legacyId}.jpg`, `/assets/themes/thumbs/${legacyId}.jpg`]) {
        const res = await fetch(`http://127.0.0.1:${browser.port}${route}`);
        assert.equal(res.status, 200, `Expected 200 for legacy alias ${route}`);
        assert.match(res.headers.get('content-type') || '', /image\/jpeg/);
        const buf = Buffer.from(await res.arrayBuffer());
        assert.ok(buf.length > 500, `Expected non-empty JPEG for legacy alias ${route}`);
        assert.equal(buf[0], 0xff, `Expected JPEG SOI[0] for legacy alias ${route}`);
        assert.equal(buf[1], 0xd8, `Expected JPEG SOI[1] for legacy alias ${route}`);
        assert.equal(buf[2], 0xff, `Expected JPEG marker[2] for legacy alias ${route}`);
      }
    }

    for (const badRoute of [
      '/assets/branding/..%2F..%2FCargo.toml',
      '/assets/branding/foo..png',
      '/assets/themes/..%2Fbranding%2Fwisp-icon.png',
      '/assets/themes/thumbs/..%2Fignis_fatuus.jpg',
    ]) {
      const badRes = await fetch(`http://127.0.0.1:${browser.port}${badRoute}`);
      assert.ok(
        badRes.status === 400 || badRes.status === 404,
        `Expected 400 or 404 for traversal route ${badRoute}, got ${badRes.status}`,
      );
    }
  });

  await t.test('Personalization settings, custom wallpaper upload/serve, and clear/delete', async () => {
    const upd = await callControl(browser.port, browser.adminToken, 'POST', '/settings', {
      userDisplayName: 'Alex',
      showStartPageWallpaper: true,
      wallpaperDimPercent: 45,
    });
    assert.equal(upd.ok, true);
    assert.equal(upd.data.userDisplayName, 'Alex');
    assert.equal(upd.data.showStartPageWallpaper, true);
    assert.equal(upd.data.wallpaperDimPercent, 45);

    const upload = await callControl(browser.port, browser.adminToken, 'POST', '/settings/wallpaper', {
      filename: 'custom-bg.png',
      mimeType: 'image/png',
      dataBase64: SAMPLE_PNG_BYTES.toString('base64'),
    });
    assert.equal(upload.ok, true);
    assert.equal(upload.data.customWallpaperFile, 'custom-wallpaper.png');
    assert.equal(upload.data.showStartPageWallpaper, true);

    const customRes = await fetch(`http://127.0.0.1:${browser.port}/assets/custom-wallpaper`);
    assert.equal(customRes.status, 200);
    assert.match(customRes.headers.get('content-type') || '', /image\/png/);
    const customBuf = Buffer.from(await customRes.arrayBuffer());
    assert.deepEqual(customBuf, SAMPLE_PNG_BYTES);

    const cleared = await callControl(
      browser.port,
      browser.adminToken,
      'DELETE',
      '/settings/wallpaper',
    );
    assert.equal(cleared.ok, true);
    assert.equal(cleared.data.customWallpaperFile ?? null, null);

    const afterClearRes = await fetch(`http://127.0.0.1:${browser.port}/assets/custom-wallpaper`);
    assert.equal(afterClearRes.status, 404);
  });

  await t.test('ColorMode (dark/light/system + reset), aiAssistedSearch setting, and 1-to-1 legacy ThemeId aliases', async () => {
    const def = await callControl(browser.port, browser.adminToken, 'GET', '/settings');
    assert.equal(def.ok, true);
    assert.equal(def.data.themeId, 'ignis_fatuus');
    assert.equal(def.data.colorMode, 'dark');
    assert.equal(def.data.aiAssistedSearch, false);

    const aiSearchOn = await callControl(browser.port, browser.adminToken, 'POST', '/settings', {
      aiAssistedSearch: true,
    });
    assert.equal(aiSearchOn.ok, true);
    assert.equal(aiSearchOn.data.aiAssistedSearch, true);
    const aiSearchGet = await callControl(browser.port, browser.adminToken, 'GET', '/settings');
    assert.equal(aiSearchGet.ok, true);
    assert.equal(aiSearchGet.data.aiAssistedSearch, true);

    for (const mode of ['light', 'system', 'dark']) {
      const mRes = await callControl(browser.port, browser.adminToken, 'POST', '/settings', {
        colorMode: mode,
      });
      assert.equal(mRes.ok, true);
      assert.equal(mRes.data.colorMode, mode);
    }

    for (const [legacyId, canonicalId] of LEGACY_THEME_ALIASES) {
      const aliasRes = await callControl(browser.port, browser.adminToken, 'POST', '/settings', {
        themeId: legacyId,
      });
      assert.equal(aliasRes.ok, true, `Legacy alias ${legacyId} failed: ${JSON.stringify(aliasRes)}`);
      assert.equal(aliasRes.data.themeId, canonicalId, `Expected ${legacyId} -> ${canonicalId}`);
    }

    const resetRes = await callControl(browser.port, browser.adminToken, 'POST', '/settings/reset', {});
    assert.equal(resetRes.ok, true);
    assert.equal(resetRes.data.themeId, 'ignis_fatuus');
    assert.equal(resetRes.data.colorMode, 'dark');
    assert.equal(resetRes.data.aiAssistedSearch, false);
  });

  await t.test('Headed Wisp Start Page screenshots across Ignis Fatuus, Foxfire Glade & Lantern Marsh in Dark & Light modes', async () => {
    const headedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-w3-ui-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: headedDir, headless: false });

      // Configure personal display name while keeping active tab on about:blank so #wisp-start-page renders
      const setRes = await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        userDisplayName: 'Alex',
        showStartPageWallpaper: true,
        wallpaperDimPercent: 38,
      });
      assert.equal(setRes.ok, true);

      const ignisDarkShot = path.join(ARTIFACT_DIR, 'wisp-ignis-dark.png');
      const ignisLightShot = path.join(ARTIFACT_DIR, 'wisp-ignis-light.png');
      const foxfireDarkShot = path.join(ARTIFACT_DIR, 'wisp-foxfire-dark.png');
      const lanternLightShot = path.join(ARTIFACT_DIR, 'wisp-lantern-light.png');
      const aiSearchShot = path.join(ARTIFACT_DIR, 'wisp-ai-assisted-search.png');

      // Toggle "✨ AI Search" on #wisp-start-page via UIA -> verify persisted setting + capture screenshot
      const okAiSearch = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [{ name: 'Toggle AI-assisted search', minY: 140, action: 'mouse' }],
        aiSearchShot,
      );
      assert.ok(okAiSearch, 'Expected wisp-ai-assisted-search.png');
      const aiSearchState = await callControl(headed.port, headed.adminToken, 'GET', '/settings');
      assert.equal(aiSearchState.ok, true);
      assert.equal(aiSearchState.data.aiAssistedSearch, true, 'Expected ✨ AI Search UI toggle to persist aiAssistedSearch=true');

      // 0) Click "Wisp AI" on #wisp-start-page -> opens #wisp-ai-window (Available Models, Dock to Sidebar, Manage Connections, Full Usage, Back to Start Page, #wisp-ai-usage-strip)
      const aiWindowShot = path.join(ARTIFACT_DIR, 'wisp-ai-chat-window.png');
      const okAiWindow = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [{ contains: 'Wisp AI', action: 'mouse', expectButton: 'Dock to Sidebar' }],
        aiWindowShot,
      );
      assert.ok(okAiWindow, 'Expected wisp-ai-chat-window.png');

      // Verify Dock to Sidebar -> Expand Window -> Back to Start Page, then capture 4 theme screenshots
      const okIgnisDark = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Dock to Sidebar', action: 'mouse', expectButton: 'Expand Window' },
          { name: 'Expand Window', action: 'mouse', expectButton: 'Back to Start Page' },
          { name: 'Back to Start Page', action: 'mouse', expectButton: 'Wisp AI' },
          { contains: 'Settings', expectButton: 'Ignis Fatuus' },
          { name: 'Dark', action: 'mouse' },
          { name: 'Ignis Fatuus', action: 'mouse' },
        ],
        ignisDarkShot,
      );
      assert.ok(okIgnisDark, 'Expected wisp-ignis-dark.png');
      const s1 = await callControl(headed.port, headed.adminToken, 'GET', '/settings');
      assert.equal(s1.data.themeId, 'ignis_fatuus');
      assert.equal(s1.data.colorMode, 'dark');

      // 2) Switch to Light mode on Ignis Fatuus
      const okIgnisLight = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [{ name: 'Light', action: 'mouse' }],
        ignisLightShot,
      );
      assert.ok(okIgnisLight, 'Expected wisp-ignis-light.png');
      const s2 = await callControl(headed.port, headed.adminToken, 'GET', '/settings');
      assert.equal(s2.data.themeId, 'ignis_fatuus');
      assert.equal(s2.data.colorMode, 'light');

      // 3) Switch back to Dark mode + Foxfire Glade
      const okFoxfireDark = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Dark', action: 'mouse' },
          { name: 'Foxfire Glade', action: 'mouse' },
        ],
        foxfireDarkShot,
      );
      assert.ok(okFoxfireDark, 'Expected wisp-foxfire-dark.png');
      const s3 = await callControl(headed.port, headed.adminToken, 'GET', '/settings');
      assert.equal(s3.data.themeId, 'foxfire_glade');
      assert.equal(s3.data.colorMode, 'dark');

      // 4) Switch to Lantern Marsh + Light mode
      const okLanternLight = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { name: 'Lantern Marsh', action: 'mouse' },
          { name: 'Light', action: 'mouse' },
        ],
        lanternLightShot,
      );
      assert.ok(okLanternLight, 'Expected wisp-lantern-light.png');
      const s4 = await callControl(headed.port, headed.adminToken, 'GET', '/settings');
      assert.equal(s4.data.themeId, 'lantern_marsh');
      assert.equal(s4.data.colorMode, 'light');
    } finally {
      if (headed) await headed.stop();
      await cleanupDir(headedDir);
    }
  });

  await t.test('Headed UI: search question in Wisp AI Window auto-navigates in Split View & closes #wisp-ai-window', async () => {
    const siteServer = createTestSiteServer();
    await new Promise((resolve, reject) => {
      siteServer.once('error', reject);
      siteServer.listen(0, '127.0.0.1', resolve);
    });
    const sitePort = siteServer.address().port;
    const siteBaseUrl = `http://127.0.0.1:${sitePort}`;

    const searchDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aibrowser-rust-w3-search-ui-'));
    let headed = null;
    try {
      headed = await launchRustBrowser({ dataDir: searchDir, headless: false });

      // Configure custom offline search engine pointing at local test-site
      const upd = await callControl(headed.port, headed.adminToken, 'POST', '/settings', {
        userDisplayName: 'Alex',
        searchEngine: 'custom',
        customSearchUrl: `${siteBaseUrl}/?q={q}`,
      });
      assert.equal(upd.ok, true);
      assert.equal(upd.data.searchEngine, 'custom');

      const searchInBrowserShot = path.join(ARTIFACT_DIR, 'wisp-ai-search-in-browser.png');
      const okSearch = await invokeUiaStepsAndCaptureWindow(
        headed.pid,
        [
          { contains: 'Wisp AI', action: 'mouse', expectButton: 'Dock to Sidebar' },
          { automationId: 'wisp-ai-prompt-input', action: 'setValue', text: 'find me test products' },
          { name: 'Send', action: 'mouse', expectButton: 'Expand Window' },
        ],
        searchInBrowserShot,
      );
      assert.ok(okSearch, 'Expected wisp-ai-search-in-browser.png');

      // Wait briefly for navigation to settle and verify active tab navigated to custom search URL
      await sleep(900);
      const tabsRes = await callControl(headed.port, headed.adminToken, 'GET', '/tabs?profileId=prof_personal');
      assert.equal(tabsRes.ok, true);
      const activeTab = tabsRes.data.find((x) => x.isActive) || tabsRes.data[0];
      assert.ok(
        activeTab && activeTab.url.startsWith(`${siteBaseUrl}/?q=`),
        `Expected active tab URL to start with ${siteBaseUrl}/?q=, got ${activeTab?.url}`,
      );
      assert.match(activeTab.url, /test(%20|\+)products/i);
    } finally {
      if (headed) await headed.stop();
      await new Promise((resolve) => siteServer.close(resolve));
      await cleanupDir(searchDir);
    }
  });
});
