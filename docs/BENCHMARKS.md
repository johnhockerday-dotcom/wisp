# Wisp vs. Google Chrome vs. Microsoft Edge — Benchmark Report

> [!NOTE]
> All benchmarks were executed sequentially on the same machine (`2026-12-01T08:43:42Z`) inside **visible `1400×900` windows** using **isolated temporary profiles** (`--user-data-dir` / `--data-dir`), with a 2-second cooldown between runs and surgical PID-tree cleanup so user browser sessions were untouched.

---

## 1. Executive Summary

| Benchmark Category | Wisp (Release) | Google Chrome | Microsoft Edge | Leader |
| :--- | :---: | :---: | :---: | :--- |
| **Speedometer 3.1** *(higher is better)* | **31.1 ± 1.6** | 28.0 ± 1.4 | **31.7 ± 1.8** | **Edge** *(Wisp within 1.9%, +11.1% vs Chrome)* |
| **Local Engine Composite** *(higher is better)* | 465.03 *(21.50 ms)* | 476.98 *(20.97 ms)* | **491.53 *(20.34 ms)*** | **Edge** *(all three within ~5.4%)* |
| **1 Idle Tab RAM** *(Private Working Set)* | **171.31 MB** *(13 procs)* | 195.03 MB *(13 procs)* | 227.42 MB *(16 procs)* | **Wisp** *(-12.2% vs Chrome, -24.7% vs Edge)* |
| **5 Heavy Tabs RAM** *(Private Working Set)* | **279.81 MB** *(17 procs)* | 297.44 MB *(17 procs)* | 325.25 MB *(20 procs)* | **Wisp** *(-5.9% vs Chrome, -14.0% vs Edge)* |
| **10 Heavy Tabs RAM** *(Private WS — Active)* | 391.13 MB *(22 procs)* | 413.14 MB *(22 procs)* | **379.55 MB** *(20 procs)* | **Edge** *(Wisp -5.3% vs Chrome)* |
| **10 Tabs w/ Wisp Hibernation** *(9 suspended)* | **207.24 MB** *(13 procs)* | *—* | *—* | **Wisp** *(-47.0% vs active, -49.8% vs Chrome, -45.4% vs Edge)* |
| **Cold Startup — First HTTP / First Paint** | 403.0 ms / 599.5 ms | **241.6 ms / 384.8 ms** | 317.1 ms / 446.1 ms | **Chrome** |
| **Warm Startup — First HTTP / First Paint** | 341.8 ms / 586.2 ms | **236.1 ms / 379.7 ms** | 273.9 ms / 411.3 ms | **Chrome** |
| **Transfer Size on `/benchmark`** *(Default)* | 458.83 KB *(6 reqs)* | 458.83 KB *(6 reqs)* | 458.83 KB *(6 reqs)* | **Tie** |
| **Transfer Size on `/benchmark`** *(Wisp Efficiency)* | **4.27 KB** *(4 reqs)* | *—* | *—* | **Wisp** *(-99.07% wire bytes)* |
| **Built-in Ad & Tracker Blocking (`/ads`)** | **Blocked (`ADS_BLOCKED`)** | Loaded (`ADS_LOADED`) | Loaded (`ADS_LOADED`) | **Wisp** *(Brave `adblock-rust` ON by default)* |
| **App Disk Footprint** *(single version)* | **20.22 MB** exe / **38.67 MB** bundle *(+ shared OS WebView2 1,151.16 MB)* | 512.38 MB *(524.49 MB dir)* | 1,163.04 MB *(2,339.10 MB dir)* | **Wisp** *(reuses Windows EdgeWebView2)* |

---

## 2. Test Hardware & Browser Versions

| Component | Measured Specification |
| :--- | :--- |
| **CPU** | AMD Ryzen 9 5950X 16-Core Processor (16 cores / 32 threads @ 3401 MHz base) |
| **Memory** | 63.90 GB System RAM |
| **OS** | Microsoft Windows 11 Pro `10.0.26200` (Build `26200`) |
| **GPU** | NVIDIA GeForce RTX 5060 Ti (Driver `32.0.16.1692`) |
| **Google Chrome** | `158.0.8127.38` |
| **Microsoft Edge** | `158.0.4370.45` |
| **Wisp (Release)** | `ai-browser.exe` (`20.22 MB` native Rust host) + Windows WebView2 Runtime `158.0.4370.45` |

---

## 3. Speedometer 3.1 (Web App Responsiveness)

Source: `https://browserbench.org/Speedometer3.1/?startAutomatically` (higher score = faster; lower per-suite ms = faster).

```mermaid
xychart-beta
    title "Speedometer 3.1 Score (Higher is Better)"
    x-axis ["Google Chrome 158", "Wisp (Release)", "Microsoft Edge 158"]
    y-axis "Score" 0 --> 36
    bar [28.0, 31.1, 31.7]
```

* **Microsoft Edge (`158.0.4370.45`)**: **31.7 ± 1.8** (`valid=true`, 20/20 suites)
* **Wisp (Release) (`WebView2 158.0.4370.45`)**: **31.1 ± 1.6** (`valid=true`, 20/20 suites, `adblockBlockedRequests=0`)
* **Google Chrome (`158.0.8127.38`)**: **28.0 ± 1.4** (`valid=true`, 20/20 suites)

Because Wisp embeds the Windows `158.0.4370.45` EdgeWebView2 runtime, it tracks Microsoft Edge `158.0.4370.45` within ~1.9% across the 580-step suite and finishes **+11.1% faster than Chrome `158.0.8127.38`** here.

### Full 20-Suite Breakdown (ms per suite — lower is faster)

| Sub-Suite | Google Chrome (ms) | Microsoft Edge (ms) | Wisp Release (ms) | Fastest |
| :--- | :---: | :---: | :---: | :--- |
| `TodoMVC-JavaScript-ES5` | 40.86 | **35.07** | 35.08 | Edge *(+0.01 ms)* |
| `TodoMVC-JavaScript-ES6-Webpack-Complex-DOM` | 35.92 | **29.96** | 32.10 | Edge |
| `TodoMVC-WebComponents` | 20.02 | **15.42** | 15.82 | Edge |
| `TodoMVC-React-Complex-DOM` | 37.07 | **32.39** | 33.91 | Edge |
| `TodoMVC-React-Redux` | 38.97 | 35.56 | **35.32** | Wisp |
| `TodoMVC-Backbone` | 29.85 | **24.69** | 24.81 | Edge |
| `TodoMVC-Angular-Complex-DOM` | 35.59 | **29.47** | 30.61 | Edge |
| `TodoMVC-Vue` | 22.85 | **19.28** | 19.48 | Edge |
| `TodoMVC-jQuery` | 118.77 | **100.32** | 108.62 | Edge |
| `TodoMVC-Preact-Complex-DOM` | 12.02 | 11.48 | **10.51** | Wisp |
| `TodoMVC-Svelte-Complex-DOM` | 10.35 | **8.90** | 9.48 | Edge |
| `TodoMVC-Lit-Complex-DOM` | 15.95 | **14.23** | 14.95 | Edge |
| `NewsSite-Next` | 93.37 | **81.99** | 83.96 | Edge |
| `NewsSite-Nuxt` | 74.01 | **65.31** | 65.73 | Edge |
| `Editor-CodeMirror` | 22.19 | **20.03** | 21.40 | Edge |
| `Editor-TipTap` | 59.73 | 57.25 | **53.90** | Wisp |
| `Charts-observable-plot` | 42.16 | **41.24** | 42.50 | Edge |
| `Charts-chartjs` | 38.31 | 35.68 | **35.57** | Wisp |
| `React-Stockcharts-SVG` | 73.01 | **71.11** | 71.94 | Edge |
| `Perf-Dashboard` | 50.90 | **47.98** | 48.06 | Edge |

---

## 4. Local Deterministic Engine Micro-Benchmark

6 self-hosted offline workloads (1 warmup iteration + **5 measured iterations**, reported as **median ms** — lower is faster):

1. `domLayout`: Build 4,000 styled CSS-grid cards, mutate styles/classes, force two layout reflows, query, and tear down.
2. `jsCompute`: Sieve of Eratosthenes to `500,000` + `200×200` `Float64Array` matrix multiply + sort `100,000` seeded floats.
3. `jsonThroughput`: `JSON.stringify` + `JSON.parse` on 25,000 nested records.
4. `regexText`: Multi-pattern regex matching and replacement across ~520 KB of synthetic logs.
5. `webCrypto`: SubtleCrypto `SHA-256` digest + `AES-GCM` 256-bit encrypt/decrypt across 16 MB of buffers.
6. `canvas2d`: 6,000 Canvas 2D primitives, gradients, shadows, and text + synchronous `getImageData` flush.

| Workload | Google Chrome | Microsoft Edge | Wisp (Release) | Note |
| :--- | :---: | :---: | :---: | :--- |
| `domLayout` (median ms) | 32.80 | **29.40** | 35.10 | Edge fastest; Wisp routes local requests via `WebResourceRequested` + `ProfileEgressProxy` |
| `jsCompute` (median ms) | **27.60** | 28.90 | 31.40 | Close (~1–3.8 ms spread) |
| `jsonThroughput` (median ms) | **19.40** | 19.70 | 19.50 | Virtually identical |
| `regexText` (median ms) | 1.70 | **1.60** | 1.70 | Virtually identical |
| `webCrypto` (median ms) | 28.30 | **27.90** | **27.90** | Wisp & Edge tied |
| `canvas2d` (median ms) | 100.50 | **94.90** | 97.00 | Edge/Wisp slightly ahead of Chrome |
| **Geomean Latency (ms)** | 20.97 ms | **20.34 ms** | 21.50 ms | |
| **Composite Index** *(10000 / geomean)* | 476.98 | **491.53** | 465.03 | Edge +5.7% vs Wisp, +3.1% vs Chrome |

---

## 5. Startup Latency (Cold & Warm, 3 Trials Each)

Measured from `spawn()` (`t0`) to server receipt of the initial document request (`First HTTP`) and completion of the double-`requestAnimationFrame` paint beacon (`First Paint`).

| Browser | Cold First HTTP (median, range) | Cold First Paint (median, range) | Warm First HTTP (median, range) | Warm First Paint (median, range) |
| :--- | :---: | :---: | :---: | :---: |
| **Google Chrome** | **241.6 ms** *(235.4–243.4)* | **384.8 ms** *(378.5–391.5)* | **236.1 ms** *(233.4–237.7)* | **379.7 ms** *(375.7–385.4)* |
| **Microsoft Edge** | 317.1 ms *(316.5–342.3)* | 446.1 ms *(435.2–461.7)* | 273.9 ms *(259.5–274.2)* | 411.3 ms *(402.1–415.0)* |
| **Wisp (Release)** | 403.0 ms *(379.0–408.1)* | 599.5 ms *(592.5–681.1)* | 341.8 ms *(341.5–410.6)* | 586.2 ms *(576.8–642.9)* |

> [!TIP]
> **Why Wisp starts ~155–215 ms slower than Chrome here:** Before the first page renders, Wisp's native host initializes Brave's `adblock-rust` filter engine, starts an internal per-profile authenticated `ProfileEgressProxy`, starts the Axum `ControlServer` + `TaskScheduler`, spins up **two** WebView2 environments/controllers (one for Wisp's custom shell UI and one for the content tab), and triggers background Desktop AI CLI auto-connect. Even with all of that, Wisp reaches First Paint in ~0.59–0.60 seconds.

---

## 6. Multi-Tab Memory Footprint & Tab Hibernation

Measured using Windows `Win32_PerfRawData_PerfProc_Process` (`WorkingSetPrivate`, which matches Task Manager's exact **Memory** column and avoids double-counting shared DLLs) across the complete browser process tree (excluding the measurement probe itself).

Workload per heavy tab: 800 styled CSS-grid cards + 120-element inline SVG chart + retained `4 MB` `Uint8Array` + 2,500 JS objects.

```mermaid
xychart-beta
    title "Private Working Set RAM in MB (Lower is Better)"
    x-axis ["1 Idle Tab", "5 Heavy Tabs", "10 Heavy Tabs", "Wisp 10 Tabs Hibernated"]
    y-axis "Private Working Set (MB)" 0 --> 450
    bar [195.03, 297.44, 413.14, 0]
    bar [227.42, 325.25, 379.55, 0]
    bar [171.31, 279.81, 391.13, 207.24]
```
*(Bar series order left-to-right: Google Chrome, Microsoft Edge, Wisp Release — `0` marks N/A for Chrome/Edge in the Wisp Tab Hibernation column.)*

| Scenario | Google Chrome | Microsoft Edge | Wisp (Release) |
| :--- | :---: | :---: | :---: |
| **1 Idle Tab** — Private WS | 195.03 MB *(13 procs)* | 227.42 MB *(16 procs)* | **171.31 MB** *(13 procs)* |
| 1 Idle Tab — Total WS / Private Commit | 674.94 / 371.96 MB | 789.85 / 445.40 MB | **670.00 / 364.28 MB** |
| **5 Heavy Tabs** — Private WS | 297.44 MB *(17 procs)* | 325.25 MB *(20 procs)* | **279.81 MB** *(17 procs)* |
| 5 Heavy Tabs — Total WS / Private Commit | 981.06 / 518.13 MB | 1,077.62 / 589.66 MB | **958.59 / 513.23 MB** |
| **10 Heavy Tabs (Active)** — Private WS | 413.14 MB *(22 procs)* | **379.55 MB** *(20 procs)* | 391.13 MB *(22 procs)* |
| 10 Heavy Tabs — Total WS / Private Commit | 1,334.72 / 687.94 MB | **1,186.84 / 664.10 MB** | 1,288.72 / 675.48 MB |
| **10 Tabs w/ Wisp Hibernation** *(9/10 suspended)* | *—* | *—* | **207.24 MB** *(13 procs, 410.04 MB commit)* |

### Process Breakdown Insight
* **Wisp Rust Host (`ai-browser.exe`) Overhead**: Only **`6.11 MB` to `6.84 MB` Private Working Set** across 1–10 tabs (`~30.1–31.3 MB` total working set).
* **Edge Identity Helper & Extension Overhead**: Edge spawned `identity_helper.exe` + 15 baseline processes (`227.42 MB` at 1 idle tab vs Wisp's `171.31 MB` across 13 processes — **56.1 MB lighter** out of the box).
* **Tab Hibernation Impact**: Suspending the 9 background heavy tabs drops Wisp from `391.13 MB` (22 processes) down to **`207.24 MB` (13 processes)** — saving **`183.89 MB` (`-47.0%`)**, using **49.8% less RAM than 10-tab Chrome (`413.14 MB`)** and **45.4% less than 10-tab Edge (`379.55 MB`)**.

---

## 7. Network Efficiency, Built-in AdBlock & Data Saver

Measured against the deterministic local harness ([`test-site/server.mjs`](../test-site/server.mjs): `/benchmark` with Brotli/Gzip, responsive `Save-Data` hero image, `<link rel="prefetch">`, and `<video autoplay>`, plus `/ads` tracker/pixel/script checks) using fresh empty caches:

| Browser Configuration | `/benchmark` Wire Bytes | HTTP Requests | Prefetch Requests | Video Bytes | `Save-Data` Header | `/ads` Result |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Google Chrome (Default)** | 469,838 B *(458.83 KB)* | 6 | 1 *(153,600 B)* | 307,200 B | `off` | `ADS_LOADED` |
| **Microsoft Edge (Default)** | 469,838 B *(458.83 KB)* | 6 | 1 *(153,600 B)* | 307,200 B | `off` | `ADS_LOADED` |
| **Wisp (Default: AdBlock ON, Saver OFF)** | 469,838 B *(458.83 KB)* | 6 | 1 *(153,600 B)* | 307,200 B | `off` | **`ADS_BLOCKED`** *(3 blocked)* |
| **Wisp (Efficiency: AdBlock ON + Saver ON)** | **4,370 B *(4.27 KB)*** | **4** | **0 *(0 B)*** | **0 B** | **`on`** *(7 sent)* | **`ADS_BLOCKED`** *(3 blocked)* |

---

## 8. How to Reproduce

1. Build the release workspace (`rust/target/release/ai-browser.exe`):
   ```powershell
   $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
   cargo build --manifest-path rust\Cargo.toml --release --workspace
   ```
2. Run the full 5-suite cross-browser benchmark ([`scripts/bench-compare-browsers.mjs`](../scripts/bench-compare-browsers.mjs)):
   ```powershell
   npm.cmd run bench:compare
   # Or save structured JSON:
   node scripts/bench-compare-browsers.mjs --out .\benchmark_results.json
   ```
3. Run the Rust Data Saver micro-benchmark ([`scripts/bench-datasaver-rust.mjs`](../scripts/bench-datasaver-rust.mjs)):
   ```powershell
   npm.cmd run bench:datasaver:rust
   ```

See [`rust/README.md`](../rust/README.md) for architecture details across the 7 crates.
