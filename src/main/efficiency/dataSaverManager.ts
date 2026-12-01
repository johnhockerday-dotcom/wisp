import fs from 'node:fs';
import path from 'node:path';
import type { App, WebContents } from 'electron';
import type {
  DataSaverConfigureRequest,
  DataSaverStatusResponse,
} from '../../shared/protocol';
import type {
  DataSaverConfig,
  DataSaverEstimatedMetrics,
  DataSaverMetrics,
} from '../../shared/types';
import type { OptionalDataSaverService } from '../browserManager';
import type { ProfileManager } from '../profiles';
import type {
  DataSaverRequestContext,
  DataSaverSessionHook,
  SessionRequestPipeline,
} from '../sessionPipeline';

export interface ProcessMemoryEntry {
  pid: number;
  type: string;
  name?: string;
  workingSetSizeKB: number;
  peakWorkingSetSizeKB: number;
  privateBytesKB?: number;
}

export interface ProcessMemorySummary {
  measuredAt: string;
  processCount: number;
  totalWorkingSetKB: number;
  totalPrivateBytesKB: number;
  totalWorkingSetMB: number;
  processes: ProcessMemoryEntry[];
  source: 'electron_app_metrics' | 'node_process_memory';
}

export interface DataSaverMetricsWithMemory extends DataSaverMetrics {
  processMemory: ProcessMemorySummary;
}

export interface DataSaverManagerOptions {
  userDataDir: string;
  profileManager: ProfileManager;
  sessionPipeline: SessionRequestPipeline;
}

interface DataSaverStoreData {
  profiles: Record<string, DataSaverConfig>;
}

interface ProfileSaverRuntimeStats {
  blockedByTypeEstimatedBytes: number;
  compressedBytesReceived: number;
}

const KNOWN_THIRD_PARTY_TRACKER_HOSTS = [
  'google-analytics.com',
  'ssl.google-analytics.com',
  'googletagmanager.com',
  'analytics.google.com',
  'doubleclick.net',
  'googleadservices.com',
  'connect.facebook.net',
  'pixel.facebook.com',
  'scorecardresearch.com',
  'quantserve.com',
  'hotjar.com',
  'static.hotjar.com',
  'mixpanel.com',
  'api.mixpanel.com',
  'cdn.mxpnl.com',
  'segment.io',
  'api.segment.io',
  'cdn.segment.com',
  'amplitude.com',
  'api.amplitude.com',
  'cdn.amplitude.com',
  'clarity.ms',
  'bat.bing.com',
  'analytics.tiktok.com',
  'ads-twitter.com',
  'px.ads.linkedin.com',
  'fullstory.com',
];

const TRACKER_PATH_PATTERNS = [
  /\/(?:tracker|tracking|analytics|telemetry|beacon|pixel)(?:\.js|\.png|\.gif|\/|\?|$)/i,
  /\/gtag\/js\b/i,
  /\/gtm\.js\b/i,
  /\/fbevents\.js\b/i,
  /\/collect(?:\?|$)/i,
];

const PREFETCH_URL_PATTERNS = [
  /[?&](?:prefetch|prerender)=(?:1|true)\b/i,
  /\/prefetch[-_.]payload\b/i,
];

const ESTIMATED_BYTES_PER_ADBLOCK = 18_000;
const ESTIMATED_BYTES_PER_SAVER_DEFAULT = 45_000;
const ESTIMATED_BYTES_PER_PREFETCH = 120_000;
const ESTIMATED_BYTES_PER_MEDIA = 250_000;
const ESTIMATED_BYTES_PER_TRACKER = 15_000;
const ESTIMATED_BYTES_PER_CACHE_HIT = 12_000;
const ESTIMATED_BYTES_PER_COMPRESSED_MIN = 8_000;

const ESTIMATION_NOTE =
  'ESTIMATED SAVINGS ONLY (heuristic): Calculated from conservative per-request and resource-type averages for blocked ads, blocked prefetch/autoplay/trackers, cache hits, and HTTP compression. See `measured` for exact observed HTTP counts, bytes, and Chromium process memory.';

const MEDIA_AUTOPLAY_GUARD_SCRIPT = `(() => {
  try {
    if (window.__aiBrowserDataSaverApplied) return;
    window.__aiBrowserDataSaverApplied = true;
    let userInteracted = false;
    const markInteracted = () => { userInteracted = true; };
    window.addEventListener('pointerdown', markInteracted, { capture: true, passive: true });
    window.addEventListener('keydown', markInteracted, { capture: true, passive: true });

    const enforceMedia = (el) => {
      if (!el || typeof el.pause !== 'function') return;
      if (el.dataset && el.dataset.userAllowed === '1') return;
      if (el.hasAttribute('autoplay') || el.autoplay) {
        el.autoplay = false;
        el.removeAttribute('autoplay');
        if (!userInteracted) {
          el.preload = 'none';
          try { el.pause(); } catch {}
        }
      } else if (!el.getAttribute('preload')) {
        el.preload = 'none';
      }
      if (!el.dataset.dsBound) {
        el.dataset.dsBound = '1';
        el.addEventListener('click', () => {
          el.dataset.userAllowed = '1';
          userInteracted = true;
        }, { passive: true });
      }
    };

    const enforceImg = (img) => {
      if (!img || img.getAttribute('loading')) return;
      img.setAttribute('loading', 'lazy');
    };

    const scan = (root) => {
      if (!root || !root.querySelectorAll) return;
      root.querySelectorAll('video, audio').forEach(enforceMedia);
      root.querySelectorAll('img').forEach(enforceImg);
    };

    scan(document);

    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node && node.nodeType === 1) {
            const tag = node.tagName;
            if (tag === 'VIDEO' || tag === 'AUDIO') enforceMedia(node);
            else if (tag === 'IMG') enforceImg(node);
            else scan(node);
          }
        }
      }
    });
    if (document.documentElement) {
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
  } catch {}
})();`;

function defaultConfigForEnabled(enabled: boolean): DataSaverConfig {
  return {
    enabled,
    sendSaveDataHeader: true,
    blockPrefetch: true,
    blockAutoplayMedia: true,
    blockThirdPartyTrackers: true,
    deferOffscreenImages: true,
  };
}

function getHeaderCaseInsensitive(
  headers: Record<string, string | string[]> | undefined,
  targetName: string,
): string | undefined {
  if (!headers) return undefined;
  const lower = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v.join(', ') : v;
    }
  }
  return undefined;
}

function deleteHeaderCaseInsensitive(
  headers: Record<string, string | string[]>,
  targetName: string,
): void {
  const lower = targetName.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) {
      delete headers[key];
    }
  }
}

function isPrefetchHeader(
  headers: Record<string, string | string[]> | undefined,
): boolean {
  const purpose = (
    getHeaderCaseInsensitive(headers, 'purpose') ||
    getHeaderCaseInsensitive(headers, 'sec-purpose') ||
    getHeaderCaseInsensitive(headers, 'x-purpose') ||
    getHeaderCaseInsensitive(headers, 'moz-purpose') ||
    ''
  ).toLowerCase();
  return purpose.includes('prefetch') || purpose.includes('prerender');
}

function extractHostname(rawUrl: string | undefined): string {
  if (!rawUrl) return '';
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function hostMatchesDomain(hostname: string, domain: string): boolean {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

function isKnownTrackerHost(hostname: string): boolean {
  return KNOWN_THIRD_PARTY_TRACKER_HOSTS.some((domain) =>
    hostMatchesDomain(hostname, domain),
  );
}

/**
 * Manages per-profile Data Saver configuration, request/header hooks on
 * SessionRequestPipeline, lightweight autoplay-blocking DOM injection, and
 * separated measured vs. estimated savings telemetry.
 */
export class DataSaverManager
  implements OptionalDataSaverService, DataSaverSessionHook
{
  private readonly filePath: string;
  private readonly profileManager: ProfileManager;
  private readonly sessionPipeline: SessionRequestPipeline;
  private readonly attachedWebContents = new WeakSet<WebContents>();
  private readonly runtimeStats = new Map<string, ProfileSaverRuntimeStats>();
  private store: DataSaverStoreData;

  constructor(options: DataSaverManagerOptions) {
    this.profileManager = options.profileManager;
    this.sessionPipeline = options.sessionPipeline;
    fs.mkdirSync(options.userDataDir, { recursive: true });
    this.filePath = path.join(options.userDataDir, 'datasaver.json');
    this.store = this.loadStore();
    this.sessionPipeline.registerDataSaverHook(this);
  }

  private loadStore(): DataSaverStoreData {
    if (fs.existsSync(this.filePath)) {
      try {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        const parsed = JSON.parse(raw) as Partial<DataSaverStoreData>;
        if (parsed && parsed.profiles && typeof parsed.profiles === 'object') {
          const normalized: Record<string, DataSaverConfig> = {};
          for (const [profileId, cfg] of Object.entries(parsed.profiles)) {
            if (cfg && typeof cfg === 'object') {
              normalized[profileId] = this.normalizeConfig(cfg);
            }
          }
          return { profiles: normalized };
        }
      } catch {
        // Re-initialize store if corrupt
      }
    }
    return { profiles: {} };
  }

  private normalizeConfig(
    raw: Partial<DataSaverConfig>,
    fallbackEnabled = false,
  ): DataSaverConfig {
    return {
      enabled:
        typeof raw.enabled === 'boolean' ? raw.enabled : fallbackEnabled,
      sendSaveDataHeader:
        typeof raw.sendSaveDataHeader === 'boolean'
          ? raw.sendSaveDataHeader
          : true,
      blockPrefetch:
        typeof raw.blockPrefetch === 'boolean' ? raw.blockPrefetch : true,
      blockAutoplayMedia:
        typeof raw.blockAutoplayMedia === 'boolean'
          ? raw.blockAutoplayMedia
          : true,
      blockThirdPartyTrackers:
        typeof raw.blockThirdPartyTrackers === 'boolean'
          ? raw.blockThirdPartyTrackers
          : true,
      deferOffscreenImages:
        typeof raw.deferOffscreenImages === 'boolean'
          ? raw.deferOffscreenImages
          : true,
    };
  }

  private persist(): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.store, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }

  private getRuntimeStats(profileId: string): ProfileSaverRuntimeStats {
    let stats = this.runtimeStats.get(profileId);
    if (!stats) {
      stats = {
        blockedByTypeEstimatedBytes: 0,
        compressedBytesReceived: 0,
      };
      this.runtimeStats.set(profileId, stats);
    }
    return stats;
  }

  private recordSaverBlock(profileId: string, estimatedBytes: number): void {
    const stats = this.getRuntimeStats(profileId);
    stats.blockedByTypeEstimatedBytes += estimatedBytes;
  }

  getConfig(profileId: string): DataSaverConfig {
    const existing = this.store.profiles[profileId];
    if (existing) {
      return { ...existing };
    }
    const profile = this.profileManager.getProfile(profileId);
    const initial = defaultConfigForEnabled(Boolean(profile?.dataSaverEnabled));
    this.store.profiles[profileId] = initial;
    this.persist();
    return { ...initial };
  }

  isEnabledForProfile(profileId: string): boolean {
    const existing = this.store.profiles[profileId];
    if (existing) {
      return existing.enabled;
    }
    const profile = this.profileManager.getProfile(profileId);
    return Boolean(profile?.dataSaverEnabled);
  }

  configure(
    profileId: string,
    cfg: DataSaverConfigureRequest,
  ): DataSaverStatusResponse {
    const current = this.getConfig(profileId);
    const next: DataSaverConfig = {
      enabled: typeof cfg.enabled === 'boolean' ? cfg.enabled : current.enabled,
      sendSaveDataHeader:
        typeof cfg.sendSaveDataHeader === 'boolean'
          ? cfg.sendSaveDataHeader
          : current.sendSaveDataHeader,
      blockPrefetch:
        typeof cfg.blockPrefetch === 'boolean'
          ? cfg.blockPrefetch
          : current.blockPrefetch,
      blockAutoplayMedia:
        typeof cfg.blockAutoplayMedia === 'boolean'
          ? cfg.blockAutoplayMedia
          : current.blockAutoplayMedia,
      blockThirdPartyTrackers:
        typeof cfg.blockThirdPartyTrackers === 'boolean'
          ? cfg.blockThirdPartyTrackers
          : current.blockThirdPartyTrackers,
      deferOffscreenImages:
        typeof cfg.deferOffscreenImages === 'boolean'
          ? cfg.deferOffscreenImages
          : current.deferOffscreenImages,
    };

    this.store.profiles[profileId] = next;
    this.persist();

    if (typeof cfg.enabled === 'boolean') {
      this.profileManager.updateProfile(profileId, {
        dataSaverEnabled: next.enabled,
      });
    }

    return this.getStatus(profileId);
  }

  reset(profileId: string): void {
    this.sessionPipeline.resetTelemetry(profileId);
    this.runtimeStats.delete(profileId);
  }

  shouldBlockRequest(
    ctx: DataSaverRequestContext,
  ): boolean | { cancel: boolean; reason?: string } {
    if (!this.isEnabledForProfile(ctx.profileId)) {
      return false;
    }

    const config = this.getConfig(ctx.profileId);
    const rType = (ctx.resourceType || '').toLowerCase();

    // 1. Block prefetch / speculative prerender requests
    if (config.blockPrefetch) {
      if (
        rType === 'prefetch' ||
        rType === 'speculative' ||
        isPrefetchHeader(ctx.requestHeaders)
      ) {
        this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_PREFETCH);
        return { cancel: true, reason: 'datasaver:prefetch' };
      }

      if (
        rType !== 'mainframe' &&
        rType !== 'main_frame' &&
        PREFETCH_URL_PATTERNS.some((pattern) => pattern.test(ctx.url))
      ) {
        this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_PREFETCH);
        return { cancel: true, reason: 'datasaver:prefetch_pattern' };
      }
    }

    // 2. Block unrequested autoplay / background media transfers
    if (config.blockAutoplayMedia && rType === 'media') {
      this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_MEDIA);
      return { cancel: true, reason: 'datasaver:autoplay_media' };
    }

    // 3. Block third-party trackers & analytics pings
    if (config.blockThirdPartyTrackers) {
      if (rType === 'ping') {
        this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_TRACKER);
        return { cancel: true, reason: 'datasaver:tracker_ping' };
      }

      const targetHost = extractHostname(ctx.url);
      const sourceHost = extractHostname(
        getHeaderCaseInsensitive(ctx.requestHeaders, 'referer') ||
          getHeaderCaseInsensitive(ctx.requestHeaders, 'origin'),
      );

      if (
        targetHost &&
        isKnownTrackerHost(targetHost) &&
        (!sourceHost || sourceHost !== targetHost)
      ) {
        this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_TRACKER);
        return { cancel: true, reason: 'datasaver:third_party_tracker' };
      }

      if (
        targetHost &&
        sourceHost &&
        sourceHost !== targetHost &&
        TRACKER_PATH_PATTERNS.some((pattern) => pattern.test(ctx.url))
      ) {
        this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_TRACKER);
        return { cancel: true, reason: 'datasaver:third_party_tracker_path' };
      }
    }

    return false;
  }

  modifyRequestHeaders(ctx: {
    url: string;
    method: string;
    resourceType: string;
    profileId: string;
    requestHeaders: Record<string, string | string[]>;
  }): {
    cancel?: boolean;
    requestHeaders: Record<string, string | string[]>;
    saveDataSent?: boolean;
  } {
    if (!this.isEnabledForProfile(ctx.profileId)) {
      return {
        requestHeaders: ctx.requestHeaders,
        saveDataSent: false,
      };
    }

    const config = this.getConfig(ctx.profileId);
    const nextHeaders: Record<string, string | string[]> = {
      ...ctx.requestHeaders,
    };

    if (config.blockPrefetch && isPrefetchHeader(nextHeaders)) {
      this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_PREFETCH);
      return {
        cancel: true,
        requestHeaders: nextHeaders,
        saveDataSent: false,
      };
    }

    if (config.blockThirdPartyTrackers) {
      const targetHost = extractHostname(ctx.url);
      const sourceHost = extractHostname(
        getHeaderCaseInsensitive(nextHeaders, 'referer') ||
          getHeaderCaseInsensitive(nextHeaders, 'origin'),
      );
      if (
        targetHost &&
        sourceHost &&
        sourceHost !== targetHost &&
        (isKnownTrackerHost(targetHost) ||
          TRACKER_PATH_PATTERNS.some((pattern) => pattern.test(ctx.url)))
      ) {
        this.recordSaverBlock(ctx.profileId, ESTIMATED_BYTES_PER_TRACKER);
        return {
          cancel: true,
          requestHeaders: nextHeaders,
          saveDataSent: false,
        };
      }
    }

    let saveDataSent = false;
    if (config.sendSaveDataHeader) {
      deleteHeaderCaseInsensitive(nextHeaders, 'save-data');
      nextHeaders['Save-Data'] = 'on';
      saveDataSent = true;
    }

    // Ensure standard HTTP compression without stripping caching headers (ETag/If-None-Match/Cache-Control)
    const existingAcceptEncoding = getHeaderCaseInsensitive(
      nextHeaders,
      'accept-encoding',
    );
    if (!existingAcceptEncoding) {
      nextHeaders['Accept-Encoding'] = 'gzip, deflate, br';
    } else {
      const tokens = existingAcceptEncoding
        .split(',')
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean);
      const additions: string[] = [];
      for (const reqEnc of ['gzip', 'deflate', 'br']) {
        if (!tokens.some((t) => t === reqEnc || t.startsWith(`${reqEnc};`))) {
          additions.push(reqEnc);
        }
      }
      if (additions.length > 0) {
        deleteHeaderCaseInsensitive(nextHeaders, 'accept-encoding');
        nextHeaders['Accept-Encoding'] = [
          existingAcceptEncoding.trim(),
          ...additions,
        ].join(', ');
      }
    }

    return {
      requestHeaders: nextHeaders,
      saveDataSent,
    };
  }

  onCompleted(ctx: {
    profileId: string;
    url: string;
    resourceType: string;
    fromCache: boolean;
    statusCode: number;
    bytesReceived: number;
    compressed: boolean;
  }): void {
    if (
      ctx.compressed &&
      !ctx.fromCache &&
      ctx.statusCode !== 304 &&
      ctx.bytesReceived > 0
    ) {
      const stats = this.getRuntimeStats(ctx.profileId);
      stats.compressedBytesReceived += ctx.bytesReceived;
    }
  }

  /**
   * Attaches a lightweight DOM/CSS script on `did-finish-load` to pause
   * `<video autoplay>` / `<audio autoplay>` and set `preload="none"` when
   * `blockAutoplayMedia` is enabled.
   */
  applyToWebContents(profileId: string, wc: WebContents): void {
    if (!wc || typeof wc.on !== 'function') return;
    if (this.attachedWebContents.has(wc)) return;
    this.attachedWebContents.add(wc);

    wc.on('did-finish-load', () => {
      if (wc.isDestroyed()) return;
      if (!this.isEnabledForProfile(profileId)) return;
      const config = this.getConfig(profileId);
      if (!config.blockAutoplayMedia && !config.deferOffscreenImages) return;
      void wc.executeJavaScript(MEDIA_AUTOPLAY_GUARD_SCRIPT, true).catch(() => undefined);
    });
  }

  /**
   * Returns measured Chromium process memory metrics via `app.getAppMetrics()`
   * (with a Node `process.memoryUsage()` fallback when run outside Electron).
   */
  getProcessMemorySummary(): ProcessMemorySummary {
    const measuredAt = new Date().toISOString();
    let electronApp: App | undefined;
    try {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const mod = require('electron') as { app?: App } | string;
      if (mod && typeof mod === 'object' && mod.app) {
        electronApp = mod.app;
      }
    } catch {
      // Running outside Electron runtime
    }

    if (electronApp && typeof electronApp.getAppMetrics === 'function') {
      const metrics = electronApp.getAppMetrics();
      const processes: ProcessMemoryEntry[] = metrics.map((m) => ({
        pid: m.pid,
        type: m.type,
        name: m.name || m.serviceName,
        workingSetSizeKB: m.memory.workingSetSize,
        peakWorkingSetSizeKB: m.memory.peakWorkingSetSize,
        privateBytesKB: m.memory.privateBytes,
      }));
      const totalWorkingSetKB = processes.reduce(
        (sum, p) => sum + p.workingSetSizeKB,
        0,
      );
      const totalPrivateBytesKB = processes.reduce(
        (sum, p) => sum + (p.privateBytesKB ?? 0),
        0,
      );
      return {
        measuredAt,
        processCount: processes.length,
        totalWorkingSetKB,
        totalPrivateBytesKB,
        totalWorkingSetMB: Number((totalWorkingSetKB / 1024).toFixed(2)),
        processes,
        source: 'electron_app_metrics',
      };
    }

    const mem = process.memoryUsage();
    const workingSetSizeKB = Math.round(mem.rss / 1024);
    const privateBytesKB = Math.round(mem.heapTotal / 1024);
    return {
      measuredAt,
      processCount: 1,
      totalWorkingSetKB: workingSetSizeKB,
      totalPrivateBytesKB: privateBytesKB,
      totalWorkingSetMB: Number((workingSetSizeKB / 1024).toFixed(2)),
      processes: [
        {
          pid: process.pid,
          type: 'Browser',
          name: 'node',
          workingSetSizeKB,
          peakWorkingSetSizeKB: workingSetSizeKB,
          privateBytesKB,
        },
      ],
      source: 'node_process_memory',
    };
  }

  getMetrics(profileId: string): DataSaverMetricsWithMemory {
    const telemetry = this.sessionPipeline.getTelemetry(profileId);
    const measured = { ...telemetry.measured };
    const runtime = this.getRuntimeStats(profileId);

    const bytesSavedByAdblock =
      measured.requestsBlockedByAdblock * ESTIMATED_BYTES_PER_ADBLOCK;
    const bytesSavedBySaver = Math.max(
      measured.requestsBlockedBySaver * ESTIMATED_BYTES_PER_SAVER_DEFAULT,
      runtime.blockedByTypeEstimatedBytes,
    );
    const bytesSavedByCache =
      measured.requestsCached * ESTIMATED_BYTES_PER_CACHE_HIT;
    const bytesSavedByCompression = Math.max(
      measured.compressedResponses * ESTIMATED_BYTES_PER_COMPRESSED_MIN,
      Math.round(runtime.compressedBytesReceived * 0.65),
    );
    const totalEstimatedBytesSaved =
      bytesSavedByAdblock +
      bytesSavedBySaver +
      bytesSavedByCache +
      bytesSavedByCompression;

    const estimated: DataSaverEstimatedMetrics = {
      bytesSavedByAdblock,
      bytesSavedBySaver,
      bytesSavedByCache,
      bytesSavedByCompression,
      totalEstimatedBytesSaved,
      estimationNote: ESTIMATION_NOTE,
    };

    return {
      enabled: this.isEnabledForProfile(profileId),
      profileId,
      measured,
      estimated,
      byResourceType: telemetry.byResourceType
        ? { ...telemetry.byResourceType }
        : undefined,
      resetAt: telemetry.resetAt,
      processMemory: this.getProcessMemorySummary(),
    };
  }

  getStatus(profileId: string): DataSaverStatusResponse {
    return {
      config: this.getConfig(profileId),
      metrics: this.getMetrics(profileId),
    };
  }
}
