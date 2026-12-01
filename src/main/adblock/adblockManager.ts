import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  ENGINE_VERSION,
  FiltersEngine,
  Request,
  type RequestType,
} from '@ghostery/adblocker';
import type { WebContents } from 'electron';
import { parse as parseTldts } from 'tldts-experimental';
import type { AdblockConfigureRequest } from '../../shared/protocol';
import type { AdblockStatus } from '../../shared/types';
import type { OptionalAdblockService } from '../browserManager';
import type { ProfileManager } from '../profiles';
import type {
  AdblockRequestContext,
  AdblockSessionHook,
  SessionRequestPipeline,
} from '../sessionPipeline';

export const EASYLIST_URL = 'https://easylist.to/easylist/easylist.txt';
export const EASYPRIVACY_URL = 'https://easylist.to/easylist/easyprivacy.txt';
const DEFAULT_LIST_NAME = 'bundled:default-lists.txt';
const DEFAULT_FETCH_TIMEOUT_MS = 10_000;

export interface AdblockManagerOptions {
  userDataDir: string;
  adblockCacheDir: string;
  profileManager: ProfileManager;
  sessionPipeline: SessionRequestPipeline;
  defaultListPath?: string;
  fetchImpl?: typeof fetch;
  listUpdateTimeoutMs?: number;
}

interface ProfileAdblockConfig {
  enabled: boolean;
  allowlistedHosts: string[];
}

interface AdblockStoreData {
  profiles: Record<string, ProfileAdblockConfig>;
}

interface EngineCacheMetadata {
  engineVersion: number;
  hash: string;
  filterLists: string[];
  rulesCount: number;
  updatedAt: string;
  isRemoteUpdate: boolean;
}

function resolveDefaultListPath(explicitPath?: string): string {
  const candidates = [
    explicitPath,
    path.resolve(__dirname, '../../../assets/filters/default-lists.txt'),
    path.resolve(process.cwd(), 'assets/filters/default-lists.txt'),
  ].filter((p): p is string => Boolean(p));

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return candidates[0];
}

function normalizeHost(rawHost: string): string {
  const trimmed = rawHost.trim().toLowerCase();
  if (!trimmed) return '';
  if (trimmed.includes('://')) {
    try {
      return new URL(trimmed).hostname.toLowerCase();
    } catch {
      return '';
    }
  }
  return trimmed.replace(/:\d+$/, '').replace(/\.$/, '');
}

function extractHostname(rawUrl: string | undefined): string {
  if (!rawUrl) return '';
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function isHostAllowlisted(host: string, allowlistedHosts: string[]): boolean {
  if (!host || allowlistedHosts.length === 0) return false;
  const normalized = host.toLowerCase();
  for (const allowed of allowlistedHosts) {
    if (
      normalized === allowed ||
      normalized.endsWith(`.${allowed}`)
    ) {
      return true;
    }
  }
  return false;
}

const VALID_REQUEST_TYPES = new Set<string>([
  'beacon',
  'cspReport',
  'csp_report',
  'cspviolationreport',
  'document',
  'eventsource',
  'fedcm',
  'fetch',
  'font',
  'image',
  'imageset',
  'json',
  'mainFrame',
  'main_frame',
  'manifest',
  'media',
  'object',
  'object_subrequest',
  'other',
  'ping',
  'prefetch',
  'preflight',
  'script',
  'signedexchange',
  'speculative',
  'stylesheet',
  'subFrame',
  'sub_frame',
  'texttrack',
  'webSocket',
  'web_manifest',
  'websocket',
  'xhr',
  'xml_dtd',
  'xmlhttprequest',
  'xslt',
]);

function normalizeRequestType(rawType: string): RequestType {
  if (VALID_REQUEST_TYPES.has(rawType)) {
    return rawType as RequestType;
  }
  const lower = (rawType || '').toLowerCase();
  if (lower === 'main_frame' || lower === 'mainframe') return 'mainFrame';
  if (lower === 'sub_frame' || lower === 'subframe') return 'subFrame';
  if (lower === 'xmlhttprequest') return 'xhr';
  if (lower === 'websocket') return 'webSocket';
  if (lower === 'csp_report' || lower === 'cspreport') return 'cspReport';
  if (VALID_REQUEST_TYPES.has(lower)) {
    return lower as RequestType;
  }
  return 'other';
}

function sha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

/**
 * Manages ad and tracker blocking via `@ghostery/adblocker`'s `FiltersEngine`
 * inside `SessionRequestPipeline` (never bypassing `SessionRequestPipeline`
 * with `enableBlockingInSession`).
 */
export class AdblockManager
  implements OptionalAdblockService, AdblockSessionHook
{
  private readonly storeFilePath: string;
  private readonly cacheDir: string;
  private readonly cacheBinPath: string;
  private readonly cacheMetaPath: string;
  private readonly defaultListPath: string;
  private readonly profileManager: ProfileManager;
  private readonly sessionPipeline: SessionRequestPipeline;
  private readonly fetchImpl: typeof fetch;
  private readonly listUpdateTimeoutMs: number;
  private readonly attachedWebContents = new WeakSet<WebContents>();

  private store: AdblockStoreData;
  private engine: FiltersEngine | null = null;
  private engineReady = false;
  private filterLists: string[] = [];
  private rulesCount = 0;

  private readonly blockedRequestsByProfile = new Map<string, number>();
  private readonly cosmeticInjectionsByProfile = new Map<string, number>();

  constructor(options: AdblockManagerOptions) {
    this.profileManager = options.profileManager;
    this.sessionPipeline = options.sessionPipeline;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.listUpdateTimeoutMs =
      options.listUpdateTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;

    fs.mkdirSync(options.userDataDir, { recursive: true });
    fs.mkdirSync(options.adblockCacheDir, { recursive: true });

    this.storeFilePath = path.join(options.userDataDir, 'adblock.json');
    this.cacheDir = options.adblockCacheDir;
    this.cacheBinPath = path.join(
      this.cacheDir,
      `engine-v${ENGINE_VERSION}.bin`,
    );
    this.cacheMetaPath = path.join(this.cacheDir, 'engine-meta.json');
    this.defaultListPath = resolveDefaultListPath(options.defaultListPath);

    this.store = this.loadStore();
    this.initEngineSync();
    this.sessionPipeline.registerAdblockHook(this);
  }

  private loadStore(): AdblockStoreData {
    if (fs.existsSync(this.storeFilePath)) {
      try {
        const raw = fs.readFileSync(this.storeFilePath, 'utf8');
        const parsed = JSON.parse(raw) as Partial<AdblockStoreData>;
        if (parsed && parsed.profiles && typeof parsed.profiles === 'object') {
          const profiles: Record<string, ProfileAdblockConfig> = {};
          for (const [pid, cfg] of Object.entries(parsed.profiles)) {
            if (cfg && typeof cfg === 'object') {
              const hosts = Array.isArray(cfg.allowlistedHosts)
                ? Array.from(
                    new Set(
                      cfg.allowlistedHosts
                        .map((h) => normalizeHost(String(h)))
                        .filter(Boolean),
                    ),
                  )
                : [];
              profiles[pid] = {
                enabled: typeof cfg.enabled === 'boolean' ? cfg.enabled : true,
                allowlistedHosts: hosts,
              };
            }
          }
          return { profiles };
        }
      } catch {
        // Re-initialize store if corrupt
      }
    }
    return { profiles: {} };
  }

  private persistStore(): void {
    const dir = path.dirname(this.storeFilePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.storeFilePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.store, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.storeFilePath);
  }

  private getProfileEntry(profileId: string): ProfileAdblockConfig {
    const existing = this.store.profiles[profileId];
    if (existing) {
      return existing;
    }
    const profile = this.profileManager.getProfile(profileId);
    const created: ProfileAdblockConfig = {
      enabled: profile?.adblockEnabled ?? true,
      allowlistedHosts: [],
    };
    this.store.profiles[profileId] = created;
    this.persistStore();
    return created;
  }

  private readBundledListText(): string {
    if (fs.existsSync(this.defaultListPath)) {
      return fs.readFileSync(this.defaultListPath, 'utf8');
    }
    return [
      '||doubleclick.net^',
      '||googlesyndication.com^',
      '||adservice.google.com^',
      '||google-analytics.com^',
      '||127.0.0.1^*/ads/banner-ad.js',
      '||localhost^*/ads/banner-ad.js',
      '/ads/doubleclick-pixel.png',
      '/ads/tracker.js',
    ].join('\n');
  }

  private countEngineRules(engine: FiltersEngine): number {
    const { networkFilters, cosmeticFilters } = engine.getFilters();
    return networkFilters.length + cosmeticFilters.length;
  }

  private saveEngineCache(
    engine: FiltersEngine,
    hash: string,
    filterLists: string[],
    isRemoteUpdate: boolean,
  ): void {
    try {
      fs.mkdirSync(this.cacheDir, { recursive: true });
      const serialized = engine.serialize();
      const binTmp = `${this.cacheBinPath}.${process.pid}.tmp`;
      fs.writeFileSync(binTmp, serialized);
      fs.renameSync(binTmp, this.cacheBinPath);

      const meta: EngineCacheMetadata = {
        engineVersion: ENGINE_VERSION,
        hash,
        filterLists,
        rulesCount: this.countEngineRules(engine),
        updatedAt: new Date().toISOString(),
        isRemoteUpdate,
      };
      const metaTmp = `${this.cacheMetaPath}.${process.pid}.tmp`;
      fs.writeFileSync(metaTmp, JSON.stringify(meta, null, 2), 'utf8');
      fs.renameSync(metaTmp, this.cacheMetaPath);
    } catch {
      // Cache persistence is best-effort
    }
  }

  private initEngineSync(): void {
    const bundledText = this.readBundledListText();
    const bundledHash = sha256Hex(bundledText);

    if (fs.existsSync(this.cacheBinPath) && fs.existsSync(this.cacheMetaPath)) {
      try {
        const meta = JSON.parse(
          fs.readFileSync(this.cacheMetaPath, 'utf8'),
        ) as Partial<EngineCacheMetadata>;
        const cacheMatches =
          meta.engineVersion === ENGINE_VERSION &&
          (meta.hash === bundledHash || meta.isRemoteUpdate === true);

        if (cacheMatches) {
          const buf = fs.readFileSync(this.cacheBinPath);
          const deserialized = FiltersEngine.deserialize(new Uint8Array(buf));
          this.engine = deserialized;
          this.engineReady = true;
          this.filterLists = Array.isArray(meta.filterLists)
            ? [...meta.filterLists]
            : [DEFAULT_LIST_NAME];
          this.rulesCount =
            typeof meta.rulesCount === 'number'
              ? meta.rulesCount
              : this.countEngineRules(deserialized);
          return;
        }
      } catch {
        // Fall back to parsing bundled list on corrupt/stale cache
      }
    }

    const engine = FiltersEngine.parse(bundledText);
    this.engine = engine;
    this.engineReady = true;
    this.filterLists = [DEFAULT_LIST_NAME];
    this.rulesCount = this.countEngineRules(engine);
    this.saveEngineCache(engine, bundledHash, this.filterLists, false);
  }

  isEnabledForProfile(profileId: string): boolean {
    const existing = this.store.profiles[profileId];
    if (existing) {
      return existing.enabled;
    }
    const profile = this.profileManager.getProfile(profileId);
    return profile?.adblockEnabled ?? true;
  }

  shouldBlockRequest(
    ctx: AdblockRequestContext,
  ): boolean | { cancel: boolean; redirectURL?: string } {
    if (!this.engineReady || !this.engine) {
      return false;
    }
    if (!this.isEnabledForProfile(ctx.profileId)) {
      return false;
    }

    const entry = this.getProfileEntry(ctx.profileId);
    const sourceHost = extractHostname(ctx.sourceUrl);
    if (sourceHost && isHostAllowlisted(sourceHost, entry.allowlistedHosts)) {
      return false;
    }

    const normalizedType = normalizeRequestType(ctx.resourceType);
    if (!sourceHost && normalizedType === 'mainFrame') {
      const targetHost = extractHostname(ctx.url);
      if (targetHost && isHostAllowlisted(targetHost, entry.allowlistedHosts)) {
        return false;
      }
    }

    const request = Request.fromRawDetails({
      url: ctx.url,
      sourceUrl: ctx.sourceUrl || '',
      type: normalizedType,
    });
    const result = this.engine.match(request);

    if (result.redirect?.dataUrl) {
      this.blockedRequestsByProfile.set(
        ctx.profileId,
        (this.blockedRequestsByProfile.get(ctx.profileId) ?? 0) + 1,
      );
      return { cancel: false, redirectURL: result.redirect.dataUrl };
    }

    if (result.match) {
      this.blockedRequestsByProfile.set(
        ctx.profileId,
        (this.blockedRequestsByProfile.get(ctx.profileId) ?? 0) + 1,
      );
      return true;
    }

    return false;
  }

  attachToWebContents(profileId: string, wc: WebContents): void {
    if (!wc || typeof wc.on !== 'function') return;
    if (this.attachedWebContents.has(wc)) return;
    this.attachedWebContents.add(wc);

    wc.on('did-finish-load', () => {
      if (wc.isDestroyed()) return;
      if (!this.engineReady || !this.engine) return;
      if (!this.isEnabledForProfile(profileId)) return;

      const rawUrl = wc.getURL();
      if (!/^https?:/i.test(rawUrl)) return;

      const entry = this.getProfileEntry(profileId);
      const hostname = extractHostname(rawUrl);
      if (!hostname || isHostAllowlisted(hostname, entry.allowlistedHosts)) {
        return;
      }

      const parsed = parseTldts(rawUrl, {
        extractHostname: true,
        validateHostname: false,
      });
      const domain = parsed.domain || hostname;

      try {
        const cosmetics = this.engine.getCosmeticsFilters({
          url: rawUrl,
          hostname,
          domain,
          getBaseRules: true,
          getInjectionRules: false,
          getExtendedRules: false,
          getRulesFromDOM: false,
          getRulesFromHostname: true,
        });
        if (cosmetics.styles && cosmetics.styles.trim().length > 0) {
          this.cosmeticInjectionsByProfile.set(
            profileId,
            (this.cosmeticInjectionsByProfile.get(profileId) ?? 0) + 1,
          );
          void wc.insertCSS(cosmetics.styles).catch(() => undefined);
        }
      } catch {
        // Ignore cosmetic evaluation errors on unusual URLs
      }
    });
  }

  configure(
    profileId: string,
    cfg: AdblockConfigureRequest,
  ): AdblockStatus {
    const entry = this.getProfileEntry(profileId);

    if (typeof cfg.enabled === 'boolean') {
      entry.enabled = cfg.enabled;
      this.profileManager.updateProfile(profileId, {
        adblockEnabled: cfg.enabled,
      });
    }

    if (typeof cfg.allowlistHost === 'string') {
      const normalized = normalizeHost(cfg.allowlistHost);
      if (normalized && !entry.allowlistedHosts.includes(normalized)) {
        entry.allowlistedHosts.push(normalized);
      }
    }

    if (typeof cfg.removeAllowlistHost === 'string') {
      const normalized = normalizeHost(cfg.removeAllowlistHost);
      if (normalized) {
        entry.allowlistedHosts = entry.allowlistedHosts.filter(
          (h) => h !== normalized,
        );
      }
    }

    this.store.profiles[profileId] = entry;
    this.persistStore();
    return this.getStatus(profileId);
  }

  private async fetchFilterListWithTimeout(
    url: string,
    timeoutMs: number,
  ): Promise<string | null> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await this.fetchImpl(url, {
        signal: controller.signal,
        headers: {
          'user-agent': 'AI-Chromium-Browser-Adblock/1.0',
        },
      });
      if (!response.ok) {
        return null;
      }
      const text = await response.text();
      if (!text || text.trim().length === 0) {
        return null;
      }
      return text;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  async updateLists(): Promise<AdblockStatus> {
    const bundledText = this.readBundledListText();
    const remoteSources = [
      { label: 'EasyList', url: EASYLIST_URL },
      { label: 'EasyPrivacy', url: EASYPRIVACY_URL },
    ];

    const results = await Promise.allSettled(
      remoteSources.map((src) =>
        this.fetchFilterListWithTimeout(src.url, this.listUpdateTimeoutMs),
      ),
    );

    const listChunks: string[] = [bundledText];
    const activeNames: string[] = [DEFAULT_LIST_NAME];
    let hasRemoteSuccess = false;

    results.forEach((res, idx) => {
      if (res.status === 'fulfilled' && res.value) {
        listChunks.push(res.value);
        activeNames.push(remoteSources[idx].label);
        hasRemoteSuccess = true;
      }
    });

    const mergedText = listChunks.join('\n');
    const engine = FiltersEngine.parse(mergedText);
    this.engine = engine;
    this.engineReady = true;
    this.filterLists = activeNames;
    this.rulesCount = this.countEngineRules(engine);

    this.saveEngineCache(
      engine,
      sha256Hex(mergedText),
      this.filterLists,
      hasRemoteSuccess,
    );

    const activeProfileId =
      this.profileManager.getActiveProfile()?.id ?? 'prof_personal';
    return this.getStatus(activeProfileId);
  }

  getStatus(profileId: string): AdblockStatus {
    const entry = this.getProfileEntry(profileId);
    const pipelineBlocked =
      this.sessionPipeline.getTelemetry(profileId).measured
        .requestsBlockedByAdblock;
    const localBlocked = this.blockedRequestsByProfile.get(profileId) ?? 0;

    return {
      enabled: entry.enabled,
      engineReady: this.engineReady,
      filterLists: [...this.filterLists],
      rulesCount: this.rulesCount,
      blockedRequests: Math.max(pipelineBlocked, localBlocked),
      cosmeticInjections: this.cosmeticInjectionsByProfile.get(profileId) ?? 0,
      allowlistedHosts: [...entry.allowlistedHosts],
    };
  }
}
