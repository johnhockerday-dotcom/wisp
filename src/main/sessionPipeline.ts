import type { Session } from 'electron';
import type {
  DataSaverMetrics,
  DataSaverResourceTypeStats,
} from '../shared/types';
import type { ProfileManager } from './profiles';

export interface VpnRequestContext {
  url: string;
  method: string;
  resourceType: string;
  profileId: string;
  referrer: string;
}

export interface VpnSessionHook {
  shouldBlockRequest(
    ctx: VpnRequestContext,
  ): boolean | { cancel: boolean; reason?: string };
}

export interface AdblockRequestContext {
  url: string;
  sourceUrl: string;
  resourceType: string;
  profileId: string;
}

export interface AdblockSessionHook {
  shouldBlockRequest(
    ctx: AdblockRequestContext,
  ): boolean | { cancel: boolean; redirectURL?: string };
}

export interface DataSaverRequestContext {
  url: string;
  method: string;
  resourceType: string;
  profileId: string;
  requestHeaders?: Record<string, string | string[]>;
}

export interface DataSaverSessionHook {
  isEnabledForProfile(profileId: string): boolean;
  shouldBlockRequest?(
    ctx: DataSaverRequestContext,
  ): boolean | { cancel: boolean; reason?: string };
  modifyRequestHeaders?(ctx: {
    url: string;
    method: string;
    resourceType: string;
    profileId: string;
    requestHeaders: Record<string, string | string[]>;
  }): {
    cancel?: boolean;
    requestHeaders: Record<string, string | string[]>;
    saveDataSent?: boolean;
  };
  onCompleted?(ctx: {
    profileId: string;
    url: string;
    resourceType: string;
    fromCache: boolean;
    statusCode: number;
    bytesReceived: number;
    compressed: boolean;
  }): void;
}

interface ProfileTelemetryState {
  resetAt: string;
  requestsTotal: number;
  requestsCached: number;
  requestsBlockedByAdblock: number;
  requestsBlockedBySaver: number;
  bytesReceived: number;
  bytesSent: number;
  compressedResponses: number;
  saveDataHeaderSentCount: number;
  byResourceType: Record<string, DataSaverResourceTypeStats>;
}

interface PendingRequestMeta {
  profileId: string;
  resourceType: string;
  uploadBytes: number;
}

const NETWORK_PROTOCOLS = new Set(['http:', 'https:', 'ws:', 'wss:', 'ftp:']);

function isNetworkUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    return NETWORK_PROTOCOLS.has(u.protocol);
  } catch {
    return false;
  }
}

function getHeaderCaseInsensitive(
  headers: Record<string, string | string[]> | undefined,
  targetName: string,
): string | undefined {
  if (!headers) return undefined;
  const lowerTarget = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lowerTarget) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

function isPrefetchHeaderPresent(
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

function createEmptyTelemetry(): ProfileTelemetryState {
  return {
    resetAt: new Date().toISOString(),
    requestsTotal: 0,
    requestsCached: 0,
    requestsBlockedByAdblock: 0,
    requestsBlockedBySaver: 0,
    bytesReceived: 0,
    bytesSent: 0,
    compressedResponses: 0,
    saveDataHeaderSentCount: 0,
    byResourceType: {},
  };
}

export class SessionRequestPipeline {
  private readonly attachedSessions = new Map<string, Session>();
  private readonly telemetryByProfile = new Map<string, ProfileTelemetryState>();
  private readonly pendingRequests = new Map<number, PendingRequestMeta>();
  private readonly profileManager?: ProfileManager;

  private vpnHook: VpnSessionHook | null = null;
  private adblockHook: AdblockSessionHook | null = null;
  private dataSaverHook: DataSaverSessionHook | null = null;

  constructor(profileManager?: ProfileManager) {
    this.profileManager = profileManager;
  }

  registerVpnHook(hook: VpnSessionHook | null): void {
    this.vpnHook = hook;
  }

  registerAdblockHook(hook: AdblockSessionHook | null): void {
    this.adblockHook = hook;
  }

  registerDataSaverHook(hook: DataSaverSessionHook | null): void {
    this.dataSaverHook = hook;
  }

  private getOrCreateTelemetry(profileId: string): ProfileTelemetryState {
    let state = this.telemetryByProfile.get(profileId);
    if (!state) {
      state = createEmptyTelemetry();
      this.telemetryByProfile.set(profileId, state);
    }
    return state;
  }

  private getOrCreateResourceStats(
    state: ProfileTelemetryState,
    resourceType: string,
  ): DataSaverResourceTypeStats {
    let bucket = state.byResourceType[resourceType];
    if (!bucket) {
      bucket = { requests: 0, bytesReceived: 0, blocked: 0 };
      state.byResourceType[resourceType] = bucket;
    }
    return bucket;
  }

  private isDataSaverEnabled(profileId: string): boolean {
    if (this.dataSaverHook) {
      return this.dataSaverHook.isEnabledForProfile(profileId);
    }
    const profile = this.profileManager?.getProfile(profileId);
    return Boolean(profile?.dataSaverEnabled);
  }

  attachToSession(profileId: string, ses: Session): void {
    if (this.attachedSessions.has(profileId)) {
      return;
    }
    this.attachedSessions.set(profileId, ses);
    this.getOrCreateTelemetry(profileId);

    const filter = { urls: ['*://*/*'] };

    // 1. Unified onBeforeRequest: VPN Kill-Switch -> AdBlock -> Data Saver
    ses.webRequest.onBeforeRequest(filter, (details, callback) => {
      if (!isNetworkUrl(details.url)) {
        callback({});
        return;
      }

      const state = this.getOrCreateTelemetry(profileId);
      const resourceBucket = this.getOrCreateResourceStats(
        state,
        details.resourceType,
      );

      let uploadBytes = 0;
      if (Array.isArray(details.uploadData)) {
        for (const chunk of details.uploadData) {
          if (chunk.bytes) {
            uploadBytes += chunk.bytes.byteLength;
          }
        }
      }

      this.pendingRequests.set(details.id, {
        profileId,
        resourceType: details.resourceType,
        uploadBytes,
      });

      // Step 1: VPN Kill-Switch check
      if (this.vpnHook) {
        const vpnDecision = this.vpnHook.shouldBlockRequest({
          url: details.url,
          method: details.method,
          resourceType: details.resourceType,
          profileId,
          referrer: details.referrer,
        });
        const shouldCancel =
          typeof vpnDecision === 'boolean' ? vpnDecision : vpnDecision.cancel;
        if (shouldCancel) {
          this.pendingRequests.delete(details.id);
          resourceBucket.blocked += 1;
          callback({ cancel: true });
          return;
        }
      }

      // Step 2: AdBlock check
      if (this.adblockHook) {
        const adDecision = this.adblockHook.shouldBlockRequest({
          url: details.url,
          sourceUrl: details.referrer || details.initiatorOrigin || '',
          resourceType: details.resourceType,
          profileId,
        });
        if (typeof adDecision === 'boolean') {
          if (adDecision) {
            this.pendingRequests.delete(details.id);
            state.requestsBlockedByAdblock += 1;
            resourceBucket.blocked += 1;
            callback({ cancel: true });
            return;
          }
        } else if (adDecision.cancel) {
          this.pendingRequests.delete(details.id);
          state.requestsBlockedByAdblock += 1;
          resourceBucket.blocked += 1;
          callback({ cancel: true });
          return;
        } else if (adDecision.redirectURL) {
          state.requestsBlockedByAdblock += 1;
          resourceBucket.blocked += 1;
          callback({ redirectURL: adDecision.redirectURL });
          return;
        }
      }

      // Step 3: Data Saver request blocking (prefetch / heavy optional payloads)
      if (this.isDataSaverEnabled(profileId)) {
        if (this.dataSaverHook?.shouldBlockRequest) {
          const saverDecision = this.dataSaverHook.shouldBlockRequest({
            url: details.url,
            method: details.method,
            resourceType: details.resourceType,
            profileId,
          });
          const shouldCancel =
            typeof saverDecision === 'boolean'
              ? saverDecision
              : saverDecision.cancel;
          if (shouldCancel) {
            this.pendingRequests.delete(details.id);
            state.requestsBlockedBySaver += 1;
            resourceBucket.blocked += 1;
            callback({ cancel: true });
            return;
          }
        }
      }

      callback({});
    });

    // 2. Unified onBeforeSendHeaders: Data Saver headers + prefetch check + bytesSent
    ses.webRequest.onBeforeSendHeaders(filter, (details, callback) => {
      if (!isNetworkUrl(details.url)) {
        callback({});
        return;
      }

      const state = this.getOrCreateTelemetry(profileId);
      const resourceBucket = this.getOrCreateResourceStats(
        state,
        details.resourceType,
      );
      let requestHeaders: Record<string, string | string[]> = {
        ...(details.requestHeaders || {}),
      };

      if (this.isDataSaverEnabled(profileId)) {
        if (isPrefetchHeaderPresent(requestHeaders)) {
          this.pendingRequests.delete(details.id);
          state.requestsBlockedBySaver += 1;
          resourceBucket.blocked += 1;
          callback({ cancel: true });
          return;
        }

        if (this.dataSaverHook?.modifyRequestHeaders) {
          const mod = this.dataSaverHook.modifyRequestHeaders({
            url: details.url,
            method: details.method,
            resourceType: details.resourceType,
            profileId,
            requestHeaders,
          });
          if (mod.cancel) {
            this.pendingRequests.delete(details.id);
            state.requestsBlockedBySaver += 1;
            resourceBucket.blocked += 1;
            callback({ cancel: true });
            return;
          }
          requestHeaders = mod.requestHeaders;
          if (mod.saveDataSent) {
            state.saveDataHeaderSentCount += 1;
          }
        } else {
          requestHeaders['Save-Data'] = 'on';
          if (!getHeaderCaseInsensitive(requestHeaders, 'accept-encoding')) {
            requestHeaders['Accept-Encoding'] = 'br, gzip, deflate';
          }
          state.saveDataHeaderSentCount += 1;
        }
      }

      let headerBytes = 0;
      for (const [k, v] of Object.entries(requestHeaders)) {
        const val = Array.isArray(v) ? v.join(', ') : v;
        headerBytes += k.length + val.length + 4;
      }
      const meta = this.pendingRequests.get(details.id);
      state.bytesSent += headerBytes + (meta?.uploadBytes ?? 0);

      callback({ requestHeaders });
    });

    // 3. Unified onHeadersReceived
    ses.webRequest.onHeadersReceived(filter, (_details, callback) => {
      callback({});
    });

    // 4. Unified onCompleted: per-profile telemetry
    ses.webRequest.onCompleted(filter, (details) => {
      if (!isNetworkUrl(details.url)) {
        return;
      }

      this.pendingRequests.delete(details.id);
      const state = this.getOrCreateTelemetry(profileId);
      const resourceBucket = this.getOrCreateResourceStats(
        state,
        details.resourceType,
      );

      state.requestsTotal += 1;
      resourceBucket.requests += 1;

      if (details.fromCache) {
        state.requestsCached += 1;
      }

      const contentEncoding = (
        getHeaderCaseInsensitive(details.responseHeaders, 'content-encoding') || ''
      ).toLowerCase();
      const compressed =
        contentEncoding.includes('br') ||
        contentEncoding.includes('gzip') ||
        contentEncoding.includes('deflate') ||
        contentEncoding.includes('zstd');
      if (compressed && !details.fromCache && details.statusCode !== 304) {
        state.compressedResponses += 1;
      }

      let bytesReceived = 0;
      const contentLengthRaw = getHeaderCaseInsensitive(
        details.responseHeaders,
        'content-length',
      );
      if (contentLengthRaw && details.statusCode !== 304 && !details.fromCache) {
        const parsed = Number.parseInt(contentLengthRaw, 10);
        if (Number.isFinite(parsed) && parsed > 0) {
          bytesReceived = parsed;
        }
      }

      state.bytesReceived += bytesReceived;
      resourceBucket.bytesReceived += bytesReceived;

      if (this.dataSaverHook?.onCompleted) {
        this.dataSaverHook.onCompleted({
          profileId,
          url: details.url,
          resourceType: details.resourceType,
          fromCache: details.fromCache,
          statusCode: details.statusCode,
          bytesReceived,
          compressed,
        });
      }
    });

    // 5. Unified onErrorOccurred
    ses.webRequest.onErrorOccurred(filter, (details) => {
      this.pendingRequests.delete(details.id);
    });
  }

  getTelemetry(profileId: string): DataSaverMetrics {
    const state = this.getOrCreateTelemetry(profileId);
    const enabled = this.isDataSaverEnabled(profileId);

    const bytesSavedByAdblock = state.requestsBlockedByAdblock * 18_000;
    const bytesSavedBySaver = state.requestsBlockedBySaver * 45_000;
    const bytesSavedByCache = state.requestsCached * 12_000;
    const bytesSavedByCompression = state.compressedResponses * 8_000;
    const totalEstimatedBytesSaved =
      bytesSavedByAdblock +
      bytesSavedBySaver +
      bytesSavedByCache +
      bytesSavedByCompression;

    return {
      enabled,
      profileId,
      measured: {
        requestsTotal: state.requestsTotal,
        requestsCached: state.requestsCached,
        requestsBlockedByAdblock: state.requestsBlockedByAdblock,
        requestsBlockedBySaver: state.requestsBlockedBySaver,
        bytesReceived: state.bytesReceived,
        bytesSent: state.bytesSent,
        compressedResponses: state.compressedResponses,
        saveDataHeaderSentCount: state.saveDataHeaderSentCount,
      },
      estimated: {
        bytesSavedByAdblock,
        bytesSavedBySaver,
        bytesSavedByCache,
        bytesSavedByCompression,
        totalEstimatedBytesSaved,
        estimationNote:
          'Estimated savings use conservative per-request heuristics; measured fields reflect observed HTTP telemetry.',
      },
      byResourceType: { ...state.byResourceType },
      resetAt: state.resetAt,
    };
  }

  resetTelemetry(profileId: string): void {
    this.telemetryByProfile.set(profileId, createEmptyTelemetry());
  }
}
