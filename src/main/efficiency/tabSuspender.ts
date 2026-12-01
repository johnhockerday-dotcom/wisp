import type { WebContentsView } from 'electron';
import type { OptionalTabSuspender } from '../browserManager';

export const DEFAULT_IDLE_THRESHOLD_MS = 5 * 60 * 1000;
export const DEFAULT_SWEEP_INTERVAL_MS = 30 * 1000;

export interface SuspendedTabMetadata {
  tabId: string;
  profileId: string;
  url: string;
  title: string;
  suspendedAt: number;
  lastActiveAt: number;
}

export interface TabSuspenderOptions {
  idleThresholdMs?: number;
  checkIntervalMs?: number;
  isTabActive?: (tabId: string, profileId: string) => boolean;
  isTabAgentActive?: (tabId: string) => boolean;
  onSuspendTab?: (
    tabId: string,
    meta: SuspendedTabMetadata,
  ) => void | Promise<void>;
  onRestoreTab?: (
    tabId: string,
    meta: SuspendedTabMetadata,
  ) => WebContentsView | void | Promise<WebContentsView | void>;
  now?: () => number;
}

interface TrackedTabEntry {
  tabId: string;
  profileId: string;
  view: WebContentsView | null;
  lastActiveAt: number;
  suspended: boolean;
  suspendedMeta?: SuspendedTabMetadata;
}

function isWebContentsViewLike(value: unknown): value is WebContentsView {
  return Boolean(
    value &&
      typeof value === 'object' &&
      'webContents' in (value as Record<string, unknown>),
  );
}

/**
 * Tracks per-tab activity and suspends idle background tabs while strictly
 * protecting active/visible tabs, audible tabs, and agent-active tabs.
 */
export class TabSuspender implements OptionalTabSuspender {
  private readonly entries = new Map<string, TrackedTabEntry>();
  private readonly activeTabByProfileFallback = new Map<string, string>();
  private readonly options: TabSuspenderOptions;
  private readonly now: () => number;
  private idleThresholdMs: number;
  private sweepTimer: NodeJS.Timeout | null = null;

  constructor(options: TabSuspenderOptions = {}) {
    this.options = options;
    this.now = options.now ?? (() => Date.now());
    this.idleThresholdMs =
      typeof options.idleThresholdMs === 'number' &&
      options.idleThresholdMs >= 0
        ? options.idleThresholdMs
        : DEFAULT_IDLE_THRESHOLD_MS;
  }

  setIdleThresholdMs(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) {
      throw new Error('idleThresholdMs must be a non-negative finite number.');
    }
    this.idleThresholdMs = ms;
  }

  getIdleThresholdMs(): number {
    return this.idleThresholdMs;
  }

  start(intervalMs = this.options.checkIntervalMs ?? DEFAULT_SWEEP_INTERVAL_MS): void {
    this.stop();
    const safeInterval = Math.max(50, intervalMs);
    this.sweepTimer = setInterval(() => {
      this.suspendIdleTabs();
    }, safeInterval);
    this.sweepTimer.unref();
  }

  stop(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
  }

  registerTab(tabId: string, profileId: string, view: WebContentsView): void {
    const now = this.now();
    const entry: TrackedTabEntry = {
      tabId,
      profileId,
      view,
      lastActiveAt: now,
      suspended: false,
    };
    this.entries.set(tabId, entry);

    const wc = view?.webContents;
    if (wc && typeof wc.on === 'function') {
      wc.on('media-paused', () => {
        const current = this.entries.get(tabId);
        if (current && !current.suspended) {
          current.lastActiveAt = this.now();
        }
      });
    }
  }

  unregisterTab(tabId: string): void {
    const entry = this.entries.get(tabId);
    if (entry && this.activeTabByProfileFallback.get(entry.profileId) === tabId) {
      this.activeTabByProfileFallback.delete(entry.profileId);
    }
    this.entries.delete(tabId);
  }

  markActive(tabId: string): void {
    const entry = this.entries.get(tabId);
    if (!entry) return;

    entry.lastActiveAt = this.now();
    this.activeTabByProfileFallback.set(entry.profileId, tabId);

    if (entry.suspended && entry.suspendedMeta) {
      const meta = entry.suspendedMeta;
      entry.suspended = false;
      entry.suspendedMeta = undefined;

      if (this.options.onRestoreTab) {
        try {
          const result = this.options.onRestoreTab(tabId, meta);
          if (result && typeof (result as Promise<unknown>).then === 'function') {
            void (result as Promise<WebContentsView | void>)
              .then((restoredView) => {
                const current = this.entries.get(tabId);
                if (current && isWebContentsViewLike(restoredView)) {
                  current.view = restoredView;
                }
              })
              .catch(() => undefined);
          } else if (isWebContentsViewLike(result)) {
            entry.view = result;
          }
        } catch {
          // Keep tab metadata clean even if restore callback fails
        }
      }
    }
  }

  restoreTab(
    tabId: string,
    newView?: WebContentsView,
  ): SuspendedTabMetadata | null {
    const entry = this.entries.get(tabId);
    if (!entry || !entry.suspended || !entry.suspendedMeta) {
      return null;
    }
    const meta = entry.suspendedMeta;
    entry.suspended = false;
    entry.suspendedMeta = undefined;
    entry.lastActiveAt = this.now();
    if (newView) {
      entry.view = newView;
    }
    return meta;
  }

  isSuspended(tabId: string): boolean {
    return Boolean(this.entries.get(tabId)?.suspended);
  }

  getSuspendedMetadata(tabId: string): SuspendedTabMetadata | null {
    return this.entries.get(tabId)?.suspendedMeta ?? null;
  }

  listSuspendedTabs(): SuspendedTabMetadata[] {
    const result: SuspendedTabMetadata[] = [];
    for (const entry of this.entries.values()) {
      if (entry.suspended && entry.suspendedMeta) {
        result.push({ ...entry.suspendedMeta });
      }
    }
    return result;
  }

  getLastActiveAt(tabId: string): number | null {
    return this.entries.get(tabId)?.lastActiveAt ?? null;
  }

  getTrackedTabCount(): number {
    return this.entries.size;
  }

  private isEntryActive(entry: TrackedTabEntry): boolean {
    if (this.options.isTabActive) {
      return Boolean(this.options.isTabActive(entry.tabId, entry.profileId));
    }
    return this.activeTabByProfileFallback.get(entry.profileId) === entry.tabId;
  }

  private isEntryAudible(entry: TrackedTabEntry): boolean {
    const wc = entry.view?.webContents;
    if (!wc) return false;
    if (typeof wc.isDestroyed === 'function' && wc.isDestroyed()) {
      return false;
    }
    if (typeof wc.isCurrentlyAudible === 'function') {
      try {
        return Boolean(wc.isCurrentlyAudible());
      } catch {
        return false;
      }
    }
    return false;
  }

  private isEntryAgentActive(entry: TrackedTabEntry): boolean {
    if (this.options.isTabAgentActive) {
      return Boolean(this.options.isTabAgentActive(entry.tabId));
    }
    return false;
  }

  private extractTabMetadata(
    entry: TrackedTabEntry,
    now: number,
  ): SuspendedTabMetadata {
    const wc = entry.view?.webContents;
    const isAlive =
      wc && (typeof wc.isDestroyed !== 'function' || !wc.isDestroyed());

    let url = 'about:blank';
    let title = 'Suspended Tab';

    if (isAlive && wc) {
      if (typeof wc.getURL === 'function') {
        try {
          url = wc.getURL() || url;
        } catch {
          // Ignore destroyed view reads
        }
      }
      if (typeof wc.getTitle === 'function') {
        try {
          title = wc.getTitle() || url || title;
        } catch {
          // Ignore destroyed view reads
        }
      }
    }

    return {
      tabId: entry.tabId,
      profileId: entry.profileId,
      url,
      title,
      suspendedAt: now,
      lastActiveAt: entry.lastActiveAt,
    };
  }

  /**
   * Checks all tracked tabs and suspends any tab whose idle time is >=
   * `maxIdleMs` (or configured `idleThresholdMs`), unless the tab is active,
   * playing audio, or currently in use by an agent.
   */
  suspendIdleTabs(maxIdleMs?: number): SuspendedTabMetadata[] {
    const threshold =
      typeof maxIdleMs === 'number' && maxIdleMs >= 0
        ? maxIdleMs
        : this.idleThresholdMs;
    const now = this.now();
    const suspendedNow: SuspendedTabMetadata[] = [];

    for (const entry of this.entries.values()) {
      if (entry.suspended) continue;

      const idleMs = now - entry.lastActiveAt;
      if (idleMs < threshold) continue;

      // CRITICAL safeguards: never suspend active, audible, or agent-active tabs
      if (this.isEntryActive(entry)) continue;
      if (this.isEntryAgentActive(entry)) continue;
      if (this.isEntryAudible(entry)) continue;

      const meta = this.extractTabMetadata(entry, now);
      entry.suspended = true;
      entry.suspendedMeta = meta;

      if (this.options.onSuspendTab) {
        try {
          const maybePromise = this.options.onSuspendTab(entry.tabId, meta);
          if (
            maybePromise &&
            typeof (maybePromise as Promise<unknown>).catch === 'function'
          ) {
            void (maybePromise as Promise<unknown>).catch(() => undefined);
          }
        } catch {
          // Keep suspended state recorded even if external callback throws
        }
      } else {
        const wc = entry.view?.webContents;
        if (
          wc &&
          (typeof wc.isDestroyed !== 'function' || !wc.isDestroyed()) &&
          typeof wc.close === 'function'
        ) {
          try {
            wc.close();
          } catch {
            // Ignore close errors
          }
        }
        entry.view = null;
      }

      suspendedNow.push(meta);
    }

    return suspendedNow;
  }
}
