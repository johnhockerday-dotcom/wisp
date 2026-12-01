import crypto from 'node:crypto';
import path from 'node:path';
import {
  BrowserWindow,
  session,
  WebContentsView,
  type Rectangle,
  type Session,
} from 'electron';
import type {
  AdblockConfigureRequest,
  DataSaverConfigureRequest,
  DataSaverStatusResponse,
  NavigateResponse,
  SessionSnapshot,
  UpsertAiProviderRequest,
  VpnConfigureRequest,
} from '../shared/protocol';
import {
  ErrorCodes,
  type AdblockStatus,
  type AiChatRequest,
  type AiChatResponse,
  type AiProviderConfig,
  type ControlResponse,
  type DataSaverConfig,
  type ErrorCode,
  type Profile,
  type Tab,
  type VpnState,
  type WebRtcIpHandlingPolicy,
} from '../shared/types';
import type { PageController } from './pageController';
import type { ProfileManager } from './profiles';
import type { ApprovalManager, AuditLogger } from './security';
import type { SessionRequestPipeline } from './sessionPipeline';

export class BrowserManagerError extends Error {
  readonly code: ErrorCode;
  readonly details?: unknown;

  constructor(code: ErrorCode, message: string, details?: unknown) {
    super(message);
    this.name = 'BrowserManagerError';
    this.code = code;
    this.details = details;
  }
}

export interface OptionalVpnService {
  getState(): VpnState;
  configure(cfg: VpnConfigureRequest): Promise<VpnState> | VpnState;
  connect(): Promise<VpnState>;
  disconnect(): Promise<VpnState>;
  setKillSwitch(enabled: boolean): Promise<VpnState> | VpnState;
  applyToSession?(profileId: string, ses: Session): Promise<void> | void;
  applyToWebContents?(wc: Electron.WebContents): void;
  shouldBlockUrl?(url: string): boolean;
}

export interface OptionalDataSaverService {
  getStatus(profileId: string): DataSaverStatusResponse;
  configure(
    profileId: string,
    cfg: DataSaverConfigureRequest,
  ): DataSaverStatusResponse;
  reset(profileId: string): void;
  applyToWebContents?(profileId: string, wc: Electron.WebContents): void;
}

export interface OptionalAdblockService {
  getStatus(profileId: string): AdblockStatus;
  configure(
    profileId: string,
    cfg: AdblockConfigureRequest,
  ): Promise<AdblockStatus> | AdblockStatus;
  updateLists?(): Promise<AdblockStatus>;
  attachToWebContents?(profileId: string, wc: Electron.WebContents): void;
}

export interface OptionalTabSuspender {
  registerTab?(tabId: string, profileId: string, view: WebContentsView): void;
  unregisterTab?(tabId: string): void;
  markActive?(tabId: string): void;
  restoreTab?(tabId: string, newView?: WebContentsView): unknown;
  suspendIdleTabs?(maxIdleMs?: number): unknown[];
  isSuspended?(tabId: string): boolean;
  listSuspendedTabs?(): unknown[];
}

export interface OptionalAiAssistantService {
  listProviders(): AiProviderConfig[];
  upsertProvider(cfg: UpsertAiProviderRequest): Promise<AiProviderConfig>;
  chat(
    req: AiChatRequest & {
      contextScope?: 'none' | 'selection' | 'page';
      pageText?: string;
      selectionText?: string;
      pageUrl?: string;
      pageTitle?: string;
    },
  ): Promise<ControlResponse<AiChatResponse>>;
}

export interface BrowserManagerOptions {
  headless: boolean;
  profileManager: ProfileManager;
  sessionPipeline: SessionRequestPipeline;
  approvalManager: ApprovalManager;
  pageController: PageController;
  auditLogger: AuditLogger;
  rendererUrl?: string;
  rendererHtmlPath?: string;
}

export interface ManagedTab {
  tab: Tab;
  view: WebContentsView;
  profileId: string;
}

interface InternalManagedTab {
  tab: Tab;
  view: WebContentsView | null;
  profileId: string;
}

function normalizeUrlInput(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return 'about:blank';
  if (/^(https?|about|file|data|blob|devtools):/i.test(trimmed)) {
    return trimmed;
  }
  if (/^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(trimmed)) {
    return `http://${trimmed}`;
  }
  return `https://${trimmed}`;
}

export class BrowserManager {
  private readonly headless: boolean;
  private readonly profileManager: ProfileManager;
  private readonly sessionPipeline: SessionRequestPipeline;
  private readonly approvalManager: ApprovalManager;
  private readonly pageController: PageController;
  private readonly auditLogger: AuditLogger;
  private readonly rendererUrl?: string;
  private readonly rendererHtmlPath: string;

  private mainWindow: BrowserWindow | null = null;
  private contentBounds: Rectangle;
  private attachedView: WebContentsView | null = null;

  private readonly tabsByProfile = new Map<string, InternalManagedTab[]>();
  private readonly activeTabIdByProfile = new Map<string, string>();
  private readonly tabById = new Map<string, InternalManagedTab>();
  readonly agentActiveTabIds = new Set<string>();

  private webrtcPolicy: WebRtcIpHandlingPolicy = 'default_public_interface_only';

  private vpnService: OptionalVpnService | null = null;
  private dataSaverService: OptionalDataSaverService | null = null;
  private adblockService: OptionalAdblockService | null = null;
  private tabSuspender: OptionalTabSuspender | null = null;
  private aiAssistantService: OptionalAiAssistantService | null = null;

  constructor(options: BrowserManagerOptions) {
    this.headless = options.headless;
    this.profileManager = options.profileManager;
    this.sessionPipeline = options.sessionPipeline;
    this.approvalManager = options.approvalManager;
    this.pageController = options.pageController;
    this.auditLogger = options.auditLogger;
    this.rendererUrl = options.rendererUrl;
    this.rendererHtmlPath =
      options.rendererHtmlPath ||
      path.resolve(__dirname, '../renderer/index.html');

    this.contentBounds = options.headless
      ? { x: 0, y: 0, width: 1280, height: 800 }
      : { x: 0, y: 84, width: 1380, height: 780 };

    this.approvalManager.on('created', () => this.emitStateChanged());
    this.approvalManager.on('resolved', () => this.emitStateChanged());
  }

  setVpnService(service: OptionalVpnService): void {
    this.vpnService = service;
    this.webrtcPolicy = service.getState().webrtcPolicy;
    for (const profile of this.profileManager.listProfiles()) {
      const ses = this.getSessionForProfile(profile.id);
      void service.applyToSession?.(profile.id, ses);
    }
    for (const managed of this.tabById.values()) {
      if (managed.view && !managed.view.webContents.isDestroyed()) {
        managed.view.webContents.setWebRTCIPHandlingPolicy(this.webrtcPolicy);
        service.applyToWebContents?.(managed.view.webContents);
      }
    }
    this.emitStateChanged();
  }

  getVpnService(): OptionalVpnService | null {
    return this.vpnService;
  }

  setDataSaverService(service: OptionalDataSaverService): void {
    this.dataSaverService = service;
    for (const managed of this.tabById.values()) {
      if (managed.view && !managed.view.webContents.isDestroyed()) {
        service.applyToWebContents?.(
          managed.profileId,
          managed.view.webContents,
        );
      }
    }
    this.emitStateChanged();
  }

  getDataSaverService(): OptionalDataSaverService | null {
    return this.dataSaverService;
  }

  setAdblockService(service: OptionalAdblockService): void {
    this.adblockService = service;
    for (const managed of this.tabById.values()) {
      if (managed.view && !managed.view.webContents.isDestroyed()) {
        service.attachToWebContents?.(
          managed.profileId,
          managed.view.webContents,
        );
      }
    }
    this.emitStateChanged();
  }

  getAdblockService(): OptionalAdblockService | null {
    return this.adblockService;
  }

  setTabSuspender(service: OptionalTabSuspender): void {
    this.tabSuspender = service;
    for (const managed of this.tabById.values()) {
      if (managed.view) {
        service.registerTab?.(managed.tab.id, managed.profileId, managed.view);
      }
    }
  }

  getTabSuspender(): OptionalTabSuspender | null {
    return this.tabSuspender;
  }

  setAiAssistantService(service: OptionalAiAssistantService): void {
    this.aiAssistantService = service;
  }

  getAiAssistantService(): OptionalAiAssistantService | null {
    return this.aiAssistantService;
  }

  setWebRtcPolicy(policy: WebRtcIpHandlingPolicy): void {
    this.webrtcPolicy = policy;
    for (const managed of this.tabById.values()) {
      if (managed.view && !managed.view.webContents.isDestroyed()) {
        managed.view.webContents.setWebRTCIPHandlingPolicy(policy);
      }
    }
  }

  getSessionForProfile(profileId: string): Session {
    const profile = this.profileManager.getProfile(profileId);
    if (!profile) {
      throw new BrowserManagerError(
        ErrorCodes.PROFILE_NOT_FOUND,
        `Profile "${profileId}" not found.`,
      );
    }
    const ses = session.fromPartition(profile.partition);
    this.sessionPipeline.attachToSession(profile.id, ses);
    return ses;
  }

  async init(): Promise<void> {
    if (this.mainWindow && !this.mainWindow.isDestroyed()) {
      return;
    }

    const preloadPath = path.join(__dirname, 'preload.cjs');
    this.mainWindow = new BrowserWindow({
      width: this.headless ? 1280 : 1400,
      height: this.headless ? 800 : 900,
      show: !this.headless,
      skipTaskbar: this.headless,
      title: 'AI Chromium Browser',
      backgroundColor: '#0f172a',
      webPreferences: {
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        preload: preloadPath,
      },
    });

    this.mainWindow.on('closed', () => {
      this.mainWindow = null;
      this.attachedView = null;
    });

    const active = this.profileManager.getActiveProfile();
    if (active) {
      this.getSessionForProfile(active.id);
      if (this.getTabsForProfile(active.id).length === 0) {
        await this.openTab(active.id, 'about:blank', true);
      }
    }

    if (!this.headless) {
      if (this.rendererUrl) {
        await this.mainWindow.loadURL(this.rendererUrl);
      } else {
        await this.mainWindow.loadFile(this.rendererHtmlPath);
      }
    } else {
      await this.mainWindow.loadURL('data:text/html,<html><body>Headless</body></html>');
    }

    this.syncAttachedView();
  }

  getMainWindow(): BrowserWindow | null {
    return this.mainWindow;
  }

  isHeadless(): boolean {
    return this.headless;
  }

  setContentBounds(bounds: Rectangle): void {
    const next: Rectangle = {
      x: Math.max(0, Math.round(bounds.x)),
      y: Math.max(0, Math.round(bounds.y)),
      width: Math.max(1, Math.round(bounds.width)),
      height: Math.max(1, Math.round(bounds.height)),
    };
    this.contentBounds = next;
    if (this.attachedView && !this.attachedView.webContents.isDestroyed()) {
      this.attachedView.setBounds(next);
    }
  }

  getTabsForProfile(profileId: string): Tab[] {
    const list = this.tabsByProfile.get(profileId) || [];
    const activeId = this.activeTabIdByProfile.get(profileId);
    return list.map((item) => ({
      ...item.tab,
      isActive: item.tab.id === activeId,
    }));
  }

  private findRawManagedTab(
    profileId: string,
    tabId?: string,
  ): InternalManagedTab | null {
    const list = this.tabsByProfile.get(profileId) || [];
    if (list.length === 0) return null;
    if (tabId) {
      return list.find((m) => m.tab.id === tabId) || null;
    }
    const activeId = this.activeTabIdByProfile.get(profileId);
    return (
      (activeId ? list.find((m) => m.tab.id === activeId) : undefined) ||
      list[0] ||
      null
    );
  }

  private createViewForProfile(profile: Profile): WebContentsView {
    const view = new WebContentsView({
      webPreferences: {
        partition: profile.partition,
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        webSecurity: true,
        allowRunningInsecureContent: false,
        webviewTag: false,
        navigateOnDragDrop: false,
        ...(this.headless ? { offscreen: true } : {}),
      },
    });

    const wc = view.webContents;
    const effectiveWebrtc =
      this.vpnService?.getState().webrtcPolicy ?? this.webrtcPolicy;
    wc.setWebRTCIPHandlingPolicy(effectiveWebrtc);
    this.vpnService?.applyToWebContents?.(wc);
    this.adblockService?.attachToWebContents?.(profile.id, wc);
    this.dataSaverService?.applyToWebContents?.(profile.id, wc);

    if (profile.userAgent) {
      wc.setUserAgent(profile.userAgent);
    }

    view.setBounds(this.contentBounds);
    return view;
  }

  private ensureTabView(
    managed: InternalManagedTab,
    loadSavedUrl = true,
  ): ManagedTab {
    if (managed.view && !managed.view.webContents.isDestroyed()) {
      return managed as ManagedTab;
    }
    const profile = this.profileManager.getProfile(managed.profileId);
    if (!profile) {
      throw new BrowserManagerError(
        ErrorCodes.PROFILE_NOT_FOUND,
        `Profile "${managed.profileId}" not found.`,
      );
    }
    this.getSessionForProfile(profile.id);
    const view = this.createViewForProfile(profile);
    managed.view = view;
    const activeManaged = managed as ManagedTab;
    this.wireWebContentsEvents(activeManaged);
    this.tabSuspender?.restoreTab?.(managed.tab.id, view);
    if (
      loadSavedUrl &&
      managed.tab.url &&
      managed.tab.url !== 'about:blank'
    ) {
      void view.webContents.loadURL(managed.tab.url).catch(() => undefined);
    }
    return activeManaged;
  }

  isTabActive(tabId: string, profileId: string): boolean {
    return (
      this.profileManager.getActiveProfile()?.id === profileId &&
      this.activeTabIdByProfile.get(profileId) === tabId
    );
  }

  handleTabSuspended(
    tabId: string,
    meta: { url: string; title: string },
  ): void {
    const managed = this.tabById.get(tabId);
    if (!managed) return;
    if (meta.url) managed.tab.url = meta.url;
    if (meta.title) managed.tab.title = meta.title;
    managed.tab.isLoading = false;

    const view = managed.view;
    if (view) {
      if (
        this.mainWindow &&
        !this.mainWindow.isDestroyed() &&
        this.attachedView === view
      ) {
        try {
          this.mainWindow.contentView.removeChildView(view);
        } catch {
          // Ignore if already detached
        }
        this.attachedView = null;
      }
      if (!view.webContents.isDestroyed()) {
        view.webContents.close();
      }
      managed.view = null;
    }
    this.emitStateChanged();
  }

  handleTabRestored(
    tabId: string,
    meta: { url: string; title: string },
  ): WebContentsView | undefined {
    const managed = this.tabById.get(tabId);
    if (!managed) return undefined;
    if (meta.url && (!managed.tab.url || managed.tab.url === 'about:blank')) {
      managed.tab.url = meta.url;
    }
    const restored = this.ensureTabView(managed, true);
    if (managed.profileId === this.profileManager.getActiveProfile()?.id) {
      this.syncAttachedView();
    }
    this.emitStateChanged();
    return restored.view;
  }

  suspendIdleTabs(maxIdleMs?: number): unknown[] {
    if (!this.tabSuspender?.suspendIdleTabs) {
      return [];
    }
    const suspended = this.tabSuspender.suspendIdleTabs(maxIdleMs);
    if (suspended.length > 0) {
      this.emitStateChanged();
    }
    return suspended;
  }

  getManagedTab(profileId: string, tabId?: string): ManagedTab | null {
    const raw = this.findRawManagedTab(profileId, tabId);
    if (!raw) return null;
    return this.ensureTabView(raw, true);
  }

  getTabView(profileId: string, tabId?: string): { tab: Tab; view: WebContentsView } {
    const managed = this.getManagedTab(profileId, tabId);
    if (!managed) {
      throw new BrowserManagerError(
        ErrorCodes.TAB_NOT_FOUND,
        tabId
          ? `Tab "${tabId}" not found in profile "${profileId}".`
          : `No open tabs in profile "${profileId}".`,
      );
    }
    return {
      tab: {
        ...managed.tab,
        isActive:
          managed.tab.id === this.activeTabIdByProfile.get(profileId),
      },
      view: managed.view,
    };
  }

  markAgentTabActive(tabId: string): void {
    this.agentActiveTabIds.add(tabId);
    this.tabSuspender?.markActive?.(tabId);
  }

  unmarkAgentTabActive(tabId: string): void {
    this.agentActiveTabIds.delete(tabId);
  }

  async openTab(
    profileId: string,
    url?: string,
    activate = true,
  ): Promise<Tab> {
    const profile = this.profileManager.getProfile(profileId);
    if (!profile) {
      throw new BrowserManagerError(
        ErrorCodes.PROFILE_NOT_FOUND,
        `Profile "${profileId}" not found.`,
      );
    }

    const ses = this.getSessionForProfile(profile.id);
    if (this.vpnService?.applyToSession) {
      await this.vpnService.applyToSession(profile.id, ses);
    }

    const view = this.createViewForProfile(profile);
    const wc = view.webContents;

    const tabId = `tab_${crypto.randomBytes(5).toString('hex')}`;
    const tab: Tab = {
      id: tabId,
      profileId: profile.id,
      url: url ? normalizeUrlInput(url) : 'about:blank',
      title: 'New Tab',
      isActive: activate,
      isLoading: false,
      canGoBack: false,
      canGoForward: false,
      createdAt: new Date().toISOString(),
    };

    const managed: ManagedTab = { tab, view, profileId: profile.id };
    const list = this.tabsByProfile.get(profile.id) || [];
    list.push(managed);
    this.tabsByProfile.set(profile.id, list);
    this.tabById.set(tabId, managed);

    if (activate || !this.activeTabIdByProfile.has(profile.id)) {
      this.activeTabIdByProfile.set(profile.id, tabId);
    }

    this.wireWebContentsEvents(managed);
    this.tabSuspender?.registerTab?.(tabId, profile.id, view);

    if (profile.id === this.profileManager.getActiveProfile()?.id) {
      this.syncAttachedView();
    }

    if (url && url.trim() && normalizeUrlInput(url) !== 'about:blank') {
      await this.navigate(profile.id, url, tabId).catch(() => {
        // Return tab state even if initial navigation failed; navigation errors are handled on navigate()
      });
    } else {
      await wc.loadURL('about:blank').catch(() => undefined);
    }

    this.emitStateChanged();
    return {
      ...managed.tab,
      isActive: managed.tab.id === this.activeTabIdByProfile.get(profile.id),
    };
  }

  private wireWebContentsEvents(managed: ManagedTab): void {
    const wc = managed.view.webContents;
    const refreshNavState = () => {
      if (wc.isDestroyed()) return;
      managed.tab.url = wc.getURL() || managed.tab.url;
      managed.tab.title = wc.getTitle() || managed.tab.title || managed.tab.url;
      managed.tab.canGoBack = wc.navigationHistory.canGoBack();
      managed.tab.canGoForward = wc.navigationHistory.canGoForward();
    };

    wc.setWindowOpenHandler(({ url }) => {
      void this.openTab(managed.profileId, url, true);
      return { action: 'deny' };
    });

    wc.on('did-start-loading', () => {
      managed.tab.isLoading = true;
      this.emitStateChanged();
    });

    wc.on('did-stop-loading', () => {
      managed.tab.isLoading = false;
      refreshNavState();
      this.emitStateChanged();
    });

    wc.on('did-navigate', (_event, navUrl) => {
      managed.tab.url = navUrl;
      refreshNavState();
      this.emitStateChanged();
    });

    wc.on('did-navigate-in-page', (_event, navUrl) => {
      managed.tab.url = navUrl;
      refreshNavState();
      this.emitStateChanged();
    });

    wc.on('page-title-updated', (_event, title) => {
      managed.tab.title = title;
      this.emitStateChanged();
    });
  }

  async closeTab(profileId: string, tabId: string): Promise<void> {
    const list = this.tabsByProfile.get(profileId) || [];
    const idx = list.findIndex((m) => m.tab.id === tabId);
    if (idx === -1) {
      throw new BrowserManagerError(
        ErrorCodes.TAB_NOT_FOUND,
        `Tab "${tabId}" not found in profile "${profileId}".`,
      );
    }

    const [removed] = list.splice(idx, 1);
    this.tabById.delete(tabId);
    this.agentActiveTabIds.delete(tabId);
    this.tabSuspender?.unregisterTab?.(tabId);

    if (
      removed.view &&
      this.mainWindow &&
      !this.mainWindow.isDestroyed() &&
      this.attachedView === removed.view
    ) {
      this.mainWindow.contentView.removeChildView(removed.view);
      this.attachedView = null;
    }

    if (removed.view && !removed.view.webContents.isDestroyed()) {
      removed.view.webContents.close();
    }

    if (this.activeTabIdByProfile.get(profileId) === tabId) {
      const next = list[Math.max(0, idx - 1)] || list[0];
      if (next) {
        this.activeTabIdByProfile.set(profileId, next.tab.id);
      } else {
        this.activeTabIdByProfile.delete(profileId);
      }
    }

    if (
      profileId === this.profileManager.getActiveProfile()?.id &&
      list.length === 0
    ) {
      await this.openTab(profileId, 'about:blank', true);
      return;
    }

    this.syncAttachedView();
    this.emitStateChanged();
  }

  activateTab(profileId: string, tabId: string): Tab {
    const list = this.tabsByProfile.get(profileId) || [];
    const found = list.find((m) => m.tab.id === tabId);
    if (!found) {
      throw new BrowserManagerError(
        ErrorCodes.TAB_NOT_FOUND,
        `Tab "${tabId}" not found in profile "${profileId}".`,
      );
    }
    this.activeTabIdByProfile.set(profileId, tabId);
    this.tabSuspender?.markActive?.(tabId);
    this.ensureTabView(found, true);
    if (profileId === this.profileManager.getActiveProfile()?.id) {
      this.syncAttachedView();
    }
    this.emitStateChanged();
    return { ...found.tab, isActive: true };
  }

  async selectProfile(profileIdOrName: string): Promise<Profile> {
    const active = this.profileManager.setActiveProfile(profileIdOrName);
    this.getSessionForProfile(active.id);
    if (this.getTabsForProfile(active.id).length === 0) {
      await this.openTab(active.id, 'about:blank', true);
    } else {
      this.syncAttachedView();
      this.emitStateChanged();
    }
    return active;
  }

  async createProfile(name: string, userAgent?: string): Promise<Profile> {
    const created = this.profileManager.createProfile({ name, userAgent });
    this.getSessionForProfile(created.id);
    this.emitStateChanged();
    return created;
  }

  private syncAttachedView(): void {
    if (!this.mainWindow || this.mainWindow.isDestroyed()) return;
    const activeProfile = this.profileManager.getActiveProfile();
    const desired = activeProfile
      ? this.getManagedTab(activeProfile.id)?.view || null
      : null;

    if (this.attachedView && this.attachedView !== desired) {
      try {
        this.mainWindow.contentView.removeChildView(this.attachedView);
      } catch {
        // Ignore if already detached
      }
      this.attachedView = null;
    }

    if (desired && this.attachedView !== desired) {
      this.mainWindow.contentView.addChildView(desired);
      desired.setBounds(this.contentBounds);
      this.attachedView = desired;
    } else if (desired) {
      desired.setBounds(this.contentBounds);
    }
  }

  async navigate(
    profileId: string,
    rawUrl: string,
    tabId?: string,
  ): Promise<NavigateResponse> {
    const targetUrl = normalizeUrlInput(rawUrl);

    if (this.vpnService?.shouldBlockUrl?.(targetUrl)) {
      throw new BrowserManagerError(
        ErrorCodes.VPN_BLOCKED,
        `Navigation to "${targetUrl}" blocked by VPN Kill Switch.`,
      );
    }

    let managed = this.getManagedTab(profileId, tabId);
    if (!managed) {
      if (tabId) {
        throw new BrowserManagerError(
          ErrorCodes.TAB_NOT_FOUND,
          `Tab "${tabId}" not found in profile "${profileId}".`,
        );
      }
      await this.openTab(profileId, 'about:blank', true);
      managed = this.getManagedTab(profileId);
    }
    if (!managed) {
      throw new BrowserManagerError(
        ErrorCodes.TAB_NOT_FOUND,
        `Failed to resolve tab for profile "${profileId}".`,
      );
    }

    this.activeTabIdByProfile.set(profileId, managed.tab.id);
    if (profileId === this.profileManager.getActiveProfile()?.id) {
      this.syncAttachedView();
    }

    const wc = managed.view.webContents;
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve();
      }, 20_000);

      const cleanup = () => {
        clearTimeout(timer);
        wc.removeListener('did-finish-load', onFinish);
        wc.removeListener('did-fail-load', onFail);
      };

      const onFinish = () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve();
      };

      const onFail = (
        _event: Electron.Event,
        errorCode: number,
        errorDescription: string,
        _validatedURL: string,
        isMainFrame: boolean,
      ) => {
        if (!isMainFrame || errorCode === -3) {
          return;
        }
        if (settled) return;
        settled = true;
        cleanup();
        if (
          this.vpnService?.getState().status === 'blocked_killswitch' ||
          errorDescription.includes('ERR_BLOCKED_BY_CLIENT')
        ) {
          reject(
            new BrowserManagerError(
              ErrorCodes.VPN_BLOCKED,
              `Request blocked (${errorDescription}).`,
            ),
          );
          return;
        }
        reject(
          new BrowserManagerError(
            ErrorCodes.INTERNAL_ERROR,
            `Navigation failed: ${errorDescription} (${errorCode})`,
          ),
        );
      };

      wc.on('did-finish-load', onFinish);
      wc.on('did-fail-load', onFail);
      wc.loadURL(targetUrl).catch((err) => {
        if (settled) return;
        settled = true;
        cleanup();
        const msg = err instanceof Error ? err.message : String(err);
        if (
          this.vpnService?.getState().status === 'blocked_killswitch' ||
          msg.includes('ERR_BLOCKED_BY_CLIENT')
        ) {
          reject(
            new BrowserManagerError(
              ErrorCodes.VPN_BLOCKED,
              `Request blocked by VPN Kill Switch: ${msg}`,
            ),
          );
        } else {
          reject(err);
        }
      });
    });

    managed.tab.url = wc.getURL() || targetUrl;
    managed.tab.title = wc.getTitle() || managed.tab.url;
    managed.tab.isLoading = false;
    managed.tab.canGoBack = wc.navigationHistory.canGoBack();
    managed.tab.canGoForward = wc.navigationHistory.canGoForward();
    this.emitStateChanged();

    return {
      tab: {
        ...managed.tab,
        isActive: managed.tab.id === this.activeTabIdByProfile.get(profileId),
      },
      finalUrl: managed.tab.url,
      title: managed.tab.title,
    };
  }

  goBack(profileId: string, tabId?: string): void {
    const managed = this.getManagedTab(profileId, tabId);
    if (managed && managed.view.webContents.navigationHistory.canGoBack()) {
      managed.view.webContents.navigationHistory.goBack();
    }
  }

  goForward(profileId: string, tabId?: string): void {
    const managed = this.getManagedTab(profileId, tabId);
    if (managed && managed.view.webContents.navigationHistory.canGoForward()) {
      managed.view.webContents.navigationHistory.goForward();
    }
  }

  reload(profileId: string, tabId?: string): void {
    const managed = this.getManagedTab(profileId, tabId);
    if (managed && !managed.view.webContents.isDestroyed()) {
      managed.view.webContents.reload();
    }
  }

  getDataSaverStatusForProfile(profileId: string): DataSaverStatusResponse {
    if (this.dataSaverService) {
      return this.dataSaverService.getStatus(profileId);
    }
    const profile = this.profileManager.getProfile(profileId);
    const enabled = Boolean(profile?.dataSaverEnabled);
    const config: DataSaverConfig = {
      enabled,
      sendSaveDataHeader: enabled,
      blockPrefetch: enabled,
      blockAutoplayMedia: enabled,
      blockThirdPartyTrackers: enabled,
    };
    return {
      config,
      metrics: this.sessionPipeline.getTelemetry(profileId),
    };
  }

  getAdblockStatusForProfile(profileId: string): AdblockStatus {
    if (this.adblockService) {
      return this.adblockService.getStatus(profileId);
    }
    const profile = this.profileManager.getProfile(profileId);
    return {
      enabled: profile?.adblockEnabled ?? true,
      engineReady: false,
      filterLists: [],
      rulesCount: 0,
      blockedRequests:
        this.sessionPipeline.getTelemetry(profileId).measured
          .requestsBlockedByAdblock,
      cosmeticInjections: 0,
      allowlistedHosts: [],
    };
  }

  getVpnState(): VpnState {
    if (this.vpnService) {
      return this.vpnService.getState();
    }
    return {
      status: 'off',
      scope: 'browser',
      killSwitch: false,
      dnsLeakProtection: true,
      webrtcPolicy: this.webrtcPolicy,
    };
  }

  getSnapshot(profileIdOverride?: string): SessionSnapshot {
    const activeProfile = profileIdOverride
      ? this.profileManager.getProfile(profileIdOverride)
      : this.profileManager.getActiveProfile();
    const activeId = activeProfile?.id ?? 'prof_personal';

    return {
      activeProfile,
      profiles: this.profileManager.listProfiles(),
      tabs: activeProfile ? this.getTabsForProfile(activeProfile.id) : [],
      vpn: this.getVpnState(),
      dataSaver: this.getDataSaverStatusForProfile(activeId),
      adblock: this.getAdblockStatusForProfile(activeId),
      pendingApprovals: this.approvalManager.listApprovals('pending'),
    };
  }

  emitStateChanged(): void {
    if (
      this.headless ||
      !this.mainWindow ||
      this.mainWindow.isDestroyed() ||
      this.mainWindow.webContents.isDestroyed()
    ) {
      return;
    }
    this.mainWindow.webContents.send('ui:stateChanged', this.getSnapshot());
  }

  getPageController(): PageController {
    return this.pageController;
  }

  getAuditLogger(): AuditLogger {
    return this.auditLogger;
  }
}
