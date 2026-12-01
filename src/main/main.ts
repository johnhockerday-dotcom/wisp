import path from 'node:path';
import { app, ipcMain } from 'electron';
import { createPlatformAdapter } from '../platform';
import type {
  AdblockConfigureRequest,
  CreateAgentRequest,
  DataSaverConfigureRequest,
  LogsQuery,
  UpsertAiProviderRequest,
  VpnConfigureRequest,
} from '../shared/protocol';
import {
  ErrorCodes,
  type AiChatRequest,
  type ControlResponse,
} from '../shared/types';
import { AdblockManager } from './adblock/adblockManager';
import { AssistantService } from './ai/assistantService';
import { BrowserManager, BrowserManagerError } from './browserManager';
import { ControlServer } from './controlServer';
import { DataSaverManager } from './efficiency/dataSaverManager';
import { TabSuspender } from './efficiency/tabSuspender';
import { PageController, PageControllerError } from './pageController';
import { ProfileManager } from './profiles';
import {
  AgentRegistry,
  ApprovalManager,
  AuditLogger,
} from './security';
import { SessionRequestPipeline } from './sessionPipeline';
import { VpnManager } from './vpn/vpnManager';

interface CliArgs {
  headless: boolean;
  controlPort: number;
  dataDir?: string;
}

function parseCliArgs(argv: string[]): CliArgs {
  let headless = false;
  let controlPort: number | undefined;
  let dataDir: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--headless') {
      headless = true;
    } else if (arg === '--control-port' && i + 1 < argv.length) {
      const parsed = Number.parseInt(argv[++i], 10);
      if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) {
        controlPort = parsed;
      }
    } else if (arg.startsWith('--control-port=')) {
      const parsed = Number.parseInt(arg.slice('--control-port='.length), 10);
      if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) {
        controlPort = parsed;
      }
    } else if (arg === '--data-dir' && i + 1 < argv.length) {
      dataDir = argv[++i];
    } else if (arg.startsWith('--data-dir=')) {
      dataDir = arg.slice('--data-dir='.length);
    }
  }

  if (!dataDir && process.env.AIBROWSER_DATA_DIR?.trim()) {
    dataDir = process.env.AIBROWSER_DATA_DIR.trim();
  }

  if (controlPort === undefined && process.env.AIBROWSER_PORT?.trim()) {
    const envPort = Number.parseInt(process.env.AIBROWSER_PORT.trim(), 10);
    if (Number.isInteger(envPort) && envPort >= 0 && envPort <= 65535) {
      controlPort = envPort;
    }
  }

  return {
    headless,
    controlPort: controlPort ?? 47831,
    dataDir,
  };
}

function toControlError<T>(err: unknown): ControlResponse<T> {
  if (err instanceof BrowserManagerError || err instanceof PageControllerError) {
    return {
      ok: false,
      error: {
        code: err.code,
        message: err.message,
        details: err.details,
      },
    };
  }
  return {
    ok: false,
    error: {
      code: ErrorCodes.INTERNAL_ERROR,
      message: err instanceof Error ? err.message : String(err),
    },
  };
}

const cliArgs = parseCliArgs(process.argv.slice(1));
const platform = createPlatformAdapter({ dataDir: cliArgs.dataDir });

// Ensure Electron's Chromium storage partitions live inside the configured dataDir
app.setPath('userData', path.join(platform.paths.userDataDir, 'chromium-data'));

// Security hardening before app is ready
app.enableSandbox();
app.commandLine.appendSwitch('site-per-process');

let controlServer: ControlServer | null = null;
let vpnManagerRef: VpnManager | null = null;
let tabSuspenderRef: TabSuspender | null = null;
let isShuttingDown = false;

async function gracefulShutdown(exitAfter = false): Promise<void> {
  if (isShuttingDown) return;
  isShuttingDown = true;
  tabSuspenderRef?.stop();
  if (vpnManagerRef) {
    await vpnManagerRef.disconnect().catch(() => undefined);
  }
  if (controlServer) {
    await controlServer.stop().catch(() => undefined);
  } else {
    await platform.ipc.clearControlEndpoint().catch(() => undefined);
  }
  if (exitAfter) {
    app.quit();
  }
}

function registerIpcHandlers(deps: {
  profileManager: ProfileManager;
  browserManager: BrowserManager;
  agentRegistry: AgentRegistry;
  approvalManager: ApprovalManager;
  auditLogger: AuditLogger;
}): void {
  const {
    profileManager,
    browserManager,
    agentRegistry,
    approvalManager,
    auditLogger,
  } = deps;

  const activeProfileId = (): string => {
    const active = profileManager.getActiveProfile();
    if (!active) {
      throw new BrowserManagerError(
        ErrorCodes.PROFILE_NOT_FOUND,
        'No active profile available.',
      );
    }
    return active.id;
  };

  ipcMain.handle('ui:getState', () => browserManager.getSnapshot());
  ipcMain.on(
    'ui:setContentBounds',
    (_event, bounds: { x: number; y: number; width: number; height: number }) => {
      if (bounds && typeof bounds.width === 'number') {
        browserManager.setContentBounds(bounds);
      }
    },
  );

  ipcMain.handle('profiles:create', async (_event, name: string) => {
    try {
      const profile = await browserManager.createProfile(name);
      auditLogger.log({
        actorType: 'user',
        actorId: 'desktop_ui',
        profileId: profile.id,
        action: 'ui:createProfile',
        status: 'ok',
        details: { name: profile.name },
      });
      return { ok: true, data: profile };
    } catch (err) {
      return toControlError(err);
    }
  });

  ipcMain.handle('profiles:select', async (_event, profileId: string) => {
    try {
      const profile = await browserManager.selectProfile(profileId);
      auditLogger.log({
        actorType: 'user',
        actorId: 'desktop_ui',
        profileId: profile.id,
        action: 'ui:selectProfile',
        status: 'ok',
      });
      return { ok: true, data: profile };
    } catch (err) {
      return toControlError(err);
    }
  });

  ipcMain.handle('tabs:open', async (_event, url?: string) => {
    try {
      const tab = await browserManager.openTab(activeProfileId(), url, true);
      return { ok: true, data: tab };
    } catch (err) {
      return toControlError(err);
    }
  });

  ipcMain.handle('tabs:close', async (_event, tabId: string) => {
    try {
      await browserManager.closeTab(activeProfileId(), tabId);
      return { ok: true, data: undefined };
    } catch (err) {
      return toControlError(err);
    }
  });

  ipcMain.handle('tabs:activate', (_event, tabId: string) => {
    try {
      const tab = browserManager.activateTab(activeProfileId(), tabId);
      return { ok: true, data: tab };
    } catch (err) {
      return toControlError(err);
    }
  });

  ipcMain.handle(
    'nav:navigate',
    async (_event, url: string, tabId?: string) => {
      try {
        const res = await browserManager.navigate(activeProfileId(), url, tabId);
        return { ok: true, data: res };
      } catch (err) {
        return toControlError(err);
      }
    },
  );

  ipcMain.handle('nav:back', (_event, tabId?: string) => {
    browserManager.goBack(activeProfileId(), tabId);
  });
  ipcMain.handle('nav:forward', (_event, tabId?: string) => {
    browserManager.goForward(activeProfileId(), tabId);
  });
  ipcMain.handle('nav:reload', (_event, tabId?: string) => {
    browserManager.reload(activeProfileId(), tabId);
  });

  // Agents & Security
  ipcMain.handle('agents:list', () => agentRegistry.listAgents());
  ipcMain.handle('agents:create', (_event, req: CreateAgentRequest) => {
    const created = agentRegistry.createAgent(req);
    auditLogger.log({
      actorType: 'user',
      actorId: 'desktop_ui',
      action: 'ui:createAgent',
      status: 'ok',
      details: {
        agentId: created.agent.id,
        name: created.agent.name,
        allowedProfileIds: created.agent.allowedProfileIds,
        allowedActions: created.agent.allowedActions,
      },
    });
    return created;
  });
  ipcMain.handle('agents:revoke', (_event, agentId: string) => {
    agentRegistry.revokeAgent(agentId);
    auditLogger.log({
      actorType: 'user',
      actorId: 'desktop_ui',
      action: 'ui:revokeAgent',
      status: 'ok',
      details: { agentId },
    });
  });

  ipcMain.handle('approvals:list', () => approvalManager.listApprovals());
  ipcMain.handle(
    'approvals:resolve',
    (
      _event,
      id: string,
      decision: 'approved' | 'denied',
      reason?: string,
    ) => {
      const resolved = approvalManager.resolveApproval(
        id,
        decision,
        'desktop_ui',
        reason,
      );
      auditLogger.log({
        actorType: 'user',
        actorId: 'desktop_ui',
        profileId: resolved?.profileId,
        tabId: resolved?.tabId,
        action: 'ui:resolveApproval',
        actionCategory: resolved?.actionCategory,
        riskLevel: resolved?.riskLevel,
        status: 'ok',
        details: { approvalId: id, decision, reason },
      });
      return resolved;
    },
  );

  ipcMain.handle('logs:query', (_event, q?: LogsQuery) =>
    auditLogger.query(q),
  );

  // VPN
  ipcMain.handle('vpn:getState', () => browserManager.getVpnState());
  ipcMain.handle('vpn:configure', async (_event, cfg: VpnConfigureRequest) => {
    const vpn = browserManager.getVpnService();
    if (!vpn) return browserManager.getVpnState();
    const next = await vpn.configure(cfg);
    browserManager.emitStateChanged();
    return next;
  });
  ipcMain.handle('vpn:connect', async () => {
    const vpn = browserManager.getVpnService();
    if (!vpn) return browserManager.getVpnState();
    const next = await vpn.connect();
    browserManager.emitStateChanged();
    return next;
  });
  ipcMain.handle('vpn:disconnect', async () => {
    const vpn = browserManager.getVpnService();
    if (!vpn) return browserManager.getVpnState();
    const next = await vpn.disconnect();
    browserManager.emitStateChanged();
    return next;
  });
  ipcMain.handle('vpn:setKillSwitch', async (_event, enabled: boolean) => {
    const vpn = browserManager.getVpnService();
    if (!vpn) return browserManager.getVpnState();
    const next = await vpn.setKillSwitch(enabled);
    browserManager.emitStateChanged();
    return next;
  });

  // Data Saver
  ipcMain.handle('datasaver:getStatus', (_event, profileId?: string) => {
    return browserManager.getDataSaverStatusForProfile(
      profileId || activeProfileId(),
    );
  });
  ipcMain.handle(
    'datasaver:configure',
    (_event, cfg: DataSaverConfigureRequest) => {
      const pid = cfg.profileId || activeProfileId();
      const svc = browserManager.getDataSaverService();
      if (svc) {
        const res = svc.configure(pid, cfg);
        browserManager.emitStateChanged();
        return res;
      }
      if (typeof cfg.enabled === 'boolean') {
        profileManager.updateProfile(pid, { dataSaverEnabled: cfg.enabled });
      }
      browserManager.emitStateChanged();
      return browserManager.getDataSaverStatusForProfile(pid);
    },
  );
  ipcMain.handle('datasaver:reset', (_event, profileId?: string) => {
    const pid = profileId || activeProfileId();
    browserManager.getDataSaverService()?.reset(pid);
    browserManager.emitStateChanged();
  });

  // AdBlock
  ipcMain.handle('adblock:getStatus', (_event, profileId?: string) => {
    return browserManager.getAdblockStatusForProfile(
      profileId || activeProfileId(),
    );
  });
  ipcMain.handle('adblock:configure', async (_event, cfg: AdblockConfigureRequest) => {
    const pid = activeProfileId();
    const svc = browserManager.getAdblockService();
    if (svc) {
      const status = await svc.configure(pid, cfg);
      browserManager.emitStateChanged();
      return status;
    }
    if (typeof cfg.enabled === 'boolean') {
      profileManager.updateProfile(pid, { adblockEnabled: cfg.enabled });
    }
    browserManager.emitStateChanged();
    return browserManager.getAdblockStatusForProfile(pid);
  });
  ipcMain.handle('adblock:disableSiteAndReload', async () => {
    const pid = activeProfileId();
    const managed = browserManager.getManagedTab(pid);
    const svc = browserManager.getAdblockService();
    if (managed && svc) {
      try {
        const host = new URL(managed.view.webContents.getURL()).hostname;
        if (host) {
          await svc.configure(pid, { allowlistHost: host });
          managed.view.webContents.reload();
        }
      } catch {
        // Ignore invalid URLs like about:blank
      }
    }
    browserManager.emitStateChanged();
    return browserManager.getAdblockStatusForProfile(pid);
  });
  ipcMain.handle('adblock:updateLists', async () => {
    const pid = activeProfileId();
    const svc = browserManager.getAdblockService();
    if (svc?.updateLists) {
      const status = await svc.updateLists();
      browserManager.emitStateChanged();
      return status;
    }
    return browserManager.getAdblockStatusForProfile(pid);
  });

  // AI Assistant
  ipcMain.handle('ai:listProviders', () => {
    const ai = browserManager.getAiAssistantService();
    return ai ? ai.listProviders() : [];
  });
  ipcMain.handle(
    'ai:upsertProvider',
    async (_event, cfg: UpsertAiProviderRequest) => {
      const ai = browserManager.getAiAssistantService();
      if (!ai) {
        throw new Error('AI Assistant service is not initialized yet.');
      }
      return await ai.upsertProvider(cfg);
    },
  );
  ipcMain.handle(
    'ai:sendChat',
    async (
      _event,
      req: AiChatRequest & { contextScope?: 'none' | 'selection' | 'page' },
    ) => {
      const ai = browserManager.getAiAssistantService();
      if (!ai) {
        return {
          ok: false,
          error: {
            code: ErrorCodes.INTERNAL_ERROR,
            message: 'AI Assistant service is not initialized yet.',
          },
        };
      }

      const pid = req.profileId || activeProfileId();
      const scope =
        req.contextScope || (req.includePageContext ? 'page' : 'none');

      return await ai.chat({
        ...req,
        profileId: pid,
        contextScope: scope,
        includePageContext: scope !== 'none',
      });
    },
  );
}

app.on('window-all-closed', () => {
  if (!cliArgs.headless && process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('before-quit', (event) => {
  if (!isShuttingDown) {
    event.preventDefault();
    void gracefulShutdown(true);
  }
});

process.on('SIGINT', () => {
  void gracefulShutdown(true);
});

process.on('SIGTERM', () => {
  void gracefulShutdown(true);
});

app.whenReady().then(async () => {
  const profileManager = new ProfileManager(platform.paths.userDataDir);
  const agentRegistry = new AgentRegistry(
    platform.paths.userDataDir,
    platform.credentials,
  );
  const approvalManager = new ApprovalManager();
  const auditLogger = new AuditLogger(platform.paths.logsDir);
  const sessionPipeline = new SessionRequestPipeline(profileManager);
  const pageController = new PageController();

  const browserManager = new BrowserManager({
    headless: cliArgs.headless,
    profileManager,
    sessionPipeline,
    approvalManager,
    pageController,
    auditLogger,
    rendererUrl: process.env.VITE_DEV_SERVER_URL,
  });

  // Wire Wave 3 subsystems
  const vpnManager = new VpnManager({
    dataDir: platform.paths.userDataDir,
    credentials: platform.credentials,
    auditLogger,
    controlPort: cliArgs.controlPort > 0 ? cliArgs.controlPort : undefined,
    onStateChanged: () => browserManager.emitStateChanged(),
  });
  vpnManagerRef = vpnManager;
  sessionPipeline.registerVpnHook(vpnManager);
  browserManager.setVpnService(vpnManager);

  const adblockManager = new AdblockManager({
    userDataDir: platform.paths.userDataDir,
    adblockCacheDir: platform.paths.adblockCacheDir,
    profileManager,
    sessionPipeline,
  });
  sessionPipeline.registerAdblockHook(adblockManager);
  browserManager.setAdblockService(adblockManager);

  const dataSaverManager = new DataSaverManager({
    userDataDir: platform.paths.userDataDir,
    profileManager,
    sessionPipeline,
  });
  sessionPipeline.registerDataSaverHook(dataSaverManager);
  browserManager.setDataSaverService(dataSaverManager);

  const tabSuspender = new TabSuspender({
    isTabActive: (tabId, profileId) =>
      browserManager.isTabActive(tabId, profileId),
    isTabAgentActive: (tabId) => browserManager.agentActiveTabIds.has(tabId),
    onSuspendTab: (tabId, meta) =>
      browserManager.handleTabSuspended(tabId, meta),
    onRestoreTab: (tabId, meta) =>
      browserManager.handleTabRestored(tabId, meta),
  });
  tabSuspenderRef = tabSuspender;
  browserManager.setTabSuspender(tabSuspender);
  tabSuspender.start();

  const assistantService = new AssistantService({
    dataDir: platform.paths.userDataDir,
    credentialStore: platform.credentials,
    agentRegistry,
    approvalManager,
    auditLogger,
    browserManager,
    pageController,
    isHeadless: () => cliArgs.headless,
  });
  await assistantService.syncApiKeyFlags();
  browserManager.setAiAssistantService(assistantService);

  registerIpcHandlers({
    profileManager,
    browserManager,
    agentRegistry,
    approvalManager,
    auditLogger,
  });

  await browserManager.init();

  controlServer = new ControlServer({
    port: cliArgs.controlPort,
    ipc: platform.ipc,
    profileManager,
    browserManager,
    agentRegistry,
    approvalManager,
    auditLogger,
  });

  const endpoint = await controlServer.start();
  vpnManager.setControlPort(endpoint.port);
  auditLogger.log({
    actorType: 'system',
    actorId: 'main',
    action: 'app:started',
    status: 'ok',
    details: {
      headless: cliArgs.headless,
      port: endpoint.port,
      dataDir: platform.paths.userDataDir,
    },
  });
}).catch(async (err) => {
  console.error('[main] Fatal startup error:', err);
  await gracefulShutdown(false);
  process.exit(1);
});
