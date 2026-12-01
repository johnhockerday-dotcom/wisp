import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron';
import type {
  AdblockConfigureRequest,
  CreateAgentRequest,
  DataSaverConfigureRequest,
  DataSaverStatusResponse,
  LogsQuery,
  NavigateResponse,
  SessionSnapshot,
  UpsertAiProviderRequest,
  VpnConfigureRequest,
} from '../shared/protocol';
import type {
  AdblockStatus,
  AgentCreateResult,
  AgentPrincipal,
  AiChatRequest,
  AiChatResponse,
  AiProviderConfig,
  ApprovalRequest,
  AuditEntry,
  ControlResponse,
  Profile,
  Tab,
  VpnState,
} from '../shared/types';

export interface BrowserApi {
  getState(): Promise<SessionSnapshot>;
  onStateChanged(cb: (state: SessionSnapshot) => void): () => void;
  setContentBounds(bounds: {
    x: number;
    y: number;
    width: number;
    height: number;
  }): void;

  createProfile(name: string): Promise<ControlResponse<Profile>>;
  selectProfile(profileId: string): Promise<ControlResponse<Profile>>;

  openTab(url?: string): Promise<ControlResponse<Tab>>;
  closeTab(tabId: string): Promise<ControlResponse<void>>;
  activateTab(tabId: string): Promise<ControlResponse<Tab>>;

  navigate(
    url: string,
    tabId?: string,
  ): Promise<ControlResponse<NavigateResponse>>;
  goBack(tabId?: string): Promise<void>;
  goForward(tabId?: string): Promise<void>;
  reload(tabId?: string): Promise<void>;

  listAgents(): Promise<AgentPrincipal[]>;
  createAgent(req: CreateAgentRequest): Promise<AgentCreateResult>;
  revokeAgent(agentId: string): Promise<void>;

  listApprovals(): Promise<ApprovalRequest[]>;
  resolveApproval(
    id: string,
    decision: 'approved' | 'denied',
    reason?: string,
  ): Promise<ApprovalRequest | null>;

  queryLogs(q?: LogsQuery): Promise<AuditEntry[]>;

  getVpnState(): Promise<VpnState>;
  configureVpn(cfg: VpnConfigureRequest): Promise<VpnState>;
  connectVpn(): Promise<VpnState>;
  disconnectVpn(): Promise<VpnState>;
  setKillSwitch(enabled: boolean): Promise<VpnState>;

  getDataSaverStatus(profileId?: string): Promise<DataSaverStatusResponse>;
  configureDataSaver(
    cfg: DataSaverConfigureRequest,
  ): Promise<DataSaverStatusResponse>;
  resetDataSaver(profileId?: string): Promise<void>;

  getAdblockStatus(profileId?: string): Promise<AdblockStatus>;
  configureAdblock(cfg: AdblockConfigureRequest): Promise<AdblockStatus>;
  disableAdblockForCurrentSiteAndReload(): Promise<AdblockStatus>;
  updateAdblockLists(): Promise<AdblockStatus>;

  listAiProviders(): Promise<AiProviderConfig[]>;
  upsertAiProvider(cfg: UpsertAiProviderRequest): Promise<AiProviderConfig>;
  sendAiChat(
    req: AiChatRequest & { contextScope?: 'none' | 'selection' | 'page' },
  ): Promise<ControlResponse<AiChatResponse>>;
}

const browserApi: BrowserApi = {
  getState: () => ipcRenderer.invoke('ui:getState'),
  onStateChanged: (cb) => {
    const listener = (_event: IpcRendererEvent, state: SessionSnapshot) => {
      cb(state);
    };
    ipcRenderer.on('ui:stateChanged', listener);
    return () => {
      ipcRenderer.removeListener('ui:stateChanged', listener);
    };
  },
  setContentBounds: (bounds) => {
    ipcRenderer.send('ui:setContentBounds', bounds);
  },

  createProfile: (name) => ipcRenderer.invoke('profiles:create', name),
  selectProfile: (profileId) => ipcRenderer.invoke('profiles:select', profileId),

  openTab: (url) => ipcRenderer.invoke('tabs:open', url),
  closeTab: (tabId) => ipcRenderer.invoke('tabs:close', tabId),
  activateTab: (tabId) => ipcRenderer.invoke('tabs:activate', tabId),

  navigate: (url, tabId) => ipcRenderer.invoke('nav:navigate', url, tabId),
  goBack: (tabId) => ipcRenderer.invoke('nav:back', tabId),
  goForward: (tabId) => ipcRenderer.invoke('nav:forward', tabId),
  reload: (tabId) => ipcRenderer.invoke('nav:reload', tabId),

  listAgents: () => ipcRenderer.invoke('agents:list'),
  createAgent: (req) => ipcRenderer.invoke('agents:create', req),
  revokeAgent: (agentId) => ipcRenderer.invoke('agents:revoke', agentId),

  listApprovals: () => ipcRenderer.invoke('approvals:list'),
  resolveApproval: (id, decision, reason) =>
    ipcRenderer.invoke('approvals:resolve', id, decision, reason),

  queryLogs: (q) => ipcRenderer.invoke('logs:query', q),

  getVpnState: () => ipcRenderer.invoke('vpn:getState'),
  configureVpn: (cfg) => ipcRenderer.invoke('vpn:configure', cfg),
  connectVpn: () => ipcRenderer.invoke('vpn:connect'),
  disconnectVpn: () => ipcRenderer.invoke('vpn:disconnect'),
  setKillSwitch: (enabled) => ipcRenderer.invoke('vpn:setKillSwitch', enabled),

  getDataSaverStatus: (profileId) =>
    ipcRenderer.invoke('datasaver:getStatus', profileId),
  configureDataSaver: (cfg) => ipcRenderer.invoke('datasaver:configure', cfg),
  resetDataSaver: (profileId) =>
    ipcRenderer.invoke('datasaver:reset', profileId),

  getAdblockStatus: (profileId) =>
    ipcRenderer.invoke('adblock:getStatus', profileId),
  configureAdblock: (cfg) => ipcRenderer.invoke('adblock:configure', cfg),
  disableAdblockForCurrentSiteAndReload: () =>
    ipcRenderer.invoke('adblock:disableSiteAndReload'),
  updateAdblockLists: () => ipcRenderer.invoke('adblock:updateLists'),

  listAiProviders: () => ipcRenderer.invoke('ai:listProviders'),
  upsertAiProvider: (cfg) => ipcRenderer.invoke('ai:upsertProvider', cfg),
  sendAiChat: (req) => ipcRenderer.invoke('ai:sendChat', req),
};

contextBridge.exposeInMainWorld('browserApi', browserApi);
