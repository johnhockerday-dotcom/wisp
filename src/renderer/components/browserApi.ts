import type {
  AdblockConfigureRequest,
  AdblockStatus,
  AgentCreateResult,
  AgentPrincipal,
  AiChatRequest,
  AiChatResponse,
  AiProviderConfig,
  ApprovalRequest,
  AuditEntry,
  CreateAgentRequest,
  DataSaverConfigureRequest,
  DataSaverStatusResponse,
  LogsQuery,
  NavigateResponse,
  Profile,
  SessionSnapshot,
  Tab,
  UpsertAiProviderRequest,
  VpnConfigureRequest,
  VpnState,
} from '../../shared/protocol';
import type { ControlResponse } from '../../shared/types';

export interface ContentBounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type AiContextScope = 'none' | 'selection' | 'page';

export interface BrowserApi {
  getState(): Promise<SessionSnapshot>;
  onStateChanged(cb: (state: SessionSnapshot) => void): () => void;
  setContentBounds(bounds: ContentBounds): void;

  createProfile(name: string): Promise<ControlResponse<Profile>>;
  selectProfile(profileId: string): Promise<ControlResponse<Profile>>;

  openTab(url?: string): Promise<ControlResponse<Tab>>;
  closeTab(tabId: string): Promise<ControlResponse<void>>;
  activateTab(tabId: string): Promise<ControlResponse<Tab>>;
  navigate(url: string, tabId?: string): Promise<ControlResponse<NavigateResponse>>;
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
  configureDataSaver(cfg: DataSaverConfigureRequest): Promise<DataSaverStatusResponse>;
  resetDataSaver(profileId?: string): Promise<void>;

  getAdblockStatus(profileId?: string): Promise<AdblockStatus>;
  configureAdblock(cfg: AdblockConfigureRequest): Promise<AdblockStatus>;
  disableAdblockForCurrentSiteAndReload(): Promise<AdblockStatus>;
  updateAdblockLists(): Promise<AdblockStatus>;

  listAiProviders(): Promise<AiProviderConfig[]>;
  upsertAiProvider(cfg: UpsertAiProviderRequest): Promise<AiProviderConfig>;
  sendAiChat(
    req: AiChatRequest & { contextScope?: AiContextScope },
  ): Promise<ControlResponse<AiChatResponse>>;
}

declare global {
  interface Window {
    browserApi: BrowserApi;
  }
}

export type DrawerTab = 'profiles' | 'ai' | 'vpn' | 'adblock' | 'datasaver' | 'security';

export function getBrowserApi(): BrowserApi {
  return window.browserApi;
}

export function normalizeUrlInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return 'about:blank';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return trimmed;
  }
  if (/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(trimmed)) {
    return `http://${trimmed}`;
  }
  if (/^[^\s]+\.[^\s]+/.test(trimmed)) {
    return `https://${trimmed}`;
  }
  return `https://duckduckgo.com/?q=${encodeURIComponent(trimmed)}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let idx = 0;
  let value = bytes;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const decimals = idx === 0 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[idx]}`;
}

export function formatTimeShort(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return iso;
  }
}

const PROFILE_PALETTE = [
  '#38bdf8', // sky
  '#a78bfa', // violet
  '#34d399', // emerald
  '#fbbf24', // amber
  '#f472b6', // pink
  '#60a5fa', // blue
];

export function getProfileColor(profile: Profile | null | undefined): string {
  if (!profile) return '#94a3b8';
  const lower = profile.name.toLowerCase();
  if (lower.includes('personal')) return '#38bdf8';
  if (lower.includes('work')) return '#a78bfa';
  if (lower.includes('client')) return '#34d399';
  let hash = 0;
  for (let i = 0; i < profile.id.length; i += 1) {
    hash = (hash * 31 + profile.id.charCodeAt(i)) >>> 0;
  }
  return PROFILE_PALETTE[hash % PROFILE_PALETTE.length];
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string | boolean | undefined>,
  ...children: Array<Node | string | null | undefined>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === false) continue;
      if (key === 'className') {
        node.className = String(val);
      } else if (val === true) {
        node.setAttribute(key, '');
      } else {
        node.setAttribute(key, val);
      }
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    if (typeof child === 'string') {
      node.appendChild(document.createTextNode(child));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function getErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  return 'Unexpected error';
}
