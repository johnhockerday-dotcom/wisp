import type {
  ActionCategory,
  AdblockStatus,
  AgentCreateResult,
  AgentPrincipal,
  AiChatRequest,
  AiChatResponse,
  AiProviderConfig,
  ApprovalRequest,
  AuditEntry,
  DataSaverConfig,
  DataSaverMetrics,
  Profile,
  Tab,
  VpnConfig,
  VpnState,
} from './types';
import type { UntrustedWebpageFrame } from './untrusted';

export const AUTH_HEADER = 'authorization' as const;
export const PROFILE_HEADER = 'x-profile-id' as const;
export const AGENT_HEADER = 'x-agent-id' as const;

export const ControlRoutes = {
  HEALTH: '/health',
  SESSION: '/session',

  PROFILES: '/profiles',
  PROFILES_SELECT: '/profiles/select',
  PROFILE_BY_ID: '/profiles/:id',

  TABS: '/tabs',
  TAB_ACTIVATE: '/tabs/:id/activate',
  TAB_BY_ID: '/tabs/:id',

  NAVIGATE: '/navigate',
  PAGE_READ: '/page/read',
  PAGE_CLICK: '/page/click',
  PAGE_TYPE: '/page/type',
  PAGE_WAIT: '/page/wait',
  PAGE_SCREENSHOT: '/page/screenshot',

  AGENTS: '/agents',
  AGENT_BY_ID: '/agents/:id',

  APPROVALS: '/approvals',
  APPROVAL_RESOLVE: '/approvals/:id/resolve',

  LOGS: '/logs',

  VPN_STATUS: '/vpn/status',
  VPN_CONFIGURE: '/vpn/configure',
  VPN_CONNECT: '/vpn/connect',
  VPN_DISCONNECT: '/vpn/disconnect',
  VPN_KILLSWITCH: '/vpn/killswitch',

  DATASAVER_STATUS: '/datasaver/status',
  DATASAVER_CONFIGURE: '/datasaver/configure',
  DATASAVER_RESET: '/datasaver/reset',

  ADBLOCK_STATUS: '/adblock/status',
  ADBLOCK_CONFIGURE: '/adblock/configure',

  AI_PROVIDERS: '/ai/providers',
  AI_CHAT: '/ai/chat',
} as const;

export function buildRoute(
  routeTemplate: string,
  params: Record<string, string> = {},
): string {
  let result = routeTemplate;
  for (const [key, value] of Object.entries(params)) {
    result = result.replace(`:${key}`, encodeURIComponent(value));
  }
  return result;
}

export interface HealthResponse {
  status: 'ok';
  version: string;
  headless: boolean;
  pid: number;
  uptimeSeconds: number;
}

export interface SessionSnapshot {
  activeProfile: Profile | null;
  profiles: Profile[];
  tabs: Tab[];
  vpn: VpnState;
  dataSaver: {
    config: DataSaverConfig;
    metrics: DataSaverMetrics;
  };
  adblock: AdblockStatus;
  pendingApprovals: ApprovalRequest[];
}

export interface CreateProfileRequest {
  name: string;
  userAgent?: string;
}

export interface SelectProfileRequest {
  profileId: string;
}

export interface CreateTabRequest {
  profileId: string;
  url?: string;
  activate?: boolean;
}

export interface NavigateRequest {
  profileId: string;
  tabId?: string;
  url: string;
}

export interface NavigateResponse {
  tab: Tab;
  finalUrl: string;
  title: string;
}

export interface PageReadRequest {
  profileId: string;
  tabId?: string;
  includeHtml?: boolean;
  maxChars?: number;
}

export interface InteractiveElementSummary {
  tag: string;
  role?: string;
  text: string;
  name?: string;
  id?: string;
  type?: string;
  selector: string;
  href?: string;
  disabled?: boolean;
}

export interface PageReadResponse {
  profileId: string;
  tabId: string;
  url: string;
  title: string;
  content: UntrustedWebpageFrame;
  interactiveElements: InteractiveElementSummary[];
  html?: string;
}

export interface PageClickRequest {
  profileId: string;
  tabId?: string;
  selector?: string;
  text?: string;
  role?: string;
  name?: string;
  timeoutMs?: number;
  approvalId?: string;
}

export interface PageClickResponse {
  tabId: string;
  clicked: {
    selector: string;
    text: string;
    tag: string;
  };
  url: string;
}

export interface PageTypeRequest {
  profileId: string;
  tabId?: string;
  selector?: string;
  label?: string;
  text: string;
  clear?: boolean;
  submit?: boolean;
  isSecret?: boolean;
  timeoutMs?: number;
  approvalId?: string;
}

export interface PageTypeResponse {
  tabId: string;
  typed: {
    selector: string;
    length: number;
    submitted: boolean;
  };
}

export interface PageWaitRequest {
  profileId: string;
  tabId?: string;
  selector?: string;
  text?: string;
  urlIncludes?: string;
  timeoutMs?: number;
}

export interface PageWaitResponse {
  tabId: string;
  matched: boolean;
  url: string;
}

export interface PageScreenshotRequest {
  profileId: string;
  tabId?: string;
  fullPage?: boolean;
}

export interface PageScreenshotResponse {
  tabId: string;
  mimeType: 'image/png';
  base64: string;
  width: number;
  height: number;
}

export interface CreateAgentRequest {
  name: string;
  allowedProfileIds: string[];
  allowedActions: ActionCategory[];
  requiresApprovalFor?: ActionCategory[];
}

export interface ResolveApprovalRequest {
  decision: 'approved' | 'denied';
  reason?: string;
}

export interface LogsQuery {
  profileId?: string;
  agentId?: string;
  limit?: number;
}

export interface VpnConfigureRequest extends VpnConfig {
  password?: string;
}

export interface VpnKillswitchRequest {
  enabled: boolean;
}

export interface DataSaverConfigureRequest extends Partial<DataSaverConfig> {
  profileId?: string;
}

export interface DataSaverStatusResponse {
  config: DataSaverConfig;
  metrics: DataSaverMetrics;
}

export interface AdblockConfigureRequest {
  enabled?: boolean;
  allowlistHost?: string;
  removeAllowlistHost?: string;
}

export interface UpsertAiProviderRequest {
  id: string;
  name: string;
  provider: AiProviderConfig['provider'];
  endpoint: string;
  model: string;
  isLocal: boolean;
  enabled: boolean;
  apiKey?: string;
  maxContextChars?: number;
}

export type {
  AgentCreateResult,
  AgentPrincipal,
  AiChatRequest,
  AiChatResponse,
  AiProviderConfig,
  ApprovalRequest,
  AuditEntry,
  AdblockStatus,
  DataSaverConfig,
  DataSaverMetrics,
  Profile,
  Tab,
  VpnConfig,
  VpnState,
};
