export const ErrorCodes = {
  PROFILE_REQUIRED: 'PROFILE_REQUIRED',
  AMBIGUOUS_PROFILE: 'AMBIGUOUS_PROFILE',
  PROFILE_NOT_FOUND: 'PROFILE_NOT_FOUND',
  PROFILE_ACCESS_DENIED: 'PROFILE_ACCESS_DENIED',
  ACTION_NOT_ALLOWED: 'ACTION_NOT_ALLOWED',
  UNAUTHORIZED: 'UNAUTHORIZED',
  APPROVAL_REQUIRED: 'APPROVAL_REQUIRED',
  APPROVAL_DENIED: 'APPROVAL_DENIED',
  VPN_BLOCKED: 'VPN_BLOCKED',
  TAB_NOT_FOUND: 'TAB_NOT_FOUND',
  ELEMENT_NOT_FOUND: 'ELEMENT_NOT_FOUND',
  TIMEOUT: 'TIMEOUT',
  INVALID_REQUEST: 'INVALID_REQUEST',
  INTERNAL_ERROR: 'INTERNAL_ERROR',
} as const;

export type ErrorCode = (typeof ErrorCodes)[keyof typeof ErrorCodes];

export interface ControlError {
  code: ErrorCode;
  message: string;
  details?: unknown;
}

export type ControlResponse<T = unknown> =
  | { ok: true; data: T }
  | { ok: false; error: ControlError };

export interface Profile {
  id: string;
  name: string;
  partition: string;
  createdAt: string;
  updatedAt: string;
  isActive?: boolean;
  vpnConfigId?: string | null;
  dataSaverEnabled?: boolean;
  adblockEnabled?: boolean;
  userAgent?: string;
}

export interface Tab {
  id: string;
  profileId: string;
  url: string;
  title: string;
  isActive: boolean;
  isLoading: boolean;
  canGoBack: boolean;
  canGoForward: boolean;
  createdAt: string;
}

export type ActionCategory =
  | 'low_risk'
  | 'send_message'
  | 'submit_payment'
  | 'delete_account_data';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface AgentPrincipal {
  id: string;
  name: string;
  allowedProfileIds: string[];
  allowedActions: ActionCategory[];
  requiresApprovalFor: ActionCategory[];
  createdAt: string;
  lastUsedAt?: string;
  revoked?: boolean;
}

export interface AgentCreateResult {
  agent: AgentPrincipal;
  /** Plaintext bearer token returned once at creation time; never persisted in plaintext. */
  token: string;
}

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

export interface ApprovalRequest {
  id: string;
  agentId: string;
  agentName?: string;
  profileId: string;
  tabId?: string;
  actionCategory: ActionCategory;
  riskLevel: RiskLevel;
  summary: string;
  targetUrl?: string;
  targetSelector?: string;
  targetText?: string;
  status: ApprovalStatus;
  createdAt: string;
  resolvedAt?: string;
  resolvedBy?: string;
  reason?: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  actorType: 'user' | 'agent' | 'system';
  actorId: string;
  profileId?: string;
  tabId?: string;
  action: string;
  actionCategory?: ActionCategory;
  riskLevel?: RiskLevel;
  status: 'ok' | 'denied' | 'error' | 'pending_approval';
  errorCode?: ErrorCode;
  details?: Record<string, unknown>;
}

export type VpnStatus =
  | 'off'
  | 'connecting'
  | 'connected'
  | 'blocked_killswitch'
  | 'error';

export type VpnScope = 'browser' | 'device';

export type VpnProtocol =
  | 'socks5'
  | 'http'
  | 'https'
  | 'wireguard'
  | 'openvpn'
  | 'system';

export type WebRtcIpHandlingPolicy =
  | 'default'
  | 'default_public_interface_only'
  | 'default_public_and_private_interfaces'
  | 'disable_non_proxied_udp';

export interface VpnConfig {
  id?: string;
  name?: string;
  enabled: boolean;
  scope: VpnScope;
  protocol: VpnProtocol;
  host: string;
  port: number;
  username?: string;
  hasPassword?: boolean;
  killSwitch: boolean;
  dnsLeakProtection: boolean;
  webrtcPolicy: WebRtcIpHandlingPolicy;
  bypassLocalhost?: boolean;
}

export interface VpnState {
  status: VpnStatus;
  scope: VpnScope;
  killSwitch: boolean;
  dnsLeakProtection: boolean;
  webrtcPolicy: WebRtcIpHandlingPolicy;
  connectedSince?: string;
  lastCheckAt?: string;
  lastError?: string;
  activeEndpoint?: string;
  egressIp?: string;
  config?: VpnConfig;
}

export interface DataSaverConfig {
  enabled: boolean;
  sendSaveDataHeader: boolean;
  blockPrefetch: boolean;
  blockAutoplayMedia: boolean;
  blockThirdPartyTrackers: boolean;
  deferOffscreenImages?: boolean;
}

export interface DataSaverMeasuredMetrics {
  requestsTotal: number;
  requestsCached: number;
  requestsBlockedByAdblock: number;
  requestsBlockedBySaver: number;
  bytesReceived: number;
  bytesSent: number;
  compressedResponses: number;
  saveDataHeaderSentCount: number;
}

export interface DataSaverEstimatedMetrics {
  bytesSavedByAdblock: number;
  bytesSavedBySaver: number;
  bytesSavedByCache: number;
  bytesSavedByCompression: number;
  totalEstimatedBytesSaved: number;
  estimationNote: string;
}

export interface DataSaverResourceTypeStats {
  requests: number;
  bytesReceived: number;
  blocked: number;
}

export interface DataSaverMetrics {
  enabled: boolean;
  profileId?: string;
  measured: DataSaverMeasuredMetrics;
  estimated: DataSaverEstimatedMetrics;
  byResourceType?: Record<string, DataSaverResourceTypeStats>;
  resetAt: string;
}

export interface AdblockStatus {
  enabled: boolean;
  engineReady: boolean;
  filterLists: string[];
  rulesCount: number;
  blockedRequests: number;
  cosmeticInjections: number;
  allowlistedHosts: string[];
}

export type AiProviderType =
  | 'local_ollama'
  | 'local_openai_compat'
  | 'anthropic'
  | 'openai'
  | 'gemini'
  | 'custom';

export interface AiProviderConfig {
  id: string;
  name: string;
  provider: AiProviderType;
  endpoint: string;
  model: string;
  isLocal: boolean;
  hasApiKey: boolean;
  enabled: boolean;
  maxContextChars?: number;
}

export interface AiChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface AiChatRequest {
  providerId?: string;
  model?: string;
  profileId?: string;
  tabId?: string;
  includePageContext?: boolean;
  messages: AiChatMessage[];
  temperature?: number;
  maxTokens?: number;
}

export interface AiChatResponse {
  providerId: string;
  model: string;
  reply: string;
  usedPageContext: boolean;
  injectionWarnings?: string[];
  usage?: {
    promptTokens?: number;
    completionTokens?: number;
    totalTokens?: number;
  };
}
