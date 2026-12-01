import type {
  VpnConfig,
  VpnScope,
  VpnState,
  WebRtcIpHandlingPolicy,
} from '../../shared/types';
import type { VpnConfigureRequest } from '../../shared/protocol';
import type { CredentialStore } from '../../platform/types';
import type { AuditLogger } from '../security/auditLogger';

export type VpnBackendKind =
  | 'wireproxy'
  | 'wireguard_windows'
  | 'socks5_tunnel'
  | 'http_proxy';

export interface WireGuardProfileSecret {
  privateKey: string;
  presharedKey?: string;
  endpoint: string;
  peerPublicKey: string;
  allowedIps: string;
  dnsServers?: string[];
  address?: string;
  mtu?: number;
  persistentKeepalive?: number;
}

export interface VpnProbeResult {
  ok: boolean;
  latencyMs?: number;
  egressIp?: string;
  error?: string;
  details?: string;
}

export interface VpnAdapterHandle {
  readonly backend: VpnBackendKind;
  readonly scope: VpnScope;
  readonly activeEndpoint: string;
  readonly proxyUrl: string | null;
  readonly tunnelName?: string;
  healthCheck(checkUrl?: string): Promise<VpnProbeResult>;
  stop(): Promise<void>;
  isAlive(): boolean;
  onExit?(listener: (reason: string) => void): void;
}

export interface VpnTunnelStartOptions {
  backend: VpnBackendKind;
  config: VpnConfig;
  password?: string | null;
  wireguard?: WireGuardProfileSecret | null;
  wireproxyPath?: string;
  wireguardExePath?: string;
  tempDir: string;
  healthCheckUrl?: string;
  timeoutMs?: number;
}

export interface WindowsVpnAdapter {
  resolveBackend(config: VpnConfig): VpnBackendKind;
  startTunnel(options: VpnTunnelStartOptions): Promise<VpnAdapterHandle>;
  probeTunnelHealth(
    proxyUrl: string | null,
    checkUrl?: string,
    options?: {
      username?: string;
      password?: string | null;
      timeoutMs?: number;
      remoteDns?: boolean;
    },
  ): Promise<VpnProbeResult>;
}

export interface VpnPersistedConfig extends VpnConfig {
  backend?: VpnBackendKind;
  wireproxyPath?: string;
  wireguardExePath?: string;
  healthCheckIntervalMs?: number;
  healthCheckUrl?: string;
  controlPort?: number;
  hasWireguardSecret?: boolean;
}

export interface ExtendedVpnConfigureRequest extends VpnConfigureRequest {
  wireguard?: WireGuardProfileSecret;
  clearPassword?: boolean;
  clearWireguard?: boolean;
  wireproxyPath?: string;
  wireguardExePath?: string;
  healthCheckIntervalMs?: number;
  healthCheckUrl?: string;
  controlPort?: number;
}

export interface VpnManagerOptions {
  dataDir: string;
  credentials: CredentialStore;
  auditLogger?: AuditLogger;
  adapter?: WindowsVpnAdapter;
  healthCheckIntervalMs?: number;
  reconnectIntervalMs?: number;
  controlPort?: number;
  onStateChanged?: (state: VpnState) => void;
}

export interface VpnEffectivePolicy {
  webrtcPolicy: WebRtcIpHandlingPolicy;
  dnsLeakProtection: boolean;
  bypassLocalhost: boolean;
}
