import fs from 'node:fs';
import path from 'node:path';
import type { Session, WebContents } from 'electron';
import type { CredentialStore } from '../../platform/types';
import { WindowsVpnAdapterImpl } from '../../platform/windows/vpnAdapter';
import type { VpnConfigureRequest } from '../../shared/protocol';
import type {
  VpnConfig,
  VpnState,
  VpnStatus,
  WebRtcIpHandlingPolicy,
} from '../../shared/types';
import type { OptionalVpnService } from '../browserManager';
import type { AuditLogger } from '../security/auditLogger';
import type { VpnRequestContext, VpnSessionHook } from '../sessionPipeline';
import type {
  ExtendedVpnConfigureRequest,
  VpnAdapterHandle,
  VpnManagerOptions,
  VpnPersistedConfig,
  WindowsVpnAdapter,
  WireGuardProfileSecret,
} from './types';

const CONFIG_FILENAME = 'vpn-config.json';
const DEFAULT_HEALTH_INTERVAL_MS = 1500;
const DEFAULT_RECONNECT_INTERVAL_MS = 1500;

const ALWAYS_EXEMPT_SCHEMES = new Set([
  'file:',
  'about:',
  'data:',
  'blob:',
  'devtools:',
  'chrome:',
  'chrome-extension:',
]);

function getErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return (
    lower === 'localhost' ||
    lower === '127.0.0.1' ||
    lower === '::1' ||
    lower === '0.0.0.0' ||
    lower.endsWith('.localhost')
  );
}

function defaultConfig(): VpnPersistedConfig {
  return {
    id: 'default',
    name: 'Default VPN',
    enabled: false,
    scope: 'browser',
    protocol: 'socks5',
    host: '127.0.0.1',
    port: 10800,
    hasPassword: false,
    hasWireguardSecret: false,
    killSwitch: false,
    dnsLeakProtection: true,
    webrtcPolicy: 'disable_non_proxied_udp',
    bypassLocalhost: true,
  };
}

export class VpnManager implements OptionalVpnService, VpnSessionHook {
  private readonly dataDir: string;
  private readonly configFilePath: string;
  private readonly tempDir: string;
  private readonly credentials: CredentialStore;
  private readonly auditLogger?: AuditLogger;
  private readonly adapter: WindowsVpnAdapter;
  private readonly defaultHealthIntervalMs: number;
  private readonly defaultReconnectIntervalMs: number;
  private readonly onStateChanged?: (state: VpnState) => void;

  private config: VpnPersistedConfig;
  private status: VpnStatus = 'off';
  private activeHandle: VpnAdapterHandle | null = null;
  private connectedSince?: string;
  private lastCheckAt?: string;
  private lastError?: string;
  private egressIp?: string;
  private controlPort?: number;

  private readonly sessions = new Map<string, Session>();
  private readonly trackedWebContents = new Set<WebContents>();

  private healthTimer: NodeJS.Timeout | null = null;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private healthCheckInFlight = false;
  private reconnectInFlight = false;
  private opGeneration = 0;

  constructor(options: VpnManagerOptions) {
    this.dataDir = options.dataDir;
    this.configFilePath = path.join(options.dataDir, CONFIG_FILENAME);
    this.tempDir = path.join(options.dataDir, 'vpn-runtime');
    this.credentials = options.credentials;
    this.auditLogger = options.auditLogger;
    this.adapter = options.adapter ?? new WindowsVpnAdapterImpl();
    this.defaultHealthIntervalMs =
      options.healthCheckIntervalMs ?? DEFAULT_HEALTH_INTERVAL_MS;
    this.defaultReconnectIntervalMs =
      options.reconnectIntervalMs ?? DEFAULT_RECONNECT_INTERVAL_MS;
    this.controlPort = options.controlPort;
    this.onStateChanged = options.onStateChanged;

    fs.mkdirSync(this.dataDir, { recursive: true });
    this.config = this.loadConfig();
    if (this.config.controlPort !== undefined) {
      this.controlPort = this.config.controlPort;
    }
  }

  setControlPort(port: number): void {
    if (Number.isInteger(port) && port > 0 && port <= 65535) {
      this.controlPort = port;
      if (this.status !== 'off') {
        void this.applyAllSessions();
      }
    }
  }

  private getPasswordSecretKey(): string {
    const id = this.config.id || 'default';
    return `vpn:${id}:password`;
  }

  private getWireguardSecretKey(): string {
    const id = this.config.id || 'default';
    return `vpn:${id}:wireguard`;
  }

  private loadConfig(): VpnPersistedConfig {
    const base = defaultConfig();
    if (!fs.existsSync(this.configFilePath)) {
      this.persistConfig(base);
      return base;
    }

    try {
      const raw = fs.readFileSync(this.configFilePath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<VpnPersistedConfig> & {
        password?: unknown;
        wireguard?: unknown;
      };
      // Never retain plaintext secrets even if externally injected
      delete parsed.password;
      delete parsed.wireguard;

      const merged: VpnPersistedConfig = {
        ...base,
        ...parsed,
        // On fresh process launch, start disconnected until connect() verifies tunnel
        enabled: false,
        bypassLocalhost: parsed.bypassLocalhost ?? true,
        dnsLeakProtection: parsed.dnsLeakProtection ?? true,
        killSwitch: Boolean(parsed.killSwitch),
        webrtcPolicy: parsed.webrtcPolicy || base.webrtcPolicy,
        port:
          typeof parsed.port === 'number' && Number.isFinite(parsed.port)
            ? parsed.port
            : base.port,
      };
      return merged;
    } catch {
      this.persistConfig(base);
      return base;
    }
  }

  private persistConfig(cfg: VpnPersistedConfig = this.config): void {
    const dir = path.dirname(this.configFilePath);
    fs.mkdirSync(dir, { recursive: true });

    // Explicitly whitelist non-secret fields so secrets can never land on disk
    const safePayload: VpnPersistedConfig = {
      id: cfg.id || 'default',
      name: cfg.name,
      enabled: Boolean(cfg.enabled),
      scope: cfg.scope,
      protocol: cfg.protocol,
      host: cfg.host,
      port: cfg.port,
      ...(cfg.username ? { username: cfg.username } : {}),
      hasPassword: Boolean(cfg.hasPassword),
      hasWireguardSecret: Boolean(cfg.hasWireguardSecret),
      killSwitch: Boolean(cfg.killSwitch),
      dnsLeakProtection: Boolean(cfg.dnsLeakProtection),
      webrtcPolicy: cfg.webrtcPolicy,
      bypassLocalhost: cfg.bypassLocalhost ?? true,
      ...(cfg.backend ? { backend: cfg.backend } : {}),
      ...(cfg.wireproxyPath ? { wireproxyPath: cfg.wireproxyPath } : {}),
      ...(cfg.wireguardExePath ? { wireguardExePath: cfg.wireguardExePath } : {}),
      ...(cfg.healthCheckIntervalMs !== undefined
        ? { healthCheckIntervalMs: cfg.healthCheckIntervalMs }
        : {}),
      ...(cfg.healthCheckUrl ? { healthCheckUrl: cfg.healthCheckUrl } : {}),
      ...(cfg.controlPort !== undefined ? { controlPort: cfg.controlPort } : {}),
    };

    const tmpPath = `${this.configFilePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(safePayload, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.configFilePath);
  }

  private getSanitizedConfig(): VpnConfig {
    return {
      id: this.config.id,
      name: this.config.name,
      enabled: this.config.enabled,
      scope: this.config.scope,
      protocol: this.config.protocol,
      host: this.config.host,
      port: this.config.port,
      username: this.config.username,
      hasPassword: this.config.hasPassword,
      killSwitch: this.config.killSwitch,
      dnsLeakProtection: this.config.dnsLeakProtection,
      webrtcPolicy: this.config.webrtcPolicy,
      bypassLocalhost: this.config.bypassLocalhost ?? true,
    };
  }

  private getEffectiveWebRtcPolicy(): WebRtcIpHandlingPolicy {
    if (
      this.status !== 'off' &&
      (this.config.dnsLeakProtection ||
        this.config.webrtcPolicy === 'disable_non_proxied_udp')
    ) {
      return 'disable_non_proxied_udp';
    }
    return this.config.webrtcPolicy;
  }

  private formatConfiguredEndpoint(): string {
    const scheme =
      this.config.protocol === 'socks5' && this.config.dnsLeakProtection
        ? 'socks5h'
        : this.config.protocol;
    return `${scheme}://${this.config.host}:${this.config.port}`;
  }

  getState(): VpnState {
    return {
      status: this.status,
      scope: this.activeHandle?.scope ?? this.config.scope,
      killSwitch: this.config.killSwitch,
      dnsLeakProtection: this.config.dnsLeakProtection,
      webrtcPolicy: this.getEffectiveWebRtcPolicy(),
      ...(this.connectedSince ? { connectedSince: this.connectedSince } : {}),
      ...(this.lastCheckAt ? { lastCheckAt: this.lastCheckAt } : {}),
      ...(this.lastError ? { lastError: this.lastError } : {}),
      ...(this.activeHandle?.activeEndpoint
        ? { activeEndpoint: this.activeHandle.activeEndpoint }
        : this.status !== 'off'
          ? { activeEndpoint: this.formatConfiguredEndpoint() }
          : {}),
      ...(this.egressIp ? { egressIp: this.egressIp } : {}),
      config: this.getSanitizedConfig(),
    };
  }

  private emitState(): void {
    this.onStateChanged?.(this.getState());
  }

  private logAudit(
    action: string,
    status: 'ok' | 'denied' | 'error',
    details?: Record<string, unknown>,
  ): void {
    this.auditLogger?.log({
      actorType: 'system',
      actorId: 'vpn_manager',
      action,
      status,
      details,
    });
  }

  private buildProxyBypassRules(): string {
    const bypassLocalhost = this.config.bypassLocalhost ?? true;
    if (bypassLocalhost) {
      return 'localhost;127.0.0.1;[::1];<local>';
    }
    if (this.controlPort) {
      return `<-loopback>;127.0.0.1:${this.controlPort};localhost:${this.controlPort}`;
    }
    return '<-loopback>';
  }

  private async applyProxyToSession(ses: Session): Promise<void> {
    try {
      if (this.status === 'connected' && this.activeHandle) {
        const proxyUrl = this.activeHandle.proxyUrl;
        if (proxyUrl) {
          const parsed = new URL(proxyUrl);
          const proxyRules =
            parsed.protocol === 'socks5:' || parsed.protocol === 'socks5h:'
              ? `socks5://${parsed.hostname}:${parsed.port}`
              : `http=${parsed.hostname}:${parsed.port};https=${parsed.hostname}:${parsed.port}`;
          await ses.setProxy({
            mode: 'fixed_servers',
            proxyRules,
            proxyBypassRules: this.buildProxyBypassRules(),
          });
        } else {
          await ses.setProxy({ mode: 'system' });
        }
      } else if (
        this.status === 'blocked_killswitch' ||
        (this.status === 'connecting' && this.config.killSwitch)
      ) {
        // Fail closed at the proxy layer in addition to webRequest cancellation
        await ses.setProxy({
          mode: 'fixed_servers',
          proxyRules: 'socks5://127.0.0.1:1',
          proxyBypassRules: this.buildProxyBypassRules(),
        });
      } else {
        await ses.setProxy({ mode: 'direct' });
      }
      await ses.closeAllConnections();
    } catch {
      // Session may be disposed or mocked in unit tests
    }
  }

  private async applyAllSessions(): Promise<void> {
    const tasks: Array<Promise<void>> = [];
    for (const ses of this.sessions.values()) {
      tasks.push(this.applyProxyToSession(ses));
    }
    await Promise.all(tasks);
  }

  private applyAllWebContents(): void {
    const policy = this.getEffectiveWebRtcPolicy();
    for (const wc of Array.from(this.trackedWebContents)) {
      if (wc.isDestroyed()) {
        this.trackedWebContents.delete(wc);
        continue;
      }
      try {
        wc.setWebRTCIPHandlingPolicy(policy);
      } catch {
        // Ignore destroyed webContents race
      }
    }
  }

  async applyToSession(profileId: string, ses: Session): Promise<void> {
    this.sessions.set(profileId, ses);
    await this.applyProxyToSession(ses);
  }

  applyToWebContents(wc: WebContents): void {
    if (wc.isDestroyed()) return;
    if (!this.trackedWebContents.has(wc)) {
      this.trackedWebContents.add(wc);
      wc.once('destroyed', () => {
        this.trackedWebContents.delete(wc);
      });
    }
    try {
      wc.setWebRTCIPHandlingPolicy(this.getEffectiveWebRtcPolicy());
    } catch {
      // Ignore
    }
  }

  private isUrlExempt(rawUrl: string): boolean {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return false;
    }

    if (ALWAYS_EXEMPT_SCHEMES.has(parsed.protocol)) {
      return true;
    }

    const portNum = parsed.port ? Number.parseInt(parsed.port, 10) : undefined;
    if (
      this.controlPort !== undefined &&
      portNum === this.controlPort &&
      isLoopbackHost(parsed.hostname)
    ) {
      return true;
    }

    const bypassLocalhost = this.config.bypassLocalhost ?? true;
    if (bypassLocalhost && isLoopbackHost(parsed.hostname)) {
      return true;
    }

    return false;
  }

  shouldBlockUrl(url: string): boolean {
    const shouldEnforceBlock =
      this.status === 'blocked_killswitch' ||
      (this.config.killSwitch &&
        this.config.enabled &&
        (this.status === 'connecting' || this.status === 'error'));

    if (!shouldEnforceBlock) {
      return false;
    }
    return !this.isUrlExempt(url);
  }

  shouldBlockRequest(ctx: VpnRequestContext): { cancel: boolean; reason?: string } {
    if (this.shouldBlockUrl(ctx.url)) {
      return {
        cancel: true,
        reason: `Blocked by VPN fail-closed kill switch (status=${this.status})`,
      };
    }
    return { cancel: false };
  }

  async configure(
    cfg: VpnConfigureRequest | ExtendedVpnConfigureRequest,
  ): Promise<VpnState> {
    const ext = cfg as ExtendedVpnConfigureRequest;
    const prevId = this.config.id || 'default';
    const nextId = ext.id?.trim() || prevId;

    this.config = {
      ...this.config,
      id: nextId,
      name: ext.name ?? this.config.name,
      scope: ext.scope,
      protocol: ext.protocol,
      host: ext.host?.trim() || '127.0.0.1',
      port: Number(ext.port) || 10800,
      username: ext.username?.trim() || undefined,
      killSwitch: Boolean(ext.killSwitch),
      dnsLeakProtection: Boolean(ext.dnsLeakProtection),
      webrtcPolicy: ext.webrtcPolicy || 'disable_non_proxied_udp',
      bypassLocalhost:
        ext.bypassLocalhost !== undefined
          ? Boolean(ext.bypassLocalhost)
          : (this.config.bypassLocalhost ?? true),
      ...(ext.wireproxyPath !== undefined
        ? { wireproxyPath: ext.wireproxyPath || undefined }
        : {}),
      ...(ext.wireguardExePath !== undefined
        ? { wireguardExePath: ext.wireguardExePath || undefined }
        : {}),
      ...(ext.healthCheckIntervalMs !== undefined
        ? { healthCheckIntervalMs: ext.healthCheckIntervalMs }
        : {}),
      ...(ext.healthCheckUrl !== undefined
        ? { healthCheckUrl: ext.healthCheckUrl || undefined }
        : {}),
      ...(ext.controlPort !== undefined
        ? { controlPort: ext.controlPort }
        : {}),
    };

    if (ext.controlPort !== undefined) {
      this.controlPort = ext.controlPort;
    }

    if (ext.clearPassword) {
      await this.credentials.deleteSecret(this.getPasswordSecretKey());
      this.config.hasPassword = false;
    } else if (typeof ext.password === 'string' && ext.password.length > 0) {
      await this.credentials.setSecret(this.getPasswordSecretKey(), ext.password);
      this.config.hasPassword = true;
    } else {
      this.config.hasPassword = await this.credentials.hasSecret(
        this.getPasswordSecretKey(),
      );
    }

    if (ext.clearWireguard) {
      await this.credentials.deleteSecret(this.getWireguardSecretKey());
      this.config.hasWireguardSecret = false;
    } else if (ext.wireguard) {
      await this.credentials.setSecret(
        this.getWireguardSecretKey(),
        JSON.stringify(ext.wireguard),
      );
      this.config.hasWireguardSecret = true;
    } else {
      this.config.hasWireguardSecret = await this.credentials.hasSecret(
        this.getWireguardSecretKey(),
      );
    }

    this.persistConfig();
    this.logAudit('vpn:configure', 'ok', {
      scope: this.config.scope,
      protocol: this.config.protocol,
      host: this.config.host,
      port: this.config.port,
      killSwitch: this.config.killSwitch,
      dnsLeakProtection: this.config.dnsLeakProtection,
      webrtcPolicy: this.config.webrtcPolicy,
      bypassLocalhost: this.config.bypassLocalhost,
      hasPassword: this.config.hasPassword,
      hasWireguardSecret: this.config.hasWireguardSecret,
    });

    if (this.status !== 'off') {
      if (ext.enabled === false) {
        return this.disconnect();
      }
      return this.connect();
    }

    this.applyAllWebContents();
    await this.applyAllSessions();
    this.emitState();
    return this.getState();
  }

  private clearTimers(): void {
    if (this.healthTimer) {
      clearInterval(this.healthTimer);
      this.healthTimer = null;
    }
    if (this.reconnectTimer) {
      clearInterval(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private async stopActiveHandle(): Promise<void> {
    const handle = this.activeHandle;
    this.activeHandle = null;
    if (handle) {
      await handle.stop().catch(() => undefined);
    }
  }

  private async loadWireGuardSecret(): Promise<WireGuardProfileSecret | null> {
    const raw = await this.credentials.getSecret(this.getWireguardSecretKey());
    if (!raw) return null;
    try {
      return JSON.parse(raw) as WireGuardProfileSecret;
    } catch {
      throw new Error('Stored WireGuard secret in DPAPI CredentialStore is corrupted.');
    }
  }

  private async startAndVerifyTunnel(): Promise<VpnAdapterHandle> {
    const backend = this.adapter.resolveBackend(this.config);
    const password = await this.credentials.getSecret(this.getPasswordSecretKey());
    const wireguard =
      backend === 'wireproxy' || backend === 'wireguard_windows'
        ? await this.loadWireGuardSecret()
        : null;

    const handle = await this.adapter.startTunnel({
      backend,
      config: this.getSanitizedConfig(),
      password,
      wireguard,
      wireproxyPath: this.config.wireproxyPath,
      wireguardExePath: this.config.wireguardExePath,
      tempDir: this.tempDir,
      healthCheckUrl: this.config.healthCheckUrl,
    });

    try {
      const probe = await handle.healthCheck(this.config.healthCheckUrl);
      this.lastCheckAt = new Date().toISOString();
      if (!probe.ok) {
        throw new Error(probe.error || 'Tunnel health verification failed.');
      }
      this.egressIp = probe.egressIp;
      return handle;
    } catch (err) {
      await handle.stop().catch(() => undefined);
      throw err;
    }
  }

  async connect(): Promise<VpnState> {
    const myGen = ++this.opGeneration;
    this.clearTimers();
    await this.stopActiveHandle();
    if (myGen !== this.opGeneration) {
      return this.getState();
    }

    this.config.enabled = true;
    this.persistConfig();
    this.status = 'connecting';
    this.lastError = undefined;
    this.connectedSince = undefined;
    this.egressIp = undefined;

    this.applyAllWebContents();
    await this.applyAllSessions();
    this.emitState();

    try {
      const handle = await this.startAndVerifyTunnel();
      if (myGen !== this.opGeneration) {
        await handle.stop().catch(() => undefined);
        return this.getState();
      }

      this.activeHandle = handle;
      this.status = 'connected';
      this.connectedSince = new Date().toISOString();
      this.lastError = undefined;

      handle.onExit?.((reason) => {
        void this.handleTunnelFailure(myGen, reason);
      });

      this.applyAllWebContents();
      await this.applyAllSessions();
      this.startHealthMonitor(myGen);

      this.logAudit('vpn:connected', 'ok', {
        backend: handle.backend,
        scope: handle.scope,
        activeEndpoint: handle.activeEndpoint,
        egressIp: this.egressIp,
      });

      this.emitState();
      return this.getState();
    } catch (err) {
      if (myGen !== this.opGeneration) {
        return this.getState();
      }
      await this.handleTunnelFailure(myGen, getErrorMessage(err));
      return this.getState();
    }
  }

  async disconnect(): Promise<VpnState> {
    this.opGeneration += 1;
    this.clearTimers();
    this.config.enabled = false;
    this.persistConfig();

    await this.stopActiveHandle();

    this.status = 'off';
    this.connectedSince = undefined;
    this.egressIp = undefined;
    this.lastError = undefined;

    this.applyAllWebContents();
    await this.applyAllSessions();

    this.logAudit('vpn:disconnected', 'ok');
    this.emitState();
    return this.getState();
  }

  async setKillSwitch(enabled: boolean): Promise<VpnState> {
    const nextEnabled = Boolean(enabled);
    this.config.killSwitch = nextEnabled;
    this.persistConfig();

    if (
      nextEnabled &&
      this.config.enabled &&
      (this.status === 'error' || this.status === 'connecting')
    ) {
      this.status = 'blocked_killswitch';
      this.startReconnectLoop(this.opGeneration);
    } else if (!nextEnabled && this.status === 'blocked_killswitch') {
      if (this.reconnectTimer) {
        clearInterval(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      this.status = this.config.enabled ? 'error' : 'off';
    }

    this.applyAllWebContents();
    await this.applyAllSessions();
    this.logAudit('vpn:killswitch', 'ok', { killSwitch: nextEnabled, status: this.status });
    this.emitState();
    return this.getState();
  }

  private getHealthIntervalMs(): number {
    const configured = this.config.healthCheckIntervalMs;
    if (configured && Number.isFinite(configured) && configured >= 100) {
      return Math.round(configured);
    }
    return this.defaultHealthIntervalMs;
  }

  private startHealthMonitor(gen: number): void {
    if (this.healthTimer) {
      clearInterval(this.healthTimer);
    }
    const intervalMs = this.getHealthIntervalMs();
    this.healthTimer = setInterval(() => {
      void this.runHealthCheckTick(gen);
    }, intervalMs);
    this.healthTimer.unref?.();
  }

  private async runHealthCheckTick(gen: number): Promise<void> {
    if (gen !== this.opGeneration || this.status !== 'connected') return;
    if (this.healthCheckInFlight) return;

    const handle = this.activeHandle;
    if (!handle) {
      await this.handleTunnelFailure(gen, 'VPN tunnel handle disappeared.');
      return;
    }

    this.healthCheckInFlight = true;
    try {
      const probe = await handle.healthCheck(this.config.healthCheckUrl);
      if (gen !== this.opGeneration || this.status !== 'connected') return;
      this.lastCheckAt = new Date().toISOString();
      if (!probe.ok) {
        await this.handleTunnelFailure(
          gen,
          probe.error || 'Periodic VPN tunnel health check failed.',
        );
      } else if (probe.egressIp) {
        this.egressIp = probe.egressIp;
      }
    } catch (err) {
      if (gen === this.opGeneration && this.status === 'connected') {
        await this.handleTunnelFailure(gen, getErrorMessage(err));
      }
    } finally {
      this.healthCheckInFlight = false;
    }
  }

  private async handleTunnelFailure(gen: number, reason: string): Promise<void> {
    if (gen !== this.opGeneration) return;
    if (!this.config.enabled) return;

    if (this.healthTimer) {
      clearInterval(this.healthTimer);
      this.healthTimer = null;
    }

    await this.stopActiveHandle();
    if (gen !== this.opGeneration) return;

    this.connectedSince = undefined;
    this.egressIp = undefined;
    this.lastError = reason;
    this.lastCheckAt = new Date().toISOString();

    if (this.config.killSwitch) {
      const alreadyBlocked = this.status === 'blocked_killswitch';
      this.status = 'blocked_killswitch';
      this.applyAllWebContents();
      await this.applyAllSessions();
      if (!alreadyBlocked) {
        this.logAudit('vpn:killswitch_triggered', 'error', { reason });
      }
      this.emitState();
      this.startReconnectLoop(gen);
    } else {
      this.status = 'error';
      this.applyAllWebContents();
      await this.applyAllSessions();
      this.logAudit('vpn:error', 'error', { reason });
      this.emitState();
    }
  }

  private startReconnectLoop(gen: number): void {
    if (this.reconnectTimer || gen !== this.opGeneration) return;
    const intervalMs = Math.min(
      this.getHealthIntervalMs(),
      this.defaultReconnectIntervalMs,
    );
    this.reconnectTimer = setInterval(() => {
      void this.runReconnectAttempt(gen);
    }, intervalMs);
    this.reconnectTimer.unref?.();
  }

  private async runReconnectAttempt(gen: number): Promise<void> {
    if (
      gen !== this.opGeneration ||
      !this.config.enabled ||
      this.status !== 'blocked_killswitch'
    ) {
      if (this.reconnectTimer) {
        clearInterval(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      return;
    }
    if (this.reconnectInFlight) return;

    this.reconnectInFlight = true;
    try {
      const handle = await this.startAndVerifyTunnel();
      if (
        gen !== this.opGeneration ||
        !this.config.enabled ||
        this.status !== 'blocked_killswitch'
      ) {
        await handle.stop().catch(() => undefined);
        return;
      }

      if (this.reconnectTimer) {
        clearInterval(this.reconnectTimer);
        this.reconnectTimer = null;
      }

      this.activeHandle = handle;
      this.status = 'connected';
      this.connectedSince = new Date().toISOString();
      this.lastError = undefined;

      handle.onExit?.((reason) => {
        void this.handleTunnelFailure(gen, reason);
      });

      this.applyAllWebContents();
      await this.applyAllSessions();
      this.startHealthMonitor(gen);

      this.logAudit('vpn:reconnected', 'ok', {
        backend: handle.backend,
        activeEndpoint: handle.activeEndpoint,
      });
      this.emitState();
    } catch (err) {
      if (gen === this.opGeneration && this.status === 'blocked_killswitch') {
        this.lastError = getErrorMessage(err);
        this.lastCheckAt = new Date().toISOString();
      }
    } finally {
      this.reconnectInFlight = false;
    }
  }

  /**
   * Optional helper for Electron `app.on('login', ...)` when proxy requires credentials.
   */
  handleProxyLogin(
    authInfo: { isProxy: boolean; host?: string; port?: number },
    callback: (username?: string, password?: string) => void,
  ): boolean {
    if (!authInfo.isProxy || !this.config.username) {
      return false;
    }
    void this.credentials
      .getSecret(this.getPasswordSecretKey())
      .then((password) => {
        callback(this.config.username, password ?? undefined);
      })
      .catch(() => {
        callback();
      });
    return true;
  }

  async dispose(): Promise<void> {
    this.opGeneration += 1;
    this.clearTimers();
    await this.stopActiveHandle();
  }
}
