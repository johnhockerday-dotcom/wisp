import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { getPlatformAdapter } from '../platform';
import type { ControlEndpointRecord, PlatformAdapter } from '../platform/types';
import {
  AGENT_HEADER,
  AUTH_HEADER,
  ControlRoutes,
  PROFILE_HEADER,
  buildRoute,
} from './protocol';
import type {
  AdblockConfigureRequest,
  AdblockStatus,
  AgentCreateResult,
  AgentPrincipal,
  ApprovalRequest,
  AuditEntry,
  CreateAgentRequest,
  CreateProfileRequest,
  CreateTabRequest,
  DataSaverConfigureRequest,
  DataSaverStatusResponse,
  HealthResponse,
  LogsQuery,
  NavigateRequest,
  NavigateResponse,
  PageClickRequest,
  PageClickResponse,
  PageReadRequest,
  PageReadResponse,
  PageScreenshotRequest,
  PageScreenshotResponse,
  PageTypeRequest,
  PageTypeResponse,
  PageWaitRequest,
  PageWaitResponse,
  Profile,
  ResolveApprovalRequest,
  SelectProfileRequest,
  SessionSnapshot,
  Tab,
  VpnConfigureRequest,
  VpnKillswitchRequest,
  VpnState,
} from './protocol';
import { ErrorCodes } from './types';
import type { ApprovalStatus, ControlResponse } from './types';

export interface ControlClientOptions {
  port?: number;
  dataDir?: string;
  token?: string;
  agentId?: string;
  /**
   * Only allow falling back to endpoint.adminToken for local admin CLI commands
   * when NO explicit agent token (--token or AIBROWSER_TOKEN) was supplied.
   */
  allowAdminToken?: boolean;
  timeoutMs?: number;
}

export interface EnsureRunningOptions {
  headless?: boolean;
  attach?: boolean;
  dataDir?: string;
  port?: number;
  waitTimeoutMs?: number;
}

export interface OpenSessionRequest {
  profile: string;
  headless?: boolean;
  attach?: boolean;
  url?: string;
}

export interface OpenSessionResult {
  profile: Profile;
  tab?: Tab;
  session: SessionSnapshot;
  attached: boolean;
}

interface ResolvedConnection {
  baseUrl: string;
  token?: string;
  endpoint: ControlEndpointRecord | null;
}

function parsePort(raw: string | number | undefined): number | undefined {
  if (raw === undefined || raw === null || raw === '') {
    return undefined;
  }
  const num = typeof raw === 'number' ? raw : Number(String(raw).trim());
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    return undefined;
  }
  return num;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function findProjectRoot(): string {
  const candidates = [
    process.cwd(),
    path.resolve(__dirname, '..', '..'),
    path.resolve(__dirname, '..', '..', '..'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'package.json'))) {
      return dir;
    }
  }
  return process.cwd();
}

function resolveElectronBinary(projectRoot: string): string {
  if (process.platform === 'win32') {
    const winBin = path.join(
      projectRoot,
      'node_modules',
      'electron',
      'dist',
      'electron.exe',
    );
    if (fs.existsSync(winBin)) {
      return winBin;
    }
  }
  const unixBin = path.join(projectRoot, 'node_modules', '.bin', 'electron');
  if (fs.existsSync(unixBin)) {
    return unixBin;
  }
  return 'electron';
}

export class ControlClient {
  private readonly explicitPort?: number;
  private readonly dataDir?: string;
  private readonly explicitToken?: string;
  private readonly agentId?: string;
  private readonly allowAdminToken: boolean;
  private readonly timeoutMs: number;
  private readonly platform: PlatformAdapter;

  constructor(options: ControlClientOptions = {}) {
    this.explicitPort =
      parsePort(options.port) ?? parsePort(process.env.AIBROWSER_PORT);
    this.dataDir = options.dataDir?.trim() || process.env.AIBROWSER_DATA_DIR?.trim() || undefined;
    // IMPORTANT: Explicit agent token from --token or AIBROWSER_TOKEN must NEVER fall back to adminToken.
    const rawToken = options.token?.trim() || process.env.AIBROWSER_TOKEN?.trim() || '';
    this.explicitToken = rawToken.length > 0 ? rawToken : undefined;
    this.agentId = options.agentId?.trim() || undefined;
    this.allowAdminToken = Boolean(options.allowAdminToken) && !this.explicitToken;
    this.timeoutMs = options.timeoutMs ?? 20000;
    this.platform = getPlatformAdapter({
      dataDir: this.dataDir,
      ensureDirs: false,
    });
  }

  private async resolveConnection(): Promise<ResolvedConnection | null> {
    let endpoint: ControlEndpointRecord | null = null;
    try {
      endpoint = await this.platform.ipc.readControlEndpoint();
    } catch {
      endpoint = null;
    }

    const port = this.explicitPort ?? endpoint?.port;
    if (!port) {
      return null;
    }

    const baseUrl = this.platform.ipc.buildLocalhostUrl(port);

    // Strictly enforce: if an explicit agent token was provided, never fall back to adminToken.
    let token: string | undefined = this.explicitToken;
    if (!token && this.allowAdminToken) {
      if (endpoint && (!this.explicitPort || endpoint.port === this.explicitPort)) {
        token = endpoint.adminToken;
      }
    }

    return { baseUrl, token, endpoint };
  }

  private async request<T>(
    method: 'GET' | 'POST' | 'DELETE' | 'PUT' | 'PATCH',
    route: string,
    options: {
      body?: unknown;
      query?: Record<string, string | number | boolean | undefined>;
      profileId?: string;
      skipAuth?: boolean;
      timeoutMs?: number;
    } = {},
  ): Promise<ControlResponse<T>> {
    const conn = await this.resolveConnection();
    if (!conn) {
      return {
        ok: false,
        error: {
          code: ErrorCodes.INTERNAL_ERROR,
          message:
            'Browser control server endpoint not found. Start the browser or pass --port / AIBROWSER_PORT.',
        },
      };
    }

    let fullPath = route;
    if (options.query) {
      const params = new URLSearchParams();
      for (const [key, val] of Object.entries(options.query)) {
        if (val !== undefined && val !== '') {
          params.set(key, String(val));
        }
      }
      const qs = params.toString();
      if (qs) {
        fullPath = `${route}${route.includes('?') ? '&' : '?'}${qs}`;
      }
    }

    const url = `${conn.baseUrl}${fullPath}`;
    const headers: Record<string, string> = {};
    if (!options.skipAuth && conn.token) {
      headers[AUTH_HEADER] = `Bearer ${conn.token}`;
    }
    if (options.profileId) {
      headers[PROFILE_HEADER] = options.profileId;
    }
    if (this.agentId) {
      headers[AGENT_HEADER] = this.agentId;
    }

    try {
      const res = await this.platform.ipc.requestJson<ControlResponse<T> | T>({
        url,
        method,
        headers,
        body: options.body,
        timeoutMs: options.timeoutMs ?? this.timeoutMs,
      });

      const data = res.data;
      if (
        data &&
        typeof data === 'object' &&
        'ok' in data &&
        typeof (data as ControlResponse<T>).ok === 'boolean'
      ) {
        return data as ControlResponse<T>;
      }

      if (res.status >= 200 && res.status < 300) {
        return { ok: true, data: data as T };
      }

      return {
        ok: false,
        error: {
          code:
            res.status === 401
              ? ErrorCodes.UNAUTHORIZED
              : res.status === 400
                ? ErrorCodes.INVALID_REQUEST
                : ErrorCodes.INTERNAL_ERROR,
          message:
            typeof data === 'string' && data.length > 0
              ? data
              : `Control server responded with HTTP ${res.status}`,
        },
      };
    } catch (err) {
      return {
        ok: false,
        error: {
          code: ErrorCodes.INTERNAL_ERROR,
          message:
            err instanceof Error
              ? `Control server request failed: ${err.message}`
              : `Control server request failed: ${String(err)}`,
        },
      };
    }
  }

  async isReachable(timeoutMs = 1500): Promise<boolean> {
    const res = await this.request<HealthResponse>('GET', ControlRoutes.HEALTH, {
      skipAuth: true,
      timeoutMs,
    });
    return res.ok;
  }

  async ensureRunning(
    options: EnsureRunningOptions = {},
  ): Promise<ControlResponse<{ started: boolean; health: HealthResponse }>> {
    const existing = await this.request<HealthResponse>('GET', ControlRoutes.HEALTH, {
      skipAuth: true,
      timeoutMs: 1500,
    });
    if (existing.ok) {
      return { ok: true, data: { started: false, health: existing.data } };
    }

    if (options.attach) {
      return {
        ok: false,
        error: {
          code: ErrorCodes.INTERNAL_ERROR,
          message:
            'No running browser session is reachable to attach to (--attach / attach: true).',
        },
      };
    }

    const headless = options.headless ?? false;
    if (!headless && options.headless === undefined) {
      return {
        ok: false,
        error: {
          code: ErrorCodes.INTERNAL_ERROR,
          message:
            'Browser control server is not running. Start the browser or pass headless: true.',
        },
      };
    }

    const projectRoot = findProjectRoot();
    const electronBin = resolveElectronBinary(projectRoot);
    const targetPort = options.port ?? this.explicitPort;
    const targetDataDir = options.dataDir ?? this.dataDir;

    const args: string[] = ['.'];
    if (headless) {
      args.push('--headless');
    }
    if (targetPort) {
      args.push('--control-port', String(targetPort));
    }
    if (targetDataDir) {
      args.push('--data-dir', targetDataDir);
    }

    const env: NodeJS.ProcessEnv = { ...process.env };
    if (targetPort) {
      env.AIBROWSER_PORT = String(targetPort);
    }
    if (targetDataDir) {
      env.AIBROWSER_DATA_DIR = targetDataDir;
    }

    let spawnError: string | null = null;
    let exitedCode: number | null = null;

    const child = spawn(electronBin, args, {
      cwd: projectRoot,
      env,
      detached: true,
      stdio: 'ignore',
      windowsHide: headless,
    });

    child.once('error', (err) => {
      spawnError = err.message;
    });
    child.once('exit', (code) => {
      exitedCode = code ?? 1;
    });
    child.unref();

    const deadline = Date.now() + (options.waitTimeoutMs ?? 25000);
    while (Date.now() < deadline) {
      if (spawnError) {
        return {
          ok: false,
          error: {
            code: ErrorCodes.INTERNAL_ERROR,
            message: `Failed to spawn Electron browser process: ${spawnError}`,
          },
        };
      }
      if (exitedCode !== null) {
        return {
          ok: false,
          error: {
            code: ErrorCodes.INTERNAL_ERROR,
            message: `Electron browser process exited prematurely with code ${exitedCode}.`,
          },
        };
      }

      const health = await this.request<HealthResponse>('GET', ControlRoutes.HEALTH, {
        skipAuth: true,
        timeoutMs: 1200,
      });
      if (health.ok) {
        return { ok: true, data: { started: true, health: health.data } };
      }
      await sleep(250);
    }

    return {
      ok: false,
      error: {
        code: ErrorCodes.TIMEOUT,
        message: 'Timed out waiting for Electron browser control server /health endpoint.',
      },
    };
  }

  async openSession(
    req: OpenSessionRequest,
  ): Promise<ControlResponse<OpenSessionResult>> {
    const profileInput = req.profile?.trim();
    if (!profileInput) {
      return {
        ok: false,
        error: {
          code: ErrorCodes.PROFILE_REQUIRED,
          message:
            'Explicit profile ID or name is required to open a browser session.',
        },
      };
    }

    const wasReachable = await this.isReachable(1200);
    if (!wasReachable) {
      const ensured = await this.ensureRunning({
        headless: req.headless ?? false,
        attach: req.attach,
        dataDir: this.dataDir,
        port: this.explicitPort,
      });
      if (!ensured.ok) {
        return ensured;
      }
    }

    const selected = await this.selectProfile({ profileId: profileInput });
    if (!selected.ok) {
      return selected;
    }

    let tab: Tab | undefined;
    if (req.url && req.url.trim().length > 0) {
      const openedTab = await this.openTab({
        profileId: selected.data.id,
        url: req.url.trim(),
        activate: true,
      });
      if (!openedTab.ok) {
        return openedTab;
      }
      tab = openedTab.data;
    }

    const session = await this.getSession(selected.data.id);
    if (!session.ok) {
      return session;
    }

    return {
      ok: true,
      data: {
        profile: selected.data,
        tab,
        session: session.data,
        attached: wasReachable,
      },
    };
  }

  health(): Promise<ControlResponse<HealthResponse>> {
    return this.request<HealthResponse>('GET', ControlRoutes.HEALTH, {
      skipAuth: true,
    });
  }

  getSession(profileId?: string): Promise<ControlResponse<SessionSnapshot>> {
    return this.request<SessionSnapshot>('GET', ControlRoutes.SESSION, {
      query: profileId ? { profileId } : undefined,
      profileId,
    });
  }

  listProfiles(): Promise<ControlResponse<Profile[]>> {
    return this.request<Profile[]>('GET', ControlRoutes.PROFILES);
  }

  createProfile(req: CreateProfileRequest): Promise<ControlResponse<Profile>> {
    return this.request<Profile>('POST', ControlRoutes.PROFILES, { body: req });
  }

  selectProfile(req: SelectProfileRequest): Promise<ControlResponse<Profile>> {
    return this.request<Profile>('POST', ControlRoutes.PROFILES_SELECT, {
      body: req,
      profileId: req.profileId,
    });
  }

  listTabs(profileId: string): Promise<ControlResponse<Tab[]>> {
    return this.request<Tab[]>('GET', ControlRoutes.TABS, {
      query: { profileId },
      profileId,
    });
  }

  openTab(req: CreateTabRequest): Promise<ControlResponse<Tab>> {
    return this.request<Tab>('POST', ControlRoutes.TABS, {
      body: req,
      profileId: req.profileId,
    });
  }

  closeTab(tabId: string, profileId?: string): Promise<ControlResponse<void>> {
    return this.request<void>(
      'DELETE',
      buildRoute(ControlRoutes.TAB_BY_ID, { id: tabId }),
      {
        query: profileId ? { profileId } : undefined,
        profileId,
      },
    );
  }

  activateTab(tabId: string, profileId?: string): Promise<ControlResponse<Tab>> {
    return this.request<Tab>(
      'POST',
      buildRoute(ControlRoutes.TAB_ACTIVATE, { id: tabId }),
      {
        body: profileId ? { profileId } : {},
        profileId,
      },
    );
  }

  navigate(req: NavigateRequest): Promise<ControlResponse<NavigateResponse>> {
    return this.request<NavigateResponse>('POST', ControlRoutes.NAVIGATE, {
      body: req,
      profileId: req.profileId,
    });
  }

  readPage(req: PageReadRequest): Promise<ControlResponse<PageReadResponse>> {
    return this.request<PageReadResponse>('POST', ControlRoutes.PAGE_READ, {
      body: req,
      profileId: req.profileId,
    });
  }

  click(req: PageClickRequest): Promise<ControlResponse<PageClickResponse>> {
    return this.request<PageClickResponse>('POST', ControlRoutes.PAGE_CLICK, {
      body: req,
      profileId: req.profileId,
      timeoutMs: req.timeoutMs ? Math.max(this.timeoutMs, req.timeoutMs + 5000) : undefined,
    });
  }

  type(req: PageTypeRequest): Promise<ControlResponse<PageTypeResponse>> {
    return this.request<PageTypeResponse>('POST', ControlRoutes.PAGE_TYPE, {
      body: req,
      profileId: req.profileId,
      timeoutMs: req.timeoutMs ? Math.max(this.timeoutMs, req.timeoutMs + 5000) : undefined,
    });
  }

  waitFor(req: PageWaitRequest): Promise<ControlResponse<PageWaitResponse>> {
    return this.request<PageWaitResponse>('POST', ControlRoutes.PAGE_WAIT, {
      body: req,
      profileId: req.profileId,
      timeoutMs: req.timeoutMs ? Math.max(this.timeoutMs, req.timeoutMs + 5000) : undefined,
    });
  }

  screenshot(
    req: PageScreenshotRequest,
  ): Promise<ControlResponse<PageScreenshotResponse>> {
    return this.request<PageScreenshotResponse>(
      'POST',
      ControlRoutes.PAGE_SCREENSHOT,
      {
        body: req,
        profileId: req.profileId,
      },
    );
  }

  listAgents(): Promise<ControlResponse<AgentPrincipal[]>> {
    return this.request<AgentPrincipal[]>('GET', ControlRoutes.AGENTS);
  }

  createAgent(
    req: CreateAgentRequest,
  ): Promise<ControlResponse<AgentCreateResult>> {
    return this.request<AgentCreateResult>('POST', ControlRoutes.AGENTS, {
      body: req,
    });
  }

  revokeAgent(
    agentId: string,
  ): Promise<ControlResponse<AgentPrincipal | void>> {
    return this.request<AgentPrincipal | void>(
      'DELETE',
      buildRoute(ControlRoutes.AGENT_BY_ID, { id: agentId }),
    );
  }

  async listApprovals(
    status?: ApprovalStatus,
  ): Promise<ControlResponse<ApprovalRequest[]>> {
    const res = await this.request<ApprovalRequest[]>(
      'GET',
      ControlRoutes.APPROVALS,
      {
        query: status ? { status } : undefined,
      },
    );
    if (res.ok && status) {
      return {
        ok: true,
        data: res.data.filter((item) => item.status === status),
      };
    }
    return res;
  }

  resolveApproval(
    id: string,
    req: ResolveApprovalRequest,
  ): Promise<ControlResponse<ApprovalRequest>> {
    return this.request<ApprovalRequest>(
      'POST',
      buildRoute(ControlRoutes.APPROVAL_RESOLVE, { id }),
      { body: req },
    );
  }

  queryLogs(q?: LogsQuery): Promise<ControlResponse<AuditEntry[]>> {
    return this.request<AuditEntry[]>('GET', ControlRoutes.LOGS, {
      query: q
        ? {
            profileId: q.profileId,
            agentId: q.agentId,
            limit: q.limit,
          }
        : undefined,
    });
  }

  vpnStatus(): Promise<ControlResponse<VpnState>> {
    return this.request<VpnState>('GET', ControlRoutes.VPN_STATUS);
  }

  vpnConfigure(req: VpnConfigureRequest): Promise<ControlResponse<VpnState>> {
    return this.request<VpnState>('POST', ControlRoutes.VPN_CONFIGURE, {
      body: req,
    });
  }

  vpnConnect(): Promise<ControlResponse<VpnState>> {
    return this.request<VpnState>('POST', ControlRoutes.VPN_CONNECT, {
      body: {},
    });
  }

  vpnDisconnect(): Promise<ControlResponse<VpnState>> {
    return this.request<VpnState>('POST', ControlRoutes.VPN_DISCONNECT, {
      body: {},
    });
  }

  vpnKillswitch(req: VpnKillswitchRequest): Promise<ControlResponse<VpnState>> {
    return this.request<VpnState>('POST', ControlRoutes.VPN_KILLSWITCH, {
      body: req,
    });
  }

  dataSaverStatus(
    profileId?: string,
  ): Promise<ControlResponse<DataSaverStatusResponse>> {
    return this.request<DataSaverStatusResponse>(
      'GET',
      ControlRoutes.DATASAVER_STATUS,
      {
        query: profileId ? { profileId } : undefined,
        profileId,
      },
    );
  }

  dataSaverConfigure(
    req: DataSaverConfigureRequest,
  ): Promise<ControlResponse<DataSaverStatusResponse>> {
    return this.request<DataSaverStatusResponse>(
      'POST',
      ControlRoutes.DATASAVER_CONFIGURE,
      {
        body: req,
        profileId: req.profileId,
      },
    );
  }

  dataSaverReset(profileId?: string): Promise<ControlResponse<void>> {
    return this.request<void>('POST', ControlRoutes.DATASAVER_RESET, {
      body: profileId ? { profileId } : {},
      profileId,
    });
  }

  adblockStatus(profileId?: string): Promise<ControlResponse<AdblockStatus>> {
    return this.request<AdblockStatus>('GET', ControlRoutes.ADBLOCK_STATUS, {
      query: profileId ? { profileId } : undefined,
      profileId,
    });
  }

  adblockConfigure(
    req: AdblockConfigureRequest & { profileId?: string },
  ): Promise<ControlResponse<AdblockStatus>> {
    return this.request<AdblockStatus>('POST', ControlRoutes.ADBLOCK_CONFIGURE, {
      body: req,
      profileId: req.profileId,
    });
  }
}
