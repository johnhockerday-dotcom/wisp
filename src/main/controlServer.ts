import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { IpcTransport } from '../platform/types';
import {
  AGENT_HEADER,
  AUTH_HEADER,
  ControlRoutes,
  PROFILE_HEADER,
  type AdblockConfigureRequest,
  type CreateAgentRequest,
  type CreateProfileRequest,
  type CreateTabRequest,
  type DataSaverConfigureRequest,
  type HealthResponse,
  type LogsQuery,
  type NavigateRequest,
  type PageClickRequest,
  type PageReadRequest,
  type PageScreenshotRequest,
  type PageTypeRequest,
  type PageWaitRequest,
  type ResolveApprovalRequest,
  type SelectProfileRequest,
  type UpsertAiProviderRequest,
  type VpnConfigureRequest,
  type VpnKillswitchRequest,
} from '../shared/protocol';
import {
  ErrorCodes,
  type ActionCategory,
  type AgentPrincipal,
  type AiChatRequest,
  type ControlResponse,
  type ErrorCode,
  type Profile,
  type RiskLevel,
} from '../shared/types';
import { BrowserManagerError, type BrowserManager } from './browserManager';
import { PageControllerError } from './pageController';
import type { ProfileManager } from './profiles';
import {
  AgentRegistry,
  ApprovalManager,
  AuditLogger,
  classifyActionRisk,
} from './security';

export interface ControlServerOptions {
  port: number;
  ipc: IpcTransport;
  profileManager: ProfileManager;
  browserManager: BrowserManager;
  agentRegistry: AgentRegistry;
  approvalManager: ApprovalManager;
  auditLogger: AuditLogger;
  version?: string;
}

interface AuthContext {
  isAdmin: boolean;
  actorType: 'user' | 'agent' | 'system';
  actorId: string;
  agent: AgentPrincipal | null;
}

class HttpError extends Error {
  readonly status: number;
  readonly code: ErrorCode;
  readonly details?: unknown;

  constructor(
    status: number,
    code: ErrorCode,
    message: string,
    details?: unknown,
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function sendJson(
  res: ServerResponse,
  status: number,
  payload: ControlResponse<unknown>,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(body, 'utf8')),
    'cache-control': 'no-store',
  });
  res.end(body);
}

async function readJsonBody(
  req: IncomingMessage,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  const maxBytes = 2 * 1024 * 1024;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > maxBytes) {
      throw new HttpError(
        400,
        ErrorCodes.INVALID_REQUEST,
        'Request body exceeds 2MB limit.',
      );
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};

  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('JSON body must be an object.');
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw new HttpError(
      400,
      ErrorCodes.INVALID_REQUEST,
      'Invalid JSON body',
    );
  }
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class ControlServer {
  private readonly requestedPort: number;
  private readonly ipc: IpcTransport;
  private readonly profileManager: ProfileManager;
  private readonly browserManager: BrowserManager;
  private readonly agentRegistry: AgentRegistry;
  private readonly approvalManager: ApprovalManager;
  private readonly auditLogger: AuditLogger;
  private readonly version: string;
  private readonly adminToken: string;
  private readonly startedAtMs = Date.now();

  private server: http.Server | null = null;
  private actualPort: number | null = null;

  constructor(options: ControlServerOptions) {
    this.requestedPort = options.port;
    this.ipc = options.ipc;
    this.profileManager = options.profileManager;
    this.browserManager = options.browserManager;
    this.agentRegistry = options.agentRegistry;
    this.approvalManager = options.approvalManager;
    this.auditLogger = options.auditLogger;
    this.version = options.version || '0.1.0';
    this.adminToken = `admtok_${crypto.randomBytes(24).toString('hex')}`;
  }

  getAdminToken(): string {
    return this.adminToken;
  }

  getPort(): number | null {
    return this.actualPort;
  }

  async start(): Promise<{ port: number; baseUrl: string }> {
    if (this.server) {
      const port = this.actualPort ?? this.requestedPort;
      return { port, baseUrl: this.ipc.buildLocalhostUrl(port) };
    }

    const server = http.createServer((req, res) => {
      void this.handleRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.requestedPort, '127.0.0.1', () => {
        server.removeListener('error', reject);
        resolve();
      });
    });

    const address = server.address();
    if (!address || typeof address === 'string') {
      throw new Error('Failed to bind local control server.');
    }

    this.server = server;
    this.actualPort = address.port;
    const baseUrl = this.ipc.buildLocalhostUrl(address.port);

    await this.ipc.writeControlEndpoint({
      host: '127.0.0.1',
      port: address.port,
      baseUrl,
      pid: process.pid,
      startedAt: new Date(this.startedAtMs).toISOString(),
      adminToken: this.adminToken,
    });

    return { port: address.port, baseUrl };
  }

  async stop(): Promise<void> {
    if (this.server) {
      const srv = this.server;
      this.server = null;
      this.actualPort = null;
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
      });
    }
    await this.ipc.clearControlEndpoint().catch(() => undefined);
  }

  private authenticateRequest(req: IncomingMessage): AuthContext {
    const rawHeader = req.headers[AUTH_HEADER];
    const headerVal = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    if (!headerVal || typeof headerVal !== 'string') {
      throw new HttpError(
        401,
        ErrorCodes.UNAUTHORIZED,
        'Missing Authorization: Bearer <token> header.',
      );
    }

    const match = /^\s*Bearer\s+(.+)\s*$/i.exec(headerVal);
    if (!match || !match[1]) {
      throw new HttpError(
        401,
        ErrorCodes.UNAUTHORIZED,
        'Malformed Authorization header. Expected Bearer <token>.',
      );
    }

    const token = match[1].trim();
    if (timingSafeStringEqual(token, this.adminToken)) {
      return {
        isAdmin: true,
        actorType: 'user',
        actorId: 'local_admin',
        agent: null,
      };
    }

    const agent = this.agentRegistry.authenticate(token);
    if (!agent) {
      throw new HttpError(
        401,
        ErrorCodes.UNAUTHORIZED,
        'Invalid or revoked agent bearer token.',
      );
    }

    const claimedAgentId = req.headers[AGENT_HEADER];
    if (
      typeof claimedAgentId === 'string' &&
      claimedAgentId.trim() &&
      claimedAgentId.trim() !== agent.id
    ) {
      throw new HttpError(
        401,
        ErrorCodes.UNAUTHORIZED,
        'Token does not match x-agent-id header.',
      );
    }

    return {
      isAdmin: false,
      actorType: 'agent',
      actorId: agent.id,
      agent,
    };
  }

  private requireAdmin(auth: AuthContext): void {
    if (!auth.isAdmin) {
      throw new HttpError(
        403,
        ErrorCodes.ACTION_NOT_ALLOWED,
        'Administrative token is required for this endpoint.',
      );
    }
  }

  private extractProfileSelector(
    req: IncomingMessage,
    urlObj: URL,
    body: Record<string, unknown>,
  ): string | undefined {
    const fromBody =
      typeof body.profileId === 'string'
        ? body.profileId
        : typeof body.profile === 'string'
          ? body.profile
          : undefined;
    if (fromBody !== undefined) return fromBody;

    const fromQuery =
      urlObj.searchParams.get('profileId') ??
      urlObj.searchParams.get('profile');
    if (fromQuery !== null) return fromQuery;

    const fromHeader = req.headers[PROFILE_HEADER];
    if (typeof fromHeader === 'string') return fromHeader;
    return undefined;
  }

  private resolveAndAuthorizeProfile(
    auth: AuthContext,
    selector: string | undefined,
  ): Profile {
    const resolved = this.profileManager.resolveProfileStrict(selector);
    if (!resolved.ok) {
      const status =
        resolved.code === ErrorCodes.PROFILE_REQUIRED
          ? 400
          : resolved.code === ErrorCodes.PROFILE_NOT_FOUND
            ? 404
            : 409;
      throw new HttpError(status, resolved.code, resolved.message, {
        matches: resolved.matches?.map((p) => ({ id: p.id, name: p.name })),
      });
    }

    if (
      !auth.isAdmin &&
      auth.agent &&
      !this.agentRegistry.canAccessProfile(auth.agent, resolved.profile.id)
    ) {
      throw new HttpError(
        403,
        ErrorCodes.PROFILE_ACCESS_DENIED,
        `Agent "${auth.agent.name}" (${auth.agent.id}) is not permitted to access profile "${resolved.profile.name}" (${resolved.profile.id}).`,
      );
    }

    return resolved.profile;
  }

  private async enforceActionPolicy(params: {
    auth: AuthContext;
    profile: Profile;
    tabId?: string;
    action: 'click' | 'type' | 'navigate';
    url?: string;
    role?: string;
    name?: string;
    label?: string;
    text?: string;
    selector?: string;
    submit?: boolean;
    approvalId?: string;
    waitTimeoutMs?: number;
  }): Promise<{ category: ActionCategory; riskLevel: RiskLevel }> {
    const risk = classifyActionRisk({
      action: params.action,
      url: params.url,
      role: params.role,
      name: params.name,
      label: params.label,
      text: params.text,
      selector: params.selector,
      submit: params.submit,
    });

    if (params.auth.isAdmin || !params.auth.agent) {
      return { category: risk.category, riskLevel: risk.riskLevel };
    }

    const agent = params.auth.agent;
    if (!this.agentRegistry.canPerformAction(agent, risk.category)) {
      throw new HttpError(
        403,
        ErrorCodes.ACTION_NOT_ALLOWED,
        `Agent "${agent.name}" is not allowed to perform "${risk.category}" actions.`,
        { category: risk.category, riskLevel: risk.riskLevel, reason: risk.reason },
      );
    }

    const needsApproval =
      risk.requiresApprovalByDefault ||
      agent.requiresApprovalFor.includes(risk.category);

    if (!needsApproval) {
      return { category: risk.category, riskLevel: risk.riskLevel };
    }

    if (params.approvalId) {
      const existing = this.approvalManager.getApproval(params.approvalId);
      if (existing?.status === 'denied') {
        throw new HttpError(
          403,
          ErrorCodes.APPROVAL_DENIED,
          `Approval "${params.approvalId}" was denied.`,
          { approvalId: params.approvalId },
        );
      }
      const consumed = this.approvalManager.consumeApprovedGrant(
        params.approvalId,
        agent.id,
        params.profile.id,
        risk.category,
      );
      if (!consumed) {
        throw new HttpError(
          403,
          ErrorCodes.APPROVAL_REQUIRED,
          `Approval "${params.approvalId}" is not valid, not approved, already consumed, or scoped to a different agent/profile/action.`,
          {
            approvalId: params.approvalId,
            category: risk.category,
            riskLevel: risk.riskLevel,
          },
        );
      }
      return { category: risk.category, riskLevel: risk.riskLevel };
    }

    const summary = `${params.action.toUpperCase()} (${risk.category}): ${
      params.name ||
      params.label ||
      params.text ||
      params.selector ||
      params.url ||
      'page interaction'
    }`;

    const pending = this.approvalManager.createPendingApproval({
      agentId: agent.id,
      agentName: agent.name,
      profileId: params.profile.id,
      tabId: params.tabId,
      actionCategory: risk.category,
      riskLevel: risk.riskLevel,
      summary,
      targetUrl: params.url,
      targetSelector: params.selector,
      targetText: params.action === 'click' ? params.text || params.name : params.label,
    });

    if (this.browserManager.isHeadless()) {
      throw new HttpError(
        403,
        ErrorCodes.APPROVAL_REQUIRED,
        `Human approval required for ${risk.category} action (${risk.reason}).`,
        {
          approvalId: pending.id,
          category: risk.category,
          riskLevel: risk.riskLevel,
          summary: pending.summary,
        },
      );
    }

    const resolved = await this.approvalManager.waitForResolution(
      pending.id,
      params.waitTimeoutMs ?? 30_000,
    );

    if (resolved.status === 'approved') {
      const ok = this.approvalManager.consumeApprovedGrant(
        pending.id,
        agent.id,
        params.profile.id,
        risk.category,
      );
      if (ok) {
        return { category: risk.category, riskLevel: risk.riskLevel };
      }
    }

    if (resolved.status === 'denied') {
      throw new HttpError(
        403,
        ErrorCodes.APPROVAL_DENIED,
        resolved.reason || 'Action was denied by the user.',
        { approvalId: pending.id, category: risk.category },
      );
    }

    throw new HttpError(
      403,
      ErrorCodes.APPROVAL_REQUIRED,
      `Approval timed out or still pending for ${risk.category} action.`,
      {
        approvalId: pending.id,
        category: risk.category,
        riskLevel: risk.riskLevel,
        summary: pending.summary,
      },
    );
  }

  private async handleRequest(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const method = (req.method || 'GET').toUpperCase();
    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = urlObj.pathname;

    let auth: AuthContext = {
      isAdmin: false,
      actorType: 'system',
      actorId: 'unauthenticated',
      agent: null,
    };
    let resolvedProfileId: string | undefined;
    let resolvedTabId: string | undefined;
    let actionCategory: ActionCategory | undefined;
    let riskLevel: RiskLevel | undefined;
    let auditPayload: Record<string, unknown> | undefined;

    try {
      if (method === 'GET' && pathname === ControlRoutes.HEALTH) {
        const health: HealthResponse = {
          status: 'ok',
          version: this.version,
          headless: this.browserManager.isHeadless(),
          pid: process.pid,
          uptimeSeconds: Math.round((Date.now() - this.startedAtMs) / 1000),
        };
        sendJson(res, 200, { ok: true, data: health });
        return;
      }

      auth = this.authenticateRequest(req);
      const body =
        method === 'POST' || method === 'PUT' || method === 'PATCH'
          ? await readJsonBody(req)
          : {};

      auditPayload = {
        method,
        path: pathname,
        query: Object.fromEntries(urlObj.searchParams.entries()),
        body:
          pathname === ControlRoutes.PAGE_TYPE && body.isSecret
            ? { ...body, text: '[REDACTED_SECRET]' }
            : body,
      };

      // Route dispatch
      const result = await this.dispatchRoute({
        method,
        pathname,
        urlObj,
        req,
        body,
        auth,
        setAuditMeta: (meta) => {
          if (meta.profileId) resolvedProfileId = meta.profileId;
          if (meta.tabId) resolvedTabId = meta.tabId;
          if (meta.actionCategory) actionCategory = meta.actionCategory;
          if (meta.riskLevel) riskLevel = meta.riskLevel;
        },
      });

      this.auditLogger.log({
        actorType: auth.actorType,
        actorId: auth.actorId,
        profileId: resolvedProfileId,
        tabId: resolvedTabId,
        action: `${method} ${pathname}`,
        actionCategory,
        riskLevel,
        status: 'ok',
        details: auditPayload,
      });

      sendJson(res, 200, { ok: true, data: result });
    } catch (err) {
      let status = 500;
      let code: ErrorCode = ErrorCodes.INTERNAL_ERROR;
      const auditMessage = err instanceof Error ? err.message : String(err);
      let clientMessage = 'Internal server error';
      let details: unknown;

      if (err instanceof HttpError) {
        status = err.status;
        code = err.code;
        clientMessage = err.message;
        details = err.details;
      } else if (
        err instanceof BrowserManagerError ||
        err instanceof PageControllerError
      ) {
        code = err.code;
        clientMessage = err.message;
        details = err.details;
        if (code === ErrorCodes.PROFILE_NOT_FOUND || code === ErrorCodes.TAB_NOT_FOUND) {
          status = 404;
        } else if (code === ErrorCodes.ELEMENT_NOT_FOUND) {
          status = 404;
        } else if (code === ErrorCodes.TIMEOUT) {
          status = 408;
        } else if (code === ErrorCodes.INVALID_REQUEST) {
          status = 400;
        } else if (
          code === ErrorCodes.ACTION_NOT_ALLOWED ||
          code === ErrorCodes.VPN_BLOCKED
        ) {
          status = 403;
        }
      }

      const logStatus =
        code === ErrorCodes.APPROVAL_REQUIRED
          ? 'pending_approval'
          : status === 401 || status === 403
            ? 'denied'
            : 'error';

      this.auditLogger.log({
        actorType: auth.actorType,
        actorId: auth.actorId,
        profileId: resolvedProfileId,
        tabId: resolvedTabId,
        action: `${method} ${pathname}`,
        actionCategory,
        riskLevel,
        status: logStatus,
        errorCode: code,
        details: {
          ...(auditPayload || { method, path: pathname }),
          error: auditMessage,
          ...(details !== undefined ? { details } : {}),
        },
      });

      sendJson(res, status, {
        ok: false,
        error: {
          code,
          message: clientMessage,
          ...(details !== undefined ? { details } : {}),
        },
      });
    }
  }

  private async dispatchRoute(ctx: {
    method: string;
    pathname: string;
    urlObj: URL;
    req: IncomingMessage;
    body: Record<string, unknown>;
    auth: AuthContext;
    setAuditMeta: (meta: {
      profileId?: string;
      tabId?: string;
      actionCategory?: ActionCategory;
      riskLevel?: RiskLevel;
    }) => void;
  }): Promise<unknown> {
    const { method, pathname, urlObj, req, body, auth, setAuditMeta } = ctx;

    // Profiles
    if (method === 'GET' && pathname === ControlRoutes.PROFILES) {
      return this.profileManager.listProfiles();
    }

    if (method === 'POST' && pathname === ControlRoutes.PROFILES) {
      this.requireAdmin(auth);
      const payload = body as unknown as CreateProfileRequest;
      if (!payload.name || typeof payload.name !== 'string') {
        throw new HttpError(
          400,
          ErrorCodes.INVALID_REQUEST,
          'Profile name is required.',
        );
      }
      const created = await this.browserManager.createProfile(
        payload.name,
        payload.userAgent,
      );
      setAuditMeta({ profileId: created.id });
      return created;
    }

    if (method === 'POST' && pathname === ControlRoutes.PROFILES_SELECT) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      setAuditMeta({ profileId: profile.id });
      return await this.browserManager.selectProfile(profile.id);
    }

    // Session
    if (method === 'GET' && pathname === ControlRoutes.SESSION) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      if (selector !== undefined) {
        const profile = this.resolveAndAuthorizeProfile(auth, selector);
        setAuditMeta({ profileId: profile.id });
        return this.browserManager.getSnapshot(profile.id);
      }
      const active = this.profileManager.getActiveProfile();
      if (
        active &&
        !auth.isAdmin &&
        auth.agent &&
        !this.agentRegistry.canAccessProfile(auth.agent, active.id)
      ) {
        throw new HttpError(
          403,
          ErrorCodes.PROFILE_ACCESS_DENIED,
          `Agent "${auth.agent.name}" cannot access active profile "${active.id}". Specify an allowed ?profileId=.`,
        );
      }
      return this.browserManager.getSnapshot();
    }

    if (method === 'POST' && pathname === ControlRoutes.SESSION) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      setAuditMeta({ profileId: profile.id });
      await this.browserManager.selectProfile(profile.id);
      if (typeof body.url === 'string' && body.url.trim()) {
        await this.browserManager.navigate(profile.id, body.url);
      }
      return this.browserManager.getSnapshot(profile.id);
    }

    // Tabs
    if (method === 'GET' && pathname === ControlRoutes.TABS) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      setAuditMeta({ profileId: profile.id });
      return this.browserManager.getTabsForProfile(profile.id);
    }

    if (method === 'POST' && pathname === ControlRoutes.TABS) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      const payload = body as unknown as CreateTabRequest;
      const tab = await this.browserManager.openTab(
        profile.id,
        payload.url,
        payload.activate ?? true,
      );
      setAuditMeta({ profileId: profile.id, tabId: tab.id });
      return tab;
    }

    const tabActivateMatch = /^\/tabs\/([^/]+)\/activate$/.exec(pathname);
    if (method === 'POST' && tabActivateMatch) {
      const tabId = decodeURIComponent(tabActivateMatch[1]);
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      setAuditMeta({ profileId: profile.id, tabId });
      return this.browserManager.activateTab(profile.id, tabId);
    }

    const tabByIdMatch = /^\/tabs\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && tabByIdMatch) {
      const tabId = decodeURIComponent(tabByIdMatch[1]);
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      setAuditMeta({ profileId: profile.id, tabId });
      await this.browserManager.closeTab(profile.id, tabId);
      return { closed: true, tabId };
    }

    // Navigate
    if (method === 'POST' && pathname === ControlRoutes.NAVIGATE) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      const payload = body as unknown as NavigateRequest;
      if (!payload.url || typeof payload.url !== 'string') {
        throw new HttpError(
          400,
          ErrorCodes.INVALID_REQUEST,
          'url is required for navigate.',
        );
      }

      const riskMeta = await this.enforceActionPolicy({
        auth,
        profile,
        tabId: payload.tabId,
        action: 'navigate',
        url: payload.url,
        approvalId:
          typeof body.approvalId === 'string' ? body.approvalId : undefined,
      });

      const targetTabId =
        payload.tabId ||
        this.browserManager.getManagedTab(profile.id)?.tab.id;
      setAuditMeta({
        profileId: profile.id,
        tabId: targetTabId,
        actionCategory: riskMeta.category,
        riskLevel: riskMeta.riskLevel,
      });

      if (targetTabId) this.browserManager.markAgentTabActive(targetTabId);
      try {
        return await this.browserManager.navigate(
          profile.id,
          payload.url,
          payload.tabId,
        );
      } finally {
        if (targetTabId) this.browserManager.unmarkAgentTabActive(targetTabId);
      }
    }

    // Page endpoints
    if (method === 'POST' && pathname === ControlRoutes.PAGE_READ) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      const payload = body as unknown as PageReadRequest;
      const { tab, view } = this.browserManager.getTabView(
        profile.id,
        payload.tabId,
      );
      setAuditMeta({
        profileId: profile.id,
        tabId: tab.id,
        actionCategory: 'low_risk',
        riskLevel: 'low',
      });
      this.browserManager.markAgentTabActive(tab.id);
      try {
        return await this.browserManager.getPageController().readPage(view, {
          profileId: profile.id,
          tabId: tab.id,
          includeHtml: payload.includeHtml,
          maxChars: payload.maxChars,
        });
      } finally {
        this.browserManager.unmarkAgentTabActive(tab.id);
      }
    }

    if (method === 'POST' && pathname === ControlRoutes.PAGE_CLICK) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      const payload = body as unknown as PageClickRequest;
      const { tab, view } = this.browserManager.getTabView(
        profile.id,
        payload.tabId,
      );

      const riskMeta = await this.enforceActionPolicy({
        auth,
        profile,
        tabId: tab.id,
        action: 'click',
        url: view.webContents.getURL(),
        role: payload.role,
        name: payload.name,
        text: payload.text,
        selector: payload.selector,
        approvalId: payload.approvalId,
        waitTimeoutMs: payload.timeoutMs,
      });

      setAuditMeta({
        profileId: profile.id,
        tabId: tab.id,
        actionCategory: riskMeta.category,
        riskLevel: riskMeta.riskLevel,
      });

      this.browserManager.markAgentTabActive(tab.id);
      try {
        return await this.browserManager
          .getPageController()
          .click(view, { ...payload, tabId: tab.id });
      } finally {
        this.browserManager.unmarkAgentTabActive(tab.id);
      }
    }

    if (method === 'POST' && pathname === ControlRoutes.PAGE_TYPE) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      const payload = body as unknown as PageTypeRequest;
      if (typeof payload.text !== 'string') {
        throw new HttpError(
          400,
          ErrorCodes.INVALID_REQUEST,
          'text string is required for /page/type.',
        );
      }

      const { tab, view } = this.browserManager.getTabView(
        profile.id,
        payload.tabId,
      );

      const riskMeta = await this.enforceActionPolicy({
        auth,
        profile,
        tabId: tab.id,
        action: 'type',
        url: view.webContents.getURL(),
        label: payload.label,
        selector: payload.selector,
        submit: payload.submit,
        approvalId: payload.approvalId,
        waitTimeoutMs: payload.timeoutMs,
      });

      setAuditMeta({
        profileId: profile.id,
        tabId: tab.id,
        actionCategory: riskMeta.category,
        riskLevel: riskMeta.riskLevel,
      });

      this.browserManager.markAgentTabActive(tab.id);
      try {
        return await this.browserManager
          .getPageController()
          .type(view, { ...payload, tabId: tab.id });
      } finally {
        this.browserManager.unmarkAgentTabActive(tab.id);
      }
    }

    if (method === 'POST' && pathname === ControlRoutes.PAGE_WAIT) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      const payload = body as unknown as PageWaitRequest;
      const { tab, view } = this.browserManager.getTabView(
        profile.id,
        payload.tabId,
      );
      setAuditMeta({
        profileId: profile.id,
        tabId: tab.id,
        actionCategory: 'low_risk',
        riskLevel: 'low',
      });
      this.browserManager.markAgentTabActive(tab.id);
      try {
        return await this.browserManager
          .getPageController()
          .waitFor(view, { ...payload, tabId: tab.id });
      } finally {
        this.browserManager.unmarkAgentTabActive(tab.id);
      }
    }

    if (method === 'POST' && pathname === ControlRoutes.PAGE_SCREENSHOT) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = this.resolveAndAuthorizeProfile(auth, selector);
      const payload = body as unknown as PageScreenshotRequest;
      const { tab, view } = this.browserManager.getTabView(
        profile.id,
        payload.tabId,
      );
      setAuditMeta({
        profileId: profile.id,
        tabId: tab.id,
        actionCategory: 'low_risk',
        riskLevel: 'low',
      });
      this.browserManager.markAgentTabActive(tab.id);
      try {
        return await this.browserManager
          .getPageController()
          .screenshot(view, { fullPage: payload.fullPage, tabId: tab.id });
      } finally {
        this.browserManager.unmarkAgentTabActive(tab.id);
      }
    }

    // Agents
    if (method === 'GET' && pathname === ControlRoutes.AGENTS) {
      this.requireAdmin(auth);
      return this.agentRegistry.listAgents();
    }

    if (method === 'POST' && pathname === ControlRoutes.AGENTS) {
      this.requireAdmin(auth);
      const payload = body as unknown as CreateAgentRequest;
      if (
        !payload.name ||
        !Array.isArray(payload.allowedProfileIds) ||
        !Array.isArray(payload.allowedActions)
      ) {
        throw new HttpError(
          400,
          ErrorCodes.INVALID_REQUEST,
          'CreateAgentRequest requires name, allowedProfileIds[], and allowedActions[].',
        );
      }
      return this.agentRegistry.createAgent(payload);
    }

    const agentByIdMatch = /^\/agents\/([^/]+)$/.exec(pathname);
    if (method === 'DELETE' && agentByIdMatch) {
      this.requireAdmin(auth);
      const agentId = decodeURIComponent(agentByIdMatch[1]);
      const revoked = this.agentRegistry.revokeAgent(agentId);
      if (!revoked) {
        throw new HttpError(
          404,
          ErrorCodes.INVALID_REQUEST,
          `Agent "${agentId}" not found.`,
        );
      }
      return revoked;
    }

    // Approvals
    if (method === 'GET' && pathname === ControlRoutes.APPROVALS) {
      const all = this.approvalManager.listApprovals();
      if (auth.isAdmin || !auth.agent) {
        return all;
      }
      return all.filter((a) => a.agentId === auth.agent!.id);
    }

    const approvalResolveMatch = /^\/approvals\/([^/]+)\/resolve$/.exec(
      pathname,
    );
    if (method === 'POST' && approvalResolveMatch) {
      this.requireAdmin(auth);
      const approvalId = decodeURIComponent(approvalResolveMatch[1]);
      const payload = body as unknown as ResolveApprovalRequest;
      if (payload.decision !== 'approved' && payload.decision !== 'denied') {
        throw new HttpError(
          400,
          ErrorCodes.INVALID_REQUEST,
          'decision must be "approved" or "denied".',
        );
      }
      const updated = this.approvalManager.resolveApproval(
        approvalId,
        payload.decision,
        auth.actorId,
        payload.reason,
      );
      if (!updated) {
        throw new HttpError(
          404,
          ErrorCodes.INVALID_REQUEST,
          `Pending approval "${approvalId}" not found or already resolved.`,
        );
      }
      return updated;
    }

    // Logs
    if (method === 'GET' && pathname === ControlRoutes.LOGS) {
      const q: LogsQuery = {
        profileId: urlObj.searchParams.get('profileId') || undefined,
        agentId: urlObj.searchParams.get('agentId') || undefined,
        limit: urlObj.searchParams.get('limit')
          ? Number.parseInt(urlObj.searchParams.get('limit')!, 10)
          : undefined,
      };
      return this.auditLogger.query(q);
    }

    // VPN routes (Wave 3 hooks)
    if (method === 'GET' && pathname === ControlRoutes.VPN_STATUS) {
      return this.browserManager.getVpnState();
    }
    if (method === 'POST' && pathname === ControlRoutes.VPN_CONFIGURE) {
      this.requireAdmin(auth);
      const vpn = this.browserManager.getVpnService();
      if (!vpn) {
        throw new HttpError(
          501,
          ErrorCodes.INTERNAL_ERROR,
          'VPN service is not initialized yet.',
        );
      }
      const next = await vpn.configure(body as unknown as VpnConfigureRequest);
      this.browserManager.emitStateChanged();
      return next;
    }
    if (method === 'POST' && pathname === ControlRoutes.VPN_CONNECT) {
      this.requireAdmin(auth);
      const vpn = this.browserManager.getVpnService();
      if (!vpn) {
        throw new HttpError(
          501,
          ErrorCodes.INTERNAL_ERROR,
          'VPN service is not initialized yet.',
        );
      }
      const next = await vpn.connect();
      this.browserManager.emitStateChanged();
      return next;
    }
    if (method === 'POST' && pathname === ControlRoutes.VPN_DISCONNECT) {
      this.requireAdmin(auth);
      const vpn = this.browserManager.getVpnService();
      if (!vpn) {
        throw new HttpError(
          501,
          ErrorCodes.INTERNAL_ERROR,
          'VPN service is not initialized yet.',
        );
      }
      const next = await vpn.disconnect();
      this.browserManager.emitStateChanged();
      return next;
    }
    if (method === 'POST' && pathname === ControlRoutes.VPN_KILLSWITCH) {
      this.requireAdmin(auth);
      const vpn = this.browserManager.getVpnService();
      if (!vpn) {
        throw new HttpError(
          501,
          ErrorCodes.INTERNAL_ERROR,
          'VPN service is not initialized yet.',
        );
      }
      const payload = body as unknown as VpnKillswitchRequest;
      const next = await vpn.setKillSwitch(Boolean(payload.enabled));
      this.browserManager.emitStateChanged();
      return next;
    }

    // Data Saver routes
    if (method === 'GET' && pathname === ControlRoutes.DATASAVER_STATUS) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = selector
        ? this.resolveAndAuthorizeProfile(auth, selector)
        : this.profileManager.getActiveProfile()!;
      setAuditMeta({ profileId: profile.id });
      return this.browserManager.getDataSaverStatusForProfile(profile.id);
    }
    if (method === 'POST' && pathname === ControlRoutes.DATASAVER_CONFIGURE) {
      this.requireAdmin(auth);
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = selector
        ? this.resolveAndAuthorizeProfile(auth, selector)
        : this.profileManager.getActiveProfile()!;
      setAuditMeta({ profileId: profile.id });
      const svc = this.browserManager.getDataSaverService();
      if (svc) {
        const resData = svc.configure(
          profile.id,
          body as unknown as DataSaverConfigureRequest,
        );
        this.browserManager.emitStateChanged();
        return resData;
      }
      if (typeof body.enabled === 'boolean') {
        this.profileManager.updateProfile(profile.id, {
          dataSaverEnabled: body.enabled,
        });
      }
      this.browserManager.emitStateChanged();
      return this.browserManager.getDataSaverStatusForProfile(profile.id);
    }
    if (method === 'POST' && pathname === ControlRoutes.DATASAVER_RESET) {
      this.requireAdmin(auth);
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = selector
        ? this.resolveAndAuthorizeProfile(auth, selector)
        : this.profileManager.getActiveProfile()!;
      setAuditMeta({ profileId: profile.id });
      const svc = this.browserManager.getDataSaverService();
      if (svc) {
        svc.reset(profile.id);
      }
      this.browserManager.emitStateChanged();
      return { reset: true, profileId: profile.id };
    }

    // AdBlock routes
    if (method === 'GET' && pathname === ControlRoutes.ADBLOCK_STATUS) {
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = selector
        ? this.resolveAndAuthorizeProfile(auth, selector)
        : this.profileManager.getActiveProfile()!;
      setAuditMeta({ profileId: profile.id });
      return this.browserManager.getAdblockStatusForProfile(profile.id);
    }
    if (method === 'POST' && pathname === ControlRoutes.ADBLOCK_CONFIGURE) {
      this.requireAdmin(auth);
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = selector
        ? this.resolveAndAuthorizeProfile(auth, selector)
        : this.profileManager.getActiveProfile()!;
      setAuditMeta({ profileId: profile.id });
      const svc = this.browserManager.getAdblockService();
      if (svc) {
        const status = await svc.configure(
          profile.id,
          body as unknown as AdblockConfigureRequest,
        );
        this.browserManager.emitStateChanged();
        return status;
      }
      if (typeof body.enabled === 'boolean') {
        this.profileManager.updateProfile(profile.id, {
          adblockEnabled: body.enabled,
        });
      }
      this.browserManager.emitStateChanged();
      return this.browserManager.getAdblockStatusForProfile(profile.id);
    }

    if (method === 'POST' && pathname === '/adblock/update') {
      this.requireAdmin(auth);
      const svc = this.browserManager.getAdblockService();
      if (!svc?.updateLists) {
        throw new HttpError(
          501,
          ErrorCodes.INTERNAL_ERROR,
          'Adblock list update service is not available.',
        );
      }
      const status = await svc.updateLists();
      this.browserManager.emitStateChanged();
      return status;
    }

    if (method === 'POST' && pathname === '/tabs/suspend-idle') {
      this.requireAdmin(auth);
      const maxIdleMs =
        typeof body.maxIdleMs === 'number' ? body.maxIdleMs : undefined;
      const suspended = this.browserManager.suspendIdleTabs(maxIdleMs);
      return { suspended, count: suspended.length };
    }

    if (method === 'GET' && pathname === '/tabs/suspended') {
      return this.browserManager.getTabSuspender()?.listSuspendedTabs?.() ?? [];
    }

    // AI routes
    if (method === 'GET' && pathname === ControlRoutes.AI_PROVIDERS) {
      const ai = this.browserManager.getAiAssistantService();
      return ai ? ai.listProviders() : [];
    }
    if (method === 'POST' && pathname === ControlRoutes.AI_PROVIDERS) {
      this.requireAdmin(auth);
      const ai = this.browserManager.getAiAssistantService();
      if (!ai) {
        throw new HttpError(
          501,
          ErrorCodes.INTERNAL_ERROR,
          'AI Assistant service is not initialized yet.',
        );
      }
      return await ai.upsertProvider(body as unknown as UpsertAiProviderRequest);
    }
    if (method === 'POST' && pathname === ControlRoutes.AI_CHAT) {
      const ai = this.browserManager.getAiAssistantService();
      if (!ai) {
        throw new HttpError(
          501,
          ErrorCodes.INTERNAL_ERROR,
          'AI Assistant service is not initialized yet.',
        );
      }
      const selector = this.extractProfileSelector(req, urlObj, body);
      const profile = selector
        ? this.resolveAndAuthorizeProfile(auth, selector)
        : undefined;
      if (profile) {
        setAuditMeta({ profileId: profile.id });
      }
      const chatReq = {
        ...(body as unknown as AiChatRequest & {
          contextScope?: 'none' | 'selection' | 'page';
        }),
        ...(profile ? { profileId: profile.id } : {}),
      };
      const res = await ai.chat(chatReq);
      if (!res.ok) {
        const status =
          res.error.code === ErrorCodes.PROFILE_ACCESS_DENIED ||
          res.error.code === ErrorCodes.ACTION_NOT_ALLOWED ||
          res.error.code === ErrorCodes.APPROVAL_REQUIRED ||
          res.error.code === ErrorCodes.APPROVAL_DENIED
            ? 403
            : res.error.code === ErrorCodes.PROFILE_NOT_FOUND ||
                res.error.code === ErrorCodes.TAB_NOT_FOUND ||
                res.error.code === ErrorCodes.ELEMENT_NOT_FOUND
              ? 404
              : 400;
        throw new HttpError(status, res.error.code, res.error.message, res.error.details);
      }
      return res.data;
    }

    throw new HttpError(
      404,
      ErrorCodes.INVALID_REQUEST,
      `Unknown route: ${method} ${pathname}`,
    );
  }
}
