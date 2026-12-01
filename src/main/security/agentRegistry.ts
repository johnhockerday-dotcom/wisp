import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { CredentialStore } from '../../platform/types';
import type { CreateAgentRequest } from '../../shared/protocol';
import type {
  ActionCategory,
  AgentCreateResult,
  AgentPrincipal,
} from '../../shared/types';

export const BUILTIN_SIDEBAR_AGENT_ID = 'agent_builtin_sidebar' as const;

const DEFAULT_HIGH_RISK_APPROVALS: ActionCategory[] = [
  'send_message',
  'submit_payment',
  'delete_account_data',
];

const DEFAULT_SIDEBAR_ACTIONS: ActionCategory[] = [
  'low_risk',
  'send_message',
  'submit_payment',
  'delete_account_data',
];

interface StoredAgentRecord {
  id: string;
  name: string;
  allowedProfileIds: string[];
  allowedActions: ActionCategory[];
  requiresApprovalFor: ActionCategory[];
  createdAt: string;
  lastUsedAt?: string;
  revoked?: boolean;
  tokenSalt?: string;
  tokenHash?: string;
}

interface AgentsStoreFile {
  version: 1;
  agents: StoredAgentRecord[];
}

export interface UpdateAgentGrantsPatch {
  allowedProfileIds?: string[];
  allowedActions?: ActionCategory[];
  requiresApprovalFor?: ActionCategory[];
}

function dedupe<T>(items: readonly T[]): T[] {
  return Array.from(new Set(items));
}

function hashAgentToken(salt: string, token: string): string {
  return crypto.createHash('sha256').update(`${salt}:${token}`).digest('hex');
}

function timingSafeHexEquals(aHex: string, bHex: string): boolean {
  const aBuf = Buffer.from(aHex, 'hex');
  const bBuf = Buffer.from(bHex, 'hex');
  if (aBuf.length === 0 || aBuf.length !== bBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function toPublicPrincipal(record: StoredAgentRecord): AgentPrincipal {
  return {
    id: record.id,
    name: record.name,
    allowedProfileIds: [...record.allowedProfileIds],
    allowedActions: [...record.allowedActions],
    requiresApprovalFor: [...record.requiresApprovalFor],
    createdAt: record.createdAt,
    ...(record.lastUsedAt ? { lastUsedAt: record.lastUsedAt } : {}),
    ...(record.revoked !== undefined ? { revoked: record.revoked } : {}),
  };
}

export class AgentRegistry {
  private readonly storePath: string;
  private readonly credentialStore?: CredentialStore;
  private readonly agents = new Map<string, StoredAgentRecord>();

  constructor(dataDir: string, credentialStore?: CredentialStore) {
    this.storePath = path.join(dataDir, 'agents.json');
    this.credentialStore = credentialStore;
    fs.mkdirSync(dataDir, { recursive: true });
    this.load();
    this.ensureBuiltinSidebarAgent();
  }

  private load(): void {
    if (!fs.existsSync(this.storePath)) {
      return;
    }
    try {
      const raw = fs.readFileSync(this.storePath, 'utf8');
      if (!raw.trim()) {
        return;
      }
      const parsed = JSON.parse(raw) as Partial<AgentsStoreFile>;
      if (!Array.isArray(parsed.agents)) {
        return;
      }
      for (const item of parsed.agents) {
        if (!item || typeof item.id !== 'string' || typeof item.name !== 'string') {
          continue;
        }
        this.agents.set(item.id, {
          id: item.id,
          name: item.name,
          allowedProfileIds: Array.isArray(item.allowedProfileIds)
            ? dedupe(item.allowedProfileIds.filter((v): v is string => typeof v === 'string'))
            : [],
          allowedActions: Array.isArray(item.allowedActions)
            ? dedupe(item.allowedActions)
            : ['low_risk'],
          requiresApprovalFor: Array.isArray(item.requiresApprovalFor)
            ? dedupe(item.requiresApprovalFor)
            : [...DEFAULT_HIGH_RISK_APPROVALS],
          createdAt:
            typeof item.createdAt === 'string'
              ? item.createdAt
              : new Date().toISOString(),
          ...(typeof item.lastUsedAt === 'string' ? { lastUsedAt: item.lastUsedAt } : {}),
          ...(typeof item.revoked === 'boolean' ? { revoked: item.revoked } : {}),
          ...(typeof item.tokenSalt === 'string' ? { tokenSalt: item.tokenSalt } : {}),
          ...(typeof item.tokenHash === 'string' ? { tokenHash: item.tokenHash } : {}),
        });
      }
    } catch {
      // Preserve clean startup if the store file is unreadable or corrupt.
    }
  }

  private persist(): void {
    const payload: AgentsStoreFile = {
      version: 1,
      agents: Array.from(this.agents.values()),
    };
    const serialized = `${JSON.stringify(payload, null, 2)}\n`;
    const tempPath = `${this.storePath}.${process.pid}.${Date.now()}.tmp`;
    try {
      fs.writeFileSync(tempPath, serialized, { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tempPath, this.storePath);
    } catch {
      try {
        if (fs.existsSync(tempPath)) {
          fs.unlinkSync(tempPath);
        }
      } catch {
        // Ignore cleanup failure.
      }
      fs.writeFileSync(this.storePath, serialized, { encoding: 'utf8', mode: 0o600 });
    }
  }

  private ensureBuiltinSidebarAgent(): void {
    if (this.agents.has(BUILTIN_SIDEBAR_AGENT_ID)) {
      return;
    }
    this.agents.set(BUILTIN_SIDEBAR_AGENT_ID, {
      id: BUILTIN_SIDEBAR_AGENT_ID,
      name: 'Built-in AI Sidebar',
      allowedProfileIds: ['*'],
      allowedActions: [...DEFAULT_SIDEBAR_ACTIONS],
      requiresApprovalFor: [...DEFAULT_HIGH_RISK_APPROVALS],
      createdAt: new Date().toISOString(),
      revoked: false,
    });
    this.persist();
  }

  createAgent(req: CreateAgentRequest): AgentCreateResult {
    const name = req.name?.trim();
    if (!name) {
      throw new Error('Agent name is required.');
    }

    const id = `agent_${crypto.randomBytes(6).toString('hex')}`;
    const token = `agtok_${crypto.randomBytes(24).toString('base64url')}`;
    const tokenSalt = crypto.randomBytes(16).toString('hex');
    const tokenHash = hashAgentToken(tokenSalt, token);

    const allowedProfileIds = dedupe(
      (req.allowedProfileIds ?? []).map((p) => p.trim()).filter(Boolean),
    );
    const allowedActions = dedupe(req.allowedActions ?? ['low_risk']);
    const requiresApprovalFor =
      req.requiresApprovalFor !== undefined
        ? dedupe(req.requiresApprovalFor)
        : [...DEFAULT_HIGH_RISK_APPROVALS];

    const record: StoredAgentRecord = {
      id,
      name,
      allowedProfileIds,
      allowedActions,
      requiresApprovalFor,
      createdAt: new Date().toISOString(),
      revoked: false,
      tokenSalt,
      tokenHash,
    };

    this.agents.set(id, record);
    this.persist();

    // Optionally record non-secret metadata reference if a credential store is supplied,
    // without ever storing plaintext tokens in agents.json.
    void this.credentialStore;

    return {
      agent: toPublicPrincipal(record),
      token,
    };
  }

  listAgents(): AgentPrincipal[] {
    return Array.from(this.agents.values()).map(toPublicPrincipal);
  }

  getAgent(agentId: string): AgentPrincipal | null {
    const record = this.agents.get(agentId);
    return record ? toPublicPrincipal(record) : null;
  }

  authenticate(token: string): AgentPrincipal | null {
    if (!token || typeof token !== 'string') {
      return null;
    }

    for (const record of this.agents.values()) {
      if (!record.tokenSalt || !record.tokenHash) {
        continue;
      }
      const candidateHash = hashAgentToken(record.tokenSalt, token);
      if (timingSafeHexEquals(candidateHash, record.tokenHash)) {
        if (record.revoked === true) {
          return null;
        }
        record.lastUsedAt = new Date().toISOString();
        this.persist();
        return toPublicPrincipal(record);
      }
    }

    return null;
  }

  revokeAgent(agentId: string): AgentPrincipal | null {
    const record = this.agents.get(agentId);
    if (!record) {
      return null;
    }
    record.revoked = true;
    this.persist();
    return toPublicPrincipal(record);
  }

  updateAgentGrants(
    agentId: string,
    patch: UpdateAgentGrantsPatch,
  ): AgentPrincipal | null {
    const record = this.agents.get(agentId);
    if (!record) {
      return null;
    }
    if (patch.allowedProfileIds !== undefined) {
      record.allowedProfileIds = dedupe(
        patch.allowedProfileIds.map((p) => p.trim()).filter(Boolean),
      );
    }
    if (patch.allowedActions !== undefined) {
      record.allowedActions = dedupe(patch.allowedActions);
    }
    if (patch.requiresApprovalFor !== undefined) {
      record.requiresApprovalFor = dedupe(patch.requiresApprovalFor);
    }
    this.persist();
    return toPublicPrincipal(record);
  }

  canAccessProfile(agent: AgentPrincipal, profileId: string): boolean {
    if (agent.revoked) {
      return false;
    }
    return (
      agent.allowedProfileIds.includes('*') ||
      agent.allowedProfileIds.includes(profileId)
    );
  }

  canPerformAction(agent: AgentPrincipal, category: ActionCategory): boolean {
    if (agent.revoked) {
      return false;
    }
    return agent.allowedActions.includes(category);
  }
}
