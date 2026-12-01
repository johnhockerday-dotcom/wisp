import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import type {
  ActionCategory,
  ApprovalRequest,
  ApprovalStatus,
  RiskLevel,
} from '../../shared/types';

export interface ApprovalManagerOptions {
  defaultTimeoutMs?: number;
}

export interface CreateApprovalInput {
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
}

interface StoredApproval extends ApprovalRequest {
  consumed: boolean;
  consumedAt?: string;
}

function toPublicApproval(record: StoredApproval): ApprovalRequest {
  return {
    id: record.id,
    agentId: record.agentId,
    ...(record.agentName !== undefined ? { agentName: record.agentName } : {}),
    profileId: record.profileId,
    ...(record.tabId !== undefined ? { tabId: record.tabId } : {}),
    actionCategory: record.actionCategory,
    riskLevel: record.riskLevel,
    summary: record.summary,
    ...(record.targetUrl !== undefined ? { targetUrl: record.targetUrl } : {}),
    ...(record.targetSelector !== undefined
      ? { targetSelector: record.targetSelector }
      : {}),
    ...(record.targetText !== undefined ? { targetText: record.targetText } : {}),
    status: record.status,
    createdAt: record.createdAt,
    ...(record.resolvedAt !== undefined ? { resolvedAt: record.resolvedAt } : {}),
    ...(record.resolvedBy !== undefined ? { resolvedBy: record.resolvedBy } : {}),
    ...(record.reason !== undefined ? { reason: record.reason } : {}),
  };
}

export class ApprovalManager extends EventEmitter {
  private readonly defaultTimeoutMs: number;
  private readonly approvals = new Map<string, StoredApproval>();
  private readonly waiters = new Map<
    string,
    Set<(approval: ApprovalRequest) => void>
  >();

  constructor(options: ApprovalManagerOptions = {}) {
    super();
    this.defaultTimeoutMs =
      options.defaultTimeoutMs && options.defaultTimeoutMs > 0
        ? options.defaultTimeoutMs
        : 60_000;
  }

  listApprovals(status?: ApprovalStatus): ApprovalRequest[] {
    const items = Array.from(this.approvals.values());
    const filtered = status ? items.filter((a) => a.status === status) : items;
    return filtered
      .slice()
      .reverse()
      .map(toPublicApproval);
  }

  getApproval(id: string): ApprovalRequest | null {
    const record = this.approvals.get(id);
    return record ? toPublicApproval(record) : null;
  }

  createPendingApproval(input: CreateApprovalInput): ApprovalRequest {
    const id = `appr_${crypto.randomBytes(6).toString('hex')}`;
    const record: StoredApproval = {
      id,
      agentId: input.agentId,
      ...(input.agentName !== undefined ? { agentName: input.agentName } : {}),
      profileId: input.profileId,
      ...(input.tabId !== undefined ? { tabId: input.tabId } : {}),
      actionCategory: input.actionCategory,
      riskLevel: input.riskLevel,
      summary: input.summary,
      ...(input.targetUrl !== undefined ? { targetUrl: input.targetUrl } : {}),
      ...(input.targetSelector !== undefined
        ? { targetSelector: input.targetSelector }
        : {}),
      ...(input.targetText !== undefined ? { targetText: input.targetText } : {}),
      status: 'pending',
      createdAt: new Date().toISOString(),
      consumed: false,
    };

    this.approvals.set(id, record);
    const snapshot = toPublicApproval(record);
    this.emit('created', snapshot);
    return snapshot;
  }

  waitForResolution(id: string, timeoutMs?: number): Promise<ApprovalRequest> {
    const existing = this.approvals.get(id);
    if (!existing) {
      return Promise.reject(new Error(`Approval request "${id}" not found.`));
    }
    if (existing.status !== 'pending') {
      return Promise.resolve(toPublicApproval(existing));
    }

    const effectiveTimeoutMs =
      timeoutMs !== undefined ? timeoutMs : this.defaultTimeoutMs;

    return new Promise<ApprovalRequest>((resolve) => {
      let timer: NodeJS.Timeout | undefined;
      let settled = false;

      const finish = (approval: ApprovalRequest) => {
        if (settled) {
          return;
        }
        settled = true;
        if (timer) {
          clearTimeout(timer);
          timer = undefined;
        }
        const set = this.waiters.get(id);
        if (set) {
          set.delete(finish);
          if (set.size === 0) {
            this.waiters.delete(id);
          }
        }
        resolve(approval);
      };

      let set = this.waiters.get(id);
      if (!set) {
        set = new Set();
        this.waiters.set(id, set);
      }
      set.add(finish);

      if (effectiveTimeoutMs > 0) {
        timer = setTimeout(() => {
          const current = this.approvals.get(id);
          if (!current) {
            return;
          }
          if (current.status === 'pending') {
            current.status = 'expired';
            current.resolvedAt = new Date().toISOString();
            current.resolvedBy = 'system';
            current.reason = 'Approval request timed out';
            const snapshot = toPublicApproval(current);
            this.emit('resolved', snapshot);
            this.notifyWaiters(id, snapshot);
          } else {
            finish(toPublicApproval(current));
          }
        }, effectiveTimeoutMs);
      } else {
        const current = this.approvals.get(id)!;
        current.status = 'expired';
        current.resolvedAt = new Date().toISOString();
        current.resolvedBy = 'system';
        current.reason = 'Approval request timed out';
        const snapshot = toPublicApproval(current);
        this.emit('resolved', snapshot);
        this.notifyWaiters(id, snapshot);
      }
    });
  }

  resolveApproval(
    id: string,
    decision: 'approved' | 'denied',
    resolvedBy: string,
    reason?: string,
  ): ApprovalRequest | null {
    const record = this.approvals.get(id);
    if (!record) {
      return null;
    }
    if (record.status !== 'pending') {
      return null;
    }

    record.status = decision;
    record.resolvedAt = new Date().toISOString();
    record.resolvedBy = resolvedBy;
    if (reason !== undefined) {
      record.reason = reason;
    }

    const snapshot = toPublicApproval(record);
    this.emit('resolved', snapshot);
    this.notifyWaiters(id, snapshot);
    return snapshot;
  }

  consumeApprovedGrant(
    id: string,
    agentId: string,
    profileId: string,
    actionCategory: ActionCategory,
  ): boolean {
    const record = this.approvals.get(id);
    if (!record) {
      return false;
    }
    if (record.status !== 'approved' || record.consumed) {
      return false;
    }
    if (
      record.agentId !== agentId ||
      record.profileId !== profileId ||
      record.actionCategory !== actionCategory
    ) {
      return false;
    }

    record.consumed = true;
    record.consumedAt = new Date().toISOString();
    return true;
  }

  private notifyWaiters(id: string, approval: ApprovalRequest): void {
    const set = this.waiters.get(id);
    if (!set) {
      return;
    }
    for (const waiter of Array.from(set)) {
      waiter(approval);
    }
  }
}
