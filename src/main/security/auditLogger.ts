import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { LogsQuery } from '../../shared/protocol';
import type { AuditEntry } from '../../shared/types';

const MAX_IN_MEMORY_ENTRIES = 2000;

const SENSITIVE_KEY_REGEX =
  /^(?:.*(?:password|passwd|secret|api[_-]?key|authorization|cvv|ssn).*|token|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer|card|card[_-]?number|credit[_-]?card)$/i;

const NON_SECRET_METADATA_KEYS = new Set([
  'haspassword',
  'hasapikey',
  'issecret',
  'prompttokens',
  'completiontokens',
  'totaltokens',
  'maxtokens',
  'tokencount',
]);

const SECRET_TARGET_HINT_REGEX =
  /\b(?:password|passwd|secret|token|api[_-]?key|card|cvv|ssn)\b/i;

function redactString(value: string): string {
  let out = value;
  // Redact Bearer tokens
  out = out.replace(
    /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
    'Bearer [REDACTED]',
  );
  // Redact agent bearer tokens
  out = out.replace(/\bagtok_[A-Za-z0-9_-]{6,}\b/g, '[REDACTED]');
  // Redact sensitive query parameters
  out = out.replace(
    /([?&](?:token|secret|password|key|api_key|apikey|access_token)=)([^&\s#]+)/gi,
    '$1[REDACTED]',
  );
  // Redact 13-19 digit payment card-like sequences (contiguous or spaced/dashed)
  out = out.replace(
    /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g,
    (match) => {
      const digitsOnly = match.replace(/[ -]/g, '');
      if (digitsOnly.length >= 13 && digitsOnly.length <= 19) {
        return '[REDACTED_CARD]';
      }
      return match;
    },
  );
  return out;
}

function isSensitiveKey(key: string): boolean {
  const normalized = key.toLowerCase();
  if (NON_SECRET_METADATA_KEYS.has(normalized)) {
    return false;
  }
  return SENSITIVE_KEY_REGEX.test(key);
}

function sanitizeValue(
  value: unknown,
  seen: WeakSet<object>,
  depth = 0,
): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return redactString(value);
  }
  if (typeof value !== 'object') {
    return value;
  }
  if (depth >= 12) {
    return '[TRUNCATED]';
  }
  if (seen.has(value)) {
    return '[CIRCULAR]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, seen, depth + 1));
  }

  const record = value as Record<string, unknown>;
  const output: Record<string, unknown> = {};

  const hasSecretContext =
    record.isSecret === true ||
    (typeof record.label === 'string' &&
      SECRET_TARGET_HINT_REGEX.test(record.label)) ||
    (typeof record.selector === 'string' &&
      SECRET_TARGET_HINT_REGEX.test(record.selector)) ||
    (typeof record.name === 'string' &&
      SECRET_TARGET_HINT_REGEX.test(record.name));

  for (const [k, v] of Object.entries(record)) {
    if (isSensitiveKey(k)) {
      output[k] = v === undefined || v === null || v === '' ? v : '[REDACTED]';
      continue;
    }
    if (hasSecretContext && k.toLowerCase() === 'text' && typeof v === 'string') {
      output[k] = v.length > 0 ? '[REDACTED]' : v;
      continue;
    }
    output[k] = sanitizeValue(v, seen, depth + 1);
  }

  return output;
}

export function redactSensitiveData<T>(value: T): T {
  return sanitizeValue(value, new WeakSet<object>(), 0) as T;
}

export class AuditLogger {
  private readonly logFilePath: string;
  private readonly entries: AuditEntry[] = [];

  constructor(logsDir: string) {
    fs.mkdirSync(logsDir, { recursive: true });
    this.logFilePath = path.join(logsDir, 'audit.log.jsonl');
    this.loadExisting();
  }

  private loadExisting(): void {
    if (!fs.existsSync(this.logFilePath)) {
      return;
    }
    try {
      const content = fs.readFileSync(this.logFilePath, 'utf8');
      if (!content.trim()) {
        return;
      }
      const lines = content.split(/\r?\n/).filter((line) => line.trim().length > 0);
      const recentLines = lines.slice(-MAX_IN_MEMORY_ENTRIES);
      for (const line of recentLines) {
        try {
          const parsed = JSON.parse(line) as AuditEntry;
          if (parsed && typeof parsed.id === 'string' && typeof parsed.timestamp === 'string') {
            this.entries.push(parsed);
          }
        } catch {
          // Skip malformed lines.
        }
      }
    } catch {
      // Ignore read errors during startup.
    }
  }

  log(entry: Omit<AuditEntry, 'id' | 'timestamp'>): AuditEntry {
    const fullEntry: AuditEntry = {
      id: `aud_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      actorType: entry.actorType,
      actorId: entry.actorId,
      ...(entry.profileId !== undefined ? { profileId: entry.profileId } : {}),
      ...(entry.tabId !== undefined ? { tabId: entry.tabId } : {}),
      action: redactString(entry.action),
      ...(entry.actionCategory !== undefined
        ? { actionCategory: entry.actionCategory }
        : {}),
      ...(entry.riskLevel !== undefined ? { riskLevel: entry.riskLevel } : {}),
      status: entry.status,
      ...(entry.errorCode !== undefined ? { errorCode: entry.errorCode } : {}),
      ...(entry.details !== undefined
        ? { details: redactSensitiveData(entry.details) }
        : {}),
    };

    this.entries.push(fullEntry);
    if (this.entries.length > MAX_IN_MEMORY_ENTRIES) {
      this.entries.splice(0, this.entries.length - MAX_IN_MEMORY_ENTRIES);
    }

    fs.appendFileSync(this.logFilePath, `${JSON.stringify(fullEntry)}\n`, {
      encoding: 'utf8',
    });

    return structuredClone(fullEntry);
  }

  query(q: LogsQuery = {}): AuditEntry[] {
    let result = this.entries.slice().reverse();

    if (q.profileId) {
      result = result.filter((entry) => entry.profileId === q.profileId);
    }
    if (q.agentId) {
      result = result.filter((entry) => entry.actorId === q.agentId);
    }
    if (q.limit !== undefined && q.limit > 0) {
      result = result.slice(0, q.limit);
    }

    return result.map((entry) => structuredClone(entry));
  }
}
