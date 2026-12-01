import type { ActionCategory, RiskLevel } from '../../shared/types';

export interface RiskClassificationInput {
  action: 'click' | 'type' | 'navigate';
  url?: string;
  role?: string;
  name?: string;
  label?: string;
  text?: string;
  selector?: string;
  submit?: boolean;
}

export interface RiskClassificationResult {
  category: ActionCategory;
  riskLevel: RiskLevel;
  reason: string;
  requiresApprovalByDefault: boolean;
}

interface ClassificationRule {
  category: ActionCategory;
  riskLevel: RiskLevel;
  pattern: RegExp;
  reason: string;
}

const TARGET_RULES: ClassificationRule[] = [
  {
    category: 'delete_account_data',
    riskLevel: 'critical',
    pattern:
      /\b(?:delete\s+(?:my\s+)?(?:account(?:\s+data)?|all\s+data|user\s+data|profile)|erase\s+(?:my\s+)?(?:account|data)|remove\s+(?:my\s+)?account|wipe\s+(?:my\s+)?(?:account|data)|deactivate\s+(?:my\s+)?account|purge\s+(?:account|data)|close\s+(?:my\s+)?account)\b/i,
    reason: 'Destructive account or data deletion action detected',
  },
  {
    category: 'submit_payment',
    riskLevel: 'critical',
    pattern:
      /\b(?:submit\s+payment|make\s+payment|authorize\s+payment|confirm\s+(?:payment|order|purchase)|complete\s+(?:payment|order|purchase)|place\s+order|buy\s+now|checkout|purchase|pay\s+now|pay\b(?!\s*(?:wall|check|roll|ment\s+history))|charge\b|wire\s+transfer|bank\s+transfer|send\s+money|transfer\s+(?:funds|money))\b/i,
    reason: 'Financial payment, checkout, or transfer action detected',
  },
  {
    category: 'send_message',
    riskLevel: 'high',
    pattern:
      /\b(?:send\s+(?:a\s+)?(?:message|email|mail|dm|direct\s+message|reply|comment|chat)|submit\s+(?:a\s+)?(?:message|comment|reply|post|form)|publish\s+(?:post|comment|reply)|post\s+(?:message|comment|reply|tweet|update)|send\b|reply\b|comment\b|dm\b|\bpost\b(?!\s*(?:code|al|age|ing\s+date)))\b/i,
    reason: 'Outbound communication or message submission action detected',
  },
];

const SUBMIT_FIELD_RULES: ClassificationRule[] = [
  {
    category: 'delete_account_data',
    riskLevel: 'critical',
    pattern: /\b(?:delete|erase|wipe|deactivate|purge|remove[-_\s]*account)\b/i,
    reason: 'Form submission on account/data deletion field',
  },
  {
    category: 'submit_payment',
    riskLevel: 'critical',
    pattern: /\b(?:card|cvv|cvc|payment|checkout|pay|billing|order|transfer|amount)\b/i,
    reason: 'Form submission on payment or billing field',
  },
  {
    category: 'send_message',
    riskLevel: 'high',
    pattern: /\b(?:message|msg|email|mail|comment|reply|post|tweet|dm|chat|compose|body)\b/i,
    reason: 'Form submission on messaging or communication field',
  },
];

const NAVIGATE_URL_RULES: ClassificationRule[] = [
  {
    category: 'delete_account_data',
    riskLevel: 'critical',
    pattern: /(?:^|[/?#&_-])(?:delete[-_]?account|erase[-_]?data|wipe[-_]?data|deactivate[-_]?account)(?:$|[/?#&_-])/i,
    reason: 'Navigation to destructive account/data deletion endpoint',
  },
  {
    category: 'submit_payment',
    riskLevel: 'critical',
    pattern: /(?:^|[/?#&_-])(?:submit[-_]?payment|pay[-_]?now|place[-_]?order|confirm[-_]?purchase)(?:$|[/?#&_-])/i,
    reason: 'Navigation to payment submission endpoint',
  },
  {
    category: 'send_message',
    riskLevel: 'high',
    pattern: /(?:^|[/?#&_-])(?:send[-_]?message|send[-_]?email|submit[-_]?comment)(?:$|[/?#&_-])/i,
    reason: 'Navigation to message sending endpoint',
  },
];

function normalizeSpaces(parts: Array<string | undefined>): string {
  return parts
    .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
    .map((p) => p.trim())
    .join(' ')
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ');
}

export function classifyActionRisk(
  input: RiskClassificationInput,
): RiskClassificationResult {
  if (input.action === 'navigate') {
    const urlStr = input.url ?? '';
    for (const rule of NAVIGATE_URL_RULES) {
      if (rule.pattern.test(urlStr)) {
        return {
          category: rule.category,
          riskLevel: rule.riskLevel,
          reason: rule.reason,
          requiresApprovalByDefault: true,
        };
      }
    }
    return {
      category: 'low_risk',
      riskLevel: 'low',
      reason: 'Standard page navigation',
      requiresApprovalByDefault: false,
    };
  }

  if (input.action === 'type') {
    // Only inspect target element metadata (never typed user text) to avoid false positives.
    const targetSurface = normalizeSpaces([
      input.label,
      input.name,
      input.selector,
      input.role,
    ]);

    for (const rule of TARGET_RULES) {
      if (rule.pattern.test(targetSurface)) {
        return {
          category: rule.category,
          riskLevel: rule.riskLevel,
          reason: rule.reason,
          requiresApprovalByDefault: true,
        };
      }
    }

    if (input.submit) {
      for (const rule of SUBMIT_FIELD_RULES) {
        if (rule.pattern.test(targetSurface)) {
          return {
            category: rule.category,
            riskLevel: rule.riskLevel,
            reason: rule.reason,
            requiresApprovalByDefault: true,
          };
        }
      }
    }

    return {
      category: 'low_risk',
      riskLevel: 'low',
      reason: 'Standard text input',
      requiresApprovalByDefault: false,
    };
  }

  // action === 'click'
  const clickSurface = normalizeSpaces([
    input.name,
    input.text,
    input.label,
    input.selector,
    input.role,
  ]);

  for (const rule of TARGET_RULES) {
    if (rule.pattern.test(clickSurface)) {
      return {
        category: rule.category,
        riskLevel: rule.riskLevel,
        reason: rule.reason,
        requiresApprovalByDefault: true,
      };
    }
  }

  return {
    category: 'low_risk',
    riskLevel: 'low',
    reason: 'Benign click interaction',
    requiresApprovalByDefault: false,
  };
}
