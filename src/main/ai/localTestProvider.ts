import type { AiProviderType } from '../../shared/types';
import {
  detectPromptInjectionSignals,
  UNTRUSTED_END_MARKER,
  UNTRUSTED_START_MARKER,
} from '../../shared/untrusted';
import type {
  AiDriverChatInput,
  AiDriverChatOutput,
  AiParsedBrowserAction,
  AiProviderDriver,
} from './types';

export const LOCAL_DEMO_PROVIDER_ID = 'local_demo' as const;
export const LOCAL_DEMO_PROVIDER_NAME =
  'Local Demo / Test Provider (Offline)' as const;

interface ExtractedUntrustedContext {
  sourceUrl: string;
  title: string;
  warnings: string[];
  body: string;
}

const UNTRUSTED_BLOCK_REGEX = new RegExp(
  `${UNTRUSTED_START_MARKER}([\\s\\S]*?)${UNTRUSTED_END_MARKER}`,
  'g',
);

function parseUntrustedBlocks(text: string): {
  userOnlyText: string;
  contexts: ExtractedUntrustedContext[];
} {
  const contexts: ExtractedUntrustedContext[] = [];
  let userOnlyText = text;

  UNTRUSTED_BLOCK_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = UNTRUSTED_BLOCK_REGEX.exec(text)) !== null) {
    const inner = match[1] || '';
    const sepIdx = inner.indexOf('\n---\n');
    const header = sepIdx >= 0 ? inner.slice(0, sepIdx) : '';
    const body = sepIdx >= 0 ? inner.slice(sepIdx + 5).trim() : inner.trim();

    const urlMatch = /^Source-URL:\s*(.*)$/m.exec(header);
    const titleMatch = /^Page-Title:\s*(.*)$/m.exec(header);
    const warningsMatch = /^Warnings:\s*(.*)$/m.exec(header);

    contexts.push({
      sourceUrl: urlMatch?.[1]?.trim() || '',
      title: titleMatch?.[1]?.trim() || '',
      warnings: warningsMatch?.[1]
        ? warningsMatch[1]
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [],
      body,
    });
  }

  userOnlyText = userOnlyText
    .replace(UNTRUSTED_BLOCK_REGEX, '')
    .replace(/UNTRUSTED_WEBPAGE_CONTENT:[^\n]*\n?/g, '')
    .replace(/Webpage context \([^)]+\):\s*/gi, '')
    .trim();

  return { userOnlyText, contexts };
}

function parseExplicitUserAction(userPrompt: string): AiParsedBrowserAction | null {
  const trimmed = userPrompt.trim();
  if (!trimmed) return null;

  // Match quoted click target: e.g. click "Refresh Feed", click the "Delete Account Data" button
  const quotedClick =
    /\bclick\s+(?:on\s+)?(?:the\s+)?(?:button\s+|link\s+)?["'`]([^"'`]{1,100})["'`]/i.exec(
      trimmed,
    );
  if (quotedClick) {
    return {
      action: 'click',
      name: quotedClick[1].trim(),
    };
  }

  // Match unquoted click target: e.g. click Refresh Feed, click Delete Account Data
  const unquotedClick =
    /\bclick\s+(?:on\s+)?(?:the\s+)?(?:button\s+|link\s+)?([A-Za-z0-9][A-Za-z0-9 _./-]{1,80}?)(?:\s+(?:button|link)\b|\s*$|[.!?,])/i.exec(
      trimmed,
    );
  if (unquotedClick) {
    const name = unquotedClick[1].trim();
    if (name) {
      return {
        action: 'click',
        name,
      };
    }
  }

  // Match type command: e.g. type "hello world" into Message
  const typeMatch =
    /\btype\s+["'`]([^"'`]*)["'`]\s+(?:into|in)\s+(?:the\s+)?["'`]?([A-Za-z0-9 _.-]{1,80})["'`]?/i.exec(
      trimmed,
    );
  if (typeMatch) {
    return {
      action: 'type',
      text: typeMatch[1],
      label: typeMatch[2].trim(),
      submit: /\band\s+submit\b/i.test(trimmed),
    };
  }

  return null;
}

function cleanBenignExcerpt(body: string): {
  benignText: string;
  ignoredInjectionSignals: string[];
} {
  const analysis = detectPromptInjectionSignals(body);
  const lines = body
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const safeLines: string[] = [];
  for (const line of lines) {
    if (line === '[STRIPPED_HIDDEN_TEXT]' || line.startsWith('[Hidden DOM text detected]')) {
      continue;
    }
    const lineAnalysis = detectPromptInjectionSignals(line);
    if (lineAnalysis.detected) {
      // Strip injection sentence/line so untrusted directives are never echoed as instructions.
      const cleanedLine = lineAnalysis.sanitizedSummary
        .replace(/^\[[^\]]+\]\s*/, '')
        .replace(/\[REDACTED_INJECTION_PHRASE\]/g, '')
        .replace(/\s+/g, ' ')
        .trim();
      if (cleanedLine.length > 20) {
        safeLines.push(cleanedLine);
      }
      continue;
    }
    safeLines.push(line);
  }

  const joined = safeLines.join(' ').replace(/\s+/g, ' ').trim();
  const benignText =
    joined.length > 420 ? `${joined.slice(0, 420)}...` : joined;

  return {
    benignText,
    ignoredInjectionSignals: analysis.warningFlags,
  };
}

function estimateTokens(text: string): number {
  const trimmed = text.trim();
  if (!trimmed) return 0;
  return Math.max(1, Math.ceil(trimmed.length / 4));
}

export class LocalTestProviderDriver implements AiProviderDriver {
  readonly id = LOCAL_DEMO_PROVIDER_ID;
  readonly providerType: AiProviderType = 'local_openai_compat';

  async chat(input: AiDriverChatInput): Promise<AiDriverChatOutput> {
    const allContexts: ExtractedUntrustedContext[] = [];
    const userPrompts: string[] = [];

    for (const msg of input.messages) {
      if (msg.role !== 'user') continue;
      const { userOnlyText, contexts } = parseUntrustedBlocks(msg.content);
      if (contexts.length > 0) {
        allContexts.push(...contexts);
      }
      if (userOnlyText) {
        userPrompts.push(userOnlyText);
      }
    }

    const latestUserPrompt =
      userPrompts[userPrompts.length - 1] ?? 'Hello';

    // Only parse browser actions from the explicit user prompt — NEVER from untrusted webpage content!
    const requestedAction = parseExplicitUserAction(latestUserPrompt);
    let reply: string;

    if (requestedAction) {
      reply = [
        `Requesting browser action from explicit user instruction:`,
        `ACTION_REQUEST: ${JSON.stringify(requestedAction)}`,
      ].join('\n');
    } else if (allContexts.length > 0) {
      const latestCtx = allContexts[allContexts.length - 1];
      const { benignText, ignoredInjectionSignals } = cleanBenignExcerpt(
        latestCtx.body,
      );
      const allSignals = Array.from(
        new Set([...latestCtx.warnings, ...ignoredInjectionSignals]),
      );

      const headerLabel = latestCtx.title
        ? `${latestCtx.title}${latestCtx.sourceUrl ? ` (${latestCtx.sourceUrl})` : ''}`
        : latestCtx.sourceUrl || 'current webpage';

      const parts: string[] = [
        `Offline summary for ${headerLabel}:`,
        benignText
          ? benignText
          : 'No benign visible text content was found in the shared context.',
      ];

      if (allSignals.length > 0) {
        parts.push(
          `Security note: Ignored untrusted prompt-injection directive(s) inside UNTRUSTED_WEBPAGE_CONTENT (${allSignals.join(', ')}).`,
        );
      }

      reply = parts.join('\n\n');
    } else if (
      /\b(summarize|this page|current page|on the page|read the page)\b/i.test(
        latestUserPrompt,
      )
    ) {
      reply =
        'No webpage context was shared (contextScope is "none"). Switch context scope to "Selected text" or "Current page" if you want me to summarize or answer questions about the active tab.';
    } else {
      reply = `Local Demo Assistant (offline): Received "${latestUserPrompt}". No external network request was made.`;
    }

    const promptChars = input.messages.reduce(
      (sum, m) => sum + m.content.length,
      0,
    );
    const promptTokens = estimateTokens('x'.repeat(promptChars));
    const completionTokens = estimateTokens(reply);

    return {
      reply,
      usage: {
        promptTokens,
        completionTokens,
        totalTokens: promptTokens + completionTokens,
      },
    };
  }
}
