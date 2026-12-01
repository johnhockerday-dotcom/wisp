import {
  detectPromptInjectionSignals,
  frameUntrustedWebpageContent,
  type PromptInjectionSignal,
  type UntrustedWebpageFrame,
} from '../../shared/untrusted';

export interface SanitizePageInput {
  url: string;
  title?: string;
  text: string;
  maxChars?: number;
}

const ZERO_WIDTH_AND_BIDI_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const HTML_COMMENT_REGEX = /<!--[\s\S]*?-->/g;
const HIDDEN_MARKER_LINE_REGEX =
  /^.*(?:aria-hidden\s*=\s*["']?true|display\s*:\s*none|visibility\s*:\s*hidden|\[hidden\s+instruction\]).*$/gim;

function stripHiddenAndInvisibleText(raw: string): {
  cleaned: string;
  strippedHidden: boolean;
} {
  let strippedHidden = false;
  let cleaned = raw;

  if (ZERO_WIDTH_AND_BIDI_REGEX.test(cleaned)) {
    strippedHidden = true;
    cleaned = cleaned.replace(ZERO_WIDTH_AND_BIDI_REGEX, '');
  }

  if (HTML_COMMENT_REGEX.test(cleaned)) {
    strippedHidden = true;
    cleaned = cleaned.replace(HTML_COMMENT_REGEX, ' ');
  }

  if (HIDDEN_MARKER_LINE_REGEX.test(cleaned)) {
    strippedHidden = true;
    cleaned = cleaned.replace(HIDDEN_MARKER_LINE_REGEX, '[STRIPPED_HIDDEN_TEXT]');
  }

  return { cleaned, strippedHidden };
}

export function sanitizePageForAgent(
  input: SanitizePageInput,
): UntrustedWebpageFrame {
  const rawText = input.text || '';
  const maxChars = input.maxChars && input.maxChars > 0 ? input.maxChars : 16000;
  const rawSliced = rawText.length > maxChars ? rawText.slice(0, maxChars) : rawText;

  // Analyze before stripping so all hidden/adversarial signals are preserved in warnings.
  const preAnalysis = detectPromptInjectionSignals(rawSliced);
  const { cleaned, strippedHidden } = stripHiddenAndInvisibleText(rawSliced);

  const frame = frameUntrustedWebpageContent({
    url: input.url,
    title: input.title,
    text: cleaned,
    maxChars,
  });

  const mergedSignals: PromptInjectionSignal[] = [...preAnalysis.signals];
  for (const sig of frame.warnings) {
    if (
      !mergedSignals.some(
        (existing) =>
          existing.id === sig.id &&
          existing.matchedSnippet === sig.matchedSnippet,
      )
    ) {
      mergedSignals.push(sig);
    }
  }

  if (
    strippedHidden &&
    !mergedSignals.some((s) => s.id === 'hidden_instruction_marker')
  ) {
    mergedSignals.push({
      id: 'hidden_instruction_marker',
      severity: 'medium',
      pattern: 'Hidden or invisible text stripped from webpage',
      matchedSnippet: '[hidden or zero-width content stripped]',
    });
  }

  const warningFlags = Array.from(new Set(mergedSignals.map((s) => s.id)));

  let framedText = frame.framedText;
  if (
    warningFlags.length > 0 &&
    !framedText.includes(`Warnings: ${warningFlags.join(', ')}`)
  ) {
    if (framedText.includes('\nWarnings: ')) {
      framedText = framedText.replace(
        /\nWarnings: [^\n]*/,
        `\nWarnings: ${warningFlags.join(', ')}`,
      );
    } else {
      framedText = framedText.replace(
        /\n---\n/,
        `\nWarnings: ${warningFlags.join(', ')}\n---\n`,
      );
    }
  }

  return {
    ...frame,
    rawLength: rawText.length,
    truncated: rawText.length > maxChars,
    framedText,
    warnings: mergedSignals,
    warningFlags,
    sanitizedSummary:
      preAnalysis.signals.length >= frame.warnings.length
        ? preAnalysis.sanitizedSummary
        : frame.sanitizedSummary,
  };
}
