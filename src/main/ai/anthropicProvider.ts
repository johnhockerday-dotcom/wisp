import type { AiProviderType } from '../../shared/types';
import type {
  AiDriverChatInput,
  AiDriverChatOutput,
  AiProviderDriver,
} from './types';

interface AnthropicMessageResponse {
  content?: Array<{
    type?: string;
    text?: string;
  }>;
  usage?: {
    input_tokens?: number;
    output_tokens?: number;
  };
  error?: {
    type?: string;
    message?: string;
  };
  message?: string;
}

const DEFAULT_ANTHROPIC_ENDPOINT = 'https://api.anthropic.com/v1/messages';
const ANTHROPIC_VERSION = '2023-06-01';

function resolveAnthropicEndpoint(rawEndpoint: string | undefined): string {
  const trimmed = rawEndpoint?.trim() ?? '';
  if (!trimmed) {
    return DEFAULT_ANTHROPIC_ENDPOINT;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid Anthropic endpoint URL: "${trimmed}"`);
  }

  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  if (!normalizedPath) {
    parsed.pathname = '/v1/messages';
  } else if (normalizedPath === '/v1') {
    parsed.pathname = '/v1/messages';
  }
  return parsed.toString();
}

export class AnthropicProviderDriver implements AiProviderDriver {
  readonly id = 'anthropic';
  readonly providerType: AiProviderType = 'anthropic';

  async chat(input: AiDriverChatInput): Promise<AiDriverChatOutput> {
    const { config, apiKey, messages, temperature, maxTokens } = input;

    if (!config.isLocal && (!apiKey || !apiKey.trim())) {
      throw new Error(
        `Missing API key for Anthropic provider "${config.name}" (${config.id}). Save an API key in provider settings (stored via Windows DPAPI) before sending chat requests.`,
      );
    }

    const endpoint = resolveAnthropicEndpoint(config.endpoint);

    const systemParts: string[] = [];
    const conversationMessages: Array<{ role: 'user' | 'assistant'; content: string }> = [];

    for (const msg of messages) {
      if (msg.role === 'system') {
        if (msg.content.trim()) {
          systemParts.push(msg.content);
        }
        continue;
      }
      const role = msg.role === 'assistant' ? 'assistant' : 'user';
      const last = conversationMessages[conversationMessages.length - 1];
      if (last && last.role === role) {
        last.content = `${last.content}\n\n${msg.content}`;
      } else {
        conversationMessages.push({ role, content: msg.content });
      }
    }

    if (conversationMessages.length === 0) {
      conversationMessages.push({ role: 'user', content: 'Hello.' });
    }

    const headers: Record<string, string> = {
      'content-type': 'application/json',
      'anthropic-version': ANTHROPIC_VERSION,
    };
    if (apiKey && apiKey.trim()) {
      headers['x-api-key'] = apiKey.trim();
    }

    const body: Record<string, unknown> = {
      model: config.model,
      max_tokens: typeof maxTokens === 'number' && maxTokens > 0 ? maxTokens : 1024,
      messages: conversationMessages,
    };
    if (systemParts.length > 0) {
      body.system = systemParts.join('\n\n');
    }
    if (typeof temperature === 'number') {
      body.temperature = temperature;
    }

    let response: Response;
    try {
      response = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(60_000),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to reach Anthropic endpoint "${endpoint}": ${msg}`);
    }

    const rawText = await response.text();
    let parsed: AnthropicMessageResponse | null = null;
    if (rawText.trim()) {
      try {
        parsed = JSON.parse(rawText) as AnthropicMessageResponse;
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      const errDetail =
        parsed?.error?.message ||
        parsed?.message ||
        rawText.slice(0, 300) ||
        response.statusText;
      throw new Error(
        `Anthropic API error (${response.status} ${response.statusText}): ${errDetail}`,
      );
    }

    const reply = Array.isArray(parsed?.content)
      ? parsed.content
          .filter((block) => block?.type === 'text' && typeof block.text === 'string')
          .map((block) => block.text as string)
          .join('')
      : '';

    if (!reply) {
      throw new Error(
        `Anthropic API returned an empty or unexpected response from "${endpoint}".`,
      );
    }

    const promptTokens = parsed?.usage?.input_tokens;
    const completionTokens = parsed?.usage?.output_tokens;
    const totalTokens =
      typeof promptTokens === 'number' && typeof completionTokens === 'number'
        ? promptTokens + completionTokens
        : undefined;

    const usage =
      typeof promptTokens === 'number' || typeof completionTokens === 'number'
        ? {
            promptTokens,
            completionTokens,
            ...(totalTokens !== undefined ? { totalTokens } : {}),
          }
        : undefined;

    return {
      reply,
      ...(usage ? { usage } : {}),
    };
  }
}
