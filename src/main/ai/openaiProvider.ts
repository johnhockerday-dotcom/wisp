import type { AiProviderType } from '../../shared/types';
import type {
  AiDriverChatInput,
  AiDriverChatOutput,
  AiProviderDriver,
} from './types';

interface OpenAiChatCompletionResponse {
  choices?: Array<{
    message?: {
      content?:
        | string
        | Array<{
            type?: string;
            text?: string;
          }>
        | null;
    };
  }>;
  usage?: {
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
  };
  error?: {
    message?: string;
    type?: string;
    code?: string;
  };
  message?: string;
}

const DEFAULT_OPENAI_ENDPOINT = 'https://api.openai.com/v1/chat/completions';
const DEFAULT_LOCAL_OPENAI_ENDPOINT = 'http://127.0.0.1:1234/v1/chat/completions';
const DEFAULT_OLLAMA_ENDPOINT = 'http://127.0.0.1:11434/v1/chat/completions';

function resolveOpenAiEndpoint(
  rawEndpoint: string | undefined,
  providerType: AiProviderType,
): string {
  const trimmed = rawEndpoint?.trim() ?? '';
  if (!trimmed) {
    if (providerType === 'local_ollama') return DEFAULT_OLLAMA_ENDPOINT;
    if (providerType === 'local_openai_compat') return DEFAULT_LOCAL_OPENAI_ENDPOINT;
    return DEFAULT_OPENAI_ENDPOINT;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid OpenAI-compatible endpoint URL: "${trimmed}"`);
  }

  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  if (!normalizedPath) {
    parsed.pathname = '/v1/chat/completions';
  } else if (normalizedPath === '/v1') {
    parsed.pathname = '/v1/chat/completions';
  }
  return parsed.toString();
}

function extractOpenAiContent(
  content:
    | string
    | Array<{ type?: string; text?: string }>
    | null
    | undefined,
): string {
  if (typeof content === 'string') {
    return content;
  }
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part?.text === 'string' ? part.text : ''))
      .filter(Boolean)
      .join('');
  }
  return '';
}

export class OpenAiProviderDriver implements AiProviderDriver {
  readonly id: string;
  readonly providerType: AiProviderType;

  constructor(
    id = 'openai',
    providerType: AiProviderType = 'openai',
  ) {
    this.id = id;
    this.providerType = providerType;
  }

  async chat(input: AiDriverChatInput): Promise<AiDriverChatOutput> {
    const { config, apiKey, messages, temperature, maxTokens } = input;

    if (!config.isLocal && (!apiKey || !apiKey.trim())) {
      throw new Error(
        `Missing API key for provider "${config.name}" (${config.id}). Save an API key in provider settings (stored via Windows DPAPI) before sending chat requests.`,
      );
    }

    const endpoint = resolveOpenAiEndpoint(config.endpoint, config.provider);
    const headers: Record<string, string> = {
      'content-type': 'application/json',
    };
    if (apiKey && apiKey.trim()) {
      headers.authorization = `Bearer ${apiKey.trim()}`;
    }

    const body: Record<string, unknown> = {
      model: config.model,
      messages: messages.map((m) => ({
        role: m.role,
        content: m.content,
      })),
    };
    if (typeof temperature === 'number') {
      body.temperature = temperature;
    }
    if (typeof maxTokens === 'number') {
      body.max_tokens = maxTokens;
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
      throw new Error(
        `Failed to reach OpenAI-compatible endpoint "${endpoint}": ${msg}`,
      );
    }

    const rawText = await response.text();
    let parsed: OpenAiChatCompletionResponse | null = null;
    if (rawText.trim()) {
      try {
        parsed = JSON.parse(rawText) as OpenAiChatCompletionResponse;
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
        `OpenAI-compatible API error (${response.status} ${response.statusText}): ${errDetail}`,
      );
    }

    const reply = extractOpenAiContent(parsed?.choices?.[0]?.message?.content);
    if (!reply && (!parsed?.choices || parsed.choices.length === 0)) {
      throw new Error(
        `OpenAI-compatible API returned an unexpected response without choices from "${endpoint}".`,
      );
    }

    const usage = parsed?.usage
      ? {
          promptTokens: parsed.usage.prompt_tokens,
          completionTokens: parsed.usage.completion_tokens,
          totalTokens: parsed.usage.total_tokens,
        }
      : undefined;

    return {
      reply,
      ...(usage ? { usage } : {}),
    };
  }
}
