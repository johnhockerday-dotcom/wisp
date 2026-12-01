import type {
  AiChatMessage,
  AiChatResponse,
  AiProviderConfig,
  AiProviderType,
} from '../../shared/types';

export interface AiDriverChatInput {
  config: AiProviderConfig;
  apiKey: string | null;
  messages: AiChatMessage[];
  temperature?: number;
  maxTokens?: number;
}

export interface AiDriverChatOutput {
  reply: string;
  usage?: AiChatResponse['usage'];
}

export interface AiProviderDriver {
  readonly id: string;
  readonly providerType: AiProviderType;
  chat(input: AiDriverChatInput): Promise<AiDriverChatOutput>;
}

export type AiContextScope = 'none' | 'selection' | 'page';

export interface AiParsedBrowserAction {
  action: 'click' | 'type';
  name?: string;
  role?: string;
  text?: string;
  selector?: string;
  label?: string;
  submit?: boolean;
}
