import type { AiProviderConfig, SessionSnapshot } from '../../shared/protocol';
import type { AiChatMessage, AiProviderType } from '../../shared/types';
import {
  el,
  getBrowserApi,
  getErrorMessage,
  type AiContextScope,
} from './browserApi';

export interface AiPanelCallbacks {
  onError: (message: string) => void;
}

interface ChatItem {
  role: 'user' | 'assistant';
  content: string;
  model?: string;
  usedPageContext?: boolean;
  injectionWarnings?: string[];
  usageText?: string;
  isError?: boolean;
}

const PROVIDER_DEFAULTS: Record<AiProviderType, { name: string; endpoint: string; model: string; isLocal: boolean }> = {
  local_ollama: {
    name: 'Local Ollama',
    endpoint: 'http://127.0.0.1:11434',
    model: 'llama3.2',
    isLocal: true,
  },
  local_openai_compat: {
    name: 'Local OpenAI-Compat',
    endpoint: 'http://127.0.0.1:1234/v1',
    model: 'local-model',
    isLocal: true,
  },
  openai: {
    name: 'OpenAI',
    endpoint: 'https://api.openai.com/v1',
    model: 'gpt-4o-mini',
    isLocal: false,
  },
  anthropic: {
    name: 'Anthropic',
    endpoint: 'https://api.anthropic.com/v1',
    model: 'claude-3-5-sonnet-latest',
    isLocal: false,
  },
  gemini: {
    name: 'Google Gemini',
    endpoint: 'https://generativelanguage.googleapis.com/v1beta',
    model: 'gemini-2.5-flash',
    isLocal: false,
  },
  custom: {
    name: 'Custom Provider',
    endpoint: 'https://api.example.com/v1',
    model: 'custom-model',
    isLocal: false,
  },
};

export class AiPanel {
  private readonly root: HTMLElement;
  private readonly callbacks: AiPanelCallbacks;

  private providers: AiProviderConfig[] = [];
  private loaded = false;
  private selectedProviderId = '';
  private modelOverride = '';
  private contextScope: AiContextScope = 'page';
  private showConfigForm = false;
  private sending = false;
  private messages: ChatItem[] = [];
  private promptDraft = '';

  private setupProviderType: AiProviderType = 'local_ollama';
  private setupId = 'local_ollama';
  private setupName = 'Local Ollama';
  private setupEndpoint = 'http://127.0.0.1:11434';
  private setupModel = 'llama3.2';
  private setupIsLocal = true;
  private setupApiKey = '';
  private savingConfig = false;

  constructor(root: HTMLElement, callbacks: AiPanelCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  async ensureLoaded(state: SessionSnapshot): Promise<void> {
    if (this.loaded) return;
    await this.reloadProviders(state);
  }

  async reloadProviders(state?: SessionSnapshot): Promise<void> {
    try {
      this.providers = await getBrowserApi().listAiProviders();
      this.loaded = true;
      if (!this.selectedProviderId || !this.providers.some((p) => p.id === this.selectedProviderId)) {
        const preferred = this.providers.find((p) => p.enabled) ?? this.providers[0];
        this.selectedProviderId = preferred?.id ?? '';
        this.modelOverride = preferred?.model ?? '';
      }
      if (state) {
        this.render(state);
      }
    } catch (err) {
      this.callbacks.onError(getErrorMessage(err));
    }
  }

  render(state: SessionSnapshot): void {
    const selectedProvider =
      this.providers.find((p) => p.id === this.selectedProviderId) ?? this.providers[0] ?? null;

    const activeModel = this.modelOverride.trim() || selectedProvider?.model || 'none';
    const profileLabel = state.activeProfile?.name ?? 'None';
    const scopeLabels: Record<AiContextScope, string> = {
      none: 'Chat only',
      selection: 'Selected text',
      page: 'Current page',
    };

    // Privacy Banner
    const localityBadge = selectedProvider
      ? el(
          'span',
          { className: `badge ${selectedProvider.isLocal ? 'badge-success' : 'badge-warn'}` },
          selectedProvider.isLocal ? 'Local Model' : 'Cloud API',
        )
      : el('span', { className: 'badge badge-muted' }, 'Unconfigured');

    const privacyBanner = el(
      'div',
      { className: 'privacy-banner' },
      el(
        'div',
        { className: 'card-row-between' },
        el('strong', {}, 'Context & Destination'),
        localityBadge,
      ),
      el(
        'div',
        { className: 'privacy-line' },
        `Sending to: ${selectedProvider ? selectedProvider.name : 'No provider'} (${activeModel}) | Profile: ${profileLabel}`,
      ),
      el(
        'div',
        { className: 'muted-text' },
        `Scope: ${scopeLabels[this.contextScope]}${
          selectedProvider?.hasApiKey ? ' · API key stored in DPAPI' : ''
        }`,
      ),
    );

    // Provider + Model selector
    const providerSelect = el('select', { className: 'field-select', 'aria-label': 'AI Provider' });
    if (this.providers.length === 0) {
      providerSelect.appendChild(el('option', { value: '' }, 'No providers configured'));
    } else {
      for (const provider of this.providers) {
        const opt = el(
          'option',
          { value: provider.id },
          `${provider.name} (${provider.isLocal ? 'Local' : 'Cloud'})${provider.enabled ? '' : ' [Disabled]'}`,
        );
        if (provider.id === selectedProvider?.id) opt.selected = true;
        providerSelect.appendChild(opt);
      }
    }
    providerSelect.addEventListener('change', () => {
      this.selectedProviderId = providerSelect.value;
      const found = this.providers.find((p) => p.id === this.selectedProviderId);
      this.modelOverride = found?.model ?? '';
      this.render(state);
    });

    const modelInput = el('input', {
      type: 'text',
      className: 'field-input',
      placeholder: 'Model name',
      value: activeModel === 'none' ? '' : activeModel,
      'aria-label': 'Model name',
    });
    modelInput.addEventListener('input', () => {
      this.modelOverride = modelInput.value;
    });

    const configToggleBtn = el(
      'button',
      { type: 'button', className: 'btn btn-secondary btn-sm' },
      this.showConfigForm ? 'Hide Setup' : 'Configure Keys / Endpoints',
    );
    configToggleBtn.addEventListener('click', () => {
      this.showConfigForm = !this.showConfigForm;
      if (this.showConfigForm && selectedProvider) {
        this.loadProviderIntoForm(selectedProvider);
      }
      this.render(state);
    });

    const selectorCard = el(
      'div',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'form-grid-2' },
        el('label', { className: 'field-label' }, 'Provider', providerSelect),
        el('label', { className: 'field-label' }, 'Model', modelInput),
      ),
      el(
        'div',
        { className: 'card-row-between' },
        this.buildScopeSelector(state),
        configToggleBtn,
      ),
    );

    const children: HTMLElement[] = [privacyBanner, selectorCard];

    if (this.showConfigForm) {
      children.push(this.buildConfigForm(state));
    }

    // Quick Summarize Page action
    const summarizeBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        disabled: this.sending || !selectedProvider,
      },
      'Summarize Page',
    );
    summarizeBtn.addEventListener('click', () => {
      this.contextScope = 'page';
      void this.submitMessage(
        state,
        'Summarize the main points and key facts of the current webpage concisely.',
      );
    });

    const clearChatBtn = el(
      'button',
      { type: 'button', className: 'btn btn-ghost btn-sm', disabled: this.messages.length === 0 },
      'Clear Chat',
    );
    clearChatBtn.addEventListener('click', () => {
      this.messages = [];
      this.render(state);
    });

    children.push(el('div', { className: 'card-row-between' }, summarizeBtn, clearChatBtn));

    // Chat Thread
    const thread = el('div', { className: 'chat-thread' });
    if (this.messages.length === 0) {
      thread.appendChild(
        el(
          'div',
          { className: 'empty-card' },
          'Ask a question or click "Summarize Page". Webpage text is wrapped as untrusted content and checked for prompt-injection signals.',
        ),
      );
    } else {
      for (const msg of this.messages) {
        const msgBadges: HTMLElement[] = [];
        if (msg.injectionWarnings && msg.injectionWarnings.length > 0) {
          msgBadges.push(
            el(
              'div',
              { className: 'injection-warning-badge' },
              `⚠ Prompt-injection signals detected (${msg.injectionWarnings.length}): ${msg.injectionWarnings.join(', ')}`,
            ),
          );
        }
        const metaParts = [
          msg.role === 'user' ? 'You' : msg.model || 'Assistant',
          msg.usedPageContext ? 'with page context' : '',
          msg.usageText || '',
        ].filter(Boolean);

        thread.appendChild(
          el(
            'div',
            { className: `chat-bubble chat-${msg.role} ${msg.isError ? 'chat-error' : ''}` },
            el('div', { className: 'chat-meta' }, metaParts.join(' · ')),
            ...msgBadges,
            el('div', { className: 'chat-body' }, msg.content),
          ),
        );
      }
    }
    children.push(thread);

    // Prompt input
    const promptInput = el('textarea', {
      className: 'chat-input',
      rows: '3',
      placeholder: 'Ask about this page or chat...',
    });
    promptInput.value = this.promptDraft;
    promptInput.addEventListener('input', () => {
      this.promptDraft = promptInput.value;
    });
    promptInput.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        const text = this.promptDraft.trim();
        if (text && !this.sending) {
          void this.submitMessage(state, text);
        }
      }
    });

    const sendBtn = el(
      'button',
      {
        type: 'submit',
        className: 'btn btn-primary',
        disabled: this.sending || !selectedProvider,
      },
      this.sending ? 'Sending...' : 'Send',
    );

    const chatForm = el('form', { className: 'chat-composer' }, promptInput, sendBtn);
    chatForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const text = this.promptDraft.trim();
      if (text && !this.sending) {
        void this.submitMessage(state, text);
      }
    });

    children.push(chatForm);
    this.root.replaceChildren(...children);
    thread.scrollTop = thread.scrollHeight;
  }

  private buildScopeSelector(state: SessionSnapshot): HTMLElement {
    const options: Array<{ value: AiContextScope; label: string }> = [
      { value: 'none', label: 'Chat only' },
      { value: 'selection', label: 'Selected text' },
      { value: 'page', label: 'Current page' },
    ];
    const group = el('div', { className: 'segmented-group', role: 'group', 'aria-label': 'Context scope' });
    for (const opt of options) {
      const btn = el(
        'button',
        {
          type: 'button',
          className: `seg-btn ${this.contextScope === opt.value ? 'is-active' : ''}`,
        },
        opt.label,
      );
      btn.addEventListener('click', () => {
        this.contextScope = opt.value;
        this.render(state);
      });
      group.appendChild(btn);
    }
    return group;
  }

  private loadProviderIntoForm(p: AiProviderConfig): void {
    this.setupProviderType = p.provider;
    this.setupId = p.id;
    this.setupName = p.name;
    this.setupEndpoint = p.endpoint;
    this.setupModel = p.model;
    this.setupIsLocal = p.isLocal;
    this.setupApiKey = '';
  }

  private buildConfigForm(state: SessionSnapshot): HTMLElement {
    const typeSelect = el('select', { className: 'field-select' });
    const types: AiProviderType[] = [
      'local_ollama',
      'local_openai_compat',
      'openai',
      'anthropic',
      'gemini',
      'custom',
    ];
    for (const t of types) {
      const opt = el('option', { value: t }, t);
      if (t === this.setupProviderType) opt.selected = true;
      typeSelect.appendChild(opt);
    }
    typeSelect.addEventListener('change', () => {
      const next = typeSelect.value as AiProviderType;
      this.setupProviderType = next;
      const preset = PROVIDER_DEFAULTS[next];
      this.setupId = next;
      this.setupName = preset.name;
      this.setupEndpoint = preset.endpoint;
      this.setupModel = preset.model;
      this.setupIsLocal = preset.isLocal;
      this.render(state);
    });

    const idInput = el('input', { type: 'text', className: 'field-input', value: this.setupId });
    idInput.addEventListener('input', () => {
      this.setupId = idInput.value;
    });

    const nameInput = el('input', { type: 'text', className: 'field-input', value: this.setupName });
    nameInput.addEventListener('input', () => {
      this.setupName = nameInput.value;
    });

    const endpointInput = el('input', { type: 'text', className: 'field-input', value: this.setupEndpoint });
    endpointInput.addEventListener('input', () => {
      this.setupEndpoint = endpointInput.value;
    });

    const modelInput = el('input', { type: 'text', className: 'field-input', value: this.setupModel });
    modelInput.addEventListener('input', () => {
      this.setupModel = modelInput.value;
    });

    const apiKeyInput = el('input', {
      type: 'password',
      className: 'field-input',
      placeholder: 'Leave blank to keep existing DPAPI key',
      value: this.setupApiKey,
    });
    apiKeyInput.addEventListener('input', () => {
      this.setupApiKey = apiKeyInput.value;
    });

    const localCheckbox = el('input', { type: 'checkbox', checked: this.setupIsLocal });
    localCheckbox.addEventListener('change', () => {
      this.setupIsLocal = localCheckbox.checked;
    });

    const saveBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary btn-sm', disabled: this.savingConfig },
      this.savingConfig ? 'Saving...' : 'Save Provider (DPAPI)',
    );

    const form = el(
      'form',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'section-title' }, 'Provider & DPAPI Key Setup'),
      el('div', { className: 'form-grid-2' },
        el('label', { className: 'field-label' }, 'Type', typeSelect),
        el('label', { className: 'field-label' }, 'Provider ID', idInput),
      ),
      el('div', { className: 'form-grid-2' },
        el('label', { className: 'field-label' }, 'Display Name', nameInput),
        el('label', { className: 'field-label' }, 'Default Model', modelInput),
      ),
      el('label', { className: 'field-label' }, 'Endpoint URL', endpointInput),
      el('label', { className: 'field-label' }, 'API Key (encrypted via Windows DPAPI)', apiKeyInput),
      el(
        'div',
        { className: 'card-row-between' },
        el('label', { className: 'checkbox-label' }, localCheckbox, 'Local inference endpoint'),
        saveBtn,
      ),
    );

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (this.savingConfig) return;
      this.savingConfig = true;
      try {
        const saved = await getBrowserApi().upsertAiProvider({
          id: this.setupId.trim() || this.setupProviderType,
          name: this.setupName.trim() || this.setupProviderType,
          provider: this.setupProviderType,
          endpoint: this.setupEndpoint.trim(),
          model: this.setupModel.trim(),
          isLocal: this.setupIsLocal,
          enabled: true,
          ...(this.setupApiKey.trim() ? { apiKey: this.setupApiKey.trim() } : {}),
        });
        this.selectedProviderId = saved.id;
        this.modelOverride = saved.model;
        this.setupApiKey = '';
        this.showConfigForm = false;
        await this.reloadProviders(state);
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.savingConfig = false;
        this.render(state);
      }
    });

    return form;
  }

  private async submitMessage(state: SessionSnapshot, text: string): Promise<void> {
    const selectedProvider =
      this.providers.find((p) => p.id === this.selectedProviderId) ?? this.providers[0];
    if (!selectedProvider) {
      this.callbacks.onError('Please configure an AI provider first.');
      return;
    }

    const activeTab = state.activeProfile
      ? state.tabs.find((t) => t.profileId === state.activeProfile?.id && t.isActive)
      : state.tabs.find((t) => t.isActive);

    this.promptDraft = '';
    this.messages.push({ role: 'user', content: text });
    this.sending = true;
    this.render(state);

    const historyMessages: AiChatMessage[] = this.messages
      .filter((m) => !m.isError)
      .slice(-12)
      .map((m) => ({ role: m.role, content: m.content }));

    try {
      const res = await getBrowserApi().sendAiChat({
        providerId: selectedProvider.id,
        model: this.modelOverride.trim() || selectedProvider.model,
        profileId: state.activeProfile?.id,
        tabId: activeTab?.id,
        includePageContext: this.contextScope !== 'none',
        contextScope: this.contextScope,
        messages: historyMessages,
      });

      if (!res.ok) {
        this.messages.push({
          role: 'assistant',
          content: `Error (${res.error.code}): ${res.error.message}`,
          isError: true,
        });
      } else {
        const usage = res.data.usage;
        const usageText = usage?.totalTokens ? `${usage.totalTokens} tokens` : '';
        this.messages.push({
          role: 'assistant',
          content: res.data.reply,
          model: res.data.model,
          usedPageContext: res.data.usedPageContext,
          injectionWarnings: res.data.injectionWarnings,
          usageText,
        });
      }
    } catch (err) {
      this.messages.push({
        role: 'assistant',
        content: getErrorMessage(err),
        isError: true,
      });
    } finally {
      this.sending = false;
      this.render(state);
    }
  }
}
