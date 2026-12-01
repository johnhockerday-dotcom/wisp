import type { SessionSnapshot } from '../../shared/protocol';
import { el, getBrowserApi, getErrorMessage } from './browserApi';

export interface AdblockPanelCallbacks {
  onRefreshState: () => Promise<void>;
  onError: (message: string) => void;
}

export class AdblockPanel {
  private readonly root: HTMLElement;
  private readonly callbacks: AdblockPanelCallbacks;
  private busy = false;
  private hostDraft = '';

  constructor(root: HTMLElement, callbacks: AdblockPanelCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  render(state: SessionSnapshot): void {
    const api = getBrowserApi();
    const adblock = state.adblock;
    const profileName = state.activeProfile?.name ?? 'Default';

    const enableCheck = el('input', {
      type: 'checkbox',
      checked: adblock.enabled,
      disabled: this.busy,
    });
    enableCheck.addEventListener('change', async () => {
      if (this.busy) return;
      this.busy = true;
      try {
        await api.configureAdblock({ enabled: enableCheck.checked });
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    const disableSiteBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-secondary',
        disabled: this.busy,
      },
      'Disable for this site & Reload',
    );
    disableSiteBtn.addEventListener('click', async () => {
      if (this.busy) return;
      this.busy = true;
      try {
        await api.disableAdblockForCurrentSiteAndReload();
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    const updateListsBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-primary',
        disabled: this.busy,
      },
      this.busy ? 'Updating...' : 'Update Filter Lists',
    );
    updateListsBtn.addEventListener('click', async () => {
      if (this.busy) return;
      this.busy = true;
      try {
        await api.updateAdblockLists();
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    const controlCard = el(
      'div',
      { className: 'panel-card stack-xs' },
      el(
        'label',
        { className: 'toggle-row' },
        el(
          'div',
          {},
          el('strong', {}, `Ad Blocker (${profileName})`),
          el('div', { className: 'muted-text' }, adblock.engineReady ? 'Engine ready' : 'Engine initializing'),
        ),
        enableCheck,
      ),
      el('div', { className: 'stack-xs' }, disableSiteBtn, updateListsBtn),
    );

    // Metrics
    const metricsGrid = el(
      'div',
      { className: 'metrics-grid' },
      this.metricBox('Blocked Requests', adblock.blockedRequests.toLocaleString()),
      this.metricBox('Active Rules', adblock.rulesCount.toLocaleString()),
      this.metricBox('Cosmetic Rules', adblock.cosmeticInjections.toLocaleString()),
      this.metricBox('Filter Lists', String(adblock.filterLists.length)),
    );

    const listsCard = el(
      'div',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'section-title' }, 'Active Filter Lists'),
      ...(adblock.filterLists.length > 0
        ? adblock.filterLists.map((name) => el('div', { className: 'mono-subtle' }, `• ${name}`))
        : [el('div', { className: 'muted-text' }, 'Built-in core filter rules')]),
    );

    // Allowlisted hosts
    const hostInput = el('input', {
      type: 'text',
      className: 'field-input',
      placeholder: 'example.com',
      value: this.hostDraft,
    });
    hostInput.addEventListener('input', () => {
      this.hostDraft = hostInput.value;
    });

    const addHostBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-secondary btn-sm', disabled: this.busy },
      'Allow',
    );
    const addHostForm = el('form', { className: 'inline-form-row' }, hostInput, addHostBtn);
    addHostForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const host = this.hostDraft.trim();
      if (!host || this.busy) return;
      this.busy = true;
      try {
        await api.configureAdblock({ allowlistHost: host });
        this.hostDraft = '';
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    const allowlistItems = adblock.allowlistedHosts.map((host) => {
      const removeBtn = el(
        'button',
        { type: 'button', className: 'btn btn-ghost btn-xs', disabled: this.busy },
        'Remove',
      );
      removeBtn.addEventListener('click', async () => {
        if (this.busy) return;
        this.busy = true;
        try {
          await api.configureAdblock({ removeAllowlistHost: host });
          await this.callbacks.onRefreshState();
        } catch (err) {
          this.callbacks.onError(getErrorMessage(err));
        } finally {
          this.busy = false;
        }
      });
      return el('div', { className: 'list-item-row' }, el('span', { className: 'mono-subtle' }, host), removeBtn);
    });

    const allowlistCard = el(
      'div',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'section-title' }, `Allowlisted Hosts (${adblock.allowlistedHosts.length})`),
      addHostForm,
      ...(allowlistItems.length > 0
        ? allowlistItems
        : [el('div', { className: 'muted-text' }, 'No allowlisted sites for this profile.')]),
    );

    this.root.replaceChildren(controlCard, metricsGrid, listsCard, allowlistCard);
  }

  private metricBox(label: string, value: string): HTMLElement {
    return el(
      'div',
      { className: 'metric-box' },
      el('div', { className: 'metric-value' }, value),
      el('div', { className: 'metric-label' }, label),
    );
  }
}
