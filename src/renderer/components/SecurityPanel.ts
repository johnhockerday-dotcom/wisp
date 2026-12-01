import type {
  AgentPrincipal,
  AuditEntry,
  SessionSnapshot,
} from '../../shared/protocol';
import type { ActionCategory } from '../../shared/types';
import { el, formatTimeShort, getBrowserApi, getErrorMessage } from './browserApi';

export interface SecurityPanelCallbacks {
  onRefreshState: () => Promise<void>;
  onError: (message: string) => void;
}

const ALL_ACTIONS: ActionCategory[] = [
  'low_risk',
  'send_message',
  'submit_payment',
  'delete_account_data',
];

export class SecurityPanel {
  private readonly root: HTMLElement;
  private readonly callbacks: SecurityPanelCallbacks;

  private agents: AgentPrincipal[] = [];
  private logs: AuditEntry[] = [];
  private loaded = false;
  private busy = false;
  private filterCurrentProfileOnly = false;
  private createdToken: { agentName: string; token: string } | null = null;

  private draftName = '';
  private draftProfileIds = new Set<string>();
  private draftAllowedActions = new Set<ActionCategory>(['low_risk', 'send_message']);
  private draftApprovalActions = new Set<ActionCategory>([
    'send_message',
    'submit_payment',
    'delete_account_data',
  ]);

  constructor(root: HTMLElement, callbacks: SecurityPanelCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  async ensureLoaded(state: SessionSnapshot): Promise<void> {
    if (this.loaded) return;
    await this.refreshData(state);
  }

  async refreshData(state?: SessionSnapshot): Promise<void> {
    const api = getBrowserApi();
    try {
      const profileId =
        this.filterCurrentProfileOnly && state?.activeProfile ? state.activeProfile.id : undefined;
      const [agents, logs] = await Promise.all([
        api.listAgents(),
        api.queryLogs({ profileId, limit: 40 }),
      ]);
      this.agents = agents;
      this.logs = logs;
      this.loaded = true;
      if (state) {
        if (this.draftProfileIds.size === 0 && state.activeProfile) {
          this.draftProfileIds.add(state.activeProfile.id);
        }
        this.render(state);
      }
    } catch (err) {
      this.callbacks.onError(getErrorMessage(err));
    }
  }

  render(state: SessionSnapshot): void {
    const children: HTMLElement[] = [];

    if (this.createdToken) {
      const copyBtn = el('button', { type: 'button', className: 'btn btn-secondary btn-xs' }, 'Copy Token');
      copyBtn.addEventListener('click', () => {
        if (this.createdToken && navigator.clipboard) {
          void navigator.clipboard.writeText(this.createdToken.token);
        }
      });
      const dismissBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-xs' }, 'Dismiss');
      dismissBtn.addEventListener('click', () => {
        this.createdToken = null;
        this.render(state);
      });

      children.push(
        el(
          'div',
          { className: 'token-banner' },
          el('div', { className: 'card-row-between' }, el('strong', {}, `Token for "${this.createdToken.agentName}"`), dismissBtn),
          el('div', { className: 'muted-text' }, 'Shown once only. Store it securely; it cannot be recovered.'),
          el('code', { className: 'token-code' }, this.createdToken.token),
          el('div', { className: 'card-row-end' }, copyBtn),
        ),
      );
    }

    children.push(this.buildCreateAgentForm(state));
    children.push(this.buildAgentsList(state));
    children.push(this.buildLogsSection(state));

    this.root.replaceChildren(...children);
  }

  private buildCreateAgentForm(state: SessionSnapshot): HTMLElement {
    if (this.draftProfileIds.size === 0 && state.activeProfile) {
      this.draftProfileIds.add(state.activeProfile.id);
    }

    const nameInput = el('input', {
      type: 'text',
      className: 'field-input',
      placeholder: 'Agent name (e.g. research-bot)',
      value: this.draftName,
    });
    nameInput.addEventListener('input', () => {
      this.draftName = nameInput.value;
    });

    const profileBoxes = state.profiles.map((p) => {
      const cb = el('input', {
        type: 'checkbox',
        checked: this.draftProfileIds.has(p.id),
      });
      cb.addEventListener('change', () => {
        if (cb.checked) this.draftProfileIds.add(p.id);
        else this.draftProfileIds.delete(p.id);
      });
      return el('label', { className: 'checkbox-label' }, cb, p.name);
    });

    const actionBoxes = ALL_ACTIONS.map((action) => {
      const cb = el('input', {
        type: 'checkbox',
        checked: this.draftAllowedActions.has(action),
      });
      cb.addEventListener('change', () => {
        if (cb.checked) this.draftAllowedActions.add(action);
        else this.draftAllowedActions.delete(action);
      });
      return el('label', { className: 'checkbox-label' }, cb, action);
    });

    const createBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary btn-sm', disabled: this.busy },
      this.busy ? 'Creating...' : 'Create Scoped Agent',
    );

    const form = el(
      'form',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'section-title' }, 'Create Scoped Agent Token'),
      nameInput,
      el('div', { className: 'muted-text' }, 'Allowed Profiles:'),
      el('div', { className: 'checkbox-grid' }, ...profileBoxes),
      el('div', { className: 'muted-text' }, 'Allowed Actions (high-risk require approval):'),
      el('div', { className: 'checkbox-grid' }, ...actionBoxes),
      createBtn,
    );

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const name = this.draftName.trim();
      if (!name || this.busy) return;
      if (this.draftProfileIds.size === 0) {
        this.callbacks.onError('Select at least one allowed profile for the agent.');
        return;
      }
      this.busy = true;
      try {
        const res = await getBrowserApi().createAgent({
          name,
          allowedProfileIds: Array.from(this.draftProfileIds),
          allowedActions: Array.from(this.draftAllowedActions),
          requiresApprovalFor: Array.from(this.draftApprovalActions),
        });
        this.createdToken = { agentName: res.agent.name, token: res.token };
        this.draftName = '';
        await this.refreshData(state);
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    return form;
  }

  private buildAgentsList(state: SessionSnapshot): HTMLElement {
    const refreshBtn = el(
      'button',
      { type: 'button', className: 'btn btn-ghost btn-xs' },
      'Refresh',
    );
    refreshBtn.addEventListener('click', () => {
      void this.refreshData(state);
    });

    const header = el(
      'div',
      { className: 'card-row-between' },
      el('div', { className: 'section-title' }, `Registered Agents (${this.agents.length})`),
      refreshBtn,
    );

    const items = this.agents.map((agent) => {
      const profileNames = agent.allowedProfileIds
        .map((id) => state.profiles.find((p) => p.id === id)?.name ?? id)
        .join(', ');

      const revokeBtn = agent.revoked
        ? el('span', { className: 'badge badge-danger' }, 'Revoked')
        : el(
            'button',
            { type: 'button', className: 'btn btn-deny btn-xs', disabled: this.busy },
            'Revoke',
          );

      if (!agent.revoked) {
        revokeBtn.addEventListener('click', async () => {
          if (this.busy) return;
          this.busy = true;
          try {
            await getBrowserApi().revokeAgent(agent.id);
            await this.refreshData(state);
          } catch (err) {
            this.callbacks.onError(getErrorMessage(err));
          } finally {
            this.busy = false;
          }
        });
      }

      return el(
        'div',
        { className: `panel-card stack-xs ${agent.revoked ? 'is-muted-card' : ''}` },
        el(
          'div',
          { className: 'card-row-between' },
          el('strong', {}, `${agent.name}`),
          revokeBtn,
        ),
        el('div', { className: 'mono-subtle' }, `ID: ${agent.id}`),
        el('div', { className: 'muted-text' }, `Profiles: ${profileNames || 'None'}`),
        el('div', { className: 'muted-text' }, `Actions: ${agent.allowedActions.join(', ') || 'None'}`),
      );
    });

    return el(
      'div',
      { className: 'stack-xs' },
      header,
      ...(items.length > 0 ? items : [el('div', { className: 'empty-card' }, 'No external agents registered.')]),
    );
  }

  private buildLogsSection(state: SessionSnapshot): HTMLElement {
    const filterCb = el('input', {
      type: 'checkbox',
      checked: this.filterCurrentProfileOnly,
    });
    filterCb.addEventListener('change', () => {
      this.filterCurrentProfileOnly = filterCb.checked;
      void this.refreshData(state);
    });

    const refreshLogsBtn = el(
      'button',
      { type: 'button', className: 'btn btn-ghost btn-xs' },
      'Reload Logs',
    );
    refreshLogsBtn.addEventListener('click', () => {
      void this.refreshData(state);
    });

    const header = el(
      'div',
      { className: 'card-row-between' },
      el('div', { className: 'section-title' }, 'Redacted Activity Log'),
      el('div', { className: 'inline-actions' }, el('label', { className: 'checkbox-label' }, filterCb, 'Active profile'), refreshLogsBtn),
    );

    const logRows = this.logs.map((entry) => {
      const statusCls =
        entry.status === 'ok'
          ? 'badge-success'
          : entry.status === 'pending_approval'
            ? 'badge-warn'
            : 'badge-danger';
      return el(
        'div',
        { className: 'log-entry' },
        el(
          'div',
          { className: 'card-row-between' },
          el('span', { className: 'mono-subtle' }, `${formatTimeShort(entry.timestamp)} · ${entry.actorType}:${entry.actorId}`),
          el('span', { className: `badge ${statusCls}` }, entry.status),
        ),
        el(
          'div',
          { className: 'log-action' },
          `${entry.action}${entry.actionCategory ? ` (${entry.actionCategory})` : ''}`,
        ),
        ...(entry.errorCode
          ? [el('div', { className: 'mono-subtle' }, `Code: ${entry.errorCode}`)]
          : []),
      );
    });

    return el(
      'div',
      { className: 'panel-card stack-xs' },
      header,
      el(
        'div',
        { className: 'log-list' },
        ...(logRows.length > 0 ? logRows : [el('div', { className: 'muted-text' }, 'No audit entries yet.')]),
      ),
    );
  }
}
