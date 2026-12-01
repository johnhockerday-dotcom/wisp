import type { ApprovalRequest, SessionSnapshot } from '../../shared/protocol';
import { el, getBrowserApi } from './browserApi';

export interface ApprovalBannerCallbacks {
  onResolved: () => void;
  onVisibilityChanged: () => void;
  onError: (message: string) => void;
}

export class ApprovalBanner {
  private readonly root: HTMLElement;
  private readonly callbacks: ApprovalBannerCallbacks;
  private wasVisible = false;
  private busyId: string | null = null;

  constructor(root: HTMLElement, callbacks: ApprovalBannerCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  render(state: SessionSnapshot): void {
    const pending = state.pendingApprovals ?? [];
    const visible = pending.length > 0;

    if (!visible) {
      this.root.classList.add('is-hidden');
      this.root.replaceChildren();
      if (this.wasVisible) {
        this.wasVisible = false;
        this.callbacks.onVisibilityChanged();
      }
      return;
    }

    this.root.classList.remove('is-hidden');
    const approval: ApprovalRequest = pending[0];
    const profileObj = state.profiles.find((p) => p.id === approval.profileId);
    const profileLabel = profileObj ? profileObj.name : approval.profileId;
    const agentLabel = approval.agentName
      ? `${approval.agentName} (${approval.agentId})`
      : approval.agentId;

    const targetDetail = [
      approval.targetUrl ? `URL: ${approval.targetUrl}` : '',
      approval.targetText ? `Label: "${approval.targetText}"` : '',
      approval.targetSelector && !approval.targetText ? `Target: ${approval.targetSelector}` : '',
    ]
      .filter(Boolean)
      .join(' · ');

    const isBusy = this.busyId === approval.id;

    const approveBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-approve',
        disabled: isBusy,
      },
      isBusy ? 'Working...' : 'Approve Once',
    );
    approveBtn.addEventListener('click', () => {
      void this.resolve(approval.id, 'approved');
    });

    const denyBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-deny',
        disabled: isBusy,
      },
      'Deny',
    );
    denyBtn.addEventListener('click', () => {
      void this.resolve(approval.id, 'denied');
    });

    const metaRow = el(
      'div',
      { className: 'approval-meta' },
      el('span', { className: 'approval-pill-category' }, approval.actionCategory),
      el('span', { className: `approval-pill-risk risk-${approval.riskLevel}` }, `${approval.riskLevel} risk`),
      el('span', { className: 'approval-actor' }, `Agent: ${agentLabel}`),
      el('span', { className: 'approval-profile' }, `Profile: ${profileLabel}`),
      ...(pending.length > 1
        ? [el('span', { className: 'approval-queue-count' }, `+${pending.length - 1} more queued`)]
        : []),
    );

    const summaryRow = el(
      'div',
      { className: 'approval-summary' },
      el('strong', {}, approval.summary || 'Agent action requires approval'),
      ...(targetDetail ? [el('span', { className: 'approval-target' }, ` — ${targetDetail}`)] : []),
    );

    const infoCol = el('div', { className: 'approval-info' }, metaRow, summaryRow);
    const actionsCol = el('div', { className: 'approval-actions' }, approveBtn, denyBtn);

    this.root.replaceChildren(infoCol, actionsCol);

    if (!this.wasVisible) {
      this.wasVisible = true;
      this.callbacks.onVisibilityChanged();
    }
  }

  private async resolve(id: string, decision: 'approved' | 'denied'): Promise<void> {
    this.busyId = id;
    try {
      await getBrowserApi().resolveApproval(id, decision);
      this.callbacks.onResolved();
    } catch (err) {
      this.callbacks.onError(err instanceof Error ? err.message : 'Failed to resolve approval');
    } finally {
      this.busyId = null;
    }
  }
}
