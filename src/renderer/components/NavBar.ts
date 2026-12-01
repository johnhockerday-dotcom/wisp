import type { SessionSnapshot, Tab, VpnState } from '../../shared/protocol';
import { el, getBrowserApi, normalizeUrlInput, type DrawerTab } from './browserApi';

export interface NavBarCallbacks {
  onOpenDrawerTab: (tab: DrawerTab) => void;
  onError: (message: string) => void;
}

export class NavBar {
  private readonly root: HTMLElement;
  private readonly callbacks: NavBarCallbacks;

  private urlInput: HTMLInputElement;
  private backBtn: HTMLButtonElement;
  private forwardBtn: HTMLButtonElement;
  private reloadBtn: HTMLButtonElement;
  private securityBadge: HTMLSpanElement;
  private adblockPill: HTMLButtonElement;
  private saverPill: HTMLButtonElement;
  private vpnPill: HTMLButtonElement;
  private securityBtn: HTMLButtonElement;
  private aiBtn: HTMLButtonElement;
  private lastSyncedUrl = '';
  private lastSyncedTabId = '';

  constructor(root: HTMLElement, callbacks: NavBarCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
    const api = getBrowserApi();

    this.backBtn = el('button', {
      type: 'button',
      className: 'nav-icon-btn',
      title: 'Back',
      'aria-label': 'Back',
    }, '←');
    this.backBtn.addEventListener('click', () => {
      void api.goBack().catch((err) => this.callbacks.onError(String(err)));
    });

    this.forwardBtn = el('button', {
      type: 'button',
      className: 'nav-icon-btn',
      title: 'Forward',
      'aria-label': 'Forward',
    }, '→');
    this.forwardBtn.addEventListener('click', () => {
      void api.goForward().catch((err) => this.callbacks.onError(String(err)));
    });

    this.reloadBtn = el('button', {
      type: 'button',
      className: 'nav-icon-btn',
      title: 'Reload',
      'aria-label': 'Reload',
    }, '↻');
    this.reloadBtn.addEventListener('click', () => {
      void api.reload().catch((err) => this.callbacks.onError(String(err)));
    });

    this.securityBadge = el('span', { className: 'url-scheme-badge' }, '●');

    this.urlInput = el('input', {
      type: 'text',
      className: 'url-input',
      placeholder: 'Enter URL or search query...',
      spellcheck: 'false',
      autocomplete: 'off',
      'aria-label': 'Address bar',
    });

    this.urlInput.addEventListener('focus', () => {
      this.urlInput.select();
    });

    const urlForm = el('form', { className: 'url-form' }, this.securityBadge, this.urlInput);
    urlForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const targetUrl = normalizeUrlInput(this.urlInput.value);
      this.urlInput.blur();
      try {
        const res = await api.navigate(targetUrl);
        if (!res.ok) {
          this.callbacks.onError(res.error.message);
        }
      } catch (err) {
        this.callbacks.onError(err instanceof Error ? err.message : 'Navigation failed');
      }
    });

    this.adblockPill = el('button', { type: 'button', className: 'status-pill' });
    this.adblockPill.addEventListener('click', () => this.callbacks.onOpenDrawerTab('adblock'));

    this.saverPill = el('button', { type: 'button', className: 'status-pill' });
    this.saverPill.addEventListener('click', () => this.callbacks.onOpenDrawerTab('datasaver'));

    this.vpnPill = el('button', { type: 'button', className: 'status-pill' });
    this.vpnPill.addEventListener('click', () => this.callbacks.onOpenDrawerTab('vpn'));

    this.securityBtn = el('button', { type: 'button', className: 'drawer-toggle-btn' }, 'Security');
    this.securityBtn.addEventListener('click', () => this.callbacks.onOpenDrawerTab('security'));

    this.aiBtn = el('button', { type: 'button', className: 'drawer-toggle-btn drawer-toggle-ai' }, 'AI Assistant');
    this.aiBtn.addEventListener('click', () => this.callbacks.onOpenDrawerTab('ai'));

    const navControls = el('div', { className: 'nav-controls' }, this.backBtn, this.forwardBtn, this.reloadBtn);
    const statusPills = el(
      'div',
      { className: 'nav-actions' },
      this.adblockPill,
      this.saverPill,
      this.vpnPill,
      this.securityBtn,
      this.aiBtn,
    );

    this.root.replaceChildren(navControls, urlForm, statusPills);
  }

  render(state: SessionSnapshot, activeDrawerTab: DrawerTab | null): void {
    const activeTab = this.findActiveTab(state);

    this.backBtn.disabled = !activeTab?.canGoBack;
    this.forwardBtn.disabled = !activeTab?.canGoForward;
    this.reloadBtn.disabled = !activeTab;
    this.reloadBtn.textContent = activeTab?.isLoading ? '✕' : '↻';
    this.reloadBtn.title = activeTab?.isLoading ? 'Loading...' : 'Reload';

    const tabUrl = activeTab?.url ?? '';
    const tabId = activeTab?.id ?? '';
    if (
      document.activeElement !== this.urlInput &&
      (tabUrl !== this.lastSyncedUrl || tabId !== this.lastSyncedTabId)
    ) {
      this.urlInput.value = tabUrl;
      this.lastSyncedUrl = tabUrl;
      this.lastSyncedTabId = tabId;
    }

    this.updateSchemeBadge(tabUrl);

    // AdBlock Shield pill
    const adblockEnabled = state.adblock.enabled;
    const blockedCount = state.adblock.blockedRequests ?? 0;
    this.adblockPill.className = `status-pill ${adblockEnabled ? 'pill-adblock-on' : 'pill-muted'} ${
      activeDrawerTab === 'adblock' ? 'is-selected' : ''
    }`;
    this.adblockPill.title = `AdBlock ${adblockEnabled ? 'Active' : 'Disabled'} (${blockedCount} blocked)`;
    this.adblockPill.replaceChildren(
      el('span', { className: 'pill-icon' }, '🛡'),
      el('span', {}, adblockEnabled ? `${blockedCount}` : 'Off'),
    );

    // Data Saver pill
    const saverOn = state.dataSaver.config.enabled;
    this.saverPill.className = `status-pill ${saverOn ? 'pill-saver-on' : 'pill-muted'} ${
      activeDrawerTab === 'datasaver' ? 'is-selected' : ''
    }`;
    this.saverPill.title = 'Data Saver settings & metrics';
    this.saverPill.textContent = saverOn ? 'Saver ON' : 'Saver OFF';

    // VPN Status pill
    const vpnVisual = this.describeVpn(state.vpn);
    this.vpnPill.className = `status-pill ${vpnVisual.cssClass} ${
      activeDrawerTab === 'vpn' ? 'is-selected' : ''
    }`;
    this.vpnPill.title = `VPN: ${vpnVisual.label} (${state.vpn.scope === 'device' ? 'Entire Device' : 'Browser Traffic Only'})`;
    this.vpnPill.replaceChildren(
      el('span', { className: 'vpn-dot' }),
      el('span', {}, vpnVisual.label),
    );

    // Security button
    const pendingCount = state.pendingApprovals.length;
    this.securityBtn.className = `drawer-toggle-btn ${activeDrawerTab === 'security' ? 'is-selected' : ''} ${
      pendingCount > 0 ? 'has-alert' : ''
    }`;
    this.securityBtn.replaceChildren(
      el('span', {}, 'Security'),
      ...(pendingCount > 0 ? [el('span', { className: 'alert-count-badge' }, String(pendingCount))] : []),
    );

    // AI Assistant button
    this.aiBtn.className = `drawer-toggle-btn drawer-toggle-ai ${activeDrawerTab === 'ai' ? 'is-selected' : ''}`;
  }

  private findActiveTab(state: SessionSnapshot): Tab | undefined {
    const profileTabs = state.activeProfile
      ? state.tabs.filter((t) => t.profileId === state.activeProfile?.id)
      : state.tabs;
    return profileTabs.find((t) => t.isActive) ?? profileTabs[0];
  }

  private updateSchemeBadge(url: string): void {
    if (!url || url === 'about:blank') {
      this.securityBadge.className = 'url-scheme-badge is-neutral';
      this.securityBadge.textContent = '○';
      this.securityBadge.title = 'Blank page';
    } else if (url.startsWith('https://')) {
      this.securityBadge.className = 'url-scheme-badge is-secure';
      this.securityBadge.textContent = '🔒';
      this.securityBadge.title = 'HTTPS connection';
    } else if (url.startsWith('http://')) {
      this.securityBadge.className = 'url-scheme-badge is-warn';
      this.securityBadge.textContent = '⚠';
      this.securityBadge.title = 'Unencrypted HTTP connection';
    } else {
      this.securityBadge.className = 'url-scheme-badge is-neutral';
      this.securityBadge.textContent = '●';
      this.securityBadge.title = url;
    }
  }

  private describeVpn(vpn: VpnState): { label: string; cssClass: string } {
    switch (vpn.status) {
      case 'connected':
        return { label: 'Connected', cssClass: 'pill-vpn-connected' };
      case 'connecting':
        return { label: 'Connecting', cssClass: 'pill-vpn-connecting' };
      case 'blocked_killswitch':
        return { label: 'Kill Switch', cssClass: 'pill-vpn-killswitch' };
      case 'error':
        return { label: 'VPN Error', cssClass: 'pill-vpn-error' };
      case 'off':
      default:
        return { label: 'VPN Off', cssClass: 'pill-muted' };
    }
  }
}
