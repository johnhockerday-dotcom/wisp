import type { SessionSnapshot } from '../shared/protocol';
import { AdblockPanel } from './components/AdblockPanel';
import { AiPanel } from './components/AiPanel';
import { ApprovalBanner } from './components/ApprovalBanner';
import {
  el,
  getBrowserApi,
  getErrorMessage,
  type ContentBounds,
  type DrawerTab,
} from './components/browserApi';
import { DataSaverPanel } from './components/DataSaverPanel';
import { NavBar } from './components/NavBar';
import { ProfilesPanel } from './components/ProfilesPanel';
import { SecurityPanel } from './components/SecurityPanel';
import { TabBar } from './components/TabBar';
import { VpnPanel } from './components/VpnPanel';

const DRAWER_TABS: Array<{ id: DrawerTab; label: string }> = [
  { id: 'profiles', label: 'Profiles' },
  { id: 'ai', label: 'AI' },
  { id: 'vpn', label: 'VPN' },
  { id: 'adblock', label: 'AdBlock' },
  { id: 'datasaver', label: 'Saver' },
  { id: 'security', label: 'Security' },
];

class BrowserChromeApp {
  private readonly tabBarRoot = document.getElementById('tab-bar')!;
  private readonly navBarRoot = document.getElementById('nav-bar')!;
  private readonly approvalBannerRoot = document.getElementById('approval-banner')!;
  private readonly errorStripRoot = document.getElementById('error-strip')!;
  private readonly webViewport = document.getElementById('web-viewport')!;
  private readonly viewportPlaceholder = document.getElementById('viewport-placeholder')!;
  private readonly sideDrawer = document.getElementById('side-drawer')!;
  private readonly drawerTabsRoot = document.getElementById('drawer-tabs')!;
  private readonly drawerContentRoot = document.getElementById('drawer-content')!;

  private state: SessionSnapshot | null = null;
  private activeDrawerTab: DrawerTab | null = null;
  private lastBoundsKey = '';
  private errorTimer: number | null = null;
  private deferredDrawerRender = false;

  private readonly tabBar: TabBar;
  private readonly navBar: NavBar;
  private readonly approvalBanner: ApprovalBanner;

  private readonly profilesPanel: ProfilesPanel;
  private readonly aiPanel: AiPanel;
  private readonly vpnPanel: VpnPanel;
  private readonly adblockPanel: AdblockPanel;
  private readonly dataSaverPanel: DataSaverPanel;
  private readonly securityPanel: SecurityPanel;

  constructor() {
    const handleError = (msg: string) => this.showError(msg);
    const refreshState = async () => {
      await this.refreshState();
    };

    this.tabBar = new TabBar(this.tabBarRoot, {
      onOpenDrawerTab: (tab) => this.toggleOrOpenDrawer(tab),
      onError: handleError,
    });

    this.navBar = new NavBar(this.navBarRoot, {
      onOpenDrawerTab: (tab) => this.toggleOrOpenDrawer(tab),
      onError: handleError,
    });

    this.approvalBanner = new ApprovalBanner(this.approvalBannerRoot, {
      onResolved: () => void this.refreshState(),
      onVisibilityChanged: () => this.scheduleBoundsSync(),
      onError: handleError,
    });

    this.profilesPanel = new ProfilesPanel(this.drawerContentRoot, {
      onRefreshState: refreshState,
      onError: handleError,
    });
    this.aiPanel = new AiPanel(this.drawerContentRoot, {
      onError: handleError,
    });
    this.vpnPanel = new VpnPanel(this.drawerContentRoot, {
      onRefreshState: refreshState,
      onError: handleError,
    });
    this.adblockPanel = new AdblockPanel(this.drawerContentRoot, {
      onRefreshState: refreshState,
      onError: handleError,
    });
    this.dataSaverPanel = new DataSaverPanel(this.drawerContentRoot, {
      onRefreshState: refreshState,
      onError: handleError,
    });
    this.securityPanel = new SecurityPanel(this.drawerContentRoot, {
      onRefreshState: refreshState,
      onError: handleError,
    });
  }

  async init(): Promise<void> {
    this.setupBoundsObserver();
    this.drawerContentRoot.addEventListener('focusout', () => {
      if (!this.deferredDrawerRender) return;
      requestAnimationFrame(() => {
        if (this.deferredDrawerRender && !this.isEditingInsideDrawer()) {
          this.deferredDrawerRender = false;
          this.renderDrawer();
        }
      });
    });

    if (typeof window.browserApi === 'undefined') {
      this.showError('window.browserApi preload bridge is not available.');
      return;
    }

    const api = getBrowserApi();
    api.onStateChanged((nextState) => {
      this.applyState(nextState);
    });

    await this.refreshState();
    this.scheduleBoundsSync();
  }

  private async refreshState(): Promise<void> {
    try {
      const nextState = await getBrowserApi().getState();
      this.applyState(nextState);
    } catch (err) {
      this.showError(getErrorMessage(err));
    }
  }

  private applyState(nextState: SessionSnapshot): void {
    this.state = nextState;

    const activeProfileTabs = nextState.activeProfile
      ? nextState.tabs.filter((t) => t.profileId === nextState.activeProfile?.id)
      : nextState.tabs;
    this.viewportPlaceholder.classList.toggle('is-hidden', activeProfileTabs.length > 0);

    this.tabBar.render(nextState, this.activeDrawerTab);
    this.navBar.render(nextState, this.activeDrawerTab);
    this.approvalBanner.render(nextState);
    if (this.isEditingInsideDrawer()) {
      this.deferredDrawerRender = true;
    } else {
      this.renderDrawer();
    }
    this.scheduleBoundsSync();
  }

  private isEditingInsideDrawer(): boolean {
    const active = document.activeElement;
    if (!active || !this.drawerContentRoot.contains(active)) return false;
    return active.tagName === 'INPUT' || active.tagName === 'TEXTAREA' || active.tagName === 'SELECT';
  }

  private toggleOrOpenDrawer(tab: DrawerTab): void {
    if (this.activeDrawerTab === tab) {
      this.closeDrawer();
      return;
    }
    this.activeDrawerTab = tab;
    this.sideDrawer.classList.remove('is-closed');
    this.renderDrawer();
    if (this.state) {
      this.tabBar.render(this.state, this.activeDrawerTab);
      this.navBar.render(this.state, this.activeDrawerTab);
      if (tab === 'ai') {
        void this.aiPanel.ensureLoaded(this.state);
      } else if (tab === 'security') {
        void this.securityPanel.ensureLoaded(this.state);
      }
    }
    this.scheduleBoundsSync();
  }

  private closeDrawer(): void {
    this.activeDrawerTab = null;
    this.sideDrawer.classList.add('is-closed');
    this.drawerContentRoot.replaceChildren();
    if (this.state) {
      this.tabBar.render(this.state, null);
      this.navBar.render(this.state, null);
    }
    this.scheduleBoundsSync();
  }

  private renderDrawer(): void {
    if (!this.activeDrawerTab) {
      this.sideDrawer.classList.add('is-closed');
      return;
    }

    this.sideDrawer.classList.remove('is-closed');
    this.renderDrawerTabsHeader();

    if (!this.state) return;

    switch (this.activeDrawerTab) {
      case 'profiles':
        this.profilesPanel.render(this.state);
        break;
      case 'ai':
        this.aiPanel.render(this.state);
        break;
      case 'vpn':
        this.vpnPanel.render(this.state);
        break;
      case 'adblock':
        this.adblockPanel.render(this.state);
        break;
      case 'datasaver':
        this.dataSaverPanel.render(this.state);
        break;
      case 'security':
        this.securityPanel.render(this.state);
        break;
    }
  }

  private renderDrawerTabsHeader(): void {
    const buttons = DRAWER_TABS.map((t) => {
      const btn = el(
        'button',
        {
          type: 'button',
          className: `drawer-tab-btn ${this.activeDrawerTab === t.id ? 'is-active' : ''}`,
        },
        t.label,
      );
      btn.addEventListener('click', () => {
        if (this.activeDrawerTab !== t.id) {
          this.toggleOrOpenDrawer(t.id);
        }
      });
      return btn;
    });

    const closeBtn = el(
      'button',
      {
        type: 'button',
        className: 'drawer-close-btn',
        title: 'Close side panel',
        'aria-label': 'Close side panel',
      },
      '×',
    );
    closeBtn.addEventListener('click', () => this.closeDrawer());

    this.drawerTabsRoot.replaceChildren(...buttons, closeBtn);
  }

  private setupBoundsObserver(): void {
    const observer = new ResizeObserver(() => {
      this.syncBoundsNow();
    });
    observer.observe(this.webViewport);
    window.addEventListener('resize', () => {
      this.scheduleBoundsSync();
    });
  }

  private scheduleBoundsSync(): void {
    requestAnimationFrame(() => {
      this.syncBoundsNow();
    });
  }

  private syncBoundsNow(): void {
    if (typeof window.browserApi?.setContentBounds !== 'function') return;
    const rect = this.webViewport.getBoundingClientRect();
    const bounds: ContentBounds = {
      x: Math.max(0, Math.round(rect.x)),
      y: Math.max(0, Math.round(rect.y)),
      width: Math.max(0, Math.round(rect.width)),
      height: Math.max(0, Math.round(rect.height)),
    };
    const key = `${bounds.x},${bounds.y},${bounds.width},${bounds.height}`;
    if (key === this.lastBoundsKey) return;
    this.lastBoundsKey = key;
    window.browserApi.setContentBounds(bounds);
  }

  private showError(message: string): void {
    if (this.errorTimer !== null) {
      window.clearTimeout(this.errorTimer);
      this.errorTimer = null;
    }

    const dismiss = el('button', { type: 'button', className: 'btn btn-ghost btn-xs' }, 'Dismiss');
    dismiss.addEventListener('click', () => this.hideError());

    this.errorStripRoot.replaceChildren(el('span', {}, message), dismiss);
    this.errorStripRoot.classList.remove('is-hidden');
    this.scheduleBoundsSync();

    this.errorTimer = window.setTimeout(() => {
      this.hideError();
    }, 6000);
  }

  private hideError(): void {
    if (this.errorTimer !== null) {
      window.clearTimeout(this.errorTimer);
      this.errorTimer = null;
    }
    this.errorStripRoot.classList.add('is-hidden');
    this.errorStripRoot.replaceChildren();
    this.scheduleBoundsSync();
  }
}

const app = new BrowserChromeApp();
void app.init();
