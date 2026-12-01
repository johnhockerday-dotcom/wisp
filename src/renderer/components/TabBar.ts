import type { SessionSnapshot, Tab } from '../../shared/protocol';
import { el, getBrowserApi, getProfileColor, type DrawerTab } from './browserApi';

export interface TabBarCallbacks {
  onOpenDrawerTab: (tab: DrawerTab) => void;
  onError: (message: string) => void;
}

export class TabBar {
  private readonly root: HTMLElement;
  private readonly callbacks: TabBarCallbacks;

  constructor(root: HTMLElement, callbacks: TabBarCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  render(state: SessionSnapshot, activeDrawerTab: DrawerTab | null): void {
    this.root.replaceChildren();
    const api = getBrowserApi();
    const activeProfile = state.activeProfile;
    const profileColor = getProfileColor(activeProfile);

    // Prominent color-coded Active Profile Badge + quick Profiles button
    const badgeDot = el('span', { className: 'profile-dot' });
    badgeDot.style.backgroundColor = profileColor;

    const badgeText = activeProfile ? activeProfile.name : 'No Profile';
    const profileBadge = el(
      'button',
      {
        type: 'button',
        className: 'active-profile-badge',
        title: activeProfile
          ? `Active Profile: ${activeProfile.name} (${activeProfile.partition})`
          : 'Select or create a profile',
      },
      badgeDot,
      el('span', { className: 'profile-badge-name' }, badgeText),
    );
    profileBadge.style.borderColor = profileColor;
    profileBadge.addEventListener('click', () => {
      this.callbacks.onOpenDrawerTab('profiles');
    });

    const profilesBtn = el(
      'button',
      {
        type: 'button',
        className: `profiles-switcher-btn ${activeDrawerTab === 'profiles' ? 'is-active' : ''}`,
        title: 'Switch or manage isolated profiles',
      },
      'Profiles',
      el('span', { className: 'count-chip' }, String(state.profiles.length)),
    );
    profilesBtn.addEventListener('click', () => {
      this.callbacks.onOpenDrawerTab('profiles');
    });

    const profileCluster = el('div', { className: 'profile-cluster' }, profileBadge, profilesBtn);

    // Filter tabs to active profile (defensive if backend returns all tabs)
    const visibleTabs: Tab[] = activeProfile
      ? state.tabs.filter((t) => t.profileId === activeProfile.id)
      : state.tabs;

    const tabsStrip = el('div', { className: 'tabs-strip', role: 'tablist' });

    for (const tab of visibleTabs) {
      const tabTitle = tab.title?.trim() || tab.url || 'New Tab';
      const statusDot = tab.isLoading
        ? el('span', { className: 'tab-spinner', 'aria-label': 'Loading' })
        : el('span', { className: 'tab-favicon-dot' });

      const closeBtn = el(
        'button',
        {
          type: 'button',
          className: 'tab-close-btn',
          title: 'Close tab',
          'aria-label': `Close ${tabTitle}`,
        },
        '×',
      );
      closeBtn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        try {
          const res = await api.closeTab(tab.id);
          if (!res.ok) this.callbacks.onError(res.error.message);
        } catch (err) {
          this.callbacks.onError(err instanceof Error ? err.message : 'Failed to close tab');
        }
      });

      const tabEl = el(
        'div',
        {
          className: `tab-item ${tab.isActive ? 'is-active' : ''} ${tab.isLoading ? 'is-loading' : ''}`,
          role: 'tab',
          'aria-selected': tab.isActive ? 'true' : 'false',
          title: `${tabTitle}\n${tab.url}`,
        },
        statusDot,
        el('span', { className: 'tab-title' }, tabTitle),
        closeBtn,
      );

      tabEl.addEventListener('click', async () => {
        if (tab.isActive) return;
        try {
          const res = await api.activateTab(tab.id);
          if (!res.ok) this.callbacks.onError(res.error.message);
        } catch (err) {
          this.callbacks.onError(err instanceof Error ? err.message : 'Failed to activate tab');
        }
      });

      tabsStrip.appendChild(tabEl);
    }

    const newTabBtn = el(
      'button',
      {
        type: 'button',
        className: 'new-tab-btn',
        title: 'New tab',
        'aria-label': 'New tab',
      },
      '+',
    );
    newTabBtn.addEventListener('click', async () => {
      try {
        const res = await api.openTab();
        if (!res.ok) this.callbacks.onError(res.error.message);
      } catch (err) {
        this.callbacks.onError(err instanceof Error ? err.message : 'Failed to open tab');
      }
    });

    this.root.append(profileCluster, tabsStrip, newTabBtn);
  }
}
