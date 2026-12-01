import type { Profile, SessionSnapshot } from '../../shared/protocol';
import { el, getBrowserApi, getErrorMessage, getProfileColor } from './browserApi';

export interface ProfilesPanelCallbacks {
  onRefreshState: () => Promise<void>;
  onError: (message: string) => void;
}

export class ProfilesPanel {
  private readonly root: HTMLElement;
  private readonly callbacks: ProfilesPanelCallbacks;
  private busy = false;
  private nameDraft = '';

  constructor(root: HTMLElement, callbacks: ProfilesPanelCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  render(state: SessionSnapshot): void {
    const api = getBrowserApi();
    const activeId = state.activeProfile?.id ?? null;

    const introNote = el(
      'div',
      { className: 'info-banner' },
      el('strong', {}, 'Strict Storage Isolation'),
      el(
        'p',
        { className: 'muted-text' },
        'Each profile uses an isolated Chromium session partition. Switching profiles never copies cookies, localStorage, or cache.',
      ),
    );

    const nameInput = el('input', {
      type: 'text',
      className: 'field-input',
      placeholder: 'Profile name (e.g. Personal, Work, Client)',
      value: this.nameDraft,
    });
    nameInput.addEventListener('input', () => {
      this.nameDraft = nameInput.value;
    });

    const createBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary', disabled: this.busy },
      this.busy ? 'Creating...' : 'Create Profile',
    );

    const presets = ['Personal', 'Work', 'Client'].map((preset) => {
      const chip = el('button', { type: 'button', className: 'chip-btn' }, preset);
      chip.addEventListener('click', () => {
        this.nameDraft = preset;
        nameInput.value = preset;
        nameInput.focus();
      });
      return chip;
    });

    const createForm = el(
      'form',
      { className: 'panel-card stack-sm' },
      el('div', { className: 'section-title' }, 'Create Isolated Profile'),
      el('div', { className: 'chip-row' }, ...presets),
      el('div', { className: 'inline-form-row' }, nameInput, createBtn),
    );

    createForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const name = this.nameDraft.trim();
      if (!name || this.busy) return;
      this.busy = true;
      try {
        const res = await api.createProfile(name);
        if (!res.ok) {
          this.callbacks.onError(res.error.message);
        } else {
          this.nameDraft = '';
          await this.callbacks.onRefreshState();
        }
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    const listContainer = el('div', { className: 'stack-sm' });
    for (const profile of state.profiles) {
      listContainer.appendChild(this.renderProfileCard(profile, profile.id === activeId));
    }

    if (state.profiles.length === 0) {
      listContainer.appendChild(
        el('div', { className: 'empty-card' }, 'No profiles found. Create one above to get started.'),
      );
    }

    this.root.replaceChildren(
      introNote,
      createForm,
      el('div', { className: 'section-title' }, `Profiles (${state.profiles.length})`),
      listContainer,
    );
  }

  private renderProfileCard(profile: Profile, isActive: boolean): HTMLElement {
    const color = getProfileColor(profile);
    const dot = el('span', { className: 'profile-dot' });
    dot.style.backgroundColor = color;

    const actionBtn = isActive
      ? el('span', { className: 'badge badge-success' }, 'Active')
      : el(
          'button',
          { type: 'button', className: 'btn btn-secondary btn-sm', disabled: this.busy },
          'Switch',
        );

    if (!isActive) {
      actionBtn.addEventListener('click', async () => {
        if (this.busy) return;
        this.busy = true;
        try {
          const res = await getBrowserApi().selectProfile(profile.id);
          if (!res.ok) {
            this.callbacks.onError(res.error.message);
          } else {
            await this.callbacks.onRefreshState();
          }
        } catch (err) {
          this.callbacks.onError(getErrorMessage(err));
        } finally {
          this.busy = false;
        }
      });
    }

    const header = el(
      'div',
      { className: 'card-row-between' },
      el('div', { className: 'profile-title-wrap' }, dot, el('strong', {}, profile.name)),
      actionBtn,
    );

    const partitionBadge = el(
      'div',
      { className: 'mono-subtle' },
      `Partition: ${profile.partition}`,
    );

    const flags = el(
      'div',
      { className: 'meta-tags' },
      el('span', { className: 'meta-tag' }, `ID: ${profile.id}`),
      el(
        'span',
        { className: 'meta-tag' },
        `AdBlock: ${profile.adblockEnabled === false ? 'Off' : 'On'}`,
      ),
      el(
        'span',
        { className: 'meta-tag' },
        `Saver: ${profile.dataSaverEnabled ? 'On' : 'Off'}`,
      ),
    );

    const card = el(
      'div',
      { className: `panel-card profile-card ${isActive ? 'is-active-card' : ''}` },
      header,
      partitionBadge,
      flags,
    );
    if (isActive) {
      card.style.borderColor = color;
    }
    return card;
  }
}
