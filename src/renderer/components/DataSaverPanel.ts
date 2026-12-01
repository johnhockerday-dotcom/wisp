import type { DataSaverConfig, SessionSnapshot } from '../../shared/protocol';
import { el, formatBytes, formatTimeShort, getBrowserApi, getErrorMessage } from './browserApi';

export interface DataSaverPanelCallbacks {
  onRefreshState: () => Promise<void>;
  onError: (message: string) => void;
}

export class DataSaverPanel {
  private readonly root: HTMLElement;
  private readonly callbacks: DataSaverPanelCallbacks;
  private busy = false;

  constructor(root: HTMLElement, callbacks: DataSaverPanelCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  render(state: SessionSnapshot): void {
    const api = getBrowserApi();
    const { config, metrics } = state.dataSaver;
    const profileId = state.activeProfile?.id;
    const profileName = state.activeProfile?.name ?? 'Default';

    const updateFlag = async (patch: Partial<DataSaverConfig>) => {
      if (this.busy) return;
      this.busy = true;
      try {
        await api.configureDataSaver({ profileId, ...patch });
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    };

    const masterToggle = this.buildToggle(
      `Data Saver (${profileName})`,
      'Reduce bandwidth via header signaling and request pruning',
      config.enabled,
      (checked) => void updateFlag({ enabled: checked }),
    );

    const subToggles = el(
      'div',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'section-title' }, 'Bandwidth Controls'),
      this.buildToggle(
        'Send Save-Data: on header',
        'Ask origins for lighter payloads',
        config.sendSaveDataHeader,
        (checked) => void updateFlag({ sendSaveDataHeader: checked }),
      ),
      this.buildToggle(
        'Block prefetch / speculative requests',
        'Suppress background link prefetch and preconnect',
        config.blockPrefetch,
        (checked) => void updateFlag({ blockPrefetch: checked }),
      ),
      this.buildToggle(
        'Block autoplay media',
        'Prevent unrequested video/audio streaming',
        config.blockAutoplayMedia,
        (checked) => void updateFlag({ blockAutoplayMedia: checked }),
      ),
      this.buildToggle(
        'Block third-party trackers',
        'Drop known cross-site tracker beacons',
        config.blockThirdPartyTrackers,
        (checked) => void updateFlag({ blockThirdPartyTrackers: checked }),
      ),
    );

    // Measured Metrics (strictly separated from Estimated)
    const measured = metrics.measured;
    const measuredSection = el(
      'div',
      { className: 'panel-card stack-xs' },
      el(
        'div',
        { className: 'card-row-between' },
        el('div', { className: 'section-title' }, 'Measured Traffic'),
        el('span', { className: 'badge badge-info' }, 'Measured'),
      ),
      el(
        'div',
        { className: 'metrics-grid' },
        this.metricBox('Requests', measured.requestsTotal.toLocaleString()),
        this.metricBox('Bytes Received', formatBytes(measured.bytesReceived)),
        this.metricBox('Compressed Responses', measured.compressedResponses.toLocaleString()),
        this.metricBox('Cached Requests', measured.requestsCached.toLocaleString()),
        this.metricBox('Blocked (Saver)', measured.requestsBlockedBySaver.toLocaleString()),
        this.metricBox('Blocked (AdBlock)', measured.requestsBlockedByAdblock.toLocaleString()),
      ),
      el(
        'div',
        { className: 'muted-text' },
        `Save-Data headers sent: ${measured.saveDataHeaderSentCount.toLocaleString()} · Since ${formatTimeShort(metrics.resetAt)}`,
      ),
    );

    // Estimated Savings (strictly separated from Measured)
    const estimated = metrics.estimated;
    const estimatedSection = el(
      'div',
      { className: 'panel-card stack-xs estimated-card' },
      el(
        'div',
        { className: 'card-row-between' },
        el('div', { className: 'section-title' }, 'Estimated Savings'),
        el('span', { className: 'badge badge-warn' }, 'Estimated'),
      ),
      el(
        'div',
        { className: 'metrics-grid' },
        this.metricBox('Total Estimated Saved', formatBytes(estimated.totalEstimatedBytesSaved)),
        this.metricBox('By AdBlock', formatBytes(estimated.bytesSavedByAdblock)),
        this.metricBox('By Data Saver', formatBytes(estimated.bytesSavedBySaver)),
        this.metricBox('By Cache + Compression', formatBytes(estimated.bytesSavedByCache + estimated.bytesSavedByCompression)),
      ),
      el('div', { className: 'estimation-note' }, estimated.estimationNote),
    );

    const resetBtn = el(
      'button',
      { type: 'button', className: 'btn btn-secondary btn-sm', disabled: this.busy },
      'Reset Counters',
    );
    resetBtn.addEventListener('click', async () => {
      if (this.busy) return;
      this.busy = true;
      try {
        await api.resetDataSaver(profileId);
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    this.root.replaceChildren(
      el('div', { className: 'panel-card' }, masterToggle),
      subToggles,
      measuredSection,
      estimatedSection,
      el('div', { className: 'card-row-end' }, resetBtn),
    );
  }

  private buildToggle(
    title: string,
    subtitle: string,
    checked: boolean,
    onChange: (checked: boolean) => void,
  ): HTMLElement {
    const input = el('input', { type: 'checkbox', checked, disabled: this.busy });
    input.addEventListener('change', () => onChange(input.checked));
    return el(
      'label',
      { className: 'toggle-row' },
      el('div', {}, el('strong', {}, title), el('div', { className: 'muted-text' }, subtitle)),
      input,
    );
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
