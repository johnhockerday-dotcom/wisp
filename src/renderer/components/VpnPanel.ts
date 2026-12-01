import type { SessionSnapshot, VpnConfig, VpnState } from '../../shared/protocol';
import type {
  VpnProtocol,
  VpnScope,
  WebRtcIpHandlingPolicy,
} from '../../shared/types';
import { el, getBrowserApi, getErrorMessage } from './browserApi';

export interface VpnPanelCallbacks {
  onRefreshState: () => Promise<void>;
  onError: (message: string) => void;
}

export class VpnPanel {
  private readonly root: HTMLElement;
  private readonly callbacks: VpnPanelCallbacks;
  private busy = false;
  private draftInitialized = false;

  private protocol: VpnProtocol = 'socks5';
  private scope: VpnScope = 'browser';
  private host = '127.0.0.1';
  private port = 1080;
  private username = '';
  private password = '';
  private dnsLeakProtection = true;
  private webrtcPolicy: WebRtcIpHandlingPolicy = 'disable_non_proxied_udp';
  private bypassLocalhost = true;

  constructor(root: HTMLElement, callbacks: VpnPanelCallbacks) {
    this.root = root;
    this.callbacks = callbacks;
  }

  render(state: SessionSnapshot): void {
    const vpn = state.vpn;
    this.syncDraftFromState(vpn);
    const api = getBrowserApi();

    const isConnected = vpn.status === 'connected' || vpn.status === 'connecting';
    const toggleBtn = el(
      'button',
      {
        type: 'button',
        className: `btn ${isConnected ? 'btn-deny' : 'btn-primary'}`,
        disabled: this.busy,
      },
      isConnected ? 'Disconnect VPN' : 'Connect VPN',
    );
    toggleBtn.addEventListener('click', async () => {
      if (this.busy) return;
      this.busy = true;
      try {
        if (isConnected) {
          await api.disconnectVpn();
        } else {
          await api.connectVpn();
        }
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    const statusBadge = this.buildStatusBadge(vpn);
    const scopeLabel = vpn.scope === 'device' ? 'Entire Device' : 'Browser Traffic Only';
    const scopeClass = vpn.scope === 'device' ? 'badge-info' : 'badge-warn';

    const statusCard = el(
      'div',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'card-row-between' }, statusBadge, toggleBtn),
      el(
        'div',
        { className: 'card-row-between' },
        el('span', { className: 'muted-text' }, 'Traffic Scope'),
        el('span', { className: `badge ${scopeClass}` }, scopeLabel),
      ),
      ...(vpn.activeEndpoint
        ? [
            el(
              'div',
              { className: 'card-row-between' },
              el('span', { className: 'muted-text' }, 'Active Endpoint'),
              el('span', { className: 'mono-subtle' }, vpn.activeEndpoint),
            ),
          ]
        : []),
      ...(vpn.egressIp
        ? [
            el(
              'div',
              { className: 'card-row-between' },
              el('span', { className: 'muted-text' }, 'Verified Egress IP'),
              el('span', { className: 'mono-subtle' }, vpn.egressIp),
            ),
          ]
        : []),
      ...(vpn.lastError
        ? [el('div', { className: 'error-banner' }, `VPN Error: ${vpn.lastError}`)]
        : []),
    );

    // Kill Switch & Leak Protection Card
    const killSwitchCheck = el('input', {
      type: 'checkbox',
      checked: vpn.killSwitch,
      disabled: this.busy,
    });
    killSwitchCheck.addEventListener('change', async () => {
      this.busy = true;
      try {
        await api.setKillSwitch(killSwitchCheck.checked);
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    const protectionCard = el(
      'div',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'section-title' }, 'Leak Protection & Kill Switch'),
      el(
        'label',
        { className: 'toggle-row' },
        el(
          'div',
          {},
          el('strong', {}, 'Kill Switch'),
          el('div', { className: 'muted-text' }, 'Block browser requests if VPN drops or is disconnected'),
        ),
        killSwitchCheck,
      ),
      el(
        'div',
        { className: 'card-row-between' },
        el('span', { className: 'muted-text' }, 'DNS Leak Protection'),
        el(
          'span',
          { className: `badge ${vpn.dnsLeakProtection ? 'badge-success' : 'badge-warn'}` },
          vpn.dnsLeakProtection ? 'Active (Proxy DNS)' : 'Disabled',
        ),
      ),
      el(
        'div',
        { className: 'card-row-between' },
        el('span', { className: 'muted-text' }, 'WebRTC Policy'),
        el('span', { className: 'mono-subtle' }, vpn.webrtcPolicy),
      ),
    );

    // Config Form
    const protocolSelect = el('select', { className: 'field-select' });
    const protocols: VpnProtocol[] = ['socks5', 'wireguard', 'http', 'https', 'openvpn', 'system'];
    for (const proto of protocols) {
      const opt = el('option', { value: proto }, proto.toUpperCase());
      if (proto === this.protocol) opt.selected = true;
      protocolSelect.appendChild(opt);
    }
    protocolSelect.addEventListener('change', () => {
      this.protocol = protocolSelect.value as VpnProtocol;
    });

    const scopeSelect = el('select', { className: 'field-select' });
    for (const sc of [
      { value: 'browser', label: 'Browser Traffic Only' },
      { value: 'device', label: 'Entire Device (OS Tunnel)' },
    ] as const) {
      const opt = el('option', { value: sc.value }, sc.label);
      if (sc.value === this.scope) opt.selected = true;
      scopeSelect.appendChild(opt);
    }
    scopeSelect.addEventListener('change', () => {
      this.scope = scopeSelect.value as VpnScope;
    });

    const hostInput = el('input', { type: 'text', className: 'field-input', value: this.host });
    hostInput.addEventListener('input', () => {
      this.host = hostInput.value;
    });

    const portInput = el('input', {
      type: 'number',
      className: 'field-input',
      value: String(this.port),
      min: '1',
      max: '65535',
    });
    portInput.addEventListener('input', () => {
      const parsed = Number(portInput.value);
      if (Number.isFinite(parsed) && parsed > 0) this.port = parsed;
    });

    const userInput = el('input', {
      type: 'text',
      className: 'field-input',
      placeholder: 'Optional username',
      value: this.username,
    });
    userInput.addEventListener('input', () => {
      this.username = userInput.value;
    });

    const passInput = el('input', {
      type: 'password',
      className: 'field-input',
      placeholder: vpn.config?.hasPassword ? 'Saved in DPAPI (leave blank to keep)' : 'Optional password',
      value: this.password,
    });
    passInput.addEventListener('input', () => {
      this.password = passInput.value;
    });

    const webrtcSelect = el('select', { className: 'field-select' });
    const policies: WebRtcIpHandlingPolicy[] = [
      'disable_non_proxied_udp',
      'default_public_interface_only',
      'default_public_and_private_interfaces',
      'default',
    ];
    for (const pol of policies) {
      const opt = el('option', { value: pol }, pol);
      if (pol === this.webrtcPolicy) opt.selected = true;
      webrtcSelect.appendChild(opt);
    }
    webrtcSelect.addEventListener('change', () => {
      this.webrtcPolicy = webrtcSelect.value as WebRtcIpHandlingPolicy;
    });

    const dnsCheck = el('input', { type: 'checkbox', checked: this.dnsLeakProtection });
    dnsCheck.addEventListener('change', () => {
      this.dnsLeakProtection = dnsCheck.checked;
    });

    const bypassCheck = el('input', { type: 'checkbox', checked: this.bypassLocalhost });
    bypassCheck.addEventListener('change', () => {
      this.bypassLocalhost = bypassCheck.checked;
    });

    const saveBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary', disabled: this.busy },
      'Save VPN Configuration',
    );

    const configForm = el(
      'form',
      { className: 'panel-card stack-xs' },
      el('div', { className: 'section-title' }, 'Endpoint & Protocol'),
      el('div', { className: 'form-grid-2' },
        el('label', { className: 'field-label' }, 'Protocol', protocolSelect),
        el('label', { className: 'field-label' }, 'Scope', scopeSelect),
      ),
      el('div', { className: 'form-grid-2' },
        el('label', { className: 'field-label' }, 'Host / Gateway', hostInput),
        el('label', { className: 'field-label' }, 'Port', portInput),
      ),
      el('div', { className: 'form-grid-2' },
        el('label', { className: 'field-label' }, 'Username', userInput),
        el('label', { className: 'field-label' }, 'Password', passInput),
      ),
      el('label', { className: 'field-label' }, 'WebRTC IP Handling Policy', webrtcSelect),
      el('label', { className: 'checkbox-label' }, dnsCheck, 'Enable DNS Leak Protection'),
      el('label', { className: 'checkbox-label' }, bypassCheck, 'Bypass Localhost (127.0.0.1)'),
      saveBtn,
    );

    configForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (this.busy) return;
      this.busy = true;
      try {
        await api.configureVpn({
          enabled: vpn.config?.enabled ?? isConnected,
          scope: this.scope,
          protocol: this.protocol,
          host: this.host.trim() || '127.0.0.1',
          port: this.port || 1080,
          username: this.username.trim() || undefined,
          password: this.password.trim() || undefined,
          killSwitch: vpn.killSwitch,
          dnsLeakProtection: this.dnsLeakProtection,
          webrtcPolicy: this.webrtcPolicy,
          bypassLocalhost: this.bypassLocalhost,
        });
        this.password = '';
        await this.callbacks.onRefreshState();
      } catch (err) {
        this.callbacks.onError(getErrorMessage(err));
      } finally {
        this.busy = false;
      }
    });

    this.root.replaceChildren(statusCard, protectionCard, configForm);
  }

  private syncDraftFromState(vpn: VpnState): void {
    if (this.draftInitialized) return;
    this.draftInitialized = true;
    const cfg: VpnConfig | undefined = vpn.config;
    if (cfg) {
      this.protocol = cfg.protocol;
      this.scope = cfg.scope;
      this.host = cfg.host;
      this.port = cfg.port;
      this.username = cfg.username ?? '';
      this.dnsLeakProtection = cfg.dnsLeakProtection;
      this.webrtcPolicy = cfg.webrtcPolicy;
      this.bypassLocalhost = cfg.bypassLocalhost ?? true;
    } else {
      this.scope = vpn.scope;
      this.dnsLeakProtection = vpn.dnsLeakProtection;
      this.webrtcPolicy = vpn.webrtcPolicy;
    }
  }

  private buildStatusBadge(vpn: VpnState): HTMLElement {
    const map: Record<VpnState['status'], { text: string; cls: string }> = {
      connected: { text: 'Verified Connected', cls: 'badge-success' },
      connecting: { text: 'Connecting...', cls: 'badge-warn' },
      blocked_killswitch: { text: 'Kill Switch Blocking', cls: 'badge-danger' },
      error: { text: 'Connection Error', cls: 'badge-danger' },
      off: { text: 'Disconnected', cls: 'badge-muted' },
    };
    const info = map[vpn.status] ?? map.off;
    return el('span', { className: `badge ${info.cls}` }, info.text);
  }
}
