use crate::proxy::{is_loopback_host, ProfileEgressProxyManager, ProxyRouteMode};
use browser_core::protocol::VpnConfigureRequest;
use browser_core::security::{AuditLogInput, AuditLogger};
use browser_core::types::{
    AuditActorType, AuditStatus, VpnConfig, VpnProtocol, VpnScope, VpnState, VpnStatus,
    WebRtcIpHandlingPolicy,
};
use browser_platform::windows::vpn_adapter::{
    probe_http_proxy, probe_socks5_tunnel, probe_wireguard_tunnel, resolve_backend,
    validate_wireguard_config_with_boringtun, VpnBackendKind, VpnProbeResult,
    WireGuardProfileSecret,
};
use browser_platform::CredentialStore;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Mutex as AsyncMutex};
use url::Url;

const CONFIG_FILENAME: &str = "vpn-config.json";
const DEFAULT_HEALTH_INTERVAL_MS: u64 = 1500;
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VpnPersistedConfig {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    enabled: bool,
    scope: VpnScope,
    protocol: VpnProtocol,
    host: String,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    has_password: bool,
    #[serde(default)]
    has_wireguard_secret: bool,
    kill_switch: bool,
    dns_leak_protection: bool,
    webrtc_policy: WebRtcIpHandlingPolicy,
    bypass_localhost: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    health_check_interval_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    health_check_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_port: Option<u16>,
}

impl Default for VpnPersistedConfig {
    fn default() -> Self {
        Self {
            id: "default".to_string(),
            name: Some("Default VPN".to_string()),
            enabled: false,
            scope: VpnScope::Browser,
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 10800,
            username: None,
            has_password: false,
            has_wireguard_secret: false,
            kill_switch: false,
            dns_leak_protection: true,
            webrtc_policy: WebRtcIpHandlingPolicy::DisableNonProxiedUdp,
            bypass_localhost: true,
            health_check_interval_ms: None,
            health_check_url: None,
            control_port: None,
        }
    }
}

struct VpnInnerState {
    config: VpnPersistedConfig,
    status: VpnStatus,
    connected_since: Option<String>,
    last_check_at: Option<String>,
    last_error: Option<String>,
    active_endpoint: Option<String>,
    egress_ip: Option<String>,
    control_port: Option<u16>,
    op_generation: u64,
    monitor_stop: Option<watch::Sender<bool>>,
}

pub struct VpnManager {
    config_file_path: PathBuf,
    credentials: Arc<dyn CredentialStore>,
    audit_logger: Arc<Mutex<AuditLogger>>,
    proxy_manager: Arc<ProfileEgressProxyManager>,
    inner: Arc<Mutex<VpnInnerState>>,
    op_mutex: AsyncMutex<()>,
}

impl Drop for VpnManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(tx) = guard.monitor_stop.take() {
                let _ = tx.send(true);
            }
        }
    }
}

impl VpnManager {
    pub fn new(
        data_dir: PathBuf,
        credentials: Arc<dyn CredentialStore>,
        audit_logger: Arc<Mutex<AuditLogger>>,
        proxy_manager: Arc<ProfileEgressProxyManager>,
    ) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let config_file_path = data_dir.join(CONFIG_FILENAME);
        let config = Self::load_config(&config_file_path);
        let control_port = config.control_port;

        Self {
            config_file_path,
            credentials,
            audit_logger,
            proxy_manager,
            inner: Arc::new(Mutex::new(VpnInnerState {
                config,
                status: VpnStatus::Off,
                connected_since: None,
                last_check_at: None,
                last_error: None,
                active_endpoint: None,
                egress_ip: None,
                control_port,
                op_generation: 0,
                monitor_stop: None,
            })),
            op_mutex: AsyncMutex::new(()),
        }
    }

    fn load_config(file_path: &Path) -> VpnPersistedConfig {
        if file_path.exists() {
            if let Ok(raw) = fs::read_to_string(file_path) {
                if let Ok(mut parsed) = serde_json::from_str::<VpnPersistedConfig>(&raw) {
                    // Start disconnected until connect() verifies tunnel
                    parsed.enabled = false;
                    if parsed.id.trim().is_empty() {
                        parsed.id = "default".to_string();
                    }
                    if parsed.host.trim().is_empty() {
                        parsed.host = "127.0.0.1".to_string();
                    }
                    if parsed.port == 0 {
                        parsed.port = 10800;
                    }
                    return parsed;
                }
            }
        }
        let base = VpnPersistedConfig::default();
        let _ = Self::persist_config(file_path, &base);
        base
    }

    fn persist_config(file_path: &Path, cfg: &VpnPersistedConfig) -> Result<(), String> {
        if let Some(dir) = file_path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let serialized = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
        let tmp_name = format!(
            "{}.{}.{}.tmp",
            CONFIG_FILENAME,
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = file_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        fs::write(&tmp_path, &serialized).map_err(|e| e.to_string())?;
        if fs::rename(&tmp_path, file_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            fs::write(file_path, &serialized).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn password_secret_key(id: &str) -> String {
        let clean = if id.trim().is_empty() { "default" } else { id.trim() };
        format!("vpn:{}:password", clean)
    }

    fn wireguard_secret_key(id: &str) -> String {
        let clean = if id.trim().is_empty() { "default" } else { id.trim() };
        format!("vpn:{}:wireguard", clean)
    }

    fn effective_webrtc_policy(status: VpnStatus, cfg: &VpnPersistedConfig) -> WebRtcIpHandlingPolicy {
        if status != VpnStatus::Off
            && (cfg.dns_leak_protection
                || cfg.webrtc_policy == WebRtcIpHandlingPolicy::DisableNonProxiedUdp)
        {
            WebRtcIpHandlingPolicy::DisableNonProxiedUdp
        } else {
            cfg.webrtc_policy
        }
    }

    fn format_endpoint(cfg: &VpnPersistedConfig) -> String {
        let scheme = match cfg.protocol {
            VpnProtocol::Socks5 if cfg.dns_leak_protection => "socks5h",
            VpnProtocol::Socks5 => "socks5",
            VpnProtocol::Http => "http",
            VpnProtocol::Https => "https",
            VpnProtocol::Wireguard => "wireguard",
            VpnProtocol::Openvpn => "openvpn",
            VpnProtocol::System => "system",
        };
        format!("{}://{}:{}", scheme, cfg.host, cfg.port)
    }

    fn build_state_from_inner(guard: &VpnInnerState) -> VpnState {
        let cfg = &guard.config;
        let sanitized_cfg = VpnConfig {
            id: Some(cfg.id.clone()),
            name: cfg.name.clone(),
            enabled: cfg.enabled,
            scope: cfg.scope,
            protocol: cfg.protocol,
            host: cfg.host.clone(),
            port: cfg.port,
            username: cfg.username.clone(),
            has_password: Some(cfg.has_password),
            kill_switch: cfg.kill_switch,
            dns_leak_protection: cfg.dns_leak_protection,
            webrtc_policy: cfg.webrtc_policy,
            bypass_localhost: Some(cfg.bypass_localhost),
        };

        let active_endpoint = guard.active_endpoint.clone().or_else(|| {
            if guard.status != VpnStatus::Off {
                Some(Self::format_endpoint(cfg))
            } else {
                None
            }
        });

        VpnState {
            status: guard.status,
            scope: cfg.scope,
            kill_switch: cfg.kill_switch,
            dns_leak_protection: cfg.dns_leak_protection,
            webrtc_policy: Self::effective_webrtc_policy(guard.status, cfg),
            connected_since: guard.connected_since.clone(),
            last_check_at: guard.last_check_at.clone(),
            last_error: guard.last_error.clone(),
            active_endpoint,
            egress_ip: guard.egress_ip.clone(),
            config: Some(sanitized_cfg),
        }
    }

    pub fn get_state(&self) -> VpnState {
        let guard = self.inner.lock().unwrap();
        Self::build_state_from_inner(&guard)
    }

    fn log_audit(
        audit_logger: &Arc<Mutex<AuditLogger>>,
        action: &str,
        status: AuditStatus,
        details: Option<Value>,
    ) {
        let map = details.and_then(|v| match v {
            Value::Object(m) => Some(m),
            other => {
                let mut m = Map::new();
                m.insert("value".to_string(), other);
                Some(m)
            }
        });
        if let Ok(mut logger) = audit_logger.lock() {
            let _ = logger.log(AuditLogInput {
                actor_type: AuditActorType::System,
                actor_id: "vpn_manager".to_string(),
                profile_id: None,
                tab_id: None,
                action: action.to_string(),
                action_category: None,
                risk_level: None,
                status,
                error_code: None,
                details: map,
            });
        }
    }

    pub async fn set_control_port(&self, port: u16) {
        if port == 0 {
            return;
        }
        {
            let mut guard = self.inner.lock().unwrap();
            guard.control_port = Some(port);
            guard.config.control_port = Some(port);
        }
        self.proxy_manager.set_control_port(port).await;
    }

    pub fn set_health_check_url(&self, url: Option<String>) {
        let mut guard = self.inner.lock().unwrap();
        guard.config.health_check_url = url.filter(|u| !u.trim().is_empty());
        let _ = Self::persist_config(&self.config_file_path, &guard.config);
    }

    pub fn set_health_check_interval_ms(&self, interval_ms: u64) {
        let mut guard = self.inner.lock().unwrap();
        guard.config.health_check_interval_ms = Some(interval_ms.max(50));
        let _ = Self::persist_config(&self.config_file_path, &guard.config);
    }

    pub async fn configure_wireguard(
        &self,
        wg: Option<WireGuardProfileSecret>,
    ) -> Result<VpnState, String> {
        let _op = self.op_mutex.lock().await;
        let id = {
            let guard = self.inner.lock().unwrap();
            guard.config.id.clone()
        };
        let key = Self::wireguard_secret_key(&id);
        let has_wg = if let Some(secret) = wg {
            validate_wireguard_config_with_boringtun(&secret).map_err(|e| e.to_string())?;
            let serialized = serde_json::to_string(&secret).map_err(|e| e.to_string())?;
            self.credentials
                .set_secret(&key, &serialized)
                .map_err(|e| e.to_string())?;
            true
        } else {
            self.credentials
                .delete_secret(&key)
                .map_err(|e| e.to_string())?;
            false
        };

        let state = {
            let mut guard = self.inner.lock().unwrap();
            guard.config.has_wireguard_secret = has_wg;
            Self::persist_config(&self.config_file_path, &guard.config)?;
            Self::build_state_from_inner(&guard)
        };
        Ok(state)
    }

    pub async fn configure(&self, req: VpnConfigureRequest) -> Result<VpnState, String> {
        let (was_active, next_enabled, bypass_localhost) = {
            let _op = self.op_mutex.lock().await;
            let current_id = {
                let guard = self.inner.lock().unwrap();
                guard.config.id.clone()
            };
            let next_id = req
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&current_id)
                .to_string();

            let pw_key = Self::password_secret_key(&next_id);
            if let Some(pw) = req.password.as_deref().filter(|s| !s.is_empty()) {
                self.credentials
                    .set_secret(&pw_key, pw)
                    .map_err(|e| e.to_string())?;
            }
            let has_password = self
                .credentials
                .has_secret(&pw_key)
                .map_err(|e| e.to_string())?;

            let wg_key = Self::wireguard_secret_key(&next_id);
            let has_wireguard_secret = self
                .credentials
                .has_secret(&wg_key)
                .map_err(|e| e.to_string())?;

            if req.protocol == VpnProtocol::Wireguard && has_wireguard_secret {
                if let Some(raw_wg) = self
                    .credentials
                    .get_secret(&wg_key)
                    .map_err(|e| e.to_string())?
                {
                    let parsed_wg: WireGuardProfileSecret = serde_json::from_str(&raw_wg)
                        .map_err(|_| "Stored WireGuard secret is corrupted.".to_string())?;
                    validate_wireguard_config_with_boringtun(&parsed_wg)
                        .map_err(|e| e.to_string())?;
                }
            }

            let mut guard = self.inner.lock().unwrap();
            let was_active = guard.status != VpnStatus::Off;
            let host = if req.host.trim().is_empty() {
                "127.0.0.1".to_string()
            } else {
                req.host.trim().to_string()
            };
            let port = if req.port == 0 { 10800 } else { req.port };
            let bypass = req
                .bypass_localhost
                .unwrap_or(guard.config.bypass_localhost);

            guard.config.id = next_id;
            if let Some(name) = req.name {
                guard.config.name = Some(name);
            }
            guard.config.scope = req.scope;
            guard.config.protocol = req.protocol;
            guard.config.host = host;
            guard.config.port = port;
            guard.config.username = req
                .username
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty());
            guard.config.has_password = has_password;
            guard.config.has_wireguard_secret = has_wireguard_secret;
            guard.config.kill_switch = req.kill_switch;
            guard.config.dns_leak_protection = req.dns_leak_protection;
            guard.config.webrtc_policy = req.webrtc_policy;
            guard.config.bypass_localhost = bypass;

            Self::persist_config(&self.config_file_path, &guard.config)?;

            Self::log_audit(
                &self.audit_logger,
                "vpn:configure",
                AuditStatus::Ok,
                Some(json!({
                    "scope": guard.config.scope,
                    "protocol": guard.config.protocol,
                    "host": guard.config.host,
                    "port": guard.config.port,
                    "killSwitch": guard.config.kill_switch,
                    "dnsLeakProtection": guard.config.dns_leak_protection,
                    "webrtcPolicy": guard.config.webrtc_policy,
                    "bypassLocalhost": guard.config.bypass_localhost,
                    "hasPassword": guard.config.has_password,
                    "hasWireguardSecret": guard.config.has_wireguard_secret,
                })),
            );

            (was_active, req.enabled, bypass)
        };

        self.proxy_manager.set_bypass_localhost(bypass_localhost).await;

        if was_active {
            if !next_enabled {
                return self.disconnect().await;
            }
            return self.connect().await;
        }

        Ok(self.get_state())
    }

    async fn run_probe(
        cfg: &VpnPersistedConfig,
        credentials: &Arc<dyn CredentialStore>,
    ) -> Result<(VpnProbeResult, ProxyRouteMode, String), String> {
        let config_dto = VpnConfig {
            id: Some(cfg.id.clone()),
            name: cfg.name.clone(),
            enabled: cfg.enabled,
            scope: cfg.scope,
            protocol: cfg.protocol,
            host: cfg.host.clone(),
            port: cfg.port,
            username: cfg.username.clone(),
            has_password: Some(cfg.has_password),
            kill_switch: cfg.kill_switch,
            dns_leak_protection: cfg.dns_leak_protection,
            webrtc_policy: cfg.webrtc_policy,
            bypass_localhost: Some(cfg.bypass_localhost),
        };

        let backend = resolve_backend(&config_dto).map_err(|e| e.to_string())?;
        let pw_key = Self::password_secret_key(&cfg.id);
        let password = credentials.get_secret(&pw_key).map_err(|e| e.to_string())?;

        match backend {
            VpnBackendKind::Socks5Tunnel => {
                let scheme = if cfg.dns_leak_protection {
                    "socks5h"
                } else {
                    "socks5"
                };
                let proxy_url = format!("{}://{}:{}", scheme, cfg.host, cfg.port);
                let probe = probe_socks5_tunnel(
                    &proxy_url,
                    cfg.health_check_url.as_deref(),
                    cfg.username.as_deref(),
                    password.as_deref(),
                    PROBE_TIMEOUT,
                    cfg.dns_leak_protection,
                )
                .await;
                if !probe.ok {
                    return Err(probe
                        .error
                        .unwrap_or_else(|| "SOCKS5 tunnel health verification failed.".to_string()));
                }
                let route = ProxyRouteMode::Socks5 {
                    host: cfg.host.clone(),
                    port: cfg.port,
                    username: cfg.username.clone(),
                    password,
                    remote_dns: cfg.dns_leak_protection,
                };
                let endpoint_note = if cfg.scope == VpnScope::Device {
                    format!("{} (browser-scoped egress; device-wide requires WireGuard)", proxy_url)
                } else {
                    proxy_url
                };
                Ok((probe, route, endpoint_note))
            }
            VpnBackendKind::HttpProxy => {
                let scheme = if cfg.protocol == VpnProtocol::Https {
                    "https"
                } else {
                    "http"
                };
                let proxy_url = format!("{}://{}:{}", scheme, cfg.host, cfg.port);
                let probe = probe_http_proxy(
                    &proxy_url,
                    cfg.health_check_url.as_deref(),
                    cfg.username.as_deref(),
                    password.as_deref(),
                    PROBE_TIMEOUT,
                )
                .await;
                if !probe.ok {
                    return Err(probe
                        .error
                        .unwrap_or_else(|| "HTTP proxy tunnel verification failed.".to_string()));
                }
                let route = if cfg.protocol == VpnProtocol::Https {
                    ProxyRouteMode::HttpsProxy {
                        host: cfg.host.clone(),
                        port: cfg.port,
                        username: cfg.username.clone(),
                        password,
                    }
                } else {
                    ProxyRouteMode::HttpProxy {
                        host: cfg.host.clone(),
                        port: cfg.port,
                        username: cfg.username.clone(),
                        password,
                    }
                };
                let endpoint_note = if cfg.scope == VpnScope::Device {
                    format!("{} (browser-scoped egress; device-wide requires WireGuard)", proxy_url)
                } else {
                    proxy_url
                };
                Ok((probe, route, endpoint_note))
            }
            VpnBackendKind::Wireproxy | VpnBackendKind::WireguardWindows => {
                let wg_key = Self::wireguard_secret_key(&cfg.id);
                let raw_wg = credentials
                    .get_secret(&wg_key)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| {
                        "Missing WireGuard configuration in DPAPI CredentialStore.".to_string()
                    })?;
                let wg: WireGuardProfileSecret = serde_json::from_str(&raw_wg)
                    .map_err(|_| "Corrupted WireGuard configuration in CredentialStore.".to_string())?;

                let socks_url = if backend == VpnBackendKind::Wireproxy && cfg.port > 0 {
                    Some(format!("socks5h://{}:{}", cfg.host, cfg.port))
                } else {
                    None
                };
                let probe = probe_wireguard_tunnel(
                    &wg,
                    socks_url.as_deref(),
                    cfg.health_check_url.as_deref(),
                    PROBE_TIMEOUT,
                )
                .await;
                if !probe.ok {
                    return Err(probe
                        .error
                        .unwrap_or_else(|| "WireGuard tunnel verification failed.".to_string()));
                }
                let route = if backend == VpnBackendKind::Wireproxy && cfg.port > 0 {
                    ProxyRouteMode::Socks5 {
                        host: cfg.host.clone(),
                        port: cfg.port,
                        username: cfg.username.clone(),
                        password,
                        remote_dns: cfg.dns_leak_protection,
                    }
                } else {
                    ProxyRouteMode::Direct
                };
                Ok((probe, route, format!("wireguard://{}", wg.endpoint)))
            }
        }
    }

    pub async fn connect(&self) -> Result<VpnState, String> {
        let _op = self.op_mutex.lock().await;

        let (my_gen, cfg_snapshot) = {
            let mut guard = self.inner.lock().unwrap();
            guard.op_generation = guard.op_generation.wrapping_add(1);
            if let Some(tx) = guard.monitor_stop.take() {
                let _ = tx.send(true);
            }
            guard.config.enabled = true;
            guard.status = VpnStatus::Connecting;
            guard.last_error = None;
            guard.connected_since = None;
            guard.egress_ip = None;
            let _ = Self::persist_config(&self.config_file_path, &guard.config);
            (guard.op_generation, guard.config.clone())
        };

        if cfg_snapshot.kill_switch {
            self.proxy_manager
                .set_route_and_bypass(ProxyRouteMode::KillSwitchBlocked, cfg_snapshot.bypass_localhost)
                .await;
        } else {
            self.proxy_manager
                .set_bypass_localhost(cfg_snapshot.bypass_localhost)
                .await;
        }

        match Self::run_probe(&cfg_snapshot, &self.credentials).await {
            Ok((probe, route, active_endpoint)) => {
                let (state, stop_rx) = {
                    let mut guard = self.inner.lock().unwrap();
                    if guard.op_generation != my_gen {
                        return Ok(Self::build_state_from_inner(&guard));
                    }
                    let now = Utc::now().to_rfc3339();
                    guard.status = VpnStatus::Connected;
                    guard.connected_since = Some(now.clone());
                    guard.last_check_at = Some(now);
                    guard.last_error = None;
                    guard.egress_ip = probe.egress_ip.clone();
                    guard.active_endpoint = Some(active_endpoint.clone());

                    let (stop_tx, stop_rx) = watch::channel(false);
                    guard.monitor_stop = Some(stop_tx);
                    (Self::build_state_from_inner(&guard), stop_rx)
                };

                self.proxy_manager
                    .set_route_and_bypass(route, cfg_snapshot.bypass_localhost)
                    .await;

                Self::log_audit(
                    &self.audit_logger,
                    "vpn:connected",
                    AuditStatus::Ok,
                    Some(json!({
                        "scope": cfg_snapshot.scope,
                        "activeEndpoint": active_endpoint,
                        "egressIp": probe.egress_ip,
                    })),
                );

                self.spawn_health_monitor(my_gen, stop_rx);
                Ok(state)
            }
            Err(err_msg) => {
                let (state, stop_rx_opt, route) = {
                    let mut guard = self.inner.lock().unwrap();
                    if guard.op_generation != my_gen {
                        return Ok(Self::build_state_from_inner(&guard));
                    }
                    guard.connected_since = None;
                    guard.egress_ip = None;
                    guard.last_error = Some(err_msg.clone());
                    guard.last_check_at = Some(Utc::now().to_rfc3339());

                    if guard.config.kill_switch {
                        guard.status = VpnStatus::BlockedKillswitch;
                        let (stop_tx, stop_rx) = watch::channel(false);
                        guard.monitor_stop = Some(stop_tx);
                        (
                            Self::build_state_from_inner(&guard),
                            Some(stop_rx),
                            ProxyRouteMode::KillSwitchBlocked,
                        )
                    } else {
                        guard.status = VpnStatus::Error;
                        (
                            Self::build_state_from_inner(&guard),
                            None,
                            ProxyRouteMode::Direct,
                        )
                    }
                };

                self.proxy_manager
                    .set_route_and_bypass(route, cfg_snapshot.bypass_localhost)
                    .await;

                if cfg_snapshot.kill_switch {
                    Self::log_audit(
                        &self.audit_logger,
                        "vpn:killswitch_triggered",
                        AuditStatus::Error,
                        Some(json!({ "reason": err_msg })),
                    );
                    if let Some(stop_rx) = stop_rx_opt {
                        self.spawn_health_monitor(my_gen, stop_rx);
                    }
                } else {
                    Self::log_audit(
                        &self.audit_logger,
                        "vpn:error",
                        AuditStatus::Error,
                        Some(json!({ "reason": err_msg })),
                    );
                }

                Ok(state)
            }
        }
    }

    fn spawn_health_monitor(&self, gen: u64, mut stop_rx: watch::Receiver<bool>) {
        let inner = Arc::clone(&self.inner);
        let credentials = Arc::clone(&self.credentials);
        let audit_logger = Arc::clone(&self.audit_logger);
        let proxy_manager = Arc::clone(&self.proxy_manager);

        tokio::spawn(async move {
            loop {
                let interval_ms = {
                    let guard = inner.lock().unwrap();
                    if guard.op_generation != gen || !guard.config.enabled {
                        break;
                    }
                    guard
                        .config
                        .health_check_interval_ms
                        .unwrap_or(DEFAULT_HEALTH_INTERVAL_MS)
                        .max(50)
                };

                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(interval_ms)) => {}
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }

                let (status, cfg_snapshot) = {
                    let guard = inner.lock().unwrap();
                    if guard.op_generation != gen || !guard.config.enabled {
                        break;
                    }
                    if !matches!(
                        guard.status,
                        VpnStatus::Connected | VpnStatus::BlockedKillswitch
                    ) {
                        break;
                    }
                    (guard.status, guard.config.clone())
                };

                match Self::run_probe(&cfg_snapshot, &credentials).await {
                    Ok((probe, route, active_endpoint)) => {
                        if status == VpnStatus::BlockedKillswitch {
                            let switched = {
                                let mut guard = inner.lock().unwrap();
                                if guard.op_generation == gen
                                    && guard.config.enabled
                                    && guard.status == VpnStatus::BlockedKillswitch
                                {
                                    let now = Utc::now().to_rfc3339();
                                    guard.status = VpnStatus::Connected;
                                    guard.connected_since = Some(now.clone());
                                    guard.last_check_at = Some(now);
                                    guard.last_error = None;
                                    guard.egress_ip = probe.egress_ip.clone();
                                    guard.active_endpoint = Some(active_endpoint.clone());
                                    true
                                } else {
                                    false
                                }
                            };
                            if switched {
                                proxy_manager
                                    .set_route_and_bypass(route, cfg_snapshot.bypass_localhost)
                                    .await;
                                Self::log_audit(
                                    &audit_logger,
                                    "vpn:reconnected",
                                    AuditStatus::Ok,
                                    Some(json!({ "activeEndpoint": active_endpoint })),
                                );
                            }
                        } else {
                            let mut guard = inner.lock().unwrap();
                            if guard.op_generation == gen && guard.status == VpnStatus::Connected {
                                guard.last_check_at = Some(Utc::now().to_rfc3339());
                                if probe.egress_ip.is_some() {
                                    guard.egress_ip = probe.egress_ip;
                                }
                            }
                        }
                    }
                    Err(err_msg) => {
                        if status == VpnStatus::Connected {
                            let (entered_killswitch, entered_error) = {
                                let mut guard = inner.lock().unwrap();
                                if guard.op_generation == gen
                                    && guard.config.enabled
                                    && guard.status == VpnStatus::Connected
                                {
                                    guard.connected_since = None;
                                    guard.egress_ip = None;
                                    guard.last_error = Some(err_msg.clone());
                                    guard.last_check_at = Some(Utc::now().to_rfc3339());
                                    if guard.config.kill_switch {
                                        guard.status = VpnStatus::BlockedKillswitch;
                                        (true, false)
                                    } else {
                                        guard.status = VpnStatus::Error;
                                        (false, true)
                                    }
                                } else {
                                    (false, false)
                                }
                            };

                            if entered_killswitch {
                                proxy_manager
                                    .set_route_and_bypass(
                                        ProxyRouteMode::KillSwitchBlocked,
                                        cfg_snapshot.bypass_localhost,
                                    )
                                    .await;
                                Self::log_audit(
                                    &audit_logger,
                                    "vpn:killswitch_triggered",
                                    AuditStatus::Error,
                                    Some(json!({ "reason": err_msg })),
                                );
                            } else if entered_error {
                                proxy_manager
                                    .set_route_and_bypass(
                                        ProxyRouteMode::Direct,
                                        cfg_snapshot.bypass_localhost,
                                    )
                                    .await;
                                Self::log_audit(
                                    &audit_logger,
                                    "vpn:error",
                                    AuditStatus::Error,
                                    Some(json!({ "reason": err_msg })),
                                );
                                break;
                            }
                        } else {
                            let mut guard = inner.lock().unwrap();
                            if guard.op_generation == gen
                                && guard.status == VpnStatus::BlockedKillswitch
                            {
                                guard.last_error = Some(err_msg);
                                guard.last_check_at = Some(Utc::now().to_rfc3339());
                            }
                        }
                    }
                }
            }
        });
    }

    pub async fn disconnect(&self) -> Result<VpnState, String> {
        let _op = self.op_mutex.lock().await;

        let (state, bypass_localhost) = {
            let mut guard = self.inner.lock().unwrap();
            guard.op_generation = guard.op_generation.wrapping_add(1);
            if let Some(tx) = guard.monitor_stop.take() {
                let _ = tx.send(true);
            }
            guard.config.enabled = false;
            guard.status = VpnStatus::Off;
            guard.connected_since = None;
            guard.egress_ip = None;
            guard.last_error = None;
            guard.active_endpoint = None;
            Self::persist_config(&self.config_file_path, &guard.config)?;
            (
                Self::build_state_from_inner(&guard),
                guard.config.bypass_localhost,
            )
        };

        self.proxy_manager
            .set_route_and_bypass(ProxyRouteMode::Direct, bypass_localhost)
            .await;

        Self::log_audit(&self.audit_logger, "vpn:disconnected", AuditStatus::Ok, None);
        Ok(state)
    }

    pub async fn set_kill_switch(&self, enabled: bool) -> Result<VpnState, String> {
        let _op = self.op_mutex.lock().await;

        let (state, route_opt, bypass, spawn_gen_rx) = {
            let mut guard = self.inner.lock().unwrap();
            guard.config.kill_switch = enabled;
            Self::persist_config(&self.config_file_path, &guard.config)?;

            let mut route_opt = None;
            let mut spawn_gen_rx = None;

            if enabled
                && guard.config.enabled
                && matches!(guard.status, VpnStatus::Error | VpnStatus::Connecting)
            {
                guard.status = VpnStatus::BlockedKillswitch;
                route_opt = Some(ProxyRouteMode::KillSwitchBlocked);
                let (stop_tx, stop_rx) = watch::channel(false);
                if let Some(old) = guard.monitor_stop.replace(stop_tx) {
                    let _ = old.send(true);
                }
                spawn_gen_rx = Some((guard.op_generation, stop_rx));
            } else if !enabled && guard.status == VpnStatus::BlockedKillswitch {
                if let Some(tx) = guard.monitor_stop.take() {
                    let _ = tx.send(true);
                }
                guard.status = if guard.config.enabled {
                    VpnStatus::Error
                } else {
                    VpnStatus::Off
                };
                route_opt = Some(ProxyRouteMode::Direct);
            }

            (
                Self::build_state_from_inner(&guard),
                route_opt,
                guard.config.bypass_localhost,
                spawn_gen_rx,
            )
        };

        if let Some(route) = route_opt {
            self.proxy_manager.set_route_and_bypass(route, bypass).await;
        }
        if let Some((gen, stop_rx)) = spawn_gen_rx {
            self.spawn_health_monitor(gen, stop_rx);
        }

        Self::log_audit(
            &self.audit_logger,
            "vpn:killswitch",
            AuditStatus::Ok,
            Some(json!({ "killSwitch": enabled, "status": state.status })),
        );

        Ok(state)
    }

    pub fn is_killswitch_blocking_url(&self, raw_url: &str) -> bool {
        let guard = self.inner.lock().unwrap();
        let should_enforce = guard.status == VpnStatus::BlockedKillswitch
            || (guard.config.kill_switch
                && guard.config.enabled
                && matches!(guard.status, VpnStatus::Connecting | VpnStatus::Error));
        if !should_enforce {
            return false;
        }
        !Self::is_url_exempt(raw_url, guard.config.bypass_localhost, guard.control_port)
    }

    fn is_url_exempt(raw_url: &str, bypass_localhost: bool, control_port: Option<u16>) -> bool {
        let Ok(parsed) = Url::parse(raw_url) else {
            return false;
        };
        let scheme = parsed.scheme().to_ascii_lowercase();
        if matches!(
            scheme.as_str(),
            "file" | "about" | "data" | "blob" | "devtools" | "chrome" | "chrome-extension"
        ) {
            return true;
        }
        let Some(host) = parsed.host_str() else {
            return false;
        };
        if !is_loopback_host(host) {
            return false;
        }
        if let Some(ctrl_port) = control_port {
            if parsed.port_or_known_default() == Some(ctrl_port) {
                return true;
            }
        }
        bypass_localhost
    }
}
