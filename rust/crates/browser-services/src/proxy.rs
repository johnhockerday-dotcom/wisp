use crate::passwords::fill_csprng;
use crate::telemetry::TelemetryStore;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Once, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use url::Url;

const MAX_HEADER_BYTES: usize = 64 * 1024;
static INSTALL_RUSTLS_RING: Once = Once::new();

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
type BoxedStream = Box<dyn AsyncStream>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRouteMode {
    Direct,
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        remote_dns: bool,
    },
    HttpProxy {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    HttpsProxy {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    KillSwitchBlocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyState {
    pub route: ProxyRouteMode,
    pub bypass_localhost: bool,
    pub control_port: Option<u16>,
    pub generation: u64,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self {
            route: ProxyRouteMode::Direct,
            bypass_localhost: true,
            control_port: None,
            generation: 0,
        }
    }
}

pub struct ProfileEgressProxy {
    profile_id: String,
    port: u16,
    shutdown_tx: watch::Sender<bool>,
}

impl ProfileEgressProxy {
    pub async fn start(
        profile_id: String,
        telemetry: Arc<TelemetryStore>,
        state_rx: watch::Receiver<ProxyState>,
    ) -> Result<Self, String> {
        Self::start_with_auth(profile_id, telemetry, state_rx, Arc::new(RwLock::new(HashMap::new()))).await
    }

    async fn start_with_auth(
        profile_id: String,
        telemetry: Arc<TelemetryStore>,
        state_rx: watch::Receiver<ProxyState>,
        auth_by_profile: Arc<RwLock<HashMap<String, (String, String)>>>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| format!("Failed to bind profile proxy for {}: {}", profile_id, e))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Failed to read proxy local_addr: {}", e))?
            .port();

        telemetry.ensure_profile(&profile_id);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let pid_clone = profile_id.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _addr)) => {
                                let pid = pid_clone.clone();
                                let tel = Arc::clone(&telemetry);
                                let rx = state_rx.clone();
                                let auth_map = Arc::clone(&auth_by_profile);
                                tokio::spawn(async move {
                                    let _ = handle_client(stream, pid, tel, rx, auth_map).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            profile_id,
            port,
            shutdown_tx,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
}

impl Drop for ProfileEgressProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub struct ProfileEgressProxyManager {
    telemetry: Arc<TelemetryStore>,
    state_lock: Mutex<ProxyState>,
    state_tx: watch::Sender<ProxyState>,
    proxies: Mutex<HashMap<String, ProfileEgressProxy>>,
    ports: RwLock<HashMap<String, u16>>,
    auth_by_profile: Arc<RwLock<HashMap<String, (String, String)>>>,
    auth_by_port: Arc<RwLock<HashMap<u16, (String, String)>>>,
}

impl ProfileEgressProxyManager {
    pub fn new(telemetry: Arc<TelemetryStore>) -> Self {
        let initial = ProxyState::default();
        let (state_tx, _) = watch::channel(initial.clone());
        Self {
            telemetry,
            state_lock: Mutex::new(initial),
            state_tx,
            proxies: Mutex::new(HashMap::new()),
            ports: RwLock::new(HashMap::new()),
            auth_by_profile: Arc::new(RwLock::new(HashMap::new())),
            auth_by_port: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn telemetry(&self) -> &Arc<TelemetryStore> {
        &self.telemetry
    }

    pub fn current_state(&self) -> ProxyState {
        self.state_tx.borrow().clone()
    }

    pub async fn ensure_profile_proxy(&self, profile_id: &str) -> Result<u16, String> {
        if let Some(port) = self.get_proxy_port(profile_id) {
            return Ok(port);
        }

        let mut proxies = self.proxies.lock().await;
        if let Some(existing) = proxies.get(profile_id) {
            return Ok(existing.port());
        }

        let state_rx = self.state_tx.subscribe();
        let proxy = ProfileEgressProxy::start_with_auth(
            profile_id.to_string(),
            Arc::clone(&self.telemetry),
            state_rx,
            Arc::clone(&self.auth_by_profile),
        )
        .await?;
        let port = proxy.port();
        proxies.insert(profile_id.to_string(), proxy);
        self.ports
            .write()
            .unwrap()
            .insert(profile_id.to_string(), port);
        if let Some(creds) = self.auth_by_profile.read().unwrap().get(profile_id).cloned() {
            self.auth_by_port.write().unwrap().insert(port, creds);
        }
        Ok(port)
    }

    pub async fn enable_local_auth_for_profile(
        &self,
        profile_id: &str,
    ) -> Result<(String, String), String> {
        let port = self.ensure_profile_proxy(profile_id).await?;
        if let Some(existing) = self.auth_by_profile.read().unwrap().get(profile_id).cloned() {
            self.auth_by_port
                .write()
                .unwrap()
                .insert(port, existing.clone());
            return Ok(existing);
        }
        let mut user_bytes = [0u8; 8];
        let mut pass_bytes = [0u8; 24];
        fill_csprng(&mut user_bytes)?;
        fill_csprng(&mut pass_bytes)?;
        let creds = (
            format!("wisp_{}", hex::encode(user_bytes)),
            hex::encode(pass_bytes),
        );
        self.auth_by_profile
            .write()
            .unwrap()
            .insert(profile_id.to_string(), creds.clone());
        self.auth_by_port
            .write()
            .unwrap()
            .insert(port, creds.clone());
        Ok(creds)
    }

    pub fn get_local_auth_for_port(&self, port: u16) -> Option<(String, String)> {
        self.auth_by_port.read().unwrap().get(&port).cloned()
    }

    pub async fn remove_profile_proxy(&self, profile_id: &str) {
        let removed_proxy = self.proxies.lock().await.remove(profile_id);
        let removed_port = self.ports.write().unwrap().remove(profile_id);
        self.auth_by_profile.write().unwrap().remove(profile_id);
        if let Some(port) = removed_port.or_else(|| removed_proxy.as_ref().map(|p| p.port())) {
            self.auth_by_port.write().unwrap().remove(&port);
        }
        drop(removed_proxy);
    }

    pub async fn set_route(&self, route: ProxyRouteMode) {
        let mut guard = self.state_lock.lock().await;
        if guard.route != route || matches!(route, ProxyRouteMode::KillSwitchBlocked) {
            guard.route = route;
            guard.generation = guard.generation.wrapping_add(1);
            let _ = self.state_tx.send(guard.clone());
        }
    }

    pub async fn set_bypass_localhost(&self, bypass_localhost: bool) {
        let mut guard = self.state_lock.lock().await;
        if guard.bypass_localhost != bypass_localhost {
            guard.bypass_localhost = bypass_localhost;
            guard.generation = guard.generation.wrapping_add(1);
            let _ = self.state_tx.send(guard.clone());
        }
    }

    pub async fn set_route_and_bypass(&self, route: ProxyRouteMode, bypass_localhost: bool) {
        let mut guard = self.state_lock.lock().await;
        if guard.route != route
            || guard.bypass_localhost != bypass_localhost
            || matches!(route, ProxyRouteMode::KillSwitchBlocked)
        {
            guard.route = route;
            guard.bypass_localhost = bypass_localhost;
            guard.generation = guard.generation.wrapping_add(1);
            let _ = self.state_tx.send(guard.clone());
        }
    }

    pub async fn set_control_port(&self, port: u16) {
        let mut guard = self.state_lock.lock().await;
        let next = if port > 0 { Some(port) } else { None };
        if guard.control_port != next {
            guard.control_port = next;
            let _ = self.state_tx.send(guard.clone());
        }
    }

    pub fn get_proxy_port(&self, profile_id: &str) -> Option<u16> {
        self.ports.read().unwrap().get(profile_id).copied()
    }
}

pub fn is_loopback_host(hostname: &str) -> bool {
    let lower = hostname
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if lower == "localhost"
        || lower == "127.0.0.1"
        || lower == "::1"
        || lower == "0.0.0.0"
        || lower.ends_with(".localhost")
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn is_control_port(host: &str, port: u16, control_port: Option<u16>) -> bool {
    control_port == Some(port) && is_loopback_host(host)
}

fn resolve_effective_route(host: &str, port: u16, state: &ProxyState) -> (ProxyRouteMode, bool) {
    if is_control_port(host, port, state.control_port) {
        return (ProxyRouteMode::Direct, true);
    }
    if state.bypass_localhost && is_loopback_host(host) {
        return (ProxyRouteMode::Direct, true);
    }
    (state.route.clone(), false)
}

async fn send_error_response(client: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.shutdown().await;
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn read_request_head(client: &mut TcpStream) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(end) = find_header_end(&buf) {
            let leftover = buf[end..].to_vec();
            buf.truncate(end);
            return Ok((buf, leftover));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP request headers too large",
            ));
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP headers completed",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return Some((host.to_string(), port));
            }
        }
    }
    Some((trimmed.to_string(), default_port))
}

async fn connect_tls_stream(host: &str, port: u16) -> Result<TlsStream<TcpStream>, String> {
    INSTALL_RUSTLS_RING.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("HTTPS proxy connect to {}:{} failed: {}", host, port, e))?;
    let root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid TLS SNI hostname for HTTPS proxy: {}", host))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake with HTTPS proxy {}:{} failed: {}", host, port, e))
}

fn verify_local_proxy_auth(headers: &[(String, String)], expected: &(String, String)) -> bool {
    let expected_raw = format!("{}:{}", expected.0, expected.1);
    let expected_b64 = STANDARD.encode(expected_raw.as_bytes());
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("proxy-authorization") {
            let trimmed = v.trim();
            if let Some(token) = trimmed
                .strip_prefix("Basic ")
                .or_else(|| trimmed.strip_prefix("basic "))
            {
                if token.trim() == expected_b64 {
                    return true;
                }
            }
        }
    }
    false
}

async fn send_proxy_auth_required(client: &mut TcpStream) {
    let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Wisp\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.shutdown().await;
}

async fn handle_client(
    mut client: TcpStream,
    profile_id: String,
    telemetry: Arc<TelemetryStore>,
    state_rx: watch::Receiver<ProxyState>,
    auth_by_profile: Arc<RwLock<HashMap<String, (String, String)>>>,
) -> std::io::Result<()> {
    let (head_bytes, leftover) = read_request_head(&mut client).await?;
    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let Some(method) = req_parts.next() else {
        send_error_response(&mut client, "400 Bad Request", "Invalid HTTP request").await;
        return Ok(());
    };
    let Some(target) = req_parts.next() else {
        send_error_response(&mut client, "400 Bad Request", "Missing request target").await;
        return Ok(());
    };
    let version = req_parts.next().unwrap_or("HTTP/1.1");

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let expected_auth_opt = { auth_by_profile.read().unwrap().get(&profile_id).cloned() };
    if let Some(expected_auth) = expected_auth_opt {
        if !verify_local_proxy_auth(&headers, &expected_auth) {
            send_proxy_auth_required(&mut client).await;
            return Ok(());
        }
    }

    let state = state_rx.borrow().clone();

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((target_host, target_port)) = parse_host_port(target, 443) else {
            send_error_response(&mut client, "400 Bad Request", "Invalid CONNECT target").await;
            return Ok(());
        };

        let (route, is_exempt) = resolve_effective_route(&target_host, target_port, &state);
        if matches!(route, ProxyRouteMode::KillSwitchBlocked) {
            send_error_response(&mut client, "503 Service Unavailable", "Blocked by VPN KillSwitch")
                .await;
            return Ok(());
        }

        let (mut upstream, mut upstream_leftover) = match connect_tunnel_upstream(
            &route,
            &target_host,
            target_port,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                send_error_response(
                    &mut client,
                    "502 Bad Gateway",
                    &format!("Upstream tunnel connection failed: {}", err),
                )
                .await;
                return Ok(());
            }
        };

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        let mut bytes_tx: u64 = head_bytes.len() as u64;
        let mut bytes_rx: u64 = 0;

        if !leftover.is_empty() {
            upstream.write_all(&leftover).await?;
            bytes_tx = bytes_tx.saturating_add(leftover.len() as u64);
        }
        if !upstream_leftover.is_empty() {
            client.write_all(&upstream_leftover).await?;
            bytes_rx = bytes_rx.saturating_add(upstream_leftover.len() as u64);
            upstream_leftover.clear();
        }

        let (tx_add, rx_add) =
            relay_bidirectional(client, upstream, state_rx, state.generation, is_exempt).await;
        bytes_tx = bytes_tx.saturating_add(tx_add);
        bytes_rx = bytes_rx.saturating_add(rx_add);

        telemetry.record_http_response(&profile_id, "other", bytes_rx, bytes_tx, false, false);
        return Ok(());
    }

    // Plain HTTP request
    let (target_host, target_port, origin_path, absolute_url) =
        parse_http_target(target, &headers)?;
    let (route, is_exempt) = resolve_effective_route(&target_host, target_port, &state);

    if matches!(route, ProxyRouteMode::KillSwitchBlocked) {
        send_error_response(&mut client, "503 Service Unavailable", "Blocked by VPN KillSwitch")
            .await;
        return Ok(());
    }

    let (mut upstream, outgoing_head): (BoxedStream, String) = match route {
        ProxyRouteMode::HttpProxy {
            ref host,
            port,
            ref username,
            ref password,
        } => {
            let stream = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| {
                    std::io::Error::new(
                        e.kind(),
                        format!("Failed to reach HTTP proxy {}:{}: {}", host, port, e),
                    )
                })?;
            let req = format_upstream_http_proxy_request(
                method,
                &absolute_url,
                version,
                &headers,
                username.as_deref(),
                password.as_deref(),
            );
            (Box::new(stream), req)
        }
        ProxyRouteMode::HttpsProxy {
            ref host,
            port,
            ref username,
            ref password,
        } => {
            let stream = connect_tls_stream(host, port)
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, e))?;
            let req = format_upstream_http_proxy_request(
                method,
                &absolute_url,
                version,
                &headers,
                username.as_deref(),
                password.as_deref(),
            );
            (Box::new(stream), req)
        }
        ProxyRouteMode::Socks5 {
            ref host,
            port,
            ref username,
            ref password,
            remote_dns,
        } => {
            let stream = connect_via_socks5(
                host,
                port,
                username.as_deref(),
                password.as_deref(),
                &target_host,
                target_port,
                remote_dns,
            )
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, e))?;
            let req = format_direct_http_request(
                method,
                &origin_path,
                version,
                &target_host,
                target_port,
                &headers,
            );
            (Box::new(stream), req)
        }
        ProxyRouteMode::Direct => {
            let stream = TcpStream::connect((target_host.as_str(), target_port)).await?;
            let req = format_direct_http_request(
                method,
                &origin_path,
                version,
                &target_host,
                target_port,
                &headers,
            );
            (Box::new(stream), req)
        }
        ProxyRouteMode::KillSwitchBlocked => unreachable!(),
    };

    if let Err(err) = upstream.write_all(outgoing_head.as_bytes()).await {
        send_error_response(&mut client, "502 Bad Gateway", &err.to_string()).await;
        return Ok(());
    }
    let mut bytes_tx = outgoing_head.len() as u64;
    if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
        bytes_tx = bytes_tx.saturating_add(leftover.len() as u64);
    }

    let (tx_add, rx_add, cached, compressed) = relay_http_exchange(
        client,
        upstream,
        state_rx,
        state.generation,
        is_exempt,
        method.eq_ignore_ascii_case("HEAD"),
    )
    .await;
    bytes_tx = bytes_tx.saturating_add(tx_add);

    telemetry.record_http_response(&profile_id, "other", rx_add, bytes_tx, cached, compressed);
    Ok(())
}

fn parse_http_target(
    target: &str,
    headers: &[(String, String)],
) -> std::io::Result<(String, u16, String, String)> {
    if target.starts_with("http://") || target.starts_with("https://") {
        let parsed = Url::parse(target).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid proxy URL {}: {}", target, e),
            )
        })?;
        let host = parsed
            .host_str()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing host"))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let path_and_query = match parsed.query() {
            Some(q) => format!("{}?{}", parsed.path(), q),
            None => parsed.path().to_string(),
        };
        return Ok((host, port, path_and_query, target.to_string()));
    }

    let host_header = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing Host header")
        })?;
    let (host, port) = parse_host_port(host_header, 80).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid Host header")
    })?;
    let origin_path = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{}", target)
    };
    let abs = format!("http://{}:{}{}", host, port, origin_path);
    Ok((host, port, origin_path, abs))
}

fn format_direct_http_request(
    method: &str,
    origin_path: &str,
    version: &str,
    host: &str,
    port: u16,
    headers: &[(String, String)],
) -> String {
    let mut out = format!("{} {} {}\r\n", method, origin_path, version);
    let mut has_host = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    if !has_host {
        if port == 80 {
            out.push_str(&format!("Host: {}\r\n", host));
        } else {
            out.push_str(&format!("Host: {}:{}\r\n", host, port));
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

fn format_upstream_http_proxy_request(
    method: &str,
    absolute_url: &str,
    version: &str,
    headers: &[(String, String)],
    username: Option<&str>,
    password: Option<&str>,
) -> String {
    let mut out = format!("{} {} {}\r\n", method, absolute_url, version);
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("proxy-authorization")
        {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    if let (Some(u), Some(p)) = (username, password) {
        if !u.is_empty() {
            let creds = STANDARD.encode(format!("{}:{}", u, p));
            out.push_str(&format!("Proxy-Authorization: Basic {}\r\n", creds));
        }
    }
    out.push_str("Proxy-Connection: close\r\nConnection: close\r\n\r\n");
    out
}

async fn connect_tunnel_upstream(
    route: &ProxyRouteMode,
    target_host: &str,
    target_port: u16,
) -> Result<(BoxedStream, Vec<u8>), String> {
    match route {
        ProxyRouteMode::Direct => {
            let stream = TcpStream::connect((target_host, target_port))
                .await
                .map_err(|e| e.to_string())?;
            Ok((Box::new(stream), Vec::new()))
        }
        ProxyRouteMode::Socks5 {
            host,
            port,
            username,
            password,
            remote_dns,
        } => {
            let stream = connect_via_socks5(
                host,
                *port,
                username.as_deref(),
                password.as_deref(),
                target_host,
                target_port,
                *remote_dns,
            )
            .await?;
            Ok((Box::new(stream), Vec::new()))
        }
        ProxyRouteMode::HttpProxy {
            host,
            port,
            username,
            password,
        } => {
            let stream = TcpStream::connect((host.as_str(), *port))
                .await
                .map_err(|e| format!("HTTP proxy connect to {}:{} failed: {}", host, port, e))?;
            connect_via_http_proxy_connect_over(
                stream,
                username.as_deref(),
                password.as_deref(),
                target_host,
                target_port,
            )
            .await
        }
        ProxyRouteMode::HttpsProxy {
            host,
            port,
            username,
            password,
        } => {
            let tls_stream = connect_tls_stream(host, *port).await?;
            connect_via_http_proxy_connect_over(
                tls_stream,
                username.as_deref(),
                password.as_deref(),
                target_host,
                target_port,
            )
            .await
        }
        ProxyRouteMode::KillSwitchBlocked => Err("Blocked by VPN KillSwitch".to_string()),
    }
}

async fn connect_via_socks5(
    proxy_host: &str,
    proxy_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
    remote_dns: bool,
) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|e| format!("SOCKS5 connect to {}:{} failed: {}", proxy_host, proxy_port, e))?;

    let effective_user = username.filter(|u| !u.is_empty());
    let effective_pass = password.unwrap_or("");
    if effective_user.is_some() {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    }

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .map_err(|e| format!("SOCKS5 method read failed: {}", e))?;
    if method_resp[0] != 0x05 {
        return Err(format!("Unexpected SOCKS version {}", method_resp[0]));
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let Some(user) = effective_user else {
                return Err("SOCKS5 proxy requires username/password auth".to_string());
            };
            let ub = user.as_bytes();
            let pb = effective_pass.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err("SOCKS5 credentials exceed 255 bytes".to_string());
            }
            let mut pkt = Vec::with_capacity(3 + ub.len() + pb.len());
            pkt.push(0x01);
            pkt.push(ub.len() as u8);
            pkt.extend_from_slice(ub);
            pkt.push(pb.len() as u8);
            pkt.extend_from_slice(pb);
            stream.write_all(&pkt).await.map_err(|e| e.to_string())?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| e.to_string())?;
            if auth_resp[1] != 0x00 {
                return Err("SOCKS5 username/password authentication failed".to_string());
            }
        }
        0xff => return Err("SOCKS5 proxy rejected all auth methods".to_string()),
        other => return Err(format!("Unsupported SOCKS5 auth method 0x{:02x}", other)),
    }

    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if remote_dns {
        let host_bytes = target_host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(format!("Invalid domain length for SOCKS5: {}", target_host));
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    } else if let Ok(v4) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.is_empty() || host_bytes.len() > 255 {
            return Err(format!("Invalid domain length for SOCKS5: {}", target_host));
        }
        req.push(0x03);
        req.push(host_bytes.len() as u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.map_err(|e| e.to_string())?;

    let mut reply_hdr = [0u8; 4];
    stream
        .read_exact(&mut reply_hdr)
        .await
        .map_err(|e| format!("SOCKS5 reply header read failed: {}", e))?;
    if reply_hdr[0] != 0x05 || reply_hdr[1] != 0x00 {
        return Err(format!(
            "SOCKS5 CONNECT failed with reply code 0x{:02x}",
            reply_hdr[1]
        ));
    }

    match reply_hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| e.to_string())?;
        }
        other => return Err(format!("Unknown SOCKS5 reply ATYP 0x{:02x}", other)),
    }

    Ok(stream)
}

async fn connect_via_http_proxy_connect_over<S: AsyncStream + 'static>(
    mut stream: S,
    username: Option<&str>,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> Result<(BoxedStream, Vec<u8>), String> {
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{}]:{}", target_host, target_port)
    } else {
        format!("{}:{}", target_host, target_port)
    };
    let auth_hdr = match (username.filter(|u| !u.is_empty()), password) {
        (Some(u), Some(p)) => format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode(format!("{}:{}", u, p))
        ),
        (Some(u), None) => format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode(format!("{}:", u))
        ),
        _ => String::new(),
    };
    let req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n{}\r\n",
        authority, authority, auth_hdr
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("Upstream HTTP proxy response headers too large".to_string());
        }
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("Upstream HTTP proxy closed connection before CONNECT response".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let status = header_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!("Upstream HTTP proxy CONNECT returned {}", status));
    }

    let leftover = buf[header_end..].to_vec();
    Ok((Box::new(stream), leftover))
}

async fn wait_for_abort(
    mut state_rx: watch::Receiver<ProxyState>,
    initial_gen: u64,
    is_exempt: bool,
) {
    if is_exempt {
        std::future::pending::<()>().await;
        return;
    }
    {
        let current = state_rx.borrow();
        if matches!(current.route, ProxyRouteMode::KillSwitchBlocked)
            || current.generation != initial_gen
        {
            return;
        }
    }
    while state_rx.changed().await.is_ok() {
        let current = state_rx.borrow();
        if matches!(current.route, ProxyRouteMode::KillSwitchBlocked)
            || current.generation != initial_gen
        {
            break;
        }
    }
}

async fn relay_bidirectional(
    mut client: TcpStream,
    mut upstream: BoxedStream,
    state_rx: watch::Receiver<ProxyState>,
    initial_gen: u64,
    is_exempt: bool,
) -> (u64, u64) {
    tokio::select! {
        res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
            match res {
                Ok((tx, rx)) => (tx, rx),
                Err(_) => (0, 0),
            }
        }
        _ = wait_for_abort(state_rx, initial_gen, is_exempt) => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
            (0, 0)
        }
    }
}

fn inspect_http_response_headers(
    header_text: &str,
    head_method: bool,
) -> (bool, bool, Option<usize>) {
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(200);
    let cached = status == 304;

    let mut compressed = false;
    let mut content_length: Option<usize> = None;
    for line in header_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim().to_ascii_lowercase();
            if key.eq_ignore_ascii_case("content-encoding")
                && (val.contains("gzip")
                    || val.contains("br")
                    || val.contains("deflate")
                    || val.contains("zstd"))
            {
                compressed = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = Some(len);
                }
            }
        }
    }

    if head_method || status == 204 || status == 304 || (100..200).contains(&status) {
        content_length = Some(0);
    }

    (cached, compressed, content_length)
}

async fn relay_http_exchange(
    client: TcpStream,
    upstream: BoxedStream,
    state_rx: watch::Receiver<ProxyState>,
    initial_gen: u64,
    is_exempt: bool,
    head_method: bool,
) -> (u64, u64, bool, bool) {
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = tokio::io::split(upstream);

    let tx_counter = Arc::new(AtomicU64::new(0));
    let tx_counter_task = Arc::clone(&tx_counter);
    let upload_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        while let Ok(n) = cr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if uw.write_all(&buf[..n]).await.is_err() {
                break;
            }
            tx_counter_task.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = uw.shutdown().await;
    });

    let download_fut = async {
        let mut header_buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 8192];
        let mut rx_total = 0u64;
        let mut parsed_header = false;
        let mut cached = false;
        let mut compressed = false;
        let mut expected_total: Option<usize> = None;

        loop {
            let n = match ur.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };

            if cw.write_all(&tmp[..n]).await.is_err() {
                break;
            }
            rx_total = rx_total.saturating_add(n as u64);

            if !parsed_header {
                header_buf.extend_from_slice(&tmp[..n]);
                if let Some(header_end) = find_header_end(&header_buf) {
                    parsed_header = true;
                    let header_text = String::from_utf8_lossy(&header_buf[..header_end]);
                    let (c, comp, content_len) =
                        inspect_http_response_headers(&header_text, head_method);
                    cached = c;
                    compressed = comp;
                    expected_total = content_len.map(|len| header_end + len);
                } else if header_buf.len() > MAX_HEADER_BYTES {
                    parsed_header = true;
                }
            }

            if let Some(target_len) = expected_total {
                if rx_total as usize >= target_len {
                    break;
                }
            }
        }
        let _ = cw.shutdown().await;
        (rx_total, cached, compressed)
    };

    tokio::select! {
        (rx_total, cached, compressed) = download_fut => {
            upload_task.abort();
            (tx_counter.load(Ordering::Relaxed), rx_total, cached, compressed)
        }
        _ = wait_for_abort(state_rx, initial_gen, is_exempt) => {
            upload_task.abort();
            (tx_counter.load(Ordering::Relaxed), 0, false, false)
        }
    }
}
