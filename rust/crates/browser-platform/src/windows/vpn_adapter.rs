use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use browser_core::types::{VpnConfig, VpnProtocol, VpnScope};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

#[derive(Debug, Error)]
pub enum VpnAdapterError {
    #[error("Invalid VPN configuration: {0}")]
    Config(String),
    #[error("WireGuard key/config validation error: {0}")]
    WireGuardValidation(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnBackendKind {
    Wireproxy,
    WireguardWindows,
    Socks5Tunnel,
    HttpProxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardProfileSecret {
    pub private_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub peer_public_key: String,
    pub allowed_ips: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_servers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnProbeResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsServiceState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    NotFound,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ValidatedWireGuardConfig {
    pub local_public_key_b64: String,
    pub peer_public_key_b64: String,
    pub endpoint: String,
    pub allowed_cidrs: Vec<String>,
}

pub fn resolve_backend(config: &VpnConfig) -> Result<VpnBackendKind, VpnAdapterError> {
    match config.protocol {
        VpnProtocol::Wireguard => Ok(match config.scope {
            VpnScope::Device => VpnBackendKind::WireguardWindows,
            VpnScope::Browser => VpnBackendKind::Wireproxy,
        }),
        VpnProtocol::Socks5 => Ok(VpnBackendKind::Socks5Tunnel),
        VpnProtocol::Http | VpnProtocol::Https => Ok(VpnBackendKind::HttpProxy),
        VpnProtocol::Openvpn => Err(VpnAdapterError::Config(
            "OpenVPN CLI backend is not bundled. Use WireGuard (wireproxy or WireGuard for Windows), SOCKS5, or HTTP proxy.".to_string(),
        )),
        VpnProtocol::System => Err(VpnAdapterError::Config(
            "Protocol \"system\" is not a managed VPN tunnel. Use socks5, http, https, or wireguard.".to_string(),
        )),
    }
}

fn try_extract_egress_ip(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let obj = parsed.as_object()?;
    for key in ["ip", "egressIp", "remoteAddress", "origin"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn build_socks5_connect_packet(
    target_host: &str,
    target_port: u16,
    remote_dns: bool,
) -> Result<Vec<u8>, VpnAdapterError> {
    if !remote_dns {
        if let Ok(ip) = target_host.parse::<Ipv4Addr>() {
            let mut pkt = Vec::with_capacity(10);
            pkt.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
            pkt.extend_from_slice(&ip.octets());
            pkt.extend_from_slice(&target_port.to_be_bytes());
            return Ok(pkt);
        }
    }

    let host_bytes = target_host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(VpnAdapterError::Config(format!(
            "Invalid target hostname \"{}\" for SOCKS5 CONNECT.",
            target_host
        )));
    }
    let mut pkt = Vec::with_capacity(7 + host_bytes.len());
    pkt.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    pkt.extend_from_slice(host_bytes);
    pkt.extend_from_slice(&target_port.to_be_bytes());
    Ok(pkt)
}

pub async fn probe_socks5_tunnel(
    proxy_url: &str,
    check_url: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    probe_timeout: Duration,
    remote_dns: bool,
) -> VpnProbeResult {
    let started = Instant::now();
    let parsed = match Url::parse(proxy_url) {
        Ok(u) => u,
        Err(e) => {
            return VpnProbeResult {
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: Some(format!("Invalid SOCKS5 proxy URL \"{}\": {}", proxy_url, e)),
                details: None,
            };
        }
    };

    if parsed.scheme() != "socks5" && parsed.scheme() != "socks5h" {
        return VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(format!("Unsupported SOCKS5 scheme \"{}\"", parsed.scheme())),
            details: None,
        };
    }

    let Some(proxy_host) = parsed.host_str().map(str::to_string) else {
        return VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some("SOCKS5 proxy URL is missing host".to_string()),
            details: None,
        };
    };
    let proxy_port = parsed.port().unwrap_or(1080);

    let effective_user = username
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if parsed.username().is_empty() {
                None
            } else {
                Some(parsed.username().to_string())
            }
        });
    let effective_pass = password
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.password().map(str::to_string));

    let future = async {
        let mut stream = TcpStream::connect((proxy_host.as_str(), proxy_port)).await?;
        let has_auth = effective_user.is_some() && effective_pass.is_some();

        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }

        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp[0] != 0x05 {
            return Ok(VpnProbeResult {
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: Some(format!(
                    "Unexpected SOCKS version {} from {}:{}",
                    method_resp[0], proxy_host, proxy_port
                )),
                details: None,
            });
        }

        match method_resp[1] {
            0x00 => {}
            0x02 => {
                let (Some(u), Some(p)) = (&effective_user, &effective_pass) else {
                    return Ok(VpnProbeResult {
                        ok: false,
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        egress_ip: None,
                        error: Some(
                            "SOCKS5 proxy requires username/password authentication.".to_string(),
                        ),
                        details: None,
                    });
                };
                let ub = u.as_bytes();
                let pb = p.as_bytes();
                if ub.len() > 255 || pb.len() > 255 {
                    return Ok(VpnProbeResult {
                        ok: false,
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        egress_ip: None,
                        error: Some("SOCKS5 username/password exceeds 255 bytes.".to_string()),
                        details: None,
                    });
                }
                let mut auth_pkt = Vec::with_capacity(3 + ub.len() + pb.len());
                auth_pkt.push(0x01);
                auth_pkt.push(ub.len() as u8);
                auth_pkt.extend_from_slice(ub);
                auth_pkt.push(pb.len() as u8);
                auth_pkt.extend_from_slice(pb);
                stream.write_all(&auth_pkt).await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Ok(VpnProbeResult {
                        ok: false,
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        egress_ip: None,
                        error: Some("SOCKS5 username/password authentication failed.".to_string()),
                        details: None,
                    });
                }
            }
            0xff => {
                return Ok(VpnProbeResult {
                    ok: false,
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    egress_ip: None,
                    error: Some("SOCKS5 proxy rejected authentication methods.".to_string()),
                    details: None,
                });
            }
            other => {
                return Ok(VpnProbeResult {
                    ok: false,
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    egress_ip: None,
                    error: Some(format!("Unsupported SOCKS5 auth method 0x{:02x}", other)),
                    details: None,
                });
            }
        }

        let Some(check_url_str) = check_url else {
            return Ok(VpnProbeResult {
                ok: true,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: None,
                details: Some(format!(
                    "Verified SOCKS5 handshake at {}:{}",
                    proxy_host, proxy_port
                )),
            });
        };

        let target = Url::parse(check_url_str)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let target_host = target
            .host_str()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing host"))?;
        let target_port = target
            .port_or_known_default()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing port"))?;

        let connect_pkt = build_socks5_connect_packet(target_host, target_port, remote_dns)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        stream.write_all(&connect_pkt).await?;

        let mut reply_hdr = [0u8; 4];
        stream.read_exact(&mut reply_hdr).await?;
        if reply_hdr[0] != 0x05 || reply_hdr[1] != 0x00 {
            return Ok(VpnProbeResult {
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: Some(format!(
                    "SOCKS5 CONNECT to {}:{} failed with reply code 0x{:02x}",
                    target_host, target_port, reply_hdr[1]
                )),
                details: None,
            });
        }

        match reply_hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut skip).await?;
            }
            _ => {}
        }

        if target.scheme() == "https" {
            return Ok(VpnProbeResult {
                ok: true,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: None,
                details: Some(format!(
                    "Verified SOCKS5 CONNECT ({}:{}) -> {}:{}",
                    proxy_host, proxy_port, target_host, target_port
                )),
            });
        }

        let path_and_query = match target.query() {
            Some(q) => format!("{}?{}", target.path(), q),
            None => target.path().to_string(),
        };
        let host_header = match target.port() {
            Some(p) => format!("{}:{}", target_host, p),
            None => target_host.to_string(),
        };
        let http_req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            path_and_query, host_header
        );
        stream.write_all(http_req.as_bytes()).await?;

        let mut response_bytes = Vec::new();
        stream.read_to_end(&mut response_bytes).await?;
        let response_text = String::from_utf8_lossy(&response_bytes);
        let (headers_part, body_part) = response_text
            .split_once("\r\n\r\n")
            .unwrap_or((response_text.as_ref(), ""));
        let status_code = parse_http_status(headers_part);
        if !(200..500).contains(&status_code) {
            return Ok(VpnProbeResult {
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: Some(format!("Tunneled health probe returned HTTP {}", status_code)),
                details: None,
            });
        }

        Ok::<VpnProbeResult, std::io::Error>(VpnProbeResult {
            ok: true,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: try_extract_egress_ip(body_part),
            error: None,
            details: Some(format!(
                "Verified SOCKS5 tunnel ({}:{}) -> {} HTTP {}",
                proxy_host, proxy_port, host_header, status_code
            )),
        })
    };

    match timeout(probe_timeout, future).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(e.to_string()),
            details: None,
        },
        Err(_) => VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(format!(
                "SOCKS5 probe timed out after {}ms",
                probe_timeout.as_millis()
            )),
            details: None,
        },
    }
}

pub async fn probe_http_proxy(
    proxy_url: &str,
    check_url: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    probe_timeout: Duration,
) -> VpnProbeResult {
    let started = Instant::now();
    let parsed = match Url::parse(proxy_url) {
        Ok(u) => u,
        Err(e) => {
            return VpnProbeResult {
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: Some(format!("Invalid HTTP proxy URL \"{}\": {}", proxy_url, e)),
                details: None,
            };
        }
    };

    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(format!("Unsupported HTTP proxy scheme \"{}\"", parsed.scheme())),
            details: None,
        };
    }

    let Some(proxy_host) = parsed.host_str().map(str::to_string) else {
        return VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some("HTTP proxy URL is missing host".to_string()),
            details: None,
        };
    };
    let proxy_port = parsed
        .port()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 8080 });

    let effective_user = username
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if parsed.username().is_empty() {
                None
            } else {
                Some(parsed.username().to_string())
            }
        });
    let effective_pass = password
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.password().map(str::to_string));

    let auth_header = match (effective_user, effective_pass) {
        (Some(u), Some(p)) => format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode(format!("{}:{}", u, p))
        ),
        _ => String::new(),
    };
    let is_https_proxy = parsed.scheme() == "https";

    let future = async {
        let tcp = TcpStream::connect((proxy_host.as_str(), proxy_port)).await?;
        if is_https_proxy {
            let server_name = ServerName::try_from(proxy_host.clone()).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Invalid HTTPS proxy server name \"{}\": {}", proxy_host, e),
                )
            })?;
            let tls_stream = build_tls_connector().connect(server_name, tcp).await?;
            probe_http_over_stream(
                tls_stream,
                &proxy_host,
                proxy_port,
                check_url,
                &auth_header,
                started,
                true,
            )
            .await
        } else {
            probe_http_over_stream(
                tcp,
                &proxy_host,
                proxy_port,
                check_url,
                &auth_header,
                started,
                false,
            )
            .await
        }
    };

    match timeout(probe_timeout, future).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(e.to_string()),
            details: None,
        },
        Err(_) => VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(format!(
                "HTTP proxy probe timed out after {}ms",
                probe_timeout.as_millis()
            )),
            details: None,
        },
    }
}

static RUSTLS_PROVIDER_INIT: Once = Once::new();

fn build_tls_connector() -> TlsConnector {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

async fn probe_http_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    proxy_host: &str,
    proxy_port: u16,
    check_url: Option<&str>,
    auth_header: &str,
    started: Instant,
    is_tls_proxy: bool,
) -> Result<VpnProbeResult, std::io::Error> {
    let scheme_label = if is_tls_proxy { "HTTPS" } else { "HTTP" };
    let Some(check_url_str) = check_url else {
        return Ok(VpnProbeResult {
            ok: true,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: None,
            details: Some(format!(
                "Verified {} proxy {} connection at {}:{}",
                scheme_label,
                if is_tls_proxy { "TLS" } else { "TCP" },
                proxy_host,
                proxy_port
            )),
        });
    };

    let target = Url::parse(check_url_str)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let target_host = target
        .host_str()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing host"))?;

    if target.scheme() == "https" {
        let target_port = target.port().unwrap_or(443);
        let authority = format!("{}:{}", target_host, target_port);
        let req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n{}\r\n",
            authority, authority, auth_header
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let response = read_http_headers(&mut stream).await?;
        let status_code = parse_http_status(&response);
        if !(200..300).contains(&status_code) {
            return Ok(VpnProbeResult {
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: Some(format!(
                    "{} proxy CONNECT failed with status {}",
                    scheme_label, status_code
                )),
                details: None,
            });
        }
        return Ok(VpnProbeResult {
            ok: true,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: None,
            details: Some(format!(
                "Verified {} proxy CONNECT ({}:{}) -> {}",
                scheme_label, proxy_host, proxy_port, authority
            )),
        });
    }

    let host_header = match target.port() {
        Some(p) => format!("{}:{}", target_host, p),
        None => target_host.to_string(),
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
        check_url_str, host_header, auth_header
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let response_text = String::from_utf8_lossy(&buf);
    let (headers_part, body_part) = response_text
        .split_once("\r\n\r\n")
        .unwrap_or((response_text.as_ref(), ""));
    let status_code = parse_http_status(headers_part);
    if !(200..500).contains(&status_code) {
        return Ok(VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(format!(
                "{} proxy probe failed with status {}",
                scheme_label, status_code
            )),
            details: None,
        });
    }

    Ok(VpnProbeResult {
        ok: true,
        latency_ms: Some(started.elapsed().as_millis() as u64),
        egress_ip: try_extract_egress_ip(body_part),
        error: None,
        details: Some(format!(
            "Verified {} proxy GET ({}:{}) -> {} HTTP {}",
            scheme_label, proxy_host, proxy_port, host_header, status_code
        )),
    })
}

async fn read_http_headers<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16384 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_http_status(headers: &str) -> u16 {
    let first_line = headers.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let Some(proto) = parts.next() else {
        return 0;
    };
    if !proto.starts_with("HTTP/") {
        return 0;
    }
    parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

fn decode_wg_key(b64: &str, label: &str) -> Result<[u8; 32], VpnAdapterError> {
    let decoded = STANDARD.decode(b64.trim()).map_err(|e| {
        VpnAdapterError::WireGuardValidation(format!("Invalid base64 {}: {}", label, e))
    })?;
    if decoded.len() != 32 {
        return Err(VpnAdapterError::WireGuardValidation(format!(
            "{} must decode to 32 bytes (got {})",
            label,
            decoded.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    Ok(arr)
}

fn validate_cidr_list(allowed_ips: &str) -> Result<Vec<String>, VpnAdapterError> {
    let trimmed = allowed_ips.trim();
    if trimmed.is_empty() {
        return Err(VpnAdapterError::WireGuardValidation(
            "WireGuard allowedIps must not be empty.".to_string(),
        ));
    }
    let mut cidrs = Vec::new();
    for raw in trimmed.split(',') {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let (addr_str, prefix_str) = entry.split_once('/').ok_or_else(|| {
            VpnAdapterError::WireGuardValidation(format!(
                "Invalid CIDR \"{}\" in allowedIps (expected ip/prefix)",
                entry
            ))
        })?;
        let ip: IpAddr = addr_str.parse().map_err(|_| {
            VpnAdapterError::WireGuardValidation(format!(
                "Invalid IP \"{}\" in allowedIps CIDR \"{}\"",
                addr_str, entry
            ))
        })?;
        let prefix: u8 = prefix_str.parse().map_err(|_| {
            VpnAdapterError::WireGuardValidation(format!(
                "Invalid prefix length \"{}\" in allowedIps CIDR \"{}\"",
                prefix_str, entry
            ))
        })?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(VpnAdapterError::WireGuardValidation(format!(
                "Prefix /{} out of range for CIDR \"{}\"",
                prefix, entry
            )));
        }
        cidrs.push(entry.to_string());
    }
    if cidrs.is_empty() {
        return Err(VpnAdapterError::WireGuardValidation(
            "WireGuard allowedIps must contain at least one CIDR.".to_string(),
        ));
    }
    Ok(cidrs)
}

fn validate_endpoint(endpoint: &str) -> Result<String, VpnAdapterError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(VpnAdapterError::WireGuardValidation(
            "WireGuard endpoint (host:port) is required.".to_string(),
        ));
    }
    if trimmed.parse::<SocketAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    let (host, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
        VpnAdapterError::WireGuardValidation(format!(
            "Invalid WireGuard endpoint \"{}\" (expected host:port)",
            trimmed
        ))
    })?;
    let port: u16 = port_str.parse().map_err(|_| {
        VpnAdapterError::WireGuardValidation(format!(
            "Invalid WireGuard endpoint port in \"{}\"",
            trimmed
        ))
    })?;
    if host.trim().is_empty() || port == 0 {
        return Err(VpnAdapterError::WireGuardValidation(format!(
            "Invalid WireGuard endpoint \"{}\"",
            trimmed
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_wireguard_config_with_boringtun(
    wg: &WireGuardProfileSecret,
) -> Result<ValidatedWireGuardConfig, VpnAdapterError> {
    let priv_bytes = decode_wg_key(&wg.private_key, "privateKey")?;
    let peer_bytes = decode_wg_key(&wg.peer_public_key, "peerPublicKey")?;
    let preshared = match &wg.preshared_key {
        Some(psk) if !psk.trim().is_empty() => Some(decode_wg_key(psk, "presharedKey")?),
        _ => None,
    };

    let endpoint = validate_endpoint(&wg.endpoint)?;
    let allowed_cidrs = validate_cidr_list(&wg.allowed_ips)?;

    let static_secret = boringtun::x25519::StaticSecret::from(priv_bytes);
    let local_public = boringtun::x25519::PublicKey::from(&static_secret);
    let peer_public = boringtun::x25519::PublicKey::from(peer_bytes);

    let _tunn = boringtun::noise::Tunn::new(
        static_secret,
        peer_public,
        preshared,
        wg.persistent_keepalive.map(|v| v as u16),
        0,
        None,
    );

    Ok(ValidatedWireGuardConfig {
        local_public_key_b64: STANDARD.encode(local_public.as_bytes()),
        peer_public_key_b64: STANDARD.encode(peer_public.as_bytes()),
        endpoint,
        allowed_cidrs,
    })
}

pub async fn probe_wireguard_tunnel(
    wg: &WireGuardProfileSecret,
    socks_proxy_url: Option<&str>,
    check_url: Option<&str>,
    probe_timeout: Duration,
) -> VpnProbeResult {
    let started = Instant::now();
    let validated = match validate_wireguard_config_with_boringtun(wg) {
        Ok(v) => v,
        Err(e) => {
            return VpnProbeResult {
                ok: false,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                egress_ip: None,
                error: Some(e.to_string()),
                details: None,
            };
        }
    };

    if let Some(proxy_url) = socks_proxy_url {
        let mut res = probe_socks5_tunnel(proxy_url, check_url, None, None, probe_timeout, true).await;
        if res.ok {
            res.details = Some(format!(
                "{} | boringtun keypair verified (endpoint={}, cidrs={})",
                res.details.unwrap_or_default(),
                validated.endpoint,
                validated.allowed_cidrs.join(",")
            ));
        }
        return res;
    }

    // Without a local wireproxy SOCKS5 listener, validate endpoint reachability / config via boringtun.
    let endpoint_check = validated.endpoint.clone();
    let resolve_ok = tokio::task::spawn_blocking(move || {
        endpoint_check
            .to_socket_addrs()
            .map(|mut it| it.next().is_some())
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false);

    if !resolve_ok {
        return VpnProbeResult {
            ok: false,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            egress_ip: None,
            error: Some(format!(
                "WireGuard endpoint \"{}\" could not be resolved.",
                validated.endpoint
            )),
            details: None,
        };
    }

    VpnProbeResult {
        ok: true,
        latency_ms: Some(started.elapsed().as_millis() as u64),
        egress_ip: None,
        error: None,
        details: Some(format!(
            "Validated WireGuard config with boringtun (pubkey={}, endpoint={})",
            validated.local_public_key_b64, validated.endpoint
        )),
    }
}

pub fn format_wireguard_ini(
    wg: &WireGuardProfileSecret,
    socks_bind_address: Option<&str>,
    socks_username: Option<&str>,
    socks_password: Option<&str>,
) -> String {
    let mut lines = vec![
        "[Interface]".to_string(),
        format!("PrivateKey = {}", wg.private_key.trim()),
    ];

    if let Some(addr) = wg.address.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("Address = {}", addr));
    } else if socks_bind_address.is_some() {
        lines.push("Address = 10.0.0.2/32".to_string());
    }

    match &wg.dns_servers {
        Some(dns) if !dns.is_empty() => lines.push(format!("DNS = {}", dns.join(", "))),
        _ => lines.push("DNS = 1.1.1.1".to_string()),
    }

    if let Some(mtu) = wg.mtu.filter(|&m| m > 0) {
        lines.push(format!("MTU = {}", mtu));
    }

    lines.push(String::new());
    lines.push("[Peer]".to_string());
    lines.push(format!("PublicKey = {}", wg.peer_public_key.trim()));
    if let Some(psk) = wg
        .preshared_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("PreSharedKey = {}", psk));
    }
    lines.push(format!("Endpoint = {}", wg.endpoint.trim()));
    let allowed = if wg.allowed_ips.trim().is_empty() {
        "0.0.0.0/0, ::/0"
    } else {
        wg.allowed_ips.trim()
    };
    lines.push(format!("AllowedIPs = {}", allowed));
    if let Some(ka) = wg.persistent_keepalive.filter(|&k| k > 0) {
        lines.push(format!("PersistentKeepalive = {}", ka));
    }

    if let Some(bind) = socks_bind_address {
        lines.push(String::new());
        lines.push("[Socks5]".to_string());
        lines.push(format!("BindAddress = {}", bind));
        if let (Some(u), Some(p)) = (socks_username, socks_password) {
            if !u.is_empty() && !p.is_empty() {
                lines.push(format!("Username = {}", u));
                lines.push(format!("Password = {}", p));
            }
        }
    }

    lines.push(String::new());
    lines.join("\n")
}

pub fn default_wireguard_exe_path() -> PathBuf {
    let program_files = env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
    PathBuf::from(program_files)
        .join("WireGuard")
        .join("wireguard.exe")
}

pub fn resolve_wireproxy_binary(explicit_path: Option<&Path>) -> Result<PathBuf, VpnAdapterError> {
    let mut candidates = Vec::new();
    if let Some(p) = explicit_path {
        if !p.as_os_str().is_empty() {
            candidates.push(p.to_path_buf());
        }
    }
    if let Ok(env_path) = env::var("AIBROWSER_WIREPROXY_PATH") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("bin").join("wireproxy.exe"));
        candidates.push(cwd.join("wireproxy.exe"));
    }

    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    for name in ["wireproxy.exe", "wireproxy"] {
        if let Ok(output) = Command::new("where.exe").arg(name).output() {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let p = PathBuf::from(line);
                    if p.is_file() {
                        return Ok(p);
                    }
                }
            }
        }
    }

    Err(VpnAdapterError::Config(
        "wireproxy.exe was not found on PATH or at the configured path. Install wireproxy (or configure AIBROWSER_WIREPROXY_PATH) or use a SOCKS5/HTTP tunnel endpoint.".to_string(),
    ))
}

pub fn query_wireguard_service_state(service_name: &str) -> Result<WindowsServiceState, VpnAdapterError> {
    let output = Command::new("sc.exe")
        .args(["query", service_name])
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{}\n{}", stdout, stderr);
    let upper = combined.to_ascii_uppercase();

    if !output.status.success() {
        if upper.contains("1060") || upper.contains("DOES NOT EXIST") {
            return Ok(WindowsServiceState::NotFound);
        }
        if upper.contains("ACCESS IS DENIED") {
            return Err(VpnAdapterError::Config(format!(
                "Access denied querying Windows service \"{}\". Elevation may be required.",
                service_name
            )));
        }
        return Ok(WindowsServiceState::Unknown);
    }

    if upper.contains("RUNNING") {
        Ok(WindowsServiceState::Running)
    } else if upper.contains("START_PENDING") {
        Ok(WindowsServiceState::StartPending)
    } else if upper.contains("STOP_PENDING") {
        Ok(WindowsServiceState::StopPending)
    } else if upper.contains("STOPPED") {
        Ok(WindowsServiceState::Stopped)
    } else {
        Ok(WindowsServiceState::Unknown)
    }
}

pub fn wireguard_tunnel_service_name(tunnel_name: &str) -> String {
    format!("WireGuardTunnel${}", tunnel_name)
}

pub fn install_wireguard_tunnel_service(
    wireguard_exe: &Path,
    conf_path: &Path,
) -> Result<(), VpnAdapterError> {
    if !wireguard_exe.is_file() {
        return Err(VpnAdapterError::Config(format!(
            "WireGuard for Windows is not installed at \"{}\".",
            wireguard_exe.display()
        )));
    }
    let output = Command::new(wireguard_exe)
        .arg("/installtunnelservice")
        .arg(conf_path)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(VpnAdapterError::Config(format!(
            "wireguard.exe /installtunnelservice failed: {} {}",
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}

pub fn uninstall_wireguard_tunnel_service(
    wireguard_exe: &Path,
    tunnel_name: &str,
) -> Result<(), VpnAdapterError> {
    if !wireguard_exe.is_file() {
        return Ok(());
    }
    let output = Command::new(wireguard_exe)
        .arg("/uninstalltunnelservice")
        .arg(tunnel_name)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(VpnAdapterError::Config(format!(
            "wireguard.exe /uninstalltunnelservice failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}
