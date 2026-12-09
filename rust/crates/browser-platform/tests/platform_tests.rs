use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use browser_platform::{
    collect_current_process_tree_memory, detect_installed_desktop_clis,
    discover_claude_models_from_settings_path, discover_codex_models_from_cache_path,
    dpapi_protect, dpapi_unprotect, format_reset_countdown, parse_claude_jsonl_usage_from_str,
    parse_codex_session_quota_from_lines, probe_http_proxy, probe_socks5_tunnel,
    probe_wireguard_tunnel, read_control_endpoint, resolve_backend, validate_localhost_host,
    validate_wireguard_config_with_boringtun, write_control_endpoint, ControlEndpointRecord,
    CredentialStore, PlatformPaths, VpnBackendKind, WindowsDpapiCredentialStore,
    WireGuardProfileSecret, DATA_DIR_ENV_VAR,
};
use chrono::{TimeZone, Utc};
use browser_core::types::{AiProviderType, VpnConfig, VpnProtocol, VpnScope, WebRtcIpHandlingPolicy};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aibrowser_platform_test_{}_{}_{}",
            prefix,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn platform_paths_and_control_endpoint_localhost_guard() {
    let dir = TempDir::new("paths");
    let paths = PlatformPaths::resolve(Some(&dir.0));
    assert_eq!(paths.user_data_dir, dir.0);
    assert_eq!(paths.profiles_dir, dir.0.join("profiles"));
    assert_eq!(paths.logs_dir, dir.0.join("logs"));
    assert_eq!(
        paths.control_endpoint_file,
        dir.0.join("control-endpoint.json")
    );
    assert_eq!(paths.credentials_file, dir.0.join("credentials.enc.json"));
    assert_eq!(paths.adblock_cache_dir, dir.0.join("adblock-cache"));

    paths.ensure_dirs().unwrap();
    assert!(paths.profiles_dir.is_dir());
    assert!(paths.logs_dir.is_dir());
    assert!(paths.adblock_cache_dir.is_dir());

    assert_eq!(validate_localhost_host("127.0.0.1").unwrap(), "127.0.0.1");
    assert!(validate_localhost_host("0.0.0.0").is_err());

    let rec = ControlEndpointRecord {
        host: "127.0.0.1".to_string(),
        port: 43210,
        base_url: "http://127.0.0.1:43210".to_string(),
        pid: std::process::id(),
        started_at: "2026-11-29T00:00:00Z".to_string(),
        admin_token: Some("tok_test".to_string()),
    };
    write_control_endpoint(&paths.control_endpoint_file, &rec).unwrap();
    let loaded = read_control_endpoint(&paths.control_endpoint_file)
        .unwrap()
        .unwrap();
    assert_eq!(loaded, rec);

    // Verify DATA_DIR_ENV_VAR constant name
    assert_eq!(DATA_DIR_ENV_VAR, "AIBROWSER_DATA_DIR");
}

#[test]
fn native_dpapi_roundtrip_and_zero_plaintext_on_disk() {
    let secret_bytes = b"sk-live-dpapi-super-secret-value-987654321";
    let encrypted = dpapi_protect(secret_bytes).unwrap();
    assert_ne!(encrypted.as_slice(), secret_bytes);
    let decrypted = dpapi_unprotect(&encrypted).unwrap();
    assert_eq!(decrypted, secret_bytes);

    let dir = TempDir::new("dpapi");
    let creds_path = dir.0.join("credentials.enc.json");
    let store = WindowsDpapiCredentialStore::new(&creds_path);
    assert_eq!(store.backend_name(), "windows-native-dpapi");

    let api_key = "anthropic-secret-key-do-not-leak-in-plaintext";
    store.set_secret("ai:anthropic", api_key).unwrap();
    store.set_secret("vpn:socks5:pass", "vpn-pass-xyz").unwrap();

    assert!(store.has_secret("ai:anthropic").unwrap());
    assert_eq!(
        store.get_secret("ai:anthropic").unwrap().as_deref(),
        Some(api_key)
    );
    assert_eq!(
        store.list_keys().unwrap(),
        vec!["ai:anthropic".to_string(), "vpn:socks5:pass".to_string()]
    );

    // Verify credentials.enc.json contains ZERO plaintext!
    let disk_json = fs::read_to_string(&creds_path).unwrap();
    assert!(!disk_json.contains(api_key));
    assert!(!disk_json.contains("vpn-pass-xyz"));
    assert!(disk_json.contains("win-dpapi-native"));

    assert!(store.delete_secret("ai:anthropic").unwrap());
    assert!(!store.has_secret("ai:anthropic").unwrap());
    assert_eq!(store.get_secret("ai:anthropic").unwrap(), None);
}

#[test]
fn win32_process_tree_memory_snapshot_collects_current_process() {
    let snap = collect_current_process_tree_memory().unwrap();
    assert_eq!(snap.root_pid, std::process::id());
    assert!(snap.process_count >= 1);
    assert!(snap.total_working_set_bytes > 0);
    assert!(snap.total_working_set_mb > 0.0);
    assert!(snap.processes.iter().any(|p| p.pid == snap.root_pid));
}

#[tokio::test]
async fn socks5_probe_executes_rfc1928_domain_connect_and_http_get() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let observed_atyp = Arc::new(Mutex::new(None::<u8>));
    let observed_host = Arc::new(Mutex::new(None::<String>));
    let observed_atyp_clone = Arc::clone(&observed_atyp);
    let observed_host_clone = Arc::clone(&observed_host);

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // 1. Greeting
        let mut hdr = [0u8; 2];
        sock.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x05);
        let mut methods = vec![0u8; hdr[1] as usize];
        sock.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&0x02));
        sock.write_all(&[0x05, 0x02]).await.unwrap();

        // 2. Username/password auth
        let mut ver = [0u8; 2];
        sock.read_exact(&mut ver).await.unwrap();
        assert_eq!(ver[0], 0x01);
        let mut user = vec![0u8; ver[1] as usize];
        sock.read_exact(&mut user).await.unwrap();
        let mut plen = [0u8; 1];
        sock.read_exact(&mut plen).await.unwrap();
        let mut pass = vec![0u8; plen[0] as usize];
        sock.read_exact(&mut pass).await.unwrap();
        assert_eq!(user, b"vpnuser");
        assert_eq!(pass, b"vpnpass");
        sock.write_all(&[0x01, 0x00]).await.unwrap();

        // 3. CONNECT request
        let mut req_hdr = [0u8; 4];
        sock.read_exact(&mut req_hdr).await.unwrap();
        assert_eq!(req_hdr[0], 0x05);
        assert_eq!(req_hdr[1], 0x01); // CONNECT
        *observed_atyp_clone.lock().unwrap() = Some(req_hdr[3]);
        assert_eq!(req_hdr[3], 0x03); // ATYP = DOMAINNAME (remote DNS)
        let mut dlen = [0u8; 1];
        sock.read_exact(&mut dlen).await.unwrap();
        let mut domain = vec![0u8; dlen[0] as usize];
        sock.read_exact(&mut domain).await.unwrap();
        *observed_host_clone.lock().unwrap() =
            Some(String::from_utf8_lossy(&domain).into_owned());
        let mut port_buf = [0u8; 2];
        sock.read_exact(&mut port_buf).await.unwrap();

        // Reply success
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();

        // 4. Read HTTP GET and reply JSON with egress IP
        let mut req_buf = vec![0u8; 1024];
        let n = sock.read(&mut req_buf).await.unwrap();
        let req_str = String::from_utf8_lossy(&req_buf[..n]);
        assert!(req_str.starts_with("GET /privacy-test HTTP/1.1"));

        let body = r#"{"egressIp":"203.0.113.42"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let proxy_url = format!("socks5://127.0.0.1:{}", addr.port());
    let res = probe_socks5_tunnel(
        &proxy_url,
        Some("http://privacy.test.local/privacy-test"),
        Some("vpnuser"),
        Some("vpnpass"),
        Duration::from_secs(3),
        true,
    )
    .await;

    assert!(res.ok, "probe failed: {:?}", res.error);
    assert_eq!(res.egress_ip.as_deref(), Some("203.0.113.42"));
    assert_eq!(*observed_atyp.lock().unwrap(), Some(0x03));
    assert_eq!(
        observed_host.lock().unwrap().as_deref(),
        Some("privacy.test.local")
    );
}

#[tokio::test]
async fn http_proxy_probe_verifies_basic_auth_and_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.contains("CONNECT example.com:443 HTTP/1.1"));
        assert!(req.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"));
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
    });

    let proxy_url = format!("http://127.0.0.1:{}", addr.port());
    let res = probe_http_proxy(
        &proxy_url,
        Some("https://example.com/check"),
        Some("user"),
        Some("pass"),
        Duration::from_secs(3),
    )
    .await;
    assert!(res.ok, "HTTP proxy probe failed: {:?}", res.error);
}

#[tokio::test]
async fn https_proxy_probe_rejects_cleartext_server_without_leaking_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_clone = Arc::clone(&captured);

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        captured_clone.lock().unwrap().extend_from_slice(&buf[..n]);
        // Send a cleartext HTTP response instead of TLS ServerHello to force handshake failure.
        let _ = sock
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
    });

    let proxy_url = format!("https://127.0.0.1:{}", addr.port());
    let res = probe_http_proxy(
        &proxy_url,
        Some("https://example.com/check"),
        Some("secret_user"),
        Some("secret_pass"),
        Duration::from_secs(3),
    )
    .await;

    let _ = server_task.await;
    assert!(!res.ok, "HTTPS proxy probe must reject cleartext TCP server");

    let wire_bytes = captured.lock().unwrap().clone();
    let wire_lossy = String::from_utf8_lossy(&wire_bytes);
    assert!(
        !wire_lossy.contains("Proxy-Authorization"),
        "cleartext server received Proxy-Authorization header!"
    );
    assert!(
        !wire_lossy.contains("CONNECT "),
        "cleartext server received plaintext CONNECT request!"
    );
    // TLS ClientHello starts with record type 0x16 (handshake)
    assert_eq!(wire_bytes.first().copied(), Some(0x16));
}

#[tokio::test]
async fn wireguard_boringtun_validation_and_backend_resolution() {
    let vpn_cfg = VpnConfig {
        id: None,
        name: None,
        enabled: true,
        scope: VpnScope::Browser,
        protocol: VpnProtocol::Wireguard,
        host: "127.0.0.1".to_string(),
        port: 51820,
        username: None,
        has_password: None,
        kill_switch: true,
        dns_leak_protection: true,
        webrtc_policy: WebRtcIpHandlingPolicy::DisableNonProxiedUdp,
        bypass_localhost: Some(false),
    };
    assert_eq!(resolve_backend(&vpn_cfg).unwrap(), VpnBackendKind::Wireproxy);

    let priv_key = boringtun::x25519::StaticSecret::random_from_rng(rand::thread_rng());
    let peer_priv = boringtun::x25519::StaticSecret::random_from_rng(rand::thread_rng());
    let peer_pub = boringtun::x25519::PublicKey::from(&peer_priv);

    let wg = WireGuardProfileSecret {
        private_key: STANDARD.encode(priv_key.to_bytes()),
        preshared_key: None,
        endpoint: "127.0.0.1:51820".to_string(),
        peer_public_key: STANDARD.encode(peer_pub.as_bytes()),
        allowed_ips: "0.0.0.0/0, ::/0".to_string(),
        dns_servers: Some(vec!["1.1.1.1".to_string()]),
        address: Some("10.0.0.2/32".to_string()),
        mtu: Some(1420),
        persistent_keepalive: Some(25),
    };

    let validated = validate_wireguard_config_with_boringtun(&wg).unwrap();
    assert_eq!(validated.endpoint, "127.0.0.1:51820");
    assert_eq!(validated.allowed_cidrs, vec!["0.0.0.0/0", "::/0"]);

    let probe = probe_wireguard_tunnel(&wg, None, None, Duration::from_secs(2)).await;
    assert!(probe.ok, "WireGuard probe failed: {:?}", probe.error);

    let mut bad_wg = wg.clone();
    bad_wg.allowed_ips = "not-a-cidr".to_string();
    assert!(validate_wireguard_config_with_boringtun(&bad_wg).is_err());
}

#[test]
fn detects_installed_desktop_ai_clis_on_windows_host() {
    let clis = detect_installed_desktop_clis();
    assert_eq!(clis.len(), 4);

    let claude = clis.iter().find(|c| c.id == "cli_claude").unwrap();
    assert_eq!(claude.provider, AiProviderType::CliClaude);

    let codex = clis.iter().find(|c| c.id == "cli_codex").unwrap();
    assert_eq!(codex.provider, AiProviderType::CliCodex);

    let agy = clis.iter().find(|c| c.id == "cli_antigravity").unwrap();
    assert_eq!(agy.provider, AiProviderType::CliAntigravity);

    let gemini = clis.iter().find(|c| c.id == "cli_gemini").unwrap();
    assert_eq!(gemini.provider, AiProviderType::CliGemini);
    assert_eq!(gemini.default_model, "gemini-3.8-flash-high");

    assert_eq!(agy.default_model, "gemini-4-hydrogen-high");
    assert!(!claude.default_model.is_empty());
    assert!(!codex.default_model.is_empty());

    // Host CLIs are optional on clean CI runners, but when detected their binary path must exist.
    for cli in &clis {
        if cli.available {
            let bin = cli
                .binary_path
                .as_deref()
                .expect("available CLI must report binary_path");
            assert!(
                std::path::Path::new(bin).is_file(),
                "detected CLI binary should exist on disk: {}",
                bin
            );
        } else {
            assert!(
                cli.binary_path.is_none(),
                "unavailable CLI {} should not report a binary_path",
                cli.id
            );
        }
    }
}

#[test]
fn format_reset_countdown_handles_ready_days_hours_and_minutes() {
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    assert_eq!(
        format_reset_countdown(now - chrono::Duration::seconds(10), now),
        "Reset ready"
    );
    assert_eq!(format_reset_countdown(now, now), "Reset ready");
    assert_eq!(
        format_reset_countdown(
            now + chrono::Duration::days(5) + chrono::Duration::hours(23),
            now
        ),
        "Resets in 5d 23h"
    );
    assert_eq!(
        format_reset_countdown(
            now + chrono::Duration::hours(4) + chrono::Duration::minutes(12),
            now
        ),
        "Resets in 4h 12m"
    );
    assert_eq!(
        format_reset_countdown(now + chrono::Duration::minutes(18), now),
        "Resets in 18m"
    );
}

#[test]
fn discover_codex_and_claude_models_reads_only_non_secret_fields() {
    let dir = TempDir::new("cli_models");

    let codex_cache = dir.0.join("models_cache.json");
    fs::write(
        &codex_cache,
        r#"{
            "models": [
                { "slug": "gpt-6.2-astra", "display_name": "GPT-6.2-Astra", "visibility": "list" },
                { "slug": "hidden-internal", "display_name": "Hidden", "visibility": "hide" },
                { "slug": "gpt-6.2-sol", "display_name": "GPT-6.2-Sol", "visibility": "list" }
            ]
        }"#,
    )
    .unwrap();
    let codex_models = discover_codex_models_from_cache_path(&codex_cache);
    assert_eq!(codex_models.len(), 2);
    assert_eq!(codex_models[0].id, "gpt-6.2-astra");
    assert_eq!(codex_models[0].label, "GPT-6.2-Astra");
    assert_eq!(codex_models[1].id, "gpt-6.2-sol");

    let claude_settings = dir.0.join("settings.json");
    fs::write(
        &claude_settings,
        r#"{
            "model": "claude-sonnet-5-5",
            "env": {
                "ANTHROPIC_AUTH_TOKEN": "sk-ant-secret-must-never-appear",
                "ANTHROPIC_BASE_URL": "https://secret.example",
                "ANTHROPIC_DEFAULT_OPUS_MODEL": "claude-opus-4-6",
                "ANTHROPIC_DEFAULT_HAIKU_MODEL": "claude-haiku-4-5"
            }
        }"#,
    )
    .unwrap();
    let claude_models = discover_claude_models_from_settings_path(&claude_settings);
    assert_eq!(claude_models.len(), 3);
    assert_eq!(claude_models[0].id, "claude-sonnet-5-5");
    assert_eq!(claude_models[1].id, "claude-opus-4-6");
    assert_eq!(claude_models[2].id, "claude-haiku-4-5");
    let serialized = serde_json::to_string(&claude_models).unwrap();
    assert!(!serialized.contains("sk-ant-secret"));
    assert!(!serialized.contains("secret.example"));
}

#[test]
fn parse_codex_session_quota_and_claude_local_usage_snapshots() {
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let future_5h = (now + chrono::Duration::hours(3) + chrono::Duration::minutes(15)).timestamp();
    let future_wk = (now + chrono::Duration::days(4) + chrono::Duration::hours(2)).timestamp();
    let past_ts = (now - chrono::Duration::minutes(5)).timestamp();

    let codex_lines = [
        r#"{"type":"session_meta","payload":{"id":"s1"}}"#,
        &format!(
            r#"{{"type":"event_msg","payload":{{"type":"token_count","info":{{"total_token_usage":{{"total_tokens":42000}}}},"rate_limits":{{"plan_type":"pro","primary":{{"used_percent":25.0,"window_minutes":300,"resets_at":{}}},"secondary":{{"used_percent":10.0,"window_minutes":10080,"resets_at":{}}}}}}}}}"#,
            future_5h, future_wk
        ),
    ];

    let codex_card = parse_codex_session_quota_from_lines(codex_lines, now).unwrap();
    assert_eq!(codex_card.provider_id, "cli_codex");
    assert_eq!(codex_card.plan_type.as_deref(), Some("pro"));
    assert_eq!(codex_card.measured_tokens_total, Some(42_000));
    assert_eq!(codex_card.windows.len(), 2);
    // Weekly limit comes first, 5h limit second
    assert_eq!(codex_card.windows[0].label, "Weekly limit");
    assert_eq!(codex_card.windows[0].remaining_percent, Some(90.0));
    assert_eq!(
        codex_card.windows[0].reset_text.as_deref(),
        Some("Resets in 4d 2h")
    );
    assert_eq!(codex_card.windows[1].label, "5h limit");
    assert_eq!(codex_card.windows[1].remaining_percent, Some(75.0));
    assert_eq!(
        codex_card.windows[1].reset_text.as_deref(),
        Some("Resets in 3h 15m")
    );

    // Expired reset timestamp becomes 100% remaining / "Reset ready"
    let expired_line = format!(
        r#"{{"payload":{{"type":"token_count","rate_limits":{{"primary":{{"used_percent":80.0,"window_minutes":300,"resets_at":{}}}}}}}}}"#,
        past_ts
    );
    let expired_card = parse_codex_session_quota_from_lines([expired_line.as_str()], now).unwrap();
    assert_eq!(expired_card.windows[0].remaining_percent, Some(100.0));
    assert_eq!(expired_card.windows[0].used_percent, Some(0.0));
    assert_eq!(
        expired_card.windows[0].reset_text.as_deref(),
        Some("Reset ready")
    );

    // Claude JSONL local usage parser
    let ts_recent = (now - chrono::Duration::hours(2)).to_rfc3339();
    let ts_3d = (now - chrono::Duration::days(3)).to_rfc3339();
    let ts_old = (now - chrono::Duration::days(10)).to_rfc3339();
    let claude_jsonl = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({
            "timestamp": ts_recent,
            "message": {
                "content": "secret user prompt ignored",
                "usage": { "input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 20 }
            }
        }),
        serde_json::json!({
            "timestamp": ts_3d,
            "message": {
                "usage": { "input_tokens": 300, "output_tokens": 100, "cache_creation_input_tokens": 50 }
            }
        }),
        serde_json::json!({
            "timestamp": ts_old,
            "usage": { "input_tokens": 1000, "output_tokens": 0 }
        }),
    );

    let claude_card = parse_claude_jsonl_usage_from_str(&claude_jsonl, now).unwrap();
    assert_eq!(claude_card.provider_id, "cli_claude");
    assert_eq!(claude_card.measured_tokens_5h, Some(170));
    assert_eq!(claude_card.measured_tokens_7d, Some(620));
    assert_eq!(claude_card.measured_requests_7d, Some(2));
    assert_eq!(claude_card.measured_tokens_total, Some(1620));
}
