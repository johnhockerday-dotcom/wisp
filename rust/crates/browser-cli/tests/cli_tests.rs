use axum::{
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use browser_core::{
    AdblockStatus, ControlResponse, PageScreenshotResponse, Profile, VpnScope, VpnState,
    VpnStatus, WebRtcIpHandlingPolicy,
};
use browser_platform::{write_control_endpoint, ControlEndpointRecord, PlatformPaths};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::process::Command;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{}-{}", prefix, Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ai-browser-cli"))
}

async fn spawn_cli_mock_server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));

    let app = Router::new()
        .route(
            "/health",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "data": {
                        "status": "ok",
                        "version": "0.1.0",
                        "headless": true,
                        "pid": 1,
                        "uptimeSeconds": 1
                    }
                }))
            }),
        )
        .route(
            "/profiles",
            get(|State(s): State<Arc<Mutex<Vec<String>>>>, headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                s.lock().unwrap().push(format!("profiles.list auth={}", auth));
                if auth != "Bearer cli_admin_tok" && auth != "Bearer agtok_cli" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "ok": false,
                            "error": { "code": "UNAUTHORIZED", "message": "Bad token" }
                        })),
                    );
                }
                let p = Profile {
                    id: "prof_personal".to_string(),
                    name: "Personal".to_string(),
                    partition: "persist:profile-prof_personal".to_string(),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                    is_active: Some(true),
                    vpn_config_id: None,
                    data_saver_enabled: Some(false),
                    adblock_enabled: Some(true),
                    user_agent: None,
                };
                (
                    StatusCode::OK,
                    Json(serde_json::to_value(ControlResponse::ok(vec![p])).unwrap()),
                )
            })
            .post(|State(s): State<Arc<Mutex<Vec<String>>>>, Json(body): Json<Value>| async move {
                s.lock()
                    .unwrap()
                    .push(format!("profiles.create name={}", body["name"]));
                (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "data": {
                            "id": "prof_work",
                            "name": body["name"],
                            "partition": "persist:profile-prof_work",
                            "createdAt": "2026-01-01T00:00:00Z",
                            "updatedAt": "2026-01-01T00:00:00Z"
                        }
                    })),
                )
            }),
        )
        .route(
            "/page/click",
            post(|State(s): State<Arc<Mutex<Vec<String>>>>, Json(body): Json<Value>| async move {
                s.lock().unwrap().push(format!(
                    "click role={} name={}",
                    body["role"], body["name"]
                ));
                if body["profileId"].as_str().unwrap_or("").is_empty() {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": { "code": "PROFILE_REQUIRED", "message": "profileId required" }
                        })),
                    );
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "data": {
                            "tabId": "tab_1",
                            "clicked": { "selector": "button", "text": "Sign In", "tag": "button" },
                            "url": "http://127.0.0.1/dashboard"
                        }
                    })),
                )
            }),
        )
        .route(
            "/page/screenshot",
            post(|| async {
                let png_bytes = b"\x89PNG\r\n\x1a\nmockpng";
                let resp = PageScreenshotResponse {
                    tab_id: "tab_1".to_string(),
                    mime_type: "image/png".to_string(),
                    base64: BASE64.encode(png_bytes),
                    width: 640,
                    height: 480,
                };
                Json(serde_json::to_value(ControlResponse::ok(resp)).unwrap())
            }),
        )
        .route(
            "/agents",
            post(|State(s): State<Arc<Mutex<Vec<String>>>>, Json(body): Json<Value>| async move {
                s.lock()
                    .unwrap()
                    .push(format!("agent.create name={}", body["name"]));
                (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "data": {
                            "agent": {
                                "id": "agent_1",
                                "name": body["name"],
                                "allowedProfileIds": body["allowedProfileIds"],
                                "allowedActions": body["allowedActions"],
                                "requiresApprovalFor": body["requiresApprovalFor"].as_array().cloned().unwrap_or_default(),
                                "createdAt": "2026-01-01T00:00:00Z"
                            },
                            "token": "agtok_created"
                        }
                    })),
                )
            }),
        )
        .route(
            "/approvals/{id}/resolve",
            post(|AxumPath(id): AxumPath<String>, Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": id,
                        "agentId": "agent_1",
                        "profileId": "prof_personal",
                        "actionCategory": "send_message",
                        "riskLevel": "high",
                        "summary": "Send",
                        "status": if body["decision"] == "approved" { "approved" } else { "denied" },
                        "createdAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/vpn/killswitch",
            post(|Json(body): Json<Value>| async move {
                let state = VpnState {
                    status: VpnStatus::Off,
                    scope: VpnScope::Browser,
                    kill_switch: body["enabled"].as_bool().unwrap_or(false),
                    dns_leak_protection: true,
                    webrtc_policy: WebRtcIpHandlingPolicy::DisableNonProxiedUdp,
                    connected_since: None,
                    last_check_at: None,
                    last_error: None,
                    active_endpoint: None,
                    egress_ip: None,
                    config: None,
                };
                Json(serde_json::to_value(ControlResponse::ok(state)).unwrap())
            }),
        )
        .route(
            "/adblock/update",
            post(|| async {
                let status = AdblockStatus {
                    enabled: true,
                    engine_ready: true,
                    filter_lists: vec!["easylist".to_string()],
                    rules_count: 150,
                    blocked_requests: 0,
                    cosmetic_injections: 0,
                    allowlisted_hosts: vec![],
                };
                Json(serde_json::to_value(ControlResponse::ok(status)).unwrap())
            }),
        )
        .route(
            "/ai/clis/detect",
            post(|| async {
                Json(json!({
                    "ok": true,
                    "data": [
                        {
                            "id": "cli_claude",
                            "name": "Claude Code CLI",
                            "provider": "cli_claude",
                            "binaryPath": "C:\\bin\\claude.exe",
                            "available": true,
                            "authHint": "claude login",
                            "defaultModel": "claude-sonnet-5-5"
                        }
                    ]
                }))
            }),
        )
        .route(
            "/ai/connect",
            post(|| async {
                Json(json!({
                    "ok": true,
                    "data": [
                        {
                            "id": "cli_codex",
                            "name": "OpenAI Codex CLI",
                            "provider": "cli_codex",
                            "endpoint": "",
                            "model": "gpt-6.2-astra",
                            "isLocal": false,
                            "hasApiKey": false,
                            "enabled": true,
                            "connectionStatus": "connected",
                            "availableModels": [{ "id": "gpt-6.2-astra", "label": "GPT-6.2 Astra" }]
                        }
                    ]
                }))
            }),
        )
        .route(
            "/bots",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": body["id"].as_str().unwrap_or("bot_1"),
                        "name": body["name"],
                        "role": body["role"],
                        "description": "",
                        "systemPrompt": body["systemPrompt"],
                        "providerId": body["providerId"],
                        "profileId": body["profileId"],
                        "allowedActions": ["low_risk"],
                        "requiresApprovalFor": [],
                        "maxSteps": 5,
                        "enabled": true,
                        "personalityId": body["personalityId"],
                        "skillIds": body["skillIds"].as_array().cloned().unwrap_or_default(),
                        "toolIds": body["toolIds"].as_array().cloned().unwrap_or_default(),
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/skills",
            get(|| async { Json(json!({ "ok": true, "data": [] })) })
                .post(|Json(body): Json<Value>| async move {
                    Json(json!({
                        "ok": true,
                        "data": {
                            "id": body["id"].as_str().unwrap_or("skill_1"),
                            "name": body["name"],
                            "description": body["description"],
                            "instructions": body["instructions"],
                            "recommendedTools": body["recommendedTools"].as_array().cloned().unwrap_or_default(),
                            "tags": body["tags"].as_array().cloned().unwrap_or_default(),
                            "builtIn": false,
                            "createdAt": "2026-01-01T00:00:00Z",
                            "updatedAt": "2026-01-01T00:00:00Z"
                        }
                    }))
                }),
        )
        .route(
            "/personalities",
            get(|| async { Json(json!({ "ok": true, "data": [] })) })
                .post(|Json(body): Json<Value>| async move {
                    Json(json!({
                        "ok": true,
                        "data": {
                            "id": body["id"].as_str().unwrap_or("persona_1"),
                            "name": body["name"],
                            "tone": body["tone"],
                            "communicationStyle": body["communicationStyle"],
                            "decisionStyle": body["decisionStyle"],
                            "traits": body["traits"].as_array().cloned().unwrap_or_default(),
                            "systemPromptFragment": body["systemPromptFragment"],
                            "builtIn": false,
                            "createdAt": "2026-01-01T00:00:00Z",
                            "updatedAt": "2026-01-01T00:00:00Z"
                        }
                    }))
                }),
        )
        .route(
            "/tools",
            get(|| async { Json(json!({ "ok": true, "data": [] })) })
                .post(|Json(body): Json<Value>| async move {
                    Json(json!({
                        "ok": true,
                        "data": {
                            "id": body["id"].as_str().unwrap_or("tool_1"),
                            "name": body["name"],
                            "description": body["description"],
                            "kind": body["kind"],
                            "actionCategory": body["actionCategory"],
                            "requiresApproval": body["requiresApproval"].as_bool().unwrap_or(false),
                            "config": body["config"].clone(),
                            "builtIn": false,
                            "enabled": true,
                            "createdAt": "2026-01-01T00:00:00Z",
                            "updatedAt": "2026-01-01T00:00:00Z"
                        }
                    }))
                }),
        )
        .route(
            "/settings",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "data": { "themeId": "ignis_fatuus", "colorMode": "dark", "density": "comfortable" }
                }))
            })
            .post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "themeId": body["themeId"].as_str().unwrap_or("ignis_fatuus"),
                        "colorMode": body["colorMode"].as_str().unwrap_or("dark"),
                        "density": body["density"].as_str().unwrap_or("comfortable"),
                        "aiAssistedSearch": body["aiAssistedSearch"].as_bool().unwrap_or(false)
                    }
                }))
            }),
        )
        .route(
            "/ai/usage",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "data": {
                        "totalRequests": 4,
                        "totalTokens": 900,
                        "totalEstimatedCostUsd": 0.0,
                        "avgLatencyMs": 55,
                        "models": [],
                        "daily": [],
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/passwords/generate",
            post(|| async {
                Json(json!({
                    "ok": true,
                    "data": {
                        "password": "alpha-bravo-charlie-delta-42",
                        "entropyBits": 56.0,
                        "strength": "good"
                    }
                }))
            }),
        )
        .route(
            "/passwords/export",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "format": body["format"],
                        "filename": "passwords.csv",
                        "count": 1,
                        "content": "name,url,username,password,note\nSite,http://127.0.0.1,u,p,\n",
                        "encrypted": false,
                        "securityNotice": "Handle carefully"
                    }
                }))
            }),
        )
        .route(
            "/personalities/{id}/reset",
            post(|AxumPath(id): AxumPath<String>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": id,
                        "name": "Concise Analyst",
                        "tone": "direct",
                        "communicationStyle": "bullets",
                        "decisionStyle": "evidence_first",
                        "traits": [],
                        "systemPromptFragment": "Reset",
                        "builtIn": true,
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/ai/export-skill",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "skillName": body["skillName"].as_str().unwrap_or("wisp-browser"),
                        "target": body["target"],
                        "primaryFilename": "SKILL.md",
                        "skillMarkdown": "# Wisp Skill",
                        "mcpConfigSnippet": "{}",
                        "recommendedInstallDir": "~/.agents/skills/wisp-browser",
                        "files": [{ "relativePath": "SKILL.md", "content": "# Wisp Skill", "mimeType": "text/markdown" }],
                        "toolCount": 36,
                        "securityNotice": "No secrets included",
                        "generatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/ai/export-skill/write",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "outputDir": body["outputDir"],
                        "target": body["target"],
                        "skillName": body["skillName"].as_str().unwrap_or("wisp-browser"),
                        "writtenFiles": ["SKILL.md"],
                        "installHint": "Installed"
                    }
                }))
            }),
        )
        .route(
            "/schedules",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": "sched_1",
                        "name": body["name"],
                        "enabled": true,
                        "targetKind": body["targetKind"],
                        "targetId": body["targetId"],
                        "prompt": body["prompt"],
                        "schedule": body["schedule"],
                        "runCount": 0,
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/schedules/{id}/toggle",
            post(|AxumPath(id): AxumPath<String>, Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": id,
                        "name": "Check",
                        "enabled": body["enabled"],
                        "targetKind": "bot",
                        "targetId": "bot_1",
                        "prompt": "go",
                        "schedule": { "kind": "interval", "intervalSeconds": 60 },
                        "runCount": 0,
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/swarms",
            post(|Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": "swarm_1",
                        "name": body["name"],
                        "description": "",
                        "mode": body["mode"],
                        "workerBotIds": body["workerBotIds"],
                        "maxRounds": 2,
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/bots/reports",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "data": [{
                        "id": "rep_1",
                        "botId": "bot_worker",
                        "botName": "Worker Bot",
                        "reportsToBotId": "bot_master",
                        "runId": "run_1",
                        "status": "completed",
                        "summary": "Verified pricing page",
                        "timestamp": "2026-01-01T00:00:00Z"
                    }]
                }))
            }),
        )
        .route(
            "/mcp/servers",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "data": [{
                        "id": "mcp_1",
                        "name": "filesystem",
                        "transport": "stdio",
                        "command": "npx",
                        "args": ["-y"],
                        "enabled": true,
                        "requiresApproval": false,
                        "discoveredTools": [],
                        "status": "configured",
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }]
                }))
            })
            .post(|Json(body): Json<Value>| async move {
                let env_keys: Vec<String> = body["env"]
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                let header_keys: Vec<String> = body["headers"]
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                let has_auth_secrets = !env_keys.is_empty() || !header_keys.is_empty();
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": body["id"].as_str().unwrap_or("mcp_1"),
                        "name": body["name"],
                        "transport": body["transport"],
                        "command": body["command"],
                        "args": body["args"].as_array().cloned().unwrap_or_default(),
                        "url": body["url"],
                        "enabled": body["enabled"].as_bool().unwrap_or(true),
                        "requiresApproval": body["requiresApproval"].as_bool().unwrap_or(false),
                        "discoveredTools": [],
                        "status": "configured",
                        "envKeys": env_keys,
                        "headerKeys": header_keys,
                        "hasAuthSecrets": has_auth_secrets,
                        "createdAt": "2026-01-01T00:00:00Z",
                        "updatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        )
        .route(
            "/mcp/servers/{id}",
            axum::routing::delete(|axum::extract::Path(id): axum::extract::Path<String>| async move {
                Json(json!({ "ok": true, "data": { "deleted": id } }))
            }),
        )
        .route(
            "/mcp/servers/{id}/sync",
            post(|axum::extract::Path(id): axum::extract::Path<String>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "server": {
                            "id": id,
                            "name": "filesystem",
                            "transport": "stdio",
                            "command": "npx",
                            "args": ["-y"],
                            "enabled": true,
                            "requiresApproval": false,
                            "discoveredTools": [{ "name": "read_file", "description": "Read a file" }],
                            "status": "synced",
                            "createdAt": "2026-01-01T00:00:00Z",
                            "updatedAt": "2026-01-01T00:00:00Z"
                        },
                        "syncedTools": []
                    }
                }))
            }),
        )
        .with_state(seen.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, seen)
}

#[tokio::test]
async fn cli_binary_executes_subcommands_outputs_json_and_sets_exit_codes() {
    let dir = TempDirGuard::new("cli-bin-test");
    let (port, seen) = spawn_cli_mock_server().await;

    let paths = PlatformPaths::resolve(Some(&dir.0));
    write_control_endpoint(
        &paths.control_endpoint_file,
        &ControlEndpointRecord {
            host: "127.0.0.1".to_string(),
            port,
            base_url: format!("http://127.0.0.1:{}", port),
            pid: 99,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            admin_token: Some("cli_admin_tok".to_string()),
        },
    )
    .unwrap();

    // 1. profiles list using local adminToken fallback
    let out = Command::new(cli_bin())
        .args(["profiles", "list", "--data-dir"])
        .arg(&dir.0)
        .arg("--json")
        .env_remove("AIBROWSER_TOKEN")
        .env_remove("AIBROWSER_PORT")
        .output()
        .await
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"][0]["id"], "prof_personal");

    // 2. explicit wrong --token MUST fail with UNAUTHORIZED (exit 1), NOT fall back to adminToken
    let bad = Command::new(cli_bin())
        .args(["profiles", "list", "--token", "wrong_token", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    let bad_json: Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["error"]["code"], "UNAUTHORIZED");

    // 3. click with role + name + --port after subcommand
    let click_out = Command::new(cli_bin())
        .args([
            "click",
            "--profile",
            "prof_personal",
            "--role",
            "button",
            "--name",
            "Sign In",
            "--port",
            &port.to_string(),
            "--token",
            "agtok_cli",
        ])
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(click_out.status.success());
    let click_json: Value = serde_json::from_slice(&click_out.stdout).unwrap();
    assert_eq!(click_json["ok"], true);

    // 4. screenshot --out writes PNG file cleanly
    let shot_path = dir.0.join("shots").join("test.png");
    let shot_out = Command::new(cli_bin())
        .args(["screenshot", "--profile", "prof_personal", "--out"])
        .arg(&shot_path)
        .arg("--data-dir")
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(shot_out.status.success());
    let shot_json: Value = serde_json::from_slice(&shot_out.stdout).unwrap();
    assert_eq!(shot_json["ok"], true);
    assert!(shot_path.exists());
    assert_eq!(&std::fs::read(&shot_path).unwrap()[..4], b"\x89PNG");

    // 5. agent create with invalid action returns INVALID_REQUEST and exits 1
    let bad_agent = Command::new(cli_bin())
        .args([
            "agent",
            "create",
            "--name",
            "bot",
            "--profiles",
            "prof_personal",
            "--actions",
            "bogus_action",
            "--data-dir",
            dir.0.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(bad_agent.status.code(), Some(1));
    let bad_agent_json: Value = serde_json::from_slice(&bad_agent.stdout).unwrap();
    assert_eq!(bad_agent_json["error"]["code"], "INVALID_REQUEST");

    // 6. vpn killswitch on and adblock update
    let ks_out = Command::new(cli_bin())
        .args(["vpn", "killswitch", "on", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(ks_out.status.success());
    let ks_json: Value = serde_json::from_slice(&ks_out.stdout).unwrap();
    assert_eq!(ks_json["data"]["killSwitch"], true);

    let ab_out = Command::new(cli_bin())
        .args(["adblock", "update", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(ab_out.status.success());
    let ab_json: Value = serde_json::from_slice(&ab_out.stdout).unwrap();
    assert_eq!(ab_json["data"]["rulesCount"], 150);

    // 7. Wave U2: ai detect-clis, bot create, schedule create/toggle, swarm create
    let cli_detect_out = Command::new(cli_bin())
        .args(["ai", "detect-clis", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(cli_detect_out.status.success());
    let cli_detect_json: Value = serde_json::from_slice(&cli_detect_out.stdout).unwrap();
    assert_eq!(cli_detect_json["data"][0]["id"], "cli_claude");

    let ai_connect_out = Command::new(cli_bin())
        .args(["ai", "connect", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(ai_connect_out.status.success());
    let ai_connect_json: Value = serde_json::from_slice(&ai_connect_out.stdout).unwrap();
    assert_eq!(ai_connect_json["data"][0]["id"], "cli_codex");
    assert_eq!(ai_connect_json["data"][0]["connectionStatus"], "connected");

    let bot_out = Command::new(cli_bin())
        .args([
            "bot",
            "create",
            "--name",
            "Scout",
            "--provider",
            "cli_claude",
            "--profile",
            "prof_personal",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(bot_out.status.success());
    let bot_json: Value = serde_json::from_slice(&bot_out.stdout).unwrap();
    assert_eq!(bot_json["data"]["id"], "bot_1");

    let sched_out = Command::new(cli_bin())
        .args([
            "schedule",
            "create",
            "--name",
            "Tick",
            "--target-kind",
            "bot",
            "--target-id",
            "bot_1",
            "--prompt",
            "go",
            "--cron",
            "*/5 * * * *",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(sched_out.status.success());
    let sched_json: Value = serde_json::from_slice(&sched_out.stdout).unwrap();
    assert_eq!(sched_json["data"]["schedule"]["kind"], "cron");

    let tog_out = Command::new(cli_bin())
        .args([
            "schedule",
            "toggle",
            "--id",
            "sched_1",
            "--enabled",
            "false",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(tog_out.status.success());
    let tog_json: Value = serde_json::from_slice(&tog_out.stdout).unwrap();
    assert_eq!(tog_json["data"]["enabled"], false);

    let swarm_out = Command::new(cli_bin())
        .args([
            "swarm",
            "create",
            "--name",
            "Crew",
            "--mode",
            "parallel_fanout",
            "--workers",
            "bot_1,bot_2",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(swarm_out.status.success());
    let swarm_json: Value = serde_json::from_slice(&swarm_out.stdout).unwrap();
    assert_eq!(swarm_json["data"]["id"], "swarm_1");

    // 8. Wave S2: skill, personality, tool, and bot create with --personality/--skills/--tools
    let skill_out = Command::new(cli_bin())
        .args([
            "skill",
            "create",
            "--id",
            "skill_custom",
            "--name",
            "Audit",
            "--description",
            "Inspect page",
            "--instructions",
            "Verify DOM",
            "--tags",
            "audit,sec",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(skill_out.status.success());
    let skill_json: Value = serde_json::from_slice(&skill_out.stdout).unwrap();
    assert_eq!(skill_json["data"]["id"], "skill_custom");

    let persona_out = Command::new(cli_bin())
        .args([
            "personality",
            "create",
            "--id",
            "persona_custom",
            "--name",
            "Brief",
            "--tone",
            "direct",
            "--style",
            "bullets",
            "--decision-style",
            "cautious",
            "--fragment",
            "Be brief.",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(persona_out.status.success());
    let persona_json: Value = serde_json::from_slice(&persona_out.stdout).unwrap();
    assert_eq!(persona_json["data"]["id"], "persona_custom");

    let tool_out = Command::new(cli_bin())
        .args([
            "tool",
            "create",
            "--id",
            "tool_hook",
            "--name",
            "Webhook",
            "--kind",
            "http_webhook",
            "--description",
            "Notify",
            "--action-category",
            "send_message",
            "--requires-approval",
            "--config-json",
            r#"{"url":"http://127.0.0.1/hook"}"#,
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(tool_out.status.success());
    let tool_json: Value = serde_json::from_slice(&tool_out.stdout).unwrap();
    assert_eq!(tool_json["data"]["id"], "tool_hook");
    assert_eq!(tool_json["data"]["requiresApproval"], true);

    let bot_s2_out = Command::new(cli_bin())
        .args([
            "bot",
            "create",
            "--id",
            "bot_s2",
            "--name",
            "Composed",
            "--provider",
            "local_demo",
            "--profile",
            "prof_personal",
            "--personality",
            "persona_custom",
            "--skills",
            "skill_custom",
            "--tools",
            "tool_hook",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(bot_s2_out.status.success());
    let bot_s2_json: Value = serde_json::from_slice(&bot_s2_out.stdout).unwrap();
    assert_eq!(bot_s2_json["data"]["personalityId"], "persona_custom");
    assert_eq!(bot_s2_json["data"]["skillIds"][0], "skill_custom");
    assert_eq!(bot_s2_json["data"]["toolIds"][0], "tool_hook");

    // 9. Wave P2 / T2: settings, ai usage, password generate/export --out, personality reset
    let set_out = Command::new(cli_bin())
        .args([
            "settings",
            "set",
            "--theme",
            "peat_ember",
            "--color-mode",
            "light",
            "--density",
            "compact",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(set_out.status.success());
    let set_json: Value = serde_json::from_slice(&set_out.stdout).unwrap();
    assert_eq!(set_json["data"]["themeId"], "peat_ember");
    assert_eq!(set_json["data"]["colorMode"], "light");

    let usage_out = Command::new(cli_bin())
        .args(["ai", "usage", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(usage_out.status.success());
    let usage_json: Value = serde_json::from_slice(&usage_out.stdout).unwrap();
    assert_eq!(usage_json["data"]["totalRequests"], 4);

    let gen_out = Command::new(cli_bin())
        .args([
            "password",
            "generate",
            "--mode",
            "passphrase",
            "--word-count",
            "4",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(gen_out.status.success());
    let gen_json: Value = serde_json::from_slice(&gen_out.stdout).unwrap();
    assert_eq!(gen_json["data"]["strength"], "good");

    let exp_path = dir.0.join("vault").join("export.csv");
    let exp_out = Command::new(cli_bin())
        .args(["password", "export", "--format", "csv", "--out"])
        .arg(&exp_path)
        .arg("--data-dir")
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(exp_out.status.success());
    assert!(exp_path.exists());

    let preset_reset_out = Command::new(cli_bin())
        .args([
            "personality",
            "reset",
            "--id",
            "pers_concise_analyst",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(preset_reset_out.status.success());
    let preset_reset_json: Value = serde_json::from_slice(&preset_reset_out.stdout).unwrap();
    assert_eq!(preset_reset_json["data"]["builtIn"], true);

    // 10. Wave E2: ai export-skill (preview and write-to-dir)
    let export_out = Command::new(cli_bin())
        .args([
            "ai",
            "export-skill",
            "--target",
            "antigravity",
            "--name",
            "wisp-agy",
            "--json",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(export_out.status.success());
    let export_json: Value = serde_json::from_slice(&export_out.stdout).unwrap();
    assert_eq!(export_json["data"]["target"], "antigravity");
    assert_eq!(export_json["data"]["toolCount"], 36);

    let write_out = Command::new(cli_bin())
        .args([
            "ai",
            "export-skill",
            "--target",
            "claude-code",
            "--out-dir",
            dir.0.join("skill-out").to_str().unwrap(),
            "--no-overwrite",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(write_out.status.success());
    let write_json: Value = serde_json::from_slice(&write_out.stdout).unwrap();
    assert_eq!(write_json["data"]["target"], "claude_code");
    assert_eq!(write_json["data"]["writtenFiles"][0], "SKILL.md");

    // 11. Wave O2: settings --ai-assisted-search, bot reports, mcp-servers
    let settings_o2_out = Command::new(cli_bin())
        .args([
            "settings",
            "set",
            "--ai-assisted-search",
            "true",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(settings_o2_out.status.success());
    let settings_o2_json: Value = serde_json::from_slice(&settings_o2_out.stdout).unwrap();
    assert_eq!(settings_o2_json["data"]["aiAssistedSearch"], true);

    let reports_out = Command::new(cli_bin())
        .args(["bot", "reports", "--limit", "5", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(reports_out.status.success());
    let reports_json: Value = serde_json::from_slice(&reports_out.stdout).unwrap();
    assert_eq!(reports_json["data"][0]["id"], "rep_1");

    let mcp_add_out = Command::new(cli_bin())
        .args([
            "mcp-servers",
            "add",
            "--name",
            "filesystem",
            "--transport",
            "stdio",
            "--command",
            "npx",
            "--args",
            "-y,@modelcontextprotocol/server-filesystem",
            "--requires-approval",
            "true",
            "--env-json",
            "{\"MCP_TOKEN\":\"secret_val\"}",
            "--headers-json",
            "{\"Authorization\":\"Bearer secret_hdr\"}",
            "--data-dir",
        ])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(mcp_add_out.status.success());
    let mcp_add_json: Value = serde_json::from_slice(&mcp_add_out.stdout).unwrap();
    assert_eq!(mcp_add_json["data"]["requiresApproval"], true);
    assert_eq!(mcp_add_json["data"]["hasAuthSecrets"], true);
    assert_eq!(mcp_add_json["data"]["envKeys"][0], "MCP_TOKEN");
    assert_eq!(mcp_add_json["data"]["headerKeys"][0], "Authorization");

    let mcp_list_out = Command::new(cli_bin())
        .args(["mcp-servers", "list", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(mcp_list_out.status.success());
    let mcp_list_json: Value = serde_json::from_slice(&mcp_list_out.stdout).unwrap();
    assert_eq!(mcp_list_json["data"][0]["id"], "mcp_1");

    let mcp_sync_out = Command::new(cli_bin())
        .args(["mcp-servers", "sync", "--id", "mcp_1", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(mcp_sync_out.status.success());
    let mcp_sync_json: Value = serde_json::from_slice(&mcp_sync_out.stdout).unwrap();
    assert_eq!(mcp_sync_json["data"]["server"]["status"], "synced");

    let mcp_del_out = Command::new(cli_bin())
        .args(["mcp-servers", "delete", "--id", "mcp_1", "--data-dir"])
        .arg(&dir.0)
        .env_remove("AIBROWSER_TOKEN")
        .output()
        .await
        .unwrap();
    assert!(mcp_del_out.status.success());
    let mcp_del_json: Value = serde_json::from_slice(&mcp_del_out.stdout).unwrap();
    assert_eq!(mcp_del_json["data"]["deleted"], "mcp_1");

    let calls = seen.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| c.contains("button") && c.contains("Sign In")),
        "calls were: {:?}",
        calls
    );
}
