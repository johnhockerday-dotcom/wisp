use axum::{
    extract::Path as AxumPath,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use browser_core::{ControlResponse, PageScreenshotResponse, Profile};
use browser_platform::{write_control_endpoint, ControlEndpointRecord, PlatformPaths};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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

fn mcp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ai-browser-mcp"))
}

async fn spawn_mcp_mock_server() -> u16 {
    let app = Router::new()
        .route(
            "/profiles",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer agtok_mcp_secret" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "ok": false,
                            "error": { "code": "UNAUTHORIZED", "message": "Invalid or missing agent token" }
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
            }),
        )
        .route(
            "/page/screenshot",
            post(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer agtok_mcp_secret" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "ok": false,
                            "error": { "code": "UNAUTHORIZED", "message": "Unauthorized" }
                        })),
                    );
                }
                let png = b"\x89PNG\r\n\x1a\nmcp";
                let resp = PageScreenshotResponse {
                    tab_id: "tab_1".to_string(),
                    mime_type: "image/png".to_string(),
                    base64: BASE64.encode(png),
                    width: 800,
                    height: 600,
                };
                (
                    StatusCode::OK,
                    Json(serde_json::to_value(ControlResponse::ok(resp)).unwrap()),
                )
            }),
        )
        .route(
            "/ai/clis/detect",
            post(|| async {
                Json(json!({
                    "ok": true,
                    "data": [{
                        "id": "cli_claude",
                        "name": "Claude Code CLI",
                        "provider": "cli_claude",
                        "binaryPath": "C:\\bin\\claude.exe",
                        "available": true,
                        "authHint": "claude login",
                        "defaultModel": "claude-sonnet-5-5"
                    }]
                }))
            }),
        )
        .route(
            "/bots",
            get(|| async { Json(json!({ "ok": true, "data": [] })) })
                .post(|Json(body): Json<Value>| async move {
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
            "/bots/{id}/run",
            post(|AxumPath(id): AxumPath<String>, Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": "run_1",
                        "botId": id,
                        "botName": "Scout",
                        "providerId": "cli_claude",
                        "profileId": "prof_personal",
                        "prompt": body["prompt"],
                        "status": "completed",
                        "steps": [],
                        "output": "done",
                        "startedAt": "2026-01-01T00:00:00Z",
                        "finishedAt": "2026-01-01T00:00:01Z"
                    }
                }))
            }),
        )
        .route(
            "/schedules",
            get(|| async { Json(json!({ "ok": true, "data": [] })) })
                .post(|Json(body): Json<Value>| async move {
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
            "/swarms",
            get(|| async { Json(json!({ "ok": true, "data": [] })) }),
        )
        .route(
            "/swarms/{id}/run",
            post(|AxumPath(id): AxumPath<String>, Json(body): Json<Value>| async move {
                Json(json!({
                    "ok": true,
                    "data": {
                        "id": "srun_1",
                        "swarmId": id,
                        "swarmName": "Crew",
                        "mode": "parallel_fanout",
                        "goal": body["goal"],
                        "status": "completed",
                        "board": [],
                        "botRunIds": [],
                        "finalSummary": "all good",
                        "startedAt": "2026-01-01T00:00:00Z",
                        "finishedAt": "2026-01-01T00:00:01Z"
                    }
                }))
            }),
        )
        .route(
            "/swarms/runs/{id}",
            get(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({
                        "ok": true,
                        "data": {
                            "id": id,
                            "swarmId": "swarm_1",
                            "swarmName": "Crew",
                            "mode": "parallel_fanout",
                            "goal": "audit",
                            "status": "completed",
                            "board": [],
                            "botRunIds": [],
                            "finalSummary": "all good",
                            "startedAt": "2026-01-01T00:00:00Z",
                            "finishedAt": "2026-01-01T00:00:01Z"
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
                        "defaultAiProviderId": body["defaultAiProviderId"],
                        "defaultAiModel": body["defaultAiModel"],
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
                        "totalRequests": 2,
                        "totalTokens": 300,
                        "totalEstimatedCostUsd": 0.0,
                        "avgLatencyMs": 80,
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
                        "password": "StrongGeneratedPassword#99",
                        "entropyBits": 115.0,
                        "strength": "strong"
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
                        "skillMarkdown": "# Wisp Browser",
                        "mcpConfigSnippet": "{}",
                        "recommendedInstallDir": "~/.agents/skills/wisp-browser",
                        "files": [{ "relativePath": "SKILL.md", "content": "# Wisp Browser", "mimeType": "text/markdown" }],
                        "toolCount": 36,
                        "securityNotice": "No secrets included",
                        "generatedAt": "2026-01-01T00:00:00Z"
                    }
                }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    port
}

#[tokio::test]
async fn mcp_stdio_initialize_tools_list_and_calls() {
    let dir = TempDirGuard::new("mcp-stdio-test");
    let port = spawn_mcp_mock_server().await;

    let paths = PlatformPaths::resolve(Some(&dir.0));
    write_control_endpoint(
        &paths.control_endpoint_file,
        &ControlEndpointRecord {
            host: "127.0.0.1".to_string(),
            port,
            base_url: format!("http://127.0.0.1:{}", port),
            pid: 42,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            admin_token: Some("admin_must_not_be_used_by_mcp".to_string()),
        },
    )
    .unwrap();

    // 1. Spawn with valid AIBROWSER_TOKEN
    let mut child = Command::new(mcp_bin())
        .env("AIBROWSER_TOKEN", "agtok_mcp_secret")
        .env("AIBROWSER_PORT", port.to_string())
        .env("AIBROWSER_DATA_DIR", &dir.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();

    // Test initialize with protocolVersion 2025-03-26
    stdin
        .write_all(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test-client","version":"1.0"}}}"#,
        )
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();

    let init_line = lines.next_line().await.unwrap().unwrap();
    let init_json: Value = serde_json::from_str(&init_line).unwrap();
    assert_eq!(init_json["jsonrpc"], "2.0");
    assert_eq!(init_json["id"], 1);
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_json["result"]["serverInfo"]["name"], "ai-chromium-browser");

    // Notification must NOT emit a response on stdout
    stdin
        .write_all(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();

    // Test ping
    stdin
        .write_all(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();

    let ping_line = lines.next_line().await.unwrap().unwrap();
    let ping_json: Value = serde_json::from_str(&ping_line).unwrap();
    assert_eq!(ping_json["id"], 2);
    assert_eq!(ping_json["result"], json!({}));

    // Test tools/list returns all 15 expected tools
    stdin
        .write_all(br#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#)
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();

    let tools_line = lines.next_line().await.unwrap().unwrap();
    let tools_json: Value = serde_json::from_str(&tools_line).unwrap();
    assert_eq!(tools_json["id"], 3);
    let tools = tools_json["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 36);

    let names: HashSet<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    let expected = [
        "list_profiles",
        "open_session",
        "switch_profile",
        "session_status",
        "list_tabs",
        "open_tab",
        "close_tab",
        "focus_tab",
        "navigate",
        "read_page",
        "click",
        "type",
        "wait_for",
        "screenshot",
        "list_approvals",
        "detect_ai_clis",
        "list_bots",
        "create_bot",
        "run_bot",
        "list_schedules",
        "create_schedule",
        "list_swarms",
        "run_swarm",
        "get_swarm_run",
        "list_skills",
        "create_skill",
        "list_personalities",
        "create_personality",
        "list_bot_tools",
        "create_bot_tool",
        "get_settings",
        "update_settings",
        "get_ai_usage",
        "generate_password",
        "reset_personality_preset",
        "export_agent_skill",
    ];
    for name in expected {
        assert!(names.contains(name), "Missing MCP tool: {}", name);
    }
    assert!(!names.contains("reveal_password"));
    assert!(!names.contains("export_passwords"));

    // Test tools/call list_profiles
    stdin
        .write_all(
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_profiles","arguments":{}}}"#,
        )
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();

    let call_line = lines.next_line().await.unwrap().unwrap();
    let call_json: Value = serde_json::from_str(&call_line).unwrap();
    assert_eq!(call_json["id"], 4);
    assert_eq!(call_json["result"]["isError"], false);
    let payload: Value =
        serde_json::from_str(call_json["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"][0]["id"], "prof_personal");

    // Test tools/call screenshot returns text metadata + image content block
    stdin
        .write_all(
            br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"screenshot","arguments":{"profile":"prof_personal"}}}"#,
        )
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();

    let shot_line = lines.next_line().await.unwrap().unwrap();
    let shot_json: Value = serde_json::from_str(&shot_line).unwrap();
    assert_eq!(shot_json["result"]["isError"], false);
    let content = shot_json["result"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mimeType"], "image/png");

    // Test open_session without profile returns PROFILE_REQUIRED with isError: true
    stdin
        .write_all(
            br#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"open_session","arguments":{}}}"#,
        )
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();

    let err_line = lines.next_line().await.unwrap().unwrap();
    let err_json: Value = serde_json::from_str(&err_line).unwrap();
    assert_eq!(err_json["result"]["isError"], true);
    let err_payload: Value =
        serde_json::from_str(err_json["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(err_payload["error"]["code"], "PROFILE_REQUIRED");

    // Wave U2 tools over stdio: detect_ai_clis, create_bot, run_bot, create_schedule, run_swarm, get_swarm_run
    let u2_calls = [
        r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"detect_ai_clis","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"create_bot","arguments":{"name":"Scout","providerId":"cli_claude","profileId":"prof_personal"}}}"#,
        r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"run_bot","arguments":{"botId":"bot_1","prompt":"check"}}}"#,
        r#"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"create_schedule","arguments":{"name":"Poll","targetKind":"bot","targetId":"bot_1","prompt":"check","intervalSeconds":60}}}"#,
        r#"{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"run_swarm","arguments":{"swarmId":"swarm_1","goal":"audit"}}}"#,
        r#"{"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"get_swarm_run","arguments":{"runId":"srun_1"}}}"#,
    ];
    for req_line in u2_calls {
        stdin.write_all(req_line.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
    }
    stdin.flush().await.unwrap();

    for expected_id in 20..=25 {
        let resp_line = lines.next_line().await.unwrap().unwrap();
        let resp_json: Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(resp_json["id"], expected_id);
        assert_eq!(resp_json["result"]["isError"], false, "resp: {}", resp_line);
    }

    // Wave S2 tools over stdio: list/create skills, personalities, bot_tools, and create_bot with S2 fields
    let s2_calls = [
        r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"list_skills","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"create_skill","arguments":{"id":"skill_mcp","name":"MCP Audit","description":"Check","instructions":"Verify","tags":["mcp"]}}}"#,
        r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"list_personalities","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"create_personality","arguments":{"id":"persona_mcp","name":"Direct","tone":"crisp","communicationStyle":"bullets","decisionStyle":"safe","systemPromptFragment":"Stay concise."}}}"#,
        r#"{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"list_bot_tools","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"create_bot_tool","arguments":{"id":"tool_mcp","name":"Hook","kind":"http_webhook","description":"Notify","actionCategory":"send_message","requiresApproval":true,"config":{"url":"http://127.0.0.1/hook"}}}}"#,
        r#"{"jsonrpc":"2.0","id":36,"method":"tools/call","params":{"name":"create_bot","arguments":{"id":"bot_mcp_s2","name":"ComposedBot","providerId":"local_demo","profileId":"prof_personal","personalityId":"persona_mcp","skillIds":["skill_mcp"],"toolIds":["tool_mcp"]}}}"#,
    ];
    for req_line in s2_calls {
        stdin.write_all(req_line.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
    }
    stdin.flush().await.unwrap();

    for expected_id in 30..=36 {
        let resp_line = lines.next_line().await.unwrap().unwrap();
        let resp_json: Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(resp_json["id"], expected_id);
        assert_eq!(resp_json["result"]["isError"], false, "resp: {}", resp_line);
    }

    // Wave P2 / T2 safe tools over stdio
    let p2_calls = [
        r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"get_settings","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"update_settings","arguments":{"themeId":"peat_ember","colorMode":"light","density":"compact","defaultAiProviderId":"cli_codex","defaultAiModel":"gpt-6.2-astra","aiAssistedSearch":true}}}"#,
        r#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"get_ai_usage","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":43,"method":"tools/call","params":{"name":"generate_password","arguments":{"mode":"random","length":20}}}"#,
        r#"{"jsonrpc":"2.0","id":44,"method":"tools/call","params":{"name":"reset_personality_preset","arguments":{"id":"pers_concise_analyst"}}}"#,
    ];
    for req_line in p2_calls {
        stdin.write_all(req_line.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
    }
    stdin.flush().await.unwrap();

    for expected_id in 40..=44 {
        let resp_line = lines.next_line().await.unwrap().unwrap();
        let resp_json: Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(resp_json["id"], expected_id);
        assert_eq!(resp_json["result"]["isError"], false, "resp: {}", resp_line);
        if expected_id == 41 {
            let inner: Value = serde_json::from_str(
                resp_json["result"]["content"][0]["text"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(inner["data"]["themeId"], "peat_ember");
            assert_eq!(inner["data"]["colorMode"], "light");
            assert_eq!(inner["data"]["defaultAiProviderId"], "cli_codex");
            assert_eq!(inner["data"]["defaultAiModel"], "gpt-6.2-astra");
            assert_eq!(inner["data"]["aiAssistedSearch"], true);
        }
    }

    // Wave E2 read-only export_agent_skill tool over stdio
    stdin
        .write_all(
            br#"{"jsonrpc":"2.0","id":45,"method":"tools/call","params":{"name":"export_agent_skill","arguments":{"target":"antigravity","skillName":"wisp-browser"}}}"#,
        )
        .await
        .unwrap();
    stdin.write_all(b"\n").await.unwrap();
    stdin.flush().await.unwrap();

    let e2_line = lines.next_line().await.unwrap().unwrap();
    let e2_json: Value = serde_json::from_str(&e2_line).unwrap();
    assert_eq!(e2_json["id"], 45);
    assert_eq!(e2_json["result"]["isError"], false, "resp: {}", e2_line);
    let e2_payload: Value =
        serde_json::from_str(e2_json["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(e2_payload["data"]["target"], "antigravity");
    assert_eq!(e2_payload["data"]["toolCount"], 36);

    drop(stdin);
    let status = child.wait().await.unwrap();
    assert!(status.success());

    // 2. Verify protocolVersion 2024-11-05 AND that MCP NEVER falls back to adminToken when AIBROWSER_TOKEN is unset!
    let mut child2 = Command::new(mcp_bin())
        .env_remove("AIBROWSER_TOKEN")
        .env("AIBROWSER_PORT", port.to_string())
        .env("AIBROWSER_DATA_DIR", &dir.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin2 = child2.stdin.take().unwrap();
    let stdout2 = child2.stdout.take().unwrap();
    let mut lines2 = BufReader::new(stdout2).lines();

    stdin2
        .write_all(
            br#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}"#,
        )
        .await
        .unwrap();
    stdin2.write_all(b"\n").await.unwrap();
    stdin2
        .write_all(
            br#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"list_profiles","arguments":{}}}"#,
        )
        .await
        .unwrap();
    stdin2.write_all(b"\n").await.unwrap();
    stdin2.flush().await.unwrap();

    let init2: Value = serde_json::from_str(&lines2.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(init2["result"]["protocolVersion"], "2024-11-05");

    let unauth2: Value = serde_json::from_str(&lines2.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(unauth2["result"]["isError"], true);
    let unauth_payload: Value =
        serde_json::from_str(unauth2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(unauth_payload["error"]["code"], "UNAUTHORIZED");

    drop(stdin2);
    let status2 = child2.wait().await.unwrap();
    assert!(status2.success());
}
