use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use browser_client::{ControlClient, ControlClientOptions, OpenSessionRequest};
use browser_core::{
    ActionCategory, AdblockConfigureRequest, AdblockStatus, AgentCreateResult, AgentPrincipal,
    AiChatMessage, AiChatRequest, AiChatResponse, AiChatRole, AiConnectionStatus, AiModelOption,
    AiProviderConfig, AiProviderType, AiUsageSummary, ApprovalDecision, ApprovalRequest,
    ApprovalStatus, AuditActorType, AuditEntry,
    AuditStatus, AutofillPasswordRequest, AutofillPasswordResponse, BotConfig, BotReportRecord,
    BotRunRecord, BotRunStatus, BotToolConfig, BotToolKind, BrowserSettings, ClickedElementInfo,
    ColorMode, ControlResponse, CreateAgentRequest, CreateProfileRequest, CreateTabRequest,
    DataSaverConfig, DataSaverConfigureRequest, DataSaverEstimatedMetrics,
    DataSaverMeasuredMetrics, DataSaverMetrics, DataSaverSessionInfo, DataSaverStatusResponse,
    DetectedAiCli, ErrorCode, ExportAiSkillRequest, ExportAiSkillResponse, ExportPasswordsRequest,
    ExportedSkillFile, FrameInput, GeneratedPasswordResult, HealthResponse, ImportPasswordsRequest,
    LogsQuery, McpDiscoveredTool, McpServerConfig, McpTransport, NavigateRequest, NavigateResponse,
    OpenSubscriptionRequest, OpenSubscriptionResponse, PageClickRequest, PageClickResponse,
    PageReadRequest, PageReadResponse, PageScreenshotRequest, PageScreenshotResponse,
    PageTypeRequest, PageTypeResponse, PageWaitRequest, PageWaitResponse, PasswordEntryMeta,
    PasswordExportFormat, PasswordExportResult, PasswordGeneratorMode, PasswordGeneratorOptions,
    PasswordImportResult, PasswordStrength, PersonalityConfig, Profile, ResolveApprovalRequest,
    RevealPasswordResponse, RiskLevel, RunBotRequest, RunSwarmRequest, ScheduleKind, ScheduleSpec,
    ScheduledTask, SearchEngine, SelectProfileRequest, SessionSnapshot, SkillConfig,
    SkillExportTarget, SwarmBoardMessage, SwarmConfig, SwarmMode, SwarmRunRecord, SwarmRunStatus,
    SyncMcpServerResponse, Tab, ThemeId, ToggleScheduleRequest, TypedElementInfo, UiDensity,
    UpdateSettingsRequest, UpsertBotRequest, UpsertBotToolRequest, UpsertMcpServerRequest,
    UpsertPasswordRequest, UpsertPersonalityRequest, UpsertScheduleRequest, UpsertSkillRequest,
    UpsertSwarmRequest, VpnConfigureRequest, VpnKillswitchRequest, VpnProtocol, VpnScope, VpnState,
    VpnStatus, WebRtcIpHandlingPolicy, WriteAiSkillRequest, WriteAiSkillResponse,
    sanitize_page_for_agent,
};
use browser_platform::{write_control_endpoint, ControlEndpointRecord, PlatformPaths};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use uuid::Uuid;

static ENV_LOCK: Mutex<()> = Mutex::new(());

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

fn sample_profile() -> Profile {
    Profile {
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
    }
}

fn sample_tab() -> Tab {
    Tab {
        id: "tab_1".to_string(),
        profile_id: "prof_personal".to_string(),
        url: "http://127.0.0.1/".to_string(),
        title: "Home".to_string(),
        is_active: true,
        is_loading: false,
        can_go_back: false,
        can_go_forward: false,
        created_at: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn sample_vpn_state() -> VpnState {
    VpnState {
        status: VpnStatus::Off,
        scope: VpnScope::Browser,
        kill_switch: false,
        dns_leak_protection: true,
        webrtc_policy: WebRtcIpHandlingPolicy::DisableNonProxiedUdp,
        connected_since: None,
        last_check_at: None,
        last_error: None,
        active_endpoint: None,
        egress_ip: None,
        config: None,
    }
}

fn sample_datasaver() -> DataSaverStatusResponse {
    DataSaverStatusResponse {
        config: DataSaverConfig {
            enabled: true,
            send_save_data_header: true,
            block_prefetch: true,
            block_autoplay_media: true,
            block_third_party_trackers: true,
            defer_offscreen_images: Some(false),
        },
        metrics: DataSaverMetrics {
            enabled: true,
            profile_id: Some("prof_personal".to_string()),
            measured: DataSaverMeasuredMetrics::default(),
            estimated: DataSaverEstimatedMetrics::default(),
            by_resource_type: None,
            reset_at: "2026-01-01T00:00:00Z".to_string(),
        },
    }
}

fn sample_adblock() -> AdblockStatus {
    AdblockStatus {
        enabled: true,
        engine_ready: true,
        filter_lists: vec!["default".to_string()],
        rules_count: 100,
        blocked_requests: 3,
        cosmetic_injections: 1,
        allowlisted_hosts: vec![],
    }
}

#[derive(Default)]
struct MockState {
    expected_token: String,
    seen_calls: Vec<String>,
    seen_auth_headers: Vec<Option<String>>,
    seen_profile_headers: Vec<Option<String>>,
}

async fn spawn_mock_server(expected_token: &str) -> (u16, Arc<Mutex<MockState>>) {
    let state = Arc::new(Mutex::new(MockState {
        expected_token: expected_token.to_string(),
        ..Default::default()
    }));

    fn record(state: &Arc<Mutex<MockState>>, name: &str, headers: &HeaderMap) -> Result<(), (StatusCode, Json<Value>)> {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let profile = headers
            .get("x-profile-id")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let mut s = state.lock().unwrap();
        s.seen_calls.push(name.to_string());
        s.seen_auth_headers.push(auth.clone());
        s.seen_profile_headers.push(profile);
        let expected = format!("Bearer {}", s.expected_token);
        if auth.as_deref() != Some(expected.as_str()) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "ok": false,
                    "error": { "code": "UNAUTHORIZED", "message": "Invalid bearer token" }
                })),
            ));
        }
        Ok(())
    }

    let app = Router::new()
        .route(
            "/health",
            get(|State(st): State<Arc<Mutex<MockState>>>| async move {
                st.lock().unwrap().seen_calls.push("health".to_string());
                Json(ControlResponse::ok(HealthResponse {
                    status: "ok".to_string(),
                    version: "0.1.0".to_string(),
                    headless: true,
                    pid: 1234,
                    uptime_seconds: 5,
                }))
            }),
        )
        .route(
            "/session",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "get_session", &headers) {
                    return e;
                }
                let ds = sample_datasaver();
                let snap = SessionSnapshot {
                    active_profile: Some(sample_profile()),
                    profiles: vec![sample_profile()],
                    tabs: vec![sample_tab()],
                    vpn: sample_vpn_state(),
                    data_saver: DataSaverSessionInfo {
                        config: ds.config,
                        metrics: ds.metrics,
                    },
                    adblock: sample_adblock(),
                    pending_approvals: vec![],
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(snap)).unwrap()))
            }),
        )
        .route(
            "/profiles",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_profiles", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![sample_profile()])).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<CreateProfileRequest>| async move {
                if let Err(e) = record(&st, "create_profile", &headers) {
                    return e;
                }
                let mut p = sample_profile();
                p.name = req.name;
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(p)).unwrap()))
            }),
        )
        .route(
            "/profiles/select",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<SelectProfileRequest>| async move {
                if let Err(e) = record(&st, "select_profile", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_profile())).unwrap()))
            }),
        )
        .route(
            "/tabs",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_tabs", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![sample_tab()])).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<CreateTabRequest>| async move {
                if let Err(e) = record(&st, "open_tab", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_tab())).unwrap()))
            }),
        )
        .route(
            "/tabs/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "close_tab", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "closed": id } })))
            }),
        )
        .route(
            "/tabs/{id}/activate",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(_id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "activate_tab", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_tab())).unwrap()))
            }),
        )
        .route(
            "/navigate",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<NavigateRequest>| async move {
                if let Err(e) = record(&st, "navigate", &headers) {
                    return e;
                }
                let res = NavigateResponse {
                    tab: sample_tab(),
                    final_url: req.url,
                    title: "Navigated".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/page/read",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<PageReadRequest>| async move {
                if let Err(e) = record(&st, "read_page", &headers) {
                    return e;
                }
                let frame = sanitize_page_for_agent(FrameInput {
                    url: "http://127.0.0.1/",
                    title: Some("Home"),
                    text: "Hello world",
                    max_chars: req.max_chars,
                });
                let res = PageReadResponse {
                    profile_id: req.profile_id,
                    tab_id: "tab_1".to_string(),
                    url: "http://127.0.0.1/".to_string(),
                    title: "Home".to_string(),
                    content: frame,
                    interactive_elements: vec![],
                    html: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/page/click",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<PageClickRequest>| async move {
                if let Err(e) = record(&st, "click", &headers) {
                    return e;
                }
                let res = PageClickResponse {
                    tab_id: "tab_1".to_string(),
                    clicked: ClickedElementInfo {
                        selector: "#btn".to_string(),
                        text: "Go".to_string(),
                        tag: "button".to_string(),
                    },
                    url: "http://127.0.0.1/".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/page/type",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<PageTypeRequest>| async move {
                if let Err(e) = record(&st, "type_text", &headers) {
                    return e;
                }
                let res = PageTypeResponse {
                    tab_id: "tab_1".to_string(),
                    typed: TypedElementInfo {
                        selector: "#input".to_string(),
                        length: req.text.len(),
                        submitted: req.submit.unwrap_or(false),
                    },
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/page/wait",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<PageWaitRequest>| async move {
                if let Err(e) = record(&st, "wait_for", &headers) {
                    return e;
                }
                let res = PageWaitResponse {
                    tab_id: "tab_1".to_string(),
                    matched: true,
                    url: "http://127.0.0.1/".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/page/screenshot",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<PageScreenshotRequest>| async move {
                if let Err(e) = record(&st, "screenshot", &headers) {
                    return e;
                }
                let res = PageScreenshotResponse {
                    tab_id: "tab_1".to_string(),
                    mime_type: "image/png".to_string(),
                    base64: "iVBORw0KGgo=".to_string(),
                    width: 100,
                    height: 100,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/agents",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_agents", &headers) {
                    return e;
                }
                let a = AgentPrincipal {
                    id: "agent_1".to_string(),
                    name: "runner".to_string(),
                    allowed_profile_ids: vec!["prof_personal".to_string()],
                    allowed_actions: vec![ActionCategory::LowRisk],
                    requires_approval_for: vec![],
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    last_used_at: None,
                    revoked: Some(false),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![a])).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<CreateAgentRequest>| async move {
                if let Err(e) = record(&st, "create_agent", &headers) {
                    return e;
                }
                let res = AgentCreateResult {
                    agent: AgentPrincipal {
                        id: "agent_2".to_string(),
                        name: req.name,
                        allowed_profile_ids: req.allowed_profile_ids,
                        allowed_actions: req.allowed_actions,
                        requires_approval_for: req.requires_approval_for.unwrap_or_default(),
                        created_at: "2026-01-01T00:00:00Z".to_string(),
                        last_used_at: None,
                        revoked: Some(false),
                    },
                    token: "agtok_secret".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/agents/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "revoke_agent", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "id": id, "revoked": true } })))
            }),
        )
        .route(
            "/approvals",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Query(_q): Query<HashMap<String, String>>| async move {
                if let Err(e) = record(&st, "list_approvals", &headers) {
                    return e;
                }
                let pending = ApprovalRequest {
                    id: "appr_1".to_string(),
                    agent_id: "agent_1".to_string(),
                    agent_name: Some("runner".to_string()),
                    profile_id: "prof_personal".to_string(),
                    tab_id: None,
                    action_category: ActionCategory::SendMessage,
                    risk_level: RiskLevel::High,
                    summary: "Send email".to_string(),
                    target_url: None,
                    target_selector: None,
                    target_text: None,
                    status: ApprovalStatus::Pending,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    resolved_at: None,
                    resolved_by: None,
                    reason: None,
                };
                let mut approved = pending.clone();
                approved.id = "appr_2".to_string();
                approved.status = ApprovalStatus::Approved;
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![pending, approved])).unwrap()))
            }),
        )
        .route(
            "/approvals/{id}/resolve",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>, Json(req): Json<ResolveApprovalRequest>| async move {
                if let Err(e) = record(&st, "resolve_approval", &headers) {
                    return e;
                }
                let item = ApprovalRequest {
                    id,
                    agent_id: "agent_1".to_string(),
                    agent_name: None,
                    profile_id: "prof_personal".to_string(),
                    tab_id: None,
                    action_category: ActionCategory::SendMessage,
                    risk_level: RiskLevel::High,
                    summary: "Send email".to_string(),
                    target_url: None,
                    target_selector: None,
                    target_text: None,
                    status: match req.decision {
                        ApprovalDecision::Approved => ApprovalStatus::Approved,
                        ApprovalDecision::Denied => ApprovalStatus::Denied,
                    },
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    resolved_at: Some("2026-01-01T00:00:01Z".to_string()),
                    resolved_by: Some("user".to_string()),
                    reason: req.reason,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(item)).unwrap()))
            }),
        )
        .route(
            "/logs",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "query_logs", &headers) {
                    return e;
                }
                let entry = AuditEntry {
                    id: "log_1".to_string(),
                    timestamp: "2026-01-01T00:00:00Z".to_string(),
                    actor_type: AuditActorType::Agent,
                    actor_id: "agent_1".to_string(),
                    profile_id: Some("prof_personal".to_string()),
                    tab_id: None,
                    action: "navigate".to_string(),
                    action_category: Some(ActionCategory::LowRisk),
                    risk_level: Some(RiskLevel::Low),
                    status: AuditStatus::Ok,
                    error_code: None,
                    details: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![entry])).unwrap()))
            }),
        )
        .route(
            "/vpn/status",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "vpn_status", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_vpn_state())).unwrap()))
            }),
        )
        .route(
            "/vpn/configure",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<VpnConfigureRequest>| async move {
                if let Err(e) = record(&st, "vpn_configure", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_vpn_state())).unwrap()))
            }),
        )
        .route(
            "/vpn/connect",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "vpn_connect", &headers) {
                    return e;
                }
                let mut v = sample_vpn_state();
                v.status = VpnStatus::Connected;
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(v)).unwrap()))
            }),
        )
        .route(
            "/vpn/disconnect",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "vpn_disconnect", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_vpn_state())).unwrap()))
            }),
        )
        .route(
            "/vpn/killswitch",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<VpnKillswitchRequest>| async move {
                if let Err(e) = record(&st, "vpn_killswitch", &headers) {
                    return e;
                }
                let mut v = sample_vpn_state();
                v.kill_switch = req.enabled;
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(v)).unwrap()))
            }),
        )
        .route(
            "/datasaver/status",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "datasaver_status", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_datasaver())).unwrap()))
            }),
        )
        .route(
            "/datasaver/configure",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<DataSaverConfigureRequest>| async move {
                if let Err(e) = record(&st, "datasaver_configure", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_datasaver())).unwrap()))
            }),
        )
        .route(
            "/datasaver/reset",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "datasaver_reset", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "reset": true } })))
            }),
        )
        .route(
            "/adblock/status",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "adblock_status", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_adblock())).unwrap()))
            }),
        )
        .route(
            "/adblock/configure",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<Value>| async move {
                if let Err(e) = record(&st, "adblock_configure", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_adblock())).unwrap()))
            }),
        )
        .route(
            "/adblock/update",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "adblock_update", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sample_adblock())).unwrap()))
            }),
        )
        .route(
            "/ai/providers",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "ai_providers", &headers) {
                    return e;
                }
                let p = AiProviderConfig {
                    id: "local_demo".to_string(),
                    name: "Local Demo".to_string(),
                    provider: AiProviderType::LocalOllama,
                    endpoint: "http://127.0.0.1:11434".to_string(),
                    model: "demo".to_string(),
                    is_local: true,
                    has_api_key: false,
                    enabled: true,
                    max_context_chars: Some(8000),
                    auth_mode: None,
                    cli_command: None,
                    cli_args: None,
                    detected: None,
                    subscription_url: None,
                    available_models: vec![],
                    connection_status: Some(AiConnectionStatus::Ready),
                    status_detail: None,
                    last_connected_at: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![p])).unwrap()))
            }),
        )
        .route(
            "/ai/chat",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<AiChatRequest>| async move {
                if let Err(e) = record(&st, "ai_chat", &headers) {
                    return e;
                }
                let resp = AiChatResponse {
                    provider_id: "local_demo".to_string(),
                    model: "demo".to_string(),
                    reply: "Summary ok".to_string(),
                    used_page_context: false,
                    injection_warnings: None,
                    usage: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(resp)).unwrap()))
            }),
        )
        .route(
            "/ai/clis",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_ai_clis", &headers) {
                    return e;
                }
                let cli = DetectedAiCli {
                    id: "cli_claude".to_string(),
                    name: "Claude Code CLI".to_string(),
                    provider: AiProviderType::CliClaude,
                    binary_path: Some("C:\\bin\\claude.exe".to_string()),
                    available: true,
                    auth_hint: "claude login".to_string(),
                    default_model: "claude-sonnet-5-5".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![cli])).unwrap()))
            }),
        )
        .route(
            "/ai/clis/detect",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "detect_ai_clis", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<DetectedAiCli>::new())).unwrap()))
            }),
        )
        .route(
            "/ai/connect",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "connect_ai", &headers) {
                    return e;
                }
                let p = AiProviderConfig {
                    id: "cli_codex".to_string(),
                    name: "OpenAI Codex CLI".to_string(),
                    provider: AiProviderType::CliCodex,
                    endpoint: "".to_string(),
                    model: "gpt-6.2-astra".to_string(),
                    is_local: false,
                    has_api_key: false,
                    enabled: true,
                    max_context_chars: None,
                    auth_mode: Some("desktop_cli".to_string()),
                    cli_command: Some("codex.exe".to_string()),
                    cli_args: None,
                    detected: Some(true),
                    subscription_url: None,
                    available_models: vec![AiModelOption {
                        id: "gpt-6.2-astra".to_string(),
                        label: "GPT-6.2 Astra".to_string(),
                    }],
                    connection_status: Some(AiConnectionStatus::Connected),
                    status_detail: Some("Logged in using ChatGPT".to_string()),
                    last_connected_at: Some("2026-01-01T00:00:00Z".to_string()),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![p])).unwrap()))
            }),
        )
        .route(
            "/ai/subscription/open",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(_req): Json<OpenSubscriptionRequest>| async move {
                if let Err(e) = record(&st, "open_ai_subscription", &headers) {
                    return e;
                }
                let resp = OpenSubscriptionResponse {
                    provider_id: "sub_claude".to_string(),
                    profile_id: "prof_personal".to_string(),
                    tab: sample_tab(),
                    url: "https://claude.ai".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(resp)).unwrap()))
            }),
        )
        .route(
            "/bots",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_bots", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<BotConfig>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertBotRequest>| async move {
                if let Err(e) = record(&st, "upsert_bot", &headers) {
                    return e;
                }
                let bot = BotConfig {
                    id: "bot_1".to_string(),
                    name: req.name,
                    role: req.role,
                    description: req.description.unwrap_or_default(),
                    system_prompt: req.system_prompt,
                    provider_id: req.provider_id,
                    model: req.model,
                    profile_id: req.profile_id,
                    allowed_actions: req.allowed_actions.unwrap_or(vec![ActionCategory::LowRisk]),
                    requires_approval_for: req.requires_approval_for.unwrap_or_default(),
                    max_steps: req.max_steps.unwrap_or(5),
                    default_url: req.default_url,
                    enabled: req.enabled.unwrap_or(true),
                    personality_id: req.personality_id,
                    skill_ids: req.skill_ids.unwrap_or_default(),
                    tool_ids: req.tool_ids.unwrap_or_default(),
                    is_master: false,
                    icon: req.icon,
                    reports_to_bot_id: req.reports_to_bot_id,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(bot)).unwrap()))
            }),
        )
        .route(
            "/bots/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_bot", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/bots/{id}/run",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>, Json(req): Json<RunBotRequest>| async move {
                if let Err(e) = record(&st, "run_bot", &headers) {
                    return e;
                }
                let run = BotRunRecord {
                    id: "run_1".to_string(),
                    bot_id: id,
                    bot_name: "Bot".to_string(),
                    provider_id: "local_demo".to_string(),
                    model: None,
                    profile_id: req.profile_id.unwrap_or_else(|| "prof_personal".to_string()),
                    tab_id: req.tab_id,
                    prompt: req.prompt,
                    status: BotRunStatus::Completed,
                    steps: vec![],
                    output: Some("ok".to_string()),
                    pending_approval_id: None,
                    error: None,
                    applied_personality: None,
                    applied_skills: vec![],
                    applied_tools: vec![],
                    started_at: "2026-01-01T00:00:00Z".to_string(),
                    finished_at: Some("2026-01-01T00:00:01Z".to_string()),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(run)).unwrap()))
            }),
        )
        .route(
            "/bots/runs",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_bot_runs", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<BotRunRecord>::new())).unwrap()))
            }),
        )
        .route(
            "/schedules",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_schedules", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<ScheduledTask>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertScheduleRequest>| async move {
                if let Err(e) = record(&st, "upsert_schedule", &headers) {
                    return e;
                }
                let sched = ScheduledTask {
                    id: "sched_1".to_string(),
                    name: req.name,
                    enabled: req.enabled.unwrap_or(true),
                    target_kind: req.target_kind,
                    target_id: req.target_id,
                    prompt: req.prompt,
                    target_url: req.target_url,
                    max_steps: req.max_steps,
                    schedule: req.schedule,
                    next_run_at: None,
                    last_run_at: None,
                    last_run_id: None,
                    last_status: None,
                    run_count: 0,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sched)).unwrap()))
            }),
        )
        .route(
            "/schedules/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_schedule", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/schedules/{id}/toggle",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>, Json(req): Json<ToggleScheduleRequest>| async move {
                if let Err(e) = record(&st, "toggle_schedule", &headers) {
                    return e;
                }
                let sched = ScheduledTask {
                    id,
                    name: "S".to_string(),
                    enabled: req.enabled,
                    target_kind: "bot".to_string(),
                    target_id: "bot_1".to_string(),
                    prompt: "go".to_string(),
                    target_url: None,
                    max_steps: None,
                    schedule: ScheduleSpec {
                        kind: ScheduleKind::Interval,
                        interval_seconds: Some(60),
                        cron_expression: None,
                        run_at: None,
                    },
                    next_run_at: None,
                    last_run_at: None,
                    last_run_id: None,
                    last_status: None,
                    run_count: 0,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sched)).unwrap()))
            }),
        )
        .route(
            "/schedules/{id}/run-now",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "run_schedule_now", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "scheduleId": id, "triggered": true } })))
            }),
        )
        .route(
            "/swarms",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_swarms", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<SwarmConfig>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertSwarmRequest>| async move {
                if let Err(e) = record(&st, "upsert_swarm", &headers) {
                    return e;
                }
                let swarm = SwarmConfig {
                    id: "swarm_1".to_string(),
                    name: req.name,
                    description: req.description.unwrap_or_default(),
                    mode: req.mode,
                    coordinator_bot_id: req.coordinator_bot_id,
                    worker_bot_ids: req.worker_bot_ids,
                    verifier_bot_id: req.verifier_bot_id,
                    default_goal: req.default_goal,
                    max_rounds: req.max_rounds.unwrap_or(2),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(swarm)).unwrap()))
            }),
        )
        .route(
            "/swarms/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_swarm", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/swarms/{id}/run",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>, Json(req): Json<RunSwarmRequest>| async move {
                if let Err(e) = record(&st, "run_swarm", &headers) {
                    return e;
                }
                let run = SwarmRunRecord {
                    id: "srun_1".to_string(),
                    swarm_id: id,
                    swarm_name: "Swarm".to_string(),
                    mode: SwarmMode::ParallelFanout,
                    goal: req.goal,
                    status: SwarmRunStatus::Completed,
                    board: vec![SwarmBoardMessage {
                        seq: 1,
                        sender_bot_id: "bot_1".to_string(),
                        sender_name: "Worker".to_string(),
                        role: "worker".to_string(),
                        provider_id: "local_demo".to_string(),
                        text: "done".to_string(),
                        timestamp: "2026-01-01T00:00:00Z".to_string(),
                    }],
                    bot_run_ids: vec!["run_1".to_string()],
                    final_summary: Some("done".to_string()),
                    started_at: "2026-01-01T00:00:00Z".to_string(),
                    finished_at: Some("2026-01-01T00:00:01Z".to_string()),
                    error: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(run)).unwrap()))
            }),
        )
        .route(
            "/swarms/runs",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_swarm_runs", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<SwarmRunRecord>::new())).unwrap()))
            }),
        )
        .route(
            "/swarms/runs/{id}",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "get_swarm_run", &headers) {
                    return e;
                }
                let run = SwarmRunRecord {
                    id,
                    swarm_id: "swarm_1".to_string(),
                    swarm_name: "Swarm".to_string(),
                    mode: SwarmMode::ParallelFanout,
                    goal: "goal".to_string(),
                    status: SwarmRunStatus::Completed,
                    board: vec![],
                    bot_run_ids: vec![],
                    final_summary: Some("done".to_string()),
                    started_at: "2026-01-01T00:00:00Z".to_string(),
                    finished_at: Some("2026-01-01T00:00:01Z".to_string()),
                    error: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(run)).unwrap()))
            }),
        )
        .route(
            "/swarms/runs/{id}/cancel",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "cancel_swarm_run", &headers) {
                    return e;
                }
                let run = SwarmRunRecord {
                    id,
                    swarm_id: "swarm_1".to_string(),
                    swarm_name: "Swarm".to_string(),
                    mode: SwarmMode::ParallelFanout,
                    goal: "goal".to_string(),
                    status: SwarmRunStatus::Cancelled,
                    board: vec![],
                    bot_run_ids: vec![],
                    final_summary: None,
                    started_at: "2026-01-01T00:00:00Z".to_string(),
                    finished_at: Some("2026-01-01T00:00:01Z".to_string()),
                    error: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(run)).unwrap()))
            }),
        )
        .route(
            "/skills",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_skills", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<SkillConfig>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertSkillRequest>| async move {
                if let Err(e) = record(&st, "upsert_skill", &headers) {
                    return e;
                }
                let sk = SkillConfig {
                    id: req.id.unwrap_or_else(|| "skill_1".to_string()),
                    name: req.name,
                    description: req.description,
                    instructions: req.instructions,
                    recommended_tools: req.recommended_tools.unwrap_or_default(),
                    tags: req.tags.unwrap_or_default(),
                    built_in: false,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(sk)).unwrap()))
            }),
        )
        .route(
            "/skills/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_skill", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/personalities",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_personalities", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<PersonalityConfig>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertPersonalityRequest>| async move {
                if let Err(e) = record(&st, "upsert_personality", &headers) {
                    return e;
                }
                let p = PersonalityConfig {
                    id: req.id.unwrap_or_else(|| "persona_1".to_string()),
                    name: req.name,
                    tone: req.tone,
                    communication_style: req.communication_style,
                    decision_style: req.decision_style,
                    traits: req.traits.unwrap_or_default(),
                    system_prompt_fragment: req.system_prompt_fragment,
                    built_in: false,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(p)).unwrap()))
            }),
        )
        .route(
            "/personalities/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_personality", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/tools",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_bot_tools", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<BotToolConfig>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertBotToolRequest>| async move {
                if let Err(e) = record(&st, "upsert_bot_tool", &headers) {
                    return e;
                }
                let t = BotToolConfig {
                    id: req.id.unwrap_or_else(|| "tool_1".to_string()),
                    name: req.name,
                    description: req.description,
                    kind: req.kind,
                    action_category: req.action_category,
                    requires_approval: req.requires_approval.unwrap_or(false),
                    config: req.config.unwrap_or_else(|| json!({})),
                    built_in: false,
                    enabled: req.enabled.unwrap_or(true),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(t)).unwrap()))
            }),
        )
        .route(
            "/tools/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_bot_tool", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/settings",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "get_settings", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(BrowserSettings::default())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpdateSettingsRequest>| async move {
                if let Err(e) = record(&st, "update_settings", &headers) {
                    return e;
                }
                let mut s = BrowserSettings::default();
                if let Some(t) = req.theme_id {
                    s.theme_id = t;
                }
                if let Some(d) = req.density {
                    s.density = d;
                }
                if let Some(a) = req.ai_assisted_search {
                    s.ai_assisted_search = a;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(s)).unwrap()))
            }),
        )
        .route(
            "/settings/reset",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "reset_settings", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(BrowserSettings::default())).unwrap()))
            }),
        )
        .route(
            "/ai/usage",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "get_ai_usage", &headers) {
                    return e;
                }
                let u = AiUsageSummary {
                    total_requests: 3,
                    total_tokens: 450,
                    total_estimated_cost_usd: 0.0,
                    avg_latency_ms: 120,
                    models: vec![],
                    daily: vec![],
                    provider_quotas: vec![],
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(u)).unwrap()))
            }),
        )
        .route(
            "/ai/usage/reset",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "reset_ai_usage", &headers) {
                    return e;
                }
                let u = AiUsageSummary {
                    total_requests: 0,
                    total_tokens: 0,
                    total_estimated_cost_usd: 0.0,
                    avg_latency_ms: 0,
                    models: vec![],
                    daily: vec![],
                    provider_quotas: vec![],
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(u)).unwrap()))
            }),
        )
        .route(
            "/passwords",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_passwords", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<PasswordEntryMeta>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertPasswordRequest>| async move {
                if let Err(e) = record(&st, "upsert_password", &headers) {
                    return e;
                }
                let entry = PasswordEntryMeta {
                    id: req.id.unwrap_or_else(|| "pw_1".to_string()),
                    profile_id: req.profile_id,
                    site_name: req.site_name,
                    url: req.url,
                    origin: "http://127.0.0.1".to_string(),
                    username: req.username,
                    notes: req.notes.unwrap_or_default(),
                    tags: req.tags.unwrap_or_default(),
                    favorite: req.favorite.unwrap_or(false),
                    strength: PasswordStrength::Strong,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                    last_used_at: None,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(entry)).unwrap()))
            }),
        )
        .route(
            "/passwords/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_password", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/passwords/{id}/reveal",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "reveal_password", &headers) {
                    return e;
                }
                let rev = RevealPasswordResponse {
                    id,
                    profile_id: "prof_personal".to_string(),
                    username: "alice@personal.test".to_string(),
                    password: "secret_pw".to_string(),
                    clear_after_seconds: Some(30),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(rev)).unwrap()))
            }),
        )
        .route(
            "/passwords/{id}/autofill",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>, Json(req): Json<AutofillPasswordRequest>| async move {
                if let Err(e) = record(&st, "autofill_password", &headers) {
                    return e;
                }
                let res = AutofillPasswordResponse {
                    id,
                    profile_id: req.profile_id,
                    tab_id: req.tab_id.unwrap_or_else(|| "tab_1".to_string()),
                    username: "alice@personal.test".to_string(),
                    filled_username: true,
                    filled_password: true,
                    submitted: req.submit.unwrap_or(false),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(res)).unwrap()))
            }),
        )
        .route(
            "/passwords/generate",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "generate_password", &headers) {
                    return e;
                }
                let gen = GeneratedPasswordResult {
                    password: "G3n3r@t3d-Password!".to_string(),
                    entropy_bits: 112.5,
                    strength: PasswordStrength::Strong,
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(gen)).unwrap()))
            }),
        )
        .route(
            "/passwords/import",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "import_passwords", &headers) {
                    return e;
                }
                let imp = PasswordImportResult {
                    imported: 1,
                    updated: 0,
                    skipped: 0,
                    errors: vec![],
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(imp)).unwrap()))
            }),
        )
        .route(
            "/passwords/export",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<ExportPasswordsRequest>| async move {
                if let Err(e) = record(&st, "export_passwords", &headers) {
                    return e;
                }
                let exp = PasswordExportResult {
                    format: req.format,
                    filename: "passwords.csv".to_string(),
                    count: 1,
                    content: "name,url,username,password,note\n".to_string(),
                    encrypted: req.format == PasswordExportFormat::EncryptedJson,
                    security_notice: "Handle carefully".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(exp)).unwrap()))
            }),
        )
        .route(
            "/personalities/{id}/reset",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "reset_personality_preset", &headers) {
                    return e;
                }
                let p = PersonalityConfig {
                    id,
                    name: "Concise Analyst".to_string(),
                    tone: "direct".to_string(),
                    communication_style: "bullets".to_string(),
                    decision_style: "evidence_first".to_string(),
                    traits: vec![],
                    system_prompt_fragment: "Factory default".to_string(),
                    built_in: true,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(p)).unwrap()))
            }),
        )
        .route(
            "/ai/export-skill",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<ExportAiSkillRequest>| async move {
                if let Err(e) = record(&st, "export_ai_skill", &headers) {
                    return e;
                }
                let resp = ExportAiSkillResponse {
                    skill_name: req.skill_name.unwrap_or_else(|| "wisp-browser".to_string()),
                    target: req.target,
                    primary_filename: "SKILL.md".to_string(),
                    skill_markdown: "# Wisp Browser Skill".to_string(),
                    mcp_config_snippet: "{}".to_string(),
                    recommended_install_dir: "~/.agents/skills/wisp-browser".to_string(),
                    files: vec![ExportedSkillFile {
                        relative_path: "SKILL.md".to_string(),
                        content: "# Wisp Browser Skill".to_string(),
                        mime_type: "text/markdown".to_string(),
                    }],
                    tool_count: 36,
                    security_notice: "No secrets exported".to_string(),
                    generated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(resp)).unwrap()))
            }),
        )
        .route(
            "/ai/export-skill/write",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<WriteAiSkillRequest>| async move {
                if let Err(e) = record(&st, "write_ai_skill", &headers) {
                    return e;
                }
                let resp = WriteAiSkillResponse {
                    output_dir: req.output_dir,
                    target: req.export.target,
                    skill_name: req.export.skill_name.unwrap_or_else(|| "wisp-browser".to_string()),
                    written_files: vec!["SKILL.md".to_string()],
                    install_hint: "Installed".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(resp)).unwrap()))
            }),
        )
        .route(
            "/bots/reports",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_bot_reports", &headers) {
                    return e;
                }
                let report = BotReportRecord {
                    id: "rep_1".to_string(),
                    bot_id: "bot_1".to_string(),
                    bot_name: "Researcher".to_string(),
                    reports_to_bot_id: "bot_master".to_string(),
                    run_id: "run_1".to_string(),
                    status: BotRunStatus::Completed,
                    summary: "Reported summary".to_string(),
                    timestamp: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(vec![report])).unwrap()))
            }),
        )
        .route(
            "/mcp/servers",
            get(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap| async move {
                if let Err(e) = record(&st, "list_mcp_servers", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(Vec::<McpServerConfig>::new())).unwrap()))
            })
            .post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, Json(req): Json<UpsertMcpServerRequest>| async move {
                if let Err(e) = record(&st, "upsert_mcp_server", &headers) {
                    return e;
                }
                let srv = McpServerConfig {
                    id: req.id.unwrap_or_else(|| "mcp_1".to_string()),
                    name: req.name,
                    transport: req.transport,
                    command: req.command,
                    args: req.args.unwrap_or_default(),
                    url: req.url,
                    enabled: req.enabled.unwrap_or(true),
                    requires_approval: req.requires_approval.unwrap_or(false),
                    discovered_tools: Vec::new(),
                    status: "configured".to_string(),
                    last_error: None,
                    env_keys: req.env.as_ref().map(|m| m.keys().cloned().collect()).unwrap_or_default(),
                    header_keys: req.headers.as_ref().map(|m| m.keys().cloned().collect()).unwrap_or_default(),
                    has_auth_secrets: req.env.as_ref().is_some_and(|m| !m.is_empty())
                        || req.headers.as_ref().is_some_and(|m| !m.is_empty()),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(srv)).unwrap()))
            }),
        )
        .route(
            "/mcp/servers/{id}",
            delete(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "delete_mcp_server", &headers) {
                    return e;
                }
                (StatusCode::OK, Json(json!({ "ok": true, "data": { "deleted": id } })))
            }),
        )
        .route(
            "/mcp/servers/{id}/sync",
            post(|State(st): State<Arc<Mutex<MockState>>>, headers: HeaderMap, AxumPath(id): AxumPath<String>| async move {
                if let Err(e) = record(&st, "sync_mcp_server", &headers) {
                    return e;
                }
                let srv = McpServerConfig {
                    id: id.clone(),
                    name: "filesystem".to_string(),
                    transport: McpTransport::Stdio,
                    command: Some("npx".to_string()),
                    args: vec!["-y".to_string()],
                    url: None,
                    enabled: true,
                    requires_approval: false,
                    discovered_tools: vec![McpDiscoveredTool {
                        name: "read_file".to_string(),
                        description: "Read a file".to_string(),
                    }],
                    status: "synced".to_string(),
                    last_error: None,
                    env_keys: Vec::new(),
                    header_keys: Vec::new(),
                    has_auth_secrets: false,
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                    updated_at: "2026-01-01T00:00:00Z".to_string(),
                };
                let resp = SyncMcpServerResponse {
                    server: srv,
                    synced_tools: Vec::new(),
                };
                (StatusCode::OK, Json(serde_json::to_value(ControlResponse::ok(resp)).unwrap()))
            }),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, state)
}

#[test]
fn token_resolution_never_falls_back_to_admin_when_explicit_or_disallowed() {
    let _guard = ENV_LOCK.lock().unwrap();
    std::env::remove_var("AIBROWSER_TOKEN");
    std::env::remove_var("AIBROWSER_PORT");
    std::env::remove_var("AIBROWSER_DATA_DIR");

    let dir = TempDirGuard::new("client-token-test");
    let paths = PlatformPaths::resolve(Some(&dir.0));
    write_control_endpoint(
        &paths.control_endpoint_file,
        &ControlEndpointRecord {
            host: "127.0.0.1".to_string(),
            port: 47831,
            base_url: "http://127.0.0.1:47831".to_string(),
            pid: 999,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            admin_token: Some("admin_secret_123".to_string()),
        },
    )
    .unwrap();

    // 1. CLI local mode (no explicit token, allow_admin_token = true) -> uses admin_token
    let cli_admin = ControlClient::new(ControlClientOptions {
        data_dir: Some(dir.0.clone()),
        allow_admin_token: true,
        ..Default::default()
    });
    let conn = cli_admin.resolve_connection().unwrap();
    assert_eq!(conn.token.as_deref(), Some("admin_secret_123"));
    assert_eq!(conn.base_url, "http://127.0.0.1:47831");

    // 2. Explicit --token with allow_admin_token = true -> MUST use explicit token, NEVER admin_token
    let cli_explicit = ControlClient::new(ControlClientOptions {
        data_dir: Some(dir.0.clone()),
        token: Some("agtok_explicit".to_string()),
        allow_admin_token: true,
        ..Default::default()
    });
    assert!(!cli_explicit.allow_admin_token());
    let conn = cli_explicit.resolve_connection().unwrap();
    assert_eq!(conn.token.as_deref(), Some("agtok_explicit"));

    // 3. Env AIBROWSER_TOKEN with allow_admin_token = true -> MUST use env token, NEVER admin_token
    std::env::set_var("AIBROWSER_TOKEN", "agtok_from_env");
    let cli_env = ControlClient::new(ControlClientOptions {
        data_dir: Some(dir.0.clone()),
        allow_admin_token: true,
        ..Default::default()
    });
    assert!(!cli_env.allow_admin_token());
    let conn = cli_env.resolve_connection().unwrap();
    assert_eq!(conn.token.as_deref(), Some("agtok_from_env"));
    std::env::remove_var("AIBROWSER_TOKEN");

    // 4. MCP mode (allow_admin_token = false, no token) -> token MUST be None
    let mcp_no_token = ControlClient::new(ControlClientOptions {
        data_dir: Some(dir.0.clone()),
        allow_admin_token: false,
        ..Default::default()
    });
    let conn = mcp_no_token.resolve_connection().unwrap();
    assert_eq!(conn.token, None);

    // 5. Explicit mismatched port -> must NOT reuse admin_token from a different port's endpoint file
    let mismatched = ControlClient::new(ControlClientOptions {
        data_dir: Some(dir.0.clone()),
        port: Some(49999),
        allow_admin_token: true,
        ..Default::default()
    });
    let conn = mismatched.resolve_connection().unwrap();
    assert_eq!(conn.base_url, "http://127.0.0.1:49999");
    assert_eq!(conn.token, None);
}

#[tokio::test]
async fn control_client_exercises_all_routes_and_ensure_running() {
    let dir = TempDirGuard::new("client-routes-test");
    let (port, state) = spawn_mock_server("agtok_test_valid").await;

    let paths = PlatformPaths::resolve(Some(&dir.0));
    write_control_endpoint(
        &paths.control_endpoint_file,
        &ControlEndpointRecord {
            host: "127.0.0.1".to_string(),
            port,
            base_url: format!("http://127.0.0.1:{}", port),
            pid: 1234,
            started_at: "2026-01-01T00:00:00Z".to_string(),
            admin_token: Some("admin_should_not_be_used".to_string()),
        },
    )
    .unwrap();

    // attach=true against unreachable port fails cleanly
    let dead_client = ControlClient::new(ControlClientOptions {
        port: Some(1),
        data_dir: Some(dir.0.clone()),
        allow_admin_token: false,
        timeout_ms: Some(400),
        ..Default::default()
    });
    let attach_err = dead_client.ensure_running(false, true, None, Some(1)).await;
    assert!(!attach_err.is_ok());

    let client = ControlClient::new(ControlClientOptions {
        data_dir: Some(dir.0.clone()),
        token: Some("agtok_test_valid".to_string()),
        allow_admin_token: true,
        ..Default::default()
    });

    // ensure_running detects running server
    let ensured = client.ensure_running(true, false, None, None).await;
    assert!(matches!(ensured, ControlResponse::Ok(ref r) if !r.started && r.health.status == "ok"));

    assert!(client.health().await.is_ok());
    assert!(client.get_session(Some("prof_personal")).await.is_ok());
    assert!(client.list_profiles().await.is_ok());
    assert!(client
        .create_profile(&CreateProfileRequest {
            name: "Work".to_string(),
            user_agent: None
        })
        .await
        .is_ok());
    assert!(client
        .select_profile(&SelectProfileRequest {
            profile_id: "prof_personal".to_string()
        })
        .await
        .is_ok());
    assert!(client.list_tabs("prof_personal").await.is_ok());
    assert!(client
        .open_tab(&CreateTabRequest {
            profile_id: "prof_personal".to_string(),
            url: Some("http://127.0.0.1/".to_string()),
            activate: Some(true)
        })
        .await
        .is_ok());
    assert!(client.close_tab("tab_1", Some("prof_personal")).await.is_ok());
    assert!(client.activate_tab("tab_1", Some("prof_personal")).await.is_ok());
    assert!(client
        .navigate(&NavigateRequest {
            profile_id: "prof_personal".to_string(),
            tab_id: Some("tab_1".to_string()),
            url: "http://127.0.0.1/login".to_string()
        })
        .await
        .is_ok());
    assert!(client
        .read_page(&PageReadRequest {
            profile_id: "prof_personal".to_string(),
            tab_id: None,
            include_html: None,
            max_chars: Some(5000)
        })
        .await
        .is_ok());
    assert!(client
        .click(&PageClickRequest {
            profile_id: "prof_personal".to_string(),
            tab_id: None,
            selector: Some("#btn".to_string()),
            text: None,
            role: None,
            name: None,
            timeout_ms: None,
            approval_id: None
        })
        .await
        .is_ok());
    assert!(client
        .type_text(&PageTypeRequest {
            profile_id: "prof_personal".to_string(),
            tab_id: None,
            selector: Some("#input".to_string()),
            label: None,
            text: "alice".to_string(),
            clear: Some(true),
            submit: Some(false),
            is_secret: Some(false),
            timeout_ms: None,
            approval_id: None
        })
        .await
        .is_ok());
    assert!(client
        .wait_for(&PageWaitRequest {
            profile_id: "prof_personal".to_string(),
            tab_id: None,
            selector: None,
            text: Some("Welcome".to_string()),
            url_includes: None,
            timeout_ms: None
        })
        .await
        .is_ok());
    assert!(client
        .screenshot(&PageScreenshotRequest {
            profile_id: "prof_personal".to_string(),
            tab_id: None,
            full_page: Some(false)
        })
        .await
        .is_ok());
    assert!(client.list_agents().await.is_ok());
    assert!(client
        .create_agent(&CreateAgentRequest {
            name: "bot".to_string(),
            allowed_profile_ids: vec!["prof_personal".to_string()],
            allowed_actions: vec![ActionCategory::LowRisk],
            requires_approval_for: None
        })
        .await
        .is_ok());
    assert!(client.revoke_agent("agent_2").await.is_ok());

    let pending = client.list_approvals(Some(ApprovalStatus::Pending)).await;
    match pending {
        ControlResponse::Ok(items) => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, "appr_1");
        }
        ControlResponse::Err(e) => panic!("unexpected err: {:?}", e),
    }

    assert!(client
        .resolve_approval(
            "appr_1",
            &ResolveApprovalRequest {
                decision: ApprovalDecision::Approved,
                reason: Some("ok".to_string())
            }
        )
        .await
        .is_ok());
    assert!(client
        .query_logs(Some(&LogsQuery {
            profile_id: Some("prof_personal".to_string()),
            agent_id: None,
            limit: Some(10)
        }))
        .await
        .is_ok());
    assert!(client.vpn_status().await.is_ok());
    assert!(client
        .vpn_configure(&VpnConfigureRequest {
            id: None,
            name: None,
            enabled: true,
            scope: VpnScope::Browser,
            protocol: VpnProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 10800,
            username: None,
            has_password: None,
            kill_switch: true,
            dns_leak_protection: true,
            webrtc_policy: WebRtcIpHandlingPolicy::DisableNonProxiedUdp,
            bypass_localhost: Some(false),
            password: None
        })
        .await
        .is_ok());
    assert!(client.vpn_connect().await.is_ok());
    assert!(client.vpn_disconnect().await.is_ok());
    assert!(client
        .vpn_killswitch(&VpnKillswitchRequest { enabled: true })
        .await
        .is_ok());
    assert!(client.datasaver_status(Some("prof_personal")).await.is_ok());
    assert!(client
        .datasaver_configure(&DataSaverConfigureRequest {
            enabled: Some(true),
            profile_id: Some("prof_personal".to_string()),
            ..Default::default()
        })
        .await
        .is_ok());
    assert!(client.datasaver_reset(Some("prof_personal")).await.is_ok());
    assert!(client.adblock_status(Some("prof_personal")).await.is_ok());
    assert!(client
        .adblock_configure(
            Some("prof_personal"),
            &AdblockConfigureRequest {
                enabled: Some(true),
                ..Default::default()
            }
        )
        .await
        .is_ok());
    assert!(client.adblock_update().await.is_ok());
    assert!(client.ai_providers().await.is_ok());
    assert!(client
        .ai_chat(&AiChatRequest {
            provider_id: Some("local_demo".to_string()),
            model: None,
            profile_id: Some("prof_personal".to_string()),
            tab_id: None,
            include_page_context: Some(false),
            messages: vec![AiChatMessage {
                role: AiChatRole::User,
                content: "hi".to_string()
            }],
            temperature: None,
            max_tokens: None
        })
        .await
        .is_ok());

    // Wave U2 AI CLI, Subscription, Bot, Schedule, Swarm routes
    assert!(client.list_ai_clis().await.is_ok());
    assert!(client.detect_ai_clis().await.is_ok());
    assert!(client.connect_ai().await.is_ok());
    assert!(client
        .open_ai_subscription(&OpenSubscriptionRequest {
            provider_id: Some("sub_claude".to_string()),
            provider: None,
            profile_id: Some("prof_personal".to_string()),
            url: None
        })
        .await
        .is_ok());
    assert!(client.list_bots().await.is_ok());
    assert!(client
        .upsert_bot(&UpsertBotRequest {
            id: None,
            name: "Researcher".to_string(),
            role: "researcher".to_string(),
            description: None,
            system_prompt: "Read page".to_string(),
            provider_id: "local_demo".to_string(),
            model: None,
            profile_id: "prof_personal".to_string(),
            allowed_actions: Some(vec![ActionCategory::LowRisk]),
            requires_approval_for: None,
            max_steps: Some(3),
            default_url: None,
            enabled: Some(true),
            personality_id: Some("persona_analyst".to_string()),
            skill_ids: Some(vec!["skill_research".to_string()]),
            tool_ids: Some(vec!["tool_read_page".to_string()]),
            icon: None,
            reports_to_bot_id: None,
        })
        .await
        .is_ok());
    assert!(client
        .run_bot(
            "bot_1",
            &RunBotRequest {
                prompt: "summarize".to_string(),
                profile_id: Some("prof_personal".to_string()),
                tab_id: None,
                target_url: None,
                max_steps: None
            }
        )
        .await
        .is_ok());
    assert!(client.list_bot_runs(Some("bot_1"), Some(10)).await.is_ok());
    assert!(client.delete_bot("bot_1").await.is_ok());
    assert!(client.list_schedules().await.is_ok());
    assert!(client
        .upsert_schedule(&UpsertScheduleRequest {
            id: None,
            name: "Hourly".to_string(),
            enabled: Some(true),
            target_kind: "bot".to_string(),
            target_id: "bot_1".to_string(),
            prompt: "check".to_string(),
            target_url: None,
            max_steps: None,
            schedule: ScheduleSpec {
                kind: ScheduleKind::Interval,
                interval_seconds: Some(60),
                cron_expression: None,
                run_at: None
            }
        })
        .await
        .is_ok());
    assert!(client
        .toggle_schedule("sched_1", &ToggleScheduleRequest { enabled: false })
        .await
        .is_ok());
    assert!(client.run_schedule_now("sched_1").await.is_ok());
    assert!(client.delete_schedule("sched_1").await.is_ok());
    assert!(client.list_swarms().await.is_ok());
    assert!(client
        .upsert_swarm(&UpsertSwarmRequest {
            id: None,
            name: "Trio".to_string(),
            description: None,
            mode: SwarmMode::ParallelFanout,
            coordinator_bot_id: None,
            worker_bot_ids: vec!["bot_1".to_string()],
            verifier_bot_id: None,
            default_goal: Some("audit".to_string()),
            max_rounds: Some(2)
        })
        .await
        .is_ok());
    assert!(client
        .run_swarm(
            "swarm_1",
            &RunSwarmRequest {
                goal: "audit".to_string(),
                profile_id: Some("prof_personal".to_string()),
                target_url: None,
                max_rounds: None
            }
        )
        .await
        .is_ok());
    assert!(client.list_swarm_runs(Some("swarm_1"), Some(5)).await.is_ok());
    assert!(client.get_swarm_run("srun_1").await.is_ok());
    assert!(client.cancel_swarm_run("srun_1").await.is_ok());
    assert!(client.delete_swarm("swarm_1").await.is_ok());

    // Wave S2 Skills, Personalities, BotTools routes
    assert!(client.list_skills().await.is_ok());
    assert!(client
        .upsert_skill(&UpsertSkillRequest {
            id: None,
            name: "Audit".to_string(),
            description: "Check headers".to_string(),
            instructions: "Inspect DOM".to_string(),
            recommended_tools: Some(vec!["tool_read_page".to_string()]),
            tags: Some(vec!["audit".to_string()])
        })
        .await
        .is_ok());
    assert!(client.delete_skill("skill_1").await.is_ok());

    assert!(client.list_personalities().await.is_ok());
    assert!(client
        .upsert_personality(&UpsertPersonalityRequest {
            id: None,
            name: "Concise".to_string(),
            tone: "direct".to_string(),
            communication_style: "bullets".to_string(),
            decision_style: "cautious".to_string(),
            traits: Some(vec!["brief".to_string()]),
            system_prompt_fragment: "Keep replies short.".to_string()
        })
        .await
        .is_ok());
    assert!(client.delete_personality("persona_1").await.is_ok());

    assert!(client.list_bot_tools().await.is_ok());
    assert!(client
        .upsert_bot_tool(&UpsertBotToolRequest {
            id: None,
            name: "Notify".to_string(),
            description: "Send webhook".to_string(),
            kind: BotToolKind::HttpWebhook,
            action_category: ActionCategory::SendMessage,
            requires_approval: Some(true),
            config: Some(json!({ "url": "http://127.0.0.1/hook" })),
            enabled: Some(true)
        })
        .await
        .is_ok());
    assert!(client.delete_bot_tool("tool_1").await.is_ok());

    // Wave P2 Settings, AI Usage, Password Vault, Personality Reset routes
    assert!(client.get_settings().await.is_ok());
    assert!(client
        .update_settings(&UpdateSettingsRequest {
            theme_id: Some(ThemeId::PeatEmber),
            color_mode: Some(ColorMode::Light),
            density: Some(UiDensity::Compact),
            search_engine: Some(SearchEngine::Brave),
            ai_assisted_search: Some(true),
            ..Default::default()
        })
        .await
        .is_ok());
    assert!(client.reset_settings().await.is_ok());

    assert!(client.get_ai_usage().await.is_ok());
    assert!(client.reset_ai_usage().await.is_ok());

    assert!(client
        .list_passwords(Some("prof_personal"), Some("test"), None)
        .await
        .is_ok());
    assert!(client
        .upsert_password(&UpsertPasswordRequest {
            id: None,
            profile_id: "prof_personal".to_string(),
            site_name: "Test Site".to_string(),
            url: "http://127.0.0.1/login".to_string(),
            username: "alice@personal.test".to_string(),
            password: Some("s3cr3t".to_string()),
            notes: None,
            tags: None,
            favorite: Some(true),
        })
        .await
        .is_ok());
    assert!(client.reveal_password("pw_1").await.is_ok());
    assert!(client
        .autofill_password(
            "pw_1",
            &AutofillPasswordRequest {
                profile_id: "prof_personal".to_string(),
                tab_id: Some("tab_1".to_string()),
                origin: None,
                username_selector: None,
                password_selector: None,
                submit: Some(true),
                approval_id: None,
            }
        )
        .await
        .is_ok());
    assert!(client
        .generate_password(&PasswordGeneratorOptions {
            mode: PasswordGeneratorMode::Passphrase,
            word_count: Some(5),
            ..Default::default()
        })
        .await
        .is_ok());
    assert!(client
        .import_passwords(&ImportPasswordsRequest {
            profile_id: "prof_personal".to_string(),
            format: PasswordExportFormat::Csv,
            content: "name,url,username,password,note\nSite,http://127.0.0.1,u,p,\n".to_string(),
            passphrase: None,
            overwrite_existing: Some(false),
        })
        .await
        .is_ok());
    assert!(client
        .export_passwords(&ExportPasswordsRequest {
            profile_id: Some("prof_personal".to_string()),
            format: PasswordExportFormat::EncryptedJson,
            passphrase: None,
        })
        .await
        .is_ok());
    assert!(client.delete_password("pw_1").await.is_ok());
    assert!(client
        .reset_personality_preset("pers_concise_analyst")
        .await
        .is_ok());

    // Wave E2 AI Skill Exporter routes
    assert!(client
        .export_ai_skill(&ExportAiSkillRequest {
            target: SkillExportTarget::Antigravity,
            skill_name: Some("wisp-browser".to_string()),
            ..Default::default()
        })
        .await
        .is_ok());
    assert!(client
        .write_ai_skill(&WriteAiSkillRequest {
            export: ExportAiSkillRequest::default(),
            output_dir: dir.0.to_string_lossy().to_string(),
            overwrite: true,
        })
        .await
        .is_ok());

    // Wave O2 Bot Reports & External MCP Server routes
    let reports = client.list_bot_reports(Some(10)).await;
    assert!(matches!(reports, ControlResponse::Ok(ref list) if list.len() == 1 && list[0].id == "rep_1"));
    assert!(client.list_mcp_servers().await.is_ok());
    let upserted_mcp = client
        .upsert_mcp_server(&UpsertMcpServerRequest {
            id: None,
            name: "filesystem".to_string(),
            transport: McpTransport::Stdio,
            command: Some("npx".to_string()),
            args: Some(vec!["-y".to_string()]),
            url: None,
            enabled: Some(true),
            requires_approval: Some(false),
            env: Some(HashMap::from([("API_KEY".to_string(), "tok_secret".to_string())])),
            headers: Some(HashMap::from([("Authorization".to_string(), "Bearer tok".to_string())])),
        })
        .await;
    assert!(matches!(
        upserted_mcp,
        ControlResponse::Ok(ref s)
            if s.id == "mcp_1"
                && s.has_auth_secrets
                && s.env_keys == vec!["API_KEY".to_string()]
                && s.header_keys == vec!["Authorization".to_string()]
    ));
    let synced_mcp = client.sync_mcp_server("mcp_1").await;
    assert!(matches!(synced_mcp, ControlResponse::Ok(ref r) if r.server.discovered_tools.len() == 1));
    assert!(client.delete_mcp_server("mcp_1").await.is_ok());

    let opened = client
        .open_session(OpenSessionRequest {
            profile: "prof_personal".to_string(),
            headless: Some(true),
            attach: false,
            url: Some("http://127.0.0.1/".to_string()),
        })
        .await;
    assert!(matches!(opened, ControlResponse::Ok(ref r) if r.attached && r.tab.is_some()));

    // Bad token returns Unauthorized (does NOT fall back to admin_token!)
    let bad_client = ControlClient::new(ControlClientOptions {
        data_dir: Some(dir.0.clone()),
        token: Some("agtok_wrong".to_string()),
        allow_admin_token: true,
        ..Default::default()
    });
    let unauth = bad_client.list_profiles().await;
    assert!(matches!(
        unauth,
        ControlResponse::Err(ref e) if e.code == ErrorCode::Unauthorized
    ));

    let calls = state.lock().unwrap().seen_calls.clone();
    assert!(calls.contains(&"adblock_update".to_string()));
    assert!(calls.contains(&"ai_chat".to_string()));
    assert!(calls.contains(&"vpn_killswitch".to_string()));
    assert!(calls.contains(&"list_bot_reports".to_string()));
    assert!(calls.contains(&"upsert_mcp_server".to_string()));
    assert!(calls.contains(&"sync_mcp_server".to_string()));
    assert!(calls.contains(&"delete_mcp_server".to_string()));
}
