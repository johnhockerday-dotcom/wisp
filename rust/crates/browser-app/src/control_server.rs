use crate::app_state::AppState;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use browser_core::protocol::{
    AdblockConfigureRequest, AutofillPasswordRequest, ControlRoutes, CreateAgentRequest,
    CreateProfileRequest, DataSaverConfigureRequest, ExportAiSkillRequest, ExportPasswordsRequest,
    ImportPasswordsRequest, LogsQuery, OpenSubscriptionRequest, PageClickRequest, PageReadRequest,
    PageScreenshotRequest, PageTypeRequest, PageWaitRequest, ResolveApprovalRequest, RunBotRequest,
    RunSwarmRequest, ToggleScheduleRequest, UpdateSettingsRequest, UploadWallpaperRequest,
    UpsertAiProviderRequest, UpsertBotRequest, UpsertBotToolRequest, UpsertMcpServerRequest,
    UpsertPasswordRequest, UpsertPersonalityRequest, UpsertScheduleRequest, UpsertSkillRequest,
    UpsertSwarmRequest, VpnConfigureRequest, VpnKillswitchRequest, WriteAiSkillRequest,
    HealthResponse, AGENT_HEADER, AUTH_HEADER, PROFILE_HEADER,
};
use browser_core::security::{
    classify_action_risk, AgentRegistry, AuditLogInput, CreateApprovalInput, RiskActionKind,
    RiskClassificationInput,
};
use browser_core::types::{
    ActionCategory, AgentPrincipal, ApprovalStatus, AuditActorType, AuditStatus, ControlError,
    ControlResponse, ErrorCode, PasswordGeneratorOptions, Profile, RiskLevel,
};
use browser_core::UpdateProfilePatch;
use browser_platform::{write_control_endpoint, ControlEndpointRecord};
use browser_services::{AssistantChatInput, PasswordVault};
use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

#[derive(Clone)]
struct AuthContext {
    is_admin: bool,
    actor_type: AuditActorType,
    actor_id: String,
    agent: Option<AgentPrincipal>,
}

#[derive(Default)]
struct AuditMeta {
    profile_id: Option<String>,
    tab_id: Option<String>,
    action_category: Option<ActionCategory>,
    risk_level: Option<RiskLevel>,
}

type SharedMeta = Arc<Mutex<AuditMeta>>;

fn set_meta(meta: &SharedMeta, f: impl FnOnce(&mut AuditMeta)) {
    if let Ok(mut g) = meta.lock() {
        f(&mut g);
    }
}

struct ApiError {
    status: StatusCode,
    error: ControlError,
}

impl ApiError {
    fn new(status: StatusCode, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status,
            error: ControlError::new(code, message),
        }
    }

    fn from_control(err: ControlError) -> Self {
        let status = match err.code {
            ErrorCode::Unauthorized => StatusCode::UNAUTHORIZED,
            ErrorCode::ProfileRequired | ErrorCode::InvalidRequest => StatusCode::BAD_REQUEST,
            ErrorCode::ProfileNotFound | ErrorCode::TabNotFound | ErrorCode::ElementNotFound => {
                StatusCode::NOT_FOUND
            }
            ErrorCode::AmbiguousProfile => StatusCode::CONFLICT,
            ErrorCode::ProfileAccessDenied
            | ErrorCode::ActionNotAllowed
            | ErrorCode::ApprovalRequired
            | ErrorCode::ApprovalDenied
            | ErrorCode::VpnBlocked => StatusCode::FORBIDDEN,
            ErrorCode::Timeout => StatusCode::REQUEST_TIMEOUT,
            ErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self { status, error: err }
    }
}

fn ok_response<T: Serialize>(data: T) -> Response {
    (StatusCode::OK, Json(ControlResponse::Ok(data))).into_response()
}

fn err_response(err: ApiError) -> Response {
    (err.status, Json(ControlResponse::<Value>::Err(err.error))).into_response()
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<AuthContext, ApiError> {
    let raw = headers
        .get(AUTH_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                "Missing Authorization: Bearer <token> header.",
            )
        })?;

    let token = raw
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| raw.trim().strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                "Malformed Authorization header. Expected Bearer <token>.",
            )
        })?;

    if ct_eq(token, &state.admin_token) {
        return Ok(AuthContext {
            is_admin: true,
            actor_type: AuditActorType::User,
            actor_id: "local_admin".to_string(),
            agent: None,
        });
    }

    let agent = state
        .agent_registry
        .lock()
        .unwrap()
        .authenticate(token)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                "Invalid or revoked agent bearer token.",
            )
        })?;

    if let Some(claimed) = headers
        .get(AGENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if claimed != agent.id {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                ErrorCode::Unauthorized,
                "Token does not match x-agent-id header.",
            ));
        }
    }

    Ok(AuthContext {
        is_admin: false,
        actor_type: AuditActorType::Agent,
        actor_id: agent.id.clone(),
        agent: Some(agent),
    })
}

fn require_admin(auth: &AuthContext) -> Result<(), ApiError> {
    if !auth.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            ErrorCode::ActionNotAllowed,
            "Administrative token is required for this endpoint.",
        ));
    }
    Ok(())
}

fn auth_can_access_profile(auth: &AuthContext, profile_id: &str) -> bool {
    if auth.is_admin {
        return true;
    }
    match auth.agent {
        Some(ref agent) => AgentRegistry::can_access_profile(agent, profile_id),
        None => false,
    }
}

fn filter_snapshot_for_auth(
    mut snapshot: browser_core::SessionSnapshot,
    auth: &AuthContext,
) -> browser_core::SessionSnapshot {
    if auth.is_admin {
        return snapshot;
    }
    snapshot
        .profiles
        .retain(|p| auth_can_access_profile(auth, &p.id));
    if let Some(ref active) = snapshot.active_profile {
        if !auth_can_access_profile(auth, &active.id) {
            snapshot.active_profile = None;
        }
    }
    snapshot
        .tabs
        .retain(|t| auth_can_access_profile(auth, &t.profile_id));
    snapshot
        .pending_approvals
        .retain(|a| auth_can_access_profile(auth, &a.profile_id));
    snapshot
}

fn parse_json_body(bytes: &Bytes) -> Result<Value, ApiError> {
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "Request body exceeds 2MB limit.",
        ));
    }
    let raw = std::str::from_utf8(bytes).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            format!("Invalid UTF-8 body: {}", e),
        )
    })?;
    if raw.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let val: Value = serde_json::from_str(raw).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            format!("Invalid JSON body: {}", e),
        )
    })?;
    if !val.is_object() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "JSON body must be an object.",
        ));
    }
    Ok(val)
}

fn extract_profile_selector(
    headers: &HeaderMap,
    query: &HashMap<String, String>,
    body: &Value,
) -> Option<String> {
    if let Some(s) = body
        .get("profileId")
        .or_else(|| body.get("profile"))
        .and_then(Value::as_str)
    {
        return Some(s.to_string());
    }
    if let Some(s) = query.get("profileId").or_else(|| query.get("profile")) {
        return Some(s.clone());
    }
    headers
        .get(PROFILE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn resolve_and_authorize_profile(
    state: &AppState,
    auth: &AuthContext,
    selector: Option<&str>,
) -> Result<Profile, ApiError> {
    let profile = {
        let pm = state.profile_manager.lock().unwrap();
        pm.resolve_profile_strict(selector).map_err(|e| {
            let status = match e.code {
                ErrorCode::ProfileRequired => StatusCode::BAD_REQUEST,
                ErrorCode::ProfileNotFound => StatusCode::NOT_FOUND,
                _ => StatusCode::CONFLICT,
            };
            let matches: Vec<Value> = e
                .matches
                .iter()
                .map(|p| json!({ "id": p.id, "name": p.name }))
                .collect();
            ApiError {
                status,
                error: ControlError::with_details(
                    e.code,
                    e.message,
                    json!({ "matches": matches }),
                ),
            }
        })?
    };

    if !auth.is_admin {
        if let Some(ref agent) = auth.agent {
            if !AgentRegistry::can_access_profile(agent, &profile.id) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    ErrorCode::ProfileAccessDenied,
                    format!(
                        "Agent \"{}\" ({}) is not permitted to access profile \"{}\" ({}).",
                        agent.name, agent.id, profile.name, profile.id
                    ),
                ));
            }
        }
    }

    Ok(profile)
}

fn resolve_optional_profile(
    state: &AppState,
    auth: &AuthContext,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
    body: &Value,
) -> Result<Profile, ApiError> {
    if let Some(sel) = extract_profile_selector(headers, query, body) {
        return resolve_and_authorize_profile(state, auth, Some(&sel));
    }
    let active = state
        .profile_manager
        .lock()
        .unwrap()
        .get_active_profile()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                ErrorCode::ProfileNotFound,
                "No active profile found.",
            )
        })?;
    if !auth.is_admin {
        if let Some(ref agent) = auth.agent {
            if !AgentRegistry::can_access_profile(agent, &active.id) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    ErrorCode::ProfileAccessDenied,
                    format!("Agent \"{}\" cannot access profile \"{}\".", agent.name, active.id),
                ));
            }
        }
    }
    Ok(active)
}

#[allow(clippy::too_many_arguments)]
async fn enforce_action_policy(
    state: &AppState,
    auth: &AuthContext,
    profile: &Profile,
    tab_id: Option<&str>,
    action: RiskActionKind,
    url: Option<&str>,
    role: Option<&str>,
    name: Option<&str>,
    label: Option<&str>,
    text: Option<&str>,
    selector: Option<&str>,
    submit: bool,
    approval_id: Option<&str>,
    wait_timeout_ms: Option<u64>,
) -> Result<(ActionCategory, RiskLevel), ApiError> {
    let risk = classify_action_risk(&RiskClassificationInput {
        action: Some(action),
        url,
        role,
        name,
        label,
        text,
        selector,
        submit,
    });

    if auth.is_admin || auth.agent.is_none() {
        return Ok((risk.category, risk.risk_level));
    }

    let agent = auth.agent.as_ref().unwrap();
    if !AgentRegistry::can_perform_action(agent, risk.category) {
        return Err(ApiError {
            status: StatusCode::FORBIDDEN,
            error: ControlError::with_details(
                ErrorCode::ActionNotAllowed,
                format!(
                    "Agent \"{}\" is not allowed to perform \"{:?}\" actions.",
                    agent.name, risk.category
                ),
                json!({
                    "category": risk.category,
                    "riskLevel": risk.risk_level,
                    "reason": risk.reason
                }),
            ),
        });
    }

    let needs_approval =
        risk.requires_approval_by_default || agent.requires_approval_for.contains(&risk.category);
    if !needs_approval {
        return Ok((risk.category, risk.risk_level));
    }

    if let Some(appr_id) = approval_id {
        if let Some(existing) = state.approval_manager.get_approval(appr_id) {
            if existing.status == ApprovalStatus::Denied {
                return Err(ApiError {
                    status: StatusCode::FORBIDDEN,
                    error: ControlError::with_details(
                        ErrorCode::ApprovalDenied,
                        format!("Approval \"{}\" was denied.", appr_id),
                        json!({ "approvalId": appr_id }),
                    ),
                });
            }
        }
        let consumed = state.approval_manager.consume_approved_grant(
            appr_id,
            &agent.id,
            &profile.id,
            risk.category,
        );
        if !consumed {
            return Err(ApiError {
                status: StatusCode::FORBIDDEN,
                error: ControlError::with_details(
                    ErrorCode::ApprovalRequired,
                    format!(
                        "Approval \"{}\" is not valid, not approved, already consumed, or scoped to a different agent/profile/action.",
                        appr_id
                    ),
                    json!({
                        "approvalId": appr_id,
                        "category": risk.category,
                        "riskLevel": risk.risk_level
                    }),
                ),
            });
        }
        return Ok((risk.category, risk.risk_level));
    }

    let action_label = match action {
        RiskActionKind::Click => "CLICK",
        RiskActionKind::Type => "TYPE",
        RiskActionKind::Navigate => "NAVIGATE",
    };
    let target_desc = name
        .or(label)
        .or(text)
        .or(selector)
        .or(url)
        .unwrap_or("page interaction");
    let summary = format!("{} ({:?}): {}", action_label, risk.category, target_desc);

    let pending = state.approval_manager.create_pending_approval(CreateApprovalInput {
        agent_id: agent.id.clone(),
        agent_name: Some(agent.name.clone()),
        profile_id: profile.id.clone(),
        tab_id: tab_id.map(str::to_string),
        action_category: risk.category,
        risk_level: risk.risk_level,
        summary,
        target_url: url.map(str::to_string),
        target_selector: selector.map(str::to_string),
        target_text: if matches!(action, RiskActionKind::Click) {
            text.or(name).map(str::to_string)
        } else {
            label.map(str::to_string)
        },
    });
    state.emit_state_changed();

    if state.headless {
        return Err(ApiError {
            status: StatusCode::FORBIDDEN,
            error: ControlError::with_details(
                ErrorCode::ApprovalRequired,
                format!(
                    "Human approval required for {:?} action ({}).",
                    risk.category, risk.reason
                ),
                json!({
                    "approvalId": pending.id,
                    "category": risk.category,
                    "riskLevel": risk.risk_level,
                    "summary": pending.summary
                }),
            ),
        });
    }

    let resolved = state
        .approval_manager
        .wait_for_resolution(&pending.id, Some(wait_timeout_ms.unwrap_or(30_000)))
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorCode::InternalError,
                e.to_string(),
            )
        })?;
    state.emit_state_changed();

    if resolved.status == ApprovalStatus::Approved
        && state
            .approval_manager
            .consume_approved_grant(&pending.id, &agent.id, &profile.id, risk.category)
    {
        return Ok((risk.category, risk.risk_level));
    }

    if resolved.status == ApprovalStatus::Denied {
        return Err(ApiError {
            status: StatusCode::FORBIDDEN,
            error: ControlError::with_details(
                ErrorCode::ApprovalDenied,
                resolved
                    .reason
                    .unwrap_or_else(|| "Action was denied by the user.".to_string()),
                json!({ "approvalId": pending.id, "category": risk.category }),
            ),
        });
    }

    Err(ApiError {
        status: StatusCode::FORBIDDEN,
        error: ControlError::with_details(
            ErrorCode::ApprovalRequired,
            format!("Approval timed out or still pending for {:?} action.", risk.category),
            json!({
                "approvalId": pending.id,
                "category": risk.category,
                "riskLevel": risk.risk_level,
                "summary": pending.summary
            }),
        ),
    })
}

#[allow(clippy::too_many_arguments)]
fn log_request_audit(
    state: &AppState,
    auth: &AuthContext,
    meta: &AuditMeta,
    method: &str,
    path: &str,
    query: &HashMap<String, String>,
    body: &Value,
    result: &Result<(), &ApiError>,
) {
    let mut sanitized_body = body.clone();
    if path == "/page/type"
        && sanitized_body.get("isSecret").and_then(Value::as_bool) == Some(true)
    {
        if let Some(obj) = sanitized_body.as_object_mut() {
            obj.insert(
                "text".to_string(),
                Value::String("[REDACTED_SECRET]".to_string()),
            );
        }
    }

    let mut details = Map::new();
    details.insert("method".to_string(), Value::String(method.to_string()));
    details.insert("path".to_string(), Value::String(path.to_string()));
    details.insert("query".to_string(), json!(query));
    details.insert("body".to_string(), sanitized_body);

    let (status, error_code) = match result {
        Ok(()) => (AuditStatus::Ok, None),
        Err(err) => {
            details.insert("error".to_string(), Value::String(err.error.message.clone()));
            if let Some(ref d) = err.error.details {
                details.insert("details".to_string(), d.clone());
            }
            let st = if err.error.code == ErrorCode::ApprovalRequired {
                AuditStatus::PendingApproval
            } else if err.status == StatusCode::UNAUTHORIZED || err.status == StatusCode::FORBIDDEN
            {
                AuditStatus::Denied
            } else {
                AuditStatus::Error
            };
            (st, Some(err.error.code))
        }
    };

    if let Ok(mut logger) = state.audit_logger.lock() {
        let _ = logger.log(AuditLogInput {
            actor_type: auth.actor_type,
            actor_id: auth.actor_id.clone(),
            profile_id: meta.profile_id.clone(),
            tab_id: meta.tab_id.clone(),
            action: format!("{} {}", method, path),
            action_category: meta.action_category,
            risk_level: meta.risk_level,
            status,
            error_code,
            details: Some(details),
        });
    }
}

async fn with_auth_and_audit<F, Fut>(
    state: Arc<AppState>,
    headers: HeaderMap,
    method: &'static str,
    path: String,
    query: HashMap<String, String>,
    bytes: Bytes,
    handler: F,
) -> Response
where
    F: FnOnce(Arc<AppState>, AuthContext, HeaderMap, HashMap<String, String>, Value, SharedMeta) -> Fut,
    Fut: std::future::Future<Output = Result<Value, ApiError>>,
{
    let auth = match authenticate(&state, &headers) {
        Ok(a) => a,
        Err(e) => {
            let sys_auth = AuthContext {
                is_admin: false,
                actor_type: AuditActorType::System,
                actor_id: "unauthenticated".to_string(),
                agent: None,
            };
            let meta = AuditMeta::default();
            log_request_audit(&state, &sys_auth, &meta, method, &path, &query, &Value::Null, &Err(&e));
            return err_response(e);
        }
    };

    let body = match parse_json_body(&bytes) {
        Ok(b) => b,
        Err(e) => {
            let meta = AuditMeta::default();
            log_request_audit(&state, &auth, &meta, method, &path, &query, &Value::Null, &Err(&e));
            return err_response(e);
        }
    };

    let meta = Arc::new(Mutex::new(AuditMeta::default()));
    let res = handler(
        Arc::clone(&state),
        auth.clone(),
        headers,
        query.clone(),
        body.clone(),
        Arc::clone(&meta),
    )
    .await;

    let meta_snap = meta.lock().unwrap();
    match res {
        Ok(data) => {
            log_request_audit(&state, &auth, &meta_snap, method, &path, &query, &body, &Ok(()));
            ok_response(data)
        }
        Err(e) => {
            log_request_audit(&state, &auth, &meta_snap, method, &path, &query, &body, &Err(&e));
            err_response(e)
        }
    }
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Response {
    let data = HealthResponse {
        status: "ok".to_string(),
        version: state.version.clone(),
        headless: state.headless,
        pid: std::process::id(),
        uptime_seconds: state.started_at.elapsed().as_secs(),
    };
    ok_response(data)
}

async fn get_profiles_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/profiles".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, _query, _body, _meta| async move {
            let mut list = state.profile_manager.lock().unwrap().list_profiles();
            if !auth.is_admin {
                list.retain(|p| auth_can_access_profile(&auth, &p.id));
            }
            Ok(serde_json::to_value(list).unwrap())
        },
    )
    .await
}

async fn post_profiles_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/profiles".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, meta| async move {
            require_admin(&auth)?;
            let req: CreateProfileRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid CreateProfileRequest: {}", e),
                )
            })?;
            let created = state
                .create_profile(req)
                .await
                .map_err(ApiError::from_control)?;
            set_meta(&meta, |m| m.profile_id = Some(created.id.clone()));
            Ok(serde_json::to_value(created).unwrap())
        },
    )
    .await
}

async fn delete_profile_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/profiles/{}", id),
        query,
        Bytes::new(),
        |state, auth, _headers, _query, _body, meta| async move {
            require_admin(&auth)?;
            set_meta(&meta, |m| m.profile_id = Some(id.clone()));
            let deleted = state
                .delete_profile(&id)
                .await
                .map_err(ApiError::from_control)?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn post_profiles_select_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/profiles/select".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let active = state
                .select_profile(&profile.id)
                .await
                .map_err(ApiError::from_control)?;
            Ok(serde_json::to_value(active).unwrap())
        },
    )
    .await
}

async fn get_session_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/session".to_string(),
        query,
        Bytes::new(),
        |state, auth, headers, query, body, meta| async move {
            if let Some(sel) = extract_profile_selector(&headers, &query, &body) {
                let profile = resolve_and_authorize_profile(&state, &auth, Some(&sel))?;
                set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
                let snapshot = filter_snapshot_for_auth(state.get_snapshot(Some(&profile.id)), &auth);
                return Ok(serde_json::to_value(snapshot).unwrap());
            }
            let active = state.profile_manager.lock().unwrap().get_active_profile();
            if let Some(ref p) = active {
                if !auth_can_access_profile(&auth, &p.id) {
                    let agent_name = auth
                        .agent
                        .as_ref()
                        .map(|a| a.name.as_str())
                        .unwrap_or("unknown");
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        ErrorCode::ProfileAccessDenied,
                        format!(
                            "Agent \"{}\" cannot access active profile \"{}\". Specify an allowed ?profileId=.",
                            agent_name, p.id
                        ),
                    ));
                }
            }
            let snapshot = filter_snapshot_for_auth(state.get_snapshot(None), &auth);
            Ok(serde_json::to_value(snapshot).unwrap())
        },
    )
    .await
}

fn authorize_agent_url(
    auth: &AuthContext,
    profile: &Profile,
    tab_id: Option<&str>,
    raw_url: &str,
    meta: &SharedMeta,
) -> Result<(), ApiError> {
    if !auth.is_admin && !crate::ui_types::is_agent_allowed_url(raw_url) {
        set_meta(meta, |m| {
            m.profile_id = Some(profile.id.clone());
            if let Some(tid) = tab_id {
                m.tab_id = Some(tid.to_string());
            }
            m.action_category = Some(ActionCategory::LowRisk);
            m.risk_level = Some(RiskLevel::Low);
        });
        return Err(ApiError {
            status: StatusCode::FORBIDDEN,
            error: ControlError::new(
                ErrorCode::ActionNotAllowed,
                "Agent navigation is restricted to http://, https://, and about:blank URLs.",
            ),
        });
    }
    Ok(())
}

async fn post_session_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/session".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let url_opt = body
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if let Some(ref url) = url_opt {
                authorize_agent_url(&auth, &profile, None, url, &meta)?;
            }
            state
                .select_profile(&profile.id)
                .await
                .map_err(ApiError::from_control)?;
            if let Some(url) = url_opt {
                let (cat, lvl) = enforce_action_policy(
                    &state,
                    &auth,
                    &profile,
                    None,
                    RiskActionKind::Navigate,
                    Some(&url),
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    body.get("approvalId").and_then(Value::as_str),
                    None,
                )
                .await?;
                set_meta(&meta, |m| {
                    m.action_category = Some(cat);
                    m.risk_level = Some(lvl);
                });
                state
                    .navigate(&profile.id, None, url)
                    .await
                    .map_err(ApiError::from_control)?;
            }
            let snapshot = filter_snapshot_for_auth(state.get_snapshot(Some(&profile.id)), &auth);
            Ok(serde_json::to_value(snapshot).unwrap())
        },
    )
    .await
}

async fn get_tabs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/tabs".to_string(),
        query,
        Bytes::new(),
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let tabs = state.shared_tabs.get_tabs_for_profile(&profile.id);
            Ok(serde_json::to_value(tabs).unwrap())
        },
    )
    .await
}

async fn post_tabs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/tabs".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            let url = body.get("url").and_then(Value::as_str).map(str::to_string);
            let activate = body.get("activate").and_then(Value::as_bool).unwrap_or(true);
            let approval_id = body.get("approvalId").and_then(Value::as_str);

            if !auth.is_admin {
                if let Some(ref raw_url) = url {
                    authorize_agent_url(&auth, &profile, None, raw_url, &meta)?;
                }
                let (cat, lvl) = enforce_action_policy(
                    &state,
                    &auth,
                    &profile,
                    None,
                    RiskActionKind::Navigate,
                    url.as_deref(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    approval_id,
                    None,
                )
                .await?;
                set_meta(&meta, |m| {
                    m.action_category = Some(cat);
                    m.risk_level = Some(lvl);
                });
            }

            let tab = state
                .open_tab(&profile.id, url, activate)
                .await
                .map_err(ApiError::from_control)?;
            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id);
                m.tab_id = Some(tab.id.clone());
            });
            Ok(serde_json::to_value(tab).unwrap())
        },
    )
    .await
}

async fn post_tab_activate_handler(
    State(state): State<Arc<AppState>>,
    Path(tab_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    let path_str = format!("/tabs/{}/activate", tab_id);
    with_auth_and_audit(
        state,
        headers,
        "POST",
        path_str,
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id.clone());
                m.tab_id = Some(tab_id.clone());
            });
            let tab = state
                .activate_tab(&profile.id, &tab_id)
                .await
                .map_err(ApiError::from_control)?;
            Ok(serde_json::to_value(tab).unwrap())
        },
    )
    .await
}

async fn delete_tab_handler(
    State(state): State<Arc<AppState>>,
    Path(tab_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let path_str = format!("/tabs/{}", tab_id);
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        path_str,
        query,
        Bytes::new(),
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id.clone());
                m.tab_id = Some(tab_id.clone());
            });
            state
                .close_tab(&profile.id, &tab_id)
                .await
                .map_err(ApiError::from_control)?;
            Ok(json!({ "closed": true, "tabId": tab_id }))
        },
    )
    .await
}

async fn post_tabs_suspend_idle_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/tabs/suspend-idle".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let max_idle_ms = body
                .get("maxIdleMs")
                .and_then(Value::as_u64)
                .unwrap_or(600_000);
            let suspended = state.suspend_idle_tabs(max_idle_ms).await;
            Ok(json!({ "suspended": suspended, "count": suspended.len() }))
        },
    )
    .await
}

async fn get_tabs_suspended_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/tabs/suspended".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, _query, _body, _meta| async move {
            let mut list = state.tab_suspender.list_suspended();
            if !auth.is_admin {
                list.retain(|t| auth_can_access_profile(&auth, &t.profile_id));
            }
            Ok(serde_json::to_value(list).unwrap())
        },
    )
    .await
}

async fn post_navigate_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/navigate".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            let url = body
                .get("url")
                .and_then(Value::as_str)
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::InvalidRequest,
                        "url is required for navigate.",
                    )
                })?;
            let tab_id = body.get("tabId").and_then(Value::as_str).map(str::to_string);
            let approval_id = body.get("approvalId").and_then(Value::as_str);

            authorize_agent_url(&auth, &profile, tab_id.as_deref(), &url, &meta)?;

            let (cat, lvl) = enforce_action_policy(
                &state,
                &auth,
                &profile,
                tab_id.as_deref(),
                RiskActionKind::Navigate,
                Some(&url),
                None,
                None,
                None,
                None,
                None,
                false,
                approval_id,
                None,
            )
            .await?;

            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id.clone());
                m.tab_id = tab_id.clone();
                m.action_category = Some(cat);
                m.risk_level = Some(lvl);
            });

            let res = state
                .navigate(&profile.id, tab_id, url)
                .await
                .map_err(ApiError::from_control)?;
            set_meta(&meta, |m| m.tab_id = Some(res.tab.id.clone()));
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_page_read_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/page/read".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            let req = PageReadRequest {
                profile_id: profile.id.clone(),
                tab_id: body.get("tabId").and_then(Value::as_str).map(str::to_string),
                include_html: body.get("includeHtml").and_then(Value::as_bool),
                max_chars: body
                    .get("maxChars")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize),
            };
            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id);
                m.action_category = Some(ActionCategory::LowRisk);
                m.risk_level = Some(RiskLevel::Low);
            });
            let res = state.read_page(&req).await.map_err(ApiError::from_control)?;
            set_meta(&meta, |m| m.tab_id = Some(res.tab_id.clone()));
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_page_click_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/page/click".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            let req = PageClickRequest {
                profile_id: profile.id.clone(),
                tab_id: body.get("tabId").and_then(Value::as_str).map(str::to_string),
                selector: body.get("selector").and_then(Value::as_str).map(str::to_string),
                text: body.get("text").and_then(Value::as_str).map(str::to_string),
                role: body.get("role").and_then(Value::as_str).map(str::to_string),
                name: body.get("name").and_then(Value::as_str).map(str::to_string),
                timeout_ms: body.get("timeoutMs").and_then(Value::as_u64),
                approval_id: body.get("approvalId").and_then(Value::as_str).map(str::to_string),
            };

            let live_tab = state
                .ensure_live_tab(&profile.id, req.tab_id.as_deref())
                .await
                .map_err(ApiError::from_control)?;

            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id.clone());
                m.tab_id = Some(live_tab.id.clone());
            });

            let (cat, lvl) = enforce_action_policy(
                &state,
                &auth,
                &profile,
                Some(&live_tab.id),
                RiskActionKind::Click,
                Some(&live_tab.url),
                req.role.as_deref(),
                req.name.as_deref(),
                None,
                req.text.as_deref(),
                req.selector.as_deref(),
                false,
                req.approval_id.as_deref(),
                req.timeout_ms,
            )
            .await?;

            set_meta(&meta, |m| {
                m.action_category = Some(cat);
                m.risk_level = Some(lvl);
            });

            let res = state.click(&req).await.map_err(ApiError::from_control)?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_page_type_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/page/type".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            let text = body
                .get("text")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::InvalidRequest,
                        "text string is required for /page/type.",
                    )
                })?;

            let req = PageTypeRequest {
                profile_id: profile.id.clone(),
                tab_id: body.get("tabId").and_then(Value::as_str).map(str::to_string),
                selector: body.get("selector").and_then(Value::as_str).map(str::to_string),
                label: body.get("label").and_then(Value::as_str).map(str::to_string),
                text,
                clear: body.get("clear").and_then(Value::as_bool),
                submit: body.get("submit").and_then(Value::as_bool),
                is_secret: body.get("isSecret").and_then(Value::as_bool),
                timeout_ms: body.get("timeoutMs").and_then(Value::as_u64),
                approval_id: body.get("approvalId").and_then(Value::as_str).map(str::to_string),
            };

            let live_tab = state
                .ensure_live_tab(&profile.id, req.tab_id.as_deref())
                .await
                .map_err(ApiError::from_control)?;

            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id.clone());
                m.tab_id = Some(live_tab.id.clone());
            });

            let (cat, lvl) = enforce_action_policy(
                &state,
                &auth,
                &profile,
                Some(&live_tab.id),
                RiskActionKind::Type,
                Some(&live_tab.url),
                None,
                None,
                req.label.as_deref(),
                None,
                req.selector.as_deref(),
                req.submit.unwrap_or(false),
                req.approval_id.as_deref(),
                req.timeout_ms,
            )
            .await?;

            set_meta(&meta, |m| {
                m.action_category = Some(cat);
                m.risk_level = Some(lvl);
            });

            let res = state.type_text(&req).await.map_err(ApiError::from_control)?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_page_wait_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/page/wait".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            let req = PageWaitRequest {
                profile_id: profile.id.clone(),
                tab_id: body.get("tabId").and_then(Value::as_str).map(str::to_string),
                selector: body.get("selector").and_then(Value::as_str).map(str::to_string),
                text: body.get("text").and_then(Value::as_str).map(str::to_string),
                url_includes: body
                    .get("urlIncludes")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                timeout_ms: body.get("timeoutMs").and_then(Value::as_u64),
            };
            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id);
                m.action_category = Some(ActionCategory::LowRisk);
                m.risk_level = Some(RiskLevel::Low);
            });
            let res = state.wait_for(&req).await.map_err(ApiError::from_control)?;
            set_meta(&meta, |m| m.tab_id = Some(res.tab_id.clone()));
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_page_screenshot_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/page/screenshot".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let sel = extract_profile_selector(&headers, &query, &body);
            let profile = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            let req = PageScreenshotRequest {
                profile_id: profile.id.clone(),
                tab_id: body.get("tabId").and_then(Value::as_str).map(str::to_string),
                full_page: body.get("fullPage").and_then(Value::as_bool),
            };
            set_meta(&meta, |m| {
                m.profile_id = Some(profile.id);
                m.action_category = Some(ActionCategory::LowRisk);
                m.risk_level = Some(RiskLevel::Low);
            });
            let res = state
                .screenshot(&req)
                .await
                .map_err(ApiError::from_control)?;
            set_meta(&meta, |m| m.tab_id = Some(res.tab_id.clone()));
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn get_agents_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/agents".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let list = state.agent_registry.lock().unwrap().list_agents();
            Ok(serde_json::to_value(list).unwrap())
        },
    )
    .await
}

async fn post_agents_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/agents".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: CreateAgentRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid CreateAgentRequest: {}", e),
                )
            })?;
            let created = state
                .agent_registry
                .lock()
                .unwrap()
                .create_agent(req)
                .map_err(|e| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        ErrorCode::InvalidRequest,
                        e.to_string(),
                    )
                })?;
            Ok(serde_json::to_value(created).unwrap())
        },
    )
    .await
}

async fn delete_agent_handler(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let path_str = format!("/agents/{}", agent_id);
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        path_str,
        query,
        Bytes::new(),
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let revoked = state
                .agent_registry
                .lock()
                .unwrap()
                .revoke_agent(&agent_id)
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        ErrorCode::InvalidRequest,
                        format!("Agent \"{}\" not found.", agent_id),
                    )
                })?;
            Ok(serde_json::to_value(revoked).unwrap())
        },
    )
    .await
}

async fn get_approvals_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/approvals".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, query, _body, _meta| async move {
            let status_filter = query.get("status").and_then(|s| match s.as_str() {
                "pending" => Some(ApprovalStatus::Pending),
                "approved" => Some(ApprovalStatus::Approved),
                "denied" => Some(ApprovalStatus::Denied),
                "expired" => Some(ApprovalStatus::Expired),
                _ => None,
            });
            let mut all = state.approval_manager.list_approvals(status_filter);
            if !auth.is_admin {
                if let Some(ref agent) = auth.agent {
                    all.retain(|a| a.agent_id == agent.id);
                }
            }
            Ok(serde_json::to_value(all).unwrap())
        },
    )
    .await
}

async fn post_approval_resolve_handler(
    State(state): State<Arc<AppState>>,
    Path(approval_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    let path_str = format!("/approvals/{}/resolve", approval_id);
    with_auth_and_audit(
        state,
        headers,
        "POST",
        path_str,
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: ResolveApprovalRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid ResolveApprovalRequest: {}", e),
                )
            })?;
            let updated = state
                .approval_manager
                .resolve_approval(&approval_id, req.decision, auth.actor_id, req.reason)
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        ErrorCode::InvalidRequest,
                        format!("Pending approval \"{}\" not found or already resolved.", approval_id),
                    )
                })?;
            state.emit_state_changed();
            Ok(serde_json::to_value(updated).unwrap())
        },
    )
    .await
}

async fn get_logs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/logs".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, query, _body, _meta| async move {
            require_admin(&auth)?;
            let logs_q = LogsQuery {
                profile_id: query.get("profileId").cloned().filter(|s| !s.is_empty()),
                agent_id: query.get("agentId").cloned().filter(|s| !s.is_empty()),
                limit: query.get("limit").and_then(|s| s.parse::<usize>().ok()),
            };
            let entries = state.audit_logger.lock().unwrap().query(&logs_q);
            Ok(serde_json::to_value(entries).unwrap())
        },
    )
    .await
}

async fn get_vpn_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/vpn/status".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.vpn_manager.get_state()).unwrap())
        },
    )
    .await
}

async fn post_vpn_configure_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/vpn/configure".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: VpnConfigureRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid VpnConfigureRequest: {}", e),
                )
            })?;
            let next = state
                .vpn_manager
                .configure(req)
                .await
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            state.sync_vpn_webrtc_guards();
            state.emit_state_changed();
            Ok(serde_json::to_value(next).unwrap())
        },
    )
    .await
}

async fn post_vpn_connect_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/vpn/connect".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let next = state.vpn_manager.connect().await.map_err(|e| {
                let code = if state.vpn_manager.get_state().status
                    == browser_core::VpnStatus::BlockedKillswitch
                {
                    ErrorCode::VpnBlocked
                } else {
                    ErrorCode::InternalError
                };
                ApiError::new(StatusCode::BAD_GATEWAY, code, e)
            })?;
            state.sync_vpn_webrtc_guards();
            state.emit_state_changed();
            Ok(serde_json::to_value(next).unwrap())
        },
    )
    .await
}

async fn post_vpn_disconnect_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/vpn/disconnect".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let next = state.vpn_manager.disconnect().await.map_err(|e| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ErrorCode::InternalError,
                    e,
                )
            })?;
            state.sync_vpn_webrtc_guards();
            state.emit_state_changed();
            Ok(serde_json::to_value(next).unwrap())
        },
    )
    .await
}

async fn post_vpn_killswitch_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/vpn/killswitch".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: VpnKillswitchRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid VpnKillswitchRequest: {}", e),
                )
            })?;
            let next = state
                .vpn_manager
                .set_kill_switch(req.enabled)
                .await
                .map_err(|e| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ErrorCode::InternalError,
                        e,
                    )
                })?;
            state.sync_vpn_webrtc_guards();
            state.emit_state_changed();
            Ok(serde_json::to_value(next).unwrap())
        },
    )
    .await
}

async fn get_datasaver_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/datasaver/status".to_string(),
        query,
        Bytes::new(),
        |state, auth, headers, query, body, meta| async move {
            let profile = resolve_optional_profile(&state, &auth, &headers, &query, &body)?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let st = state.data_saver_manager.get_status(&profile.id);
            Ok(serde_json::to_value(st).unwrap())
        },
    )
    .await
}

async fn post_datasaver_configure_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/datasaver/configure".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            require_admin(&auth)?;
            let profile = resolve_optional_profile(&state, &auth, &headers, &query, &body)?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let req: DataSaverConfigureRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid DataSaverConfigureRequest: {}", e),
                )
            })?;
            let st = state
                .data_saver_manager
                .configure(&profile.id, req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            let _ = state.profile_manager.lock().unwrap().update_profile(
                &profile.id,
                UpdateProfilePatch {
                    data_saver_enabled: Some(st.config.enabled),
                    ..Default::default()
                },
            );
            state.sync_data_saver_guards(&profile.id);
            state.emit_state_changed();
            Ok(serde_json::to_value(st).unwrap())
        },
    )
    .await
}

async fn post_datasaver_reset_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/datasaver/reset".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            require_admin(&auth)?;
            let profile = resolve_optional_profile(&state, &auth, &headers, &query, &body)?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            state.data_saver_manager.reset(&profile.id);
            state.sync_data_saver_guards(&profile.id);
            state.emit_state_changed();
            Ok(json!({ "reset": true, "profileId": profile.id }))
        },
    )
    .await
}

async fn get_adblock_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/adblock/status".to_string(),
        query,
        Bytes::new(),
        |state, auth, headers, query, body, meta| async move {
            let profile = resolve_optional_profile(&state, &auth, &headers, &query, &body)?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let st = state.adblock_manager.get_status(&profile.id);
            Ok(serde_json::to_value(st).unwrap())
        },
    )
    .await
}

async fn post_adblock_configure_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/adblock/configure".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            require_admin(&auth)?;
            let profile = resolve_optional_profile(&state, &auth, &headers, &query, &body)?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let req: AdblockConfigureRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid AdblockConfigureRequest: {}", e),
                )
            })?;
            let st = state
                .adblock_manager
                .configure(&profile.id, req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            let _ = state.profile_manager.lock().unwrap().update_profile(
                &profile.id,
                UpdateProfilePatch {
                    adblock_enabled: Some(st.enabled),
                    ..Default::default()
                },
            );
            state.emit_state_changed();
            Ok(serde_json::to_value(st).unwrap())
        },
    )
    .await
}

async fn post_adblock_update_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/adblock/update".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            require_admin(&auth)?;
            let profile = resolve_optional_profile(&state, &auth, &headers, &query, &body)?;
            set_meta(&meta, |m| m.profile_id = Some(profile.id.clone()));
            let st = state
                .update_adblock_lists_for_profile(Some(&profile.id))
                .await
                .map_err(|e| {
                    ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        ErrorCode::InternalError,
                        e,
                    )
                })?;
            Ok(serde_json::to_value(st).unwrap())
        },
    )
    .await
}

async fn get_ai_providers_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/ai/providers".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            let list = state.assistant_service.list_providers();
            Ok(serde_json::to_value(list).unwrap())
        },
    )
    .await
}

async fn post_ai_providers_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/ai/providers".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpsertAiProviderRequest = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid UpsertAiProviderRequest: {}", e),
                )
            })?;
            let saved = state
                .assistant_service
                .upsert_provider(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn post_ai_chat_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/ai/chat".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let profile = if let Some(sel) = extract_profile_selector(&headers, &query, &body) {
                let p = resolve_and_authorize_profile(&state, &auth, Some(&sel))?;
                set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                Some(p)
            } else {
                None
            };

            let mut req: AssistantChatInput = serde_json::from_value(body).map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidRequest,
                    format!("Invalid AiChatRequest: {}", e),
                )
            })?;
            if let Some(p) = profile {
                req.profile_id = Some(p.id);
            }

            match state.ai_chat(req).await {
                ControlResponse::Ok(data) => Ok(serde_json::to_value(data).unwrap()),
                ControlResponse::Err(err) => Err(ApiError::from_control(err)),
            }
        },
    )
    .await
}

async fn post_ai_connect_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        ControlRoutes::AI_CONNECT.to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            match state.connect_ai().await {
                ControlResponse::Ok(data) => Ok(serde_json::to_value(data).unwrap()),
                ControlResponse::Err(err) => Err(ApiError::from_control(err)),
            }
        },
    )
    .await
}

async fn post_ai_export_skill_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        ControlRoutes::AI_EXPORT_SKILL.to_string(),
        query,
        bytes,
        |state, _auth, _headers, _query, body, _meta| async move {
            let req: ExportAiSkillRequest = if body.is_null() {
                ExportAiSkillRequest::default()
            } else {
                parse_json_req(body, "ExportAiSkillRequest")?
            };
            let res = state.export_ai_skill(&req);
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_ai_export_skill_write_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        ControlRoutes::AI_EXPORT_SKILL_WRITE.to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: WriteAiSkillRequest = parse_json_req(body, "WriteAiSkillRequest")?;
            let res = state
                .write_ai_skill(&req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

fn parse_json_req<T: serde::de::DeserializeOwned>(body: Value, label: &str) -> Result<T, ApiError> {
    serde_json::from_value(body).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            format!("Invalid {}: {}", label, e),
        )
    })
}

async fn get_ai_clis_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/ai/clis".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            let list = state.assistant_service.detect_and_sync_clis();
            Ok(serde_json::to_value(list).unwrap())
        },
    )
    .await
}

async fn post_ai_clis_detect_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/ai/clis/detect".to_string(),
        query,
        bytes,
        |state, _auth, _headers, _query, _body, _meta| async move {
            let list = state.assistant_service.detect_and_sync_clis();
            Ok(serde_json::to_value(list).unwrap())
        },
    )
    .await
}

async fn post_ai_subscription_open_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/ai/subscription/open".to_string(),
        query,
        bytes,
        |state, auth, headers, query, body, meta| async move {
            let mut req: OpenSubscriptionRequest = if body.is_null() {
                OpenSubscriptionRequest::default()
            } else {
                parse_json_req(body.clone(), "OpenSubscriptionRequest")?
            };
            let sel = req
                .profile_id
                .clone()
                .or_else(|| extract_profile_selector(&headers, &query, &body));
            if let Some(ref s) = sel {
                let p = resolve_and_authorize_profile(&state, &auth, Some(s))?;
                set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                req.profile_id = Some(p.id);
            } else if !auth.is_admin {
                let p = resolve_and_authorize_profile(&state, &auth, None)?;
                set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                req.profile_id = Some(p.id);
            }
            let res = state
                .open_ai_subscription(req)
                .await
                .map_err(ApiError::from_control)?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn get_bots_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/bots".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.bot_manager.list_bots()).unwrap())
        },
    )
    .await
}

async fn post_bots_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/bots".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, meta| async move {
            require_admin(&auth)?;
            let mut req: UpsertBotRequest = parse_json_req(body, "UpsertBotRequest")?;
            let p = resolve_and_authorize_profile(&state, &auth, Some(&req.profile_id))?;
            set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
            req.profile_id = p.id;
            let saved = state
                .bot_manager
                .upsert_bot(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_bot_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/bots/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .bot_manager
                .delete_bot(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn post_bot_run_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/bots/{}/run", id),
        query,
        bytes,
        move |state, auth, headers, query, body, meta| async move {
            let mut req: RunBotRequest = parse_json_req(body.clone(), "RunBotRequest")?;
            let sel = req
                .profile_id
                .clone()
                .or_else(|| extract_profile_selector(&headers, &query, &body));
            if let Some(ref s) = sel {
                let p = resolve_and_authorize_profile(&state, &auth, Some(s))?;
                set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                req.profile_id = Some(p.id);
            } else if !auth.is_admin {
                if let Some(bot) = state.bot_manager.get_bot(&id) {
                    let p = resolve_and_authorize_profile(&state, &auth, Some(&bot.profile_id))?;
                    set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                }
            }
            let run = state
                .bot_manager
                .run_bot(&id, req, state.bot_bridge())
                .await
                .map_err(ApiError::from_control)?;
            state.emit_state_changed();
            Ok(serde_json::to_value(run).unwrap())
        },
    )
    .await
}

async fn get_bot_runs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/bots/runs".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, query, _body, _meta| async move {
            require_admin(&auth)?;
            let bot_id = query.get("botId").map(String::as_str);
            let limit = query.get("limit").and_then(|v| v.parse::<usize>().ok());
            Ok(serde_json::to_value(state.bot_manager.list_runs(bot_id, limit)).unwrap())
        },
    )
    .await
}

async fn get_bot_reports_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        ControlRoutes::BOT_REPORTS.to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, query, _body, _meta| async move {
            require_admin(&auth)?;
            let limit = query
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(50);
            Ok(serde_json::to_value(state.bot_manager.list_reports(limit)).unwrap())
        },
    )
    .await
}

async fn get_mcp_servers_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        ControlRoutes::MCP_SERVERS.to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.mcp_servers.list_servers()).unwrap())
        },
    )
    .await
}

async fn post_mcp_servers_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        ControlRoutes::MCP_SERVERS.to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpsertMcpServerRequest = parse_json_req(body, "UpsertMcpServerRequest")?;
            let saved = state
                .mcp_servers
                .upsert_server(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_mcp_server_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/mcp/servers/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .mcp_servers
                .delete_server(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn post_mcp_server_sync_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/mcp/servers/{}/sync", id),
        query,
        bytes,
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let synced = state
                .mcp_servers
                .sync_server(&id)
                .await
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(synced).unwrap())
        },
    )
    .await
}

async fn get_schedules_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/schedules".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.task_scheduler.list_schedules()).unwrap())
        },
    )
    .await
}

async fn post_schedules_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/schedules".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpsertScheduleRequest = parse_json_req(body, "UpsertScheduleRequest")?;
            let saved = state
                .task_scheduler
                .upsert_schedule(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_schedule_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/schedules/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .task_scheduler
                .delete_schedule(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn post_schedule_toggle_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/schedules/{}/toggle", id),
        query,
        bytes,
        move |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: ToggleScheduleRequest = parse_json_req(body, "ToggleScheduleRequest")?;
            let saved = state
                .task_scheduler
                .toggle_schedule(&id, req.enabled)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn post_schedule_run_now_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/schedules/{}/run-now", id),
        query,
        bytes,
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let task = state
                .task_scheduler
                .run_now(&id, state.bot_bridge())
                .await
                .map_err(ApiError::from_control)?;
            state.emit_state_changed();
            Ok(serde_json::to_value(task).unwrap())
        },
    )
    .await
}

async fn get_swarms_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/swarms".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.swarm_orchestrator.list_swarms()).unwrap())
        },
    )
    .await
}

async fn post_swarms_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/swarms".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpsertSwarmRequest = parse_json_req(body, "UpsertSwarmRequest")?;
            let saved = state
                .swarm_orchestrator
                .upsert_swarm(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_swarm_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/swarms/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .swarm_orchestrator
                .delete_swarm(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn post_swarm_run_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/swarms/{}/run", id),
        query,
        bytes,
        move |state, auth, headers, query, body, meta| async move {
            require_admin(&auth)?;
            let mut req: RunSwarmRequest = parse_json_req(body.clone(), "RunSwarmRequest")?;
            let sel = req
                .profile_id
                .clone()
                .or_else(|| extract_profile_selector(&headers, &query, &body));
            if let Some(ref s) = sel {
                let p = resolve_and_authorize_profile(&state, &auth, Some(s))?;
                set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                req.profile_id = Some(p.id);
            }
            let run = state
                .swarm_orchestrator
                .run_swarm(&id, req, state.bot_bridge())
                .await
                .map_err(ApiError::from_control)?;
            state.emit_state_changed();
            Ok(serde_json::to_value(run).unwrap())
        },
    )
    .await
}

async fn get_swarm_runs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/swarms/runs".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, query, _body, _meta| async move {
            require_admin(&auth)?;
            let swarm_id = query.get("swarmId").map(String::as_str);
            let limit = query.get("limit").and_then(|v| v.parse::<usize>().ok());
            Ok(serde_json::to_value(state.swarm_orchestrator.list_runs(swarm_id, limit)).unwrap())
        },
    )
    .await
}

async fn get_swarm_run_by_id_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        format!("/swarms/runs/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let run = state.swarm_orchestrator.get_run(&id).ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    ErrorCode::InvalidRequest,
                    format!("Swarm run \"{}\" not found.", id),
                )
            })?;
            Ok(serde_json::to_value(run).unwrap())
        },
    )
    .await
}

async fn post_swarm_run_cancel_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/swarms/runs/{}/cancel", id),
        query,
        bytes,
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let run = state
                .swarm_orchestrator
                .cancel_run(&id)
                .map_err(ApiError::from_control)?;
            state.emit_state_changed();
            Ok(serde_json::to_value(run).unwrap())
        },
    )
    .await
}

async fn get_skills_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/skills".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.catalog.list_skills()).unwrap())
        },
    )
    .await
}

async fn post_skills_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/skills".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpsertSkillRequest = parse_json_req(body, "UpsertSkillRequest")?;
            let saved = state
                .catalog
                .upsert_skill(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_skill_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/skills/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .catalog
                .delete_skill(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn get_personalities_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/personalities".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.catalog.list_personalities()).unwrap())
        },
    )
    .await
}

async fn post_personalities_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/personalities".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpsertPersonalityRequest = parse_json_req(body, "UpsertPersonalityRequest")?;
            let saved = state
                .catalog
                .upsert_personality(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_personality_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/personalities/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .catalog
                .delete_personality(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn get_tools_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/tools".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.catalog.list_tools()).unwrap())
        },
    )
    .await
}

async fn post_tools_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/tools".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpsertBotToolRequest = parse_json_req(body, "UpsertBotToolRequest")?;
            let saved = state
                .catalog
                .upsert_tool(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_tool_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/tools/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .catalog
                .delete_tool(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn post_personality_reset_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/personalities/{}/reset", id),
        query,
        bytes,
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let reset = state
                .catalog
                .reset_personality_preset(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(reset).unwrap())
        },
    )
    .await
}

async fn get_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/settings".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            Ok(serde_json::to_value(state.settings.get()).unwrap())
        },
    )
    .await
}

async fn post_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/settings".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UpdateSettingsRequest = parse_json_req(body, "UpdateSettingsRequest")?;
            let saved = state
                .settings
                .update(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            state.sync_settings_ui(&saved);
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn post_settings_reset_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/settings/reset".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let saved = state
                .settings
                .reset()
                .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError, e))?;
            state.sync_settings_ui(&saved);
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn get_ai_usage_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/ai/usage".to_string(),
        query,
        Bytes::new(),
        |state, _auth, _headers, _query, _body, _meta| async move {
            let providers = state.assistant_service.list_providers();
            Ok(
                serde_json::to_value(state.ai_usage.summary_with_live_quotas(&providers))
                    .unwrap(),
            )
        },
    )
    .await
}

async fn post_ai_usage_reset_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/ai/usage/reset".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let summary = state
                .ai_usage
                .reset()
                .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError, e))?;
            Ok(serde_json::to_value(summary).unwrap())
        },
    )
    .await
}

async fn get_passwords_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "GET",
        "/passwords".to_string(),
        query,
        Bytes::new(),
        |state, auth, headers, query, _body, meta| async move {
            let pid = if let Some(sel) = extract_profile_selector(&headers, &query, &Value::Null) {
                let p = resolve_and_authorize_profile(&state, &auth, Some(&sel))?;
                set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                Some(p.id)
            } else if !auth.is_admin {
                let p = resolve_and_authorize_profile(&state, &auth, None)?;
                set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
                Some(p.id)
            } else {
                None
            };
            let q = query.get("query").map(String::as_str);
            let origin = query.get("origin").map(String::as_str);
            Ok(serde_json::to_value(state.passwords.list_entries(pid.as_deref(), q, origin)).unwrap())
        },
    )
    .await
}

async fn post_passwords_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/passwords".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, meta| async move {
            require_admin(&auth)?;
            let mut req: UpsertPasswordRequest = parse_json_req(body, "UpsertPasswordRequest")?;
            let p = resolve_and_authorize_profile(&state, &auth, Some(&req.profile_id))?;
            set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
            req.profile_id = p.id;
            let saved = state
                .passwords
                .upsert_entry(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_password_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        format!("/passwords/{}", id),
        query,
        Bytes::new(),
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let deleted = state
                .passwords
                .delete_entry(&id)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(json!({ "deleted": deleted, "id": id }))
        },
    )
    .await
}

async fn post_password_reveal_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/passwords/{}/reveal", id),
        query,
        bytes,
        move |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let clear_secs = state.settings.get().clipboard_clear_seconds;
            let res = state
                .passwords
                .reveal_password(&id, Some(clear_secs))
                .map_err(|e| ApiError::new(StatusCode::NOT_FOUND, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_password_autofill_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        format!("/passwords/{}/autofill", id),
        query,
        bytes,
        move |state, auth, headers, query, body, meta| async move {
            require_admin(&auth)?;
            let mut req: AutofillPasswordRequest = parse_json_req(body.clone(), "AutofillPasswordRequest")?;
            let sel = if req.profile_id.trim().is_empty() {
                extract_profile_selector(&headers, &query, &body)
            } else {
                Some(req.profile_id.clone())
            };
            let p = resolve_and_authorize_profile(&state, &auth, sel.as_deref())?;
            set_meta(&meta, |m| {
                m.profile_id = Some(p.id.clone());
                m.tab_id = req.tab_id.clone();
            });
            req.profile_id = p.id;
            let res = state
                .autofill_password(&id, req)
                .await
                .map_err(ApiError::from_control)?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_passwords_generate_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/passwords/generate".to_string(),
        query,
        bytes,
        |_state, _auth, _headers, _query, body, _meta| async move {
            let opts: PasswordGeneratorOptions = if body.is_null() {
                PasswordGeneratorOptions::default()
            } else {
                parse_json_req(body, "PasswordGeneratorOptions")?
            };
            let res = PasswordVault::generate_password(&opts)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_passwords_import_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/passwords/import".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, meta| async move {
            require_admin(&auth)?;
            let mut req: ImportPasswordsRequest = parse_json_req(body, "ImportPasswordsRequest")?;
            let p = resolve_and_authorize_profile(&state, &auth, Some(&req.profile_id))?;
            set_meta(&meta, |m| m.profile_id = Some(p.id.clone()));
            req.profile_id = p.id;
            let res = state
                .passwords
                .import_passwords(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_passwords_export_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/passwords/export".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let mut req: ExportPasswordsRequest = parse_json_req(body, "ExportPasswordsRequest")?;
            if let Some(ref pid) = req.profile_id {
                let p = resolve_and_authorize_profile(&state, &auth, Some(pid))?;
                req.profile_id = Some(p.id);
            }
            let res = state
                .passwords
                .export_passwords(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(res).unwrap())
        },
    )
    .await
}

async fn post_settings_wallpaper_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    bytes: Bytes,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "POST",
        "/settings/wallpaper".to_string(),
        query,
        bytes,
        |state, auth, _headers, _query, body, _meta| async move {
            require_admin(&auth)?;
            let req: UploadWallpaperRequest = parse_json_req(body, "UploadWallpaperRequest")?;
            let saved = state
                .settings
                .save_custom_wallpaper(req)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

async fn delete_settings_wallpaper_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_auth_and_audit(
        state,
        headers,
        "DELETE",
        "/settings/wallpaper".to_string(),
        query,
        Bytes::new(),
        |state, auth, _headers, _query, _body, _meta| async move {
            require_admin(&auth)?;
            let saved = state
                .settings
                .clear_custom_wallpaper()
                .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError, e))?;
            Ok(serde_json::to_value(saved).unwrap())
        },
    )
    .await
}

fn is_safe_asset_filename(name: &str, allowed_exts: &[&str]) -> bool {
    if name.is_empty() || name.contains("..") || name.contains('/') || name.contains('\\') {
        return false;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    allowed_exts
        .iter()
        .any(|ext| lower.ends_with(&format!(".{}", ext)))
}

fn content_type_for_path(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

fn serve_asset_file_with_cors(
    path: &std::path::Path,
    no_store: bool,
    allow_wildcard_cors: bool,
) -> Response {
    let Ok(bytes) = std::fs::read(path) else {
        let mut resp = (StatusCode::NOT_FOUND, "Not Found").into_response();
        if allow_wildcard_cors {
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                header::HeaderValue::from_static("*"),
            );
        }
        return resp;
    };
    let ct = content_type_for_path(path);
    let cc = if no_store {
        "no-store"
    } else {
        "public, max-age=3600"
    };
    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, cc)],
        bytes,
    )
        .into_response();
    if allow_wildcard_cors {
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::HeaderValue::from_static("*"),
        );
    }
    resp
}

fn serve_asset_file(path: &std::path::Path, no_store: bool) -> Response {
    serve_asset_file_with_cors(path, no_store, true)
}

async fn get_branding_asset_handler(
    State(state): State<Arc<AppState>>,
    Path(file): Path<String>,
) -> Response {
    if !is_safe_asset_filename(&file, &["png", "ico", "jpg"]) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            "Invalid asset filename",
        )
            .into_response();
    }
    serve_asset_file(&state.assets_dir.join("branding").join(&file), false)
}

fn map_legacy_theme_filename(file: &str) -> String {
    match file.to_ascii_lowercase().as_str() {
        "midnight_slate.jpg" => "ignis_fatuus.jpg".to_string(),
        "sunset_amber.jpg" => "lantern_marsh.jpg".to_string(),
        "emerald_forest.jpg" => "foxfire_glade.jpg".to_string(),
        "obsidian_carbon.jpg" => "kitsunebi_violet.jpg".to_string(),
        "arctic_light.jpg" => "fen_mist.jpg".to_string(),
        "nord_frost.jpg" => "peat_ember.jpg".to_string(),
        "high_contrast.jpg" => "beacon_contrast.jpg".to_string(),
        _ => file.to_string(),
    }
}

async fn get_theme_asset_handler(
    State(state): State<Arc<AppState>>,
    Path(file): Path<String>,
) -> Response {
    if !is_safe_asset_filename(&file, &["jpg", "png"]) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            "Invalid theme asset filename",
        )
            .into_response();
    }
    let mapped = map_legacy_theme_filename(&file);
    serve_asset_file(&state.assets_dir.join("themes").join(&mapped), false)
}

async fn get_theme_thumb_asset_handler(
    State(state): State<Arc<AppState>>,
    Path(file): Path<String>,
) -> Response {
    if !is_safe_asset_filename(&file, &["jpg", "png"]) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
            "Invalid theme thumbnail filename",
        )
            .into_response();
    }
    let mapped = map_legacy_theme_filename(&file);
    serve_asset_file(
        &state.assets_dir.join("themes").join("thumbs").join(&mapped),
        false,
    )
}

async fn get_custom_wallpaper_handler(State(state): State<Arc<AppState>>) -> Response {
    let Some(path) = state.settings.custom_wallpaper_path() else {
        return (StatusCode::NOT_FOUND, "No custom wallpaper").into_response();
    };
    serve_asset_file_with_cors(&path, true, false)
}

pub async fn start_control_server(
    state: Arc<AppState>,
    requested_port: u16,
) -> Result<(u16, tokio::task::JoinHandle<()>), String> {
    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/profiles", get(get_profiles_handler).post(post_profiles_handler))
        .route("/profiles/{id}", delete(delete_profile_handler))
        .route("/profiles/select", post(post_profiles_select_handler))
        .route("/session", get(get_session_handler).post(post_session_handler))
        .route("/tabs", get(get_tabs_handler).post(post_tabs_handler))
        .route("/tabs/suspend-idle", post(post_tabs_suspend_idle_handler))
        .route("/tabs/suspended", get(get_tabs_suspended_handler))
        .route("/tabs/{id}/activate", post(post_tab_activate_handler))
        .route("/tabs/{id}", delete(delete_tab_handler))
        .route("/navigate", post(post_navigate_handler))
        .route("/page/read", post(post_page_read_handler))
        .route("/page/click", post(post_page_click_handler))
        .route("/page/type", post(post_page_type_handler))
        .route("/page/wait", post(post_page_wait_handler))
        .route("/page/screenshot", post(post_page_screenshot_handler))
        .route("/agents", get(get_agents_handler).post(post_agents_handler))
        .route("/agents/{id}", delete(delete_agent_handler))
        .route("/approvals", get(get_approvals_handler))
        .route("/approvals/{id}/resolve", post(post_approval_resolve_handler))
        .route("/logs", get(get_logs_handler))
        .route("/vpn/status", get(get_vpn_status_handler))
        .route("/vpn/configure", post(post_vpn_configure_handler))
        .route("/vpn/connect", post(post_vpn_connect_handler))
        .route("/vpn/disconnect", post(post_vpn_disconnect_handler))
        .route("/vpn/killswitch", post(post_vpn_killswitch_handler))
        .route("/datasaver/status", get(get_datasaver_status_handler))
        .route("/datasaver/configure", post(post_datasaver_configure_handler))
        .route("/datasaver/reset", post(post_datasaver_reset_handler))
        .route("/adblock/status", get(get_adblock_status_handler))
        .route("/adblock/configure", post(post_adblock_configure_handler))
        .route("/adblock/update", post(post_adblock_update_handler))
        .route("/ai/providers", get(get_ai_providers_handler).post(post_ai_providers_handler))
        .route("/ai/chat", post(post_ai_chat_handler))
        .route(ControlRoutes::AI_CONNECT, post(post_ai_connect_handler))
        .route(
            ControlRoutes::AI_EXPORT_SKILL,
            post(post_ai_export_skill_handler),
        )
        .route(
            ControlRoutes::AI_EXPORT_SKILL_WRITE,
            post(post_ai_export_skill_write_handler),
        )
        .route("/ai/clis", get(get_ai_clis_handler))
        .route("/ai/clis/detect", post(post_ai_clis_detect_handler))
        .route("/ai/subscription/open", post(post_ai_subscription_open_handler))
        .route("/bots", get(get_bots_handler).post(post_bots_handler))
        .route("/bots/runs", get(get_bot_runs_handler))
        .route(ControlRoutes::BOT_REPORTS, get(get_bot_reports_handler))
        .route("/bots/{id}", delete(delete_bot_handler))
        .route("/bots/{id}/run", post(post_bot_run_handler))
        .route(
            ControlRoutes::MCP_SERVERS,
            get(get_mcp_servers_handler).post(post_mcp_servers_handler),
        )
        .route(
            ControlRoutes::MCP_SERVER_BY_ID,
            delete(delete_mcp_server_handler),
        )
        .route(
            ControlRoutes::MCP_SERVER_SYNC,
            post(post_mcp_server_sync_handler),
        )
        .route("/schedules", get(get_schedules_handler).post(post_schedules_handler))
        .route("/schedules/{id}", delete(delete_schedule_handler))
        .route("/schedules/{id}/toggle", post(post_schedule_toggle_handler))
        .route("/schedules/{id}/run-now", post(post_schedule_run_now_handler))
        .route("/swarms", get(get_swarms_handler).post(post_swarms_handler))
        .route("/swarms/runs", get(get_swarm_runs_handler))
        .route("/swarms/runs/{id}", get(get_swarm_run_by_id_handler))
        .route("/swarms/runs/{id}/cancel", post(post_swarm_run_cancel_handler))
        .route("/swarms/{id}", delete(delete_swarm_handler))
        .route("/swarms/{id}/run", post(post_swarm_run_handler))
        .route("/skills", get(get_skills_handler).post(post_skills_handler))
        .route("/skills/{id}", delete(delete_skill_handler))
        .route("/personalities", get(get_personalities_handler).post(post_personalities_handler))
        .route("/personalities/{id}", delete(delete_personality_handler))
        .route("/personalities/{id}/reset", post(post_personality_reset_handler))
        .route("/tools", get(get_tools_handler).post(post_tools_handler))
        .route("/tools/{id}", delete(delete_tool_handler))
        .route("/settings", get(get_settings_handler).post(post_settings_handler))
        .route("/settings/reset", post(post_settings_reset_handler))
        .route(
            "/settings/wallpaper",
            post(post_settings_wallpaper_handler).delete(delete_settings_wallpaper_handler),
        )
        .route("/assets/branding/{file}", get(get_branding_asset_handler))
        .route("/assets/themes/{file}", get(get_theme_asset_handler))
        .route("/assets/themes/thumbs/{file}", get(get_theme_thumb_asset_handler))
        .route("/assets/custom-wallpaper", get(get_custom_wallpaper_handler))
        .route("/ai/usage", get(get_ai_usage_handler))
        .route("/ai/usage/reset", post(post_ai_usage_reset_handler))
        .route("/passwords", get(get_passwords_handler).post(post_passwords_handler))
        .route("/passwords/generate", post(post_passwords_generate_handler))
        .route("/passwords/import", post(post_passwords_import_handler))
        .route("/passwords/export", post(post_passwords_export_handler))
        .route("/passwords/{id}", delete(delete_password_handler))
        .route("/passwords/{id}/reveal", post(post_password_reveal_handler))
        .route("/passwords/{id}/autofill", post(post_password_autofill_handler))
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind(("127.0.0.1", requested_port))
        .await
        .map_err(|e| format!("Failed to bind ControlServer on 127.0.0.1:{}: {}", requested_port, e))?;
    let actual_port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read ControlServer local_addr: {}", e))?
        .port();

    let base_url = format!("http://127.0.0.1:{}", actual_port);
    state.set_control_base_url(base_url.clone());
    state.vpn_manager.set_control_port(actual_port).await;

    let record = ControlEndpointRecord {
        host: "127.0.0.1".to_string(),
        port: actual_port,
        base_url,
        pid: std::process::id(),
        started_at: Utc::now().to_rfc3339(),
        admin_token: Some(state.admin_token.clone()),
    };
    write_control_endpoint(&state.paths.control_endpoint_file, &record)
        .map_err(|e| format!("Failed to write control-endpoint.json: {}", e))?;

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    Ok((actual_port, handle))
}
