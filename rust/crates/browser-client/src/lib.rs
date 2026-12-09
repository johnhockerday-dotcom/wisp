use browser_core::{
    AdblockConfigureRequest, AdblockStatus, AgentCreateResult, AgentPrincipal, AiChatRequest,
    AiChatResponse, AiProviderConfig, AiUsageSummary, ApprovalRequest, ApprovalStatus, AuditEntry,
    AutofillPasswordRequest, AutofillPasswordResponse, BotConfig, BotReportRecord, BotRunRecord,
    BotToolConfig,
    BrowserSettings, ControlError, ControlResponse, ControlRoutes, CreateAgentRequest,
    CreateProfileRequest, CreateTabRequest, DataSaverConfigureRequest, DataSaverStatusResponse,
    DetectedAiCli, ErrorCode, ExportAiSkillRequest, ExportAiSkillResponse, ExportPasswordsRequest,
    GeneratedPasswordResult, HealthResponse, ImportPasswordsRequest, LogsQuery, McpServerConfig,
    NavigateRequest,
    NavigateResponse, OpenSubscriptionRequest, OpenSubscriptionResponse, PageClickRequest,
    PageClickResponse, PageReadRequest, PageReadResponse, PageScreenshotRequest,
    PageScreenshotResponse, PageTypeRequest, PageTypeResponse, PageWaitRequest, PageWaitResponse,
    PasswordEntryMeta, PasswordExportResult, PasswordGeneratorOptions, PasswordImportResult,
    PersonalityConfig, Profile, ResolveApprovalRequest, RevealPasswordResponse, RunBotRequest,
    RunSwarmRequest, ScheduledTask, SelectProfileRequest, SessionSnapshot, SkillConfig,
    SwarmConfig, SwarmRunRecord, SyncMcpServerResponse, Tab, ToggleScheduleRequest,
    UpdateSettingsRequest, UpsertBotRequest, UpsertBotToolRequest, UpsertMcpServerRequest,
    UpsertPasswordRequest, UpsertPersonalityRequest,
    UpsertScheduleRequest, UpsertSkillRequest, UpsertSwarmRequest, VpnConfigureRequest,
    VpnKillswitchRequest, VpnState, WriteAiSkillRequest, WriteAiSkillResponse, AGENT_HEADER,
    AUTH_HEADER, PROFILE_HEADER,
};
use browser_platform::{
    read_control_endpoint, validate_localhost_host, ControlEndpointRecord, PlatformPaths,
};
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const DEFAULT_TIMEOUT_MS: u64 = 20_000;
pub const DEFAULT_ENSURE_RUNNING_TIMEOUT_MS: u64 = 25_000;

#[derive(Debug, Clone, Default)]
pub struct ControlClientOptions {
    pub port: Option<u16>,
    pub data_dir: Option<PathBuf>,
    pub token: Option<String>,
    pub agent_id: Option<String>,
    /// Only allow falling back to `endpoint.admin_token` for local admin CLI commands
    /// when NO explicit agent token (`--token` or `AIBROWSER_TOKEN`) was supplied.
    pub allow_admin_token: bool,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnsureRunningResult {
    pub started: bool,
    pub health: HealthResponse,
}

#[derive(Debug, Clone)]
pub struct OpenSessionRequest {
    pub profile: String,
    pub headless: Option<bool>,
    pub attach: bool,
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSessionResult {
    pub profile: Profile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab: Option<Tab>,
    pub session: SessionSnapshot,
    pub attached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConnection {
    pub base_url: String,
    pub token: Option<String>,
    pub endpoint: Option<ControlEndpointRecord>,
}

#[derive(Debug, Clone)]
pub struct ControlClient {
    explicit_port: Option<u16>,
    data_dir: Option<PathBuf>,
    explicit_token: Option<String>,
    agent_id: Option<String>,
    allow_admin_token: bool,
    timeout: Duration,
    http: reqwest::Client,
}

impl ControlClient {
    pub fn new(options: ControlClientOptions) -> Self {
        let explicit_port = options.port.or_else(|| parse_port_env("AIBROWSER_PORT"));

        let data_dir = options
            .data_dir
            .and_then(|p| {
                let s = p.to_string_lossy().trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(s))
                }
            })
            .or_else(|| {
                env::var("AIBROWSER_DATA_DIR")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });

        // IMPORTANT: Explicit agent token from --token or AIBROWSER_TOKEN must NEVER fall back to admin_token.
        let explicit_token = options
            .token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                env::var("AIBROWSER_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let agent_id = options
            .agent_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let allow_admin_token = options.allow_admin_token && explicit_token.is_none();
        let timeout = Duration::from_millis(options.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS));

        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            explicit_port,
            data_dir,
            explicit_token,
            agent_id,
            allow_admin_token,
            timeout,
            http,
        }
    }

    pub fn allow_admin_token(&self) -> bool {
        self.allow_admin_token
    }

    pub fn explicit_token(&self) -> Option<&str> {
        self.explicit_token.as_deref()
    }

    pub fn explicit_port(&self) -> Option<u16> {
        self.explicit_port
    }

    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    pub fn resolve_connection_for(
        &self,
        port_override: Option<u16>,
        data_dir_override: Option<&Path>,
    ) -> Option<ResolvedConnection> {
        let effective_data_dir = data_dir_override.or(self.data_dir.as_deref());
        let paths = PlatformPaths::resolve(effective_data_dir);
        let endpoint = read_control_endpoint(&paths.control_endpoint_file)
            .ok()
            .flatten();

        let target_port = port_override.or(self.explicit_port);
        let port = target_port.or_else(|| endpoint.as_ref().map(|ep| ep.port))?;
        if port == 0 {
            return None;
        }

        let host = endpoint
            .as_ref()
            .filter(|ep| target_port.is_none() || target_port == Some(ep.port))
            .and_then(|ep| validate_localhost_host(&ep.host).ok())
            .unwrap_or("127.0.0.1");

        let base_url = format!("http://{}:{}", host, port);

        // Strictly enforce: if an explicit agent token was provided, NEVER fall back to admin_token.
        let mut token = self.explicit_token.clone();
        if token.is_none() && self.allow_admin_token {
            if let Some(ep) = &endpoint {
                if target_port.is_none() || target_port == Some(ep.port) {
                    token = ep.admin_token.clone();
                }
            }
        }

        Some(ResolvedConnection {
            base_url,
            token,
            endpoint,
        })
    }

    pub fn resolve_connection(&self) -> Option<ResolvedConnection> {
        self.resolve_connection_for(None, None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_with_overrides<T: DeserializeOwned>(
        &self,
        method: Method,
        route: &str,
        body: Option<serde_json::Value>,
        query: Vec<(&str, String)>,
        profile_id: Option<&str>,
        skip_auth: bool,
        timeout_override: Option<Duration>,
        port_override: Option<u16>,
        data_dir_override: Option<&Path>,
    ) -> ControlResponse<T> {
        let Some(conn) = self.resolve_connection_for(port_override, data_dir_override) else {
            return ControlResponse::err(
                ErrorCode::InternalError,
                "Browser control server endpoint not found. Start the browser or pass --port / AIBROWSER_PORT.",
            );
        };

        let mut url = match reqwest::Url::parse(&format!("{}{}", conn.base_url, route)) {
            Ok(u) => u,
            Err(e) => {
                return ControlResponse::err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid control server URL: {}", e),
                );
            }
        };

        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in &query {
                if !v.is_empty() {
                    pairs.append_pair(k, v);
                }
            }
        }

        let mut req_builder = self
            .http
            .request(method, url)
            .timeout(timeout_override.unwrap_or(self.timeout));

        if !skip_auth {
            if let Some(token) = &conn.token {
                req_builder = req_builder.header(AUTH_HEADER, format!("Bearer {}", token));
            }
        }
        if let Some(pid) = profile_id {
            if !pid.is_empty() {
                req_builder = req_builder.header(PROFILE_HEADER, pid);
            }
        }
        if let Some(agent_id) = &self.agent_id {
            req_builder = req_builder.header(AGENT_HEADER, agent_id);
        }
        if let Some(json_body) = body {
            req_builder = req_builder.json(&json_body);
        }

        let resp = match req_builder.send().await {
            Ok(r) => r,
            Err(err) => {
                let code = if err.is_timeout() {
                    ErrorCode::Timeout
                } else {
                    ErrorCode::InternalError
                };
                return ControlResponse::err(
                    code,
                    format!("Control server request failed: {}", err),
                );
            }
        };

        let status = resp.status();
        let raw_text = match resp.text().await {
            Ok(t) => t,
            Err(err) => {
                return ControlResponse::err(
                    ErrorCode::InternalError,
                    format!("Failed to read control server response: {}", err),
                );
            }
        };

        if let Ok(parsed) = serde_json::from_str::<ControlResponse<T>>(&raw_text) {
            return parsed;
        }

        if status.is_success() {
            let val = if raw_text.trim().is_empty() {
                serde_json::Value::Null
            } else {
                match serde_json::from_str::<serde_json::Value>(&raw_text) {
                    Ok(v) => v,
                    Err(e) => {
                        return ControlResponse::err(
                            ErrorCode::InternalError,
                            format!("Failed to parse control server response JSON: {}", e),
                        );
                    }
                }
            };
            return match serde_json::from_value::<T>(val) {
                Ok(data) => ControlResponse::ok(data),
                Err(e) => ControlResponse::err(
                    ErrorCode::InternalError,
                    format!("Failed to decode control server response payload: {}", e),
                ),
            };
        }

        let code = match status.as_u16() {
            401 => ErrorCode::Unauthorized,
            400 => ErrorCode::InvalidRequest,
            403 => ErrorCode::ProfileAccessDenied,
            _ => ErrorCode::InternalError,
        };
        let message = if raw_text.trim().is_empty() {
            format!("Control server responded with HTTP {}", status.as_u16())
        } else {
            raw_text
        };
        ControlResponse::err(code, message)
    }

    #[allow(clippy::too_many_arguments)]
    async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        route: &str,
        body: Option<serde_json::Value>,
        query: Vec<(&str, String)>,
        profile_id: Option<&str>,
        skip_auth: bool,
        timeout_override: Option<Duration>,
    ) -> ControlResponse<T> {
        self.request_with_overrides(
            method,
            route,
            body,
            query,
            profile_id,
            skip_auth,
            timeout_override,
            None,
            None,
        )
        .await
    }

    pub async fn is_reachable(&self, timeout_ms: u64) -> bool {
        self.request::<HealthResponse>(
            Method::GET,
            ControlRoutes::HEALTH,
            None,
            Vec::new(),
            None,
            true,
            Some(Duration::from_millis(timeout_ms)),
        )
        .await
        .is_ok()
    }

    pub async fn ensure_running(
        &self,
        headless: bool,
        attach: bool,
        data_dir: Option<&Path>,
        port: Option<u16>,
    ) -> ControlResponse<EnsureRunningResult> {
        let target_port = port.or(self.explicit_port);
        let target_data_dir = data_dir.map(PathBuf::from).or_else(|| self.data_dir.clone());

        let existing = self
            .request_with_overrides::<HealthResponse>(
                Method::GET,
                ControlRoutes::HEALTH,
                None,
                Vec::new(),
                None,
                true,
                Some(Duration::from_millis(1500)),
                target_port,
                target_data_dir.as_deref(),
            )
            .await;

        if let ControlResponse::Ok(health) = existing {
            return ControlResponse::ok(EnsureRunningResult {
                started: false,
                health,
            });
        }

        if attach {
            return ControlResponse::err(
                ErrorCode::InternalError,
                "No running browser session is reachable to attach to (--attach / attach: true).",
            );
        }

        let Some(browser_bin) = locate_browser_binary() else {
            return ControlResponse::err(
                ErrorCode::InternalError,
                "Could not locate ai-browser executable next to current_exe or in target/debug / target/release.",
            );
        };

        let mut cmd = Command::new(&browser_bin);
        if headless {
            cmd.arg("--headless");
        }
        if let Some(p) = target_port {
            cmd.arg("--control-port").arg(p.to_string());
            cmd.env("AIBROWSER_PORT", p.to_string());
        }
        if let Some(dir) = &target_data_dir {
            cmd.arg("--data-dir").arg(dir);
            cmd.env("AIBROWSER_DATA_DIR", dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let flags = if headless {
                CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
            } else {
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
            };
            cmd.creation_flags(flags);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return ControlResponse::err(
                    ErrorCode::InternalError,
                    format!(
                        "Failed to spawn browser process {}: {}",
                        browser_bin.display(),
                        e
                    ),
                );
            }
        };

        let deadline = Instant::now() + Duration::from_millis(DEFAULT_ENSURE_RUNNING_TIMEOUT_MS);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return ControlResponse::err(
                        ErrorCode::InternalError,
                        format!(
                            "Browser process exited prematurely with status {}.",
                            status
                        ),
                    );
                }
                Ok(None) => {}
                Err(e) => {
                    return ControlResponse::err(
                        ErrorCode::InternalError,
                        format!("Failed waiting on browser process: {}", e),
                    );
                }
            }

            let health = self
                .request_with_overrides::<HealthResponse>(
                    Method::GET,
                    ControlRoutes::HEALTH,
                    None,
                    Vec::new(),
                    None,
                    true,
                    Some(Duration::from_millis(1200)),
                    target_port,
                    target_data_dir.as_deref(),
                )
                .await;

            if let ControlResponse::Ok(h) = health {
                return ControlResponse::ok(EnsureRunningResult {
                    started: true,
                    health: h,
                });
            }

            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        ControlResponse::err(
            ErrorCode::Timeout,
            "Timed out waiting for Rust browser control server /health endpoint.",
        )
    }

    pub async fn open_session(&self, req: OpenSessionRequest) -> ControlResponse<OpenSessionResult> {
        let profile_input = req.profile.trim();
        if profile_input.is_empty() {
            return ControlResponse::err(
                ErrorCode::ProfileRequired,
                "Explicit profile ID or name is required to open a browser session.",
            );
        }

        let was_reachable = self.is_reachable(1200).await;
        if !was_reachable {
            if req.attach {
                return ControlResponse::err(
                    ErrorCode::InternalError,
                    "No running browser session is reachable to attach to (--attach / attach: true).",
                );
            }
            let Some(headless) = req.headless else {
                return ControlResponse::err(
                    ErrorCode::InternalError,
                    "Browser control server is not running. Start the browser or pass --headless / --headed.",
                );
            };
            let ensured = self
                .ensure_running(headless, req.attach, self.data_dir.as_deref(), self.explicit_port)
                .await;
            if let ControlResponse::Err(e) = ensured {
                return ControlResponse::Err(e);
            }
        }

        let selected = match self
            .select_profile(&SelectProfileRequest {
                profile_id: profile_input.to_string(),
            })
            .await
        {
            ControlResponse::Ok(p) => p,
            ControlResponse::Err(e) => return ControlResponse::Err(e),
        };

        let mut tab = None;
        if let Some(url) = req.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            match self
                .open_tab(&CreateTabRequest {
                    profile_id: selected.id.clone(),
                    url: Some(url.to_string()),
                    activate: Some(true),
                })
                .await
            {
                ControlResponse::Ok(t) => tab = Some(t),
                ControlResponse::Err(e) => return ControlResponse::Err(e),
            }
        }

        let session = match self.get_session(Some(&selected.id)).await {
            ControlResponse::Ok(s) => s,
            ControlResponse::Err(e) => return ControlResponse::Err(e),
        };

        ControlResponse::ok(OpenSessionResult {
            profile: selected,
            tab,
            session,
            attached: was_reachable,
        })
    }

    pub async fn health(&self) -> ControlResponse<HealthResponse> {
        self.request(
            Method::GET,
            ControlRoutes::HEALTH,
            None,
            Vec::new(),
            None,
            true,
            None,
        )
        .await
    }

    pub async fn get_session(&self, profile_id: Option<&str>) -> ControlResponse<SessionSnapshot> {
        let query = profile_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| vec![("profileId", p.to_string())])
            .unwrap_or_default();
        self.request(
            Method::GET,
            ControlRoutes::SESSION,
            None,
            query,
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn list_profiles(&self) -> ControlResponse<Vec<Profile>> {
        self.request(
            Method::GET,
            ControlRoutes::PROFILES,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn create_profile(&self, req: &CreateProfileRequest) -> ControlResponse<Profile> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::PROFILES,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn select_profile(&self, req: &SelectProfileRequest) -> ControlResponse<Profile> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::PROFILES_SELECT,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            None,
        )
        .await
    }

    pub async fn list_tabs(&self, profile_id: &str) -> ControlResponse<Vec<Tab>> {
        let query = if profile_id.is_empty() {
            Vec::new()
        } else {
            vec![("profileId", profile_id.to_string())]
        };
        self.request(
            Method::GET,
            ControlRoutes::TABS,
            None,
            query,
            Some(profile_id),
            false,
            None,
        )
        .await
    }

    pub async fn open_tab(&self, req: &CreateTabRequest) -> ControlResponse<Tab> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::TABS,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            None,
        )
        .await
    }

    pub async fn close_tab(
        &self,
        tab_id: &str,
        profile_id: Option<&str>,
    ) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::TAB_BY_ID, &[("id", tab_id)]);
        let query = profile_id
            .filter(|s| !s.is_empty())
            .map(|p| vec![("profileId", p.to_string())])
            .unwrap_or_default();
        self.request(
            Method::DELETE,
            &route,
            None,
            query,
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn activate_tab(
        &self,
        tab_id: &str,
        profile_id: Option<&str>,
    ) -> ControlResponse<Tab> {
        let route = build_route(ControlRoutes::TAB_ACTIVATE, &[("id", tab_id)]);
        let body = match profile_id.filter(|s| !s.is_empty()) {
            Some(pid) => serde_json::json!({ "profileId": pid }),
            None => serde_json::json!({}),
        };
        self.request(
            Method::POST,
            &route,
            Some(body),
            Vec::new(),
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn navigate(&self, req: &NavigateRequest) -> ControlResponse<NavigateResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::NAVIGATE,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            None,
        )
        .await
    }

    pub async fn read_page(&self, req: &PageReadRequest) -> ControlResponse<PageReadResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::PAGE_READ,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            None,
        )
        .await
    }

    pub async fn click(&self, req: &PageClickRequest) -> ControlResponse<PageClickResponse> {
        let body = to_json_value(req);
        let timeout_override = req.timeout_ms.map(|ms| {
            self.timeout
                .max(Duration::from_millis(ms.saturating_add(5000)))
        });
        self.request(
            Method::POST,
            ControlRoutes::PAGE_CLICK,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            timeout_override,
        )
        .await
    }

    pub async fn type_text(&self, req: &PageTypeRequest) -> ControlResponse<PageTypeResponse> {
        let body = to_json_value(req);
        let timeout_override = req.timeout_ms.map(|ms| {
            self.timeout
                .max(Duration::from_millis(ms.saturating_add(5000)))
        });
        self.request(
            Method::POST,
            ControlRoutes::PAGE_TYPE,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            timeout_override,
        )
        .await
    }

    pub async fn wait_for(&self, req: &PageWaitRequest) -> ControlResponse<PageWaitResponse> {
        let body = to_json_value(req);
        let timeout_override = req.timeout_ms.map(|ms| {
            self.timeout
                .max(Duration::from_millis(ms.saturating_add(5000)))
        });
        self.request(
            Method::POST,
            ControlRoutes::PAGE_WAIT,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            timeout_override,
        )
        .await
    }

    pub async fn screenshot(
        &self,
        req: &PageScreenshotRequest,
    ) -> ControlResponse<PageScreenshotResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::PAGE_SCREENSHOT,
            body,
            Vec::new(),
            Some(&req.profile_id),
            false,
            None,
        )
        .await
    }

    pub async fn list_agents(&self) -> ControlResponse<Vec<AgentPrincipal>> {
        self.request(
            Method::GET,
            ControlRoutes::AGENTS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn create_agent(
        &self,
        req: &CreateAgentRequest,
    ) -> ControlResponse<AgentCreateResult> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::AGENTS,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn revoke_agent(&self, agent_id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::AGENT_BY_ID, &[("id", agent_id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
    ) -> ControlResponse<Vec<ApprovalRequest>> {
        let query = status
            .map(|s| vec![("status", approval_status_str(s).to_string())])
            .unwrap_or_default();
        let res = self
            .request::<Vec<ApprovalRequest>>(
                Method::GET,
                ControlRoutes::APPROVALS,
                None,
                query,
                None,
                false,
                None,
            )
            .await;

        match (res, status) {
            (ControlResponse::Ok(items), Some(expected)) => {
                ControlResponse::ok(items.into_iter().filter(|a| a.status == expected).collect())
            }
            (other, _) => other,
        }
    }

    pub async fn resolve_approval(
        &self,
        id: &str,
        req: &ResolveApprovalRequest,
    ) -> ControlResponse<ApprovalRequest> {
        let route = build_route(ControlRoutes::APPROVAL_RESOLVE, &[("id", id)]);
        let body = to_json_value(req);
        self.request(
            Method::POST,
            &route,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn query_logs(&self, q: Option<&LogsQuery>) -> ControlResponse<Vec<AuditEntry>> {
        let mut query = Vec::new();
        if let Some(q) = q {
            if let Some(pid) = &q.profile_id {
                if !pid.is_empty() {
                    query.push(("profileId", pid.clone()));
                }
            }
            if let Some(aid) = &q.agent_id {
                if !aid.is_empty() {
                    query.push(("agentId", aid.clone()));
                }
            }
            if let Some(limit) = q.limit {
                query.push(("limit", limit.to_string()));
            }
        }
        self.request(
            Method::GET,
            ControlRoutes::LOGS,
            None,
            query,
            None,
            false,
            None,
        )
        .await
    }

    pub async fn vpn_status(&self) -> ControlResponse<VpnState> {
        self.request(
            Method::GET,
            ControlRoutes::VPN_STATUS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn vpn_configure(&self, req: &VpnConfigureRequest) -> ControlResponse<VpnState> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::VPN_CONFIGURE,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn vpn_connect(&self) -> ControlResponse<VpnState> {
        self.request(
            Method::POST,
            ControlRoutes::VPN_CONNECT,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn vpn_disconnect(&self) -> ControlResponse<VpnState> {
        self.request(
            Method::POST,
            ControlRoutes::VPN_DISCONNECT,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn vpn_killswitch(&self, req: &VpnKillswitchRequest) -> ControlResponse<VpnState> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::VPN_KILLSWITCH,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn datasaver_status(
        &self,
        profile_id: Option<&str>,
    ) -> ControlResponse<DataSaverStatusResponse> {
        let query = profile_id
            .filter(|s| !s.is_empty())
            .map(|p| vec![("profileId", p.to_string())])
            .unwrap_or_default();
        self.request(
            Method::GET,
            ControlRoutes::DATASAVER_STATUS,
            None,
            query,
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn datasaver_configure(
        &self,
        req: &DataSaverConfigureRequest,
    ) -> ControlResponse<DataSaverStatusResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::DATASAVER_CONFIGURE,
            body,
            Vec::new(),
            req.profile_id.as_deref(),
            false,
            None,
        )
        .await
    }

    pub async fn datasaver_reset(
        &self,
        profile_id: Option<&str>,
    ) -> ControlResponse<serde_json::Value> {
        let body = match profile_id.filter(|s| !s.is_empty()) {
            Some(pid) => serde_json::json!({ "profileId": pid }),
            None => serde_json::json!({}),
        };
        self.request(
            Method::POST,
            ControlRoutes::DATASAVER_RESET,
            Some(body),
            Vec::new(),
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn adblock_status(&self, profile_id: Option<&str>) -> ControlResponse<AdblockStatus> {
        let query = profile_id
            .filter(|s| !s.is_empty())
            .map(|p| vec![("profileId", p.to_string())])
            .unwrap_or_default();
        self.request(
            Method::GET,
            ControlRoutes::ADBLOCK_STATUS,
            None,
            query,
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn adblock_configure(
        &self,
        profile_id: Option<&str>,
        req: &AdblockConfigureRequest,
    ) -> ControlResponse<AdblockStatus> {
        let mut body = to_json_value(req).unwrap_or_else(|| serde_json::json!({}));
        if let (Some(pid), Some(obj)) = (profile_id.filter(|s| !s.is_empty()), body.as_object_mut())
        {
            obj.insert(
                "profileId".to_string(),
                serde_json::Value::String(pid.to_string()),
            );
        }
        self.request(
            Method::POST,
            ControlRoutes::ADBLOCK_CONFIGURE,
            Some(body),
            Vec::new(),
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn adblock_update(&self) -> ControlResponse<AdblockStatus> {
        self.request(
            Method::POST,
            "/adblock/update",
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn ai_providers(&self) -> ControlResponse<Vec<AiProviderConfig>> {
        self.request(
            Method::GET,
            ControlRoutes::AI_PROVIDERS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn ai_chat(&self, req: &AiChatRequest) -> ControlResponse<AiChatResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::AI_CHAT,
            body,
            Vec::new(),
            req.profile_id.as_deref(),
            false,
            Some(self.timeout.max(Duration::from_secs(120))),
        )
        .await
    }

    pub async fn connect_ai(&self) -> ControlResponse<Vec<AiProviderConfig>> {
        self.request(
            Method::POST,
            ControlRoutes::AI_CONNECT,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            Some(self.timeout.max(Duration::from_secs(30))),
        )
        .await
    }

    pub async fn list_ai_clis(&self) -> ControlResponse<Vec<DetectedAiCli>> {
        self.request(
            Method::GET,
            ControlRoutes::AI_CLIS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn detect_ai_clis(&self) -> ControlResponse<Vec<DetectedAiCli>> {
        self.request(
            Method::POST,
            ControlRoutes::AI_CLIS_DETECT,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn open_ai_subscription(
        &self,
        req: &OpenSubscriptionRequest,
    ) -> ControlResponse<OpenSubscriptionResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::AI_SUBSCRIPTION_OPEN,
            body,
            Vec::new(),
            req.profile_id.as_deref(),
            false,
            None,
        )
        .await
    }

    pub async fn list_bots(&self) -> ControlResponse<Vec<BotConfig>> {
        self.request(
            Method::GET,
            ControlRoutes::BOTS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_bot(&self, req: &UpsertBotRequest) -> ControlResponse<BotConfig> {
        let body = to_json_value(req);
        let pid = if req.profile_id.trim().is_empty() {
            None
        } else {
            Some(req.profile_id.as_str())
        };
        self.request(
            Method::POST,
            ControlRoutes::BOTS,
            body,
            Vec::new(),
            pid,
            false,
            None,
        )
        .await
    }

    pub async fn delete_bot(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::BOT_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn run_bot(&self, id: &str, req: &RunBotRequest) -> ControlResponse<BotRunRecord> {
        let route = build_route(ControlRoutes::BOT_RUN, &[("id", id)]);
        let body = to_json_value(req);
        self.request(
            Method::POST,
            &route,
            body,
            Vec::new(),
            req.profile_id.as_deref(),
            false,
            Some(self.timeout.max(Duration::from_secs(120))),
        )
        .await
    }

    pub async fn list_bot_runs(
        &self,
        bot_id: Option<&str>,
        limit: Option<usize>,
    ) -> ControlResponse<Vec<BotRunRecord>> {
        let mut query = Vec::new();
        if let Some(bid) = bot_id.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("botId", bid.to_string()));
        }
        if let Some(lim) = limit {
            query.push(("limit", lim.to_string()));
        }
        self.request(
            Method::GET,
            ControlRoutes::BOT_RUNS,
            None,
            query,
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_schedules(&self) -> ControlResponse<Vec<ScheduledTask>> {
        self.request(
            Method::GET,
            ControlRoutes::SCHEDULES,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_schedule(
        &self,
        req: &UpsertScheduleRequest,
    ) -> ControlResponse<ScheduledTask> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::SCHEDULES,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn delete_schedule(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::SCHEDULE_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn toggle_schedule(
        &self,
        id: &str,
        req: &ToggleScheduleRequest,
    ) -> ControlResponse<ScheduledTask> {
        let route = build_route(ControlRoutes::SCHEDULE_TOGGLE, &[("id", id)]);
        let body = to_json_value(req);
        self.request(
            Method::POST,
            &route,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn run_schedule_now(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::SCHEDULE_RUN_NOW, &[("id", id)]);
        self.request(
            Method::POST,
            &route,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            Some(self.timeout.max(Duration::from_secs(120))),
        )
        .await
    }

    pub async fn list_swarms(&self) -> ControlResponse<Vec<SwarmConfig>> {
        self.request(
            Method::GET,
            ControlRoutes::SWARMS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_swarm(&self, req: &UpsertSwarmRequest) -> ControlResponse<SwarmConfig> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::SWARMS,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn delete_swarm(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::SWARM_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn run_swarm(
        &self,
        id: &str,
        req: &RunSwarmRequest,
    ) -> ControlResponse<SwarmRunRecord> {
        let route = build_route(ControlRoutes::SWARM_RUN, &[("id", id)]);
        let body = to_json_value(req);
        self.request(
            Method::POST,
            &route,
            body,
            Vec::new(),
            req.profile_id.as_deref(),
            false,
            Some(self.timeout.max(Duration::from_secs(120))),
        )
        .await
    }

    pub async fn list_swarm_runs(
        &self,
        swarm_id: Option<&str>,
        limit: Option<usize>,
    ) -> ControlResponse<Vec<SwarmRunRecord>> {
        let mut query = Vec::new();
        if let Some(sid) = swarm_id.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("swarmId", sid.to_string()));
        }
        if let Some(lim) = limit {
            query.push(("limit", lim.to_string()));
        }
        self.request(
            Method::GET,
            ControlRoutes::SWARM_RUNS,
            None,
            query,
            None,
            false,
            None,
        )
        .await
    }

    pub async fn get_swarm_run(&self, run_id: &str) -> ControlResponse<SwarmRunRecord> {
        let route = build_route(ControlRoutes::SWARM_RUN_BY_ID, &[("id", run_id)]);
        self.request(
            Method::GET,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn cancel_swarm_run(&self, run_id: &str) -> ControlResponse<SwarmRunRecord> {
        let route = build_route(ControlRoutes::SWARM_RUN_CANCEL, &[("id", run_id)]);
        self.request(
            Method::POST,
            &route,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_skills(&self) -> ControlResponse<Vec<SkillConfig>> {
        self.request(
            Method::GET,
            ControlRoutes::SKILLS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_skill(&self, req: &UpsertSkillRequest) -> ControlResponse<SkillConfig> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::SKILLS,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn delete_skill(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::SKILL_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_personalities(&self) -> ControlResponse<Vec<PersonalityConfig>> {
        self.request(
            Method::GET,
            ControlRoutes::PERSONALITIES,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_personality(
        &self,
        req: &UpsertPersonalityRequest,
    ) -> ControlResponse<PersonalityConfig> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::PERSONALITIES,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn delete_personality(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::PERSONALITY_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_bot_tools(&self) -> ControlResponse<Vec<BotToolConfig>> {
        self.request(
            Method::GET,
            ControlRoutes::BOT_TOOLS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_bot_tool(
        &self,
        req: &UpsertBotToolRequest,
    ) -> ControlResponse<BotToolConfig> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::BOT_TOOLS,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn delete_bot_tool(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::BOT_TOOL_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn get_settings(&self) -> ControlResponse<BrowserSettings> {
        self.request(
            Method::GET,
            ControlRoutes::SETTINGS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn update_settings(
        &self,
        req: &UpdateSettingsRequest,
    ) -> ControlResponse<BrowserSettings> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::SETTINGS,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn reset_settings(&self) -> ControlResponse<BrowserSettings> {
        self.request(
            Method::POST,
            ControlRoutes::SETTINGS_RESET,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn get_ai_usage(&self) -> ControlResponse<AiUsageSummary> {
        self.request(
            Method::GET,
            ControlRoutes::AI_USAGE,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn reset_ai_usage(&self) -> ControlResponse<AiUsageSummary> {
        self.request(
            Method::POST,
            ControlRoutes::AI_USAGE_RESET,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_passwords(
        &self,
        profile_id: Option<&str>,
        query: Option<&str>,
        origin: Option<&str>,
    ) -> ControlResponse<Vec<PasswordEntryMeta>> {
        let mut q = Vec::new();
        if let Some(pid) = profile_id.map(str::trim).filter(|s| !s.is_empty()) {
            q.push(("profileId", pid.to_string()));
        }
        if let Some(search) = query.map(str::trim).filter(|s| !s.is_empty()) {
            q.push(("query", search.to_string()));
        }
        if let Some(orig) = origin.map(str::trim).filter(|s| !s.is_empty()) {
            q.push(("origin", orig.to_string()));
        }
        self.request(
            Method::GET,
            ControlRoutes::PASSWORDS,
            None,
            q,
            profile_id,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_password(
        &self,
        req: &UpsertPasswordRequest,
    ) -> ControlResponse<PasswordEntryMeta> {
        let body = to_json_value(req);
        let pid = if req.profile_id.trim().is_empty() {
            None
        } else {
            Some(req.profile_id.as_str())
        };
        self.request(
            Method::POST,
            ControlRoutes::PASSWORDS,
            body,
            Vec::new(),
            pid,
            false,
            None,
        )
        .await
    }

    pub async fn delete_password(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::PASSWORD_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn reveal_password(&self, id: &str) -> ControlResponse<RevealPasswordResponse> {
        let route = build_route(ControlRoutes::PASSWORD_REVEAL, &[("id", id)]);
        self.request(
            Method::POST,
            &route,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn autofill_password(
        &self,
        id: &str,
        req: &AutofillPasswordRequest,
    ) -> ControlResponse<AutofillPasswordResponse> {
        let route = build_route(ControlRoutes::PASSWORD_AUTOFILL, &[("id", id)]);
        let body = to_json_value(req);
        let pid = if req.profile_id.trim().is_empty() {
            None
        } else {
            Some(req.profile_id.as_str())
        };
        self.request(
            Method::POST,
            &route,
            body,
            Vec::new(),
            pid,
            false,
            None,
        )
        .await
    }

    pub async fn generate_password(
        &self,
        opts: &PasswordGeneratorOptions,
    ) -> ControlResponse<GeneratedPasswordResult> {
        let body = to_json_value(opts);
        self.request(
            Method::POST,
            ControlRoutes::PASSWORDS_GENERATE,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn import_passwords(
        &self,
        req: &ImportPasswordsRequest,
    ) -> ControlResponse<PasswordImportResult> {
        let body = to_json_value(req);
        let pid = if req.profile_id.trim().is_empty() {
            None
        } else {
            Some(req.profile_id.as_str())
        };
        self.request(
            Method::POST,
            ControlRoutes::PASSWORDS_IMPORT,
            body,
            Vec::new(),
            pid,
            false,
            None,
        )
        .await
    }

    pub async fn export_passwords(
        &self,
        req: &ExportPasswordsRequest,
    ) -> ControlResponse<PasswordExportResult> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::PASSWORDS_EXPORT,
            body,
            Vec::new(),
            req.profile_id.as_deref(),
            false,
            None,
        )
        .await
    }

    pub async fn reset_personality_preset(&self, id: &str) -> ControlResponse<PersonalityConfig> {
        let route = build_route(ControlRoutes::PERSONALITY_RESET, &[("id", id)]);
        self.request(
            Method::POST,
            &route,
            Some(serde_json::json!({})),
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn export_ai_skill(
        &self,
        req: &ExportAiSkillRequest,
    ) -> ControlResponse<ExportAiSkillResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::AI_EXPORT_SKILL,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn write_ai_skill(
        &self,
        req: &WriteAiSkillRequest,
    ) -> ControlResponse<WriteAiSkillResponse> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::AI_EXPORT_SKILL_WRITE,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_bot_reports(
        &self,
        limit: Option<usize>,
    ) -> ControlResponse<Vec<BotReportRecord>> {
        let mut query = Vec::new();
        if let Some(lim) = limit {
            query.push(("limit", lim.to_string()));
        }
        self.request(
            Method::GET,
            ControlRoutes::BOT_REPORTS,
            None,
            query,
            None,
            false,
            None,
        )
        .await
    }

    pub async fn list_mcp_servers(&self) -> ControlResponse<Vec<McpServerConfig>> {
        self.request(
            Method::GET,
            ControlRoutes::MCP_SERVERS,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn upsert_mcp_server(
        &self,
        req: &UpsertMcpServerRequest,
    ) -> ControlResponse<McpServerConfig> {
        let body = to_json_value(req);
        self.request(
            Method::POST,
            ControlRoutes::MCP_SERVERS,
            body,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn delete_mcp_server(&self, id: &str) -> ControlResponse<serde_json::Value> {
        let route = build_route(ControlRoutes::MCP_SERVER_BY_ID, &[("id", id)]);
        self.request(
            Method::DELETE,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }

    pub async fn sync_mcp_server(&self, id: &str) -> ControlResponse<SyncMcpServerResponse> {
        let route = build_route(ControlRoutes::MCP_SERVER_SYNC, &[("id", id)]);
        self.request(
            Method::POST,
            &route,
            None,
            Vec::new(),
            None,
            false,
            None,
        )
        .await
    }
}

pub fn build_route(template: &str, params: &[(&str, &str)]) -> String {
    let mut result = template.to_string();
    for (key, value) in params {
        let encoded = encode_uri_component(value);
        let colon_placeholder = format!(":{}", key);
        let brace_placeholder = format!("{{{}}}", key);
        result = result
            .replace(&colon_placeholder, &encoded)
            .replace(&brace_placeholder, &encoded);
    }
    result
}

fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let ch = *byte;
        if ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.' | b'~') {
            out.push(ch as char);
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", ch));
        }
    }
    out
}

fn to_json_value<T: Serialize>(value: &T) -> Option<serde_json::Value> {
    serde_json::to_value(value).ok()
}

fn approval_status_str(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Denied => "denied",
        ApprovalStatus::Expired => "expired",
    }
}

fn parse_port_env(var: &str) -> Option<u16> {
    env::var(var)
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
}

pub fn locate_browser_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "ai-browser.exe"
    } else {
        "ai-browser"
    };

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(bin_name));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join(bin_name));
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("target").join("debug").join(bin_name));
        candidates.push(cwd.join("target").join("release").join(bin_name));
        candidates.push(cwd.join("rust").join("target").join("debug").join(bin_name));
        candidates.push(cwd.join("rust").join("target").join("release").join(bin_name));
    }

    candidates.into_iter().find(|p| p.is_file())
}

#[allow(dead_code)]
fn _error_response<T>(code: ErrorCode, msg: impl Into<String>) -> ControlResponse<T> {
    ControlResponse::Err(ControlError::new(code, msg))
}
