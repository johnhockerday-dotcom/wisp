use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    #[serde(rename = "PROFILE_REQUIRED")]
    ProfileRequired,
    #[serde(rename = "AMBIGUOUS_PROFILE")]
    AmbiguousProfile,
    #[serde(rename = "PROFILE_NOT_FOUND")]
    ProfileNotFound,
    #[serde(rename = "PROFILE_ACCESS_DENIED")]
    ProfileAccessDenied,
    #[serde(rename = "ACTION_NOT_ALLOWED")]
    ActionNotAllowed,
    #[serde(rename = "UNAUTHORIZED")]
    Unauthorized,
    #[serde(rename = "APPROVAL_REQUIRED")]
    ApprovalRequired,
    #[serde(rename = "APPROVAL_DENIED")]
    ApprovalDenied,
    #[serde(rename = "VPN_BLOCKED")]
    VpnBlocked,
    #[serde(rename = "TAB_NOT_FOUND")]
    TabNotFound,
    #[serde(rename = "ELEMENT_NOT_FOUND")]
    ElementNotFound,
    #[serde(rename = "TIMEOUT")]
    Timeout,
    #[serde(rename = "INVALID_REQUEST")]
    InvalidRequest,
    #[serde(rename = "INTERNAL_ERROR")]
    InternalError,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProfileRequired => "PROFILE_REQUIRED",
            Self::AmbiguousProfile => "AMBIGUOUS_PROFILE",
            Self::ProfileNotFound => "PROFILE_NOT_FOUND",
            Self::ProfileAccessDenied => "PROFILE_ACCESS_DENIED",
            Self::ActionNotAllowed => "ACTION_NOT_ALLOWED",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::ApprovalRequired => "APPROVAL_REQUIRED",
            Self::ApprovalDenied => "APPROVAL_DENIED",
            Self::VpnBlocked => "VPN_BLOCKED",
            Self::TabNotFound => "TAB_NOT_FOUND",
            Self::ElementNotFound => "ELEMENT_NOT_FOUND",
            Self::Timeout => "TIMEOUT",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ControlError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(
        code: ErrorCode,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            details: Some(details),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ControlResponse<T> {
    Ok(T),
    Err(ControlError),
}

impl<T> ControlResponse<T> {
    pub fn ok(data: T) -> Self {
        Self::Ok(data)
    }

    pub fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Err(ControlError::new(code, message))
    }

    pub fn err_with_details(
        code: ErrorCode,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self::Err(ControlError::with_details(code, message, details))
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(_))
    }
}

impl<T: Serialize> Serialize for ControlResponse<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        match self {
            ControlResponse::Ok(data) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("data", data)?;
            }
            ControlResponse::Err(error) => {
                map.serialize_entry("ok", &false)?;
                map.serialize_entry("error", error)?;
            }
        }
        map.end()
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ControlResponse<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ControlResponseVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ControlResponseVisitor<T> {
            type Value = ControlResponse<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a ControlResponse object with ok and data/error")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut ok: Option<bool> = None;
                let mut data: Option<serde_json::Value> = None;
                let mut error: Option<ControlError> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "ok" => {
                            if ok.is_some() {
                                return Err(de::Error::duplicate_field("ok"));
                            }
                            ok = Some(map.next_value()?);
                        }
                        "data" => {
                            if data.is_some() {
                                return Err(de::Error::duplicate_field("data"));
                            }
                            data = Some(map.next_value()?);
                        }
                        "error" => {
                            if error.is_some() {
                                return Err(de::Error::duplicate_field("error"));
                            }
                            error = Some(map.next_value()?);
                        }
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                let ok = ok.ok_or_else(|| de::Error::missing_field("ok"))?;
                if ok {
                    let raw = data.unwrap_or(serde_json::Value::Null);
                    let parsed = T::deserialize(raw).map_err(de::Error::custom)?;
                    Ok(ControlResponse::Ok(parsed))
                } else {
                    let err = error.ok_or_else(|| de::Error::missing_field("error"))?;
                    Ok(ControlResponse::Err(err))
                }
            }
        }

        deserializer.deserialize_map(ControlResponseVisitor(std::marker::PhantomData))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub partition: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_active: Option<bool>,
    #[serde(default)]
    pub vpn_config_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_saver_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adblock_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tab {
    pub id: String,
    pub profile_id: String,
    pub url: String,
    pub title: String,
    pub is_active: bool,
    pub is_loading: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionCategory {
    LowRisk,
    SendMessage,
    SubmitPayment,
    DeleteAccountData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentPrincipal {
    pub id: String,
    pub name: String,
    pub allowed_profile_ids: Vec<String>,
    pub allowed_actions: Vec<ActionCategory>,
    pub requires_approval_for: Vec<ActionCategory>,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCreateResult {
    pub agent: AgentPrincipal,
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    pub id: String,
    pub agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    pub action_category: ActionCategory,
    pub risk_level: RiskLevel,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_text: Option<String>,
    pub status: ApprovalStatus,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorType {
    User,
    Agent,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Ok,
    Denied,
    Error,
    PendingApproval,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: String,
    pub actor_type: AuditActorType,
    pub actor_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_category: Option<ActionCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevel>,
    pub status: AuditStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnStatus {
    Off,
    Connecting,
    Connected,
    BlockedKillswitch,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnScope {
    Browser,
    Device,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnProtocol {
    Socks5,
    Http,
    Https,
    Wireguard,
    Openvpn,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcIpHandlingPolicy {
    Default,
    DefaultPublicInterfaceOnly,
    DefaultPublicAndPrivateInterfaces,
    DisableNonProxiedUdp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub enabled: bool,
    pub scope: VpnScope,
    pub protocol: VpnProtocol,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_password: Option<bool>,
    pub kill_switch: bool,
    pub dns_leak_protection: bool,
    pub webrtc_policy: WebRtcIpHandlingPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bypass_localhost: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnState {
    pub status: VpnStatus,
    pub scope: VpnScope,
    pub kill_switch: bool,
    pub dns_leak_protection: bool,
    pub webrtc_policy: WebRtcIpHandlingPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<VpnConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverConfig {
    pub enabled: bool,
    pub send_save_data_header: bool,
    pub block_prefetch: bool,
    pub block_autoplay_media: bool,
    pub block_third_party_trackers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defer_offscreen_images: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverMeasuredMetrics {
    pub requests_total: u64,
    pub requests_cached: u64,
    pub requests_blocked_by_adblock: u64,
    pub requests_blocked_by_saver: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub compressed_responses: u64,
    pub save_data_header_sent_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverEstimatedMetrics {
    pub bytes_saved_by_adblock: u64,
    pub bytes_saved_by_saver: u64,
    pub bytes_saved_by_cache: u64,
    pub bytes_saved_by_compression: u64,
    pub total_estimated_bytes_saved: u64,
    pub estimation_note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverResourceTypeStats {
    pub requests: u64,
    pub bytes_received: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverMetrics {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub measured: DataSaverMeasuredMetrics,
    pub estimated: DataSaverEstimatedMetrics,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by_resource_type: Option<HashMap<String, DataSaverResourceTypeStats>>,
    pub reset_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdblockStatus {
    pub enabled: bool,
    pub engine_ready: bool,
    pub filter_lists: Vec<String>,
    pub rules_count: usize,
    pub blocked_requests: u64,
    pub cosmetic_injections: u64,
    pub allowlisted_hosts: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderType {
    LocalOllama,
    LocalOpenaiCompat,
    Anthropic,
    Openai,
    Gemini,
    Custom,
    CliClaude,
    CliCodex,
    CliAntigravity,
    CliGemini,
    CliCustom,
    SubscriptionClaude,
    SubscriptionChatgpt,
    SubscriptionGemini,
    SubscriptionCustom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiModelOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiConnectionStatus {
    Connected,
    Ready,
    NeedsSetup,
    Offline,
    Error,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiQuotaWindow {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_minutes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderQuotaCard {
    pub provider_id: String,
    pub provider_name: String,
    pub group_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_type: Option<String>,
    pub source: String,
    pub status: String,
    #[serde(default)]
    pub windows: Vec<AiQuotaWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_tokens_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_tokens_5h: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_tokens_7d: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_requests_7d: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderConfig {
    pub id: String,
    pub name: String,
    pub provider: AiProviderType,
    pub endpoint: String,
    pub model: String,
    pub is_local: bool,
    pub has_api_key: bool,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_context_chars: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_models: Vec<AiModelOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_status: Option<AiConnectionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connected_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedAiCli {
    pub id: String,
    pub name: String,
    pub provider: AiProviderType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    pub available: bool,
    pub auth_hint: String,
    pub default_model: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillConfig {
    pub id: String,
    pub name: String,
    pub description: String,
    pub instructions: String,
    #[serde(default)]
    pub recommended_tools: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub built_in: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalityConfig {
    pub id: String,
    pub name: String,
    pub tone: String,
    pub communication_style: String,
    pub decision_style: String,
    #[serde(default)]
    pub traits: Vec<String>,
    pub system_prompt_fragment: String,
    #[serde(default)]
    pub built_in: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotToolKind {
    BuiltinBrowser,
    HttpWebhook,
    LocalCli,
    McpReference,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BotToolConfig {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kind: BotToolKind,
    pub action_category: ActionCategory,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default)]
    pub config: serde_json::Value,
    #[serde(default)]
    pub built_in: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BotConfig {
    pub id: String,
    pub name: String,
    pub role: String,
    pub description: String,
    pub system_prompt: String,
    pub provider_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub profile_id: String,
    pub allowed_actions: Vec<ActionCategory>,
    pub requires_approval_for: Vec<ActionCategory>,
    pub max_steps: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_url: Option<String>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personality_id: Option<String>,
    #[serde(default)]
    pub skill_ids: Vec<String>,
    #[serde(default)]
    pub tool_ids: Vec<String>,
    #[serde(default)]
    pub is_master: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reports_to_bot_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BotReportRecord {
    pub id: String,
    pub bot_id: String,
    pub bot_name: String,
    pub reports_to_bot_id: String,
    pub run_id: String,
    pub status: BotRunStatus,
    pub summary: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    #[default]
    Stdio,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpDiscoveredTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub transport: McpTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default)]
    pub discovered_tools: Vec<McpDiscoveredTool>,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub env_keys: Vec<String>,
    #[serde(default)]
    pub header_keys: Vec<String>,
    #[serde(default)]
    pub has_auth_secrets: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotRunStatus {
    Running,
    Completed,
    WaitingApproval,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BotRunStep {
    pub step: u32,
    pub action: String,
    pub summary: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BotRunRecord {
    pub id: String,
    pub bot_id: String,
    pub bot_name: String,
    pub provider_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    pub prompt: String,
    pub status: BotRunStatus,
    pub steps: Vec<BotRunStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_personality: Option<String>,
    #[serde(default)]
    pub applied_skills: Vec<String>,
    #[serde(default)]
    pub applied_tools: Vec<String>,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleKind {
    Interval,
    Cron,
    Once,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleSpec {
    pub kind: ScheduleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_expression: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledTask {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub target_kind: String,
    pub target_id: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_steps: Option<u32>,
    pub schedule: ScheduleSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<String>,
    pub run_count: u64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmMode {
    ParallelFanout,
    SequentialPipeline,
    CoordinatorWorkers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmRunStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwarmConfig {
    pub id: String,
    pub name: String,
    pub description: String,
    pub mode: SwarmMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_bot_id: Option<String>,
    pub worker_bot_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_bot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_goal: Option<String>,
    pub max_rounds: u32,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwarmBoardMessage {
    pub seq: u64,
    pub sender_bot_id: String,
    pub sender_name: String,
    pub role: String,
    pub provider_id: String,
    pub text: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwarmRunRecord {
    pub id: String,
    pub swarm_id: String,
    pub swarm_name: String,
    pub mode: SwarmMode,
    pub goal: String,
    pub status: SwarmRunStatus,
    pub board: Vec<SwarmBoardMessage>,
    pub bot_run_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_summary: Option<String>,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiChatRole {
    System,
    User,
    Assistant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiChatMessage {
    pub role: AiChatRole,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiChatRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_page_context: Option<bool>,
    pub messages: Vec<AiChatMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiUsage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiChatResponse {
    pub provider_id: String,
    pub model: String,
    pub reply: String,
    pub used_page_context: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub injection_warnings: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<AiUsage>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorMode {
    #[default]
    Dark,
    Light,
    System,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeId {
    #[default]
    #[serde(alias = "midnight_slate")]
    IgnisFatuus,
    #[serde(alias = "sunset_amber")]
    LanternMarsh,
    #[serde(alias = "emerald_forest")]
    FoxfireGlade,
    #[serde(alias = "obsidian_carbon")]
    KitsunebiViolet,
    #[serde(alias = "arctic_light")]
    FenMist,
    #[serde(alias = "nord_frost")]
    PeatEmber,
    #[serde(alias = "high_contrast")]
    BeaconContrast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiDensity {
    Compact,
    Comfortable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchEngine {
    Duckduckgo,
    Google,
    Bing,
    Brave,
    Kagi,
    Custom,
}

fn default_wallpaper_dim() -> u32 {
    38
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrowserSettings {
    pub theme_id: ThemeId,
    #[serde(default)]
    pub color_mode: ColorMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    pub density: UiDensity,
    pub drawer_width: u32,
    pub font_scale: String,
    pub homepage_url: String,
    pub search_engine: SearchEngine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_search_url: Option<String>,
    pub restore_tabs_on_startup: bool,
    pub open_links_in_new_tab: bool,
    pub default_webrtc_policy: WebRtcIpHandlingPolicy,
    pub require_approval_send_message: bool,
    pub require_approval_submit_payment: bool,
    pub require_approval_delete_data: bool,
    pub clipboard_clear_seconds: u32,
    pub password_auto_lock_minutes: u32,
    pub idle_tab_suspend_minutes: u32,
    pub auto_suspend_background_tabs: bool,
    pub default_data_saver_enabled: bool,
    pub default_adblock_enabled: bool,
    pub default_ai_context_scope: String,
    pub default_bot_max_steps: u32,
    pub scheduler_enabled: bool,
    pub ai_cli_timeout_seconds: u32,
    pub track_ai_usage: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_wallpaper_file: Option<String>,
    #[serde(default = "default_true")]
    pub show_start_page_wallpaper: bool,
    #[serde(default = "default_wallpaper_dim")]
    pub wallpaper_dim_percent: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ai_provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ai_model: Option<String>,
    #[serde(default)]
    pub ai_assisted_search: bool,
    pub updated_at: String,
}

impl Default for BrowserSettings {
    fn default() -> Self {
        Self {
            theme_id: ThemeId::IgnisFatuus,
            color_mode: ColorMode::Dark,
            accent_color: None,
            density: UiDensity::Comfortable,
            drawer_width: 390,
            font_scale: "1.0".to_string(),
            homepage_url: "about:blank".to_string(),
            search_engine: SearchEngine::Duckduckgo,
            custom_search_url: None,
            restore_tabs_on_startup: false,
            open_links_in_new_tab: true,
            default_webrtc_policy: WebRtcIpHandlingPolicy::DisableNonProxiedUdp,
            require_approval_send_message: true,
            require_approval_submit_payment: true,
            require_approval_delete_data: true,
            clipboard_clear_seconds: 30,
            password_auto_lock_minutes: 15,
            idle_tab_suspend_minutes: 5,
            auto_suspend_background_tabs: true,
            default_data_saver_enabled: false,
            default_adblock_enabled: true,
            default_ai_context_scope: "page".to_string(),
            default_bot_max_steps: 4,
            scheduler_enabled: true,
            ai_cli_timeout_seconds: 90,
            track_ai_usage: true,
            user_display_name: None,
            custom_wallpaper_file: None,
            show_start_page_wallpaper: true,
            wallpaper_dim_percent: 38,
            default_ai_provider_id: None,
            default_ai_model: None,
            ai_assisted_search: false,
            updated_at: chrono::Utc::now().to_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AiUsageSourceCounts {
    pub sidebar: u64,
    pub bots: u64,
    pub swarms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AiUsageDailyBucket {
    pub date: String,
    pub requests: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiModelUsageRecord {
    pub key: String,
    pub provider_id: String,
    pub provider_name: String,
    pub provider_type: AiProviderType,
    pub auth_mode: String,
    pub model: String,
    pub requests_count: u64,
    pub success_count: u64,
    pub error_count: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated_tokens_only: bool,
    pub total_latency_ms: u64,
    pub avg_latency_ms: u64,
    pub estimated_cost_usd: f64,
    pub sources: AiUsageSourceCounts,
    pub daily: Vec<AiUsageDailyBucket>,
    pub last_used_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiUsageSummary {
    pub total_requests: u64,
    pub total_tokens: u64,
    pub total_estimated_cost_usd: f64,
    pub avg_latency_ms: u64,
    pub models: Vec<AiModelUsageRecord>,
    pub daily: Vec<AiUsageDailyBucket>,
    #[serde(default)]
    pub provider_quotas: Vec<AiProviderQuotaCard>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordStrength {
    Weak,
    Fair,
    Good,
    Strong,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordEntryMeta {
    pub id: String,
    pub profile_id: String,
    pub site_name: String,
    pub url: String,
    pub origin: String,
    pub username: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    pub strength: PasswordStrength,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordGeneratorMode {
    #[default]
    Random,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PasswordGeneratorOptions {
    pub mode: PasswordGeneratorMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uppercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numbers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbols: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_ambiguous: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capitalize: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_number: Option<bool>,
}

impl Default for PasswordGeneratorOptions {
    fn default() -> Self {
        Self {
            mode: PasswordGeneratorMode::Random,
            length: Some(20),
            uppercase: Some(true),
            lowercase: Some(true),
            numbers: Some(true),
            symbols: Some(true),
            exclude_ambiguous: Some(true),
            word_count: Some(4),
            separator: Some("-".to_string()),
            capitalize: Some(true),
            include_number: Some(true),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedPasswordResult {
    pub password: String,
    pub entropy_bits: f64,
    pub strength: PasswordStrength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordExportFormat {
    Csv,
    Json,
    EncryptedJson,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordImportResult {
    pub imported: u64,
    pub updated: u64,
    pub skipped: u64,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordExportResult {
    pub format: PasswordExportFormat,
    pub filename: String,
    pub count: u64,
    pub content: String,
    pub encrypted: bool,
    pub security_notice: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillExportTarget {
    #[default]
    UniversalSkillMd,
    Antigravity,
    ClaudeCode,
    Codex,
    Hermes,
    JsonManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedSkillFile {
    pub relative_path: String,
    pub content: String,
    pub mime_type: String,
}
