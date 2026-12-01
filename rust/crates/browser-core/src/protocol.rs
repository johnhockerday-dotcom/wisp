use crate::types::{
    ActionCategory, AdblockStatus, AiProviderType, ApprovalRequest, BotToolConfig, BotToolKind,
    ColorMode, DataSaverConfig, DataSaverMetrics, ExportedSkillFile, McpServerConfig, McpTransport,
    PasswordExportFormat, Profile, ScheduleSpec, SearchEngine, SkillExportTarget, SwarmMode, Tab,
    ThemeId, UiDensity, VpnProtocol, VpnScope, VpnState, WebRtcIpHandlingPolicy,
};
use crate::untrusted::UntrustedWebpageFrame;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const AUTH_HEADER: &str = "authorization";
pub const PROFILE_HEADER: &str = "x-profile-id";
pub const AGENT_HEADER: &str = "x-agent-id";

pub struct ControlRoutes;

impl ControlRoutes {
    pub const HEALTH: &'static str = "/health";
    pub const SESSION: &'static str = "/session";

    pub const PROFILES: &'static str = "/profiles";
    pub const PROFILES_SELECT: &'static str = "/profiles/select";
    pub const PROFILE_BY_ID: &'static str = "/profiles/:id";

    pub const TABS: &'static str = "/tabs";
    pub const TAB_ACTIVATE: &'static str = "/tabs/:id/activate";
    pub const TAB_BY_ID: &'static str = "/tabs/:id";

    pub const NAVIGATE: &'static str = "/navigate";
    pub const PAGE_READ: &'static str = "/page/read";
    pub const PAGE_CLICK: &'static str = "/page/click";
    pub const PAGE_TYPE: &'static str = "/page/type";
    pub const PAGE_WAIT: &'static str = "/page/wait";
    pub const PAGE_SCREENSHOT: &'static str = "/page/screenshot";

    pub const AGENTS: &'static str = "/agents";
    pub const AGENT_BY_ID: &'static str = "/agents/:id";

    pub const APPROVALS: &'static str = "/approvals";
    pub const APPROVAL_RESOLVE: &'static str = "/approvals/:id/resolve";

    pub const LOGS: &'static str = "/logs";

    pub const VPN_STATUS: &'static str = "/vpn/status";
    pub const VPN_CONFIGURE: &'static str = "/vpn/configure";
    pub const VPN_CONNECT: &'static str = "/vpn/connect";
    pub const VPN_DISCONNECT: &'static str = "/vpn/disconnect";
    pub const VPN_KILLSWITCH: &'static str = "/vpn/killswitch";

    pub const DATASAVER_STATUS: &'static str = "/datasaver/status";
    pub const DATASAVER_CONFIGURE: &'static str = "/datasaver/configure";
    pub const DATASAVER_RESET: &'static str = "/datasaver/reset";

    pub const ADBLOCK_STATUS: &'static str = "/adblock/status";
    pub const ADBLOCK_CONFIGURE: &'static str = "/adblock/configure";

    pub const AI_PROVIDERS: &'static str = "/ai/providers";
    pub const AI_CHAT: &'static str = "/ai/chat";
    pub const AI_CLIS: &'static str = "/ai/clis";
    pub const AI_CLIS_DETECT: &'static str = "/ai/clis/detect";
    pub const AI_SUBSCRIPTION_OPEN: &'static str = "/ai/subscription/open";

    pub const BOTS: &'static str = "/bots";
    pub const BOT_BY_ID: &'static str = "/bots/:id";
    pub const BOT_RUN: &'static str = "/bots/:id/run";
    pub const BOT_RUNS: &'static str = "/bots/runs";

    pub const SCHEDULES: &'static str = "/schedules";
    pub const SCHEDULE_BY_ID: &'static str = "/schedules/:id";
    pub const SCHEDULE_TOGGLE: &'static str = "/schedules/:id/toggle";
    pub const SCHEDULE_RUN_NOW: &'static str = "/schedules/:id/run-now";

    pub const SWARMS: &'static str = "/swarms";
    pub const SWARM_BY_ID: &'static str = "/swarms/:id";
    pub const SWARM_RUN: &'static str = "/swarms/:id/run";
    pub const SWARM_RUNS: &'static str = "/swarms/runs";
    pub const SWARM_RUN_BY_ID: &'static str = "/swarms/runs/:id";
    pub const SWARM_RUN_CANCEL: &'static str = "/swarms/runs/:id/cancel";

    pub const SKILLS: &'static str = "/skills";
    pub const SKILL_BY_ID: &'static str = "/skills/:id";

    pub const PERSONALITIES: &'static str = "/personalities";
    pub const PERSONALITY_BY_ID: &'static str = "/personalities/:id";
    pub const PERSONALITY_RESET: &'static str = "/personalities/:id/reset";

    pub const BOT_TOOLS: &'static str = "/tools";
    pub const BOT_TOOL_BY_ID: &'static str = "/tools/:id";

    pub const SETTINGS: &'static str = "/settings";
    pub const SETTINGS_RESET: &'static str = "/settings/reset";
    pub const SETTINGS_WALLPAPER: &'static str = "/settings/wallpaper";
    pub const ASSETS_CUSTOM_WALLPAPER: &'static str = "/assets/custom-wallpaper";

    pub const AI_USAGE: &'static str = "/ai/usage";
    pub const AI_USAGE_RESET: &'static str = "/ai/usage/reset";

    pub const PASSWORDS: &'static str = "/passwords";
    pub const PASSWORD_BY_ID: &'static str = "/passwords/:id";
    pub const PASSWORD_REVEAL: &'static str = "/passwords/:id/reveal";
    pub const PASSWORD_AUTOFILL: &'static str = "/passwords/:id/autofill";
    pub const PASSWORDS_GENERATE: &'static str = "/passwords/generate";
    pub const PASSWORDS_IMPORT: &'static str = "/passwords/import";
    pub const PASSWORDS_EXPORT: &'static str = "/passwords/export";

    pub const AI_EXPORT_SKILL: &'static str = "/ai/export-skill";
    pub const AI_EXPORT_SKILL_WRITE: &'static str = "/ai/export-skill/write";
    pub const AI_CONNECT: &'static str = "/ai/connect";

    pub const BOT_REPORTS: &'static str = "/bots/reports";

    pub const MCP_SERVERS: &'static str = "/mcp/servers";
    pub const MCP_SERVER_BY_ID: &'static str = "/mcp/servers/{id}";
    pub const MCP_SERVER_SYNC: &'static str = "/mcp/servers/{id}/sync";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub headless: bool,
    pub pid: u32,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverSessionInfo {
    pub config: DataSaverConfig,
    pub metrics: DataSaverMetrics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    pub active_profile: Option<Profile>,
    pub profiles: Vec<Profile>,
    pub tabs: Vec<Tab>,
    pub vpn: VpnState,
    pub data_saver: DataSaverSessionInfo,
    pub adblock: AdblockStatus,
    pub pending_approvals: Vec<ApprovalRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateProfileRequest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectProfileRequest {
    pub profile_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTabRequest {
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activate: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NavigateRequest {
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NavigateResponse {
    pub tab: Tab,
    pub final_url: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageReadRequest {
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_html: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_chars: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InteractiveElementSummary {
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub selector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageReadResponse {
    pub profile_id: String,
    pub tab_id: String,
    pub url: String,
    pub title: String,
    pub content: UntrustedWebpageFrame,
    pub interactive_elements: Vec<InteractiveElementSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageClickRequest {
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClickedElementInfo {
    pub selector: String,
    pub text: String,
    pub tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageClickResponse {
    pub tab_id: String,
    pub clicked: ClickedElementInfo,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageTypeRequest {
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clear: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_secret: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypedElementInfo {
    pub selector: String,
    pub length: usize,
    pub submitted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageTypeResponse {
    pub tab_id: String,
    pub typed: TypedElementInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageWaitRequest {
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_includes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageWaitResponse {
    pub tab_id: String,
    pub matched: bool,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageScreenshotRequest {
    pub profile_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_page: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageScreenshotResponse {
    pub tab_id: String,
    pub mime_type: String,
    pub base64: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAgentRequest {
    pub name: String,
    pub allowed_profile_ids: Vec<String>,
    pub allowed_actions: Vec<ActionCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires_approval_for: Option<Vec<ActionCategory>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveApprovalRequest {
    pub decision: ApprovalDecision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogsQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnConfigureRequest {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnKillswitchRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverConfigureRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_save_data_header: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_prefetch: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_autoplay_media: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_third_party_trackers: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defer_offscreen_images: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSaverStatusResponse {
    pub config: DataSaverConfig,
    pub metrics: DataSaverMetrics,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdblockConfigureRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowlist_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_allowlist_host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertAiProviderRequest {
    pub id: String,
    pub name: String,
    pub provider: AiProviderType,
    pub endpoint: String,
    pub model: String,
    pub is_local: bool,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSubscriptionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<AiProviderType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSubscriptionResponse {
    pub provider_id: String,
    pub profile_id: String,
    pub tab: Tab,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertBotRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub system_prompt: String,
    pub provider_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_actions: Option<Vec<ActionCategory>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_approval_for: Option<Vec<ActionCategory>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_steps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personality_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reports_to_bot_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertSkillRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub instructions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_tools: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertPersonalityRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub tone: String,
    pub communication_style: String,
    pub decision_style: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traits: Option<Vec<String>>,
    pub system_prompt_fragment: String,
}

fn default_low_risk() -> ActionCategory {
    ActionCategory::LowRisk
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertBotToolRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub kind: BotToolKind,
    #[serde(default = "default_low_risk")]
    pub action_category: ActionCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_approval: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunBotRequest {
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_steps: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertScheduleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    pub target_kind: String,
    pub target_id: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_steps: Option<u32>,
    pub schedule: ScheduleSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToggleScheduleRequest {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertSwarmRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub mode: SwarmMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_bot_id: Option<String>,
    pub worker_bot_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_bot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_goal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rounds: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunSwarmRequest {
    pub goal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rounds: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateSettingsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_id: Option<ThemeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_mode: Option<ColorMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<UiDensity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drawer_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_scale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_engine: Option<SearchEngine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_search_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_tabs_on_startup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_links_in_new_tab: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_webrtc_policy: Option<WebRtcIpHandlingPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_approval_send_message: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_approval_submit_payment: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_approval_delete_data: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard_clear_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_auto_lock_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_tab_suspend_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_suspend_background_tabs: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_data_saver_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_adblock_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ai_context_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_bot_max_steps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduler_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_cli_timeout_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_ai_usage: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_wallpaper_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_start_page_wallpaper: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallpaper_dim_percent: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ai_provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ai_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_assisted_search: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadWallpaperRequest {
    pub filename: String,
    pub mime_type: String,
    pub data_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertPasswordRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub profile_id: String,
    pub site_name: String,
    pub url: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevealPasswordResponse {
    pub id: String,
    pub profile_id: String,
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_after_seconds: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPasswordsRequest {
    pub profile_id: String,
    pub format: PasswordExportFormat,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwrite_existing: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportPasswordsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    pub format: PasswordExportFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutofillPasswordRequest {
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutofillPasswordResponse {
    pub id: String,
    pub profile_id: String,
    pub tab_id: String,
    pub username: String,
    pub filled_username: bool,
    pub filled_password: bool,
    pub submitted: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportAiSkillRequest {
    #[serde(default)]
    pub target: SkillExportTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_name: Option<String>,
    #[serde(default = "default_true")]
    pub include_profiles: bool,
    #[serde(default = "default_true")]
    pub include_bots_and_swarms: bool,
    #[serde(default = "default_true")]
    pub include_catalog: bool,
    #[serde(default = "default_true")]
    pub include_cli_reference: bool,
    #[serde(default = "default_true")]
    pub include_mcp_reference: bool,
}

impl Default for ExportAiSkillRequest {
    fn default() -> Self {
        Self {
            target: SkillExportTarget::default(),
            skill_name: None,
            include_profiles: true,
            include_bots_and_swarms: true,
            include_catalog: true,
            include_cli_reference: true,
            include_mcp_reference: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportAiSkillResponse {
    pub skill_name: String,
    pub target: SkillExportTarget,
    pub primary_filename: String,
    pub skill_markdown: String,
    pub mcp_config_snippet: String,
    pub recommended_install_dir: String,
    pub files: Vec<ExportedSkillFile>,
    pub tool_count: usize,
    pub security_notice: String,
    pub generated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteAiSkillRequest {
    #[serde(flatten)]
    pub export: ExportAiSkillRequest,
    pub output_dir: String,
    #[serde(default = "default_true")]
    pub overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteAiSkillResponse {
    pub output_dir: String,
    pub target: SkillExportTarget,
    pub skill_name: String,
    pub written_files: Vec<String>,
    pub install_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertMcpServerRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub transport: McpTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_approval: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<HashMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncMcpServerResponse {
    pub server: McpServerConfig,
    pub synced_tools: Vec<BotToolConfig>,
}
