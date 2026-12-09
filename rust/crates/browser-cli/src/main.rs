use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use browser_client::{ControlClient, ControlClientOptions, OpenSessionRequest};
use browser_core::{
    ActionCategory, AdblockConfigureRequest, ApprovalDecision, ApprovalStatus,
    AutofillPasswordRequest, BotToolKind, ColorMode, ControlError, ControlResponse,
    CreateAgentRequest, CreateProfileRequest, CreateTabRequest, DataSaverConfigureRequest,
    ErrorCode, ExportAiSkillRequest, ExportPasswordsRequest, ImportPasswordsRequest, LogsQuery,
    McpTransport, NavigateRequest, OpenSubscriptionRequest, PageClickRequest, PageReadRequest,
    PageScreenshotRequest, PageTypeRequest, PageWaitRequest, PasswordExportFormat,
    PasswordGeneratorMode, PasswordGeneratorOptions, ResolveApprovalRequest, RunBotRequest,
    RunSwarmRequest, ScheduleKind, ScheduleSpec, SearchEngine, SelectProfileRequest,
    SkillExportTarget, SwarmMode, ThemeId, ToggleScheduleRequest, UiDensity, UpdateSettingsRequest,
    UpsertBotRequest, UpsertBotToolRequest, UpsertMcpServerRequest, UpsertPasswordRequest,
    UpsertPersonalityRequest, UpsertScheduleRequest, UpsertSkillRequest, UpsertSwarmRequest,
    VpnConfigureRequest, VpnKillswitchRequest, VpnProtocol, VpnScope, WebRtcIpHandlingPolicy,
    WriteAiSkillRequest,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "ai-browser-cli",
    version,
    about = "CLI client for the AI Chromium Browser control server"
)]
pub struct Cli {
    /// Explicit agent bearer token (never falls back to adminToken)
    #[arg(long, global = true)]
    pub token: Option<String>,

    /// Control server port
    #[arg(long = "port", alias = "control-port", global = true)]
    pub port: Option<u16>,

    /// User data directory (overrides AIBROWSER_DATA_DIR)
    #[arg(long = "data-dir", global = true)]
    pub data_dir: Option<PathBuf>,

    /// Emit structured JSON output (default output is always structured JSON)
    #[arg(long, global = true)]
    pub json: bool,

    /// Refuse falling back to local adminToken
    #[arg(long = "no-admin", global = true)]
    pub no_admin: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage browser profiles
    Profiles {
        #[command(subcommand)]
        action: ProfilesAction,
    },
    /// Open, switch, or inspect browser sessions
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Manage tabs in a profile
    Tabs {
        #[command(subcommand)]
        action: TabsAction,
    },
    /// Navigate a tab to a URL
    Navigate {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long)]
        url: String,
    },
    /// Inspect page content
    Page {
        #[command(subcommand)]
        action: PageAction,
    },
    /// Click an element on the page
    Click {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        selector: Option<String>,
        #[arg(long = "approval-id")]
        approval_id: Option<String>,
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Type text into an input field
    Type {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        selector: Option<String>,
        #[arg(long)]
        text: String,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        clear: Option<bool>,
        #[arg(long)]
        submit: bool,
        #[arg(long)]
        secret: bool,
        #[arg(long = "approval-id")]
        approval_id: Option<String>,
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Wait for text, selector, or URL substring
    Wait {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        selector: Option<String>,
        #[arg(long = "url-includes")]
        url_includes: Option<String>,
        #[arg(long)]
        timeout: Option<u64>,
    },
    /// Capture a PNG screenshot
    Screenshot {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long = "full-page")]
        full_page: bool,
    },
    /// Manage scoped agent principals and tokens
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Manage human approval requests
    Approvals {
        #[command(subcommand)]
        action: ApprovalsAction,
    },
    /// Query audit logs
    Logs {
        #[command(subcommand)]
        action: LogsAction,
    },
    /// Manage VPN tunnel and kill switch
    Vpn {
        #[command(subcommand)]
        action: VpnAction,
    },
    /// Manage Data Saver and traffic metrics
    Datasaver {
        #[command(subcommand)]
        action: DataSaverAction,
    },
    /// Manage AdBlock lists and allowlist
    Adblock {
        #[command(subcommand)]
        action: AdblockAction,
    },
    /// Inspect AI providers, detect local desktop CLIs, or open web subscriptions
    Ai {
        #[command(subcommand)]
        action: AiAction,
    },
    /// Create, run, and manage isolated browser bots
    Bot {
        #[command(subcommand)]
        action: BotAction,
    },
    /// Create, toggle, trigger, and manage scheduled tasks
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Create, run, inspect, and cancel multi-bot swarms
    Swarm {
        #[command(subcommand)]
        action: SwarmAction,
    },
    /// Create, list, and delete reusable bot skills
    Skill {
        #[command(subcommand)]
        action: SkillAction,
    },
    /// Create, list, and delete bot personalities
    Personality {
        #[command(subcommand)]
        action: PersonalityAction,
    },
    /// Create, list, and delete bot tools
    Tool {
        #[command(subcommand)]
        action: ToolAction,
    },
    /// View, update, or reset browser settings and themes
    Settings {
        #[command(subcommand)]
        action: SettingsAction,
    },
    /// Manage isolated profile password vault, generator, import/export, and autofill
    Password {
        #[command(subcommand)]
        action: PasswordAction,
    },
    /// Manage external MCP servers and sync their tools
    #[command(name = "mcp-servers")]
    McpServers {
        #[command(subcommand)]
        action: McpServersAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfilesAction {
    List,
    Create {
        #[arg(long)]
        name: String,
        #[arg(long = "user-agent")]
        user_agent: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionAction {
    Open {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        headed: bool,
        #[arg(long)]
        attach: bool,
        #[arg(long)]
        url: Option<String>,
    },
    #[command(name = "switch-profile")]
    SwitchProfile {
        #[arg(long)]
        profile: Option<String>,
    },
    Status {
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TabsAction {
    List {
        #[arg(long)]
        profile: Option<String>,
    },
    Open {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        activate: Option<bool>,
    },
    Close {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: String,
    },
    Focus {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PageAction {
    Read {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long = "include-html")]
        include_html: bool,
        #[arg(long = "max-chars")]
        max_chars: Option<usize>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AgentAction {
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        profiles: String,
        #[arg(long)]
        actions: String,
        #[arg(long = "requires-approval")]
        requires_approval: Option<String>,
    },
    List,
    Revoke {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApprovalsAction {
    List {
        #[arg(long)]
        status: Option<String>,
    },
    Approve {
        #[arg(long)]
        id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    Deny {
        #[arg(long)]
        id: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum LogsAction {
    List {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VpnAction {
    Status,
    On,
    Off,
    Configure(VpnConfigureArgs),
    Killswitch {
        /// Optional state: on|off|true|false|1|0
        state: Option<String>,
        #[arg(long)]
        on: bool,
        #[arg(long)]
        off: bool,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        enabled: Option<bool>,
    },
}

#[derive(Debug, Args)]
pub struct VpnConfigureArgs {
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub enabled: Option<bool>,
    #[arg(long)]
    pub scope: Option<String>,
    #[arg(long)]
    pub protocol: Option<String>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long = "vpn-port", alias = "endpoint-port", alias = "socks-port")]
    pub vpn_port: Option<u16>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub killswitch: Option<bool>,
    #[arg(long = "dns-leak-protection", num_args = 0..=1, default_missing_value = "true")]
    pub dns_leak_protection: Option<bool>,
    #[arg(long = "bypass-localhost", num_args = 0..=1, default_missing_value = "true")]
    pub bypass_localhost: Option<bool>,
}

#[derive(Debug, Subcommand)]
pub enum DataSaverAction {
    Status {
        #[arg(long)]
        profile: Option<String>,
    },
    On {
        #[arg(long)]
        profile: Option<String>,
    },
    Off {
        #[arg(long)]
        profile: Option<String>,
    },
    Reset {
        #[arg(long)]
        profile: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AdblockAction {
    Status {
        #[arg(long)]
        profile: Option<String>,
    },
    On {
        #[arg(long)]
        profile: Option<String>,
    },
    Off {
        #[arg(long)]
        profile: Option<String>,
    },
    #[command(name = "allow-site")]
    AllowSite {
        #[arg(long)]
        host: String,
        #[arg(long)]
        profile: Option<String>,
    },
    #[command(name = "remove-allow-site")]
    RemoveAllowSite {
        #[arg(long)]
        host: String,
        #[arg(long)]
        profile: Option<String>,
    },
    Update,
}

#[derive(Debug, Subcommand)]
pub enum AiAction {
    #[command(name = "detect-clis")]
    DetectClis,
    Connect,
    Providers,
    #[command(name = "open-subscription")]
    OpenSubscription {
        #[arg(long = "provider-id")]
        provider_id: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        url: Option<String>,
    },
    Usage,
    #[command(name = "usage-reset")]
    UsageReset,
    #[command(name = "export-skill")]
    ExportSkill {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long = "out-dir")]
        out_dir: Option<PathBuf>,
        #[arg(long = "no-profiles")]
        no_profiles: bool,
        #[arg(long = "no-bots")]
        no_bots: bool,
        #[arg(long = "no-catalog")]
        no_catalog: bool,
        #[arg(long = "no-cli")]
        no_cli: bool,
        #[arg(long = "no-mcp")]
        no_mcp: bool,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        overwrite: Option<bool>,
        #[arg(long = "no-overwrite")]
        no_overwrite: bool,
    },
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum BotAction {
    List,
    Create {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        profile: String,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long = "system-prompt")]
        system_prompt: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long = "max-steps")]
        max_steps: Option<u32>,
        #[arg(long)]
        actions: Option<String>,
        #[arg(long = "requires-approval")]
        requires_approval: Option<String>,
        #[arg(long)]
        personality: Option<String>,
        #[arg(long)]
        skills: Option<String>,
        #[arg(long)]
        tools: Option<String>,
    },
    Run {
        #[arg(long)]
        id: String,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long = "max-steps")]
        max_steps: Option<u32>,
    },
    Runs {
        #[arg(long)]
        bot: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    Reports {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScheduleAction {
    List,
    Create {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long = "target-kind")]
        target_kind: String,
        #[arg(long = "target-id")]
        target_id: String,
        #[arg(long)]
        prompt: String,
        #[arg(long = "every-seconds")]
        every_seconds: Option<u64>,
        #[arg(long)]
        cron: Option<String>,
        #[arg(long = "run-at")]
        run_at: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long = "max-steps")]
        max_steps: Option<u32>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        enabled: Option<bool>,
    },
    Toggle {
        #[arg(long)]
        id: String,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: bool,
    },
    #[command(name = "run-now")]
    RunNow {
        #[arg(long)]
        id: String,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SwarmAction {
    List,
    Create {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        mode: String,
        #[arg(long)]
        workers: String,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        verifier: Option<String>,
        #[arg(long)]
        goal: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long = "max-rounds")]
        max_rounds: Option<u32>,
    },
    Run {
        #[arg(long)]
        id: String,
        #[arg(long)]
        goal: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long = "max-rounds")]
        max_rounds: Option<u32>,
    },
    Runs {
        #[arg(long)]
        swarm: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    Status {
        #[arg(long = "run-id")]
        run_id: String,
    },
    Cancel {
        #[arg(long = "run-id")]
        run_id: String,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SkillAction {
    List,
    Create {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        description: String,
        #[arg(long)]
        instructions: String,
        #[arg(long)]
        tags: Option<String>,
        #[arg(long = "recommended-tools")]
        recommended_tools: Option<String>,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PersonalityAction {
    List,
    Create {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        tone: String,
        #[arg(long)]
        style: String,
        #[arg(long = "decision-style")]
        decision_style: String,
        #[arg(long)]
        fragment: String,
        #[arg(long)]
        traits: Option<String>,
    },
    Reset {
        #[arg(long)]
        id: String,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ToolAction {
    List,
    Create {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        description: String,
        #[arg(long = "action-category")]
        action_category: Option<String>,
        #[arg(long = "requires-approval")]
        requires_approval: bool,
        #[arg(long = "config-json")]
        config_json: Option<String>,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum SettingsAction {
    Get,
    Set {
        #[arg(long)]
        theme: Option<String>,
        #[arg(long = "color-mode")]
        color_mode: Option<String>,
        #[arg(long = "accent-color")]
        accent_color: Option<String>,
        #[arg(long)]
        density: Option<String>,
        #[arg(long = "drawer-width")]
        drawer_width: Option<u32>,
        #[arg(long)]
        homepage: Option<String>,
        #[arg(long = "search-engine")]
        search_engine: Option<String>,
        #[arg(long = "custom-search-url")]
        custom_search_url: Option<String>,
        #[arg(long = "default-ai-provider")]
        default_ai_provider: Option<String>,
        #[arg(long = "default-ai-model")]
        default_ai_model: Option<String>,
        #[arg(long = "ai-assisted-search", num_args = 0..=1, default_missing_value = "true")]
        ai_assisted_search: Option<bool>,
    },
    Reset,
}

#[derive(Debug, Subcommand)]
pub enum PasswordAction {
    List {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        origin: Option<String>,
    },
    Add {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        profile: String,
        #[arg(long)]
        site: String,
        #[arg(long)]
        url: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        tags: Option<String>,
        #[arg(long)]
        favorite: bool,
    },
    Reveal {
        #[arg(long)]
        id: String,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
    Generate {
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        length: Option<u32>,
        #[arg(long = "word-count")]
        word_count: Option<u32>,
        #[arg(long)]
        separator: Option<String>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        uppercase: Option<bool>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        lowercase: Option<bool>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        numbers: Option<bool>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        symbols: Option<bool>,
        #[arg(long = "exclude-ambiguous", num_args = 0..=1, default_missing_value = "true")]
        exclude_ambiguous: Option<bool>,
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        capitalize: Option<bool>,
        #[arg(long = "include-number", num_args = 0..=1, default_missing_value = "true")]
        include_number: Option<bool>,
    },
    Import {
        #[arg(long)]
        profile: String,
        #[arg(long)]
        format: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        overwrite: bool,
    },
    Export {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
    },
    Autofill {
        #[arg(long)]
        id: String,
        #[arg(long)]
        profile: String,
        #[arg(long)]
        tab: Option<String>,
        #[arg(long)]
        submit: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpServersAction {
    List,
    Add {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "stdio")]
        transport: String,
        #[arg(long)]
        command: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        args: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long = "requires-approval", num_args = 0..=1, default_missing_value = "true")]
        requires_approval: Option<bool>,
        #[arg(long = "env-json")]
        env_json: Option<String>,
        #[arg(long = "headers-json")]
        headers_json: Option<String>,
    },
    Sync {
        #[arg(long)]
        id: String,
    },
    Delete {
        #[arg(long)]
        id: String,
    },
}

fn to_value_response<T: serde::Serialize>(res: ControlResponse<T>) -> ControlResponse<Value> {
    match res {
        ControlResponse::Ok(data) => match serde_json::to_value(data) {
            Ok(v) => ControlResponse::Ok(v),
            Err(e) => ControlResponse::err(
                ErrorCode::InternalError,
                format!("Failed to serialize response: {}", e),
            ),
        },
        ControlResponse::Err(err) => ControlResponse::Err(err),
    }
}

fn invalid_request(message: impl Into<String>) -> ControlResponse<Value> {
    ControlResponse::Err(ControlError::new(ErrorCode::InvalidRequest, message))
}

fn parse_comma_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn parse_actions(raw: &str) -> Result<Vec<ActionCategory>, Vec<String>> {
    let mut actions = Vec::new();
    let mut invalid = Vec::new();
    for item in parse_comma_list(raw) {
        match item.as_str() {
            "low_risk" => actions.push(ActionCategory::LowRisk),
            "send_message" => actions.push(ActionCategory::SendMessage),
            "submit_payment" => actions.push(ActionCategory::SubmitPayment),
            "delete_account_data" => actions.push(ActionCategory::DeleteAccountData),
            _ => invalid.push(item),
        }
    }
    if invalid.is_empty() {
        Ok(actions)
    } else {
        Err(invalid)
    }
}

fn parse_approval_status(raw: &str) -> Result<ApprovalStatus, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pending" => Ok(ApprovalStatus::Pending),
        "approved" => Ok(ApprovalStatus::Approved),
        "denied" => Ok(ApprovalStatus::Denied),
        "expired" => Ok(ApprovalStatus::Expired),
        other => Err(format!("Unknown approval status \"{}\".", other)),
    }
}

fn parse_vpn_scope(raw: &str) -> Result<VpnScope, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "browser" => Ok(VpnScope::Browser),
        "device" => Ok(VpnScope::Device),
        other => Err(format!("Unknown VPN scope \"{}\".", other)),
    }
}

fn parse_vpn_protocol(raw: &str) -> Result<VpnProtocol, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "socks5" => Ok(VpnProtocol::Socks5),
        "http" => Ok(VpnProtocol::Http),
        "https" => Ok(VpnProtocol::Https),
        "wireguard" => Ok(VpnProtocol::Wireguard),
        "openvpn" => Ok(VpnProtocol::Openvpn),
        "system" => Ok(VpnProtocol::System),
        other => Err(format!("Unknown VPN protocol \"{}\".", other)),
    }
}

fn parse_swarm_mode(raw: &str) -> Result<SwarmMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "parallel_fanout" => Ok(SwarmMode::ParallelFanout),
        "sequential_pipeline" => Ok(SwarmMode::SequentialPipeline),
        "coordinator_workers" => Ok(SwarmMode::CoordinatorWorkers),
        other => Err(format!(
            "Unknown swarm mode \"{}\". Expected parallel_fanout, sequential_pipeline, or coordinator_workers.",
            other
        )),
    }
}

fn parse_bot_tool_kind(raw: &str) -> Result<BotToolKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "builtin_browser" => Ok(BotToolKind::BuiltinBrowser),
        "http_webhook" => Ok(BotToolKind::HttpWebhook),
        "local_cli" => Ok(BotToolKind::LocalCli),
        "mcp_reference" => Ok(BotToolKind::McpReference),
        other => Err(format!(
            "Unknown tool kind \"{}\". Expected builtin_browser, http_webhook, local_cli, or mcp_reference.",
            other
        )),
    }
}

fn parse_single_action(raw: &str) -> Result<ActionCategory, String> {
    match raw.trim() {
        "low_risk" => Ok(ActionCategory::LowRisk),
        "send_message" => Ok(ActionCategory::SendMessage),
        "submit_payment" => Ok(ActionCategory::SubmitPayment),
        "delete_account_data" => Ok(ActionCategory::DeleteAccountData),
        other => Err(format!("Unknown action category \"{}\".", other)),
    }
}

fn parse_theme_id(raw: &str) -> Result<ThemeId, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ignis_fatuus" | "ignis-fatuus" | "midnight_slate" | "midnight-slate" => {
            Ok(ThemeId::IgnisFatuus)
        }
        "lantern_marsh" | "lantern-marsh" | "sunset_amber" | "sunset-amber" => {
            Ok(ThemeId::LanternMarsh)
        }
        "foxfire_glade" | "foxfire-glade" | "emerald_forest" | "emerald-forest" => {
            Ok(ThemeId::FoxfireGlade)
        }
        "kitsunebi_violet" | "kitsunebi-violet" | "obsidian_carbon" | "obsidian-carbon" => {
            Ok(ThemeId::KitsunebiViolet)
        }
        "fen_mist" | "fen-mist" | "arctic_light" | "arctic-light" => Ok(ThemeId::FenMist),
        "peat_ember" | "peat-ember" | "nord_frost" | "nord-frost" => Ok(ThemeId::PeatEmber),
        "beacon_contrast" | "beacon-contrast" | "high_contrast" | "high-contrast" => {
            Ok(ThemeId::BeaconContrast)
        }
        other => Err(format!("Unknown theme \"{}\".", other)),
    }
}

fn parse_color_mode(raw: &str) -> Result<ColorMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "dark" => Ok(ColorMode::Dark),
        "light" => Ok(ColorMode::Light),
        "system" => Ok(ColorMode::System),
        other => Err(format!(
            "Unknown color mode \"{}\". Expected dark, light, or system.",
            other
        )),
    }
}

fn parse_ui_density(raw: &str) -> Result<UiDensity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "compact" => Ok(UiDensity::Compact),
        "comfortable" => Ok(UiDensity::Comfortable),
        other => Err(format!("Unknown density \"{}\".", other)),
    }
}

fn parse_search_engine(raw: &str) -> Result<SearchEngine, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "duckduckgo" => Ok(SearchEngine::Duckduckgo),
        "google" => Ok(SearchEngine::Google),
        "bing" => Ok(SearchEngine::Bing),
        "brave" => Ok(SearchEngine::Brave),
        "kagi" => Ok(SearchEngine::Kagi),
        "custom" => Ok(SearchEngine::Custom),
        other => Err(format!("Unknown search engine \"{}\".", other)),
    }
}

fn parse_password_mode(raw: &str) -> Result<PasswordGeneratorMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "random" => Ok(PasswordGeneratorMode::Random),
        "passphrase" => Ok(PasswordGeneratorMode::Passphrase),
        other => Err(format!("Unknown generator mode \"{}\".", other)),
    }
}

fn parse_password_export_format(raw: &str) -> Result<PasswordExportFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "csv" => Ok(PasswordExportFormat::Csv),
        "json" => Ok(PasswordExportFormat::Json),
        "encrypted_json" => Ok(PasswordExportFormat::EncryptedJson),
        other => Err(format!("Unknown password format \"{}\".", other)),
    }
}

fn parse_skill_export_target(raw: &str) -> Result<SkillExportTarget, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "universal_skill_md" | "universal" | "skill_md" | "skill-md" => {
            Ok(SkillExportTarget::UniversalSkillMd)
        }
        "antigravity" | "agy" => Ok(SkillExportTarget::Antigravity),
        "claude_code" | "claude-code" | "claude" => Ok(SkillExportTarget::ClaudeCode),
        "codex" => Ok(SkillExportTarget::Codex),
        "hermes" => Ok(SkillExportTarget::Hermes),
        "json_manifest" | "json-manifest" | "json" => Ok(SkillExportTarget::JsonManifest),
        other => Err(format!(
            "Unknown skill export target \"{}\". Expected universal_skill_md, antigravity, claude_code, codex, hermes, or json_manifest.",
            other
        )),
    }
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub async fn execute_cli(cli: Cli) -> ControlResponse<Value> {
    let Some(command) = cli.command else {
        return ControlResponse::Ok(json!({
            "usage": [
                "profiles list | create --name <name>",
                "session open --profile <id|name> [--headless|--headed] [--attach] [--url <url>]",
                "session switch-profile --profile <id|name>",
                "session status [--profile <id|name>]",
                "tabs list --profile <id|name>",
                "tabs open --profile <id|name> [--url <url>]",
                "tabs close --profile <id|name> --tab <tabId>",
                "tabs focus --profile <id|name> --tab <tabId>",
                "navigate --profile <id|name> [--tab <tabId>] --url <url>",
                "page read --profile <id|name> [--tab <tabId>]",
                "click --profile <id|name> [--tab <tabId>] [--role <r> --name <n> | --text <t> | --selector <s>] [--approval-id <id>]",
                "type --profile <id|name> [--tab <tabId>] [--label <l> | --selector <s>] --text <t> [--submit] [--secret] [--approval-id <id>]",
                "wait --profile <id|name> [--tab <tabId>] [--text <t> | --selector <s> | --url-includes <u>] [--timeout <ms>]",
                "screenshot --profile <id|name> [--tab <tabId>] [--out <filePath>]",
                "agent create --name <n> --profiles <comma-ids> --actions <comma-actions> [--requires-approval <comma-actions>]",
                "agent list | revoke --id <agentId>",
                "approvals list [--status <pending|approved|denied|expired>] | approve --id <approvalId> | deny --id <approvalId>",
                "logs list [--profile <id>] [--agent <id>] [--limit <n>]",
                "vpn status | on | off | configure | killswitch <on|off>",
                "datasaver status | on | off | reset",
                "adblock status | on | off | allow-site --host <host> | remove-allow-site --host <host> | update",
                "ai detect-clis | providers | open-subscription --provider-id <id> [--profile <p>] [--url <u>]",
                "bot list | create --name <n> --provider <pid> --profile <prof> [...] | run --id <id> --prompt <p> | runs | delete --id <id>",
                "schedule list | create --name <n> --target-kind <bot|swarm> --target-id <id> --prompt <p> (--every-seconds <n> | --cron <expr> | --run-at <iso>) | toggle --id <id> --enabled <true|false> | run-now --id <id> | delete --id <id>",
                "swarm list | create --name <n> --mode <parallel_fanout|sequential_pipeline|coordinator_workers> --workers <comma-ids> | run --id <id> --goal <g> | runs | status --run-id <id> | cancel --run-id <id> | delete --id <id>"
            ]
        }));
    };

    let client = ControlClient::new(ControlClientOptions {
        port: cli.port,
        data_dir: cli.data_dir,
        token: cli.token,
        agent_id: None,
        // IMPORTANT: Never fall back to adminToken when --token or AIBROWSER_TOKEN is provided, or --no-admin is passed.
        allow_admin_token: !cli.no_admin,
        timeout_ms: None,
    });

    match command {
        Commands::Profiles { action } => match action {
            ProfilesAction::List => to_value_response(client.list_profiles().await),
            ProfilesAction::Create { name, user_agent } => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return invalid_request("profiles create requires --name <name>.");
                }
                to_value_response(
                    client
                        .create_profile(&CreateProfileRequest {
                            name,
                            user_agent: non_empty(user_agent),
                        })
                        .await,
                )
            }
        },
        Commands::Session { action } => match action {
            SessionAction::Open {
                profile,
                headless,
                headed,
                attach,
                url,
            } => {
                let Some(profile) = non_empty(profile) else {
                    return ControlResponse::err(
                        ErrorCode::ProfileRequired,
                        "session open requires --profile <id|name>.",
                    );
                };
                let headless_opt = if headless {
                    Some(true)
                } else if headed {
                    Some(false)
                } else {
                    None
                };
                to_value_response(
                    client
                        .open_session(OpenSessionRequest {
                            profile,
                            headless: headless_opt,
                            attach,
                            url: non_empty(url),
                        })
                        .await,
                )
            }
            SessionAction::SwitchProfile { profile } => {
                let Some(profile) = non_empty(profile) else {
                    return ControlResponse::err(
                        ErrorCode::ProfileRequired,
                        "session switch-profile requires --profile <id|name>.",
                    );
                };
                to_value_response(
                    client
                        .select_profile(&SelectProfileRequest {
                            profile_id: profile,
                        })
                        .await,
                )
            }
            SessionAction::Status { profile } => {
                to_value_response(client.get_session(non_empty(profile).as_deref()).await)
            }
        },
        Commands::Tabs { action } => match action {
            TabsAction::List { profile } => {
                let pid = non_empty(profile).unwrap_or_default();
                to_value_response(client.list_tabs(&pid).await)
            }
            TabsAction::Open {
                profile,
                url,
                activate,
            } => {
                let pid = non_empty(profile).unwrap_or_default();
                to_value_response(
                    client
                        .open_tab(&CreateTabRequest {
                            profile_id: pid,
                            url: non_empty(url),
                            activate: Some(activate.unwrap_or(true)),
                        })
                        .await,
                )
            }
            TabsAction::Close { profile, tab } => to_value_response(
                client
                    .close_tab(tab.trim(), non_empty(profile).as_deref())
                    .await,
            ),
            TabsAction::Focus { profile, tab } => to_value_response(
                client
                    .activate_tab(tab.trim(), non_empty(profile).as_deref())
                    .await,
            ),
        },
        Commands::Navigate { profile, tab, url } => {
            let pid = non_empty(profile).unwrap_or_default();
            to_value_response(
                client
                    .navigate(&NavigateRequest {
                        profile_id: pid,
                        tab_id: non_empty(tab),
                        url: url.trim().to_string(),
                    })
                    .await,
            )
        }
        Commands::Page { action } => match action {
            PageAction::Read {
                profile,
                tab,
                include_html,
                max_chars,
            } => {
                let pid = non_empty(profile).unwrap_or_default();
                to_value_response(
                    client
                        .read_page(&PageReadRequest {
                            profile_id: pid,
                            tab_id: non_empty(tab),
                            include_html: if include_html { Some(true) } else { None },
                            max_chars,
                        })
                        .await,
                )
            }
        },
        Commands::Click {
            profile,
            tab,
            role,
            name,
            text,
            selector,
            approval_id,
            timeout,
        } => {
            let role = non_empty(role);
            let name = non_empty(name);
            let text = non_empty(text);
            let selector = non_empty(selector);
            if role.is_none() && name.is_none() && text.is_none() && selector.is_none() {
                return invalid_request(
                    "click requires target flags (--role + --name, --text, or --selector).",
                );
            }
            to_value_response(
                client
                    .click(&PageClickRequest {
                        profile_id: non_empty(profile).unwrap_or_default(),
                        tab_id: non_empty(tab),
                        selector,
                        text,
                        role,
                        name,
                        timeout_ms: timeout,
                        approval_id: non_empty(approval_id),
                    })
                    .await,
            )
        }
        Commands::Type {
            profile,
            tab,
            label,
            selector,
            text,
            clear,
            submit,
            secret,
            approval_id,
            timeout,
        } => {
            let label = non_empty(label);
            let selector = non_empty(selector);
            if label.is_none() && selector.is_none() {
                return invalid_request("type requires --label <label> or --selector <selector>.");
            }
            to_value_response(
                client
                    .type_text(&PageTypeRequest {
                        profile_id: non_empty(profile).unwrap_or_default(),
                        tab_id: non_empty(tab),
                        selector,
                        label,
                        text,
                        clear,
                        submit: if submit { Some(true) } else { None },
                        is_secret: if secret { Some(true) } else { None },
                        timeout_ms: timeout,
                        approval_id: non_empty(approval_id),
                    })
                    .await,
            )
        }
        Commands::Wait {
            profile,
            tab,
            text,
            selector,
            url_includes,
            timeout,
        } => {
            let text = non_empty(text);
            let selector = non_empty(selector);
            let url_includes = non_empty(url_includes);
            if text.is_none() && selector.is_none() && url_includes.is_none() {
                return invalid_request(
                    "wait requires at least one of --text, --selector, or --url-includes.",
                );
            }
            to_value_response(
                client
                    .wait_for(&PageWaitRequest {
                        profile_id: non_empty(profile).unwrap_or_default(),
                        tab_id: non_empty(tab),
                        selector,
                        text,
                        url_includes,
                        timeout_ms: timeout,
                    })
                    .await,
            )
        }
        Commands::Screenshot {
            profile,
            tab,
            out,
            full_page,
        } => {
            let res = client
                .screenshot(&PageScreenshotRequest {
                    profile_id: non_empty(profile).unwrap_or_default(),
                    tab_id: non_empty(tab),
                    full_page: if full_page { Some(true) } else { None },
                })
                .await;
            let data = match res {
                ControlResponse::Ok(d) => d,
                ControlResponse::Err(e) => return ControlResponse::Err(e),
            };
            if let Some(out_path) = out {
                let abs = if out_path.is_absolute() {
                    out_path
                } else {
                    std::env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .join(out_path)
                };
                if let Some(parent) = abs.parent() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        return ControlResponse::err(
                            ErrorCode::InternalError,
                            format!("Failed to create output directory: {}", e),
                        );
                    }
                }
                let bytes = match BASE64.decode(&data.base64) {
                    Ok(b) => b,
                    Err(e) => {
                        return ControlResponse::err(
                            ErrorCode::InternalError,
                            format!("Failed to decode screenshot base64: {}", e),
                        );
                    }
                };
                if let Err(e) = std::fs::write(&abs, &bytes) {
                    return ControlResponse::err(
                        ErrorCode::InternalError,
                        format!("Failed to write screenshot file: {}", e),
                    );
                }
                return ControlResponse::Ok(json!({
                    "tabId": data.tab_id,
                    "mimeType": data.mime_type,
                    "width": data.width,
                    "height": data.height,
                    "bytes": bytes.len(),
                    "savedPath": abs.to_string_lossy(),
                }));
            }
            to_value_response(ControlResponse::Ok(data))
        }
        Commands::Agent { action } => match action {
            AgentAction::Create {
                name,
                profiles,
                actions,
                requires_approval,
            } => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return invalid_request("agent create requires --name <name>.");
                }
                let allowed_profile_ids = parse_comma_list(&profiles);
                if allowed_profile_ids.is_empty() {
                    return invalid_request("agent create requires --profiles <comma-ids>.");
                }
                let allowed_actions = match parse_actions(&actions) {
                    Ok(v) if !v.is_empty() => v,
                    Ok(_) => return invalid_request("agent create requires --actions <comma-actions>."),
                    Err(bad) => {
                        return invalid_request(format!(
                            "Unknown action categories: {}",
                            bad.join(", ")
                        ));
                    }
                };
                let requires_approval_for = match requires_approval {
                    Some(raw) if !raw.trim().is_empty() => match parse_actions(&raw) {
                        Ok(v) => Some(v),
                        Err(bad) => {
                            return invalid_request(format!(
                                "Unknown requires-approval categories: {}",
                                bad.join(", ")
                            ));
                        }
                    },
                    _ => None,
                };
                to_value_response(
                    client
                        .create_agent(&CreateAgentRequest {
                            name,
                            allowed_profile_ids,
                            allowed_actions,
                            requires_approval_for,
                        })
                        .await,
                )
            }
            AgentAction::List => to_value_response(client.list_agents().await),
            AgentAction::Revoke { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("agent revoke requires --id <agentId>.");
                }
                to_value_response(client.revoke_agent(id).await)
            }
        },
        Commands::Approvals { action } => match action {
            ApprovalsAction::List { status } => {
                let parsed = match non_empty(status) {
                    Some(s) => match parse_approval_status(&s) {
                        Ok(st) => Some(st),
                        Err(msg) => return invalid_request(msg),
                    },
                    None => None,
                };
                to_value_response(client.list_approvals(parsed).await)
            }
            ApprovalsAction::Approve { id, reason } => to_value_response(
                client
                    .resolve_approval(
                        id.trim(),
                        &ResolveApprovalRequest {
                            decision: ApprovalDecision::Approved,
                            reason: non_empty(reason),
                        },
                    )
                    .await,
            ),
            ApprovalsAction::Deny { id, reason } => to_value_response(
                client
                    .resolve_approval(
                        id.trim(),
                        &ResolveApprovalRequest {
                            decision: ApprovalDecision::Denied,
                            reason: non_empty(reason),
                        },
                    )
                    .await,
            ),
        },
        Commands::Logs { action } => match action {
            LogsAction::List {
                profile,
                agent,
                limit,
            } => to_value_response(
                client
                    .query_logs(Some(&LogsQuery {
                        profile_id: non_empty(profile),
                        agent_id: non_empty(agent),
                        limit,
                    }))
                    .await,
            ),
        },
        Commands::Vpn { action } => match action {
            VpnAction::Status => to_value_response(client.vpn_status().await),
            VpnAction::On => to_value_response(client.vpn_connect().await),
            VpnAction::Off => to_value_response(client.vpn_disconnect().await),
            VpnAction::Killswitch {
                state,
                on,
                off,
                enabled,
            } => {
                let resolved = if let Some(raw) = state {
                    match raw.trim().to_ascii_lowercase().as_str() {
                        "on" | "true" | "1" => Some(true),
                        "off" | "false" | "0" => Some(false),
                        _ => None,
                    }
                } else if on {
                    Some(true)
                } else if off {
                    Some(false)
                } else {
                    enabled
                };
                let Some(val) = resolved else {
                    return invalid_request("vpn killswitch requires on|off (or --on / --off).");
                };
                to_value_response(
                    client
                        .vpn_killswitch(&VpnKillswitchRequest { enabled: val })
                        .await,
                )
            }
            VpnAction::Configure(cfg) => {
                let scope = match cfg.scope.as_deref().map(parse_vpn_scope) {
                    Some(Ok(s)) => s,
                    Some(Err(msg)) => return invalid_request(msg),
                    None => VpnScope::Browser,
                };
                let protocol = match cfg.protocol.as_deref().map(parse_vpn_protocol) {
                    Some(Ok(p)) => p,
                    Some(Err(msg)) => return invalid_request(msg),
                    None => VpnProtocol::Socks5,
                };
                to_value_response(
                    client
                        .vpn_configure(&VpnConfigureRequest {
                            id: None,
                            name: None,
                            enabled: cfg.enabled.unwrap_or(true),
                            scope,
                            protocol,
                            host: cfg.host.unwrap_or_else(|| "127.0.0.1".to_string()),
                            port: cfg.vpn_port.unwrap_or(10800),
                            username: non_empty(cfg.username),
                            has_password: None,
                            kill_switch: cfg.killswitch.unwrap_or(false),
                            dns_leak_protection: cfg.dns_leak_protection.unwrap_or(true),
                            webrtc_policy: WebRtcIpHandlingPolicy::DisableNonProxiedUdp,
                            bypass_localhost: cfg.bypass_localhost,
                            password: non_empty(cfg.password),
                        })
                        .await,
                )
            }
        },
        Commands::Datasaver { action } => match action {
            DataSaverAction::Status { profile } => to_value_response(
                client
                    .datasaver_status(non_empty(profile).as_deref())
                    .await,
            ),
            DataSaverAction::On { profile } => to_value_response(
                client
                    .datasaver_configure(&DataSaverConfigureRequest {
                        enabled: Some(true),
                        profile_id: non_empty(profile),
                        ..Default::default()
                    })
                    .await,
            ),
            DataSaverAction::Off { profile } => to_value_response(
                client
                    .datasaver_configure(&DataSaverConfigureRequest {
                        enabled: Some(false),
                        profile_id: non_empty(profile),
                        ..Default::default()
                    })
                    .await,
            ),
            DataSaverAction::Reset { profile } => {
                to_value_response(client.datasaver_reset(non_empty(profile).as_deref()).await)
            }
        },
        Commands::Adblock { action } => match action {
            AdblockAction::Status { profile } => {
                to_value_response(client.adblock_status(non_empty(profile).as_deref()).await)
            }
            AdblockAction::On { profile } => to_value_response(
                client
                    .adblock_configure(
                        non_empty(profile).as_deref(),
                        &AdblockConfigureRequest {
                            enabled: Some(true),
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            AdblockAction::Off { profile } => to_value_response(
                client
                    .adblock_configure(
                        non_empty(profile).as_deref(),
                        &AdblockConfigureRequest {
                            enabled: Some(false),
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            AdblockAction::AllowSite { host, profile } => to_value_response(
                client
                    .adblock_configure(
                        non_empty(profile).as_deref(),
                        &AdblockConfigureRequest {
                            allowlist_host: Some(host.trim().to_string()),
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            AdblockAction::RemoveAllowSite { host, profile } => to_value_response(
                client
                    .adblock_configure(
                        non_empty(profile).as_deref(),
                        &AdblockConfigureRequest {
                            remove_allowlist_host: Some(host.trim().to_string()),
                            ..Default::default()
                        },
                    )
                    .await,
            ),
            AdblockAction::Update => to_value_response(client.adblock_update().await),
        },
        Commands::Ai { action } => match action {
            AiAction::DetectClis => to_value_response(client.detect_ai_clis().await),
            AiAction::Connect => to_value_response(client.connect_ai().await),
            AiAction::Providers => to_value_response(client.ai_providers().await),
            AiAction::OpenSubscription {
                provider_id,
                profile,
                url,
            } => {
                let provider_id = provider_id.trim().to_string();
                if provider_id.is_empty() {
                    return invalid_request("ai open-subscription requires --provider-id <id>.");
                }
                to_value_response(
                    client
                        .open_ai_subscription(&OpenSubscriptionRequest {
                            provider_id: Some(provider_id),
                            provider: None,
                            profile_id: non_empty(profile),
                            url: non_empty(url),
                        })
                        .await,
                )
            }
            AiAction::Usage => to_value_response(client.get_ai_usage().await),
            AiAction::UsageReset => to_value_response(client.reset_ai_usage().await),
            AiAction::ExportSkill {
                target,
                name,
                out_dir,
                no_profiles,
                no_bots,
                no_catalog,
                no_cli,
                no_mcp,
                overwrite,
                no_overwrite,
            } => {
                let parsed_target = match non_empty(target) {
                    Some(raw) => match parse_skill_export_target(&raw) {
                        Ok(t) => t,
                        Err(msg) => return invalid_request(msg),
                    },
                    None => SkillExportTarget::UniversalSkillMd,
                };
                let export = ExportAiSkillRequest {
                    target: parsed_target,
                    skill_name: non_empty(name),
                    include_profiles: !no_profiles,
                    include_bots_and_swarms: !no_bots,
                    include_catalog: !no_catalog,
                    include_cli_reference: !no_cli,
                    include_mcp_reference: !no_mcp,
                };
                if let Some(dir) = out_dir {
                    let effective_overwrite = if no_overwrite {
                        false
                    } else {
                        overwrite.unwrap_or(true)
                    };
                    to_value_response(
                        client
                            .write_ai_skill(&WriteAiSkillRequest {
                                export,
                                output_dir: dir.to_string_lossy().to_string(),
                                overwrite: effective_overwrite,
                            })
                            .await,
                    )
                } else {
                    to_value_response(client.export_ai_skill(&export).await)
                }
            }
        },
        Commands::Bot { action } => match action {
            BotAction::List => to_value_response(client.list_bots().await),
            BotAction::Create {
                id,
                name,
                provider,
                profile,
                model,
                role,
                description,
                system_prompt,
                url,
                max_steps,
                actions,
                requires_approval,
                personality,
                skills,
                tools,
            } => {
                let name = name.trim().to_string();
                let provider_id = provider.trim().to_string();
                let profile_id = profile.trim().to_string();
                if name.is_empty() || provider_id.is_empty() || profile_id.is_empty() {
                    return invalid_request(
                        "bot create requires --name <n>, --provider <pid>, and --profile <prof>.",
                    );
                }
                let allowed_actions = match actions {
                    Some(raw) if !raw.trim().is_empty() => match parse_actions(&raw) {
                        Ok(v) if !v.is_empty() => Some(v),
                        Ok(_) => return invalid_request("bot create --actions cannot be empty."),
                        Err(bad) => {
                            return invalid_request(format!(
                                "Unknown action categories: {}",
                                bad.join(", ")
                            ));
                        }
                    },
                    _ => None,
                };
                let requires_approval_for = match requires_approval {
                    Some(raw) if !raw.trim().is_empty() => match parse_actions(&raw) {
                        Ok(v) => Some(v),
                        Err(bad) => {
                            return invalid_request(format!(
                                "Unknown requires-approval categories: {}",
                                bad.join(", ")
                            ));
                        }
                    },
                    _ => None,
                };
                let skill_ids = non_empty(skills).map(|s| parse_comma_list(&s));
                let tool_ids = non_empty(tools).map(|s| parse_comma_list(&s));
                to_value_response(
                    client
                        .upsert_bot(&UpsertBotRequest {
                            id: non_empty(id),
                            name,
                            role: non_empty(role).unwrap_or_else(|| "assistant".to_string()),
                            description: non_empty(description),
                            system_prompt: system_prompt.unwrap_or_default(),
                            provider_id,
                            model: non_empty(model),
                            profile_id,
                            allowed_actions,
                            requires_approval_for,
                            max_steps,
                            default_url: non_empty(url),
                            enabled: Some(true),
                            personality_id: non_empty(personality),
                            skill_ids,
                            tool_ids,
                            icon: None,
                            reports_to_bot_id: None,
                        })
                        .await,
                )
            }
            BotAction::Run {
                id,
                prompt,
                profile,
                url,
                tab,
                max_steps,
            } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("bot run requires --id <id>.");
                }
                to_value_response(
                    client
                        .run_bot(
                            id,
                            &RunBotRequest {
                                prompt,
                                profile_id: non_empty(profile),
                                tab_id: non_empty(tab),
                                target_url: non_empty(url),
                                max_steps,
                            },
                        )
                        .await,
                )
            }
            BotAction::Runs { bot, limit } => {
                to_value_response(client.list_bot_runs(non_empty(bot).as_deref(), limit).await)
            }
            BotAction::Reports { limit } => {
                to_value_response(client.list_bot_reports(Some(limit)).await)
            }
            BotAction::Delete { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("bot delete requires --id <id>.");
                }
                to_value_response(client.delete_bot(id).await)
            }
        },
        Commands::Schedule { action } => match action {
            ScheduleAction::List => to_value_response(client.list_schedules().await),
            ScheduleAction::Create {
                id,
                name,
                target_kind,
                target_id,
                prompt,
                every_seconds,
                cron,
                run_at,
                url,
                max_steps,
                enabled,
            } => {
                let kind_str = target_kind.trim().to_ascii_lowercase();
                if kind_str != "bot" && kind_str != "swarm" {
                    return invalid_request(
                        "schedule create --target-kind must be 'bot' or 'swarm'.",
                    );
                }
                let cron = non_empty(cron);
                let run_at = non_empty(run_at);
                let count = usize::from(every_seconds.is_some())
                    + usize::from(cron.is_some())
                    + usize::from(run_at.is_some());
                if count != 1 {
                    return invalid_request(
                        "schedule create requires exactly one of --every-seconds, --cron, or --run-at.",
                    );
                }
                let schedule = if let Some(sec) = every_seconds {
                    if sec == 0 {
                        return invalid_request("--every-seconds must be > 0.");
                    }
                    ScheduleSpec {
                        kind: ScheduleKind::Interval,
                        interval_seconds: Some(sec),
                        cron_expression: None,
                        run_at: None,
                    }
                } else if let Some(expr) = cron {
                    ScheduleSpec {
                        kind: ScheduleKind::Cron,
                        interval_seconds: None,
                        cron_expression: Some(expr),
                        run_at: None,
                    }
                } else {
                    ScheduleSpec {
                        kind: ScheduleKind::Once,
                        interval_seconds: None,
                        cron_expression: None,
                        run_at,
                    }
                };
                to_value_response(
                    client
                        .upsert_schedule(&UpsertScheduleRequest {
                            id: non_empty(id),
                            name: name.trim().to_string(),
                            enabled,
                            target_kind: kind_str,
                            target_id: target_id.trim().to_string(),
                            prompt,
                            target_url: non_empty(url),
                            max_steps,
                            schedule,
                        })
                        .await,
                )
            }
            ScheduleAction::Toggle { id, enabled } => to_value_response(
                client
                    .toggle_schedule(id.trim(), &ToggleScheduleRequest { enabled })
                    .await,
            ),
            ScheduleAction::RunNow { id } => {
                to_value_response(client.run_schedule_now(id.trim()).await)
            }
            ScheduleAction::Delete { id } => {
                to_value_response(client.delete_schedule(id.trim()).await)
            }
        },
        Commands::Swarm { action } => match action {
            SwarmAction::List => to_value_response(client.list_swarms().await),
            SwarmAction::Create {
                id,
                name,
                mode,
                workers,
                coordinator,
                verifier,
                goal,
                description,
                max_rounds,
            } => {
                let mode = match parse_swarm_mode(&mode) {
                    Ok(m) => m,
                    Err(msg) => return invalid_request(msg),
                };
                let worker_bot_ids = parse_comma_list(&workers);
                if worker_bot_ids.is_empty() {
                    return invalid_request("swarm create requires --workers <comma-bot-ids>.");
                }
                to_value_response(
                    client
                        .upsert_swarm(&UpsertSwarmRequest {
                            id: non_empty(id),
                            name: name.trim().to_string(),
                            description: non_empty(description),
                            mode,
                            coordinator_bot_id: non_empty(coordinator),
                            worker_bot_ids,
                            verifier_bot_id: non_empty(verifier),
                            default_goal: non_empty(goal),
                            max_rounds,
                        })
                        .await,
                )
            }
            SwarmAction::Run {
                id,
                goal,
                profile,
                url,
                max_rounds,
            } => to_value_response(
                client
                    .run_swarm(
                        id.trim(),
                        &RunSwarmRequest {
                            goal,
                            profile_id: non_empty(profile),
                            target_url: non_empty(url),
                            max_rounds,
                        },
                    )
                    .await,
            ),
            SwarmAction::Runs { swarm, limit } => to_value_response(
                client
                    .list_swarm_runs(non_empty(swarm).as_deref(), limit)
                    .await,
            ),
            SwarmAction::Status { run_id } => {
                to_value_response(client.get_swarm_run(run_id.trim()).await)
            }
            SwarmAction::Cancel { run_id } => {
                to_value_response(client.cancel_swarm_run(run_id.trim()).await)
            }
            SwarmAction::Delete { id } => {
                to_value_response(client.delete_swarm(id.trim()).await)
            }
        },
        Commands::Skill { action } => match action {
            SkillAction::List => to_value_response(client.list_skills().await),
            SkillAction::Create {
                id,
                name,
                description,
                instructions,
                tags,
                recommended_tools,
            } => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return invalid_request("skill create requires --name <n>.");
                }
                to_value_response(
                    client
                        .upsert_skill(&UpsertSkillRequest {
                            id: non_empty(id),
                            name,
                            description: description.trim().to_string(),
                            instructions,
                            recommended_tools: non_empty(recommended_tools)
                                .map(|s| parse_comma_list(&s)),
                            tags: non_empty(tags).map(|s| parse_comma_list(&s)),
                        })
                        .await,
                )
            }
            SkillAction::Delete { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("skill delete requires --id <id>.");
                }
                to_value_response(client.delete_skill(id).await)
            }
        },
        Commands::Personality { action } => match action {
            PersonalityAction::List => to_value_response(client.list_personalities().await),
            PersonalityAction::Create {
                id,
                name,
                tone,
                style,
                decision_style,
                fragment,
                traits,
            } => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return invalid_request("personality create requires --name <n>.");
                }
                to_value_response(
                    client
                        .upsert_personality(&UpsertPersonalityRequest {
                            id: non_empty(id),
                            name,
                            tone: tone.trim().to_string(),
                            communication_style: style.trim().to_string(),
                            decision_style: decision_style.trim().to_string(),
                            traits: non_empty(traits).map(|s| parse_comma_list(&s)),
                            system_prompt_fragment: fragment,
                        })
                        .await,
                )
            }
            PersonalityAction::Reset { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("personality reset requires --id <id>.");
                }
                to_value_response(client.reset_personality_preset(id).await)
            }
            PersonalityAction::Delete { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("personality delete requires --id <id>.");
                }
                to_value_response(client.delete_personality(id).await)
            }
        },
        Commands::Tool { action } => match action {
            ToolAction::List => to_value_response(client.list_bot_tools().await),
            ToolAction::Create {
                id,
                name,
                kind,
                description,
                action_category,
                requires_approval,
                config_json,
            } => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return invalid_request("tool create requires --name <n>.");
                }
                let parsed_kind = match parse_bot_tool_kind(&kind) {
                    Ok(k) => k,
                    Err(msg) => return invalid_request(msg),
                };
                let parsed_category = match non_empty(action_category) {
                    Some(raw) => match parse_single_action(&raw) {
                        Ok(c) => c,
                        Err(msg) => return invalid_request(msg),
                    },
                    None => ActionCategory::LowRisk,
                };
                let parsed_config = match non_empty(config_json) {
                    Some(raw) => match serde_json::from_str::<Value>(&raw) {
                        Ok(v) => Some(v),
                        Err(e) => {
                            return invalid_request(format!("Invalid --config-json: {}", e));
                        }
                    },
                    None => None,
                };
                to_value_response(
                    client
                        .upsert_bot_tool(&UpsertBotToolRequest {
                            id: non_empty(id),
                            name,
                            description: description.trim().to_string(),
                            kind: parsed_kind,
                            action_category: parsed_category,
                            requires_approval: Some(requires_approval),
                            config: parsed_config,
                            enabled: Some(true),
                        })
                        .await,
                )
            }
            ToolAction::Delete { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("tool delete requires --id <id>.");
                }
                to_value_response(client.delete_bot_tool(id).await)
            }
        },
        Commands::Settings { action } => match action {
            SettingsAction::Get => to_value_response(client.get_settings().await),
            SettingsAction::Set {
                theme,
                color_mode,
                accent_color,
                density,
                drawer_width,
                homepage,
                search_engine,
                custom_search_url,
                default_ai_provider,
                default_ai_model,
                ai_assisted_search,
            } => {
                let theme_id = match non_empty(theme) {
                    Some(raw) => match parse_theme_id(&raw) {
                        Ok(t) => Some(t),
                        Err(msg) => return invalid_request(msg),
                    },
                    None => None,
                };
                let parsed_color_mode = match non_empty(color_mode) {
                    Some(raw) => match parse_color_mode(&raw) {
                        Ok(cm) => Some(cm),
                        Err(msg) => return invalid_request(msg),
                    },
                    None => None,
                };
                let parsed_density = match non_empty(density) {
                    Some(raw) => match parse_ui_density(&raw) {
                        Ok(d) => Some(d),
                        Err(msg) => return invalid_request(msg),
                    },
                    None => None,
                };
                let parsed_engine = match non_empty(search_engine) {
                    Some(raw) => match parse_search_engine(&raw) {
                        Ok(e) => Some(e),
                        Err(msg) => return invalid_request(msg),
                    },
                    None => None,
                };
                to_value_response(
                    client
                        .update_settings(&UpdateSettingsRequest {
                            theme_id,
                            color_mode: parsed_color_mode,
                            accent_color: non_empty(accent_color),
                            density: parsed_density,
                            drawer_width,
                            homepage_url: non_empty(homepage),
                            search_engine: parsed_engine,
                            custom_search_url: non_empty(custom_search_url),
                            default_ai_provider_id: non_empty(default_ai_provider),
                            default_ai_model: non_empty(default_ai_model),
                            ai_assisted_search,
                            ..Default::default()
                        })
                        .await,
                )
            }
            SettingsAction::Reset => to_value_response(client.reset_settings().await),
        },
        Commands::Password { action } => match action {
            PasswordAction::List {
                profile,
                query,
                origin,
            } => to_value_response(
                client
                    .list_passwords(
                        non_empty(profile).as_deref(),
                        non_empty(query).as_deref(),
                        non_empty(origin).as_deref(),
                    )
                    .await,
            ),
            PasswordAction::Add {
                id,
                profile,
                site,
                url,
                username,
                password,
                notes,
                tags,
                favorite,
            } => {
                let profile_id = profile.trim().to_string();
                if profile_id.is_empty() {
                    return ControlResponse::err(
                        ErrorCode::ProfileRequired,
                        "password add requires --profile <p>.",
                    );
                }
                to_value_response(
                    client
                        .upsert_password(&UpsertPasswordRequest {
                            id: non_empty(id),
                            profile_id,
                            site_name: site.trim().to_string(),
                            url: url.trim().to_string(),
                            username: username.trim().to_string(),
                            password: Some(password),
                            notes,
                            tags: non_empty(tags).map(|s| parse_comma_list(&s)),
                            favorite: if favorite { Some(true) } else { None },
                        })
                        .await,
                )
            }
            PasswordAction::Reveal { id } => {
                to_value_response(client.reveal_password(id.trim()).await)
            }
            PasswordAction::Delete { id } => {
                to_value_response(client.delete_password(id.trim()).await)
            }
            PasswordAction::Generate {
                mode,
                length,
                word_count,
                separator,
                uppercase,
                lowercase,
                numbers,
                symbols,
                exclude_ambiguous,
                capitalize,
                include_number,
            } => {
                let parsed_mode = match non_empty(mode) {
                    Some(raw) => match parse_password_mode(&raw) {
                        Ok(m) => m,
                        Err(msg) => return invalid_request(msg),
                    },
                    None => PasswordGeneratorMode::Random,
                };
                let mut opts = PasswordGeneratorOptions {
                    mode: parsed_mode,
                    ..Default::default()
                };
                if length.is_some() {
                    opts.length = length;
                }
                if word_count.is_some() {
                    opts.word_count = word_count;
                }
                if separator.is_some() {
                    opts.separator = separator;
                }
                if uppercase.is_some() {
                    opts.uppercase = uppercase;
                }
                if lowercase.is_some() {
                    opts.lowercase = lowercase;
                }
                if numbers.is_some() {
                    opts.numbers = numbers;
                }
                if symbols.is_some() {
                    opts.symbols = symbols;
                }
                if exclude_ambiguous.is_some() {
                    opts.exclude_ambiguous = exclude_ambiguous;
                }
                if capitalize.is_some() {
                    opts.capitalize = capitalize;
                }
                if include_number.is_some() {
                    opts.include_number = include_number;
                }
                to_value_response(client.generate_password(&opts).await)
            }
            PasswordAction::Import {
                profile,
                format,
                file,
                passphrase,
                overwrite,
            } => {
                let parsed_format = match parse_password_export_format(&format) {
                    Ok(f) => f,
                    Err(msg) => return invalid_request(msg),
                };
                let content = match std::fs::read_to_string(&file) {
                    Ok(c) => c,
                    Err(e) => {
                        return ControlResponse::err(
                            ErrorCode::InvalidRequest,
                            format!("Failed to read import file {}: {}", file.display(), e),
                        );
                    }
                };
                to_value_response(
                    client
                        .import_passwords(&ImportPasswordsRequest {
                            profile_id: profile.trim().to_string(),
                            format: parsed_format,
                            content,
                            passphrase: non_empty(passphrase),
                            overwrite_existing: if overwrite { Some(true) } else { None },
                        })
                        .await,
                )
            }
            PasswordAction::Export {
                profile,
                format,
                out,
                passphrase,
            } => {
                let parsed_format = match parse_password_export_format(&format) {
                    Ok(f) => f,
                    Err(msg) => return invalid_request(msg),
                };
                let res = client
                    .export_passwords(&ExportPasswordsRequest {
                        profile_id: non_empty(profile),
                        format: parsed_format,
                        passphrase: non_empty(passphrase),
                    })
                    .await;
                let data = match res {
                    ControlResponse::Ok(d) => d,
                    ControlResponse::Err(e) => return ControlResponse::Err(e),
                };
                if let Some(out_path) = out {
                    let abs = if out_path.is_absolute() {
                        out_path
                    } else {
                        std::env::current_dir()
                            .unwrap_or_else(|_| PathBuf::from("."))
                            .join(out_path)
                    };
                    if let Some(parent) = abs.parent() {
                        if let Err(e) = std::fs::create_dir_all(parent) {
                            return ControlResponse::err(
                                ErrorCode::InternalError,
                                format!("Failed to create export directory: {}", e),
                            );
                        }
                    }
                    if let Err(e) = std::fs::write(&abs, data.content.as_bytes()) {
                        return ControlResponse::err(
                            ErrorCode::InternalError,
                            format!("Failed to write export file: {}", e),
                        );
                    }
                    return ControlResponse::Ok(json!({
                        "format": data.format,
                        "filename": data.filename,
                        "count": data.count,
                        "bytes": data.content.len(),
                        "savedPath": abs.to_string_lossy(),
                        "encrypted": data.encrypted,
                        "securityNotice": data.security_notice,
                    }));
                }
                to_value_response(ControlResponse::Ok(data))
            }
            PasswordAction::Autofill {
                id,
                profile,
                tab,
                submit,
            } => to_value_response(
                client
                    .autofill_password(
                        id.trim(),
                        &AutofillPasswordRequest {
                            profile_id: profile.trim().to_string(),
                            tab_id: non_empty(tab),
                            origin: None,
                            username_selector: None,
                            password_selector: None,
                            submit: if submit { Some(true) } else { None },
                            approval_id: None,
                        },
                    )
                    .await,
            ),
        },
        Commands::McpServers { action } => match action {
            McpServersAction::List => to_value_response(client.list_mcp_servers().await),
            McpServersAction::Add {
                id,
                name,
                transport,
                command,
                args,
                url,
                requires_approval,
                env_json,
                headers_json,
            } => {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return invalid_request("mcp-servers add requires --name <name>.");
                }
                let parsed_transport = match transport.trim().to_ascii_lowercase().as_str() {
                    "stdio" => McpTransport::Stdio,
                    "http" => McpTransport::Http,
                    other => {
                        return invalid_request(format!(
                            "Invalid --transport '{}'. Expected 'stdio' or 'http'.",
                            other
                        ));
                    }
                };
                let parsed_args = match non_empty(args) {
                    Some(raw) if raw.starts_with('[') => {
                        match serde_json::from_str::<Vec<String>>(&raw) {
                            Ok(v) => Some(v),
                            Err(err) => {
                                return invalid_request(format!(
                                    "Invalid JSON array for --args: {}",
                                    err
                                ));
                            }
                        }
                    }
                    Some(raw) => Some(parse_comma_list(&raw)),
                    None => None,
                };
                let command = non_empty(command);
                let url = non_empty(url);
                match parsed_transport {
                    McpTransport::Stdio if command.is_none() => {
                        return invalid_request(
                            "mcp-servers add with --transport stdio requires --command <cmd>.",
                        );
                    }
                    McpTransport::Http if url.is_none() => {
                        return invalid_request(
                            "mcp-servers add with --transport http requires --url <url>.",
                        );
                    }
                    _ => {}
                }
                let env = match non_empty(env_json) {
                    Some(raw) => match serde_json::from_str::<std::collections::HashMap<String, String>>(&raw) {
                        Ok(map) => Some(map),
                        Err(err) => {
                            return invalid_request(format!(
                                "Invalid JSON object for --env-json: {}",
                                err
                            ));
                        }
                    },
                    None => None,
                };
                let headers = match non_empty(headers_json) {
                    Some(raw) => match serde_json::from_str::<std::collections::HashMap<String, String>>(&raw) {
                        Ok(map) => Some(map),
                        Err(err) => {
                            return invalid_request(format!(
                                "Invalid JSON object for --headers-json: {}",
                                err
                            ));
                        }
                    },
                    None => None,
                };
                to_value_response(
                    client
                        .upsert_mcp_server(&UpsertMcpServerRequest {
                            id: non_empty(id),
                            name,
                            transport: parsed_transport,
                            command,
                            args: parsed_args,
                            url,
                            enabled: Some(true),
                            requires_approval,
                            env,
                            headers,
                        })
                        .await,
                )
            }
            McpServersAction::Sync { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("mcp-servers sync requires --id <id>.");
                }
                to_value_response(client.sync_mcp_server(id).await)
            }
            McpServersAction::Delete { id } => {
                let id = id.trim();
                if id.is_empty() {
                    return invalid_request("mcp-servers delete requires --id <id>.");
                }
                to_value_response(client.delete_mcp_server(id).await)
            }
        },
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    return ExitCode::SUCCESS;
                }
                _ => {
                    let resp: ControlResponse<Value> = invalid_request(err.to_string());
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).unwrap_or_else(|_| {
                            r#"{"ok":false,"error":{"code":"INVALID_REQUEST","message":"Invalid arguments"}}"#
                                .to_string()
                        })
                    );
                    return ExitCode::from(1);
                }
            }
        }
    };

    let result = execute_cli(cli).await;
    let ok = result.is_ok();
    match serde_json::to_string_pretty(&result) {
        Ok(text) => println!("{}", text),
        Err(e) => {
            let fallback = ControlResponse::<Value>::err(
                ErrorCode::InternalError,
                format!("JSON serialization failed: {}", e),
            );
            println!("{}", serde_json::to_string(&fallback).unwrap());
            return ExitCode::from(1);
        }
    }

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_command_tree_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_all_cli_subcommands() {
        let cases: &[&[&str]] = &[
            &["ai-browser-cli", "profiles", "list"],
            &["ai-browser-cli", "profiles", "create", "--name", "Work"],
            &[
                "ai-browser-cli",
                "session",
                "open",
                "--profile",
                "Personal",
                "--headless",
                "--url",
                "http://127.0.0.1/",
            ],
            &[
                "ai-browser-cli",
                "session",
                "switch-profile",
                "--profile",
                "Work",
            ],
            &["ai-browser-cli", "session", "status", "--profile", "Work"],
            &["ai-browser-cli", "tabs", "list", "--profile", "Personal"],
            &[
                "ai-browser-cli",
                "tabs",
                "open",
                "--profile",
                "Personal",
                "--url",
                "http://127.0.0.1/",
            ],
            &[
                "ai-browser-cli",
                "tabs",
                "close",
                "--profile",
                "Personal",
                "--tab",
                "tab_1",
            ],
            &[
                "ai-browser-cli",
                "tabs",
                "focus",
                "--profile",
                "Personal",
                "--tab",
                "tab_1",
            ],
            &[
                "ai-browser-cli",
                "navigate",
                "--profile",
                "Personal",
                "--url",
                "http://127.0.0.1/",
            ],
            &[
                "ai-browser-cli",
                "page",
                "read",
                "--profile",
                "Personal",
                "--include-html",
            ],
            &[
                "ai-browser-cli",
                "click",
                "--profile",
                "Personal",
                "--role",
                "button",
                "--name",
                "Sign In",
                "--approval-id",
                "appr_1",
            ],
            &[
                "ai-browser-cli",
                "type",
                "--profile",
                "Personal",
                "--label",
                "Password",
                "--text",
                "s3cr3t",
                "--submit",
                "--secret",
                "--clear",
            ],
            &[
                "ai-browser-cli",
                "wait",
                "--profile",
                "Personal",
                "--url-includes",
                "/dashboard",
                "--timeout",
                "5000",
            ],
            &[
                "ai-browser-cli",
                "screenshot",
                "--profile",
                "Personal",
                "--out",
                "shot.png",
            ],
            &[
                "ai-browser-cli",
                "agent",
                "create",
                "--name",
                "mcp",
                "--profiles",
                "prof_a,prof_b",
                "--actions",
                "low_risk,send_message",
                "--requires-approval",
                "send_message",
            ],
            &["ai-browser-cli", "agent", "list"],
            &["ai-browser-cli", "agent", "revoke", "--id", "agent_1"],
            &["ai-browser-cli", "approvals", "list", "--status", "pending"],
            &["ai-browser-cli", "approvals", "approve", "--id", "appr_1"],
            &["ai-browser-cli", "approvals", "deny", "--id", "appr_1"],
            &[
                "ai-browser-cli",
                "logs",
                "list",
                "--profile",
                "prof_personal",
                "--limit",
                "20",
            ],
            &["ai-browser-cli", "vpn", "status"],
            &["ai-browser-cli", "vpn", "on"],
            &["ai-browser-cli", "vpn", "off"],
            &[
                "ai-browser-cli",
                "vpn",
                "configure",
                "--host",
                "127.0.0.1",
                "--vpn-port",
                "10800",
                "--protocol",
                "socks5",
                "--scope",
                "browser",
                "--killswitch",
            ],
            &["ai-browser-cli", "vpn", "killswitch", "on"],
            &["ai-browser-cli", "datasaver", "status"],
            &["ai-browser-cli", "datasaver", "on"],
            &["ai-browser-cli", "datasaver", "off"],
            &["ai-browser-cli", "datasaver", "reset"],
            &["ai-browser-cli", "adblock", "status"],
            &["ai-browser-cli", "adblock", "on"],
            &["ai-browser-cli", "adblock", "off"],
            &[
                "ai-browser-cli",
                "adblock",
                "allow-site",
                "--host",
                "127.0.0.1",
            ],
            &["ai-browser-cli", "adblock", "update"],
            &["ai-browser-cli", "ai", "detect-clis"],
            &["ai-browser-cli", "ai", "connect"],
            &["ai-browser-cli", "ai", "providers"],
            &[
                "ai-browser-cli",
                "ai",
                "open-subscription",
                "--provider-id",
                "sub_claude",
                "--profile",
                "prof_personal",
            ],
            &["ai-browser-cli", "bot", "list"],
            &[
                "ai-browser-cli",
                "bot",
                "create",
                "--name",
                "Scout",
                "--provider",
                "cli_claude",
                "--profile",
                "prof_personal",
                "--role",
                "researcher",
                "--actions",
                "low_risk",
            ],
            &[
                "ai-browser-cli",
                "bot",
                "run",
                "--id",
                "bot_1",
                "--prompt",
                "summarize",
            ],
            &["ai-browser-cli", "bot", "runs", "--bot", "bot_1"],
            &["ai-browser-cli", "bot", "delete", "--id", "bot_1"],
            &["ai-browser-cli", "schedule", "list"],
            &[
                "ai-browser-cli",
                "schedule",
                "create",
                "--name",
                "Monitor",
                "--target-kind",
                "bot",
                "--target-id",
                "bot_1",
                "--prompt",
                "check",
                "--every-seconds",
                "60",
            ],
            &[
                "ai-browser-cli",
                "schedule",
                "create",
                "--name",
                "CronJob",
                "--target-kind",
                "swarm",
                "--target-id",
                "swarm_1",
                "--prompt",
                "check",
                "--cron",
                "*/5 * * * *",
            ],
            &[
                "ai-browser-cli",
                "schedule",
                "toggle",
                "--id",
                "sched_1",
                "--enabled",
                "false",
            ],
            &["ai-browser-cli", "schedule", "run-now", "--id", "sched_1"],
            &["ai-browser-cli", "schedule", "delete", "--id", "sched_1"],
            &["ai-browser-cli", "swarm", "list"],
            &[
                "ai-browser-cli",
                "swarm",
                "create",
                "--name",
                "Crew",
                "--mode",
                "coordinator_workers",
                "--workers",
                "bot_1,bot_2",
                "--coordinator",
                "bot_coord",
                "--verifier",
                "bot_ver",
                "--goal",
                "audit site",
            ],
            &[
                "ai-browser-cli",
                "swarm",
                "run",
                "--id",
                "swarm_1",
                "--goal",
                "audit",
            ],
            &["ai-browser-cli", "swarm", "runs", "--swarm", "swarm_1"],
            &["ai-browser-cli", "swarm", "status", "--run-id", "srun_1"],
            &["ai-browser-cli", "swarm", "cancel", "--run-id", "srun_1"],
            &["ai-browser-cli", "swarm", "delete", "--id", "swarm_1"],
            &["ai-browser-cli", "skill", "list"],
            &[
                "ai-browser-cli",
                "skill",
                "create",
                "--id",
                "skill_1",
                "--name",
                "Web Audit",
                "--description",
                "Check page security",
                "--instructions",
                "Read DOM carefully",
                "--tags",
                "security,audit",
                "--recommended-tools",
                "tool_read_page",
            ],
            &["ai-browser-cli", "skill", "delete", "--id", "skill_1"],
            &["ai-browser-cli", "personality", "list"],
            &[
                "ai-browser-cli",
                "personality",
                "create",
                "--id",
                "persona_1",
                "--name",
                "Analyst",
                "--tone",
                "concise",
                "--style",
                "structured",
                "--decision-style",
                "evidence_first",
                "--fragment",
                "Cite selectors.",
                "--traits",
                "accurate,brief",
            ],
            &[
                "ai-browser-cli",
                "personality",
                "delete",
                "--id",
                "persona_1",
            ],
            &["ai-browser-cli", "tool", "list"],
            &[
                "ai-browser-cli",
                "tool",
                "create",
                "--id",
                "tool_hook",
                "--name",
                "Slack Hook",
                "--kind",
                "http_webhook",
                "--description",
                "Post summary",
                "--action-category",
                "send_message",
                "--requires-approval",
                "--config-json",
                "{\"url\":\"http://127.0.0.1/hook\"}",
            ],
            &["ai-browser-cli", "tool", "delete", "--id", "tool_hook"],
            &[
                "ai-browser-cli",
                "bot",
                "create",
                "--id",
                "bot_s2",
                "--name",
                "S2Bot",
                "--provider",
                "local_demo",
                "--profile",
                "prof_personal",
                "--personality",
                "persona_1",
                "--skills",
                "skill_1",
                "--tools",
                "tool_hook",
            ],
            &["ai-browser-cli", "settings", "get"],
            &[
                "ai-browser-cli",
                "settings",
                "set",
                "--theme",
                "peat_ember",
                "--color-mode",
                "light",
                "--accent-color",
                "#38bdf8",
                "--density",
                "compact",
                "--drawer-width",
                "420",
                "--homepage",
                "https://duckduckgo.com",
                "--search-engine",
                "brave",
            ],
            &["ai-browser-cli", "settings", "reset"],
            &["ai-browser-cli", "ai", "usage"],
            &["ai-browser-cli", "ai", "usage-reset"],
            &[
                "ai-browser-cli",
                "personality",
                "reset",
                "--id",
                "pers_concise_analyst",
            ],
            &[
                "ai-browser-cli",
                "password",
                "list",
                "--profile",
                "prof_personal",
                "--query",
                "test",
            ],
            &[
                "ai-browser-cli",
                "password",
                "add",
                "--profile",
                "prof_personal",
                "--site",
                "Example",
                "--url",
                "https://example.com/login",
                "--username",
                "alice",
                "--password",
                "pw123",
                "--notes",
                "main",
            ],
            &["ai-browser-cli", "password", "reveal", "--id", "pw_1"],
            &["ai-browser-cli", "password", "delete", "--id", "pw_1"],
            &[
                "ai-browser-cli",
                "password",
                "generate",
                "--mode",
                "passphrase",
                "--word-count",
                "5",
                "--separator",
                "-",
            ],
            &[
                "ai-browser-cli",
                "password",
                "import",
                "--profile",
                "prof_personal",
                "--format",
                "csv",
                "--file",
                "passwords.csv",
            ],
            &[
                "ai-browser-cli",
                "password",
                "export",
                "--profile",
                "prof_personal",
                "--format",
                "encrypted_json",
                "--out",
                "vault.enc.json",
            ],
            &[
                "ai-browser-cli",
                "password",
                "autofill",
                "--id",
                "pw_1",
                "--profile",
                "prof_personal",
                "--submit",
            ],
            &[
                "ai-browser-cli",
                "ai",
                "export-skill",
                "--target",
                "antigravity",
                "--name",
                "wisp-browser",
                "--no-bots",
            ],
            &[
                "ai-browser-cli",
                "ai",
                "export-skill",
                "--target",
                "claude-code",
                "--out-dir",
                "C:\\temp\\skill",
                "--no-overwrite",
            ],
            &[
                "ai-browser-cli",
                "settings",
                "set",
                "--ai-assisted-search",
                "true",
            ],
            &[
                "ai-browser-cli",
                "settings",
                "set",
                "--ai-assisted-search",
                "false",
            ],
            &["ai-browser-cli", "bot", "reports", "--limit", "15"],
            &["ai-browser-cli", "mcp-servers", "list"],
            &[
                "ai-browser-cli",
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
                "{\"API_KEY\":\"secret\"}",
                "--headers-json",
                "{\"Authorization\":\"Bearer tok\"}",
            ],
            &[
                "ai-browser-cli",
                "mcp-servers",
                "add",
                "--name",
                "remote-mcp",
                "--transport",
                "http",
                "--url",
                "http://127.0.0.1:4000/mcp",
            ],
            &["ai-browser-cli", "mcp-servers", "sync", "--id", "mcp_1"],
            &["ai-browser-cli", "mcp-servers", "delete", "--id", "mcp_1"],
        ];

        for argv in cases {
            Cli::try_parse_from(*argv)
                .unwrap_or_else(|e| panic!("Failed to parse {:?}: {}", argv, e));
        }
    }

    #[test]
    fn parses_wisp_themes_legacy_aliases_and_color_modes() {
        let theme_cases = [
            ("ignis_fatuus", ThemeId::IgnisFatuus),
            ("ignis-fatuus", ThemeId::IgnisFatuus),
            ("midnight_slate", ThemeId::IgnisFatuus),
            ("lantern_marsh", ThemeId::LanternMarsh),
            ("lantern-marsh", ThemeId::LanternMarsh),
            ("sunset_amber", ThemeId::LanternMarsh),
            ("foxfire_glade", ThemeId::FoxfireGlade),
            ("foxfire-glade", ThemeId::FoxfireGlade),
            ("emerald_forest", ThemeId::FoxfireGlade),
            ("kitsunebi_violet", ThemeId::KitsunebiViolet),
            ("kitsunebi-violet", ThemeId::KitsunebiViolet),
            ("obsidian_carbon", ThemeId::KitsunebiViolet),
            ("fen_mist", ThemeId::FenMist),
            ("fen-mist", ThemeId::FenMist),
            ("arctic_light", ThemeId::FenMist),
            ("peat_ember", ThemeId::PeatEmber),
            ("peat-ember", ThemeId::PeatEmber),
            ("nord_frost", ThemeId::PeatEmber),
            ("beacon_contrast", ThemeId::BeaconContrast),
            ("beacon-contrast", ThemeId::BeaconContrast),
            ("high_contrast", ThemeId::BeaconContrast),
        ];
        for (raw, expected) in theme_cases {
            assert_eq!(parse_theme_id(raw).unwrap(), expected, "theme={}", raw);
        }

        assert_eq!(parse_color_mode("dark").unwrap(), ColorMode::Dark);
        assert_eq!(parse_color_mode("light").unwrap(), ColorMode::Light);
        assert_eq!(parse_color_mode("system").unwrap(), ColorMode::System);
        assert!(parse_color_mode("sepia").is_err());
    }
}
