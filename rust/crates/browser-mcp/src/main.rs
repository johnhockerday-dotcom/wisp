use browser_client::{ControlClient, ControlClientOptions, OpenSessionRequest};
use browser_core::{
    ActionCategory, ApprovalStatus, BotToolKind, ColorMode, ControlResponse, CreateTabRequest,
    ErrorCode, ExportAiSkillRequest, NavigateRequest, PageClickRequest, PageReadRequest,
    PageScreenshotRequest, PageTypeRequest, PageWaitRequest, PasswordGeneratorMode,
    PasswordGeneratorOptions, RunBotRequest, RunSwarmRequest, ScheduleKind, ScheduleSpec,
    SearchEngine, SelectProfileRequest, SkillExportTarget, ThemeId, UiDensity,
    UpdateSettingsRequest, UpsertBotRequest, UpsertBotToolRequest, UpsertPersonalityRequest,
    UpsertScheduleRequest, UpsertSkillRequest,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::io::Write;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

// CRITICAL: NEVER write logs or diagnostics to stdout!
// stdout is reserved strictly for single-line MCP JSON-RPC 2.0 responses.
// All diagnostics MUST go to stderr via eprintln!.

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

fn create_client_from_env() -> ControlClient {
    ControlClient::new(ControlClientOptions {
        port: None,
        data_dir: None,
        token: None,
        agent_id: None,
        // MCP server uses AIBROWSER_TOKEN only and must NEVER fall back to adminToken.
        allow_admin_token: false,
        timeout_ms: None,
    })
}

fn to_tool_result<T: Serialize>(res: ControlResponse<T>) -> Value {
    let is_error = !res.is_ok();
    let text = serde_json::to_string(&res).unwrap_or_else(|e| {
        json!({
            "ok": false,
            "error": { "code": "INTERNAL_ERROR", "message": e.to_string() }
        })
        .to_string()
    });
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

fn profile_required_error() -> ControlResponse<Value> {
    ControlResponse::err(
        ErrorCode::ProfileRequired,
        "Explicit profile ID or name is required. Call list_profiles first to discover available profiles.",
    )
}

fn invalid_params_tool_result(message: impl Into<String>) -> Value {
    to_tool_result::<Value>(ControlResponse::err(ErrorCode::InvalidRequest, message))
}

fn arg_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn arg_str_raw(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
}

fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}

fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64()).filter(|&n| n > 0)
}

fn arg_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0)
        .map(|n| n as usize)
}

fn arg_u32(args: &Value, key: &str) -> Option<u32> {
    args.get(key)
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0 && n <= u32::MAX as u64)
        .map(|n| n as u32)
}

fn parse_action_array(args: &Value, key: &str) -> Result<Option<Vec<ActionCategory>>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("{} must be an array of action category strings.", key));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("{} entries must be strings.", key));
        };
        match s.trim() {
            "low_risk" => out.push(ActionCategory::LowRisk),
            "send_message" => out.push(ActionCategory::SendMessage),
            "submit_payment" => out.push(ActionCategory::SubmitPayment),
            "delete_account_data" => out.push(ActionCategory::DeleteAccountData),
            other => return Err(format!("Unknown action category \"{}\".", other)),
        }
    }
    Ok(Some(out))
}

fn parse_string_array(args: &Value, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("{} must be an array of strings.", key));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("{} entries must be strings.", key));
        };
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    Ok(Some(out))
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

fn parse_skill_export_target(raw: &str) -> Result<SkillExportTarget, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "universal_skill_md" => Ok(SkillExportTarget::UniversalSkillMd),
        "antigravity" => Ok(SkillExportTarget::Antigravity),
        "claude_code" => Ok(SkillExportTarget::ClaudeCode),
        "codex" => Ok(SkillExportTarget::Codex),
        "hermes" => Ok(SkillExportTarget::Hermes),
        "json_manifest" => Ok(SkillExportTarget::JsonManifest),
        other => Err(format!("Unknown skill export target \"{}\".", other)),
    }
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_profiles",
            "description": "List isolated browser profiles (each has its own cookies, localStorage, and session partition).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "open_session",
            "description": "Open or attach to a browser session for an explicit profile (requires profile ID or name). Supports headless launch or attaching to a running browser.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED). Call list_profiles first if unknown."
                    },
                    "headless": {
                        "type": "boolean",
                        "description": "Launch browser headlessly if no control server is running."
                    },
                    "attach": {
                        "type": "boolean",
                        "description": "Attach strictly to an already-running browser session."
                    },
                    "url": {
                        "type": "string",
                        "description": "Optional URL to open immediately in a new tab."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "switch_profile",
            "description": "Switch the active isolated browser profile by ID or name.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Target profile ID or name (REQUIRED)."
                    }
                },
                "required": ["profile"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "session_status",
            "description": "Get current browser session status including active profile, tabs, VPN, Data Saver, AdBlock, and pending approvals.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Optional profile ID or name to inspect."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_tabs",
            "description": "List open tabs for the specified browser profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    }
                },
                "required": ["profile"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "open_tab",
            "description": "Open a new tab in the specified browser profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "url": {
                        "type": "string",
                        "description": "Optional initial URL to load."
                    },
                    "activate": {
                        "type": "boolean",
                        "description": "Whether to focus the new tab immediately (defaults to true)."
                    }
                },
                "required": ["profile"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "close_tab",
            "description": "Close a tab in the specified browser profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "ID of the tab to close."
                    }
                },
                "required": ["profile", "tabId"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "focus_tab",
            "description": "Focus/activate an existing tab in the specified browser profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "ID of the tab to activate."
                    }
                },
                "required": ["profile", "tabId"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "navigate",
            "description": "Navigate a tab in the specified browser profile to a URL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "Optional tab ID (defaults to active tab in profile)."
                    },
                    "url": {
                        "type": "string",
                        "description": "Destination URL."
                    }
                },
                "required": ["profile", "url"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "read_page",
            "description": "Read accessibility summary, untrusted page text, and interactive elements from a tab.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "Optional tab ID."
                    },
                    "includeHtml": {
                        "type": "boolean",
                        "description": "Include raw HTML snapshot."
                    },
                    "maxChars": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum text characters to return."
                    }
                },
                "required": ["profile"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "click",
            "description": "Click an interactive element. Prefer accessibility role + name; supports text or CSS selector fallbacks and optional one-time approvalId.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "Optional tab ID."
                    },
                    "role": {
                        "type": "string",
                        "description": "Preferred ARIA role (e.g., button, link)."
                    },
                    "name": {
                        "type": "string",
                        "description": "Preferred accessible name."
                    },
                    "text": {
                        "type": "string",
                        "description": "Visible text fallback."
                    },
                    "selector": {
                        "type": "string",
                        "description": "CSS selector fallback."
                    },
                    "timeoutMs": {
                        "type": "integer",
                        "minimum": 1
                    },
                    "approvalId": {
                        "type": "string",
                        "description": "One-time approval ID for gated high-risk actions."
                    }
                },
                "required": ["profile"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "type",
            "description": "Type text into an input field. Prefer accessible label; supports CSS selector fallback, submit, isSecret (for audit redaction), and approvalId.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "Optional tab ID."
                    },
                    "label": {
                        "type": "string",
                        "description": "Preferred accessible field label."
                    },
                    "selector": {
                        "type": "string",
                        "description": "CSS selector fallback."
                    },
                    "text": {
                        "type": "string",
                        "description": "Text to enter."
                    },
                    "clear": {
                        "type": "boolean",
                        "description": "Clear existing value before typing."
                    },
                    "submit": {
                        "type": "boolean",
                        "description": "Submit form / press Enter after typing."
                    },
                    "isSecret": {
                        "type": "boolean",
                        "description": "Mark typed text as secret so audit logs redact it."
                    },
                    "timeoutMs": {
                        "type": "integer",
                        "minimum": 1
                    },
                    "approvalId": {
                        "type": "string",
                        "description": "One-time approval ID for gated high-risk submits."
                    }
                },
                "required": ["profile", "text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "wait_for",
            "description": "Wait until a selector, visible text, or URL substring appears in the tab.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "Optional tab ID."
                    },
                    "text": {
                        "type": "string",
                        "description": "Text substring to wait for."
                    },
                    "selector": {
                        "type": "string",
                        "description": "CSS selector to wait for."
                    },
                    "urlIncludes": {
                        "type": "string",
                        "description": "URL substring to wait for."
                    },
                    "timeoutMs": {
                        "type": "integer",
                        "minimum": 1
                    }
                },
                "required": ["profile"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "screenshot",
            "description": "Capture a PNG screenshot of a tab. Returns structured JSON metadata and optionally an MCP image content block.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile ID or name (REQUIRED)."
                    },
                    "tabId": {
                        "type": "string",
                        "description": "Optional tab ID."
                    },
                    "fullPage": {
                        "type": "boolean"
                    },
                    "includeImageBlock": {
                        "type": "boolean",
                        "description": "Include MCP image content block alongside JSON metadata (default true)."
                    }
                },
                "required": ["profile"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_approvals",
            "description": "List human approval requests for high-risk actions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["pending", "approved", "denied", "expired"],
                        "description": "Filter by approval status."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "detect_ai_clis",
            "description": "Scan the local PC for installed desktop AI CLIs (Claude Code, OpenAI Codex, Antigravity, Gemini CLI).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_bots",
            "description": "List configured autonomous browser bots and their AI provider/profile bindings.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "create_bot",
            "description": "Create or update a scoped browser bot bound to an AI provider (CLI, subscription, API key, or local) and isolated browser profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "role": { "type": "string" },
                    "description": { "type": "string" },
                    "systemPrompt": { "type": "string" },
                    "providerId": { "type": "string" },
                    "model": { "type": "string" },
                    "profileId": { "type": "string" },
                    "allowedActions": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["low_risk", "send_message", "submit_payment", "delete_account_data"]
                        }
                    },
                    "requiresApprovalFor": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["low_risk", "send_message", "submit_payment", "delete_account_data"]
                        }
                    },
                    "maxSteps": { "type": "integer", "minimum": 1 },
                    "defaultUrl": { "type": "string" },
                    "enabled": { "type": "boolean" },
                    "personalityId": { "type": "string" },
                    "skillIds": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "toolIds": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                },
                "required": ["name", "providerId", "profileId"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "run_bot",
            "description": "Execute a configured bot with a prompt inside its isolated browser profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "botId": { "type": "string" },
                    "prompt": { "type": "string" },
                    "profileId": { "type": "string" },
                    "tabId": { "type": "string" },
                    "targetUrl": { "type": "string" },
                    "maxSteps": { "type": "integer", "minimum": 1 }
                },
                "required": ["botId", "prompt"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_schedules",
            "description": "List recurring interval, cron, and one-shot scheduled bot/swarm tasks.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "create_schedule",
            "description": "Create or update a scheduled task targeting a bot or swarm (interval, 5-field cron, or one-shot).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "enabled": { "type": "boolean" },
                    "targetKind": { "type": "string", "enum": ["bot", "swarm"] },
                    "targetId": { "type": "string" },
                    "prompt": { "type": "string" },
                    "targetUrl": { "type": "string" },
                    "maxSteps": { "type": "integer", "minimum": 1 },
                    "kind": { "type": "string", "enum": ["interval", "cron", "once"] },
                    "intervalSeconds": { "type": "integer", "minimum": 1 },
                    "cronExpression": { "type": "string" },
                    "runAt": { "type": "string" }
                },
                "required": ["name", "targetKind", "targetId", "prompt"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_swarms",
            "description": "List configured multi-bot swarms.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "run_swarm",
            "description": "Launch a multi-bot swarm run with a goal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarmId": { "type": "string" },
                    "goal": { "type": "string" },
                    "profileId": { "type": "string" },
                    "targetUrl": { "type": "string" },
                    "maxRounds": { "type": "integer", "minimum": 1 }
                },
                "required": ["swarmId", "goal"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_swarm_run",
            "description": "Get status, shared board messages, and final summary for a swarm run.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "runId": { "type": "string" }
                },
                "required": ["runId"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_skills",
            "description": "List reusable bot skills (built-in and custom).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "create_skill",
            "description": "Create or update a reusable skill that can be attached to bots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "instructions": { "type": "string" },
                    "recommendedTools": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                },
                "required": ["name", "description", "instructions"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_personalities",
            "description": "List bot personalities (built-in and custom).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "create_personality",
            "description": "Create or update a reusable bot personality.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "tone": { "type": "string" },
                    "communicationStyle": { "type": "string" },
                    "decisionStyle": { "type": "string" },
                    "systemPromptFragment": { "type": "string" },
                    "traits": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                },
                "required": ["name", "tone", "communicationStyle", "decisionStyle", "systemPromptFragment"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_bot_tools",
            "description": "List custom and built-in tools available to attach to bots.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "create_bot_tool",
            "description": "Create or update a custom tool (e.g. http_webhook, local_cli, builtin_browser, mcp_reference) attachable to bots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "kind": {
                        "type": "string",
                        "enum": ["builtin_browser", "http_webhook", "local_cli", "mcp_reference"]
                    },
                    "actionCategory": {
                        "type": "string",
                        "enum": ["low_risk", "send_message", "submit_payment", "delete_account_data"]
                    },
                    "requiresApproval": { "type": "boolean" },
                    "config": { "type": "object" },
                    "enabled": { "type": "boolean" }
                },
                "required": ["name", "kind", "description"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_settings",
            "description": "Get current browser appearance, theme, privacy, performance, and AI/bot settings.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "update_settings",
            "description": "Update browser appearance, Will-o'-the-Wisp theme, color mode, density, homepage, or search engine settings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "themeId": {
                        "type": "string",
                        "enum": ["ignis_fatuus", "lantern_marsh", "foxfire_glade", "kitsunebi_violet", "fen_mist", "peat_ember", "beacon_contrast"]
                    },
                    "colorMode": {
                        "type": "string",
                        "enum": ["dark", "light", "system"]
                    },
                    "accentColor": { "type": "string" },
                    "density": { "type": "string", "enum": ["compact", "comfortable"] },
                    "drawerWidth": { "type": "integer", "minimum": 300 },
                    "fontScale": { "type": "string" },
                    "homepageUrl": { "type": "string" },
                    "searchEngine": {
                        "type": "string",
                        "enum": ["duckduckgo", "google", "bing", "brave", "kagi", "custom"]
                    },
                    "customSearchUrl": { "type": "string" },
                    "trackAiUsage": { "type": "boolean" },
                    "defaultAiProviderId": { "type": "string" },
                    "defaultAiModel": { "type": "string" },
                    "aiAssistedSearch": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_ai_usage",
            "description": "Get AI usage telemetry aggregated across models, tokens, latency, sources, and 14-day history.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "generate_password",
            "description": "Generate a strong CSPRNG random password or diceware-style passphrase with entropy estimate.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["random", "passphrase"] },
                    "length": { "type": "integer", "minimum": 8 },
                    "uppercase": { "type": "boolean" },
                    "lowercase": { "type": "boolean" },
                    "numbers": { "type": "boolean" },
                    "symbols": { "type": "boolean" },
                    "excludeAmbiguous": { "type": "boolean" },
                    "wordCount": { "type": "integer", "minimum": 3 },
                    "separator": { "type": "string" },
                    "capitalize": { "type": "boolean" },
                    "includeNumber": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "reset_personality_preset",
            "description": "Restore a built-in personality preset back to its factory defaults.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" }
                },
                "required": ["id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "export_agent_skill",
            "description": "Export Wisp's capabilities, CLI commands, 36 MCP tools, security rules, and sanitized configuration as an agent skill bundle (SKILL.md, references, MCP snippet, or JSON manifest) in memory without writing to disk and without exposing secrets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "enum": ["universal_skill_md", "antigravity", "claude_code", "codex", "hermes", "json_manifest"],
                        "description": "Target skill format (defaults to universal_skill_md)."
                    },
                    "skillName": { "type": "string" },
                    "includeProfiles": { "type": "boolean" },
                    "includeBotsAndSwarms": { "type": "boolean" },
                    "includeCatalog": { "type": "boolean" },
                    "includeCliReference": { "type": "boolean" },
                    "includeMcpReference": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        }),
    ]
}

async fn call_tool(client: &ControlClient, name: &str, args: &Value) -> Result<Value, (i64, String)> {
    match name {
        "list_profiles" => Ok(to_tool_result(client.list_profiles().await)),
        "open_session" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            let res = client
                .open_session(OpenSessionRequest {
                    profile,
                    headless: arg_bool(args, "headless"),
                    attach: arg_bool(args, "attach").unwrap_or(false),
                    url: arg_str(args, "url"),
                })
                .await;
            Ok(to_tool_result(res))
        }
        "switch_profile" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            Ok(to_tool_result(
                client
                    .select_profile(&SelectProfileRequest {
                        profile_id: profile,
                    })
                    .await,
            ))
        }
        "session_status" => Ok(to_tool_result(
            client.get_session(arg_str(args, "profile").as_deref()).await,
        )),
        "list_tabs" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            Ok(to_tool_result(client.list_tabs(&profile).await))
        }
        "open_tab" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            Ok(to_tool_result(
                client
                    .open_tab(&CreateTabRequest {
                        profile_id: profile,
                        url: arg_str(args, "url"),
                        activate: arg_bool(args, "activate"),
                    })
                    .await,
            ))
        }
        "close_tab" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            let Some(tab_id) = arg_str(args, "tabId") else {
                return Ok(invalid_params_tool_result("close_tab requires tabId."));
            };
            Ok(to_tool_result(
                client.close_tab(&tab_id, Some(&profile)).await,
            ))
        }
        "focus_tab" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            let Some(tab_id) = arg_str(args, "tabId") else {
                return Ok(invalid_params_tool_result("focus_tab requires tabId."));
            };
            Ok(to_tool_result(
                client.activate_tab(&tab_id, Some(&profile)).await,
            ))
        }
        "navigate" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            let Some(url) = arg_str(args, "url") else {
                return Ok(invalid_params_tool_result("navigate requires url."));
            };
            Ok(to_tool_result(
                client
                    .navigate(&NavigateRequest {
                        profile_id: profile,
                        tab_id: arg_str(args, "tabId"),
                        url,
                    })
                    .await,
            ))
        }
        "read_page" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            Ok(to_tool_result(
                client
                    .read_page(&PageReadRequest {
                        profile_id: profile,
                        tab_id: arg_str(args, "tabId"),
                        include_html: arg_bool(args, "includeHtml"),
                        max_chars: arg_usize(args, "maxChars"),
                    })
                    .await,
            ))
        }
        "click" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            Ok(to_tool_result(
                client
                    .click(&PageClickRequest {
                        profile_id: profile,
                        tab_id: arg_str(args, "tabId"),
                        selector: arg_str(args, "selector"),
                        text: arg_str(args, "text"),
                        role: arg_str(args, "role"),
                        name: arg_str(args, "name"),
                        timeout_ms: arg_u64(args, "timeoutMs"),
                        approval_id: arg_str(args, "approvalId"),
                    })
                    .await,
            ))
        }
        "type" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            let Some(text) = arg_str_raw(args, "text") else {
                return Ok(invalid_params_tool_result("type requires text."));
            };
            Ok(to_tool_result(
                client
                    .type_text(&PageTypeRequest {
                        profile_id: profile,
                        tab_id: arg_str(args, "tabId"),
                        selector: arg_str(args, "selector"),
                        label: arg_str(args, "label"),
                        text,
                        clear: arg_bool(args, "clear"),
                        submit: arg_bool(args, "submit"),
                        is_secret: arg_bool(args, "isSecret"),
                        timeout_ms: arg_u64(args, "timeoutMs"),
                        approval_id: arg_str(args, "approvalId"),
                    })
                    .await,
            ))
        }
        "wait_for" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            Ok(to_tool_result(
                client
                    .wait_for(&PageWaitRequest {
                        profile_id: profile,
                        tab_id: arg_str(args, "tabId"),
                        selector: arg_str(args, "selector"),
                        text: arg_str(args, "text"),
                        url_includes: arg_str(args, "urlIncludes"),
                        timeout_ms: arg_u64(args, "timeoutMs"),
                    })
                    .await,
            ))
        }
        "screenshot" => {
            let Some(profile) = arg_str(args, "profile") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            let res = client
                .screenshot(&PageScreenshotRequest {
                    profile_id: profile,
                    tab_id: arg_str(args, "tabId"),
                    full_page: arg_bool(args, "fullPage"),
                })
                .await;
            let data = match res {
                ControlResponse::Ok(d) => d,
                ControlResponse::Err(e) => {
                    return Ok(to_tool_result::<Value>(ControlResponse::Err(e)));
                }
            };
            let meta = ControlResponse::ok(json!({
                "tabId": data.tab_id,
                "mimeType": data.mime_type,
                "width": data.width,
                "height": data.height,
                "base64Length": data.base64.len(),
            }));
            let meta_text = serde_json::to_string(&meta).unwrap_or_default();
            let mut content = vec![json!({
                "type": "text",
                "text": meta_text,
            })];
            if arg_bool(args, "includeImageBlock") != Some(false) {
                content.push(json!({
                    "type": "image",
                    "data": data.base64,
                    "mimeType": data.mime_type,
                }));
            }
            Ok(json!({
                "content": content,
                "isError": false,
            }))
        }
        "list_approvals" => {
            let status = match arg_str(args, "status").as_deref() {
                None => None,
                Some("pending") => Some(ApprovalStatus::Pending),
                Some("approved") => Some(ApprovalStatus::Approved),
                Some("denied") => Some(ApprovalStatus::Denied),
                Some("expired") => Some(ApprovalStatus::Expired),
                Some(other) => {
                    return Ok(invalid_params_tool_result(format!(
                        "Invalid approval status \"{}\".",
                        other
                    )));
                }
            };
            Ok(to_tool_result(client.list_approvals(status).await))
        }
        "detect_ai_clis" => Ok(to_tool_result(client.detect_ai_clis().await)),
        "list_bots" => Ok(to_tool_result(client.list_bots().await)),
        "create_bot" => {
            let Some(name) = arg_str(args, "name") else {
                return Ok(invalid_params_tool_result("create_bot requires name."));
            };
            let Some(provider_id) = arg_str(args, "providerId") else {
                return Ok(invalid_params_tool_result("create_bot requires providerId."));
            };
            let Some(profile_id) = arg_str(args, "profileId") else {
                return Ok(to_tool_result(profile_required_error()));
            };
            let allowed_actions = match parse_action_array(args, "allowedActions") {
                Ok(v) => v,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            let requires_approval_for = match parse_action_array(args, "requiresApprovalFor") {
                Ok(v) => v,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            let skill_ids = match parse_string_array(args, "skillIds") {
                Ok(v) => v,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            let tool_ids = match parse_string_array(args, "toolIds") {
                Ok(v) => v,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            Ok(to_tool_result(
                client
                    .upsert_bot(&UpsertBotRequest {
                        id: arg_str(args, "id"),
                        name,
                        role: arg_str(args, "role").unwrap_or_else(|| "assistant".to_string()),
                        description: arg_str(args, "description"),
                        system_prompt: arg_str_raw(args, "systemPrompt").unwrap_or_default(),
                        provider_id,
                        model: arg_str(args, "model"),
                        profile_id,
                        allowed_actions,
                        requires_approval_for,
                        max_steps: arg_u32(args, "maxSteps"),
                        default_url: arg_str(args, "defaultUrl"),
                        enabled: arg_bool(args, "enabled"),
                        personality_id: arg_str(args, "personalityId"),
                        skill_ids,
                        tool_ids,
                        icon: None,
                        reports_to_bot_id: None,
                    })
                    .await,
            ))
        }
        "run_bot" => {
            let Some(bot_id) = arg_str(args, "botId") else {
                return Ok(invalid_params_tool_result("run_bot requires botId."));
            };
            let Some(prompt) = arg_str_raw(args, "prompt") else {
                return Ok(invalid_params_tool_result("run_bot requires prompt."));
            };
            Ok(to_tool_result(
                client
                    .run_bot(
                        &bot_id,
                        &RunBotRequest {
                            prompt,
                            profile_id: arg_str(args, "profileId"),
                            tab_id: arg_str(args, "tabId"),
                            target_url: arg_str(args, "targetUrl"),
                            max_steps: arg_u32(args, "maxSteps"),
                        },
                    )
                    .await,
            ))
        }
        "list_schedules" => Ok(to_tool_result(client.list_schedules().await)),
        "create_schedule" => {
            let Some(name) = arg_str(args, "name") else {
                return Ok(invalid_params_tool_result("create_schedule requires name."));
            };
            let Some(target_kind) = arg_str(args, "targetKind") else {
                return Ok(invalid_params_tool_result(
                    "create_schedule requires targetKind.",
                ));
            };
            if target_kind != "bot" && target_kind != "swarm" {
                return Ok(invalid_params_tool_result(
                    "create_schedule targetKind must be 'bot' or 'swarm'.",
                ));
            }
            let Some(target_id) = arg_str(args, "targetId") else {
                return Ok(invalid_params_tool_result(
                    "create_schedule requires targetId.",
                ));
            };
            let Some(prompt) = arg_str_raw(args, "prompt") else {
                return Ok(invalid_params_tool_result("create_schedule requires prompt."));
            };

            let interval_seconds = arg_u64(args, "intervalSeconds");
            let cron_expression = arg_str(args, "cronExpression");
            let run_at = arg_str(args, "runAt");
            let kind = match arg_str(args, "kind").as_deref() {
                Some("interval") => ScheduleKind::Interval,
                Some("cron") => ScheduleKind::Cron,
                Some("once") => ScheduleKind::Once,
                Some(other) => {
                    return Ok(invalid_params_tool_result(format!(
                        "Invalid schedule kind \"{}\".",
                        other
                    )));
                }
                None => {
                    if interval_seconds.is_some() {
                        ScheduleKind::Interval
                    } else if cron_expression.is_some() {
                        ScheduleKind::Cron
                    } else if run_at.is_some() {
                        ScheduleKind::Once
                    } else {
                        return Ok(invalid_params_tool_result(
                            "create_schedule requires kind (interval|cron|once) or one of intervalSeconds/cronExpression/runAt.",
                        ));
                    }
                }
            };

            Ok(to_tool_result(
                client
                    .upsert_schedule(&UpsertScheduleRequest {
                        id: arg_str(args, "id"),
                        name,
                        enabled: arg_bool(args, "enabled"),
                        target_kind,
                        target_id,
                        prompt,
                        target_url: arg_str(args, "targetUrl"),
                        max_steps: arg_u32(args, "maxSteps"),
                        schedule: ScheduleSpec {
                            kind,
                            interval_seconds,
                            cron_expression,
                            run_at,
                        },
                    })
                    .await,
            ))
        }
        "list_swarms" => Ok(to_tool_result(client.list_swarms().await)),
        "run_swarm" => {
            let Some(swarm_id) = arg_str(args, "swarmId") else {
                return Ok(invalid_params_tool_result("run_swarm requires swarmId."));
            };
            let Some(goal) = arg_str_raw(args, "goal") else {
                return Ok(invalid_params_tool_result("run_swarm requires goal."));
            };
            Ok(to_tool_result(
                client
                    .run_swarm(
                        &swarm_id,
                        &RunSwarmRequest {
                            goal,
                            profile_id: arg_str(args, "profileId"),
                            target_url: arg_str(args, "targetUrl"),
                            max_rounds: arg_u32(args, "maxRounds"),
                        },
                    )
                    .await,
            ))
        }
        "get_swarm_run" => {
            let Some(run_id) = arg_str(args, "runId") else {
                return Ok(invalid_params_tool_result("get_swarm_run requires runId."));
            };
            Ok(to_tool_result(client.get_swarm_run(&run_id).await))
        }
        "list_skills" => Ok(to_tool_result(client.list_skills().await)),
        "create_skill" => {
            let Some(name) = arg_str(args, "name") else {
                return Ok(invalid_params_tool_result("create_skill requires name."));
            };
            let Some(description) = arg_str_raw(args, "description") else {
                return Ok(invalid_params_tool_result("create_skill requires description."));
            };
            let Some(instructions) = arg_str_raw(args, "instructions") else {
                return Ok(invalid_params_tool_result("create_skill requires instructions."));
            };
            let recommended_tools = match parse_string_array(args, "recommendedTools") {
                Ok(v) => v,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            let tags = match parse_string_array(args, "tags") {
                Ok(v) => v,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            Ok(to_tool_result(
                client
                    .upsert_skill(&UpsertSkillRequest {
                        id: arg_str(args, "id"),
                        name,
                        description,
                        instructions,
                        recommended_tools,
                        tags,
                    })
                    .await,
            ))
        }
        "list_personalities" => Ok(to_tool_result(client.list_personalities().await)),
        "create_personality" => {
            let Some(name) = arg_str(args, "name") else {
                return Ok(invalid_params_tool_result(
                    "create_personality requires name.",
                ));
            };
            let Some(tone) = arg_str(args, "tone") else {
                return Ok(invalid_params_tool_result(
                    "create_personality requires tone.",
                ));
            };
            let Some(communication_style) = arg_str(args, "communicationStyle") else {
                return Ok(invalid_params_tool_result(
                    "create_personality requires communicationStyle.",
                ));
            };
            let Some(decision_style) = arg_str(args, "decisionStyle") else {
                return Ok(invalid_params_tool_result(
                    "create_personality requires decisionStyle.",
                ));
            };
            let Some(system_prompt_fragment) = arg_str_raw(args, "systemPromptFragment") else {
                return Ok(invalid_params_tool_result(
                    "create_personality requires systemPromptFragment.",
                ));
            };
            let traits = match parse_string_array(args, "traits") {
                Ok(v) => v,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            Ok(to_tool_result(
                client
                    .upsert_personality(&UpsertPersonalityRequest {
                        id: arg_str(args, "id"),
                        name,
                        tone,
                        communication_style,
                        decision_style,
                        traits,
                        system_prompt_fragment,
                    })
                    .await,
            ))
        }
        "list_bot_tools" => Ok(to_tool_result(client.list_bot_tools().await)),
        "create_bot_tool" => {
            let Some(name) = arg_str(args, "name") else {
                return Ok(invalid_params_tool_result("create_bot_tool requires name."));
            };
            let Some(kind_raw) = arg_str(args, "kind") else {
                return Ok(invalid_params_tool_result("create_bot_tool requires kind."));
            };
            let kind = match parse_bot_tool_kind(&kind_raw) {
                Ok(k) => k,
                Err(msg) => return Ok(invalid_params_tool_result(msg)),
            };
            let Some(description) = arg_str_raw(args, "description") else {
                return Ok(invalid_params_tool_result(
                    "create_bot_tool requires description.",
                ));
            };
            let action_category = match arg_str(args, "actionCategory") {
                Some(raw) => match parse_single_action(&raw) {
                    Ok(c) => c,
                    Err(msg) => return Ok(invalid_params_tool_result(msg)),
                },
                None => ActionCategory::LowRisk,
            };
            let config = args.get("config").cloned();
            Ok(to_tool_result(
                client
                    .upsert_bot_tool(&UpsertBotToolRequest {
                        id: arg_str(args, "id"),
                        name,
                        description,
                        kind,
                        action_category,
                        requires_approval: arg_bool(args, "requiresApproval"),
                        config,
                        enabled: arg_bool(args, "enabled"),
                    })
                    .await,
            ))
        }
        "get_settings" => Ok(to_tool_result(client.get_settings().await)),
        "update_settings" => {
            let theme_id = match arg_str(args, "themeId") {
                Some(raw) => match parse_theme_id(&raw) {
                    Ok(t) => Some(t),
                    Err(msg) => return Ok(invalid_params_tool_result(msg)),
                },
                None => None,
            };
            let color_mode = match arg_str(args, "colorMode") {
                Some(raw) => match parse_color_mode(&raw) {
                    Ok(cm) => Some(cm),
                    Err(msg) => return Ok(invalid_params_tool_result(msg)),
                },
                None => None,
            };
            let density = match arg_str(args, "density") {
                Some(raw) => match parse_ui_density(&raw) {
                    Ok(d) => Some(d),
                    Err(msg) => return Ok(invalid_params_tool_result(msg)),
                },
                None => None,
            };
            let search_engine = match arg_str(args, "searchEngine") {
                Some(raw) => match parse_search_engine(&raw) {
                    Ok(s) => Some(s),
                    Err(msg) => return Ok(invalid_params_tool_result(msg)),
                },
                None => None,
            };
            Ok(to_tool_result(
                client
                    .update_settings(&UpdateSettingsRequest {
                        theme_id,
                        color_mode,
                        accent_color: arg_str(args, "accentColor"),
                        density,
                        drawer_width: arg_u32(args, "drawerWidth"),
                        font_scale: arg_str(args, "fontScale"),
                        homepage_url: arg_str(args, "homepageUrl"),
                        search_engine,
                        custom_search_url: arg_str(args, "customSearchUrl"),
                        track_ai_usage: arg_bool(args, "trackAiUsage"),
                        default_ai_provider_id: arg_str(args, "defaultAiProviderId"),
                        default_ai_model: arg_str(args, "defaultAiModel"),
                        ai_assisted_search: arg_bool(args, "aiAssistedSearch"),
                        ..Default::default()
                    })
                    .await,
            ))
        }
        "get_ai_usage" => Ok(to_tool_result(client.get_ai_usage().await)),
        "generate_password" => {
            let mode = match arg_str(args, "mode") {
                Some(raw) => match parse_password_mode(&raw) {
                    Ok(m) => m,
                    Err(msg) => return Ok(invalid_params_tool_result(msg)),
                },
                None => PasswordGeneratorMode::Random,
            };
            let mut opts = PasswordGeneratorOptions {
                mode,
                ..Default::default()
            };
            if let Some(len) = arg_u32(args, "length") {
                opts.length = Some(len);
            }
            if let Some(v) = arg_bool(args, "uppercase") {
                opts.uppercase = Some(v);
            }
            if let Some(v) = arg_bool(args, "lowercase") {
                opts.lowercase = Some(v);
            }
            if let Some(v) = arg_bool(args, "numbers") {
                opts.numbers = Some(v);
            }
            if let Some(v) = arg_bool(args, "symbols") {
                opts.symbols = Some(v);
            }
            if let Some(v) = arg_bool(args, "excludeAmbiguous") {
                opts.exclude_ambiguous = Some(v);
            }
            if let Some(wc) = arg_u32(args, "wordCount") {
                opts.word_count = Some(wc);
            }
            if let Some(sep) = arg_str_raw(args, "separator") {
                opts.separator = Some(sep);
            }
            if let Some(v) = arg_bool(args, "capitalize") {
                opts.capitalize = Some(v);
            }
            if let Some(v) = arg_bool(args, "includeNumber") {
                opts.include_number = Some(v);
            }
            Ok(to_tool_result(client.generate_password(&opts).await))
        }
        "reset_personality_preset" => {
            let Some(id) = arg_str(args, "id") else {
                return Ok(invalid_params_tool_result(
                    "reset_personality_preset requires id.",
                ));
            };
            Ok(to_tool_result(client.reset_personality_preset(&id).await))
        }
        "export_agent_skill" => {
            let target = match arg_str(args, "target") {
                Some(raw) => match parse_skill_export_target(&raw) {
                    Ok(t) => t,
                    Err(msg) => return Ok(invalid_params_tool_result(msg)),
                },
                None => SkillExportTarget::UniversalSkillMd,
            };
            let req = ExportAiSkillRequest {
                target,
                skill_name: arg_str(args, "skillName"),
                include_profiles: arg_bool(args, "includeProfiles").unwrap_or(true),
                include_bots_and_swarms: arg_bool(args, "includeBotsAndSwarms").unwrap_or(true),
                include_catalog: arg_bool(args, "includeCatalog").unwrap_or(true),
                include_cli_reference: arg_bool(args, "includeCliReference").unwrap_or(true),
                include_mcp_reference: arg_bool(args, "includeMcpReference").unwrap_or(true),
            };
            Ok(to_tool_result(client.export_ai_skill(&req).await))
        }
        unknown => Err((-32602, format!("Tool {} not found", unknown))),
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

pub async fn handle_jsonrpc_line(client: &ControlClient, line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_err(Value::Null, -32700, format!("Parse error: {}", e)));
        }
    };

    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_err(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };

    let id = obj.get("id").cloned();
    let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no `id` field) MUST NOT produce a JSON-RPC response.
    let Some(req_id) = id else {
        if method == "notifications/initialized" {
            eprintln!("ai-chromium-browser MCP client initialized");
        }
        return None;
    };

    if method.is_empty() {
        return Some(jsonrpc_err(req_id, -32600, "Invalid Request: missing method"));
    }

    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            Some(jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "ai-chromium-browser",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(
            req_id,
            json!({
                "tools": tool_definitions()
            }),
        )),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if tool_name.is_empty() {
                return Some(jsonrpc_err(req_id, -32602, "Invalid params: missing tool name"));
            }
            match call_tool(client, tool_name, &args).await {
                Ok(result) => Some(jsonrpc_ok(req_id, result)),
                Err((code, message)) => Some(jsonrpc_err(req_id, code, message)),
            }
        }
        other => Some(jsonrpc_err(
            req_id,
            -32601,
            format!("Method not found: {}", other),
        )),
    }
}

#[tokio::main]
async fn main() {
    let client = create_client_from_env();
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    eprintln!("ai-chromium-browser Rust MCP server listening on stdio");

    while let Ok(Some(line)) = lines.next_line().await {
        if let Some(resp) = handle_jsonrpc_line(&client, &line).await {
            let serialized = match serde_json::to_string(&resp) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to serialize JSON-RPC response: {}", e);
                    continue;
                }
            };
            if let Err(e) = stdout.write_all(serialized.as_bytes()).await {
                eprintln!("Failed to write to stdout: {}", e);
                break;
            }
            if let Err(e) = stdout.write_all(b"\n").await {
                eprintln!("Failed to write newline to stdout: {}", e);
                break;
            }
            if let Err(e) = stdout.flush().await {
                eprintln!("Failed to flush stdout: {}", e);
                break;
            }
        }
    }
    let _ = std::io::stdout().flush();
}
