use crate::bots::{atomic_write, generate_slug_id, json_to_map, HasId};
use crate::catalog::BotCatalog;
use browser_core::protocol::{
    SyncMcpServerResponse, UpsertBotToolRequest, UpsertMcpServerRequest,
};
use browser_core::security::{AuditLogInput, AuditLogger};
use browser_core::types::{
    ActionCategory, AuditActorType, AuditStatus, BotToolConfig, BotToolKind, McpDiscoveredTool,
    McpServerConfig, McpTransport, RiskLevel,
};
use browser_platform::CredentialStore;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Take};
use url::Url;

const MCP_SYNC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MCP_STDIO_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(windows)]
const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

impl HasId for McpServerConfig {
    fn item_id(&self) -> &str {
        &self.id
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct McpServersStoreFile {
    version: u32,
    servers: Vec<McpServerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct McpServerSecretBundle {
    #[serde(default)]
    env: HashMap<String, String>,
    #[serde(default)]
    headers: HashMap<String, String>,
}

fn mcp_secret_key(server_id: &str) -> String {
    format!("mcp_server_secrets:{}", server_id)
}

fn clean_kv_map(input: HashMap<String, String>) -> HashMap<String, String> {
    input
        .into_iter()
        .filter_map(|(k, v)| {
            let kt = k.trim().to_string();
            if kt.is_empty() {
                None
            } else {
                Some((kt, v))
            }
        })
        .collect()
}

pub type ResolvedMcpServer = (McpServerConfig, HashMap<String, String>, HashMap<String, String>);

pub struct McpServerManager {
    store_path: PathBuf,
    catalog: Arc<BotCatalog>,
    audit_logger: Arc<Mutex<AuditLogger>>,
    credentials: Option<Arc<dyn CredentialStore>>,
    servers: RwLock<Vec<McpServerConfig>>,
    http_client: reqwest::Client,
}

impl McpServerManager {
    pub fn new(
        data_dir: PathBuf,
        catalog: Arc<BotCatalog>,
        audit_logger: Arc<Mutex<AuditLogger>>,
    ) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let store_path = data_dir.join("mcp-servers.json");
        let existed = store_path.exists();
        let servers = Self::load(&store_path);
        if !existed {
            let _ = Self::persist(&store_path, &servers);
        }
        let http_client = reqwest::Client::builder()
            .timeout(MCP_SYNC_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            store_path,
            catalog,
            audit_logger,
            credentials: None,
            servers: RwLock::new(servers),
            http_client,
        }
    }

    pub fn with_credentials(mut self, credentials: Arc<dyn CredentialStore>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    fn load_secret_bundle(&self, server_id: &str) -> McpServerSecretBundle {
        let Some(ref creds) = self.credentials else {
            return McpServerSecretBundle::default();
        };
        let Ok(Some(raw)) = creds.get_secret(&mcp_secret_key(server_id)) else {
            return McpServerSecretBundle::default();
        };
        serde_json::from_str::<McpServerSecretBundle>(&raw).unwrap_or_default()
    }

    pub fn resolve_server_with_secrets(&self, id: &str) -> Option<ResolvedMcpServer> {
        let server = self.get_server(id)?;
        let bundle = self.load_secret_bundle(id);
        Some((server, bundle.env, bundle.headers))
    }

    fn load(path: &Path) -> Vec<McpServerConfig> {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<McpServersStoreFile>(&raw) {
                return parsed.servers;
            }
        }
        Vec::new()
    }

    fn persist(path: &Path, servers: &[McpServerConfig]) -> Result<(), String> {
        let payload = McpServersStoreFile {
            version: 1,
            servers: servers.to_vec(),
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        atomic_write(path, &json)
    }

    fn log_audit(&self, input: AuditLogInput) {
        if let Ok(mut logger) = self.audit_logger.lock() {
            let _ = logger.log(input);
        }
    }

    pub fn list_servers(&self) -> Vec<McpServerConfig> {
        self.servers.read().unwrap().clone()
    }

    pub fn get_server(&self, id: &str) -> Option<McpServerConfig> {
        self.servers
            .read()
            .unwrap()
            .iter()
            .find(|s| s.id == id)
            .cloned()
    }

    pub fn upsert_server(&self, req: UpsertMcpServerRequest) -> Result<McpServerConfig, String> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err("MCP server name is required.".to_string());
        }

        let command = req
            .command
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let args: Vec<String> = req
            .args
            .unwrap_or_default()
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        let url = req
            .url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());

        match req.transport {
            McpTransport::Stdio => {
                if command.is_none() {
                    return Err("Stdio MCP server requires a non-empty command.".to_string());
                }
            }
            McpTransport::Http => {
                let raw_url = url
                    .as_deref()
                    .ok_or_else(|| "HTTP MCP server requires a valid http:// or https:// URL.".to_string())?;
                let parsed = Url::parse(raw_url)
                    .map_err(|e| format!("Invalid MCP server URL \"{}\": {}", raw_url, e))?;
                let scheme = parsed.scheme().to_ascii_lowercase();
                if scheme != "http" && scheme != "https" {
                    return Err("HTTP MCP server URL must use http:// or https://.".to_string());
                }
            }
        }

        let now = Utc::now().to_rfc3339();
        let req_id = req
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut guard = self.servers.write().unwrap();
        let existing = req_id
            .as_deref()
            .and_then(|id| guard.iter().find(|s| s.id == id))
            .cloned();
        let id = req_id.unwrap_or_else(|| generate_slug_id("mcp", &name, &guard));

        let req_env = req.env.map(clean_kv_map);
        let req_headers = req.headers.map(clean_kv_map);
        let updating_secrets = req_env.is_some() || req_headers.is_some();

        let (env_keys, header_keys, has_auth_secrets) = if updating_secrets {
            let has_nonempty_input = req_env.as_ref().is_some_and(|m| !m.is_empty())
                || req_headers.as_ref().is_some_and(|m| !m.is_empty());
            if has_nonempty_input && self.credentials.is_none() {
                return Err(
                    "Credential store is required to persist MCP server env or headers secrets."
                        .to_string(),
                );
            }
            let mut bundle = self.load_secret_bundle(&id);
            if let Some(env_map) = req_env {
                bundle.env = env_map;
            }
            if let Some(hdr_map) = req_headers {
                bundle.headers = hdr_map;
            }
            let mut ek: Vec<String> = bundle.env.keys().cloned().collect();
            ek.sort();
            let mut hk: Vec<String> = bundle.headers.keys().cloned().collect();
            hk.sort();
            let has_sec = !ek.is_empty() || !hk.is_empty();
            if let Some(ref creds) = self.credentials {
                if has_sec {
                    let serialized = serde_json::to_string(&bundle).map_err(|e| e.to_string())?;
                    creds
                        .set_secret(&mcp_secret_key(&id), &serialized)
                        .map_err(|e| e.to_string())?;
                } else {
                    let _ = creds.delete_secret(&mcp_secret_key(&id));
                }
            }
            (ek, hk, has_sec)
        } else if let Some(ref ex) = existing {
            (
                ex.env_keys.clone(),
                ex.header_keys.clone(),
                ex.has_auth_secrets,
            )
        } else {
            (Vec::new(), Vec::new(), false)
        };

        let server = McpServerConfig {
            id: id.clone(),
            name,
            transport: req.transport,
            command,
            args,
            url,
            enabled: req.enabled.unwrap_or(true),
            requires_approval: req.requires_approval.unwrap_or(true),
            discovered_tools: existing
                .as_ref()
                .map(|s| s.discovered_tools.clone())
                .unwrap_or_default(),
            status: existing
                .as_ref()
                .map(|s| s.status.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "configured".to_string()),
            last_error: existing.as_ref().and_then(|s| s.last_error.clone()),
            env_keys,
            header_keys,
            has_auth_secrets,
            created_at: existing
                .map(|s| s.created_at)
                .unwrap_or_else(|| now.clone()),
            updated_at: now,
        };

        if let Some(pos) = guard.iter().position(|s| s.id == id) {
            guard[pos] = server.clone();
        } else {
            guard.push(server.clone());
        }
        Self::persist(&self.store_path, &guard)?;
        drop(guard);

        self.log_audit(AuditLogInput {
            actor_type: AuditActorType::User,
            actor_id: "desktop_ui".to_string(),
            profile_id: None,
            tab_id: None,
            action: "mcp:server:upsert".to_string(),
            action_category: Some(ActionCategory::LowRisk),
            risk_level: Some(RiskLevel::Low),
            status: AuditStatus::Ok,
            error_code: None,
            details: json_to_map(json!({
                "serverId": server.id,
                "name": server.name,
                "transport": server.transport,
            })),
        });

        Ok(server)
    }

    pub fn delete_server(&self, id: &str) -> Result<bool, String> {
        let mut guard = self.servers.write().unwrap();
        let Some(pos) = guard.iter().position(|s| s.id == id) else {
            return Ok(false);
        };
        let removed = guard.remove(pos);
        Self::persist(&self.store_path, &guard)?;
        drop(guard);

        if let Some(ref creds) = self.credentials {
            let _ = creds.delete_secret(&mcp_secret_key(id));
        }

        let removed_tools = self.catalog.delete_tools_by_mcp_server(id)?;
        self.log_audit(AuditLogInput {
            actor_type: AuditActorType::User,
            actor_id: "desktop_ui".to_string(),
            profile_id: None,
            tab_id: None,
            action: "mcp:server:delete".to_string(),
            action_category: Some(ActionCategory::DeleteAccountData),
            risk_level: Some(RiskLevel::Medium),
            status: AuditStatus::Ok,
            error_code: None,
            details: json_to_map(json!({
                "serverId": removed.id,
                "name": removed.name,
                "removedTools": removed_tools,
            })),
        });
        Ok(true)
    }

    pub async fn sync_server(&self, id: &str) -> Result<SyncMcpServerResponse, String> {
        let (server, env_secrets, header_secrets) = self
            .resolve_server_with_secrets(id)
            .ok_or_else(|| format!("MCP server \"{}\" not found.", id))?;

        let list_res = match server.transport {
            McpTransport::Stdio => {
                let cmd = server
                    .command
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "MCP server has no command configured.".to_string())?;
                let env_json: Map<String, Value> = env_secrets
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect();
                let env_opt = if env_json.is_empty() {
                    None
                } else {
                    Some(&env_json)
                };
                stdio_mcp_tools_list(cmd, &server.args, env_opt, MCP_SYNC_TIMEOUT).await
            }
            McpTransport::Http => {
                let url = server
                    .url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "MCP server has no URL configured.".to_string())?;
                let hdr_json: Map<String, Value> = header_secrets
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                    .collect();
                let hdr_opt = if hdr_json.is_empty() {
                    None
                } else {
                    Some(&hdr_json)
                };
                http_mcp_tools_list(&self.http_client, url, hdr_opt).await
            }
        };

        match list_res {
            Ok(discovered) => {
                self.catalog.delete_tools_by_mcp_server(&server.id)?;
                let mut synced_tools: Vec<BotToolConfig> = Vec::with_capacity(discovered.len());
                for tool in &discovered {
                    let tool_id = format!(
                        "tool_mcp_{}_{}",
                        slug_component(&server.id),
                        slug_component(&tool.name)
                    );
                    let desc = if tool.description.trim().is_empty() {
                        format!("MCP tool '{}' from {}", tool.name, server.name)
                    } else {
                        tool.description.trim().to_string()
                    };
                    let upserted = self.catalog.upsert_tool(UpsertBotToolRequest {
                        id: Some(tool_id),
                        name: format!("{}: {}", server.name, tool.name),
                        description: desc,
                        kind: BotToolKind::McpReference,
                        action_category: ActionCategory::LowRisk,
                        requires_approval: Some(server.requires_approval),
                        config: Some(json!({
                            "serverId": server.id,
                            "serverName": server.name,
                            "transport": server.transport,
                            "command": server.command,
                            "args": server.args,
                            "url": server.url,
                            "mcpToolName": tool.name,
                        })),
                        enabled: Some(true),
                    })?;
                    synced_tools.push(upserted);
                }

                let updated_server = {
                    let mut guard = self.servers.write().unwrap();
                    let now = Utc::now().to_rfc3339();
                    let entry = guard
                        .iter_mut()
                        .find(|s| s.id == server.id)
                        .ok_or_else(|| format!("MCP server \"{}\" disappeared.", server.id))?;
                    entry.discovered_tools = discovered;
                    entry.status = "connected".to_string();
                    entry.last_error = None;
                    entry.updated_at = now;
                    let snapshot = entry.clone();
                    Self::persist(&self.store_path, &guard)?;
                    snapshot
                };

                self.log_audit(AuditLogInput {
                    actor_type: AuditActorType::User,
                    actor_id: "desktop_ui".to_string(),
                    profile_id: None,
                    tab_id: None,
                    action: "mcp:server:sync".to_string(),
                    action_category: Some(ActionCategory::LowRisk),
                    risk_level: Some(RiskLevel::Low),
                    status: AuditStatus::Ok,
                    error_code: None,
                    details: json_to_map(json!({
                        "serverId": updated_server.id,
                        "toolCount": synced_tools.len(),
                    })),
                });

                Ok(SyncMcpServerResponse {
                    server: updated_server,
                    synced_tools,
                })
            }
            Err(err) => {
                {
                    let mut guard = self.servers.write().unwrap();
                    if let Some(entry) = guard.iter_mut().find(|s| s.id == server.id) {
                        entry.status = "error".to_string();
                        entry.last_error = Some(err.clone());
                        entry.updated_at = Utc::now().to_rfc3339();
                        let _ = Self::persist(&self.store_path, &guard);
                    }
                }
                self.log_audit(AuditLogInput {
                    actor_type: AuditActorType::User,
                    actor_id: "desktop_ui".to_string(),
                    profile_id: None,
                    tab_id: None,
                    action: "mcp:server:sync".to_string(),
                    action_category: Some(ActionCategory::LowRisk),
                    risk_level: Some(RiskLevel::Low),
                    status: AuditStatus::Error,
                    error_code: None,
                    details: json_to_map(json!({
                        "serverId": server.id,
                        "error": err,
                    })),
                });
                Err(err)
            }
        }
    }
}

fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in input.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn slug_component(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_under = true;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_under = false;
        } else if !prev_under {
            out.push('_');
            prev_under = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "item".to_string()
    } else if trimmed.len() <= 28 {
        trimmed
    } else {
        let prefix: String = trimmed.chars().take(21).collect();
        format!("{}_{:06x}", prefix.trim_end_matches('_'), fnv1a_32(raw) & 0x00ff_ffff)
    }
}

#[cfg(windows)]
fn resolve_windows_command_path(raw_cmd: &str) -> PathBuf {
    let trimmed = raw_cmd.trim().trim_matches('"');
    let candidate = PathBuf::from(trimmed);
    let has_sep = trimmed.contains('\\') || trimmed.contains('/') || trimmed.contains(':');
    let has_ext = candidate.extension().is_some();

    if has_sep {
        if candidate.is_file() {
            return candidate;
        }
        if !has_ext {
            for ext in ["cmd", "bat", "exe"] {
                let mut with_ext = candidate.clone();
                with_ext.set_extension(ext);
                if with_ext.is_file() {
                    return with_ext;
                }
            }
        }
        return candidate;
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();
        // Prefer .cmd/.bat/exe shims on Windows when extension is omitted (e.g. `npx`, `uvx`).
        let exts: &[&str] = if has_ext {
            &[""]
        } else {
            &["cmd", "bat", "exe", "com"]
        };
        for dir in dirs {
            for ext in exts {
                let file_path = if ext.is_empty() {
                    dir.join(trimmed)
                } else {
                    dir.join(format!("{}.{}", trimmed, ext))
                };
                if file_path.is_file() {
                    return file_path;
                }
            }
        }
    }
    candidate
}

fn reject_unsafe_cmd_shell_chars(label: &str, text: &str) -> Result<(), String> {
    const FORBIDDEN_CMD_CHARS: &[char] = &['%', '&', '|', '^', '<', '>', '\r', '\n', '\0'];
    if let Some(ch) = text.chars().find(|c| FORBIDDEN_CMD_CHARS.contains(c)) {
        return Err(format!(
            "Unsafe shell metacharacter {:?} in Windows .cmd/.bat {}.",
            ch, label
        ));
    }
    Ok(())
}

pub(crate) fn build_windows_tokio_command(
    command: &str,
    args: &[String],
    env_map: Option<&Map<String, Value>>,
) -> Result<tokio::process::Command, String> {
    #[cfg(windows)]
    let mut cmd = {
        let resolved = resolve_windows_command_path(command);
        let ext_lower = resolved
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext_lower == "cmd" || ext_lower == "bat" {
            reject_unsafe_cmd_shell_chars("command", &resolved.to_string_lossy())?;
            for arg in args {
                reject_unsafe_cmd_shell_chars("argument", arg)?;
            }
            let mut c = tokio::process::Command::new("cmd.exe");
            c.arg("/C").arg(&resolved).args(args);
            c
        } else {
            let mut c = tokio::process::Command::new(&resolved);
            c.args(args);
            c
        }
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = tokio::process::Command::new(command.trim());
        c.args(args);
        c
    };

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW_FLAG);

    if let Some(env_obj) = env_map {
        for (k, v) in env_obj {
            if let Some(val_str) = v.as_str() {
                cmd.env(k, val_str);
            }
        }
    }
    Ok(cmd)
}

fn parse_tools_from_jsonrpc_result(val: &Value) -> Result<Vec<McpDiscoveredTool>, String> {
    if let Some(err) = val.get("error") {
        return Err(format!("MCP JSON-RPC error: {}", err));
    }
    let tools_arr = val
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .ok_or_else(|| "MCP tools/list response missing result.tools array.".to_string())?;

    let mut out = Vec::with_capacity(tools_arr.len());
    for item in tools_arr {
        if let Some(name) = item.get("name").and_then(|v| v.as_str()).map(str::trim) {
            if !name.is_empty() {
                let description = item
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                out.push(McpDiscoveredTool {
                    name: name.to_string(),
                    description,
                });
            }
        }
    }
    Ok(out)
}

async fn read_jsonrpc_response_by_id<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    expected_id: u64,
) -> Result<Value, String> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("Failed reading MCP stdout: {}", e))?;
        if n == 0 {
            return Err(format!(
                "MCP server closed stdout before responding to request id {}.",
                expected_id
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if val.get("id").and_then(|v| v.as_u64()) == Some(expected_id) {
                if let Some(err) = val.get("error") {
                    return Err(format!("MCP server returned error: {}", err));
                }
                return Ok(val);
            }
        }
    }
}

async fn stdio_mcp_roundtrip<F, T>(
    command: &str,
    args: &[String],
    env_map: Option<&Map<String, Value>>,
    timeout: Duration,
    action_fn: F,
) -> Result<T, String>
where
    F: FnOnce(
        tokio::process::ChildStdin,
        BufReader<Take<tokio::process::ChildStdout>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, String>> + Send>>,
{
    let mut cmd = build_windows_tokio_command(command, args, env_map)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn MCP command \"{}\": {}", command, e))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "MCP child stdin handle unavailable.".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "MCP child stdout handle unavailable.".to_string())?;
    let mut stderr = child.stderr.take();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(err) = stderr.take() {
            let _ = err.take(MAX_MCP_STDIO_BYTES).read_to_end(&mut buf).await;
        }
        buf
    });

    let fut = action_fn(stdin, BufReader::new(stdout.take(MAX_MCP_STDIO_BYTES)));
    let res = tokio::time::timeout(timeout, fut).await;

    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_millis(400), child.wait()).await;
    let stderr_bytes = tokio::time::timeout(Duration::from_millis(250), stderr_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();

    match res {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(err)) => {
            let err_tail = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            if err_tail.is_empty() || err.contains(&err_tail) {
                Err(err)
            } else {
                let first_line = err_tail.lines().next().unwrap_or("").trim();
                Err(format!("{} (stderr: {})", err, first_line))
            }
        }
        Err(_) => Err(format!(
            "MCP stdio operation timed out after {}s.",
            timeout.as_secs()
        )),
    }
}

async fn stdio_mcp_tools_list(
    command: &str,
    args: &[String],
    env_map: Option<&Map<String, Value>>,
    timeout: Duration,
) -> Result<Vec<McpDiscoveredTool>, String> {
    stdio_mcp_roundtrip(command, args, env_map, timeout, |mut stdin, mut reader| {
        Box::pin(async move {
            let init_msg = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "Wisp", "version": "1.0" }
                }
            });
            stdin
                .write_all(format!("{}\n", init_msg).as_bytes())
                .await
                .map_err(|e| format!("Failed writing MCP initialize: {}", e))?;
            stdin
                .flush()
                .await
                .map_err(|e| format!("Failed flushing MCP initialize: {}", e))?;

            let _ = read_jsonrpc_response_by_id(&mut reader, 1).await?;

            let initialized_notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {}
            });
            let list_msg = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            });
            stdin
                .write_all(format!("{}\n{}\n", initialized_notif, list_msg).as_bytes())
                .await
                .map_err(|e| format!("Failed writing MCP tools/list: {}", e))?;
            stdin
                .flush()
                .await
                .map_err(|e| format!("Failed flushing MCP tools/list: {}", e))?;
            drop(stdin);

            let resp = read_jsonrpc_response_by_id(&mut reader, 2).await?;
            parse_tools_from_jsonrpc_result(&resp)
        })
    })
    .await
}

fn apply_mcp_http_headers(
    mut builder: reqwest::RequestBuilder,
    headers: Option<&Map<String, Value>>,
    session_id: Option<&str>,
) -> reqwest::RequestBuilder {
    builder = builder.header("Accept", "application/json, text/event-stream");
    if let Some(sid) = session_id {
        builder = builder.header("Mcp-Session-Id", sid);
    }
    if let Some(map) = headers {
        for (k, v) in map {
            if let Some(val_str) = v.as_str() {
                if !k.eq_ignore_ascii_case("accept") && !k.eq_ignore_ascii_case("mcp-session-id") {
                    builder = builder.header(k.as_str(), val_str);
                }
            }
        }
    }
    builder
}

async fn http_mcp_initialize_session(
    client: &reqwest::Client,
    url: &str,
    headers: Option<&Map<String, Value>>,
) -> Option<String> {
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "Wisp", "version": "1.0" }
        }
    });
    let resp = apply_mcp_http_headers(client.post(url), headers, None)
        .json(&init_body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let _ = resp.text().await;

    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    let _ = apply_mcp_http_headers(client.post(url), headers, session_id.as_deref())
        .json(&notif)
        .send()
        .await;

    session_id
}

async fn http_mcp_tools_list(
    client: &reqwest::Client,
    url: &str,
    headers: Option<&Map<String, Value>>,
) -> Result<Vec<McpDiscoveredTool>, String> {
    let session_id = http_mcp_initialize_session(client, url, headers).await;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    let resp = apply_mcp_http_headers(client.post(url), headers, session_id.as_deref())
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("HTTP MCP request to \"{}\" failed: {}", url, e))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("HTTP MCP returned {}: {}", status, text));
    }
    let val = parse_http_jsonrpc_body(&text)?;
    parse_tools_from_jsonrpc_result(&val)
}

fn parse_http_jsonrpc_body(text: &str) -> Result<Value, String> {
    let trimmed = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Ok(v);
    }
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if let Some(data) = l.strip_prefix("data:") {
            if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                return Ok(v);
            }
        }
    }
    Err("MCP HTTP endpoint returned non-JSON response.".to_string())
}

pub async fn invoke_mcp_tool(
    config: &Value,
    tool_name: &str,
    input: &Value,
    timeout: Duration,
) -> Result<Value, String> {
    let transport_str = config
        .get("transport")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let args: Vec<String> = config
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let is_http = transport_str == "http"
        || (config
            .get("command")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s.trim().is_empty())
            && config
                .get("url")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty()));

    if is_http {
        let url = config
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "MCP HTTP tool missing url.".to_string())?;
        let headers_map = config.get("headers").and_then(|v| v.as_object());
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let session_id = http_mcp_initialize_session(&client, url, headers_map).await;
        let body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": input,
            }
        });
        let resp = apply_mcp_http_headers(client.post(url), headers_map, session_id.as_deref())
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("HTTP MCP tools/call failed: {}", e))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("HTTP MCP tools/call returned {}: {}", status, text));
        }
        let val = parse_http_jsonrpc_body(&text)?;
        if let Some(err) = val.get("error") {
            return Err(format!("MCP tool error: {}", err));
        }
        return Ok(val.get("result").cloned().unwrap_or(val));
    }

    let command = config
        .get("command")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "MCP stdio tool missing command.".to_string())?
        .to_string();
    let env_map = config.get("env").and_then(|v| v.as_object());

    let tool_name_owned = tool_name.to_string();
    let input_owned = input.clone();
    stdio_mcp_roundtrip(&command, &args, env_map, timeout, |mut stdin, mut reader| {
        Box::pin(async move {
            let init_msg = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "Wisp", "version": "1.0" }
                }
            });
            stdin
                .write_all(format!("{}\n", init_msg).as_bytes())
                .await
                .map_err(|e| format!("Failed writing MCP initialize: {}", e))?;
            stdin
                .flush()
                .await
                .map_err(|e| format!("Failed flushing MCP initialize: {}", e))?;

            let _ = read_jsonrpc_response_by_id(&mut reader, 1).await?;

            let initialized_notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {}
            });
            let call_msg = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": tool_name_owned,
                    "arguments": input_owned,
                }
            });
            stdin
                .write_all(format!("{}\n{}\n", initialized_notif, call_msg).as_bytes())
                .await
                .map_err(|e| format!("Failed writing MCP tools/call: {}", e))?;
            stdin
                .flush()
                .await
                .map_err(|e| format!("Failed flushing MCP tools/call: {}", e))?;
            drop(stdin);

            let resp = read_jsonrpc_response_by_id(&mut reader, 2).await?;
            Ok(resp.get("result").cloned().unwrap_or(resp))
        })
    })
    .await
}
