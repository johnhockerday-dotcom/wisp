use browser_core::types::{
    AiModelOption, AiProviderQuotaCard, AiProviderType, AiQuotaWindow, DetectedAiCli,
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::Value;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const CLAUDE_FALLBACK_MODEL: &str = "claude-sonnet-5-5";
const CODEX_FALLBACK_MODEL: &str = "gpt-6.2-astra";
const ANTIGRAVITY_DEFAULT_MODEL: &str = "gemini-4-hydrogen-high";
const GEMINI_DEFAULT_MODEL: &str = "gemini-3.8-flash-high";

const ALLOWED_CLAUDE_MODEL_KEYS: &[&str] = &[
    "model",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_FABLE_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL",
];

struct CliDescriptor {
    id: &'static str,
    name: &'static str,
    provider: AiProviderType,
    auth_hint: &'static str,
    default_model: String,
    path_names: &'static [&'static str],
    standard_candidates: Vec<PathBuf>,
}

fn env_dir(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn home_dir() -> Option<PathBuf> {
    env_dir("USERPROFILE").or_else(|| env_dir("HOME"))
}

fn find_first_existing(
    candidates: &[PathBuf],
    path_dirs: &[PathBuf],
    path_names: &[&str],
) -> Option<PathBuf> {
    for candidate in candidates {
        if candidate.is_file() {
            return Some(candidate.clone());
        }
    }

    for dir in path_dirs {
        for bin_name in path_names {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn is_safe_model_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    !upper.contains("TOKEN")
        && !upper.contains("KEY")
        && !upper.contains("SECRET")
        && !upper.contains("URL")
        && ALLOWED_CLAUDE_MODEL_KEYS.contains(&key)
}

fn read_claude_configured_model(settings_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(settings_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_codex_configured_model(config_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(config_path).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Stop at the first TOML section header (`[...]`): only read top-level `model = "..."`.
        if trimmed.starts_with('[') {
            break;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            if lhs.trim() == "model" {
                let rhs = rhs.split('#').next().unwrap_or(rhs).trim();
                let unquoted = rhs
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| rhs.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .unwrap_or(rhs)
                    .trim();
                if !unquoted.is_empty() {
                    return Some(unquoted.to_string());
                }
            }
        }
    }
    None
}

pub fn detect_installed_desktop_clis() -> Vec<DetectedAiCli> {
    let user_profile = home_dir();
    let local_app_data = env_dir("LOCALAPPDATA");
    let app_data = env_dir("APPDATA");
    let path_dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|raw| env::split_paths(&raw).collect())
        .unwrap_or_default();

    let claude_default = user_profile
        .as_ref()
        .and_then(|up| read_claude_configured_model(&up.join(".claude").join("settings.json")))
        .unwrap_or_else(|| CLAUDE_FALLBACK_MODEL.to_string());

    let codex_default = user_profile
        .as_ref()
        .and_then(|up| read_codex_configured_model(&up.join(".codex").join("config.toml")))
        .unwrap_or_else(|| CODEX_FALLBACK_MODEL.to_string());

    let mut descriptors = Vec::new();

    // 1. Claude Code CLI
    let mut claude_paths = Vec::new();
    if let Some(up) = &user_profile {
        claude_paths.push(up.join(".local").join("bin").join("claude.exe"));
        claude_paths.push(up.join(".claude").join("local").join("claude.exe"));
    }
    if let Some(ad) = &app_data {
        claude_paths.push(ad.join("npm").join("claude.cmd"));
    }
    descriptors.push(CliDescriptor {
        id: "cli_claude",
        name: "Claude Code CLI",
        provider: AiProviderType::CliClaude,
        auth_hint: "Signed in via Claude Code CLI (claude /login or Anthropic subscription)",
        default_model: claude_default,
        path_names: &["claude.exe", "claude.cmd"],
        standard_candidates: claude_paths,
    });

    // 2. OpenAI Codex CLI
    let mut codex_paths = Vec::new();
    if let Some(lad) = &local_app_data {
        codex_paths.push(
            lad.join("Programs")
                .join("OpenAI")
                .join("Codex")
                .join("bin")
                .join("codex.exe"),
        );
    }
    if let Some(ad) = &app_data {
        codex_paths.push(ad.join("npm").join("codex.cmd"));
    }
    descriptors.push(CliDescriptor {
        id: "cli_codex",
        name: "OpenAI Codex CLI",
        provider: AiProviderType::CliCodex,
        auth_hint: "Signed in via OpenAI Codex CLI (codex login or ChatGPT subscription)",
        default_model: codex_default,
        path_names: &["codex.exe", "codex.cmd"],
        standard_candidates: codex_paths,
    });

    // 3. Antigravity CLI
    let mut agy_paths = Vec::new();
    if let Some(lad) = &local_app_data {
        agy_paths.push(lad.join("agy").join("bin").join("agy.exe"));
        agy_paths.push(lad.join("Programs").join("Antigravity").join("agy.exe"));
    }
    descriptors.push(CliDescriptor {
        id: "cli_antigravity",
        name: "Antigravity CLI",
        provider: AiProviderType::CliAntigravity,
        auth_hint: "Signed in via Antigravity CLI (agy)",
        default_model: ANTIGRAVITY_DEFAULT_MODEL.to_string(),
        path_names: &["agy.exe", "agy.cmd"],
        standard_candidates: agy_paths,
    });

    // 4. Gemini CLI
    let mut gemini_paths = Vec::new();
    if let Some(ad) = &app_data {
        gemini_paths.push(ad.join("npm").join("gemini.cmd"));
    }
    if let Some(up) = &user_profile {
        gemini_paths.push(up.join(".local").join("bin").join("gemini.exe"));
    }
    descriptors.push(CliDescriptor {
        id: "cli_gemini",
        name: "Gemini CLI",
        provider: AiProviderType::CliGemini,
        auth_hint: "Signed in via Gemini CLI (Google account or gemini)",
        default_model: GEMINI_DEFAULT_MODEL.to_string(),
        path_names: &["gemini.exe", "gemini.cmd"],
        standard_candidates: gemini_paths,
    });

    descriptors
        .into_iter()
        .map(|desc| {
            let found =
                find_first_existing(&desc.standard_candidates, &path_dirs, desc.path_names);
            DetectedAiCli {
                id: desc.id.to_string(),
                name: desc.name.to_string(),
                provider: desc.provider,
                binary_path: found.as_ref().map(|p| p.to_string_lossy().into_owned()),
                available: found.is_some(),
                auth_hint: desc.auth_hint.to_string(),
                default_model: desc.default_model,
            }
        })
        .collect()
}

pub fn format_reset_countdown(resets_at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    if resets_at <= now {
        return "Reset ready".to_string();
    }
    let secs = (resets_at - now).num_seconds();
    if secs >= 86_400 {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3_600;
        format!("Resets in {}d {}h", days, hours)
    } else if secs >= 3_600 {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        format!("Resets in {}h {}m", hours, mins)
    } else {
        let mins = (secs / 60).max(1);
        format!("Resets in {}m", mins)
    }
}

pub fn parse_codex_models_from_cache_str(raw: &str) -> Vec<AiModelOption> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(models) = val.get("models").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in models {
        let visibility = item
            .get("visibility")
            .and_then(Value::as_str)
            .unwrap_or("");
        if visibility != "list" {
            continue;
        }
        let Some(slug) = item
            .get("slug")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if !seen.insert(slug.to_string()) {
            continue;
        }
        let label = item
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(slug)
            .to_string();
        out.push(AiModelOption {
            id: slug.to_string(),
            label,
        });
    }
    out
}

pub fn discover_codex_models_from_cache_path(path: &Path) -> Vec<AiModelOption> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_codex_models_from_cache_str(&raw)
}

pub fn discover_codex_models_from_cache() -> Vec<AiModelOption> {
    let Some(home) = home_dir() else {
        return Vec::new();
    };
    let cache_path = home.join(".codex").join("models_cache.json");
    discover_codex_models_from_cache_path(&cache_path)
}

fn is_short_ver_part(s: &str) -> bool {
    !s.is_empty() && s.len() <= 2 && s.chars().all(|c| c.is_ascii_digit())
}

fn is_date_stamp_part(s: &str) -> bool {
    s.len() == 8 && s.chars().all(|c| c.is_ascii_digit())
}

fn title_case_ascii(s: &str) -> String {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(s.len());
    out.push(first.to_ascii_uppercase());
    for ch in chars {
        out.push(ch.to_ascii_lowercase());
    }
    out
}

fn format_claude_suffix(tail: &[&str]) -> String {
    if tail.is_empty() {
        return String::new();
    }
    let formatted: Vec<String> = tail
        .iter()
        .map(|part| {
            if is_date_stamp_part(part) {
                format!("({})", part)
            } else if part.eq_ignore_ascii_case("latest") {
                "Latest".to_string()
            } else {
                title_case_ascii(part)
            }
        })
        .collect();
    format!(" {}", formatted.join(" "))
}

fn strip_ascii_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = s.as_bytes();
    let pbytes = prefix.as_bytes();
    if bytes.len() >= pbytes.len() && bytes[..pbytes.len()].eq_ignore_ascii_case(pbytes) {
        s.get(pbytes.len()..)
    } else {
        None
    }
}

fn split_context_window_suffix(s: &str) -> (&str, Option<String>) {
    if let Some(open_idx) = s.rfind('[') {
        if s.ends_with(']') && open_idx < s.len() - 1 {
            let inner = s[open_idx + 1..s.len() - 1].trim();
            if !inner.is_empty()
                && inner.len() <= 8
                && inner.chars().all(|c| c.is_ascii_alphanumeric())
            {
                let base = s[..open_idx].trim();
                return (base, Some(format!(" ({})", inner.to_ascii_uppercase())));
            }
        }
    }
    (s, None)
}

pub fn friendly_claude_model_label(model_id: &str) -> String {
    let trimmed = model_id.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let (base, ctx_suffix) = split_context_window_suffix(trimmed);
    let ctx = ctx_suffix.as_deref().unwrap_or("");

    let lower_base = base.to_ascii_lowercase();
    if matches!(lower_base.as_str(), "opus" | "sonnet" | "haiku") {
        return format!("Claude {}{}", title_case_ascii(&lower_base), ctx);
    }

    let Some(rest) = strip_ascii_prefix_ci(base, "claude-") else {
        return trimmed.to_string();
    };

    let parts: Vec<&str> = rest.split('-').filter(|s| !s.is_empty()).collect();

    // e.g. claude-opus-5-5, claude-sonnet-5, claude-opus-4-5-20251101, claude-opus-4-5-latest
    if parts.len() >= 2
        && parts[0].chars().all(|c| c.is_ascii_alphabetic())
        && is_short_ver_part(parts[1])
    {
        let family = title_case_ascii(parts[0]);
        if parts.len() >= 3 && is_short_ver_part(parts[2]) {
            let suffix = format_claude_suffix(&parts[3..]);
            return format!("Claude {} {}.{}{}{}", family, parts[1], parts[2], suffix, ctx);
        }
        let suffix = format_claude_suffix(&parts[2..]);
        return format!("Claude {} {}{}{}", family, parts[1], suffix, ctx);
    }

    // e.g. claude-3-5-sonnet-20241022, claude-3-5-sonnet-latest
    if parts.len() >= 3
        && is_short_ver_part(parts[0])
        && is_short_ver_part(parts[1])
        && parts[2].chars().all(|c| c.is_ascii_alphabetic())
    {
        let family = title_case_ascii(parts[2]);
        let suffix = format_claude_suffix(&parts[3..]);
        return format!("Claude {} {}.{}{}{}", family, parts[0], parts[1], suffix, ctx);
    }

    // e.g. claude-3-opus, claude-3-opus-20240229, claude-3-haiku-20240307
    if parts.len() >= 2
        && is_short_ver_part(parts[0])
        && parts[1].chars().all(|c| c.is_ascii_alphabetic())
    {
        let family = title_case_ascii(parts[1]);
        let suffix = format_claude_suffix(&parts[2..]);
        return format!("Claude {} {}{}{}", family, parts[0], suffix, ctx);
    }

    trimmed.to_string()
}

fn default_claude_fallback_models() -> Vec<AiModelOption> {
    [
        CLAUDE_FALLBACK_MODEL,
        "claude-opus-4-6",
        "claude-haiku-4-5",
    ]
    .into_iter()
    .map(|id| AiModelOption {
        id: id.to_string(),
        label: friendly_claude_model_label(id),
    })
    .collect()
}

pub fn discover_claude_models_from_settings_path(path: &Path) -> Vec<AiModelOption> {
    let Ok(raw) = fs::read_to_string(path) else {
        return default_claude_fallback_models();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return default_claude_fallback_models();
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let env_obj = val.get("env").and_then(Value::as_object);

    for &key in ALLOWED_CLAUDE_MODEL_KEYS {
        if !is_safe_model_key(key) {
            continue;
        }
        let candidate = val
            .get(key)
            .and_then(Value::as_str)
            .or_else(|| env_obj.and_then(|e| e.get(key)).and_then(Value::as_str));

        if let Some(model_id) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
            if seen.insert(model_id.to_string()) {
                out.push(AiModelOption {
                    id: model_id.to_string(),
                    label: friendly_claude_model_label(model_id),
                });
            }
        }
    }

    if out.is_empty() {
        default_claude_fallback_models()
    } else {
        out
    }
}

pub fn discover_claude_models_from_settings() -> Vec<AiModelOption> {
    let Some(home) = home_dir() else {
        return default_claude_fallback_models();
    };
    discover_claude_models_from_settings_path(&home.join(".claude").join("settings.json"))
}

fn collect_jsonl_files_recursive(dir: &Path, out: &mut Vec<(SystemTime, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            collect_jsonl_files_recursive(&path, out);
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"))
        {
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            out.push((mtime, path));
        }
    }
}

fn parse_unix_timestamp(val: &Value) -> Option<DateTime<Utc>> {
    if let Some(secs) = val.as_i64() {
        let actual_secs = if secs > 1_000_000_000_000 {
            secs / 1000
        } else {
            secs
        };
        return Utc.timestamp_opt(actual_secs, 0).single();
    }
    if let Some(secs_f) = val.as_f64() {
        let secs = secs_f as i64;
        let actual_secs = if secs > 1_000_000_000_000 {
            secs / 1000
        } else {
            secs
        };
        return Utc.timestamp_opt(actual_secs, 0).single();
    }
    if let Some(s) = val.as_str() {
        if let Ok(dt) = DateTime::parse_from_rfc3339(s.trim()) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

fn build_codex_window(
    window_obj: &Value,
    default_label: &str,
    now: DateTime<Utc>,
) -> Option<AiQuotaWindow> {
    let obj = window_obj.as_object()?;
    let window_minutes = obj.get("window_minutes").and_then(Value::as_u64);
    let label = match window_minutes {
        Some(m) if m >= 1440 => "Weekly limit".to_string(),
        Some(300) => "5h limit".to_string(),
        Some(m) if m % 60 == 0 && m >= 60 => format!("{}h limit", m / 60),
        Some(m) => format!("{}m limit", m),
        None => default_label.to_string(),
    };

    let resets_dt = obj.get("resets_at").and_then(parse_unix_timestamp);
    let resets_at = resets_dt.map(|dt| dt.to_rfc3339());

    let (used_percent, remaining_percent, reset_text) = match resets_dt {
        Some(dt) if dt <= now => (Some(0.0), Some(100.0), Some("Reset ready".to_string())),
        other_dt => {
            let used = obj.get("used_percent").and_then(Value::as_f64);
            let rem = used.map(|u| (100.0 - u).clamp(0.0, 100.0));
            let text = other_dt.map(|dt| format_reset_countdown(dt, now));
            (used, rem, text)
        }
    };

    Some(AiQuotaWindow {
        label,
        remaining_percent,
        used_percent,
        resets_at,
        reset_text,
        window_minutes,
        remaining_count: None,
        limit_count: None,
    })
}

pub fn parse_codex_session_quota_from_lines<'a, I>(
    lines: I,
    now: DateTime<Utc>,
) -> Option<AiProviderQuotaCard>
where
    I: IntoIterator<Item = &'a str>,
{
    let collected: Vec<&'a str> = lines.into_iter().collect();
    for line in collected.into_iter().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        let payload = val.get("payload").unwrap_or(&val);
        let event_type = payload
            .get("type")
            .and_then(Value::as_str)
            .or_else(|| val.get("type").and_then(Value::as_str));
        if event_type != Some("token_count") {
            continue;
        }

        let Some(rate_limits) = payload
            .get("rate_limits")
            .or_else(|| val.get("rate_limits"))
        else {
            continue;
        };

        let plan_type = rate_limits
            .get("plan_type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut windows = Vec::new();
        if let Some(secondary) = rate_limits.get("secondary").filter(|v| !v.is_null()) {
            if let Some(w) = build_codex_window(secondary, "Weekly limit", now) {
                windows.push(w);
            }
        }
        if let Some(primary) = rate_limits.get("primary").filter(|v| !v.is_null()) {
            if let Some(w) = build_codex_window(primary, "5h limit", now) {
                windows.push(w);
            }
        }

        // Ensure Weekly limit appears first and 5h limit second even if window_minutes differed.
        windows.sort_by_key(|w| {
            if w.label == "Weekly limit" {
                0u8
            } else if w.label == "5h limit" {
                1u8
            } else {
                2u8
            }
        });

        let measured_tokens_total = payload
            .get("info")
            .or_else(|| val.get("info"))
            .and_then(|i| i.get("total_token_usage"))
            .and_then(|u| u.get("total_tokens"))
            .and_then(Value::as_u64);

        return Some(AiProviderQuotaCard {
            provider_id: "cli_codex".to_string(),
            provider_name: "OpenAI Codex CLI".to_string(),
            group_label: "Codex CLI".to_string(),
            plan_type,
            source: "codex_session_jsonl".to_string(),
            status: "ok".to_string(),
            windows,
            measured_tokens_total,
            measured_tokens_5h: None,
            measured_tokens_7d: None,
            measured_requests_7d: None,
            note: None,
            updated_at: now.to_rfc3339(),
        });
    }

    None
}

pub fn read_codex_live_quota_snapshot() -> Option<AiProviderQuotaCard> {
    let home = home_dir()?;
    let sessions_dir = home.join(".codex").join("sessions");
    if !sessions_dir.is_dir() {
        return None;
    }

    let mut files = Vec::new();
    collect_jsonl_files_recursive(&sessions_dir, &mut files);
    if files.is_empty() {
        return None;
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.0));

    let now = Utc::now();
    for (_, path) in files.into_iter().take(15) {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(card) = parse_codex_session_quota_from_lines(raw.lines(), now) {
            return Some(card);
        }
    }
    None
}

fn extract_claude_usage_tokens(usage_obj: &Value) -> Option<u64> {
    let obj = usage_obj.as_object()?;
    let input = obj.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
    let output = obj.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
    let cache_create = obj
        .get("cache_creation_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cache_read = obj
        .get("cache_read_input_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let sum = input
        .saturating_add(output)
        .saturating_add(cache_create)
        .saturating_add(cache_read);
    if sum > 0
        || obj.contains_key("input_tokens")
        || obj.contains_key("output_tokens")
    {
        Some(sum)
    } else {
        None
    }
}

fn accumulate_claude_jsonl(
    contents: &str,
    now: DateTime<Utc>,
    tokens_5h: &mut u64,
    tokens_7d: &mut u64,
    requests_7d: &mut u64,
    tokens_total: &mut u64,
    saw_any_usage: &mut bool,
) {
    let cutoff_5h = now - Duration::hours(5);
    let cutoff_7d = now - Duration::days(7);

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        let usage_val = val
            .get("message")
            .and_then(|m| m.get("usage"))
            .or_else(|| val.get("usage"));
        let Some(tokens) = usage_val.and_then(extract_claude_usage_tokens) else {
            continue;
        };

        *saw_any_usage = true;
        *tokens_total = tokens_total.saturating_add(tokens);

        if let Some(ts) = val.get("timestamp").and_then(parse_unix_timestamp) {
            if ts >= cutoff_7d && ts <= now + Duration::minutes(5) {
                *tokens_7d = tokens_7d.saturating_add(tokens);
                *requests_7d = requests_7d.saturating_add(1);
            }
            if ts >= cutoff_5h && ts <= now + Duration::minutes(5) {
                *tokens_5h = tokens_5h.saturating_add(tokens);
            }
        }
    }
}

pub fn parse_claude_jsonl_usage_from_str(
    contents: &str,
    now: DateTime<Utc>,
) -> Option<AiProviderQuotaCard> {
    let mut tokens_5h = 0u64;
    let mut tokens_7d = 0u64;
    let mut requests_7d = 0u64;
    let mut tokens_total = 0u64;
    let mut saw_any_usage = false;

    accumulate_claude_jsonl(
        contents,
        now,
        &mut tokens_5h,
        &mut tokens_7d,
        &mut requests_7d,
        &mut tokens_total,
        &mut saw_any_usage,
    );

    if !saw_any_usage {
        return None;
    }

    Some(AiProviderQuotaCard {
        provider_id: "cli_claude".to_string(),
        provider_name: "Claude Code CLI".to_string(),
        group_label: "Claude Code".to_string(),
        plan_type: None,
        source: "claude_local_jsonl".to_string(),
        status: "ok".to_string(),
        windows: Vec::new(),
        measured_tokens_total: Some(tokens_total),
        measured_tokens_5h: Some(tokens_5h),
        measured_tokens_7d: Some(tokens_7d),
        measured_requests_7d: Some(requests_7d),
        note: Some(
            "Local measured usage from Claude Code session logs (remaining % not exposed locally)."
                .to_string(),
        ),
        updated_at: now.to_rfc3339(),
    })
}

pub fn read_claude_local_usage_snapshot() -> Option<AiProviderQuotaCard> {
    let home = home_dir()?;
    let projects_dir = home.join(".claude").join("projects");
    if !projects_dir.is_dir() {
        return None;
    }

    let mut files = Vec::new();
    collect_jsonl_files_recursive(&projects_dir, &mut files);
    if files.is_empty() {
        return None;
    }

    let cutoff_sys = SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(7 * 24 * 3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    files.retain(|(mtime, _)| *mtime >= cutoff_sys);
    if files.is_empty() {
        return None;
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.0));

    let now = Utc::now();
    let mut tokens_5h = 0u64;
    let mut tokens_7d = 0u64;
    let mut requests_7d = 0u64;
    let mut tokens_total = 0u64;
    let mut saw_any_usage = false;

    for (_, path) in files.into_iter().take(25) {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        accumulate_claude_jsonl(
            &raw,
            now,
            &mut tokens_5h,
            &mut tokens_7d,
            &mut requests_7d,
            &mut tokens_total,
            &mut saw_any_usage,
        );
    }

    if !saw_any_usage {
        return None;
    }

    Some(AiProviderQuotaCard {
        provider_id: "cli_claude".to_string(),
        provider_name: "Claude Code CLI".to_string(),
        group_label: "Claude Code".to_string(),
        plan_type: None,
        source: "claude_local_jsonl".to_string(),
        status: "ok".to_string(),
        windows: Vec::new(),
        measured_tokens_total: Some(tokens_total),
        measured_tokens_5h: Some(tokens_5h),
        measured_tokens_7d: Some(tokens_7d),
        measured_requests_7d: Some(requests_7d),
        note: Some(
            "Local measured usage from Claude Code session logs (remaining % not exposed locally)."
                .to_string(),
        ),
        updated_at: now.to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::friendly_claude_model_label;

    #[test]
    fn formats_known_future_and_custom_claude_model_labels() {
        assert_eq!(
            friendly_claude_model_label("claude-opus-5-5"),
            "Claude Opus 5.5"
        );
        assert_eq!(
            friendly_claude_model_label("claude-sonnet-5-5"),
            "Claude Sonnet 5.5"
        );
        assert_eq!(
            friendly_claude_model_label("claude-opus-4-6"),
            "Claude Opus 4.6"
        );
        assert_eq!(
            friendly_claude_model_label("claude-haiku-4-5"),
            "Claude Haiku 4.5"
        );
        assert_eq!(
            friendly_claude_model_label("claude-sonnet-5"),
            "Claude Sonnet 5"
        );
        assert_eq!(
            friendly_claude_model_label("claude-opus-4-5-20251101"),
            "Claude Opus 4.5 (20251101)"
        );
        assert_eq!(
            friendly_claude_model_label("claude-opus-4-5-latest"),
            "Claude Opus 4.5 Latest"
        );
        assert_eq!(
            friendly_claude_model_label("claude-3-opus"),
            "Claude Opus 3"
        );
        assert_eq!(
            friendly_claude_model_label("claude-3-opus-20240229"),
            "Claude Opus 3 (20240229)"
        );
        assert_eq!(
            friendly_claude_model_label("claude-3-haiku-20240307"),
            "Claude Haiku 3 (20240307)"
        );
        assert_eq!(
            friendly_claude_model_label("claude-3-5-sonnet-20241022"),
            "Claude Sonnet 3.5 (20241022)"
        );
        assert_eq!(
            friendly_claude_model_label("claude-sonnet-4-5[1m]"),
            "Claude Sonnet 4.5 (1M)"
        );
        assert_eq!(
            friendly_claude_model_label("claude-opus-4-6[1m]"),
            "Claude Opus 4.6 (1M)"
        );
        assert_eq!(friendly_claude_model_label("opus"), "Claude Opus");
        assert_eq!(friendly_claude_model_label("sonnet"), "Claude Sonnet");
        assert_eq!(friendly_claude_model_label("haiku"), "Claude Haiku");
        assert_eq!(
            friendly_claude_model_label("sonnet[1m]"),
            "Claude Sonnet (1M)"
        );
        // Non-ASCII model IDs must never panic on UTF-8 boundaries
        assert_eq!(friendly_claude_model_label("éééééééé"), "éééééééé");
        assert_eq!(friendly_claude_model_label("日本語モデル-claude"), "日本語モデル-claude");
        assert_eq!(friendly_claude_model_label("claude-🚀-v1"), "claude-🚀-v1");
        assert_eq!(
            friendly_claude_model_label("  custom-provider/my-model-v1  "),
            "custom-provider/my-model-v1"
        );
        assert_eq!(friendly_claude_model_label("gpt-6.2-astra"), "gpt-6.2-astra");
    }
}
