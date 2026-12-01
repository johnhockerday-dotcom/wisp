use crate::bots::atomic_write;
use browser_core::types::{
    AiConnectionStatus, AiModelUsageRecord, AiProviderConfig, AiProviderQuotaCard, AiProviderType,
    AiUsage, AiUsageDailyBucket, AiUsageSourceCounts, AiUsageSummary,
};
use browser_platform::{read_claude_local_usage_snapshot, read_codex_live_quota_snapshot};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

const DAILY_WINDOW_DAYS: i64 = 14;

#[derive(Debug, Clone)]
pub struct RecordAiUsageInput {
    pub provider_id: String,
    pub provider_name: String,
    pub provider_type: AiProviderType,
    pub auth_mode: String,
    pub model: String,
    pub usage_source: String,
    pub success: bool,
    pub prompt_chars: usize,
    pub completion_chars: usize,
    pub usage: Option<AiUsage>,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AiUsageStoreFile {
    version: u32,
    models: Vec<AiModelUsageRecord>,
    updated_at: String,
}

pub struct AiUsageTracker {
    store_path: PathBuf,
    models: RwLock<HashMap<String, AiModelUsageRecord>>,
    rate_limit_snapshots: RwLock<HashMap<String, AiProviderQuotaCard>>,
    updated_at: RwLock<String>,
    enabled: AtomicBool,
}

impl AiUsageTracker {
    pub fn new(data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let store_path = data_dir.join("ai-usage.json");
        let (models, updated_at) = Self::load(&store_path);
        if !store_path.exists() {
            let _ = Self::persist(&store_path, &models, &updated_at);
        }
        Self {
            store_path,
            models: RwLock::new(models),
            rate_limit_snapshots: RwLock::new(HashMap::new()),
            updated_at: RwLock::new(updated_at),
            enabled: AtomicBool::new(true),
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn record_rate_limit_snapshot(&self, card: AiProviderQuotaCard) {
        if !self.is_enabled() {
            return;
        }
        let mut guard = self.rate_limit_snapshots.write().unwrap();
        guard.insert(card.provider_id.clone(), card);
    }

    fn load(path: &Path) -> (HashMap<String, AiModelUsageRecord>, String) {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<AiUsageStoreFile>(&raw) {
                let map = parsed
                    .models
                    .into_iter()
                    .map(|m| (m.key.clone(), m))
                    .collect();
                let ts = if parsed.updated_at.trim().is_empty() {
                    Utc::now().to_rfc3339()
                } else {
                    parsed.updated_at
                };
                return (map, ts);
            }
        }
        (HashMap::new(), Utc::now().to_rfc3339())
    }

    fn persist(
        path: &Path,
        models: &HashMap<String, AiModelUsageRecord>,
        updated_at: &str,
    ) -> Result<(), String> {
        let mut list: Vec<AiModelUsageRecord> = models.values().cloned().collect();
        list.sort_by(|a, b| b.total_tokens.cmp(&a.total_tokens).then(a.key.cmp(&b.key)));
        let payload = AiUsageStoreFile {
            version: 1,
            models: list,
            updated_at: updated_at.to_string(),
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        atomic_write(path, &json)
    }

    pub fn record_call(&self, input: RecordAiUsageInput) {
        if !self.is_enabled() {
            return;
        }
        let now = Utc::now();
        let now_rfc = now.to_rfc3339();
        let today = now.format("%Y-%m-%d").to_string();
        let cutoff = (now - Duration::days(DAILY_WINDOW_DAYS - 1))
            .format("%Y-%m-%d")
            .to_string();

        let model_name = if input.model.trim().is_empty() {
            "default".to_string()
        } else {
            input.model.trim().to_string()
        };
        let key = format!("{}:{}", input.provider_id, model_name);

        let (prompt_tokens, completion_tokens, total_tokens, estimated_this_call) =
            resolve_token_counts(input.prompt_chars, input.completion_chars, input.usage.as_ref());

        let call_cost = if input.provider_id == "local_demo" || input.auth_mode == "local_demo" {
            0.0
        } else {
            estimate_cost_usd(
                input.provider_type,
                &model_name,
                prompt_tokens,
                completion_tokens,
            )
        };

        let mut models_guard = self.models.write().unwrap();
        let entry = models_guard
            .entry(key.clone())
            .or_insert_with(|| AiModelUsageRecord {
                key: key.clone(),
                provider_id: input.provider_id.clone(),
                provider_name: input.provider_name.clone(),
                provider_type: input.provider_type,
                auth_mode: input.auth_mode.clone(),
                model: model_name.clone(),
                requests_count: 0,
                success_count: 0,
                error_count: 0,
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                estimated_tokens_only: true,
                total_latency_ms: 0,
                avg_latency_ms: 0,
                estimated_cost_usd: 0.0,
                sources: AiUsageSourceCounts::default(),
                daily: Vec::new(),
                last_used_at: now_rfc.clone(),
            });

        entry.provider_name = input.provider_name;
        entry.provider_type = input.provider_type;
        entry.auth_mode = input.auth_mode;
        entry.requests_count += 1;
        if input.success {
            entry.success_count += 1;
        } else {
            entry.error_count += 1;
        }

        if entry.requests_count == 1 {
            entry.estimated_tokens_only = estimated_this_call;
        } else if !estimated_this_call {
            entry.estimated_tokens_only = false;
        }

        entry.prompt_tokens += prompt_tokens;
        entry.completion_tokens += completion_tokens;
        entry.total_tokens += total_tokens;
        entry.total_latency_ms += input.latency_ms;
        entry.avg_latency_ms = entry.total_latency_ms / entry.requests_count.max(1);
        entry.estimated_cost_usd =
            ((entry.estimated_cost_usd + call_cost) * 1_000_000.0).round() / 1_000_000.0;
        entry.last_used_at = now_rfc.clone();

        match input.usage_source.trim().to_ascii_lowercase().as_str() {
            "bots" => entry.sources.bots += 1,
            "swarms" => entry.sources.swarms += 1,
            _ => entry.sources.sidebar += 1,
        }

        if let Some(bucket) = entry.daily.iter_mut().find(|b| b.date == today) {
            bucket.requests += 1;
            bucket.total_tokens += total_tokens;
        } else {
            entry.daily.push(AiUsageDailyBucket {
                date: today,
                requests: 1,
                total_tokens,
            });
        }
        entry.daily.retain(|b| b.date >= cutoff);
        entry.daily.sort_by(|a, b| a.date.cmp(&b.date));

        *self.updated_at.write().unwrap() = now_rfc.clone();
        let _ = Self::persist(&self.store_path, &models_guard, &now_rfc);
    }

    pub fn summary(&self) -> AiUsageSummary {
        self.summary_with_live_quotas(&[])
    }

    pub fn summary_with_live_quotas(&self, providers: &[AiProviderConfig]) -> AiUsageSummary {
        let models_guard = self.models.read().unwrap();
        let updated_at = self.updated_at.read().unwrap().clone();
        let now = Utc::now();
        let cutoff = (now - Duration::days(DAILY_WINDOW_DAYS - 1))
            .format("%Y-%m-%d")
            .to_string();

        let mut models: Vec<AiModelUsageRecord> = models_guard.values().cloned().collect();
        models.sort_by(|a, b| {
            b.total_tokens
                .cmp(&a.total_tokens)
                .then(b.requests_count.cmp(&a.requests_count))
                .then(a.key.cmp(&b.key))
        });

        let mut total_requests = 0u64;
        let mut total_tokens = 0u64;
        let mut total_latency_ms = 0u64;
        let mut total_cost = 0.0f64;
        let mut daily_map: BTreeMap<String, AiUsageDailyBucket> = BTreeMap::new();
        let mut tracked_by_provider: HashMap<&str, (u64, u64)> = HashMap::new();

        for m in &models {
            total_requests += m.requests_count;
            total_tokens += m.total_tokens;
            total_latency_ms += m.total_latency_ms;
            total_cost += m.estimated_cost_usd;

            let entry = tracked_by_provider
                .entry(m.provider_id.as_str())
                .or_insert((0, 0));
            entry.0 += m.requests_count;
            entry.1 += m.total_tokens;

            for b in &m.daily {
                if b.date >= cutoff {
                    let agg = daily_map.entry(b.date.clone()).or_insert(AiUsageDailyBucket {
                        date: b.date.clone(),
                        requests: 0,
                        total_tokens: 0,
                    });
                    agg.requests += b.requests;
                    agg.total_tokens += b.total_tokens;
                }
            }
        }

        let avg_latency_ms = if total_requests > 0 {
            total_latency_ms / total_requests
        } else {
            0
        };

        let provider_quotas =
            self.build_provider_quotas(providers, &tracked_by_provider, &now.to_rfc3339());

        AiUsageSummary {
            total_requests,
            total_tokens,
            total_estimated_cost_usd: (total_cost * 1_000_000.0).round() / 1_000_000.0,
            avg_latency_ms,
            models,
            daily: daily_map.into_values().collect(),
            provider_quotas,
            updated_at,
        }
    }

    fn status_str_from_provider(cfg: &AiProviderConfig) -> &'static str {
        match cfg.connection_status {
            Some(AiConnectionStatus::Connected) => "connected",
            Some(AiConnectionStatus::Error) => "error",
            Some(AiConnectionStatus::NeedsSetup) => "needs_setup",
            Some(AiConnectionStatus::Offline) => "offline",
            Some(AiConnectionStatus::Ready) | None => "ready",
        }
    }

    fn build_provider_quotas(
        &self,
        providers: &[AiProviderConfig],
        tracked_by_provider: &HashMap<&str, (u64, u64)>,
        now_rfc: &str,
    ) -> Vec<AiProviderQuotaCard> {
        let mut cards = Vec::new();
        let disable_live =
            std::env::var("AIBROWSER_DISABLE_LIVE_QUOTA").as_deref() == Ok("1");

        let by_id: HashMap<&str, &AiProviderConfig> =
            providers.iter().map(|p| (p.id.as_str(), p)).collect();

        // 1. Live Codex CLI quota card
        if !disable_live {
            if let Some(mut codex_card) = read_codex_live_quota_snapshot() {
                codex_card.provider_name = "OpenAI Codex CLI".to_string();
                codex_card.group_label = if codex_card
                    .plan_type
                    .as_deref()
                    .is_some_and(|p| p.eq_ignore_ascii_case("plus"))
                {
                    "ChatGPT Plus".to_string()
                } else {
                    "Codex Account".to_string()
                };
                if let Some(cfg) = by_id.get("cli_codex") {
                    codex_card.status = Self::status_str_from_provider(cfg).to_string();
                }
                if let Some(&(reqs, toks)) = tracked_by_provider.get("cli_codex") {
                    let _ = reqs;
                    if codex_card.measured_tokens_total.is_none() {
                        codex_card.measured_tokens_total = Some(toks);
                    }
                }
                cards.push(codex_card);
            } else if let Some(cfg) = by_id.get("cli_codex") {
                let status_str = Self::status_str_from_provider(cfg);
                if matches!(
                    cfg.connection_status,
                    Some(AiConnectionStatus::Connected | AiConnectionStatus::Error | AiConnectionStatus::NeedsSetup)
                ) || cfg.detected == Some(true)
                    || tracked_by_provider.contains_key("cli_codex")
                {
                    let (_reqs, toks) = tracked_by_provider
                        .get("cli_codex")
                        .copied()
                        .unwrap_or((0, 0));
                    cards.push(AiProviderQuotaCard {
                        provider_id: "cli_codex".to_string(),
                        provider_name: "OpenAI Codex CLI".to_string(),
                        group_label: "Codex Account".to_string(),
                        plan_type: None,
                        source: "desktop_cli".to_string(),
                        status: status_str.to_string(),
                        windows: Vec::new(),
                        measured_tokens_total: Some(toks),
                        measured_tokens_5h: None,
                        measured_tokens_7d: None,
                        measured_requests_7d: None,
                        note: Some(
                            "Run a Codex session to capture live 5h/Weekly ChatGPT quota windows."
                                .to_string(),
                        ),
                        updated_at: now_rfc.to_string(),
                    });
                }
            }
        }

        // 2. Antigravity CLI honest measured card (never fabricates quota %)
        if let Some(agy_cfg) = by_id.get("cli_antigravity") {
            let status_str = Self::status_str_from_provider(agy_cfg);
            let tracked = tracked_by_provider.get("cli_antigravity").copied();
            if agy_cfg.detected == Some(true)
                || matches!(
                    agy_cfg.connection_status,
                    Some(AiConnectionStatus::Connected | AiConnectionStatus::Ready | AiConnectionStatus::Error | AiConnectionStatus::NeedsSetup)
                )
                || tracked.is_some()
            {
                let (_reqs, toks) = tracked.unwrap_or((0, 0));
                let model_count = agy_cfg.available_models.len();
                let prefix = if status_str == "connected" {
                    format!("Connected · {} live models.", model_count)
                } else {
                    format!("{} · {} models.", status_str, model_count)
                };
                cards.push(AiProviderQuotaCard {
                    provider_id: "cli_antigravity".to_string(),
                    provider_name: "Antigravity CLI".to_string(),
                    group_label: "Live Models".to_string(),
                    plan_type: None,
                    source: "desktop_cli".to_string(),
                    status: status_str.to_string(),
                    windows: Vec::new(),
                    measured_tokens_total: Some(toks),
                    measured_tokens_5h: None,
                    measured_tokens_7d: None,
                    measured_requests_7d: None,
                    note: Some(format!(
                        "{} Individual subscription % quota bars are managed inside Antigravity IDE; Wisp tracks measured request/token usage below.",
                        prefix
                    )),
                    updated_at: now_rfc.to_string(),
                });
            }
        } else if let Some(&(_reqs, toks)) = tracked_by_provider.get("cli_antigravity") {
            cards.push(AiProviderQuotaCard {
                provider_id: "cli_antigravity".to_string(),
                provider_name: "Antigravity CLI".to_string(),
                group_label: "Live Models".to_string(),
                plan_type: None,
                source: "desktop_cli".to_string(),
                status: "ready".to_string(),
                windows: Vec::new(),
                measured_tokens_total: Some(toks),
                measured_tokens_5h: None,
                measured_tokens_7d: None,
                measured_requests_7d: None,
                note: Some(
                    "Individual subscription % quota bars are managed inside Antigravity IDE; Wisp tracks measured request/token usage below."
                        .to_string(),
                ),
                updated_at: now_rfc.to_string(),
            });
        }

        // 3. Claude Code local measured usage
        let live_claude = if !disable_live {
            read_claude_local_usage_snapshot()
        } else {
            None
        };
        if let Some(mut claude_card) = live_claude {
            claude_card.provider_name = "Claude Code CLI".to_string();
            claude_card.group_label = "Local Sessions".to_string();
            if let Some(cfg) = by_id.get("cli_claude") {
                claude_card.status = Self::status_str_from_provider(cfg).to_string();
            }
            cards.push(claude_card);
        } else if let Some(cfg) = by_id.get("cli_claude") {
            let tracked = tracked_by_provider.get("cli_claude").copied();
            if cfg.detected == Some(true)
                || matches!(
                    cfg.connection_status,
                    Some(AiConnectionStatus::Connected | AiConnectionStatus::Ready | AiConnectionStatus::Error | AiConnectionStatus::NeedsSetup)
                )
                || tracked.is_some()
            {
                let (_reqs, toks) = tracked.unwrap_or((0, 0));
                cards.push(AiProviderQuotaCard {
                    provider_id: "cli_claude".to_string(),
                    provider_name: "Claude Code CLI".to_string(),
                    group_label: "Local Sessions".to_string(),
                    plan_type: None,
                    source: "desktop_cli".to_string(),
                    status: Self::status_str_from_provider(cfg).to_string(),
                    windows: Vec::new(),
                    measured_tokens_total: Some(toks),
                    measured_tokens_5h: None,
                    measured_tokens_7d: None,
                    measured_requests_7d: None,
                    note: Some(
                        "Verified on first Claude chat; tracks local token usage."
                            .to_string(),
                    ),
                    updated_at: now_rfc.to_string(),
                });
            }
        }

        // 4. Captured live HTTP API rate-limit header cards (OpenAI / Anthropic)
        let mut api_cards: Vec<AiProviderQuotaCard> = self
            .rate_limit_snapshots
            .read()
            .unwrap()
            .values()
            .cloned()
            .map(|mut card| {
                if let Some(cfg) = by_id.get(card.provider_id.as_str()) {
                    card.status = Self::status_str_from_provider(cfg).to_string();
                }
                card
            })
            .collect();
        api_cards.sort_by(|a, b| a.provider_id.cmp(&b.provider_id));
        cards.extend(api_cards);

        cards
    }

    pub fn reset(&self) -> Result<AiUsageSummary, String> {
        let now_rfc = Utc::now().to_rfc3339();
        let mut models_guard = self.models.write().unwrap();
        models_guard.clear();
        self.rate_limit_snapshots.write().unwrap().clear();
        *self.updated_at.write().unwrap() = now_rfc.clone();
        Self::persist(&self.store_path, &models_guard, &now_rfc)?;
        Ok(AiUsageSummary {
            total_requests: 0,
            total_tokens: 0,
            total_estimated_cost_usd: 0.0,
            avg_latency_ms: 0,
            models: Vec::new(),
            daily: Vec::new(),
            provider_quotas: Vec::new(),
            updated_at: now_rfc,
        })
    }
}

fn estimate_tokens_from_chars(chars: usize) -> u64 {
    if chars == 0 {
        0
    } else {
        (chars / 4).max(1) as u64
    }
}

fn resolve_token_counts(
    prompt_chars: usize,
    completion_chars: usize,
    usage: Option<&AiUsage>,
) -> (u64, u64, u64, bool) {
    if let Some(u) = usage {
        if u.prompt_tokens.is_some() || u.completion_tokens.is_some() || u.total_tokens.is_some() {
            let pt = u
                .prompt_tokens
                .map(u64::from)
                .unwrap_or_else(|| estimate_tokens_from_chars(prompt_chars));
            let ct = u
                .completion_tokens
                .map(u64::from)
                .unwrap_or_else(|| estimate_tokens_from_chars(completion_chars));
            let tt = u.total_tokens.map(u64::from).unwrap_or(pt + ct);
            return (pt, ct, tt, false);
        }
    }

    let pt = estimate_tokens_from_chars(prompt_chars);
    let ct = estimate_tokens_from_chars(completion_chars);
    (pt, ct, pt + ct, true)
}

fn estimate_cost_usd(
    provider_type: AiProviderType,
    model: &str,
    prompt_tokens: u64,
    completion_tokens: u64,
) -> f64 {
    let m = model.to_ascii_lowercase();
    let (in_per_1m, out_per_1m) = match provider_type {
        AiProviderType::Openai => {
            if m.contains("mini") || m.contains("nano") {
                (0.15, 0.60)
            } else {
                (2.50, 10.00)
            }
        }
        AiProviderType::Anthropic => {
            if m.contains("haiku") {
                (0.80, 4.00)
            } else if m.contains("opus") {
                (15.00, 75.00)
            } else {
                (3.00, 15.00)
            }
        }
        AiProviderType::Gemini => (0.35, 1.05),
        AiProviderType::Custom => (1.00, 3.00),
        AiProviderType::LocalOpenaiCompat
        | AiProviderType::LocalOllama
        | AiProviderType::CliClaude
        | AiProviderType::CliCodex
        | AiProviderType::CliAntigravity
        | AiProviderType::CliGemini
        | AiProviderType::CliCustom
        | AiProviderType::SubscriptionClaude
        | AiProviderType::SubscriptionChatgpt
        | AiProviderType::SubscriptionGemini
        | AiProviderType::SubscriptionCustom => (0.0, 0.0),
    };

    ((prompt_tokens as f64 / 1_000_000.0) * in_per_1m)
        + ((completion_tokens as f64 / 1_000_000.0) * out_per_1m)
}
