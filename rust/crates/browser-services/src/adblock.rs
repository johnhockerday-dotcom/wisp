use crate::telemetry::TelemetryStore;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::Engine;
use browser_core::protocol::AdblockConfigureRequest;
use browser_core::types::AdblockStatus;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use url::Url;

const DEFAULT_LIST_TEXT: &str = include_str!("../../../../assets/filters/default-lists.txt");
const DEFAULT_LIST_NAME: &str = "bundled:default-lists.txt";
pub const EASYLIST_URL: &str = "https://easylist.to/easylist/easylist.txt";
pub const EASYPRIVACY_URL: &str = "https://easylist.to/easylist/easyprivacy.txt";
const UPDATE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileAdblockConfig {
    enabled: bool,
    allowlisted_hosts: Vec<String>,
}

impl Default for ProfileAdblockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allowlisted_hosts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdblockStoreData {
    profiles: HashMap<String, ProfileAdblockConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EngineCacheMetadata {
    hash: String,
    filter_lists: Vec<String>,
    rules_count: usize,
    updated_at: String,
    is_remote_update: bool,
}

struct EngineRuntimeState {
    engine_ready: bool,
    filter_lists: Vec<String>,
    rules_count: usize,
}

pub struct AdblockManager {
    store_path: PathBuf,
    cache_dir: PathBuf,
    cache_dat_path: PathBuf,
    cache_meta_path: PathBuf,
    telemetry: Arc<TelemetryStore>,
    engine: Arc<RwLock<Engine>>,
    runtime: RwLock<EngineRuntimeState>,
    store: RwLock<AdblockStoreData>,
    blocked_requests: RwLock<HashMap<String, u64>>,
    cosmetic_injections: RwLock<HashMap<String, u64>>,
}

impl AdblockManager {
    pub fn new(data_dir: PathBuf, cache_dir: PathBuf, telemetry: Arc<TelemetryStore>) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let _ = fs::create_dir_all(&cache_dir);
        let store_path = data_dir.join("adblock.json");
        let cache_dat_path = cache_dir.join("engine.dat");
        let cache_meta_path = cache_dir.join("engine-meta.json");
        let store = Self::load_store(&store_path);

        Self {
            store_path,
            cache_dir,
            cache_dat_path,
            cache_meta_path,
            telemetry,
            engine: Arc::new(RwLock::new(Engine::default())),
            runtime: RwLock::new(EngineRuntimeState {
                engine_ready: false,
                filter_lists: Vec::new(),
                rules_count: 0,
            }),
            store: RwLock::new(store),
            blocked_requests: RwLock::new(HashMap::new()),
            cosmetic_injections: RwLock::new(HashMap::new()),
        }
    }

    fn load_store(path: &Path) -> AdblockStoreData {
        if !path.exists() {
            return AdblockStoreData::default();
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return AdblockStoreData::default();
        };
        let Ok(parsed) = serde_json::from_str::<AdblockStoreData>(&raw) else {
            return AdblockStoreData::default();
        };
        let mut profiles = HashMap::new();
        for (pid, cfg) in parsed.profiles {
            let mut hosts = Vec::new();
            for h in cfg.allowlisted_hosts {
                let norm = normalize_host(&h);
                if !norm.is_empty() && !hosts.contains(&norm) {
                    hosts.push(norm);
                }
            }
            profiles.insert(
                pid,
                ProfileAdblockConfig {
                    enabled: cfg.enabled,
                    allowlisted_hosts: hosts,
                },
            );
        }
        AdblockStoreData { profiles }
    }

    fn persist_store(&self, data: &AdblockStoreData) -> Result<(), String> {
        if let Some(dir) = self.store_path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let serialized = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;
        let tmp_name = format!(
            "adblock.json.{}.{}.tmp",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = self
            .store_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        fs::write(&tmp_path, &serialized).map_err(|e| e.to_string())?;
        if fs::rename(&tmp_path, &self.store_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            fs::write(&self.store_path, &serialized).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn read_bundled_or_disk_default(&self) -> String {
        let disk_candidate = Path::new("assets/filters/default-lists.txt");
        if disk_candidate.is_file() {
            if let Ok(text) = fs::read_to_string(disk_candidate) {
                if !text.trim().is_empty() {
                    return text;
                }
            }
        }
        DEFAULT_LIST_TEXT.to_string()
    }

    fn count_rules(list_text: &str) -> usize {
        list_text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('['))
            .count()
    }

    fn build_engine_from_lists(chunks: &[&str]) -> Engine {
        let mut filter_set = FilterSet::new(false);
        for chunk in chunks {
            filter_set.add_filter_list((*chunk).to_string(), ParseOptions::default());
        }
        Engine::new_with_filter_set(filter_set)
    }

    fn save_cache(
        &self,
        engine: &Engine,
        hash: &str,
        filter_lists: &[String],
        rules_count: usize,
        is_remote_update: bool,
    ) {
        let _ = fs::create_dir_all(&self.cache_dir);
        let serialized = engine.serialize();
        let dat_tmp = self.cache_dir.join(format!("engine.{}.dat.tmp", std::process::id()));
        if fs::write(&dat_tmp, &serialized).is_ok() {
            if fs::rename(&dat_tmp, &self.cache_dat_path).is_err() {
                let _ = fs::remove_file(&dat_tmp);
                let _ = fs::write(&self.cache_dat_path, &serialized);
            }
        }
        let meta = EngineCacheMetadata {
            hash: hash.to_string(),
            filter_lists: filter_lists.to_vec(),
            rules_count,
            updated_at: Utc::now().to_rfc3339(),
            is_remote_update,
        };
        if let Ok(meta_json) = serde_json::to_string_pretty(&meta) {
            let meta_tmp = self
                .cache_dir
                .join(format!("engine-meta.{}.json.tmp", std::process::id()));
            if fs::write(&meta_tmp, &meta_json).is_ok() {
                if fs::rename(&meta_tmp, &self.cache_meta_path).is_err() {
                    let _ = fs::remove_file(&meta_tmp);
                    let _ = fs::write(&self.cache_meta_path, &meta_json);
                }
            }
        }
    }

    pub async fn init(&self) -> Result<(), String> {
        let bundled_text = self.read_bundled_or_disk_default();
        let bundled_hash = sha256_hex(&bundled_text);

        if self.cache_dat_path.is_file() && self.cache_meta_path.is_file() {
            if let (Ok(meta_raw), Ok(dat_bytes)) = (
                fs::read_to_string(&self.cache_meta_path),
                fs::read(&self.cache_dat_path),
            ) {
                if let Ok(meta) = serde_json::from_str::<EngineCacheMetadata>(&meta_raw) {
                    if meta.hash == bundled_hash || meta.is_remote_update {
                        let mut deserialized = Engine::default();
                        if deserialized.deserialize(&dat_bytes).is_ok() {
                            *self.engine.write().unwrap() = deserialized;
                            let mut rt = self.runtime.write().unwrap();
                            rt.engine_ready = true;
                            rt.filter_lists = if meta.filter_lists.is_empty() {
                                vec![DEFAULT_LIST_NAME.to_string()]
                            } else {
                                meta.filter_lists
                            };
                            rt.rules_count = meta.rules_count;
                            return Ok(());
                        }
                    }
                }
            }
        }

        let rules_count = Self::count_rules(&bundled_text);
        let engine = tokio::task::spawn_blocking({
            let text = bundled_text.clone();
            move || Self::build_engine_from_lists(&[&text])
        })
        .await
        .map_err(|e| format!("Failed to compile adblock filters: {}", e))?;

        let filter_lists = vec![DEFAULT_LIST_NAME.to_string()];
        self.save_cache(&engine, &bundled_hash, &filter_lists, rules_count, false);

        *self.engine.write().unwrap() = engine;
        let mut rt = self.runtime.write().unwrap();
        rt.engine_ready = true;
        rt.filter_lists = filter_lists;
        rt.rules_count = rules_count;
        Ok(())
    }

    fn get_profile_config(&self, profile_id: &str) -> ProfileAdblockConfig {
        self.store
            .read()
            .unwrap()
            .profiles
            .get(profile_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn remove_profile(&self, profile_id: &str) {
        let removed = {
            let mut guard = self.store.write().unwrap();
            let had = guard.profiles.remove(profile_id).is_some();
            if had {
                let _ = self.persist_store(&guard);
            }
            had
        };
        let _ = removed;
        self.blocked_requests.write().unwrap().remove(profile_id);
        self.cosmetic_injections.write().unwrap().remove(profile_id);
    }

    pub fn is_enabled(&self, profile_id: &str) -> bool {
        let guard = self.store.read().unwrap();
        guard
            .profiles
            .get(profile_id)
            .map(|p| p.enabled)
            .unwrap_or(true)
    }

    pub fn get_status(&self, profile_id: &str) -> AdblockStatus {
        let entry = self.get_profile_config(profile_id);
        let rt = self.runtime.read().unwrap();
        let telemetry_blocked = self.telemetry.snapshot(profile_id).requests_blocked_by_adblock;
        let local_blocked = self
            .blocked_requests
            .read()
            .unwrap()
            .get(profile_id)
            .copied()
            .unwrap_or(0);
        let cosmetic = self
            .cosmetic_injections
            .read()
            .unwrap()
            .get(profile_id)
            .copied()
            .unwrap_or(0);

        AdblockStatus {
            enabled: entry.enabled,
            engine_ready: rt.engine_ready,
            filter_lists: rt.filter_lists.clone(),
            rules_count: rt.rules_count,
            blocked_requests: telemetry_blocked.max(local_blocked),
            cosmetic_injections: cosmetic,
            allowlisted_hosts: entry.allowlisted_hosts,
        }
    }

    pub fn configure(
        &self,
        profile_id: &str,
        req: AdblockConfigureRequest,
    ) -> Result<AdblockStatus, String> {
        {
            let mut guard = self.store.write().unwrap();
            let entry = guard
                .profiles
                .entry(profile_id.to_string())
                .or_insert_with(ProfileAdblockConfig::default);

            if let Some(enabled) = req.enabled {
                entry.enabled = enabled;
            }
            if let Some(host) = req.allowlist_host {
                let norm = normalize_host(&host);
                if !norm.is_empty() && !entry.allowlisted_hosts.contains(&norm) {
                    entry.allowlisted_hosts.push(norm);
                }
            }
            if let Some(host) = req.remove_allowlist_host {
                let norm = normalize_host(&host);
                if !norm.is_empty() {
                    entry.allowlisted_hosts.retain(|h| h != &norm);
                }
            }
            self.persist_store(&guard)?;
        }
        Ok(self.get_status(profile_id))
    }

    pub fn should_block(
        &self,
        profile_id: &str,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> bool {
        if !self.runtime.read().unwrap().engine_ready {
            return false;
        }
        let entry = self.get_profile_config(profile_id);
        if !entry.enabled {
            return false;
        }

        let source_host = extract_hostname(source_url);
        if !source_host.is_empty() && is_host_allowlisted(&source_host, &entry.allowlisted_hosts) {
            return false;
        }

        let norm_type = normalize_request_type(resource_type);
        if source_host.is_empty() && norm_type == "document" {
            let target_host = extract_hostname(url);
            if !target_host.is_empty()
                && is_host_allowlisted(&target_host, &entry.allowlisted_hosts)
            {
                return false;
            }
        }

        let effective_source = if source_url.trim().is_empty() {
            url
        } else {
            source_url
        };

        let Ok(req) = Request::new(url, effective_source, norm_type, "get") else {
            return false;
        };

        let result = {
            let engine = self.engine.read().unwrap();
            engine.check_network_request(&req)
        };

        if result.should_block() {
            {
                let mut counts = self.blocked_requests.write().unwrap();
                let c = counts.entry(profile_id.to_string()).or_insert(0);
                *c = c.saturating_add(1);
            }
            self.telemetry.record_adblock_blocked(profile_id, resource_type);
            return true;
        }

        false
    }

    pub fn cosmetic_css(&self, profile_id: &str, url: &str) -> Option<String> {
        if !self.runtime.read().unwrap().engine_ready {
            return None;
        }
        let entry = self.get_profile_config(profile_id);
        if !entry.enabled {
            return None;
        }
        let host = extract_hostname(url);
        if !host.is_empty() && is_host_allowlisted(&host, &entry.allowlisted_hosts) {
            return None;
        }
        let resources = {
            let engine = self.engine.read().unwrap();
            engine.url_cosmetic_resources(url)
        };
        if resources.hide_selectors.is_empty() {
            return None;
        }
        let selectors: Vec<String> = resources.hide_selectors.into_iter().collect();
        let css = format!("{} {{ display: none !important; }}", selectors.join(", "));
        {
            let mut counts = self.cosmetic_injections.write().unwrap();
            let c = counts.entry(profile_id.to_string()).or_insert(0);
            *c = c.saturating_add(1);
        }
        Some(css)
    }

    pub async fn update_lists(&self) -> Result<AdblockStatus, String> {
        self.update_lists_for_profile("prof_personal", None, false)
            .await
    }

    pub async fn update_lists_for_profile(
        &self,
        profile_id: &str,
        proxy_url: Option<&str>,
        killswitch_blocked: bool,
    ) -> Result<AdblockStatus, String> {
        if killswitch_blocked {
            return Err(
                "Blocked by VPN KillSwitch: cannot download adblock filter lists.".to_string(),
            );
        }

        let bundled = self.read_bundled_or_disk_default();
        let mut client_builder = reqwest::Client::builder()
            .timeout(UPDATE_TIMEOUT)
            .user_agent("AI-Chromium-Browser-Adblock/1.0");
        if let Some(proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
            let reqwest_proxy = reqwest::Proxy::all(proxy)
                .map_err(|e| format!("Invalid proxy URL for filter list update: {}", e))?;
            client_builder = client_builder.proxy(reqwest_proxy);
        }
        let client = client_builder.build().map_err(|e| e.to_string())?;

        let (easylist_res, easyprivacy_res) = tokio::join!(
            fetch_list(&client, EASYLIST_URL),
            fetch_list(&client, EASYPRIVACY_URL),
        );

        let mut chunks: Vec<String> = vec![bundled];
        let mut active_names: Vec<String> = vec![DEFAULT_LIST_NAME.to_string()];
        let mut has_remote_success = false;

        if let Some(el) = easylist_res {
            chunks.push(el);
            active_names.push("EasyList".to_string());
            has_remote_success = true;
        }
        if let Some(ep) = easyprivacy_res {
            chunks.push(ep);
            active_names.push("EasyPrivacy".to_string());
            has_remote_success = true;
        }

        let merged = chunks.join("\n");
        let rules_count = Self::count_rules(&merged);
        let merged_hash = sha256_hex(&merged);

        let engine = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
            Self::build_engine_from_lists(&refs)
        })
        .await
        .map_err(|e| format!("Failed to compile updated filter lists: {}", e))?;

        self.save_cache(
            &engine,
            &merged_hash,
            &active_names,
            rules_count,
            has_remote_success,
        );

        *self.engine.write().unwrap() = engine;
        {
            let mut rt = self.runtime.write().unwrap();
            rt.engine_ready = true;
            rt.filter_lists = active_names;
            rt.rules_count = rules_count;
        }

        Ok(self.get_status(profile_id))
    }
}

async fn fetch_list(client: &reqwest::Client, url: &str) -> Option<String> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    if text.trim().is_empty() {
        return None;
    }
    Some(text)
}

fn sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://") {
        if let Ok(u) = Url::parse(&trimmed) {
            return u
                .host_str()
                .unwrap_or("")
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
        }
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip6, _after)) = rest.split_once(']') {
            return ip6.trim_end_matches('.').to_string();
        }
    }
    // Unbracketed IPv6 literals contain multiple colons and must not be split at the last ':'.
    let without_port = if trimmed.matches(':').count() == 1 {
        trimmed
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|_| h))
            .unwrap_or(&trimmed)
    } else {
        &trimmed
    };
    without_port.trim_end_matches('.').to_string()
}

fn extract_hostname(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    Url::parse(trimmed)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn is_host_allowlisted(host: &str, allowlisted: &[String]) -> bool {
    if host.is_empty() || allowlisted.is_empty() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    allowlisted
        .iter()
        .any(|allowed| lower == *allowed || lower.ends_with(&format!(".{}", allowed)))
}

fn normalize_request_type(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "document" | "main_frame" | "mainframe" => "document",
        "sub_frame" | "subframe" | "subdocument" => "sub_frame",
        "stylesheet" => "stylesheet",
        "script" => "script",
        "image" | "imageset" => "image",
        "font" => "font",
        "media" => "media",
        "object" | "object_subrequest" => "object",
        "xhr" | "xmlhttprequest" | "fetch" => "xmlhttprequest",
        "websocket" => "websocket",
        "ping" | "beacon" => "ping",
        "csp_report" | "cspreport" | "cspviolationreport" => "csp_report",
        _ => "other",
    }
}
