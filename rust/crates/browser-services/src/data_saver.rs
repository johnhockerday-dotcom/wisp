use crate::telemetry::TelemetryStore;
use browser_core::protocol::{DataSaverConfigureRequest, DataSaverStatusResponse};
use browser_core::types::{
    DataSaverConfig, DataSaverEstimatedMetrics, DataSaverMetrics,
};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};
use url::Url;

const ESTIMATED_BYTES_PER_ADBLOCK: u64 = 18_000;
const ESTIMATED_BYTES_PER_SAVER_DEFAULT: u64 = 45_000;
const ESTIMATED_BYTES_PER_PREFETCH: u64 = 120_000;
const ESTIMATED_BYTES_PER_MEDIA: u64 = 250_000;
const ESTIMATED_BYTES_PER_TRACKER: u64 = 15_000;
const ESTIMATED_BYTES_PER_CACHE_HIT: u64 = 12_000;
const ESTIMATED_BYTES_PER_COMPRESSED_MIN: u64 = 8_000;

const ESTIMATION_NOTE: &str = "ESTIMATED SAVINGS ONLY (heuristic): Calculated from conservative per-request and resource-type averages for blocked ads, blocked prefetch/autoplay/trackers, cache hits, and HTTP compression. See `measured` for exact observed HTTP counts and bytes.";

const KNOWN_THIRD_PARTY_TRACKER_HOSTS: &[&str] = &[
    "google-analytics.com",
    "ssl.google-analytics.com",
    "googletagmanager.com",
    "analytics.google.com",
    "doubleclick.net",
    "googleadservices.com",
    "connect.facebook.net",
    "pixel.facebook.com",
    "scorecardresearch.com",
    "quantserve.com",
    "hotjar.com",
    "static.hotjar.com",
    "mixpanel.com",
    "api.mixpanel.com",
    "cdn.mxpnl.com",
    "segment.io",
    "api.segment.io",
    "cdn.segment.com",
    "amplitude.com",
    "api.amplitude.com",
    "cdn.amplitude.com",
    "clarity.ms",
    "bat.bing.com",
    "analytics.tiktok.com",
    "ads-twitter.com",
    "px.ads.linkedin.com",
    "fullstory.com",
];

static TRACKER_PATH_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"(?i)/(?:tracker|tracking|analytics|telemetry|beacon|pixel)(?:\.js|\.png|\.gif|/|\?|$)").unwrap(),
        Regex::new(r"(?i)/gtag/js\b").unwrap(),
        Regex::new(r"(?i)/gtm\.js\b").unwrap(),
        Regex::new(r"(?i)/fbevents\.js\b").unwrap(),
        Regex::new(r"(?i)/collect(?:\?|$)").unwrap(),
    ]
});

static PREFETCH_URL_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"(?i)[?&](?:prefetch|prerender)=(?:1|true)\b").unwrap(),
        Regex::new(r"(?i)/prefetch[-_.]payload\b").unwrap(),
    ]
});

const MEDIA_AUTOPLAY_GUARD_SCRIPT: &str = r#"(() => {
  try {
    const flags = () => {
      const f = window.__wispDataSaver || {};
      return {
        enabled: f.enabled !== false,
        blockAutoplay: f.blockAutoplay !== false,
        deferImages: f.deferImages !== false,
      };
    };
    if (window.__aiBrowserDataSaverApplied) return;
    window.__aiBrowserDataSaverApplied = true;
    let userInteracted = false;
    const markInteracted = () => { userInteracted = true; };
    window.addEventListener('pointerdown', markInteracted, { capture: true, passive: true });
    window.addEventListener('keydown', markInteracted, { capture: true, passive: true });

    const enforceMedia = (el) => {
      const cfg = flags();
      if (!cfg.enabled || !cfg.blockAutoplay) return;
      if (!el || typeof el.pause !== 'function') return;
      if (el.dataset && el.dataset.userAllowed === '1') return;
      if (el.hasAttribute('autoplay') || el.autoplay) {
        el.autoplay = false;
        el.removeAttribute('autoplay');
        if (!userInteracted) {
          el.preload = 'none';
          try { el.pause(); } catch {}
        }
      } else if (!el.getAttribute('preload')) {
        el.preload = 'none';
      }
      if (!el.dataset.dsBound) {
        el.dataset.dsBound = '1';
        const allowUserPlay = () => {
          el.dataset.userAllowed = '1';
          userInteracted = true;
        };
        el.addEventListener('click', allowUserPlay, { passive: true });
        el.addEventListener('play', () => {
          const live = flags();
          if (live.enabled && live.blockAutoplay && !userInteracted && el.dataset.userAllowed !== '1') {
            try { el.pause(); } catch {}
          }
        }, { capture: true });
      }
    };

    const enforceImg = (img) => {
      const cfg = flags();
      if (!cfg.enabled || !cfg.deferImages) return;
      if (!img || img.getAttribute('loading')) return;
      img.setAttribute('loading', 'lazy');
    };

    const scan = (root) => {
      if (!root || !root.querySelectorAll) return;
      root.querySelectorAll('video, audio').forEach(enforceMedia);
      root.querySelectorAll('img').forEach(enforceImg);
    };

    scan(document);

    const observer = new MutationObserver((mutations) => {
      const cfg = flags();
      if (!cfg.enabled) return;
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node && node.nodeType === 1) {
            const tag = node.tagName;
            if (tag === 'VIDEO' || tag === 'AUDIO') enforceMedia(node);
            else if (tag === 'IMG') enforceImg(node);
            else scan(node);
          }
        }
      }
    });
    if (document.documentElement) {
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
  } catch {}
})();"#;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DataSaverStoreData {
    profiles: HashMap<String, DataSaverConfig>,
}

pub struct DataSaverManager {
    file_path: PathBuf,
    telemetry: Arc<TelemetryStore>,
    store: RwLock<DataSaverStoreData>,
    runtime_estimated_blocked: RwLock<HashMap<String, u64>>,
}

impl DataSaverManager {
    pub fn new(data_dir: PathBuf, telemetry: Arc<TelemetryStore>) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let file_path = data_dir.join("datasaver.json");
        let store = Self::load_store(&file_path);

        Self {
            file_path,
            telemetry,
            store: RwLock::new(store),
            runtime_estimated_blocked: RwLock::new(HashMap::new()),
        }
    }

    fn default_config(enabled: bool) -> DataSaverConfig {
        DataSaverConfig {
            enabled,
            send_save_data_header: true,
            block_prefetch: true,
            block_autoplay_media: true,
            block_third_party_trackers: true,
            defer_offscreen_images: Some(true),
        }
    }

    fn load_store(path: &Path) -> DataSaverStoreData {
        if !path.exists() {
            return DataSaverStoreData::default();
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return DataSaverStoreData::default();
        };
        serde_json::from_str::<DataSaverStoreData>(&raw).unwrap_or_default()
    }

    fn persist_store(&self, data: &DataSaverStoreData) -> Result<(), String> {
        if let Some(dir) = self.file_path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let serialized = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;
        let tmp_name = format!(
            "datasaver.json.{}.{}.tmp",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = self
            .file_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        fs::write(&tmp_path, &serialized).map_err(|e| e.to_string())?;
        if fs::rename(&tmp_path, &self.file_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            fs::write(&self.file_path, &serialized).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn read_profile_config(&self, profile_id: &str) -> DataSaverConfig {
        self.store
            .read()
            .unwrap()
            .profiles
            .get(profile_id)
            .cloned()
            .unwrap_or_else(|| Self::default_config(false))
    }

    pub fn is_enabled(&self, profile_id: &str) -> bool {
        let guard = self.store.read().unwrap();
        guard
            .profiles
            .get(profile_id)
            .map(|c| c.enabled)
            .unwrap_or(false)
    }

    pub fn should_send_save_data(&self, profile_id: &str) -> bool {
        let guard = self.store.read().unwrap();
        guard
            .profiles
            .get(profile_id)
            .is_some_and(|c| c.enabled && c.send_save_data_header)
    }

    pub fn get_script_flags(&self, profile_id: &str) -> (bool, bool, bool) {
        let guard = self.store.read().unwrap();
        guard.profiles.get(profile_id).map_or((false, true, true), |c| {
            (
                c.enabled,
                c.block_autoplay_media,
                c.defer_offscreen_images.unwrap_or(true),
            )
        })
    }

    pub fn remove_profile(&self, profile_id: &str) {
        {
            let mut guard = self.store.write().unwrap();
            if guard.profiles.remove(profile_id).is_some() {
                let _ = self.persist_store(&guard);
            }
        }
        self.runtime_estimated_blocked
            .write()
            .unwrap()
            .remove(profile_id);
    }

    pub fn autoplay_block_script() -> &'static str {
        MEDIA_AUTOPLAY_GUARD_SCRIPT
    }

    pub fn get_status(&self, profile_id: &str) -> DataSaverStatusResponse {
        let config = self.read_profile_config(profile_id);
        let measured = self.telemetry.snapshot(profile_id);
        let by_resource_type = self.telemetry.by_resource_type(profile_id);
        let reset_at = self.telemetry.reset_at(profile_id);
        let compressed_bytes = self.telemetry.compressed_bytes_received(profile_id);
        let runtime_blocked = self
            .runtime_estimated_blocked
            .read()
            .unwrap()
            .get(profile_id)
            .copied()
            .unwrap_or(0);

        let bytes_saved_by_adblock = measured
            .requests_blocked_by_adblock
            .saturating_mul(ESTIMATED_BYTES_PER_ADBLOCK);
        let bytes_saved_by_saver = measured
            .requests_blocked_by_saver
            .saturating_mul(ESTIMATED_BYTES_PER_SAVER_DEFAULT)
            .max(runtime_blocked);
        let bytes_saved_by_cache = measured
            .requests_cached
            .saturating_mul(ESTIMATED_BYTES_PER_CACHE_HIT);
        let compressed_ratio_est = (compressed_bytes as f64 * 0.65).round() as u64;
        let bytes_saved_by_compression = measured
            .compressed_responses
            .saturating_mul(ESTIMATED_BYTES_PER_COMPRESSED_MIN)
            .max(compressed_ratio_est);
        let total_estimated_bytes_saved = bytes_saved_by_adblock
            .saturating_add(bytes_saved_by_saver)
            .saturating_add(bytes_saved_by_cache)
            .saturating_add(bytes_saved_by_compression);

        let estimated = DataSaverEstimatedMetrics {
            bytes_saved_by_adblock,
            bytes_saved_by_saver,
            bytes_saved_by_cache,
            bytes_saved_by_compression,
            total_estimated_bytes_saved,
            estimation_note: ESTIMATION_NOTE.to_string(),
        };

        DataSaverStatusResponse {
            config: config.clone(),
            metrics: DataSaverMetrics {
                enabled: config.enabled,
                profile_id: Some(profile_id.to_string()),
                measured,
                estimated,
                by_resource_type: Some(by_resource_type),
                reset_at,
            },
        }
    }

    pub fn configure(
        &self,
        profile_id: &str,
        req: DataSaverConfigureRequest,
    ) -> Result<DataSaverStatusResponse, String> {
        {
            let mut guard = self.store.write().unwrap();
            let current = guard
                .profiles
                .entry(profile_id.to_string())
                .or_insert_with(|| Self::default_config(false));

            if let Some(enabled) = req.enabled {
                current.enabled = enabled;
            }
            if let Some(v) = req.send_save_data_header {
                current.send_save_data_header = v;
            }
            if let Some(v) = req.block_prefetch {
                current.block_prefetch = v;
            }
            if let Some(v) = req.block_autoplay_media {
                current.block_autoplay_media = v;
            }
            if let Some(v) = req.block_third_party_trackers {
                current.block_third_party_trackers = v;
            }
            if let Some(v) = req.defer_offscreen_images {
                current.defer_offscreen_images = Some(v);
            }

            self.persist_store(&guard)?;
        }
        Ok(self.get_status(profile_id))
    }

    pub fn reset(&self, profile_id: &str) {
        self.telemetry.reset(profile_id);
        self.runtime_estimated_blocked
            .write()
            .unwrap()
            .remove(profile_id);
    }

    fn record_saver_block(&self, profile_id: &str, resource_type: &str, est_bytes: u64) {
        {
            let mut map = self.runtime_estimated_blocked.write().unwrap();
            let entry = map.entry(profile_id.to_string()).or_insert(0);
            *entry = entry.saturating_add(est_bytes);
        }
        self.telemetry.record_saver_blocked(profile_id, resource_type);
    }

    pub fn should_block_request(
        &self,
        profile_id: &str,
        url: &str,
        resource_type: &str,
        headers: &[(String, String)],
    ) -> bool {
        self.should_block_request_with_user_gesture(
            profile_id,
            url,
            resource_type,
            headers,
            false,
        )
    }

    pub fn should_block_request_with_user_gesture(
        &self,
        profile_id: &str,
        url: &str,
        resource_type: &str,
        headers: &[(String, String)],
        user_initiated: bool,
    ) -> bool {
        let (enabled, block_prefetch, block_autoplay_media, block_third_party_trackers) = {
            let guard = self.store.read().unwrap();
            match guard.profiles.get(profile_id) {
                Some(cfg) if cfg.enabled => (
                    true,
                    cfg.block_prefetch,
                    cfg.block_autoplay_media,
                    cfg.block_third_party_trackers,
                ),
                _ => return false,
            }
        };
        if !enabled {
            return false;
        }

        let r_type = resource_type.trim().to_ascii_lowercase();

        // 1. Block prefetch / speculative prerender requests
        if block_prefetch {
            if r_type == "prefetch" || r_type == "speculative" || has_prefetch_header(headers) {
                self.record_saver_block(profile_id, resource_type, ESTIMATED_BYTES_PER_PREFETCH);
                return true;
            }
            if !matches!(r_type.as_str(), "mainframe" | "main_frame" | "document")
                && PREFETCH_URL_PATTERNS.iter().any(|re| re.is_match(url))
            {
                self.record_saver_block(profile_id, resource_type, ESTIMATED_BYTES_PER_PREFETCH);
                return true;
            }
        }

        // 2. Block unrequested autoplay / background media transfers (allow explicit user-initiated playback)
        if block_autoplay_media && !user_initiated && r_type == "media" {
            self.record_saver_block(profile_id, resource_type, ESTIMATED_BYTES_PER_MEDIA);
            return true;
        }

        // 3. Block third-party trackers & analytics pings
        if block_third_party_trackers {
            if r_type == "ping" {
                self.record_saver_block(profile_id, resource_type, ESTIMATED_BYTES_PER_TRACKER);
                return true;
            }
            let target_host = extract_hostname(url);
            let source_host = get_header_ci(headers, "referer")
                .or_else(|| get_header_ci(headers, "origin"))
                .map(extract_hostname)
                .unwrap_or_default();

            if !target_host.is_empty()
                && is_known_tracker_host(&target_host)
                && (source_host.is_empty() || source_host != target_host)
            {
                self.record_saver_block(profile_id, resource_type, ESTIMATED_BYTES_PER_TRACKER);
                return true;
            }

            if !target_host.is_empty()
                && !source_host.is_empty()
                && source_host != target_host
                && TRACKER_PATH_PATTERNS.iter().any(|re| re.is_match(url))
            {
                self.record_saver_block(profile_id, resource_type, ESTIMATED_BYTES_PER_TRACKER);
                return true;
            }
        }

        false
    }
}

fn get_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn has_prefetch_header(headers: &[(String, String)]) -> bool {
    for hdr in ["purpose", "sec-purpose", "x-purpose", "moz-purpose"] {
        if let Some(val) = get_header_ci(headers, hdr) {
            let lower = val.to_ascii_lowercase();
            if lower.contains("prefetch") || lower.contains("prerender") {
                return true;
            }
        }
    }
    false
}

fn extract_hostname(raw_url: &str) -> String {
    Url::parse(raw_url.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn is_known_tracker_host(hostname: &str) -> bool {
    KNOWN_THIRD_PARTY_TRACKER_HOSTS
        .iter()
        .any(|domain| hostname == *domain || hostname.ends_with(&format!(".{}", domain)))
}
