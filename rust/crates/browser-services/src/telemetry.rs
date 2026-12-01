use browser_core::types::{DataSaverMeasuredMetrics, DataSaverResourceTypeStats};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EgressMetricsSnapshot {
    pub profile_id: String,
    pub measured: DataSaverMeasuredMetrics,
    pub by_resource_type: HashMap<String, DataSaverResourceTypeStats>,
    pub reset_at: String,
}

#[derive(Debug, Clone)]
struct ProfileTelemetry {
    measured: DataSaverMeasuredMetrics,
    by_resource_type: HashMap<String, DataSaverResourceTypeStats>,
    compressed_bytes_received: u64,
    reset_at: String,
}

impl ProfileTelemetry {
    fn new() -> Self {
        Self {
            measured: DataSaverMeasuredMetrics::default(),
            by_resource_type: HashMap::new(),
            compressed_bytes_received: 0,
            reset_at: Utc::now().to_rfc3339(),
        }
    }

    fn resource_bucket(&mut self, resource_type: &str) -> &mut DataSaverResourceTypeStats {
        let key = if resource_type.trim().is_empty() {
            "other".to_string()
        } else {
            resource_type.trim().to_ascii_lowercase()
        };
        self.by_resource_type.entry(key).or_default()
    }
}

pub struct TelemetryStore {
    profiles: RwLock<HashMap<String, ProfileTelemetry>>,
}

impl Default for TelemetryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryStore {
    pub fn new() -> Self {
        Self {
            profiles: RwLock::new(HashMap::new()),
        }
    }

    pub fn ensure_profile(&self, profile_id: &str) {
        let mut guard = self.profiles.write().unwrap();
        guard
            .entry(profile_id.to_string())
            .or_insert_with(ProfileTelemetry::new);
    }

    pub fn record_adblock_blocked(&self, profile_id: &str, resource_type: &str) {
        let mut guard = self.profiles.write().unwrap();
        let entry = guard
            .entry(profile_id.to_string())
            .or_insert_with(ProfileTelemetry::new);
        entry.measured.requests_blocked_by_adblock = entry
            .measured
            .requests_blocked_by_adblock
            .saturating_add(1);
        let bucket = entry.resource_bucket(resource_type);
        bucket.blocked = bucket.blocked.saturating_add(1);
    }

    pub fn record_saver_blocked(&self, profile_id: &str, resource_type: &str) {
        let mut guard = self.profiles.write().unwrap();
        let entry = guard
            .entry(profile_id.to_string())
            .or_insert_with(ProfileTelemetry::new);
        entry.measured.requests_blocked_by_saver = entry
            .measured
            .requests_blocked_by_saver
            .saturating_add(1);
        let bucket = entry.resource_bucket(resource_type);
        bucket.blocked = bucket.blocked.saturating_add(1);
    }

    pub fn record_save_data_header(&self, profile_id: &str) {
        let mut guard = self.profiles.write().unwrap();
        let entry = guard
            .entry(profile_id.to_string())
            .or_insert_with(ProfileTelemetry::new);
        entry.measured.save_data_header_sent_count = entry
            .measured
            .save_data_header_sent_count
            .saturating_add(1);
    }

    pub fn record_http_response(
        &self,
        profile_id: &str,
        resource_type: &str,
        bytes_rx: u64,
        bytes_tx: u64,
        cached: bool,
        compressed: bool,
    ) {
        let mut guard = self.profiles.write().unwrap();
        let entry = guard
            .entry(profile_id.to_string())
            .or_insert_with(ProfileTelemetry::new);

        entry.measured.requests_total = entry.measured.requests_total.saturating_add(1);
        entry.measured.bytes_received = entry.measured.bytes_received.saturating_add(bytes_rx);
        entry.measured.bytes_sent = entry.measured.bytes_sent.saturating_add(bytes_tx);

        if cached {
            entry.measured.requests_cached = entry.measured.requests_cached.saturating_add(1);
        }
        if compressed && !cached {
            entry.measured.compressed_responses =
                entry.measured.compressed_responses.saturating_add(1);
            entry.compressed_bytes_received = entry
                .compressed_bytes_received
                .saturating_add(bytes_rx);
        }

        let bucket = entry.resource_bucket(resource_type);
        bucket.requests = bucket.requests.saturating_add(1);
        bucket.bytes_received = bucket.bytes_received.saturating_add(bytes_rx);
    }

    pub fn snapshot(&self, profile_id: &str) -> DataSaverMeasuredMetrics {
        let guard = self.profiles.read().unwrap();
        guard
            .get(profile_id)
            .map(|p| p.measured.clone())
            .unwrap_or_default()
    }

    pub fn by_resource_type(&self, profile_id: &str) -> HashMap<String, DataSaverResourceTypeStats> {
        let guard = self.profiles.read().unwrap();
        guard
            .get(profile_id)
            .map(|p| p.by_resource_type.clone())
            .unwrap_or_default()
    }

    pub fn reset_at(&self, profile_id: &str) -> String {
        let guard = self.profiles.read().unwrap();
        guard
            .get(profile_id)
            .map(|p| p.reset_at.clone())
            .unwrap_or_else(|| Utc::now().to_rfc3339())
    }

    pub fn compressed_bytes_received(&self, profile_id: &str) -> u64 {
        let guard = self.profiles.read().unwrap();
        guard
            .get(profile_id)
            .map(|p| p.compressed_bytes_received)
            .unwrap_or(0)
    }

    pub fn egress_snapshot(&self, profile_id: &str) -> EgressMetricsSnapshot {
        let guard = self.profiles.read().unwrap();
        if let Some(entry) = guard.get(profile_id) {
            EgressMetricsSnapshot {
                profile_id: profile_id.to_string(),
                measured: entry.measured.clone(),
                by_resource_type: entry.by_resource_type.clone(),
                reset_at: entry.reset_at.clone(),
            }
        } else {
            EgressMetricsSnapshot {
                profile_id: profile_id.to_string(),
                measured: DataSaverMeasuredMetrics::default(),
                by_resource_type: HashMap::new(),
                reset_at: Utc::now().to_rfc3339(),
            }
        }
    }

    pub fn reset(&self, profile_id: &str) {
        let mut guard = self.profiles.write().unwrap();
        guard.insert(profile_id.to_string(), ProfileTelemetry::new());
    }
}
