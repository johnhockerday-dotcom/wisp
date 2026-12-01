use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuspendedTabRecord {
    pub tab_id: String,
    pub profile_id: String,
    pub url: String,
    pub title: String,
    pub suspended_at: String,
    pub last_active_at: String,
}

#[derive(Debug, Clone)]
struct TrackedTab {
    tab_id: String,
    profile_id: String,
    url: String,
    title: String,
    last_active_instant: Instant,
    last_active_at: DateTime<Utc>,
    suspended: bool,
    suspended_at: Option<DateTime<Utc>>,
}

pub struct TabSuspender {
    tabs: RwLock<HashMap<String, TrackedTab>>,
}

impl Default for TabSuspender {
    fn default() -> Self {
        Self::new()
    }
}

impl TabSuspender {
    pub fn new() -> Self {
        Self {
            tabs: RwLock::new(HashMap::new()),
        }
    }

    pub fn register_tab(&self, tab_id: &str, profile_id: &str, url: &str, title: &str) {
        let mut guard = self.tabs.write().unwrap();
        let now_inst = Instant::now();
        let now_utc = Utc::now();
        guard.insert(
            tab_id.to_string(),
            TrackedTab {
                tab_id: tab_id.to_string(),
                profile_id: profile_id.to_string(),
                url: if url.trim().is_empty() {
                    "about:blank".to_string()
                } else {
                    url.to_string()
                },
                title: if title.trim().is_empty() {
                    "New Tab".to_string()
                } else {
                    title.to_string()
                },
                last_active_instant: now_inst,
                last_active_at: now_utc,
                suspended: false,
                suspended_at: None,
            },
        );
    }

    pub fn unregister_tab(&self, tab_id: &str) {
        self.tabs.write().unwrap().remove(tab_id);
    }

    pub fn mark_active(&self, tab_id: &str) {
        let mut guard = self.tabs.write().unwrap();
        if let Some(entry) = guard.get_mut(tab_id) {
            entry.last_active_instant = Instant::now();
            entry.last_active_at = Utc::now();
            if entry.suspended {
                entry.suspended = false;
                entry.suspended_at = None;
            }
        }
    }

    pub fn set_tab_idle_for_test(&self, tab_id: &str, idle_ms: u64) {
        let mut guard = self.tabs.write().unwrap();
        if let Some(entry) = guard.get_mut(tab_id) {
            let dur = std::time::Duration::from_millis(idle_ms);
            if let Some(past) = Instant::now().checked_sub(dur) {
                entry.last_active_instant = past;
            }
            entry.last_active_at = Utc::now() - ChronoDuration::milliseconds(idle_ms as i64);
        }
    }

    pub fn update_tab_meta(&self, tab_id: &str, url: &str, title: &str) {
        let mut guard = self.tabs.write().unwrap();
        if let Some(entry) = guard.get_mut(tab_id) {
            if !url.trim().is_empty() {
                entry.url = url.to_string();
            }
            if !title.trim().is_empty() {
                entry.title = title.to_string();
            }
        }
    }

    pub fn find_tabs_to_suspend(
        &self,
        max_idle_ms: u64,
        active_tab_ids: &HashSet<String>,
        agent_active_tab_ids: &HashSet<String>,
        audible_tab_ids: &HashSet<String>,
    ) -> Vec<String> {
        let guard = self.tabs.read().unwrap();
        let now = Instant::now();
        let mut result = Vec::new();
        for entry in guard.values() {
            if entry.suspended {
                continue;
            }
            if active_tab_ids.contains(&entry.tab_id)
                || agent_active_tab_ids.contains(&entry.tab_id)
                || audible_tab_ids.contains(&entry.tab_id)
            {
                continue;
            }
            let idle_ms = now.duration_since(entry.last_active_instant).as_millis() as u64;
            if idle_ms >= max_idle_ms {
                result.push(entry.tab_id.clone());
            }
        }
        result.sort();
        result
    }

    pub fn mark_suspended(&self, tab_id: &str, url: &str, title: &str) {
        let mut guard = self.tabs.write().unwrap();
        if let Some(entry) = guard.get_mut(tab_id) {
            if !url.trim().is_empty() {
                entry.url = url.to_string();
            }
            if !title.trim().is_empty() {
                entry.title = title.to_string();
            }
            entry.suspended = true;
            entry.suspended_at = Some(Utc::now());
        }
    }

    pub fn mark_restored(&self, tab_id: &str) {
        let mut guard = self.tabs.write().unwrap();
        if let Some(entry) = guard.get_mut(tab_id) {
            entry.suspended = false;
            entry.suspended_at = None;
            entry.last_active_instant = Instant::now();
            entry.last_active_at = Utc::now();
        }
    }

    pub fn is_suspended(&self, tab_id: &str) -> bool {
        self.tabs
            .read()
            .unwrap()
            .get(tab_id)
            .map(|e| e.suspended)
            .unwrap_or(false)
    }

    pub fn list_suspended(&self) -> Vec<SuspendedTabRecord> {
        let guard = self.tabs.read().unwrap();
        let mut list: Vec<SuspendedTabRecord> = guard
            .values()
            .filter(|e| e.suspended)
            .map(|e| SuspendedTabRecord {
                tab_id: e.tab_id.clone(),
                profile_id: e.profile_id.clone(),
                url: e.url.clone(),
                title: e.title.clone(),
                suspended_at: e
                    .suspended_at
                    .unwrap_or_else(Utc::now)
                    .to_rfc3339(),
                last_active_at: e.last_active_at.to_rfc3339(),
            })
            .collect();
        list.sort_by(|a, b| a.tab_id.cmp(&b.tab_id));
        list
    }
}
