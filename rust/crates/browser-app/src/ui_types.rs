use browser_core::{
    ColorMode, ControlError, NavigateResponse, SessionSnapshot, Tab, WebRtcIpHandlingPolicy,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tao::event_loop::EventLoopProxy;
use tokio::sync::oneshot;

pub fn normalize_url_input(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return "about:blank".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("about:")
        || lower.starts_with("file:")
        || lower.starts_with("data:")
        || lower.starts_with("blob:")
        || lower.starts_with("devtools:")
    {
        return trimmed.to_string();
    }
    if lower == "localhost"
        || lower.starts_with("localhost:")
        || lower.starts_with("localhost/")
        || lower == "127.0.0.1"
        || lower.starts_with("127.0.0.1:")
        || lower.starts_with("127.0.0.1/")
        || lower.starts_with("[::1]")
    {
        return format!("http://{}", trimmed);
    }
    format!("https://{}", trimmed)
}

pub fn is_agent_allowed_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return true;
    }
    let raw_lower = trimmed.to_ascii_lowercase();
    if raw_lower.starts_with("javascript:") || raw_lower.starts_with("vbscript:") {
        return false;
    }
    let norm = normalize_url_input(trimmed);
    let lower = norm.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower == "about:blank"
}

#[derive(Debug, Default)]
struct SharedTabsInner {
    tabs_by_id: HashMap<String, Tab>,
    tab_order_by_profile: HashMap<String, Vec<String>>,
    active_tab_by_profile: HashMap<String, String>,
    agent_active_tabs: HashSet<String>,
    audible_tabs: HashSet<String>,
    user_media_gestures: HashMap<String, std::time::Instant>,
}

#[derive(Clone, Default)]
pub struct SharedTabs {
    inner: Arc<RwLock<SharedTabsInner>>,
}

impl SharedTabs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_tab(&self, tab: Tab, activate: bool) {
        let mut guard = self.inner.write().unwrap();
        let profile_id = tab.profile_id.clone();
        let tab_id = tab.id.clone();
        let list = guard.tab_order_by_profile.entry(profile_id.clone()).or_default();
        if !list.contains(&tab_id) {
            list.push(tab_id.clone());
        }
        if activate || !guard.active_tab_by_profile.contains_key(&profile_id) {
            guard.active_tab_by_profile.insert(profile_id, tab_id.clone());
        }
        guard.tabs_by_id.insert(tab_id, tab);
    }

    pub fn remove_tab(&self, profile_id: &str, tab_id: &str) {
        let mut guard = self.inner.write().unwrap();
        guard.tabs_by_id.remove(tab_id);
        guard.agent_active_tabs.remove(tab_id);
        guard.audible_tabs.remove(tab_id);
        guard.user_media_gestures.remove(tab_id);
        let next_active = if let Some(list) = guard.tab_order_by_profile.get_mut(profile_id) {
            if let Some(pos) = list.iter().position(|id| id == tab_id) {
                list.remove(pos);
                let cand = if pos > 0 {
                    list.get(pos - 1).cloned()
                } else {
                    list.first().cloned()
                };
                Some(cand)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(next_opt) = next_active {
            if guard.active_tab_by_profile.get(profile_id).map(String::as_str) == Some(tab_id) {
                if let Some(n) = next_opt {
                    guard.active_tab_by_profile.insert(profile_id.to_string(), n);
                } else {
                    guard.active_tab_by_profile.remove(profile_id);
                }
            }
        }
    }

    pub fn set_active_tab(&self, profile_id: &str, tab_id: &str) {
        let mut guard = self.inner.write().unwrap();
        guard
            .active_tab_by_profile
            .insert(profile_id.to_string(), tab_id.to_string());
    }

    pub fn update_tab_meta(&self, tab_id: &str, f: impl FnOnce(&mut Tab)) {
        let mut guard = self.inner.write().unwrap();
        if let Some(t) = guard.tabs_by_id.get_mut(tab_id) {
            f(t);
        }
    }

    pub fn get_tabs_for_profile(&self, profile_id: &str) -> Vec<Tab> {
        let guard = self.inner.read().unwrap();
        let active_id = guard.active_tab_by_profile.get(profile_id).map(String::as_str);
        guard
            .tab_order_by_profile
            .get(profile_id)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                guard.tabs_by_id.get(id).map(|t| {
                    let mut out = t.clone();
                    out.is_active = active_id == Some(t.id.as_str());
                    out
                })
            })
            .collect()
    }

    pub fn get_all_tabs(&self) -> Vec<Tab> {
        let guard = self.inner.read().unwrap();
        let mut out = Vec::new();
        for (pid, ids) in &guard.tab_order_by_profile {
            let active_id = guard.active_tab_by_profile.get(pid).map(String::as_str);
            for id in ids {
                if let Some(t) = guard.tabs_by_id.get(id) {
                    let mut cloned = t.clone();
                    cloned.is_active = active_id == Some(t.id.as_str());
                    out.push(cloned);
                }
            }
        }
        out
    }

    pub fn resolve_tab(&self, profile_id: &str, tab_id: Option<&str>) -> Option<Tab> {
        let guard = self.inner.read().unwrap();
        let active_id = guard.active_tab_by_profile.get(profile_id).map(String::as_str);
        if let Some(tid) = tab_id {
            let t = guard.tabs_by_id.get(tid)?;
            if t.profile_id != profile_id {
                return None;
            }
            let mut cloned = t.clone();
            cloned.is_active = active_id == Some(t.id.as_str());
            return Some(cloned);
        }
        let target_id = active_id.or_else(|| {
            guard
                .tab_order_by_profile
                .get(profile_id)
                .and_then(|v| v.first())
                .map(String::as_str)
        })?;
        guard.tabs_by_id.get(target_id).map(|t| {
            let mut cloned = t.clone();
            cloned.is_active = active_id == Some(t.id.as_str());
            cloned
        })
    }

    pub fn active_tab_ids_set(&self) -> HashSet<String> {
        let guard = self.inner.read().unwrap();
        guard.active_tab_by_profile.values().cloned().collect()
    }

    pub fn mark_agent_active(&self, tab_id: &str) {
        let mut guard = self.inner.write().unwrap();
        guard.agent_active_tabs.insert(tab_id.to_string());
    }

    pub fn unmark_agent_active(&self, tab_id: &str) {
        let mut guard = self.inner.write().unwrap();
        guard.agent_active_tabs.remove(tab_id);
    }

    pub fn agent_active_set(&self) -> HashSet<String> {
        let guard = self.inner.read().unwrap();
        guard.agent_active_tabs.clone()
    }

    pub fn set_tab_audible(&self, tab_id: &str, audible: bool) {
        let mut guard = self.inner.write().unwrap();
        if audible {
            guard.audible_tabs.insert(tab_id.to_string());
        } else {
            guard.audible_tabs.remove(tab_id);
        }
    }

    pub fn audible_tab_ids(&self) -> HashSet<String> {
        let guard = self.inner.read().unwrap();
        guard.audible_tabs.clone()
    }

    pub fn mark_user_media_gesture(&self, tab_id: &str) {
        let mut guard = self.inner.write().unwrap();
        guard
            .user_media_gestures
            .insert(tab_id.to_string(), std::time::Instant::now());
    }

    pub fn is_user_media_allowed(&self, tab_id: &str) -> bool {
        let mut guard = self.inner.write().unwrap();
        if let Some(&ts) = guard.user_media_gestures.get(tab_id) {
            if ts.elapsed() <= std::time::Duration::from_secs(5) {
                return true;
            }
            guard.user_media_gestures.remove(tab_id);
        }
        false
    }
}

#[derive(Debug)]
pub enum UiCommand {
    CreateTab {
        profile_id: String,
        user_data_dir: PathBuf,
        proxy_port: u16,
        webrtc_policy: WebRtcIpHandlingPolicy,
        user_agent: Option<String>,
        url: Option<String>,
        activate: bool,
        tx: oneshot::Sender<Result<Tab, ControlError>>,
    },
    CloseTab {
        profile_id: String,
        tab_id: String,
        tx: oneshot::Sender<Result<(), ControlError>>,
    },
    ActivateTab {
        profile_id: String,
        tab_id: String,
        user_data_dir: PathBuf,
        proxy_port: u16,
        webrtc_policy: WebRtcIpHandlingPolicy,
        user_agent: Option<String>,
        tx: oneshot::Sender<Result<Tab, ControlError>>,
    },
    SelectProfile {
        profile_id: String,
        user_data_dir: PathBuf,
        proxy_port: u16,
        webrtc_policy: WebRtcIpHandlingPolicy,
        user_agent: Option<String>,
        tx: oneshot::Sender<Result<(), ControlError>>,
    },
    Navigate {
        profile_id: String,
        tab_id: Option<String>,
        user_data_dir: PathBuf,
        proxy_port: u16,
        webrtc_policy: WebRtcIpHandlingPolicy,
        user_agent: Option<String>,
        url: String,
        tx: oneshot::Sender<Result<NavigateResponse, ControlError>>,
    },
    EnsureTabActive {
        profile_id: String,
        tab_id: Option<String>,
        user_data_dir: PathBuf,
        proxy_port: u16,
        webrtc_policy: WebRtcIpHandlingPolicy,
        user_agent: Option<String>,
        tx: oneshot::Sender<Result<Tab, ControlError>>,
    },
    GoBack {
        profile_id: String,
        tab_id: Option<String>,
        tx: oneshot::Sender<Result<(), ControlError>>,
    },
    GoForward {
        profile_id: String,
        tab_id: Option<String>,
        tx: oneshot::Sender<Result<(), ControlError>>,
    },
    Reload {
        profile_id: String,
        tab_id: Option<String>,
        tx: oneshot::Sender<Result<(), ControlError>>,
    },
    CdpCall {
        tab_id: String,
        method: String,
        params_json: String,
        tx: oneshot::Sender<Result<serde_json::Value, ControlError>>,
    },
    CapturePreview {
        tab_id: String,
        tx: oneshot::Sender<Result<String, ControlError>>,
    },
    FocusTab {
        tab_id: String,
        tx: oneshot::Sender<Result<(), ControlError>>,
    },
    SuspendTab {
        tab_id: String,
        tx: oneshot::Sender<Result<Option<(String, String)>, ControlError>>,
    },
    EmitStateChanged {
        snapshot: Box<SessionSnapshot>,
    },
    SendChromeMessage {
        json: String,
    },
    SetColorMode {
        mode: ColorMode,
    },
    SyncWebRtcPolicy {
        profile_id: Option<String>,
        policy: WebRtcIpHandlingPolicy,
    },
    SyncDataSaverFlags {
        profile_id: String,
        enabled: bool,
        block_autoplay_media: bool,
        defer_offscreen_images: bool,
    },
    DropProfileEnv {
        profile_id: String,
        tx: oneshot::Sender<Result<(), ControlError>>,
    },
    #[allow(dead_code)]
    Shutdown,
}

#[derive(Clone)]
pub struct UiHandle {
    proxy: EventLoopProxy<UiCommand>,
}

impl UiHandle {
    pub fn new(proxy: EventLoopProxy<UiCommand>) -> Self {
        Self { proxy }
    }

    pub fn send_fire_and_forget(&self, cmd: UiCommand) {
        let _ = self.proxy.send_event(cmd);
    }

    pub async fn call<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T, ControlError>>) -> UiCommand,
    ) -> Result<T, ControlError> {
        let (tx, rx) = oneshot::channel();
        let cmd = make_cmd(tx);
        self.proxy.send_event(cmd).map_err(|_| {
            ControlError::new(
                browser_core::ErrorCode::InternalError,
                "UI event loop has terminated",
            )
        })?;
        rx.await.map_err(|_| {
            ControlError::new(
                browser_core::ErrorCode::InternalError,
                "UI command channel closed before response",
            )
        })?
    }

    pub async fn cdp_call(
        &self,
        tab_id: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ControlError> {
        let params_json = params.to_string();
        let tab_id = tab_id.to_string();
        let method = method.to_string();
        self.call(|tx| UiCommand::CdpCall {
            tab_id,
            method,
            params_json,
            tx,
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_allowed_url_blocks_file_javascript_and_data_schemes() {
        assert!(is_agent_allowed_url(""));
        assert!(is_agent_allowed_url("about:blank"));
        assert!(is_agent_allowed_url("https://example.com/path"));
        assert!(is_agent_allowed_url("http://127.0.0.1:8080/test"));
        assert!(is_agent_allowed_url("localhost:3000"));
        assert!(!is_agent_allowed_url("file:///C:/Users/secret.json"));
        assert!(!is_agent_allowed_url("FILE://C:/Windows/win.ini"));
        assert!(!is_agent_allowed_url("javascript:alert(1)"));
        assert!(!is_agent_allowed_url("data:text/html,<h1>hi</h1>"));
        assert!(!is_agent_allowed_url("about:config"));
    }

    #[test]
    fn normalize_url_input_handles_localhost_ports_and_explicit_schemes() {
        assert_eq!(normalize_url_input("localhost:3000"), "http://localhost:3000");
        assert_eq!(normalize_url_input("127.0.0.1:8080/api"), "http://127.0.0.1:8080/api");
        assert_eq!(normalize_url_input("example.com"), "https://example.com");
        assert_eq!(normalize_url_input("file:///C:/test.html"), "file:///C:/test.html");
    }

    #[test]
    fn shared_tabs_tracks_user_media_gesture_and_clears_on_remove() {
        let tabs = SharedTabs::new();
        assert!(!tabs.is_user_media_allowed("tab_1"));
        tabs.mark_user_media_gesture("tab_1");
        assert!(tabs.is_user_media_allowed("tab_1"));
        assert!(!tabs.is_user_media_allowed("tab_2"));
        tabs.remove_tab("prof_personal", "tab_1");
        assert!(!tabs.is_user_media_allowed("tab_1"));
    }
}
