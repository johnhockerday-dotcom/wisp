use crate::bots::atomic_write;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use browser_core::protocol::{UpdateSettingsRequest, UploadWallpaperRequest};
use browser_core::types::BrowserSettings;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

const MAX_WALLPAPER_BYTES: usize = 10_485_760;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsStoreFile {
    version: u32,
    settings: BrowserSettings,
}

pub struct SettingsManager {
    data_dir: PathBuf,
    store_path: PathBuf,
    settings: RwLock<BrowserSettings>,
}

impl SettingsManager {
    pub fn new(data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let store_path = data_dir.join("settings.json");
        let existed = store_path.exists();
        let mut settings = Self::load(&store_path);
        normalize_settings(&mut settings);
        if !existed {
            let _ = Self::persist(&store_path, &settings);
        }
        Self {
            data_dir,
            store_path,
            settings: RwLock::new(settings),
        }
    }

    fn load(path: &Path) -> BrowserSettings {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<SettingsStoreFile>(&raw) {
                return parsed.settings;
            }
            if let Ok(direct) = serde_json::from_str::<BrowserSettings>(&raw) {
                return direct;
            }
        }
        BrowserSettings::default()
    }

    fn persist(path: &Path, settings: &BrowserSettings) -> Result<(), String> {
        let payload = SettingsStoreFile {
            version: 1,
            settings: settings.clone(),
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        atomic_write(path, &json)
    }

    pub fn get(&self) -> BrowserSettings {
        self.settings.read().unwrap().clone()
    }

    pub fn update(&self, patch: UpdateSettingsRequest) -> Result<BrowserSettings, String> {
        let mut guard = self.settings.write().unwrap();
        let mut next = guard.clone();

        if let Some(theme_id) = patch.theme_id {
            next.theme_id = theme_id;
        }
        if let Some(cm) = patch.color_mode {
            next.color_mode = cm;
        }
        if let Some(accent) = patch.accent_color {
            let trimmed = accent.trim().to_string();
            next.accent_color = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(density) = patch.density {
            next.density = density;
        }
        if let Some(drawer_width) = patch.drawer_width {
            next.drawer_width = drawer_width;
        }
        if let Some(font_scale) = patch.font_scale {
            next.font_scale = normalize_font_scale(&font_scale);
        }
        if let Some(homepage_url) = patch.homepage_url {
            let trimmed = homepage_url.trim().to_string();
            next.homepage_url = if trimmed.is_empty() {
                "about:blank".to_string()
            } else {
                trimmed
            };
        }
        if let Some(search_engine) = patch.search_engine {
            next.search_engine = search_engine;
        }
        if let Some(custom_search_url) = patch.custom_search_url {
            let trimmed = custom_search_url.trim().to_string();
            next.custom_search_url = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(v) = patch.restore_tabs_on_startup {
            next.restore_tabs_on_startup = v;
        }
        if let Some(v) = patch.open_links_in_new_tab {
            next.open_links_in_new_tab = v;
        }
        if let Some(v) = patch.default_webrtc_policy {
            next.default_webrtc_policy = v;
        }
        if let Some(v) = patch.require_approval_send_message {
            next.require_approval_send_message = v;
        }
        if let Some(v) = patch.require_approval_submit_payment {
            next.require_approval_submit_payment = v;
        }
        if let Some(v) = patch.require_approval_delete_data {
            next.require_approval_delete_data = v;
        }
        if let Some(v) = patch.clipboard_clear_seconds {
            next.clipboard_clear_seconds = v;
        }
        if let Some(v) = patch.password_auto_lock_minutes {
            next.password_auto_lock_minutes = v;
        }
        if let Some(v) = patch.idle_tab_suspend_minutes {
            next.idle_tab_suspend_minutes = v;
        }
        if let Some(v) = patch.auto_suspend_background_tabs {
            next.auto_suspend_background_tabs = v;
        }
        if let Some(v) = patch.default_data_saver_enabled {
            next.default_data_saver_enabled = v;
        }
        if let Some(v) = patch.default_adblock_enabled {
            next.default_adblock_enabled = v;
        }
        if let Some(v) = patch.default_ai_context_scope {
            next.default_ai_context_scope = normalize_context_scope(&v);
        }
        if let Some(v) = patch.default_bot_max_steps {
            next.default_bot_max_steps = v;
        }
        if let Some(v) = patch.scheduler_enabled {
            next.scheduler_enabled = v;
        }
        if let Some(v) = patch.ai_cli_timeout_seconds {
            next.ai_cli_timeout_seconds = v;
        }
        if let Some(v) = patch.track_ai_usage {
            next.track_ai_usage = v;
        }
        if let Some(id) = patch.default_ai_provider_id {
            let trimmed = id.trim().to_string();
            next.default_ai_provider_id = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(model) = patch.default_ai_model {
            let trimmed = model.trim().to_string();
            next.default_ai_model = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(v) = patch.ai_assisted_search {
            next.ai_assisted_search = v;
        }
        if let Some(name) = patch.user_display_name {
            let trimmed = name.trim().to_string();
            next.user_display_name = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(file) = patch.custom_wallpaper_file {
            let trimmed = file.trim().to_string();
            if trimmed.is_empty() {
                next.custom_wallpaper_file = None;
            } else if is_safe_single_filename(&trimmed) {
                next.custom_wallpaper_file = Some(trimmed);
            } else {
                return Err("Invalid custom wallpaper filename.".to_string());
            }
        }
        if let Some(v) = patch.show_start_page_wallpaper {
            next.show_start_page_wallpaper = v;
        }
        if let Some(v) = patch.wallpaper_dim_percent {
            next.wallpaper_dim_percent = v;
        }

        normalize_settings(&mut next);
        next.updated_at = Utc::now().to_rfc3339();

        Self::persist(&self.store_path, &next)?;
        *guard = next.clone();
        Ok(next)
    }

    pub fn save_custom_wallpaper(
        &self,
        req: UploadWallpaperRequest,
    ) -> Result<BrowserSettings, String> {
        let ext = resolve_wallpaper_extension(&req.filename, &req.mime_type)?;
        let raw_b64 = strip_data_url_prefix(&req.data_base64).trim();
        if raw_b64.is_empty() {
            return Err("Wallpaper image payload is empty.".to_string());
        }
        if raw_b64.len() > 15_000_000 {
            return Err("Wallpaper exceeds maximum allowed size of 10 MB.".to_string());
        }
        let bytes = BASE64_STANDARD
            .decode(raw_b64)
            .map_err(|e| format!("Invalid base64 wallpaper image: {}", e))?;
        if bytes.is_empty() || bytes.len() > MAX_WALLPAPER_BYTES {
            return Err(format!(
                "Wallpaper size ({} bytes) must be between 1 and {} bytes.",
                bytes.len(),
                MAX_WALLPAPER_BYTES
            ));
        }

        let mut guard = self.settings.write().unwrap();
        remove_wallpaper_files(&self.data_dir, guard.custom_wallpaper_file.as_deref());

        let filename = format!("custom-wallpaper.{}", ext);
        let dest = self.data_dir.join(&filename);
        fs::write(&dest, &bytes).map_err(|e| format!("Failed to write wallpaper file: {}", e))?;

        let mut next = guard.clone();
        next.custom_wallpaper_file = Some(filename);
        next.show_start_page_wallpaper = true;
        normalize_settings(&mut next);
        next.updated_at = Utc::now().to_rfc3339();

        Self::persist(&self.store_path, &next)?;
        *guard = next.clone();
        Ok(next)
    }

    pub fn clear_custom_wallpaper(&self) -> Result<BrowserSettings, String> {
        let mut guard = self.settings.write().unwrap();
        remove_wallpaper_files(&self.data_dir, guard.custom_wallpaper_file.as_deref());

        let mut next = guard.clone();
        next.custom_wallpaper_file = None;
        normalize_settings(&mut next);
        next.updated_at = Utc::now().to_rfc3339();

        Self::persist(&self.store_path, &next)?;
        *guard = next.clone();
        Ok(next)
    }

    pub fn custom_wallpaper_path(&self) -> Option<PathBuf> {
        let guard = self.settings.read().unwrap();
        let file = guard.custom_wallpaper_file.as_deref()?;
        if !is_safe_single_filename(file) {
            return None;
        }
        let path = self.data_dir.join(file);
        if path.is_file() {
            Some(path)
        } else {
            None
        }
    }

    pub fn reset(&self) -> Result<BrowserSettings, String> {
        let mut guard = self.settings.write().unwrap();
        remove_wallpaper_files(&self.data_dir, guard.custom_wallpaper_file.as_deref());
        let mut defaults = BrowserSettings::default();
        normalize_settings(&mut defaults);
        defaults.updated_at = Utc::now().to_rfc3339();
        Self::persist(&self.store_path, &defaults)?;
        *guard = defaults.clone();
        Ok(defaults)
    }
}

fn normalize_font_scale(raw: &str) -> String {
    match raw.trim() {
        "0.9" => "0.9".to_string(),
        "1.0" => "1.0".to_string(),
        "1.1" => "1.1".to_string(),
        other => match other.parse::<f64>() {
            Ok(v) if v <= 0.95 => "0.9".to_string(),
            Ok(v) if v >= 1.05 => "1.1".to_string(),
            _ => "1.0".to_string(),
        },
    }
}

fn normalize_context_scope(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => "none".to_string(),
        "selection" => "selection".to_string(),
        _ => "page".to_string(),
    }
}

fn normalize_settings(s: &mut BrowserSettings) {
    s.drawer_width = s.drawer_width.clamp(300, 720);
    s.font_scale = normalize_font_scale(&s.font_scale);
    s.idle_tab_suspend_minutes = s.idle_tab_suspend_minutes.clamp(1, 1440);
    s.clipboard_clear_seconds = s.clipboard_clear_seconds.clamp(5, 3600);
    s.password_auto_lock_minutes = s.password_auto_lock_minutes.clamp(1, 1440);
    s.default_bot_max_steps = s.default_bot_max_steps.clamp(1, 20);
    s.ai_cli_timeout_seconds = s.ai_cli_timeout_seconds.clamp(10, 600);
    s.default_ai_context_scope = normalize_context_scope(&s.default_ai_context_scope);
    s.wallpaper_dim_percent = s.wallpaper_dim_percent.min(85);
    if s.homepage_url.trim().is_empty() {
        s.homepage_url = "about:blank".to_string();
    }
    if let Some(ref file) = s.custom_wallpaper_file {
        if !is_safe_single_filename(file) {
            s.custom_wallpaper_file = None;
        }
    }
}

fn is_safe_single_filename(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn strip_data_url_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with("data:") {
        if let Some((_, b64)) = trimmed.split_once(";base64,") {
            return b64;
        }
    }
    trimmed
}

fn resolve_wallpaper_extension(filename: &str, mime_type: &str) -> Result<&'static str, String> {
    let mime_clean = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mime_ext = if mime_clean.is_empty() || mime_clean == "application/octet-stream" {
        None
    } else {
        match mime_clean.as_str() {
            "image/png" => Some("png"),
            "image/jpeg" | "image/jpg" => Some("jpg"),
            "image/webp" => Some("webp"),
            other => {
                return Err(format!(
                    "Unsupported wallpaper MIME type \"{}\". Allowed: png, jpg, jpeg, webp.",
                    other
                ));
            }
        }
    };

    let file_ext_raw = Path::new(filename.trim())
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    let file_ext = match file_ext_raw.as_deref() {
        None | Some("") => None,
        Some("png") => Some("png"),
        Some("jpg") | Some("jpeg") => Some("jpg"),
        Some("webp") => Some("webp"),
        Some(other) => {
            return Err(format!(
                "Unsupported wallpaper file extension \".{}\". Allowed: png, jpg, jpeg, webp.",
                other
            ));
        }
    };

    mime_ext.or(file_ext).ok_or_else(|| {
        "Wallpaper must specify a supported image type (png, jpg, jpeg, or webp).".to_string()
    })
}

fn remove_wallpaper_files(data_dir: &Path, current_file: Option<&str>) {
    for ext in ["png", "jpg", "jpeg", "webp"] {
        let p = data_dir.join(format!("custom-wallpaper.{}", ext));
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }
    if let Some(file) = current_file {
        if is_safe_single_filename(file) {
            let p = data_dir.join(file);
            if p.exists() {
                let _ = fs::remove_file(p);
            }
        }
    }
}
