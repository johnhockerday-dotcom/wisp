use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const APP_DIR_NAME: &str = "ai-chromium-browser";
pub const DATA_DIR_ENV_VAR: &str = "AIBROWSER_DATA_DIR";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformPaths {
    pub user_data_dir: PathBuf,
    pub profiles_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub control_endpoint_file: PathBuf,
    pub credentials_file: PathBuf,
    pub adblock_cache_dir: PathBuf,
}

impl PlatformPaths {
    pub fn resolve(override_dir: Option<&Path>) -> Self {
        let user_data_dir = resolve_user_data_dir(override_dir);
        Self::from_user_data_dir(user_data_dir)
    }

    pub fn from_user_data_dir(user_data_dir: PathBuf) -> Self {
        Self {
            profiles_dir: user_data_dir.join("profiles"),
            logs_dir: user_data_dir.join("logs"),
            control_endpoint_file: user_data_dir.join("control-endpoint.json"),
            credentials_file: user_data_dir.join("credentials.enc.json"),
            adblock_cache_dir: user_data_dir.join("adblock-cache"),
            user_data_dir,
        }
    }

    pub fn ensure_dirs(&self) -> io::Result<()> {
        fs::create_dir_all(&self.user_data_dir)?;
        fs::create_dir_all(&self.profiles_dir)?;
        fs::create_dir_all(&self.logs_dir)?;
        fs::create_dir_all(&self.adblock_cache_dir)?;
        Ok(())
    }
}

pub fn resolve_user_data_dir(override_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = override_dir {
        let s = dir.to_string_lossy();
        if !s.trim().is_empty() {
            return absolutize(Path::new(s.trim()));
        }
    }

    if let Ok(env_dir) = env::var(DATA_DIR_ENV_VAR) {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return absolutize(Path::new(trimmed));
        }
    }

    let app_data = env::var("APPDATA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let home = env::var("USERPROFILE")
                .or_else(|_| env::var("HOME"))
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("."));
            home.join("AppData").join("Roaming")
        });

    app_data.join(APP_DIR_NAME)
}

fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlEndpointRecord {
    pub host: String,
    pub port: u16,
    pub base_url: String,
    pub pid: u32,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_token: Option<String>,
}

pub fn validate_localhost_host(host: &str) -> Result<&'static str, io::Error> {
    match host.trim() {
        "127.0.0.1" | "localhost" | "::1" => Ok("127.0.0.1"),
        other => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Refusing non-loopback control host: {}", other),
        )),
    }
}

pub fn write_control_endpoint(
    file_path: &Path,
    record: &ControlEndpointRecord,
) -> io::Result<()> {
    validate_localhost_host(&record.host)?;
    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(record)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    fs::write(file_path, json)
}

pub fn read_control_endpoint(file_path: &Path) -> io::Result<Option<ControlEndpointRecord>> {
    if !file_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(file_path)?;
    let parsed: ControlEndpointRecord = serde_json::from_str(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    validate_localhost_host(&parsed.host)?;
    Ok(Some(parsed))
}

pub fn clear_control_endpoint(file_path: &Path) -> io::Result<()> {
    match fs::remove_file(file_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
