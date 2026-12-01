use thiserror::Error;

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("DPAPI error: {0}")]
    Dpapi(String),
}

pub trait CredentialStore: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<String>, CredentialError>;
    fn set_secret(&self, key: &str, value: &str) -> Result<(), CredentialError>;
    fn delete_secret(&self, key: &str) -> Result<bool, CredentialError>;
    fn has_secret(&self, key: &str) -> Result<bool, CredentialError>;
    fn list_keys(&self) -> Result<Vec<String>, CredentialError>;
    fn backend_name(&self) -> &'static str;
}

#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
pub use windows::*;
