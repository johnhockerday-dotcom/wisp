use crate::{CredentialError, CredentialStore};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;
use std::sync::Mutex;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

struct LocalAllocGuard(*mut u8);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.cast())));
            }
        }
    }
}

pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, CredentialError> {
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| CredentialError::Dpapi("Plaintext exceeds 4GB".to_string()))?,
        pbData: if plaintext.is_empty() {
            ptr::null_mut()
        } else {
            plaintext.as_ptr().cast_mut()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &raw const in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
        .map_err(|e| CredentialError::Dpapi(format!("CryptProtectData failed: {}", e)))?;
    }

    let _guard = LocalAllocGuard(out_blob.pbData);
    if out_blob.pbData.is_null() || out_blob.cbData == 0 {
        return Err(CredentialError::Dpapi(
            "CryptProtectData returned empty buffer".to_string(),
        ));
    }

    let bytes = unsafe { slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = bytes.to_vec();
    let _ = &mut in_blob;
    Ok(out)
}

pub fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, CredentialError> {
    if ciphertext.is_empty() {
        return Err(CredentialError::Dpapi(
            "Cannot unprotect empty ciphertext".to_string(),
        ));
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| CredentialError::Dpapi("Ciphertext exceeds 4GB".to_string()))?,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &raw const in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
        .map_err(|e| CredentialError::Dpapi(format!("CryptUnprotectData failed: {}", e)))?;
    }

    let _guard = LocalAllocGuard(out_blob.pbData);
    if out_blob.pbData.is_null() {
        return Ok(Vec::new());
    }
    if out_blob.cbData == 0 {
        return Ok(Vec::new());
    }

    let bytes = unsafe { slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    Ok(bytes.to_vec())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCredentialEntry {
    engine: String,
    ciphertext: String,
    updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialsFilePayload {
    version: u32,
    entries: BTreeMap<String, StoredCredentialEntry>,
}

impl Default for CredentialsFilePayload {
    fn default() -> Self {
        Self {
            version: 1,
            entries: BTreeMap::new(),
        }
    }
}

pub struct WindowsDpapiCredentialStore {
    credentials_file: PathBuf,
    lock: Mutex<()>,
}

impl WindowsDpapiCredentialStore {
    pub fn new(credentials_file: impl Into<PathBuf>) -> Self {
        Self {
            credentials_file: credentials_file.into(),
            lock: Mutex::new(()),
        }
    }

    pub fn credentials_file(&self) -> &Path {
        &self.credentials_file
    }

    fn read_store_locked(&self) -> Result<CredentialsFilePayload, CredentialError> {
        if !self.credentials_file.exists() {
            return Ok(CredentialsFilePayload::default());
        }
        let raw = fs::read_to_string(&self.credentials_file)?;
        if raw.trim().is_empty() {
            return Ok(CredentialsFilePayload::default());
        }
        let parsed: CredentialsFilePayload = serde_json::from_str(&raw)?;
        if parsed.version != 1 {
            return Ok(CredentialsFilePayload::default());
        }
        Ok(parsed)
    }

    fn write_store_locked(&self, payload: &CredentialsFilePayload) -> Result<(), CredentialError> {
        if let Some(parent) = self.credentials_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let serialized = serde_json::to_string_pretty(payload)?;
        let tmp_name = format!(
            "{}.{}.{}.tmp",
            self.credentials_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("credentials.enc.json"),
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = self
            .credentials_file
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        fs::write(&tmp_path, serialized)?;
        if let Err(err) = fs::rename(&tmp_path, &self.credentials_file) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }
}

impl CredentialStore for WindowsDpapiCredentialStore {
    fn get_secret(&self, key: &str) -> Result<Option<String>, CredentialError> {
        let _guard = self.lock.lock().unwrap();
        let store = self.read_store_locked()?;
        let Some(entry) = store.entries.get(key) else {
            return Ok(None);
        };
        let encrypted = STANDARD.decode(&entry.ciphertext)?;
        let plaintext = dpapi_unprotect(&encrypted)?;
        let s = String::from_utf8(plaintext)
            .map_err(|e| CredentialError::Dpapi(format!("Decrypted value is not UTF-8: {}", e)))?;
        Ok(Some(s))
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), CredentialError> {
        if key.trim().is_empty() {
            return Err(CredentialError::Validation(
                "Credential key must not be empty".to_string(),
            ));
        }
        let encrypted = dpapi_protect(value.as_bytes())?;
        let entry = StoredCredentialEntry {
            engine: "win-dpapi-native".to_string(),
            ciphertext: STANDARD.encode(encrypted),
            updated_at: Utc::now().to_rfc3339(),
        };

        let _guard = self.lock.lock().unwrap();
        let mut store = self.read_store_locked()?;
        store.entries.insert(key.to_string(), entry);
        self.write_store_locked(&store)
    }

    fn delete_secret(&self, key: &str) -> Result<bool, CredentialError> {
        let _guard = self.lock.lock().unwrap();
        let mut store = self.read_store_locked()?;
        let removed = store.entries.remove(key).is_some();
        if removed {
            self.write_store_locked(&store)?;
        }
        Ok(removed)
    }

    fn has_secret(&self, key: &str) -> Result<bool, CredentialError> {
        let _guard = self.lock.lock().unwrap();
        let store = self.read_store_locked()?;
        Ok(store.entries.contains_key(key))
    }

    fn list_keys(&self) -> Result<Vec<String>, CredentialError> {
        let _guard = self.lock.lock().unwrap();
        let store = self.read_store_locked()?;
        Ok(store.entries.keys().cloned().collect())
    }

    fn backend_name(&self) -> &'static str {
        "windows-native-dpapi"
    }
}
