use crate::bots::{atomic_write, generate_slug_id, json_to_map, HasId};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use browser_core::protocol::{
    ExportPasswordsRequest, ImportPasswordsRequest, RevealPasswordResponse, UpsertPasswordRequest,
};
use browser_core::security::{AuditLogInput, AuditLogger};
use browser_core::types::{
    ActionCategory, AuditActorType, AuditStatus, GeneratedPasswordResult, PasswordEntryMeta,
    PasswordExportFormat, PasswordExportResult, PasswordGeneratorMode, PasswordGeneratorOptions,
    PasswordImportResult, PasswordStrength, RiskLevel,
};
use browser_platform::CredentialStore;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use url::Url;

const VAULT_SECRET_PREFIX: &str = "vault_pw:";
const DPAPI_BACKUP_FORMAT: &str = "ai_browser_dpapi_vault_v1";

impl HasId for PasswordEntryMeta {
    fn item_id(&self) -> &str {
        &self.id
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PasswordsMetaFile {
    version: u32,
    entries: Vec<PasswordEntryMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlaintextExportEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile_id: Option<String>,
    #[serde(default, alias = "name", alias = "title", alias = "site")]
    site_name: String,
    #[serde(default, alias = "origin")]
    url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default, alias = "note")]
    notes: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    favorite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlaintextJsonExport {
    version: u32,
    exported_at: String,
    entries: Vec<PlaintextExportEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DpapiInnerPayload {
    version: u32,
    exported_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    passphrase_hash: Option<String>,
    entries: Vec<PlaintextExportEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DpapiBackupEnvelope {
    format: String,
    encrypted: bool,
    exported_at: String,
    count: u64,
    #[serde(default)]
    passphrase_protected: bool,
    dpapi_ciphertext: String,
}

pub struct PasswordVault {
    meta_path: PathBuf,
    credentials: Arc<dyn CredentialStore>,
    audit_logger: Arc<Mutex<AuditLogger>>,
    entries: RwLock<Vec<PasswordEntryMeta>>,
}

use std::sync::Arc;

impl PasswordVault {
    pub fn new(
        data_dir: PathBuf,
        credentials: Arc<dyn CredentialStore>,
        audit_logger: Arc<Mutex<AuditLogger>>,
    ) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let meta_path = data_dir.join("passwords-meta.json");
        let existed = meta_path.exists();
        let entries = Self::load(&meta_path);
        if !existed {
            let _ = Self::persist(&meta_path, &entries);
        }
        Self {
            meta_path,
            credentials,
            audit_logger,
            entries: RwLock::new(entries),
        }
    }

    fn load(path: &Path) -> Vec<PasswordEntryMeta> {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<PasswordsMetaFile>(&raw) {
                return parsed.entries;
            }
        }
        Vec::new()
    }

    fn persist(path: &Path, entries: &[PasswordEntryMeta]) -> Result<(), String> {
        let payload = PasswordsMetaFile {
            version: 1,
            entries: entries.to_vec(),
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        atomic_write(path, &json)
    }

    fn log_audit(&self, input: AuditLogInput) {
        if let Ok(mut logger) = self.audit_logger.lock() {
            let _ = logger.log(input);
        }
    }

    pub fn list_entries(
        &self,
        profile_id: Option<&str>,
        query: Option<&str>,
        origin: Option<&str>,
    ) -> Vec<PasswordEntryMeta> {
        let pid_filter = profile_id.map(str::trim).filter(|s| !s.is_empty());
        let origin_filter = origin
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_origin);
        let query_filter = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|q| q.to_ascii_lowercase());

        let mut list: Vec<PasswordEntryMeta> = self
            .entries
            .read()
            .unwrap()
            .iter()
            .filter(|e| {
                if let Some(pid) = pid_filter {
                    if e.profile_id != pid {
                        return false;
                    }
                }
                if let Some(ref orig) = origin_filter {
                    if &e.origin != orig {
                        return false;
                    }
                }
                if let Some(ref q) = query_filter {
                    let matches = e.site_name.to_ascii_lowercase().contains(q)
                        || e.url.to_ascii_lowercase().contains(q)
                        || e.origin.to_ascii_lowercase().contains(q)
                        || e.username.to_ascii_lowercase().contains(q)
                        || e.notes.to_ascii_lowercase().contains(q)
                        || e.tags
                            .iter()
                            .any(|t| t.to_ascii_lowercase().contains(q));
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        list.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then(b.updated_at.cmp(&a.updated_at))
                .then(a.site_name.cmp(&b.site_name))
        });
        list
    }

    pub fn get_entry(&self, id: &str) -> Option<PasswordEntryMeta> {
        self.entries
            .read()
            .unwrap()
            .iter()
            .find(|e| e.id == id)
            .cloned()
    }

    pub fn upsert_entry(&self, req: UpsertPasswordRequest) -> Result<PasswordEntryMeta, String> {
        let profile_id = req.profile_id.trim().to_string();
        if profile_id.is_empty() {
            return Err("profileId is required.".to_string());
        }
        let raw_url = req.url.trim().to_string();
        if raw_url.is_empty() {
            return Err("url is required.".to_string());
        }
        let username = req.username.trim().to_string();
        if username.is_empty() {
            return Err("username is required.".to_string());
        }

        let origin = normalize_origin(&raw_url);
        let site_name = {
            let trimmed = req.site_name.trim();
            if trimmed.is_empty() {
                derive_site_name(&raw_url)
            } else {
                trimmed.to_string()
            }
        };

        let now = Utc::now().to_rfc3339();
        let req_id = req
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut guard = self.entries.write().unwrap();
        let existing = req_id
            .as_deref()
            .and_then(|id| guard.iter().find(|e| e.id == id))
            .cloned();

        let id = req_id.unwrap_or_else(|| generate_slug_id("pw", &site_name, &guard));
        let secret_key = vault_secret_key(&id);

        let strength = match req.password {
            Some(ref pw) => {
                if pw.is_empty() {
                    return Err("password cannot be empty.".to_string());
                }
                self.credentials
                    .set_secret(&secret_key, pw)
                    .map_err(|e| format!("Failed to encrypt password in DPAPI: {}", e))?;
                compute_password_strength(pw)
            }
            None => {
                if let Some(ref prev) = existing {
                    let has = self.credentials.has_secret(&secret_key).unwrap_or(false);
                    if !has {
                        return Err(
                            "Existing password secret is missing from DPAPI; supply a new password."
                                .to_string(),
                        );
                    }
                    prev.strength
                } else {
                    return Err("password is required when creating a new vault entry.".to_string());
                }
            }
        };

        let entry = PasswordEntryMeta {
            id: id.clone(),
            profile_id: profile_id.clone(),
            site_name,
            url: raw_url,
            origin: origin.clone(),
            username,
            notes: req
                .notes
                .map(|n| n.trim().to_string())
                .unwrap_or_else(|| existing.as_ref().map(|e| e.notes.clone()).unwrap_or_default()),
            tags: req
                .tags
                .unwrap_or_else(|| existing.as_ref().map(|e| e.tags.clone()).unwrap_or_default()),
            favorite: req
                .favorite
                .unwrap_or_else(|| existing.as_ref().is_some_and(|e| e.favorite)),
            strength,
            created_at: existing
                .as_ref()
                .map(|e| e.created_at.clone())
                .unwrap_or_else(|| now.clone()),
            updated_at: now,
            last_used_at: existing.and_then(|e| e.last_used_at),
        };

        if let Some(pos) = guard.iter().position(|e| e.id == id) {
            guard[pos] = entry.clone();
        } else {
            guard.push(entry.clone());
        }
        Self::persist(&self.meta_path, &guard)?;
        drop(guard);

        self.log_audit(AuditLogInput {
            actor_type: AuditActorType::User,
            actor_id: "user".to_string(),
            profile_id: Some(profile_id),
            tab_id: None,
            action: "vault:upsert".to_string(),
            action_category: Some(ActionCategory::LowRisk),
            risk_level: Some(RiskLevel::Low),
            status: AuditStatus::Ok,
            error_code: None,
            details: json_to_map(json!({
                "entryId": entry.id,
                "origin": origin,
                "redacted": true,
            })),
        });

        Ok(entry)
    }

    pub fn reveal_password(
        &self,
        id: &str,
        clear_after_seconds: Option<u32>,
    ) -> Result<RevealPasswordResponse, String> {
        let entry = self
            .get_entry(id)
            .ok_or_else(|| format!("Password entry \"{}\" not found.", id))?;
        let password = self
            .credentials
            .get_secret(&vault_secret_key(id))
            .map_err(|e| format!("Failed to read DPAPI secret: {}", e))?
            .ok_or_else(|| format!("Secret for password entry \"{}\" is missing.", id))?;

        self.log_audit(AuditLogInput {
            actor_type: AuditActorType::User,
            actor_id: "user".to_string(),
            profile_id: Some(entry.profile_id.clone()),
            tab_id: None,
            action: "vault:reveal".to_string(),
            action_category: Some(ActionCategory::LowRisk),
            risk_level: Some(RiskLevel::Medium),
            status: AuditStatus::Ok,
            error_code: None,
            details: json_to_map(json!({
                "entryId": entry.id,
                "origin": entry.origin,
                "redacted": true,
            })),
        });

        Ok(RevealPasswordResponse {
            id: entry.id,
            profile_id: entry.profile_id,
            username: entry.username,
            password,
            clear_after_seconds,
        })
    }

    pub fn touch_last_used(&self, id: &str) {
        let mut guard = self.entries.write().unwrap();
        if let Some(entry) = guard.iter_mut().find(|e| e.id == id) {
            entry.last_used_at = Some(Utc::now().to_rfc3339());
            let _ = Self::persist(&self.meta_path, &guard);
        }
    }

    pub fn delete_entry(&self, id: &str) -> Result<bool, String> {
        let mut guard = self.entries.write().unwrap();
        let Some(pos) = guard.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        let removed = guard.remove(pos);
        Self::persist(&self.meta_path, &guard)?;
        drop(guard);

        let _ = self.credentials.delete_secret(&vault_secret_key(id));
        self.log_audit(AuditLogInput {
            actor_type: AuditActorType::User,
            actor_id: "user".to_string(),
            profile_id: Some(removed.profile_id),
            tab_id: None,
            action: "vault:delete".to_string(),
            action_category: Some(ActionCategory::DeleteAccountData),
            risk_level: Some(RiskLevel::Medium),
            status: AuditStatus::Ok,
            error_code: None,
            details: json_to_map(json!({
                "entryId": removed.id,
                "origin": removed.origin,
            })),
        });
        Ok(true)
    }

    pub fn generate_password(
        opts: &PasswordGeneratorOptions,
    ) -> Result<GeneratedPasswordResult, String> {
        match opts.mode {
            PasswordGeneratorMode::Random => generate_random_password(opts),
            PasswordGeneratorMode::Passphrase => generate_passphrase(opts),
        }
    }

    pub fn import_passwords(
        &self,
        req: ImportPasswordsRequest,
    ) -> Result<PasswordImportResult, String> {
        let profile_id = req.profile_id.trim().to_string();
        if profile_id.is_empty() {
            return Err("profileId is required for password import.".to_string());
        }
        let overwrite = req.overwrite_existing.unwrap_or(false);
        let mut errors = Vec::new();

        let rows: Vec<PlaintextExportEntry> = match req.format {
            PasswordExportFormat::Csv => parse_csv_entries(&req.content, &mut errors)?,
            PasswordExportFormat::Json => parse_json_entries(&req.content)?,
            PasswordExportFormat::EncryptedJson => {
                parse_encrypted_json_entries(&req.content, req.passphrase.as_deref())?
            }
        };

        let mut imported = 0u64;
        let mut updated = 0u64;
        let mut skipped = 0u64;

        let mut existing_by_key: HashMap<(String, String, String), String> = {
            let guard = self.entries.read().unwrap();
            guard
                .iter()
                .filter(|e| e.profile_id == profile_id)
                .map(|e| {
                    (
                        (
                            e.profile_id.clone(),
                            e.origin.clone(),
                            e.username.to_ascii_lowercase(),
                        ),
                        e.id.clone(),
                    )
                })
                .collect()
        };

        for (idx, row) in rows.into_iter().enumerate() {
            let url = row.url.trim().to_string();
            let username = row.username.trim().to_string();
            let password = row.password;
            if url.is_empty() || username.is_empty() || password.is_empty() {
                skipped += 1;
                errors.push(format!(
                    "Row {} skipped: missing url, username, or password.",
                    idx + 1
                ));
                continue;
            }
            let origin = normalize_origin(&url);
            let dedup_key = (
                profile_id.clone(),
                origin,
                username.to_ascii_lowercase(),
            );

            if let Some(existing_id) = existing_by_key.get(&dedup_key).cloned() {
                if !overwrite {
                    skipped += 1;
                    continue;
                }
                match self.upsert_entry(UpsertPasswordRequest {
                    id: Some(existing_id),
                    profile_id: profile_id.clone(),
                    site_name: row.site_name,
                    url,
                    username,
                    password: Some(password),
                    notes: Some(row.notes),
                    tags: if row.tags.is_empty() {
                        None
                    } else {
                        Some(row.tags)
                    },
                    favorite: Some(row.favorite),
                }) {
                    Ok(_) => updated += 1,
                    Err(e) => {
                        skipped += 1;
                        errors.push(format!("Row {} failed: {}", idx + 1, e));
                    }
                }
            } else {
                match self.upsert_entry(UpsertPasswordRequest {
                    id: None,
                    profile_id: profile_id.clone(),
                    site_name: row.site_name,
                    url,
                    username,
                    password: Some(password),
                    notes: Some(row.notes),
                    tags: if row.tags.is_empty() {
                        None
                    } else {
                        Some(row.tags)
                    },
                    favorite: Some(row.favorite),
                }) {
                    Ok(created) => {
                        existing_by_key.insert(dedup_key, created.id);
                        imported += 1;
                    }
                    Err(e) => {
                        skipped += 1;
                        errors.push(format!("Row {} failed: {}", idx + 1, e));
                    }
                }
            }
        }

        self.log_audit(AuditLogInput {
            actor_type: AuditActorType::User,
            actor_id: "user".to_string(),
            profile_id: Some(profile_id),
            tab_id: None,
            action: "vault:import".to_string(),
            action_category: Some(ActionCategory::LowRisk),
            risk_level: Some(RiskLevel::Medium),
            status: AuditStatus::Ok,
            error_code: None,
            details: json_to_map(json!({
                "format": req.format,
                "imported": imported,
                "updated": updated,
                "skipped": skipped,
            })),
        });

        Ok(PasswordImportResult {
            imported,
            updated,
            skipped,
            errors,
        })
    }

    pub fn export_passwords(
        &self,
        req: ExportPasswordsRequest,
    ) -> Result<PasswordExportResult, String> {
        let entries = self.list_entries(req.profile_id.as_deref(), None, None);
        let mut export_rows = Vec::with_capacity(entries.len());

        for meta in &entries {
            let pw = self
                .credentials
                .get_secret(&vault_secret_key(&meta.id))
                .map_err(|e| format!("Failed to read secret for {}: {}", meta.id, e))?
                .unwrap_or_default();
            export_rows.push(PlaintextExportEntry {
                id: Some(meta.id.clone()),
                profile_id: Some(meta.profile_id.clone()),
                site_name: meta.site_name.clone(),
                url: meta.url.clone(),
                username: meta.username.clone(),
                password: pw,
                notes: meta.notes.clone(),
                tags: meta.tags.clone(),
                favorite: meta.favorite,
            });
        }

        let count = export_rows.len() as u64;
        let exported_at = Utc::now().to_rfc3339();

        let (filename, content, encrypted, security_notice) = match req.format {
            PasswordExportFormat::Csv => {
                let mut csv = String::from("name,url,username,password,note\n");
                for row in &export_rows {
                    csv.push_str(&format!(
                        "{},{},{},{},{}\n",
                        csv_escape(&row.site_name),
                        csv_escape(&row.url),
                        csv_escape(&row.username),
                        csv_escape(&row.password),
                        csv_escape(&row.notes),
                    ));
                }
                (
                    "passwords-export.csv".to_string(),
                    csv,
                    false,
                    "Warning: CSV exports contain plaintext passwords. Store securely and delete after importing.".to_string(),
                )
            }
            PasswordExportFormat::Json => {
                let doc = PlaintextJsonExport {
                    version: 1,
                    exported_at,
                    entries: export_rows,
                };
                let json_str = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
                (
                    "passwords-export.json".to_string(),
                    json_str,
                    false,
                    "Warning: JSON exports contain plaintext passwords. Store securely and delete after use.".to_string(),
                )
            }
            PasswordExportFormat::EncryptedJson => {
                let passphrase_hash = req
                    .passphrase
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(hash_passphrase);
                let passphrase_protected = passphrase_hash.is_some();
                let inner = DpapiInnerPayload {
                    version: 1,
                    exported_at: exported_at.clone(),
                    passphrase_hash,
                    entries: export_rows,
                };
                let inner_bytes = serde_json::to_vec(&inner).map_err(|e| e.to_string())?;
                let cipher_bytes = protect_backup_bytes(&inner_bytes)?;
                let envelope = DpapiBackupEnvelope {
                    format: DPAPI_BACKUP_FORMAT.to_string(),
                    encrypted: true,
                    exported_at,
                    count,
                    passphrase_protected,
                    dpapi_ciphertext: BASE64_STANDARD.encode(cipher_bytes),
                };
                let env_str =
                    serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())?;
                (
                    "passwords-backup.dpapi.json".to_string(),
                    env_str,
                    true,
                    "Encrypted with Windows DPAPI for your current OS account. Zero plaintext passwords appear in this backup.".to_string(),
                )
            }
        };

        self.log_audit(AuditLogInput {
            actor_type: AuditActorType::User,
            actor_id: "user".to_string(),
            profile_id: req.profile_id,
            tab_id: None,
            action: "vault:export".to_string(),
            action_category: Some(ActionCategory::LowRisk),
            risk_level: Some(if encrypted {
                RiskLevel::Low
            } else {
                RiskLevel::High
            }),
            status: AuditStatus::Ok,
            error_code: None,
            details: json_to_map(json!({
                "format": req.format,
                "count": count,
                "encrypted": encrypted,
                "redacted": true,
            })),
        });

        Ok(PasswordExportResult {
            format: req.format,
            filename,
            count,
            content,
            encrypted,
            security_notice,
        })
    }
}

fn vault_secret_key(id: &str) -> String {
    format!("{}{}", VAULT_SECRET_PREFIX, id)
}

fn normalize_origin(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };
    if let Ok(parsed) = Url::parse(&candidate) {
        let orig = parsed.origin().ascii_serialization();
        if orig != "null" && !orig.is_empty() {
            return orig.to_ascii_lowercase();
        }
        if let Some(host) = parsed.host_str() {
            return match parsed.port() {
                Some(p) => format!("{}://{}:{}", parsed.scheme(), host.to_ascii_lowercase(), p),
                None => format!("{}://{}", parsed.scheme(), host.to_ascii_lowercase()),
            };
        }
    }
    trimmed.to_ascii_lowercase()
}

fn derive_site_name(raw_url: &str) -> String {
    let candidate = if raw_url.contains("://") {
        raw_url.to_string()
    } else {
        format!("https://{}", raw_url)
    };
    if let Ok(parsed) = Url::parse(&candidate) {
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    raw_url.trim().to_string()
}

pub fn compute_password_strength(pw: &str) -> PasswordStrength {
    let len = pw.chars().count();
    if len < 8 {
        return PasswordStrength::Weak;
    }
    let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_symbol = pw
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace());
    let has_sep = pw.chars().any(|c| c == '-' || c == '_' || c == ' ');

    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol || has_sep {
        pool += 28;
    }
    if pool == 0 {
        pool = 26;
    }

    let entropy = (len as f64) * (pool as f64).log2();
    let class_count = [has_lower, has_upper, has_digit, has_symbol || has_sep]
        .into_iter()
        .filter(|&v| v)
        .count();

    if entropy < 40.0 || (len < 10 && class_count < 2) {
        PasswordStrength::Weak
    } else if entropy < 58.0 {
        PasswordStrength::Fair
    } else if entropy < 78.0 {
        PasswordStrength::Good
    } else {
        PasswordStrength::Strong
    }
}

fn hash_passphrase(passphrase: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ai-browser-vault-backup-v1:");
    hasher.update(passphrase.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(windows)]
fn protect_backup_bytes(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    browser_platform::dpapi_protect(plaintext).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn protect_backup_bytes(_plaintext: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI backup encryption is only supported on Windows.".to_string())
}

#[cfg(windows)]
fn unprotect_backup_bytes(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    browser_platform::dpapi_unprotect(ciphertext).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn unprotect_backup_bytes(_ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI backup decryption is only supported on Windows.".to_string())
}

#[cfg(windows)]
pub(crate) fn fill_csprng(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).map_err(|_| "Random buffer too large".to_string())?,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(format!(
            "OS CSPRNG BCryptGenRandom failed: NTSTATUS 0x{:08x}",
            status as u32
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn fill_csprng(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    let mut f = fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    f.read_exact(buf).map_err(|e| e.to_string())
}

fn csprng_u32() -> Result<u32, String> {
    let mut bytes = [0u8; 4];
    fill_csprng(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn csprng_index(len: usize) -> Result<usize, String> {
    if len <= 1 {
        return Ok(0);
    }
    let n = len as u64;
    let space = u32::MAX as u64 + 1;
    let limit = space - (space % n);
    loop {
        let v = csprng_u32()? as u64;
        if v < limit {
            return Ok((v % n) as usize);
        }
    }
}

fn fisher_yates_shuffle<T>(slice: &mut [T]) -> Result<(), String> {
    for i in (1..slice.len()).rev() {
        let j = csprng_index(i + 1)?;
        slice.swap(i, j);
    }
    Ok(())
}

fn generate_random_password(
    opts: &PasswordGeneratorOptions,
) -> Result<GeneratedPasswordResult, String> {
    let length = opts.length.unwrap_or(20).clamp(8, 128) as usize;
    let exclude_ambiguous = opts.exclude_ambiguous.unwrap_or(true);
    let use_upper = opts.uppercase.unwrap_or(true);
    let use_lower = opts.lowercase.unwrap_or(true);
    let use_numbers = opts.numbers.unwrap_or(true);
    let use_symbols = opts.symbols.unwrap_or(true);

    let upper_chars: &[u8] = if exclude_ambiguous {
        b"ABCDEFGHJKLMNPQRSTUVWXYZ"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    };
    let lower_chars: &[u8] = if exclude_ambiguous {
        b"abcdefghijkmnopqrstuvwxyz"
    } else {
        b"abcdefghijklmnopqrstuvwxyz"
    };
    let number_chars: &[u8] = if exclude_ambiguous {
        b"23456789"
    } else {
        b"0123456789"
    };
    let symbol_chars: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";

    let mut classes: Vec<&[u8]> = Vec::new();
    if use_upper {
        classes.push(upper_chars);
    }
    if use_lower {
        classes.push(lower_chars);
    }
    if use_numbers {
        classes.push(number_chars);
    }
    if use_symbols {
        classes.push(symbol_chars);
    }
    if classes.is_empty() {
        return Err("Select at least one character class for password generation.".to_string());
    }

    let mut combined: Vec<u8> = Vec::new();
    for class in &classes {
        combined.extend_from_slice(class);
    }

    let mut out: Vec<u8> = Vec::with_capacity(length);
    for class in &classes {
        if out.len() < length {
            let idx = csprng_index(class.len())?;
            out.push(class[idx]);
        }
    }
    while out.len() < length {
        let idx = csprng_index(combined.len())?;
        out.push(combined[idx]);
    }

    fisher_yates_shuffle(&mut out)?;
    let password = String::from_utf8(out).map_err(|e| e.to_string())?;
    let entropy = (length as f64) * (combined.len() as f64).log2();
    let entropy_bits = (entropy * 10.0).round() / 10.0;
    let strength = compute_password_strength(&password);

    Ok(GeneratedPasswordResult {
        password,
        entropy_bits,
        strength,
    })
}

fn generate_passphrase(
    opts: &PasswordGeneratorOptions,
) -> Result<GeneratedPasswordResult, String> {
    let word_count = opts.word_count.unwrap_or(4).clamp(3, 12) as usize;
    let separator = opts.separator.as_deref().unwrap_or("-");
    let capitalize = opts.capitalize.unwrap_or(true);
    let include_number = opts.include_number.unwrap_or(true);

    let mut words = Vec::with_capacity(word_count);
    for _ in 0..word_count {
        let idx = csprng_index(PASSPHRASE_WORDS.len())?;
        let raw = PASSPHRASE_WORDS[idx];
        if capitalize {
            let mut chars = raw.chars();
            let first = chars.next().map(|c| c.to_ascii_uppercase());
            let mut w = String::with_capacity(raw.len());
            if let Some(ch) = first {
                w.push(ch);
            }
            w.push_str(chars.as_str());
            words.push(w);
        } else {
            words.push(raw.to_string());
        }
    }

    if include_number && !words.is_empty() {
        let target_idx = csprng_index(words.len())?;
        let num = 10 + csprng_index(90)?;
        words[target_idx].push_str(&num.to_string());
    }

    let password = words.join(separator);
    let base_entropy = (word_count as f64) * (PASSPHRASE_WORDS.len() as f64).log2();
    let num_entropy = if include_number {
        (90.0f64).log2()
    } else {
        0.0
    };
    let entropy_bits = ((base_entropy + num_entropy) * 10.0).round() / 10.0;
    let strength = compute_password_strength(&password);

    Ok(GeneratedPasswordResult {
        password,
        entropy_bits,
        strength,
    })
}

fn csv_escape(val: &str) -> String {
    if val.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
    }
}

fn parse_rfc4180_csv(input: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => {
                    in_quotes = true;
                }
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut field));
                    if !(current_row.len() == 1 && current_row[0].is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut field));
                    if !(current_row.len() == 1 && current_row[0].is_empty()) {
                        rows.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }

    if !field.is_empty() || !current_row.is_empty() {
        current_row.push(field);
        if !(current_row.len() == 1 && current_row[0].is_empty()) {
            rows.push(current_row);
        }
    }
    rows
}

fn parse_csv_entries(
    content: &str,
    _errors: &mut Vec<String>,
) -> Result<Vec<PlaintextExportEntry>, String> {
    let trimmed = content.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("CSV content is empty.".to_string());
    }
    let rows = parse_rfc4180_csv(trimmed);
    if rows.is_empty() {
        return Err("No rows found in CSV.".to_string());
    }

    let headers: Vec<String> = rows[0]
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let find_col = |names: &[&str]| -> Option<usize> {
        headers
            .iter()
            .position(|h| names.iter().any(|n| h == n))
    };

    let idx_name = find_col(&["name", "title", "site", "site_name", "sitename"]);
    let idx_url = find_col(&["url", "origin", "login_uri", "website", "uri"]);
    let idx_user = find_col(&["username", "login_username", "user", "login", "email"]);
    let idx_pass = find_col(&["password", "login_password", "pass", "secret"]);
    let idx_note = find_col(&["note", "notes", "comments"]);

    if idx_url.is_none() || idx_user.is_none() || idx_pass.is_none() {
        return Err(
            "CSV header must include url, username, and password columns (Chrome/Edge/Bitwarden format).".to_string(),
        );
    }

    let mut out = Vec::with_capacity(rows.len().saturating_sub(1));
    for row in rows.into_iter().skip(1) {
        let get = |idx: Option<usize>| -> String {
            idx.and_then(|i| row.get(i))
                .map(|s| s.to_string())
                .unwrap_or_default()
        };
        out.push(PlaintextExportEntry {
            id: None,
            profile_id: None,
            site_name: get(idx_name),
            url: get(idx_url),
            username: get(idx_user),
            password: get(idx_pass),
            notes: get(idx_note),
            tags: Vec::new(),
            favorite: false,
        });
    }
    Ok(out)
}

fn parse_json_entries(content: &str) -> Result<Vec<PlaintextExportEntry>, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("JSON content is empty.".to_string());
    }
    if let Ok(list) = serde_json::from_str::<Vec<PlaintextExportEntry>>(trimmed) {
        return Ok(list);
    }
    let val: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON: {}", e))?;
    if let Some(arr) = val.get("entries").or_else(|| val.get("items")) {
        serde_json::from_value::<Vec<PlaintextExportEntry>>(arr.clone())
            .map_err(|e| format!("Invalid entries array in JSON: {}", e))
    } else {
        Err("Expected a JSON array or an object containing an 'entries' array.".to_string())
    }
}

fn parse_encrypted_json_entries(
    content: &str,
    passphrase: Option<&str>,
) -> Result<Vec<PlaintextExportEntry>, String> {
    let envelope: DpapiBackupEnvelope = serde_json::from_str(content.trim())
        .map_err(|e| format!("Invalid encrypted vault JSON envelope: {}", e))?;
    if envelope.format != DPAPI_BACKUP_FORMAT || !envelope.encrypted {
        return Err(format!(
            "Unsupported encrypted backup format \"{}\".",
            envelope.format
        ));
    }
    let cipher_bytes = BASE64_STANDARD
        .decode(envelope.dpapi_ciphertext.trim())
        .map_err(|e| format!("Invalid base64 ciphertext in backup: {}", e))?;
    let plain_bytes = unprotect_backup_bytes(&cipher_bytes)?;
    let inner: DpapiInnerPayload = serde_json::from_slice(&plain_bytes)
        .map_err(|e| format!("Corrupt decrypted backup payload: {}", e))?;

    if let Some(expected_hash) = inner.passphrase_hash {
        let supplied = passphrase
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "This encrypted backup requires a passphrase.".to_string())?;
        if hash_passphrase(supplied) != expected_hash {
            return Err("Incorrect passphrase for encrypted backup.".to_string());
        }
    }
    Ok(inner.entries)
}

const PASSPHRASE_WORDS: &[&str] = &[
    "anchor", "apricot", "arbor", "archer", "arctic", "arrow", "aspen", "atlas", "autumn", "badge",
    "bamboo", "banyan", "beacon", "beaver", "bison", "blaze", "blossom", "boulder", "breeze", "bridge",
    "bronze", "brook", "canyon", "carbon", "cardinal", "cascade", "cedar", "chalice", "chapel", "cinder",
    "citadel", "citron", "clover", "cobalt", "comet", "compass", "condor", "copper", "coral", "cougar",
    "crater", "creek", "crest", "crimson", "crystal", "cypress", "dagger", "dawn", "delta", "desert",
    "dolphin", "drift", "dune", "eagle", "echo", "eclipse", "elm", "emerald", "ember", "empire",
    "falcon", "fern", "fiddle", "fjord", "flint", "flora", "forest", "forge", "fossil", "fountain",
    "frost", "galaxy", "garnet", "gazelle", "geyser", "glacier", "granite", "griffin", "grove", "harbor",
    "hawk", "hazel", "heather", "horizon", "indigo", "iris", "island", "ivory", "jade", "jaguar",
    "jasper", "juniper", "kestrel", "keystone", "lagoon", "lantern", "larch", "lark", "laurel", "ledger",
    "lichen", "lighthouse", "linden", "lotus", "lunar", "lynx", "magnet", "maple", "marble", "meadow",
    "mercury", "mesa", "meteor", "mist", "monarch", "moss", "nebula", "nectar", "nimbus", "north",
    "oasis", "obsidian", "ocean", "ochre", "olive", "onyx", "opal", "orbit", "orchid", "oriole",
    "osprey", "otter", "paladin", "panther", "pebble", "pelican", "pepper", "phantom", "phoenix", "pine",
    "pioneer", "planet", "plaza", "plover", "polar", "poplar", "prairie", "prism", "puma", "quartz",
    "quiver", "radish", "rapids", "raven", "redwood", "reef", "ridge", "river", "robin", "rocket",
    "rowan", "ruby", "saffron", "sage", "salmon", "sapphire", "saturn", "scarlet", "sequoia", "shadow",
    "shale", "shelter", "sierra", "silver", "skylark", "slate", "solstice", "sparrow", "spruce", "starlight",
    "summit", "sunflower", "sunset", "swift", "sycamore", "talon", "tamarind", "tempest", "terrace", "thistle",
    "thunder", "timber", "topaz", "torrent", "trail", "trident", "tundra", "tunnel", "umbra", "valley",
    "velvet", "verdant", "vertex", "vessel", "violet", "voyager", "walnut", "waterfall", "willow", "zenith",
];
