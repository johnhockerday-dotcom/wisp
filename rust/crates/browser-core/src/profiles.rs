use crate::types::{ErrorCode, Profile};
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("{code}: {message}")]
    Control {
        code: ErrorCode,
        message: String,
        matches: Option<Vec<Profile>>,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfilesStoreData {
    active_profile_id: Option<String>,
    profiles: Vec<Profile>,
}

#[derive(Debug, Clone, Default)]
pub struct CreateProfileOptions {
    pub name: String,
    pub user_agent: Option<String>,
    pub data_saver_enabled: Option<bool>,
    pub adblock_enabled: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateProfilePatch {
    pub name: Option<String>,
    pub user_agent: Option<Option<String>>,
    pub vpn_config_id: Option<Option<String>>,
    pub data_saver_enabled: Option<bool>,
    pub adblock_enabled: Option<bool>,
}

pub type ResolveProfileResult = Result<Profile, ProfileResolveError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileResolveError {
    pub code: ErrorCode,
    pub message: String,
    pub matches: Vec<Profile>,
}

pub struct ProfileManager {
    file_path: PathBuf,
    data: ProfilesStoreData,
}

impl ProfileManager {
    pub fn new(user_data_dir: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let dir = user_data_dir.as_ref();
        fs::create_dir_all(dir)?;
        let file_path = dir.join("profiles.json");
        let data = Self::load_or_init(&file_path)?;
        Ok(Self { file_path, data })
    }

    fn load_or_init(file_path: &Path) -> Result<ProfilesStoreData, ProfileError> {
        if file_path.exists() {
            if let Ok(raw) = fs::read_to_string(file_path) {
                if let Ok(parsed) = serde_json::from_str::<ProfilesStoreData>(&raw) {
                    if !parsed.profiles.is_empty() {
                        let profiles: Vec<Profile> = parsed
                            .profiles
                            .into_iter()
                            .map(Self::normalize_profile)
                            .collect();
                        let active_id = parsed
                            .active_profile_id
                            .filter(|id| profiles.iter().any(|p| &p.id == id))
                            .unwrap_or_else(|| profiles[0].id.clone());
                        return Ok(ProfilesStoreData {
                            active_profile_id: Some(active_id),
                            profiles,
                        });
                    }
                }
            }
        }

        let now = Utc::now().to_rfc3339();
        let default_profile = Profile {
            id: "prof_personal".to_string(),
            name: "Personal".to_string(),
            partition: "persist:profile-prof_personal".to_string(),
            created_at: now.clone(),
            updated_at: now,
            is_active: Some(true),
            vpn_config_id: None,
            data_saver_enabled: Some(false),
            adblock_enabled: Some(true),
            user_agent: None,
        };
        let initial = ProfilesStoreData {
            active_profile_id: Some(default_profile.id.clone()),
            profiles: vec![default_profile],
        };
        Self::persist_to(file_path, &initial)?;
        Ok(initial)
    }

    fn normalize_profile(mut p: Profile) -> Profile {
        if p.partition.is_empty() {
            p.partition = format!("persist:profile-{}", p.id);
        }
        p.data_saver_enabled = Some(p.data_saver_enabled.unwrap_or(false));
        p.adblock_enabled = Some(p.adblock_enabled.unwrap_or(true));
        p
    }

    fn persist(&self) -> Result<(), ProfileError> {
        Self::persist_to(&self.file_path, &self.data)
    }

    fn persist_to(file_path: &Path, data: &ProfilesStoreData) -> Result<(), ProfileError> {
        if let Some(dir) = file_path.parent() {
            fs::create_dir_all(dir)?;
        }
        let serialized = serde_json::to_string_pretty(data)
            .map_err(|e| ProfileError::Validation(e.to_string()))?;
        let tmp_name = format!(
            "{}.{}.{}.tmp",
            file_path.file_name().and_then(|s| s.to_str()).unwrap_or("profiles.json"),
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = file_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        fs::write(&tmp_path, serialized)?;
        if let Err(err) = fs::rename(&tmp_path, file_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }

    fn generate_profile_id(&self, name: &str) -> String {
        let mut slug = String::new();
        let mut last_underscore = true;
        for ch in name.trim().to_lowercase().chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch);
                last_underscore = false;
            } else if !last_underscore {
                slug.push('_');
                last_underscore = true;
            }
        }
        let slug = slug.trim_matches('_');
        let slug: String = slug.chars().take(24).collect();
        let slug = if slug.is_empty() { "profile" } else { &slug };
        let base_id = format!("prof_{}", slug);

        if !self.data.profiles.iter().any(|p| p.id == base_id) {
            return base_id;
        }

        let mut rng = rand::thread_rng();
        for _ in 0..10 {
            let mut bytes = [0u8; 2];
            rng.fill_bytes(&mut bytes);
            let candidate = format!("{}_{}", base_id, hex::encode(bytes));
            if !self.data.profiles.iter().any(|p| p.id == candidate) {
                return candidate;
            }
        }

        format!("{}_{}", base_id, Utc::now().timestamp_millis())
    }

    fn with_active_flag(&self, mut profile: Profile) -> Profile {
        profile.is_active = Some(
            self.data
                .active_profile_id
                .as_deref()
                .is_some_and(|id| id == profile.id),
        );
        profile
    }

    pub fn list_profiles(&self) -> Vec<Profile> {
        self.data
            .profiles
            .iter()
            .cloned()
            .map(|p| self.with_active_flag(p))
            .collect()
    }

    pub fn get_active_profile(&self) -> Option<Profile> {
        if let Some(active_id) = &self.data.active_profile_id {
            if let Some(found) = self.data.profiles.iter().find(|p| &p.id == active_id) {
                return Some(self.with_active_flag(found.clone()));
            }
        }
        self.data
            .profiles
            .first()
            .cloned()
            .map(|p| self.with_active_flag(p))
    }

    pub fn get_profile(&self, id_or_name: &str) -> Option<Profile> {
        let trimmed = id_or_name.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(by_id) = self.data.profiles.iter().find(|p| p.id == trimmed) {
            return Some(self.with_active_flag(by_id.clone()));
        }
        let lower = trimmed.to_lowercase();
        self.data
            .profiles
            .iter()
            .find(|p| p.name.to_lowercase() == lower)
            .cloned()
            .map(|p| self.with_active_flag(p))
    }

    pub fn resolve_profile_strict(&self, id_or_name: Option<&str>) -> ResolveProfileResult {
        let trimmed = id_or_name.map(str::trim).unwrap_or("");
        if trimmed.is_empty() {
            return Err(ProfileResolveError {
                code: ErrorCode::ProfileRequired,
                message: "Explicit profile ID or name is required for this operation.".to_string(),
                matches: Vec::new(),
            });
        }

        if let Some(exact_id) = self.data.profiles.iter().find(|p| p.id == trimmed) {
            return Ok(self.with_active_flag(exact_id.clone()));
        }

        let lower = trimmed.to_lowercase();
        let exact_name_matches: Vec<Profile> = self
            .data
            .profiles
            .iter()
            .filter(|p| p.name.to_lowercase() == lower)
            .cloned()
            .collect();

        if exact_name_matches.len() == 1 {
            return Ok(self.with_active_flag(exact_name_matches[0].clone()));
        }
        if exact_name_matches.len() > 1 {
            let desc: Vec<String> = exact_name_matches
                .iter()
                .map(|p| format!("{} ({})", p.name, p.id))
                .collect();
            return Err(ProfileResolveError {
                code: ErrorCode::AmbiguousProfile,
                message: format!(
                    "Profile selector \"{}\" matched multiple profiles: {}",
                    trimmed,
                    desc.join(", ")
                ),
                matches: exact_name_matches
                    .into_iter()
                    .map(|p| self.with_active_flag(p))
                    .collect(),
            });
        }

        let partial_matches: Vec<Profile> = self
            .data
            .profiles
            .iter()
            .filter(|p| {
                p.name.to_lowercase().contains(&lower) || p.id.to_lowercase().contains(&lower)
            })
            .cloned()
            .collect();

        if partial_matches.len() == 1 {
            return Ok(self.with_active_flag(partial_matches[0].clone()));
        }
        if partial_matches.len() > 1 {
            let desc: Vec<String> = partial_matches
                .iter()
                .map(|p| format!("{} ({})", p.name, p.id))
                .collect();
            return Err(ProfileResolveError {
                code: ErrorCode::AmbiguousProfile,
                message: format!(
                    "Profile selector \"{}\" is ambiguous and matches: {}",
                    trimmed,
                    desc.join(", ")
                ),
                matches: partial_matches
                    .into_iter()
                    .map(|p| self.with_active_flag(p))
                    .collect(),
            });
        }

        Err(ProfileResolveError {
            code: ErrorCode::ProfileNotFound,
            message: format!("No profile found matching \"{}\".", trimmed),
            matches: Vec::new(),
        })
    }

    pub fn create_profile(&mut self, options: CreateProfileOptions) -> Result<Profile, ProfileError> {
        let name = options.name.trim().to_string();
        if name.is_empty() {
            return Err(ProfileError::Validation(
                "Profile name must be a non-empty string.".to_string(),
            ));
        }

        let now = Utc::now().to_rfc3339();
        let id = self.generate_profile_id(&name);
        let profile = Profile {
            id: id.clone(),
            name,
            partition: format!("persist:profile-{}", id),
            created_at: now.clone(),
            updated_at: now,
            is_active: Some(false),
            vpn_config_id: None,
            data_saver_enabled: Some(options.data_saver_enabled.unwrap_or(false)),
            adblock_enabled: Some(options.adblock_enabled.unwrap_or(true)),
            user_agent: options
                .user_agent
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        };

        self.data.profiles.push(profile.clone());
        if self.data.active_profile_id.is_none() {
            self.data.active_profile_id = Some(profile.id.clone());
        }
        self.persist()?;
        Ok(self.with_active_flag(profile))
    }

    pub fn update_profile(
        &mut self,
        id: &str,
        patch: UpdateProfilePatch,
    ) -> Result<Option<Profile>, ProfileError> {
        let Some(idx) = self.data.profiles.iter().position(|p| p.id == id) else {
            return Ok(None);
        };

        let current = self.data.profiles[idx].clone();
        let next_name = match patch.name {
            Some(n) => {
                let t = n.trim();
                if t.is_empty() {
                    current.name.clone()
                } else {
                    t.to_string()
                }
            }
            None => current.name.clone(),
        };

        let updated = Profile {
            id: current.id,
            name: next_name,
            partition: current.partition,
            created_at: current.created_at,
            updated_at: Utc::now().to_rfc3339(),
            is_active: current.is_active,
            vpn_config_id: patch.vpn_config_id.unwrap_or(current.vpn_config_id),
            data_saver_enabled: Some(
                patch
                    .data_saver_enabled
                    .unwrap_or_else(|| current.data_saver_enabled.unwrap_or(false)),
            ),
            adblock_enabled: Some(
                patch
                    .adblock_enabled
                    .unwrap_or_else(|| current.adblock_enabled.unwrap_or(true)),
            ),
            user_agent: patch.user_agent.unwrap_or(current.user_agent),
        };

        self.data.profiles[idx] = updated.clone();
        self.persist()?;
        Ok(Some(self.with_active_flag(updated)))
    }

    pub fn delete_profile(&mut self, id: &str) -> Result<bool, ProfileError> {
        let Some(idx) = self.data.profiles.iter().position(|p| p.id == id) else {
            return Ok(false);
        };
        if self.data.profiles.len() <= 1 {
            return Err(ProfileError::Validation(
                "Cannot delete the last remaining browser profile.".to_string(),
            ));
        }

        self.data.profiles.remove(idx);
        if self.data.active_profile_id.as_deref() == Some(id) {
            self.data.active_profile_id = self.data.profiles.first().map(|p| p.id.clone());
        }
        self.persist()?;
        Ok(true)
    }

    pub fn set_active_profile(&mut self, id_or_name: &str) -> Result<Profile, ProfileError> {
        let resolved = self.resolve_profile_strict(Some(id_or_name)).map_err(|e| {
            ProfileError::Control {
                code: e.code,
                message: e.message,
                matches: if e.matches.is_empty() {
                    None
                } else {
                    Some(e.matches)
                },
            }
        })?;
        self.data.active_profile_id = Some(resolved.id.clone());
        self.persist()?;
        Ok(self.with_active_flag(resolved))
    }
}
