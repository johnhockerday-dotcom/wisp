use crate::protocol::CreateAgentRequest;
use crate::types::{ActionCategory, AgentCreateResult, AgentPrincipal};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const BUILTIN_SIDEBAR_AGENT_ID: &str = "agent_builtin_sidebar";

const DEFAULT_HIGH_RISK_APPROVALS: &[ActionCategory] = &[
    ActionCategory::SendMessage,
    ActionCategory::SubmitPayment,
    ActionCategory::DeleteAccountData,
];

const DEFAULT_SIDEBAR_ACTIONS: &[ActionCategory] = &[
    ActionCategory::LowRisk,
    ActionCategory::SendMessage,
    ActionCategory::SubmitPayment,
    ActionCategory::DeleteAccountData,
];

#[derive(Debug, Error)]
pub enum AgentRegistryError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredAgentRecord {
    id: String,
    name: String,
    allowed_profile_ids: Vec<String>,
    allowed_actions: Vec<ActionCategory>,
    requires_approval_for: Vec<ActionCategory>,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_salt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgentsStoreFile {
    version: u32,
    agents: Vec<StoredAgentRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateAgentGrantsPatch {
    pub allowed_profile_ids: Option<Vec<String>>,
    pub allowed_actions: Option<Vec<ActionCategory>>,
    pub requires_approval_for: Option<Vec<ActionCategory>>,
}

fn dedupe_strings(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn dedupe_actions(items: impl IntoIterator<Item = ActionCategory>) -> Vec<ActionCategory> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item) {
            out.push(item);
        }
    }
    out
}

fn hash_agent_token(salt: &str, token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn timing_safe_hex_equals(a_hex: &str, b_hex: &str) -> bool {
    let Ok(a_bytes) = hex::decode(a_hex) else {
        return false;
    };
    let Ok(b_bytes) = hex::decode(b_hex) else {
        return false;
    };
    if a_bytes.is_empty() || a_bytes.len() != b_bytes.len() {
        return false;
    }
    bool::from(a_bytes.ct_eq(&b_bytes))
}

fn to_public_principal(record: &StoredAgentRecord) -> AgentPrincipal {
    AgentPrincipal {
        id: record.id.clone(),
        name: record.name.clone(),
        allowed_profile_ids: record.allowed_profile_ids.clone(),
        allowed_actions: record.allowed_actions.clone(),
        requires_approval_for: record.requires_approval_for.clone(),
        created_at: record.created_at.clone(),
        last_used_at: record.last_used_at.clone(),
        revoked: record.revoked,
    }
}

pub struct AgentRegistry {
    store_path: PathBuf,
    order: Vec<String>,
    agents: HashMap<String, StoredAgentRecord>,
}

impl AgentRegistry {
    pub fn new(data_dir: impl AsRef<Path>) -> Result<Self, AgentRegistryError> {
        let dir = data_dir.as_ref();
        fs::create_dir_all(dir)?;
        let mut registry = Self {
            store_path: dir.join("agents.json"),
            order: Vec::new(),
            agents: HashMap::new(),
        };
        registry.load();
        registry.ensure_builtin_sidebar_agent()?;
        Ok(registry)
    }

    fn load(&mut self) {
        if !self.store_path.exists() {
            return;
        }
        let Ok(raw) = fs::read_to_string(&self.store_path) else {
            return;
        };
        if raw.trim().is_empty() {
            return;
        }
        let Ok(parsed) = serde_json::from_str::<AgentsStoreFile>(&raw) else {
            return;
        };

        for mut item in parsed.agents {
            if item.id.is_empty() || item.name.is_empty() {
                continue;
            }
            item.allowed_profile_ids = dedupe_strings(
                item.allowed_profile_ids
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
            if item.allowed_actions.is_empty() {
                item.allowed_actions = vec![ActionCategory::LowRisk];
            } else {
                item.allowed_actions = dedupe_actions(item.allowed_actions);
            }
            item.requires_approval_for = dedupe_actions(item.requires_approval_for);
            if !self.agents.contains_key(&item.id) {
                self.order.push(item.id.clone());
            }
            self.agents.insert(item.id.clone(), item);
        }
    }

    fn persist(&self) -> Result<(), AgentRegistryError> {
        let ordered_agents: Vec<StoredAgentRecord> = self
            .order
            .iter()
            .filter_map(|id| self.agents.get(id).cloned())
            .collect();
        let payload = AgentsStoreFile {
            version: 1,
            agents: ordered_agents,
        };
        let serialized = format!(
            "{}\n",
            serde_json::to_string_pretty(&payload)
                .map_err(|e| AgentRegistryError::Validation(e.to_string()))?
        );

        let tmp_name = format!(
            "agents.json.{}.{}.tmp",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = self
            .store_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);

        fs::write(&tmp_path, &serialized)?;
        if fs::rename(&tmp_path, &self.store_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            fs::write(&self.store_path, &serialized)?;
        }
        Ok(())
    }

    fn ensure_builtin_sidebar_agent(&mut self) -> Result<(), AgentRegistryError> {
        if self.agents.contains_key(BUILTIN_SIDEBAR_AGENT_ID) {
            return Ok(());
        }
        let record = StoredAgentRecord {
            id: BUILTIN_SIDEBAR_AGENT_ID.to_string(),
            name: "Built-in AI Sidebar".to_string(),
            allowed_profile_ids: vec!["*".to_string()],
            allowed_actions: DEFAULT_SIDEBAR_ACTIONS.to_vec(),
            requires_approval_for: DEFAULT_HIGH_RISK_APPROVALS.to_vec(),
            created_at: Utc::now().to_rfc3339(),
            last_used_at: None,
            revoked: Some(false),
            token_salt: None,
            token_hash: None,
        };
        self.order.push(record.id.clone());
        self.agents.insert(record.id.clone(), record);
        self.persist()?;
        Ok(())
    }

    pub fn create_agent(
        &mut self,
        req: CreateAgentRequest,
    ) -> Result<AgentCreateResult, AgentRegistryError> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(AgentRegistryError::Validation(
                "Agent name is required.".to_string(),
            ));
        }

        let mut rng = rand::thread_rng();
        let mut id_bytes = [0u8; 6];
        rng.fill_bytes(&mut id_bytes);
        let id = format!("agent_{}", hex::encode(id_bytes));

        let mut tok_bytes = [0u8; 24];
        rng.fill_bytes(&mut tok_bytes);
        let token = format!("agtok_{}", URL_SAFE_NO_PAD.encode(tok_bytes));

        let mut salt_bytes = [0u8; 16];
        rng.fill_bytes(&mut salt_bytes);
        let token_salt = hex::encode(salt_bytes);
        let token_hash = hash_agent_token(&token_salt, &token);

        let allowed_profile_ids = dedupe_strings(
            req.allowed_profile_ids
                .into_iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty()),
        );
        let allowed_actions = if req.allowed_actions.is_empty() {
            vec![ActionCategory::LowRisk]
        } else {
            dedupe_actions(req.allowed_actions)
        };
        let requires_approval_for = match req.requires_approval_for {
            Some(items) => dedupe_actions(items),
            None => DEFAULT_HIGH_RISK_APPROVALS.to_vec(),
        };

        let record = StoredAgentRecord {
            id: id.clone(),
            name,
            allowed_profile_ids,
            allowed_actions,
            requires_approval_for,
            created_at: Utc::now().to_rfc3339(),
            last_used_at: None,
            revoked: Some(false),
            token_salt: Some(token_salt),
            token_hash: Some(token_hash),
        };

        let principal = to_public_principal(&record);
        self.order.push(id.clone());
        self.agents.insert(id, record);
        self.persist()?;

        Ok(AgentCreateResult {
            agent: principal,
            token,
        })
    }

    pub fn list_agents(&self) -> Vec<AgentPrincipal> {
        self.order
            .iter()
            .filter_map(|id| self.agents.get(id))
            .map(to_public_principal)
            .collect()
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<AgentPrincipal> {
        self.agents.get(agent_id).map(to_public_principal)
    }

    pub fn authenticate(&mut self, token: &str) -> Option<AgentPrincipal> {
        if token.is_empty() {
            return None;
        }

        let mut matched_id: Option<String> = None;
        for id in &self.order {
            if let Some(record) = self.agents.get(id) {
                if let (Some(salt), Some(stored_hash)) = (&record.token_salt, &record.token_hash) {
                    let candidate_hash = hash_agent_token(salt, token);
                    if timing_safe_hex_equals(&candidate_hash, stored_hash) {
                        if record.revoked == Some(true) {
                            return None;
                        }
                        matched_id = Some(id.clone());
                        break;
                    }
                }
            }
        }

        let id = matched_id?;
        if let Some(record) = self.agents.get_mut(&id) {
            record.last_used_at = Some(Utc::now().to_rfc3339());
        }
        let _ = self.persist();
        self.agents.get(&id).map(to_public_principal)
    }

    pub fn revoke_agent(&mut self, agent_id: &str) -> Option<AgentPrincipal> {
        {
            let record = self.agents.get_mut(agent_id)?;
            record.revoked = Some(true);
        }
        let _ = self.persist();
        self.agents.get(agent_id).map(to_public_principal)
    }

    pub fn update_agent_grants(
        &mut self,
        agent_id: &str,
        patch: UpdateAgentGrantsPatch,
    ) -> Option<AgentPrincipal> {
        {
            let record = self.agents.get_mut(agent_id)?;
            if let Some(profiles) = patch.allowed_profile_ids {
                record.allowed_profile_ids = dedupe_strings(
                    profiles
                        .into_iter()
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty()),
                );
            }
            if let Some(actions) = patch.allowed_actions {
                record.allowed_actions = dedupe_actions(actions);
            }
            if let Some(approvals) = patch.requires_approval_for {
                record.requires_approval_for = dedupe_actions(approvals);
            }
        }
        let _ = self.persist();
        self.agents.get(agent_id).map(to_public_principal)
    }

    pub fn can_access_profile(agent: &AgentPrincipal, profile_id: &str) -> bool {
        if agent.revoked == Some(true) {
            return false;
        }
        agent
            .allowed_profile_ids
            .iter()
            .any(|p| p == "*" || p == profile_id)
    }

    pub fn can_perform_action(agent: &AgentPrincipal, category: ActionCategory) -> bool {
        if agent.revoked == Some(true) {
            return false;
        }
        agent.allowed_actions.contains(&category)
    }
}
