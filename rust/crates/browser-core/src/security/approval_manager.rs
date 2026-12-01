use crate::protocol::ApprovalDecision;
use crate::types::{ActionCategory, ApprovalRequest, ApprovalStatus, RiskLevel};
use chrono::Utc;
use rand::RngCore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{oneshot, Notify};

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("Approval request \"{0}\" not found.")]
    NotFound(String),
}

#[derive(Debug, Clone)]
pub struct CreateApprovalInput {
    pub agent_id: String,
    pub agent_name: Option<String>,
    pub profile_id: String,
    pub tab_id: Option<String>,
    pub action_category: ActionCategory,
    pub risk_level: RiskLevel,
    pub summary: String,
    pub target_url: Option<String>,
    pub target_selector: Option<String>,
    pub target_text: Option<String>,
}

#[derive(Debug, Clone)]
struct StoredApproval {
    request: ApprovalRequest,
    consumed: bool,
    consumed_at: Option<String>,
}

struct InnerState {
    order: Vec<String>,
    approvals: HashMap<String, StoredApproval>,
    notifiers: HashMap<String, Arc<Notify>>,
    oneshot_waiters: HashMap<String, Vec<oneshot::Sender<ApprovalRequest>>>,
}

#[derive(Clone)]
pub struct ApprovalManager {
    default_timeout_ms: u64,
    inner: Arc<Mutex<InnerState>>,
}

impl Default for ApprovalManager {
    fn default() -> Self {
        Self::new(60_000)
    }
}

impl ApprovalManager {
    pub fn new(default_timeout_ms: u64) -> Self {
        let timeout = if default_timeout_ms > 0 {
            default_timeout_ms
        } else {
            60_000
        };
        Self {
            default_timeout_ms: timeout,
            inner: Arc::new(Mutex::new(InnerState {
                order: Vec::new(),
                approvals: HashMap::new(),
                notifiers: HashMap::new(),
                oneshot_waiters: HashMap::new(),
            })),
        }
    }

    pub fn list_approvals(&self, status: Option<ApprovalStatus>) -> Vec<ApprovalRequest> {
        let guard = self.inner.lock().unwrap();
        guard
            .order
            .iter()
            .rev()
            .filter_map(|id| guard.approvals.get(id))
            .filter(|stored| status.is_none_or(|s| stored.request.status == s))
            .map(|stored| stored.request.clone())
            .collect()
    }

    pub fn get_approval(&self, id: &str) -> Option<ApprovalRequest> {
        let guard = self.inner.lock().unwrap();
        guard.approvals.get(id).map(|s| s.request.clone())
    }

    pub fn create_pending_approval(&self, input: CreateApprovalInput) -> ApprovalRequest {
        let mut bytes = [0u8; 6];
        rand::thread_rng().fill_bytes(&mut bytes);
        let id = format!("appr_{}", hex::encode(bytes));

        let req = ApprovalRequest {
            id: id.clone(),
            agent_id: input.agent_id,
            agent_name: input.agent_name,
            profile_id: input.profile_id,
            tab_id: input.tab_id,
            action_category: input.action_category,
            risk_level: input.risk_level,
            summary: input.summary,
            target_url: input.target_url,
            target_selector: input.target_selector,
            target_text: input.target_text,
            status: ApprovalStatus::Pending,
            created_at: Utc::now().to_rfc3339(),
            resolved_at: None,
            resolved_by: None,
            reason: None,
        };

        let mut guard = self.inner.lock().unwrap();
        guard.order.push(id.clone());
        guard.approvals.insert(
            id.clone(),
            StoredApproval {
                request: req.clone(),
                consumed: false,
                consumed_at: None,
            },
        );
        guard.notifiers.insert(id, Arc::new(Notify::new()));
        req
    }

    pub fn subscribe_oneshot(
        &self,
        id: &str,
    ) -> Result<oneshot::Receiver<ApprovalRequest>, ApprovalError> {
        let mut guard = self.inner.lock().unwrap();
        let stored = guard
            .approvals
            .get(id)
            .ok_or_else(|| ApprovalError::NotFound(id.to_string()))?;
        let (tx, rx) = oneshot::channel();
        if stored.request.status != ApprovalStatus::Pending {
            let _ = tx.send(stored.request.clone());
            return Ok(rx);
        }
        guard
            .oneshot_waiters
            .entry(id.to_string())
            .or_default()
            .push(tx);
        Ok(rx)
    }

    pub async fn wait_for_resolution(
        &self,
        id: &str,
        timeout_ms: Option<u64>,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let effective_timeout_ms = timeout_ms.unwrap_or(self.default_timeout_ms);

        let notify = {
            let mut guard = self.inner.lock().unwrap();
            let existing = guard
                .approvals
                .get(id)
                .ok_or_else(|| ApprovalError::NotFound(id.to_string()))?;
            if existing.request.status != ApprovalStatus::Pending {
                return Ok(existing.request.clone());
            }
            if effective_timeout_ms == 0 {
                return Ok(Self::expire_locked(&mut guard, id).unwrap());
            }
            guard
                .notifiers
                .entry(id.to_string())
                .or_insert_with(|| Arc::new(Notify::new()))
                .clone()
        };

        let deadline = tokio::time::Instant::now() + Duration::from_millis(effective_timeout_ms);
        loop {
            let notified = notify.notified();
            {
                let guard = self.inner.lock().unwrap();
                if let Some(existing) = guard.approvals.get(id) {
                    if existing.request.status != ApprovalStatus::Pending {
                        return Ok(existing.request.clone());
                    }
                } else {
                    return Err(ApprovalError::NotFound(id.to_string()));
                }
            }

            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let mut guard = self.inner.lock().unwrap();
                if let Some(existing) = guard.approvals.get(id) {
                    if existing.request.status != ApprovalStatus::Pending {
                        return Ok(existing.request.clone());
                    }
                    return Ok(Self::expire_locked(&mut guard, id).unwrap());
                } else {
                    return Err(ApprovalError::NotFound(id.to_string()));
                }
            }
        }
    }

    fn expire_locked(guard: &mut InnerState, id: &str) -> Option<ApprovalRequest> {
        let snapshot = {
            let stored = guard.approvals.get_mut(id)?;
            if stored.request.status == ApprovalStatus::Pending {
                stored.request.status = ApprovalStatus::Expired;
                stored.request.resolved_at = Some(Utc::now().to_rfc3339());
                stored.request.resolved_by = Some("system".to_string());
                stored.request.reason = Some("Approval request timed out".to_string());
            }
            stored.request.clone()
        };
        Self::wake_waiters_locked(guard, id, &snapshot);
        Some(snapshot)
    }

    fn wake_waiters_locked(guard: &mut InnerState, id: &str, snapshot: &ApprovalRequest) {
        if let Some(notify) = guard.notifiers.get(id) {
            notify.notify_waiters();
        }
        if let Some(senders) = guard.oneshot_waiters.remove(id) {
            for tx in senders {
                let _ = tx.send(snapshot.clone());
            }
        }
    }

    pub fn resolve_approval(
        &self,
        id: &str,
        decision: ApprovalDecision,
        resolved_by: impl Into<String>,
        reason: Option<String>,
    ) -> Option<ApprovalRequest> {
        let mut guard = self.inner.lock().unwrap();
        let snapshot = {
            let stored = guard.approvals.get_mut(id)?;
            if stored.request.status != ApprovalStatus::Pending {
                return None;
            }
            stored.request.status = match decision {
                ApprovalDecision::Approved => ApprovalStatus::Approved,
                ApprovalDecision::Denied => ApprovalStatus::Denied,
            };
            stored.request.resolved_at = Some(Utc::now().to_rfc3339());
            stored.request.resolved_by = Some(resolved_by.into());
            if let Some(r) = reason {
                stored.request.reason = Some(r);
            }
            stored.request.clone()
        };
        Self::wake_waiters_locked(&mut guard, id, &snapshot);
        Some(snapshot)
    }

    pub fn consume_approved_grant(
        &self,
        id: &str,
        agent_id: &str,
        profile_id: &str,
        action_category: ActionCategory,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap();
        let Some(stored) = guard.approvals.get_mut(id) else {
            return false;
        };
        if stored.request.status != ApprovalStatus::Approved || stored.consumed {
            return false;
        }
        if stored.request.agent_id != agent_id
            || stored.request.profile_id != profile_id
            || stored.request.action_category != action_category
        {
            return false;
        }
        stored.consumed = true;
        stored.consumed_at = Some(Utc::now().to_rfc3339());
        true
    }
}
