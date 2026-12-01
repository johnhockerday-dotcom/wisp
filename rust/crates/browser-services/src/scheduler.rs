use crate::bots::{atomic_write, generate_slug_id, BotBrowserBridge, BotManager, HasId};
use crate::cron_expr::{next_fire_after, validate_cron};
use crate::swarm_orch::SwarmOrchestrator;
use browser_core::protocol::{RunBotRequest, RunSwarmRequest, UpsertScheduleRequest};
use browser_core::security::{AuditLogInput, AuditLogger};
use browser_core::types::{
    AuditActorType, AuditStatus, ControlError, ErrorCode, ScheduleKind, ScheduleSpec,
    ScheduledTask,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SchedulesStoreFile {
    version: u32,
    schedules: Vec<ScheduledTask>,
}

impl HasId for ScheduledTask {
    fn item_id(&self) -> &str {
        &self.id
    }
}

pub struct TaskScheduler {
    store_path: PathBuf,
    bot_manager: Arc<BotManager>,
    swarm_orchestrator: Arc<SwarmOrchestrator>,
    audit_logger: Arc<Mutex<AuditLogger>>,
    schedules: RwLock<Vec<ScheduledTask>>,
    in_flight: Mutex<HashSet<String>>,
}

impl TaskScheduler {
    pub fn new(
        data_dir: PathBuf,
        bot_manager: Arc<BotManager>,
        swarm_orchestrator: Arc<SwarmOrchestrator>,
        audit_logger: Arc<Mutex<AuditLogger>>,
    ) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let store_path = data_dir.join("schedules.json");
        let schedules = Self::load_schedules(&store_path);

        Self {
            store_path,
            bot_manager,
            swarm_orchestrator,
            audit_logger,
            schedules: RwLock::new(schedules),
            in_flight: Mutex::new(HashSet::new()),
        }
    }

    fn load_schedules(path: &Path) -> Vec<ScheduledTask> {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<SchedulesStoreFile>(&raw) {
                return parsed.schedules;
            }
        }
        Vec::new()
    }

    fn persist_schedules(&self, items: &[ScheduledTask]) -> Result<(), String> {
        let payload = SchedulesStoreFile {
            version: 1,
            schedules: items.to_vec(),
        };
        let serialized = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        atomic_write(&self.store_path, &serialized)
    }

    fn log_audit(&self, action: &str, status: AuditStatus, details: Value) {
        if let Ok(mut logger) = self.audit_logger.lock() {
            let map = match details {
                Value::Object(m) => Some(m),
                other => {
                    let mut m = Map::new();
                    m.insert("value".to_string(), other);
                    Some(m)
                }
            };
            let _ = logger.log(AuditLogInput {
                actor_type: AuditActorType::System,
                actor_id: "task_scheduler".to_string(),
                profile_id: None,
                tab_id: None,
                action: action.to_string(),
                action_category: None,
                risk_level: None,
                status,
                error_code: None,
                details: map,
            });
        }
    }

    fn validate_and_compute_next(
        spec: &ScheduleSpec,
        from: DateTime<Utc>,
    ) -> Result<Option<String>, String> {
        match spec.kind {
            ScheduleKind::Interval => {
                let secs = spec
                    .interval_seconds
                    .filter(|&s| s > 0)
                    .ok_or_else(|| "intervalSeconds must be > 0 for interval schedules.".to_string())?;
                Ok(Some((from + ChronoDuration::seconds(secs as i64)).to_rfc3339()))
            }
            ScheduleKind::Cron => {
                let expr = spec
                    .cron_expression
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "cronExpression is required for cron schedules.".to_string())?;
                validate_cron(expr)?;
                let next = next_fire_after(expr, from)?;
                Ok(Some(next.to_rfc3339()))
            }
            ScheduleKind::Once => {
                let run_at = spec
                    .run_at
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "runAt ISO timestamp is required for once schedules.".to_string())?;
                let parsed = DateTime::parse_from_rfc3339(run_at)
                    .map_err(|e| format!("Invalid runAt timestamp \"{}\": {}", run_at, e))?;
                Ok(Some(parsed.with_timezone(&Utc).to_rfc3339()))
            }
        }
    }

    pub fn list_schedules(&self) -> Vec<ScheduledTask> {
        self.schedules.read().unwrap().clone()
    }

    pub fn get_schedule(&self, id: &str) -> Option<ScheduledTask> {
        self.schedules
            .read()
            .unwrap()
            .iter()
            .find(|s| s.id == id)
            .cloned()
    }

    pub fn upsert_schedule(&self, req: UpsertScheduleRequest) -> Result<ScheduledTask, String> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err("Schedule name is required.".to_string());
        }
        let target_kind = req.target_kind.trim().to_ascii_lowercase();
        if target_kind != "bot" && target_kind != "swarm" {
            return Err("targetKind must be \"bot\" or \"swarm\".".to_string());
        }
        let target_id = req.target_id.trim().to_string();
        if target_id.is_empty() {
            return Err("targetId is required.".to_string());
        }
        let prompt = req.prompt.trim().to_string();
        if prompt.is_empty() {
            return Err("Schedule prompt is required.".to_string());
        }

        let now = Utc::now();
        let enabled = req.enabled.unwrap_or(true);
        let next_run_at = if enabled {
            Self::validate_and_compute_next(&req.schedule, now)?
        } else {
            Self::validate_and_compute_next(&req.schedule, now)?;
            None
        };

        let req_id = req
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut guard = self.schedules.write().unwrap();
        let existing = req_id
            .as_deref()
            .and_then(|id| guard.iter().find(|s| s.id == id))
            .cloned();
        let id = req_id.unwrap_or_else(|| generate_slug_id("sched", &name, &guard));

        let task = ScheduledTask {
            id: id.clone(),
            name,
            enabled,
            target_kind,
            target_id,
            prompt,
            target_url: req
                .target_url
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty()),
            max_steps: req.max_steps.filter(|&n| n > 0),
            schedule: req.schedule,
            next_run_at,
            last_run_at: existing.as_ref().and_then(|e| e.last_run_at.clone()),
            last_run_id: existing.as_ref().and_then(|e| e.last_run_id.clone()),
            last_status: existing.as_ref().and_then(|e| e.last_status.clone()),
            run_count: existing.as_ref().map(|e| e.run_count).unwrap_or(0),
            created_at: existing
                .map(|e| e.created_at)
                .unwrap_or_else(|| now.to_rfc3339()),
            updated_at: now.to_rfc3339(),
        };

        if let Some(pos) = guard.iter().position(|s| s.id == id) {
            guard[pos] = task.clone();
        } else {
            guard.push(task.clone());
        }
        self.persist_schedules(&guard)?;
        self.log_audit(
            "schedule:upsert",
            AuditStatus::Ok,
            json!({
                "scheduleId": task.id,
                "targetKind": task.target_kind,
                "targetId": task.target_id,
                "enabled": task.enabled,
            }),
        );
        Ok(task)
    }

    pub fn delete_schedule(&self, id: &str) -> Result<bool, String> {
        let mut guard = self.schedules.write().unwrap();
        let Some(pos) = guard.iter().position(|s| s.id == id) else {
            return Ok(false);
        };
        guard.remove(pos);
        self.persist_schedules(&guard)?;
        self.log_audit("schedule:delete", AuditStatus::Ok, json!({ "scheduleId": id }));
        Ok(true)
    }

    pub fn toggle_schedule(&self, id: &str, enabled: bool) -> Result<ScheduledTask, String> {
        let mut guard = self.schedules.write().unwrap();
        let Some(task) = guard.iter_mut().find(|s| s.id == id) else {
            return Err(format!("Schedule \"{}\" not found.", id));
        };
        let now = Utc::now();
        task.enabled = enabled;
        task.updated_at = now.to_rfc3339();
        task.next_run_at = if enabled {
            Self::validate_and_compute_next(&task.schedule, now)?
        } else {
            None
        };
        let updated = task.clone();
        self.persist_schedules(&guard)?;
        self.log_audit(
            "schedule:toggle",
            AuditStatus::Ok,
            json!({ "scheduleId": id, "enabled": enabled }),
        );
        Ok(updated)
    }

    pub async fn run_now(
        &self,
        id: &str,
        bridge: Arc<dyn BotBrowserBridge>,
    ) -> Result<ScheduledTask, ControlError> {
        let task = self.get_schedule(id).ok_or_else(|| {
            ControlError::new(
                ErrorCode::InvalidRequest,
                format!("Schedule \"{}\" not found.", id),
            )
        })?;
        self.execute_task(task, bridge, false).await
    }

    async fn execute_task(
        &self,
        task: ScheduledTask,
        bridge: Arc<dyn BotBrowserBridge>,
        is_scheduled_tick: bool,
    ) -> Result<ScheduledTask, ControlError> {
        let now = Utc::now();

        let (run_id, status_str) = if task.target_kind == "swarm" {
            let res = self
                .swarm_orchestrator
                .run_swarm(
                    &task.target_id,
                    RunSwarmRequest {
                        goal: task.prompt.clone(),
                        profile_id: None,
                        target_url: task.target_url.clone(),
                        max_rounds: task.max_steps,
                    },
                    bridge,
                )
                .await;
            match res {
                Ok(run) => (Some(run.id), format!("{:?}", run.status).to_ascii_lowercase()),
                Err(e) => (None, format!("failed: {}", e.message)),
            }
        } else {
            let res = self
                .bot_manager
                .run_bot(
                    &task.target_id,
                    RunBotRequest {
                        prompt: task.prompt.clone(),
                        profile_id: None,
                        tab_id: None,
                        target_url: task.target_url.clone(),
                        max_steps: task.max_steps,
                    },
                    bridge,
                )
                .await;
            match res {
                Ok(run) => (Some(run.id), format!("{:?}", run.status).to_ascii_lowercase()),
                Err(e) => (None, format!("failed: {}", e.message)),
            }
        };

        let mut guard = self.schedules.write().unwrap();
        let Some(stored) = guard.iter_mut().find(|s| s.id == task.id) else {
            return Err(ControlError::new(
                ErrorCode::InvalidRequest,
                format!("Schedule \"{}\" was deleted during execution.", task.id),
            ));
        };

        stored.last_run_at = Some(now.to_rfc3339());
        stored.last_run_id = run_id.clone();
        stored.last_status = Some(status_str.clone());
        stored.run_count = stored.run_count.saturating_add(1);
        stored.updated_at = Utc::now().to_rfc3339();

        if is_scheduled_tick {
            if stored.schedule.kind == ScheduleKind::Once {
                stored.enabled = false;
                stored.next_run_at = None;
            } else if stored.enabled {
                stored.next_run_at =
                    Self::validate_and_compute_next(&stored.schedule, Utc::now()).unwrap_or(None);
            }
        }

        let updated = stored.clone();
        let _ = self.persist_schedules(&guard);
        self.log_audit(
            "schedule:executed",
            if status_str.starts_with("failed") {
                AuditStatus::Error
            } else {
                AuditStatus::Ok
            },
            json!({
                "scheduleId": updated.id,
                "targetKind": updated.target_kind,
                "targetId": updated.target_id,
                "runId": run_id,
                "status": status_str,
            }),
        );
        Ok(updated)
    }

    pub fn start_background_loop(
        self: Arc<Self>,
        bridge: Arc<dyn BotBrowserBridge>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let now = Utc::now();

                let due_tasks: Vec<ScheduledTask> = {
                    let guard = self.schedules.read().unwrap();
                    let in_flight = self.in_flight.lock().unwrap();
                    guard
                        .iter()
                        .filter(|t| t.enabled && !in_flight.contains(&t.id))
                        .filter(|t| {
                            t.next_run_at
                                .as_deref()
                                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                                .is_some_and(|dt| dt.with_timezone(&Utc) <= now)
                        })
                        .cloned()
                        .collect()
                };

                for task in due_tasks {
                    {
                        let mut in_flight = self.in_flight.lock().unwrap();
                        if !in_flight.insert(task.id.clone()) {
                            continue;
                        }
                    }
                    let sched = Arc::clone(&self);
                    let br = Arc::clone(&bridge);
                    tokio::spawn(async move {
                        let task_id = task.id.clone();
                        let _ = sched.execute_task(task, br, true).await;
                        sched.in_flight.lock().unwrap().remove(&task_id);
                    });
                }
            }
        })
    }
}
