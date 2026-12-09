use crate::bots::{atomic_write, generate_slug_id, hex_id_6, BotBrowserBridge, BotManager, HasId};
use browser_core::protocol::{RunBotRequest, RunSwarmRequest, UpsertSwarmRequest};
use browser_core::security::{AuditLogInput, AuditLogger};
use browser_core::types::{
    AuditActorType, AuditStatus, BotConfig, BotRunRecord, ControlError, ErrorCode, SwarmBoardMessage,
    SwarmConfig, SwarmMode, SwarmRunRecord, SwarmRunStatus,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::task::JoinSet;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SwarmsStoreFile {
    version: u32,
    swarms: Vec<SwarmConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SwarmRunsStoreFile {
    version: u32,
    runs: Vec<SwarmRunRecord>,
}

impl HasId for SwarmConfig {
    fn item_id(&self) -> &str {
        &self.id
    }
}

pub struct SwarmOrchestrator {
    swarms_path: PathBuf,
    runs_path: PathBuf,
    bot_manager: Arc<BotManager>,
    audit_logger: Arc<Mutex<AuditLogger>>,
    swarms: RwLock<Vec<SwarmConfig>>,
    runs: RwLock<Vec<SwarmRunRecord>>,
    cancel_flags: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

impl SwarmOrchestrator {
    pub fn new(
        data_dir: PathBuf,
        bot_manager: Arc<BotManager>,
        audit_logger: Arc<Mutex<AuditLogger>>,
    ) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let swarms_path = data_dir.join("swarms.json");
        let runs_path = data_dir.join("swarm-runs.json");
        let swarms = Self::load_swarms(&swarms_path);
        let runs = Self::load_runs(&runs_path);

        Self {
            swarms_path,
            runs_path,
            bot_manager,
            audit_logger,
            swarms: RwLock::new(swarms),
            runs: RwLock::new(runs),
            cancel_flags: Mutex::new(HashMap::new()),
        }
    }

    fn load_swarms(path: &Path) -> Vec<SwarmConfig> {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<SwarmsStoreFile>(&raw) {
                return parsed.swarms;
            }
        }
        Vec::new()
    }

    fn load_runs(path: &Path) -> Vec<SwarmRunRecord> {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<SwarmRunsStoreFile>(&raw) {
                return parsed.runs;
            }
        }
        Vec::new()
    }

    fn persist_swarms(&self, swarms: &[SwarmConfig]) -> Result<(), String> {
        let payload = SwarmsStoreFile {
            version: 1,
            swarms: swarms.to_vec(),
        };
        let serialized = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        atomic_write(&self.swarms_path, &serialized)
    }

    fn persist_runs(&self, runs: &[SwarmRunRecord]) -> Result<(), String> {
        let trimmed: Vec<SwarmRunRecord> = if runs.len() > 100 {
            runs[runs.len() - 100..].to_vec()
        } else {
            runs.to_vec()
        };
        let payload = SwarmRunsStoreFile {
            version: 1,
            runs: trimmed,
        };
        let serialized = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        atomic_write(&self.runs_path, &serialized)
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
                actor_id: "swarm_orchestrator".to_string(),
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

    pub fn list_swarms(&self) -> Vec<SwarmConfig> {
        self.swarms.read().unwrap().clone()
    }

    pub fn get_swarm(&self, id: &str) -> Option<SwarmConfig> {
        self.swarms
            .read()
            .unwrap()
            .iter()
            .find(|s| s.id == id)
            .cloned()
    }

    pub fn upsert_swarm(&self, req: UpsertSwarmRequest) -> Result<SwarmConfig, String> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err("Swarm name is required.".to_string());
        }
        let workers: Vec<String> = req
            .worker_bot_ids
            .into_iter()
            .map(|w| w.trim().to_string())
            .filter(|w| !w.is_empty())
            .collect();
        if workers.is_empty() && req.coordinator_bot_id.as_deref().map(str::trim).unwrap_or("").is_empty() {
            return Err("Swarm must include at least one worker or coordinator bot.".to_string());
        }

        let now = Utc::now().to_rfc3339();
        let req_id = req
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut guard = self.swarms.write().unwrap();
        let existing = req_id
            .as_deref()
            .and_then(|id| guard.iter().find(|s| s.id == id))
            .cloned();
        let id = req_id.unwrap_or_else(|| generate_slug_id("swarm", &name, &guard));
        let created_at = existing
            .map(|s| s.created_at)
            .unwrap_or_else(|| now.clone());

        let coordinator_bot_id = req
            .coordinator_bot_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if req.mode == SwarmMode::CoordinatorWorkers {
                    Some(crate::bots::MASTER_WISP_BOT_ID.to_string())
                } else {
                    None
                }
            });

        let swarm = SwarmConfig {
            id: id.clone(),
            name,
            description: req.description.unwrap_or_default().trim().to_string(),
            mode: req.mode,
            coordinator_bot_id,
            worker_bot_ids: workers,
            verifier_bot_id: req
                .verifier_bot_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            default_goal: req
                .default_goal
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            max_rounds: req.max_rounds.filter(|&n| n > 0).unwrap_or(1),
            created_at,
            updated_at: now,
        };

        if let Some(pos) = guard.iter().position(|s| s.id == id) {
            guard[pos] = swarm.clone();
        } else {
            guard.push(swarm.clone());
        }
        self.persist_swarms(&guard)?;
        self.log_audit(
            "swarm:upsert",
            AuditStatus::Ok,
            json!({ "swarmId": swarm.id, "mode": swarm.mode }),
        );
        Ok(swarm)
    }

    pub fn delete_swarm(&self, id: &str) -> Result<bool, String> {
        let mut guard = self.swarms.write().unwrap();
        let Some(pos) = guard.iter().position(|s| s.id == id) else {
            return Ok(false);
        };
        guard.remove(pos);
        self.persist_swarms(&guard)?;
        self.log_audit("swarm:delete", AuditStatus::Ok, json!({ "swarmId": id }));
        Ok(true)
    }

    pub fn list_runs(&self, swarm_id: Option<&str>, limit: Option<usize>) -> Vec<SwarmRunRecord> {
        let guard = self.runs.read().unwrap();
        let iter = guard
            .iter()
            .rev()
            .filter(|r| swarm_id.is_none_or(|id| r.swarm_id == id));
        match limit {
            Some(n) if n > 0 => iter.take(n).cloned().collect(),
            _ => iter.cloned().collect(),
        }
    }

    pub fn get_run(&self, run_id: &str) -> Option<SwarmRunRecord> {
        self.runs
            .read()
            .unwrap()
            .iter()
            .find(|r| r.id == run_id)
            .cloned()
    }

    fn save_run(&self, record: &SwarmRunRecord) {
        let mut guard = self.runs.write().unwrap();
        if let Some(pos) = guard.iter().position(|r| r.id == record.id) {
            guard[pos] = record.clone();
        } else {
            guard.push(record.clone());
        }
        let _ = self.persist_runs(&guard);
    }

    pub fn cancel_run(&self, run_id: &str) -> Result<SwarmRunRecord, ControlError> {
        if let Some(flag) = self.cancel_flags.lock().unwrap().get(run_id) {
            flag.store(true, Ordering::SeqCst);
        }
        let mut guard = self.runs.write().unwrap();
        let Some(run) = guard.iter_mut().find(|r| r.id == run_id) else {
            return Err(ControlError::new(
                ErrorCode::InvalidRequest,
                format!("Swarm run \"{}\" not found.", run_id),
            ));
        };
        if run.status == SwarmRunStatus::Running {
            run.status = SwarmRunStatus::Cancelled;
            run.finished_at = Some(Utc::now().to_rfc3339());
        }
        let cloned = run.clone();
        let _ = self.persist_runs(&guard);
        self.log_audit(
            "swarm:cancel",
            AuditStatus::Ok,
            json!({ "runId": run_id }),
        );
        Ok(cloned)
    }

    fn post_board_msg(
        &self,
        record: &mut SwarmRunRecord,
        bot: Option<&BotConfig>,
        sender_id: &str,
        sender_name: &str,
        role: &str,
        text: String,
    ) {
        let seq = (record.board.len() as u64) + 1;
        let provider_id = bot
            .map(|b| b.provider_id.clone())
            .unwrap_or_else(|| "system".to_string());
        record.board.push(SwarmBoardMessage {
            seq,
            sender_bot_id: sender_id.to_string(),
            sender_name: sender_name.to_string(),
            role: role.to_string(),
            provider_id,
            text,
            timestamp: Utc::now().to_rfc3339(),
        });
        self.save_run(record);
    }

    fn format_board_context(board: &[SwarmBoardMessage]) -> String {
        if board.is_empty() {
            return String::new();
        }
        let lines: Vec<String> = board
            .iter()
            .map(|m| {
                format!(
                    "#{} [{}] ({}, {}): {}",
                    m.seq, m.sender_name, m.role, m.provider_id, m.text
                )
            })
            .collect();
        format!("Shared Swarm Message Board:\n{}", lines.join("\n"))
    }

    async fn run_single_bot(
        &self,
        bot_id: &str,
        prompt: String,
        profile_override: Option<String>,
        target_url: Option<String>,
        bridge: Arc<dyn BotBrowserBridge>,
    ) -> Result<(BotConfig, BotRunRecord), String> {
        let bot = self
            .bot_manager
            .get_bot(bot_id)
            .ok_or_else(|| format!("Bot \"{}\" not found.", bot_id))?;
        let run = self
            .bot_manager
            .run_bot_with_source(
                bot_id,
                RunBotRequest {
                    prompt,
                    profile_id: profile_override,
                    tab_id: None,
                    target_url,
                    max_steps: Some(bot.max_steps),
                },
                bridge,
                "swarms",
            )
            .await
            .map_err(|e| format!("{}: {}", e.code, e.message))?;
        Ok((bot, run))
    }

    pub async fn run_swarm(
        &self,
        swarm_id: &str,
        req: RunSwarmRequest,
        bridge: Arc<dyn BotBrowserBridge>,
    ) -> Result<SwarmRunRecord, ControlError> {
        let swarm = self.get_swarm(swarm_id).ok_or_else(|| {
            ControlError::new(
                ErrorCode::InvalidRequest,
                format!("Swarm \"{}\" not found.", swarm_id),
            )
        })?;

        let goal = if req.goal.trim().is_empty() {
            swarm.default_goal.clone().unwrap_or_default()
        } else {
            req.goal.trim().to_string()
        };
        if goal.is_empty() {
            return Err(ControlError::new(
                ErrorCode::InvalidRequest,
                "Swarm goal is required.",
            ));
        }

        let run_id = format!("swarmrun_{}", hex_id_6());
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.cancel_flags
            .lock()
            .unwrap()
            .insert(run_id.clone(), Arc::clone(&cancel_flag));

        let mut record = SwarmRunRecord {
            id: run_id.clone(),
            swarm_id: swarm.id.clone(),
            swarm_name: swarm.name.clone(),
            mode: swarm.mode,
            goal: goal.clone(),
            status: SwarmRunStatus::Running,
            board: Vec::new(),
            bot_run_ids: Vec::new(),
            final_summary: None,
            started_at: Utc::now().to_rfc3339(),
            finished_at: None,
            error: None,
        };
        self.post_board_msg(
            &mut record,
            None,
            "system",
            "Swarm Goal",
            "goal",
            goal.clone(),
        );

        let profile_override = req
            .profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let target_url = req
            .target_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let outcome = match swarm.mode {
            SwarmMode::ParallelFanout => {
                self.execute_parallel_fanout(
                    &swarm,
                    &mut record,
                    &goal,
                    profile_override,
                    target_url,
                    bridge,
                    &cancel_flag,
                )
                .await
            }
            SwarmMode::SequentialPipeline => {
                self.execute_sequential_pipeline(
                    &swarm,
                    &mut record,
                    &goal,
                    profile_override,
                    target_url,
                    bridge,
                    &cancel_flag,
                )
                .await
            }
            SwarmMode::CoordinatorWorkers => {
                let rounds = req.max_rounds.unwrap_or(swarm.max_rounds).max(1);
                self.execute_coordinator_workers(
                    &swarm,
                    &mut record,
                    &goal,
                    rounds,
                    profile_override,
                    target_url,
                    bridge,
                    &cancel_flag,
                )
                .await
            }
        };

        self.cancel_flags.lock().unwrap().remove(&run_id);

        if cancel_flag.load(Ordering::SeqCst) {
            record.status = SwarmRunStatus::Cancelled;
            record.finished_at = Some(Utc::now().to_rfc3339());
            self.save_run(&record);
            return Ok(record);
        }

        match outcome {
            Ok(summary) => {
                record.status = SwarmRunStatus::Completed;
                record.final_summary = Some(summary);
                record.finished_at = Some(Utc::now().to_rfc3339());
                self.save_run(&record);
                self.log_audit(
                    "swarm:run",
                    AuditStatus::Ok,
                    json!({
                        "swarmId": swarm.id,
                        "runId": record.id,
                        "mode": swarm.mode,
                        "messages": record.board.len(),
                    }),
                );
                Ok(record)
            }
            Err(err_msg) => {
                record.status = SwarmRunStatus::Failed;
                record.error = Some(err_msg.clone());
                record.finished_at = Some(Utc::now().to_rfc3339());
                self.save_run(&record);
                self.log_audit(
                    "swarm:run",
                    AuditStatus::Error,
                    json!({
                        "swarmId": swarm.id,
                        "runId": record.id,
                        "error": err_msg,
                    }),
                );
                Err(ControlError::new(ErrorCode::InternalError, err_msg))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_parallel_fanout(
        &self,
        swarm: &SwarmConfig,
        record: &mut SwarmRunRecord,
        goal: &str,
        profile_override: Option<String>,
        target_url: Option<String>,
        bridge: Arc<dyn BotBrowserBridge>,
        cancel_flag: &AtomicBool,
    ) -> Result<String, String> {
        let mut join_set = JoinSet::new();
        for (idx, worker_id) in swarm.worker_bot_ids.iter().enumerate() {
            let wid = worker_id.clone();
            let bm = Arc::clone(&self.bot_manager);
            let br = Arc::clone(&bridge);
            let prof = profile_override.clone();
            let turl = target_url.clone();
            let prompt = format!(
                "Swarm Goal (Parallel Fan-out worker #{}): {}",
                idx + 1,
                goal
            );

            join_set.spawn(async move {
                let bot = bm
                    .get_bot(&wid)
                    .ok_or_else(|| format!("Worker bot \"{}\" not found.", wid))?;
                let run = bm
                    .run_bot_with_source(
                        &wid,
                        RunBotRequest {
                            prompt,
                            profile_id: prof,
                            tab_id: None,
                            target_url: turl,
                            max_steps: Some(bot.max_steps),
                        },
                        br,
                        "swarms",
                    )
                    .await
                    .map_err(|e| format!("{}: {}", e.code, e.message))?;
                Ok::<(usize, BotConfig, BotRunRecord), String>((idx, bot, run))
            });
        }

        let mut worker_results: Vec<(usize, BotConfig, BotRunRecord)> = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if cancel_flag.load(Ordering::SeqCst) {
                join_set.abort_all();
                return Ok("Cancelled".to_string());
            }
            match res {
                Ok(Ok(item)) => worker_results.push(item),
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(format!("Worker join error: {}", e)),
            }
        }
        worker_results.sort_by_key(|(idx, _, _)| *idx);

        let mut outputs = Vec::new();
        for (_, bot, run) in worker_results {
            record.bot_run_ids.push(run.id.clone());
            let out_text = run
                .output
                .clone()
                .or_else(|| run.error.clone())
                .unwrap_or_else(|| format!("Status: {:?}", run.status));
            self.post_board_msg(
                record,
                Some(&bot),
                &bot.id,
                &bot.name,
                &bot.role,
                out_text.clone(),
            );
            outputs.push(format!("[{}] {}", bot.name, out_text));
        }

        if let Some(ref verifier_id) = swarm.verifier_bot_id {
            if cancel_flag.load(Ordering::SeqCst) {
                return Ok("Cancelled".to_string());
            }
            let board_ctx = Self::format_board_context(&record.board);
            let (v_bot, v_run) = self
                .run_single_bot(
                    verifier_id,
                    format!(
                        "Verify the parallel worker outputs for goal: {}\n\n{}",
                        goal, board_ctx
                    ),
                    profile_override,
                    target_url,
                    bridge,
                )
                .await?;
            record.bot_run_ids.push(v_run.id.clone());
            let v_out = v_run.output.unwrap_or_default();
            self.post_board_msg(
                record,
                Some(&v_bot),
                &v_bot.id,
                &v_bot.name,
                "verifier",
                v_out.clone(),
            );
            outputs.push(format!("[Verifier: {}] {}", v_bot.name, v_out));
        }

        Ok(outputs.join("\n\n"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_sequential_pipeline(
        &self,
        swarm: &SwarmConfig,
        record: &mut SwarmRunRecord,
        goal: &str,
        profile_override: Option<String>,
        target_url: Option<String>,
        bridge: Arc<dyn BotBrowserBridge>,
        cancel_flag: &AtomicBool,
    ) -> Result<String, String> {
        let mut last_output = String::new();
        let total = swarm.worker_bot_ids.len();
        for (idx, worker_id) in swarm.worker_bot_ids.iter().enumerate() {
            if cancel_flag.load(Ordering::SeqCst) {
                return Ok("Cancelled".to_string());
            }
            let board_ctx = Self::format_board_context(&record.board);
            let prompt = format!(
                "Sequential Pipeline Stage {}/{}.\nGoal: {}\n\n{}",
                idx + 1,
                total,
                goal,
                board_ctx
            );
            let (bot, run) = self
                .run_single_bot(
                    worker_id,
                    prompt,
                    profile_override.clone(),
                    target_url.clone(),
                    Arc::clone(&bridge),
                )
                .await?;
            record.bot_run_ids.push(run.id.clone());
            let out_text = run
                .output
                .clone()
                .or_else(|| run.error.clone())
                .unwrap_or_else(|| format!("Status: {:?}", run.status));
            self.post_board_msg(
                record,
                Some(&bot),
                &bot.id,
                &bot.name,
                &bot.role,
                out_text.clone(),
            );
            last_output = out_text;
        }

        if let Some(ref verifier_id) = swarm.verifier_bot_id {
            if cancel_flag.load(Ordering::SeqCst) {
                return Ok("Cancelled".to_string());
            }
            let board_ctx = Self::format_board_context(&record.board);
            let (v_bot, v_run) = self
                .run_single_bot(
                    verifier_id,
                    format!(
                        "Verify pipeline result for goal: {}\n\n{}",
                        goal, board_ctx
                    ),
                    profile_override,
                    target_url,
                    bridge,
                )
                .await?;
            record.bot_run_ids.push(v_run.id.clone());
            let v_out = v_run.output.unwrap_or_default();
            self.post_board_msg(
                record,
                Some(&v_bot),
                &v_bot.id,
                &v_bot.name,
                "verifier",
                v_out.clone(),
            );
            last_output = format!("{}\n\n[Verifier: {}] {}", last_output, v_bot.name, v_out);
        }

        Ok(last_output)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_coordinator_workers(
        &self,
        swarm: &SwarmConfig,
        record: &mut SwarmRunRecord,
        goal: &str,
        max_rounds: u32,
        profile_override: Option<String>,
        target_url: Option<String>,
        bridge: Arc<dyn BotBrowserBridge>,
        cancel_flag: &AtomicBool,
    ) -> Result<String, String> {
        let mut final_summary = String::new();

        for round in 1..=max_rounds {
            if cancel_flag.load(Ordering::SeqCst) {
                return Ok("Cancelled".to_string());
            }

            if let Some(ref coord_id) = swarm.coordinator_bot_id {
                let board_ctx = Self::format_board_context(&record.board);
                let (c_bot, c_run) = self
                    .run_single_bot(
                        coord_id,
                        format!(
                            "Round {}/{}: Coordinate worker bots for goal: {}\n\n{}",
                            round, max_rounds, goal, board_ctx
                        ),
                        profile_override.clone(),
                        target_url.clone(),
                        Arc::clone(&bridge),
                    )
                    .await?;
                record.bot_run_ids.push(c_run.id.clone());
                let c_out = c_run.output.unwrap_or_default();
                self.post_board_msg(
                    record,
                    Some(&c_bot),
                    &c_bot.id,
                    &c_bot.name,
                    "coordinator",
                    c_out,
                );
            }

            if !swarm.worker_bot_ids.is_empty() {
                let board_ctx = Self::format_board_context(&record.board);
                let mut join_set = JoinSet::new();
                for (idx, wid) in swarm.worker_bot_ids.iter().enumerate() {
                    let wid = wid.clone();
                    let bm = Arc::clone(&self.bot_manager);
                    let br = Arc::clone(&bridge);
                    let prof = profile_override.clone();
                    let turl = target_url.clone();
                    let prompt = format!(
                        "Round {}/{} Worker #{}: Execute your part of goal: {}\n\n{}",
                        round,
                        max_rounds,
                        idx + 1,
                        goal,
                        board_ctx
                    );
                    join_set.spawn(async move {
                        let bot = bm
                            .get_bot(&wid)
                            .ok_or_else(|| format!("Worker bot \"{}\" not found.", wid))?;
                        let run = bm
                            .run_bot_with_source(
                                &wid,
                                RunBotRequest {
                                    prompt,
                                    profile_id: prof,
                                    tab_id: None,
                                    target_url: turl,
                                    max_steps: Some(bot.max_steps),
                                },
                                br,
                                "swarms",
                            )
                            .await
                            .map_err(|e| format!("{}: {}", e.code, e.message))?;
                        Ok::<(usize, BotConfig, BotRunRecord), String>((idx, bot, run))
                    });
                }

                let mut items = Vec::new();
                while let Some(res) = join_set.join_next().await {
                    if cancel_flag.load(Ordering::SeqCst) {
                        join_set.abort_all();
                        return Ok("Cancelled".to_string());
                    }
                    match res {
                        Ok(Ok(it)) => items.push(it),
                        Ok(Err(e)) => return Err(e),
                        Err(e) => return Err(format!("Worker join error: {}", e)),
                    }
                }
                items.sort_by_key(|(idx, _, _)| *idx);
                for (_, bot, run) in items {
                    record.bot_run_ids.push(run.id.clone());
                    let out = run.output.unwrap_or_default();
                    self.post_board_msg(
                        record,
                        Some(&bot),
                        &bot.id,
                        &bot.name,
                        &bot.role,
                        out.clone(),
                    );
                    final_summary = out;
                }
            }

            if let Some(ref verifier_id) = swarm.verifier_bot_id {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Ok("Cancelled".to_string());
                }
                let board_ctx = Self::format_board_context(&record.board);
                let (v_bot, v_run) = self
                    .run_single_bot(
                        verifier_id,
                        format!(
                            "Round {}/{}: Verify worker results for goal: {}\n\n{}",
                            round, max_rounds, goal, board_ctx
                        ),
                        profile_override.clone(),
                        target_url.clone(),
                        Arc::clone(&bridge),
                    )
                    .await?;
                record.bot_run_ids.push(v_run.id.clone());
                let v_out = v_run.output.unwrap_or_default();
                self.post_board_msg(
                    record,
                    Some(&v_bot),
                    &v_bot.id,
                    &v_bot.name,
                    "verifier",
                    v_out,
                );
            }
        }

        if let Some(ref coord_id) = swarm.coordinator_bot_id {
            if !cancel_flag.load(Ordering::SeqCst) {
                let board_ctx = Self::format_board_context(&record.board);
                let (c_bot, c_run) = self
                    .run_single_bot(
                        coord_id,
                        format!(
                            "Synthesize final summary from swarm board for goal: {}\n\n{}",
                            goal, board_ctx
                        ),
                        profile_override,
                        target_url,
                        bridge,
                    )
                    .await?;
                record.bot_run_ids.push(c_run.id.clone());
                let c_out = c_run.output.unwrap_or_default();
                self.post_board_msg(
                    record,
                    Some(&c_bot),
                    &c_bot.id,
                    &c_bot.name,
                    "coordinator",
                    c_out.clone(),
                );
                final_summary = c_out;
            }
        }

        Ok(final_summary)
    }
}
