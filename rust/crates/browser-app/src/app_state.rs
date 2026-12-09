use crate::cdp;
use crate::ui_types::{SharedTabs, UiCommand, UiHandle};
use browser_core::protocol::{
    AdblockConfigureRequest, AutofillPasswordRequest, AutofillPasswordResponse, CreateAgentRequest,
    CreateProfileRequest, DataSaverConfigureRequest, DataSaverSessionInfo, DataSaverStatusResponse,
    ExportAiSkillRequest, ExportAiSkillResponse, ExportPasswordsRequest, ImportPasswordsRequest,
    LogsQuery, NavigateResponse,
    OpenSubscriptionRequest, OpenSubscriptionResponse, PageClickRequest, PageClickResponse,
    PageReadRequest, PageReadResponse, PageScreenshotRequest, PageScreenshotResponse,
    PageTypeRequest, PageTypeResponse, PageWaitRequest, PageWaitResponse, RunBotRequest,
    RunSwarmRequest, SessionSnapshot, UpdateSettingsRequest, UploadWallpaperRequest,
    UpsertAiProviderRequest, UpsertBotRequest, UpsertBotToolRequest, UpsertMcpServerRequest,
    UpsertPasswordRequest, UpsertPersonalityRequest, UpsertScheduleRequest, UpsertSkillRequest,
    UpsertSwarmRequest, VpnConfigureRequest, WriteAiSkillRequest, WriteAiSkillResponse,
};
use browser_core::security::{
    classify_action_risk, AgentRegistry, ApprovalManager, AuditLogger, RiskActionKind,
    RiskClassificationInput,
};
use browser_core::types::{
    AdblockStatus, AgentCreateResult, AgentPrincipal, AiChatResponse, AiProviderConfig,
    AiProviderType, ApprovalRequest, AuditEntry, ControlError, ControlResponse, ErrorCode,
    PasswordGeneratorOptions, Profile, SearchEngine, Tab, VpnState,
};
use browser_core::{
    sanitize_page_for_agent, ApprovalDecision, FrameInput, ProfileManager, UpdateProfilePatch,
};
use browser_platform::{CredentialStore, PlatformPaths, WindowsDpapiCredentialStore};
use browser_services::{
    default_subscription_url, AdblockManager, AiBrowserAction, AiUsageTracker, AssistantChatInput,
    AssistantService, BotBrowserBridge, BotCatalog, BotManager, BoxFuture, DataSaverManager,
    ExecuteBrowserActionFn, McpServerManager, PasswordVault, ProfileEgressProxyManager,
    SettingsManager, SkillExportContext, SkillExporter, SuspendedTabRecord, SwarmOrchestrator,
    TabSuspender, TaskScheduler, TelemetryStore, VpnManager,
};
use rand::RngCore;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use url::Url;

pub struct AppState {
    pub headless: bool,
    pub version: String,
    pub started_at: Instant,
    pub paths: PlatformPaths,
    pub admin_token: String,
    pub profile_manager: Arc<Mutex<ProfileManager>>,
    pub agent_registry: Arc<Mutex<AgentRegistry>>,
    pub approval_manager: Arc<ApprovalManager>,
    pub audit_logger: Arc<Mutex<AuditLogger>>,
    pub telemetry: Arc<TelemetryStore>,
    pub proxy_manager: Arc<ProfileEgressProxyManager>,
    pub vpn_manager: Arc<VpnManager>,
    pub adblock_manager: Arc<AdblockManager>,
    pub data_saver_manager: Arc<DataSaverManager>,
    pub tab_suspender: Arc<TabSuspender>,
    pub assistant_service: Arc<AssistantService>,
    pub settings: Arc<SettingsManager>,
    pub ai_usage: Arc<AiUsageTracker>,
    pub passwords: Arc<PasswordVault>,
    pub catalog: Arc<BotCatalog>,
    pub mcp_servers: Arc<McpServerManager>,
    pub bot_manager: Arc<BotManager>,
    pub swarm_orchestrator: Arc<SwarmOrchestrator>,
    pub task_scheduler: Arc<TaskScheduler>,
    pub shared_tabs: SharedTabs,
    pub ui: UiHandle,
    pub assets_dir: PathBuf,
    pub control_base_url: Arc<RwLock<Option<String>>>,
    pub state_dirty: AtomicBool,
}

impl AppState {
    pub fn build(
        headless: bool,
        paths: PlatformPaths,
        ui: UiHandle,
        shared_tabs: SharedTabs,
    ) -> Result<Arc<Self>, String> {
        paths.ensure_dirs().map_err(|e| e.to_string())?;

        let mut token_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        let admin_token = format!("admtok_{}", hex::encode(token_bytes));

        let profile_manager = Arc::new(Mutex::new(
            ProfileManager::new(&paths.user_data_dir).map_err(|e| e.to_string())?,
        ));
        let agent_registry = Arc::new(Mutex::new(
            AgentRegistry::new(&paths.user_data_dir).map_err(|e| e.to_string())?,
        ));
        let approval_manager = Arc::new(ApprovalManager::new(60_000));
        let audit_logger = Arc::new(Mutex::new(
            AuditLogger::new(&paths.logs_dir).map_err(|e| e.to_string())?,
        ));
        let credentials: Arc<dyn CredentialStore> =
            Arc::new(WindowsDpapiCredentialStore::new(&paths.credentials_file));

        let telemetry = Arc::new(TelemetryStore::new());
        let proxy_manager = Arc::new(ProfileEgressProxyManager::new(Arc::clone(&telemetry)));
        let vpn_manager = Arc::new(VpnManager::new(
            paths.user_data_dir.clone(),
            Arc::clone(&credentials),
            Arc::clone(&audit_logger),
            Arc::clone(&proxy_manager),
        ));
        let adblock_manager = Arc::new(AdblockManager::new(
            paths.user_data_dir.clone(),
            paths.adblock_cache_dir.clone(),
            Arc::clone(&telemetry),
        ));
        let data_saver_manager = Arc::new(DataSaverManager::new(
            paths.user_data_dir.clone(),
            Arc::clone(&telemetry),
        ));
        let tab_suspender = Arc::new(TabSuspender::new());
        let assistant_service = Arc::new(AssistantService::new(
            paths.user_data_dir.clone(),
            Arc::clone(&credentials),
            Arc::clone(&agent_registry),
            Arc::clone(&approval_manager),
            Arc::clone(&audit_logger),
        ));
        let settings = Arc::new(SettingsManager::new(paths.user_data_dir.clone()));
        let ai_usage = Arc::new(AiUsageTracker::new(paths.user_data_dir.clone()));
        ai_usage.set_enabled(settings.get().track_ai_usage);
        assistant_service.set_usage_tracker(Arc::clone(&ai_usage));
        let passwords = Arc::new(PasswordVault::new(
            paths.user_data_dir.clone(),
            Arc::clone(&credentials),
            Arc::clone(&audit_logger),
        ));
        let catalog = Arc::new(BotCatalog::new(paths.user_data_dir.clone()));
        let mcp_servers = Arc::new(
            McpServerManager::new(
                paths.user_data_dir.clone(),
                Arc::clone(&catalog),
                Arc::clone(&audit_logger),
            )
            .with_credentials(Arc::clone(&credentials)),
        );
        let bm = BotManager::new(
            paths.user_data_dir.clone(),
            Arc::clone(&assistant_service),
            Arc::clone(&catalog),
            Arc::clone(&agent_registry),
            Arc::clone(&approval_manager),
            Arc::clone(&audit_logger),
        );
        bm.attach_mcp_servers(Arc::clone(&mcp_servers));
        let bot_manager = Arc::new(bm);
        let swarm_orchestrator = Arc::new(SwarmOrchestrator::new(
            paths.user_data_dir.clone(),
            Arc::clone(&bot_manager),
            Arc::clone(&audit_logger),
        ));
        let task_scheduler = Arc::new(TaskScheduler::new(
            paths.user_data_dir.clone(),
            Arc::clone(&bot_manager),
            Arc::clone(&swarm_orchestrator),
            Arc::clone(&audit_logger),
        ));

        let assets_dir = resolve_assets_dir();

        Ok(Arc::new(Self {
            headless,
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: Instant::now(),
            paths,
            admin_token,
            profile_manager,
            agent_registry,
            approval_manager,
            audit_logger,
            telemetry,
            proxy_manager,
            vpn_manager,
            adblock_manager,
            data_saver_manager,
            tab_suspender,
            assistant_service,
            settings,
            ai_usage,
            passwords,
            catalog,
            mcp_servers,
            bot_manager,
            swarm_orchestrator,
            task_scheduler,
            shared_tabs,
            ui,
            assets_dir,
            control_base_url: Arc::new(RwLock::new(None)),
            state_dirty: AtomicBool::new(false),
        }))
    }

    pub fn set_control_base_url(&self, base_url: String) {
        if let Ok(mut g) = self.control_base_url.write() {
            *g = Some(base_url);
        }
    }

    pub fn assets_info(&self) -> Value {
        let base = self
            .control_base_url
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_default();
        let themes = [
            "ignis_fatuus",
            "lantern_marsh",
            "foxfire_glade",
            "kitsunebi_violet",
            "fen_mist",
            "peat_ember",
            "beacon_contrast",
        ];
        let mut wallpapers = serde_json::Map::new();
        let mut thumbs = serde_json::Map::new();
        for t in themes {
            wallpapers.insert(
                t.to_string(),
                Value::String(format!("{}/assets/themes/{}.jpg", base, t)),
            );
            thumbs.insert(
                t.to_string(),
                Value::String(format!("{}/assets/themes/thumbs/{}.jpg", base, t)),
            );
        }
        let custom_wallpaper_url = self.settings.custom_wallpaper_path().map(|_| {
            let ver = chrono::Utc::now().timestamp_millis();
            format!("{}/assets/custom-wallpaper?v={}", base, ver)
        });
        json!({
            "baseUrl": base,
            "brandingIconUrl": format!("{}/assets/branding/wisp-icon.png", base),
            "brandingLogoUrl": format!("{}/assets/branding/wisp-logo.png", base),
            "wispBotIconUrl": format!("{}/assets/branding/the-wisp-bot.png", base),
            "themeWallpapers": wallpapers,
            "themeThumbs": thumbs,
            "customWallpaperUrl": custom_wallpaper_url,
        })
    }

    pub fn profile_webview_dir(&self, profile_id: &str) -> PathBuf {
        self.paths.profiles_dir.join(profile_id).join("webview2")
    }

    pub fn build_skill_export_context(&self) -> SkillExportContext {
        let control_base_url = self
            .control_base_url
            .read()
            .ok()
            .and_then(|g| g.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:47821".to_string());

        let resolve_bin = |exe_name: &str| -> String {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let cand = dir.join(exe_name);
                    if cand.is_file() {
                        return cand.to_string_lossy().to_string();
                    }
                }
            }
            exe_name.to_string()
        };

        let (profiles, active_profile_id) = {
            let pm = self.profile_manager.lock().unwrap();
            let active = pm.get_active_profile().map(|p| p.id);
            let profs = pm
                .list_profiles()
                .into_iter()
                .map(|p| format!("{} ({})", p.name, p.id))
                .collect::<Vec<_>>();
            (profs, active)
        };

        let schedules = self.task_scheduler.list_schedules();
        let bots = self
            .bot_manager
            .list_bots()
            .into_iter()
            .map(|b| {
                let sched_count = schedules
                    .iter()
                    .filter(|s| s.target_kind == "bot" && s.target_id == b.id)
                    .count();
                if sched_count > 0 {
                    format!("{} ({}, {} schedules)", b.name, b.id, sched_count)
                } else {
                    format!("{} ({})", b.name, b.id)
                }
            })
            .collect::<Vec<_>>();

        let swarms = self
            .swarm_orchestrator
            .list_swarms()
            .into_iter()
            .map(|s| format!("{} ({})", s.name, s.id))
            .collect::<Vec<_>>();

        let skills = self
            .catalog
            .list_skills()
            .into_iter()
            .map(|s| {
                if s.tags.is_empty() {
                    s.name
                } else {
                    format!("{} [{}]", s.name, s.tags.join(", "))
                }
            })
            .collect::<Vec<_>>();

        let personalities = self
            .catalog
            .list_personalities()
            .into_iter()
            .map(|p| format!("{} ({})", p.name, p.tone))
            .collect::<Vec<_>>();

        let bot_tools = self
            .catalog
            .list_tools()
            .into_iter()
            .map(|t| t.name)
            .collect::<Vec<_>>();

        // Sanitized AI provider display summaries ONLY: never include API keys or tokens.
        let ai_providers = self
            .assistant_service
            .list_providers()
            .into_iter()
            .map(|p| format!("{} ({:?} / {})", p.name, p.provider, p.model))
            .collect::<Vec<_>>();

        SkillExportContext {
            control_base_url,
            mcp_binary_hint: resolve_bin("ai-browser-mcp.exe"),
            cli_binary_hint: resolve_bin("ai-browser-cli.exe"),
            profiles,
            active_profile_id,
            bots,
            swarms,
            skills,
            personalities,
            bot_tools,
            ai_providers,
        }
    }

    pub fn export_ai_skill(&self, req: &ExportAiSkillRequest) -> ExportAiSkillResponse {
        let ctx = self.build_skill_export_context();
        SkillExporter::generate(&ctx, req)
    }

    pub fn write_ai_skill(&self, req: &WriteAiSkillRequest) -> Result<WriteAiSkillResponse, String> {
        let ctx = self.build_skill_export_context();
        SkillExporter::write_to_dir(&ctx, req)
    }

    pub fn sync_settings_ui(&self, saved: &browser_core::types::BrowserSettings) {
        self.ai_usage.set_enabled(saved.track_ai_usage);
        self.ui.send_fire_and_forget(UiCommand::SetColorMode {
            mode: saved.color_mode,
        });
        if !self.headless {
            let payload = json!({
                "type": "settings_changed",
                "settings": saved,
            })
            .to_string();
            self.ui
                .send_fire_and_forget(UiCommand::SendChromeMessage { json: payload });
        }
    }

    pub fn get_snapshot(&self, profile_id_override: Option<&str>) -> SessionSnapshot {
        let (profiles, active_profile) = {
            let pm = self.profile_manager.lock().unwrap();
            let profiles = pm.list_profiles();
            let active = profile_id_override
                .and_then(|id| pm.get_profile(id))
                .or_else(|| pm.get_active_profile());
            (profiles, active)
        };
        let active_id = active_profile
            .as_ref()
            .map(|p| p.id.as_str())
            .unwrap_or("prof_personal");

        let tabs = self.shared_tabs.get_all_tabs();
        let vpn = self.vpn_manager.get_state();
        let ds = self.data_saver_manager.get_status(active_id);
        let adblock = self.adblock_manager.get_status(active_id);
        let pending_approvals = self
            .approval_manager
            .list_approvals(Some(browser_core::ApprovalStatus::Pending));

        SessionSnapshot {
            active_profile,
            profiles,
            tabs,
            vpn,
            data_saver: DataSaverSessionInfo {
                config: ds.config,
                metrics: ds.metrics,
            },
            adblock,
            pending_approvals,
        }
    }

    pub fn mark_state_dirty(&self) {
        self.state_dirty.store(true, Ordering::Relaxed);
    }

    pub fn emit_state_changed(&self) {
        self.state_dirty.store(false, Ordering::Relaxed);
        if self.headless {
            return;
        }
        let snapshot = self.get_snapshot(None);
        self.ui
            .send_fire_and_forget(UiCommand::EmitStateChanged {
                snapshot: Box::new(snapshot),
            });
    }

    pub fn sync_vpn_webrtc_guards(&self) {
        let policy = self.vpn_manager.get_state().webrtc_policy;
        self.ui.send_fire_and_forget(UiCommand::SyncWebRtcPolicy {
            profile_id: None,
            policy,
        });
    }

    pub fn sync_data_saver_guards(&self, profile_id: &str) {
        let (enabled, block_autoplay_media, defer_offscreen_images) =
            self.data_saver_manager.get_script_flags(profile_id);
        self.ui.send_fire_and_forget(UiCommand::SyncDataSaverFlags {
            profile_id: profile_id.to_string(),
            enabled,
            block_autoplay_media,
            defer_offscreen_images,
        });
    }

    pub async fn update_adblock_lists_for_profile(
        &self,
        profile_id: Option<&str>,
    ) -> Result<AdblockStatus, String> {
        let pid = profile_id.map(str::to_string).unwrap_or_else(|| {
            self.profile_manager
                .lock()
                .unwrap()
                .get_active_profile()
                .map(|p| p.id)
                .unwrap_or_else(|| "prof_personal".to_string())
        });
        let killswitch_blocked = self
            .vpn_manager
            .is_killswitch_blocking_url("https://easylist.to/");
        let proxy_url = if killswitch_blocked {
            None
        } else {
            let port = self.proxy_manager.ensure_profile_proxy(&pid).await?;
            let auth = self
                .proxy_manager
                .enable_local_auth_for_profile(&pid)
                .await?;
            Some(format!("http://{}:{}@127.0.0.1:{}", auth.0, auth.1, port))
        };
        let st = self
            .adblock_manager
            .update_lists_for_profile(&pid, proxy_url.as_deref(), killswitch_blocked)
            .await?;
        self.emit_state_changed();
        Ok(st)
    }

    pub fn start_background_tasks(self: &Arc<Self>) {
        if !self.headless {
            let state_deb = Arc::clone(self);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(500));
                loop {
                    interval.tick().await;
                    if state_deb.state_dirty.swap(false, Ordering::AcqRel) {
                        state_deb.emit_state_changed();
                    }
                }
            });
        }
        let state_susp = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            interval.tick().await;
            loop {
                interval.tick().await;
                let cfg = state_susp.settings.get();
                if cfg.auto_suspend_background_tabs && cfg.idle_tab_suspend_minutes > 0 {
                    let idle_ms = (cfg.idle_tab_suspend_minutes as u64).saturating_mul(60_000);
                    let _ = state_susp.suspend_idle_tabs(idle_ms).await;
                }
            }
        });
    }

    async fn ensure_profile_proxy_with_auth(&self, profile_id: &str) -> Result<u16, ControlError> {
        let port = self
            .proxy_manager
            .ensure_profile_proxy(profile_id)
            .await
            .map_err(|e| ControlError::new(ErrorCode::InternalError, e))?;
        let _ = self
            .proxy_manager
            .enable_local_auth_for_profile(profile_id)
            .await;
        Ok(port)
    }

    pub async fn create_profile(&self, req: CreateProfileRequest) -> Result<Profile, ControlError> {
        let created = {
            let mut pm = self.profile_manager.lock().unwrap();
            pm.create_profile(browser_core::CreateProfileOptions {
                name: req.name,
                user_agent: req.user_agent,
                ..Default::default()
            })
            .map_err(|e| ControlError::new(ErrorCode::InvalidRequest, e.to_string()))?
        };
        let _ = self.ensure_profile_proxy_with_auth(&created.id).await?;
        self.emit_state_changed();
        Ok(created)
    }

    pub async fn delete_profile(&self, id: &str) -> Result<bool, ControlError> {
        if id.trim() == "prof_personal" {
            return Err(ControlError::new(
                ErrorCode::InvalidRequest,
                "Cannot delete the built-in Personal profile.",
            ));
        }
        let deleted = {
            let mut pm = self.profile_manager.lock().unwrap();
            pm.delete_profile(id).map_err(|e| match e {
                browser_core::ProfileError::Control {
                    code,
                    message,
                    matches,
                } => ControlError {
                    code,
                    message,
                    details: matches.map(|m| json!({ "matches": m })),
                },
                other => ControlError::new(ErrorCode::InvalidRequest, other.to_string()),
            })?
        };
        if deleted {
            let _ = self
                .ui
                .call(|tx| UiCommand::DropProfileEnv {
                    profile_id: id.to_string(),
                    tx,
                })
                .await;
            self.proxy_manager.remove_profile_proxy(id).await;
            self.adblock_manager.remove_profile(id);
            self.data_saver_manager.remove_profile(id);
            self.emit_state_changed();
        }
        Ok(deleted)
    }

    pub async fn select_profile(&self, id_or_name: &str) -> Result<Profile, ControlError> {
        let active = {
            let mut pm = self.profile_manager.lock().unwrap();
            pm.set_active_profile(id_or_name).map_err(|e| match e {
                browser_core::ProfileError::Control {
                    code,
                    message,
                    matches,
                } => ControlError {
                    code,
                    message,
                    details: matches.map(|m| json!({ "matches": m })),
                },
                other => ControlError::new(ErrorCode::InvalidRequest, other.to_string()),
            })?
        };
        let proxy_port = self.ensure_profile_proxy_with_auth(&active.id).await?;
        let webrtc_policy = self.vpn_manager.get_state().webrtc_policy;
        let user_data_dir = self.profile_webview_dir(&active.id);
        let pid = active.id.clone();
        let ua = active.user_agent.clone();

        self.ui
            .call(|tx| UiCommand::SelectProfile {
                profile_id: pid,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent: ua,
                tx,
            })
            .await?;

        self.emit_state_changed();
        Ok(active)
    }

    pub async fn open_tab(
        &self,
        profile_id: &str,
        url: Option<String>,
        activate: bool,
    ) -> Result<Tab, ControlError> {
        let profile = {
            let pm = self.profile_manager.lock().unwrap();
            pm.get_profile(profile_id).ok_or_else(|| {
                ControlError::new(
                    ErrorCode::ProfileNotFound,
                    format!("Profile \"{}\" not found.", profile_id),
                )
            })?
        };
        let proxy_port = self.ensure_profile_proxy_with_auth(&profile.id).await?;
        let webrtc_policy = self.vpn_manager.get_state().webrtc_policy;
        let user_data_dir = self.profile_webview_dir(&profile.id);
        let pid = profile.id.clone();
        let ua = profile.user_agent.clone();

        let tab = self
            .ui
            .call(|tx| UiCommand::CreateTab {
                profile_id: pid,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent: ua,
                url: url.clone(),
                activate,
                tx,
            })
            .await?;

        self.emit_state_changed();
        Ok(tab)
    }

    pub async fn close_tab(&self, profile_id: &str, tab_id: &str) -> Result<(), ControlError> {
        let pid = profile_id.to_string();
        let tid = tab_id.to_string();
        self.ui
            .call(|tx| UiCommand::CloseTab {
                profile_id: pid,
                tab_id: tid,
                tx,
            })
            .await?;
        let is_active_profile = self
            .profile_manager
            .lock()
            .unwrap()
            .get_active_profile()
            .is_some_and(|p| p.id == profile_id);
        if is_active_profile && self.shared_tabs.get_tabs_for_profile(profile_id).is_empty() {
            let _ = self
                .open_tab(profile_id, Some("about:blank".to_string()), true)
                .await;
        }
        self.emit_state_changed();
        Ok(())
    }

    pub async fn activate_tab(&self, profile_id: &str, tab_id: &str) -> Result<Tab, ControlError> {
        let profile = {
            let pm = self.profile_manager.lock().unwrap();
            pm.get_profile(profile_id).ok_or_else(|| {
                ControlError::new(
                    ErrorCode::ProfileNotFound,
                    format!("Profile \"{}\" not found.", profile_id),
                )
            })?
        };
        let proxy_port = self.ensure_profile_proxy_with_auth(&profile.id).await?;
        let webrtc_policy = self.vpn_manager.get_state().webrtc_policy;
        let user_data_dir = self.profile_webview_dir(&profile.id);
        let pid = profile.id.clone();
        let tid = tab_id.to_string();
        let ua = profile.user_agent.clone();

        let tab = self
            .ui
            .call(|tx| UiCommand::ActivateTab {
                profile_id: pid,
                tab_id: tid,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent: ua,
                tx,
            })
            .await?;
        self.emit_state_changed();
        Ok(tab)
    }

    pub async fn ensure_live_tab(
        &self,
        profile_id: &str,
        tab_id: Option<&str>,
    ) -> Result<Tab, ControlError> {
        let profile = {
            let pm = self.profile_manager.lock().unwrap();
            pm.get_profile(profile_id).ok_or_else(|| {
                ControlError::new(
                    ErrorCode::ProfileNotFound,
                    format!("Profile \"{}\" not found.", profile_id),
                )
            })?
        };
        let proxy_port = self.ensure_profile_proxy_with_auth(&profile.id).await?;
        let webrtc_policy = self.vpn_manager.get_state().webrtc_policy;
        let user_data_dir = self.profile_webview_dir(&profile.id);
        let pid = profile.id.clone();
        let tid = tab_id.map(str::to_string);
        let ua = profile.user_agent.clone();

        self.ui
            .call(|tx| UiCommand::EnsureTabActive {
                profile_id: pid,
                tab_id: tid,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent: ua,
                tx,
            })
            .await
    }

    pub async fn navigate(
        &self,
        profile_id: &str,
        tab_id: Option<String>,
        url: String,
    ) -> Result<NavigateResponse, ControlError> {
        let profile = {
            let pm = self.profile_manager.lock().unwrap();
            pm.get_profile(profile_id).ok_or_else(|| {
                ControlError::new(
                    ErrorCode::ProfileNotFound,
                    format!("Profile \"{}\" not found.", profile_id),
                )
            })?
        };
        let proxy_port = self.ensure_profile_proxy_with_auth(&profile.id).await?;
        let webrtc_policy = self.vpn_manager.get_state().webrtc_policy;
        let user_data_dir = self.profile_webview_dir(&profile.id);
        let pid = profile.id.clone();
        let ua = profile.user_agent.clone();

        let res = self
            .ui
            .call(|tx| UiCommand::Navigate {
                profile_id: pid,
                tab_id,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent: ua,
                url,
                tx,
            })
            .await?;
        self.emit_state_changed();
        Ok(res)
    }

    pub async fn read_page(&self, req: &PageReadRequest) -> Result<PageReadResponse, ControlError> {
        let tab = self
            .ensure_live_tab(&req.profile_id, req.tab_id.as_deref())
            .await?;
        self.shared_tabs.mark_agent_active(&tab.id);
        self.tab_suspender.mark_active(&tab.id);
        let res = cdp::read_page(&self.ui, &tab.id, req).await;
        self.shared_tabs.unmark_agent_active(&tab.id);
        res
    }

    pub async fn click(&self, req: &PageClickRequest) -> Result<PageClickResponse, ControlError> {
        let tab = self
            .ensure_live_tab(&req.profile_id, req.tab_id.as_deref())
            .await?;
        self.shared_tabs.mark_agent_active(&tab.id);
        self.tab_suspender.mark_active(&tab.id);
        let res = cdp::click(&self.ui, &tab.id, req).await;
        self.shared_tabs.unmark_agent_active(&tab.id);
        res
    }

    pub async fn type_text(&self, req: &PageTypeRequest) -> Result<PageTypeResponse, ControlError> {
        let tab = self
            .ensure_live_tab(&req.profile_id, req.tab_id.as_deref())
            .await?;
        self.shared_tabs.mark_agent_active(&tab.id);
        self.tab_suspender.mark_active(&tab.id);
        let res = cdp::type_text(&self.ui, &tab.id, req).await;
        self.shared_tabs.unmark_agent_active(&tab.id);
        res
    }

    pub async fn wait_for(&self, req: &PageWaitRequest) -> Result<PageWaitResponse, ControlError> {
        let tab = self
            .ensure_live_tab(&req.profile_id, req.tab_id.as_deref())
            .await?;
        self.shared_tabs.mark_agent_active(&tab.id);
        self.tab_suspender.mark_active(&tab.id);
        let res = cdp::wait_for(&self.ui, &tab.id, req).await;
        self.shared_tabs.unmark_agent_active(&tab.id);
        res
    }

    pub async fn screenshot(
        &self,
        req: &PageScreenshotRequest,
    ) -> Result<PageScreenshotResponse, ControlError> {
        let tab = self
            .ensure_live_tab(&req.profile_id, req.tab_id.as_deref())
            .await?;
        self.shared_tabs.mark_agent_active(&tab.id);
        self.tab_suspender.mark_active(&tab.id);
        let res = cdp::screenshot(&self.ui, &tab.id, req).await;
        self.shared_tabs.unmark_agent_active(&tab.id);
        res
    }

    pub async fn suspend_idle_tabs(&self, max_idle_ms: u64) -> Vec<SuspendedTabRecord> {
        let active_set = self.shared_tabs.active_tab_ids_set();
        let agent_set = self.shared_tabs.agent_active_set();
        let audible_set = self.shared_tabs.audible_tab_ids();
        let to_suspend = self.tab_suspender.find_tabs_to_suspend(
            max_idle_ms,
            &active_set,
            &agent_set,
            &audible_set,
        );

        let mut actually_suspended = Vec::new();
        for tid in &to_suspend {
            let dirty_or_unknown = match cdp::has_dirty_form_inputs(&self.ui, tid).await {
                Ok(dirty) => dirty,
                Err(_) => !self.headless,
            };
            if dirty_or_unknown {
                self.tab_suspender.mark_active(tid);
                continue;
            }
            let tid_c = tid.clone();
            if self
                .ui
                .call(|tx| UiCommand::SuspendTab { tab_id: tid_c, tx })
                .await
                .is_ok()
            {
                actually_suspended.push(tid.clone());
            }
        }
        if !actually_suspended.is_empty() {
            self.emit_state_changed();
        }
        self.tab_suspender
            .list_suspended()
            .into_iter()
            .filter(|r| actually_suspended.contains(&r.tab_id))
            .collect()
    }

    pub async fn ai_chat(
        self: &Arc<Self>,
        mut input: AssistantChatInput,
    ) -> ControlResponse<AiChatResponse> {
        input.headless = self.headless;
        let scope = input
            .context_scope
            .as_deref()
            .unwrap_or_else(|| {
                if input.include_page_context == Some(true) {
                    "page"
                } else {
                    "none"
                }
            })
            .to_string();

        if let Some(raw_page) = input.page_text.take() {
            let page_url = input.page_url.clone().unwrap_or_else(|| "about:blank".to_string());
            input.page_text = Some(
                sanitize_page_for_agent(FrameInput {
                    url: &page_url,
                    title: input.page_title.as_deref(),
                    text: &raw_page,
                    max_chars: Some(12_000),
                })
                .framed_text,
            );
        }
        if let Some(raw_sel) = input.selection_text.take() {
            let page_url = input.page_url.clone().unwrap_or_else(|| "about:blank".to_string());
            input.selection_text = Some(
                sanitize_page_for_agent(FrameInput {
                    url: &page_url,
                    title: input.page_title.as_deref(),
                    text: &raw_sel,
                    max_chars: Some(4_000),
                })
                .framed_text,
            );
        }

        if scope != "none" {
            let pid = input.profile_id.clone().unwrap_or_else(|| {
                self.profile_manager
                    .lock()
                    .unwrap()
                    .get_active_profile()
                    .map(|p| p.id)
                    .unwrap_or_else(|| "prof_personal".to_string())
            });
            input.profile_id = Some(pid.clone());
            if let Ok(tab) = self.ensure_live_tab(&pid, input.tab_id.as_deref()).await {
                input.tab_id = Some(tab.id.clone());
                if scope == "selection" && input.selection_text.is_none() {
                    let sel = cdp::get_selection_text(&self.ui, &tab.id).await;
                    let framed = sanitize_page_for_agent(FrameInput {
                        url: &tab.url,
                        title: Some(&tab.title),
                        text: &sel,
                        max_chars: Some(4_000),
                    })
                    .framed_text;
                    input.selection_text = Some(framed);
                    input.page_url = Some(tab.url.clone());
                    input.page_title = Some(tab.title.clone());
                } else if scope == "page" && input.page_text.is_none() {
                    if let Ok(page) = cdp::read_page(
                        &self.ui,
                        &tab.id,
                        &PageReadRequest {
                            profile_id: pid.clone(),
                            tab_id: Some(tab.id.clone()),
                            include_html: Some(false),
                            max_chars: Some(12_000),
                        },
                    )
                    .await
                    {
                        input.page_text = Some(page.content.framed_text);
                        input.page_url = Some(page.url);
                        input.page_title = Some(page.title);
                    }
                }
            }
        }

        let this = Arc::clone(self);
        let executor: ExecuteBrowserActionFn = Arc::new(move |act: AiBrowserAction| {
            let st = Arc::clone(&this);
            Box::pin(async move {
                match act.action.as_str() {
                    "click" => {
                        let res = st
                            .click(&PageClickRequest {
                                profile_id: act.profile_id,
                                tab_id: act.tab_id,
                                selector: act.selector,
                                text: act.text,
                                role: act.role,
                                name: act.name,
                                timeout_ms: None,
                                approval_id: None,
                            })
                            .await?;
                        Ok(serde_json::to_value(res).unwrap_or(Value::Null))
                    }
                    "type" => {
                        let res = st
                            .type_text(&PageTypeRequest {
                                profile_id: act.profile_id,
                                tab_id: act.tab_id,
                                selector: act.selector,
                                label: act.label,
                                text: act.text.unwrap_or_default(),
                                clear: Some(true),
                                submit: act.submit,
                                is_secret: Some(false),
                                timeout_ms: None,
                                approval_id: None,
                            })
                            .await?;
                        Ok(serde_json::to_value(res).unwrap_or(Value::Null))
                    }
                    "navigate" => {
                        let raw_url = act.url.unwrap_or_default();
                        let parsed = Url::parse(raw_url.trim()).map_err(|_| {
                            ControlError::new(
                                ErrorCode::InvalidRequest,
                                "Invalid navigate URL.",
                            )
                        })?;
                        if parsed.scheme() != "http" && parsed.scheme() != "https" {
                            return Err(ControlError::new(
                                ErrorCode::InvalidRequest,
                                "AI navigate action only allows http:// or https:// URLs.",
                            ));
                        }
                        let final_url = parsed.to_string();
                        open_or_navigate_tab(
                            &st,
                            &act.profile_id,
                            act.tab_id.as_deref(),
                            final_url.clone(),
                        )
                        .await?;
                        st.emit_state_changed();
                        Ok(json!({ "navigated": true, "url": final_url }))
                    }
                    "search" => {
                        let query = act.query.unwrap_or_default().trim().to_string();
                        if query.is_empty() || query.chars().count() > 500 {
                            return Err(ControlError::new(
                                ErrorCode::InvalidRequest,
                                "Search query must be 1..=500 characters.",
                            ));
                        }
                        let settings = st.settings.get();
                        let search_url = build_search_url(&settings, &query);
                        open_or_navigate_tab(
                            &st,
                            &act.profile_id,
                            act.tab_id.as_deref(),
                            search_url.clone(),
                        )
                        .await?;
                        st.emit_state_changed();
                        Ok(json!({ "searched": true, "query": query, "url": search_url }))
                    }
                    other => Err(ControlError::new(
                        ErrorCode::InvalidRequest,
                        format!("Unsupported AI browser action: {}", other),
                    )),
                }
            })
        });

        let res = self.assistant_service.chat(input, Some(executor)).await;
        let providers = self.assistant_service.list_providers();
        self.emit_ai_changed(&providers);
        self.emit_state_changed();
        res
    }

    fn emit_ai_changed(&self, providers: &[AiProviderConfig]) {
        if !self.headless {
            let payload = json!({
                "type": "ai_changed",
                "providers": providers,
            })
            .to_string();
            self.ui
                .send_fire_and_forget(UiCommand::SendChromeMessage { json: payload });
        }
    }

    pub async fn connect_ai(&self) -> ControlResponse<Vec<AiProviderConfig>> {
        let providers = self.assistant_service.auto_connect_all().await;
        let cur = self.settings.get();
        let needs_default_provider = cur
            .default_ai_provider_id
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if needs_default_provider {
            if let Some((pid, model)) = self.assistant_service.preferred_provider_and_model(
                cur.default_ai_provider_id.as_deref(),
                cur.default_ai_model.as_deref(),
            ) {
                if pid != "local_demo" {
                    let patch = UpdateSettingsRequest {
                        default_ai_provider_id: Some(pid),
                        default_ai_model: if model.trim().is_empty() {
                            None
                        } else {
                            Some(model)
                        },
                        ..Default::default()
                    };
                    if let Ok(saved) = self.settings.update(patch) {
                        self.sync_settings_ui(&saved);
                    }
                }
            }
        }
        self.emit_ai_changed(&providers);
        ControlResponse::Ok(providers)
    }

    pub async fn auto_connect_ai_on_startup(&self) {
        let _ = self.connect_ai().await;
    }

    pub fn bot_bridge(self: &Arc<Self>) -> Arc<dyn BotBrowserBridge> {
        Arc::new(AppBotBridge {
            state: Arc::clone(self),
        })
    }

    pub async fn open_ai_subscription(
        self: &Arc<Self>,
        req: OpenSubscriptionRequest,
    ) -> Result<OpenSubscriptionResponse, ControlError> {
        let profile_id = if let Some(pid) = req.profile_id.as_deref().filter(|s| !s.trim().is_empty()) {
            let pm = self.profile_manager.lock().unwrap();
            pm.get_profile(pid)
                .map(|p| p.id)
                .ok_or_else(|| ControlError::new(ErrorCode::ProfileNotFound, format!("Profile \"{}\" not found.", pid)))?
        } else {
            self.profile_manager
                .lock()
                .unwrap()
                .get_active_profile()
                .map(|p| p.id)
                .unwrap_or_else(|| "prof_personal".to_string())
        };

        let provider_id = req
            .provider_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| match req.provider {
                Some(AiProviderType::SubscriptionChatgpt) => "sub_chatgpt".to_string(),
                Some(AiProviderType::SubscriptionGemini) => "sub_gemini".to_string(),
                _ => "sub_claude".to_string(),
            });

        let provider_cfg = self.assistant_service.get_provider(&provider_id);
        let fallback_type = req
            .provider
            .or_else(|| provider_cfg.as_ref().map(|p| p.provider))
            .unwrap_or(AiProviderType::SubscriptionClaude);

        let url = req
            .url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .or_else(|| {
                provider_cfg
                    .as_ref()
                    .and_then(|p| p.subscription_url.clone())
                    .filter(|u| !u.trim().is_empty())
            })
            .unwrap_or_else(|| default_subscription_url(fallback_type).to_string());

        let tab = self.open_tab(&profile_id, Some(url.clone()), true).await?;
        Ok(OpenSubscriptionResponse {
            provider_id,
            profile_id,
            tab,
            url,
        })
    }

    pub async fn autofill_password(
        &self,
        id: &str,
        req: AutofillPasswordRequest,
    ) -> Result<AutofillPasswordResponse, ControlError> {
        let entry = self.passwords.get_entry(id).ok_or_else(|| {
            ControlError::new(
                ErrorCode::InvalidRequest,
                format!("Password entry \"{}\" not found.", id),
            )
        })?;

        if entry.profile_id != req.profile_id {
            return Err(ControlError::new(
                ErrorCode::ProfileAccessDenied,
                format!(
                    "Password entry \"{}\" belongs to profile \"{}\", not \"{}\".",
                    id, entry.profile_id, req.profile_id
                ),
            ));
        }

        let tab = self
            .ensure_live_tab(&req.profile_id, req.tab_id.as_deref())
            .await?;
        let live_url = cdp::get_current_url(&self.ui, &tab.id).await;
        let current_url = if live_url.trim().is_empty() {
            tab.url.clone()
        } else {
            live_url
        };

        if !origins_match_for_autofill(&entry.origin, &current_url) {
            return Err(ControlError::new(
                ErrorCode::ProfileAccessDenied,
                format!(
                    "Origin mismatch: vault entry origin \"{}\" does not match active tab URL \"{}\".",
                    entry.origin, current_url
                ),
            ));
        }

        let revealed = self
            .passwords
            .reveal_password(id, None)
            .map_err(|e| ControlError::new(ErrorCode::InternalError, e))?;

        let user_sel = req
            .username_selector
            .unwrap_or_else(|| {
                "input[type=\"email\"], input[name*=\"email\" i], input[name*=\"user\" i], input[autocomplete*=\"username\" i], input[type=\"text\"]"
                    .to_string()
            });
        let pass_sel = req
            .password_selector
            .unwrap_or_else(|| "input[type=\"password\"]".to_string());

        let filled_username = cdp::type_text(
            &self.ui,
            &tab.id,
            &PageTypeRequest {
                profile_id: req.profile_id.clone(),
                tab_id: Some(tab.id.clone()),
                selector: Some(user_sel),
                label: None,
                text: revealed.username.clone(),
                clear: Some(true),
                submit: Some(false),
                is_secret: Some(false),
                timeout_ms: Some(3000),
                approval_id: req.approval_id.clone(),
            },
        )
        .await
        .is_ok();

        let do_submit = req.submit.unwrap_or(false);
        cdp::type_text(
            &self.ui,
            &tab.id,
            &PageTypeRequest {
                profile_id: req.profile_id.clone(),
                tab_id: Some(tab.id.clone()),
                selector: Some(pass_sel),
                label: None,
                text: revealed.password,
                clear: Some(true),
                submit: Some(do_submit),
                is_secret: Some(true),
                timeout_ms: Some(3000),
                approval_id: req.approval_id,
            },
        )
        .await?;

        self.passwords.touch_last_used(id);
        Ok(AutofillPasswordResponse {
            id: id.to_string(),
            profile_id: req.profile_id,
            tab_id: tab.id,
            username: revealed.username,
            filled_username,
            filled_password: true,
            submitted: do_submit,
        })
    }

    pub async fn handle_chrome_rpc(self: &Arc<Self>, id: String, method: String, params: Value) {
        let result: Result<Value, String> = self.dispatch_chrome_rpc(&method, params).await;
        let payload = match result {
            Ok(data) => json!({ "type": "rpc_result", "id": id, "ok": true, "data": data }),
            Err(err) => json!({ "type": "rpc_result", "id": id, "ok": false, "error": err }),
        };
        self.ui
            .send_fire_and_forget(UiCommand::SendChromeMessage {
                json: payload.to_string(),
            });
    }

    async fn dispatch_chrome_rpc(
        self: &Arc<Self>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let active_profile_id = self
            .profile_manager
            .lock()
            .unwrap()
            .get_active_profile()
            .map(|p| p.id)
            .unwrap_or_else(|| "prof_personal".to_string());

        match method {
            "getState" => Ok(serde_json::to_value(self.get_snapshot(None)).unwrap()),
            "createProfile" => {
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let res = match self
                    .create_profile(CreateProfileRequest {
                        name,
                        user_agent: None,
                    })
                    .await
                {
                    Ok(p) => ControlResponse::Ok(p),
                    Err(e) => ControlResponse::Err(e),
                };
                Ok(serde_json::to_value(res).unwrap())
            }
            "selectProfile" => {
                let pid = params
                    .get("profileId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let res = match self.select_profile(pid).await {
                    Ok(p) => ControlResponse::Ok(p),
                    Err(e) => ControlResponse::Err(e),
                };
                Ok(serde_json::to_value(res).unwrap())
            }
            "openTab" => {
                let url = params.get("url").and_then(Value::as_str).map(str::to_string);
                let res = match self.open_tab(&active_profile_id, url, true).await {
                    Ok(t) => ControlResponse::Ok(t),
                    Err(e) => ControlResponse::Err(e),
                };
                Ok(serde_json::to_value(res).unwrap())
            }
            "closeTab" => {
                let tid = params.get("tabId").and_then(Value::as_str).unwrap_or("");
                let res = match self.close_tab(&active_profile_id, tid).await {
                    Ok(()) => ControlResponse::Ok(Value::Null),
                    Err(e) => ControlResponse::Err(e),
                };
                Ok(serde_json::to_value(res).unwrap())
            }
            "activateTab" => {
                let tid = params.get("tabId").and_then(Value::as_str).unwrap_or("");
                let res = match self.activate_tab(&active_profile_id, tid).await {
                    Ok(t) => ControlResponse::Ok(t),
                    Err(e) => ControlResponse::Err(e),
                };
                Ok(serde_json::to_value(res).unwrap())
            }
            "navigate" => {
                let url = params
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("about:blank")
                    .to_string();
                let tid = params.get("tabId").and_then(Value::as_str).map(str::to_string);
                let res = match self.navigate(&active_profile_id, tid, url).await {
                    Ok(n) => ControlResponse::Ok(n),
                    Err(e) => ControlResponse::Err(e),
                };
                Ok(serde_json::to_value(res).unwrap())
            }
            "goBack" => {
                let tid = params.get("tabId").and_then(Value::as_str).map(str::to_string);
                let _ = self
                    .ui
                    .call(|tx| UiCommand::GoBack {
                        profile_id: active_profile_id.clone(),
                        tab_id: tid,
                        tx,
                    })
                    .await;
                Ok(Value::Null)
            }
            "goForward" => {
                let tid = params.get("tabId").and_then(Value::as_str).map(str::to_string);
                let _ = self
                    .ui
                    .call(|tx| UiCommand::GoForward {
                        profile_id: active_profile_id.clone(),
                        tab_id: tid,
                        tx,
                    })
                    .await;
                Ok(Value::Null)
            }
            "reload" => {
                let tid = params.get("tabId").and_then(Value::as_str).map(str::to_string);
                let _ = self
                    .ui
                    .call(|tx| UiCommand::Reload {
                        profile_id: active_profile_id.clone(),
                        tab_id: tid,
                        tx,
                    })
                    .await;
                Ok(Value::Null)
            }
            "listAgents" => {
                let agents: Vec<AgentPrincipal> = self.agent_registry.lock().unwrap().list_agents();
                Ok(serde_json::to_value(agents).unwrap())
            }
            "createAgent" => {
                let req: CreateAgentRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let created: AgentCreateResult = self
                    .agent_registry
                    .lock()
                    .unwrap()
                    .create_agent(req)
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::to_value(created).unwrap())
            }
            "revokeAgent" => {
                let aid = params.get("agentId").and_then(Value::as_str).unwrap_or("");
                self.agent_registry.lock().unwrap().revoke_agent(aid);
                Ok(Value::Null)
            }
            "listApprovals" => {
                let list: Vec<ApprovalRequest> = self.approval_manager.list_approvals(None);
                Ok(serde_json::to_value(list).unwrap())
            }
            "resolveApproval" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let dec_str = params.get("decision").and_then(Value::as_str).unwrap_or("denied");
                let decision = if dec_str == "approved" {
                    ApprovalDecision::Approved
                } else {
                    ApprovalDecision::Denied
                };
                let reason = params.get("reason").and_then(Value::as_str).map(str::to_string);
                let res = self
                    .approval_manager
                    .resolve_approval(id, decision, "local_admin", reason);
                self.emit_state_changed();
                Ok(serde_json::to_value(res).unwrap())
            }
            "queryLogs" => {
                let q: LogsQuery = serde_json::from_value(params).unwrap_or_default();
                let logs: Vec<AuditEntry> = self.audit_logger.lock().unwrap().query(&q);
                Ok(serde_json::to_value(logs).unwrap())
            }
            "getVpnState" => {
                let st: VpnState = self.vpn_manager.get_state();
                Ok(serde_json::to_value(st).unwrap())
            }
            "configureVpn" => {
                let req: VpnConfigureRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let st = self.vpn_manager.configure(req).await?;
                self.sync_vpn_webrtc_guards();
                self.emit_state_changed();
                Ok(serde_json::to_value(st).unwrap())
            }
            "connectVpn" => {
                let st = self.vpn_manager.connect().await?;
                self.sync_vpn_webrtc_guards();
                self.emit_state_changed();
                Ok(serde_json::to_value(st).unwrap())
            }
            "disconnectVpn" => {
                let st = self.vpn_manager.disconnect().await?;
                self.sync_vpn_webrtc_guards();
                self.emit_state_changed();
                Ok(serde_json::to_value(st).unwrap())
            }
            "setKillSwitch" => {
                let enabled = params.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                let st = self.vpn_manager.set_kill_switch(enabled).await?;
                self.sync_vpn_webrtc_guards();
                self.emit_state_changed();
                Ok(serde_json::to_value(st).unwrap())
            }
            "getDataSaverStatus" => {
                let pid = params
                    .get("profileId")
                    .and_then(Value::as_str)
                    .unwrap_or(&active_profile_id);
                let st: DataSaverStatusResponse = self.data_saver_manager.get_status(pid);
                Ok(serde_json::to_value(st).unwrap())
            }
            "configureDataSaver" => {
                let pid = params
                    .get("profileId")
                    .and_then(Value::as_str)
                    .unwrap_or(&active_profile_id)
                    .to_string();
                let req: DataSaverConfigureRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let st = self.data_saver_manager.configure(&pid, req)?;
                let _ = self.profile_manager.lock().unwrap().update_profile(
                    &pid,
                    UpdateProfilePatch {
                        data_saver_enabled: Some(st.config.enabled),
                        ..Default::default()
                    },
                );
                self.sync_data_saver_guards(&pid);
                self.emit_state_changed();
                Ok(serde_json::to_value(st).unwrap())
            }
            "resetDataSaver" => {
                let pid = params
                    .get("profileId")
                    .and_then(Value::as_str)
                    .unwrap_or(&active_profile_id);
                self.data_saver_manager.reset(pid);
                self.sync_data_saver_guards(pid);
                self.emit_state_changed();
                Ok(Value::Null)
            }
            "getAdblockStatus" => {
                let pid = params
                    .get("profileId")
                    .and_then(Value::as_str)
                    .unwrap_or(&active_profile_id);
                let st: AdblockStatus = self.adblock_manager.get_status(pid);
                Ok(serde_json::to_value(st).unwrap())
            }
            "configureAdblock" => {
                let pid = params
                    .get("profileId")
                    .and_then(Value::as_str)
                    .unwrap_or(&active_profile_id)
                    .to_string();
                let req: AdblockConfigureRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let st = self.adblock_manager.configure(&pid, req)?;
                let _ = self.profile_manager.lock().unwrap().update_profile(
                    &pid,
                    UpdateProfilePatch {
                        adblock_enabled: Some(st.enabled),
                        ..Default::default()
                    },
                );
                self.emit_state_changed();
                Ok(serde_json::to_value(st).unwrap())
            }
            "disableAdblockForCurrentSiteAndReload" => {
                let tab = self.shared_tabs.resolve_tab(&active_profile_id, None);
                if let Some(t) = tab {
                    if let Ok(u) = Url::parse(&t.url) {
                        if let Some(host) = u.host_str() {
                            let _ = self.adblock_manager.configure(
                                &active_profile_id,
                                AdblockConfigureRequest {
                                    enabled: None,
                                    allowlist_host: Some(host.to_string()),
                                    remove_allowlist_host: None,
                                },
                            );
                        }
                    }
                    let _ = self
                        .ui
                        .call(|tx| UiCommand::Reload {
                            profile_id: active_profile_id.clone(),
                            tab_id: Some(t.id),
                            tx,
                        })
                        .await;
                }
                let st = self.adblock_manager.get_status(&active_profile_id);
                self.emit_state_changed();
                Ok(serde_json::to_value(st).unwrap())
            }
            "updateAdblockLists" => {
                let st = self
                    .update_adblock_lists_for_profile(Some(&active_profile_id))
                    .await?;
                Ok(serde_json::to_value(st).unwrap())
            }
            "deleteProfile" => {
                let id = params.get("profileId").and_then(Value::as_str).unwrap_or("");
                let deleted = self.delete_profile(id).await.map_err(|e| e.message)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "listAiProviders" => {
                let list: Vec<AiProviderConfig> = self.assistant_service.list_providers();
                Ok(serde_json::to_value(list).unwrap())
            }
            "upsertAiProvider" => {
                let req: UpsertAiProviderRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.assistant_service.upsert_provider(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "sendAiChat" => {
                let req: AssistantChatInput =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let res = self.ai_chat(req).await;
                Ok(serde_json::to_value(res).unwrap())
            }
            "ai:listClis" | "ai:detectClis" => {
                let clis = self.assistant_service.detect_and_sync_clis();
                Ok(serde_json::to_value(clis).unwrap())
            }
            "ai:connect" => match self.connect_ai().await {
                ControlResponse::Ok(list) => Ok(serde_json::to_value(list).unwrap()),
                ControlResponse::Err(e) => Err(e.message),
            },
            "ai:openSubscription" => {
                let req: OpenSubscriptionRequest =
                    serde_json::from_value(params).unwrap_or_default();
                let res = self
                    .open_ai_subscription(req)
                    .await
                    .map_err(|e| e.message)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            "bots:list" => Ok(serde_json::to_value(self.bot_manager.list_bots()).unwrap()),
            "bots:upsert" => {
                let req: UpsertBotRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.bot_manager.upsert_bot(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "bots:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.bot_manager.delete_bot(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "bots:run" => {
                let id = params
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let req: RunBotRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let run = self
                    .bot_manager
                    .run_bot(&id, req, self.bot_bridge())
                    .await
                    .map_err(|e| e.message)?;
                self.emit_state_changed();
                Ok(serde_json::to_value(run).unwrap())
            }
            "bots:runs" => {
                let bot_id = params.get("botId").and_then(Value::as_str);
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let runs = self.bot_manager.list_runs(bot_id, limit);
                Ok(serde_json::to_value(runs).unwrap())
            }
            "bots:reports" => {
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(50);
                let reports = self.bot_manager.list_reports(limit);
                Ok(serde_json::to_value(reports).unwrap())
            }
            "mcpServers:list" => {
                Ok(serde_json::to_value(self.mcp_servers.list_servers()).unwrap())
            }
            "mcpServers:upsert" => {
                let req: UpsertMcpServerRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.mcp_servers.upsert_server(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "mcpServers:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.mcp_servers.delete_server(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "mcpServers:sync" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let synced = self.mcp_servers.sync_server(id).await?;
                Ok(serde_json::to_value(synced).unwrap())
            }
            "schedules:list" => {
                Ok(serde_json::to_value(self.task_scheduler.list_schedules()).unwrap())
            }
            "schedules:upsert" => {
                let req: UpsertScheduleRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.task_scheduler.upsert_schedule(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "schedules:toggle" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let enabled = params.get("enabled").and_then(Value::as_bool).unwrap_or(true);
                let saved = self.task_scheduler.toggle_schedule(id, enabled)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "schedules:runNow" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let task = self
                    .task_scheduler
                    .run_now(id, self.bot_bridge())
                    .await
                    .map_err(|e| e.message)?;
                self.emit_state_changed();
                Ok(serde_json::to_value(task).unwrap())
            }
            "schedules:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.task_scheduler.delete_schedule(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "swarms:list" => {
                Ok(serde_json::to_value(self.swarm_orchestrator.list_swarms()).unwrap())
            }
            "swarms:upsert" => {
                let req: UpsertSwarmRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.swarm_orchestrator.upsert_swarm(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "swarms:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.swarm_orchestrator.delete_swarm(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "swarms:run" => {
                let id = params
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let req: RunSwarmRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let run = self
                    .swarm_orchestrator
                    .run_swarm(&id, req, self.bot_bridge())
                    .await
                    .map_err(|e| e.message)?;
                self.emit_state_changed();
                Ok(serde_json::to_value(run).unwrap())
            }
            "swarms:runs" => {
                let swarm_id = params.get("swarmId").and_then(Value::as_str);
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let runs = self.swarm_orchestrator.list_runs(swarm_id, limit);
                Ok(serde_json::to_value(runs).unwrap())
            }
            "swarms:getRun" => {
                let run_id = params.get("runId").and_then(Value::as_str).unwrap_or("");
                let run = self
                    .swarm_orchestrator
                    .get_run(run_id)
                    .ok_or_else(|| format!("Swarm run \"{}\" not found.", run_id))?;
                Ok(serde_json::to_value(run).unwrap())
            }
            "swarms:cancelRun" => {
                let run_id = params.get("runId").and_then(Value::as_str).unwrap_or("");
                let run = self
                    .swarm_orchestrator
                    .cancel_run(run_id)
                    .map_err(|e| e.message)?;
                self.emit_state_changed();
                Ok(serde_json::to_value(run).unwrap())
            }
            "skills:list" => Ok(serde_json::to_value(self.catalog.list_skills()).unwrap()),
            "skills:upsert" => {
                let req: UpsertSkillRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.catalog.upsert_skill(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "skills:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.catalog.delete_skill(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "personalities:list" => {
                Ok(serde_json::to_value(self.catalog.list_personalities()).unwrap())
            }
            "personalities:upsert" => {
                let req: UpsertPersonalityRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.catalog.upsert_personality(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "personalities:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.catalog.delete_personality(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "personalities:reset" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let reset = self.catalog.reset_personality_preset(id)?;
                Ok(serde_json::to_value(reset).unwrap())
            }
            "tools:list" => Ok(serde_json::to_value(self.catalog.list_tools()).unwrap()),
            "tools:upsert" => {
                let req: UpsertBotToolRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.catalog.upsert_tool(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "tools:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.catalog.delete_tool(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "settings:get" => Ok(serde_json::to_value(self.settings.get()).unwrap()),
            "settings:update" => {
                let patch: UpdateSettingsRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.settings.update(patch)?;
                self.sync_settings_ui(&saved);
                Ok(serde_json::to_value(saved).unwrap())
            }
            "settings:reset" => {
                let saved = self.settings.reset()?;
                self.sync_settings_ui(&saved);
                Ok(serde_json::to_value(saved).unwrap())
            }
            "ai:usage" => {
                let providers = self.assistant_service.list_providers();
                Ok(serde_json::to_value(
                    self.ai_usage.summary_with_live_quotas(&providers),
                )
                .unwrap())
            }
            "ai:usageReset" => {
                let summary = self.ai_usage.reset()?;
                Ok(serde_json::to_value(summary).unwrap())
            }
            "passwords:list" => {
                let pid = params.get("profileId").and_then(Value::as_str);
                let q = params.get("query").and_then(Value::as_str);
                let origin = params.get("origin").and_then(Value::as_str);
                Ok(serde_json::to_value(self.passwords.list_entries(pid, q, origin)).unwrap())
            }
            "passwords:upsert" => {
                let req: UpsertPasswordRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.passwords.upsert_entry(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "passwords:delete" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let deleted = self.passwords.delete_entry(id)?;
                Ok(json!({ "deleted": deleted, "id": id }))
            }
            "passwords:reveal" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or("");
                let clear_secs = self.settings.get().clipboard_clear_seconds;
                let rev = self.passwords.reveal_password(id, Some(clear_secs))?;
                Ok(serde_json::to_value(rev).unwrap())
            }
            "passwords:autofill" => {
                let id = params
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut req: AutofillPasswordRequest = serde_json::from_value(params)
                    .unwrap_or(AutofillPasswordRequest {
                        profile_id: active_profile_id.clone(),
                        tab_id: None,
                        origin: None,
                        username_selector: None,
                        password_selector: None,
                        submit: None,
                        approval_id: None,
                    });
                if req.profile_id.trim().is_empty() {
                    req.profile_id = active_profile_id.clone();
                }
                let res = self
                    .autofill_password(&id, req)
                    .await
                    .map_err(|e| e.message)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            "passwords:generate" => {
                let opts: PasswordGeneratorOptions =
                    serde_json::from_value(params).unwrap_or_default();
                let res = PasswordVault::generate_password(&opts)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            "passwords:import" => {
                let req: ImportPasswordsRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let res = self.passwords.import_passwords(req)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            "passwords:export" => {
                let req: ExportPasswordsRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let res = self.passwords.export_passwords(req)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            "assets:info" => Ok(self.assets_info()),
            "settings:uploadWallpaper" => {
                let req: UploadWallpaperRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let saved = self.settings.save_custom_wallpaper(req)?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "settings:clearWallpaper" => {
                let saved = self.settings.clear_custom_wallpaper()?;
                Ok(serde_json::to_value(saved).unwrap())
            }
            "ai:exportSkill" => {
                let req: ExportAiSkillRequest = if params.is_null() {
                    ExportAiSkillRequest::default()
                } else {
                    serde_json::from_value(params).map_err(|e| e.to_string())?
                };
                let res = self.export_ai_skill(&req);
                Ok(serde_json::to_value(res).unwrap())
            }
            "ai:writeSkill" => {
                let req: WriteAiSkillRequest =
                    serde_json::from_value(params).map_err(|e| e.to_string())?;
                let res = self.write_ai_skill(&req)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            _ => Err(format!("Unknown Chrome RPC method: {}", method)),
        }
    }
}

pub struct AppBotBridge {
    state: Arc<AppState>,
}

impl BotBrowserBridge for AppBotBridge {
    fn open_or_focus_profile_tab(
        &self,
        profile_id: &str,
        url: Option<&str>,
    ) -> BoxFuture<Result<Tab, ControlError>> {
        let st = Arc::clone(&self.state);
        let pid = profile_id.to_string();
        let url_opt = url.map(str::to_string);
        Box::pin(async move {
            if let Some(existing) = st.shared_tabs.resolve_tab(&pid, None) {
                if let Some(ref target_url) = url_opt {
                    let nav = st
                        .navigate(&pid, Some(existing.id), target_url.clone())
                        .await?;
                    return Ok(nav.tab);
                }
                return st.activate_tab(&pid, &existing.id).await;
            }
            st.open_tab(&pid, url_opt, true).await
        })
    }

    fn navigate(
        &self,
        profile_id: &str,
        tab_id: &str,
        url: &str,
    ) -> BoxFuture<Result<NavigateResponse, ControlError>> {
        let st = Arc::clone(&self.state);
        let pid = profile_id.to_string();
        let tid = tab_id.to_string();
        let target = url.to_string();
        Box::pin(async move { st.navigate(&pid, Some(tid), target).await })
    }

    fn read_page(
        &self,
        profile_id: &str,
        tab_id: &str,
        max_chars: Option<usize>,
    ) -> BoxFuture<Result<PageReadResponse, ControlError>> {
        let st = Arc::clone(&self.state);
        let pid = profile_id.to_string();
        let tid = tab_id.to_string();
        Box::pin(async move {
            st.read_page(&PageReadRequest {
                profile_id: pid,
                tab_id: Some(tid),
                include_html: Some(false),
                max_chars,
            })
            .await
        })
    }

    fn execute_action(
        &self,
        agent: &AgentPrincipal,
        profile_id: &str,
        tab_id: &str,
        action: AiBrowserAction,
    ) -> BoxFuture<Result<Value, ControlError>> {
        let st = Arc::clone(&self.state);
        let agent = agent.clone();
        let pid = profile_id.to_string();
        let tid = tab_id.to_string();
        Box::pin(async move {
            if !agent.allowed_profile_ids.iter().any(|p| p == "*" || p == &pid) {
                return Err(ControlError::new(
                    ErrorCode::ProfileAccessDenied,
                    format!(
                        "Agent \"{}\" is not allowed to access profile \"{}\".",
                        agent.name, pid
                    ),
                ));
            }

            let kind = match action.action.as_str() {
                "click" => RiskActionKind::Click,
                "type" => RiskActionKind::Type,
                other => {
                    return Err(ControlError::new(
                        ErrorCode::InvalidRequest,
                        format!("Unsupported bot browser action: {}", other),
                    ));
                }
            };

            let risk = classify_action_risk(&RiskClassificationInput {
                action: Some(kind),
                url: None,
                role: action.role.as_deref(),
                name: action.name.as_deref(),
                label: action.label.as_deref(),
                text: action.text.as_deref(),
                selector: action.selector.as_deref(),
                submit: action.submit.unwrap_or(false),
            });

            if !agent.allowed_actions.contains(&risk.category) {
                return Err(ControlError::new(
                    ErrorCode::ActionNotAllowed,
                    format!(
                        "Agent \"{}\" is not allowed to perform {:?} actions.",
                        agent.name, risk.category
                    ),
                ));
            }

            match action.action.as_str() {
                "click" => {
                    let res = st
                        .click(&PageClickRequest {
                            profile_id: pid,
                            tab_id: Some(tid),
                            selector: action.selector,
                            text: action.text,
                            role: action.role,
                            name: action.name,
                            timeout_ms: None,
                            approval_id: None,
                        })
                        .await?;
                    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
                }
                "type" => {
                    let res = st
                        .type_text(&PageTypeRequest {
                            profile_id: pid,
                            tab_id: Some(tid),
                            selector: action.selector,
                            label: action.label,
                            text: action.text.unwrap_or_default(),
                            clear: Some(true),
                            submit: action.submit,
                            is_secret: Some(false),
                            timeout_ms: None,
                            approval_id: None,
                        })
                        .await?;
                    Ok(serde_json::to_value(res).unwrap_or(Value::Null))
                }
                _ => unreachable!(),
            }
        })
    }

    fn set_tab_agent_active(&self, tab_id: &str, active: bool) {
        if active {
            self.state.shared_tabs.mark_agent_active(tab_id);
        } else {
            self.state.shared_tabs.unmark_agent_active(tab_id);
        }
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            b' ' => out.push('+'),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{:02X}", byte);
            }
        }
    }
    out
}

fn build_search_url(settings: &browser_core::types::BrowserSettings, query: &str) -> String {
    let encoded = percent_encode_query(query);
    match settings.search_engine {
        SearchEngine::Google => format!("https://www.google.com/search?q={}", encoded),
        SearchEngine::Bing => format!("https://www.bing.com/search?q={}", encoded),
        SearchEngine::Brave => format!("https://search.brave.com/search?q={}", encoded),
        SearchEngine::Kagi => format!("https://kagi.com/search?q={}", encoded),
        SearchEngine::Custom => {
            let tmpl = settings.custom_search_url.as_deref().unwrap_or("").trim();
            if tmpl.contains("{q}") {
                tmpl.replace("{q}", &encoded)
            } else if !tmpl.is_empty() {
                format!("{}{}", tmpl, encoded)
            } else {
                format!("https://duckduckgo.com/?q={}", encoded)
            }
        }
        SearchEngine::Duckduckgo => format!("https://duckduckgo.com/?q={}", encoded),
    }
}

async fn open_or_navigate_tab(
    st: &Arc<AppState>,
    profile_id: &str,
    tab_id: Option<&str>,
    url: String,
) -> Result<(), ControlError> {
    if let Some(t) = st.shared_tabs.resolve_tab(profile_id, tab_id) {
        st.navigate(profile_id, Some(t.id), url).await?;
    } else {
        st.open_tab(profile_id, Some(url), true).await?;
    }
    Ok(())
}

fn origins_match_for_autofill(entry_origin: &str, current_url: &str) -> bool {
    let Ok(cur) = Url::parse(current_url) else {
        return false;
    };
    let cur_origin = cur.origin().ascii_serialization();
    if cur_origin == entry_origin {
        return true;
    }
    if let Ok(ent) = Url::parse(entry_origin) {
        let is_loop = |h: Option<&str>| matches!(h, Some("localhost") | Some("127.0.0.1") | Some("[::1]"));
        if is_loop(cur.host_str())
            && is_loop(ent.host_str())
            && cur.port_or_known_default() == ent.port_or_known_default()
        {
            return true;
        }
    }
    false
}

fn resolve_assets_dir() -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("assets"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("../../../assets"));
            candidates.push(exe_dir.join("../../assets"));
            candidates.push(exe_dir.join("assets"));
        }
    }
    let manifest_fallback = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../assets");
    candidates.push(manifest_fallback.clone());

    for cand in candidates {
        if cand.join("themes").join("ignis_fatuus.jpg").is_file() {
            return cand.canonicalize().unwrap_or(cand);
        }
    }
    manifest_fallback
        .canonicalize()
        .unwrap_or(manifest_fallback)
}
