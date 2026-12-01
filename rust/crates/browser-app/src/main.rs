mod app_state;
mod cdp;
mod control_server;
mod ui_types;
mod webview;

use crate::app_state::AppState;
use crate::control_server::start_control_server;
use crate::ui_types::{SharedTabs, UiHandle};
use crate::webview::{create_event_loop, run_sta_event_loop, WebViewServices};
use browser_platform::{clear_control_endpoint, PlatformPaths};
use clap::Parser;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(name = "ai-browser", about = "Pure-Rust Chromium (WebView2) AI Desktop Browser")]
struct Args {
    #[arg(long)]
    headless: bool,
    #[arg(long, default_value_t = 0)]
    control_port: u16,
    #[arg(long)]
    data_dir: Option<PathBuf>,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    url: Option<String>,
}

fn main() {
    let args = Args::parse();
    let paths = PlatformPaths::resolve(args.data_dir.as_deref());

    let event_loop = create_event_loop();
    let proxy = event_loop.create_proxy();
    let ui_handle = UiHandle::new(proxy);
    let shared_tabs = SharedTabs::new();

    let state = AppState::build(args.headless, paths.clone(), ui_handle, shared_tabs.clone())
        .expect("Failed to initialize browser AppState");

    let initial_profile = {
        let mut pm = state.profile_manager.lock().unwrap();
        if let Some(ref sel) = args.profile {
            let _ = pm.set_active_profile(sel);
        }
        pm.get_active_profile()
            .map(|p| p.id)
            .unwrap_or_else(|| "prof_personal".to_string())
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create Tokio runtime");
    let rt_handle = rt.handle().clone();

    let app_cell: Arc<OnceLock<Arc<AppState>>> = Arc::new(OnceLock::new());
    let _ = app_cell.set(Arc::clone(&state));

    let state_for_bg = Arc::clone(&state);
    let initial_url = args.url.clone();
    let initial_profile_bg = initial_profile.clone();
    let requested_port = args.control_port;
    let is_headless = args.headless;

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<u16, String>>();

    std::thread::spawn(move || {
        rt.block_on(async move {
            if let Err(e) = state_for_bg.adblock_manager.init().await {
                eprintln!("[adblock] init warning: {}", e);
            }

            // Ensure default/active profile has a local egress proxy bound + authenticated
            let _ = state_for_bg
                .proxy_manager
                .ensure_profile_proxy(&initial_profile_bg)
                .await;
            let _ = state_for_bg
                .proxy_manager
                .enable_local_auth_for_profile(&initial_profile_bg)
                .await;

            match start_control_server(Arc::clone(&state_for_bg), requested_port).await {
                Ok((port, _srv_handle)) => {
                    let _ = ready_tx.send(Ok(port));
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            }

            if !is_headless
                && std::env::var("AIBROWSER_DISABLE_AI_AUTOCONNECT").as_deref() != Ok("1")
            {
                let state_ai = Arc::clone(&state_for_bg);
                tokio::spawn(async move {
                    state_ai.auto_connect_ai_on_startup().await;
                });
            }

            // Start 1-second background scheduler loop + 500ms dirty-state debounce + 30s tab suspender
            let _scheduler_handle = state_for_bg
                .task_scheduler
                .clone()
                .start_background_loop(state_for_bg.bot_bridge());
            state_for_bg.start_background_tasks();

            // Open initial tab if headed or --url was supplied
            if !is_headless || initial_url.is_some() {
                let url = initial_url.or_else(|| Some("about:blank".to_string()));
                let _ = state_for_bg.open_tab(&initial_profile_bg, url, true).await;
            }

            // Periodic state sync in headed mode so VPN health & Data Saver metrics stay live
            if !is_headless {
                let state_tick = Arc::clone(&state_for_bg);
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_millis(1500));
                    loop {
                        interval.tick().await;
                        state_tick.emit_state_changed();
                    }
                });
            }

            // Keep runtime alive until process exits
            std::future::pending::<()>().await;
        });
    });

    let state_for_cb = Arc::clone(&state);
    let state_for_dirty = Arc::clone(&state);
    let state_for_rpc = Arc::clone(&state);
    let rt_for_rpc = rt_handle.clone();

    let services = WebViewServices {
        vpn: Arc::clone(&state.vpn_manager),
        proxy_manager: Arc::clone(&state.proxy_manager),
        adblock: Arc::clone(&state.adblock_manager),
        data_saver: Arc::clone(&state.data_saver_manager),
        telemetry: Arc::clone(&state.telemetry),
        tab_suspender: Arc::clone(&state.tab_suspender),
        shared_tabs,
        on_state_changed: Arc::new(move || {
            state_for_cb.emit_state_changed();
        }),
        on_state_dirty: Arc::new(move || {
            state_for_dirty.mark_state_dirty();
        }),
        on_chrome_rpc: Arc::new(move |id, method, params| {
            let st = Arc::clone(&state_for_rpc);
            rt_for_rpc.spawn(async move {
                st.handle_chrome_rpc(id, method, params).await;
            });
        }),
    };

    // Wait briefly for ControlServer startup so control-endpoint.json is written ASAP
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(port)) => {
            eprintln!(
                "[ai-browser] ControlServer listening on http://127.0.0.1:{} (headless={})",
                port, args.headless
            );
        }
        Ok(Err(e)) => {
            eprintln!("[ai-browser] Failed to start ControlServer: {}", e);
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("[ai-browser] Timed out waiting for ControlServer startup");
            std::process::exit(1);
        }
    }

    let initial_color_mode = state.settings.get().color_mode;
    run_sta_event_loop(
        event_loop,
        args.headless,
        paths.user_data_dir.clone(),
        initial_profile,
        initial_color_mode,
        services,
    );

    let _ = clear_control_endpoint(&paths.control_endpoint_file);
}
