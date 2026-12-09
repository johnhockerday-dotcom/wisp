use crate::ui_types::{normalize_url_input, SharedTabs, UiCommand};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use browser_core::{
    ColorMode, ControlError, ErrorCode, NavigateResponse, Tab, VpnStatus, WebRtcIpHandlingPolicy,
};
use browser_services::{
    AdblockManager, DataSaverManager, ProfileEgressProxyManager, TabSuspender, TelemetryStore,
    VpnManager,
};
use chrono::Utc;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopProxy};
use tao::platform::windows::WindowBuilderExtWindows;
use tao::platform::windows::WindowExtWindows;
use tao::window::{Theme, Window, WindowBuilder};
use tokio::sync::oneshot;
use webview2_com::Microsoft::Web::WebView2::Win32::{
    CreateCoreWebView2EnvironmentWithOptions, ICoreWebView2, ICoreWebView2Controller,
    ICoreWebView2Environment, ICoreWebView2EnvironmentOptions, ICoreWebView2Settings2,
    ICoreWebView2_10, ICoreWebView2_13, ICoreWebView2_8,
    COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_AUTO,
    COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK, COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST,
};
use webview2_com::{
    take_pwstr, AddScriptToExecuteOnDocumentCreatedCompletedHandler,
    BasicAuthenticationRequestedEventHandler, CallDevToolsProtocolMethodCompletedHandler,
    CapturePreviewCompletedHandler, CoreWebView2EnvironmentOptions,
    CreateCoreWebView2ControllerCompletedHandler, CreateCoreWebView2EnvironmentCompletedHandler,
    DevToolsProtocolEventReceivedEventHandler, DocumentTitleChangedEventHandler,
    HistoryChangedEventHandler, IsDocumentPlayingAudioChangedEventHandler,
    NavigationCompletedEventHandler, NavigationStartingEventHandler,
    NewWindowRequestedEventHandler, WebMessageReceivedEventHandler,
    WebResourceRequestedEventHandler,
};
use windows::core::{Interface, BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::System::Com::{CoInitializeEx, IStream, COINIT_APARTMENTTHREADED, STREAM_SEEK_SET};
use windows::Win32::UI::Shell::SHCreateMemStream;
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindow, SetWindowPos, GW_CHILD, HWND_BOTTOM, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
};

const CHROME_HTML: &str = include_str!("../ui/chrome.html");

type EnvWaiter = Box<dyn FnOnce(Result<ICoreWebView2Environment, ControlError>)>;
type TabReadyCallback = Rc<RefCell<Option<Box<dyn FnOnce(Result<Tab, ControlError>)>>>>;

#[derive(Clone)]
pub struct WebViewServices {
    pub vpn: Arc<VpnManager>,
    pub proxy_manager: Arc<ProfileEgressProxyManager>,
    pub adblock: Arc<AdblockManager>,
    pub data_saver: Arc<DataSaverManager>,
    pub telemetry: Arc<TelemetryStore>,
    pub tab_suspender: Arc<TabSuspender>,
    pub shared_tabs: SharedTabs,
    pub on_state_changed: Arc<dyn Fn() + Send + Sync>,
    pub on_state_dirty: Arc<dyn Fn() + Send + Sync>,
    pub on_chrome_rpc: Arc<dyn Fn(String, String, Value) + Send + Sync>,
}

struct TabComEntry {
    profile_id: String,
    #[allow(dead_code)]
    env: ICoreWebView2Environment,
    controller: Option<ICoreWebView2Controller>,
    webview: Option<ICoreWebView2>,
    pending_nav: Vec<oneshot::Sender<Result<NavigateResponse, ControlError>>>,
    webrtc_script_id: Rc<RefCell<Option<String>>>,
    data_saver_script_id: Rc<RefCell<Option<String>>>,
    media_gesture_nonce: String,
}

struct WebViewHostState {
    window: Rc<Window>,
    hwnd: HWND,
    headless: bool,
    color_mode: ColorMode,
    data_dir: PathBuf,
    window_width: i32,
    window_height: i32,
    content_bounds: RECT,
    chrome_hwnd: Option<HWND>,
    chrome_controller: Option<ICoreWebView2Controller>,
    chrome_webview: Option<ICoreWebView2>,
    envs_by_profile: HashMap<String, ICoreWebView2Environment>,
    pending_env_waiters: HashMap<String, Vec<EnvWaiter>>,
    tabs: HashMap<String, TabComEntry>,
    active_profile_id: String,
    services: WebViewServices,
    #[allow(dead_code)]
    proxy: EventLoopProxy<UiCommand>,
}

#[derive(Debug, Deserialize)]
struct ChromeInboundMsg {
    #[serde(rename = "type")]
    msg_type: String,
    id: Option<String>,
    method: Option<String>,
    params: Option<Value>,
    bounds: Option<BoundsMsg>,
}

#[derive(Debug, Deserialize)]
struct BoundsMsg {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn color_mode_to_tao_theme(mode: ColorMode) -> Option<Theme> {
    match mode {
        ColorMode::Dark => Some(Theme::Dark),
        ColorMode::Light => Some(Theme::Light),
        ColorMode::System => None,
    }
}

fn apply_webview_color_scheme(wv: &ICoreWebView2, mode: ColorMode) {
    let scheme = match mode {
        ColorMode::Dark => COREWEBVIEW2_PREFERRED_COLOR_SCHEME_DARK,
        ColorMode::Light => COREWEBVIEW2_PREFERRED_COLOR_SCHEME_LIGHT,
        ColorMode::System => COREWEBVIEW2_PREFERRED_COLOR_SCHEME_AUTO,
    };
    if let Ok(wv13) = wv.cast::<ICoreWebView2_13>() {
        if let Ok(profile) = unsafe { wv13.Profile() } {
            unsafe {
                let _ = profile.SetPreferredColorScheme(scheme);
            }
        }
    }
}

fn new_tab_id() -> String {
    let mut bytes = [0u8; 5];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("tab_{}", hex::encode(bytes))
}

fn resource_context_to_str(ctx: COREWEBVIEW2_WEB_RESOURCE_CONTEXT) -> &'static str {
    if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT {
        "document"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET {
        "stylesheet"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE {
        "image"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA {
        "media"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT {
        "font"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT {
        "script"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST {
        "xhr"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH {
        "fetch"
    } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING {
        "ping"
    } else {
        "other"
    }
}

fn make_blocked_response(
    env: &ICoreWebView2Environment,
    status: i32,
    reason: &str,
    body: &str,
) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2WebResourceResponse> {
    let stream = unsafe { SHCreateMemStream(Some(body.as_bytes())) }?;
    let reason_w = to_wide(reason);
    let headers_w = to_wide("Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store");
    unsafe {
        env.CreateWebResourceResponse(
            &stream,
            status,
            PCWSTR(reason_w.as_ptr()),
            PCWSTR(headers_w.as_ptr()),
        )
        .ok()
    }
}

fn read_webview_url_and_title(webview: &ICoreWebView2, fallback_url: &str) -> (String, String, bool, bool) {
    let mut uri_pw = PWSTR::null();
    let url = if unsafe { webview.Source(&mut uri_pw) }.is_ok() {
        let s = take_pwstr(uri_pw);
        if s.is_empty() { fallback_url.to_string() } else { s }
    } else {
        fallback_url.to_string()
    };

    let mut title_pw = PWSTR::null();
    let title = if unsafe { webview.DocumentTitle(&mut title_pw) }.is_ok() {
        let s = take_pwstr(title_pw);
        if s.is_empty() { url.clone() } else { s }
    } else {
        url.clone()
    };

    let mut can_back = BOOL(0);
    let mut can_fwd = BOOL(0);
    unsafe {
        let _ = webview.CanGoBack(&mut can_back);
        let _ = webview.CanGoForward(&mut can_fwd);
    }
    (url, title, can_back.as_bool(), can_fwd.as_bool())
}

fn cdp_fire_and_forget(webview: &ICoreWebView2, method: &str, params_json: &str) {
    let m_w = to_wide(method);
    let p_w = to_wide(params_json);
    let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(())));
    unsafe {
        let _ = webview.CallDevToolsProtocolMethod(
            PCWSTR(m_w.as_ptr()),
            PCWSTR(p_w.as_ptr()),
            &handler,
        );
    }
}

fn map_cdp_resource_type(cdp_type: Option<&str>) -> &'static str {
    match cdp_type.unwrap_or("") {
        "Document" => "document",
        "Stylesheet" => "stylesheet",
        "Image" => "image",
        "Media" => "media",
        "Font" => "font",
        "Script" => "script",
        "XHR" | "Fetch" => "xhr",
        "Ping" => "ping",
        _ => "other",
    }
}

/// Listen for Chromium HTTP cache hits via CDP so disk/memory cache hits that
/// bypass `ProfileEgressProxy` are still reflected in `TelemetryStore`.
fn attach_cache_telemetry(
    wv: &ICoreWebView2,
    telemetry: Arc<TelemetryStore>,
    profile_id: String,
) {
    cdp_fire_and_forget(wv, "Network.enable", "{}");
    let seen_cached: Rc<RefCell<HashSet<String>>> = Rc::new(RefCell::new(HashSet::new()));

    let resp_name = to_wide("Network.responseReceived");
    if let Ok(receiver) = unsafe { wv.GetDevToolsProtocolEventReceiver(PCWSTR(resp_name.as_ptr())) } {
        let tel = Arc::clone(&telemetry);
        let pid = profile_id.clone();
        let seen = Rc::clone(&seen_cached);
        let handler = DevToolsProtocolEventReceivedEventHandler::create(Box::new(
            move |_sender, args_opt| {
                let Some(args) = args_opt else {
                    return Ok(());
                };
                let mut json_pw = PWSTR::null();
                if unsafe { args.ParameterObjectAsJson(&mut json_pw) }.is_err() {
                    return Ok(());
                }
                let json_str = take_pwstr(json_pw);
                let Ok(val) = serde_json::from_str::<Value>(&json_str) else {
                    return Ok(());
                };
                let Some(resp) = val.get("response") else {
                    return Ok(());
                };
                let url = resp.get("url").and_then(|v| v.as_str()).unwrap_or("");
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Ok(());
                }
                let status = resp.get("status").and_then(|v| v.as_i64()).unwrap_or(0);
                let from_disk = resp
                    .get("fromDiskCache")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let from_prefetch = resp
                    .get("fromPrefetchCache")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                // 304 revalidations hit ProfileEgressProxy and are already recorded there.
                if (from_disk || from_prefetch) && status != 304 {
                    let req_id = val
                        .get("requestId")
                        .and_then(|v| v.as_str())
                        .unwrap_or(url);
                    let mut guard = seen.borrow_mut();
                    if guard.len() > 512 {
                        guard.clear();
                    }
                    if guard.insert(req_id.to_string()) {
                        let rtype = map_cdp_resource_type(val.get("type").and_then(|v| v.as_str()));
                        tel.record_http_response(&pid, rtype, 0, 0, true, false);
                    }
                }
                Ok(())
            },
        ));
        let mut tok = 0i64;
        unsafe {
            let _ = receiver.add_DevToolsProtocolEventReceived(&handler, &mut tok);
        }
    }

    let mem_name = to_wide("Network.requestServedFromCache");
    if let Ok(receiver) = unsafe { wv.GetDevToolsProtocolEventReceiver(PCWSTR(mem_name.as_ptr())) } {
        let tel = telemetry;
        let pid = profile_id;
        let seen = seen_cached;
        let handler = DevToolsProtocolEventReceivedEventHandler::create(Box::new(
            move |_sender, args_opt| {
                let Some(args) = args_opt else {
                    return Ok(());
                };
                let mut json_pw = PWSTR::null();
                if unsafe { args.ParameterObjectAsJson(&mut json_pw) }.is_err() {
                    return Ok(());
                }
                let json_str = take_pwstr(json_pw);
                let Ok(val) = serde_json::from_str::<Value>(&json_str) else {
                    return Ok(());
                };
                if let Some(req_id) = val.get("requestId").and_then(|v| v.as_str()) {
                    let mut guard = seen.borrow_mut();
                    if guard.len() > 512 {
                        guard.clear();
                    }
                    if guard.insert(req_id.to_string()) {
                        tel.record_http_response(&pid, "other", 0, 0, true, false);
                    }
                }
                Ok(())
            },
        ));
        let mut tok = 0i64;
        unsafe {
            let _ = receiver.add_DevToolsProtocolEventReceived(&handler, &mut tok);
        }
    }
}

/// Enforce `iceTransportPolicy: 'relay'` in document context when VPN WebRTC
/// `disable_non_proxied_udp` is active so Edge WebView2 does not emit host/mDNS candidates.
fn extract_local_proxy_port(uri: &str) -> Option<u16> {
    let trimmed = uri.trim();
    if let Ok(parsed) = url::Url::parse(trimmed) {
        if parsed.host_str() == Some("127.0.0.1") {
            return parsed.port_or_known_default();
        }
    }
    if let Some(rest) = trimmed.strip_prefix("127.0.0.1:") {
        let port_part = rest.split(['/', '?', '#']).next().unwrap_or("");
        return port_part.parse::<u16>().ok();
    }
    None
}

fn build_data_saver_flags_script(
    enabled: bool,
    block_autoplay_media: bool,
    defer_offscreen_images: bool,
) -> String {
    format!(
        "window.__wispDataSaver = {{ enabled: {}, blockAutoplay: {}, deferImages: {}, blockAutoplayMedia: {}, deferOffscreenImages: {} }};",
        enabled,
        block_autoplay_media,
        defer_offscreen_images,
        block_autoplay_media,
        defer_offscreen_images
    )
}

fn gen_media_gesture_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn build_data_saver_tab_script(
    enabled: bool,
    block_autoplay_media: bool,
    defer_offscreen_images: bool,
    nonce: &str,
) -> String {
    let flags_js = build_data_saver_flags_script(
        enabled,
        block_autoplay_media,
        defer_offscreen_images,
    );
    if !enabled {
        return flags_js;
    }
    let nonce_json = serde_json::to_string(nonce).unwrap_or_else(|_| "\"\"".to_string());
    let media_gesture_bridge = format!(
        r#"(() => {{
  try {{
    if (window.__wispMediaGestureBound) return;
    window.__wispMediaGestureBound = true;
    const gestureNonce = {nonce_json};
    const wvPost = window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function'
      ? window.chrome.webview.postMessage.bind(window.chrome.webview)
      : null;
    if (!wvPost) return;
    const notifyMedia = (ev) => {{
      try {{
        if (!ev || !ev.isTrusted) return;
        const t = ev.target;
        if (!t) return;
        const isMedia = (t.tagName === 'VIDEO' || t.tagName === 'AUDIO')
          || (typeof t.closest === 'function' && !!t.closest('video, audio'));
        if (isMedia || (ev.type === 'click' && document.querySelector('video, audio'))) {{
          wvPost({{ type: 'wisp_user_media_gesture', nonce: gestureNonce }});
        }}
      }} catch {{}}
    }};
    window.addEventListener('pointerdown', notifyMedia, {{ capture: true, passive: true }});
    window.addEventListener('click', notifyMedia, {{ capture: true, passive: true }});
    window.addEventListener('play', notifyMedia, {{ capture: true, passive: true }});
  }} catch {{}}
}})();"#,
        nonce_json = nonce_json
    );
    format!(
        "{}\n{}\n{}",
        flags_js,
        DataSaverManager::autoplay_block_script(),
        media_gesture_bridge
    )
}

fn webrtc_policy_str(policy: WebRtcIpHandlingPolicy) -> &'static str {
    match policy {
        WebRtcIpHandlingPolicy::DisableNonProxiedUdp => "disable_non_proxied_udp",
        WebRtcIpHandlingPolicy::DefaultPublicInterfaceOnly => "default_public_interface_only",
        WebRtcIpHandlingPolicy::DefaultPublicAndPrivateInterfaces => {
            "default_public_and_private_interfaces"
        }
        WebRtcIpHandlingPolicy::Default => "default",
    }
}

fn install_script_with_tracking(
    wv: &ICoreWebView2,
    script: &str,
    slot: Rc<RefCell<Option<String>>>,
) {
    let old_id = slot.borrow_mut().take();
    if let Some(id) = old_id {
        let id_w = to_wide(&id);
        unsafe {
            let _ = wv.RemoveScriptToExecuteOnDocumentCreated(PCWSTR(id_w.as_ptr()));
        }
    }
    let script_w = to_wide(script);
    let handler = AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(
        move |hr_res, id_out| {
            if hr_res.is_ok() && !id_out.is_empty() {
                *slot.borrow_mut() = Some(id_out);
            }
            Ok(())
        },
    ));
    unsafe {
        let _ = wv.AddScriptToExecuteOnDocumentCreated(PCWSTR(script_w.as_ptr()), &handler);
    }
}

fn execute_script_fire_and_forget(wv: &ICoreWebView2, script: &str) {
    let script_w = to_wide(script);
    let ex_h = webview2_com::ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(())));
    unsafe {
        let _ = wv.ExecuteScript(PCWSTR(script_w.as_ptr()), &ex_h);
    }
}

fn install_webrtc_guard_script(wv: &ICoreWebView2, slot: Rc<RefCell<Option<String>>>) {
    const WEBRTC_GUARD_JS: &str = r#"(() => {
      window.__wispWebRtcPolicy = 'disable_non_proxied_udp';
      if (window.__aiBrowserWebRtcGuard) return;
      window.__aiBrowserWebRtcGuard = true;
      const NativeRTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
      if (!NativeRTC) return;
      const enforceConfig = (cfg) => {
        if (window.__wispWebRtcPolicy !== 'disable_non_proxied_udp') return cfg;
        const next = Object.assign({}, cfg || {});
        next.iceTransportPolicy = 'relay';
        return next;
      };
      function GuardedRTCPeerConnection(cfg, constraints) {
        return new NativeRTC(enforceConfig(cfg), constraints);
      }
      GuardedRTCPeerConnection.prototype = NativeRTC.prototype;
      Object.setPrototypeOf(GuardedRTCPeerConnection, NativeRTC);
      if (typeof NativeRTC.prototype.setConfiguration === 'function') {
        const origSetConfig = NativeRTC.prototype.setConfiguration;
        NativeRTC.prototype.setConfiguration = function(cfg) {
          return origSetConfig.call(this, enforceConfig(cfg));
        };
      }
      window.RTCPeerConnection = GuardedRTCPeerConnection;
      if (window.webkitRTCPeerConnection) {
        window.webkitRTCPeerConnection = GuardedRTCPeerConnection;
      }
    })();"#;
    install_script_with_tracking(wv, WEBRTC_GUARD_JS, slot);
}

impl WebViewHostState {
    fn sync_visibility_and_bounds(&self) {
        if let Some(ctrl) = &self.chrome_controller {
            let full = RECT {
                left: 0,
                top: 0,
                right: self.window_width.max(1),
                bottom: self.window_height.max(1),
            };
            unsafe {
                let _ = ctrl.SetBounds(full);
                let _ = ctrl.SetIsVisible(!self.headless);
            }
        }

        let active_tab_id = self
            .services
            .shared_tabs
            .resolve_tab(&self.active_profile_id, None)
            .map(|t| t.id);

        let bounds = if self.headless {
            RECT {
                left: 0,
                top: 0,
                right: 1280,
                bottom: 800,
            }
        } else {
            self.content_bounds
        };

        let show_content = self.headless
            || (bounds.right > bounds.left && bounds.bottom > bounds.top);

        for (tid, entry) in &self.tabs {
            let Some(ctrl) = &entry.controller else {
                continue;
            };
            let should_show = show_content
                && Some(tid.as_str()) == active_tab_id.as_deref()
                && entry.profile_id == self.active_profile_id;
            unsafe {
                if show_content {
                    let _ = ctrl.SetBounds(bounds);
                }
                let _ = ctrl.SetIsVisible(should_show);
            }
        }

        if !self.headless {
            if let Some(ch) = self.chrome_hwnd {
                unsafe {
                    let _ = SetWindowPos(
                        ch,
                        Some(HWND_BOTTOM),
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                    );
                }
            }
        }
    }

    fn init_chrome_webview(host: Rc<RefCell<Self>>) {
        let (hwnd, user_data_dir, w, h) = {
            let s = host.borrow();
            if s.headless {
                return;
            }
            (
                s.hwnd,
                s.data_dir.join("chrome-ui").join("webview2"),
                s.window_width,
                s.window_height,
            )
        };
        let _ = fs::create_dir_all(&user_data_dir);
        let udf_w = to_wide(&user_data_dir.to_string_lossy());
        let opts: ICoreWebView2EnvironmentOptions = CoreWebView2EnvironmentOptions::default().into();

        let host_for_env = Rc::clone(&host);
        let env_handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(
            move |hr_res, env_opt| {
                if hr_res.is_err() {
                    return Ok(());
                }
                let Some(env) = env_opt else {
                    return Ok(());
                };
                let host_for_ctrl = Rc::clone(&host_for_env);
                let ctrl_handler = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
                    move |hr_ctrl, ctrl_opt| {
                        if let Err(ref e) = hr_ctrl {
                            eprintln!("[ai-browser] chrome CreateCoreWebView2Controller failed: {}", e);
                            return Ok(());
                        }
                        let Some(ctrl) = ctrl_opt else {
                            return Ok(());
                        };
                        let Ok(wv) = (unsafe { ctrl.CoreWebView2() }) else {
                            return Ok(());
                        };
                        apply_webview_color_scheme(&wv, host_for_ctrl.borrow().color_mode);

                        let full = RECT {
                            left: 0,
                            top: 0,
                            right: w.max(1),
                            bottom: h.max(1),
                        };
                        unsafe {
                            let _ = ctrl.SetBounds(full);
                            let _ = ctrl.SetIsVisible(true);
                        }

                        // Record chrome child HWND (at this moment it is the chrome WebView2 HWND)
                        let child_hwnd = unsafe { GetWindow(hwnd, GW_CHILD) }.ok();

                        let host_for_msg = Rc::clone(&host_for_ctrl);
                        let msg_handler = WebMessageReceivedEventHandler::create(Box::new(
                            move |_sender, args_opt| {
                                let Some(args) = args_opt else {
                                    return Ok(());
                                };
                                let mut json_pw = PWSTR::null();
                                if unsafe { args.WebMessageAsJson(&mut json_pw) }.is_err() {
                                    return Ok(());
                                }
                                let raw = take_pwstr(json_pw);
                                if let Ok(parsed) = serde_json::from_str::<ChromeInboundMsg>(&raw) {
                                    match parsed.msg_type.as_str() {
                                        "setContentBounds" => {
                                            if let Some(b) = parsed.bounds {
                                                let mut st = host_for_msg.borrow_mut();
                                                st.content_bounds = if b.width <= 0 || b.height <= 0 {
                                                    RECT {
                                                        left: 0,
                                                        top: 0,
                                                        right: 0,
                                                        bottom: 0,
                                                    }
                                                } else {
                                                    RECT {
                                                        left: b.x.max(0),
                                                        top: b.y.max(0),
                                                        right: b.x.max(0) + b.width,
                                                        bottom: b.y.max(0) + b.height,
                                                    }
                                                };
                                                st.sync_visibility_and_bounds();
                                            }
                                        }
                                        "rpc" => {
                                            if let (Some(id), Some(method)) = (parsed.id, parsed.method) {
                                                let params = parsed.params.unwrap_or(Value::Null);
                                                let cb = {
                                                    let st = host_for_msg.borrow();
                                                    Arc::clone(&st.services.on_chrome_rpc)
                                                };
                                                cb(id, method, params);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                Ok(())
                            },
                        ));

                        let mut token = 0i64;
                        unsafe {
                            let _ = wv.add_WebMessageReceived(&msg_handler, &mut token);
                            if let Ok(settings) = wv.Settings() {
                                let _ = settings.SetAreDefaultScriptDialogsEnabled(true);
                            }
                            let html_w = to_wide(CHROME_HTML);
                            let _ = wv.NavigateToString(PCWSTR(html_w.as_ptr()));
                        }

                        {
                            let mut st = host_for_ctrl.borrow_mut();
                            st.chrome_hwnd = child_hwnd;
                            st.chrome_controller = Some(ctrl);
                            st.chrome_webview = Some(wv);
                            st.sync_visibility_and_bounds();
                        }
                        Ok(())
                    },
                ));

                unsafe {
                    let _ = env.CreateCoreWebView2Controller(hwnd, &ctrl_handler);
                }
                Ok(())
            },
        ));

        unsafe {
            let _ = CreateCoreWebView2EnvironmentWithOptions(
                PCWSTR::null(),
                PCWSTR(udf_w.as_ptr()),
                &opts,
                &env_handler,
            );
        }
    }

    fn ensure_profile_env(
        host: Rc<RefCell<Self>>,
        profile_id: String,
        user_data_dir: PathBuf,
        proxy_port: u16,
        webrtc_policy: WebRtcIpHandlingPolicy,
        on_ready: impl FnOnce(Result<ICoreWebView2Environment, ControlError>) + 'static,
    ) {
        if let Some(env) = host.borrow().envs_by_profile.get(&profile_id).cloned() {
            on_ready(Ok(env));
            return;
        }

        let is_first = {
            let mut st = host.borrow_mut();
            let waiters = st.pending_env_waiters.entry(profile_id.clone()).or_default();
            let first = waiters.is_empty();
            waiters.push(Box::new(on_ready));
            first
        };

        if !is_first {
            return;
        }

        let _ = fs::create_dir_all(&user_data_dir);
        let udf_w = to_wide(&user_data_dir.to_string_lossy());
        let webrtc_arg = webrtc_policy_str(webrtc_policy);
        let args = format!(
            "--proxy-server=http://127.0.0.1:{} --proxy-bypass-list=<-loopback> --dns-prefetch-disable --force-webrtc-ip-handling-policy={}",
            proxy_port, webrtc_arg
        );

        let options = CoreWebView2EnvironmentOptions::default();
        unsafe {
            options.set_additional_browser_arguments(args);
        }
        let env_opts: ICoreWebView2EnvironmentOptions = options.into();

        let host_clone = Rc::clone(&host);
        let pid_clone = profile_id.clone();
        let handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(
            move |hr_res, env_opt| {
                let result = match (hr_res, env_opt) {
                    (Ok(()), Some(env)) => Ok(env),
                    (Err(e), _) => Err(ControlError::new(
                        ErrorCode::InternalError,
                        format!("CreateCoreWebView2Environment failed: {}", e),
                    )),
                    _ => Err(ControlError::new(
                        ErrorCode::InternalError,
                        "WebView2 environment returned null",
                    )),
                };

                let waiters = {
                    let mut st = host_clone.borrow_mut();
                    if let Ok(ref env) = result {
                        st.envs_by_profile.insert(pid_clone.clone(), env.clone());
                    }
                    st.pending_env_waiters.remove(&pid_clone).unwrap_or_default()
                };

                for w in waiters {
                    w(result.clone());
                }
                Ok(())
            },
        ));

        unsafe {
            if let Err(err) = CreateCoreWebView2EnvironmentWithOptions(
                PCWSTR::null(),
                PCWSTR(udf_w.as_ptr()),
                &env_opts,
                &handler,
            ) {
                let waiters = host
                    .borrow_mut()
                    .pending_env_waiters
                    .remove(&profile_id)
                    .unwrap_or_default();
                let cerr = ControlError::new(
                    ErrorCode::InternalError,
                    format!("CreateCoreWebView2EnvironmentWithOptions call failed: {}", err),
                );
                for w in waiters {
                    w(Err(cerr.clone()));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_tab_controller(
        host: Rc<RefCell<Self>>,
        tab_id: String,
        profile_id: String,
        env: ICoreWebView2Environment,
        user_agent: Option<String>,
        initial_url: Option<String>,
        activate: bool,
        on_done: impl FnOnce(Result<Tab, ControlError>) + 'static,
    ) {
        let hwnd = host.borrow().hwnd;
        let host_clone = Rc::clone(&host);
        let env_clone = env.clone();
        let tab_id_clone = tab_id.clone();
        let profile_id_clone = profile_id.clone();
        let on_done_cell: TabReadyCallback =
            Rc::new(RefCell::new(Some(Box::new(on_done))));
        let on_done_cb = Rc::clone(&on_done_cell);

        let ctrl_handler = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
            move |hr_res, ctrl_opt| {
                if let Err(e) = hr_res {
                    eprintln!("[ai-browser] create_tab_controller callback error: {}", e);
                    if let Some(cb) = on_done_cb.borrow_mut().take() {
                        cb(Err(ControlError::new(
                            ErrorCode::InternalError,
                            format!("CreateCoreWebView2Controller failed: {}", e),
                        )));
                    }
                    return Ok(());
                }
                let Some(ctrl) = ctrl_opt else {
                    if let Some(cb) = on_done_cb.borrow_mut().take() {
                        cb(Err(ControlError::new(
                            ErrorCode::InternalError,
                            "WebView2 controller returned null",
                        )));
                    }
                    return Ok(());
                };
                let wv = match unsafe { ctrl.CoreWebView2() } {
                    Ok(w) => w,
                    Err(e) => {
                        if let Some(cb) = on_done_cb.borrow_mut().take() {
                            cb(Err(ControlError::new(
                                ErrorCode::InternalError,
                                format!("CoreWebView2() failed: {}", e),
                            )));
                        }
                        return Ok(());
                    }
                };

                // Configure settings & color scheme
                {
                    let mode = host_clone.borrow().color_mode;
                    apply_webview_color_scheme(&wv, mode);
                }
                if let Ok(settings) = unsafe { wv.Settings() } {
                    let is_headless = host_clone.borrow().headless;
                    unsafe {
                        let _ = settings.SetAreDefaultScriptDialogsEnabled(!is_headless);
                        let _ = settings.SetIsWebMessageEnabled(true);
                        if let Some(ref ua) = user_agent {
                            if let Ok(s2) = settings.cast::<ICoreWebView2Settings2>() {
                                let ua_w = to_wide(ua);
                                let _ = s2.SetUserAgent(PCWSTR(ua_w.as_ptr()));
                            }
                        }
                    }
                }

                // Enable CDP domains upfront + cache hit telemetry
                cdp_fire_and_forget(&wv, "Page.enable", "{}");
                cdp_fire_and_forget(&wv, "DOM.enable", "{}");
                cdp_fire_and_forget(&wv, "Runtime.enable", "{}");
                cdp_fire_and_forget(&wv, "Accessibility.enable", "{}");
                {
                    let telemetry = Arc::clone(&host_clone.borrow().services.telemetry);
                    attach_cache_telemetry(&wv, telemetry, profile_id_clone.clone());
                }

                // Enforce WebRTC disable_non_proxied_udp + Data Saver autoplay guard
                let webrtc_guard_installed = Rc::new(Cell::new(false));
                let webrtc_script_slot: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
                let data_saver_script_slot: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
                let media_gesture_nonce = gen_media_gesture_nonce();
                {
                    let st = host_clone.borrow();
                    if st.services.vpn.get_state().webrtc_policy
                        == WebRtcIpHandlingPolicy::DisableNonProxiedUdp
                    {
                        install_webrtc_guard_script(&wv, Rc::clone(&webrtc_script_slot));
                        webrtc_guard_installed.set(true);
                    }
                    let (ds_enabled, ds_autoplay, ds_defer) =
                        st.services.data_saver.get_script_flags(&profile_id_clone);
                    if ds_enabled {
                        let combined = build_data_saver_tab_script(
                            ds_enabled,
                            ds_autoplay,
                            ds_defer,
                            &media_gesture_nonce,
                        );
                        install_script_with_tracking(
                            &wv,
                            &combined,
                            Rc::clone(&data_saver_script_slot),
                        );
                    }
                }

                // Wire local proxy BasicAuthenticationRequested ONLY for 127.0.0.1:<port>
                if let Ok(wv10) = wv.cast::<ICoreWebView2_10>() {
                    let proxy_mgr = Arc::clone(&host_clone.borrow().services.proxy_manager);
                    let auth_handler = BasicAuthenticationRequestedEventHandler::create(Box::new(
                        move |_sender, args_opt| {
                            let Some(args) = args_opt else {
                                return Ok(());
                            };
                            let mut uri_pw = PWSTR::null();
                            if unsafe { args.Uri(&mut uri_pw) }.is_err() {
                                return Ok(());
                            }
                            let uri = take_pwstr(uri_pw);
                            if let Some(port) = extract_local_proxy_port(&uri) {
                                if let Some((user, pass)) = proxy_mgr.get_local_auth_for_port(port) {
                                    if let Ok(resp) = unsafe { args.Response() } {
                                        let u_w = to_wide(&user);
                                        let p_w = to_wide(&pass);
                                        unsafe {
                                            let _ = resp.SetUserName(PCWSTR(u_w.as_ptr()));
                                            let _ = resp.SetPassword(PCWSTR(p_w.as_ptr()));
                                        }
                                    }
                                }
                            }
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv10.add_BasicAuthenticationRequested(&auth_handler, &mut tok);
                    }
                }

                // Track audible document state for TabSuspender protection
                if let Ok(wv8) = wv.cast::<ICoreWebView2_8>() {
                    let shared_tabs_aud = host_clone.borrow().services.shared_tabs.clone();
                    let tid_aud = tab_id_clone.clone();
                    let aud_handler = IsDocumentPlayingAudioChangedEventHandler::create(Box::new(
                        move |sender_opt, _args| {
                            if let Some(wv_ev) = sender_opt {
                                if let Ok(wv8_ev) = wv_ev.cast::<ICoreWebView2_8>() {
                                    let mut playing = BOOL(0);
                                    if unsafe { wv8_ev.IsDocumentPlayingAudio(&mut playing) }.is_ok() {
                                        shared_tabs_aud.set_tab_audible(&tid_aud, playing.as_bool());
                                    }
                                }
                            }
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv8.add_IsDocumentPlayingAudioChanged(&aud_handler, &mut tok);
                    }
                }

                // Track explicit user click/play gestures on media elements for Data Saver
                {
                    let shared_tabs_msg = host_clone.borrow().services.shared_tabs.clone();
                    let tid_msg = tab_id_clone.clone();
                    let nonce_msg = media_gesture_nonce.clone();
                    let msg_handler = WebMessageReceivedEventHandler::create(Box::new(
                        move |_sender, args_opt| {
                            let Some(args) = args_opt else {
                                return Ok(());
                            };
                            let mut json_pw = PWSTR::null();
                            if unsafe { args.WebMessageAsJson(&mut json_pw) }.is_err() {
                                return Ok(());
                            }
                            let raw = take_pwstr(json_pw);
                            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                                if val.get("type").and_then(Value::as_str)
                                    == Some("wisp_user_media_gesture")
                                    && val.get("nonce").and_then(Value::as_str)
                                        == Some(nonce_msg.as_str())
                                {
                                    shared_tabs_msg.mark_user_media_gesture(&tid_msg);
                                }
                            }
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv.add_WebMessageReceived(&msg_handler, &mut tok);
                    }
                }

                // Wire WebResourceRequested
                {
                    let services = host_clone.borrow().services.clone();
                    let pid = profile_id_clone.clone();
                    let tid = tab_id_clone.clone();
                    let env_req = env_clone.clone();
                    let filter_w = to_wide("*");
                    unsafe {
                        let _ = wv.AddWebResourceRequestedFilter(
                            PCWSTR(filter_w.as_ptr()),
                            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                        );
                    }
                    let req_handler = WebResourceRequestedEventHandler::create(Box::new(
                        move |_sender, args_opt| {
                            let Some(args) = args_opt else {
                                return Ok(());
                            };
                            let Ok(req) = (unsafe { args.Request() }) else {
                                return Ok(());
                            };
                            let mut uri_pw = PWSTR::null();
                            if unsafe { req.Uri(&mut uri_pw) }.is_err() {
                                return Ok(());
                            }
                            let url = take_pwstr(uri_pw);
                            let lower_url = url.to_ascii_lowercase();
                            if lower_url.starts_with("about:")
                                || lower_url.starts_with("data:")
                                || lower_url.starts_with("blob:")
                                || lower_url.starts_with("chrome-extension:")
                            {
                                return Ok(());
                            }

                            let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
                            unsafe {
                                let _ = args.ResourceContext(&mut ctx);
                            }
                            let resource_type = resource_context_to_str(ctx);

                            // 1. VPN Kill Switch
                            if services.vpn.is_killswitch_blocking_url(&url) {
                                if let Some(resp) = make_blocked_response(
                                    &env_req,
                                    503,
                                    "Blocked by VPN Kill Switch",
                                    "Request blocked by VPN Kill Switch.",
                                ) {
                                    unsafe {
                                        let _ = args.SetResponse(&resp);
                                    }
                                }
                                return Ok(());
                            }

                            // 2. AdBlock
                            let source_url = services
                                .shared_tabs
                                .resolve_tab(&pid, Some(&tid))
                                .map(|t| t.url)
                                .unwrap_or_else(|| url.clone());
                            if services.adblock.should_block(&pid, &url, &source_url, resource_type) {
                                if let Some(resp) = make_blocked_response(
                                    &env_req,
                                    403,
                                    "Blocked by AdBlock",
                                    "Request blocked by AdBlock.",
                                ) {
                                    unsafe {
                                        let _ = args.SetResponse(&resp);
                                    }
                                }
                                (services.on_state_dirty)();
                                return Ok(());
                            }

                            // 3. Data Saver
                            if services.data_saver.is_enabled(&pid) {
                                let mut req_headers = Vec::new();
                                if let Ok(headers_obj) = unsafe { req.Headers() } {
                                    if let Ok(iter) = unsafe { headers_obj.GetIterator() } {
                                        let mut has_cur = BOOL(0);
                                        unsafe {
                                            let _ = iter.HasCurrentHeader(&mut has_cur);
                                        }
                                        while has_cur.as_bool() {
                                            let mut k_pw = PWSTR::null();
                                            let mut v_pw = PWSTR::null();
                                            if unsafe { iter.GetCurrentHeader(&mut k_pw, &mut v_pw) }.is_ok() {
                                                req_headers.push((take_pwstr(k_pw), take_pwstr(v_pw)));
                                            }
                                            let mut has_next = BOOL(0);
                                            if unsafe { iter.MoveNext(&mut has_next) }.is_err() {
                                                break;
                                            }
                                            has_cur = has_next;
                                        }
                                    }

                                    let user_initiated =
                                        services.shared_tabs.is_user_media_allowed(&tid);
                                    if services.data_saver.should_block_request_with_user_gesture(
                                        &pid,
                                        &url,
                                        resource_type,
                                        &req_headers,
                                        user_initiated,
                                    ) {
                                        if let Some(resp) = make_blocked_response(
                                            &env_req,
                                            403,
                                            "Blocked by Data Saver",
                                            "Request blocked by Data Saver.",
                                        ) {
                                            unsafe {
                                                let _ = args.SetResponse(&resp);
                                            }
                                        }
                                        (services.on_state_dirty)();
                                        return Ok(());
                                    }

                                    if services.data_saver.should_send_save_data(&pid) {
                                        let k1 = to_wide("Save-Data");
                                        let v1 = to_wide("on");
                                        let k2 = to_wide("Accept-Encoding");
                                        let v2 = to_wide("gzip, deflate, br, zstd");
                                        unsafe {
                                            let _ = headers_obj.SetHeader(PCWSTR(k1.as_ptr()), PCWSTR(v1.as_ptr()));
                                            let _ = headers_obj.SetHeader(PCWSTR(k2.as_ptr()), PCWSTR(v2.as_ptr()));
                                        }
                                        services.telemetry.record_save_data_header(&pid);
                                    }
                                }
                            }

                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv.add_WebResourceRequested(&req_handler, &mut tok);
                    }
                }

                // Wire NavigationStarting
                {
                    let host_nav = Rc::clone(&host_clone);
                    let tid = tab_id_clone.clone();
                    let wv_nav = wv.clone();
                    let webrtc_guard_flag = Rc::clone(&webrtc_guard_installed);
                    let webrtc_slot_nav = Rc::clone(&webrtc_script_slot);
                    let start_handler = NavigationStartingEventHandler::create(Box::new(
                        move |_sender, args_opt| {
                            let st = host_nav.borrow();
                            if !webrtc_guard_flag.get()
                                && st.services.vpn.get_state().webrtc_policy
                                    == WebRtcIpHandlingPolicy::DisableNonProxiedUdp
                            {
                                install_webrtc_guard_script(&wv_nav, Rc::clone(&webrtc_slot_nav));
                                webrtc_guard_flag.set(true);
                            }
                            if let Some(args) = args_opt {
                                let mut uri_pw = PWSTR::null();
                                if unsafe { args.Uri(&mut uri_pw) }.is_ok() {
                                    let uri = take_pwstr(uri_pw);
                                    if st.services.vpn.is_killswitch_blocking_url(&uri) {
                                        unsafe {
                                            let _ = args.SetCancel(true);
                                        }
                                        return Ok(());
                                    }
                                    st.services.shared_tabs.update_tab_meta(&tid, |t| {
                                        t.is_loading = true;
                                        t.url = uri;
                                    });
                                }
                            } else {
                                st.services.shared_tabs.update_tab_meta(&tid, |t| {
                                    t.is_loading = true;
                                });
                            }
                            (st.services.on_state_changed)();
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv.add_NavigationStarting(&start_handler, &mut tok);
                    }
                }

                // Wire NavigationCompleted
                {
                    let host_done = Rc::clone(&host_clone);
                    let tid = tab_id_clone.clone();
                    let pid = profile_id_clone.clone();
                    let comp_handler = NavigationCompletedEventHandler::create(Box::new(
                        move |sender_opt, args_opt| {
                            let mut is_success = BOOL(1);
                            if let Some(args) = args_opt {
                                unsafe {
                                    let _ = args.IsSuccess(&mut is_success);
                                }
                            }

                            let (url, title, can_back, can_fwd) = if let Some(wv) = sender_opt {
                                read_webview_url_and_title(&wv, "about:blank")
                            } else {
                                ("about:blank".to_string(), "New Tab".to_string(), false, false)
                            };

                            let (pending, nav_res, on_changed) = {
                                let mut st = host_done.borrow_mut();
                                st.services.shared_tabs.update_tab_meta(&tid, |t| {
                                    t.is_loading = false;
                                    t.url = url.clone();
                                    t.title = title.clone();
                                    t.can_go_back = can_back;
                                    t.can_go_forward = can_fwd;
                                });
                                st.services.tab_suspender.update_tab_meta(&tid, &url, &title);

                                // Inject AdBlock cosmetic CSS + Data Saver flags & autoplay guard
                                if let Some(entry_ref) = st.tabs.get(&tid) {
                                    if let Some(wv_ref) = entry_ref.webview.as_ref() {
                                        if let Some(css) = st.services.adblock.cosmetic_css(&pid, &url) {
                                            if let Ok(css_json) = serde_json::to_string(&css) {
                                                let css_js = format!(
                                                    "(() => {{ let s = document.getElementById('__wisp_cosmetic'); if (!s) {{ s = document.createElement('style'); s.id = '__wisp_cosmetic'; (document.head || document.documentElement).appendChild(s); }} s.textContent = {}; }})();",
                                                    css_json
                                                );
                                                execute_script_fire_and_forget(wv_ref, &css_js);
                                            }
                                        }
                                        let (ds_enabled, ds_autoplay, ds_defer) =
                                            st.services.data_saver.get_script_flags(&pid);
                                        if ds_enabled {
                                            let combined = build_data_saver_tab_script(
                                                ds_enabled,
                                                ds_autoplay,
                                                ds_defer,
                                                &entry_ref.media_gesture_nonce,
                                            );
                                            execute_script_fire_and_forget(wv_ref, &combined);
                                        }
                                    }
                                }

                                let tab_snap = st
                                    .services
                                    .shared_tabs
                                    .resolve_tab(&pid, Some(&tid))
                                    .unwrap_or(Tab {
                                        id: tid.clone(),
                                        profile_id: pid.clone(),
                                        url: url.clone(),
                                        title: title.clone(),
                                        is_active: true,
                                        is_loading: false,
                                        can_go_back: can_back,
                                        can_go_forward: can_fwd,
                                        created_at: Utc::now().to_rfc3339(),
                                    });

                                let res = if !is_success.as_bool()
                                    && st.services.vpn.get_state().status == VpnStatus::BlockedKillswitch
                                {
                                    Err(ControlError::new(
                                        ErrorCode::VpnBlocked,
                                        format!("Navigation to \"{}\" blocked by VPN Kill Switch.", url),
                                    ))
                                } else {
                                    Ok(NavigateResponse {
                                        tab: tab_snap,
                                        final_url: url.clone(),
                                        title: title.clone(),
                                    })
                                };

                                let pending = st
                                    .tabs
                                    .get_mut(&tid)
                                    .map(|e| std::mem::take(&mut e.pending_nav))
                                    .unwrap_or_default();
                                (pending, res, Arc::clone(&st.services.on_state_changed))
                            };

                            for tx in pending {
                                let _ = tx.send(nav_res.clone());
                            }
                            on_changed();
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv.add_NavigationCompleted(&comp_handler, &mut tok);
                    }
                }

                // Wire DocumentTitleChanged
                {
                    let host_title = Rc::clone(&host_clone);
                    let tid = tab_id_clone.clone();
                    let title_handler = DocumentTitleChangedEventHandler::create(Box::new(
                        move |sender_opt, _| {
                            if let Some(wv) = sender_opt {
                                let (url, title, _, _) = read_webview_url_and_title(&wv, "");
                                let st = host_title.borrow();
                                st.services.shared_tabs.update_tab_meta(&tid, |t| {
                                    if !title.is_empty() {
                                        t.title = title.clone();
                                    }
                                    if !url.is_empty() {
                                        t.url = url.clone();
                                    }
                                });
                                st.services.tab_suspender.update_tab_meta(&tid, &url, &title);
                                (st.services.on_state_changed)();
                            }
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv.add_DocumentTitleChanged(&title_handler, &mut tok);
                    }
                }

                // Wire HistoryChanged
                {
                    let host_hist = Rc::clone(&host_clone);
                    let tid = tab_id_clone.clone();
                    let hist_handler = HistoryChangedEventHandler::create(Box::new(
                        move |sender_opt, _| {
                            if let Some(wv) = sender_opt {
                                let (url, title, can_back, can_fwd) =
                                    read_webview_url_and_title(&wv, "");
                                let st = host_hist.borrow();
                                st.services.shared_tabs.update_tab_meta(&tid, |t| {
                                    if !url.is_empty() {
                                        t.url = url.clone();
                                    }
                                    if !title.is_empty() {
                                        t.title = title.clone();
                                    }
                                    t.can_go_back = can_back;
                                    t.can_go_forward = can_fwd;
                                });
                                (st.services.on_state_changed)();
                            }
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv.add_HistoryChanged(&hist_handler, &mut tok);
                    }
                }

                // Wire NewWindowRequested -> redirect to Navigate / ignore popup
                {
                    let nw_handler = NewWindowRequestedEventHandler::create(Box::new(
                        move |sender_opt, args_opt| {
                            if let (Some(wv), Some(args)) = (sender_opt, args_opt) {
                                let mut uri_pw = PWSTR::null();
                                if unsafe { args.Uri(&mut uri_pw) }.is_ok() {
                                    let uri = take_pwstr(uri_pw);
                                    unsafe {
                                        let _ = args.SetHandled(true);
                                    }
                                    if !uri.is_empty() {
                                        let u_w = to_wide(&uri);
                                        unsafe {
                                            let _ = wv.Navigate(PCWSTR(u_w.as_ptr()));
                                        }
                                    }
                                }
                            }
                            Ok(())
                        },
                    ));
                    let mut tok = 0i64;
                    unsafe {
                        let _ = wv.add_NewWindowRequested(&nw_handler, &mut tok);
                    }
                }

                let target_url = initial_url
                    .as_deref()
                    .map(normalize_url_input)
                    .unwrap_or_else(|| "about:blank".to_string());

                let tab = Tab {
                    id: tab_id_clone.clone(),
                    profile_id: profile_id_clone.clone(),
                    url: target_url.clone(),
                    title: "New Tab".to_string(),
                    is_active: activate,
                    is_loading: target_url != "about:blank",
                    can_go_back: false,
                    can_go_forward: false,
                    created_at: Utc::now().to_rfc3339(),
                };

                {
                    let mut st = host_clone.borrow_mut();
                    st.services.shared_tabs.upsert_tab(tab.clone(), activate);
                    st.services
                        .tab_suspender
                        .register_tab(&tab_id_clone, &profile_id_clone, &target_url, "New Tab");
                    st.tabs.insert(
                        tab_id_clone.clone(),
                        TabComEntry {
                            profile_id: profile_id_clone.clone(),
                            env: env_clone,
                            controller: Some(ctrl),
                            webview: Some(wv.clone()),
                            pending_nav: Vec::new(),
                            webrtc_script_id: webrtc_script_slot,
                            data_saver_script_id: data_saver_script_slot,
                            media_gesture_nonce,
                        },
                    );
                    st.sync_visibility_and_bounds();
                    (st.services.on_state_changed)();
                }

                let nav_w = to_wide(&target_url);
                unsafe {
                    let _ = wv.Navigate(PCWSTR(nav_w.as_ptr()));
                }

                if let Some(cb) = on_done_cb.borrow_mut().take() {
                    cb(Ok(tab));
                }
                Ok(())
            },
        ));

        unsafe {
            if let Err(e) = env.CreateCoreWebView2Controller(hwnd, &ctrl_handler) {
                if let Some(cb) = on_done_cell.borrow_mut().take() {
                    cb(Err(ControlError::new(
                        ErrorCode::InternalError,
                        format!("CreateCoreWebView2Controller call failed: {}", e),
                    )));
                }
            }
        }
    }

    fn handle_command(host: Rc<RefCell<Self>>, cmd: UiCommand) {
        match cmd {
            UiCommand::CreateTab {
                profile_id,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent,
                url,
                activate,
                tx,
            } => {
                let tab_id = new_tab_id();
                let host_env = Rc::clone(&host);
                Self::ensure_profile_env(
                    host,
                    profile_id.clone(),
                    user_data_dir,
                    proxy_port,
                    webrtc_policy,
                    move |env_res| match env_res {
                        Ok(env) => {
                            Self::create_tab_controller(
                                host_env,
                                tab_id,
                                profile_id,
                                env,
                                user_agent,
                                url,
                                activate,
                                move |tab_res| {
                                    let _ = tx.send(tab_res);
                                },
                            );
                        }
                        Err(err) => {
                            let _ = tx.send(Err(err));
                        }
                    },
                );
            }
            UiCommand::CloseTab {
                profile_id,
                tab_id,
                tx,
            } => {
                let res = {
                    let mut st = host.borrow_mut();
                    let found = st
                        .services
                        .shared_tabs
                        .resolve_tab(&profile_id, Some(&tab_id));
                    if found.is_none() {
                        Err(ControlError::new(
                            ErrorCode::TabNotFound,
                            format!("Tab \"{}\" not found in profile \"{}\".", tab_id, profile_id),
                        ))
                    } else {
                        if let Some(entry) = st.tabs.remove(&tab_id) {
                            if let Some(ctrl) = entry.controller {
                                unsafe {
                                    let _ = ctrl.Close();
                                }
                            }
                        }
                        st.services.shared_tabs.remove_tab(&profile_id, &tab_id);
                        st.services.tab_suspender.unregister_tab(&tab_id);
                        st.sync_visibility_and_bounds();
                        (st.services.on_state_changed)();
                        Ok(())
                    }
                };
                let _ = tx.send(res);
            }
            UiCommand::ActivateTab {
                profile_id,
                tab_id,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent,
                tx,
            } => {
                let existing = {
                    let st = host.borrow();
                    st.services
                        .shared_tabs
                        .resolve_tab(&profile_id, Some(&tab_id))
                };
                let Some(mut tab) = existing else {
                    let _ = tx.send(Err(ControlError::new(
                        ErrorCode::TabNotFound,
                        format!("Tab \"{}\" not found in profile \"{}\".", tab_id, profile_id),
                    )));
                    return;
                };

                {
                    let st = host.borrow();
                    st.services.shared_tabs.set_active_tab(&profile_id, &tab_id);
                    st.services.tab_suspender.mark_active(&tab_id);
                    st.services.tab_suspender.mark_restored(&tab_id);
                    tab.is_active = true;
                    let needs_restore = st
                        .tabs
                        .get(&tab_id)
                        .and_then(|e| e.controller.as_ref())
                        .is_none();
                    if !needs_restore {
                        st.sync_visibility_and_bounds();
                        (st.services.on_state_changed)();
                        let _ = tx.send(Ok(tab));
                        return;
                    }
                }

                // Restore suspended tab
                let url_to_load = tab.url.clone();
                let host_env = Rc::clone(&host);
                Self::ensure_profile_env(
                    host,
                    profile_id.clone(),
                    user_data_dir,
                    proxy_port,
                    webrtc_policy,
                    move |env_res| match env_res {
                        Ok(env) => {
                            Self::create_tab_controller(
                                host_env,
                                tab_id,
                                profile_id,
                                env,
                                user_agent,
                                Some(url_to_load),
                                true,
                                move |res| {
                                    let _ = tx.send(res);
                                },
                            );
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                        }
                    },
                );
            }
            UiCommand::SelectProfile {
                profile_id,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent,
                tx,
            } => {
                let has_tabs = {
                    let mut st = host.borrow_mut();
                    st.active_profile_id = profile_id.clone();
                    let tabs = st.services.shared_tabs.get_tabs_for_profile(&profile_id);
                    if !tabs.is_empty() {
                        st.sync_visibility_and_bounds();
                        (st.services.on_state_changed)();
                        true
                    } else {
                        false
                    }
                };
                if has_tabs {
                    let _ = tx.send(Ok(()));
                    return;
                }
                let tab_id = new_tab_id();
                let host_env = Rc::clone(&host);
                Self::ensure_profile_env(
                    host,
                    profile_id.clone(),
                    user_data_dir,
                    proxy_port,
                    webrtc_policy,
                    move |env_res| match env_res {
                        Ok(env) => {
                            Self::create_tab_controller(
                                host_env,
                                tab_id,
                                profile_id,
                                env,
                                user_agent,
                                Some("about:blank".to_string()),
                                true,
                                move |res| {
                                    let _ = tx.send(res.map(|_| ()));
                                },
                            );
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                        }
                    },
                );
            }
            UiCommand::Navigate {
                profile_id,
                tab_id,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent,
                url,
                tx,
            } => {
                let target_url = normalize_url_input(&url);
                {
                    let st = host.borrow();
                    if st.services.vpn.is_killswitch_blocking_url(&target_url) {
                        let _ = tx.send(Err(ControlError::new(
                            ErrorCode::VpnBlocked,
                            format!("Navigation to \"{}\" blocked by VPN Kill Switch.", target_url),
                        )));
                        return;
                    }
                }

                let resolved_tab = {
                    let st = host.borrow();
                    st.services
                        .shared_tabs
                        .resolve_tab(&profile_id, tab_id.as_deref())
                };

                let target_tab_id = match resolved_tab {
                    Some(t) => t.id,
                    None => {
                        if let Some(missing_id) = tab_id {
                            let _ = tx.send(Err(ControlError::new(
                                ErrorCode::TabNotFound,
                                format!("Tab \"{}\" not found in profile \"{}\".", missing_id, profile_id),
                            )));
                            return;
                        }
                        // Create a new tab and navigate directly
                        let new_id = new_tab_id();
                        let host_env = Rc::clone(&host);
                        Self::ensure_profile_env(
                            host,
                            profile_id.clone(),
                            user_data_dir,
                            proxy_port,
                            webrtc_policy,
                            move |env_res| match env_res {
                                Ok(env) => {
                                    let tid_for_nav = new_id.clone();
                                    let host_after = Rc::clone(&host_env);
                                    Self::create_tab_controller(
                                        host_env,
                                        new_id,
                                        profile_id,
                                        env,
                                        user_agent,
                                        Some(target_url.clone()),
                                        true,
                                        move |res| match res {
                                            Ok(tab) => {
                                                let mut st = host_after.borrow_mut();
                                                if let Some(entry) = st.tabs.get_mut(&tid_for_nav) {
                                                    if target_url == "about:blank" {
                                                        let _ = tx.send(Ok(NavigateResponse {
                                                            tab,
                                                            final_url: target_url,
                                                            title: "New Tab".to_string(),
                                                        }));
                                                    } else {
                                                        entry.pending_nav.push(tx);
                                                    }
                                                } else {
                                                    let _ = tx.send(Ok(NavigateResponse {
                                                        tab,
                                                        final_url: target_url,
                                                        title: "New Tab".to_string(),
                                                    }));
                                                }
                                            }
                                            Err(e) => {
                                                let _ = tx.send(Err(e));
                                            }
                                        },
                                    );
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e));
                                }
                            },
                        );
                        return;
                    }
                };

                // Existing tab: check if suspended or live
                let live_wv = {
                    let st = host.borrow();
                    st.services
                        .shared_tabs
                        .set_active_tab(&profile_id, &target_tab_id);
                    st.services.tab_suspender.mark_active(&target_tab_id);
                    st.services.tab_suspender.mark_restored(&target_tab_id);
                    st.sync_visibility_and_bounds();
                    st.tabs
                        .get(&target_tab_id)
                        .and_then(|e| e.webview.clone())
                };

                if let Some(wv) = live_wv {
                    {
                        let mut st = host.borrow_mut();
                        if let Some(entry) = st.tabs.get_mut(&target_tab_id) {
                            entry.pending_nav.push(tx);
                        }
                    }
                    let u_w = to_wide(&target_url);
                    unsafe {
                        if let Err(e) = wv.Navigate(PCWSTR(u_w.as_ptr())) {
                            let pending = host
                                .borrow_mut()
                                .tabs
                                .get_mut(&target_tab_id)
                                .map(|e| std::mem::take(&mut e.pending_nav))
                                .unwrap_or_default();
                            for p_tx in pending {
                                let _ = p_tx.send(Err(ControlError::new(
                                    ErrorCode::InternalError,
                                    format!("Navigate failed: {}", e),
                                )));
                            }
                        }
                    }
                } else {
                    // Restore suspended tab and navigate
                    let host_env = Rc::clone(&host);
                    Self::ensure_profile_env(
                        host,
                        profile_id.clone(),
                        user_data_dir,
                        proxy_port,
                        webrtc_policy,
                        move |env_res| match env_res {
                            Ok(env) => {
                                let tid_for_nav = target_tab_id.clone();
                                let host_after = Rc::clone(&host_env);
                                Self::create_tab_controller(
                                    host_env,
                                    target_tab_id,
                                    profile_id,
                                    env,
                                    user_agent,
                                    Some(target_url.clone()),
                                    true,
                                    move |res| match res {
                                        Ok(tab) => {
                                            let mut st = host_after.borrow_mut();
                                            if let Some(entry) = st.tabs.get_mut(&tid_for_nav) {
                                                if target_url == "about:blank" {
                                                    let _ = tx.send(Ok(NavigateResponse {
                                                        tab,
                                                        final_url: target_url,
                                                        title: "New Tab".to_string(),
                                                    }));
                                                } else {
                                                    entry.pending_nav.push(tx);
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = tx.send(Err(e));
                                        }
                                    },
                                );
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e));
                            }
                        },
                    );
                }
            }
            UiCommand::EnsureTabActive {
                profile_id,
                tab_id,
                user_data_dir,
                proxy_port,
                webrtc_policy,
                user_agent,
                tx,
            } => {
                let resolved = {
                    let st = host.borrow();
                    st.services
                        .shared_tabs
                        .resolve_tab(&profile_id, tab_id.as_deref())
                };
                let Some(tab) = resolved else {
                    let _ = tx.send(Err(ControlError::new(
                        ErrorCode::TabNotFound,
                        tab_id
                            .map(|id| format!("Tab \"{}\" not found in profile \"{}\".", id, profile_id))
                            .unwrap_or_else(|| format!("No open tabs in profile \"{}\".", profile_id)),
                    )));
                    return;
                };

                let is_live = {
                    let st = host.borrow();
                    st.tabs.get(&tab.id).and_then(|e| e.webview.as_ref()).is_some()
                };
                if is_live {
                    let _ = tx.send(Ok(tab));
                    return;
                }

                // Restore suspended tab before CDP call
                let tid = tab.id.clone();
                let url_to_load = tab.url.clone();
                let host_env = Rc::clone(&host);
                Self::ensure_profile_env(
                    host,
                    profile_id.clone(),
                    user_data_dir,
                    proxy_port,
                    webrtc_policy,
                    move |env_res| match env_res {
                        Ok(env) => {
                            Self::create_tab_controller(
                                host_env,
                                tid,
                                profile_id,
                                env,
                                user_agent,
                                Some(url_to_load),
                                tab.is_active,
                                move |res| {
                                    let _ = tx.send(res);
                                },
                            );
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                        }
                    },
                );
            }
            UiCommand::GoBack {
                profile_id,
                tab_id,
                tx,
            } => {
                let st = host.borrow();
                if let Some(tab) = st.services.shared_tabs.resolve_tab(&profile_id, tab_id.as_deref()) {
                    if let Some(wv) = st.tabs.get(&tab.id).and_then(|e| e.webview.as_ref()) {
                        unsafe {
                            let _ = wv.GoBack();
                        }
                    }
                }
                let _ = tx.send(Ok(()));
            }
            UiCommand::GoForward {
                profile_id,
                tab_id,
                tx,
            } => {
                let st = host.borrow();
                if let Some(tab) = st.services.shared_tabs.resolve_tab(&profile_id, tab_id.as_deref()) {
                    if let Some(wv) = st.tabs.get(&tab.id).and_then(|e| e.webview.as_ref()) {
                        unsafe {
                            let _ = wv.GoForward();
                        }
                    }
                }
                let _ = tx.send(Ok(()));
            }
            UiCommand::Reload {
                profile_id,
                tab_id,
                tx,
            } => {
                let st = host.borrow();
                if let Some(tab) = st.services.shared_tabs.resolve_tab(&profile_id, tab_id.as_deref()) {
                    if let Some(wv) = st.tabs.get(&tab.id).and_then(|e| e.webview.as_ref()) {
                        unsafe {
                            let _ = wv.Reload();
                        }
                    }
                }
                let _ = tx.send(Ok(()));
            }
            UiCommand::CdpCall {
                tab_id,
                method,
                params_json,
                tx,
            } => {
                let wv_opt = {
                    let st = host.borrow();
                    st.tabs.get(&tab_id).and_then(|e| e.webview.clone())
                };
                let Some(wv) = wv_opt else {
                    let _ = tx.send(Err(ControlError::new(
                        ErrorCode::TabNotFound,
                        format!("Tab \"{}\" does not have an active WebView2.", tab_id),
                    )));
                    return;
                };
                let m_w = to_wide(&method);
                let p_w = to_wide(&params_json);
                let mut tx_opt = Some(tx);
                let handler = CallDevToolsProtocolMethodCompletedHandler::create(Box::new(
                    move |hr_res, json_out| {
                        let Some(sender) = tx_opt.take() else {
                            return Ok(());
                        };
                        if let Err(e) = hr_res {
                            let _ = sender.send(Err(ControlError::new(
                                ErrorCode::InternalError,
                                format!("CDP {} failed: {}", method, e),
                            )));
                            return Ok(());
                        }
                        let val = if json_out.trim().is_empty() {
                            Value::Object(Default::default())
                        } else {
                            serde_json::from_str::<Value>(&json_out).unwrap_or(Value::String(json_out))
                        };
                        let _ = sender.send(Ok(val));
                        Ok(())
                    },
                ));
                unsafe {
                    if let Err(e) = wv.CallDevToolsProtocolMethod(
                        PCWSTR(m_w.as_ptr()),
                        PCWSTR(p_w.as_ptr()),
                        &handler,
                    ) {
                        let _ = e;
                    }
                }
            }
            UiCommand::CapturePreview { tab_id, tx } => {
                let wv_opt = {
                    let st = host.borrow();
                    st.tabs.get(&tab_id).and_then(|e| e.webview.clone())
                };
                let Some(wv) = wv_opt else {
                    let _ = tx.send(Err(ControlError::new(
                        ErrorCode::TabNotFound,
                        format!("Tab \"{}\" not found.", tab_id),
                    )));
                    return;
                };
                let Some(stream) = (unsafe { SHCreateMemStream(None) }) else {
                    let _ = tx.send(Err(ControlError::new(
                        ErrorCode::InternalError,
                        "Failed to allocate memory stream for CapturePreview",
                    )));
                    return;
                };
                let stream_clone: IStream = stream.clone();
                let mut tx_opt = Some(tx);
                let handler = CapturePreviewCompletedHandler::create(Box::new(move |hr_res| {
                    let Some(sender) = tx_opt.take() else {
                        return Ok(());
                    };
                    if let Err(e) = hr_res {
                        let _ = sender.send(Err(ControlError::new(
                            ErrorCode::InternalError,
                            format!("CapturePreview failed: {}", e),
                        )));
                        return Ok(());
                    }
                    unsafe {
                        let _ = stream_clone.Seek(0, STREAM_SEEK_SET, None);
                    }
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 8192];
                    loop {
                        let mut read = 0u32;
                        let hr = unsafe {
                            stream_clone.Read(
                                chunk.as_mut_ptr().cast(),
                                chunk.len() as u32,
                                Some(&mut read),
                            )
                        };
                        if hr.is_err() || read == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..read as usize]);
                    }
                    let _ = sender.send(Ok(STANDARD.encode(&buf)));
                    Ok(())
                }));
                unsafe {
                    let _ = wv.CapturePreview(
                        COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
                        &stream,
                        &handler,
                    );
                }
            }
            UiCommand::FocusTab { tab_id, tx } => {
                let st = host.borrow();
                if let Some(entry) = st.tabs.get(&tab_id) {
                    if let Some(ref ctrl) = entry.controller {
                        unsafe {
                            let _ = ctrl.MoveFocus(
                                webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC,
                            );
                        }
                    }
                }
                let _ = tx.send(Ok(()));
            }
            UiCommand::SuspendTab { tab_id, tx } => {
                let res = {
                    let mut st = host.borrow_mut();
                    let meta = if let Some(entry) = st.tabs.get_mut(&tab_id) {
                        let m = entry
                            .webview
                            .as_ref()
                            .map(|wv| read_webview_url_and_title(wv, ""))
                            .map(|(u, t, _, _)| (u, t));
                        if let Some(ctrl) = entry.controller.take() {
                            unsafe {
                                let _ = ctrl.Close();
                            }
                        }
                        entry.webview = None;
                        m
                    } else {
                        None
                    };
                    if let Some((ref u, ref t)) = meta {
                        st.services.shared_tabs.update_tab_meta(&tab_id, |tab| {
                            tab.url = u.clone();
                            tab.title = t.clone();
                            tab.is_loading = false;
                        });
                        st.services.tab_suspender.mark_suspended(&tab_id, u, t);
                    }
                    st.sync_visibility_and_bounds();
                    (st.services.on_state_changed)();
                    Ok(meta)
                };
                let _ = tx.send(res);
            }
            UiCommand::EmitStateChanged { snapshot } => {
                let st = host.borrow();
                if let Some(ref wv) = st.chrome_webview {
                    let payload = json!({
                        "type": "state_changed",
                        "state": snapshot
                    })
                    .to_string();
                    let p_w = to_wide(&payload);
                    unsafe {
                        let _ = wv.PostWebMessageAsJson(PCWSTR(p_w.as_ptr()));
                    }
                }
            }
            UiCommand::SendChromeMessage { json } => {
                let st = host.borrow();
                if let Some(ref wv) = st.chrome_webview {
                    let p_w = to_wide(&json);
                    unsafe {
                        let _ = wv.PostWebMessageAsJson(PCWSTR(p_w.as_ptr()));
                    }
                }
            }
            UiCommand::SetColorMode { mode } => {
                let mut st = host.borrow_mut();
                st.color_mode = mode;
                st.window.set_theme(color_mode_to_tao_theme(mode));
                if let Some(ref wv) = st.chrome_webview {
                    apply_webview_color_scheme(wv, mode);
                }
                for entry in st.tabs.values() {
                    if let Some(ref wv) = entry.webview {
                        apply_webview_color_scheme(wv, mode);
                    }
                }
            }
            UiCommand::SyncWebRtcPolicy { profile_id, policy } => {
                let st = host.borrow();
                let pol_str = webrtc_policy_str(policy);
                let live_js = format!("window.__wispWebRtcPolicy = '{}';", pol_str);
                for entry in st.tabs.values() {
                    if let Some(ref pid) = profile_id {
                        if &entry.profile_id != pid {
                            continue;
                        }
                    }
                    if let Some(ref wv) = entry.webview {
                        if policy == WebRtcIpHandlingPolicy::DisableNonProxiedUdp {
                            install_webrtc_guard_script(wv, Rc::clone(&entry.webrtc_script_id));
                        } else {
                            let old_id = entry.webrtc_script_id.borrow_mut().take();
                            if let Some(id) = old_id {
                                let id_w = to_wide(&id);
                                unsafe {
                                    let _ = wv.RemoveScriptToExecuteOnDocumentCreated(PCWSTR(
                                        id_w.as_ptr(),
                                    ));
                                }
                            }
                        }
                        execute_script_fire_and_forget(wv, &live_js);
                    }
                }
            }
            UiCommand::SyncDataSaverFlags {
                profile_id,
                enabled,
                block_autoplay_media,
                defer_offscreen_images,
            } => {
                let st = host.borrow();
                for entry in st.tabs.values() {
                    if entry.profile_id != profile_id {
                        continue;
                    }
                    if let Some(ref wv) = entry.webview {
                        let combined = build_data_saver_tab_script(
                            enabled,
                            block_autoplay_media,
                            defer_offscreen_images,
                            &entry.media_gesture_nonce,
                        );
                        if enabled {
                            install_script_with_tracking(
                                wv,
                                &combined,
                                Rc::clone(&entry.data_saver_script_id),
                            );
                        } else {
                            let old_id = entry.data_saver_script_id.borrow_mut().take();
                            if let Some(id) = old_id {
                                let id_w = to_wide(&id);
                                unsafe {
                                    let _ = wv.RemoveScriptToExecuteOnDocumentCreated(PCWSTR(
                                        id_w.as_ptr(),
                                    ));
                                }
                            }
                        }
                        execute_script_fire_and_forget(wv, &combined);
                    }
                }
            }
            UiCommand::DropProfileEnv { profile_id, tx } => {
                let mut st = host.borrow_mut();
                let tab_ids: Vec<String> = st
                    .tabs
                    .iter()
                    .filter_map(|(tid, entry)| {
                        if entry.profile_id == profile_id {
                            Some(tid.clone())
                        } else {
                            None
                        }
                    })
                    .collect();
                for tid in tab_ids {
                    if let Some(entry) = st.tabs.remove(&tid) {
                        if let Some(ctrl) = entry.controller {
                            unsafe {
                                let _ = ctrl.Close();
                            }
                        }
                    }
                    st.services.shared_tabs.remove_tab(&profile_id, &tid);
                    st.services.tab_suspender.unregister_tab(&tid);
                }
                st.envs_by_profile.remove(&profile_id);
                st.pending_env_waiters.remove(&profile_id);
                st.sync_visibility_and_bounds();
                (st.services.on_state_changed)();
                let _ = tx.send(Ok(()));
            }
            UiCommand::Shutdown => {}
        }
    }
}

pub fn create_event_loop() -> EventLoop<UiCommand> {
    tao::event_loop::EventLoopBuilder::<UiCommand>::with_user_event().build()
}

pub fn run_sta_event_loop(
    event_loop: EventLoop<UiCommand>,
    headless: bool,
    data_dir: PathBuf,
    initial_active_profile_id: String,
    initial_color_mode: ColorMode,
    services: WebViewServices,
) {
    let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let proxy = event_loop.create_proxy();
    const WISP_ICON_RGBA: &[u8] = include_bytes!("../../../../assets/branding/wisp-icon-64.rgba");
    let window_icon = tao::window::Icon::from_rgba(WISP_ICON_RGBA.to_vec(), 64, 64).ok();
    let mut wb = WindowBuilder::new()
        .with_title("Wisp")
        .with_window_icon(window_icon)
        .with_visible(!headless);

    if headless {
        wb = wb
            .with_inner_size(LogicalSize::new(1280.0, 800.0))
            .with_skip_taskbar(true);
    } else {
        wb = wb.with_inner_size(LogicalSize::new(1400.0, 900.0));
    }

    let window = Rc::new(wb.build(&event_loop).expect("Failed to create Win32 window"));
    window.set_theme(color_mode_to_tao_theme(initial_color_mode));
    let phys_size = window.inner_size();
    let hwnd_raw = window.hwnd();
    let hwnd = HWND(hwnd_raw as *mut std::ffi::c_void);

    let host = Rc::new(RefCell::new(WebViewHostState {
        window: Rc::clone(&window),
        hwnd,
        headless,
        color_mode: initial_color_mode,
        data_dir,
        window_width: phys_size.width as i32,
        window_height: phys_size.height as i32,
        content_bounds: if headless {
            RECT {
                left: 0,
                top: 0,
                right: 1280,
                bottom: 800,
            }
        } else {
            RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            }
        },
        chrome_hwnd: None,
        chrome_controller: None,
        chrome_webview: None,
        envs_by_profile: HashMap::new(),
        pending_env_waiters: HashMap::new(),
        tabs: HashMap::new(),
        active_profile_id: initial_active_profile_id,
        services,
        proxy,
    }));

    if !headless {
        WebViewHostState::init_chrome_webview(Rc::clone(&host));
    }

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let _keep_window_alive = &window;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::Resized(new_size),
                ..
            } => {
                let mut st = host.borrow_mut();
                st.window_width = new_size.width as i32;
                st.window_height = new_size.height as i32;
                st.sync_visibility_and_bounds();
            }
            Event::UserEvent(UiCommand::Shutdown) => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(cmd) => {
                WebViewHostState::handle_command(Rc::clone(&host), cmd);
            }
            _ => {}
        }
    });
}
