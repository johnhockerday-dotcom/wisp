use crate::ui_types::UiHandle;
use browser_core::{
    sanitize_page_for_agent, ClickedElementInfo, ControlError, ErrorCode, FrameInput,
    InteractiveElementSummary, PageClickRequest, PageClickResponse, PageReadRequest,
    PageReadResponse, PageScreenshotRequest, PageScreenshotResponse, PageTypeRequest,
    PageTypeResponse, PageWaitRequest, PageWaitResponse, TypedElementInfo,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
struct AxNodeValue {
    value: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AxNode {
    #[allow(dead_code)]
    node_id: String,
    ignored: Option<bool>,
    role: Option<AxNodeValue>,
    name: Option<AxNodeValue>,
    #[serde(rename = "backendDOMNodeId")]
    backend_dom_node_id: Option<i64>,
    #[allow(dead_code)]
    properties: Option<Vec<AxProperty>>,
}

#[derive(Debug, Deserialize)]
struct AxProperty {
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    value: Option<AxNodeValue>,
}

#[derive(Debug, Clone, Deserialize)]
struct ResolvedTargetBox {
    x: f64,
    y: f64,
    #[allow(dead_code)]
    width: f64,
    #[allow(dead_code)]
    height: f64,
    selector: String,
    text: String,
    tag: String,
    disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomSnapshot {
    url: String,
    title: String,
    body_text: String,
    hidden_fragments: Vec<String>,
    interactive_elements: Vec<InteractiveElementSummary>,
    html: Option<String>,
}

async fn eval_js<T: DeserializeOwned>(
    ui: &UiHandle,
    tab_id: &str,
    expression: &str,
) -> Result<T, ControlError> {
    let _ = ui.cdp_call(tab_id, "Runtime.enable", json!({})).await;
    let res = ui
        .cdp_call(
            tab_id,
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": true
            }),
        )
        .await?;

    if let Some(exc) = res.get("exceptionDetails") {
        let msg = exc
            .pointer("/exception/description")
            .or_else(|| exc.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("JavaScript evaluation exception");
        return Err(ControlError::new(
            ErrorCode::InternalError,
            format!("JS evaluation error: {}", msg),
        ));
    }

    let val = res
        .pointer("/result/value")
        .cloned()
        .unwrap_or(Value::Null);
    serde_json::from_value(val).map_err(|e| {
        ControlError::new(
            ErrorCode::InternalError,
            format!("Failed to decode JS evaluation result: {}", e),
        )
    })
}

async fn eval_js_void(ui: &UiHandle, tab_id: &str, expression: &str) -> Result<(), ControlError> {
    let _ = ui.cdp_call(tab_id, "Runtime.enable", json!({})).await;
    let _ = ui
        .cdp_call(
            tab_id,
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": true
            }),
        )
        .await?;
    Ok(())
}

async fn get_ax_tree(ui: &UiHandle, tab_id: &str) -> Vec<AxNode> {
    let _ = ui.cdp_call(tab_id, "Accessibility.enable", json!({})).await;
    let Ok(val) = ui
        .cdp_call(tab_id, "Accessibility.getFullAXTree", json!({}))
        .await
    else {
        return Vec::new();
    };
    val.get("nodes")
        .cloned()
        .and_then(|n| serde_json::from_value::<Vec<AxNode>>(n).ok())
        .unwrap_or_default()
}

async fn resolve_box_from_backend_node_id(
    ui: &UiHandle,
    tab_id: &str,
    backend_node_id: i64,
) -> Option<ResolvedTargetBox> {
    let _ = ui.cdp_call(tab_id, "DOM.enable", json!({})).await;
    let _ = ui
        .cdp_call(
            tab_id,
            "DOM.scrollIntoViewIfNeeded",
            json!({ "backendNodeId": backend_node_id }),
        )
        .await;

    let resolved = ui
        .cdp_call(
            tab_id,
            "DOM.resolveNode",
            json!({ "backendNodeId": backend_node_id }),
        )
        .await
        .ok()?;
    let object_id = resolved
        .pointer("/object/objectId")
        .and_then(Value::as_str)?
        .to_string();

    let fn_decl = r#"function() {
      const el = this;
      if (!el || typeof el.getBoundingClientRect !== 'function') return null;
      el.scrollIntoView({ block: 'center', inline: 'center' });
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return null;
      const makeSelector = (node) => {
        if (node.id) return '#' + CSS.escape(node.id);
        const nameAttr = node.getAttribute('name');
        if (nameAttr) return node.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\"') + '"]';
        const parts = [];
        let cur = node;
        while (cur && cur.nodeType === 1 && parts.length < 4) {
          let seg = cur.tagName.toLowerCase();
          const parent = cur.parentElement;
          if (parent) {
            const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
            if (siblings.length > 1) {
              seg += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
            }
          }
          parts.unshift(seg);
          cur = parent;
        }
        return parts.join(' > ');
      };
      return {
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        width: rect.width,
        height: rect.height,
        selector: makeSelector(el),
        text: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 200),
        tag: el.tagName.toLowerCase(),
        disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true')
      };
    }"#;

    let eval_res = ui
        .cdp_call(
            tab_id,
            "Runtime.callFunctionOn",
            json!({
                "objectId": object_id,
                "returnByValue": true,
                "functionDeclaration": fn_decl
            }),
        )
        .await
        .ok();

    let _ = ui
        .cdp_call(
            tab_id,
            "Runtime.releaseObject",
            json!({ "objectId": object_id }),
        )
        .await;

    eval_res
        .and_then(|v| v.pointer("/result/value").cloned())
        .and_then(|v| serde_json::from_value::<Option<ResolvedTargetBox>>(v).ok())
        .flatten()
}

pub async fn get_selection_text(ui: &UiHandle, tab_id: &str) -> String {
    eval_js::<Option<String>>(
        ui,
        tab_id,
        "(() => (window.getSelection ? window.getSelection().toString() : ''))()",
    )
    .await
    .ok()
    .flatten()
    .unwrap_or_default()
}

pub async fn get_current_url(ui: &UiHandle, tab_id: &str) -> String {
    eval_js::<Option<String>>(ui, tab_id, "(() => window.location.href || '')()")
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub async fn read_page(
    ui: &UiHandle,
    tab_id: &str,
    req: &PageReadRequest,
) -> Result<PageReadResponse, ControlError> {
    let ax_nodes = get_ax_tree(ui, tab_id).await;
    let include_html_expr = if req.include_html.unwrap_or(false) {
        "document.documentElement ? document.documentElement.outerHTML : ''"
    } else {
        "null"
    };

    let script = format!(
        r#"(() => {{
      const url = window.location.href || '';
      const title = document.title || '';
      const bodyText = document.body ? (document.body.innerText || '') : '';
      const hiddenFragments = [];
      const hiddenEls = document.querySelectorAll('[aria-hidden="true"], [style*="display:none"], [style*="display: none"], [hidden]');
      for (const el of Array.from(hiddenEls).slice(0, 30)) {{
        const t = (el.textContent || '').trim();
        if (t) hiddenFragments.push(t);
      }}

      const makeSelector = (el) => {{
        if (el.id) return '#' + CSS.escape(el.id);
        const nameAttr = el.getAttribute('name');
        if (nameAttr) return el.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\"') + '"]';
        const parts = [];
        let cur = el;
        while (cur && cur.nodeType === 1 && parts.length < 4) {{
          let seg = cur.tagName.toLowerCase();
          const parent = cur.parentElement;
          if (parent) {{
            const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
            if (siblings.length > 1) {{
              seg += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
            }}
          }}
          parts.unshift(seg);
          cur = parent;
        }}
        return parts.join(' > ');
      }};

      const inferRole = (el) => {{
        const explicit = el.getAttribute('role');
        if (explicit) return explicit;
        const tag = el.tagName.toLowerCase();
        if (tag === 'a' && el.hasAttribute('href')) return 'link';
        if (tag === 'button') return 'button';
        if (tag === 'select') return 'combobox';
        if (tag === 'textarea') return 'textbox';
        if (tag === 'input') {{
          const type = (el.getAttribute('type') || 'text').toLowerCase();
          if (type === 'submit' || type === 'button' || type === 'reset') return 'button';
          if (type === 'checkbox') return 'checkbox';
          if (type === 'radio') return 'radio';
          if (type === 'search') return 'searchbox';
          return 'textbox';
        }}
        return null;
      }};

      const getAccessibleName = (el) => {{
        const ariaLabel = el.getAttribute('aria-label');
        if (ariaLabel && ariaLabel.trim()) return ariaLabel.trim();
        const labelledBy = el.getAttribute('aria-labelledby');
        if (labelledBy) {{
          const texts = labelledBy.split(/\s+/).map((id) => document.getElementById(id)?.innerText || '').join(' ').trim();
          if (texts) return texts;
        }}
        if (el.id) {{
          const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
          if (lbl && lbl.innerText.trim()) return lbl.innerText.trim();
        }}
        const parentLabel = el.closest('label');
        if (parentLabel && parentLabel.innerText.trim()) {{
          return parentLabel.innerText.trim();
        }}
        const inner = (el.innerText || '').trim();
        if (inner) return inner.slice(0, 120);
        const placeholder = el.getAttribute('placeholder');
        if (placeholder && placeholder.trim()) return placeholder.trim();
        const titleAttr = el.getAttribute('title');
        if (titleAttr && titleAttr.trim()) return titleAttr.trim();
        const alt = el.getAttribute('alt');
        if (alt && alt.trim()) return alt.trim();
        if (el.tagName.toLowerCase() === 'input' && (el.getAttribute('type') || '').toLowerCase() === 'password') return '';
        if (el.tagName.toLowerCase() === 'input' && el.value) return String(el.value).slice(0, 120);
        return '';
      }};

      const query = 'a[href], button, input, select, textarea, [role="button"], [role="link"], [role="textbox"], [role="checkbox"], [role="radio"], [role="combobox"], [role="menuitem"], [role="tab"], [tabindex]:not([tabindex="-1"])';
      const interactiveElements = [];
      const seen = new Set();
      for (const el of Array.from(document.querySelectorAll(query))) {{
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        const selector = makeSelector(el);
        if (seen.has(selector)) continue;
        seen.add(selector);
        const tag = el.tagName.toLowerCase();
        const type = el.getAttribute('type') || null;
        const isSecret = tag === 'input' && (type || '').toLowerCase() === 'password';
        const rawText = isSecret ? '' : (el.innerText || el.value || '').trim().slice(0, 160);
        const accName = getAccessibleName(el);
        interactiveElements.push({{
          tag,
          role: inferRole(el),
          text: rawText || accName,
          name: accName || null,
          id: el.id || null,
          type,
          selector,
          href: el.getAttribute('href') || null,
          disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true')
        }});
        if (interactiveElements.length >= 200) break;
      }}

      return {{
        url,
        title,
        bodyText,
        hiddenFragments,
        interactiveElements,
        html: {include_html_expr}
      }};
    }})()"#
    );

    let snap: DomSnapshot = eval_js(ui, tab_id, &script).await?;

    let ax_summary_lines: Vec<String> = ax_nodes
        .iter()
        .filter(|n| !n.ignored.unwrap_or(false))
        .filter_map(|n| {
            let role = n.role.as_ref()?.value.as_ref()?.as_str()?;
            let name = n.name.as_ref()?.value.as_ref()?.as_str()?;
            if name.trim().is_empty() {
                None
            } else {
                Some(format!("[{}] {}", role, name))
            }
        })
        .take(40)
        .collect();

    let mut parts = Vec::new();
    if !snap.body_text.is_empty() {
        parts.push(snap.body_text.clone());
    }
    if !snap.hidden_fragments.is_empty() {
        parts.push(format!(
            "\n[Hidden DOM text detected]\n{}",
            snap.hidden_fragments.join("\n")
        ));
    }
    if !ax_summary_lines.is_empty() && snap.body_text.trim().len() < 40 {
        parts.push(format!("\n[AXTree]\n{}", ax_summary_lines.join("\n")));
    }
    let combined_text = parts.join("\n");

    let content = sanitize_page_for_agent(FrameInput {
        url: &snap.url,
        title: Some(&snap.title),
        text: &combined_text,
        max_chars: req.max_chars,
    });

    Ok(PageReadResponse {
        profile_id: req.profile_id.clone(),
        tab_id: tab_id.to_string(),
        url: snap.url,
        title: snap.title,
        content,
        interactive_elements: snap.interactive_elements,
        html: if req.include_html.unwrap_or(false) {
            snap.html
        } else {
            None
        },
    })
}

async fn find_click_target(
    ui: &UiHandle,
    tab_id: &str,
    req: &PageClickRequest,
) -> Option<ResolvedTargetBox> {
    if req.role.is_some() || req.name.is_some() {
        let ax_nodes = get_ax_tree(ui, tab_id).await;
        let target_role = req.role.as_deref().map(|s| s.trim().to_lowercase());
        let target_name = req.name.as_deref().map(|s| s.trim().to_lowercase());

        for node in ax_nodes {
            if node.ignored.unwrap_or(false) {
                continue;
            }
            let Some(backend_id) = node.backend_dom_node_id else {
                continue;
            };
            let node_role = node
                .role
                .as_ref()
                .and_then(|r| r.value.as_ref())
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let node_name = node
                .name
                .as_ref()
                .and_then(|r| r.value.as_ref())
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_lowercase();

            let role_ok = target_role.as_deref().is_none_or(|r| node_role == r);
            let name_ok = target_name
                .as_deref()
                .is_none_or(|n| node_name == n || node_name.contains(n));

            if role_ok && name_ok {
                if let Some(b) = resolve_box_from_backend_node_id(ui, tab_id, backend_id).await {
                    return Some(b);
                }
            }
        }
    }

    let criteria = json!({
        "role": req.role.as_deref().map(|s| s.trim().to_lowercase()),
        "name": req.name.as_deref().map(|s| s.trim().to_lowercase()),
        "text": req.text.as_deref().map(|s| s.trim().to_lowercase()),
        "selector": req.selector.as_deref().map(str::trim),
    });

    let script = format!(
        r#"(() => {{
      const criteria = {criteria};
      const isVisible = (el) => {{
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      }};
      const makeSelector = (el) => {{
        if (el.id) return '#' + CSS.escape(el.id);
        const nameAttr = el.getAttribute('name');
        if (nameAttr) return el.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\"') + '"]';
        const parts = [];
        let cur = el;
        while (cur && cur.nodeType === 1 && parts.length < 4) {{
          let seg = cur.tagName.toLowerCase();
          const parent = cur.parentElement;
          if (parent) {{
            const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
            if (siblings.length > 1) {{
              seg += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
            }}
          }}
          parts.unshift(seg);
          cur = parent;
        }}
        return parts.join(' > ');
      }};
      const inferRole = (el) => {{
        const explicit = el.getAttribute('role');
        if (explicit) return explicit.toLowerCase();
        const tag = el.tagName.toLowerCase();
        if (tag === 'a' && el.hasAttribute('href')) return 'link';
        if (tag === 'button') return 'button';
        if (tag === 'select') return 'combobox';
        if (tag === 'textarea') return 'textbox';
        if (tag === 'input') {{
          const type = (el.getAttribute('type') || 'text').toLowerCase();
          if (type === 'submit' || type === 'button' || type === 'reset') return 'button';
          if (type === 'checkbox') return 'checkbox';
          if (type === 'radio') return 'radio';
          return 'textbox';
        }}
        return '';
      }};
      const getName = (el) => {{
        const parts = [
          el.getAttribute('aria-label'),
          el.innerText,
          el.value,
          el.getAttribute('title'),
          el.getAttribute('placeholder'),
          el.getAttribute('alt')
        ].filter(Boolean);
        return parts.join(' ').replace(/\s+/g, ' ').trim().toLowerCase();
      }};

      let target = null;
      if (criteria.role || criteria.name) {{
        const candidates = Array.from(document.querySelectorAll('a, button, input, select, textarea, [role], [tabindex]'));
        target = candidates.find((el) => {{
          if (!isVisible(el)) return false;
          const r = inferRole(el);
          const n = getName(el);
          return (!criteria.role || r === criteria.role) && (!criteria.name || n === criteria.name);
        }}) || candidates.find((el) => {{
          if (!isVisible(el)) return false;
          const r = inferRole(el);
          const n = getName(el);
          return (!criteria.role || r === criteria.role) && (!criteria.name || n.includes(criteria.name));
        }});
      }}

      if (!target && criteria.text) {{
        const candidates = Array.from(document.querySelectorAll('button, a, input[type="submit"], input[type="button"], [role="button"], [role="link"], label, span, div'));
        target = candidates.find((el) => {{
          if (!isVisible(el)) return false;
          const t = (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().toLowerCase();
          return t === criteria.text;
        }}) || candidates.find((el) => {{
          if (!isVisible(el)) return false;
          const t = (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().toLowerCase();
          return t.includes(criteria.text);
        }});
      }}

      if (!target && criteria.selector) {{
        const found = document.querySelector(criteria.selector);
        if (found && isVisible(found)) target = found;
      }}

      if (!target) return null;
      target.scrollIntoView({{ block: 'center', inline: 'center' }});
      const rect = target.getBoundingClientRect();
      return {{
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        width: rect.width,
        height: rect.height,
        selector: makeSelector(target),
        text: (target.innerText || target.value || target.getAttribute('aria-label') || '').trim().slice(0, 200),
        tag: target.tagName.toLowerCase(),
        disabled: Boolean(target.disabled || target.getAttribute('aria-disabled') === 'true')
      }};
    }})()"#
    );

    eval_js::<Option<ResolvedTargetBox>>(ui, tab_id, &script)
        .await
        .ok()
        .flatten()
}

async fn dispatch_cdp_click(ui: &UiHandle, tab_id: &str, x: i64, y: i64) -> Result<(), ControlError> {
    // Ensure Chromium commits a compositor hit-test frame even when the host window is hidden.
    let _ = ui
        .cdp_call(
            tab_id,
            "Page.captureScreenshot",
            json!({
                "format": "png",
                "clip": { "x": 0, "y": 0, "width": 1, "height": 1, "scale": 1 }
            }),
        )
        .await;
    ui.cdp_call(
        tab_id,
        "Input.dispatchMouseEvent",
        json!({ "type": "mouseMoved", "x": x, "y": y }),
    )
    .await?;
    ui.cdp_call(
        tab_id,
        "Input.dispatchMouseEvent",
        json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1 }),
    )
    .await?;
    ui.cdp_call(
        tab_id,
        "Input.dispatchMouseEvent",
        json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1 }),
    )
    .await?;
    Ok(())
}

pub async fn click(
    ui: &UiHandle,
    tab_id: &str,
    req: &PageClickRequest,
) -> Result<PageClickResponse, ControlError> {
    if req.role.is_none() && req.name.is_none() && req.text.is_none() && req.selector.is_none() {
        return Err(ControlError::new(
            ErrorCode::InvalidRequest,
            "click requires at least one of { role, name, text, selector }.",
        ));
    }

    let timeout_ms = req.timeout_ms.unwrap_or(5000);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut target = None;

    loop {
        if let Some(found) = find_click_target(ui, tab_id, req).await {
            target = Some(found);
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let Some(target) = target else {
        return Err(ControlError::new(
            ErrorCode::ElementNotFound,
            format!(
                "Could not find clickable element matching role={:?} name={:?} text={:?} selector={:?}",
                req.role, req.name, req.text, req.selector
            ),
        ));
    };

    if target.disabled == Some(true) {
        return Err(ControlError::new(
            ErrorCode::ActionNotAllowed,
            format!("Target element \"{}\" is disabled.", target.selector),
        ));
    }

    let _ = ui
        .call(|tx| crate::ui_types::UiCommand::FocusTab {
            tab_id: tab_id.to_string(),
            tx,
        })
        .await;

    let x = target.x.round() as i64;
    let y = target.y.round() as i64;
    dispatch_cdp_click(ui, tab_id, x, y).await?;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let url = get_current_url(ui, tab_id).await;
    Ok(PageClickResponse {
        tab_id: tab_id.to_string(),
        clicked: ClickedElementInfo {
            selector: target.selector,
            text: target.text,
            tag: target.tag,
        },
        url,
    })
}

async fn find_type_target(
    ui: &UiHandle,
    tab_id: &str,
    req: &PageTypeRequest,
) -> Option<ResolvedTargetBox> {
    if let Some(label) = &req.label {
        let target_label = label.trim().to_lowercase();
        let ax_nodes = get_ax_tree(ui, tab_id).await;
        for node in ax_nodes {
            if node.ignored.unwrap_or(false) {
                continue;
            }
            let Some(backend_id) = node.backend_dom_node_id else {
                continue;
            };
            let role = node
                .role
                .as_ref()
                .and_then(|r| r.value.as_ref())
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase();
            let name = node
                .name
                .as_ref()
                .and_then(|r| r.value.as_ref())
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if (role == "textbox" || role == "searchbox" || role == "combobox")
                && (name == target_label || name.contains(&target_label))
            {
                if let Some(b) = resolve_box_from_backend_node_id(ui, tab_id, backend_id).await {
                    return Some(b);
                }
            }
        }
    }

    let criteria = json!({
        "label": req.label.as_deref().map(|s| s.trim().to_lowercase()),
        "selector": req.selector.as_deref().map(str::trim),
    });

    let script = format!(
        r#"(() => {{
      const criteria = {criteria};
      const isVisible = (el) => {{
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      }};
      const makeSelector = (el) => {{
        if (el.id) return '#' + CSS.escape(el.id);
        const nameAttr = el.getAttribute('name');
        if (nameAttr) return el.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\"') + '"]';
        const parts = [];
        let cur = el;
        while (cur && cur.nodeType === 1 && parts.length < 4) {{
          let seg = cur.tagName.toLowerCase();
          const parent = cur.parentElement;
          if (parent) {{
            const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
            if (siblings.length > 1) {{
              seg += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')';
            }}
          }}
          parts.unshift(seg);
          cur = parent;
        }}
        return parts.join(' > ');
      }};
      const getLabelText = (el) => {{
        const aria = el.getAttribute('aria-label');
        if (aria && aria.trim()) return aria.trim().toLowerCase();
        if (el.id) {{
          const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
          if (lbl && lbl.innerText.trim()) return lbl.innerText.trim().toLowerCase();
        }}
        const parentLbl = el.closest('label');
        if (parentLbl && parentLbl.innerText.trim()) return parentLbl.innerText.trim().toLowerCase();
        const placeholder = el.getAttribute('placeholder');
        if (placeholder && placeholder.trim()) return placeholder.trim().toLowerCase();
        const nameAttr = el.getAttribute('name');
        if (nameAttr && nameAttr.trim()) return nameAttr.trim().toLowerCase();
        return '';
      }};

      let target = null;
      if (criteria.label) {{
        const inputs = Array.from(document.querySelectorAll('input, textarea, [contenteditable="true"], [role="textbox"], [role="searchbox"]'));
        target =
          inputs.find((el) => isVisible(el) && getLabelText(el) === criteria.label) ||
          inputs.find((el) => isVisible(el) && getLabelText(el).includes(criteria.label));
      }}
      if (!target && criteria.selector) {{
        const found = document.querySelector(criteria.selector);
        if (found && isVisible(found)) target = found;
      }}
      if (!target) return null;
      target.scrollIntoView({{ block: 'center', inline: 'center' }});
      const rect = target.getBoundingClientRect();
      return {{
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        width: rect.width,
        height: rect.height,
        selector: makeSelector(target),
        text: getLabelText(target),
        tag: target.tagName.toLowerCase(),
        disabled: Boolean(target.disabled || target.getAttribute('aria-disabled') === 'true')
      }};
    }})()"#
    );

    eval_js::<Option<ResolvedTargetBox>>(ui, tab_id, &script)
        .await
        .ok()
        .flatten()
}

pub async fn type_text(
    ui: &UiHandle,
    tab_id: &str,
    req: &PageTypeRequest,
) -> Result<PageTypeResponse, ControlError> {
    if req.label.is_none() && req.selector.is_none() {
        return Err(ControlError::new(
            ErrorCode::InvalidRequest,
            "type requires either { label } or { selector }.",
        ));
    }

    let timeout_ms = req.timeout_ms.unwrap_or(5000);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut target = None;

    loop {
        if let Some(found) = find_type_target(ui, tab_id, req).await {
            target = Some(found);
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let Some(target) = target else {
        return Err(ControlError::new(
            ErrorCode::ElementNotFound,
            format!(
                "Could not find input element matching label={:?} selector={:?}",
                req.label, req.selector
            ),
        ));
    };

    if target.disabled == Some(true) {
        return Err(ControlError::new(
            ErrorCode::ActionNotAllowed,
            format!("Target input \"{}\" is disabled.", target.selector),
        ));
    }

    let _ = ui
        .call(|tx| crate::ui_types::UiCommand::FocusTab {
            tab_id: tab_id.to_string(),
            tx,
        })
        .await;

    let x = target.x.round() as i64;
    let y = target.y.round() as i64;
    dispatch_cdp_click(ui, tab_id, x, y).await?;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let sel_json = serde_json::to_string(&target.selector).unwrap_or_else(|_| "\"\"".into());
    let should_clear = if req.clear.unwrap_or(true) {
        "true"
    } else {
        "false"
    };
    let focus_script = format!(
        r#"(() => {{
      const el = document.querySelector({sel_json});
      if (!el) return;
      el.focus();
      if ({should_clear}) {{
        if ('value' in el) {{
          el.value = '';
          el.dispatchEvent(new Event('input', {{ bubbles: true }}));
        }} else if (el.isContentEditable) {{
          el.textContent = '';
        }}
      }}
    }})()"#
    );
    eval_js_void(ui, tab_id, &focus_script).await?;

    if !req.text.is_empty() {
        ui.cdp_call(tab_id, "Input.insertText", json!({ "text": req.text }))
            .await?;
    }

    let mut submitted = false;
    if req.submit.unwrap_or(false) {
        ui.cdp_call(
            tab_id,
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyDown",
                "key": "Enter",
                "code": "Enter",
                "windowsVirtualKeyCode": 13,
                "nativeVirtualKeyCode": 13,
                "text": "\r"
            }),
        )
        .await?;
        ui.cdp_call(
            tab_id,
            "Input.dispatchKeyEvent",
            json!({
                "type": "char",
                "key": "Enter",
                "code": "Enter",
                "windowsVirtualKeyCode": 13,
                "nativeVirtualKeyCode": 13,
                "text": "\r"
            }),
        )
        .await?;
        ui.cdp_call(
            tab_id,
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": "Enter",
                "code": "Enter",
                "windowsVirtualKeyCode": 13,
                "nativeVirtualKeyCode": 13
            }),
        )
        .await?;
        submitted = true;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    Ok(PageTypeResponse {
        tab_id: tab_id.to_string(),
        typed: TypedElementInfo {
            selector: target.selector,
            length: req.text.chars().count(),
            submitted,
        },
    })
}

pub async fn wait_for(
    ui: &UiHandle,
    tab_id: &str,
    req: &PageWaitRequest,
) -> Result<PageWaitResponse, ControlError> {
    let timeout_ms = req.timeout_ms.unwrap_or(10_000);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let criteria = json!({
        "selector": req.selector,
        "text": req.text,
    });

    loop {
        let current_url = get_current_url(ui, tab_id).await;
        let url_ok = req
            .url_includes
            .as_deref()
            .is_none_or(|sub| current_url.contains(sub));

        let dom_ok = if req.selector.is_some() || req.text.is_some() {
            let script = format!(
                r#"(() => {{
                  const criteria = {criteria};
                  if (criteria.selector && !document.querySelector(criteria.selector)) return false;
                  if (criteria.text) {{
                    const bodyText = document.body ? (document.body.innerText || '') : '';
                    if (!bodyText.includes(criteria.text)) return false;
                  }}
                  return true;
                }})()"#
            );
            eval_js::<bool>(ui, tab_id, &script).await.unwrap_or(false)
        } else {
            eval_js::<bool>(
                ui,
                tab_id,
                "(() => document.readyState === 'complete' || document.readyState === 'interactive')()",
            )
            .await
            .unwrap_or(true)
        };

        if url_ok && dom_ok {
            return Ok(PageWaitResponse {
                tab_id: tab_id.to_string(),
                matched: true,
                url: current_url,
            });
        }

        if Instant::now() >= deadline {
            return Err(ControlError::with_details(
                ErrorCode::Timeout,
                format!("Timed out after {}ms waiting for condition.", timeout_ms),
                json!({
                    "selector": req.selector,
                    "text": req.text,
                    "urlIncludes": req.url_includes,
                    "currentUrl": current_url,
                }),
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn screenshot(
    ui: &UiHandle,
    tab_id: &str,
    req: &PageScreenshotRequest,
) -> Result<PageScreenshotResponse, ControlError> {
    let _ = ui.cdp_call(tab_id, "Page.enable", json!({})).await;
    let metrics = ui
        .cdp_call(tab_id, "Page.getLayoutMetrics", json!({}))
        .await
        .ok();
    let full_page = req.full_page.unwrap_or(false);

    let (width, height) = if full_page {
        let w = metrics
            .as_ref()
            .and_then(|m| m.pointer("/contentSize/width"))
            .and_then(Value::as_f64)
            .unwrap_or(1280.0)
            .round() as u32;
        let h = metrics
            .as_ref()
            .and_then(|m| m.pointer("/contentSize/height"))
            .and_then(Value::as_f64)
            .unwrap_or(800.0)
            .round() as u32;
        (w.max(1), h.max(1))
    } else {
        let w = metrics
            .as_ref()
            .and_then(|m| m.pointer("/cssLayoutViewport/clientWidth"))
            .or_else(|| {
                metrics
                    .as_ref()
                    .and_then(|m| m.pointer("/layoutViewport/clientWidth"))
            })
            .and_then(Value::as_f64)
            .unwrap_or(1280.0)
            .round() as u32;
        let h = metrics
            .as_ref()
            .and_then(|m| m.pointer("/cssLayoutViewport/clientHeight"))
            .or_else(|| {
                metrics
                    .as_ref()
                    .and_then(|m| m.pointer("/layoutViewport/clientHeight"))
            })
            .and_then(Value::as_f64)
            .unwrap_or(800.0)
            .round() as u32;
        (w.max(1), h.max(1))
    };

    if let Ok(shot) = ui
        .cdp_call(
            tab_id,
            "Page.captureScreenshot",
            json!({
                "format": "png",
                "captureBeyondViewport": full_page
            }),
        )
        .await
    {
        if let Some(data) = shot.get("data").and_then(Value::as_str) {
            if !data.is_empty() {
                return Ok(PageScreenshotResponse {
                    tab_id: tab_id.to_string(),
                    mime_type: "image/png".to_string(),
                    base64: data.to_string(),
                    width,
                    height,
                });
            }
        }
    }

    let base64 = ui
        .call(|tx| crate::ui_types::UiCommand::CapturePreview {
            tab_id: tab_id.to_string(),
            tx,
        })
        .await?;

    Ok(PageScreenshotResponse {
        tab_id: tab_id.to_string(),
        mime_type: "image/png".to_string(),
        base64,
        width,
        height,
    })
}

pub async fn has_dirty_form_inputs(ui: &UiHandle, tab_id: &str) -> Result<bool, ControlError> {
    let expr = r#"(() => {
      const inspectDoc = (doc, depth) => {
        if (!doc || depth > 4) return false;
        try {
          for (const el of doc.querySelectorAll('input, textarea, select')) {
            if (el.disabled || el.readOnly) continue;
            const tag = el.tagName.toLowerCase();
            if (tag === 'input') {
              const tp = (el.type || 'text').toLowerCase();
              if (tp === 'hidden' || tp === 'submit' || tp === 'button' || tp === 'reset') continue;
              if (tp === 'checkbox' || tp === 'radio') {
                if (el.checked !== el.defaultChecked) return true;
              } else if ((el.value || '') !== (el.defaultValue || '')) {
                return true;
              }
            } else if (tag === 'textarea') {
              if ((el.value || '') !== (el.defaultValue || '')) return true;
            } else if (tag === 'select') {
              for (const opt of el.options) {
                if (opt.selected !== opt.defaultSelected) return true;
              }
            }
          }
          for (const ce of doc.querySelectorAll('[contenteditable="true"], [contenteditable=""]')) {
            if ((ce.innerText || ce.textContent || '').trim().length > 0) return true;
          }
          for (const frame of doc.querySelectorAll('iframe')) {
            try {
              if (frame.contentDocument && inspectDoc(frame.contentDocument, depth + 1)) return true;
            } catch {}
          }
        } catch {}
        return false;
      };
      return inspectDoc(document, 0);
    })()"#;
    let val = ui
        .cdp_call(
            tab_id,
            "Runtime.evaluate",
            json!({
                "expression": expr,
                "returnByValue": true
            }),
        )
        .await?;
    Ok(val
        .pointer("/result/value")
        .and_then(Value::as_bool)
        .unwrap_or(true))
}
