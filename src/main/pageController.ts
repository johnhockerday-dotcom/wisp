import type { WebContents, WebContentsView } from 'electron';
import type {
  InteractiveElementSummary,
  PageClickRequest,
  PageClickResponse,
  PageReadRequest,
  PageReadResponse,
  PageScreenshotRequest,
  PageScreenshotResponse,
  PageTypeRequest,
  PageTypeResponse,
  PageWaitRequest,
  PageWaitResponse,
} from '../shared/protocol';
import { ErrorCodes, type ErrorCode } from '../shared/types';
import { sanitizePageForAgent } from './security';

export class PageControllerError extends Error {
  readonly code: ErrorCode;
  readonly details?: unknown;

  constructor(code: ErrorCode, message: string, details?: unknown) {
    super(message);
    this.name = 'PageControllerError';
    this.code = code;
    this.details = details;
  }
}

interface AXNodeValue {
  value?: unknown;
}

interface AXNode {
  nodeId: string;
  ignored?: boolean;
  role?: AXNodeValue;
  name?: AXNodeValue;
  backendDOMNodeId?: number;
  properties?: Array<{ name: string; value?: AXNodeValue }>;
}

interface ResolvedTargetBox {
  x: number;
  y: number;
  width: number;
  height: number;
  selector: string;
  text: string;
  tag: string;
  disabled?: boolean;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class PageController {
  private ensureDebuggerAttached(wc: WebContents): void {
    if (wc.isDestroyed()) {
      throw new PageControllerError(
        ErrorCodes.TAB_NOT_FOUND,
        'Target webContents has been destroyed.',
      );
    }
    if (!wc.debugger.isAttached()) {
      wc.debugger.attach('1.3');
    }
  }

  private async getAxTree(wc: WebContents): Promise<AXNode[]> {
    try {
      this.ensureDebuggerAttached(wc);
      await wc.debugger.sendCommand('Accessibility.enable').catch(() => undefined);
      const res = (await wc.debugger.sendCommand(
        'Accessibility.getFullAXTree',
      )) as { nodes?: AXNode[] };
      return Array.isArray(res?.nodes) ? res.nodes : [];
    } catch {
      return [];
    }
  }

  private async resolveBoxFromBackendNodeId(
    wc: WebContents,
    backendNodeId: number,
  ): Promise<ResolvedTargetBox | null> {
    try {
      this.ensureDebuggerAttached(wc);
      await wc.debugger.sendCommand('DOM.enable').catch(() => undefined);
      await wc.debugger
        .sendCommand('DOM.scrollIntoViewIfNeeded', { backendNodeId })
        .catch(() => undefined);

      const resolved = (await wc.debugger.sendCommand('DOM.resolveNode', {
        backendNodeId,
      })) as { object?: { objectId?: string } };

      const objectId = resolved?.object?.objectId;
      if (!objectId) return null;

      const evalRes = (await wc.debugger.sendCommand('Runtime.callFunctionOn', {
        objectId,
        returnByValue: true,
        functionDeclaration: `function() {
          const el = this;
          if (!el || typeof el.getBoundingClientRect !== 'function') return null;
          el.scrollIntoView({ block: 'center', inline: 'center' });
          const rect = el.getBoundingClientRect();
          if (rect.width <= 0 || rect.height <= 0) return null;
          const makeSelector = (node) => {
            if (node.id) return '#' + CSS.escape(node.id);
            const nameAttr = node.getAttribute('name');
            if (nameAttr) return node.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\\\"') + '"]';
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
        }`,
      })) as { result?: { value?: ResolvedTargetBox | null } };

      await wc.debugger
        .sendCommand('Runtime.releaseObject', { objectId })
        .catch(() => undefined);

      return evalRes?.result?.value ?? null;
    } catch {
      return null;
    }
  }

  async getSelectionText(view: WebContentsView): Promise<string> {
    const wc = view.webContents;
    if (wc.isDestroyed()) return '';
    try {
      const selected = await wc.executeJavaScript(
        `(() => (window.getSelection ? window.getSelection().toString() : ''))()`,
      );
      return typeof selected === 'string' ? selected : '';
    } catch {
      return '';
    }
  }

  async readPage(
    view: WebContentsView,
    options: Pick<PageReadRequest, 'profileId' | 'includeHtml' | 'maxChars'> & {
      tabId: string;
    },
  ): Promise<PageReadResponse> {
    const wc = view.webContents;
    if (wc.isDestroyed()) {
      throw new PageControllerError(
        ErrorCodes.TAB_NOT_FOUND,
        'Target tab has been closed.',
      );
    }

    const axNodes = await this.getAxTree(wc);
    const axRoleByBackendId = new Map<
      number,
      { role?: string; name?: string; disabled?: boolean }
    >();
    for (const node of axNodes) {
      if (node.ignored || typeof node.backendDOMNodeId !== 'number') continue;
      const role =
        typeof node.role?.value === 'string' ? node.role.value : undefined;
      const name =
        typeof node.name?.value === 'string' ? node.name.value : undefined;
      const disabledProp = node.properties?.find((p) => p.name === 'disabled');
      const disabled = Boolean(disabledProp?.value?.value);
      axRoleByBackendId.set(node.backendDOMNodeId, { role, name, disabled });
    }

    const domSnapshot = (await wc.executeJavaScript(`(() => {
      const url = window.location.href || '';
      const title = document.title || '';
      const bodyText = document.body ? (document.body.innerText || '') : '';
      const rawTextContent = document.body ? (document.body.textContent || '') : '';
      const hiddenFragments = [];
      const hiddenEls = document.querySelectorAll('[aria-hidden="true"], [style*="display:none"], [style*="display: none"], [hidden]');
      for (const el of Array.from(hiddenEls).slice(0, 30)) {
        const t = (el.textContent || '').trim();
        if (t) hiddenFragments.push(t);
      }

      const makeSelector = (el) => {
        if (el.id) return '#' + CSS.escape(el.id);
        const nameAttr = el.getAttribute('name');
        if (nameAttr) return el.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\\\"') + '"]';
        const parts = [];
        let cur = el;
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

      const inferRole = (el) => {
        const explicit = el.getAttribute('role');
        if (explicit) return explicit;
        const tag = el.tagName.toLowerCase();
        if (tag === 'a' && el.hasAttribute('href')) return 'link';
        if (tag === 'button') return 'button';
        if (tag === 'select') return 'combobox';
        if (tag === 'textarea') return 'textbox';
        if (tag === 'input') {
          const type = (el.getAttribute('type') || 'text').toLowerCase();
          if (type === 'submit' || type === 'button' || type === 'reset') return 'button';
          if (type === 'checkbox') return 'checkbox';
          if (type === 'radio') return 'radio';
          if (type === 'search') return 'searchbox';
          return 'textbox';
        }
        return undefined;
      };

      const getAccessibleName = (el) => {
        const ariaLabel = el.getAttribute('aria-label');
        if (ariaLabel && ariaLabel.trim()) return ariaLabel.trim();
        const labelledBy = el.getAttribute('aria-labelledby');
        if (labelledBy) {
          const texts = labelledBy.split(/\\s+/).map((id) => document.getElementById(id)?.innerText || '').join(' ').trim();
          if (texts) return texts;
        }
        if (el.id) {
          const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
          if (lbl && lbl.innerText.trim()) return lbl.innerText.trim();
        }
        const parentLabel = el.closest('label');
        if (parentLabel && parentLabel.innerText.trim()) {
          return parentLabel.innerText.trim();
        }
        const inner = (el.innerText || '').trim();
        if (inner) return inner.slice(0, 120);
        const placeholder = el.getAttribute('placeholder');
        if (placeholder && placeholder.trim()) return placeholder.trim();
        const titleAttr = el.getAttribute('title');
        if (titleAttr && titleAttr.trim()) return titleAttr.trim();
        const alt = el.getAttribute('alt');
        if (alt && alt.trim()) return alt.trim();
        if (el.tagName.toLowerCase() === 'input' && el.value) return String(el.value).slice(0, 120);
        return '';
      };

      const query = 'a[href], button, input, select, textarea, [role="button"], [role="link"], [role="textbox"], [role="checkbox"], [role="radio"], [role="combobox"], [role="menuitem"], [role="tab"], [tabindex]:not([tabindex="-1"])';
      const interactiveElements = [];
      const seen = new Set();
      for (const el of Array.from(document.querySelectorAll(query))) {
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        const selector = makeSelector(el);
        if (seen.has(selector)) continue;
        seen.add(selector);
        const tag = el.tagName.toLowerCase();
        const type = el.getAttribute('type') || undefined;
        const isSecret = tag === 'input' && (type || '').toLowerCase() === 'password';
        const rawText = isSecret ? '' : (el.innerText || el.value || '').trim().slice(0, 160);
        const accName = getAccessibleName(el);
        interactiveElements.push({
          tag,
          role: inferRole(el),
          text: rawText || accName,
          name: accName || undefined,
          id: el.id || undefined,
          type,
          selector,
          href: el.getAttribute('href') || undefined,
          disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true')
        });
        if (interactiveElements.length >= 200) break;
      }

      return {
        url,
        title,
        bodyText,
        hiddenFragments,
        rawLength: rawTextContent.length,
        interactiveElements,
        html: ${options.includeHtml ? 'document.documentElement ? document.documentElement.outerHTML : ""' : 'undefined'}
      };
    })()`)) as {
      url: string;
      title: string;
      bodyText: string;
      hiddenFragments: string[];
      rawLength: number;
      interactiveElements: InteractiveElementSummary[];
      html?: string;
    };

    const axSummaryLines = axNodes
      .filter((n) => !n.ignored && n.role?.value && n.name?.value)
      .slice(0, 40)
      .map((n) => `[${String(n.role?.value)}] ${String(n.name?.value)}`);

    const combinedText = [
      domSnapshot.bodyText,
      domSnapshot.hiddenFragments.length > 0
        ? `\n[Hidden DOM text detected]\n${domSnapshot.hiddenFragments.join('\n')}`
        : '',
      axSummaryLines.length > 0 && domSnapshot.bodyText.trim().length < 40
        ? `\n[AXTree]\n${axSummaryLines.join('\n')}`
        : '',
    ]
      .filter(Boolean)
      .join('\n');

    const content = sanitizePageForAgent({
      url: domSnapshot.url || wc.getURL(),
      title: domSnapshot.title || wc.getTitle(),
      text: combinedText,
      maxChars: options.maxChars,
    });

    return {
      profileId: options.profileId,
      tabId: options.tabId,
      url: domSnapshot.url || wc.getURL(),
      title: domSnapshot.title || wc.getTitle(),
      content,
      interactiveElements: domSnapshot.interactiveElements,
      html: options.includeHtml ? domSnapshot.html : undefined,
    };
  }

  private async findClickTarget(
    wc: WebContents,
    req: PageClickRequest,
  ): Promise<ResolvedTargetBox | null> {
    // 1. Accessibility role + name via CDP AXTree first
    if (req.role || req.name) {
      const axNodes = await this.getAxTree(wc);
      const targetRole = req.role?.trim().toLowerCase();
      const targetName = req.name?.trim().toLowerCase();

      for (const node of axNodes) {
        if (node.ignored || typeof node.backendDOMNodeId !== 'number') continue;
        const nodeRole = String(node.role?.value || '').toLowerCase();
        const nodeName = String(node.name?.value || '').trim().toLowerCase();

        const roleMatch = !targetRole || nodeRole === targetRole;
        const nameMatch =
          !targetName ||
          nodeName === targetName ||
          nodeName.includes(targetName);

        if (roleMatch && nameMatch) {
          const box = await this.resolveBoxFromBackendNodeId(
            wc,
            node.backendDOMNodeId,
          );
          if (box) return box;
        }
      }
    }

    // 2. DOM resolution fallback for role/name, text, or selector
    const payload = JSON.stringify({
      role: req.role?.trim().toLowerCase() || null,
      name: req.name?.trim().toLowerCase() || null,
      text: req.text?.trim().toLowerCase() || null,
      selector: req.selector?.trim() || null,
    });

    const box = (await wc.executeJavaScript(`(() => {
      const criteria = ${payload};
      const isVisible = (el) => {
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      };
      const makeSelector = (el) => {
        if (el.id) return '#' + CSS.escape(el.id);
        const nameAttr = el.getAttribute('name');
        if (nameAttr) return el.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\\\"') + '"]';
        const parts = [];
        let cur = el;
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
      const inferRole = (el) => {
        const explicit = el.getAttribute('role');
        if (explicit) return explicit.toLowerCase();
        const tag = el.tagName.toLowerCase();
        if (tag === 'a' && el.hasAttribute('href')) return 'link';
        if (tag === 'button') return 'button';
        if (tag === 'select') return 'combobox';
        if (tag === 'textarea') return 'textbox';
        if (tag === 'input') {
          const type = (el.getAttribute('type') || 'text').toLowerCase();
          if (type === 'submit' || type === 'button' || type === 'reset') return 'button';
          if (type === 'checkbox') return 'checkbox';
          if (type === 'radio') return 'radio';
          return 'textbox';
        }
        return '';
      };
      const getName = (el) => {
        const parts = [
          el.getAttribute('aria-label'),
          el.innerText,
          el.value,
          el.getAttribute('title'),
          el.getAttribute('placeholder'),
          el.getAttribute('alt')
        ].filter(Boolean);
        return parts.join(' ').replace(/\\s+/g, ' ').trim().toLowerCase();
      };

      let target = null;

      if (criteria.role || criteria.name) {
        const candidates = Array.from(document.querySelectorAll('a, button, input, select, textarea, [role], [tabindex]'));
        // Exact match first
        target = candidates.find((el) => {
          if (!isVisible(el)) return false;
          const r = inferRole(el);
          const n = getName(el);
          const roleOk = !criteria.role || r === criteria.role;
          const nameOk = !criteria.name || n === criteria.name;
          return roleOk && nameOk;
        });
        // Substring match second
        if (!target) {
          target = candidates.find((el) => {
            if (!isVisible(el)) return false;
            const r = inferRole(el);
            const n = getName(el);
            const roleOk = !criteria.role || r === criteria.role;
            const nameOk = !criteria.name || n.includes(criteria.name);
            return roleOk && nameOk;
          });
        }
      }

      if (!target && criteria.text) {
        const candidates = Array.from(document.querySelectorAll('button, a, input[type="submit"], input[type="button"], [role="button"], [role="link"], label, span, div'));
        target = candidates.find((el) => {
          if (!isVisible(el)) return false;
          const t = (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\\s+/g, ' ').trim().toLowerCase();
          return t === criteria.text;
        }) || candidates.find((el) => {
          if (!isVisible(el)) return false;
          const t = (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\\s+/g, ' ').trim().toLowerCase();
          return t.includes(criteria.text);
        });
      }

      if (!target && criteria.selector) {
        const found = document.querySelector(criteria.selector);
        if (found && isVisible(found)) {
          target = found;
        }
      }

      if (!target) return null;
      target.scrollIntoView({ block: 'center', inline: 'center' });
      const rect = target.getBoundingClientRect();
      return {
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        width: rect.width,
        height: rect.height,
        selector: makeSelector(target),
        text: (target.innerText || target.value || target.getAttribute('aria-label') || '').trim().slice(0, 200),
        tag: target.tagName.toLowerCase(),
        disabled: Boolean(target.disabled || target.getAttribute('aria-disabled') === 'true')
      };
    })()`)) as ResolvedTargetBox | null;

    return box;
  }

  private async dispatchCdpClick(
    wc: WebContents,
    x: number,
    y: number,
  ): Promise<void> {
    this.ensureDebuggerAttached(wc);
    await wc.debugger.sendCommand('Input.dispatchMouseEvent', {
      type: 'mouseMoved',
      x,
      y,
    });
    await wc.debugger.sendCommand('Input.dispatchMouseEvent', {
      type: 'mousePressed',
      x,
      y,
      button: 'left',
      clickCount: 1,
    });
    await wc.debugger.sendCommand('Input.dispatchMouseEvent', {
      type: 'mouseReleased',
      x,
      y,
      button: 'left',
      clickCount: 1,
    });
  }

  async click(
    view: WebContentsView,
    req: PageClickRequest & { tabId: string },
  ): Promise<PageClickResponse> {
    const wc = view.webContents;
    if (wc.isDestroyed()) {
      throw new PageControllerError(
        ErrorCodes.TAB_NOT_FOUND,
        'Target tab has been closed.',
      );
    }

    if (!req.role && !req.name && !req.text && !req.selector) {
      throw new PageControllerError(
        ErrorCodes.INVALID_REQUEST,
        'click requires at least one of { role, name, text, selector }.',
      );
    }

    const timeoutMs = req.timeoutMs ?? 5000;
    const deadline = Date.now() + timeoutMs;
    let target: ResolvedTargetBox | null = null;

    while (Date.now() <= deadline) {
      target = await this.findClickTarget(wc, req);
      if (target) break;
      await sleep(100);
    }

    if (!target) {
      throw new PageControllerError(
        ErrorCodes.ELEMENT_NOT_FOUND,
        `Could not find clickable element matching ${JSON.stringify({
          role: req.role,
          name: req.name,
          text: req.text,
          selector: req.selector,
        })}`,
      );
    }

    if (target.disabled) {
      throw new PageControllerError(
        ErrorCodes.ACTION_NOT_ALLOWED,
        `Target element "${target.text || target.selector}" is disabled.`,
      );
    }

    const x = Math.round(target.x);
    const y = Math.round(target.y);
    wc.focus();
    await this.dispatchCdpClick(wc, x, y);
    await sleep(60);

    return {
      tabId: req.tabId,
      clicked: {
        selector: target.selector,
        text: target.text,
        tag: target.tag,
      },
      url: wc.getURL(),
    };
  }

  private async findTypeTarget(
    wc: WebContents,
    req: PageTypeRequest,
  ): Promise<ResolvedTargetBox | null> {
    if (req.label) {
      const axNodes = await this.getAxTree(wc);
      const targetLabel = req.label.trim().toLowerCase();
      for (const node of axNodes) {
        if (node.ignored || typeof node.backendDOMNodeId !== 'number') continue;
        const role = String(node.role?.value || '').toLowerCase();
        const name = String(node.name?.value || '').trim().toLowerCase();
        if (
          (role === 'textbox' || role === 'searchbox' || role === 'combobox') &&
          (name === targetLabel || name.includes(targetLabel))
        ) {
          const box = await this.resolveBoxFromBackendNodeId(
            wc,
            node.backendDOMNodeId,
          );
          if (box) return box;
        }
      }
    }

    const payload = JSON.stringify({
      label: req.label?.trim().toLowerCase() || null,
      selector: req.selector?.trim() || null,
    });

    const box = (await wc.executeJavaScript(`(() => {
      const criteria = ${payload};
      const isVisible = (el) => {
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      };
      const makeSelector = (el) => {
        if (el.id) return '#' + CSS.escape(el.id);
        const nameAttr = el.getAttribute('name');
        if (nameAttr) return el.tagName.toLowerCase() + '[name="' + nameAttr.replace(/"/g, '\\\\"') + '"]';
        const parts = [];
        let cur = el;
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
      const getLabelText = (el) => {
        const aria = el.getAttribute('aria-label');
        if (aria && aria.trim()) return aria.trim().toLowerCase();
        if (el.id) {
          const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
          if (lbl && lbl.innerText.trim()) return lbl.innerText.trim().toLowerCase();
        }
        const parentLbl = el.closest('label');
        if (parentLbl && parentLbl.innerText.trim()) return parentLbl.innerText.trim().toLowerCase();
        const placeholder = el.getAttribute('placeholder');
        if (placeholder && placeholder.trim()) return placeholder.trim().toLowerCase();
        const nameAttr = el.getAttribute('name');
        if (nameAttr && nameAttr.trim()) return nameAttr.trim().toLowerCase();
        return '';
      };

      let target = null;
      if (criteria.label) {
        const inputs = Array.from(document.querySelectorAll('input, textarea, [contenteditable="true"], [role="textbox"], [role="searchbox"]'));
        target =
          inputs.find((el) => isVisible(el) && getLabelText(el) === criteria.label) ||
          inputs.find((el) => isVisible(el) && getLabelText(el).includes(criteria.label));
      }
      if (!target && criteria.selector) {
        const found = document.querySelector(criteria.selector);
        if (found && isVisible(found)) target = found;
      }
      if (!target) return null;
      target.scrollIntoView({ block: 'center', inline: 'center' });
      const rect = target.getBoundingClientRect();
      return {
        x: rect.left + rect.width / 2,
        y: rect.top + rect.height / 2,
        width: rect.width,
        height: rect.height,
        selector: makeSelector(target),
        text: getLabelText(target),
        tag: target.tagName.toLowerCase(),
        disabled: Boolean(target.disabled || target.getAttribute('aria-disabled') === 'true')
      };
    })()`)) as ResolvedTargetBox | null;

    return box;
  }

  async type(
    view: WebContentsView,
    req: PageTypeRequest & { tabId: string },
  ): Promise<PageTypeResponse> {
    const wc = view.webContents;
    if (wc.isDestroyed()) {
      throw new PageControllerError(
        ErrorCodes.TAB_NOT_FOUND,
        'Target tab has been closed.',
      );
    }

    if (!req.label && !req.selector) {
      throw new PageControllerError(
        ErrorCodes.INVALID_REQUEST,
        'type requires either { label } or { selector }.',
      );
    }

    const timeoutMs = req.timeoutMs ?? 5000;
    const deadline = Date.now() + timeoutMs;
    let target: ResolvedTargetBox | null = null;

    while (Date.now() <= deadline) {
      target = await this.findTypeTarget(wc, req);
      if (target) break;
      await sleep(100);
    }

    if (!target) {
      throw new PageControllerError(
        ErrorCodes.ELEMENT_NOT_FOUND,
        `Could not find input element matching ${JSON.stringify({
          label: req.label,
          selector: req.selector,
        })}`,
      );
    }

    if (target.disabled) {
      throw new PageControllerError(
        ErrorCodes.ACTION_NOT_ALLOWED,
        `Target input "${target.selector}" is disabled.`,
      );
    }

    const x = Math.round(target.x);
    const y = Math.round(target.y);
    wc.focus();
    await this.dispatchCdpClick(wc, x, y);
    await sleep(30);

    const selJson = JSON.stringify(target.selector);
    const shouldClear = req.clear ?? true;
    await wc.executeJavaScript(`(() => {
      const el = document.querySelector(${selJson});
      if (!el) return;
      el.focus();
      if (${shouldClear ? 'true' : 'false'}) {
        if ('value' in el) {
          el.value = '';
          el.dispatchEvent(new Event('input', { bubbles: true }));
        } else if (el.isContentEditable) {
          el.textContent = '';
        }
      }
    })()`);

    if (req.text.length > 0) {
      await wc.insertText(req.text);
    }

    let submitted = false;
    if (req.submit) {
      this.ensureDebuggerAttached(wc);
      await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
        type: 'keyDown',
        key: 'Enter',
        code: 'Enter',
        windowsVirtualKeyCode: 13,
        nativeVirtualKeyCode: 13,
        text: '\r',
      });
      await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
        type: 'char',
        key: 'Enter',
        code: 'Enter',
        windowsVirtualKeyCode: 13,
        nativeVirtualKeyCode: 13,
        text: '\r',
      });
      await wc.debugger.sendCommand('Input.dispatchKeyEvent', {
        type: 'keyUp',
        key: 'Enter',
        code: 'Enter',
        windowsVirtualKeyCode: 13,
        nativeVirtualKeyCode: 13,
      });
      submitted = true;
      await sleep(80);
    }

    return {
      tabId: req.tabId,
      typed: {
        selector: target.selector,
        length: req.text.length,
        submitted,
      },
    };
  }

  async waitFor(
    view: WebContentsView,
    req: PageWaitRequest & { tabId: string },
  ): Promise<PageWaitResponse> {
    const wc = view.webContents;
    if (wc.isDestroyed()) {
      throw new PageControllerError(
        ErrorCodes.TAB_NOT_FOUND,
        'Target tab has been closed.',
      );
    }

    const timeoutMs = req.timeoutMs ?? 10_000;
    const deadline = Date.now() + timeoutMs;

    const payload = JSON.stringify({
      selector: req.selector || null,
      text: req.text || null,
    });

    while (Date.now() <= deadline) {
      const currentUrl = wc.getURL();
      const urlOk = req.urlIncludes
        ? currentUrl.includes(req.urlIncludes)
        : true;

      let domOk = true;
      if (req.selector || req.text) {
        domOk = Boolean(
          await wc
            .executeJavaScript(`(() => {
              const criteria = ${payload};
              if (criteria.selector && !document.querySelector(criteria.selector)) {
                return false;
              }
              if (criteria.text) {
                const bodyText = document.body ? (document.body.innerText || '') : '';
                if (!bodyText.includes(criteria.text)) return false;
              }
              return true;
            })()`)
            .catch(() => false),
        );
      } else {
        domOk = !wc.isLoading();
      }

      if (urlOk && domOk) {
        return {
          tabId: req.tabId,
          matched: true,
          url: currentUrl,
        };
      }
      await sleep(100);
    }

    throw new PageControllerError(
      ErrorCodes.TIMEOUT,
      `Timed out after ${timeoutMs}ms waiting for condition.`,
      {
        selector: req.selector,
        text: req.text,
        urlIncludes: req.urlIncludes,
        currentUrl: wc.getURL(),
      },
    );
  }

  async screenshot(
    view: WebContentsView,
    req: Pick<PageScreenshotRequest, 'fullPage'> & { tabId: string },
  ): Promise<PageScreenshotResponse> {
    const wc = view.webContents;
    if (wc.isDestroyed()) {
      throw new PageControllerError(
        ErrorCodes.TAB_NOT_FOUND,
        'Target tab has been closed.',
      );
    }

    if (req.fullPage) {
      try {
        this.ensureDebuggerAttached(wc);
        const metrics = (await wc.debugger.sendCommand(
          'Page.getLayoutMetrics',
        )) as { contentSize?: { width: number; height: number } };
        const shot = (await wc.debugger.sendCommand('Page.captureScreenshot', {
          format: 'png',
          captureBeyondViewport: true,
        })) as { data: string };
        return {
          tabId: req.tabId,
          mimeType: 'image/png',
          base64: shot.data,
          width: Math.round(metrics?.contentSize?.width ?? 1280),
          height: Math.round(metrics?.contentSize?.height ?? 800),
        };
      } catch {
        // Fallback to capturePage below
      }
    }

    const image = await wc.capturePage();
    const size = image.getSize();
    return {
      tabId: req.tabId,
      mimeType: 'image/png',
      base64: image.toPNG().toString('base64'),
      width: size.width,
      height: size.height,
    };
  }
}
