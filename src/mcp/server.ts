import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { ControlClient } from '../shared/controlClient';
import { ErrorCodes } from '../shared/types';
import type { ControlResponse } from '../shared/types';

// CRITICAL: NEVER write to stdout in this file (console.log is forbidden).
// Stdout is reserved strictly for MCP JSON-RPC frames over StdioServerTransport.

function createClientFromEnv(): ControlClient {
  const rawPort = process.env.AIBROWSER_PORT?.trim();
  const port = rawPort ? Number(rawPort) : undefined;
  return new ControlClient({
    port: port && Number.isInteger(port) && port > 0 ? port : undefined,
    dataDir: process.env.AIBROWSER_DATA_DIR?.trim() || undefined,
    token: process.env.AIBROWSER_TOKEN?.trim() || undefined,
    // MCP server uses AIBROWSER_TOKEN only and must NEVER fall back to adminToken.
    allowAdminToken: false,
  });
}

function toToolResult<T>(res: ControlResponse<T>) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(res) }],
    isError: !res.ok,
  };
}

function profileRequiredError(): ControlResponse<never> {
  return {
    ok: false,
    error: {
      code: ErrorCodes.PROFILE_REQUIRED,
      message:
        'Explicit profile ID or name is required. Call list_profiles first to discover available profiles.',
    },
  };
}

type ToolContent =
  | { type: 'text'; text: string }
  | { type: 'image'; data: string; mimeType: string };

type ToolResult = {
  content: ToolContent[];
  isError: boolean;
};

function registerZodTool<T extends z.ZodRawShape>(
  server: McpServer,
  name: string,
  description: string,
  shape: T,
  handler: (args: z.infer<z.ZodObject<T>>) => Promise<ToolResult>,
): void {
  // Keep TypeScript argument inference strictly on Zod v3 to avoid TS OOM from
  // @modelcontextprotocol/sdk's dual zod3/zod4 conditional types, while still
  // passing the real Zod schema shape to McpServer.registerTool at runtime.
  const register = server.registerTool.bind(server) as unknown as (
    toolName: string,
    config: { description: string; inputSchema: T },
    cb: (args: z.infer<z.ZodObject<T>>) => Promise<ToolResult>,
  ) => unknown;
  register(name, { description, inputSchema: shape }, handler);
}

export function createMcpServer(client = createClientFromEnv()): McpServer {
  const server = new McpServer({
    name: 'ai-chromium-browser',
    version: '0.1.0',
  });

  registerZodTool(
    server,
    'list_profiles',
    'List isolated browser profiles (each has its own cookies, localStorage, and session partition).',
    {},
    async () => {
      const res = await client.listProfiles();
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'open_session',
    'Open or attach to a browser session for an explicit profile (requires profile ID or name). Supports headless launch or attaching to a running browser.',
    {
      profile: z
        .string()
        .optional()
        .describe('Profile ID or name (REQUIRED). Call list_profiles first if unknown.'),
      headless: z
        .boolean()
        .optional()
        .describe('Launch browser headlessly if no control server is running.'),
      attach: z
        .boolean()
        .optional()
        .describe('Attach strictly to an already-running browser session.'),
      url: z
        .string()
        .optional()
        .describe('Optional URL to open immediately in a new tab.'),
    },
    async ({ profile, headless, attach, url }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.openSession({
        profile: profile.trim(),
        headless,
        attach,
        url,
      });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'switch_profile',
    'Switch the active isolated browser profile by ID or name.',
    {
      profile: z.string().describe('Target profile ID or name (REQUIRED).'),
    },
    async ({ profile }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.selectProfile({ profileId: profile.trim() });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'session_status',
    'Get current browser session status including active profile, tabs, VPN, Data Saver, AdBlock, and pending approvals.',
    {
      profile: z
        .string()
        .optional()
        .describe('Optional profile ID or name to inspect.'),
    },
    async ({ profile }) => {
      const res = await client.getSession(profile?.trim() || undefined);
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'list_tabs',
    'List open tabs for the specified browser profile.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
    },
    async ({ profile }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.listTabs(profile.trim());
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'open_tab',
    'Open a new tab in the specified browser profile.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      url: z.string().optional().describe('Optional initial URL to load.'),
      activate: z
        .boolean()
        .optional()
        .describe('Whether to focus the new tab immediately (defaults to true).'),
    },
    async ({ profile, url, activate }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.openTab({
        profileId: profile.trim(),
        url,
        activate,
      });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'close_tab',
    'Close a tab in the specified browser profile.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z.string().describe('ID of the tab to close.'),
    },
    async ({ profile, tabId }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.closeTab(tabId, profile.trim());
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'focus_tab',
    'Focus/activate an existing tab in the specified browser profile.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z.string().describe('ID of the tab to activate.'),
    },
    async ({ profile, tabId }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.activateTab(tabId, profile.trim());
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'navigate',
    'Navigate a tab in the specified browser profile to a URL.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z
        .string()
        .optional()
        .describe('Optional tab ID (defaults to active tab in profile).'),
      url: z.string().describe('Destination URL.'),
    },
    async ({ profile, tabId, url }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.navigate({
        profileId: profile.trim(),
        tabId,
        url,
      });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'read_page',
    'Read accessibility summary, untrusted page text, and interactive elements from a tab.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z.string().optional().describe('Optional tab ID.'),
      includeHtml: z.boolean().optional().describe('Include raw HTML snapshot.'),
      maxChars: z
        .number()
        .int()
        .positive()
        .optional()
        .describe('Maximum text characters to return.'),
    },
    async ({ profile, tabId, includeHtml, maxChars }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.readPage({
        profileId: profile.trim(),
        tabId,
        includeHtml,
        maxChars,
      });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'click',
    'Click an interactive element. Prefer accessibility role + name; supports text or CSS selector fallbacks and optional one-time approvalId.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z.string().optional().describe('Optional tab ID.'),
      role: z.string().optional().describe('Preferred ARIA role (e.g., button, link).'),
      name: z.string().optional().describe('Preferred accessible name.'),
      text: z.string().optional().describe('Visible text fallback.'),
      selector: z.string().optional().describe('CSS selector fallback.'),
      timeoutMs: z.number().int().positive().optional(),
      approvalId: z
        .string()
        .optional()
        .describe('One-time approval ID for gated high-risk actions.'),
    },
    async ({ profile, tabId, role, name, text, selector, timeoutMs, approvalId }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.click({
        profileId: profile.trim(),
        tabId,
        role,
        name,
        text,
        selector,
        timeoutMs,
        approvalId,
      });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'type',
    'Type text into an input field. Prefer accessible label; supports CSS selector fallback, submit, isSecret (for audit redaction), and approvalId.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z.string().optional().describe('Optional tab ID.'),
      label: z.string().optional().describe('Preferred accessible field label.'),
      selector: z.string().optional().describe('CSS selector fallback.'),
      text: z.string().describe('Text to enter.'),
      clear: z.boolean().optional().describe('Clear existing value before typing.'),
      submit: z.boolean().optional().describe('Submit form / press Enter after typing.'),
      isSecret: z
        .boolean()
        .optional()
        .describe('Mark typed text as secret so audit logs redact it.'),
      timeoutMs: z.number().int().positive().optional(),
      approvalId: z
        .string()
        .optional()
        .describe('One-time approval ID for gated high-risk submits.'),
    },
    async ({
      profile,
      tabId,
      label,
      selector,
      text,
      clear,
      submit,
      isSecret,
      timeoutMs,
      approvalId,
    }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.type({
        profileId: profile.trim(),
        tabId,
        label,
        selector,
        text,
        clear,
        submit,
        isSecret,
        timeoutMs,
        approvalId,
      });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'wait_for',
    'Wait until a selector, visible text, or URL substring appears in the tab.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z.string().optional().describe('Optional tab ID.'),
      text: z.string().optional().describe('Text substring to wait for.'),
      selector: z.string().optional().describe('CSS selector to wait for.'),
      urlIncludes: z.string().optional().describe('URL substring to wait for.'),
      timeoutMs: z.number().int().positive().optional(),
    },
    async ({ profile, tabId, text, selector, urlIncludes, timeoutMs }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.waitFor({
        profileId: profile.trim(),
        tabId,
        text,
        selector,
        urlIncludes,
        timeoutMs,
      });
      return toToolResult(res);
    },
  );

  registerZodTool(
    server,
    'screenshot',
    'Capture a PNG screenshot of a tab. Returns structured JSON metadata and optionally an MCP image content block.',
    {
      profile: z.string().describe('Profile ID or name (REQUIRED).'),
      tabId: z.string().optional().describe('Optional tab ID.'),
      fullPage: z.boolean().optional(),
      includeImageBlock: z
        .boolean()
        .optional()
        .describe('Include MCP image content block alongside JSON metadata (default true).'),
    },
    async ({ profile, tabId, fullPage, includeImageBlock }) => {
      if (!profile || profile.trim().length === 0) {
        return toToolResult(profileRequiredError());
      }
      const res = await client.screenshot({
        profileId: profile.trim(),
        tabId,
        fullPage,
      });
      if (!res.ok) {
        return toToolResult(res);
      }

      const metaResponse: ControlResponse<{
        tabId: string;
        mimeType: 'image/png';
        width: number;
        height: number;
        base64Length: number;
      }> = {
        ok: true,
        data: {
          tabId: res.data.tabId,
          mimeType: res.data.mimeType,
          width: res.data.width,
          height: res.data.height,
          base64Length: res.data.base64.length,
        },
      };

      const content: ToolContent[] = [
        { type: 'text', text: JSON.stringify(metaResponse) },
      ];

      if (includeImageBlock !== false) {
        content.push({
          type: 'image',
          data: res.data.base64,
          mimeType: res.data.mimeType,
        });
      }

      return {
        content,
        isError: false,
      };
    },
  );

  registerZodTool(
    server,
    'list_approvals',
    'List human approval requests for high-risk actions.',
    {
      status: z
        .enum(['pending', 'approved', 'denied', 'expired'])
        .optional()
        .describe('Filter by approval status.'),
    },
    async ({ status }) => {
      const res = await client.listApprovals(status);
      return toToolResult(res);
    },
  );

  return server;
}

async function main(): Promise<void> {
  const server = createMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('ai-chromium-browser MCP server listening on stdio');
}

if (require.main === module) {
  main().catch((err) => {
    console.error('MCP server fatal error:', err);
    process.exit(1);
  });
}
