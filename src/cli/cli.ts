import fs from 'node:fs/promises';
import path from 'node:path';
import { ControlClient } from '../shared/controlClient';
import type { VpnProtocol, VpnScope } from '../shared/types';
import { ErrorCodes } from '../shared/types';
import type { ActionCategory, ApprovalStatus, ControlResponse } from '../shared/types';

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean>;
}

const BOOLEAN_FLAGS = new Set([
  'json',
  'headless',
  'headed',
  'attach',
  'submit',
  'secret',
  'full-page',
  'include-html',
  'clear',
  'activate',
  'admin',
  'no-admin',
  'enabled',
  'on',
  'off',
  'killswitch',
  'dns-leak-protection',
  'help',
  'h',
]);

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('-')) {
      positionals.push(arg);
      continue;
    }

    if (arg === '-h') {
      flags.help = true;
      continue;
    }

    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const rawVal = arg.slice(eqIdx + 1);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = rawVal === '' || rawVal === 'true' || rawVal === '1';
        } else {
          flags[key] = rawVal;
        }
        continue;
      }

      const key = arg.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }

      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = '';
      }
    }
  }

  return { positionals, flags };
}

function getStringFlag(
  flags: Record<string, string | boolean>,
  key: string,
): string | undefined {
  const val = flags[key];
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  return undefined;
}

function getNumberFlag(
  flags: Record<string, string | boolean>,
  key: string,
): number | undefined {
  const raw = getStringFlag(flags, key);
  if (raw === undefined) {
    return undefined;
  }
  const n = Number(raw);
  return Number.isFinite(n) ? n : undefined;
}

function getBoolFlag(
  flags: Record<string, string | boolean>,
  key: string,
): boolean | undefined {
  const val = flags[key];
  if (typeof val === 'boolean') {
    return val;
  }
  if (typeof val === 'string') {
    if (val === 'true' || val === '1' || val === 'on') return true;
    if (val === 'false' || val === '0' || val === 'off') return false;
  }
  return undefined;
}

function invalidRequest(message: string): ControlResponse<never> {
  return {
    ok: false,
    error: {
      code: ErrorCodes.INVALID_REQUEST,
      message,
    },
  };
}

function parseCommaList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

const VALID_ACTIONS = new Set<ActionCategory>([
  'low_risk',
  'send_message',
  'submit_payment',
  'delete_account_data',
]);

function parseActions(raw: string | undefined): {
  actions: ActionCategory[];
  invalid: string[];
} {
  const items = parseCommaList(raw);
  const actions: ActionCategory[] = [];
  const invalid: string[] = [];
  for (const item of items) {
    if (VALID_ACTIONS.has(item as ActionCategory)) {
      actions.push(item as ActionCategory);
    } else {
      invalid.push(item);
    }
  }
  return { actions, invalid };
}

async function runCommand(parsed: ParsedArgs): Promise<ControlResponse<unknown>> {
  const { positionals, flags } = parsed;
  const cmd = positionals[0];
  const sub = positionals[1];

  if (!cmd || flags.help) {
    return {
      ok: true,
      data: {
        usage: [
          'profiles list | create --name <name>',
          'session open --profile <id|name> [--headless|--headed] [--attach] [--url <url>]',
          'session switch-profile --profile <id|name>',
          'session status [--profile <id|name>]',
          'tabs list --profile <id|name>',
          'tabs open --profile <id|name> [--url <url>]',
          'tabs close --profile <id|name> --tab <tabId>',
          'tabs focus --profile <id|name> --tab <tabId>',
          'navigate --profile <id|name> [--tab <tabId>] --url <url>',
          'page read --profile <id|name> [--tab <tabId>]',
          'click --profile <id|name> [--tab <tabId>] [--role <r> --name <n> | --text <t> | --selector <s>] [--approval-id <id>]',
          'type --profile <id|name> [--tab <tabId>] [--label <l> | --selector <s>] --text <t> [--submit] [--secret] [--approval-id <id>]',
          'wait --profile <id|name> [--tab <tabId>] [--text <t> | --selector <s> | --url-includes <u>] [--timeout <ms>]',
          'screenshot --profile <id|name> [--tab <tabId>] [--out <filePath>]',
          'agent create --name <n> --profiles <comma-ids> --actions <comma-actions>',
          'agent list | revoke --id <agentId>',
          'approvals list | approve --id <approvalId> | deny --id <approvalId>',
          'logs list [--profile <id>] [--agent <id>] [--limit <n>]',
          'vpn status | on | off | killswitch <on|off>',
          'datasaver status | on | off | reset',
          'adblock status | on | off | allow-site --host <host>',
        ],
      },
    };
  }

  const explicitToken = getStringFlag(flags, 'token');
  const envToken = process.env.AIBROWSER_TOKEN?.trim();
  const hasExplicitToken = Boolean(explicitToken || envToken);
  const noAdmin = Boolean(flags['no-admin']);

  const client = new ControlClient({
    port: getNumberFlag(flags, 'port'),
    dataDir: getStringFlag(flags, 'data-dir'),
    token: explicitToken,
    // IMPORTANT: Never fall back to adminToken when --token or AIBROWSER_TOKEN is provided.
    allowAdminToken: !hasExplicitToken && !noAdmin,
  });

  const profile = getStringFlag(flags, 'profile');
  const tabId = getStringFlag(flags, 'tab');

  if (cmd === 'profiles') {
    if (sub === 'list') {
      return client.listProfiles();
    }
    if (sub === 'create') {
      const name = getStringFlag(flags, 'name');
      if (!name) {
        return invalidRequest('profiles create requires --name <name>.');
      }
      return client.createProfile({ name });
    }
    return invalidRequest(`Unknown profiles subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'session') {
    if (sub === 'open') {
      if (!profile) {
        return {
          ok: false,
          error: {
            code: ErrorCodes.PROFILE_REQUIRED,
            message: 'session open requires --profile <id|name>.',
          },
        };
      }
      const headless = flags.headless
        ? true
        : flags.headed
          ? false
          : undefined;
      return client.openSession({
        profile,
        headless,
        attach: Boolean(flags.attach),
        url: getStringFlag(flags, 'url'),
      });
    }
    if (sub === 'switch-profile') {
      if (!profile) {
        return {
          ok: false,
          error: {
            code: ErrorCodes.PROFILE_REQUIRED,
            message: 'session switch-profile requires --profile <id|name>.',
          },
        };
      }
      return client.selectProfile({ profileId: profile });
    }
    if (sub === 'status') {
      return client.getSession(profile);
    }
    return invalidRequest(`Unknown session subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'tabs') {
    if (sub === 'list') {
      return client.listTabs(profile ?? '');
    }
    if (sub === 'open') {
      return client.openTab({
        profileId: profile ?? '',
        url: getStringFlag(flags, 'url'),
        activate: getBoolFlag(flags, 'activate') ?? true,
      });
    }
    if (sub === 'close') {
      if (!tabId) {
        return invalidRequest('tabs close requires --tab <tabId>.');
      }
      return client.closeTab(tabId, profile);
    }
    if (sub === 'focus') {
      if (!tabId) {
        return invalidRequest('tabs focus requires --tab <tabId>.');
      }
      return client.activateTab(tabId, profile);
    }
    return invalidRequest(`Unknown tabs subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'navigate') {
    const url = getStringFlag(flags, 'url');
    if (!url) {
      return invalidRequest('navigate requires --url <url>.');
    }
    return client.navigate({
      profileId: profile ?? '',
      tabId,
      url,
    });
  }

  if (cmd === 'page') {
    if (sub === 'read') {
      return client.readPage({
        profileId: profile ?? '',
        tabId,
        includeHtml: Boolean(flags['include-html']),
      });
    }
    return invalidRequest(`Unknown page subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'click') {
    const role = getStringFlag(flags, 'role');
    const name = getStringFlag(flags, 'name');
    const text = getStringFlag(flags, 'text');
    const selector = getStringFlag(flags, 'selector');
    if (!role && !name && !text && !selector) {
      return invalidRequest(
        'click requires target flags (--role + --name, --text, or --selector).',
      );
    }
    return client.click({
      profileId: profile ?? '',
      tabId,
      role,
      name,
      text,
      selector,
      approvalId: getStringFlag(flags, 'approval-id'),
      timeoutMs: getNumberFlag(flags, 'timeout'),
    });
  }

  if (cmd === 'type') {
    const text = flags.text !== undefined ? String(flags.text) : undefined;
    if (text === undefined) {
      return invalidRequest('type requires --text <text>.');
    }
    const label = getStringFlag(flags, 'label');
    const selector = getStringFlag(flags, 'selector');
    if (!label && !selector) {
      return invalidRequest('type requires --label <label> or --selector <selector>.');
    }
    return client.type({
      profileId: profile ?? '',
      tabId,
      label,
      selector,
      text,
      clear: getBoolFlag(flags, 'clear'),
      submit: Boolean(flags.submit),
      isSecret: Boolean(flags.secret),
      approvalId: getStringFlag(flags, 'approval-id'),
      timeoutMs: getNumberFlag(flags, 'timeout'),
    });
  }

  if (cmd === 'wait') {
    const text = getStringFlag(flags, 'text');
    const selector = getStringFlag(flags, 'selector');
    const urlIncludes = getStringFlag(flags, 'url-includes');
    if (!text && !selector && !urlIncludes) {
      return invalidRequest(
        'wait requires at least one of --text, --selector, or --url-includes.',
      );
    }
    return client.waitFor({
      profileId: profile ?? '',
      tabId,
      text,
      selector,
      urlIncludes,
      timeoutMs: getNumberFlag(flags, 'timeout'),
    });
  }

  if (cmd === 'screenshot') {
    const outPath = getStringFlag(flags, 'out');
    const res = await client.screenshot({
      profileId: profile ?? '',
      tabId,
      fullPage: Boolean(flags['full-page']),
    });
    if (!res.ok) {
      return res;
    }
    if (outPath) {
      const resolved = path.resolve(outPath);
      await fs.mkdir(path.dirname(resolved), { recursive: true });
      const buf = Buffer.from(res.data.base64, 'base64');
      await fs.writeFile(resolved, buf);
      return {
        ok: true,
        data: {
          tabId: res.data.tabId,
          mimeType: res.data.mimeType,
          width: res.data.width,
          height: res.data.height,
          bytes: buf.length,
          savedPath: resolved,
        },
      };
    }
    return res;
  }

  if (cmd === 'agent') {
    if (sub === 'create') {
      const name = getStringFlag(flags, 'name');
      const allowedProfileIds = parseCommaList(getStringFlag(flags, 'profiles'));
      const { actions: allowedActions, invalid } = parseActions(
        getStringFlag(flags, 'actions'),
      );
      if (!name) {
        return invalidRequest('agent create requires --name <name>.');
      }
      if (allowedProfileIds.length === 0) {
        return invalidRequest('agent create requires --profiles <comma-ids>.');
      }
      if (allowedActions.length === 0 || invalid.length > 0) {
        return invalidRequest(
          invalid.length > 0
            ? `Unknown action categories: ${invalid.join(', ')}`
            : 'agent create requires --actions <comma-actions>.',
        );
      }
      const reqApprovalRaw = getStringFlag(flags, 'requires-approval');
      const requiresApprovalParsed = reqApprovalRaw
        ? parseActions(reqApprovalRaw)
        : undefined;
      if (requiresApprovalParsed && requiresApprovalParsed.invalid.length > 0) {
        return invalidRequest(
          `Unknown requires-approval categories: ${requiresApprovalParsed.invalid.join(', ')}`,
        );
      }
      return client.createAgent({
        name,
        allowedProfileIds,
        allowedActions,
        requiresApprovalFor: requiresApprovalParsed?.actions,
      });
    }
    if (sub === 'list') {
      return client.listAgents();
    }
    if (sub === 'revoke') {
      const id = getStringFlag(flags, 'id');
      if (!id) {
        return invalidRequest('agent revoke requires --id <agentId>.');
      }
      return client.revokeAgent(id);
    }
    return invalidRequest(`Unknown agent subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'approvals') {
    if (sub === 'list') {
      const status = getStringFlag(flags, 'status') as ApprovalStatus | undefined;
      return client.listApprovals(status);
    }
    if (sub === 'approve' || sub === 'deny') {
      const id = getStringFlag(flags, 'id');
      if (!id) {
        return invalidRequest(`approvals ${sub} requires --id <approvalId>.`);
      }
      return client.resolveApproval(id, {
        decision: sub === 'approve' ? 'approved' : 'denied',
        reason: getStringFlag(flags, 'reason'),
      });
    }
    return invalidRequest(`Unknown approvals subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'logs') {
    if (sub === 'list') {
      return client.queryLogs({
        profileId: profile,
        agentId: getStringFlag(flags, 'agent'),
        limit: getNumberFlag(flags, 'limit'),
      });
    }
    return invalidRequest(`Unknown logs subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'vpn') {
    if (sub === 'status') {
      return client.vpnStatus();
    }
    if (sub === 'on') {
      return client.vpnConnect();
    }
    if (sub === 'off') {
      return client.vpnDisconnect();
    }
    if (sub === 'killswitch') {
      const arg = positionals[2]?.toLowerCase();
      let enabled: boolean | undefined;
      if (arg === 'on' || arg === 'true' || arg === '1' || flags.on) {
        enabled = true;
      } else if (arg === 'off' || arg === 'false' || arg === '0' || flags.off) {
        enabled = false;
      } else if (flags.enabled !== undefined) {
        enabled = getBoolFlag(flags, 'enabled');
      }
      if (enabled === undefined) {
        return invalidRequest('vpn killswitch requires on|off (or --on / --off).');
      }
      return client.vpnKillswitch({ enabled });
    }
    if (sub === 'configure') {
      const host = getStringFlag(flags, 'host') ?? '127.0.0.1';
      const port = getNumberFlag(flags, 'port') ?? 10800;
      const protocol = (getStringFlag(flags, 'protocol') ?? 'socks5') as VpnProtocol;
      const scope = (getStringFlag(flags, 'scope') ?? 'browser') as VpnScope;
      return client.vpnConfigure({
        enabled: getBoolFlag(flags, 'enabled') ?? true,
        scope,
        protocol,
        host,
        port,
        username: getStringFlag(flags, 'username'),
        password: getStringFlag(flags, 'password'),
        killSwitch: getBoolFlag(flags, 'killswitch') ?? false,
        dnsLeakProtection: getBoolFlag(flags, 'dns-leak-protection') ?? true,
        webrtcPolicy: 'disable_non_proxied_udp',
      });
    }
    return invalidRequest(`Unknown vpn subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'datasaver') {
    if (sub === 'status') {
      return client.dataSaverStatus(profile);
    }
    if (sub === 'on') {
      return client.dataSaverConfigure({ enabled: true, profileId: profile });
    }
    if (sub === 'off') {
      return client.dataSaverConfigure({ enabled: false, profileId: profile });
    }
    if (sub === 'reset') {
      return client.dataSaverReset(profile);
    }
    return invalidRequest(`Unknown datasaver subcommand "${sub ?? ''}".`);
  }

  if (cmd === 'adblock') {
    if (sub === 'status') {
      return client.adblockStatus(profile);
    }
    if (sub === 'on') {
      return client.adblockConfigure({ enabled: true, profileId: profile });
    }
    if (sub === 'off') {
      return client.adblockConfigure({ enabled: false, profileId: profile });
    }
    if (sub === 'allow-site') {
      const host = getStringFlag(flags, 'host');
      if (!host) {
        return invalidRequest('adblock allow-site requires --host <host>.');
      }
      return client.adblockConfigure({ allowlistHost: host, profileId: profile });
    }
    if (sub === 'remove-allow-site') {
      const host = getStringFlag(flags, 'host');
      if (!host) {
        return invalidRequest('adblock remove-allow-site requires --host <host>.');
      }
      return client.adblockConfigure({
        removeAllowlistHost: host,
        profileId: profile,
      });
    }
    return invalidRequest(`Unknown adblock subcommand "${sub ?? ''}".`);
  }

  return invalidRequest(`Unknown command "${cmd}". Run with --help for usage.`);
}

async function main(): Promise<void> {
  let result: ControlResponse<unknown>;
  try {
    const parsed = parseArgs(process.argv.slice(2));
    result = await runCommand(parsed);
  } catch (err) {
    result = {
      ok: false,
      error: {
        code: ErrorCodes.INTERNAL_ERROR,
        message: err instanceof Error ? err.message : String(err),
      },
    };
  }

  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.ok ? 0 : 1;
}

void main();
