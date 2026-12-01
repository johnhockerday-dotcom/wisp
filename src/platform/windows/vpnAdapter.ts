import { execFile, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { promisify } from 'node:util';
import type {
  VpnAdapterHandle,
  VpnBackendKind,
  VpnProbeResult,
  VpnTunnelStartOptions,
  WindowsVpnAdapter,
  WireGuardProfileSecret,
} from '../../main/vpn/types';
import type { VpnConfig } from '../../shared/types';

const execFileAsync = promisify(execFile);

const DEFAULT_WIREGUARD_EXE = path.join(
  process.env.ProgramFiles || 'C:\\Program Files',
  'WireGuard',
  'wireguard.exe',
);

function getErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function isElevationError(message: string): boolean {
  const lower = message.toLowerCase();
  return (
    lower.includes('access is denied') ||
    lower.includes('elevation') ||
    lower.includes('administrator') ||
    lower.includes('eacces') ||
    lower.includes('eperm') ||
    lower.includes('requires elevation') ||
    lower.includes('privilege')
  );
}

function formatWireGuardIni(
  wg: WireGuardProfileSecret,
  includeSocks?: {
    bindAddress: string;
    username?: string;
    password?: string | null;
  },
): string {
  const lines: string[] = [
    '[Interface]',
    `PrivateKey = ${wg.privateKey.trim()}`,
  ];

  if (wg.address && wg.address.trim()) {
    lines.push(`Address = ${wg.address.trim()}`);
  } else if (includeSocks) {
    lines.push('Address = 10.0.0.2/32');
  }

  if (wg.dnsServers && wg.dnsServers.length > 0) {
    lines.push(`DNS = ${wg.dnsServers.join(', ')}`);
  } else {
    lines.push('DNS = 1.1.1.1');
  }

  if (wg.mtu && Number.isFinite(wg.mtu) && wg.mtu > 0) {
    lines.push(`MTU = ${Math.round(wg.mtu)}`);
  }

  lines.push('');
  lines.push('[Peer]');
  lines.push(`PublicKey = ${wg.peerPublicKey.trim()}`);
  if (wg.presharedKey && wg.presharedKey.trim()) {
    lines.push(`PreSharedKey = ${wg.presharedKey.trim()}`);
  }
  lines.push(`Endpoint = ${wg.endpoint.trim()}`);
  lines.push(
    `AllowedIPs = ${wg.allowedIps?.trim() || '0.0.0.0/0, ::/0'}`,
  );
  if (
    wg.persistentKeepalive &&
    Number.isFinite(wg.persistentKeepalive) &&
    wg.persistentKeepalive > 0
  ) {
    lines.push(`PersistentKeepalive = ${Math.round(wg.persistentKeepalive)}`);
  }

  if (includeSocks) {
    lines.push('');
    lines.push('[Socks5]');
    lines.push(`BindAddress = ${includeSocks.bindAddress}`);
    if (includeSocks.username && includeSocks.password) {
      lines.push(`Username = ${includeSocks.username}`);
      lines.push(`Password = ${includeSocks.password}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

function validateWireGuardSecret(wg: WireGuardProfileSecret | null | undefined): WireGuardProfileSecret {
  if (!wg) {
    throw new Error(
      'WireGuard profile secret is not configured in DPAPI CredentialStore. Provide privateKey, peerPublicKey, endpoint, and allowedIps.',
    );
  }
  if (!wg.privateKey?.trim()) {
    throw new Error('WireGuard privateKey is required.');
  }
  if (!wg.peerPublicKey?.trim()) {
    throw new Error('WireGuard peerPublicKey is required.');
  }
  if (!wg.endpoint?.trim()) {
    throw new Error('WireGuard endpoint (host:port) is required.');
  }
  return wg;
}

async function allocateEphemeralLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to allocate ephemeral port')));
        return;
      }
      const port = addr.port;
      srv.close((closeErr) => {
        if (closeErr) reject(closeErr);
        else resolve(port);
      });
    });
  });
}

async function resolveWireproxyBinary(explicitPath?: string): Promise<string> {
  const candidates: string[] = [];
  if (explicitPath?.trim()) {
    candidates.push(explicitPath.trim());
  }
  if (process.env.AIBROWSER_WIREPROXY_PATH?.trim()) {
    candidates.push(process.env.AIBROWSER_WIREPROXY_PATH.trim());
  }
  candidates.push(path.resolve(process.cwd(), 'bin', 'wireproxy.exe'));
  candidates.push(path.resolve(process.cwd(), 'wireproxy.exe'));

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  for (const name of ['wireproxy.exe', 'wireproxy']) {
    try {
      const { stdout } = await execFileAsync('where.exe', [name], {
        windowsHide: true,
      });
      const first = stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .find((line) => line.length > 0);
      if (first && fs.existsSync(first)) {
        return first;
      }
    } catch {
      // Not found in PATH
    }
  }

  throw new Error(
    'wireproxy.exe was not found on PATH or at the configured path. Install wireproxy (or configure AIBROWSER_WIREPROXY_PATH) or use a SOCKS5/HTTP tunnel endpoint.',
  );
}

async function queryWindowsServiceState(
  serviceName: string,
): Promise<'RUNNING' | 'STOPPED' | 'START_PENDING' | 'STOP_PENDING' | 'NOT_FOUND' | 'UNKNOWN'> {
  try {
    const { stdout } = await execFileAsync('sc.exe', ['query', serviceName], {
      windowsHide: true,
    });
    if (/STATE\s*:\s*\d+\s+RUNNING/i.test(stdout)) return 'RUNNING';
    if (/STATE\s*:\s*\d+\s+START_PENDING/i.test(stdout)) return 'START_PENDING';
    if (/STATE\s*:\s*\d+\s+STOP_PENDING/i.test(stdout)) return 'STOP_PENDING';
    if (/STATE\s*:\s*\d+\s+STOPPED/i.test(stdout)) return 'STOPPED';
    return 'UNKNOWN';
  } catch (err) {
    const msg = getErrorMessage(err);
    if (msg.includes('1060') || msg.toLowerCase().includes('does not exist')) {
      return 'NOT_FOUND';
    }
    if (isElevationError(msg)) {
      throw new Error(
        `Access denied querying Windows service "${serviceName}". Elevation may be required.`,
      );
    }
    return 'UNKNOWN';
  }
}

function buildSocks5ConnectPacket(
  targetHost: string,
  targetPort: number,
  remoteDns: boolean,
): Buffer {
  const ipKind = net.isIP(targetHost);
  if (ipKind === 4 && (!remoteDns || /^\d+\.\d+\.\d+\.\d+$/.test(targetHost))) {
    const octets = targetHost.split('.').map((n) => Number.parseInt(n, 10) & 0xff);
    const pkt = Buffer.alloc(10);
    pkt[0] = 0x05;
    pkt[1] = 0x01; // CONNECT
    pkt[2] = 0x00;
    pkt[3] = 0x01; // IPv4
    pkt[4] = octets[0];
    pkt[5] = octets[1];
    pkt[6] = octets[2];
    pkt[7] = octets[3];
    pkt.writeUInt16BE(targetPort & 0xffff, 8);
    return pkt;
  }

  if (ipKind === 6) {
    // Use DOMAINNAME if remoteDns and host isn't parsed, or encode IPv6 cleanly
    const hostBuf = Buffer.from(targetHost, 'utf8');
    if (hostBuf.length > 255) {
      throw new Error('Target host exceeds SOCKS5 domain length limit.');
    }
    const pkt = Buffer.alloc(7 + hostBuf.length);
    pkt[0] = 0x05;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = 0x03; // DOMAINNAME
    pkt[4] = hostBuf.length;
    hostBuf.copy(pkt, 5);
    pkt.writeUInt16BE(targetPort & 0xffff, 5 + hostBuf.length);
    return pkt;
  }

  const hostBuf = Buffer.from(targetHost, 'utf8');
  if (hostBuf.length === 0 || hostBuf.length > 255) {
    throw new Error(`Invalid target hostname "${targetHost}" for SOCKS5 CONNECT.`);
  }
  const pkt = Buffer.alloc(7 + hostBuf.length);
  pkt[0] = 0x05;
  pkt[1] = 0x01; // CONNECT
  pkt[2] = 0x00;
  pkt[3] = 0x03; // DOMAINNAME (remote DNS resolution / socks5h)
  pkt[4] = hostBuf.length;
  hostBuf.copy(pkt, 5);
  pkt.writeUInt16BE(targetPort & 0xffff, 5 + hostBuf.length);
  return pkt;
}

class SocketReader {
  private buffer = Buffer.alloc(0);
  private readonly waiters: Array<{
    minBytes: number;
    resolve: () => void;
    reject: (err: Error) => void;
  }> = [];
  private ended = false;
  private failure: Error | null = null;

  private readonly onDataListener: (chunk: Buffer) => void;
  private readonly onErrorListener: (err: Error) => void;
  private readonly onCloseListener: () => void;

  constructor(private readonly socket: net.Socket) {
    this.onDataListener = (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.flush();
    };
    this.onErrorListener = (err: Error) => {
      this.fail(err);
    };
    this.onCloseListener = () => {
      this.ended = true;
      this.flush();
    };
    socket.on('data', this.onDataListener);
    socket.on('error', this.onErrorListener);
    socket.on('close', this.onCloseListener);
  }

  detach(): Buffer {
    this.socket.removeListener('data', this.onDataListener);
    this.socket.removeListener('error', this.onErrorListener);
    this.socket.removeListener('close', this.onCloseListener);
    return this.drainRemaining();
  }

  private fail(err: Error): void {
    if (!this.failure) {
      this.failure = err;
    }
    while (this.waiters.length > 0) {
      const w = this.waiters.shift()!;
      w.reject(this.failure);
    }
  }

  private flush(): void {
    while (this.waiters.length > 0) {
      const head = this.waiters[0];
      if (this.buffer.length >= head.minBytes) {
        this.waiters.shift();
        head.resolve();
      } else if (this.ended) {
        this.waiters.shift();
        head.reject(
          this.failure || new Error('Tunnel socket closed unexpectedly during handshake.'),
        );
      } else {
        break;
      }
    }
  }

  async readExact(count: number): Promise<Buffer> {
    if (this.buffer.length < count) {
      if (this.failure) throw this.failure;
      if (this.ended) {
        throw new Error('Tunnel socket closed before expected bytes were received.');
      }
      await new Promise<void>((resolve, reject) => {
        this.waiters.push({ minBytes: count, resolve, reject });
      });
    }
    const slice = this.buffer.subarray(0, count);
    this.buffer = this.buffer.subarray(count);
    return slice;
  }

  async readUntil(delimiter: Buffer, maxBytes = 16384): Promise<Buffer> {
    while (true) {
      const idx = this.buffer.indexOf(delimiter);
      if (idx !== -1) {
        const out = this.buffer.subarray(0, idx + delimiter.length);
        this.buffer = this.buffer.subarray(idx + delimiter.length);
        return out;
      }
      if (this.buffer.length >= maxBytes) {
        throw new Error('HTTP proxy response header exceeded buffer limit.');
      }
      if (this.failure) throw this.failure;
      if (this.ended) {
        const out = this.buffer;
        this.buffer = Buffer.alloc(0);
        return out;
      }
      await new Promise<void>((resolve, reject) => {
        this.waiters.push({
          minBytes: this.buffer.length + 1,
          resolve,
          reject,
        });
      });
    }
  }

  drainRemaining(): Buffer {
    const out = this.buffer;
    this.buffer = Buffer.alloc(0);
    return out;
  }
}

function tryExtractEgressIp(bodyText: string): string | undefined {
  const trimmed = bodyText.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    const candidate =
      (typeof parsed.ip === 'string' && parsed.ip) ||
      (typeof parsed.egressIp === 'string' && parsed.egressIp) ||
      (typeof parsed.remoteAddress === 'string' && parsed.remoteAddress) ||
      (typeof parsed.origin === 'string' && parsed.origin);
    return candidate || undefined;
  } catch {
    return undefined;
  }
}

async function probeDirectUrl(
  checkUrl: string,
  timeoutMs: number,
): Promise<VpnProbeResult> {
  const startedAt = Date.now();
  const parsed = new URL(checkUrl);
  const client = parsed.protocol === 'https:' ? https : http;
  return new Promise((resolve) => {
    const req = client.request(
      parsed,
      { method: 'GET', timeout: timeoutMs },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on('end', () => {
          const latencyMs = Date.now() - startedAt;
          const status = res.statusCode ?? 0;
          if (status >= 200 && status < 500) {
            const body = Buffer.concat(chunks).toString('utf8');
            resolve({
              ok: true,
              latencyMs,
              egressIp: tryExtractEgressIp(body),
              details: `Direct/OS tunnel probe HTTP ${status}`,
            });
          } else {
            resolve({
              ok: false,
              latencyMs,
              error: `Tunnel probe HTTP ${status}`,
            });
          }
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Tunnel probe timed out after ${timeoutMs}ms`));
    });
    req.on('error', (err) => {
      resolve({
        ok: false,
        latencyMs: Date.now() - startedAt,
        error: getErrorMessage(err),
      });
    });
    req.end();
  });
}

async function probeSocks5Tunnel(
  proxyUrl: URL,
  checkUrl: string | undefined,
  options: {
    username?: string;
    password?: string | null;
    timeoutMs: number;
    remoteDns: boolean;
  },
): Promise<VpnProbeResult> {
  const startedAt = Date.now();
  const proxyHost = proxyUrl.hostname;
  const proxyPort = Number.parseInt(proxyUrl.port || '1080', 10);
  const username = options.username ?? (proxyUrl.username ? decodeURIComponent(proxyUrl.username) : '');
  const password = options.password ?? (proxyUrl.password ? decodeURIComponent(proxyUrl.password) : '');

  if (!proxyHost || !Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535) {
    return {
      ok: false,
      error: `Invalid SOCKS5 proxy endpoint "${proxyUrl.toString()}"`,
    };
  }

  let socket: net.Socket | null = null;
  let timer: NodeJS.Timeout | null = null;

  try {
    socket = await new Promise<net.Socket>((resolve, reject) => {
      const sock = net.createConnection({ host: proxyHost, port: proxyPort });
      timer = setTimeout(() => {
        sock.destroy(new Error(`SOCKS5 probe timed out after ${options.timeoutMs}ms`));
      }, options.timeoutMs);
      sock.once('connect', () => resolve(sock));
      sock.once('error', reject);
    });

    const reader = new SocketReader(socket);
    const hasAuth = Boolean(username && password);
    const greeting = hasAuth
      ? Buffer.from([0x05, 0x02, 0x00, 0x02])
      : Buffer.from([0x05, 0x01, 0x00]);
    socket.write(greeting);

    const methodResp = await reader.readExact(2);
    if (methodResp[0] !== 0x05) {
      return {
        ok: false,
        latencyMs: Date.now() - startedAt,
        error: `Unexpected SOCKS version ${methodResp[0]} from ${proxyHost}:${proxyPort}`,
      };
    }

    const chosenMethod = methodResp[1];
    if (chosenMethod === 0xff) {
      return {
        ok: false,
        latencyMs: Date.now() - startedAt,
        error: 'SOCKS5 proxy rejected authentication methods.',
      };
    }

    if (chosenMethod === 0x02) {
      if (!hasAuth) {
        return {
          ok: false,
          latencyMs: Date.now() - startedAt,
          error: 'SOCKS5 proxy requires username/password authentication.',
        };
      }
      const userBuf = Buffer.from(username, 'utf8');
      const passBuf = Buffer.from(password, 'utf8');
      const authPkt = Buffer.alloc(3 + userBuf.length + passBuf.length);
      authPkt[0] = 0x01;
      authPkt[1] = userBuf.length;
      userBuf.copy(authPkt, 2);
      authPkt[2 + userBuf.length] = passBuf.length;
      passBuf.copy(authPkt, 3 + userBuf.length);
      socket.write(authPkt);

      const authResp = await reader.readExact(2);
      if (authResp[1] !== 0x00) {
        return {
          ok: false,
          latencyMs: Date.now() - startedAt,
          error: 'SOCKS5 username/password authentication failed.',
        };
      }
    } else if (chosenMethod !== 0x00) {
      return {
        ok: false,
        latencyMs: Date.now() - startedAt,
        error: `Unsupported SOCKS5 auth method 0x${chosenMethod.toString(16)}`,
      };
    }

    if (!checkUrl) {
      return {
        ok: true,
        latencyMs: Date.now() - startedAt,
        details: `Verified SOCKS5 handshake at ${proxyHost}:${proxyPort}`,
      };
    }

    const target = new URL(checkUrl);
    const targetPort = target.port
      ? Number.parseInt(target.port, 10)
      : target.protocol === 'https:'
        ? 443
        : 80;
    const connectPkt = buildSocks5ConnectPacket(
      target.hostname,
      targetPort,
      options.remoteDns,
    );
    socket.write(connectPkt);

    const replyHeader = await reader.readExact(4);
    if (replyHeader[0] !== 0x05 || replyHeader[1] !== 0x00) {
      return {
        ok: false,
        latencyMs: Date.now() - startedAt,
        error: `SOCKS5 CONNECT to ${target.hostname}:${targetPort} failed with reply code 0x${replyHeader[1].toString(16)}`,
      };
    }

    const atyp = replyHeader[3];
    if (atyp === 0x01) {
      await reader.readExact(6);
    } else if (atyp === 0x04) {
      await reader.readExact(18);
    } else if (atyp === 0x03) {
      const lenBuf = await reader.readExact(1);
      await reader.readExact(lenBuf[0] + 2);
    }

    const leftover = reader.detach();

    let transportSocket: net.Socket | tls.TLSSocket = socket;
    if (target.protocol === 'https:') {
      transportSocket = await new Promise<tls.TLSSocket>((resolve, reject) => {
        const tlsSock = tls.connect(
          {
            socket: socket!,
            servername: net.isIP(target.hostname) ? undefined : target.hostname,
          },
          () => resolve(tlsSock),
        );
        tlsSock.once('error', reject);
      });
    }

    const reqPath = `${target.pathname || '/'}${target.search || ''}`;
    const httpReq =
      `GET ${reqPath} HTTP/1.1\r\n` +
      `Host: ${target.host}\r\n` +
      `Connection: close\r\n\r\n`;

    const responseText = await new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = leftover.length > 0 && target.protocol !== 'https:' ? [leftover] : [];
      transportSocket.on('data', (chunk) => {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      });
      transportSocket.once('end', () => {
        resolve(Buffer.concat(chunks).toString('utf8'));
      });
      transportSocket.once('close', () => {
        resolve(Buffer.concat(chunks).toString('utf8'));
      });
      transportSocket.once('error', reject);
      transportSocket.write(httpReq);
    });

    const [headersPart, ...bodyParts] = responseText.split('\r\n\r\n');
    const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/i.exec(headersPart || '');
    const statusCode = statusMatch ? Number.parseInt(statusMatch[1], 10) : 0;
    if (statusCode < 200 || statusCode >= 500) {
      return {
        ok: false,
        latencyMs: Date.now() - startedAt,
        error: `Tunneled health probe returned HTTP ${statusCode || 'invalid'}`,
      };
    }

    return {
      ok: true,
      latencyMs: Date.now() - startedAt,
      egressIp: tryExtractEgressIp(bodyParts.join('\r\n\r\n')),
      details: `Verified SOCKS5 tunnel (${proxyHost}:${proxyPort}) -> ${target.host} HTTP ${statusCode}`,
    };
  } catch (err) {
    return {
      ok: false,
      latencyMs: Date.now() - startedAt,
      error: getErrorMessage(err),
    };
  } finally {
    if (timer) clearTimeout(timer);
    if (socket && !socket.destroyed) {
      socket.destroy();
    }
  }
}

async function probeHttpProxyTunnel(
  proxyUrl: URL,
  checkUrl: string | undefined,
  options: {
    username?: string;
    password?: string | null;
    timeoutMs: number;
  },
): Promise<VpnProbeResult> {
  const startedAt = Date.now();
  const proxyHost = proxyUrl.hostname;
  const isTlsProxy = proxyUrl.protocol === 'https:';
  const proxyPort = Number.parseInt(proxyUrl.port || (isTlsProxy ? '443' : '8080'), 10);
  const username = options.username ?? (proxyUrl.username ? decodeURIComponent(proxyUrl.username) : '');
  const password = options.password ?? (proxyUrl.password ? decodeURIComponent(proxyUrl.password) : '');

  if (!proxyHost || !Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535) {
    return {
      ok: false,
      error: `Invalid HTTP proxy endpoint "${proxyUrl.toString()}"`,
    };
  }

  let socket: net.Socket | null = null;
  let timer: NodeJS.Timeout | null = null;

  try {
    socket = await new Promise<net.Socket>((resolve, reject) => {
      const sock = isTlsProxy
        ? tls.connect({ host: proxyHost, port: proxyPort, servername: proxyHost })
        : net.createConnection({ host: proxyHost, port: proxyPort });
      timer = setTimeout(() => {
        sock.destroy(new Error(`HTTP proxy probe timed out after ${options.timeoutMs}ms`));
      }, options.timeoutMs);
      sock.once(isTlsProxy ? 'secureConnect' : 'connect', () => resolve(sock));
      sock.once('error', reject);
    });

    if (!checkUrl) {
      return {
        ok: true,
        latencyMs: Date.now() - startedAt,
        details: `Verified HTTP proxy TCP/TLS connection at ${proxyHost}:${proxyPort}`,
      };
    }

    const reader = new SocketReader(socket);
    const target = new URL(checkUrl);
    const authHeader =
      username && password
        ? `Proxy-Authorization: Basic ${Buffer.from(`${username}:${password}`).toString('base64')}\r\n`
        : '';

    if (target.protocol === 'https:') {
      const targetPort = target.port ? Number.parseInt(target.port, 10) : 443;
      const authority = `${target.hostname}:${targetPort}`;
      socket.write(
        `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${authHeader}\r\n`,
      );
      const headerBuf = await reader.readUntil(Buffer.from('\r\n\r\n'));
      const statusLine = headerBuf.toString('utf8').split('\r\n')[0] || '';
      const match = /^HTTP\/\d\.\d\s+(\d{3})/i.exec(statusLine);
      const statusCode = match ? Number.parseInt(match[1], 10) : 0;
      if (statusCode < 200 || statusCode >= 300) {
        return {
          ok: false,
          latencyMs: Date.now() - startedAt,
          error: `HTTP proxy CONNECT failed: ${statusLine || 'no status'}`,
        };
      }
      return {
        ok: true,
        latencyMs: Date.now() - startedAt,
        details: `Verified HTTP proxy CONNECT (${proxyHost}:${proxyPort}) -> ${authority}`,
      };
    }

    socket.write(
      `GET ${checkUrl} HTTP/1.1\r\nHost: ${target.host}\r\n${authHeader}Connection: close\r\n\r\n`,
    );
    const headerBuf = await reader.readUntil(Buffer.from('\r\n\r\n'));
    const statusLine = headerBuf.toString('utf8').split('\r\n')[0] || '';
    const match = /^HTTP\/\d\.\d\s+(\d{3})/i.exec(statusLine);
    const statusCode = match ? Number.parseInt(match[1], 10) : 0;
    if (statusCode < 200 || statusCode >= 500) {
      return {
        ok: false,
        latencyMs: Date.now() - startedAt,
        error: `HTTP proxy probe failed: ${statusLine || 'no status'}`,
      };
    }

    return {
      ok: true,
      latencyMs: Date.now() - startedAt,
      details: `Verified HTTP proxy GET (${proxyHost}:${proxyPort}) -> ${target.host} HTTP ${statusCode}`,
    };
  } catch (err) {
    return {
      ok: false,
      latencyMs: Date.now() - startedAt,
      error: getErrorMessage(err),
    };
  } finally {
    if (timer) clearTimeout(timer);
    if (socket && !socket.destroyed) {
      socket.destroy();
    }
  }
}

export async function probeTunnelHealth(
  proxyUrl: string | null,
  checkUrl?: string,
  options: {
    username?: string;
    password?: string | null;
    timeoutMs?: number;
    remoteDns?: boolean;
  } = {},
): Promise<VpnProbeResult> {
  const timeoutMs = options.timeoutMs ?? 2500;
  const remoteDns = options.remoteDns ?? true;

  if (!proxyUrl) {
    if (!checkUrl) {
      return {
        ok: false,
        error: 'Tunnel probe requires a proxyUrl or a checkUrl.',
      };
    }
    return probeDirectUrl(checkUrl, timeoutMs);
  }

  let parsed: URL;
  try {
    parsed = new URL(proxyUrl);
  } catch {
    return {
      ok: false,
      error: `Invalid proxy URL: "${proxyUrl}"`,
    };
  }

  if (parsed.protocol === 'socks5:' || parsed.protocol === 'socks5h:') {
    return probeSocks5Tunnel(parsed, checkUrl, {
      username: options.username,
      password: options.password,
      timeoutMs,
      remoteDns,
    });
  }

  if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
    return probeHttpProxyTunnel(parsed, checkUrl, {
      username: options.username,
      password: options.password,
      timeoutMs,
    });
  }

  return {
    ok: false,
    error: `Unsupported proxy scheme "${parsed.protocol}".`,
  };
}

export class WindowsVpnAdapterImpl implements WindowsVpnAdapter {
  resolveBackend(config: VpnConfig): VpnBackendKind {
    if (config.protocol === 'wireguard') {
      return config.scope === 'device' ? 'wireguard_windows' : 'wireproxy';
    }
    if (config.protocol === 'socks5') {
      return 'socks5_tunnel';
    }
    if (config.protocol === 'http' || config.protocol === 'https') {
      return 'http_proxy';
    }
    if (config.protocol === 'openvpn') {
      throw new Error(
        'OpenVPN CLI backend is not bundled. Use WireGuard (wireproxy or WireGuard for Windows), SOCKS5, or HTTP proxy.',
      );
    }
    throw new Error(
      `Protocol "${config.protocol}" is not a managed VPN tunnel. Use socks5, http, https, or wireguard.`,
    );
  }

  async probeTunnelHealth(
    proxyUrl: string | null,
    checkUrl?: string,
    options?: {
      username?: string;
      password?: string | null;
      timeoutMs?: number;
      remoteDns?: boolean;
    },
  ): Promise<VpnProbeResult> {
    return probeTunnelHealth(proxyUrl, checkUrl, options);
  }

  async startTunnel(options: VpnTunnelStartOptions): Promise<VpnAdapterHandle> {
    switch (options.backend) {
      case 'socks5_tunnel':
      case 'http_proxy':
        return this.startProxyTunnel(options);
      case 'wireproxy':
        return this.startWireproxyTunnel(options);
      case 'wireguard_windows':
        return this.startWireGuardWindowsTunnel(options);
      default:
        throw new Error(`Unsupported VPN backend "${String(options.backend)}".`);
    }
  }

  private async startProxyTunnel(
    options: VpnTunnelStartOptions,
  ): Promise<VpnAdapterHandle> {
    const { config, password, backend, healthCheckUrl, timeoutMs } = options;
    const host = config.host?.trim();
    const port = Number(config.port);

    if (!host) {
      throw new Error('VPN proxy host is required.');
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid VPN proxy port "${config.port}". Must be 1..65535.`);
    }

    const proxyScheme =
      backend === 'socks5_tunnel'
        ? 'socks5'
        : config.protocol === 'https'
          ? 'https'
          : 'http';
    const proxyUrl = `${proxyScheme}://${host}:${port}`;
    const displayScheme =
      backend === 'socks5_tunnel' && config.dnsLeakProtection
        ? 'socks5h'
        : proxyScheme;
    const activeEndpoint = `${displayScheme}://${host}:${port}`;

    const initialProbe = await probeTunnelHealth(proxyUrl, healthCheckUrl, {
      username: config.username,
      password,
      timeoutMs: timeoutMs ?? 3000,
      remoteDns: config.dnsLeakProtection,
    });

    if (!initialProbe.ok) {
      throw new Error(
        initialProbe.error ||
          `Failed to verify ${backend} tunnel at ${activeEndpoint}.`,
      );
    }

    let alive = true;
    return {
      backend,
      scope: config.scope === 'device' ? 'device' : 'browser',
      activeEndpoint,
      proxyUrl,
      isAlive: () => alive,
      healthCheck: async (checkUrl?: string) => {
        if (!alive) {
          return { ok: false, error: 'Tunnel handle has been stopped.' };
        }
        const res = await probeTunnelHealth(proxyUrl, checkUrl ?? healthCheckUrl, {
          username: config.username,
          password,
          timeoutMs: 2000,
          remoteDns: config.dnsLeakProtection,
        });
        if (!res.ok) {
          alive = false;
        }
        return res;
      },
      stop: async () => {
        alive = false;
      },
    };
  }

  private async startWireproxyTunnel(
    options: VpnTunnelStartOptions,
  ): Promise<VpnAdapterHandle> {
    const { config, password, wireproxyPath, tempDir, healthCheckUrl, timeoutMs } =
      options;
    const wg = validateWireGuardSecret(options.wireguard);
    const binaryPath = await resolveWireproxyBinary(wireproxyPath);

    const socksPort =
      Number.isInteger(config.port) && config.port > 0 && config.port <= 65535
        ? config.port
        : await allocateEphemeralLoopbackPort();
    const bindAddress = `127.0.0.1:${socksPort}`;
    const proxyUrl = `socks5://${bindAddress}`;
    const activeEndpoint = `${config.dnsLeakProtection ? 'socks5h' : 'socks5'}://${bindAddress} (wg:${wg.endpoint})`;

    await fsp.mkdir(tempDir, { recursive: true });
    const confPath = path.join(
      tempDir,
      `wireproxy-${process.pid}-${Date.now()}.conf`,
    );

    const iniContent = formatWireGuardIni(wg, {
      bindAddress,
      username: config.username,
      password,
    });
    await fsp.writeFile(confPath, iniContent, { encoding: 'utf8', mode: 0o600 });

    let child: ChildProcess | null = null;
    let exitedReason: string | null = null;
    let stoppedByCaller = false;
    const exitListeners: Array<(reason: string) => void> = [];
    let stderrTail = '';

    const cleanupFiles = async () => {
      await fsp.unlink(confPath).catch(() => undefined);
    };

    try {
      child = spawn(binaryPath, ['-c', confPath], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });

      child.stderr?.on('data', (chunk: Buffer) => {
        stderrTail = (stderrTail + chunk.toString('utf8')).slice(-1024);
      });
      child.stdout?.on('data', () => {
        // Drain stdout so buffer never blocks
      });

      child.once('error', (err) => {
        exitedReason = `wireproxy process error: ${getErrorMessage(err)}`;
        if (!stoppedByCaller) {
          for (const listener of exitListeners) listener(exitedReason);
        }
      });

      child.once('exit', (code, signal) => {
        exitedReason = `wireproxy exited (code=${code ?? 'null'}, signal=${signal ?? 'null'})${stderrTail ? `: ${stderrTail.trim()}` : ''}`;
        if (!stoppedByCaller) {
          for (const listener of exitListeners) listener(exitedReason);
        }
      });

      const deadline = Date.now() + (timeoutMs ?? 6000);
      let verified = false;
      let lastProbeError = 'Timed out waiting for wireproxy SOCKS5 listener.';

      while (Date.now() < deadline) {
        if (exitedReason) {
          throw new Error(exitedReason);
        }
        const probe = await probeTunnelHealth(proxyUrl, healthCheckUrl, {
          username: config.username,
          password,
          timeoutMs: 800,
          remoteDns: config.dnsLeakProtection,
        });
        if (probe.ok) {
          verified = true;
          break;
        }
        lastProbeError = probe.error || lastProbeError;
        await new Promise((r) => setTimeout(r, 150));
      }

      if (!verified) {
        throw new Error(
          `wireproxy started but SOCKS5 probe failed: ${lastProbeError}`,
        );
      }

      const activeChild = child;
      return {
        backend: 'wireproxy',
        scope: 'browser',
        activeEndpoint,
        proxyUrl,
        isAlive: () => !stoppedByCaller && exitedReason === null,
        onExit: (listener) => {
          exitListeners.push(listener);
          if (exitedReason && !stoppedByCaller) {
            listener(exitedReason);
          }
        },
        healthCheck: async (checkUrl?: string) => {
          if (stoppedByCaller || exitedReason) {
            return {
              ok: false,
              error: exitedReason || 'wireproxy tunnel is not running.',
            };
          }
          return probeTunnelHealth(proxyUrl, checkUrl ?? healthCheckUrl, {
            username: config.username,
            password,
            timeoutMs: 2000,
            remoteDns: config.dnsLeakProtection,
          });
        },
        stop: async () => {
          stoppedByCaller = true;
          if (activeChild.exitCode === null && !activeChild.killed) {
            try {
              activeChild.kill('SIGTERM');
            } catch {
              // Ignore
            }
            await new Promise<void>((resolve) => {
              const t = setTimeout(() => {
                if (activeChild.exitCode === null && activeChild.pid) {
                  execFile(
                    'taskkill.exe',
                    ['/F', '/T', '/PID', String(activeChild.pid)],
                    { windowsHide: true },
                    () => resolve(),
                  );
                } else {
                  resolve();
                }
              }, 1000);
              activeChild.once('exit', () => {
                clearTimeout(t);
                resolve();
              });
            });
          }
          await cleanupFiles();
        },
      };
    } catch (err) {
      stoppedByCaller = true;
      if (child && child.exitCode === null) {
        try {
          child.kill();
        } catch {
          // Ignore
        }
      }
      await cleanupFiles();
      throw err;
    }
  }

  private async startWireGuardWindowsTunnel(
    options: VpnTunnelStartOptions,
  ): Promise<VpnAdapterHandle> {
    const wg = validateWireGuardSecret(options.wireguard);
    const exePath =
      options.wireguardExePath?.trim() ||
      process.env.AIBROWSER_WIREGUARD_EXE?.trim() ||
      DEFAULT_WIREGUARD_EXE;

    if (!fs.existsSync(exePath)) {
      throw new Error(
        `WireGuard for Windows is not installed at "${exePath}". Install WireGuard for Windows (https://www.wireguard.com/install/) or switch VPN scope to "browser" (wireproxy or SOCKS5).`,
      );
    }

    const rawId = (options.config.id || options.config.name || 'default')
      .replace(/[^a-zA-Z0-9_=+.-]/g, '')
      .slice(0, 16);
    const tunnelName = `aibrowser_${rawId || 'wg0'}`;
    const serviceName = `WireGuardTunnel$${tunnelName}`;

    await fsp.mkdir(options.tempDir, { recursive: true });
    const confPath = path.join(options.tempDir, `${tunnelName}.conf`);
    await fsp.writeFile(confPath, formatWireGuardIni(wg), {
      encoding: 'utf8',
      mode: 0o600,
    });

    let stopped = false;

    const uninstallAndCleanup = async () => {
      await execFileAsync(exePath, ['/uninstalltunnelservice', tunnelName], {
        windowsHide: true,
      }).catch(() => undefined);
      await fsp.unlink(confPath).catch(() => undefined);
    };

    try {
      await execFileAsync(exePath, ['/installtunnelservice', confPath], {
        windowsHide: true,
      });
    } catch (err) {
      await fsp.unlink(confPath).catch(() => undefined);
      const msg = getErrorMessage(err);
      if (isElevationError(msg)) {
        throw new Error(
          `Administrator elevation (UAC) is required to start WireGuard Windows tunnel service "${serviceName}". Re-launch elevated or switch VPN scope to "browser" (wireproxy / SOCKS5).`,
        );
      }
      throw new Error(
        `Failed to install WireGuard Windows tunnel "${tunnelName}": ${msg}`,
      );
    }

    try {
      const deadline = Date.now() + (options.timeoutMs ?? 8000);
      let running = false;
      while (Date.now() < deadline) {
        const state = await queryWindowsServiceState(serviceName);
        if (state === 'RUNNING') {
          running = true;
          break;
        }
        if (state === 'STOPPED') {
          break;
        }
        await new Promise((r) => setTimeout(r, 250));
      }

      if (!running) {
        throw new Error(
          `WireGuard service "${serviceName}" did not reach RUNNING state. Check configuration or Administrator privileges.`,
        );
      }

      if (options.healthCheckUrl) {
        const probe = await probeTunnelHealth(null, options.healthCheckUrl, {
          timeoutMs: 3000,
        });
        if (!probe.ok) {
          throw new Error(
            `WireGuard Windows service is running, but connectivity probe failed: ${probe.error}`,
          );
        }
      }

      return {
        backend: 'wireguard_windows',
        scope: 'device',
        activeEndpoint: `wireguard://${wg.endpoint} (${serviceName})`,
        proxyUrl: null,
        tunnelName,
        isAlive: () => !stopped,
        healthCheck: async (checkUrl?: string) => {
          if (stopped) {
            return { ok: false, error: 'WireGuard Windows tunnel stopped.' };
          }
          const state = await queryWindowsServiceState(serviceName);
          if (state !== 'RUNNING') {
            return {
              ok: false,
              error: `Windows service "${serviceName}" state is ${state}.`,
            };
          }
          const targetCheck = checkUrl ?? options.healthCheckUrl;
          if (targetCheck) {
            return probeTunnelHealth(null, targetCheck, { timeoutMs: 2500 });
          }
          return {
            ok: true,
            details: `Windows service "${serviceName}" is RUNNING`,
          };
        },
        stop: async () => {
          stopped = true;
          await uninstallAndCleanup();
        },
      };
    } catch (err) {
      stopped = true;
      await uninstallAndCleanup();
      throw err;
    }
  }
}
