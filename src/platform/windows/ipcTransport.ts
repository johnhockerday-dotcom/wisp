import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import type {
  ControlEndpointRecord,
  HttpJsonRequestOptions,
  HttpJsonResponse,
  IpcTransport,
} from '../types';
import { ensureDirSync } from './paths';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

export class WindowsIpcTransport implements IpcTransport {
  readonly bindHost = '127.0.0.1' as const;
  private readonly defaultEndpointFile: string;

  constructor(defaultEndpointFile: string) {
    this.defaultEndpointFile = defaultEndpointFile;
  }

  validateLocalhostHost(host: string): '127.0.0.1' {
    const normalized = host.trim().toLowerCase();
    if (!LOOPBACK_HOSTS.has(normalized)) {
      throw new Error(
        `Refusing non-loopback IPC host "${host}". Local control IPC must bind to 127.0.0.1.`,
      );
    }
    return '127.0.0.1';
  }

  buildLocalhostUrl(port: number, routePath = ''): string {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid IPC port: ${port}`);
    }
    const cleanPath = routePath
      ? routePath.startsWith('/')
        ? routePath
        : `/${routePath}`
      : '';
    return `http://127.0.0.1:${port}${cleanPath}`;
  }

  async readControlEndpoint(
    filePath = this.defaultEndpointFile,
  ): Promise<ControlEndpointRecord | null> {
    try {
      const raw = await fs.readFile(filePath, 'utf8');
      const parsed = JSON.parse(raw) as ControlEndpointRecord;
      if (
        !parsed ||
        typeof parsed.port !== 'number' ||
        typeof parsed.host !== 'string'
      ) {
        return null;
      }
      this.validateLocalhostHost(parsed.host);
      return parsed;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        return null;
      }
      throw err;
    }
  }

  async writeControlEndpoint(
    record: ControlEndpointRecord,
    filePath = this.defaultEndpointFile,
  ): Promise<void> {
    const safeHost = this.validateLocalhostHost(record.host);
    const normalized: ControlEndpointRecord = {
      ...record,
      host: safeHost,
      baseUrl: this.buildLocalhostUrl(record.port),
    };
    ensureDirSync(path.dirname(filePath));
    const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    await fs.writeFile(tmpPath, JSON.stringify(normalized, null, 2), 'utf8');
    await fs.rename(tmpPath, filePath);
  }

  async clearControlEndpoint(filePath = this.defaultEndpointFile): Promise<void> {
    try {
      await fs.unlink(filePath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw err;
      }
    }
  }

  async requestJson<T = unknown>(
    options: HttpJsonRequestOptions,
  ): Promise<HttpJsonResponse<T>> {
    const target = new URL(options.url);
    this.validateLocalhostHost(target.hostname);

    const method = (options.method || 'GET').toUpperCase();
    const timeoutMs = options.timeoutMs ?? 15000;
    const payload =
      options.body !== undefined ? JSON.stringify(options.body) : undefined;

    const headers: Record<string, string> = {
      accept: 'application/json',
      ...(options.headers || {}),
    };
    if (payload !== undefined && !headers['content-type'] && !headers['Content-Type']) {
      headers['content-type'] = 'application/json';
      headers['content-length'] = String(Buffer.byteLength(payload, 'utf8'));
    }

    return new Promise<HttpJsonResponse<T>>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: target.port ? Number(target.port) : 80,
          path: `${target.pathname}${target.search}`,
          method,
          headers,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (chunk: Buffer) => chunks.push(chunk));
          res.on('end', () => {
            const rawText = Buffer.concat(chunks).toString('utf8');
            let parsed: T;
            try {
              parsed = rawText ? (JSON.parse(rawText) as T) : (undefined as T);
            } catch {
              parsed = rawText as unknown as T;
            }
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              data: parsed,
            });
          });
        },
      );

      req.on('timeout', () => {
        req.destroy(new Error(`Local IPC request timed out after ${timeoutMs}ms`));
      });
      req.on('error', reject);

      if (payload !== undefined) {
        req.write(payload);
      }
      req.end();
    });
  }
}
