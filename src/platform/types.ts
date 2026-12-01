export interface PlatformPaths {
  userDataDir: string;
  profilesDir: string;
  logsDir: string;
  controlEndpointFile: string;
  credentialsFile: string;
  adblockCacheDir: string;
}

export interface CredentialStore {
  getSecret(key: string): Promise<string | null>;
  setSecret(key: string, value: string): Promise<void>;
  deleteSecret(key: string): Promise<boolean>;
  hasSecret(key: string): Promise<boolean>;
  listKeys(): Promise<string[]>;
  backendName(): string;
}

export interface ControlEndpointRecord {
  host: string;
  port: number;
  baseUrl: string;
  pid: number;
  startedAt: string;
  adminToken?: string;
}

export interface HttpJsonRequestOptions {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
  timeoutMs?: number;
}

export interface HttpJsonResponse<T = unknown> {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  data: T;
}

export interface IpcTransport {
  readonly bindHost: '127.0.0.1';
  validateLocalhostHost(host: string): '127.0.0.1';
  buildLocalhostUrl(port: number, routePath?: string): string;
  readControlEndpoint(filePath?: string): Promise<ControlEndpointRecord | null>;
  writeControlEndpoint(
    record: ControlEndpointRecord,
    filePath?: string,
  ): Promise<void>;
  clearControlEndpoint(filePath?: string): Promise<void>;
  requestJson<T = unknown>(
    options: HttpJsonRequestOptions,
  ): Promise<HttpJsonResponse<T>>;
}

export interface PlatformAdapter {
  os: NodeJS.Platform;
  paths: PlatformPaths;
  credentials: CredentialStore;
  ipc: IpcTransport;
}
