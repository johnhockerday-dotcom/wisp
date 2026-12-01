import type { PlatformAdapter } from './types';
import { WindowsCredentialStore } from './windows/credentialStore';
import { WindowsIpcTransport } from './windows/ipcTransport';
import { ensurePlatformDirs, resolveWindowsPaths } from './windows/paths';

export * from './types';
export {
  APP_DIR_NAME,
  DATA_DIR_ENV_VAR,
  ensureDirSync,
  ensurePlatformDirs,
  resolveUserDataDir,
  resolveWindowsPaths,
} from './windows/paths';
export { WindowsCredentialStore } from './windows/credentialStore';
export { WindowsIpcTransport } from './windows/ipcTransport';

export interface CreatePlatformOptions {
  dataDir?: string;
  ensureDirs?: boolean;
}

export function createPlatformAdapter(
  options: CreatePlatformOptions = {},
): PlatformAdapter {
  if (process.platform !== 'win32') {
    throw new Error(
      `Unsupported platform "${process.platform}". Only Windows (win32) is currently implemented.`,
    );
  }

  const paths = resolveWindowsPaths(options.dataDir);
  if (options.ensureDirs !== false) {
    ensurePlatformDirs(paths);
  }

  return {
    os: process.platform,
    paths,
    credentials: new WindowsCredentialStore(paths.credentialsFile),
    ipc: new WindowsIpcTransport(paths.controlEndpointFile),
  };
}

let cachedDefaultAdapter: PlatformAdapter | null = null;

export function getPlatformAdapter(
  options: CreatePlatformOptions = {},
): PlatformAdapter {
  if (options.dataDir) {
    return createPlatformAdapter(options);
  }
  if (!cachedDefaultAdapter) {
    cachedDefaultAdapter = createPlatformAdapter(options);
  }
  return cachedDefaultAdapter;
}
