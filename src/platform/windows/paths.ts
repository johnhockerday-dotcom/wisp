import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { PlatformPaths } from '../types';

export const APP_DIR_NAME = 'ai-chromium-browser';
export const DATA_DIR_ENV_VAR = 'AIBROWSER_DATA_DIR';

export function resolveUserDataDir(overrideDir?: string): string {
  if (overrideDir && overrideDir.trim().length > 0) {
    return path.resolve(overrideDir.trim());
  }
  const envDir = process.env[DATA_DIR_ENV_VAR];
  if (envDir && envDir.trim().length > 0) {
    return path.resolve(envDir.trim());
  }
  const appData =
    process.env.APPDATA && process.env.APPDATA.trim().length > 0
      ? process.env.APPDATA
      : path.join(os.homedir(), 'AppData', 'Roaming');
  return path.join(appData, APP_DIR_NAME);
}

export function resolveWindowsPaths(overrideDir?: string): PlatformPaths {
  const userDataDir = resolveUserDataDir(overrideDir);
  return {
    userDataDir,
    profilesDir: path.join(userDataDir, 'profiles'),
    logsDir: path.join(userDataDir, 'logs'),
    controlEndpointFile: path.join(userDataDir, 'control-endpoint.json'),
    credentialsFile: path.join(userDataDir, 'credentials.enc.json'),
    adblockCacheDir: path.join(userDataDir, 'adblock-cache'),
  };
}

export function ensureDirSync(dirPath: string): void {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true });
  }
}

export function ensurePlatformDirs(paths: PlatformPaths): void {
  ensureDirSync(paths.userDataDir);
  ensureDirSync(paths.profilesDir);
  ensureDirSync(paths.logsDir);
  ensureDirSync(paths.adblockCacheDir);
}
