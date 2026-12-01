import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { CredentialStore } from '../types';
import { ensureDirSync } from './paths';

const execFileAsync = promisify(execFile);

type EncryptionEngine = 'electron-safestorage' | 'win-dpapi';

interface StoredCredentialEntry {
  engine: EncryptionEngine;
  ciphertext: string;
  updatedAt: string;
}

interface CredentialsFilePayload {
  version: 1;
  entries: Record<string, StoredCredentialEntry>;
}

interface ElectronDecryptStringAsyncResult {
  shouldReEncrypt: boolean;
  result: string;
}

interface ElectronSafeStorageLike {
  isEncryptionAvailable?: () => boolean;
  isAsyncEncryptionAvailable?: () => Promise<boolean>;
  encryptString?: (plainText: string) => Buffer;
  decryptString?: (encrypted: Buffer) => string;
  encryptStringAsync?: (plainText: string) => Promise<Buffer>;
  decryptStringAsync?: (
    encrypted: Buffer,
  ) => Promise<string | ElectronDecryptStringAsyncResult>;
}

function tryGetElectronSafeStorage(): ElectronSafeStorageLike | null {
  if (!process.versions.electron) {
    return null;
  }
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const electronModule = require('electron') as {
      safeStorage?: ElectronSafeStorageLike;
    };
    if (electronModule && typeof electronModule === 'object' && electronModule.safeStorage) {
      return electronModule.safeStorage;
    }
    return null;
  } catch {
    return null;
  }
}

async function canUseElectronSafeStorage(
  safeStorage: ElectronSafeStorageLike | null,
): Promise<boolean> {
  if (!safeStorage) {
    return false;
  }
  try {
    if (typeof safeStorage.isAsyncEncryptionAvailable === 'function') {
      return await safeStorage.isAsyncEncryptionAvailable();
    }
    if (typeof safeStorage.isEncryptionAvailable === 'function') {
      return safeStorage.isEncryptionAvailable();
    }
    return false;
  } catch {
    return false;
  }
}

async function dpapiProtectWithPowerShell(plaintext: string): Promise<string> {
  const inputBase64 = Buffer.from(plaintext, 'utf8').toString('base64');
  const script = [
    'Add-Type -AssemblyName System.Security',
    '$plain = [Convert]::FromBase64String($env:AIBROWSER_DPAPI_INPUT)',
    '$enc = [System.Security.Cryptography.ProtectedData]::Protect($plain, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
    '[Convert]::ToBase64String($enc)',
  ].join('; ');

  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', script],
    {
      env: {
        ...process.env,
        AIBROWSER_DPAPI_INPUT: inputBase64,
      },
      windowsHide: true,
      maxBuffer: 1024 * 1024,
    },
  );
  const result = stdout.trim();
  if (!result) {
    throw new Error('Windows DPAPI encryption returned empty output');
  }
  return result;
}

async function dpapiUnprotectWithPowerShell(ciphertextBase64: string): Promise<string> {
  const script = [
    'Add-Type -AssemblyName System.Security',
    '$enc = [Convert]::FromBase64String($env:AIBROWSER_DPAPI_INPUT)',
    '$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
    '[Convert]::ToBase64String($plain)',
  ].join('; ');

  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', script],
    {
      env: {
        ...process.env,
        AIBROWSER_DPAPI_INPUT: ciphertextBase64,
      },
      windowsHide: true,
      maxBuffer: 1024 * 1024,
    },
  );
  const base64Plain = stdout.trim();
  if (!base64Plain) {
    return '';
  }
  return Buffer.from(base64Plain, 'base64').toString('utf8');
}

export class WindowsCredentialStore implements CredentialStore {
  private readonly credentialsFile: string;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(credentialsFile: string) {
    this.credentialsFile = credentialsFile;
  }

  backendName(): string {
    return process.versions.electron
      ? 'windows-electron-safestorage-dpapi'
      : 'windows-powershell-dpapi';
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const next = this.writeQueue.then(task, task);
    this.writeQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async readStore(): Promise<CredentialsFilePayload> {
    try {
      const raw = await fs.readFile(this.credentialsFile, 'utf8');
      const parsed = JSON.parse(raw) as Partial<CredentialsFilePayload>;
      if (parsed && parsed.version === 1 && parsed.entries && typeof parsed.entries === 'object') {
        return {
          version: 1,
          entries: parsed.entries,
        };
      }
      return { version: 1, entries: {} };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        return { version: 1, entries: {} };
      }
      throw err;
    }
  }

  private async writeStore(payload: CredentialsFilePayload): Promise<void> {
    ensureDirSync(path.dirname(this.credentialsFile));
    const tmpPath = `${this.credentialsFile}.${process.pid}.${Date.now()}.tmp`;
    await fs.writeFile(tmpPath, JSON.stringify(payload, null, 2), 'utf8');
    await fs.rename(tmpPath, this.credentialsFile);
  }

  private async encryptValue(plaintext: string): Promise<StoredCredentialEntry> {
    const safeStorage = tryGetElectronSafeStorage();
    if (await canUseElectronSafeStorage(safeStorage)) {
      let encrypted: Buffer;
      if (typeof safeStorage!.encryptStringAsync === 'function') {
        encrypted = await safeStorage!.encryptStringAsync(plaintext);
      } else if (typeof safeStorage!.encryptString === 'function') {
        encrypted = safeStorage!.encryptString(plaintext);
      } else {
        throw new Error('Electron safeStorage has no encrypt method');
      }
      return {
        engine: 'electron-safestorage',
        ciphertext: encrypted.toString('base64'),
        updatedAt: new Date().toISOString(),
      };
    }

    const ciphertext = await dpapiProtectWithPowerShell(plaintext);
    return {
      engine: 'win-dpapi',
      ciphertext,
      updatedAt: new Date().toISOString(),
    };
  }

  private async decryptEntry(entry: StoredCredentialEntry, key: string): Promise<string> {
    if (entry.engine === 'electron-safestorage') {
      const safeStorage = tryGetElectronSafeStorage();
      if (!(await canUseElectronSafeStorage(safeStorage))) {
        throw new Error(
          `Credential "${key}" was encrypted with Electron safeStorage and requires the Electron main process`,
        );
      }
      const buf = Buffer.from(entry.ciphertext, 'base64');
      if (typeof safeStorage!.decryptStringAsync === 'function') {
        const res = await safeStorage!.decryptStringAsync(buf);
        return typeof res === 'string' ? res : res.result;
      }
      if (typeof safeStorage!.decryptString === 'function') {
        return safeStorage!.decryptString(buf);
      }
      throw new Error('Electron safeStorage has no decrypt method');
    }

    return dpapiUnprotectWithPowerShell(entry.ciphertext);
  }

  async getSecret(key: string): Promise<string | null> {
    const store = await this.readStore();
    const entry = store.entries[key];
    if (!entry) {
      return null;
    }
    return this.decryptEntry(entry, key);
  }

  async setSecret(key: string, value: string): Promise<void> {
    if (!key || key.trim().length === 0) {
      throw new Error('Credential key must not be empty');
    }
    const encrypted = await this.encryptValue(value);
    await this.enqueue(async () => {
      const store = await this.readStore();
      store.entries[key] = encrypted;
      await this.writeStore(store);
    });
  }

  async deleteSecret(key: string): Promise<boolean> {
    return this.enqueue(async () => {
      const store = await this.readStore();
      if (!Object.prototype.hasOwnProperty.call(store.entries, key)) {
        return false;
      }
      delete store.entries[key];
      await this.writeStore(store);
      return true;
    });
  }

  async hasSecret(key: string): Promise<boolean> {
    const store = await this.readStore();
    return Object.prototype.hasOwnProperty.call(store.entries, key);
  }

  async listKeys(): Promise<string[]> {
    const store = await this.readStore();
    return Object.keys(store.entries);
  }
}
