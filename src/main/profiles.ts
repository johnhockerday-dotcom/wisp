import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ErrorCodes, type ErrorCode, type Profile } from '../shared/types';

interface ProfilesStoreData {
  activeProfileId: string | null;
  profiles: Profile[];
}

export type ResolveProfileResult =
  | { ok: true; profile: Profile }
  | {
      ok: false;
      code: Extract<
        ErrorCode,
        'PROFILE_REQUIRED' | 'PROFILE_NOT_FOUND' | 'AMBIGUOUS_PROFILE'
      >;
      message: string;
      matches?: Profile[];
    };

export interface CreateProfileOptions {
  name: string;
  userAgent?: string;
  dataSaverEnabled?: boolean;
  adblockEnabled?: boolean;
}

export type UpdateProfilePatch = Partial<
  Pick<
    Profile,
    'name' | 'userAgent' | 'vpnConfigId' | 'dataSaverEnabled' | 'adblockEnabled'
  >
>;

export class ProfileManager {
  private readonly filePath: string;
  private data: ProfilesStoreData;

  constructor(userDataDir: string) {
    fs.mkdirSync(userDataDir, { recursive: true });
    this.filePath = path.join(userDataDir, 'profiles.json');
    this.data = this.loadOrInit();
  }

  private loadOrInit(): ProfilesStoreData {
    if (fs.existsSync(this.filePath)) {
      try {
        const raw = fs.readFileSync(this.filePath, 'utf8');
        const parsed = JSON.parse(raw) as Partial<ProfilesStoreData>;
        if (Array.isArray(parsed.profiles) && parsed.profiles.length > 0) {
          const profiles = parsed.profiles.map((p) => this.normalizeProfile(p));
          const activeId =
            parsed.activeProfileId &&
            profiles.some((p) => p.id === parsed.activeProfileId)
              ? parsed.activeProfileId
              : profiles[0].id;
          return { activeProfileId: activeId, profiles };
        }
      } catch {
        // Fall through to re-initialize default profile if file is corrupt/empty.
      }
    }

    const now = new Date().toISOString();
    const defaultProfile: Profile = {
      id: 'prof_personal',
      name: 'Personal',
      partition: 'persist:profile-prof_personal',
      createdAt: now,
      updatedAt: now,
      isActive: true,
      vpnConfigId: null,
      dataSaverEnabled: false,
      adblockEnabled: true,
    };
    const initial: ProfilesStoreData = {
      activeProfileId: defaultProfile.id,
      profiles: [defaultProfile],
    };
    this.persist(initial);
    return initial;
  }

  private normalizeProfile(p: Profile): Profile {
    const id = p.id;
    return {
      ...p,
      partition: p.partition || `persist:profile-${id}`,
      vpnConfigId: p.vpnConfigId ?? null,
      dataSaverEnabled: Boolean(p.dataSaverEnabled),
      adblockEnabled: p.adblockEnabled !== undefined ? Boolean(p.adblockEnabled) : true,
    };
  }

  private persist(nextData: ProfilesStoreData = this.data): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(nextData, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }

  private generateProfileId(name: string): string {
    const slug = name
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 24) || 'profile';

    const baseId = `prof_${slug}`;
    if (!this.data.profiles.some((p) => p.id === baseId)) {
      return baseId;
    }

    for (let i = 0; i < 10; i++) {
      const short = crypto.randomBytes(2).toString('hex');
      const candidate = `${baseId}_${short}`;
      if (!this.data.profiles.some((p) => p.id === candidate)) {
        return candidate;
      }
    }
    return `${baseId}_${Date.now().toString(36)}`;
  }

  private withActiveFlag(profile: Profile): Profile {
    return {
      ...profile,
      isActive: profile.id === this.data.activeProfileId,
    };
  }

  listProfiles(): Profile[] {
    return this.data.profiles.map((p) => this.withActiveFlag(p));
  }

  getActiveProfile(): Profile | null {
    if (!this.data.activeProfileId) {
      return this.data.profiles[0] ? this.withActiveFlag(this.data.profiles[0]) : null;
    }
    const found = this.data.profiles.find((p) => p.id === this.data.activeProfileId);
    return found ? this.withActiveFlag(found) : null;
  }

  getProfile(idOrName: string): Profile | null {
    const trimmed = idOrName.trim();
    if (!trimmed) return null;

    const byId = this.data.profiles.find((p) => p.id === trimmed);
    if (byId) return this.withActiveFlag(byId);

    const lower = trimmed.toLowerCase();
    const byName = this.data.profiles.find((p) => p.name.toLowerCase() === lower);
    return byName ? this.withActiveFlag(byName) : null;
  }

  resolveProfileStrict(idOrName?: string | null): ResolveProfileResult {
    const trimmed = typeof idOrName === 'string' ? idOrName.trim() : '';
    if (!trimmed) {
      return {
        ok: false,
        code: ErrorCodes.PROFILE_REQUIRED,
        message: 'Explicit profile ID or name is required for this operation.',
      };
    }

    const exactId = this.data.profiles.find((p) => p.id === trimmed);
    if (exactId) {
      return { ok: true, profile: this.withActiveFlag(exactId) };
    }

    const lower = trimmed.toLowerCase();
    const exactNameMatches = this.data.profiles.filter(
      (p) => p.name.toLowerCase() === lower,
    );
    if (exactNameMatches.length === 1) {
      return { ok: true, profile: this.withActiveFlag(exactNameMatches[0]) };
    }
    if (exactNameMatches.length > 1) {
      return {
        ok: false,
        code: ErrorCodes.AMBIGUOUS_PROFILE,
        message: `Profile selector "${trimmed}" matched multiple profiles: ${exactNameMatches
          .map((p) => `${p.name} (${p.id})`)
          .join(', ')}`,
        matches: exactNameMatches.map((p) => this.withActiveFlag(p)),
      };
    }

    const partialMatches = this.data.profiles.filter(
      (p) =>
        p.name.toLowerCase().includes(lower) || p.id.toLowerCase().includes(lower),
    );
    if (partialMatches.length === 1) {
      return { ok: true, profile: this.withActiveFlag(partialMatches[0]) };
    }
    if (partialMatches.length > 1) {
      return {
        ok: false,
        code: ErrorCodes.AMBIGUOUS_PROFILE,
        message: `Profile selector "${trimmed}" is ambiguous and matches: ${partialMatches
          .map((p) => `${p.name} (${p.id})`)
          .join(', ')}`,
        matches: partialMatches.map((p) => this.withActiveFlag(p)),
      };
    }

    return {
      ok: false,
      code: ErrorCodes.PROFILE_NOT_FOUND,
      message: `No profile found matching "${trimmed}".`,
    };
  }

  createProfile(options: CreateProfileOptions): Profile {
    const name = options.name?.trim();
    if (!name) {
      throw new Error('Profile name must be a non-empty string.');
    }
    const now = new Date().toISOString();
    const id = this.generateProfileId(name);
    const profile: Profile = {
      id,
      name,
      partition: `persist:profile-${id}`,
      createdAt: now,
      updatedAt: now,
      isActive: false,
      vpnConfigId: null,
      dataSaverEnabled: options.dataSaverEnabled ?? false,
      adblockEnabled: options.adblockEnabled ?? true,
      userAgent: options.userAgent?.trim() || undefined,
    };

    this.data.profiles.push(profile);
    if (!this.data.activeProfileId) {
      this.data.activeProfileId = profile.id;
    }
    this.persist();
    return this.withActiveFlag(profile);
  }

  updateProfile(id: string, patch: UpdateProfilePatch): Profile | null {
    const idx = this.data.profiles.findIndex((p) => p.id === id);
    if (idx === -1) return null;

    const current = this.data.profiles[idx];
    const updated: Profile = {
      ...current,
      name: patch.name !== undefined ? patch.name.trim() || current.name : current.name,
      userAgent: patch.userAgent !== undefined ? patch.userAgent : current.userAgent,
      vpnConfigId:
        patch.vpnConfigId !== undefined ? patch.vpnConfigId : current.vpnConfigId,
      dataSaverEnabled:
        patch.dataSaverEnabled !== undefined
          ? patch.dataSaverEnabled
          : current.dataSaverEnabled,
      adblockEnabled:
        patch.adblockEnabled !== undefined
          ? patch.adblockEnabled
          : current.adblockEnabled,
      updatedAt: new Date().toISOString(),
    };
    this.data.profiles[idx] = updated;
    this.persist();
    return this.withActiveFlag(updated);
  }

  deleteProfile(id: string): boolean {
    const idx = this.data.profiles.findIndex((p) => p.id === id);
    if (idx === -1) return false;
    if (this.data.profiles.length <= 1) {
      throw new Error('Cannot delete the last remaining browser profile.');
    }
    this.data.profiles.splice(idx, 1);
    if (this.data.activeProfileId === id) {
      this.data.activeProfileId = this.data.profiles[0]?.id ?? null;
    }
    this.persist();
    return true;
  }

  setActiveProfile(idOrName: string): Profile {
    const resolved = this.resolveProfileStrict(idOrName);
    if (!resolved.ok) {
      throw new Error(resolved.message);
    }
    this.data.activeProfileId = resolved.profile.id;
    this.persist();
    return this.withActiveFlag(resolved.profile);
  }
}
