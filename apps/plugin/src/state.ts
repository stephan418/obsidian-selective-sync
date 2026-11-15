import { hexEncode } from './crypto';

// data.json v1 — the plugin's per-device state (plan §6), kept in the
// standard `.obsidian/plugins/selective-sync/data.json` (never a synced
// vault path). The schema is frozen; additive migrations bump SCHEMA_VERSION
// and normalize on load. M1 writes settings/session/deviceId; snapshot,
// pendingSelections, and highWaterVersion exist from day one so later
// milestones never need a shape migration.

export const SCHEMA_VERSION = 1;

export interface Settings {
  serverUrl: string;
  username: string;
  autoSync: boolean;
  rememberKey: boolean;
}

export interface SessionState {
  token: string;
}

/** M2 fills these (HKDF over the export key); never the export key itself. */
export interface DerivedKeys {
  blobKey: string;
  manifestKey: string;
}

export interface SnapshotEntry {
  id: string;
  hash: string;
  version: number;
  rev: string;
}

export interface PluginData {
  schema: number;
  settings: Settings;
  deviceId: string;
  session: SessionState | null;
  keys: DerivedKeys | null;
  highWaterVersion: number;
  snapshot: Record<string, SnapshotEntry>;
  pendingSelections: Record<string, boolean>;
}

/** The storage seam: Obsidian's loadData/saveData in the plugin, memory in tests. */
export interface Persistence {
  load(): Promise<unknown | null>;
  save(data: PluginData): Promise<void>;
}

export class PluginState {
  private constructor(
    private readonly persistence: Persistence,
    private data: PluginData,
  ) {}

  static async load(persistence: Persistence): Promise<PluginState> {
    const data = normalize(await persistence.load());
    const state = new PluginState(persistence, data);
    // Persist normalized defaults immediately: a fresh deviceId must not
    // regenerate on every boot.
    await state.save();
    return state;
  }

  get settings(): Settings {
    return { ...this.data.settings };
  }

  get deviceId(): string {
    return this.data.deviceId;
  }

  get session(): SessionState | null {
    return this.data.session ? { ...this.data.session } : null;
  }

  async setSettings(patch: Partial<Settings>): Promise<void> {
    await this.update((d) => {
      for (const key of Object.keys(patch) as Array<keyof Settings>) {
        const value = patch[key];
        if (value !== undefined) {
          (d.settings[key] as unknown) = value;
        }
      }
    });
  }

  /**
   * Session persistence policy (plan §4): the token lands in data.json only
   * when "remember key" is on — otherwise it lives in process memory alone
   * and the vault reopen prompts for the password again.
   */
  async storeSession(token: string): Promise<void> {
    const remember = this.data.settings.rememberKey;
    await this.update((d) => {
      d.session = remember ? { token } : null;
    });
  }

  async clearSession(): Promise<void> {
    await this.update((d) => {
      d.session = null;
    });
  }

  /** Mutate the single in-memory copy; persist after the mutation completes. */
  async update(mutate: (data: PluginData) => void): Promise<void> {
    mutate(this.data);
    await this.save();
  }

  private async save(): Promise<void> {
    await this.persistence.save(this.data);
  }
}

// --- normalization (data.json is written by us, but never trusted) ------------------

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function asBool(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function asCount(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.floor(value) : 0;
}

function randomDeviceId(): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  return hexEncode(bytes);
}

function normalizeSession(value: unknown): SessionState | null {
  const token = asString(asRecord(value).token);
  return token ? { token } : null;
}

function normalizeKeys(value: unknown): DerivedKeys | null {
  const rec = asRecord(value);
  const blobKey = asString(rec.blobKey);
  const manifestKey = asString(rec.manifestKey);
  return blobKey && manifestKey ? { blobKey, manifestKey } : null;
}

function normalizeSnapshot(value: unknown): Record<string, SnapshotEntry> {
  const out: Record<string, SnapshotEntry> = {};
  for (const [path, raw] of Object.entries(asRecord(value))) {
    const rec = asRecord(raw);
    const entry: SnapshotEntry = {
      id: asString(rec.id),
      hash: asString(rec.hash),
      version: asCount(rec.version),
      rev: asString(rec.rev),
    };
    if (entry.id && entry.hash && entry.rev) out[path] = entry;
  }
  return out;
}

function normalizePendingSelections(value: unknown): Record<string, boolean> {
  const out: Record<string, boolean> = {};
  for (const [path, raw] of Object.entries(asRecord(value))) {
    if (raw === true) out[path] = true;
  }
  return out;
}

function normalize(raw: unknown): PluginData {
  const rec = asRecord(raw);
  const settings = asRecord(rec.settings);
  const deviceId = asString(rec.deviceId);
  return {
    schema: SCHEMA_VERSION,
    settings: {
      serverUrl: asString(settings.serverUrl),
      username: asString(settings.username),
      autoSync: asBool(settings.autoSync, true),
      rememberKey: asBool(settings.rememberKey, true),
    },
    deviceId: /^[0-9a-f]{8}$/.test(deviceId) ? deviceId : randomDeviceId(),
    session: normalizeSession(rec.session),
    keys: normalizeKeys(rec.keys),
    highWaterVersion: asCount(rec.highWaterVersion),
    snapshot: normalizeSnapshot(rec.snapshot),
    pendingSelections: normalizePendingSelections(rec.pendingSelections),
  };
}
