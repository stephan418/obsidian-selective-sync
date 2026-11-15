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

  get keys(): DerivedKeys | null {
    return this.data.keys ? { ...this.data.keys } : null;
  }

  /** The last-synced settlement: what this device last settled on, per path (plan §6). */
  get snapshot(): Record<string, SnapshotEntry> {
    const out: Record<string, SnapshotEntry> = {};
    for (const [path, entry] of Object.entries(this.data.snapshot)) {
      out[path] = { ...entry };
    }
    return out;
  }

  /** The selection staging the next run consumes (plan §8). */
  get pendingSelections(): Record<string, boolean> {
    return { ...this.data.pendingSelections };
  }

  get highWaterVersion(): number {
    return this.data.highWaterVersion;
  }

  /**
   * The engine's post-run settlement — ONE write (the §13.15 discipline):
   * the merged snapshot, the high-water mark, and every pending selection
   * this run consumed move together, or not at all.
   */
  async settle(
    snapshot: Record<string, SnapshotEntry>,
    highWaterVersion: number,
    consumedPending: string[],
  ): Promise<void> {
    await this.update((d) => {
      d.snapshot = {};
      for (const [path, entry] of Object.entries(snapshot)) {
        d.snapshot[path] = { ...entry };
      }
      d.highWaterVersion = highWaterVersion;
      for (const path of consumedPending) {
        delete d.pendingSelections[path];
      }
    });
  }

  async setSettings(patch: Partial<Settings>): Promise<void> {
    await this.update((d) => {
      for (const key of Object.keys(patch) as Array<keyof Settings>) {
        const value = patch[key];
        if (value !== undefined) {
          (d.settings[key] as unknown) = value;
        }
      }
      // "Remember key" off means nothing credentialed sleeps at rest
      // (review P1): flipping the flag itself wipes the token and the
      // cached keys from data.json. The live session survives only in
      // the plugin's process memory, which this object never held.
      if (!d.settings.rememberKey) {
        d.session = null;
        d.keys = null;
      }
    });
  }

  /**
   * Session + derived keys land at rest together, in ONE write (review P1):
   * two half-writes let a logout land between them and leave one half of
   * the pair behind on disk. The remember policy (plan §4) applies to both
   * halves — off means process memory only, and the vault reopen prompts
   * for the password again.
   */
  async storeCredentials(token: string, keys: DerivedKeys): Promise<void> {
    const remember = this.data.settings.rememberKey;
    await this.update((d) => {
      d.session = remember ? { token } : null;
      d.keys = remember ? { ...keys } : null;
    });
  }

  /** Logout: wipe the token AND the cached keys — everything else survives (plan §4). */
  async clearSession(): Promise<void> {
    await this.update((d) => {
      d.session = null;
      d.keys = null;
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
    // both intents are live decisions: true selects, false deselects — a
    // queued deselect must survive a reload, not silently vanish.
    if (raw === true || raw === false) out[path] = raw;
  }
  return out;
}

function normalize(raw: unknown): PluginData {
  const rec = asRecord(raw);
  const stored = asRecord(rec.settings);
  const settings: Settings = {
    serverUrl: asString(stored.serverUrl),
    username: asString(stored.username),
    autoSync: asBool(stored.autoSync, true),
    rememberKey: asBool(stored.rememberKey, true),
  };
  const deviceId = asString(rec.deviceId);
  return {
    schema: SCHEMA_VERSION,
    settings,
    deviceId: /^[0-9a-f]{8}$/.test(deviceId) ? deviceId : randomDeviceId(),
    // While "remember key" is off, credentials found on disk are not
    // restored (review P1) — and load()'s immediate normalized save
    // rewrites data.json without them, so the stale copy cannot survive
    // a boot. The vault reopen prompts for the password again.
    session: settings.rememberKey ? normalizeSession(rec.session) : null,
    keys: settings.rememberKey ? normalizeKeys(rec.keys) : null,
    highWaterVersion: asCount(rec.highWaterVersion),
    snapshot: normalizeSnapshot(rec.snapshot),
    pendingSelections: normalizePendingSelections(rec.pendingSelections),
  };
}
