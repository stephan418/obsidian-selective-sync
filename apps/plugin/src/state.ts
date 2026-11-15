import { hexEncode } from './crypto';
import { normalizeServerUrl } from './http';

// data.json v2 — the plugin's per-device state (plan §6), kept in the
// standard `.obsidian/plugins/selective-sync/data.json` (never a synced
// vault path). v2 scopes the SYNC HISTORY to the server that owns it
// (review P1): `snapshot`, `highWaterVersion`, and `reclaimEpochAt` live
// under `history[issuer]` — a deletion decided against server A's
// history can never adjudicate against server B's manifest, and the
// storage-clock epoch (§13.25/§13.29) belongs to the storage service
// that owns that clock. `snapshot` et al. stay readable as the DEFAULT
// slot's projection (the issuer-less ranking tests and the pre-binding
// rest state use); every live run pins its own view per launch
// (§13.37's discipline, applied to state). `pendingSelections` are
// VAULT decisions, not server history: a select or stop is the user's
// word about the file, honored by whichever server they next sync
// with. The header discipline otherwise is unchanged: additive
// migrations bump SCHEMA_VERSION and normalize on load, and a NEWER
// record refuses before anything writes (§13.32).

export const SCHEMA_VERSION = 2;

/**
 * The slot that names NO issuer: the inert parking lot (§13.39/§13.41).
 * Every v1 record's flat history parks here at migration — a v1 record
 * cannot name the server that settled it (its session names the last
 * LOGIN, not the last RUN, and the two can differ by a server switch) —
 * and the pre-binding rest state lives here too. A record SERVED here
 * is never attached to a real login: the production engine always pins
 * `historyFor(session.serverUrl)`, so parked history cannot hop onto
 * any server's run and adjudicate against a manifest it never settled.
 * It waits, inert, until the build that can name its owner; the parked
 * bytes stay on disk for a downgraded build.
 */
export const DEFAULT_HISTORY_KEY = '';

/**
 * The per-server truth (v2): what THIS device last settled against THIS
 * server — the snapshot is the deletion/adjudication history; the
 * high-water is this lineage's rollback defense; the epoch is this
 * storage service's own clock observation.
 */
export interface ServerHistory {
  highWaterVersion: number;
  snapshot: Record<string, SnapshotEntry>;
  reclaimEpochAt: number | null;
}

/**
 * A run's view of one server's history (§13.37's pin, for state): the
 * engine holds the view it was given for the launch's whole life; every
 * settle and epoch adoption lands with the issuer that issued the run's
 * session. Settlement keeps the §13.15 discipline — history and the
 * consumed intents move in ONE write — and keeps §13.35's value-armed
 * consume: an intent leaves only when it still holds the value the plan
 * acted on.
 */
export interface HistoryView {
  readonly issuer: string;
  get snapshot(): Record<string, SnapshotEntry>;
  get highWaterVersion(): number;
  get reclaimEpochAt(): number | null;
  settle(
    snapshot: Record<string, SnapshotEntry>,
    highWaterVersion: number,
    consumedPending: Array<[string, boolean | null]>,
  ): Promise<void>;
  adoptReclaimEpoch(at: number): Promise<void>;
}

/**
 * The data.json migration ladder (M5): upgrades run BEFORE normalization,
 * keyed by the version a record carries. A record with no readable version
 * is pre-schema (0) and climbs the whole ladder; a record already at the
 * current version passes through untouched; a record NEWER than this
 * build (a downgraded plugin) never reaches the ladder — `load` rejects
 * it before any normalization or save can rewrite the file (review P2).
 *
 * v0 → v1 stamps the schema field. v1 → v2 scopes the sync history
 * (review P1): the flat `snapshot`/`highWaterVersion`/`reclaimEpochAt`
 * park under the DEFAULT slot — ALL of them, whatever the record's
 * session says (second review round on the same rule, §13.41). A v1
 * record cannot name the server its history was settled against: the
 * session names the last LOGIN, not the last RUN, and a login to B
 * after an A-syncing session leaves A's flat truth on disk — attaching
 * it to the session's issuer handed A's stale deletions to B's first
 * run, and the review reproduced B's independent revision being
 * tombstoned that way. No real login ever reads the DEFAULT slot: every
 * slot starts empty at the upgrade, and the first run against any
 * server adjudicates fresh — the vault, the manifest, and the fleet
 * shape it, never a guess. The parked bytes stay on disk for a
 * downgraded build (§13.32 refuses, nothing rewrites). `load` persists
 * the migrated+normalized record immediately, so the upgrade lands on
 * disk before anything else reads it.
 */
type Migration = (data: Record<string, unknown>) => Record<string, unknown>;

const MIGRATIONS: Record<number, Migration> = {
  0: (data) => ({ ...data, schema: 1 }),
  // v1 → v2: park the flat history under the inert DEFAULT slot — the
  // record cannot name the server that settled it (§13.41).
  1: (data) => {
    const history: ServerHistory = {
      highWaterVersion:
        typeof data.highWaterVersion === 'number' && Number.isFinite(data.highWaterVersion) && data.highWaterVersion >= 0
          ? Math.floor(data.highWaterVersion)
          : 0,
      snapshot:
        (data.snapshot !== null && typeof data.snapshot === 'object' ? data.snapshot : {}) as Record<
          string,
          SnapshotEntry
        >,
      reclaimEpochAt:
        typeof data.reclaimEpochAt === 'number' && Number.isFinite(data.reclaimEpochAt) && data.reclaimEpochAt >= 0
          ? Math.floor(data.reclaimEpochAt)
          : null,
    };
    return { ...data, schema: 2, history: { [DEFAULT_HISTORY_KEY]: history } };
  },
};

export function migrate(raw: unknown): unknown {
  if (raw === null || typeof raw !== 'object') return raw;
  const data = raw as Record<string, unknown>;
  // The version a record CARRIES: absent or unreadable predates the schema
  // discipline itself — that is pre-schema (0), and the ladder stamps it.
  const version = data.schema;
  const at =
    typeof version === 'number' && Number.isInteger(version) && version >= 0 ? version : 0;
  if (at > SCHEMA_VERSION) {
    return raw; // newer than this build: not ours to downgrade
  }
  let current = data;
  for (let from = at; from < SCHEMA_VERSION; from += 1) {
    const step = MIGRATIONS[from];
    if (step === undefined) {
      // A gap in the ladder cannot happen while every bump appends a rung;
      // if it ever does, stop rather than guess a shape.
      throw new Error(`no data.json migration from schema ${from}`);
    }
    current = step(current);
  }
  return current;
}

export interface Settings {
  serverUrl: string;
  username: string;
  autoSync: boolean;
  rememberKey: boolean;
}

export interface SessionState {
  token: string;
  /**
   * The server that ISSUED this token (review P1): credentials are bound
   * to their issuer and a run pins this endpoint — a settings flip mid-life
   * must never resend the bearer token to a different host. A record
   * without an issuer is a pre-binding session from an older build: it is
   * not usable (no endpoint may be assumed on its behalf), and the vault
   * reopen prompts for the login again to capture the binding.
   */
  serverUrl: string;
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
  /**
   * The server-scoped sync history (v2, review P1): keyed by the
   * ISSUING server's normalized URL. One device's relationship with one
   * server; switching servers switches history with it, so a snapshot
   * decided on server A is never adjudicated against server B's
   * manifest.
   */
  history: Record<string, ServerHistory>;
  pendingSelections: Record<string, boolean>;
}

/** The storage seam: Obsidian's loadData/saveData in the plugin, memory in tests. */
export interface Persistence {
  load(): Promise<unknown | null>;
  save(data: PluginData): Promise<void>;
}

/**
 * A data.json written by a NEWER build (a downgraded plugin): this build
 * refuses the record outright (review P2) — normalization cannot invent
 * fields it does not know, and the previous behavior of "leave as found
 * in memory, persist the normalized shape" rewrote the file as this
 * build's schema, erasing every field the newer build had added. The
 * caller must not save anything built from it.
 */
export class UnsupportedSchemaError extends Error {
  constructor(readonly found: number) {
    super(`data.json carries schema ${found}, newer than this build's ${SCHEMA_VERSION}`);
    this.name = 'UnsupportedSchemaError';
  }
}

/**
 * One server's history, pinned by a run (§13.37's discipline, for
 * state): all reads and writes route to `history[issuer]` — never
 * through the current session, so a mid-run sign-in to another server
 * cannot swap the slice under a paused run's feet. `pendingSelections`
 * are VAULT decisions and stay top-level: the §13.35 value-armed
 * consume stays honest whatever server the run settles against.
 */
class IssuerHistory implements HistoryView {
  constructor(
    private readonly store: PluginState,
    readonly issuer: string,
  ) {}

  private peek(d: PluginData): ServerHistory | null {
    return d.history[this.issuer] ?? null;
  }

  private ensure(d: PluginData): ServerHistory {
    let slot = d.history[this.issuer];
    if (slot === undefined) {
      slot = { highWaterVersion: 0, snapshot: {}, reclaimEpochAt: null };
      d.history[this.issuer] = slot;
    }
    return slot;
  }

  get snapshot(): Record<string, SnapshotEntry> {
    const slot = this.peek(this.raw());
    const out: Record<string, SnapshotEntry> = {};
    if (slot !== null) {
      for (const [path, entry] of Object.entries(slot.snapshot)) {
        out[path] = { ...entry };
      }
    }
    return out;
  }

  get highWaterVersion(): number {
    return this.peek(this.raw())?.highWaterVersion ?? 0;
  }

  get reclaimEpochAt(): number | null {
    return this.peek(this.raw())?.reclaimEpochAt ?? null;
  }

  /**
   * ONE write (§13.15): this server's snapshot and high-water mark, and
   * the value-armed consume of pendings (§13.35) — an intent leaves only
   * when it still equals the value the plan acted on.
   */
  async settle(
    snapshot: Record<string, SnapshotEntry>,
    highWaterVersion: number,
    consumedPending: Array<[string, boolean | null]>,
  ): Promise<void> {
    await this.store.update((d) => {
      const slot = this.ensure(d);
      slot.snapshot = {};
      for (const [path, entry] of Object.entries(snapshot)) {
        slot.snapshot[path] = { ...entry };
      }
      slot.highWaterVersion = highWaterVersion;
      for (const [path, intent] of consumedPending) {
        if (d.pendingSelections[path] === intent) {
          delete d.pendingSelections[path];
        }
      }
    });
  }

  /** Adopt this server's storage-clock epoch (§13.29) — one write, this slot only. */
  async adoptReclaimEpoch(at: number): Promise<void> {
    await this.store.update((d) => {
      this.ensure(d).reclaimEpochAt = at;
    });
  }

  /** The raw data — PluginState's single in-memory copy. */
  private raw(): PluginData {
    return this.store.raw();
  }
}

export class PluginState {
  private constructor(
    private readonly persistence: Persistence,
    private data: PluginData,
  ) {}

  static async load(persistence: Persistence): Promise<PluginState> {
    // Reject unsupported schemas BEFORE anything else (review P2): not
    // migrate, not normalize, and above all not the immediate save below —
    // an older build must never rewrite a newer record, or the fields it
    // does not recognize are gone the moment the plugin loads.
    const raw = await persistence.load();
    if (raw !== null && typeof raw === 'object') {
      const version = (raw as Record<string, unknown>).schema;
      if (typeof version === 'number' && Number.isInteger(version) && version > SCHEMA_VERSION) {
        throw new UnsupportedSchemaError(version);
      }
    }
    // Migrations run before normalization (M5); the normalized result is
    // persisted immediately so a fresh deviceId (or a migrated shape) cannot
    // regress on every boot.
    const data = normalize(migrate(raw));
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

  /**
   * The single in-memory copy — the per-issuer views read through this
   * (writes must go through `update`/`settle`, never this: one mutation,
   * one save).
   */
  raw(): PluginData {
    return this.data;
  }

  /**
   * The last-synced settlement, per path (plan §6) — the DEFAULT slot's
   * projection (the pre-binding rest state; tests). A live run reads its
   * own server's `HistoryView`.
   */
  get snapshot(): Record<string, SnapshotEntry> {
    return this.historyFor(DEFAULT_HISTORY_KEY).snapshot;
  }

  /** The selection staging the next run consumes (plan §8). */
  get pendingSelections(): Record<string, boolean> {
    return { ...this.data.pendingSelections };
  }

  /** The DEFAULT slot's high-water mark (tests, rest state). */
  get highWaterVersion(): number {
    return this.historyFor(DEFAULT_HISTORY_KEY).highWaterVersion;
  }

  /** The DEFAULT slot's recovery epoch (§13.28) — null until observed. */
  get reclaimEpochAt(): number | null {
    return this.historyFor(DEFAULT_HISTORY_KEY).reclaimEpochAt;
  }

  /**
   * One server's history (review P1, §13.39): the projection one run
   * lives inside. The key follows §13.30's shared `normalizeServerUrl`
   * rule — `https://host` and `https://host/` are ONE server — so
   * homophone spellings can never grow two slots and drift.
   */
  historyFor(issuer: string): HistoryView {
    const key = issuer === DEFAULT_HISTORY_KEY ? DEFAULT_HISTORY_KEY : normalizeServerUrl(issuer) ?? issuer;
    return new IssuerHistory(this, key);
  }

  /**
   * The engine's post-run settlement on the DEFAULT slot — the §13.15
   * single-write discipline and §13.35's value-armed consume, exactly as
   * the view's settle; see `HistoryView`.
   */
  async settle(
    snapshot: Record<string, SnapshotEntry>,
    highWaterVersion: number,
    consumedPending: Array<[string, boolean | null]>,
  ): Promise<void> {
    await this.historyFor(DEFAULT_HISTORY_KEY).settle(snapshot, highWaterVersion, consumedPending);
  }

  /** Record an adopted recovery epoch (§13.29) on the DEFAULT slot. */
  async adoptReclaimEpoch(at: number): Promise<void> {
    await this.historyFor(DEFAULT_HISTORY_KEY).adoptReclaimEpoch(at);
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
   * for the password again. The issuer (review P1) is captured at
   * handshake time and rides the record: the token never travels to any
   * server but the one that issued it.
   */
  async storeCredentials(token: string, keys: DerivedKeys, serverUrl: string): Promise<void> {
    const remember = this.data.settings.rememberKey;
    await this.update((d) => {
      d.session = remember ? { token, serverUrl } : null;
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
  const rec = asRecord(value);
  const token = asString(rec.token);
  const serverUrl = asString(rec.serverUrl);
  // The issuer binding (review P1) is part of the credential: a token
  // without its issuing server would have to be sent SOMEWHERE, and any
  // somewhere is a leak. Such a record is a pre-binding leftover — the
  // user logs in once more and the fresh record carries the binding.
  return token && serverUrl ? { token, serverUrl } : null;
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
    // §13.44: remembering is an OPT-IN, never a default. The default-ON
    // of root §13.3 put both decryption keys and the bearer token in
    // data.json on every fresh install — a credentials-at-rest posture
    // nobody had agreed to. Absent/never-touched = off: the pair below
    // is discarded at load, nothing credentialed sleeps on disk, and a
    // reopen prompts for the password. The cost is one re-login for
    // records written under the old default (nothing is destroyed —
    // the fields just stop being trusted); users who want persistence
    // flip the settings tab's toggle on.
    rememberKey: asBool(stored.rememberKey, false),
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
    history: normalizeHistory(rec.history),
    pendingSelections: normalizePendingSelections(rec.pendingSelections),
  };
}

/** The server-scoped history block (v2): every slot coerced, never trusted. */
function normalizeHistory(value: unknown): Record<string, ServerHistory> {
  const out: Record<string, ServerHistory> = {};
  for (const [issuer, raw] of Object.entries(asRecord(value))) {
    const rec = asRecord(raw);
    out[issuer] = {
      highWaterVersion: asCount(rec.highWaterVersion),
      snapshot: normalizeSnapshot(rec.snapshot),
      reclaimEpochAt: asEpoch(rec.reclaimEpochAt),
    };
  }
  return out;
}

/** The recovery epoch (§13.28): a finite non-negative count or nothing observed yet. */
function asEpoch(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.floor(value) : null;
}
