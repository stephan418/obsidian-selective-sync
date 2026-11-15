import { beforeEach, describe, expect, it } from 'vitest';

import { PluginState, SCHEMA_VERSION, UnsupportedSchemaError, migrate } from '../src/state';
import { MemoryPersistence } from './fixtures';

// data.json v1 (plan §6): the schema is frozen, the defaults are decided
// (autoSync ON — root §13.3/§13.7; rememberKey OFF — §13.44 supersedes
// the old default-on: credentials at rest are an opt-in), the deviceId
// is 8 hex and persisted on first load, and the session follows the
// remember policy.

describe('PluginState', () => {
  it('bootstraps every default from an empty data.json', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);

    expect(state.settings).toEqual({
      serverUrl: '',
      username: '',
      autoSync: true,
      // §13.44: remembering is opt-in — a fresh install keeps nothing
      // credentialed at rest; the settings tab's toggle is the opt-in
      rememberKey: false,
    });
    expect(state.deviceId).toMatch(/^[0-9a-f]{8}$/);
    expect(state.session).toBeNull();

    // And the normalized document is persisted immediately…
    expect(persistence.saveCount).toBe(1);
    const stored = persistence.data as { schema: number };
    expect(stored.schema).toBe(SCHEMA_VERSION);
  });

  it('an old-default data.json wakes credential-free — the absent policy is remember-OFF now (§13.44)', async () => {
    // A record written under the pre-§13.44 build: the user never touched
    // the (then default-on) remember policy, and both decryption keys and
    // the bearer token rest in data.json. The load must treat the absent
    // policy as OFF — the pair is discarded and the rewrite persists the
    // wipe, so the stale copy cannot survive a downgraded default either.
    const persistence = new MemoryPersistence();
    const KEYS = { blobKey: 'blob-1', manifestKey: 'manifest-1' };
    persistence.data = {
      schema: 2,
      settings: { serverUrl: 'https://sync.lan:8420', username: 'alice', autoSync: true },
      deviceId: 'cafe0001',
      session: { token: 'bearer-at-rest', serverUrl: 'https://sync.lan:8420' },
      keys: KEYS,
      history: {},
      pendingSelections: {},
    };

    const state = await PluginState.load(persistence);

    expect(state.settings.rememberKey).toBe(false);
    expect(state.session).toBeNull(); // not restored while the policy is off
    expect(state.keys).toBeNull();
    // claim the review filed: nothing credentialed sleeps at rest —
    // load()'s immediate normalized save rewrites the file without them
    const stored = persistence.data as { session: unknown; keys: unknown; settings: { rememberKey: boolean } };
    expect(stored.session).toBeNull();
    expect(stored.keys).toBeNull();
    expect(stored.settings.rememberKey).toBe(false);
    // an EXPLICIT opt-in from the old build still holds: only the absent
    // field flips — 'true' in the settings reads as true and the pair rides
    persistence.data = {
      ...(persistence.data as Record<string, unknown>),
      settings: { serverUrl: 'https://sync.lan:8420', username: 'alice', autoSync: true, rememberKey: true },
      session: { token: 'bearer-at-rest', serverUrl: 'https://sync.lan:8420' },
      keys: KEYS,
    };
    const optedIn = await PluginState.load(persistence);
    expect(optedIn.settings.rememberKey).toBe(true);
    expect(optedIn.session).toEqual({ token: 'bearer-at-rest', serverUrl: 'https://sync.lan:8420' });
    expect(optedIn.keys).toEqual(KEYS);
  });

  it('keeps the deviceId stable across reloads', async () => {
    const persistence = new MemoryPersistence();
    const first = await PluginState.load(persistence);
    const second = await PluginState.load(persistence);

    expect(second.deviceId).toBe(first.deviceId);
  });

  it('respects stored settings, and discards credentials found with remember key off (P1)', async () => {
    const persistence = new MemoryPersistence();
    persistence.data = {
      schema: 1,
      settings: { serverUrl: 'https://sync.lan:8420', username: 'alice', autoSync: false, rememberKey: false },
      deviceId: '1a2b3c4d',
      session: { token: 'tok' },
      keys: { blobKey: 'blob', manifestKey: 'manifest' },
      highWaterVersion: 7,
      snapshot: {},
      pendingSelections: {},
    };

    const state = await PluginState.load(persistence);
    expect(state.settings.serverUrl).toBe('https://sync.lan:8420');
    expect(state.settings.autoSync).toBe(false);
    expect(state.settings.rememberKey).toBe(false);
    expect(state.deviceId).toBe('1a2b3c4d');
    // nothing credentialed is restored while remember key is off…
    expect(state.session).toBeNull();
    expect(state.keys).toBeNull();
    // …and load's normalized save rewrites the stale disk copy away
    // v2's migration parked the flat history under the DEFAULT slot (this
    // record's pre-binding session could name no issuer) — it round-trips
    const wiped = persistence.data as {
      session: unknown;
      keys: unknown;
      history: Record<string, { highWaterVersion: number }>;
    };
    expect(wiped.session).toBeNull();
    expect(wiped.keys).toBeNull();
    expect(wiped.history[''].highWaterVersion).toBe(7);
    await state.setSettings({ username: 'alice2' });
    const stored = persistence.data as { settings: { username: string } };
    expect(stored.settings.username).toBe('alice2');
  });

  it('drops garbage rather than trusting it (parser hardening)', async () => {
    const persistence = new MemoryPersistence();
    persistence.data = {
      schema: 'nope',
      settings: { serverUrl: 13, username: null, autoSync: 'yes', rememberKey: undefined },
      deviceId: 'not-hex!',
      session: { token: '' },
      keys: { blobKey: 'only-half' },
      highWaterVersion: -3,
      snapshot: { 'p.md': { id: 'x' } },
      pendingSelections: { 'a.md': true, 'b.md': 'yes' },
    };

    const state = await PluginState.load(persistence);
    expect(state.settings).toEqual({ serverUrl: '', username: '', autoSync: true, rememberKey: false });
    expect(state.deviceId).toMatch(/^[0-9a-f]{8}$/); // regenerated: persisted immediately
    expect(state.session).toBeNull();
    expect((persistence.data as { pendingSelections: Record<string, unknown> }).pendingSelections).toEqual({ 'a.md': true });
    // the recovery epoch (§13.28): absent from an older data.json → null
    // (the engine captures it on first observation); garbage → null too —
    // v2 parks it in the DEFAULT history slot
    expect(state.reclaimEpochAt).toBeNull();
    expect((persistence.data as { history: Record<string, { reclaimEpochAt: number | null }> }).history[''].reclaimEpochAt).toBeNull();
  });

  it('normalizes the recovery epoch (§13.28): a valid count survives, garbage reads null', async () => {
    const persistence = new MemoryPersistence();
    persistence.data = { schema: 1, reclaimEpochAt: 1_700_000_000 };
    const state = await PluginState.load(persistence);
    expect(state.reclaimEpochAt).toBe(1_700_000_000);

    persistence.data = { schema: 1, reclaimEpochAt: 'yesterday' };
    expect((await PluginState.load(persistence)).reclaimEpochAt).toBeNull();

    persistence.data = { schema: 1, reclaimEpochAt: -3 };
    expect((await PluginState.load(persistence)).reclaimEpochAt).toBeNull();
  });

  it('stores the token+keys pair under the remember policy — ONE write, both halves (P1)', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);
    const KEYS = { blobKey: 'blob-1', manifestKey: 'manifest-1' };
    await state.setSettings({ rememberKey: true }); // §13.44: the opt-in, explicit — nothing lands at rest by default

    await state.storeCredentials('token-1', KEYS, 'https://issuer.example');
    expect(state.session).toEqual({ token: 'token-1', serverUrl: 'https://issuer.example' });
    expect(state.keys).toEqual(KEYS);
    expect(persistence.data).toMatchObject({ session: { token: 'token-1' }, keys: KEYS });

    // the pair persists atomically: one write moves both halves
    const before = persistence.saveCount;
    await state.storeCredentials('token-2', KEYS, 'https://issuer.example');
    expect(persistence.saveCount).toBe(before + 1);
    expect(persistence.data).toMatchObject({ session: { token: 'token-2' }, keys: KEYS });

    // remember off: the pair lives in process memory only (held by the
    // plugin, never here) — nothing at rest, same as before the split-flew
    await state.setSettings({ rememberKey: false });
    await state.storeCredentials('token-3', KEYS, 'https://issuer.example');
    expect(state.session).toBeNull();
    expect(state.keys).toBeNull();
  });

  it('logout wipes the token + keys together; a none-write keeps the rest', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);

    await state.storeCredentials('token-1', { blobKey: 'blob-1', manifestKey: 'manifest-1' }, 'https://issuer.example');
    await state.clearSession();
    expect(state.session).toBeNull();
    expect(state.keys).toBeNull();
    const stored = persistence.data as { session: unknown; keys: unknown };
    expect(stored.session).toBeNull();
    expect(stored.keys).toBeNull();
  });

  it('wipes at-rest credentials the moment "remember key" turns off (P1)', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);
    await state.setSettings({ rememberKey: true }); // stage the pair the explicit way (§13.44)

    await state.storeCredentials('token-x', { blobKey: 'blob-x', manifestKey: 'manifest-x' }, 'https://issuer.example');
    expect((persistence.data as { session: unknown }).session).toEqual({ token: 'token-x', serverUrl: 'https://issuer.example' });

    await state.setSettings({ rememberKey: false });
    expect(state.session).toBeNull();
    expect(state.keys).toBeNull();
    const stored = persistence.data as { session: unknown; keys: unknown; settings: { rememberKey: boolean } };
    expect(stored.session).toBeNull(); // not just shadowed in memory — gone from disk
    expect(stored.keys).toBeNull();
    expect(stored.settings.rememberKey).toBe(false);

    // flipping it back on resurrects nothing; only a fresh login stores again
    await state.setSettings({ rememberKey: true });
    const revived = persistence.data as { session: unknown; keys: unknown };
    expect(revived.session).toBeNull();
    expect(revived.keys).toBeNull();
    await state.storeCredentials('token-y', { blobKey: 'blob-y', manifestKey: 'manifest-y' }, 'https://issuer.example');
    expect((persistence.data as { session: unknown }).session).toEqual({ token: 'token-y', serverUrl: 'https://issuer.example' });
  });

  it('update() writes through on every mutation', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);

    expect(persistence.saveCount).toBe(1);
    await state.update((d) => {
      d.pendingSelections['ping.md'] = true;
    });
    expect(persistence.saveCount).toBe(2);
    expect((persistence.data as { pendingSelections: Record<string, boolean> }).pendingSelections).toEqual({
      'ping.md': true,
    });
  });

  it('migrate: a pre-schema draft climbs the ladder — the schema field is stamped, nothing else moves', () => {
    const out = migrate({ settings: { serverUrl: 'http://127.0.0.1:8080' } }) as {
      schema: number;
      settings: { serverUrl: string };
    };
    expect(out.schema).toBe(SCHEMA_VERSION);
    expect(out.settings.serverUrl).toBe('http://127.0.0.1:8080');
    // garbage and negative versions count as pre-schema: the ladder starts at 0
    expect((migrate({ schema: 'garbage' }) as { schema: number }).schema).toBe(SCHEMA_VERSION);
    expect((migrate({ schema: -3 }) as { schema: number }).schema).toBe(SCHEMA_VERSION);
  });

  it('migrate: a current record passes through untouched — and a NEWER one is left exactly alone', () => {
    const current = { schema: SCHEMA_VERSION, marker: 'keep' };
    expect(migrate(current)).toBe(current); // identity: no copy, no mutation
    const newer = { schema: SCHEMA_VERSION + 1, whatever: true };
    expect(migrate(newer)).toBe(newer); // a downgraded plugin rewrites nothing
    expect(migrate('null-ish garbage')).toBe('null-ish garbage'); // not an object
    expect(migrate(null)).toBeNull();
  });

  it('load persists the migrated shape — a pre-schema file becomes a current one on boot', async () => {
    const persistence = new MemoryPersistence();
    persistence.data = { settings: { serverUrl: 'http://127.0.0.1:9999', username: 'aged-device' } };
    const state = await PluginState.load(persistence);
    expect(state.settings.username).toBe('aged-device');
    const stored = persistence.data as { schema: number; settings: { serverUrl: string } };
    expect(stored.schema).toBe(SCHEMA_VERSION); // the migration landed on disk
    expect(stored.settings.serverUrl).toBe('http://127.0.0.1:9999');
  });

  it('load REJECTS a newer schema before anything saves — a downgraded build never rewrites the file (P2)', async () => {
    // the review's reproduction: loading a schema-2 data.json used to
    // normalize it to schema 1 and persist — erasing every field the
    // newer build had written. The refusal now comes FIRST.
    const persistence = new MemoryPersistence();
    persistence.data = {
      schema: SCHEMA_VERSION + 1,
      fieldsTheNewerBuildWrote: { some: 'unknown shape' },
      settings: { serverUrl: 'https://srv.example' },
    };
    await expect(PluginState.load(persistence)).rejects.toBeInstanceOf(UnsupportedSchemaError);
    expect(persistence.data).toEqual({
      schema: SCHEMA_VERSION + 1,
      fieldsTheNewerBuildWrote: { some: 'unknown shape' },
      settings: { serverUrl: 'https://srv.example' },
    }); // EXACTLY what the newer build wrote — no migrate, no normalize, no save
    expect(persistence.saveCount).toBe(0);
  });

  it("v1 history parks under the DEFAULT slot — the record cannot name the server that settled it (§13.41)", async () => {
    // the review's reproduction of the guessed-attachment hole: in v1,
    // sync A, then LOG IN to B without ever syncing B; the flat truth on
    // disk is still A's, but the SESSION names B — and attaching the
    // history to the session's issuer handed A's stale deletions to B's
    // first run. The session names the last LOGIN, not the last RUN:
    // the migration parks ALL v1 history, whatever the record claims.
    const persistence = new MemoryPersistence();
    persistence.data = {
      schema: 1,
      settings: { serverUrl: 'https://b.example', username: 'alice' },
      deviceId: '1a2b3c4d',
      session: { token: 'tok', serverUrl: 'https://b.example' }, // the last LOGIN was B…
      keys: { blobKey: 'bk', manifestKey: 'mk' },
      highWaterVersion: 5, // …but this truth was settled on SOME server v1 cannot name
      snapshot: { 'notes/k.md': { id: 'a'.repeat(64), hash: 'b'.repeat(64), version: 4, rev: 'c'.repeat(64) } },
      pendingSelections: { 'notes/w.md': true },
      reclaimEpochAt: 1_700_000_000,
    };
    const state = await PluginState.load(persistence);

    // NO server slot is born from the session's issuer: even the
    // explicitly-bound B reads empty — B's first run adjudicates fresh
    const b = state.historyFor('https://b.example');
    expect(b.highWaterVersion).toBe(0);
    expect(b.snapshot).toEqual({});
    expect(b.reclaimEpochAt).toBeNull();
    // the parked truth survives on disk under the DEFAULT slot, inert
    const parked = state.historyFor('');
    expect(parked.highWaterVersion).toBe(5);
    expect(parked.snapshot['notes/k.md']).toMatchObject({ version: 4 });
    expect(parked.reclaimEpochAt).toBe(1_700_000_000);
    const stored = persistence.data as { history: Record<string, { highWaterVersion: number }> };
    expect(stored.history[''].highWaterVersion).toBe(5);
    expect(stored.history['https://b.example']).toBeUndefined();
    // intents are VAULT decisions: they ride the top level, not a server slot
    expect((persistence.data as { pendingSelections: Record<string, boolean> }).pendingSelections).toEqual({
      'notes/w.md': true,
    });
  });

  it('history slots are isolated — settles and adoptions touch their own server only (§13.39)', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);
    const a = state.historyFor('https://a.example');
    const b = state.historyFor('https://b.example');

    await a.settle({ 'notes/plan.md': { id: 'a'.repeat(64), hash: 'b'.repeat(64), version: 2, rev: 'c'.repeat(64) } }, 2, []);
    await a.adoptReclaimEpoch(1_700_000_000);

    expect(a.snapshot['notes/plan.md']).toBeDefined();
    expect(b.snapshot['notes/plan.md']).toBeUndefined(); // B is a different relationship
    expect(b.highWaterVersion).toBe(0);
    expect(b.reclaimEpochAt).toBeNull(); // A's storage clock never floors B's duty

    await b.settle({}, 1, []);
    expect(a.highWaterVersion).toBe(2); // B's settle leaves A's slice alone
    expect(b.highWaterVersion).toBe(1);

    // homophones are ONE server: the trailing-slash spelling of the same
    // URL reads and writes the same slot (§13.30's shared rule)
    const aSlash = state.historyFor('https://a.example/');
    expect(aSlash.highWaterVersion).toBe(2);
    expect(aSlash.snapshot['notes/plan.md']).toBeDefined();
  });
});
