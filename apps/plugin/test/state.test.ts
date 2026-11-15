import { beforeEach, describe, expect, it } from 'vitest';

import { PluginState, SCHEMA_VERSION } from '../src/state';
import { MemoryPersistence } from './fixtures';

// data.json v1 (plan §6): the schema is frozen, the defaults are decided
// (autoSync ON, rememberKey ON — root §13.3/§13.7), the deviceId is 8 hex
// and persisted on first load, and the session follows the remember policy.

describe('PluginState', () => {
  it('bootstraps every default from an empty data.json', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);

    expect(state.settings).toEqual({
      serverUrl: '',
      username: '',
      autoSync: true,
      rememberKey: true,
    });
    expect(state.deviceId).toMatch(/^[0-9a-f]{8}$/);
    expect(state.session).toBeNull();

    // And the normalized document is persisted immediately…
    expect(persistence.saveCount).toBe(1);
    const stored = persistence.data as { schema: number };
    expect(stored.schema).toBe(SCHEMA_VERSION);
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
    const wiped = persistence.data as { session: unknown; keys: unknown; highWaterVersion: number };
    expect(wiped.session).toBeNull();
    expect(wiped.keys).toBeNull();
    // unknown-normalized fields: snapshot/highWater survive round-trips
    expect(wiped.highWaterVersion).toBe(7);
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
    expect(state.settings).toEqual({ serverUrl: '', username: '', autoSync: true, rememberKey: true });
    expect(state.deviceId).toMatch(/^[0-9a-f]{8}$/); // regenerated: persisted immediately
    expect(state.session).toBeNull();
    expect((persistence.data as { pendingSelections: Record<string, unknown> }).pendingSelections).toEqual({ 'a.md': true });
  });

  it('stores the token+keys pair under the remember policy — ONE write, both halves (P1)', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);
    const KEYS = { blobKey: 'blob-1', manifestKey: 'manifest-1' };

    await state.storeCredentials('token-1', KEYS);
    expect(state.session).toEqual({ token: 'token-1' });
    expect(state.keys).toEqual(KEYS);
    expect(persistence.data).toMatchObject({ session: { token: 'token-1' }, keys: KEYS });

    // the pair persists atomically: one write moves both halves
    const before = persistence.saveCount;
    await state.storeCredentials('token-2', KEYS);
    expect(persistence.saveCount).toBe(before + 1);
    expect(persistence.data).toMatchObject({ session: { token: 'token-2' }, keys: KEYS });

    // remember off: the pair lives in process memory only (held by the
    // plugin, never here) — nothing at rest, same as before the split-flew
    await state.setSettings({ rememberKey: false });
    await state.storeCredentials('token-3', KEYS);
    expect(state.session).toBeNull();
    expect(state.keys).toBeNull();
  });

  it('logout wipes the token + keys together; a none-write keeps the rest', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);

    await state.storeCredentials('token-1', { blobKey: 'blob-1', manifestKey: 'manifest-1' });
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

    await state.storeCredentials('token-x', { blobKey: 'blob-x', manifestKey: 'manifest-x' });
    expect((persistence.data as { session: unknown }).session).toEqual({ token: 'token-x' });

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
    await state.storeCredentials('token-y', { blobKey: 'blob-y', manifestKey: 'manifest-y' });
    expect((persistence.data as { session: unknown }).session).toEqual({ token: 'token-y' });
  });

  it('update() writes through on every mutation', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);

    expect(persistence.saveCount).toBe(1);
    await state.update((d) => {
      d.highWaterVersion = 42;
    });
    expect(persistence.saveCount).toBe(2);
    expect((persistence.data as { highWaterVersion: number }).highWaterVersion).toBe(42);
  });
});
