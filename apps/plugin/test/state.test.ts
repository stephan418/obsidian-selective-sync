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

  it('respects stored settings and kept booleans', async () => {
    const persistence = new MemoryPersistence();
    persistence.data = {
      schema: 1,
      settings: { serverUrl: 'https://sync.lan:8420', username: 'alice', autoSync: false, rememberKey: false },
      deviceId: '1a2b3c4d',
      session: { token: 'tok' },
      keys: null,
      highWaterVersion: 7,
      snapshot: {},
      pendingSelections: {},
    };

    const state = await PluginState.load(persistence);
    expect(state.settings.serverUrl).toBe('https://sync.lan:8420');
    expect(state.settings.autoSync).toBe(false);
    expect(state.settings.rememberKey).toBe(false);
    expect(state.deviceId).toBe('1a2b3c4d');
    expect(state.session).toEqual({ token: 'tok' });
    // unknown-normalized fields: snapshot/highWater survive round-trips
    await state.setSettings({ username: 'alice2' });
    const stored = persistence.data as { highWaterVersion: number; settings: { username: string } };
    expect(stored.highWaterVersion).toBe(7);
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

  it('stores the session token only under the remember policy', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);

    await state.storeSession('token-alpha');
    expect(state.session).toEqual({ token: 'token-alpha' });
    expect((persistence.data as { session: unknown }).session).toEqual({ token: 'token-alpha' });

    await state.setSettings({ rememberKey: false });
    await state.storeSession('token-beta');
    expect(state.session).toBeNull(); // process memory only — nothing at rest

    await state.setSettings({ rememberKey: true });
    await state.storeSession('token-gamma');
    await state.clearSession();
    expect(state.session).toBeNull();
    expect((persistence.data as { session: unknown }).session).toBeNull();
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
