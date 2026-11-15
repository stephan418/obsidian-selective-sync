import { beforeEach, describe, expect, it } from 'vitest';
import type { App, PluginManifest } from 'obsidian';

import SelectiveSyncPlugin from '../src/main';
import type { AuthSession } from '../src/auth';
import { b64UrlEncode } from '../src/crypto';
import { Notice } from './mock-obsidian';
import { StubTransport } from './fixtures';

// The sign-in lifecycle races (review P1): login persisted the token and
// the keys as two writes, so a logout landing between them left half the
// pair at rest — and a login completing AFTER logout wrote both back. The
// plugin class runs here against the mock host (in-memory data.json +
// recorded Transport), driven through the private seams the host drives.

const EXPORT_KEY = b64UrlEncode(new Uint8Array(Array.from({ length: 64 }, (_, i) => (i * 11) % 256)));
const BASE = 'http://127.0.0.1:8420'; // loopback http — through the P1 transport gate

function makePlugin(responses: Array<Partial<import('../src/http').TransportResponse>> = []): {
  plugin: SelectiveSyncPlugin;
  stub: StubTransport;
} {
  const stub = new StubTransport(responses);
  const plugin = new SelectiveSyncPlugin(
    null as unknown as App,
    {} as unknown as PluginManifest,
    stub,
  );
  return { plugin, stub };
}

/** The private seams the tests drive — the host's own call paths. */
type Seams = {
  performHandshake(run: () => Promise<AuthSession>): Promise<void>;
  logout(): Promise<void>;
  session: AuthSession | null;
  keys: DerivedLike | null;
  store: import('../src/state').PluginState;
};
type DerivedLike = { blobKey: string; manifestKey: string };

function seams(plugin: SelectiveSyncPlugin): Seams {
  return plugin as unknown as Seams;
}

async function disk(plugin: SelectiveSyncPlugin): Promise<{
  session: { token: string } | null;
  keys: { blobKey: string; manifestKey: string } | null;
}> {
  return (await plugin.loadData()) as { session: { token: string } | null; keys: DerivedLike | null };
}

const session = (token: string): AuthSession => ({ token, exportKey: EXPORT_KEY });

describe('sign-in lifecycle (main.ts, review P1)', () => {
  beforeEach(() => {
    Notice.reset();
  });

  it('persists the token + keys pair in one go — and derives the keys from the export key', async () => {
    const { plugin } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await s.store.setSettings({ serverUrl: BASE });

    await s.performHandshake(() => Promise.resolve(session('token-1')));

    const atRest = await disk(plugin);
    expect(atRest.session?.token).toBe('token-1');
    expect(atRest.keys?.blobKey).toMatch(/^[A-Za-z0-9+/]{43}=$/); // a real HKDF emit
    expect(Notice.messages).toContain('Logged in.');
  });

  it('a login completing after logout stores nothing — the fresh token is revoked instead (the reproduction)', async () => {
    const { plugin, stub } = makePlugin([{ status: 204 }, { status: 204 }]);
    await plugin.onload();
    const s = seams(plugin);
    await s.store.setSettings({ serverUrl: BASE });

    // a session is live; the user opens the login prompt again (the
    // whoami-driven re-login path), and the server is slow
    await s.performHandshake(() => Promise.resolve(session('token-a')));
    let finishLogin!: (value: AuthSession) => void;
    const loginInFlight = new Promise<AuthSession>((resolve) => {
      finishLogin = resolve;
    });
    const handshakeB = s.performHandshake(() => loginInFlight);

    // the user logs out while B is in flight
    await s.logout();
    expect((await disk(plugin)).session).toBeNull();
    expect(Notice.messages).toContain('Logged out.');
    expect(stub.requests.map((r) => r.headers.Authorization)).toEqual(['Bearer token-a']);

    // NOW the login completes — the exact race window of the finding
    finishLogin(session('token-fresh'));
    await handshakeB;

    // nothing returned to disk, and the orphan token was revoked server-side
    const atRest = await disk(plugin);
    expect(atRest.session).toBeNull();
    expect(atRest.keys).toBeNull();
    expect(s.session).toBeNull();
    expect(s.keys).toBeNull();
    expect(stub.requests.map((r) => r.headers.Authorization)).toEqual([
      'Bearer token-a',
      'Bearer token-fresh',
    ]);
    expect(Notice.messages).toContain('Sign-in cancelled — you logged out while it was running.');
    // only the pre-logout session A announced itself — the orphan never did
    expect(Notice.messages.filter((m) => m === 'Logged in.')).toHaveLength(1);
    expect(Notice.messages[Notice.messages.length - 1]).toBe(
      'Sign-in cancelled — you logged out while it was running.',
    );
  });

  it('a logout landing mid-save heals the at-rest state — the pair cannot come back', async () => {
    const { plugin, stub } = makePlugin([{ status: 204 }]);
    await plugin.onload();
    const s = seams(plugin);
    await s.store.setSettings({ serverUrl: BASE });

    // stall the plugin's persistence write so logout can land inside it
    let releaseSave!: () => void;
    const saveGate = new Promise<void>((resolve) => {
      releaseSave = resolve;
    });
    let gated = false;
    const host = plugin as unknown as { saveData(data: unknown): Promise<void> };
    const realSave = host.saveData.bind(plugin);
    host.saveData = async (data: unknown): Promise<void> => {
      if (!gated) {
        gated = true;
        await saveGate; // the credential write hangs mid-flight
      }
      await realSave(data);
    };

    const handshake = s.performHandshake(() => Promise.resolve(session('token-b')));
    while (!gated) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }

    const loggingOut = s.logout(); // lands while the pair's write hangs
    releaseSave();
    await Promise.all([loggingOut, handshake]);

    const atRest = await disk(plugin);
    expect(atRest.session).toBeNull();
    expect(atRest.keys).toBeNull();
    expect(s.session).toBeNull();
    expect(stub.requests.map((r) => r.headers.Authorization)).toEqual(['Bearer token-b']);
    expect(Notice.messages).toContain('Logged out.');
    expect(Notice.messages).not.toContain('Logged in.');
  });
});
