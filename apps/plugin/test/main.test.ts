import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import type { App, PluginManifest } from 'obsidian';

import SelectiveSyncPlugin from '../src/main';
import type { AuthSession } from '../src/auth';
import { b64UrlEncode, deriveKeys, encryptBytes, fileAad, serializeEnvelope, sha256Hex } from '../src/crypto';
import { COLD_START_REQUEST_TIMEOUT_MS } from '../src/http';
import type { Transport } from '../src/http';
import { encryptManifest } from '../src/manifest';
import type { ManifestEntry } from '../src/manifest';
import { DEBOUNCE_MS, REMOTE_POLL_MS } from '../src/triggers';
import type { PluginState } from '../src/state';
import { MockVault, Notice, TFile, Workspace } from './mock-obsidian';
import { StubTransport } from './fixtures';

// The sign-in lifecycle races (review P1): login persisted the token and
// the keys as two writes, so a logout landing between them left half the
// pair at rest — and a login completing AFTER logout wrote both back. The
// plugin class runs here against the mock host (in-memory data.json +
// recorded Transport), driven through the private seams the host drives.
// M5 adds the triggers & surfaces: the debounced watcher (§13.7), the
// startup run, ribbon/command/status bar, and the auto-run notice policy.

const EXPORT_KEY = b64UrlEncode(new Uint8Array(Array.from({ length: 64 }, (_, i) => (i * 11) % 256)));
const BASE = 'http://127.0.0.1:8420'; // loopback http — through the P1 transport gate

function makePlugin(responses: Array<Partial<import('../src/http').TransportResponse>> = []): {
  plugin: SelectiveSyncPlugin;
  stub: StubTransport;
  workspace: Workspace;
  vault: MockVault;
} {
  const stub = new StubTransport(responses);
  const workspace = new Workspace();
  const vault = new MockVault();
  const app = { vault, workspace } as unknown as App;
  const plugin = new SelectiveSyncPlugin(app, {} as unknown as PluginManifest, stub);
  return { plugin, stub, workspace, vault };
}

/** The private seams the tests drive — the host's own call paths. */
type Seams = {
  performHandshake(run: () => Promise<AuthSession>): Promise<void>;
  authService(): import('../src/auth').OpaqueAuth;
  logout(): Promise<void>;
  testConnection(): Promise<void>;
  syncNow(): Promise<void>;
  session: AuthSession | null;
  keys: DerivedLike | null;
  store: import('../src/state').PluginState;
  routeVaultEvent(path: string): void;
  maybeStartupRun(): void;
};
type DerivedLike = { blobKey: string; manifestKey: string };

function seams(plugin: SelectiveSyncPlugin): Seams {
  return plugin as unknown as Seams;
}

async function disk(plugin: SelectiveSyncPlugin): Promise<{
  session: { token: string; serverUrl: string } | null;
  keys: { blobKey: string; manifestKey: string } | null;
}> {
  return (await plugin.loadData()) as { session: { token: string; serverUrl: string } | null; keys: DerivedLike | null };
}

const session = (token: string): AuthSession => ({ token, exportKey: EXPORT_KEY, serverUrl: BASE });

/** A live process session: settings point at the issuer, the session is bound to it. */
async function loggedIn(seams: Seams, token = 'tok'): Promise<void> {
  await seams.store.setSettings({ serverUrl: BASE }); // through the P1 transport gate
  seams.session = session(token);
  seams.keys = await deriveKeys(EXPORT_KEY);
}

describe('sign-in lifecycle (main.ts, review P1)', () => {
  beforeEach(() => {
    Notice.reset();
  });

  it('persists the token + keys pair in one go — and derives the keys from the export key', async () => {
    const { plugin } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await s.store.setSettings({ serverUrl: BASE });
    await s.store.setSettings({ rememberKey: true }); // §13.44: persistence is the explicit opt-in

    await s.performHandshake(() => Promise.resolve(session('token-1')));

    const atRest = await disk(plugin);
    expect(atRest.session?.token).toBe('token-1');
    expect(atRest.session?.serverUrl).toBe(BASE); // the issuer binding rides the stored session (review P1)
    expect(atRest.keys?.blobKey).toMatch(/^[A-Za-z0-9+/]{43}=$/); // a real HKDF emit
    expect(Notice.messages).toContain('Logged in.');
  });

  it('uses a cold-start-sized watchdog for login and registration requests', async () => {
    const { plugin } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await s.store.setSettings({ serverUrl: BASE });

    const service = s.authService() as unknown as { api: { timeoutMs: number } };
    expect(service.api.timeoutMs).toBe(COLD_START_REQUEST_TIMEOUT_MS);
    expect(service.api.timeoutMs).toBe(120_000);
  });

  it('a failed relogin keeps the existing live and persisted session', async () => {
    const { plugin } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await s.store.setSettings({ serverUrl: BASE, rememberKey: true });
    await s.performHandshake(() => Promise.resolve(session('token-a')));
    const before = await disk(plugin);

    await s.performHandshake(() => Promise.reject(new Error('cold start failed')));

    expect(s.session?.token).toBe('token-a');
    expect(s.keys).not.toBeNull();
    expect(await disk(plugin)).toEqual(before);
    expect(Notice.messages.join(' ')).toContain('cold start failed');
  });

  it('a fresh install stores NOTHING at rest — the session is process memory only until the opt-in (§13.44)', async () => {
    // the review's claim: remembering was on by DEFAULT, so both decryption
    // keys and the bearer token landed in data.json without anyone asking.
    // The default is off now: login works, the sync works, and the disk
    // never sees a credential until "Remember key" is flipped on.
    const { plugin } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await s.store.setSettings({ serverUrl: BASE });

    await s.performHandshake(() => Promise.resolve(session('token-fresh')));

    expect(Notice.messages).toContain('Logged in.'); // the login itself is whole
    expect(s.session?.token).toBe('token-fresh'); // the process session works
    expect(s.keys).not.toBeNull(); // and the derived keys work — in memory
    const atRest = await disk(plugin);
    expect(atRest.session).toBeNull(); // nothing credentialed sleeps at rest
    expect(atRest.keys).toBeNull();

    // the opt-in is one toggle away and persists from then on
    await s.store.setSettings({ rememberKey: true });
    await s.performHandshake(() => Promise.resolve(session('token-remembered')));
    const remembered = await disk(plugin);
    expect(remembered.session?.token).toBe('token-remembered');
    expect(remembered.keys).not.toBeNull();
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

  it('log out revokes AT THE ISSUER — a changed URL neither redirects nor swallows the revocation (P1)', async () => {
    // the review's second leg: the old code read the URL from the settings,
    // so the revocation left for the NEW host (a leak, and a revoke that
    // never actually reaches the server that holds the session)
    const { plugin, stub } = makePlugin([{ status: 204 }]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s, 'tok'); // settings: BASE, session bound to BASE
    await s.store.setSettings({ serverUrl: 'https://elsewhere.example' }); // the flip

    await s.logout();

    expect(stub.requests).toHaveLength(1); // exactly one revoke, and it went home
    expect(stub.requests[0].url.startsWith(BASE)).toBe(true);
    expect(stub.requests[0].url).not.toContain('elsewhere');
    expect(stub.requests[0].headers.Authorization).toBe('Bearer tok');
    expect((await disk(plugin)).session).toBeNull();
    expect(Notice.messages).toContain('Logged out.');
  });

  it('test connection on a changed URL refuses — the bound token probes nothing (P1)', async () => {
    // the review's first leg, reproduced on the settings surface: the
    // whoami probe used to carry the token straight to the new URL
    const { plugin, stub } = makePlugin(); // NO canned response: any request fails the cell loudly
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s, 'tok');
    await s.store.setSettings({ serverUrl: 'https://elsewhere.example' });

    await s.testConnection();

    expect(stub.requests).toHaveLength(0); // the probe stayed home
    expect(Notice.messages.join(' ')).toContain('never sent to another server');
  });

  it('test connection against the matching URL probes the issuer and reports (positive twin)', async () => {
    const { plugin, stub } = makePlugin([{ status: 200, text: '{"username":"user"}' }]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s, 'tok');
    await s.store.setSettings({ username: 'user' }); // settings BASE == issuer: bound and matching

    await s.testConnection();

    expect(stub.requests).toHaveLength(1); // the one probe, and it went home
    expect(stub.requests[0].url.startsWith(BASE)).toBe(true);
    expect(stub.requests[0].headers.Authorization).toBe('Bearer tok');
    expect(Notice.messages.join(' ')).toContain('Connected as user.');
  });
});

describe('the wiring (M3): file-menu selection and the sync gate', () => {
  beforeEach(() => {
    Notice.reset();
  });

  it('the file-menu item schedules selection through SelectionOps', async () => {
    const { plugin, workspace } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s); // a tracked phrasing means THIS session's server history (§13.39)

    // untracked → the menu offers sync; firing schedules the intent
    const untrackedMenu = workspace.fireFileMenu('notes/a.md');
    expect(untrackedMenu.items[0].title).toBe('Selective Sync: sync this file');
    untrackedMenu.items[0].fire();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(s.store.pendingSelections['notes/a.md']).toBe(true);

    // a tracked path (the ACTIVE SERVER's snapshot) → the menu offers stop
    await s.store.historyFor(BASE).settle(
      { 'notes/tracked.md': { id: 'a'.repeat(64), hash: 'b'.repeat(64), version: 1, rev: 'c'.repeat(64) } },
      1,
      [],
    );
    const trackedMenu = workspace.fireFileMenu('notes/tracked.md');
    expect(trackedMenu.items[0].title).toBe('Selective Sync: stop syncing this file');
    trackedMenu.items[0].fire();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(s.store.pendingSelections['notes/tracked.md']).toBe(false);
  });

  it('syncNow without a session is a notice, and the engine is never touched', async () => {
    const { plugin } = makePlugin();
    await plugin.onload();

    await seams(plugin).syncNow();

    expect(Notice.messages).toContain('Not logged in — nothing to sync.');
  });

  it('an invalid path from the menu surfaces as a notice, not a crash', async () => {
    const { plugin, workspace } = makePlugin();
    await plugin.onload();

    const menu = workspace.fireFileMenu('../escape.md');
    menu.items[0].fire();
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(Notice.messages.join(' ')).toContain('cannot be a synced vault path');
  });

  it('a binary file never stages a select intent — the gate refuses before the intent exists (§13.43)', async () => {
    const { plugin, workspace, vault } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s); // the gate reads through the session's vault adapter

    // a planted attachment whose raw bytes are a PNG header — the
    // installed adapter's readBinary() reports them; the old pipeline
    // would have staged the file and "synced" replaced bytes
    vault.planted.set('assets/logo.png', new TFile('assets/logo.png'));
    vault.binaries.set('assets/logo.png', new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xfe, 0x89, 0x00, 0xff]));

    const menu = workspace.fireFileMenu('assets/logo.png');
    expect(menu.items[0].title).toBe('Selective Sync: sync this file'); // the offer stands…
    menu.items[0].fire();
    await new Promise((resolve) => setTimeout(resolve, 0)); // …the refusal lands before the intent stages

    expect(Notice.messages.join(' ')).toContain('not valid UTF-8 text');
    expect(s.store.pendingSelections['assets/logo.png']).toBeUndefined(); // nothing staged for any run to consume

    // the negative control: an honest text file in the same vault still selects
    vault.planted.set('notes/ok.md', new TFile('notes/ok.md'));
    vault.contents.set('notes/ok.md', 'plain markdown');
    const okMenu = workspace.fireFileMenu('notes/ok.md');
    okMenu.items[0].fire();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(s.store.pendingSelections['notes/ok.md']).toBe(true);
  });
});

describe('triggers & surfaces (M5)', () => {
  const DEBOUNCE_WINDOW = DEBOUNCE_MS;

  beforeEach(() => {
    Notice.reset();
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  /** The manifest GET answer of a fleet at base 0. */
  const MANIFEST_V0 = { status: 200, text: '{"version":0,"envelope":null}' };
  /** The capture exchange's inventory: empty, with the storage clock attached. */
  const FILES_EMPTY = { status: 200, text: '[]', headers: { date: 'Tue, 04 Jul 2023 12:00:00 GMT' } };
  /**
   * §13.29: a bootstrap's first commits the epoch itself — the boundary
   * publishes into the manifest at v1, so the v0 flows answer one
   * putManifest beyond the pull + capture of the old flow.
   */
  const EPOCH_COMMIT = { status: 200, text: '{"version":1}' };

  /** Seed a tracked snapshot path on the LIVE SESSION's server (§13.19's alias gate checks the id). */
  async function seedTracked(seams: Seams, path: string): Promise<void> {
    const id = await sha256Hex(path);
    const issuer = seams.session?.serverUrl ?? BASE;
    await seams.store.historyFor(issuer).settle(
      { [path]: { id, hash: 'b'.repeat(64), version: 1, rev: 'c'.repeat(64) } },
      0, // tracked for the watcher's gate, without faking a trusted version
      [],
    );
  }

  /** The runs are fire-and-forget: drain their microtask chains to completion. */
  async function drain(ticks = 40): Promise<void> {
    for (let i = 0; i < ticks; i += 1) {
      await Promise.resolve();
    }
  }

  /**
   * A REAL event-loop turn: the engine's sha256 steps resolve off the
   * threadpool — a parked chain crosses that line only when the real loop
   * turns, and the fake-timer advances never let it.
   */
  const realSetTimeout = globalThis.setTimeout;
  async function realTurns(count = 8): Promise<void> {
    for (let i = 0; i < count; i += 1) {
      await new Promise<void>((resolve) => {
        realSetTimeout(resolve, 0);
      });
    }
  }

  function recordedSurfaces(plugin: SelectiveSyncPlugin): {
    statusBar: { text: string } | null;
    ribbons: Array<{ icon: string; fire: () => void }>;
    commands: Array<{ id: string; name: string; callback: () => void }>;
  } {
    const host = plugin as unknown as {
      statusBar: { text: string } | null;
      ribbons: Array<{ icon: string; fire: () => void }>;
      commands: Array<{ id: string; name: string; callback: () => void }>;
    };
    return host;
  }

  it('onload wires the ribbon, the command, and the status bar', async () => {
    const { plugin } = makePlugin();
    await plugin.onload();

    const host = recordedSurfaces(plugin);
    expect(host.ribbons).toHaveLength(1);
    expect(host.ribbons[0].icon).toBe('refresh-cw');
    expect(host.commands).toHaveLength(1);
    expect(host.commands[0].id).toBe('sync-now');
    expect(host.commands[0].name).toBe('Sync now');
    expect(host.statusBar?.text).toBe('Selective Sync: logged out');
  });

  it('a vault event on a tracked path arms the debounce; the run is quiet when clean', async () => {
    const { plugin, stub, vault } = makePlugin([MANIFEST_V0, FILES_EMPTY, EPOCH_COMMIT, FILES_EMPTY]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    // a snapshot-tracked path: the watcher's union gate
    await seedTracked(s, 'ok.md');

    vault.fireModify('ok.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW / 2);
    expect(stub.requests).toHaveLength(0); // mid-window: the run has not begun
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW); // fires at 4000; the chain completes
    await realTurns();
    await drain();

    // pull, epoch capture, the epoch-publishing commit, and the duty's
    // scan at the now-committed v1 (§13.29) — four exchanges
    expect(stub.requests).toHaveLength(4);
    expect(stub.requests[0].url).toContain('/api/manifest');
    expect(Notice.messages).toEqual([]); // a clean automatic run is silent
    expect(recordedSurfaces(plugin).statusBar?.text).toBe('Selective Sync: synced · v1');

    // an untracked path's event never arms anything
    const before = stub.requests.length;
    vault.fireModify('untracked.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW + 1);
    await realTurns();
    await drain();
    expect(stub.requests.length).toBe(before);
  });

  it('an automatic run that needs a decision still speaks (errors)', async () => {
    const { plugin, stub, vault } = makePlugin([MANIFEST_V0, FILES_EMPTY, EPOCH_COMMIT, FILES_EMPTY]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await s.store.update((d) => {
      d.pendingSelections['ghost.md'] = true; // selected, but no file exists
    });

    vault.fireCreate('ghost.md'); // any event on the path re-arms the run
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW);
    await realTurns();
    await drain();

    expect(stub.requests.length).toBeGreaterThanOrEqual(2);
    expect(Notice.messages.join(' ')).toContain('selected for sync but the file does not exist');
  });

  it('auto-sync off silences the watcher; the manual surfaces still run', async () => {
    const { plugin, stub, vault } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await seedTracked(s, 'ok.md');
    await s.store.setSettings({ autoSync: false });

    vault.fireModify('ok.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW * 2);
    expect(stub.requests).toHaveLength(0); // the gate, not just the debounce
  });

  it('without a session the watcher is inert', async () => {
    const { plugin, stub, vault } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await seedTracked(s, 'ok.md');

    vault.fireModify('ok.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW);
    expect(stub.requests).toHaveLength(0);
  });

  it('the startup run converges when a session + keys exist; the gate holds otherwise', async () => {
    const { plugin, stub } = makePlugin([MANIFEST_V0, FILES_EMPTY, EPOCH_COMMIT, FILES_EMPTY]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);

    s.maybeStartupRun();
    await vi.advanceTimersByTimeAsync(0);
    await realTurns();
    await drain();
    expect(stub.requests).toHaveLength(4); // pull, capture, the epoch-publishing commit, the duty's scan (§13.29)

    const quiet = makePlugin(); // auto-sync off: the startup gate respects it
    await quiet.plugin.onload();
    const quietSeams = seams(quiet.plugin);
    await loggedIn(quietSeams);
    await quietSeams.store.setSettings({ autoSync: false });
    quietSeams.maybeStartupRun();
    await vi.advanceTimersByTimeAsync(0);
    expect(
      (quiet.plugin as unknown as { statusBar: { text: string } }).statusBar.text,
    ).toBe('Selective Sync: logged out');
  });

  it('a served deep path lands in an empty vault — the folder chain walks into existence (§13.43)', async () => {
    // The review's leg: `vault.create()` does not create parents, and the
    // desktop adapter's create ENOENTs on a missing directory — an
    // empty second vault could never receive a nested note. The adapter
    // now builds the chain first, and the mock's filesystem honesty
    // (create ENOENTs without the folder) proves the walk off-host.
    const keys = await deriveKeys(EXPORT_KEY);
    const path = 'docs/deep/note.md';
    const raw = serializeEnvelope(await encryptBytes(keys.blobKey, new TextEncoder().encode('nested body'), fileAad(path, 1)));
    const entry: ManifestEntry = {
      path,
      id: await sha256Hex(path),
      version: 1,
      rev: await sha256Hex(raw),
      hash: await sha256Hex('nested body'),
      bytes: 'nested body'.length,
      deviceId: 'feed0002',
      selected: true,
      deletedAtVersion: null,
      updatedAt: 0,
    };
    const served = {
      status: 200,
      text: JSON.stringify({
        version: 1,
        envelope: await encryptManifest(
          { schema: 1 as const, entries: { [entry.id]: entry }, recoveryEpoch: Math.floor(Date.parse(FILES_EMPTY.headers['date']) / 1000) },
          keys.manifestKey,
          1,
        ),
      }),
    };
    const { plugin, stub, vault } = makePlugin([served, { status: 200, text: raw }, FILES_EMPTY]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s); // the same export key — the session decrypts the fleet's manifest

    s.maybeStartupRun();
    await vi.advanceTimersByTimeAsync(0);
    await realTurns();
    await drain();

    expect(vault.createdFolders).toEqual(['docs', 'docs/deep']); // the chain, in order
    expect(vault.contents.get(path)).toBe('nested body'); // the note itself landed
    expect(vault.planted.has(path)).toBe(true);
    expect(s.store.historyFor(BASE).snapshot[path]).toBeDefined(); // and the pull settled
    expect(stub.requests).toHaveLength(3); // manifest + blob + the duty's scan — the pull published nothing
  });

  it('the idle poll discovers a remote edit — no local trigger of any kind (§13.43)', async () => {
    const keys = await deriveKeys(EXPORT_KEY);
    const path = 'notes/from-peer.md';
    const raw = serializeEnvelope(await encryptBytes(keys.blobKey, new TextEncoder().encode('fleet body'), fileAad(path, 1)));
    const entry: ManifestEntry = {
      path,
      id: await sha256Hex(path),
      version: 1,
      rev: await sha256Hex(raw),
      hash: await sha256Hex('fleet body'),
      bytes: 'fleet body'.length,
      deviceId: 'feed0002',
      selected: true,
      deletedAtVersion: null,
      updatedAt: 0,
    };
    const served = {
      status: 200,
      text: JSON.stringify({
        version: 1,
        envelope: await encryptManifest(
          { schema: 1 as const, entries: { [entry.id]: entry }, recoveryEpoch: Math.floor(Date.parse(FILES_EMPTY.headers['date']) / 1000) },
          keys.manifestKey,
          1,
        ),
      }),
    };
    const { plugin, stub, vault } = makePlugin([served, { status: 200, text: raw }, FILES_EMPTY, served, FILES_EMPTY]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);

    // the device sits quiet: no vault event, no startup call — the poll
    // alone asks, and the fleet's edit arrives
    await vi.advanceTimersByTimeAsync(REMOTE_POLL_MS);
    await realTurns();
    await drain();
    expect(vault.contents.get(path)).toBe('fleet body');
    expect(stub.requests).toHaveLength(3); // the discovery run: manifest + blob + the duty's scan

    // the next period is quiet: a converged device costs one manifest
    // pull (plus the duty's scan) — and no second request ever touches
    // the blob route the file's revision lives under
    await vi.advanceTimersByTimeAsync(REMOTE_POLL_MS);
    await realTurns();
    await drain();
    expect(stub.requests).toHaveLength(5);
    for (const req of stub.requests.slice(3)) {
      expect(req.url.includes(entry.rev)).toBe(false);
    }

    // the run's own gates: with auto-sync off the cadence itself goes quiet
    await s.store.setSettings({ autoSync: false });
    await vi.advanceTimersByTimeAsync(REMOTE_POLL_MS * 3);
    expect(stub.requests).toHaveLength(5);
  });

  it('unload cancels the recurring poll — nothing fires after the teardown (§13.31 discipline)', async () => {
    const { plugin, stub } = makePlugin();

    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    plugin.onunload();
    await vi.advanceTimersByTimeAsync(REMOTE_POLL_MS * 3);

    expect(stub.requests).toHaveLength(0); // the recurring arm died with the plugin
  });

  it('unload disarms a pending watcher — nothing fires after the teardown', async () => {
    const { plugin, stub, vault } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await seedTracked(s, 'ok.md');

    vault.fireModify('ok.md');
    plugin.onunload();
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW * 2);
    expect(stub.requests).toHaveLength(0); // the disarm held
  });

  it('unload cancels the run already in the air — no further request, no settlement (P2)', async () => {
    // the run parks deterministically inside the epoch capture (the
    // inventory request), so the disable lands, provably, mid-run
    const stub = new StubTransport([MANIFEST_V0, FILES_EMPTY]);
    let releaseCapture!: () => void;
    const parked = new Promise<void>((resolve) => {
      releaseCapture = resolve;
    });
    const parking: Transport = {
      request: async (req) => {
        const answered = stub.request(req);
        if (req.url.includes('/api/files')) {
          await parked; // the disable lands exactly here, in flight
        }
        return answered;
      },
    };
    const vault = new MockVault();
    const app = { vault, workspace: new Workspace() } as unknown as App;
    const plugin = new SelectiveSyncPlugin(app, {} as unknown as PluginManifest, parking);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await s.store.update((d) => {
      d.pendingSelections['ok.md'] = true; // a tracked path arms the watcher
    });

    vault.fireModify('ok.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW); // the run launches, parks at the capture
    plugin.onunload(); // the host disables the plugin with the run mid-flight
    releaseCapture();
    await realTurns();
    await drain();

    // the run stops at the next poll: nothing publishes, nothing settles
    expect(stub.requests).toHaveLength(2); // the pull and the parked capture, and never a third
    expect(Notice.messages).toEqual([]); // a cancelled auto-run is quiet — the host is tearing down anyway
    expect((plugin as unknown as { statusBar: { text: string } }).statusBar.text).toBe(
      'Selective Sync: stopped — plugin disabled',
    );
    expect(s.store.historyFor(BASE).highWaterVersion).toBe(0); // nothing was trusted
  });

  it('a queued automatic run never sends the saved token to a changed server URL (P1)', async () => {
    const { plugin, stub, vault } = makePlugin();
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await s.store.update((d) => {
      d.pendingSelections['ok.md'] = true;
    });

    // the run is QUEUED (the debounce is armed) when the user changes the
    // server — the review's exact window
    vault.fireModify('ok.md');
    await s.store.setSettings({ serverUrl: 'https://elsewhere.example' });
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW);
    await realTurns();
    await drain();

    // no request left this host: the token is bound to the server that
    // issued it, and a changed setting is a refusal, not a redirect
    expect(stub.requests).toHaveLength(0);
    expect(Notice.messages.join(' ')).toContain('never sent to another server');
    expect((plugin as unknown as { statusBar: { text: string } }).statusBar.text).toBe(
      'Selective Sync: login needed — server URL changed',
    );
  });

  it('the run\u2019s endpoint is fixed for its whole life — a mid-run URL change redirects nothing (P1)', async () => {
    const stub = new StubTransport([MANIFEST_V0, FILES_EMPTY, EPOCH_COMMIT, FILES_EMPTY]);
    const vault = new MockVault();
    const app = { vault, workspace: new Workspace() } as unknown as App;
    let plugin!: SelectiveSyncPlugin;
    const flipping: Transport = {
      request: async (req) => {
        if (req.url.includes('/api/manifest') && req.method === 'GET') {
          // the settings flip lands DURING the run's first exchange
          await (plugin as unknown as Seams).store.setSettings({ serverUrl: 'https://elsewhere.example' });
        }
        return stub.request(req);
      },
    };
    plugin = new SelectiveSyncPlugin(app, {} as unknown as PluginManifest, flipping);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await s.store.update((d) => {
      d.pendingSelections['ok.md'] = true;
    });

    vault.fireModify('ok.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW);
    await realTurns();
    await drain();

    // every exchange of the run served the ISSUER — the ApiClient was
    // pinned at run start and the flip changed nothing in flight
    expect(stub.requests.length).toBeGreaterThanOrEqual(3);
    for (const req of stub.requests) {
      expect(req.url.startsWith(BASE)).toBe(true);
    }
    // and the run still converged
    expect((plugin as unknown as { statusBar: { text: string } }).statusBar.text).toBe('Selective Sync: synced · v1');
  });

  it('overlapping runs share no client — a paused run to A resumes against A, the sign-in to B against B (P1)', async () => {
    // The review's race: the run to server A parks mid-capture; the user
    // signs in to server B and starts another sync. The paused run must
    // resume through ITS OWN client — A's token to A's URL, never through
    // a client a newer caller installed — and the queued request must run
    // cleanly against B, not fail on a cleared pin.
    const OTHER = 'http://127.0.0.1:8421'; // a second loopback issuer
    const stubA = new StubTransport([MANIFEST_V0, FILES_EMPTY, EPOCH_COMMIT, FILES_EMPTY]);
    // B already serves a committed manifest at v1 — its epoch matches the
    // capture date header, so B's run needs no capture of its own
    const bKeys = await deriveKeys(EXPORT_KEY);
    const servedManifest = {
      schema: 1 as const,
      entries: {},
      recoveryEpoch: Math.floor(Date.parse(FILES_EMPTY.headers['date']) / 1000),
    };
    const bEnvelope = await encryptManifest(servedManifest, bKeys.manifestKey, 1);
    const SERVED_B = { status: 200, text: JSON.stringify({ version: 1, envelope: bEnvelope }) };
    const stubB = new StubTransport([SERVED_B, FILES_EMPTY]);

    let aCalls = 0;
    let releaseA!: () => void;
    const gateA = new Promise<void>((resolve) => {
      releaseA = resolve;
    });
    const routing: Transport = {
      request: async (req) => {
        if (req.url.startsWith(BASE)) {
          aCalls += 1;
          if (aCalls === 2) {
            await gateA; // the sign-in to B lands exactly here, mid-capture
          }
          return stubA.request(req);
        }
        return stubB.request(req);
      },
    };

    const vault = new MockVault();
    const app = { vault, workspace: new Workspace() } as unknown as App;
    const plugin = new SelectiveSyncPlugin(app, {} as unknown as PluginManifest, routing);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s, 'tokA');
    await s.store.update((d) => {
      d.pendingSelections['ok.md'] = true; // arms the watcher
    });

    // 1. the automatic run launches and parks inside A's capture
    vault.fireModify('ok.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW);

    // 2. the user signs in to B and starts a sync — while A is parked
    await s.store.setSettings({ serverUrl: OTHER });
    s.session = { token: 'tokB', exportKey: EXPORT_KEY, serverUrl: OTHER };
    s.keys = bKeys;
    const queued = s.syncNow(); // absorbed into the busy run with B's pair

    // 3. release the pause: A resumes through A, then the queued run serves B
    releaseA();
    await queued;
    for (let i = 0; i < 50 && stubB.requests.length < 2; i += 1) {
      await realTurns(1);
      await drain();
    }

    // the paused A run resumed through ITS OWN pair: four exchanges, all to
    // A's URL, all with A's token — never B's client, never B's credential
    expect(stubA.requests).toHaveLength(4);
    for (const req of stubA.requests) {
      expect(req.url.startsWith(BASE)).toBe(true);
      expect(req.headers['Authorization']).toBe('Bearer tokA');
    }
    // and the queued sync RAN — through B's pair, to the finish: no cleared
    // pin killed it, and no exchange of it leaked A's credential to B
    expect(stubB.requests).toHaveLength(2);
    for (const req of stubB.requests) {
      expect(req.url.startsWith(OTHER)).toBe(true);
      expect(req.headers['Authorization']).toBe('Bearer tokB');
    }
    expect(stubB.requests.some((req) => req.headers['Authorization']?.includes('tokA'))).toBe(false);
    expect(stubA.requests.some((req) => req.headers['Authorization']?.includes('tokB'))).toBe(false);
    // the queued run converged on B — it was served, not failed
    expect((plugin as unknown as Seams).store.historyFor(BASE).highWaterVersion).toBeGreaterThanOrEqual(1);
  });

  it('history is scoped to the server — A\\u2019s high-water never refuses B\\u2019s fresh fleet (P1, §13.39)', async () => {
    // the review's leg at the wiring level: under the flat state, the
    // bootstrap on server A left high-water 1, and switching servers made
    // every later server's v0 answer read as a REPLAYED old state (the
    // suspicion refusal) — the switch bricked the new server's bootstrap.
    const OTHER = 'http://127.0.0.1:8421';
    const stubA = new StubTransport([MANIFEST_V0, FILES_EMPTY, EPOCH_COMMIT, FILES_EMPTY]);
    const stubB = new StubTransport([MANIFEST_V0, FILES_EMPTY, EPOCH_COMMIT, FILES_EMPTY]);
    const routing: Transport = {
      request: async (req) => {
        return req.url.startsWith(BASE) ? stubA.request(req) : stubB.request(req);
      },
    };
    const vault = new MockVault();
    const app = { vault, workspace: new Workspace() } as unknown as App;
    const plugin = new SelectiveSyncPlugin(app, {} as unknown as PluginManifest, routing);
    await plugin.onload();
    const s = seams(plugin);

    // the A fleet: a full v0 bootstrap — BASE's OWN slice reaches v1
    await loggedIn(s, 'tokA');
    s.maybeStartupRun();
    await vi.advanceTimersByTimeAsync(0);
    await realTurns();
    await drain();
    expect(stubA.requests).toHaveLength(4);
    expect(s.store.historyFor(BASE).highWaterVersion).toBe(1);

    // the user switches servers: sign into B, then a manual sync
    await s.store.setSettings({ serverUrl: OTHER });
    s.session = { token: 'tokB', exportKey: EXPORT_KEY, serverUrl: OTHER };
    s.keys = await deriveKeys(EXPORT_KEY);
    await s.syncNow();
    await realTurns();
    await drain();

    // B's bootstrap ran to its finish — NOT refused as a rollback of
    // A's high-water (the flat state stopped it at one pull, suspicion)
    expect(stubB.requests).toHaveLength(4);
    expect((plugin as unknown as { statusBar: { text: string } }).statusBar.text).toBe(
      'Selective Sync: synced · v1',
    );
    expect(Notice.messages.join(' ')).not.toContain('replayed');
    // and each slot keeps its own fleet's truth
    expect(s.store.historyFor(BASE).highWaterVersion).toBe(1);
    expect(s.store.historyFor(OTHER).highWaterVersion).toBe(1);
  });

  it('an automatic run that stops on suspicion SPEAKS — a replayed old manifest is a decision, not a quiet status (P2)', async () => {
    // a startup run that detects a version BELOW its high-water mark: the
    // old policy left a bare status-bar word and swallowed the story
    const SERVED_LOWER = { status: 200, text: '{"version":3,"envelope":null}' };
    const { plugin, stub } = makePlugin([SERVED_LOWER]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await s.store.historyFor(BASE).settle({}, 5, []); // this device once trusted v5 on BASE; the server answers 3

    s.maybeStartupRun();
    await vi.advanceTimersByTimeAsync(0);
    await realTurns();
    await drain();

    expect(stub.requests).toHaveLength(1); // the pull, and the run stopped right there
    expect(Notice.messages.join(' ')).toContain('Sync stopped');
    expect(Notice.messages.join(' ')).toContain('replayed an old state');
    expect((plugin as unknown as { statusBar: { text: string } }).statusBar.text).toBe('Selective Sync: suspicion');
  });

  it('an automatic run that exhausts its commit retries SPEAKS (P2)', async () => {
    // five stale-base 409s: the run aborts, and the auto policy must say so.
    // Each attempt re-puts the staged bytes at the publishing fence before
    // its putManifest 409s (§13.26's publish side).
    const STALE = { status: 409 };
    const PUT_OK = { status: 200, text: '{}' };
    const { plugin, stub, vault } = makePlugin([
      MANIFEST_V0,
      FILES_EMPTY,
      PUT_OK, // the push itself
      PUT_OK, // iter 1's publishing-fence re-put
      STALE,
      MANIFEST_V0,
      PUT_OK,
      STALE,
      MANIFEST_V0,
      PUT_OK,
      STALE,
      MANIFEST_V0,
      PUT_OK,
      STALE,
      MANIFEST_V0,
      PUT_OK,
      STALE,
    ]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    vault.planted.set('ok.md', new TFile('ok.md')); // the pending file exists
    await s.store.update((d) => {
      d.pendingSelections['ok.md'] = true;
    });

    vault.fireModify('ok.md');
    await vi.advanceTimersByTimeAsync(DEBOUNCE_WINDOW);
    await realTurns();
    await drain();

    expect(Notice.messages.join(' ')).toContain('another device kept winning the commit race');
    expect((plugin as unknown as { statusBar: { text: string } }).statusBar.text).toBe(
      'Selective Sync: aborted-stale',
    );
    expect(s.store.historyFor(BASE).highWaterVersion).toBe(0); // aborted: nothing settled
  });

  it('onload over a newer-build data.json refuses to open it — one notice, no surfaces, no rewrite (P2)', async () => {
    // the review's data-loss arc: an older build must never absorb a newer
    // record and save its flattened misreading back over the file
    const { plugin, vault } = makePlugin();
    const writtenByTheNewerBuild = {
      schema: 99,
      fieldsThisBuildDoesNotKnow: { secret: 'shape' },
      settings: { serverUrl: BASE },
    };
    await plugin.saveData(writtenByTheNewerBuild);

    await plugin.onload();

    expect(Notice.messages.join(' ')).toContain('schema 99');
    expect(Notice.messages.join(' ')).toContain('data is intact');
    // and it is: the file reads back EXACTLY what the newer build wrote
    expect(await plugin.loadData()).toEqual(writtenByTheNewerBuild);
    // the plugin never wired itself: no surfaces, no watcher, no events
    const host = recordedSurfaces(plugin);
    expect(host.ribbons).toHaveLength(0);
    expect(host.commands).toHaveLength(0);
    expect(host.statusBar).toBeNull();
    expect(plugin).toBeDefined();
    expect(vault).toBeDefined();
  });
  it('a 401 clears the dead session and stops automatic retries', async () => {
    const { plugin, stub } = makePlugin([{ status: 401, text: '{"error":"unauthorized"}' }]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);

    await s.syncNow();

    expect(s.session).toBeNull();
    expect(s.keys).toBeNull();
    expect(Notice.messages.join(' ')).toContain('Session expired or revoked');
    expect((plugin as unknown as { statusBar: { text: string } }).statusBar.text).toBe(
      'Selective Sync: login needed',
    );

    const requestsAfterFailure = stub.requests.length;
    await vi.advanceTimersByTimeAsync(REMOTE_POLL_MS * 2);
    await drain();
    expect(stub.requests).toHaveLength(requestsAfterFailure);
  });

  /** A plugin whose `old` token answers 401 only once released. */
  async function staleRun() {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const bearers: string[] = [];
    const transport: Transport = {
      async request(req) {
        bearers.push(req.headers.Authorization);
        if (req.headers.Authorization === 'Bearer old') {
          await gate;
          return { status: 401, headers: {}, text: '{"error":"unauthorized"}' };
        }
        return { status: 404, headers: {}, text: '{"error":"not-found"}' };
      },
    };
    const app = { vault: new MockVault(), workspace: new Workspace() } as unknown as App;
    const plugin = new SelectiveSyncPlugin(app, {} as unknown as PluginManifest, transport);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s, 'old');
    await s.store.setSettings({ rememberKey: true });
    const run = s.syncNow();
    await vi.waitFor(() => expect(bearers).toEqual(['Bearer old']));
    return { plugin, s, run, release, bearers };
  }

  it('a late 401 for the old token leaves a fresh login alone, live and at rest', async () => {
    const { plugin, s, run, release } = await staleRun();
    await s.performHandshake(() => Promise.resolve(session('new')));

    release();
    await run;

    expect(s.session?.token).toBe('new');
    expect(s.keys).not.toBeNull();
    expect((await disk(plugin)).session?.token).toBe('new');
    expect(Notice.messages.join(' ')).not.toContain('Session expired or revoked');
  });

  it('a sync queued with the fresh token still runs after the old token fails', async () => {
    const { s, run, release, bearers } = await staleRun();
    await s.performHandshake(() => Promise.resolve(session('new')));
    const queued = s.syncNow();

    release();
    await Promise.all([run, queued]);

    expect(bearers).toContain('Bearer new');
    expect(s.session?.token).toBe('new');
  });

  it('a 401 does not cancel a login that is still in flight', async () => {
    const { s, run, release } = await staleRun();
    let finish!: (value: AuthSession) => void;
    const login = s.performHandshake(() => new Promise<AuthSession>((resolve) => {
      finish = resolve;
    }));

    release();
    await run;
    expect(s.session).toBeNull();
    finish(session('new'));
    await login;

    expect(s.session?.token).toBe('new');
    expect(Notice.messages).toContain('Logged in.');
  });

  it('a 401 during bootstrap inventory also requires login', async () => {
    const { plugin } = makePlugin([
      MANIFEST_V0,
      { status: 401, text: '{"error":"unauthorized"}' },
    ]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);

    await s.syncNow();

    expect(s.session).toBeNull();
    expect(s.keys).toBeNull();
    expect(Notice.messages.join(' ')).toContain('Session expired or revoked');
  });
});

// The log-file wiring: Obsidian keeps no log file of its own (console.*
// reaches only the devtools console), so when the host exposes manifest.dir
// + the vault adapter the plugin also appends every request line to a
// bounded log file in its own plugin directory — recoverable after restart.
describe('request log file (wiring)', () => {
  it('request lines land in .obsidian/plugins/<id>/selective-sync.log on unload — and never contain the bearer', async () => {
    const stub = new StubTransport([{ status: 200, text: '{"username":"alice"}' }]);
    const workspace = new Workspace();
    const vault = new MockVault();
    const files = new Map<string, string>();
    const adapter = {
      stat: async (p: string): Promise<{ size: number } | null> =>
        files.has(p) ? { size: (files.get(p) as string).length } : null,
      read: async (p: string): Promise<string> => files.get(p) ?? '',
      write: async (p: string, d: string): Promise<void> => {
        files.set(p, d);
      },
      append: async (p: string, d: string): Promise<void> => {
        files.set(p, (files.get(p) ?? '') + d);
      },
    };
    const app = { vault: Object.assign(vault, { adapter }), workspace } as unknown as App;
    const manifest = { id: 'selective-sync', dir: '.obsidian/plugins/selective-sync' } as unknown as PluginManifest;
    const plugin = new SelectiveSyncPlugin(app, manifest, stub);
    await plugin.onload();

    const s = seams(plugin);
    await loggedIn(s, 'secret-bearer-xyz');
    await s.testConnection(); // one GET /api/whoami through the stub transport
    await plugin.onunload(); // flushes the log file

    const log = files.get('.obsidian/plugins/selective-sync/selective-sync.log') ?? '';
    expect(log).toContain(`--> GET ${BASE}/api/whoami`);
    expect(log).toContain(`<-- GET ${BASE}/api/whoami 200`);
    expect(log).not.toContain('secret-bearer-xyz'); // headers are never logged
  });

  it('without manifest.dir (tests, stripped hosts) the plugin logs to the console only — nothing crashes', async () => {
    const { plugin } = makePlugin([{ status: 200, text: '{"username":"alice"}' }]);
    await plugin.onload();
    const s = seams(plugin);
    await loggedIn(s);
    await expect(s.testConnection()).resolves.toBeUndefined();
    await expect(plugin.onunload()).resolves.toBeUndefined();
  });
});

