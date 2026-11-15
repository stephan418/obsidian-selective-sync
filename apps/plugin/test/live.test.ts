import { describe, expect, it } from 'vitest';

import { AuthError, AuthSession, OpaqueAuth } from '../src/auth';
import {
  CryptoError,
  decryptBytes,
  deriveKeys,
  encryptBytes,
  fileAad,
  parseEnvelope,
  serializeEnvelope,
  sha256Hex,
} from '../src/crypto';
import { ApiClient, ApiFailureError, WireEnvelope } from '../src/http';
import { SyncEngine, SyncApi, EngineSession } from '../src/engine';
import { PluginState } from '../src/state';
import {
  DecryptedManifest,
  decryptManifest,
  encryptManifest,
  newManifest,
  stagePushedFile,
} from '../src/manifest';
import { FetchTransport, MemoryPersistence, MemoryVault } from './fixtures';
import { LiveConfig, liveConfig } from './live';

// The live suite (plan §11): the plugin's own modules against a real server
// binary. M1 legs: register → login → whoami → logout, the registration
// lock, identity mismatch, the GCRA 429. M2 legs: a file envelope round-
// trips through the real files route (byte-exact, rev-verified, AAD-bound)
// and the manifest bootstraps at base 0 and commits through the CAS. The
// server process is managed by `mise run test-live` (SELECTIVE_SYNC_LIVE=1
// + the live env vars); a default `mise run test` stays skipped, with a note.
// M3 legs: the engine's decision table on the wire — bootstrap adoption,
// push → commit, supersession cleanup, the forced same-base race. M4 legs:
// two-client semantics — deselect → sever propagation, tombstone
// propagation, delete-vs-edit conflict copies, and the reconciliation
// inventory's reclaim window against the server's own stamping.

const cfg = liveConfig();

if (!cfg) {
  it('live suite: skipped — run via `mise run test-live` (SELECTIVE_SYNC_LIVE=1)', () => {});
}

const live = cfg ? describe : describe.skip;

live('live suite vs the real server binary', () => {
  const PASSWORD = 'correct horse battery staple';
  const DEVICE_ID = 'cafe0001';
  const NOW_SEC = Math.floor(Date.now() / 1000);

  let firstSession: AuthSession | null = null;
  /** Captured by the file leg, consumed by the manifest leg. */
  let stagedFile: { path: string; id: string; rev: string; hash: string; bytes: number } | null = null;

  function api(): ApiClient {
    return new ApiClient(new FetchTransport(), cfg!.baseUrl);
  }

  function auth(username = cfg!.username): OpaqueAuth {
    return new OpaqueAuth(api(), { username, serverUrl: cfg!.baseUrl });
  }

  // ---- M1: auth legs ------------------------------------------------------------------

  it('register (first device) performs the handshake and lands a session', async () => {
    const session = await auth().register(PASSWORD, cfg!.registrationToken);
    expect(typeof session.token).toBe('string');
    expect(session.token.length).toBeGreaterThan(0);
    expect(session.exportKey).toMatch(/^[A-Za-z0-9_-]{86}$/); // b64url of 64 raw bytes (M1 finding)
    firstSession = session;
  });

  it('a fresh login derives the same export key and a distinct token', async () => {
    const session = await auth().login(PASSWORD);
    expect(session.exportKey).toBe(firstSession!.exportKey);
    expect(session.token).not.toBe(firstSession!.token);
    firstSession = session;
  });

  it('whoami echoes the configured username under the minted token', async () => {
    expect(await auth().whoami(firstSession!.token)).toBe(cfg!.username);
  });

  // ---- M2: the data path ----------------------------------------------------------------

  it('encrypts a file envelope and round-trips it through the files route, byte-exact', async () => {
    const keys = await deriveKeys(firstSession!.exportKey);
    const plaintext = new TextEncoder().encode('# The vault\n\nselective sync round-trips');
    const path = 'notes/plan.md';
    const aad = fileAad(path, 1);
    const envelope = await encryptBytes(keys.blobKey, plaintext, aad);
    const raw = serializeEnvelope(envelope);
    const rev = await sha256Hex(raw);
    const id = await sha256Hex(path);
    const client = api();

    await client.putFile(firstSession!.token, id, rev, raw); // create-only write
    await client.putFile(firstSession!.token, id, rev, raw); // identical re-PUT: free idempotent 204

    const stored = await client.getFile(firstSession!.token, id, rev);
    expect(stored).toBe(raw); // byte-exact, never re-serialized
    expect(await sha256Hex(stored)).toBe(rev); // the verifier rule (root §8)

    const back = await decryptBytes(keys.blobKey, parseEnvelope(stored), aad);
    expect(back).toEqual(plaintext);

    // AAD binding: the captured ciphertext cannot replay onto another path or version
    await expect(
      decryptBytes(keys.blobKey, parseEnvelope(stored), fileAad('notes/other.md', 1)),
    ).rejects.toBeInstanceOf(CryptoError);

    stagedFile = { path, id, rev, hash: await sha256Hex(plaintext), bytes: plaintext.length };
  });

  it('bootstraps the manifest at base 0 and commits through the CAS — a stale base answers 409', async () => {
    const keys = await deriveKeys(firstSession!.exportKey);
    const client = api();

    const bootstrap = await client.getManifest(firstSession!.token);
    expect(bootstrap.version).toBe(0);
    expect(bootstrap.envelope).toBeNull();

    const first: DecryptedManifest = stagePushedFile(
      newManifest(),
      { path: stagedFile!.path, id: stagedFile!.id, rev: stagedFile!.rev, hash: stagedFile!.hash, bytes: stagedFile!.bytes },
      1,
      DEVICE_ID,
      NOW_SEC,
    );
    await expect(client.putManifest(firstSession!.token, 0, await encryptManifest(first, keys.manifestKey, 1))).resolves.toEqual({
      version: 1,
    });

    const served = await client.getManifest(firstSession!.token);
    expect(served.version).toBe(1);
    expect(served.envelope).not.toBeNull();
    // cross-"device" decrypt: same export key → same derived key → same manifest
    expect(await decryptManifest(served.envelope!, keys.manifestKey, 1)).toEqual(first);
    // version-bound AAD: a replay under any other version fails decryption
    await expect(decryptManifest(served.envelope!, keys.manifestKey, 2)).rejects.toBeInstanceOf(CryptoError);

    // second commit at base 1 → version 2, staging a REAL uploaded revision
    // (the M3 engine legs bootstrap-pull everything committed here — a
    // marker rev that was never uploaded would 404 the first run)
    const otherPath = 'notes/other.md';
    const otherPlaintext = 'other file body v2';
    const otherEnvelope = await encryptBytes(
      keys.blobKey,
      new TextEncoder().encode(otherPlaintext),
      fileAad(otherPath, 2),
    );
    const otherRaw = serializeEnvelope(otherEnvelope);
    const otherRev = await sha256Hex(otherRaw);
    const otherId = await sha256Hex(otherPath);
    await client.putFile(firstSession!.token, otherId, otherRev, otherRaw);
    const second = stagePushedFile(
      first,
      { path: otherPath, id: otherId, rev: otherRev, hash: await sha256Hex(otherPlaintext), bytes: otherPlaintext.length },
      2,
      DEVICE_ID,
      NOW_SEC + 5,
    );
    await expect(
      client.putManifest(firstSession!.token, 1, await encryptManifest(second, keys.manifestKey, 2)),
    ).resolves.toEqual({ version: 2 });

    // the stale re-commit at the consumed base is refused with the typed race code
    const staleEnvelope = await encryptManifest(second, keys.manifestKey, 3);
    await expect(client.putManifest(firstSession!.token, 1, staleEnvelope)).rejects.toMatchObject({
      failure: { status: 409, code: 'stale-base' },
    });

    const final = await client.getManifest(firstSession!.token);
    expect(final.version).toBe(2);
    const finalManifest = await decryptManifest(final.envelope!, keys.manifestKey, 2);
    expect(Object.keys(finalManifest.entries).sort()).toEqual([
      (await sha256Hex('notes/other.md')),
      stagedFile!.id,
    ].sort());
  });

  // ---- M1: the remaining auth legs --------------------------------------------------------

  it('a foreign username fails client-side, before any KE3 is sent', async () => {
    await expect(auth('someone-else').login(PASSWORD)).rejects.toMatchObject({
      failure: { kind: 'wrong-credentials' },
    });
  });

  it('logout revokes the token (whoami then answers unauthorized)', async () => {
    await auth().logout(firstSession!.token);
    await expect(auth().whoami(firstSession!.token)).rejects.toMatchObject({
      failure: { kind: 'unauthorized' },
    });
  });

  it('the registration lock refuses a second enrollment attempt', async () => {
    await expect(auth().register('a different password', cfg!.registrationToken)).rejects.toMatchObject({
      failure: { kind: 'already-registered' },
    });
  });

  it('a wrong enrollment token is refused without touching the credential', async () => {
    await expect(auth().register(PASSWORD, 'not-the-bootstrapped-secret')).rejects.toMatchObject({
      failure: { kind: 'bad-registration-token' },
    });
  });

  it('the GCRA budget exhausts: login eventually answers throttled with Retry-After', async () => {
    let throttled: AuthError | null = null;
    // Burst is 5 logins; the legs above already charged a few — keep trying
    // until the server refuses (each allowed attempt also proves the mint).
    for (let i = 0; i < 8 && throttled === null; i++) {
      try {
        firstSession = await auth().login(PASSWORD); // proves the token mints when allowed
      } catch (e) {
        if (e instanceof AuthError && e.failure.kind === 'throttled') {
          throttled = e;
        } else {
          throw e;
        }
      }
    }
    expect(throttled).not.toBeNull();
    expect((throttled!.failure as { retryAfter: number }).retryAfter).toBeGreaterThanOrEqual(1);
  });

  // ---- M3: the sync engine legs ------------------------------------------------------------

  /**
   * A real engine against the live binary: the plugin's own ApiClient as
   * the SyncApi (optionally wrapped for race injection), a fresh state and
   * vault per "device". Legs run in file order and share the one credential
   * seat (token reuse — data routes don't charge the GCRA budget).
   */
  async function engineRig(
    deviceId: string,
    overrideApi?: () => SyncApi,
  ): Promise<{
    engine: SyncEngine;
    state: PluginState;
    vault: MemoryVault;
  }> {
    const state = await PluginState.load(new MemoryPersistence());
    const vault = new MemoryVault();
    const engine = new SyncEngine(overrideApi ? overrideApi() : api(), vault, state, deviceId);
    return { engine, state, vault };
  }

  async function liveSession(): Promise<EngineSession> {
    return { token: firstSession!.token, keys: await deriveKeys(firstSession!.exportKey) };
  }

  it('bootstrap: an empty device adopts the committed truth wholesale (the M2 state)', async () => {
    const rig = await engineRig('beef0001');

    const report = await rig.engine.run(await liveSession());

    expect(report.outcome).toBe('clean');
    expect(report.pulled).toBe(2);
    expect(rig.vault.files.get('notes/plan.md')).toBe('# The vault\n\nselective sync round-trips');
    expect(rig.vault.files.get('notes/other.md')).toBe('other file body v2');
    expect(rig.state.highWaterVersion).toBe(2);
    expect(Object.keys(rig.state.snapshot).sort()).toEqual(['notes/other.md', 'notes/plan.md']);
  });

  it('select → upload → commit: a new file lands through the wire, snapshot settled', async () => {
    const rig = await engineRig('beef0001');
    await rig.vault.write('notes/m3.md', 'm3 body');
    await rig.state.update((d) => {
      d.pendingSelections['notes/m3.md'] = true;
    });

    const report = await rig.engine.run(await liveSession());

    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(3);
    expect(report.uploaded).toBe(1);
    expect(report.errors).toEqual([]);
    expect(rig.state.pendingSelections['notes/m3.md']).toBeUndefined();
    // the blob exists server-side under the snapshot's rev (through the hex gate)
    const settled = rig.state.snapshot['notes/m3.md'];
    expect(await api().getFile(firstSession!.token, settled.id, settled.rev)).toBeDefined();
  });

  it('edit → re-upload → the superseded revision is deleted server-side', async () => {
    const rig = await engineRig('beef0001');
    await rig.vault.write('notes/m3.md', 'm3 body'); // regenerate baseline parity
    await rig.engine.run(await liveSession()); // adopt (bootstrap + nothing new)
    const superseded = rig.state.snapshot['notes/m3.md'];

    await rig.vault.write('notes/m3.md', 'm3 body, edited');
    const report = await rig.engine.run(await liveSession());

    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(4);
    // the old revision is gone from the server — the deletion duty ran
    await expect(
      api().getFile(firstSession!.token, superseded.id, superseded.rev),
    ).rejects.toMatchObject({ failure: { status: 404 } });
    // the new revision decrypts under the committed version's AAD
    const settled = rig.state.snapshot['notes/m3.md'];
    const raw = await api().getFile(firstSession!.token, settled.id, settled.rev);
    const back = await decryptBytes((await deriveKeys(firstSession!.exportKey)).blobKey, parseEnvelope(raw), fileAad('notes/m3.md', 4));
    expect(new TextDecoder().decode(back)).toBe('m3 body, edited');
  });

  it('a forced same-base double-commit: one winner, the loser re-merges, both converge', async () => {
    // Force the race deterministically: neither device may commit before
    // both have pulled the same base version — the second commit hits the
    // real 409 path and re-merges on the winner's manifest.
    let resolveBothPulled!: () => void;
    const bothPulled = new Promise<void>((resolve) => {
      resolveBothPulled = resolve;
    });
    let totalPulls = 0; // shared across both wrapped apis — what makes the base provably common
    let staleBaseHits = 0;
    const racingApi = (): SyncApi => {
      const inner = api();
      const wrapped: SyncApi = {
        getManifest: async (token: string) => {
          const out = await inner.getManifest(token);
          totalPulls += 1;
          if (totalPulls >= 2) {
            resolveBothPulled(); // both devices hold the same base now
          }
          return out;
        },
        putManifest: async (token: string, baseVersion: number, envelope: WireEnvelope) => {
          await bothPulled; // the base is now provably shared by both devices
          try {
            return await inner.putManifest(token, baseVersion, envelope);
          } catch (e) {
            if (e instanceof ApiFailureError && e.failure.kind === 'api' && e.failure.status === 409) {
              staleBaseHits += 1;
            }
            throw e;
          }
        },
        getFile: (token: string, id: string, rev: string) => inner.getFile(token, id, rev),
        putFile: (token: string, id: string, rev: string, raw: string) => inner.putFile(token, id, rev, raw),
        deleteFile: (token: string, id: string, rev: string) => inner.deleteFile(token, id, rev),
        listFiles: (token: string) => inner.listFiles(token),
      };
      return wrapped;
    };

    const a = await engineRig('beef0001', racingApi);
    const b = await engineRig('cafe0002', racingApi);
    await a.vault.write('race/a.md', 'from-a');
    await b.vault.write('race/b.md', 'from-b');
    await a.state.update((d) => {
      d.pendingSelections['race/a.md'] = true;
    });
    await b.state.update((d) => {
      d.pendingSelections['race/b.md'] = true;
    });

    const [reportA, reportB] = await Promise.all([
      a.engine.run(await liveSession()),
      b.engine.run(await liveSession()),
    ]);

    // the true flight through the 409: one commit won, the loser re-merged
    expect(staleBaseHits).toBeGreaterThanOrEqual(1);
    expect(reportA.outcome).toBe('committed');
    expect(reportB.outcome).toBe('committed');

    // a fresh reader sees the converged truth: both race files, byte-exact
    const reader = await engineRig('feed0003');
    const settled = await reader.engine.run(await liveSession());
    expect(settled.outcome).toBe('clean');
    expect(reader.vault.files.get('race/a.md')).toBe('from-a');
    expect(reader.vault.files.get('race/b.md')).toBe('from-b');
    expect(reader.vault.files.get('notes/m3.md')).toBe('m3 body, edited');

    // the base advanced by exactly two commits: the winner's, the loser's re-merge
    const served = await api().getManifest(firstSession!.token);
    expect(served.version).toBe(6);
  });

  // ---- M4: remote & lifecycle semantics -----------------------------------------------------

  it('deselect propagation: the walking-away device keeps its copy, the other severs cleanly', async () => {
    // both devices adopt the current truth (race/a.md included)
    const p = await engineRig('feed0003');
    await p.engine.run(await liveSession());
    const q = await engineRig('beef0002');
    await q.engine.run(await liveSession());
    const raceA = q.state.snapshot['race/a.md'];
    expect(raceA).toBeDefined();

    // Q walks away: the deselection commits and compacts the entry out
    await q.state.update((d) => {
      d.pendingSelections['race/a.md'] = false;
    });
    const walk = await q.engine.run(await liveSession());

    expect(walk.outcome).toBe('committed');
    expect(walk.version).toBe(7);
    expect(walk.deselected).toBe(1);
    expect(q.vault.files.get('race/a.md')).toBe('from-a'); // Q's copy kept
    expect(q.state.snapshot['race/a.md']).toBeUndefined();
    // the deselection's cleanup deleted the revision server-side
    await expect(
      api().getFile(firstSession!.token, raceA.id, raceA.rev),
    ).rejects.toMatchObject({ failure: { status: 404, code: 'not-found' } });

    // P's next run sees the entry gone from the manifest: a sever, not a loss
    const severed = await p.engine.run(await liveSession());
    expect(severed.outcome).toBe('clean');
    expect(severed.errors).toEqual([]);
    expect(p.vault.files.get('race/a.md')).toBe('from-a'); // P's copy kept too
    expect(p.state.snapshot['race/a.md']).toBeUndefined();
    expect(p.state.highWaterVersion).toBe(7);
  });

  it('tombstone propagation: a deletion on one device removes the file on the other', async () => {
    const p = await engineRig('feed0004');
    await p.engine.run(await liveSession());
    const q = await engineRig('feed0005');
    await q.engine.run(await liveSession()); // both converge first
    expect(q.vault.files.get('notes/other.md')).toBe('other file body v2');

    await p.vault.remove('notes/other.md');
    const death = await p.engine.run(await liveSession());
    expect(death.outcome).toBe('committed');
    expect(death.version).toBe(8);
    expect(death.tombstoned).toBe(1);

    const onQ = await q.engine.run(await liveSession());
    expect(onQ.outcome).toBe('clean');
    expect(onQ.removed).toBe(1);
    expect(onQ.version).toBe(8);
    expect(q.vault.files.has('notes/other.md')).toBe(false);
    expect(q.state.snapshot['notes/other.md']).toBeUndefined();
  });

  it('delete vs. edit: the tombstone wins the primary, the unsynced edit survives as a copy', async () => {
    const p = await engineRig('feed0006');
    await p.engine.run(await liveSession());
    const q = await engineRig('feed0007');
    await q.engine.run(await liveSession()); // both track notes/plan.md

    // Q edits its copy — the edit is unpublished when the deletion lands
    await q.vault.write('notes/plan.md', 'an edit that never got to publish');

    await p.vault.remove('notes/plan.md');
    const death = await p.engine.run(await liveSession());
    expect(death.outcome).toBe('committed');
    expect(death.version).toBe(9);

    const onQ = await q.engine.run(await liveSession());
    expect(onQ.outcome).toBe('clean');
    expect(onQ.conflicts).toHaveLength(1);
    expect(q.vault.files.has('notes/plan.md')).toBe(false); // the tombstone took the primary
    expect(q.vault.files.get(onQ.conflicts[0])).toBe('an edit that never got to publish');
    expect(onQ.conflicts[0]).toMatch(/^notes\/plan \(sync-conflict feed0007 /);
  });

  it('the reconciliation inventory: a fresh unreferenced revision survives every run (§13.9)', async () => {
    // plant explicit garbage — an unreferenced rev the server stamps NOW
    const garbageId = await sha256Hex('notes/planted-garbage.md');
    const garbageRaw = serializeEnvelope(
      await encryptBytes(
        (await deriveKeys(firstSession!.exportKey)).blobKey,
        new TextEncoder().encode('nobody references me'),
        fileAad('notes/planted-garbage.md', 1),
      ),
    );
    const garbageRev = await sha256Hex(garbageRaw);
    await api().putFile(firstSession!.token, garbageId, garbageRev, garbageRaw);

    // a full client run: reclamation sees the fresh orphan and spares it —
    // the whole window exists so a racing device's commit cannot lose its blob
    const reader = await engineRig('feed0008');
    const report = await reader.engine.run(await liveSession());
    expect(report.errors).toEqual([]);
    expect(report.reclaimed).toBe(0);

    const inventory = await api().listFiles(firstSession!.token);
    expect(
      inventory.rows.some((row) => row.id === garbageId && row.rev === garbageRev),
    ).toBe(true);
    // the rows carry the server's own stamping — unix seconds, sane range
    const garbageRow = inventory.rows.find((row) => row.id === garbageId && row.rev === garbageRev)!;
    expect(garbageRow.size).toBe(garbageRaw.length);
    expect(garbageRow.modified).toBeGreaterThan(1_600_000_000);

    // the grace period needs the STORAGE clock — the real binary must make
    // it observable through the plugin's own transport (the P1 fix)
    expect(inventory.serverNow).not.toBeNull();
    expect(Math.abs(inventory.serverNow! - Math.floor(Date.now() / 1000))).toBeLessThan(300);
    // and it agrees with the row's stamp: both are the storage service's clock
    expect(inventory.serverNow! - garbageRow.modified).toBeLessThan(300);
  });
});
