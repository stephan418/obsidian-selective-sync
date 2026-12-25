import { describe, expect, it } from 'vitest';

import { EngineSession, SyncApi, SyncEngine } from '../src/engine';
import {
  DerivedEncryptionKeys,
  b64UrlEncode,
  decryptBytes,
  deriveKeys,
  encryptBytes,
  fileAad,
  parseEnvelope,
  serializeEnvelope,
  sha256Hex,
} from '../src/crypto';
import type { WireEnvelope } from '../src/http';
import type { Transport, TransportRequest, TransportResponse } from '../src/http';
import { ApiFailureError } from '../src/http';
import { DecryptedManifest, ManifestEntry, decryptManifest, encryptManifest } from '../src/manifest';
import { PluginState } from '../src/state';
import type { VaultStore } from '../src/vault';
import { conflictCopyPath } from '../src/vault';
import { FakeSyncServer, MemoryPersistence, MemoryVault } from './fixtures';

// The §7 run against the in-memory CAS server: every decision-table cell
// of root §9 that a single device can land, the binding of §13.11's
// version-authenticated staging, the retry bounds, cleanup after winning
// commits, and single-flight coalescing.

const EXPORT_KEY = b64UrlEncode(new Uint8Array(Array.from({ length: 64 }, (_, i) => (i * 13) % 256)));
const DEVICE_ID = 'cafe0001';
const PEER_DEVICE = 'feed0002';
const NOW = 1_700_000_000;
/**
 * The epoch a §13.29-era seeding device carries: a fleet bootstrapped by a
 * current build publishes a recovery boundary at its first commit, and
 * tests that plant aged orphans (backdated at most 25 h) need them stamped
 * AFTER it to stay honestly reclaimable — everything these cells plant
 * is this lineage's own garbage, never recovery data.
 */
const SEED_EPOCH = NOW - 7 * 86_400;

interface Rig {
  server: FakeSyncServer;
  vault: MemoryVault;
  state: PluginState;
  engine: SyncEngine;
  session: EngineSession;
}

async function rig(): Promise<Rig> {
  return rigOn(new FakeSyncServer());
}

/** A rig against a caller-owned server — the two-device legs share one CAS. */
async function rigOn(
  server: FakeSyncServer,
  deviceId: string = DEVICE_ID,
  now: () => number = () => NOW,
): Promise<Rig> {
  const state = await PluginState.load(new MemoryPersistence());
  const vault = new MemoryVault();
  const engine = new SyncEngine(server, vault, state, deviceId, now);
  const keys: DerivedEncryptionKeys = await deriveKeys(EXPORT_KEY);
  return { server, vault, state, engine, session: { token: 'tk', keys } };
}

function peerEntry(rig: Rig, file: { path: string; version: number; rev: string; hash: string; bytes?: number; selected?: boolean; deletedAtVersion?: number | null }): ManifestEntry {
  return {
    path: file.path,
    id: sha256HexSync(file.path),
    version: file.version,
    rev: file.rev,
    hash: file.hash,
    bytes: file.bytes ?? 16,
    deviceId: PEER_DEVICE,
    selected: file.selected ?? true,
    deletedAtVersion: file.deletedAtVersion ?? null,
    updatedAt: NOW,
  };
}

/** The test-file's synchronous path-hash stand-in (engine computes the same values async). */
function sha256HexSync(value: string): string {
  let out = '';
  for (const ch of value) out += ch.charCodeAt(0).toString(16).padStart(2, '0');
  return (`${out}8f14e45fceea167a5a36dedd4bea2543` + '0'.repeat(64)).slice(0, 64);
}

/**
 * Commit a manifest as another device would: upload each file's blob
 * (encrypted under its own version AAD), build honest entries, and land
 * the manifest commit at baseVersion+1. Returns the entries committed.
 */
async function commitAsPeer(
  rig: Rig,
  files: Array<{ path: string; version: number; selected?: boolean; deletedAtVersion?: number | null; contents?: string }>,
  baseVersion: number,
): Promise<ManifestEntry[]> {
  const entries: ManifestEntry[] = [];
  for (const file of files) {
    const contents = file.contents ?? `contents-of-${file.path}-v${file.version}`;
    const envelope = await encryptBytes(rig.session.keys.blobKey, new TextEncoder().encode(contents), fileAad(file.path, file.version));
    const raw = serializeEnvelope(envelope);
    const rev = await sha256Hex(raw);
    const hash = await sha256Hex(contents);
    await rig.server.putFile('peer', await sha256Hex(file.path), rev, raw);
    entries.push({
      path: file.path,
      id: await sha256Hex(file.path),
      version: file.version,
      rev,
      hash,
      bytes: contents.length,
      deviceId: PEER_DEVICE,
      selected: file.selected ?? true,
      deletedAtVersion: file.deletedAtVersion ?? null,
      updatedAt: NOW,
    });
  }
  const manifest: DecryptedManifest = { schema: 1, entries: Object.fromEntries(entries.map((e) => [e.id, e])), recoveryEpoch: SEED_EPOCH };
  const envelope = await encryptManifest(manifest, rig.session.keys.manifestKey, baseVersion + 1);
  await rig.server.putManifest('peer', baseVersion, envelope);
  return entries;
}

describe('the §7 run (single device against the CAS server)', () => {
  it('select → upload → commit: the first run bootstraps the server at base 0', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'first body');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(1);
    expect(report.uploaded).toBe(1);
    expect(report.errors).toEqual([]);
    expect(r.server.manifestVersion).toBe(1);
    // the snapshot settled; the pending intent was consumed
    const settled = r.state.snapshot['notes/first.md'];
    expect(settled).toBeDefined();
    expect(r.state.pendingSelections['notes/first.md']).toBeUndefined();
    expect(r.state.highWaterVersion).toBe(1);
    // the blob is addressable under the entry's rev — the GET's sha256 IS it
    const raw = await r.server.getFile('x', settled.id, settled.rev);
    expect(await sha256Hex(raw)).toBe(settled.rev);
    const plaintext = await decryptBytes(r.session.keys.blobKey, parseEnvelope(raw), fileAad('notes/first.md', 1));
    expect(new TextDecoder().decode(plaintext)).toBe('first body');
  });

  it('a second run with no changes is clean — no commit, no uploads', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'first body');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);
    const putsBefore = r.server.putManifestCalls;
    const filesBefore = r.server.putFileCalls;

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(r.server.putManifestCalls).toBe(putsBefore);
    expect(r.server.putFileCalls).toBe(filesBefore);
  });

  it('edit → re-upload → the superseded revision is deleted after the commit', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);
    const first = r.state.snapshot['notes/first.md'];

    await r.vault.write('notes/first.md', 'two');
    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(2);
    expect(r.state.snapshot['notes/first.md'].rev).not.toBe(first.rev);
    expect(r.server.deletions).toEqual([{ id: first.id, rev: first.rev }]);
    expect(r.vault.files.get('notes/first.md')).toBe('two');
  });

  it('a local deletion of a tracked file publishes a tombstone and drops the snapshot', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    await r.vault.remove('notes/first.md');
    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.tombstoned).toBe(1);
    expect(r.state.snapshot['notes/first.md']).toBeUndefined();
  });

  it('a pending deselect severs the relationship: the revision is deleted, the local copy kept', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);
    const first = r.state.snapshot['notes/first.md'];

    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = false;
    });
    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.deselected).toBe(1);
    expect(r.vault.files.get('notes/first.md')).toBe('one'); // data never dies
    expect(r.state.snapshot['notes/first.md']).toBeUndefined();
    expect(r.state.pendingSelections['notes/first.md']).toBeUndefined();
    expect(r.server.deletions).toEqual([{ id: first.id, rev: first.rev }]);
  });

  it('a remote change (L=S, R≠S) pulls: verify-hash, decrypt, write, adopt', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    await commitAsPeer(r, [{ path: 'notes/first.md', version: 2, contents: 'theirs-v2' }], 1);

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.pulled).toBe(1);
    expect(r.vault.files.get('notes/first.md')).toBe('theirs-v2');
    expect(r.state.snapshot['notes/first.md']).toMatchObject({ version: 2 });
    expect(r.state.highWaterVersion).toBe(2);
  });

  it('a remote tombstone removes the local copy (delete propagation)', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    await commitAsPeer(r, [{ path: 'notes/first.md', version: 2, deletedAtVersion: 2, contents: 'gone' }], 1);

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.removed).toBe(1);
    expect(r.vault.files.has('notes/first.md')).toBe(false);
    expect(r.state.snapshot['notes/first.md']).toBeUndefined();
  });

  it('conflict (both changed, differ): remote wins the primary, local survives as an untracked copy', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'ours-v1');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    await commitAsPeer(r, [{ path: 'notes/first.md', version: 2, contents: 'theirs-v2' }], 1);
    await r.vault.write('notes/first.md', 'ours-raced'); // an unpushed local edit

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.conflicts).toHaveLength(1);
    expect(report.conflicts[0]).toMatch(new RegExp(`^notes/first \\(sync-conflict ${DEVICE_ID} `));
    expect(r.vault.files.get('notes/first.md')).toBe('theirs-v2');
    expect(r.vault.files.get(report.conflicts[0])).toBe('ours-raced');

    // the copy is untracked: the next run has nothing to say about it
    const again = await r.engine.run(r.session);
    expect(again.outcome).toBe('clean');
    expect(again.conflicts).toEqual([]);
  });

  it('tombstone vs. unsynced local edit: the file is deleted, the edit preserved as a copy', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'ours-v1');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    await commitAsPeer(r, [{ path: 'notes/first.md', version: 2, deletedAtVersion: 2, contents: 'x' }], 1);
    await r.vault.write('notes/first.md', 'ours-unpublished-edit');

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(r.vault.files.has('notes/first.md')).toBe(false);
    expect(r.vault.files.get(report.conflicts[0])).toBe('ours-unpublished-edit');
  });

  it('convergence (both changed, contents equal) adopts the remote entry without an upload', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'same');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    await commitAsPeer(r, [{ path: 'notes/first.md', version: 2, contents: 'landed-together' }], 1);
    await r.vault.write('notes/first.md', 'landed-together'); // same edit, independently
    const filesBefore = r.server.putFileCalls;

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.errors).toEqual([]);
    expect(r.server.putFileCalls).toBe(filesBefore); // nothing uploaded
    expect(r.state.snapshot['notes/first.md']).toMatchObject({ version: 2 });
  });

  it('stale base → re-merge on the winner, re-encrypt under the new version (§13.11)', async () => {
    const r = await rig();
    await r.vault.write('notes/ours.md', 'ours');
    await r.state.update((d) => {
      d.pendingSelections['notes/ours.md'] = true;
    });

    // the winner's commit lands between our pull and our first PUT
    const originalPutManifest = r.server.putManifest.bind(r.server);
    let raced = false;
    r.server.putManifest = async (token: string, base: number, envelope: WireEnvelope) => {
      if (!raced) {
        raced = true;
        await commitAsPeer(r, [{ path: 'notes/theirs.md', version: 1, contents: 'theirs-v1' }], r.server.manifestVersion);
      }
      return originalPutManifest(token, base, envelope);
    };

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(2);
    expect(report.conflicts).toEqual([]);
    // both truths survive: ours pushed, theirs pulled
    expect(r.vault.files.get('notes/ours.md')).toBe('ours');
    expect(r.vault.files.get('notes/theirs.md')).toBe('theirs-v1');
    // §13.11's proof: our entry references ciphertext decryptable under the
    // committed version — a reused v1-staged ciphertext under a v2 entry
    // would fail this AAD check exactly as a reader would
    const ours = r.state.snapshot['notes/ours.md'];
    const raw = await r.server.getFile('x', ours.id, ours.rev);
    const plaintext = await decryptBytes(r.session.keys.blobKey, parseEnvelope(raw), fileAad('notes/ours.md', 2));
    expect(new TextDecoder().decode(plaintext)).toBe('ours');
    // the staging did NOT reuse the v1 ciphertext — it re-encrypted (two uploads)
    expect(r.server.putFileCalls).toBeGreaterThanOrEqual(2);
  });

  it('stale bases forever → aborted-stale after five merges; the pending intent stays armed', async () => {
    const r = await rig();
    await r.vault.write('notes/ours.md', 'ours');
    await r.state.update((d) => {
      d.pendingSelections['notes/ours.md'] = true;
    });
    r.server.alwaysStale = true;

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('aborted-stale');
    expect(r.state.snapshot['notes/ours.md']).toBeUndefined();
    expect(r.state.pendingSelections['notes/ours.md']).toBe(true);
  });

  it('a vanished revision restarts the run; three strikes abort with the snapshot intact', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    // a peer commits v2, and the revision vanishes before our pull reads it
    const entries = await commitAsPeer(r, [{ path: 'notes/first.md', version: 2, contents: 'gone-soon' }], 1);
    r.server.vanishedRevs.add(entries[0].rev);
    const pullsBefore = r.server.getManifestCalls;

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('aborted-restarts');
    expect(r.server.getManifestCalls - pullsBefore).toBe(3); // bounded: 3 pulls, then a stop
    expect(r.state.snapshot['notes/first.md'].version).toBe(1); // unchanged
  });

  it('a per-file upload failure is a skip with an error — its neighbors still sync', async () => {
    const r = await rig();
    await r.vault.write('notes/ok.md', 'fine');
    await r.vault.write('notes/too-big.md', 'bulky');
    await r.state.update((d) => {
      d.pendingSelections['notes/ok.md'] = true;
      d.pendingSelections['notes/too-big.md'] = true;
    });
    r.server.uploadFailures.set(await sha256Hex('notes/too-big.md'), 413);

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.uploaded).toBe(1);
    expect(report.errors.length).toBe(1);
    expect(report.errors[0]).toContain('too-big');
    expect(r.state.snapshot['notes/ok.md']).toBeDefined();
    expect(r.state.pendingSelections['notes/too-big.md']).toBe(true); // still armed
  });

  it('a served version below the high-water mark is suspicion — nothing changes', async () => {
    const r = await rig();
    await r.state.settle({}, 7, []); // once trusted v7; the server answers lower
    await r.server.putManifest('peer', 0, await encryptManifest({ schema: 1, entries: {}, recoveryEpoch: null }, r.session.keys.manifestKey, 1));
    const putsBefore = r.server.putManifestCalls;

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('suspicion');
    expect(r.server.putManifestCalls).toBe(putsBefore); // the run added none
    expect(r.state.highWaterVersion).toBe(7);
  });

  it('an aliasing entry (id is not sha256 of its path) is refused at run time', async () => {
    const r = await rig();
    const bogus = peerEntry(r, { path: 'notes/a.md', version: 1, rev: 'a'.repeat(64), hash: 'b'.repeat(64) });
    bogus.id = 'c'.repeat(64); // not sha256('notes/a.md') — an aliasing entry
    const manifest: DecryptedManifest = { schema: 1, entries: { [bogus.id]: bogus }, recoveryEpoch: null };
    await r.server.putManifest('peer', 0, await encryptManifest(manifest, r.session.keys.manifestKey, 1));

    const report = await r.engine.run(r.session);

    expect(report.errors.length).toBe(1);
    expect(report.errors[0]).toContain('addresses id');
    expect(r.vault.files.size).toBe(0); // nothing fetched under the aliased id
  });

  it('single-flight: a trigger during a run coalesces into exactly one follow-up', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });

    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const originalGet = r.server.getManifest.bind(r.server);
    let stalled = false;
    r.server.getManifest = async (token: string) => {
      const answer = originalGet(token);
      if (r.server.getManifestCalls === 1 && !stalled) {
        stalled = true;
        await gate; // the first run waits mid-pull
      }
      return answer;
    };

    const first = r.engine.run(r.session);
    await new Promise((resolve) => setTimeout(resolve, 0)); // it is now stalled
    const second = r.engine.run(r.session); // the racing trigger
    release();
    await Promise.all([first, second]);
    await new Promise((resolve) => setTimeout(resolve, 0));

    // exactly two runs: the original + the dirty-armed follow-up
    expect(r.server.getManifestCalls).toBe(2);
    expect((await first).outcome).toBe('committed');
    expect((await second).outcome).toBe('clean'); // the queued caller receives the follow-up report
  });

  it('single-flight: an auth failure cancels a queued follow-up', async () => {
    const r = await rig();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const originalGet = r.server.getManifest.bind(r.server);
    let calls = 0;
    r.server.getManifest = async (token: string) => {
      calls += 1;
      if (calls === 1) {
        await gate;
        throw new ApiFailureError({ kind: 'api', status: 401, code: 'unauthorized' });
      }
      return originalGet(token);
    };

    const first = r.engine.run(r.session);
    await new Promise((resolve) => setTimeout(resolve, 0));
    const second = r.engine.run(r.session);
    release();
    const [firstReport, secondReport] = await Promise.all([first, second]);
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(calls).toBe(1);
    expect(firstReport.loginRequired).toBe(true);
    expect(secondReport.loginRequired).toBe(true);
  });

  it('single-flight: an old token\'s 401 does not cancel a follow-up holding a fresh token', async () => {
    const r = await rig();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const originalGet = r.server.getManifest.bind(r.server);
    const tokens: string[] = [];
    r.server.getManifest = async (token: string) => {
      tokens.push(token);
      if (token === 'stale') {
        await gate;
        throw new ApiFailureError({ kind: 'api', status: 401, code: 'unauthorized' });
      }
      return originalGet(r.session.token);
    };

    const first = r.engine.run({ ...r.session, token: 'stale' });
    await new Promise((resolve) => setTimeout(resolve, 0));
    const second = r.engine.run({ ...r.session, token: 'fresh' });
    release();
    const [firstReport, secondReport] = await Promise.all([first, second]);

    expect(firstReport.loginRequired).toBe(true);
    expect(secondReport.loginRequired).toBe(false);
    expect(tokens[1]).toBe('fresh');
  });

  it('single-flight: a queued caller receives its follow-up auth failure', async () => {
    const r = await rig();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const originalGet = r.server.getManifest.bind(r.server);
    let calls = 0;
    r.server.getManifest = async (token: string) => {
      calls += 1;
      if (calls === 1) {
        await gate;
        return originalGet(token);
      }
      throw new ApiFailureError({ kind: 'api', status: 401, code: 'unauthorized' });
    };

    const first = r.engine.run(r.session);
    await new Promise((resolve) => setTimeout(resolve, 0));
    const second = r.engine.run(r.session);
    release();

    const firstReport = await first;
    const secondReport = await second;
    expect(calls).toBe(2);
    expect(firstReport.loginRequired).toBe(false);
    expect(secondReport.loginRequired).toBe(true);
  });

  it('a queued request pins its own session and api — the paused run resumes through its own pair (P1, §13.37)', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });

    // every api exchange is labeled with the pair that made it: the run's
    // session token AND the api object that run pinned
    const calls: Array<{ run: string; method: string; token: string }> = [];
    const apis: Record<string, SyncApi> = {};
    for (const label of ['A', 'B']) {
      apis[label] = {
        getManifest: async (token: string) => {
          calls.push({ run: label, method: 'getManifest', token });
          return r.server.getManifest(token);
        },
        putManifest: async (token: string, baseVersion: number, envelope: WireEnvelope) => {
          calls.push({ run: label, method: 'putManifest', token });
          return r.server.putManifest(token, baseVersion, envelope);
        },
        getFile: async (token: string, id: string, rev: string) => {
          calls.push({ run: label, method: 'getFile', token });
          return r.server.getFile(token, id, rev);
        },
        putFile: async (token: string, id: string, rev: string, rawBody: string) => {
          calls.push({ run: label, method: 'putFile', token });
          return r.server.putFile(token, id, rev, rawBody);
        },
        deleteFile: async (token: string, id: string, rev: string) => {
          calls.push({ run: label, method: 'deleteFile', token });
          return r.server.deleteFile(token, id, rev);
        },
        listFiles: async (token: string) => {
          calls.push({ run: label, method: 'listFiles', token });
          return r.server.listFiles(token);
        },
      };
    }

    // the A run parks inside its pull
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const originalGet = r.server.getManifest.bind(r.server);
    let stalled = false;
    r.server.getManifest = async (token: string) => {
      const answer = originalGet(token);
      if (!stalled) {
        stalled = true;
        await gate; // the sign-in to the other server lands exactly here
      }
      return answer;
    };

    const first = r.engine.run({ token: 'tkA', keys: r.session.keys }, apis.A);
    await new Promise((resolve) => setTimeout(resolve, 0)); // it is now parked
    // the queued request: a different credential, its own api — absorbed
    // into the dirty flag with THIS pair, not dropped and not lost
    const queued = r.engine.run({ token: 'tkB', keys: r.session.keys }, apis.B);
    release();

    const report = await first;
    await queued;
    for (let i = 0; i < 50 && !calls.some((c) => c.token === 'tkB'); i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 0)); // the follow-up runs
    }

    expect(report.outcome).toBe('committed');
    // the paused run resumed through ITS OWN pair — every A exchange carried
    // tkA through api A, even after the queued request armed B
    const aCalls = calls.filter((c) => c.token === 'tkA');
    expect(aCalls.length).toBeGreaterThanOrEqual(2);
    expect(aCalls.every((c) => c.run === 'A')).toBe(true);
    // the follow-up ran with the QUEUED pair — B's session through B's api,
    // never the first caller's (the stale-closure hole)
    const firstB = calls.findIndex((c) => c.token === 'tkB');
    expect(firstB).toBeGreaterThan(-1);
    expect(calls.slice(firstB).every((c) => c.token === 'tkB' && c.run === 'B')).toBe(true);
    expect(calls.slice(0, firstB).every((c) => c.token === 'tkA')).toBe(true);
  });

  it('a corrupt download never records itself as synced — the healthy remote revision survives (P1)', async () => {
    const r = await rig();
    await r.vault.write('notes/first.md', 'one');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    await r.engine.run(r.session);

    // the peer commits v2 — the served bytes for that revision are corrupt
    const entries = await commitAsPeer(r, [{ path: 'notes/first.md', version: 2, contents: 'theirs-v2' }], 1);
    const key = `${entries[0].id}/${entries[0].rev}`;
    const healthy = r.server.blobs.get(key)!;
    // corrupt the stored bytes behind the manifest's back (the real store's
    // sha256 gate makes this unreachable; this models corrupt-at-rest bytes)
    r.server.blobs.set(key, '{"iv":"tampered","ct":"bytes"}');

    const failed = await r.engine.run(r.session);

    expect(failed.outcome).toBe('clean');
    expect(failed.errors).toHaveLength(1);
    // THE P1 CORE: the failed pull did not settle — the v2 entry is not "synced"
    expect(r.state.snapshot['notes/first.md'].version).toBe(1);
    expect(r.vault.files.get('notes/first.md')).toBe('one');

    // the next run RETRIES the pull — it does not mistake the stale local
    // file for a fresh edit, and never deletes the healthy remote revision
    const retried = await r.engine.run(r.session);
    expect(retried.outcome).toBe('clean');
    expect(retried.uploaded).toBe(0);
    expect(r.server.deletions).toEqual([]);
    expect(r.state.snapshot['notes/first.md'].version).toBe(1);

    // once the bytes heal, the pull lands and the device converges
    r.server.blobs.set(key, healthy);
    const healed = await r.engine.run(r.session);
    expect(healed.errors).toEqual([]);
    expect(healed.outcome).toBe('clean');
    expect(r.vault.files.get('notes/first.md')).toBe('theirs-v2');
    expect(r.state.snapshot['notes/first.md'].version).toBe(2);
  });

  it('a failed bootstrap pull leaves the device untracked — no phantom snapshot', async () => {
    const r = await rig();
    const entries = await commitAsPeer(r, [{ path: 'notes/remote.md', version: 1 }], 0);
    const key = `${entries[0].id}/${entries[0].rev}`;
    const healthy = r.server.blobs.get(key)!;
    r.server.blobs.set(key, 'broken-bytes'); // corrupt-at-rest behind the manifest's back

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.errors).toHaveLength(1);
    expect(r.state.snapshot['notes/remote.md']).toBeUndefined(); // P1: not "synced" until pulled
    expect(r.vault.files.size).toBe(0);

    r.server.blobs.set(key, healthy);
    const adopted = await r.engine.run(r.session);
    expect(adopted.errors).toEqual([]);
    expect(r.vault.files.get('notes/remote.md')).toBe('contents-of-notes/remote.md-v1');
    expect(r.state.snapshot['notes/remote.md']).toBeDefined();
  });

  it('selecting a path that already lives remotely adopts it (pending select + live R)', async () => {
    const r = await rig();
    await commitAsPeer(r, [{ path: 'notes/remote.md', version: 1 }], 0);
    await r.state.update((d) => {
      d.pendingSelections['notes/remote.md'] = true;
    });

    const report = await r.engine.run(r.session);

    expect(report.errors).toEqual([]);
    expect(report.pulled).toBe(1);
    expect(r.vault.files.get('notes/remote.md')).toBe('contents-of-notes/remote.md-v1');
    expect(r.state.pendingSelections['notes/remote.md']).toBeUndefined(); // satisfied by the adopt
    expect(r.state.snapshot['notes/remote.md']).toBeDefined();
  });

  it('a pull cannot overwrite content created or edited during the download (P1 TOCTOU)', async () => {
    const r = await rig();
    await commitAsPeer(r, [{ path: 'notes/mid.md', version: 1, contents: 'remote-truth' }], 0);

    // the user edits the vault DURING the engine's blob download: the
    // plan-time L was "nothing there", the vault now has brand-new content
    const originalGet = r.server.getFile.bind(r.server);
    r.server.getFile = async (token: string, id: string, rev: string) => {
      await r.vault.write('notes/mid.md', 'user typed while syncing');
      return originalGet(token, id, rev);
    };

    const created = await r.engine.run(r.session);

    expect(created.outcome).toBe('clean');
    expect(created.pulled).toBe(1);
    expect(created.conflicts).toHaveLength(1);
    expect(r.vault.files.get('notes/mid.md')).toBe('remote-truth'); // remote wins the primary
    expect(r.vault.files.get(created.conflicts[0])).toBe('user typed while syncing'); // preserved

    // the edit-while-downloading variant: a synced file gets a mid-run edit
    const r2 = await rig();
    await commitAsPeer(r2, [{ path: 'notes/mid.md', version: 1, contents: 'v1-body' }], 0);
    await r2.engine.run(r2.session); // bootstrap adopt, snapshot settled at v1

    await commitAsPeer(r2, [{ path: 'notes/mid.md', version: 2, contents: 'v2-body' }], 1);
    const originalGet2 = r2.server.getFile.bind(r2.server);
    r2.server.getFile = async (token: string, id: string, rev: string) => {
      await r2.vault.write('notes/mid.md', 'mid-run edit');
      return originalGet2(token, id, rev);
    };

    const edited = await r2.engine.run(r2.session);

    expect(edited.outcome).toBe('clean');
    expect(edited.conflicts).toHaveLength(1);
    expect(r2.vault.files.get('notes/mid.md')).toBe('v2-body');
    expect(r2.vault.files.get(edited.conflicts[0])).toBe('mid-run edit');
  });

  it('a lying commit version is refused — the high-water mark never regresses (P1)', async () => {
    const r = await rig();
    await r.vault.write('notes/x.md', 'x');
    await r.state.update((d) => {
      d.pendingSelections['notes/x.md'] = true;
    });
    await r.engine.run(r.session); // honest commit: version 1
    expect(r.state.highWaterVersion).toBe(1);

    await r.vault.write('notes/y.md', 'y');
    await r.state.update((d) => {
      d.pendingSelections['notes/y.md'] = true;
    });
    const originalPut = r.server.putManifest.bind(r.server);
    r.server.putManifest = async (token: string, base: number, envelope: WireEnvelope) => {
      await originalPut(token, base, envelope); // the server really advances to 2…
      return { version: 0 }; // …but answers a rolled-back version
    };

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('failed');
    expect(report.errors[0]).toContain('yields exactly 2');
    expect(r.state.highWaterVersion).toBe(1); // untouched — the rollback defense stands
    expect(r.state.snapshot['notes/y.md']).toBeUndefined(); // nothing settled from the lying commit

    // the honest next run converges on the real server state
    r.server.putManifest = originalPut;
    const next = await r.engine.run(r.session);
    expect(next.outcome).toBe('clean');
    expect(r.state.highWaterVersion).toBe(2);
    expect(r.state.snapshot['notes/y.md']).toBeDefined();
  });

  it('bootstrap: an empty device adopts the server truth wholesale', async () => {
    const r = await rig();
    await commitAsPeer(r, [{ path: 'notes/from-peer.md', version: 1 }], 0);

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.pulled).toBe(1);
    expect(r.vault.files.get('notes/from-peer.md')).toBe('contents-of-notes/from-peer.md-v1');
    expect(r.state.snapshot['notes/from-peer.md']).toMatchObject({ version: 1 });
  });
});

// Unused-import pins (the engine's protocol shapes are structural: the
// FakeSyncServer satisfies SyncApi without importing it as a type).
type _Pins = Transport | TransportRequest | TransportResponse | SyncApi | ApiFailureError;

describe('remote & lifecycle semantics (M4)', () => {
  it('sever: a tracked entry absent from the manifest keeps the file, drops the relationship', async () => {
    const r = await rig();
    await r.vault.write('notes/severed.md', 'mine');
    await r.state.update((d) => {
      d.pendingSelections['notes/severed.md'] = true;
    });
    await r.engine.run(r.session); // v1: tracked
    const first = r.state.snapshot['notes/severed.md'];

    // the peer's commit drops the entry (a deselection that compacted away)
    await commitAsPeer(r, [], 1); // v2: an empty manifest

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.errors).toEqual([]);
    expect(r.vault.files.get('notes/severed.md')).toBe('mine'); // data never dies
    expect(r.state.snapshot['notes/severed.md']).toBeUndefined(); // …but it is untracked now
    expect(r.state.highWaterVersion).toBe(2);
    // sever is not cleanup: the blob stays until the reclaim window absolves it
    expect(r.server.deletions).toEqual([]);
    expect(r.server.blobs.has(`${first.id}/${first.rev}`)).toBe(true);

    // the severed blob is exactly what reclamation later collects once the
    // storage day passes (it was uploaded INSIDE the epoch — post-epoch,
    // eligible the moment it ages)
    r.server.clock = () => NOW + 24 * 3_600 + 60;
    const reclaimed = await r.engine.run(r.session);
    expect(reclaimed.reclaimed).toBe(1);
    expect(r.server.deletions).toContainEqual({ id: first.id, rev: first.rev });
    expect(r.vault.files.get('notes/severed.md')).toBe('mine'); // the copy still never dies
  });

  it('re-select after deselect: the file re-enters sync under a fresh revision', async () => {
    const r = await rig();
    await r.vault.write('notes/back.md', 'body');
    await r.state.update((d) => {
      d.pendingSelections['notes/back.md'] = true;
    });
    await r.engine.run(r.session); // v1: tracked
    const first = r.state.snapshot['notes/back.md'];

    await r.state.update((d) => {
      d.pendingSelections['notes/back.md'] = false;
    });
    await r.engine.run(r.session); // v2: deselected, entry compacted away, blob deleted

    await r.state.update((d) => {
      d.pendingSelections['notes/back.md'] = true;
    });
    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(3);
    expect(report.uploaded).toBe(1);
    expect(r.vault.files.get('notes/back.md')).toBe('body');
    const again = r.state.snapshot['notes/back.md'];
    expect(again).toBeDefined(); // tracked again
    expect(again.rev).not.toBe(first.rev); // re-encrypted under version 3
    expect(r.state.pendingSelections['notes/back.md']).toBeUndefined(); // consumed
  });

  it('reclamation: an unreferenced revision past the window is deleted; references are never touched (section 13.9)', async () => {
    const r = await rig();
    await r.vault.write('notes/held.md', 'held');
    await r.state.update((d) => {
      d.pendingSelections['notes/held.md'] = true;
    });
    await r.engine.run(r.session); // v1: the held revision is referenced, the epoch is captured

    // plant an orphan: uploaded bytes no manifest entry will ever reference.
    // Stamped INSIDE the epoch (post-capture) and read by the storage clock
    // a full day later — it is genuinely aged garbage
    const orphanId = await sha256Hex('notes/orphan.md');
    const orphanRev = await sha256Hex('orphan-bytes');
    r.server.clock = () => NOW + 10; // post-epoch stamps
    await r.server.putFile('x', orphanId, orphanRev, 'orphan-bytes');
    r.server.clock = () => NOW + 10 + 24 * 3_600 + 60; // the duty reads it a day later

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.reclaimed).toBe(1);
    expect(report.errors).toEqual([]);
    expect(r.server.deletions).toContainEqual({ id: orphanId, rev: orphanRev });
    expect(r.server.blobs.has(`${orphanId}/${orphanRev}`)).toBe(false);
    const held = r.state.snapshot['notes/held.md'];
    expect(r.server.blobs.has(`${held.id}/${held.rev}`)).toBe(true); // the reference stood
  });

  it('reclamation: an unreferenced revision inside the window is untouchable (§13.9)', async () => {
    const r = await rig();
    const orphanId = await sha256Hex('notes/fresh-orphan.md');
    const orphanRev = await sha256Hex('fresh-orphan-bytes');
    await r.server.putFile('x', orphanId, orphanRev, 'fresh-orphan-bytes'); // stamped now
    // a racing device may still commit a manifest that references this rev:
    // the whole window exists so it cannot be deleted from under that commit

    const report = await r.engine.run(r.session);

    // §13.29: the first run against a boundary-less world COMMITS — the
    // epoch publishes (here: the fresh fleet's bootstrap, an empty
    // inventory's vacuous capture) — while the in-window orphan stays
    // untouchable either way.
    expect(report.outcome).toBe('committed');
    expect(report.reclaimed).toBe(0);
    expect(r.server.blobs.has(`${orphanId}/${orphanRev}`)).toBe(true);
  });

  it('reclamation: an aged but referenced revision is never reclaimed (§13.9)', async () => {
    const r = await rig();
    await r.vault.write('notes/old.md', 'old');
    await r.state.update((d) => {
      d.pendingSelections['notes/old.md'] = true;
    });
    await r.engine.run(r.session); // v1: tracked
    const held = r.state.snapshot['notes/old.md'];
    r.server.backdate(held.id, held.rev, 24 * 3_600 + 60); // age it past the window

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.reclaimed).toBe(0); // referenced wins over age — conservatism
    expect(r.server.blobs.has(`${held.id}/${held.rev}`)).toBe(true);
  });

  it('the grace period is the STORAGE clock\u2019s, never the device\u2019s — a day-ahead device cannot delete fresh uploads (P1)', async () => {
    const server = new FakeSyncServer(); // the storage service stamps and reads its own NOW
    // the running device's clock is a full day ahead of the storage service's
    const r = await rigOn(server, DEVICE_ID, () => NOW + 25 * 3_600);
    // a committed manifest exists first (v1): the duty judges only against
    // committed truth — a fresh seeded entry is its sole referenced rev
    await commitAsPeer(r, [{ path: 'notes/seed.md', version: 1, contents: 'seed' }], 0);

    // another device's upload is mid-flight: the blob exists, no manifest
    // entry references it YET — its stamp is the storage clock's fresh NOW.
    // Under the device clock this blob was deletable data loss; the review
    // reproduced exactly this: commit succeeded, a third device then 404'd.
    const midFlightId = await sha256Hex('notes/mid-flight.md');
    const midFlightRev = await sha256Hex('mid-flight-bytes');
    await server.putFile('peer', midFlightId, midFlightRev, 'mid-flight-bytes');

    // a genuinely aged orphan — a day stale by the STORAGE clock's own measure
    const agedId = await sha256Hex('notes/aged.md');
    const agedRev = await sha256Hex('aged-bytes');
    await server.putFile('peer', agedId, agedRev, 'aged-bytes');
    server.backdate(agedId, agedRev, 24 * 3_600 + 60);

    const report = await r.engine.run(r.session);

    expect(report.errors).toEqual([]);
    expect(report.outcome).toBe('clean');
    expect(report.reclaimed).toBe(1); // exactly the aged one — never the fresh
    // the fence committed the same content at v2: the duty's deletes are
    // pinned behind a version the paused writer can no longer land at
    expect(report.version).toBe(2);
    expect(server.manifestVersion).toBe(2);
    expect(server.blobs.has(`${midFlightId}/${midFlightRev}`)).toBe(true); // its commit may still land
    expect(server.blobs.has(`${agedId}/${agedRev}`)).toBe(false); // the aged one fell
  });

  it('against version 0 there is no committed truth — the duty judges nothing (P1)', async () => {
    const r = await rig();
    // a fresh server whose blobs predate any manifest commit: a manifest
    // wiped by a reset leaves these behind, and they may hold the only
    // copies of a backup's data — a blank manifest must never doom them
    const staleId = await sha256Hex('notes/pre-manifest.md');
    const staleRev = await sha256Hex('pre-manifest-bytes');
    await r.server.putFile('peer', staleId, staleRev, 'pre-manifest-bytes');
    r.server.backdate(staleId, staleRev, 24 * 3_600 + 60);
    expect(r.server.manifestVersion).toBe(0);

    const report = await r.engine.run(r.session);

    // §13.29: the bootstrap COMMITS the epoch itself (the boundary is now
    // fleet truth), but the duty still judges nothing against version 0's
    // blank slate — and everything pre-epoch stays shielded after it.
    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(1);
    expect(report.errors).toEqual([]);
    expect(report.reclaimed).toBe(0); // version 0: never a blank slate to delete against
    expect(r.state.reclaimEpochAt).toBe(NOW); // …and the epoch boundary was still captured (§13.28)
    expect(r.server.blobs.has(`${staleId}/${staleRev}`)).toBe(true);
  });

  it('bootstrapping against a MISSING manifest preserves the blobs it found — the recovery epoch floor (P1)', async () => {
    // the fleet's manifest was lost: version 0, no envelope, aged blobs in
    // store. A manifest backup could restore them — they are not orphans
    const r = await rig();
    const preciousId = await sha256Hex('notes/precious.md');
    const preciousRev = await sha256Hex('precious-bytes');
    await r.server.putFile('peer', preciousId, preciousRev, 'precious-bytes');
    r.server.backdate(preciousId, preciousRev, 24 * 3_600 + 60); // pre-epoch by stamp
    expect(r.server.manifestVersion).toBe(0);

    // a fresh device selects an unrelated note and commits the epoch's first
    // manifest — the review's exact sequence: the commit arms the duty
    await r.vault.write('notes/unrelated.md', 'unrelated');
    await r.state.update((d) => {
      d.pendingSelections['notes/unrelated.md'] = true;
    });
    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.version).toBe(1);
    expect(report.errors).toEqual([]);
    // the epoch boundary was captured from the storage clock (§13.28)
    expect(r.state.reclaimEpochAt).toBe(NOW);
    // THE P1: the pre-epoch blob survives the duty the first commit armed…
    expect(r.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true);

    // …and the floor is permanent: 25 storage-days later it still stands
    r.server.clock = () => NOW + 25 * 24 * 3_600;
    const later = await r.engine.run(r.session);
    expect(later.errors).toEqual([]);
    expect(later.reclaimed).toBe(0);
    expect(r.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true);

    // post-epoch garbage keeps falling on schedule: a crashed upload stamped
    // inside the epoch, read a storage day later
    const orphanId = await sha256Hex('notes/crashed-upload.md');
    const orphanRev = await sha256Hex('crashed-bytes');
    r.server.clock = () => NOW + 26 * 24 * 3_600; // plant (post-epoch stamp)
    await r.server.putFile('x', orphanId, orphanRev, 'crashed-bytes');
    r.server.clock = () => NOW + 27 * 24 * 3_600 + 120; // the duty reads it past the window
    const cleaned = await r.engine.run(r.session);
    expect(cleaned.reclaimed).toBe(1);
    expect(r.server.blobs.has(`${orphanId}/${orphanRev}`)).toBe(false);
    expect(r.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true); // the floor held
    expect(cleaned.version).toBe(2); // the fence that pinned this delete (§13.26)
  });

  it('a device that joins after the recovery reads the boundary FROM the manifest — the joiner deletes nothing (P1)', async () => {
    // THE REVIEW'S REPRO, FLEET-WIDE: the witnessing device's capture was
    // its own secret; a device enrolled after the bootstrap held no floor
    // and deleted the very blobs the manifest backup would restore from.
    const witness = await rig();
    const preciousId = await sha256Hex('notes/precious.md');
    const preciousRev = await sha256Hex('precious-bytes');
    await witness.server.putFile('peer', preciousId, preciousRev, 'precious-bytes');
    witness.server.backdate(preciousId, preciousRev, 24 * 3_600 + 60); // aged recovery data

    // the witnessing device bootstraps: the epoch publishes at the commit
    await witness.vault.write('notes/first.md', 'first');
    await witness.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    const boot = await witness.engine.run(witness.session);
    expect(boot.outcome).toBe('committed');
    expect(boot.version).toBe(1);

    // the fresh joiner: enrolled AFTER the recovery, blank local memory —
    // the old duty's exact victim. The floor it reads comes from the
    // manifest, so nothing adopts and nothing deletes
    const joiner = await rigOn(witness.server, 'face0004');
    const joined = await joiner.engine.run(joiner.session);

    expect(joined.outcome).toBe('clean'); // the served epoch satisfies the publish — nothing to change
    expect(joined.errors).toEqual([]);
    expect(joined.reclaimed).toBe(0); // the recovery blob survives under the shared floor
    expect(joiner.state.reclaimEpochAt).toBeNull(); // no local adoption: the boundary was read, not guessed
    expect(witness.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true);

    // the shared floor reclaims the lineage's OWN post-epoch garbage —
    // forever-shielded recovery data, on-schedule hygiene
    witness.server.clock = () => NOW + 26 * 24 * 3_600;
    const orphanId = await sha256Hex('notes/crashed.md');
    const orphanRev = await sha256Hex('crashed-bytes');
    await witness.server.putFile('x', orphanId, orphanRev, 'crashed-bytes');
    witness.server.clock = () => NOW + 27 * 24 * 3_600 + 120;
    const cleanedByJoiner = await joiner.engine.run(joiner.session);
    expect(cleanedByJoiner.errors).toEqual([]);
    expect(cleanedByJoiner.reclaimed).toBe(1);
    expect(witness.server.blobs.has(`${orphanId}/${orphanRev}`)).toBe(false);
    expect(witness.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true); // still shielded, by the shared epoch
  });

  it('a clockless bootstrap leaves the boundary UNKNOWN — the duty adopts before it ever deletes (P1)', async () => {
    // THE REVIEW'S SECOND LEG: the Date header is missing during the
    // bootstrap capture, and the duty must never treat "later it came
    // back" as a license to delete under an absent floor.
    const r = await rig();
    r.server.hideServerClock = true;
    const preciousId = await sha256Hex('notes/precious.md');
    const preciousRev = await sha256Hex('precious-bytes');
    await r.server.putFile('peer', preciousId, preciousRev, 'precious-bytes');
    r.server.backdate(preciousId, preciousRev, 24 * 3_600 + 60); // aged recovery data

    // the bootstrap commits an epoch-null manifest: nothing was captured,
    // nothing was guessed — and the duty is inert while the clock is hidden
    await r.vault.write('notes/first.md', 'first');
    await r.state.update((d) => {
      d.pendingSelections['notes/first.md'] = true;
    });
    const boot = await r.engine.run(r.session);
    expect(boot.outcome).toBe('committed');
    expect(boot.version).toBe(1);
    expect(boot.reclaimed).toBe(0); // §13.25: no observable clock, no duty
    expect(r.state.reclaimEpochAt).toBeNull();
    expect(r.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true);

    // the server's Date header returns: the duty CAN measure now — and
    // the first measureable moment becomes the adopted floor, shielding
    // everything that predates it (the recovery blob included)
    r.server.hideServerClock = false;
    const adopted = await r.engine.run(r.session);
    expect(adopted.outcome).toBe('clean');
    expect(adopted.errors).toEqual([]);
    expect(adopted.reclaimed).toBe(0); // unknown is adopted, never guessed against
    expect(r.state.reclaimEpochAt).toBe(NOW); // captured at the first observable clock
    expect(r.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true);

    // the adoption publishes at the next commit: the epoch-only delta (§13.29)
    const published = await r.engine.run(r.session);
    expect(published.outcome).toBe('committed');
    expect(published.version).toBe(2);
    const served = await r.server.getManifest(r.session.token);
    const manifest = await decryptManifest(served.envelope!, r.session.keys.manifestKey, served.version);
    expect(manifest.recoveryEpoch).toBe(NOW); // fleet truth now — written by the bootstrap device itself
    expect(r.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true);

    // and hygiene is not the casualty: post-epoch garbage still falls
    r.server.clock = () => NOW + 2 * 24 * 3_600;
    const orphanId = await sha256Hex('notes/crashed.md');
    const orphanRev = await sha256Hex('crashed-bytes');
    await r.server.putFile('x', orphanId, orphanRev, 'crashed-bytes');
    r.server.clock = () => NOW + 3 * 24 * 3_600 + 120;
    const cleaned = await r.engine.run(r.session);
    expect(cleaned.errors).toEqual([]);
    expect(cleaned.reclaimed).toBe(1);
    expect(r.server.blobs.has(`${orphanId}/${orphanRev}`)).toBe(false);
    expect(r.server.blobs.has(`${preciousId}/${preciousRev}`)).toBe(true); // the adopted floor still shields
  });

  it('a cancel switch flips mid-run: the very next vault change never happens (P2)', async () => {
    // the review's reproduction shape: two remote tombstones to apply; the
    // plugin is disabled between them. The first trash landed; the second
    // — and every change after — must not.
    const r = await rig();
    const entries = await commitAsPeer(
      r,
      [
        { path: 'notes/a.md', version: 1, deletedAtVersion: 1, contents: 'dead-a' },
        { path: 'notes/b.md', version: 1, deletedAtVersion: 1, contents: 'dead-b' },
      ],
      0,
    );
    await r.vault.write('notes/a.md', 'local-a');
    await r.vault.write('notes/b.md', 'local-b');
    // the settled truth BEFORE the deletions: content hashes match the local
    // files, so both tombstone cells are pure removals, exactly the review's
    // "move to trash" shape
    const hashA = await sha256Hex('local-a');
    const hashB = await sha256Hex('local-b');
    await r.state.settle(
      {
        'notes/a.md': { id: entries[0].id, hash: hashA, version: entries[0].version, rev: entries[0].rev },
        'notes/b.md': { id: entries[1].id, hash: hashB, version: entries[1].version, rev: entries[1].rev },
      },
      0,
      [],
    );

    let disabled = false;
    const frozenOnDisable: VaultStore = {
      read: (path) => r.vault.read(path),
      readBytes: (path) => r.vault.readBytes(path),
      write: (path, contents) => r.vault.write(path, contents),
      remove: async (path) => {
        if (disabled) throw new Error(`the vault was changed after the disable: ${path}`);
        await r.vault.remove(path);
        disabled = true; // the plugin dies the moment the first trash lands
      },
      writeIfUnchanged: (path, expected, contents) => r.vault.writeIfUnchanged(path, expected, contents),
      removeIfUnchanged: async (path, expected) => {
        if (disabled) throw new Error(`the vault was changed after the disable: ${path}`);
        const removed = await r.vault.removeIfUnchanged(path, expected);
        if (removed) {
          disabled = true; // the first trash disables — the second cell must never reach the vault
        }
        return removed;
      },
    };
    const engine = new SyncEngine(r.server, frozenOnDisable, r.state, DEVICE_ID, () => NOW, () => disabled);
    const report = await engine.run({ token: 'tk', keys: r.session.keys });

    expect(report.outcome).toBe('cancelled');
    expect(report.removed).toBe(1); // a.md fell —
    expect(r.vault.files.has('notes/a.md')).toBe(false);
    expect(r.vault.files.has('notes/b.md')).toBe(true); // — and b.md is exactly where it was
    expect(report.version).toBe(0); // nothing settled: the removal the run DID make stays unreported-but-applied
    expect(r.server.manifestVersion).toBe(1); // no commit, no fence, no duty

    // a plugin that loads again finishes the arc honestly
    const resumed = await r.engine.run(r.session);
    expect(resumed.errors).toEqual([]);
    expect(resumed.removed).toBe(1);
    expect(r.vault.files.has('notes/b.md')).toBe(false);
  });

  it('no observable storage clock → no reclamation at all — no client clock ever substitutes (P1)', async () => {
    const r = await rig();
    await commitAsPeer(r, [{ path: 'notes/seed.md', version: 1, contents: 'seed' }], 0); // committed truth at v1
    r.server.hideServerClock = true;
    const garbageId = await sha256Hex('notes/garbage.md');
    const garbageRev = await sha256Hex('garbage-bytes');
    await r.server.putFile('x', garbageId, garbageRev, 'garbage-bytes');
    r.server.backdate(garbageId, garbageRev, 24 * 3_600 + 60);

    const report = await r.engine.run(r.session);

    expect(report.errors).toEqual([]);
    expect(report.reclaimed).toBe(0); // the duty suspends, it never guesses
    expect(report.version).toBe(1); // no fence landed — nothing was pinned
    expect(r.server.blobs.has(`${garbageId}/${garbageRev}`)).toBe(true);
  });

  /**
   * The paused-writer rig (review P1): an engine that parks its FIRST
   * putManifest until released, and reports its first upload. The parking
   * makes the mid-flight pause deterministic, however long the test needs
   * it to be.
   */
  function pausingApi(server: FakeSyncServer): {
    api: SyncApi;
    upload: Promise<{ id: string; rev: string }>;
    resume(): void;
  } {
    let resumeWrite!: () => void;
    const parked = new Promise<void>((res) => {
      resumeWrite = res;
    });
    let parkedOnce = false;
    let reportUpload!: (upload: { id: string; rev: string }) => void;
    const upload = new Promise<{ id: string; rev: string }>((res) => {
      reportUpload = res;
    });
    const api: SyncApi = {
      getManifest: (token: string) => server.getManifest(token),
      putManifest: async (token: string, base: number, envelope: WireEnvelope) => {
        if (!parkedOnce) {
          parkedOnce = true;
          await parked;
        }
        return server.putManifest(token, base, envelope);
      },
      getFile: (token: string, id: string, rev: string) => server.getFile(token, id, rev),
      putFile: async (token: string, id: string, rev: string, raw: string) => {
        await server.putFile(token, id, rev, raw);
        reportUpload({ id, rev });
      },
      deleteFile: (token: string, id: string, rev: string) => server.deleteFile(token, id, rev),
      listFiles: (token: string) => server.listFiles(token),
    };
    return { api, upload, resume: resumeWrite };
  }

  async function pausedWriterRig(server?: FakeSyncServer): Promise<{
    rig: Rig;
    upload: Promise<{ id: string; rev: string }>;
    resume(): void;
  }> {
    const own = server ?? new FakeSyncServer();
    const pausing = pausingApi(own);
    const vault = new MemoryVault();
    const state = await PluginState.load(new MemoryPersistence());
    const engine = new SyncEngine(pausing.api, vault, state, 'cafe0001', () => NOW);
    const keys: DerivedEncryptionKeys = await deriveKeys(EXPORT_KEY);
    const rig: Rig = { server: own, vault, state, engine, session: { token: 'tk', keys } };
    return { rig, upload: pausing.upload, resume: pausing.resume };
  }

  it('deletion is conditional on the manifest version: a paused writer\u2019s commit lands fenced, republished, never broken (P1)', async () => {
    const { rig: writerRig, upload, resume } = await pausedWriterRig();
    // committed truth first: the seed lands at v1
    await commitAsPeer(writerRig, [{ path: 'notes/seed.md', version: 1, contents: 'seed-body' }], 0);

    await writerRig.vault.write('notes/wip.md', 'wip body');
    await writerRig.state.update((d) => {
      d.pendingSelections['notes/wip.md'] = true;
    });
    const writerRun = writerRig.engine.run(writerRig.session);
    const { id: wipId, rev: firstRev } = await upload; // pushed; the writer is now parked at its commit

    // the pause outlives the reclaim window: synchronized clocks, aged upload
    writerRig.server.backdate(wipId, firstRev, 24 * 3_600 + 60);

    // a cleaner device runs: same clocks, the writer's parked upload is an
    // aged orphan against v1 — the duty fences (commits the same content at
    // v2) and deletes it
    const cleaner = await rigOn(writerRig.server, 'feed0002');
    const cleaned = await cleaner.engine.run(cleaner.session);
    expect(cleaned.errors).toEqual([]);
    expect(cleaned.reclaimed).toBe(1);
    expect(cleaned.version).toBe(2); // the fence
    expect(writerRig.server.manifestVersion).toBe(2);

    // the writer wakes: its base 1 is fenced, the CAS answers 409, and the
    // re-merge cannot reuse its staging (§13.11 — the version moved), so it
    // re-encrypts: the manifest it finally publishes names revisions that
    // exist — the review's reproduction ends in convergence, not 404s
    resume();
    const woken = await writerRun;
    expect(woken.outcome).toBe('committed');
    expect(woken.errors).toEqual([]);
    expect(woken.version).toBe(3);
    expect(woken.uploaded).toBe(2); // the parked push, then the re-encrypted one
    const wip = writerRig.state.snapshot['notes/wip.md'];
    expect(wip).toBeDefined();
    expect(wip.rev).not.toBe(firstRev); // never the deleted revision
    expect(writerRig.server.blobs.has(`${wipId}/${firstRev}`)).toBe(false); // hygiene held: the orphan fell
    expect(writerRig.server.blobs.has(`${wipId}/${wip.rev}`)).toBe(true); // …and the published one is present

    // a third device downloads everything, byte-exact (the review's leg)
    const reader = await rigOn(writerRig.server, 'face0003');
    const read = await reader.engine.run(reader.session);
    expect(read.errors).toEqual([]);
    expect(reader.vault.files.get('notes/wip.md')).toBe('wip body');
    expect(reader.vault.files.get('notes/seed.md')).toBe('seed-body');
  });

  it('a committed run\u2019s duty cannot delete what a peer committed in between — the fence CASes AFTER the scan (P1)', async () => {
    const r = await rig();
    await commitAsPeer(r, [{ path: 'notes/seed.md', version: 1, contents: 'seed-body' }], 0);
    // the slow peer\u2019s late revision: pushed past the reclaim window, its
    // commit still in flight — the exact kind of aged blob a NEWER manifest
    // can legitimately come to name
    const slowPath = 'notes/slow.md';
    const slowContents = 'the slow peer\u2019s body, landed late';
    const slowRaw = serializeEnvelope(
      await encryptBytes(r.session.keys.blobKey, new TextEncoder().encode(slowContents), fileAad(slowPath, 2)),
    );
    const slowRev = await sha256Hex(slowRaw);
    const slowId = await sha256Hex(slowPath);
    await r.server.putFile('peer', slowId, slowRev, slowRaw);
    r.server.backdate(slowId, slowRev, 24 * 3_600 + 60);
    const slowEntry: ManifestEntry = {
      path: slowPath,
      id: slowId,
      version: 2,
      rev: slowRev,
      hash: await sha256Hex(slowContents),
      bytes: slowContents.length,
      deviceId: PEER_DEVICE,
      selected: true,
      deletedAtVersion: null,
      updatedAt: NOW,
    };

    // the review\u2019s window, made deterministic: the engine\u2019s own commit at
    // base 1 succeeds, and the slow peer — woken inside the same call —
    // re-pulls the fresh manifest, adds its late entry (naming the AGED
    // revision), and lands a legal CAS at base 2, all before the duty\u2019s scan
    let raced = false;
    const originalPut = r.server.putManifest.bind(r.server);
    r.server.putManifest = async (token: string, base: number, envelope: WireEnvelope) => {
      const out = await originalPut(token, base, envelope);
      if (!raced && base === 1 && out.version === 2) {
        raced = true;
        const latest = await r.server.getManifest('peer');
        const current = await decryptManifest(
          latest.envelope!,
          r.session.keys.manifestKey,
          latest.version,
        );
        current.entries[slowId] = slowEntry;
        await originalPut('peer', 2, await encryptManifest(current, r.session.keys.manifestKey, 3));
      }
      return out;
    };

    await r.vault.write('notes/ours.md', 'ours body');
    await r.state.update((d) => {
      d.pendingSelections['notes/ours.md'] = true;
    });
    const swept = await r.engine.run(r.session);

    // the aged revision was a candidate against the run\u2019s manifest — but a
    // NEWER manifest names it: the scan-to-delete CAS must 409 and the duty
    // must abstain, not delete live data
    expect(swept.outcome).toBe('committed');
    expect(swept.errors).toEqual([]);
    expect(swept.reclaimed).toBe(0);
    expect(swept.version).toBe(2); // its own commit; the abstaining fence pinned nothing
    expect(r.server.manifestVersion).toBe(3); // ours, then the peer\u2019s
    expect(r.server.blobs.has(`${slowId}/${slowRev}`)).toBe(true); // the live revision survived

    // convergence: a fresh device pulls the NEWER manifest and downloads it
    // byte-exact — the review\u2019s failing-download leg, inverted
    const reader = await rigOn(r.server, 'face0003');
    const read = await reader.engine.run(reader.session);
    expect(read.errors).toEqual([]);
    expect(read.reclaimed).toBe(0); // re-judged against v3: the revision is referenced, not garbage
    expect(reader.vault.files.get('notes/slow.md')).toBe(slowContents);
    expect(reader.vault.files.get('notes/ours.md')).toBe('ours body');
    expect(reader.vault.files.get('notes/seed.md')).toBe('seed-body');
  });

  it('a committed run\u2019s duty still reclaims once — its fence CAS lands, deletes, and settles to the pin (P1)', async () => {
    const r = await rig();
    await commitAsPeer(r, [{ path: 'notes/seed.md', version: 1, contents: 'seed-body' }], 0);
    // an honest orphan: uploaded past the window, named by no manifest, ever
    const orphanRaw = serializeEnvelope(
      await encryptBytes(r.session.keys.blobKey, new TextEncoder().encode('orphan body'), fileAad('notes/orphan.md', 1)),
    );
    const orphanRev = await sha256Hex(orphanRaw);
    const orphanId = await sha256Hex('notes/orphan.md');
    await r.server.putFile('peer', orphanId, orphanRev, orphanRaw);
    r.server.backdate(orphanId, orphanRev, 24 * 3_600 + 60);

    await r.vault.write('notes/ours.md', 'ours body');
    await r.state.update((d) => {
      d.pendingSelections['notes/ours.md'] = true;
    });
    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('committed');
    expect(report.errors).toEqual([]);
    expect(report.reclaimed).toBe(1);
    expect(report.version).toBe(3); // the commit at 2, the fence CAS at 3
    expect(r.state.highWaterVersion).toBe(3); // the caller consumed the pin
    expect(r.server.manifestVersion).toBe(3);
    expect(r.server.blobs.has(`${orphanId}/${orphanRev}`)).toBe(false);
  });

  it('a commit never publishes a revision reclamation already removed — staged bytes are restored at publish time (P1)', async () => {
    const { rig: writerRig, upload, resume } = await pausedWriterRig();
    await commitAsPeer(writerRig, [{ path: 'notes/seed.md', version: 1, contents: 'seed-body' }], 0);

    await writerRig.vault.write('notes/wip.md', 'wip body');
    await writerRig.state.update((d) => {
      d.pendingSelections['notes/wip.md'] = true;
    });
    const writerRun = writerRig.engine.run(writerRig.session);
    const { id: wipId, rev: firstRev } = await upload; // pushed; parked at the commit

    // the staged revision is removed mid-run — the very state the review
    // demands a commit must never publish (here out-of-band, so no fence
    // can intervene: the base never moves)
    await writerRig.server.deleteFile('duty', wipId, firstRev);
    expect(writerRig.server.blobs.has(`${wipId}/${firstRev}`)).toBe(false);

    resume();
    const woken = await writerRun;

    expect(woken.outcome).toBe('committed');
    expect(woken.errors).toEqual([]);
    expect(woken.version).toBe(2); // the base never moved — no 409, no re-encrypt
    const wip = writerRig.state.snapshot['notes/wip.md'];
    expect(wip.rev).toBe(firstRev); // the manifest names the staged revision
    // …and it EXISTS: the publishing fence re-created it from the staged
    // bytes before the commit — a remove-then-publish 404 is impossible
    const raw = await writerRig.server.getFile('reader', wipId, firstRev);
    expect(await sha256Hex(raw)).toBe(firstRev); // byte-exact: same rev by construction
    expect(writerRig.server.deletions).toContainEqual({ id: wipId, rev: firstRev }); // the removal happened…
    // …and the publish fence undid it — freshly stamped, its window renewed
  });

  it('a revision staged this run survives even when the storage day turns over mid-run (§13.9)', async () => {
    const r = await rig();
    await r.vault.write('notes/raced.md', 'ours-v1');
    await r.state.update((d) => {
      d.pendingSelections['notes/raced.md'] = true;
    });
    await r.engine.run(r.session); // v1 stamped by the storage clock's NOW
    const first = r.state.snapshot['notes/raced.md'];

    await r.vault.write('notes/raced.md', 'ours-v2'); // a fresh local edit
    let raced = false;
    const originalPut = r.server.putManifest.bind(r.server);
    r.server.putManifest = async (token: string, base: number, envelope: WireEnvelope) => {
      if (!raced) {
        raced = true;
        // the peer wins the commit with different contents for the same file
        await commitAsPeer(r, [{ path: 'notes/raced.md', version: 2, contents: 'theirs-v2' }], r.server.manifestVersion);
        // the storage service's day turns over mid-run: everything uploaded
        // so far is now past the reclaim window by its OWN clock's measure
        r.server.clock = () => NOW + 25 * 3_600;
      }
      return originalPut(token, base, envelope);
    };

    const report = await r.engine.run(r.session);

    // the conflict resolved: theirs took the primary, ours kept as a copy
    expect(report.outcome).toBe('clean');
    expect(report.conflicts).toHaveLength(1);
    expect(r.vault.files.get('notes/raced.md')).toBe('theirs-v2');
    const theirs = r.state.snapshot['notes/raced.md'];
    expect(report.reclaimed).toBe(1); // exactly one rev is dead: the superseded v1

    // the inventory holds the peer's reference and the revoked staging —
    // the v1 revision is gone, the staged one survived the roll-over
    const { rows } = await r.server.listFiles('x');
    expect(rows).toHaveLength(2);
    expect(rows.some((row) => row.rev === theirs.rev)).toBe(true); // the adopted reference
    expect(rows.some((row) => row.rev === first.rev)).toBe(false); // the dead v1 was reclaimed
    const staged = rows.find((row) => row.rev !== theirs.rev)!;
    expect(staged.id).toBe(theirs.id); // the run's own staging, spared by the run itself
  });

  it('two devices: a deselection on one severs the other — local copies kept everywhere', async () => {
    const server = new FakeSyncServer();
    const p = await rigOn(server, 'a1ba0001');
    const q = await rigOn(server, 'b2be0002');

    await p.vault.write('shared/a.md', 'from-p');
    await p.state.update((d) => {
      d.pendingSelections['shared/a.md'] = true;
    });
    expect((await p.engine.run(p.session)).version).toBe(1); // P publishes

    const adopted = await q.engine.run(q.session); // Q bootstraps onto it
    expect(adopted.pulled).toBe(1);
    expect(q.vault.files.get('shared/a.md')).toBe('from-p');

    await q.state.update((d) => {
      d.pendingSelections['shared/a.md'] = false; // Q walks away
    });
    const gone = await q.engine.run(q.session);
    expect(gone.outcome).toBe('committed');
    expect(gone.deselected).toBe(1);
    expect(q.vault.files.get('shared/a.md')).toBe('from-p'); // Q's copy kept
    expect(q.state.snapshot['shared/a.md']).toBeUndefined();

    // P's next run sees the entry drop out of the manifest: a sever, not a loss
    const severed = await p.engine.run(p.session);
    expect(severed.outcome).toBe('clean');
    expect(severed.errors).toEqual([]);
    expect(p.vault.files.get('shared/a.md')).toBe('from-p'); // P's copy kept too
    expect(p.state.snapshot['shared/a.md']).toBeUndefined(); // …and untracked
    expect(p.state.highWaterVersion).toBe(2);
  });

  it('two devices: a deletion propagates to the other as a remove', async () => {
    const server = new FakeSyncServer();
    const p = await rigOn(server, 'a1ba0001');
    const q = await rigOn(server, 'b2be0002');

    await p.vault.write('shared/doomed.md', 'from-p');
    await p.state.update((d) => {
      d.pendingSelections['shared/doomed.md'] = true;
    });
    await p.engine.run(p.session); // v1: both sides converge first
    await q.engine.run(q.session);

    await p.vault.remove('shared/doomed.md');
    const death = await p.engine.run(p.session); // P publishes the tombstone
    expect(death.outcome).toBe('committed');
    expect(death.tombstoned).toBe(1);

    const onQ = await q.engine.run(q.session); // Q pulls the deletion
    expect(onQ.outcome).toBe('clean');
    expect(onQ.removed).toBe(1);
    expect(q.vault.files.has('shared/doomed.md')).toBe(false);
    expect(q.state.snapshot['shared/doomed.md']).toBeUndefined();
  });

  it('a STALE deletion preserves the never-seen newer revision — no byte dies of stale knowledge (P1)', async () => {
    // the review's reproduction: B settled the old revision; A uploaded a
    // newer edit and committed; B deleted its older local copy BEFORE
    // pulling. The old arm tombstoned A's revision sight-unseen and the
    // cleanup deleted its blob — the newer revision 404'd forever.
    const server = new FakeSyncServer();
    const a = await rigOn(server, 'a1ba0001');
    const b = await rigOn(server, 'b2be0002');

    const first = await commitAsPeer(b, [{ path: 'notes/stale.md', version: 1, contents: 'the-old-body' }], 0);
    await b.vault.write('notes/stale.md', 'the-old-body');
    await b.state.settle(
      // B's settled truth: exactly the old revision
      { 'notes/stale.md': { id: first[0].id, hash: first[0].hash, version: 1, rev: first[0].rev } },
      0,
      [],
    );
    // A commits a NEWER edit while B is not watching
    const newer = await commitAsPeer(a, [{ path: 'notes/stale.md', version: 2, contents: 'the-unseen-edit' }], 1);

    // B deletes its old local copy before ever seeing the newer edit
    b.vault.files.delete('notes/stale.md');

    const stale = await b.engine.run(b.session);

    expect(stale.outcome).toBe('committed');
    expect(stale.version).toBe(3); // A's v2, then the tombstone
    expect(stale.errors).toEqual([]);
    expect(stale.tombstoned).toBe(1); // the deletion takes the primary —
    expect(stale.conflicts).toHaveLength(1); // — but the unseen bytes ride out
    const copy = stale.conflicts[0];
    expect(copy.startsWith('notes/')).toBe(true);
    expect(copy).toContain('(sync-conflict');
    expect(b.vault.files.get(copy)).toBe('the-unseen-edit'); // byte-exact: A's edit, preserved
    expect(b.vault.files.has('notes/stale.md')).toBe(false); // B's local deletion stands

    // the server obeys the fleet-wide deletion: the newer blob fell to
    // cleanup — its CONTENT preserved by the copy, not destroyed with it
    await expect(server.getFile('x', newer[0].id, newer[0].rev)).rejects.toThrow();

    // …and A's own device — which held the edit as its primary — preserves
    // it too as the tombstone reaches it: the deletion wins the primary
    // everywhere, and the unseen edit survives everywhere it existed
    await a.vault.write('notes/stale.md', 'the-unseen-edit');
    await a.state.settle(
      { 'notes/stale.md': { id: first[0].id, hash: first[0].hash, version: 1, rev: first[0].rev } },
      0,
      [],
    );
    const onA = await a.engine.run(a.session);
    expect(onA.errors).toEqual([]);
    expect(a.vault.files.has('notes/stale.md')).toBe(false); // the primary obeys
    const preserved = [...a.vault.files.entries()].filter(([path]) => path.includes('sync-conflict'));
    expect(preserved).toHaveLength(1);
    expect(preserved[0][1]).toBe('the-unseen-edit'); // A's edit survives on A as well
  });

  it('a same-second copy collision never overwrites the earlier copy — the landing disambiguates (P1, §13.38)', async () => {
    // the review's reproduction: the copy stamp has one-second precision
    // and the vault writer OVERWRITES — an earlier preservation landing in
    // the same second (a prior run's copy, this rig's clock is fixed) was
    // REPLACED by the stale-deletion fix, its bytes destroyed. The probe
    // now sees the taken name and moves the landing; both copies survive.
    const server = new FakeSyncServer();
    const a = await rigOn(server, 'a1ba0001');
    const b = await rigOn(server, 'b2be0002');

    const first = await commitAsPeer(b, [{ path: 'notes/stale.md', version: 1, contents: 'the-old-body' }], 0);
    await b.vault.write('notes/stale.md', 'the-old-body');
    await b.state.settle(
      { 'notes/stale.md': { id: first[0].id, hash: first[0].hash, version: 1, rev: first[0].rev } },
      0,
      [],
    );
    await commitAsPeer(a, [{ path: 'notes/stale.md', version: 2, contents: 'the-unseen-edit' }], 1);
    b.vault.files.delete('notes/stale.md'); // B's stale deletion, the §13.34 arc

    // the EARLIER preservation: this very second's exact copy name, holding
    // different bytes than the one about to land
    const earlier = conflictCopyPath('notes/stale.md', 'b2be0002', NOW);
    await b.vault.write(earlier, 'an-earlier-preservation');

    const stale = await b.engine.run(b.session);

    expect(stale.outcome).toBe('committed');
    expect(stale.errors).toEqual([]);
    // the earlier copy is untouched — the old code overwrote it
    expect(b.vault.files.get(earlier)).toBe('an-earlier-preservation');
    // the unseen edit landed BESIDE it, under the disambiguated name
    expect(stale.conflicts).toHaveLength(1);
    const copy = stale.conflicts[0];
    expect(copy).not.toBe(earlier);
    expect(copy).toBe(conflictCopyPath('notes/stale.md', 'b2be0002', NOW, 2));
    expect(b.vault.files.get(copy)).toBe('the-unseen-edit'); // byte-exact, both facts alive
    const copies = [...b.vault.files.keys()].filter((p) => p.includes('sync-conflict')).sort();
    expect(copies).toEqual([earlier, copy].sort());
  });

  it('an identical earlier copy is the same fact once — no rewrite, no second copy (§13.38)', async () => {
    // the dedupe leg: an earlier run already preserved exactly these
    // bytes at this second's name — landing another copy would spiral the
    // same fact into near-duplicates. The probe sees the identical content
    // and returns the existing copy as the preservation.
    const server = new FakeSyncServer();
    const a = await rigOn(server, 'a1ba0001');
    const b = await rigOn(server, 'b2be0002');

    const first = await commitAsPeer(b, [{ path: 'notes/stale.md', version: 1, contents: 'the-old-body' }], 0);
    await b.vault.write('notes/stale.md', 'the-old-body');
    await b.state.settle(
      { 'notes/stale.md': { id: first[0].id, hash: first[0].hash, version: 1, rev: first[0].rev } },
      0,
      [],
    );
    await commitAsPeer(a, [{ path: 'notes/stale.md', version: 2, contents: 'the-unseen-edit' }], 1);
    b.vault.files.delete('notes/stale.md');

    const earlier = conflictCopyPath('notes/stale.md', 'b2be0002', NOW);
    await b.vault.write(earlier, 'the-unseen-edit'); // already preserved, byte-identical

    const stale = await b.engine.run(b.session);

    expect(stale.outcome).toBe('committed');
    expect(stale.errors).toEqual([]);
    expect(stale.conflicts).toEqual([earlier]); // the existing copy IS the preservation
    const copies = [...b.vault.files.keys()].filter((p) => p.includes('sync-conflict'));
    expect(copies).toEqual([earlier]); // one copy of the fact, not two
    expect(b.vault.files.get(earlier)).toBe('the-unseen-edit');
  });

  it('a server switch never carries history across — a deletion decided on A cannot touch B (P1, §13.39)', async () => {
    // the review's reproduction: the same path synced INDEPENDENTLY on two
    // servers; the user deleted the local file while using A; the next
    // sync ran against B's manifest with A's snapshot still in the flat
    // state — the stale-history adjudication tombstoned and deleted B's
    // own note. History is scoped per issuer (v2): B's run sees B's
    // EMPTY slice, adjudicates the never-seen path as a pull, and A's
    // slice keeps A's truth untouched.
    const issuerA = 'https://a.example';
    const issuerB = 'https://b.example';
    const serverA = new FakeSyncServer();
    const serverB = new FakeSyncServer();
    const vault = new MemoryVault();
    const state = await PluginState.load(new MemoryPersistence());
    const keys = await deriveKeys(EXPORT_KEY);
    const viewA = state.historyFor(issuerA);
    const viewB = state.historyFor(issuerB);
    const engineFor = (server: SyncApi) => new SyncEngine(server, vault, state, DEVICE_ID, () => NOW);
    const sess = { token: 'tk', keys };

    // the A line: the device selects and syncs the note, then edits it
    await vault.write('notes/plan.md', 'the-a-version');
    await state.update((d) => {
      d.pendingSelections['notes/plan.md'] = true;
    });
    await engineFor(serverA).run(sess, serverA, viewA); // the v0 bootstrap, v1
    await vault.write('notes/plan.md', 'the-a-edit');
    await engineFor(serverA).run(sess, serverA, viewA); // the edit lands, v2
    expect(viewA.highWaterVersion).toBeGreaterThanOrEqual(2);
    const aRev = viewA.snapshot['notes/plan.md'];
    expect(aRev).toBeDefined();

    // the B line: another fleet synced the SAME path, independently
    const peerB = await rigOn(serverB, 'feedbeef');
    await commitAsPeer(peerB, [{ path: 'notes/plan.md', version: 1, contents: 'b-independently-synced' }], 0);

    // the user deletes the local file while using A — the deletion is
    // decided against A's snapshot, and no A-run has landed it yet
    await vault.remove('notes/plan.md');

    // …and switches to B: the review's destruction window
    const onB = await engineFor(serverB).run(sess, serverB, viewB);

    // B's manifest already matches what the run converged to — a pull
    // that publishes nothing is 'clean'; the demand is non-destruction
    expect(['clean', 'committed']).toContain(onB.outcome);
    expect(onB.errors).toEqual([]);
    expect(onB.tombstoned).toBe(0); // B's own note is NOT deleted by A's stale truth
    expect(onB.pulled).toBe(1); // a never-seen path pulls: B's content restores the file
    expect(await vault.read('notes/plan.md')).toBe('b-independently-synced');
    // B's slice freshly adjudicated this server — B's entry at B's rev
    const bEntry = viewB.snapshot['notes/plan.md'];
    expect(bEntry).toBeDefined();
    expect(bEntry.rev).not.toBe(aRev.rev); // a different lineage, not A's carried over
    // A's slice keeps A's truth, untouched by B's run
    expect(viewA.snapshot['notes/plan.md']).toEqual(aRev);
    expect(viewA.highWaterVersion).toBeGreaterThanOrEqual(2);
    // B's bytes are whole on the server: the stale-history tombstone of
    // the old flat state would have deleted this very revision
    await expect(serverB.getFile('x', bEntry.id, bEntry.rev)).resolves.toBeTruthy();
  });

  it('upgrading from v1 parks the flat history — B\'s first run after the upgrade destroys nothing (P1, §13.41)', async () => {
    // the review's reproduction: a v1 device synced server A, deleted a
    // file locally, then LOGGED IN to server B without ever syncing B —
    // and upgraded. The v1 session names B, but the flat truth on disk
    // is A's (with the deletion decided against A's snapshot); the
    // migrated record must not attach it to B, or B's first run would
    // tombstone B's independent revision out of A's stale knowledge.
    const issuerB = 'https://b.example';
    const serverB = new FakeSyncServer();
    const vault = new MemoryVault();
    const parkedSnapshotEntry = {
      id: await sha256Hex('notes/plan.md'),
      hash: 'a'.repeat(64),
      version: 2,
      rev: 'e'.repeat(64),
    };
    const persistence = new MemoryPersistence();
    persistence.data = {
      schema: 1, // the ABSOLUTE v1 record: flat history, a session naming B
      settings: { serverUrl: issuerB, username: 'alice' },
      deviceId: 'cafe0001',
      session: { token: 'tk', serverUrl: issuerB },
      keys: { blobKey: 'bk', manifestKey: 'mk' },
      highWaterVersion: 2,
      snapshot: { 'notes/plan.md': parkedSnapshotEntry }, // A's settled truth…
      pendingSelections: {},
      reclaimEpochAt: null,
    };
    const state = await PluginState.load(persistence); // the upgrade: parks, never attaches

    const keys = await deriveKeys(EXPORT_KEY);
    const viewB = state.historyFor(issuerB);
    const engineB = new SyncEngine(serverB, vault, state, 'cafe0001', () => NOW);

    // B's independent lineage carries the path; A's parked truth claims
    // the same one at a different rev
    const peerB = await rigOn(serverB, 'feedbeef');
    await commitAsPeer(peerB, [{ path: 'notes/plan.md', version: 1, contents: 'b-independently-synced' }], 0);
    // and the local file is GONE — the user's v1-era deletion, decided
    // against A's snapshot while the session already named B
    expect(await vault.read('notes/plan.md')).toBeNull();

    const report = await engineB.run({ token: 'tk', keys }, serverB, viewB); // B's first run

    expect(report.errors).toEqual([]);
    expect(report.tombstoned).toBe(0); // no deletion crosses the upgrade
    expect(report.pulled).toBe(1); // B's never-seen path restores the file
    expect(await vault.read('notes/plan.md')).toBe('b-independently-synced');
    const bEntry = viewB.snapshot['notes/plan.md'];
    expect(bEntry).toBeDefined(); // B's slot freshly adjudicated B's own truth…
    expect(bEntry.rev).not.toBe(parkedSnapshotEntry.rev); // …never A's carried over
    await expect(serverB.getFile('x', bEntry.id, bEntry.rev)).resolves.toBeTruthy();
    // the parked A-truth stays parked — inert under the DEFAULT slot, on
    // disk for a downgraded build, read by no login
    expect(state.historyFor('').snapshot['notes/plan.md']).toEqual(parkedSnapshotEntry);
    expect(state.historyFor('').highWaterVersion).toBe(2);
  });

  it('an edit landing while the recovery copy is being saved keeps its own copy — nothing lands blind (P1, §13.42)', async () => {
    // the review's reproduction: the pull saved a conflict copy of the
    // mid-download edit, and an edit typed WHILE THAT COPY WAS BEING
    // SAVED was then overwritten by the final write — it survived in
    // neither file. The landing is now conditional on the vault still
    // holding the bytes each round preserved: the window edit gets its
    // own copy, and the remote lands only after.
    const r = await rig();
    await r.vault.write('notes/x.md', 'original');
    await r.state.update((d) => {
      d.pendingSelections['notes/x.md'] = true;
    });
    await r.engine.run(r.session); // v1: the settled world S = original

    // the user edits locally; the peer commits a newer revision remotely
    await r.vault.write('notes/x.md', 'edit-1');
    await commitAsPeer(r, [{ path: 'notes/x.md', version: 2, contents: 'remote-newer' }], 1);

    // the download races a first human edit…
    let downloadFired = false;
    const origGet = r.server.getFile.bind(r.server);
    r.server.getFile = async (token: string, id: string, rev: string) => {
      const out = await origGet(token, id, rev);
      if (!downloadFired) {
        downloadFired = true;
        await r.vault.write('notes/x.md', 'mid-download-edit');
      }
      return out;
    };
    // …and the copy of THAT edit races a second one — the review's window
    const racingVault: VaultStore = {
      read: (path) => r.vault.read(path),
      readBytes: (path) => r.vault.readBytes(path),
      write: async (path, contents) => {
        await r.vault.write(path, contents);
        if (path.includes('sync-conflict') && contents === 'mid-download-edit') {
          // the user types while the recovery copy is being saved
          await r.vault.write('notes/x.md', 'the-copy-window-edit');
        }
      },
      remove: (path) => r.vault.remove(path),
      writeIfUnchanged: (path, expected, contents) => r.vault.writeIfUnchanged(path, expected, contents),
      removeIfUnchanged: (path, expected) => r.vault.removeIfUnchanged(path, expected),
    };
    const engine = new SyncEngine(r.server, racingVault, r.state, DEVICE_ID, () => NOW);

    const report = await engine.run(r.session);

    expect(report.errors).toEqual([]);
    expect(report.pulled).toBe(1);
    expect(r.vault.files.get('notes/x.md')).toBe('remote-newer'); // the primary converged
    // every edit survived, each in its own copy: the pre-run edit (the
    // both-changed arm), the mid-download edit (the re-check's copy),
    // AND the window edit — the review's lost one — in its own copy
    const preserved = [...r.vault.files.entries()]
      .filter(([path]) => path.includes('sync-conflict'))
      .map(([, contents]) => contents)
      .sort();
    expect(preserved).toEqual(['edit-1', 'mid-download-edit', 'the-copy-window-edit'].sort());
    expect(report.conflicts).toHaveLength(3);
  });

  it('an edit landing while the tombstone copy is being saved keeps its own copy before the removal (P1, §13.42)', async () => {
    // the same window on the removal verb: the fleet deleted the file,
    // the diverging local was preserved as a copy, and an edit typed
    // during THAT save was previously trashed with the primary — it
    // survived in neither place. The removal is now conditional on the
    // vault still holding what the last copy captured: the window edit
    // gets its own copy, then the deletion takes the primary.
    const r = await rig();
    await r.vault.write('notes/y.md', 'original');
    await r.state.update((d) => {
      d.pendingSelections['notes/y.md'] = true;
    });
    await r.engine.run(r.session); // v1

    await r.vault.write('notes/y.md', 'edit-1'); // the diverged local
    await commitAsPeer(r, [{ path: 'notes/y.md', version: 2, deletedAtVersion: 2, contents: 'dead' }], 1); // the fleet tombstone

    const racingVault: VaultStore = {
      read: (path) => r.vault.read(path),
      readBytes: (path) => r.vault.readBytes(path),
      write: async (path, contents) => {
        await r.vault.write(path, contents);
        if (path.includes('sync-conflict') && contents === 'edit-1') {
          // the user types while the divergence copy is being saved
          await r.vault.write('notes/y.md', 'the-remove-window-edit');
        }
      },
      remove: (path) => r.vault.remove(path),
      writeIfUnchanged: (path, expected, contents) => r.vault.writeIfUnchanged(path, expected, contents),
      removeIfUnchanged: (path, expected) => r.vault.removeIfUnchanged(path, expected),
    };
    const engine = new SyncEngine(r.server, racingVault, r.state, DEVICE_ID, () => NOW);

    const report = await engine.run(r.session);

    expect(report.errors).toEqual([]);
    // the deletion wins the primary — and BOTH edits survived as copies
    expect(r.vault.files.has('notes/y.md')).toBe(false);
    const preserved = [...r.vault.files.entries()]
      .filter(([path]) => path.includes('sync-conflict'))
      .map(([, contents]) => contents)
      .sort();
    expect(preserved).toEqual(['edit-1', 'the-remove-window-edit'].sort());
    expect(report.conflicts).toHaveLength(2);
  });

  it('a stop request filed mid-upload survives the landing — consumes are armed with the intent value the plan acted on (P1)', async () => {
    // the review's race: the first upload in flight, the user chooses
    // "Stop syncing", and the completed upload's settle used to clear the
    // request — the file stayed selected and the intent vanished.
    const r = await rig();
    await r.vault.write('notes/stop.md', 'v1 body');
    await r.state.update((d) => {
      d.pendingSelections['notes/stop.md'] = true;
    });

    // park the FIRST upload deterministically: report that it began, hold
    // until released
    let releaseUpload!: () => void;
    let uploadStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      uploadStarted = resolve;
    });
    const parked = new Promise<void>((resolve) => {
      releaseUpload = resolve;
    });
    let gated = false;
    const originalPutFile = r.server.putFile.bind(r.server);
    r.server.putFile = async (token: string, id: string, rev: string, raw: string) => {
      if (!gated) {
        gated = true;
        uploadStarted();
        await parked;
      }
      return originalPutFile(token, id, rev, raw);
    };

    const inFlight = r.engine.run(r.session);
    await started; // the run is executing this file's cell, upload mid-flight
    // the user chooses "Stop syncing" NOW — the plan already drew this cell
    // as a select
    await r.state.update((d) => {
      d.pendingSelections['notes/stop.md'] = false;
    });
    releaseUpload();
    const report = await inFlight;

    expect(report.errors).toEqual([]);
    expect(report.outcome).toBe('committed'); // the plan's select won its run…
    expect(report.uploaded).toBe(1);
    expect(r.state.snapshot['notes/stop.md']).toBeDefined(); // …the landing and settlement happened
    // THE P1: the stop request survived the landing — the settle consumed
    // the intent only as the value the plan acted on (true), and the
    // flipped one stayed armed
    expect(r.state.pendingSelections['notes/stop.md']).toBe(false);

    // the next run honors the survivor: the file severs, the local copy kept
    const severed = await r.engine.run(r.session);
    expect(severed.outcome).toBe('committed');
    expect(severed.deselected).toBe(1);
    expect(r.vault.files.get('notes/stop.md')).toBe('v1 body'); // severing keeps the local copy everywhere
    expect(r.state.pendingSelections['notes/stop.md']).toBeUndefined(); // consumed by the run that honored it
    expect(r.state.snapshot['notes/stop.md']).toBeUndefined();
  });

  it('the mirror: a re-sync request filed mid-sever survives the landing (P1)', async () => {
    const r = await rig();
    await r.vault.write('notes/comeback.md', 'come body');
    await r.state.update((d) => {
      d.pendingSelections['notes/comeback.md'] = true;
    });
    await r.engine.run(r.session); // v1: selected, settled
    await r.state.update((d) => {
      d.pendingSelections['notes/comeback.md'] = false; // "stop syncing"
    });

    // park the sever's commit AFTER it lands, BEFORE the run sees the
    // answer: the deselect is consumed in the ctx, the settle has not run
    let releaseCommit!: () => void;
    let commitAnswered!: () => void;
    const answered = new Promise<void>((resolve) => {
      commitAnswered = resolve;
    });
    const parked = new Promise<void>((resolve) => {
      releaseCommit = resolve;
    });
    let gated = false;
    const originalPut = r.server.putManifest.bind(r.server);
    r.server.putManifest = async (token: string, base: number, envelope: WireEnvelope) => {
      const out = await originalPut(token, base, envelope);
      if (!gated) {
        gated = true;
        commitAnswered();
        await parked;
      }
      return out;
    };

    const severing = r.engine.run(r.session);
    await answered; // the commit landed; the settle is still to come
    // the user re-selects mid-flight — the opposite flip, same race
    await r.state.update((d) => {
      d.pendingSelections['notes/comeback.md'] = true;
    });
    releaseCommit();
    const severed = await severing;

    expect(severed.deselected).toBe(1); // the plan's sever won its run…
    expect(r.state.pendingSelections['notes/comeback.md']).toBe(true); // …but the re-select survived the landing

    // and the next run honors the survivor: the file synchronizes again
    const resynced = await r.engine.run(r.session);
    expect(resynced.errors).toEqual([]);
    expect(resynced.uploaded).toBe(1); // the re-selection pushes fresh
    expect(r.state.pendingSelections['notes/comeback.md']).toBeUndefined();
    expect(r.state.snapshot['notes/comeback.md']).toBeDefined();
    const served = await r.server.getManifest(r.session.token);
    const manifest = await decryptManifest(served.envelope!, r.session.keys.manifestKey, served.version);
    expect(manifest.entries[await sha256Hex('notes/comeback.md')].selected).toBe(true);
  });

  it('a rebuilt fleet: the recorded high-water refuses the reset until the device\u2019s own state resets (P1, the documented recovery)', async () => {
    // the recipe's ordering, pinned: a rebuilt fleet (password reset,
    // manifest and blobs wiped) starts its versions over, and a device
    // still holding the abandoned fleet's recorded truth refuses it as a
    // possible rollback — deliberately. The device's own recorded-state
    // reset is what unblocks the rejoin, so the doc puts it first.
    const rebuilt = new FakeSyncServer();
    const pioneer = await rigOn(rebuilt, 'a1ba0001'); // the first re-registered device
    await pioneer.vault.write('notes/new-fleet.md', 'fresh body');
    await pioneer.state.update((d) => {
      d.pendingSelections['notes/new-fleet.md'] = true;
    });
    const boot = await pioneer.engine.run(pioneer.session);
    expect(boot.outcome).toBe('committed');
    expect(boot.version).toBe(1); // the rebuilt fleet's first commit

    // the holdout: enrolled with the new credential, but its data.json
    // still carries the abandoned fleet's high-water and snapshot
    const holdout = await rigOn(rebuilt, 'b2be0002');
    const oldId = await sha256Hex('notes/old-fleet.md');
    await holdout.vault.write('notes/old-fleet.md', 'kept through the reset'); // the vault survives everything
    await holdout.state.settle(
      { 'notes/old-fleet.md': { id: oldId, hash: 'a'.repeat(64), version: 3, rev: 'c'.repeat(64) } },
      5,
      [],
    );

    const refused = await holdout.engine.run(holdout.session);
    expect(refused.outcome).toBe('suspicion'); // the deliberate rollback refusal — facet two's rejection
    expect(refused.version).toBe(1);
    expect(holdout.vault.files.has('notes/new-fleet.md')).toBe(false); // nothing moved
    expect(holdout.vault.files.get('notes/old-fleet.md')).toBe('kept through the reset'); // the vault is untouched by the refusal

    // the documented resolution, same device: its recorded state resets
    // (the recipe's data.json deletion with the plugin disabled — the
    // vault files, the session, and the fleet all stand as they are)
    await holdout.state.settle({}, 0, []);
    const rejoined = await holdout.engine.run(holdout.session);
    expect(rejoined.errors).toEqual([]);
    expect(rejoined.pulled).toBe(1); // the rebuilt fleet's content arrives
    expect(holdout.vault.files.get('notes/new-fleet.md')).toBe('fresh body');
  });
});

describe('the §13.43 text-only ingress', () => {
  it('a binary local file under a selected path is a typed refusal — nothing uploads, the fleet still syncs', async () => {
    const r = await rig();
    // The desktop reality the review reproduced: the adapter hands back
    // the RAW bytes (a PNG header is not UTF-8) while the old string read
    // hands back REPLACED bytes — the upload "succeeded" and the round
    // trip landed with different content. The strict ingress keys off
    // the raw bytes, exactly as the installed adapter now reports them.
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xfe, 0x89, 0x00, 0xff]);
    const honestBytes: VaultStore = {
      read: (path) => r.vault.read(path),
      readBytes: (path) => (path === 'assets/logo.png' ? Promise.resolve(png) : r.vault.readBytes(path)),
      write: (path, contents) => r.vault.write(path, contents),
      remove: (path) => r.vault.remove(path),
      writeIfUnchanged: (path, expected, contents) => r.vault.writeIfUnchanged(path, expected, contents),
      removeIfUnchanged: (path, expected) => r.vault.removeIfUnchanged(path, expected),
    };
    const engine = new SyncEngine(r.server, honestBytes, r.state, DEVICE_ID, () => NOW);
    await r.vault.write('notes/ok.md', 'plain markdown'); // the neighborhood: an honest file in the same run
    await r.state.update((d) => {
      d.pendingSelections['assets/logo.png'] = true;
      d.pendingSelections['notes/ok.md'] = true;
    });

    const report = await engine.run(r.session);

    // §13.19's discipline: the attachment is a reported skip, never a
    // failed run — the honest file commits around it
    expect(report.outcome).toBe('committed');
    expect(report.uploaded).toBe(1);
    expect(report.errors).toHaveLength(1);
    expect(report.errors[0]).toContain('assets/logo.png');
    expect(report.errors[0]).toContain('not valid UTF-8 text');
    expect(r.server.manifestVersion).toBe(1);
    // no blob of the attachment reached the server
    const id = await sha256Hex('assets/logo.png');
    for (const key of r.server.blobs.keys()) {
      expect(key.startsWith(`${id}/`)).toBe(false);
    }
    // and none of it settled on the device: the intent stays staged for
    // the user to deselect (the toggle-off path), the snapshot never
    // formed a truth that would let a later run mistake the
    // undecodable-but-unread file for an edit or a deletion
    expect(r.state.pendingSelections['assets/logo.png']).toBe(true);
    expect(r.state.snapshot['assets/logo.png']).toBeUndefined();
    expect(r.vault.files.get('notes/ok.md')).toBe('plain markdown');
  });

  it('a binary remote blob refuses the pull — the primary stays absent, no snapshot lie, the fleet keeps landing', async () => {
    const r = await rig();
    // A peer's buggy build uploaded an attachment: the envelope holds
    // honest PNG bytes, and the manifest hash matches THOSE bytes — the
    // entry is internally consistent, just not text the pipeline carries
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xfe, 0x89, 0x00, 0xff]);
    const path = 'assets/logo.png';
    const id = await sha256Hex(path);
    const envelope = await encryptBytes(r.session.keys.blobKey, png, fileAad(path, 1));
    const raw = serializeEnvelope(envelope);
    const rev = await sha256Hex(raw);
    await r.server.putFile('peer', id, rev, raw);
    const binaryEntry: ManifestEntry = {
      path,
      id,
      version: 1,
      rev,
      hash: await sha256Hex(png),
      bytes: png.length,
      deviceId: PEER_DEVICE,
      selected: true,
      deletedAtVersion: null,
      updatedAt: NOW,
    };
    // the neighborhood: an honest text revision rides the same manifest
    const okPath = 'notes/good.md';
    const okId = await sha256Hex(okPath);
    const okEnvelope = await encryptBytes(r.session.keys.blobKey, new TextEncoder().encode('good body'), fileAad(okPath, 1));
    const okRaw = serializeEnvelope(okEnvelope);
    const okRev = await sha256Hex(okRaw);
    await r.server.putFile('peer', okId, okRev, okRaw);
    const goodEntry: ManifestEntry = {
      path: okPath,
      id: okId,
      version: 1,
      rev: okRev,
      hash: await sha256Hex('good body'),
      bytes: 'good body'.length,
      deviceId: PEER_DEVICE,
      selected: true,
      deletedAtVersion: null,
      updatedAt: NOW,
    };
    const manifest: DecryptedManifest = {
      schema: 1,
      entries: { [id]: binaryEntry, [okId]: goodEntry },
      recoveryEpoch: SEED_EPOCH,
    };
    await r.server.putManifest('peer', 0, await encryptManifest(manifest, r.session.keys.manifestKey, 1));

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean'); // nothing to commit: the refusal published nothing
    expect(report.pulled).toBe(1); // the honest text file landed
    expect(report.errors).toHaveLength(1);
    expect(report.errors[0]).toContain(path);
    expect(report.errors[0]).toContain('not valid UTF-8 text');
    // the attachment stayed where it was: nothing dangerous ever lands
    // in the vault, the snapshot never claims a pull that did not
    // happen, and the manifest keeps the entry — a fixed peer build can
    // replace it with a revision that lands normally next run
    expect(r.vault.files.has(path)).toBe(false);
    expect(r.state.snapshot[path]).toBeUndefined();
    expect(r.server.manifestVersion).toBe(1);
    expect(r.vault.files.get(okPath)).toBe('good body');
  });
});
