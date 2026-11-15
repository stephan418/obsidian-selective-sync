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
import { DecryptedManifest, ManifestEntry, encryptManifest } from '../src/manifest';
import { PluginState } from '../src/state';
import { FakeSyncServer, MemoryPersistence, MemoryVault } from './fixtures';

// The §7 run against the in-memory CAS server: every decision-table cell
// of root §9 that a single device can land, the binding of §13.11's
// version-authenticated staging, the retry bounds, cleanup after winning
// commits, and single-flight coalescing.

const EXPORT_KEY = b64UrlEncode(new Uint8Array(Array.from({ length: 64 }, (_, i) => (i * 13) % 256)));
const DEVICE_ID = 'cafe0001';
const PEER_DEVICE = 'feed0002';
const NOW = 1_700_000_000;

interface Rig {
  server: FakeSyncServer;
  vault: MemoryVault;
  state: PluginState;
  engine: SyncEngine;
  session: EngineSession;
}

async function rig(): Promise<Rig> {
  const server = new FakeSyncServer();
  const state = await PluginState.load(new MemoryPersistence());
  const vault = new MemoryVault();
  const engine = new SyncEngine(server, vault, state, DEVICE_ID, () => NOW);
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
  const manifest: DecryptedManifest = { schema: 1, entries: Object.fromEntries(entries.map((e) => [e.id, e])) };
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
    await r.state.update((d) => {
      d.highWaterVersion = 7;
    });
    await r.server.putManifest('peer', 0, await encryptManifest({ schema: 1, entries: {} }, r.session.keys.manifestKey, 1));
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
    const manifest: DecryptedManifest = { schema: 1, entries: { [bogus.id]: bogus } };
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
    expect((await second).outcome).toBe('committed'); // coalesced onto the live run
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
    await r.server.putFile('peer', entries[0].id, entries[0].rev, '{"iv":"tampered","ct":"bytes"}');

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
    await r.server.putFile('peer', entries[0].id, entries[0].rev, healthy);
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
    await r.server.putFile('peer', entries[0].id, entries[0].rev, 'broken-bytes');

    const report = await r.engine.run(r.session);

    expect(report.outcome).toBe('clean');
    expect(report.errors).toHaveLength(1);
    expect(r.state.snapshot['notes/remote.md']).toBeUndefined(); // P1: not "synced" until pulled
    expect(r.vault.files.size).toBe(0);

    await r.server.putFile('peer', entries[0].id, entries[0].rev, healthy);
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
