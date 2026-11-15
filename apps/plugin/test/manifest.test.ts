import { describe, expect, it } from 'vitest';

import { CryptoError, Envelope, b64UrlEncode, deriveKeys, encryptBytes, manifestAad } from '../src/crypto';
import {
  DecryptedManifest,
  TOMBSTONE_RETENTION_DAYS,
  applyEntry,
  compactManifest,
  decryptManifest,
  deselectFile,
  encryptManifest,
  isVersionSuspicious,
  newManifest,
  stagePushedFile,
  tombstoneFile,
} from '../src/manifest';

// The manifest codec (plan §6, frozen schema v1 with `rev`): the version
// AAD makes replays fail, entry ops are pure, compaction follows §13.5/6.

const EXPORT_KEY = b64UrlEncode(new Uint8Array(Array.from({ length: 64 }, (_, i) => i)));

const DAYS = 86_400;

async function manifestKey(): Promise<string> {
  return (await deriveKeys(EXPORT_KEY)).manifestKey;
}

/** Deterministic lowercase-hex identifiers — the frozen wire shapes (P2). */
function hex64(seed: string): string {
  let out = '';
  for (const ch of seed) out += ch.charCodeAt(0).toString(16).padStart(2, '0');
  return (out + '0'.repeat(64)).slice(0, 64);
}

const idOf = (path: string): string => hex64(`id:${path}`);

function staged(manifest: DecryptedManifest, path: string, version: number, deviceId = 'a1b2c3d4'): DecryptedManifest {
  return stagePushedFile(
    manifest,
    {
      path,
      id: idOf(path),
      rev: hex64(`rev:${path}`),
      hash: hex64(`hash:${path}`),
      bytes: path.length,
    },
    version,
    deviceId,
    version * 1_000,
  );
}

describe('manifest codec', () => {
  it('bootstraps empty with the frozen schema', () => {
    expect(newManifest()).toEqual({ schema: 1, entries: {}, recoveryEpoch: null });
  });

  it('encrypts → decrypts round-trip with the committed version bound as AAD', async () => {
    const mk = await manifestKey();
    const manifest = staged(staged(newManifest(), 'a.md', 1), 'b.md', 2);
    const envelope = await encryptManifest(manifest, mk, 2);

    expect(await decryptManifest(envelope, mk, 2)).toEqual(manifest);
  });

  it('refuses a replay under a wrong version — the AAD binds it (§13.4)', async () => {
    const mk = await manifestKey();
    const envelope = await encryptManifest(newManifest(), mk, 1);
    await expect(decryptManifest(envelope, mk, 2)).rejects.toBeInstanceOf(CryptoError);
    await expect(decryptManifest(envelope, mk, 0)).rejects.toBeInstanceOf(CryptoError);
  });

  it('refuses tampered envelopes and malformed plaintext — hard failures, not degraded state', async () => {
    const mk = await manifestKey();
    const envelope = await encryptManifest(newManifest(), mk, 1);
    const tampered = { ...envelope, ct: envelope.ct.slice(0, -1) + (envelope.ct.endsWith('A') ? 'B' : 'A') };
    await expect(decryptManifest(tampered, mk, 1)).rejects.toBeInstanceOf(CryptoError);

    const garbage = await encryptBytes(mk, new TextEncoder().encode('definitely not a manifest'), manifestAad(1));
    await expect(decryptManifest(garbage, mk, 1)).rejects.toBeInstanceOf(CryptoError);

    const wrongSchema = await encryptBytes(
      mk,
      new TextEncoder().encode(JSON.stringify({ schema: 2, entries: {} })),
      manifestAad(1),
    );
    await expect(decryptManifest(wrongSchema, mk, 1)).rejects.toBeInstanceOf(CryptoError);
  });
});

// A buggy or compromised peer holds the manifest key and can produce any
// plaintext (review P2): the decoder — not the engine — enforces the shapes
// the engine would act on, so traversal paths, non-hex addresses, forged
// identities, and future versions are refused at the trust boundary.
describe('decoded entry validation (P2)', () => {
  const ID = 'a'.repeat(64);
  const REV = 'b'.repeat(64);
  const HASH = 'c'.repeat(64);
  const validEntry = {
    path: 'notes/a.md',
    id: ID,
    version: 1,
    rev: REV,
    hash: HASH,
    bytes: 11,
    deviceId: 'a1b2c3d4',
    selected: true,
    deletedAtVersion: null,
    updatedAt: 1_000_000,
  };

  async function craft(mk: string, entries: Record<string, unknown>): Promise<Envelope> {
    return encryptBytes(
      mk,
      new TextEncoder().encode(JSON.stringify({ schema: 1, entries })),
      manifestAad(1),
    );
  }

  it('accepts a conforming crafted entry — the gate is shape, not provenance', async () => {
    const mk = await manifestKey();
    const decoded = await decryptManifest(await craft(mk, { [ID]: validEntry }), mk, 1);
    expect(Object.keys(decoded.entries)).toEqual([ID]);
    expect(decoded.entries[ID]).toMatchObject({ path: 'notes/a.md', rev: REV, deviceId: 'a1b2c3d4' });
  });

  it('refuses unsafe paths, addresses, identities, and versions — each as the hard failure', async () => {
    const mk = await manifestKey();
    const cases: Array<[string, Record<string, unknown>]> = [
      ['a ../-laced path', { [ID]: { ...validEntry, path: '../outside.md' } }],
      ['an absolute path', { [ID]: { ...validEntry, path: '/etc/vault.md' } }],
      ['an inner traversal', { [ID]: { ...validEntry, path: 'notes/../../x.md' } }],
      ['a control character in the path', { [ID]: { ...validEntry, path: 'notes/\ta.md' } }],
      ['a non-hex rev', { [ID]: { ...validEntry, rev: `../${ID}` } }],
      ['a non-hex hash', { [ID]: { ...validEntry, hash: 'plain-sha' } }],
      ['a non-hex id as the record key', { 'nonsense': { ...validEntry, id: 'nonsense' } }],
      ['a non-conforming device identity (it names conflict copies)', { [ID]: { ...validEntry, deviceId: 'device-01' } }],
      ['a float version', { [ID]: { ...validEntry, version: 1.5 } }],
      ['a version beyond the manifest itself', { [ID]: { ...validEntry, version: 2 } }],
      ['a tombstone version beyond the manifest', { [ID]: { ...validEntry, deletedAtVersion: 9 } }],
      ['negative byte count', { [ID]: { ...validEntry, bytes: -1 } }],
    ];
    for (const [name, entries] of cases) {
      const envelope = await craft(mk, entries);
      await expect(decryptManifest(envelope, mk, 1), name).rejects.toBeInstanceOf(CryptoError);
    }
  });

  it('refuses a __proto__ entry key — it can never become a record key', async () => {
    const mk = await manifestKey();
    // JSON.parse turns this key into an own property; the entry it shadows
    // is exactly the smuggling vector the hex gate exists for.
    const invaded = JSON.parse(`{"__proto__": ${JSON.stringify({ ...validEntry, id: '__proto__' })}}`) as Record<
      string,
      unknown
    >;
    await expect(decryptManifest(await craft(mk, invaded), mk, 1)).rejects.toBeInstanceOf(CryptoError);
  });
});

describe('manifest entry operations', () => {
  it('stages a pushed file at the committing version', () => {
    const manifest = staged(newManifest(), 'notes/plan.md', 5, 'a1b2c3d4');
    expect(manifest.entries[idOf('notes/plan.md')]).toMatchObject({
      path: 'notes/plan.md',
      version: 5,
      selected: true,
      deletedAtVersion: null,
      deviceId: 'a1b2c3d4',
      updatedAt: 5_000,
      hash: hex64('hash:notes/plan.md'),
    });
  });

  it('applies remote entries verbatim (the R-wins arm)', () => {
    const remote = staged(newManifest(), 'a.md', 9, 'a1b2c3d4');
    const local = staged(newManifest(), 'a.md', 3, 'b2c3d4e5');
    const merged = applyEntry(local, remote.entries[idOf('a.md')]);
    expect(merged.entries[idOf('a.md')]).toEqual(remote.entries[idOf('a.md')]);
  });

  it('tombstones at the committing version and keeps the other fields', () => {
    const gone = tombstoneFile(staged(newManifest(), 'a.md', 3), idOf('a.md'), 4, 'a1b2c3d4', 4_000);
    expect(gone.entries[idOf('a.md')]).toMatchObject({
      version: 4,
      deletedAtVersion: 4,
      selected: true,
      hash: hex64('hash:a.md'),
      updatedAt: 4_000,
    });
  });

  it('deselections sever the sync relationship without touching the rest', () => {
    const off = deselectFile(staged(newManifest(), 'a.md', 3), idOf('a.md'), 4, 'a1b2c3d4', 4_000);
    expect(off.entries[idOf('a.md')]).toMatchObject({ version: 4, selected: false, deletedAtVersion: null });
  });

  it('tombstone/deselect on an unknown id are no-ops', () => {
    const base = staged(newManifest(), 'a.md', 3);
    expect(tombstoneFile(base, 'missing', 4, 'd', 0)).toBe(base);
    expect(deselectFile(base, 'missing', 4, 'd', 0)).toBe(base);
  });
});

describe('compaction (§13.5/§13.6)', () => {
  it('drops deselected entries and expired tombstones; keeps everything else', () => {
    const now = 10_000_000;
    const live = staged(newManifest(), 'alive.md', 1, 'a1b2c3d4');
    const deselected = deselectFile(
      staged(newManifest(), 'dead-select.md', 1, 'a1b2c3d4'),
      idOf('dead-select.md'),
      2,
      'a1b2c3d4',
      100,
    );
    // ages straddle the window at `now`: 29 days (kept), 31 days (dropped) —
    // the boundary itself is inclusive (age == 30d keeps, per §13.5)
    const freshTomb = tombstoneFile(
      staged(newManifest(), 'just-deleted.md', 1, 'a1b2c3d4'),
      idOf('just-deleted.md'),
      2,
      'a1b2c3d4',
      now - (TOMBSTONE_RETENTION_DAYS - 1) * DAYS,
    );
    const expiredTomb = tombstoneFile(
      staged(newManifest(), 'old-deleted.md', 1, 'a1b2c3d4'),
      idOf('old-deleted.md'),
      2,
      'a1b2c3d4',
      now - (TOMBSTONE_RETENTION_DAYS + 1) * DAYS,
    );

    const m = applyEntry(
      applyEntry(applyEntry(live, deselected.entries[idOf('dead-select.md')]), freshTomb.entries[idOf('just-deleted.md')]),
      expiredTomb.entries[idOf('old-deleted.md')],
    );

    const compacted = compactManifest(m, now, TOMBSTONE_RETENTION_DAYS);
    expect(Object.keys(compacted.entries).sort()).toEqual([idOf('alive.md'), idOf('just-deleted.md')]);

    const later = now + 2 * DAYS; // the fresh tombstone's window elapsed
    const gone = compactManifest(compacted, later, TOMBSTONE_RETENTION_DAYS);
    expect(Object.keys(gone.entries)).toEqual([idOf('alive.md')]);
  });

  it('is a no-op (same reference) when nothing is droppable', () => {
    const m = staged(newManifest(), 'live.md', 1, 'a1b2c3d4');
    expect(compactManifest(m, 5_000, TOMBSTONE_RETENTION_DAYS)).toBe(m);
  });
});

describe('rollback defense (root §8)', () => {
  it('marks a served version below the high-water mark as suspicion', () => {
    expect(isVersionSuspicious(2, 5)).toBe(true); // replayed old manifest
    expect(isVersionSuspicious(5, 5)).toBe(false); // the same version re-served
    expect(isVersionSuspicious(6, 5)).toBe(false); // normal advance
  });
});
