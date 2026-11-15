import {
  CryptoError,
  decryptBytes,
  encryptBytes,
  Envelope,
  manifestAad,
} from './crypto';
import { isDeviceId, isHex64, isVaultSafePath } from './validate';

// The encrypted manifest's plaintext (plan §6, frozen schema v1): one entry
// per file id, carrying `rev` (§13.1 — the root's §6 table lacks it while
// §8 pulls "the rev from the manifest entry"). The server sees only the
// envelope; everything here is client-side truth.
//
// The codec binds the committed version as AAD (§13.4): a manifest replayed
// under a wrong version fails decryption. Entry operations are pure — the
// engine (M3) composes them per its 3-way decision table; compaction runs
// on every commit (§13.6).

export interface ManifestEntry {
  /** Vault-relative path, `/`-separated. */
  path: string;
  /** sha256 of the normalized path — the blob address. */
  id: string;
  /** Manifest version at which this file was last written. */
  version: number;
  /** The immutable revision holding this version's ciphertext. */
  rev: string;
  /** sha256 of the plaintext at that version. */
  hash: string;
  /** Plaintext size in bytes (display/quota UX). */
  bytes: number;
  /** Which device wrote it last (conflict labels, debugging). */
  deviceId: string;
  /** False after deselect; dropped at the next compaction. */
  selected: boolean;
  /** Tombstone: deleted centrally, propagating to devices. */
  deletedAtVersion: number | null;
  /** Wall clock seconds — display + tombstone retention only, never a merge decision (root §6). */
  updatedAt: number;
}

export interface DecryptedManifest {
  schema: 1;
  entries: Record<string, ManifestEntry>;
  /**
   * The SHARED recovery boundary of this manifest lineage (§13.29): the
   * storage service's clock at the moment the lineage was born — a fresh
   * fleet's bootstrap, or a recovery from a lost manifest. A revision
   * stamped strictly before it predates the manifest's history and is
   * recovery data, never reclamation garbage. Null until a device that
   * knows a boundary commits one in (a bootstrap capture, or an adoption);
   * a null epoch means "no device has published a boundary" — the duty
   * adopts one at its own observation (§13.29) rather than delete against
   * the unknown. Older builds decode this envelope and simply drop the
   * field: unknown top-level fields never fail them (their hole, not this
   * build's).
   */
  recoveryEpoch: number | null;
}

export function newManifest(): DecryptedManifest {
  return { schema: 1, entries: {}, recoveryEpoch: null };
}

// --- codec ---------------------------------------------------------------------------

/** Encrypt the manifest for commit at `version` (AAD binds it; a retry under a different base re-encrypts). */
export function encryptManifest(
  manifest: DecryptedManifest,
  manifestKeyB64: string,
  version: number,
): Promise<Envelope> {
  const plaintext = new TextEncoder().encode(JSON.stringify(manifest));
  return encryptBytes(manifestKeyB64, plaintext, manifestAad(version));
}

/** Decrypt and validate; a tampered envelope, wrong version, or malformed plaintext is a CryptoError. */
export async function decryptManifest(
  envelope: Envelope,
  manifestKeyB64: string,
  version: number,
): Promise<DecryptedManifest> {
  const plaintext = await decryptBytes(manifestKeyB64, envelope, manifestAad(version));
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new CryptoError('manifest plaintext is not valid JSON');
  }
  return coerceManifest(parsed, version);
}

function coerceManifest(value: unknown, version: number): DecryptedManifest {
  const failure = new CryptoError('manifest plaintext has the wrong shape');
  if (value === null || typeof value !== 'object') throw failure;
  const rec = value as Record<string, unknown>;
  if (rec.schema !== 1) throw failure;
  if (rec.entries === null || typeof rec.entries !== 'object') throw failure;
  // §13.29: the shared recovery boundary rides the same trust boundary as
  // the entries — null/absent is honest "no boundary published"; a garbage
  // epoch (negative, fractional, non-numeric) is a refusal, never a guess.
  const recoveryEpoch = coerceEpoch(rec.recoveryEpoch);
  const entries: Record<string, ManifestEntry> = {};
  for (const [id, raw] of Object.entries(rec.entries as Record<string, unknown>)) {
    const entry = coerceEntry(id, raw, version);
    if (entry === null) throw failure;
    entries[id] = entry;
  }
  return { schema: 1, entries, recoveryEpoch };
}

/** The manifest's shared recovery boundary (§13.29): a finite non-negative count, or honestly absent. */
function coerceEpoch(value: unknown): number | null {
  if (value === undefined || value === null) return null;
  if (!isCount(value)) throw new CryptoError('manifest plaintext has the wrong shape');
  return value;
}

// P2 hardening: a buggy or compromised peer holds the manifest key and can
// produce ANY plaintext here. Every entry field that the engine would act
// on — the vault path, the blob address, the revision, the writer identity,
// the versions — is validated at this boundary, before an engine ever sees
// it. The hex gates also cover the record key itself, which is what keeps
// `__proto__` from ever becoming an object key downstream.
function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function coerceEntry(id: string, value: unknown, manifestVersion: number): ManifestEntry | null {
  if (value === null || typeof value !== 'object') return null;
  const rec = value as Record<string, unknown>;
  if (
    typeof rec.path !== 'string' ||
    typeof rec.id !== 'string' ||
    rec.id !== id ||
    typeof rec.rev !== 'string' ||
    typeof rec.hash !== 'string' ||
    typeof rec.bytes !== 'number' ||
    typeof rec.deviceId !== 'string' ||
    typeof rec.selected !== 'boolean' ||
    (typeof rec.deletedAtVersion !== 'number' && rec.deletedAtVersion !== null) ||
    typeof rec.version !== 'number' ||
    typeof rec.updatedAt !== 'number'
  ) {
    return null;
  }
  if (
    !isHex64(id) ||
    !isHex64(rec.rev) ||
    !isHex64(rec.hash) ||
    !isDeviceId(rec.deviceId) ||
    !isVaultSafePath(rec.path) ||
    !isCount(rec.version) ||
    rec.version > manifestVersion || // an entry cannot outdate its own manifest
    !isCount(rec.bytes) ||
    (rec.deletedAtVersion !== null && (!isCount(rec.deletedAtVersion) || rec.deletedAtVersion > manifestVersion)) ||
    !isCount(rec.updatedAt)
  ) {
    return null;
  }
  return {
    path: rec.path,
    id: rec.id,
    version: rec.version,
    rev: rec.rev,
    hash: rec.hash,
    bytes: rec.bytes,
    deviceId: rec.deviceId,
    selected: rec.selected,
    deletedAtVersion: rec.deletedAtVersion as number | null,
    updatedAt: rec.updatedAt,
  };
}

// --- entry operations (pure: each returns a new manifest; the engine composes) ------

export interface StagedFile {
  path: string;
  id: string;
  rev: string;
  hash: string;
  bytes: number;
}

/** A locally pushed file at the version being committed. Tombstones of a re-selected path clear. */
export function stagePushedFile(
  manifest: DecryptedManifest,
  file: StagedFile,
  newVersion: number,
  deviceId: string,
  nowSec: number,
): DecryptedManifest {
  const entry: ManifestEntry = {
    path: file.path,
    id: file.id,
    version: newVersion,
    rev: file.rev,
    hash: file.hash,
    bytes: file.bytes,
    deviceId,
    selected: true,
    deletedAtVersion: null,
    updatedAt: nowSec,
  };
  return putEntry(manifest, entry);
}

/** Adopt a remote entry verbatim (the "R wins" arm of the decision table). */
export function applyEntry(manifest: DecryptedManifest, entry: ManifestEntry): DecryptedManifest {
  return putEntry(manifest, entry);
}

/** Central deletion: tombstone at the committing version (propagates for the retention window). */
export function tombstoneFile(
  manifest: DecryptedManifest,
  id: string,
  newVersion: number,
  deviceId: string,
  nowSec: number,
): DecryptedManifest {
  const current = manifest.entries[id];
  if (current === undefined) return manifest;
  return putEntry(manifest, {
    ...current,
    version: newVersion,
    deletedAtVersion: newVersion,
    deviceId,
    updatedAt: nowSec,
  });
}

/** Deselection: sever the sync relationship at the committing version; local copies are kept everywhere (root §7). */
export function deselectFile(
  manifest: DecryptedManifest,
  id: string,
  newVersion: number,
  deviceId: string,
  nowSec: number,
): DecryptedManifest {
  const current = manifest.entries[id];
  if (current === undefined) return manifest;
  return putEntry(manifest, {
    ...current,
    version: newVersion,
    selected: false,
    deviceId,
    updatedAt: nowSec,
  });
}

function putEntry(manifest: DecryptedManifest, entry: ManifestEntry): DecryptedManifest {
  const entries = { ...manifest.entries };
  entries[entry.id] = entry;
  return { schema: 1, entries, recoveryEpoch: manifest.recoveryEpoch };
}

// --- compaction (§13.6: every commit; §13.5: the compacting device's clock) ---------

export const TOMBSTONE_RETENTION_DAYS = 30;

const SECONDS_PER_DAY = 86_400;

/**
 * Compaction, run by every commit: drop `selected: false` entries (the
 * deselection has already propagated as far as the manifest goes — later
 * readers treat absence as "sever tracking, keep the file"), and drop
 * tombstones past their retention window (root's accepted resurrection
 * tradeoff). Everything else survives byte-identical.
 */
export function compactManifest(
  manifest: DecryptedManifest,
  nowSec: number,
  retentionDays: number,
): DecryptedManifest {
  const keep = (entry: ManifestEntry): boolean => {
    if (entry.deletedAtVersion !== null) {
      return nowSec - entry.updatedAt <= retentionDays * SECONDS_PER_DAY;
    }
    return entry.selected;
  };
  const entries: Record<string, ManifestEntry> = {};
  let changed = false;
  for (const [id, entry] of Object.entries(manifest.entries)) {
    if (keep(entry)) {
      entries[id] = entry;
    } else {
      changed = true;
    }
  }
  return changed ? { schema: 1, entries, recoveryEpoch: manifest.recoveryEpoch } : manifest;
}

/**
 * Publish a locally-known boundary into a manifest that lacks one (§13.29):
 * a bootstrap capture or an adoption becomes fleet truth at the next
 * commit. A manifest that already carries a boundary is returned untouched —
 * a published epoch is never rewritten from a device's local view.
 */
export function withRecoveryEpoch(manifest: DecryptedManifest, epoch: number | null): DecryptedManifest {
  if (manifest.recoveryEpoch !== null || epoch === null) return manifest;
  return { ...manifest, recoveryEpoch: epoch };
}

// --- rollback defense (root §8) -------------------------------------------------------

/**
 * A served version below the client's high-water mark is suspicion, never
 * truth: a malicious server can replay an old manifest it once held. The
 * engine stops and reports when this fires.
 */
export function isVersionSuspicious(serverVersion: number, highWaterVersion: number): boolean {
  return serverVersion < highWaterVersion;
}
