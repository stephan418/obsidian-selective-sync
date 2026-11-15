import type { Bytes } from './crypto';
import { isVaultSafePath } from './validate';

// The Vault seam (plan §10): Obsidian's `Vault` in the plugin, an in-memory
// map in tests. Paths here are vault-relative, `/`-separated — and they are
// NORMALIZED to a canonical form before they key the sync universe: the
// manifest is keyed by `id = sha256(normalized path)`, so two spellings of
// one file must collapse to one identity before anything is addressed.

export interface VaultStore {
  /** The file's contents, or null when the path holds nothing. */
  read(path: string): Promise<string | null>;
  /**
   * The file's RAW bytes (§13.43): the text-only ingress goes through
   * `decodeStrictText` — the string read is a *lossy* decode on the
   * host for non-UTF-8 data, and only the raw bytes can prove a file
   * readable as text. Null when the path holds nothing.
   */
  readBytes(path: string): Promise<Bytes | null>;
  write(path: string, contents: string): Promise<void>;
  /** Delete the local copy (host adapters trash; data "never dies" refers to the vault relationship). */
  remove(path: string): Promise<void>;
  /**
   * Race-free landing for a sync write (§13.42): write `contents` only
   * when the path still holds exactly `expected` (null = the path was
   * absent). Returns false — having written NOTHING — when the vault
   * moved since the caller observed it, so a newer user edit is never
   * silently overwritten; the caller re-observes, preserves the racing
   * bytes as a conflict copy, and retries. The host adapter uses the
   * host's own read-modify-write atomics when it has them (Obsidian's
   * `vault.process`); a single-threaded host makes the check-and-write
   * one uninterrupted step.
   */
  writeIfUnchanged(path: string, expected: string | null, contents: string): Promise<boolean>;
  /**
   * The removal twin of `writeIfUnchanged` (§13.42): delete only when the
   * path still holds exactly `expected`. False means a racing edit
   * landed and the caller must re-observe and preserve before retrying —
   * a tombstone must never destroy an edit it never saw.
   */
  removeIfUnchanged(path: string, expected: string): Promise<boolean>;
}

/**
 * Canonicalize a vault path: collapse repeated separators and resolve
 * leading `./` — the plausible spellings of one file. Returns null when the
 * path cannot denote a vault file at all (absolute, traversal, control
 * bytes, backslash): callers skip those with an error, never best-guess a
 * different file.
 */
export function normalizeVaultPath(raw: string): string | null {
  let path = raw.replace(/\/+/g, '/'); // collapse repeated separators
  if (path.startsWith('./')) path = path.slice(2); // the one plausible redundant spelling
  if (!isVaultSafePath(path)) return null;
  return path;
}

/**
 * The conflict-copy name (root §9): the local, never-synced content is
 * preserved untracked, next to the primary file the remote won.
 * `<folder>/<stem> (sync-conflict <deviceId> <yyyymmdd-HHMMSS>).<ext>`
 *
 * The stamp has ONE-SECOND precision (§13.38), so two preservations of the
 * same path inside one second resolve to one name. `nth` disambiguates the
 * second and later landings: `… (sync-conflict <deviceId> <stamp> 2).ext` —
 * a name still owned by no tracked path, so it stays untracked and cannot
 * re-enter sync.
 */
export function conflictCopyPath(path: string, deviceId: string, nowSec: number, nth = 0): string {
  const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
  const file = dir ? path.slice(dir.length + 1) : path;
  const dot = file.lastIndexOf('.');
  const stem = dot > 0 ? file.slice(0, dot) : file;
  const ext = dot > 0 ? file.slice(dot) : '';
  const stamp = formatStamp(nowSec);
  const mark = nth > 0 ? ` ${nth}` : '';
  const renamed = `${stem} (sync-conflict ${deviceId} ${stamp}${mark})${ext}`;
  return dir ? `${dir}/${renamed}` : renamed;
}

function pad(value: number, width: number): string {
  return String(value).padStart(width, '0');
}

/** `yyyymmdd-HHMMSS` in the local timezone — a human-sortable disruption marker. */
function formatStamp(nowSec: number): string {
  const d = new Date(nowSec * 1000);
  return (
    `${pad(d.getFullYear(), 4)}${pad(d.getMonth() + 1, 2)}${pad(d.getDate(), 2)}` +
    `-${pad(d.getHours(), 2)}${pad(d.getMinutes(), 2)}${pad(d.getSeconds(), 2)}`
  );
}
