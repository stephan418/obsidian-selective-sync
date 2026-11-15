import { isVaultSafePath } from './validate';

// The Vault seam (plan §10): Obsidian's `Vault` in the plugin, an in-memory
// map in tests. Paths here are vault-relative, `/`-separated — and they are
// NORMALIZED to a canonical form before they key the sync universe: the
// manifest is keyed by `id = sha256(normalized path)`, so two spellings of
// one file must collapse to one identity before anything is addressed.

export interface VaultStore {
  /** The file's contents, or null when the path holds nothing. */
  read(path: string): Promise<string | null>;
  write(path: string, contents: string): Promise<void>;
  /** Delete the local copy (host adapters trash; data "never dies" refers to the vault relationship). */
  remove(path: string): Promise<void>;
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
 */
export function conflictCopyPath(path: string, deviceId: string, nowSec: number): string {
  const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
  const file = dir ? path.slice(dir.length + 1) : path;
  const dot = file.lastIndexOf('.');
  const stem = dot > 0 ? file.slice(0, dot) : file;
  const ext = dot > 0 ? file.slice(dot) : '';
  const stamp = formatStamp(nowSec);
  const renamed = `${stem} (sync-conflict ${deviceId} ${stamp})${ext}`;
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
