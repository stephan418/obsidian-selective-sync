// The frozen wire/address shapes, validated at every trust boundary (P2
// hardening): file ids and revision ids are sha256 outputs — exactly 64
// lowercase hex — and vault paths are `/`-separated, relative, traversal-free.
//
// Two boundaries import these: the transport refuses to send a request
// carrying a non-conforming id/rev (a crafted `../<target>` revision would
// URL-normalize onto another route), and the manifest decoder refuses
// entries that would steer the engine into unsafe vault operations. A peer
// with the shared manifest key can produce any plaintext it likes — the
// decoder, not the engine, is where that becomes data-shape enforcement.

/** sha256 hex: file ids, revs, blob hashes. */
export function isHex64(value: string): boolean {
  return /^[0-9a-f]{64}$/.test(value);
}

/** The per-device identity minted at first load (M1): 8 lowercase hex. */
export function isDeviceId(value: string): boolean {
  return /^[0-9a-f]{8}$/.test(value);
}

const MAX_PATH_LENGTH = 1024;

/**
 * Vault-safe path: relative, `/`-separated, no empty/`.`/`..` segments, no
 * backslash, no control characters. Not a normalizer — the engine (M3)
 * normalizes; this is the boundary check that keeps `../outside.md` and
 * friends from ever reaching a vault operation.
 */
export function isVaultSafePath(path: string): boolean {
  if (path.length === 0 || path.length > MAX_PATH_LENGTH) return false;
  if (path.startsWith('/') || path.includes('\\')) return false;
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  for (const segment of path.split('/')) {
    if (segment === '' || segment === '.' || segment === '..') return false;
  }
  return true;
}
