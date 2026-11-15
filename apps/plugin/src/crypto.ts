// Base64 wire helpers (plan §2/§3): the server's API speaks RFC 4648
// standard padded base64 for every binary field; serenity's WASM emits
// base64url unpadded. auth.ts talks to both; it must own exactly one
// conversion boundary — these are the primitives it does it with.
//
// M2 adds the encryption layer (plan §5): the HKDF derivation over OPAQUE's
// export key, AES-256-GCM envelopes with (path, version) AAD, `id`/`rev`/
// `hash` sha256 helpers, and wire-ordered envelope serialization.

const STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function decodeTable(alphabet: string): Record<string, number> {
  const table: Record<string, number> = {};
  for (let i = 0; i < alphabet.length; i++) table[alphabet[i]] = i;
  return table;
}

const STD_TABLE = decodeTable(STD_ALPHABET);
const URL_TABLE = decodeTable(URL_ALPHABET);
// The decode table merges both alphabets: the shared 62 chars agree, and
// `+ /` vs `- _` map to the same bit values — so any producer's value decodes
// at the boundary (plan §3's one-conversion rule).
const MERGED_TABLE: Record<string, number> = { ...STD_TABLE, ...URL_TABLE };

function encodeWith(bytes: Uint8Array, alphabet: string, pad: boolean): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const hasB1 = i + 1 < bytes.length;
    const b1 = hasB1 ? bytes[i + 1] : 0;
    const hasB2 = i + 2 < bytes.length;
    const b2 = hasB2 ? bytes[i + 2] : 0;
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (hasB1) {
      out += alphabet[((b1 & 0x0f) << 2) | (b2 >> 6)];
      if (hasB2) {
        out += alphabet[b2 & 0x3f];
      } else if (pad) {
        out += '=';
      }
    } else if (pad) {
      out += '==';
    }
  }
  return out;
}

function decodeWith(value: string, table: Record<string, number>): Uint8Array<ArrayBuffer> {
  const clean = value.replace(/=+$/, '');
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i++) {
    const v = table[clean[i]];
    if (v === undefined) {
      throw new Error(`invalid base64 character: ${clean[i]}`);
    }
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  return new Uint8Array(out);
}

/**
 * WebCrypto's `BufferSource` demands an ArrayBuffer-backed view, so the
 * module's byte type is pinned once here (TS 7 parametrizes typed arrays).
 */
export type Bytes = Uint8Array<ArrayBuffer>;

/** Standard padded base64 — the server's alphabet (the wire format). */
export function b64Encode(bytes: Uint8Array): string {
  return encodeWith(bytes, STD_ALPHABET, true);
}

/** base64url, unpadded — serenity's WASM alphabet. */
export function b64UrlEncode(bytes: Uint8Array): string {
  return encodeWith(bytes, URL_ALPHABET, false);
}

/**
 * Decode either alphabet, padded or not (handshake values arrive from both
 * worlds). Invalid characters throw — a malformed value is a bug, never a
 * degraded path.
 */
export function b64Decode(value: string): Bytes {
  return decodeWith(value, MERGED_TABLE);
}

/** Lowercase hex (the `id`/`rev` form of the wire contract, and deviceId). */
export function hexEncode(bytes: Uint8Array): string {
  const HEX = '0123456789abcdef';
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += HEX[bytes[i] >> 4];
    out += HEX[bytes[i] & 0x0f];
  }
  return out;
}

// --- M2: hashing, key derivation, envelopes (plan §5) -------------------------------

/** The only error the encryption layer raises: tamper, AAD mismatch, or
 * bad envelope shape — never a degraded path. */
export class CryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CryptoError';
  }
}

function encoder(): TextEncoder {
  return new TextEncoder();
}

/** sha256 lower-hex of the bytes (or the UTF-8 of the string) — `id`, `hash`, `rev`. Async: only the portable WebCrypto surface is used. */
export async function sha256Hex(input: Bytes | string): Promise<string> {
  const bytes = typeof input === "string" ? encoder().encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return hexEncode(new Uint8Array(digest));
}

/**
 * The text-only ingress (§13.43): the sync pipeline carries UTF-8 text
 * end to end — every hash, envelope, and conflict copy assumes it — and
 * a byte stream that is NOT valid UTF-8 (an attachment, a picture) is a
 * typed refusal, never a silently-replacing decode: `TextDecoder` with
 * `fatal: false` substitutes U+FFFD for undecodable sequences, and the
 * review reproduced a PNG "syncing" to different bytes exactly that
 * way. Strict here means every ingress: local reads, remote blobs, and
 * the selection gate all land or refuse on the same rule.
 */
export function decodeStrictText(bytes: Bytes, context: string): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new CryptoError(
      `${context} is not valid UTF-8 text — the sync pipeline is text-only; deselect the file rather than sync it`,
    );
  }
}

/** The HKDF labels — app constants; rotating one is a re-encrypt-everything event (plan §5). */
const LABEL_BLOB = 'blob-encryption-v1';
const LABEL_MANIFEST = 'manifest-encryption-v1';

/** The export key's raw length, pinned from serenity's emit (M1 finding, §5): exactly 64 bytes. */
export const EXPORT_KEY_BYTES = 64;

/** The derived AES-256 keys, standard b64, exactly as `data.json` caches them. */
export interface DerivedEncryptionKeys {
  blobKey: string;
  manifestKey: string;
}

async function hkdfLabel(baseKey: CryptoKey, label: string): Promise<Bytes> {
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0),
      info: encoder().encode(label),
    },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

/**
 * The pinned derivation (plan §5): HKDF-SHA-256, empty salt, `info` = ASCII
 * label, 256 bits per key — the exact `crypto.subtle` call, because every
 * device must derive identical keys from the same export key with nothing
 * crossing the wire.
 */
export async function deriveKeys(exportKeyB64url: string): Promise<DerivedEncryptionKeys> {
  let raw: Bytes;
  try {
    raw = b64Decode(exportKeyB64url);
  } catch {
    throw new CryptoError('export key is not valid base64');
  }
  // A missing or truncated key decodes to too few bytes — including zero —
  // and HKDF would still derive from it, predictably and identically on any
  // device with the same defect. The handshake always supplies 64 raw bytes;
  // anything else is refused before the derivation, never a degraded path
  // (review P3).
  if (raw.length !== EXPORT_KEY_BYTES) {
    throw new CryptoError(
      `export key decodes to ${raw.length} bytes, not the required ${EXPORT_KEY_BYTES} — refusing to derive`,
    );
  }
  const base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);
  const [blobKey, manifestKey] = await Promise.all([
    hkdfLabel(base, LABEL_BLOB),
    hkdfLabel(base, LABEL_MANIFEST),
  ]);
  return { blobKey: b64Encode(blobKey), manifestKey: b64Encode(manifestKey) };
}

// --- AES-256-GCM envelopes ------------------------------------------------------------

/** The envelope wire shape everywhere: `{"iv": <b64 12B>, "ct": <b64>}`. */
export interface Envelope {
  iv: string;
  ct: string;
}

/** File blobs bind (path, manifest version) as AAD — a captured ciphertext cannot replay onto another path or version (root §8). */
export function fileAad(path: string, version: number): string {
  return JSON.stringify([path, version]);
}

/** The manifest binds its own committed version — replay under a wrong version fails decryption (§13.4). */
export function manifestAad(version: number): string {
  return JSON.stringify(['manifest', version]);
}

async function importAesKey(keyB64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', b64Decode(keyB64), 'AES-GCM', false, ['encrypt', 'decrypt']);
}

/** AES-256-GCM, fresh random 96-bit IV per write. */
export async function encryptBytes(keyB64: string, plaintext: Bytes, aad: string): Promise<Envelope> {
  const key = await importAesKey(keyB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder().encode(aad), tagLength: 128 },
    key,
    plaintext,
  );
  return { iv: b64Encode(iv), ct: b64Encode(new Uint8Array(ct)) };
}

/** Decrypt and authenticate; any tampering or AAD substitution raises CryptoError. */
export async function decryptBytes(keyB64: string, envelope: Envelope, aad: string): Promise<Bytes> {
  if (typeof envelope.iv !== 'string' || typeof envelope.ct !== 'string') {
    throw new CryptoError('envelope shape is invalid');
  }
  let iv: Bytes;
  let ct: Bytes;
  try {
    iv = b64Decode(envelope.iv);
    ct = b64Decode(envelope.ct);
  } catch {
    throw new CryptoError('envelope fields are not valid base64');
  }
  try {
    const key = await importAesKey(keyB64);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: encoder().encode(aad), tagLength: 128 },
      key,
      ct,
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new CryptoError('decryption failed: corrupt ciphertext, or the AAD (path/version) does not match this ciphertext');
  }
}

/**
 * Serialize exactly the bytes that are hashed (`rev = sha256` of these bytes)
 * and uploaded — fixed key order `iv`, `ct`.
 */
export function serializeEnvelope(envelope: Envelope): string {
  return JSON.stringify({ iv: envelope.iv, ct: envelope.ct });
}

/** Parse an envelope download back into its fields (the download's sha256 IS the rev — verify first). */
export function parseEnvelope(raw: string): Envelope {
  let parsed: { iv?: unknown; ct?: unknown };
  try {
    parsed = JSON.parse(raw) as { iv?: unknown; ct?: unknown };
  } catch {
    throw new CryptoError('envelope download is not valid JSON');
  }
  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    typeof parsed.iv !== 'string' ||
    typeof parsed.ct !== 'string'
  ) {
    throw new CryptoError('envelope download has the wrong shape');
  }
  return { iv: parsed.iv, ct: parsed.ct };
}
