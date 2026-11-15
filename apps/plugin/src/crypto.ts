// The shared codec of the wire layer (plan §2/§3): the server's API speaks
// RFC 4648 standard padded base64 for every binary field; serenity's WASM
// emits base64url unpadded. auth.ts talks to both; it must own exactly one
// conversion boundary — these are the primitives it does it with.
//
// M1 scope: base64 + hex. The HKDF pins and AES-256-GCM envelope codec land
// with M2 (plan §5); rev/id hashing with M3.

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

function decodeWith(value: string, table: Record<string, number>): Uint8Array {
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
export function b64Decode(value: string): Uint8Array {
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
