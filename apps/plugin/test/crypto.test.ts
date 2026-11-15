import { describe, expect, it } from 'vitest';

import {
  CryptoError,
  EXPORT_KEY_BYTES,
  b64UrlEncode,
  decryptBytes,
  deriveKeys,
  encryptBytes,
  fileAad,
  hexEncode,
  manifestAad,
  parseEnvelope,
  serializeEnvelope,
  sha256Hex,
} from '../src/crypto';

// The M2 pins (plan §5): HKDF determinism across independent derivations
// (the cross-device property), AES-256-GCM with AAD binding, the exact
// envelope wire form that `rev` hashes, and sha256 vectors for id/rev/hash.

const EXPORT_KEY = b64UrlEncode(new Uint8Array(Array.from({ length: 64 }, (_, i) => (i * 7) % 256)));

function bytes(ascii: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(ascii.length);
  for (let i = 0; i < ascii.length; i++) out[i] = ascii.charCodeAt(i);
  return out;
}

describe('HKDF key derivation (pinned, plan §5)', () => {
  it('derives identical keys from the same export key — the cross-device property', async () => {
    const [a, b] = await Promise.all([deriveKeys(EXPORT_KEY), deriveKeys(EXPORT_KEY)]);
    expect(a).toEqual(b);
    expect(a.blobKey).toMatch(/^[A-Za-z0-9+/]{43}=$/); // 32 bytes, standard b64
    expect(a.manifestKey).toMatch(/^[A-Za-z0-9+/]{43}=$/);
  });

  it('separates the crypto domains: distinct labels, distinct keys', async () => {
    const keys = await deriveKeys(EXPORT_KEY);
    expect(keys.blobKey).not.toBe(keys.manifestKey);
  });

  it('derives different keys for a different export key (a re-registration re-encrypts)', async () => {
    const second = b64UrlEncode(new Uint8Array(Array.from({ length: 64 }, (_, i) => (i * 5) % 256)));
    const [a, b] = await Promise.all([deriveKeys(EXPORT_KEY), deriveKeys(second)]);
    expect(a.blobKey).not.toBe(b.blobKey);
  });

  it('refuses an export key that is not valid base64', async () => {
    await expect(deriveKeys('!!not-base64!!')).rejects.toBeInstanceOf(CryptoError);
  });

  it('refuses empty and truncated export keys before HKDF — never predictable keys (P3)', async () => {
    const b64 = (n: number) => b64UrlEncode(new Uint8Array(n)); // zero bytes, only the length matters
    await expect(deriveKeys('')).rejects.toBeInstanceOf(CryptoError); // decodes to zero bytes
    await expect(deriveKeys(b64(63))).rejects.toBeInstanceOf(CryptoError); // truncated
    await expect(deriveKeys(b64(65))).rejects.toBeInstanceOf(CryptoError); // something else's shape
    // the pinned length is the only accepted one — the gate is shape, not contents
    await expect(deriveKeys(b64(EXPORT_KEY_BYTES))).resolves.toMatchObject({
      blobKey: expect.any(String),
      manifestKey: expect.any(String),
    });
  });
});

describe('AES-256-GCM envelopes (plan §5)', () => {
  const AAD = fileAad('notes/plan.md', 7);

  it('round-trips and never reuses an IV across writes of the same plaintext', async () => {
    const keys = await deriveKeys(EXPORT_KEY);
    const [first, second] = await Promise.all([
      encryptBytes(keys.blobKey, bytes('plain A'), AAD),
      encryptBytes(keys.blobKey, bytes('plain A'), AAD),
    ]);
    expect(first.iv).not.toBe(second.iv); // fresh 96-bit IV per write
    expect(first.ct).not.toBe(second.ct);

    const decrypted = await decryptBytes(keys.blobKey, first, AAD);
    expect(decrypted).toEqual(bytes('plain A'));
    await expect(decryptBytes(keys.blobKey, second, AAD)).resolves.toEqual(bytes('plain A'));
  });

  it('refuses a tampered ciphertext — GCM authenticity is a hard failure', async () => {
    const keys = await deriveKeys(EXPORT_KEY);
    const envelope = await encryptBytes(keys.blobKey, bytes('secret'), AAD);
    const tampered = { ...envelope, ct: envelope.ct.slice(0, -2) + (envelope.ct.endsWith('A') ? 'B' : 'A') };
    await expect(decryptBytes(keys.blobKey, tampered, AAD)).rejects.toBeInstanceOf(CryptoError);
  });

  it('refuses AAD substitution — (path, version) is bound into the ciphertext', async () => {
    const keys = await deriveKeys(EXPORT_KEY);
    const envelope = await encryptBytes(keys.blobKey, bytes('secret'), AAD);
    await expect(decryptBytes(keys.blobKey, envelope, fileAad('notes/other.md', 7))).rejects.toBeInstanceOf(CryptoError);
    await expect(decryptBytes(keys.blobKey, envelope, fileAad('notes/plan.md', 8))).rejects.toBeInstanceOf(CryptoError);
  });

  it('refuses malformed envelopes outright', async () => {
    const keys = await deriveKeys(EXPORT_KEY);
    await expect(decryptBytes(keys.blobKey, {} as never, AAD)).rejects.toBeInstanceOf(CryptoError);
    await expect(decryptBytes(keys.blobKey, { iv: '!!!', ct: 'Y3Q=' }, AAD)).rejects.toBeInstanceOf(CryptoError);
  });
});

describe('envelope wire form + hashing', () => {
  it('serializes in the pinned key order — the bytes the rev is computed over', () => {
    const raw = serializeEnvelope({ iv: 'aXY=', ct: 'Y3Q=' });
    expect(raw).toBe('{"iv":"aXY=","ct":"Y3Q="}');
    expect(parseEnvelope(raw)).toEqual({ iv: 'aXY=', ct: 'Y3Q=' });
  });

  it('parser refuses anything that is not the envelope shape', () => {
    expect(() => parseEnvelope('nope')).toThrow(CryptoError);
    expect(() => parseEnvelope('{"iv":1,"ct":2}')).toThrow(CryptoError);
    expect(() => parseEnvelope('{"iv":"aXY="}')).toThrow(CryptoError);
    expect(() => parseEnvelope('["aXY=","Y3Q="]')).toThrow(CryptoError);
  });

  it('pins the AAD string forms (files bind [path, version]; the manifest binds ["manifest", version])', () => {
    expect(fileAad('notes/plan.md', 3)).toBe('["notes/plan.md",3]');
    expect(manifestAad(3)).toBe('["manifest",3]');
  });

  it('hashes sha256 lower-hex — known vectors + determinism (id/rev/hash)', async () => {
    expect(await sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(await sha256Hex(bytes('abc'))).toBe(await sha256Hex('abc'));
    expect(await sha256Hex('notes/plan.md')).toHaveLength(64);
    // hexEncode remains the bytes↔hex half of this (deviceId + digest output)
    expect(hexEncode(new Uint8Array([0x00, 0x0f, 0xa5]))).toBe('000fa5');
  });
});
