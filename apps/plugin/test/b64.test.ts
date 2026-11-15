import { describe, expect, it } from 'vitest';

import { b64Decode, b64Encode, b64UrlEncode, hexEncode } from '../src/crypto';

// RFC 4648 vectors plus the boundary cases the wire layer actually meets:
// serenity's unpadded base64url in, the server's padded standard out.

function bytes(ascii: string): Uint8Array {
  const out = new Uint8Array(ascii.length);
  for (let i = 0; i < ascii.length; i++) out[i] = ascii.charCodeAt(i);
  return out;
}

function text(chars: Uint8Array): string {
  return String.fromCharCode(...Array.from(chars));
}

describe('crypto base64 codec', () => {
  it('encodes the RFC 4648 standard-alphabet vectors (padded)', () => {
    expect(b64Encode(bytes(''))).toBe('');
    expect(b64Encode(bytes('f'))).toBe('Zg==');
    expect(b64Encode(bytes('fo'))).toBe('Zm8=');
    expect(b64Encode(bytes('foo'))).toBe('Zm9v');
    expect(b64Encode(bytes('foob'))).toBe('Zm9vYg==');
    expect(b64Encode(bytes('fooba'))).toBe('Zm9vYmE=');
    expect(b64Encode(bytes('foobar'))).toBe('Zm9vYmFy');
  });

  it('decodes standard base64, padded or not', () => {
    expect(text(b64Decode('Zm9vYmFy'))).toBe('foobar');
    expect(text(b64Decode('Zm9vYmE='))).toBe('fooba');
    expect(text(b64Decode('Zm9vYg'))).toBe('foob'); // unpadded
  });

  it('encodes and decodes the base64url alphabet unpadded', () => {
    // 0xfb 0xff -> '+/8=' standard, '-_8' url
    const b = new Uint8Array([0xfb, 0xff]);
    expect(b64Encode(b)).toBe('+/8=');
    expect(b64UrlEncode(b)).toBe('-_8');
    expect(Array.from(b64Decode('-_8'))).toEqual([0xfb, 0xff]);
    expect(Array.from(b64Decode('+/8='))).toEqual([0xfb, 0xff]);
  });

  it('decode tolerates the alphabet mismatch by design (the boundary pivots on bytes)', () => {
    expect(text(b64Decode(b64UrlEncode(bytes('boundary value'))))).toBe('boundary value');
  });

  it('rejects invalid characters outright — a malformed value is a bug', () => {
    expect(() => b64Decode('ab*d')).toThrow();
    expect(() => b64Decode('no spaces allowed')).toThrow();
  });

  it('hex encodes lowercase for ids, revs, and deviceId', () => {
    expect(hexEncode(new Uint8Array([0x00, 0x0f, 0xa5, 0xff]))).toBe('000fa5ff');
  });
});
