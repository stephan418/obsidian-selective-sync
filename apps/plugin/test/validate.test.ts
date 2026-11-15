import { describe, expect, it } from 'vitest';

import { isDeviceId, isHex64, isVaultSafePath } from '../src/validate';

// The frozen shapes both trust boundaries lean on (P2): sha256 hex for ids,
// revs, and hashes; 8-hex device identities; relative, traversal-free vault
// paths. These are pure shape checks — the engine normalizes, this gates.

describe('isHex64 (file ids, revs, blob hashes)', () => {
  it('accepts exactly 64 lowercase hex', () => {
    expect(isHex64('a'.repeat(64))).toBe(true);
    expect(isHex64('0123456789abcdef'.repeat(4))).toBe(true);
  });

  it('refuses everything else — uppercase, wrong length, non-hex, empty', () => {
    expect(isHex64('A'.repeat(64))).toBe(false); // uppercase
    expect(isHex64('a'.repeat(63))).toBe(false); // short
    expect(isHex64('a'.repeat(65))).toBe(false); // long
    expect(isHex64('g'.repeat(64))).toBe(false); // not hex
    expect(isHex64(`../${'a'.repeat(62)}`)).toBe(false); // a traversal address
    expect(isHex64('')).toBe(false);
    expect(isHex64('666f6f20626172'.repeat(8))).toBe(false); // 112 hex — right alphabet, wrong length
  });
});

describe('isDeviceId (the per-device identity)', () => {
  it('accepts 8 lowercase hex', () => {
    expect(isDeviceId('cafe0001')).toBe(true);
    expect(isDeviceId('a1b2c3d4')).toBe(true);
  });

  it('refuses other shapes — it names conflict copies, so only the minted shape passes', () => {
    expect(isDeviceId('device-01')).toBe(false);
    expect(isDeviceId('CAFE0001')).toBe(false);
    expect(isDeviceId('cafe000')).toBe(false);
    expect(isDeviceId('cafe00011')).toBe(false);
    expect(isDeviceId('')).toBe(false);
  });
});

describe('isVaultSafePath (decoded manifest paths reach vault operations)', () => {
  it('accepts real vault-relative paths', () => {
    expect(isVaultSafePath('a.md')).toBe(true);
    expect(isVaultSafePath('notes/2024/plan.md')).toBe(true);
    expect(isVaultSafePath('the daily note (draft) 2.md')).toBe(true);
    expect(isVaultSafePath('.hidden/folder/file.md')).toBe(true);
  });

  it('refuses traversal and escapes — the smuggling vectors', () => {
    expect(isVaultSafePath('../outside.md')).toBe(false); // the finding's path
    expect(isVaultSafePath('notes/../../x.md')).toBe(false); // inner traversal
    expect(isVaultSafePath('a/..b.md')).toBe(true); // .. inside a name is a name
    expect(isVaultSafePath('.')).toBe(false);
    expect(isVaultSafePath('a/./b.md')).toBe(false); // dot segment
  });

  it('refuses non-relative and malformed shapes', () => {
    expect(isVaultSafePath('/etc/vault.md')).toBe(false); // absolute
    expect(isVaultSafePath('a\\b.md')).toBe(false); // backslash (Windows confusion)
    expect(isVaultSafePath('notes//a.md')).toBe(false); // empty segment
    expect(isVaultSafePath('notes/')).toBe(false); // trailing separator
    expect(isVaultSafePath('')).toBe(false); // empty path
    expect(isVaultSafePath('notes/\ta.md')).toBe(false); // control character
    expect(isVaultSafePath('nul-byte\u0000a.md')).toBe(false);
    expect(isVaultSafePath('a'.repeat(1025))).toBe(false); // beyond the cap
  });
});
