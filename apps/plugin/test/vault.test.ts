import { describe, expect, it } from 'vitest';

import { MemoryVault } from './fixtures';
import { conflictCopyPath, normalizeVaultPath } from '../src/vault';

// The path identity layer (plan §7): `id = sha256(normalized path)`, so
// normalization decides what "the same file" means — and the conflict-copy
// name is the sync's only vault write outside tracked paths.

describe('normalizeVaultPath', () => {
  it('accepts vault-relative paths untouched', () => {
    expect(normalizeVaultPath('notes/2024/plan.md')).toBe('notes/2024/plan.md');
    expect(normalizeVaultPath('a.md')).toBe('a.md');
    expect(normalizeVaultPath('.hidden/note.md')).toBe('.hidden/note.md');
    expect(normalizeVaultPath('the daily note (draft) 2.md')).toBe('the daily note (draft) 2.md');
  });

  it('collapses the redundant spellings of one file — one identity', () => {
    expect(normalizeVaultPath('notes//plan.md')).toBe('notes/plan.md');
    expect(normalizeVaultPath('notes///plan.md')).toBe('notes/plan.md');
    expect(normalizeVaultPath('./notes/plan.md')).toBe('notes/plan.md');
    expect(normalizeVaultPath('a///b//c.md')).toBe('a/b/c.md');
  });

  it('refuses what a vault file cannot be — null, never a guess', () => {
    expect(normalizeVaultPath('../outside.md')).toBeNull();
    expect(normalizeVaultPath('notes/../../x.md')).toBeNull();
    expect(normalizeVaultPath('/absolute.md')).toBeNull();
    expect(normalizeVaultPath('windows\\path.md')).toBeNull();
    expect(normalizeVaultPath('notes/./plan.md')).toBeNull(); // interior dot resolves nowhere
    expect(normalizeVaultPath('')).toBeNull();
    expect(normalizeVaultPath('a\u0000.md')).toBeNull();
  });
});

describe('conflictCopyPath (root §9)', () => {
  it('sits next to the primary, named stem + marker + extension', () => {
    expect(conflictCopyPath('notes/plan.md', 'cafe0001', 1_700_000_000)).toMatch(
      /^notes\/plan \(sync-conflict cafe0001 \d{8}-\d{6}\)\.md$/,
    );
    expect(conflictCopyPath('readme', 'cafe0001', 1_700_000_000)).toMatch(
      /^readme \(sync-conflict cafe0001 \d{8}-\d{6}\)$/,
    );
  });

  it('stamps the local wall clock — two collisions in one second differ by device', () => {
    const a = conflictCopyPath('a.md', 'cafe0001', 0);
    const b = conflictCopyPath('a.md', 'feed0002', 0);
    expect(a).not.toBe(b);
  });

  it('disambiguates same-second same-device landings with a counter (§13.38)', () => {
    const plain = conflictCopyPath('notes/plan.md', 'cafe0001', 1_700_000_000);
    expect(plain).toMatch(/^notes\/plan \((sync-conflict cafe0001 \d{8}-\d{6})\)\.md$/);
    const second = conflictCopyPath('notes/plan.md', 'cafe0001', 1_700_000_000, 2);
    // the marker stays parseable-honest: the count rides inside the parens
    expect(second).toBe(plain.replace(/\)(\.md)$/, ' 2)$1'));
    const third = conflictCopyPath('notes/plan.md', 'cafe0001', 1_700_000_000, 3);
    expect(third).not.toBe(second);
    // and the default arity is unchanged for every existing caller
    expect(conflictCopyPath('notes/plan.md', 'cafe0001', 1_700_000_000, 0)).toBe(plain);
  });
});

describe('MemoryVault fixture', () => {
  it('reads null for missing paths, records removals', async () => {
    const vault = new MemoryVault();
    expect(await vault.read('missing.md')).toBeNull();
    await vault.write('missing.md', 'here now');
    expect(await vault.read('missing.md')).toBe('here now');
    await vault.remove('missing.md');
    expect(await vault.read('missing.md')).toBeNull();
    expect(vault.removals).toEqual(['missing.md']);
  });
});
