import { describe, expect, it } from 'vitest';

import { SelectionOps } from '../src/selection';
import { PluginState } from '../src/state';
import { MemoryPersistence } from './fixtures';

// The selection staging (plan §8): pending intents queue in data.json
// until the next run consumes them; the settings list is snapshot paths
// with pendings folded in. The context menu drives the same operations.

async function rig(): Promise<{ ops: SelectionOps; state: PluginState }> {
  const state = await PluginState.load(new MemoryPersistence());
  return { ops: new SelectionOps(state), state };
}

describe('SelectionOps', () => {
  it('queues select and deselect intents that survive a reload', async () => {
    const persistence = new MemoryPersistence();
    const state = await PluginState.load(persistence);
    const ops = new SelectionOps(state);
    await ops.toggle('notes/a.md', true);
    await ops.toggle('notes/b.md', false);

    const reloaded = await PluginState.load(persistence);
    expect(reloaded.pendingSelections).toEqual({ 'notes/a.md': true, 'notes/b.md': false });
  });

  it('normalizes the path — two spellings queue one intent', async () => {
    const { ops, state } = await rig();
    await ops.toggle('notes//plan.md', true);
    await ops.toggle('./notes/plan.md', true);
    expect(Object.keys(state.pendingSelections)).toEqual(['notes/plan.md']);
  });

  it('refuses an unsyncable path loudly — no guessed identities', async () => {
    const { ops, state } = await rig();
    await expect(ops.toggle('../escape.md', true)).rejects.toThrow(/cannot be a synced vault path/);
    await expect(ops.toggle('/absolute.md', false)).rejects.toThrow(/cannot be a synced vault path/);
    expect(state.pendingSelections).toEqual({});
  });

  it('removePending cancels an intent before the run commits it', async () => {
    const { ops, state } = await rig();
    await ops.toggle('notes/a.md', true);
    await ops.removePending('notes/a.md');
    expect(state.pendingSelections).toEqual({});
  });

  it('rows(): tracked snapshot paths with pendings folded in, sorted', async () => {
    const { ops, state } = await rig();

    await state.settle(
      {
        'notes/tracked.md': { id: 'a'.repeat(64), hash: 'b'.repeat(64), version: 1, rev: 'c'.repeat(64) },
        'z/last.md': { id: 'd'.repeat(64), hash: 'e'.repeat(64), version: 1, rev: 'f'.repeat(64) },
      },
      1,
      [],
    );
    await state.update((d) => {
      d.pendingSelections['notes/pending.md'] = true;
    });

    const rows = ops.rows();
    expect(rows.map((row) => row.path)).toEqual(['notes/pending.md', 'notes/tracked.md', 'z/last.md']);
    expect(rows[0]).toMatchObject({ tracked: false, pending: true });
    expect(rows[1]).toMatchObject({ tracked: true, pending: null });
    expect(rows[2]).toMatchObject({ tracked: true, pending: null });
  });

  it('a tracked path with a queued deselect shows both facts', async () => {
    const { ops, state } = await rig();
    await state.settle(
      { 'notes/gone.md': { id: 'a'.repeat(64), hash: 'b'.repeat(64), version: 1, rev: 'c'.repeat(64) } },
      1,
      [],
    );
    await state.update((d) => {
      d.pendingSelections['notes/gone.md'] = false;
    });
    expect(ops.rows()[0]).toEqual({ path: 'notes/gone.md', tracked: true, pending: false });
  });
});
