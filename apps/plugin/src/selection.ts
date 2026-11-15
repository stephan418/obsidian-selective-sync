import { PluginState } from './state';
import { normalizeVaultPath } from './vault';

// Selection tracking (plan §8): selectivity is the user's explicit intent,
// expressed as pending selections the next run commits. The manifest entry
// is the propagated truth other devices see; this is the local staging a
// device sees between runs. Context menu and settings list both land here.

export interface SelectionRow {
  path: string;
  /** Tracked (a snapshot entry exists) — the file is inside the sync relationship. */
  tracked: boolean;
  /** A pending selection riding along with the next run, or null when none. */
  pending: boolean | null;
}

/** The local selection staging: pendingSelections in, toggles and rows out. */
export class SelectionOps {
  constructor(private readonly state: PluginState) {}

  /**
   * Queue the user's intent for the next run: `sync = true` selects the
   * path, `false` queues a deselect (local copies stay — only the sync
   * relationship dies). An unnormalizable path is refused loudly: the
   * toggle must never land on a guessed identity.
   */
  async toggle(rawPath: string, sync: boolean): Promise<void> {
    const path = normalizeVaultPath(rawPath);
    if (path === null) {
      throw new Error(`"${rawPath}" cannot be a synced vault path`);
    }
    await this.state.update((d) => {
      d.pendingSelections[path] = sync;
    });
  }

  /** Cancel a pending intent before the next run commits it. */
  async removePending(rawPath: string): Promise<void> {
    const path = normalizeVaultPath(rawPath);
    if (path === null) return; // nothing coherent to cancel
    await this.state.update((d) => {
      delete d.pendingSelections[path];
    });
  }

  /** The settings-list view: tracked snapshot paths, with pendings folded in. */
  rows(): SelectionRow[] {
    const tracked = Object.keys(this.state.snapshot);
    const pendingMap = this.state.pendingSelections;
    const trackedSet = new Set(tracked);
    const paths = [...new Set([...trackedSet, ...Object.keys(pendingMap)])].sort();
    return paths.map((path) => ({
      path,
      tracked: trackedSet.has(path),
      pending: path in pendingMap ? pendingMap[path] : null,
    }));
  }
}
