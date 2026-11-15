import { DEFAULT_HISTORY_KEY, PluginState } from './state';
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

/**
 * The local selection staging: pendingSelections in, toggles and rows out.
 * Intents are VAULT decisions (§13.39): they ride the top-level pending
 * set and are honored by whichever server the next run pins. The `rows`
 * view is the ACTIVE SERVER's relationship: the issuer callback is the
 * live session's (the plugin's memory session, which survives
 * remember-the-key-off); null means no live session — the default rest
 * slot shows, which before a first login is honestly empty.
 */
export class SelectionOps {
  constructor(
    private readonly state: PluginState,
    private readonly activeIssuer: () => string | null = () => this.state.session?.serverUrl ?? null,
    /**
     * The text-only gate (§13.43): selection is the moment to refuse a
     * file the pipeline cannot carry faithfully — a non-UTF-8 attachment
     * would "sync" to silently different bytes (the host's string read
     * replaces undecodable sequences). The probe reads the raw bytes and
     * throws a typed reason; the caller surfaces it. Selecting a path
     * that does not exist (yet) stays allowed — the intent arms and the
     * sync cell reports the missing file, as before.
     */
    private readonly syncableTextProbe: (path: string) => Promise<void> = () => Promise.resolve(),
  ) {}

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
    if (sync) {
      await this.syncableTextProbe(path); // §13.43: refuses before the intent stages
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

  /** The settings-list view: the ACTIVE SERVER's tracked paths, with pendings folded in. */
  rows(): SelectionRow[] {
    const tracked = Object.keys(this.state.historyFor(this.activeIssuer() ?? DEFAULT_HISTORY_KEY).snapshot);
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
