import {
  Bytes,
  CryptoError,
  DerivedEncryptionKeys,
  decryptBytes,
  encryptBytes,
  fileAad,
  parseEnvelope,
  serializeEnvelope,
  sha256Hex,
} from './crypto';
import { ApiFailureError, WireEnvelope } from './http';
import {
  DecryptedManifest,
  ManifestEntry,
  TOMBSTONE_RETENTION_DAYS,
  applyEntry,
  compactManifest,
  decryptManifest,
  deselectFile,
  encryptManifest,
  newManifest,
  stagePushedFile,
  tombstoneFile,
} from './manifest';
import { PluginState, SnapshotEntry } from './state';
import { VaultStore, conflictCopyPath, normalizeVaultPath } from './vault';

// The §7 run (root §8): pull → plan (the three-way decision table, root
// §9) → execute (encrypt/upload, verify/decrypt/download, sever/tombstone,
// conflict copies) → commit (CAS on base_version, stale-base retries) →
// settle (snapshot + high-water + consumed pendings in ONE write) →
// cleanup (DELETE the revisions this commit superseded).
//
// Single-flight: one run in the air; triggers during a run set a dirty
// flag, and exactly one follow-up runs. Staging survives retries within a
// run and is version-authenticated (§13.11): a staged revision is reused
// only when the path identity, the contents, and the authenticated
// version all match — a concurrent commit that moved the base forces
// re-encryption under the new version, because readers decrypt with
// `[path, entry.version]`.

/** Structural subset of ApiClient — the engine names only what it needs. */
export interface SyncApi {
  getManifest(token: string): Promise<{ version: number; envelope: WireEnvelope | null }>;
  putManifest(token: string, baseVersion: number, envelope: WireEnvelope): Promise<{ version: number }>;
  getFile(token: string, id: string, rev: string): Promise<string>;
  putFile(token: string, id: string, rev: string, rawBody: string): Promise<void>;
  deleteFile(token: string, id: string, rev: string): Promise<void>;
}

export interface EngineSession {
  token: string;
  keys: DerivedEncryptionKeys;
}

export type RunOutcome =
  | 'committed'
  | 'clean'
  | 'suspicion'
  | 'aborted-restarts'
  | 'aborted-stale'
  | 'failed';

export interface RunReport {
  outcome: RunOutcome;
  /** The version trusted (served or committed), 0 when nothing was. */
  version: number;
  uploaded: number;
  pulled: number;
  /** Local deletions applied from remote tombstones. */
  removed: number;
  /** Local deletions published as tombstones. */
  tombstoned: number;
  deselected: number;
  conflicts: string[];
  errors: string[];
}

/** A blob 404 mid-run restarts the run (bounded, root §8's reader rule). */
const MAX_RUN_RESTARTS = 3;
/** Stale-base commits re-merge and retry (bounded, root §7). */
const MAX_COMMIT_RETRIES = 5;

interface StagedRevision {
  rev: string;
  raw: string;
  /** sha256 of the plaintext — §13.11's "the contents". */
  hash: string;
  bytes: number;
  /** The version the AAD authenticated — §13.11's reuse condition. */
  version: number;
}

/** Everything one file brings to its merge: L (vault), S (snapshot), R (manifest), and intent. */
interface FilePlan {
  path: string;
  id: string;
  contents: string | null;
  hash: string | null;
  snapshot: SnapshotEntry | null;
  remote: ManifestEntry | null;
  pending: boolean | null;
}

export class SyncEngine {
  private busy: Promise<RunReport> | null = null;
  private dirty = false;
  private last: RunReport = emptyReport('clean');

  constructor(
    private readonly api: SyncApi,
    private readonly vault: VaultStore,
    private readonly state: PluginState,
    private readonly deviceId: string,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  /**
   * Single-flight entry (root §8): a run already in the air absorbs this
   * call — a dirty flag arms exactly one follow-up — and every caller
   * awaits the run that actually happens.
   */
  async run(session: EngineSession): Promise<RunReport> {
    if (this.busy === null) {
      this.busy = this.launch(session);
    } else {
      this.dirty = true;
    }
    return this.busy;
  }

  /** Runs now, then once more if a trigger armed the dirty flag; always resolves. */
  private async launch(session: EngineSession): Promise<RunReport> {
    let report: RunReport;
    try {
      report = await this.executeRun(session);
    } catch (e) {
      report = emptyReport('failed');
      report.errors.push(describe(e));
    }
    this.last = report;
    this.busy = null;
    if (this.dirty) {
      this.dirty = false;
      this.busy = this.launch(session);
    }
    return report;
  }

  private async executeRun(session: EngineSession): Promise<RunReport> {
    const report = emptyReport('clean');
    const staging = new Map<string, StagedRevision>();
    let restarts = 0;
    let staleRetries = 0;

    for (;;) {
      const served = await this.pullManifest(session, report);
      if (served === null) {
        report.outcome = 'suspicion';
        return report; // a lower served version is suspicion, never truth
      }

      const ctx = await this.execute(served, staging, session, report);
      if (ctx === 'blob-gone') {
        if (++restarts >= MAX_RUN_RESTARTS) {
          report.outcome = 'aborted-restarts';
          return report;
        }
        continue; // re-pull, re-plan against the fresh manifest
      }
      const outcome = await this.commitAndSettle(served, ctx, session, report);
      if (outcome === 'stale') {
        if (++staleRetries >= MAX_COMMIT_RETRIES) {
          report.outcome = 'aborted-stale';
          return report;
        }
        continue; // re-pull the winner, re-merge on top, retry (§13.11 staging reused)
      }
      return report; // 'committed' | 'clean' — report already carries the facts
    }
  }

  // --- step 1: pull ------------------------------------------------------------

  /** `null` = suspicion: stop, keep the snapshot exactly as it stands. */
  private async pullManifest(
    session: EngineSession,
    report: RunReport,
  ): Promise<{ version: number; manifest: DecryptedManifest } | null> {
    const served = await this.api.getManifest(session.token);
    if (served.version < this.state.highWaterVersion) {
      report.version = served.version;
      return null;
    }
    if (served.envelope === null) {
      if (served.version !== 0) {
        throw new CryptoError(`server has no manifest envelope at version ${served.version}`);
      }
      return { version: served.version, manifest: newManifest() }; // base-0 bootstrap
    }
    const manifest = await decryptManifest(served.envelope, session.keys.manifestKey, served.version);
    return { version: served.version, manifest };
  }

  // --- step 2: the union index ---------------------------------------------------

  /**
   * The union index (root §7): manifest entries ∪ snapshot paths ∪ pending
   * selections — and nothing else. Never-selected vault files outside the
   * index are invisible: selectivity first, sync second. Local content is
   * read exactly once per attempt so L stays consistent through the merge.
   * (Built inside `execute`, which threads the served manifest through.)
   */

  // --- step 3: execute — decide each cell, act on it ------------------------------

  private async execute(
    served: { version: number; manifest: DecryptedManifest },
    staging: Map<string, StagedRevision>,
    session: EngineSession,
    report: RunReport,
  ): Promise<MergeContext | 'blob-gone'> {
    const files: FilePlan[] = [];

    for (const entry of Object.values(served.manifest.entries)) {
      const plan = await this.enterOnly(entry.path, files);
      if (plan !== null) plan.remote = entry;
    }
    for (const [path, entry] of Object.entries(this.state.snapshot)) {
      const plan = await this.enterOnly(path, files);
      if (plan !== null && plan.snapshot === null) plan.snapshot = entry;
    }
    for (const path of Object.keys(this.state.pendingSelections)) {
      const plan = await this.enterOnly(path, files);
      if (plan === null) {
        report.errors.push(`"${path}" cannot be a synced vault path — pending dropped`);
      }
    }
    for (const plan of files) {
      const contents = await this.vault.read(plan.path);
      plan.contents = contents;
      plan.hash = contents === null ? null : await sha256Hex(contents);
    }

    const ctx = new MergeContext(served.version + 1, this.deviceId, this.now);
    let merged: DecryptedManifest = served.manifest;
    let blobGone = false;

    for (const plan of files) {
      // One bad file is a reported skip, never an aborted neighborhood
      // (root §10's failure discipline). Only a 404 from the blob store
      // restarts the whole run: the manifest snapshot is stale.
      try {
        const out = await this.executeFile(plan, merged, ctx, staging, session, report);
        if (out === 'blob-gone') {
          blobGone = true;
        } else {
          merged = out;
        }
      } catch (e) {
        if (e instanceof ApiFailureError && e.failure.kind === 'api' && e.failure.status === 404) {
          blobGone = true;
          continue;
        }
        // A half-executed cell is NOT synced state: the failed path keeps
        // its pre-run snapshot truth, or the next run would read stale
        // local content as a fresh edit — push it, and DELETE the healthy
        // remote revision it was supposed to replace (review P1).
        ctx.failed.add(plan.path);
        report.errors.push(`${plan.path}: ${describe(e)}`);
      }
    }
    if (blobGone) return 'blob-gone';

    ctx.merged = merged;
    return ctx;
  }

  private async enterOnly(rawPath: string, files: FilePlan[]): Promise<FilePlan | null> {
    const path = normalizeVaultPath(rawPath);
    if (path === null) return null;
    const found = files.find((plan) => plan.path === path);
    if (found !== undefined) return found;
    const plan: FilePlan = {
      path,
      id: await sha256Hex(path),
      contents: null,
      hash: null,
      snapshot: this.state.snapshot[path] ?? null,
      remote: null,
      pending: this.state.pendingSelections[path] ?? null,
    };
    files.push(plan);
    return plan;
  }

  /** One file's cell of the decision table → the new merged manifest, or a restart signal. */
  private async executeFile(
    plan: FilePlan,
    merged: DecryptedManifest,
    ctx: MergeContext,
    staging: Map<string, StagedRevision>,
    session: EngineSession,
    report: RunReport,
  ): Promise<DecryptedManifest | 'blob-gone'> {
    const S = plan.snapshot;
    const R = plan.remote;
    const L = plan.contents;
    const Lh = plan.hash;

    // The entry must address the path it claims: an id that is not
    // sha256(path) is an aliasing entry, refused at run time (§13.17's
    // shapes at the boundary, identities here).
    if (R !== null && R.id !== plan.id) {
      throw new CryptoError(`manifest entry for ${plan.path} addresses id ${R.id}, not ${plan.id}`);
    }
    if (S !== null && S.id !== plan.id) {
      throw new CryptoError(`snapshot entry for ${plan.path} addresses id ${S.id}, not ${plan.id}`);
    }

    if (plan.pending === true && L === null && (R === null || R.selected !== true || R.deletedAtVersion !== null)) {
      // Selecting a path with no local file and no live remote incarnation:
      // nothing exists to sync. (When the remote has a live entry, the
      // selection adopts it below — the pull arms run first.)
      report.errors.push(
        `${plan.path}: selected for sync but the file does not exist${R !== null && R.deletedAtVersion !== null ? ' — the remote has it deleted' : ''}`,
      );
      return merged; // the intent stays armed for the next run
    }

    // --- pending deselect: sever the relationship, keep the local copy ---
    if (plan.pending === false) {
      ctx.consume(plan.path);
      if (R !== null && R.selected && R.deletedAtVersion === null) {
        ctx.forgetRevision(plan.id, R.rev);
        report.deselected += 1;
        return deselectFile(merged, plan.id, ctx.nextVersion, ctx.deviceId, ctx.now());
      }
      return merged; // nothing live remotely: the intent alone is consumed
    }

    // --- remote tombstone: deletion propagates; a raced edit survives as a copy ---
    if (R !== null && R.deletedAtVersion !== null) {
      if (L === null || S === null) return merged; // nothing tracked locally
      if (Lh !== S.hash) {
        const copy = await this.preserveLocal(plan);
        report.conflicts.push(copy);
      } else {
        report.removed += 1;
      }
      await this.vault.remove(plan.path);
      return merged; // the tombstone entry is already the served truth
    }

    // --- absent remotely while tracked: severed elsewhere → untrack, keep the file ---
    if (R === null) {
      if (plan.pending === true) {
        return this.push(plan, merged, ctx, staging, session, report);
      }
      return merged; // S (if any) drops out via the snapshot projection
    }

    // --- a remote entry from here: live, or already deselected ---
    if (!R.selected) {
      if (plan.pending === true) {
        return this.push(plan, merged, ctx, staging, session, report); // re-selection
      }
      return merged; // severed state; the snapshot projection untracks it
    }

    const localChanged = S !== null && Lh !== S.hash;
    const remoteChanged = S === null || S.rev !== R.rev || S.version !== R.version;

    // --- L=S, R≠S → pull; convergence and preservation handled below ---
    if (!localChanged && remoteChanged) {
      if (S === null && L !== null) {
        if (Lh === R.hash) {
          ctx.consume(plan.path); // identical local content: adopt, no download
          return applyEntry(merged, R);
        }
        // untracked local content where remote truth now lives: preserve as
        // a copy, remote wins the primary (the both-changed cell vs an empty S)
        const copy = await this.preserveLocal(plan);
        report.conflicts.push(copy);
      }
      const out = await this.pullBlob(plan, merged, session, report);
      ctx.consume(plan.path); // the intent is satisfied only by a landed pull (review P1)
      return out;
    }
    if (!localChanged && !remoteChanged) {
      ctx.consume(plan.path);
      return applyEntry(merged, R); // in sync
    }

    // --- L≠S from here: edits (L null = locally deleted) against a live R ---
    if (L === null) {
      ctx.forgetRevision(plan.id, R.rev);
      report.tombstoned += 1;
      return tombstoneFile(merged, plan.id, ctx.nextVersion, ctx.deviceId, ctx.now());
    }
    if (!remoteChanged) {
      return this.push(plan, merged, ctx, staging, session, report); // only we changed
    }
    if (Lh === R.hash) {
      ctx.consume(plan.path);
      return applyEntry(merged, R); // both changed, contents converged
    }
    // both changed, contents differ → conflict: remote wins primary, local preserved
    const copy = await this.preserveLocal(plan);
    report.conflicts.push(copy);
    return this.pullBlob(plan, merged, session, report);
  }

  /** Any local change's push (pending selections and edits alike). */
  private async push(
    plan: FilePlan,
    merged: DecryptedManifest,
    ctx: MergeContext,
    staging: Map<string, StagedRevision>,
    session: EngineSession,
    report: RunReport,
  ): Promise<DecryptedManifest> {
    if (plan.contents === null) {
      throw new Error(`push called with no local content at ${plan.path}`);
    }
    // version-authenticated staging (§13.11): id (path), contents, version
    let staged = staging.get(plan.id);
    if (staged === undefined || staged.hash !== plan.hash || staged.version !== ctx.nextVersion) {
      const envelope = await encryptBytes(
        session.keys.blobKey,
        new TextEncoder().encode(plan.contents),
        fileAad(plan.path, ctx.nextVersion),
      );
      const raw = serializeEnvelope(envelope);
      const rev = await sha256Hex(raw);
      await this.api.putFile(session.token, plan.id, rev, raw);
      // staging lands only after the bytes exist server-side: a failed
      // upload must not leave a reusable phantom a retry could commit.
      staged = {
        rev,
        raw,
        hash: plan.hash!,
        bytes: new TextEncoder().encode(plan.contents).length,
        version: ctx.nextVersion,
      };
      staging.set(plan.id, staged);
    }
    ctx.consume(plan.path); // the intent is satisfied by a real upload
    if (plan.remote !== null && plan.remote.rev !== staged.rev) {
      ctx.forgetRevision(plan.id, plan.remote.rev); // superseded once this commit lands
    }
    report.uploaded += 1;
    return stagePushedFile(
      merged,
      { path: plan.path, id: plan.id, rev: staged.rev, hash: staged.hash, bytes: staged.bytes },
      ctx.nextVersion,
      ctx.deviceId,
      ctx.now(),
    );
  }

  /** The verifier-rule pull (root §8): hash first, decrypt under R's version, verify the plaintext. */
  private async pullBlob(
    plan: FilePlan,
    merged: DecryptedManifest,
    session: EngineSession,
    report: RunReport,
  ): Promise<DecryptedManifest | 'blob-gone'> {
    const R = plan.remote!;
    const raw = await this.api.getFile(session.token, R.id, R.rev);
    const servedRev = await sha256Hex(raw);
    if (servedRev !== R.rev) {
      throw new CryptoError(`served bytes hash to ${servedRev}, not the manifest's ${R.rev}`);
    }
    const envelope = parseEnvelope(raw);
    const bytes: Bytes = await decryptBytes(session.keys.blobKey, envelope, fileAad(plan.path, R.version));
    const plaintext = new TextDecoder().decode(bytes);
    const digest = await sha256Hex(plaintext);
    if (digest !== R.hash) {
      throw new CryptoError(`decrypted content of ${plan.path} hashes to ${digest}, not the manifest's ${R.hash}`);
    }
    // The download raced the user: re-read the vault before writing — the
    // plan's L is a pre-download observation, and content created or edited
    // since is never-synced data that gets preserved as a conflict copy,
    // never silently overwritten (review P1).
    const current = await this.vault.read(plan.path);
    const currentHash = current === null ? null : await sha256Hex(current);
    if (currentHash !== plan.hash) {
      if (current !== null && currentHash === R.hash) {
        return applyEntry(merged, R); // the vault already holds the remote plaintext: converged mid-run
      }
      if (current !== null) {
        const copy = await this.preserveContents(plan.path, current);
        report.conflicts.push(copy); // the mid-run edit survives, untracked, next to the primary
      }
      // current === null: the user deleted the file mid-download — the pull
      // restores the remote truth, and the next run re-publishes the
      // deletion as a tombstone via its normal cell.
    }
    await this.vault.write(plan.path, plaintext);
    report.pulled += 1;
    return applyEntry(merged, R);
  }

  /**
   * The local, never-synced content preserved untracked next to the primary
   * (root §9): `<stem> (sync-conflict <deviceId> <stamp>)<ext>`. The copy is
   * never in the index, so it cannot re-enter sync and spiral-copy itself.
   */
  private async preserveLocal(plan: FilePlan): Promise<string> {
    return this.preserveContents(plan.path, plan.contents ?? '');
  }

  /** Preserve arbitrary content as a conflict copy (plan-time or mid-run observed). */
  private async preserveContents(path: string, contents: string): Promise<string> {
    const copy = conflictCopyPath(path, this.deviceId, this.now());
    await this.vault.write(copy, contents);
    return copy;
  }

  // --- steps 4/5: commit, settle, cleanup ---------------------------------------

  /** ONE commit attempt; 'stale' signals the caller to re-merge and retry. */
  private async commitAndSettle(
    served: { version: number; manifest: DecryptedManifest },
    ctx: MergeContext,
    session: EngineSession,
    report: RunReport,
  ): Promise<'committed' | 'clean' | 'stale'> {
    const merged = compactManifest(ctx.merged, ctx.now(), TOMBSTONE_RETENTION_DAYS); // §13.6: every commit
    const snapshot = settleProjection(merged, ctx.failed, this.state.snapshot);
    const consumed = [...ctx.consumed];

    if (!manifestChanged(merged, served.manifest)) {
      if (!snapshotChanged(snapshot, this.state.snapshot) && consumed.length === 0) {
        report.outcome = 'clean';
        report.version = served.version;
        return 'clean';
      }
      await this.state.settle(snapshot, served.version, consumed);
      report.outcome = 'clean';
      report.version = served.version;
      return 'clean';
    }

    const envelope = await encryptManifest(merged, session.keys.manifestKey, served.version + 1);
    let out: { version: number };
    try {
      out = await this.api.putManifest(session.token, served.version, envelope);
    } catch (e) {
      if (e instanceof ApiFailureError && e.failure.kind === 'api' && e.failure.status === 409) {
        return 'stale'; // the winner's manifest is the new base — re-merge
      }
      throw e;
    }
    // A commit is always V → exactly V+1 (root §8's CAS). Any other value in
    // a 200 — a replayed older version included — is a lying or rolled-back
    // server: settling it would LOWER the high-water mark, and the very
    // next suspicion check would wave through a rolled-back manifest with
    // older deletions in it (review P1). Refuse, settle nothing.
    if (out.version !== served.version + 1) {
      throw new CryptoError(
        `the commit answered version ${out.version} but a commit at base ${served.version} yields exactly ${served.version + 1} — refusing to settle`,
      );
    }
    await this.state.settle(snapshot, out.version, consumed);
    report.outcome = 'committed';
    report.version = out.version;

    // cleanup (root §8): the revisions this commit superseded, by explicit id
    for (const [rev, id] of ctx.revisionsToForget) {
      try {
        await this.api.deleteFile(session.token, id, rev);
      } catch {
        // cleanup is idempotent; a lost delete falls to the reclamation duty (M4)
      }
    }
    return 'committed';
  }
}

/** Per-run merge state threaded through the per-file cells. */
class MergeContext {
  merged: DecryptedManifest = newManifest();
  readonly consumed = new Set<string>();
  /** rev → id: the revisions this commit supersedes (deduped by rev). */
  readonly revisionsToForget = new Map<string, string>();
  /**
   * Cells that started executing but failed (review P1): their snapshot
   * truth must NOT advance — a failed download is never a synced state.
   */
  readonly failed = new Set<string>();
  constructor(
    readonly nextVersion: number,
    readonly deviceId: string,
    readonly now: () => number,
  ) {}

  consume(path: string): void {
    this.consumed.add(path);
  }

  forgetRevision(id: string, rev: string): void {
    this.revisionsToForget.set(rev, id);
  }
}

function emptyReport(outcome: RunOutcome): RunReport {
  return {
    outcome,
    version: 0,
    uploaded: 0,
    pulled: 0,
    removed: 0,
    tombstoned: 0,
    deselected: 0,
    conflicts: [],
    errors: [],
  };
}

/** Snapshot = the merged manifest's live selected entries, keyed by path. */
function projectSnapshot(manifest: DecryptedManifest): Record<string, SnapshotEntry> {
  const out: Record<string, SnapshotEntry> = {};
  for (const entry of Object.values(manifest.entries)) {
    if (entry.selected && entry.deletedAtVersion === null) {
      out[entry.path] = { id: entry.id, hash: entry.hash, version: entry.version, rev: entry.rev };
    }
  }
  return out;
}

/**
 * The settled snapshot, minus the cells that failed this run (review P1):
 * a failed file keeps exactly its pre-run truth — or stays untracked when
 * it had none. A failed download recorded as synced is the corruption
 * engine: the next run would read the stale local content as a fresh
 * edit, push it, and DELETE the healthy remote revision in cleanup.
 */
function settleProjection(
  manifest: DecryptedManifest,
  failed: Set<string>,
  previous: Record<string, SnapshotEntry>,
): Record<string, SnapshotEntry> {
  if (failed.size === 0) return projectSnapshot(manifest);
  const out: Record<string, SnapshotEntry> = {};
  for (const [path, entry] of Object.entries(projectSnapshot(manifest))) {
    if (!failed.has(path)) out[path] = entry;
  }
  for (const path of failed) {
    const before = previous[path];
    if (before !== undefined) out[path] = before; // the last TRUE sync state stands
  }
  return out;
}

/** Order-insensitive manifest equality — no commit is fired over key ordering. */
function manifestChanged(a: DecryptedManifest, b: DecryptedManifest): boolean {
  const ka = Object.keys(a.entries).sort();
  const kb = Object.keys(b.entries).sort();
  if (ka.length !== kb.length || ka.some((key, i) => key !== kb[i])) return true;
  return ka.some((key) => JSON.stringify(a.entries[key]) !== JSON.stringify(b.entries[key]));
}

function snapshotChanged(a: Record<string, SnapshotEntry>, b: Record<string, SnapshotEntry>): boolean {
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  if (ka.length !== kb.length || ka.some((key, i) => key !== kb[i])) return true;
  return ka.some((key) => JSON.stringify(a[key]) !== JSON.stringify(b[key]));
}

function describe(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}
