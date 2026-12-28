import {
  Bytes,
  CryptoError,
  DerivedEncryptionKeys,
  decryptBytes,
  decodeStrictText,
  encryptBytes,
  fileAad,
  parseEnvelope,
  serializeEnvelope,
  sha256Hex,
} from './crypto';
import { ApiFailureError, ServerInventory, WireEnvelope } from './http';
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
  withRecoveryEpoch,
} from './manifest';
import { DEFAULT_HISTORY_KEY, HistoryView, PluginState, SnapshotEntry } from './state';
import { VaultStore, conflictCopyPath, normalizeVaultPath } from './vault';

// The §7 run (root §8): pull → plan (the three-way decision table, root
// §9) → execute (encrypt/upload, verify/decrypt/download, sever/tombstone,
// conflict copies) → commit (CAS on base_version, stale-base retries) →
// settle (snapshot + high-water + consumed pendings in ONE write) →
// cleanup (DELETE the revisions this commit superseded) → reclaim (the
// inventory duty, §13.24: unreferenced revisions past the §13.9 window — a
// delete only after a manifest CAS on the scanned version, §13.26, judged
// only against a verified, committed manifest §13.27, and floored at the
// SHARED recovery epoch §13.28+§13.29 — the boundary rides the manifest,
// unknown is adopted rather than guessed, and pre-boundary blobs are
// recovery data on every device). An unload flips the cancel switch
// (review P2): polled before each vault change and before the publish.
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
  /** The reconciliation inventory (root §8): every stored revision, plus the storage service's own clock. */
  listFiles(token: string): Promise<ServerInventory>;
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
  | 'cancelled'
  | 'failed';

export interface RunReport {
  outcome: RunOutcome;
  /** True when the server rejected the bearer token; the host must require login. */
  loginRequired: boolean;
  /** The version trusted (served or committed), 0 when nothing was. */
  version: number;
  uploaded: number;
  pulled: number;
  /** Local deletions applied from remote tombstones. */
  removed: number;
  /** Local deletions published as tombstones. */
  tombstoned: number;
  deselected: number;
  /** Garbage revisions the reclamation duty deleted after this run. */
  reclaimed: number;
  conflicts: string[];
  errors: string[];
}

/** A blob 404 mid-run restarts the run (bounded, root §8's reader rule). */
const MAX_RUN_RESTARTS = 3;
/** Stale-base commits re-merge and retry (bounded, root §7). */
const MAX_COMMIT_RETRIES = 5;
/**
 * The vault-landing race rounds (§13.42): each racing user edit gets its
 * own conflict copy and the conditional landing retries against exactly
 * what was preserved. The bound exists for a pathological live-typing
 * user; exhausting it fails the cell (§13.19's discipline — the snapshot
 * truth never advances past a landing that did not happen) rather than
 * looping forever.
 */
const MAX_VAULT_RACE_ROUNDS = 10;
/**
 * The reclamation window (§13.9): a blob may only be deleted once NOTHING
 * has referenced it for a full day. The compiled-in constant is the whole
 * safety story — a just-uploaded revision is invisible to another device's
 * manifest for as long as its commit takes to land.
 */
const RECLAIM_WINDOW_SEC = 24 * 3_600;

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
  /**
   * The api pin of the run currently executing (review P1, §13.37): every
   * outbound call inside a run goes through this per-launch client, so a
   * run paused between requests can never resume against an api that a
   * newer caller installed. A queued request stores its session and api
   * as the pending pair; the single follow-up launches with that pair —
   * the freshest credential and endpoint win, never a stale closure.
   */
  private activeApi: SyncApi | null = null;
  /** The history slice pinned with the api (§13.39): one server's truth, held for the launch's whole life. */
  private activeHistory: HistoryView | null = null;
  private pending: { session: EngineSession; api: SyncApi; history: HistoryView } | null = null;
  /**
   * Callers that arrived while a run was active. They are resolved with the
   * follow-up's report (or the current auth failure), never by re-reading
   * `busy` after an await: a fast follow-up may already have cleared it.
   */
  private waiters: Array<(report: RunReport) => void> = [];

  constructor(
    private readonly defaultApi: SyncApi,
    private readonly vault: VaultStore,
    private readonly state: PluginState,
    private readonly deviceId: string,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000),
    /**
     * The unload switch (review P2): polled before every vault change and
     * before publishing — a plugin the host disabled must not move another
     * file to trash. Once cancelled mid-run the run reports 'cancelled',
     * settles nothing, and the next run (a plugin that loads again) picks
     * the work up where it stopped.
     */
    private readonly shouldCancel: () => boolean = () => false,
  ) {}

  /**
   * Single-flight entry (root §8): a run already in the air absorbs this
   * call — a dirty flag arms exactly one follow-up — and every queued
   * caller receives that follow-up's report. Each caller pins the api (the
   * endpoint plus credential, §13.30/§13.37) and — with it — that
   * server's HISTORY slice (§13.39) for its own launch; a queued
   * caller's session, api, and history become the pending triple the
   * follow-up uses. Runs never share a mutable client, and a run paused
   * between requests always resumes against the endpoint AND the
   * history it started with: a snapshot decided on server A can never
   * adjudicate against server B's manifest.
   */
  async run(session: EngineSession, api?: SyncApi, history?: HistoryView): Promise<RunReport> {
    const client = api ?? this.defaultApi;
    const view = history ?? this.state.historyFor(DEFAULT_HISTORY_KEY);
    if (this.busy === null) {
      this.busy = this.launch(session, client, view);
      return this.busy;
    }

    this.dirty = true;
    this.pending = { session, api: client, history: view };
    return new Promise<RunReport>((resolve) => {
      this.waiters.push(resolve);
    });
  }

  /** Runs now, then once more if a trigger armed the dirty flag; always resolves. */
  private async launch(session: EngineSession, api: SyncApi, history: HistoryView): Promise<RunReport> {
    this.activeApi = api;
    this.activeHistory = history;
    let report: RunReport;
    try {
      report = await this.executeRun(session);
    } catch (e) {
      report = emptyReport('failed');
      report.loginRequired = isUnauthorized(e);
      report.errors.push(describe(e));
    }
    this.last = report;
    this.busy = null;
    this.activeApi = null;
    this.activeHistory = null;
    const waiters = this.waiters;
    this.waiters = [];
    const supersededByFreshLogin = this.pending !== null && this.pending.session.token !== session.token;
    if (report.loginRequired && !supersededByFreshLogin) {
      // Do not launch a queued follow-up with the credential that just failed.
      // Every queued caller still learns about the auth failure. A follow-up
      // pinned to a different token (a login landed mid-run) still launches:
      // this run's 401 says nothing about that credential.
      this.dirty = false;
      this.pending = null;
      for (const resolve of waiters) resolve(report);
    } else if (this.dirty) {
      this.dirty = false;
      const next = this.pending;
      this.pending = null;
      const followUp = next !== null
        ? this.launch(next.session, next.api, next.history)
        : this.launch(session, api, history);
      this.busy = followUp;
      for (const resolve of waiters) {
        void followUp.then(resolve);
      }
    } else {
      // A waiter always arms dirty; this is only a defensive fallback for
      // future changes to the single-flight state machine.
      for (const resolve of waiters) resolve(report);
    }
    return report;
  }

  /**
   * The run-bound api (§13.37): the endpoint and credential a run pinned at
   * launch. Throws if reached outside a run — the plugin wires every run
   * through `run(session, api)` with its own client.
   */
  private bound(): SyncApi {
    if (this.activeApi === null) {
      throw new Error('the engine called its api outside a run');
    }
    return this.activeApi;
  }

  /**
   * The run-bound history (§13.39): the server-scoped slice a run pinned
   * at launch — the same outside-a-run programming-error throw as the
   * api. The plugin wires every run with `historyFor(issuer)`.
   */
  private hist(): HistoryView {
    if (this.activeHistory === null) {
      throw new Error('the engine read history outside a run');
    }
    return this.activeHistory;
  }

  private async executeRun(session: EngineSession): Promise<RunReport> {
    const report = emptyReport('clean');
    const staging = new Map<string, StagedRevision>();
    let restarts = 0;
    let staleRetries = 0;

    for (;;) {
      if (this.shouldCancel()) {
        report.outcome = 'cancelled';
        return report;
      }
      const served = await this.pullManifest(session, report);
      if (served === null) {
        report.outcome = 'suspicion';
        return report; // a lower served version is suspicion, never truth
      }
      if (served.version === 0 && this.hist().reclaimEpochAt === null) {
        await this.captureEpochBoundary(session); // §13.28 — may fail the run before anything commits
      }

      const ctx = await this.execute(served, staging, session, report);
      if (ctx === 'blob-gone') {
        if (++restarts >= MAX_RUN_RESTARTS) {
          report.outcome = 'aborted-restarts';
          return report;
        }
        continue; // re-pull, re-plan against the fresh manifest
      }
      if (ctx === 'cancelled') {
        report.outcome = 'cancelled';
        return report; // vault quits mid-run: nothing settled, nothing published
      }
      const outcome = await this.commitAndSettle(served, ctx, staging, session, report);
      if (outcome === 'stale') {
        if (++staleRetries >= MAX_COMMIT_RETRIES) {
          report.outcome = 'aborted-stale';
          return report;
        }
        continue; // re-pull the winner, re-merge on top, retry (§13.11 staging reused)
      }
      if (outcome === 'cancelled') {
        report.outcome = 'cancelled';
        return report; // cancelled after the cells, before the publish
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
    const served = await this.bound().getManifest(session.token);
    if (served.version < this.hist().highWaterVersion) {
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
  ): Promise<MergeContext | 'blob-gone' | 'cancelled'> {
    const files: FilePlan[] = [];

    for (const entry of Object.values(served.manifest.entries)) {
      const plan = await this.enterOnly(entry.path, files);
      if (plan !== null) plan.remote = entry;
    }
    for (const [path, entry] of Object.entries(this.hist().snapshot)) {
      const plan = await this.enterOnly(path, files);
      if (plan !== null && plan.snapshot === null) plan.snapshot = entry;
    }
    for (const path of Object.keys(this.state.pendingSelections)) {
      const plan = await this.enterOnly(path, files);
      if (plan === null) {
        report.errors.push(`"${path}" cannot be a synced vault path — pending dropped`);
      }
    }
    const ctx = new MergeContext(served.version + 1, this.deviceId, this.now);
    let merged: DecryptedManifest = served.manifest;
    let blobGone = false;

    // §13.43's text-only ingress, §13.19's discipline: an undecodable
    // local file (an attachment swapped under a selected path) is a
    // reported SKIP, never a failed run — the file is neither absent
    // nor unchanged, and treating it as either would publish a
    // tombstone or upload bytes the pipeline cannot carry faithfully.
    // The plan's reads stay half-formed and the path joins ctx.failed,
    // so its snapshot truth CANNOT settle past a cell that never ran
    // while the rest of the fleet syncs normally.
    for (const plan of files) {
      try {
        const contents = await this.readLocalText(plan.path);
        plan.contents = contents;
        plan.hash = contents === null ? null : await sha256Hex(contents);
      } catch (e) {
        ctx.failed.add(plan.path);
        report.errors.push(`${plan.path}: ${describe(e)}`);
      }
    }

    for (const plan of files) {
      // The cancellation point (review P2): checked immediately before each
      // cell — the download writes, conflict copies, trashes, and severs
      // this loop performs are exactly the vault changes a disabled plugin
      // must not make. One file's half-done work is already handled by the
      // failed-cell discipline below; this stops the NEXT one.
      if (this.shouldCancel()) return 'cancelled';
      // A plan skipped at the read (§13.43) never executes: its reads are
      // half-formed precisely because the pipeline cannot carry the file.
      if (ctx.failed.has(plan.path)) continue;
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
        if (isUnauthorized(e)) throw e;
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
      snapshot: this.hist().snapshot[path] ?? null,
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
      ctx.consume(plan.path, plan.pending);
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
        const copy = await this.preserveLocal(plan); // the diverging local keeps its copy (root §9)
        report.conflicts.push(copy);
      } else {
        report.removed += 1;
      }
      // §13.42: the removal is CONDITIONAL on the vault still holding the
      // content this cell observed — an edit racing the copy's save (or the
      // removal itself) is never trashed: each racing edit gets its own
      // copy, and the removal retries against exactly what was preserved.
      let baseHash: string | null = Lh; // the plan's world is the first removal base
      for (let round = 0; ; round += 1) {
        if (round >= MAX_VAULT_RACE_ROUNDS) {
          report.errors.push(
            `${plan.path}: the vault kept racing the deletion — the local copy stays, the next run reconciles`,
          );
          return merged; // the tombstone entry is already the served truth; the file stays untouched
        }
        const current = await this.readLocalText(plan.path);
        if (current === null) return merged; // removed by a won round below, or by the user mid-cell: the deletion stands
        const currentHash = await sha256Hex(current);
        if (currentHash !== baseHash) {
          const copy = await this.preserveContents(plan.path, current); // the racing edit survives as its own copy
          report.conflicts.push(copy);
          baseHash = currentHash; // the copy's content is now the removal base
          continue;
        }
        if (await this.vault.removeIfUnchanged(plan.path, current)) return merged; // a raced edit lands false: preserved next round
      }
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
          ctx.consume(plan.path, plan.pending); // identical local content: adopt, no download
          return applyEntry(merged, R);
        }
        // untracked local content where remote truth now lives: preserve as
        // a copy, remote wins the primary (the both-changed cell vs an empty S)
        const copy = await this.preserveLocal(plan);
        report.conflicts.push(copy);
      }
      const out = await this.pullBlob(plan, merged, session, report);
      ctx.consume(plan.path, plan.pending); // the intent is satisfied only by a landed pull (review P1)
      return out;
    }
    if (!localChanged && !remoteChanged) {
      ctx.consume(plan.path, plan.pending);
      return applyEntry(merged, R); // in sync
    }

    // --- L≠S from here: edits (L null = locally deleted) against a live R ---
    if (L === null) {
      // The stale-deletion guard (review P1): a deletion is honest against
      // the CONTENT this device settled — when the remote did not move,
      // the tombstone below is an informed decision and rides alone. When
      // the remote DID move (a peer uploaded a newer revision this device
      // never pulled), the deletion was decided against stale knowledge
      // and must not destroy unseen bytes: the peer's content is preserved
      // as a conflict copy first, then the deletion takes the primary —
      // the mirror of the remote-tombstone cell above, where the local
      // edit survives as a copy while the fleet-wide deletion wins.
      if (remoteChanged) {
        const copy = await this.preserveRemote(plan, session);
        report.conflicts.push(copy);
      }
      ctx.forgetRevision(plan.id, R.rev);
      report.tombstoned += 1;
      return tombstoneFile(merged, plan.id, ctx.nextVersion, ctx.deviceId, ctx.now());
    }
    if (!remoteChanged) {
      return this.push(plan, merged, ctx, staging, session, report); // only we changed
    }
    if (Lh === R.hash) {
      ctx.consume(plan.path, plan.pending);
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
      await this.bound().putFile(session.token, plan.id, rev, raw);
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
    ctx.consume(plan.path, plan.pending); // the intent is satisfied by a real upload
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

  /**
   * The text-only local ingress (§13.43): the raw bytes, strictly
   * decoded — non-UTF-8 data (an attachment, a picture) is a typed
   * refusal, never a silently-replacing read that would "sync" a file
   * to different bytes. Null when the path holds nothing.
   */
  private async readLocalText(path: string): Promise<string | null> {
    const bytes = await this.vault.readBytes(path);
    return bytes === null ? null : decodeStrictText(bytes, path);
  }

  /** The verifier-rule pull (root §8): hash first, decrypt under R's version, verify the plaintext. */
  private async pullBlob(
    plan: FilePlan,
    merged: DecryptedManifest,
    session: EngineSession,
    report: RunReport,
  ): Promise<DecryptedManifest | 'blob-gone'> {
    const R = plan.remote!;
    const raw = await this.bound().getFile(session.token, R.id, R.rev);
    const servedRev = await sha256Hex(raw);
    if (servedRev !== R.rev) {
      throw new CryptoError(`served bytes hash to ${servedRev}, not the manifest's ${R.rev}`);
    }
    const envelope = parseEnvelope(raw);
    const bytes: Bytes = await decryptBytes(session.keys.blobKey, envelope, fileAad(plan.path, R.version));
    const plaintext = decodeStrictText(bytes, plan.path); // §13.43: a binary blob is a typed refusal, never a replaced decode
    const digest = await sha256Hex(plaintext);
    if (digest !== R.hash) {
      throw new CryptoError(`decrypted content of ${plan.path} hashes to ${digest}, not the manifest's ${R.hash}`);
    }
    // The download raced the user: the plan's L is one pre-download
    // observation, and content created or edited since is never-synced
    // data that gets preserved as a conflict copy, never silently
    // overwritten (review P1). §13.42 closes the copy's OWN save window —
    // the review reproduced an edit landing while the mid-run copy was
    // being written, and the final write overwrote it: it survived in
    // neither file. The landing is now a CONDITIONAL write against the
    // exact bytes each round observed or preserved: a lost condition
    // means a newer edit landed inside the gap, it gets preserved on the
    // next round, and the write retries against what it preserved. No
    // edit is ever overwritten without its copy.
    let baseHash: string | null = plan.hash; // the plan's world is the first landing base
    for (let round = 0; ; round += 1) {
      if (round >= MAX_VAULT_RACE_ROUNDS) {
        throw new Error(`the vault kept racing the pull of ${plan.path} — landing postponed to the next run`);
      }
      const current = await this.readLocalText(plan.path);
      const currentHash = current === null ? null : await sha256Hex(current);
      if (currentHash === R.hash) {
        return applyEntry(merged, R); // the vault already holds the remote plaintext: converged mid-run
      }
      if (currentHash !== baseHash) {
        // never-synced bytes this round has not preserved yet: one copy
        // for this content (§13.38's probe dedupes a repeat), and the
        // copy's content becomes the new landing base
        if (current !== null) {
          const copy = await this.preserveContents(plan.path, current);
          report.conflicts.push(copy); // the mid-run edit survives, untracked, next to the primary
        }
        // current === null: the user deleted the file mid-download — no
        // copy is owed; the write below restores the remote truth against
        // the absent base, and the next run re-publishes the deletion as
        // a tombstone via its normal cell
        baseHash = currentHash;
      }
      const landed = await this.vault.writeIfUnchanged(plan.path, current, plaintext);
      if (landed) {
        report.pulled += 1;
        return applyEntry(merged, R);
      }
      // a newer edit beat the write inside its own step: the next round
      // observes, preserves, and retrys — the loop is terminal as soon
      // as the vault holds still for one round
    }
  }

  /**
   * The local, never-synced content preserved untracked next to the primary
   * (root §9): `<stem> (sync-conflict <deviceId> <stamp>)<ext>`. The copy is
   * never in the index, so it cannot re-enter sync and spiral-copy itself.
   */
  private async preserveLocal(plan: FilePlan): Promise<string> {
    return this.preserveContents(plan.path, plan.contents ?? '');
  }

  /**
   * Preserve the REMOTE's never-seen content as a conflict copy (review
   * P1, the stale deletion): download and verify exactly as a pull would
   * — served bytes hash to the manifest's rev, decrypts under the entry's
   * AAD, plaintext hashes to the manifest's hash — but land the bytes
   * beside the primary instead of in it. The deleting device keeps its
   * deletion; the edit it never observed is not destroyed with it. A 404
   * here throws and rides the run's blob-gone restart: the tombstone
   * never publishes over a manifest whose referenced bytes vanished.
   */
  private async preserveRemote(plan: FilePlan, session: EngineSession): Promise<string> {
    const R = plan.remote!;
    const raw = await this.bound().getFile(session.token, R.id, R.rev);
    const servedRev = await sha256Hex(raw);
    if (servedRev !== R.rev) {
      throw new CryptoError(`served bytes hash to ${servedRev}, not the manifest's ${R.rev}`);
    }
    const envelope = parseEnvelope(raw);
    const bytes: Bytes = await decryptBytes(session.keys.blobKey, envelope, fileAad(plan.path, R.version));
    const plaintext = decodeStrictText(bytes, plan.path); // §13.43: a binary blob is a typed refusal, never a replaced decode
    const digest = await sha256Hex(plaintext);
    if (digest !== R.hash) {
      throw new CryptoError(`decrypted content of ${plan.path} hashes to ${digest}, not the manifest's ${R.hash}`);
    }
    return this.preserveContents(plan.path, plaintext);
  }

  /**
   * Preserve arbitrary content as a conflict copy (plan-time or mid-run
   * observed). §13.38: the copy stamp has ONE-SECOND precision and the
   * vault writer OVERWRITES existing files — landing where an earlier
   * copy already sits must never destroy that earlier preservation (the
   * review reproduced the stale-deletion fix replacing a same-second
   * copy). The chosen name is probed first: a TAKEN name holding
   * identical bytes is the same fact once — kept as the one copy,
   * nothing rewritten; a taken name holding DIFFERENT bytes pushes the
   * landing to the next disambiguated name, and both copies survive
   * byte-exact. The cells run sequentially under single-flight, so the
   * probe-then-write pair is never interleaved by a second run.
   */
  private async preserveContents(path: string, contents: string): Promise<string> {
    let nth = 0;
    for (;;) {
      const copy = conflictCopyPath(path, this.deviceId, this.now(), nth);
      const existing = await this.vault.read(copy);
      if (existing === null) {
        await this.vault.write(copy, contents);
        return copy;
      }
      if (existing === contents) {
        return copy; // the earlier copy preserves exactly these bytes already
      }
      nth = nth === 0 ? 2 : nth + 1; // the plain name, then the 2nd, 3rd, … copy
    }
  }

  // --- steps 4/5: commit, settle, cleanup ---------------------------------------

  /** ONE commit attempt; 'stale' signals the caller to re-merge and retry. */
  private async commitAndSettle(
    served: { version: number; manifest: DecryptedManifest },
    ctx: MergeContext,
    staging: Map<string, StagedRevision>,
    session: EngineSession,
    report: RunReport,
  ): Promise<'committed' | 'clean' | 'stale' | 'cancelled'> {
    if (this.shouldCancel()) {
      return 'cancelled'; // staged uploads orphan for the duty to collect; nothing publishes, nothing settles
    }
    // §13.29: a boundary this device knows (a bootstrap capture, an
    // adoption, a legacy §13.28 witness) that the manifest does not yet
    // carry is a manifest CHANGE — the epoch publishes at this commit, an
    // epoch-only delta commits on its own, and the floor becomes fleet
    // truth instead of one device's secret.
    const merged = withRecoveryEpoch(compactManifest(ctx.merged, ctx.now(), TOMBSTONE_RETENTION_DAYS), this.hist().reclaimEpochAt); // §13.6: every commit
    const snapshot = settleProjection(merged, ctx.failed, this.hist().snapshot);
    const consumed = [...ctx.consumed];

    if (!manifestChanged(merged, served.manifest)) {
      report.outcome = 'clean';
      // The duty runs BEFORE the settle: a fenced run (one whose reclamation
      // pinned its deletes behind a fresh commit of the same content) must
      // settle at the fenced version — one write, not two.
      const pinned = await this.reconcile(session, merged, staging, report, served.version);
      if (snapshotChanged(snapshot, this.hist().snapshot) || consumed.length > 0 || pinned !== null) {
        await this.hist().settle(snapshot, pinned ?? served.version, consumed);
      }
      report.version = pinned ?? served.version;
      return 'clean';
    }

    // The publishing fence (review P1): every revision this manifest is
    // about to name must exist at publish time. Staging landed earlier in
    // the run — with synchronized clocks and a pause long enough, a
    // reclamation duty may have deleted a staged revision between its
    // upload and this commit; the §13.9 window bounds that risk, it does
    // not close it. Re-putting the staged bytes is byte-exact: the store is
    // create-only, a present revision is a free no-op, a removed one is
    // re-created — freshly stamped, its window renewed — BEFORE this
    // commit names it. A manifest never publishes a revision reclamation
    // already removed.
    for (const [id, staged] of staging) {
      try {
        await this.bound().putFile(session.token, id, staged.rev, staged.raw);
      } catch (e) {
        if (isUnauthorized(e)) throw e;
        // An unrestorable revision fails the run cleanly below: the commit
        // never lands, nothing settles, and the §13.11 staging is rebuilt.
        throw new Error(`the staged revision ${id}/${staged.rev} could not be published`);
      }
    }
    const envelope = await encryptManifest(merged, session.keys.manifestKey, served.version + 1);
    let out: { version: number };
    try {
      out = await this.bound().putManifest(session.token, served.version, envelope);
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
    await this.hist().settle(snapshot, out.version, consumed);
    report.outcome = 'committed';
    report.version = out.version;

    // cleanup (root §8): the revisions this commit superseded, by explicit id
    for (const [rev, id] of ctx.revisionsToForget) {
      try {
        await this.bound().deleteFile(session.token, id, rev);
      } catch (e) {
        if (isUnauthorized(e)) throw e;
        // cleanup is idempotent; a lost delete falls to the reclamation duty (M4)
      }
    }
    // The duty re-fences even here (review P1): the scan happens AFTER this
    // run's commit, and a peer's newer manifest — one that legitimately
    // names an aged revision — may have landed in between. Cleanup deletes
    // above stay unfenced by construction: only revisions THIS commit
    // superseded, which no manifest based on it can still name.
    const pinned = await this.reconcile(session, merged, staging, report, out.version);
    if (pinned !== null) {
      // the fence re-committed the same content one version up; the
      // high-water mark follows it there — a second, rare persist that
      // fires only when a delete actually landed
      await this.hist().settle(snapshot, pinned, []);
      report.version = pinned;
    }
    return 'committed';
  }

  /**
   * The reclamation duty's deletion floor (review P1, §13.28): the first
   * observation that the manifest is MISSING installs a recovery epoch on
   * this device — the storage service's clock at that observation. A fleet
   * whose manifest was lost still holds its blobs, and they are exactly
   * what a manifest backup can restore; the epoch's first commit — this
   * run's, or a peer's landing between runs — would otherwise arm the duty
   * against blobs no current manifest ever accounted for. Captured once per
   * device (later observations never overwrite it), read against the same
   * storage clock that stamps the rows. A fleet that is genuinely fresh
   * captures the epoch too — its then-empty inventory makes the floor
   * vacuous, and post-epoch garbage falls on schedule.
   */
  private async captureEpochBoundary(session: EngineSession): Promise<void> {
    let inventory: ServerInventory;
    try {
      inventory = await this.bound().listFiles(session.token);
    } catch (e) {
      if (isUnauthorized(e)) throw e;
      // The bootstrap commit must never outpace the capture that shields
      // the pre-epoch blobs: without a baseline the epoch could be born
      // (and the duty armed) on this very run. Fail the run; the retry
      // captures before anything commits.
      throw new Error('the blob baseline could not be observed while the manifest is missing — refusing to bootstrap against it');
    }
    if (inventory.serverNow === null) {
      // An unanchorable observation (no storage clock): the capture is
      // skipped, the epoch stays UNKNOWN — and the duty deletes nothing
      // while it is (§13.29 adoption). A clock that arrives later adopts
      // one at that later observation, shielding everything that existed
      // under the clockless window — the review's missing-Date bootstrap
      // leg. The duty cannot run on such a server anyway (§13.25).
      return;
    }
    await this.hist().adoptReclaimEpoch(inventory.serverNow);
  }

  /**
   * The reclamation duty (root §8, §13.9): a stored revision is garbage when
   * (1) no entry in the compacted manifest references it — selected,
   * deselected, or tombstoned, all reference their rev (conservative: the
   * manifest that just settled is the only truth worth trusting),
   * (2) the reclaim window has fully elapsed on the STORAGE service's clock —
   * the `modified` stamps and the measurement both belong to the server that
   * stores the bytes, never this device's clock (review P1: a device a day
   * ahead deleted another device's fresh upload before its commit landed), and
   * (3) this run did not stage it — a staged revision's referencing commit
   * can still be in flight — and (4) it is not shielded by the recovery-epoch
   * floor (§13.28, shared §13.29): the boundary is fleet truth — it rides
   * the manifest, so a device that joined after a recovery reads the
   * same floor as the witness — and a lineage that knows none adopts one
   * at the storage clock rather than delete against the unknown; a
   * revision stamped before the boundary predates the manifest's history
   * on every device, and no commit born after the fact may condemn it. The manifest must be a verified, COMMITTED one
   * (version ≥ 1): version 0 means no committed truth exists — a fresh vault,
   * or a manifest LOST to a reset; blobs that predate it may hold the only
   * copy of a backup's data, and the duty must never judge them against a
   * blank slate (review P1). Deletions are conditional on a manifest
   * COMPARE-AND-SWAP fired AFTER the candidates are identified and BEFORE
   * any delete lands (§13.26, review P1): the duty re-commits the verified
   * manifest content at V+1 and deletes only if that CAS succeeds. The
   * fence is not a clean-run courtesy — a run that just committed cannot
   * lean on its own commit here, because the scan happens AFTER it: a peer
   * may commit a newer manifest in between, one that legitimately names an
   * aged revision (a slow peer's late commit naming a revision staged long
   * before this run even pulled). The own-commit pin proves the base was
   * current at commit time; deletes answer for the SCAN, and only the
   * fence's 409 proves the scan still is. A lost fence suspends the duty
   * for the run — the next run re-judges every candidate against a
   * manifest at least as new as the reference set — and any writer
   * (paused or racing) still holding the pre-fence base faces the same
   * 409, re-merges, and re-encrypts under a fresh version (§13.11), so the
   * manifest it eventually publishes names a fresh, present revision. A
   * lost cleanup delete (the catch above) eventually lands here. A missing server
   * clock suspends the duty; a failed listing or delete merely defers it to
   * a later run. Failures are swallowed: reclamation is opportunistic
   * hygiene, never a run outcome. Authentication failures are the exception:
   * they propagate so the host can require a fresh login.
   *
   * Returns the manifest version the deletes were pinned at — the version the
   * caller must settle to — or null when no delete happened (the caller
   * settles to its own version).
   */
  private async reconcile(
    session: EngineSession,
    manifest: DecryptedManifest,
    staging: Map<string, StagedRevision>,
    report: RunReport,
    /** The version this run has settled at: served on a clean run, its commit on a committed one. */
    atVersion: number,
  ): Promise<number | null> {
    // No committed manifest, no duty (review P1): against a version-0 blank
    // slate every blob looks like garbage, and some of them may predate the
    // manifest entirely — recovery copies included.
    if (atVersion === 0) return null;
    let inventory: ServerInventory;
    try {
      inventory = await this.bound().listFiles(session.token);
    } catch (e) {
      if (isUnauthorized(e)) throw e;
      return null; // no inventory, no reclamation — a later run tries again
    }
    // The grace period is measured ONLY by the storage clock that stamped
    // the rows. No observable storage clock → no reclamation at all: the
    // client clock is never a substitute (it is the skew the window exists
    // to survive).
    if (inventory.serverNow === null) return null;
    // The recovery floor (§13.28, shared §13.29): the boundary is FLEET
    // truth first — it rides the manifest, so a device that joined AFTER a
    // recovery reads the same floor as the witness instead of its own
    // blank memory — and this device's capture second; the later of the
    // two shields more, and shielding more is the only direction this
    // duty ever errs. UNKNOWN is a hard stop, never a blind delete: a
    // manifest that carries no epoch and a device that observed none
    // ADOPT one now, at the storage clock — everything that already
    // exists predates the adoption by construction, so nothing this pass
    // can name is eligible, and the adoption publishes at the next
    // commit (§13.29) to become fleet truth.
    const shared = manifest.recoveryEpoch;
    const local = this.hist().reclaimEpochAt;
    let floor: number;
    if (shared === null && local === null) {
      floor = inventory.serverNow;
      await this.hist().adoptReclaimEpoch(inventory.serverNow);
    } else {
      floor = Math.max(shared ?? 0, local ?? 0);
    }
    const referenced = new Set<string>();
    for (const entry of Object.values(manifest.entries)) {
      referenced.add(`${entry.id}/${entry.rev}`);
    }
    const staged = new Set<string>();
    for (const [id, stagedRev] of staging) {
      staged.add(`${id}/${stagedRev.rev}`);
    }
    const eligible = inventory.rows.filter((row) => {
      const address = `${row.id}/${row.rev}`;
      if (referenced.has(address) || staged.has(address)) return false;
      // The recovery-epoch floor (§13.28, §13.29): a revision stamped
      // before the boundary predates this manifest lineage's history — it
      // may be the data a manifest backup resurrects, and no commit born
      // after the fact may condemn it, on any device.
      if (row.modified < floor) return false;
      return inventory.serverNow! - row.modified > RECLAIM_WINDOW_SEC;
    });
    if (eligible.length === 0) return null;

    // The fence (review P1, §13.26): condition every delete on a manifest
    // CAS fired after the scan. Committing the verified content pins the
    // base at V+1 — any writer still holding V must re-merge (409) and its
    // §13.11 staging is invalidated by the moved version, forcing a
    // re-encrypted, freshly-present revision; writers that see V+1 cannot
    // name an eligible revision (the entries never referenced it, and
    // their own uploads are spared by the window). The CAS also proves the
    // SCAN was current: a peer may have committed a newer manifest between
    // this run's own commit (or pull) and the scan — one that legitimately
    // names an aged revision — and the 409 is the only signal of it. A lost
    // fence defers rather than judges against a base it no longer holds.

    let pinned = atVersion;
    try {
      const envelope = await encryptManifest(manifest, session.keys.manifestKey, atVersion + 1);
      const out = await this.bound().putManifest(session.token, atVersion, envelope);
      if (out.version !== atVersion + 1) {
        throw new CryptoError(
          `the fence answered version ${out.version} but a fence at base ${atVersion} yields exactly ${atVersion + 1} — refusing to delete`,
        );
      }
      pinned = out.version;
    } catch (e) {
      if (isUnauthorized(e)) throw e;
      return null; // the base moved under us — a later run re-judges everything
    }
    for (const row of eligible) {
      try {
        await this.bound().deleteFile(session.token, row.id, row.rev);
        report.reclaimed += 1;
      } catch (e) {
        if (isUnauthorized(e)) throw e;
        // idempotent duty: a delete lost here is retried by a later run
      }
    }
    return pinned;
  }
}

/** Per-run merge state threaded through the per-file cells. */
class MergeContext {
  merged: DecryptedManifest = newManifest();
  /**
   * Intents this run satisfied, armed with the VALUE each plan acted on
   * (review P1): a "stop syncing" filed while a plan is mid-flight flips
   * the stored intent after the plan already drew it — the settle removes
   * an intent only when it still matches this recorded value, so the
   * mid-run flip survives the landing and the next run honors it.
   */
  readonly consumed = new Map<string, boolean | null>();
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

  consume(path: string, intent: boolean | null): void {
    this.consumed.set(path, intent);
  }

  forgetRevision(id: string, rev: string): void {
    this.revisionsToForget.set(rev, id);
  }
}

function isUnauthorized(error: unknown): boolean {
  return error instanceof ApiFailureError && error.failure.kind === 'api' && error.failure.status === 401;
}

function emptyReport(outcome: RunOutcome): RunReport {
  return {
    outcome,
    loginRequired: false,
    version: 0,
    uploaded: 0,
    pulled: 0,
    removed: 0,
    tombstoned: 0,
    deselected: 0,
    reclaimed: 0,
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
  // §13.29: the published recovery boundary is part of the content — an
  // epoch-only delta (a capture or adoption reaching its first commit) is
  // a real change the run must publish.
  if (a.recoveryEpoch !== b.recoveryEpoch) return true;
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
