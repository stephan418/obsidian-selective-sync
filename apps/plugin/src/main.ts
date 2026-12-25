import { Menu, Notice, Plugin, TFile, requestUrl } from 'obsidian';
import type { App, PluginManifest, TAbstractFile, Vault } from 'obsidian';

import { AuthError, AuthSession, OpaqueAuth } from './auth';
import { decodeStrictText, deriveKeys, DerivedEncryptionKeys } from './crypto';
import type { Bytes } from './crypto';
import { RunReport, SyncApi, SyncEngine } from './engine';
import {
  ApiClient,
  COLD_START_REQUEST_TIMEOUT_MS,
  DEFAULT_REQUEST_TIMEOUT_MS,
  REDIRECT_STATUSES,
  Transport,
  TransportRedirectedError,
  TransportRequest,
  TransportResponse,
  normalizeServerUrl,
} from './http';
import { FileLogger, LogFileAdapter, Logger, buildPluginLogger, consoleLogger } from './log';
import { SelectionOps, SelectionRow } from './selection';
import { Persistence, PluginData, PluginState, Settings, UnsupportedSchemaError } from './state';
import { DEBOUNCE_MS, DebouncedTrigger, hostTimers, IntervalTrigger, REMOTE_POLL_MS } from './triggers';
import { VaultStore } from './vault';
import { PasswordModal, RegisterModal, SelectiveSyncSettingTab, SettingsActions, authErrorMessage, syncReportMessage } from './ui';

// The plugin entry (plan §10): owns the host seam — `requestUrl` as the
// Transport, Obsidian's Vault as the VaultStore, loadData/saveData as the
// Persistence — and implements the settings-tab actions. M3 wired the sync
// engine, the file-menu selection, and the manual run; M5 adds the triggers
// (the §13.7 debounced vault watcher, the startup run), the surfaces (ribbon,
// command, status bar), and the quiet-notice policy for automatic runs.

/**
 * The engine's instance api in production is a tripwire, not a fallback
 * (review P1, §13.37): every run pins its own ApiClient in `runSync` — a
 * run that somehow reaches this stub is a wiring bug and must fail loudly
 * rather than send a credential anywhere.
 */
const UNPINNED_API: SyncApi = {
  getManifest: () => {
    throw new Error('each run pins its own api (review P1)');
  },
  putManifest: () => {
    throw new Error('each run pins its own api (review P1)');
  },
  getFile: () => {
    throw new Error('each run pins its own api (review P1)');
  },
  putFile: () => {
    throw new Error('each run pins its own api (review P1)');
  },
  deleteFile: () => {
    throw new Error('each run pins its own api (review P1)');
  },
  listFiles: () => {
    throw new Error('each run pins its own api (review P1)');
  },
};

/** Obsidian's `requestUrl`: CORS-free, but the host's response shape. */
class RequestUrlTransport implements Transport {
  async request(req: TransportRequest): Promise<TransportResponse> {
    // Obsidian's requestUrl has no abort handle. Refuse an already-aborted
    // request, but an in-flight one cannot be cancelled on this host; the
    // ApiClient watchdog still stops awaiting it (see README cold starts).
    if (req.signal?.aborted) throw new Error('request aborted');
    const res = await requestUrl({
      url: req.url,
      method: req.method,
      headers: req.headers,
      body: req.body,
      contentType: 'application/json',
      throw: false,
    });
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(res.headers)) {
      headers[key.toLowerCase()] = value;
    }
    return { status: res.status, headers, text: res.text };
  }
}

/**
 * §13.43: the DESKTOP transport — Node's own HTTP modules, which NEVER
 * follow redirects, so a 3xx surfaces here and is refused IN THE
 * TRANSPORT before anything (an enrollment header, a bearer token)
 * travels a single followed hop. The installed desktop host's
 * `requestUrl` follows Electron-side (`redirect: "follow"`) and never
 * shows the 3xx at all; Node is available on the desktop runtime, and
 * the devDependency-free `require('http')`/`require('https')` is left
 * external for exactly this. Mobile keeps `requestUrl` (no Node there)
 * — its honest limitation is documented in the security posture.
 */
class NodeHttpTransport implements Transport {
  private readonly http: typeof import('http');
  private readonly https: typeof import('https');

  constructor() {
    this.http = require('http');
    this.https = require('https');
  }

  request(req: TransportRequest): Promise<TransportResponse> {
    const url = new URL(req.url);
    const mod = url.protocol === 'https:' ? this.https : this.http;
    return new Promise<TransportResponse>((resolve, reject) => {
      const r = mod.request(url, { method: req.method, headers: req.headers }, (res) => {
        const status = res.statusCode ?? 0;
        if (REDIRECT_STATUSES.has(status)) {
          res.resume(); // drain the body: the socket returns to the pool
          reject(new TransportRedirectedError(status, res.headers.location ? String(res.headers.location) : null));
          return;
        }
        const headers: Record<string, string> = {};
        for (const [key, value] of Object.entries(res.headers)) {
          headers[key.toLowerCase()] = String(value);
        }
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({ status, headers, text: Buffer.concat(chunks).toString('utf8') });
        });
        res.on('error', reject);
      });
      const onAbort = () => r.destroy(new Error('request aborted'));
      const cleanup = () => req.signal?.removeEventListener('abort', onAbort);
      r.on('error', (e: Error) => reject(e));
      r.on('close', cleanup);
      if (req.signal?.aborted) {
        onAbort();
        return;
      }
      req.signal?.addEventListener('abort', onAbort, { once: true });
      const timeoutMs = req.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
      if (timeoutMs > 0) {
        r.setTimeout(timeoutMs, () => {
          r.destroy(new Error(`request timed out after ${timeoutMs}ms`));
        });
      }
      if (req.body !== undefined) {
        r.write(req.body);
      }
      r.end();
    });
  }
}

/**
 * The host's transport: the DESKTOP runtime gets the Node transport
 * (redirects refused in-transport, §13.43); anything else (the mobile
 * host, whose `requestUrl` follows Electron/WebView-side — the
 * documented posture) keeps `requestUrl`. A Node-runtime failure falls
 * back to `requestUrl` rather than failing to load at all.
 */
function defaultHostTransport(): Transport {
  const isDesktop =
    typeof process !== 'undefined' && typeof process.versions === 'object' && process.versions.electron !== undefined;
  if (isDesktop) {
    try {
      return new NodeHttpTransport();
    } catch {
      // fall back below: a stripped runtime is still better than no sync
    }
  }
  return new RequestUrlTransport();
}

/** The Obsidian Vault behind the engine's VaultStore seam (create/modify/trash keep the vault index coherent). */
class ObsidianVault implements VaultStore {
  constructor(private readonly vault: Vault) {}

  async read(path: string): Promise<string | null> {
    const file = this.vault.getAbstractFileByPath(path);
    return file instanceof TFile ? await this.vault.read(file) : null;
  }

  // §13.43: the text-only ingress reads the RAW bytes — the host's string
  // read is a lossy decode for non-UTF-8 data (U+FFFD substitutions)
  async readBytes(path: string): Promise<Bytes | null> {
    const file = this.vault.getAbstractFileByPath(path);
    if (!(file instanceof TFile)) return null;
    return new Uint8Array(await this.vault.readBinary(file));
  }

  /**
   * §13.43: `vault.create()` does not create parent folders — a pull
   * landing `docs/deep/note.md` in an empty vault ENOENTs on a real host.
   * Every creating write walks the folder chain into existence first.
   */
  private async ensureFolders(path: string): Promise<void> {
    const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
    if (!dir) return;
    let current = '';
    for (const piece of dir.split('/')) {
      current = current ? `${current}/${piece}` : piece;
      if (this.vault.getAbstractFileByPath(current) === null) {
        await this.vault.createFolder(current);
      }
    }
  }

  async write(path: string, contents: string): Promise<void> {
    const existing = this.vault.getAbstractFileByPath(path);
    if (existing instanceof TFile) {
      await this.vault.modify(existing, contents);
      return;
    }
    await this.ensureFolders(path);
    await this.vault.create(path, contents);
  }

  async remove(path: string): Promise<void> {
    const file = this.vault.getAbstractFileByPath(path);
    if (file instanceof TFile) {
      await this.vault.trash(file, false); // the vault's own trash, recoverable
    }
  }

  /**
   * §13.42's race-free landing: Obsidian's `vault.process` runs the
   * read and the write as one uninterrupted host operation on a
   * single-threaded runtime — the callback holds the LATEST content,
   * and a mismatch leaves the user's bytes untouched. Hosts without
   * `process` degrade to a guarded compare-then-write (the window
   * shrunk to one adapter round-trip, still returning false on any
   * observed change — the engine re-observes and preserves).
   */
  async writeIfUnchanged(path: string, expected: string | null, contents: string): Promise<boolean> {
    const file = this.vault.getAbstractFileByPath(path);
    if (!(file instanceof TFile)) {
      if (expected !== null) return false; // the world moved: rebuild against the vault's truth
      await this.ensureFolders(path);
      await this.vault.create(path, contents); // a raced create throws — an honest false for the loop
      return true;
    }
    if (typeof (this.vault as { process?: unknown }).process === 'function') {
      let matched = false;
      await (this.vault as { process: (file: TFile, fn: (data: string) => string) => Promise<string> }).process(
        file,
        (data: string): string => {
          if (data === expected) {
            matched = true;
            return contents;
          }
          return data; // a racing edit: write nothing back, keep the user's bytes
        },
      );
      return matched;
    }
    const current = await this.vault.read(file);
    if (current !== expected) return false;
    await this.vault.modify(file, contents);
    return true;
  }

  /** The removal twin (§13.42): guarded trash against the observed content. */
  async removeIfUnchanged(path: string, expected: string): Promise<boolean> {
    const file = this.vault.getAbstractFileByPath(path);
    if (!(file instanceof TFile)) return false; // already gone: the loop observes and settles
    const current = await this.vault.read(file);
    if (current !== expected) return false; // a racing edit must be preserved first, never trashed
    await this.vault.trash(file, false);
    return true;
  }
}

export default class SelectiveSyncPlugin extends Plugin {
  private readonly transport: Transport;
  private readonly logger: Logger = consoleLogger;
  private logFile: FileLogger | null = null;
  private store!: PluginState;

  /**
   * Sign-in generation counter (review P1): logout invalidates every
   * handshake still in flight — a login that completes after logout can
   * otherwise write a fresh token + keys back to disk.
   */
  private authEpoch = 0;

  /** The live session, process memory (the export key never persists). */
  private session: AuthSession | null = null;

  /** The derived blob/manifest keys — in memory whenever a session exists; at rest only per the remember policy. */
  private keys: DerivedEncryptionKeys | null = null;

  constructor(app: App, manifest: PluginManifest, transport?: Transport) {
    super(app, manifest);
    // The host seam — injectable so the sign-in races are testable off-host.
    this.transport = transport ?? defaultHostTransport(); // §13.43: the desktop host refuses redirects IN the transport
    // The log sinks: always the dev console; plus a bounded log file in the
    // plugin's own directory (`.obsidian/plugins/<id>/selective-sync.log`)
    // when the host exposes manifest.dir + the vault adapter — Obsidian
    // itself keeps no log file, so without this the lines are unrecoverable
    // after the console closes. Tests (manifest.dir undefined) get the
    // console only.
    const adapter = this.app.vault.adapter as unknown as LogFileAdapter | undefined;
    const built = buildPluginLogger(this.manifest.dir, adapter);
    this.logger = built.logger;
    this.logFile = built.fileLogger;
  }

  async onload(): Promise<void> {
    try {
      this.store = await PluginState.load(this.persistence);
    } catch (e) {
      if (e instanceof UnsupportedSchemaError) {
        // Review P2: a newer build wrote this data.json — surfacing it is
        // the only safe move. No surface below touches the store, so no
        // write can rewrite the file this plugin cannot understand; a
        // single notice names the schema, and the user upgrades.
        new Notice(
          `Selective Sync is disabled: this vault's data.json was written by a newer plugin version (schema ${e.found}). Upgrade the plugin to use it — the data is intact.`,
          30_000,
        );
        return;
      }
      throw e;
    }
    this.selections = new SelectionOps(
      this.store,
      () => this.session?.serverUrl ?? null,
      (path) => this.requireSyncableText(path), // §13.43: nothing binary stages a select intent
    );
    this.vaultStore = new ObsidianVault(this.app.vault);
    this.engine = new SyncEngine(UNPINNED_API, this.vaultStore, this.store, this.deviceIdOf(), undefined, () => this.cancelled);
    this.autoSync = new DebouncedTrigger(DEBOUNCE_MS, () => void this.runSync('auto'), hostTimers());
    // §13.43: idle discovery — a quiet device still learns the fleet's
    // edits, one automatic sync per REMOTE_POLL_MS of quiet. The run's
    // own gates (live session, auto-sync on) make an inapplicable poll
    // a no-op; unload cancels the arm (§13.31).
    this.remotePoll = new IntervalTrigger(REMOTE_POLL_MS, () => void this.runSync('auto'), hostTimers());
    this.remotePoll.start();
    this.addSettingTab(new SelectiveSyncSettingTab(this.app, this, this.actions()));
    this.registerEvent(
      this.app.workspace.on('file-menu', (menu: Menu, file: TAbstractFile) => {
        this.addSelectionMenuItem(menu, file.path);
      }),
    );
    // The vault watcher (M5): local events on paths the sync could care
    // about re-arm one debounced run (§13.7). The engine's own writes fire
    // these events too — the single-flight absorbs them into its dirty flag.
    this.registerEvent(this.app.vault.on('create', (file: TAbstractFile) => this.routeVaultEvent(file.path)));
    this.registerEvent(this.app.vault.on('modify', (file: TAbstractFile) => this.routeVaultEvent(file.path)));
    this.registerEvent(this.app.vault.on('delete', (file: TAbstractFile) => this.routeVaultEvent(file.path)));
    this.registerEvent(this.app.vault.on('rename', (file: TAbstractFile, oldPath: string) => {
      this.routeVaultEvent(oldPath);
      this.routeVaultEvent(file.path);
    }));
    // The surfaces (M5): ribbon, command, status bar.
    this.addRibbonIcon('refresh-cw', 'Selective Sync: sync now', () => void this.syncNow());
    this.addCommand({
      id: 'sync-now',
      name: 'Sync now',
      callback: () => void this.syncNow(),
    });
    this.syncStatus = this.addStatusBarItem();
    this.setSyncStatus(this.store.session ? 'idle' : 'logged out');
    const remembered = this.store.session;
    if (remembered) {
      // Key material is re-derived at the next login (M2 wire); the token alone
      // keeps the session alive across vault reopens, and cached keys ride along.
      // The issuer binding (review P1) rides the record: the process session
      // remembers exactly the server that issued the token, which the run
      // pins — a record without one is unusable and normalizeSession already
      // dropped it, so no leak path exists through a settings flip.
      this.session = { token: remembered.token, exportKey: '', serverUrl: remembered.serverUrl };
      this.keys = this.store.keys ?? null;
    }
    // The startup run (M5): converge with the fleet the moment the vault
    // opens — remote changes land without waiting for the first edit.
    this.maybeStartupRun();
  }

  /** The host tears the plugin down: disarm the pending watcher AND the run already in the air (review P2). */
  async onunload(): Promise<void> {
    this.autoSync?.cancel();
    this.remotePoll?.cancel(); // the recurring arm dies with the plugin (§13.31's teardown discipline)
    this.cancelled = true; // the engine's switch: no further vault change, no publish
    await this.logFile?.dispose(); // flush the log file's pending lines before teardown
  }

  // --- the sync wiring (M3) ------------------------------------------------------

  private selections!: SelectionOps;
  private engine!: SyncEngine;
  private autoSync: DebouncedTrigger | null = null;
  private remotePoll: IntervalTrigger | null = null;
  private syncStatus: { setText(text: string): void } | null = null;

  /**
   * The unload switch (review P2): flipped in `onunload`, polled by the
   * engine before every vault change and every publish. A run already in
   * the air stops at the next check and settles nothing.
   */
  private cancelled = false;

  /** The host vault seam — the engine's adapter AND the text-only gate's reader. */
  private vaultStore!: ObsidianVault;

  /**
   * §13.43's selection gate: a file the pipeline cannot carry faithfully
   * never stages a select intent. Raw bytes, strictly decoded — a picture
   * or any non-UTF-8 attachment "synced" through the text read would land
   * with silently different bytes (the review reproduced a PNG
   * round-tripping corrupted). A path that does not exist stays
   * selectable — the intent arms and the sync cell reports the missing
   * file, as before.
   */
  private async requireSyncableText(path: string): Promise<void> {
    const bytes = await this.vaultStore.readBytes(path);
    if (bytes !== null) {
      decodeStrictText(bytes, `"${path}"`);
    }
  }

  private deviceIdOf(): string {
    return this.store.deviceId;
  }

  /**
   * Is the path inside THIS session's sync relationship (§13.39)? The
   * phrasing and the watcher gate must both mean "the engine's next run
   * would care" — and a run plans against the LIVE SESSION's server
   * history, never the default rest slot or another server's truth.
   */
  private trackedOnActiveServer(path: string): boolean {
    const inHistory =
      this.session !== null && this.store.historyFor(this.session.serverUrl).snapshot[path] !== undefined;
    return inHistory || this.store.pendingSelections[path] === true;
  }

  /** The §8 context-menu item: the path's tracking state decides the phrasing. */
  private addSelectionMenuItem(menu: Menu, path: string): void {
    const tracked = this.trackedOnActiveServer(path);
    menu.addItem((item) =>
      item
        .setTitle(tracked ? 'Selective Sync: stop syncing this file' : 'Selective Sync: sync this file')
        .onClick(() => {
          void this.selections
            .toggle(path, !tracked)
            .then(() => {
              new Notice(
                tracked ? `“${path}” will stop syncing on the next run.` : `“${path}” will sync on the next run.`,
                5_000,
              );
            })
            .catch((e: unknown) => {
              new Notice(`Could not ${tracked ? 'stop syncing' : 'sync'} “${path}”: ${e instanceof Error ? e.message : String(e)}`, 10_000);
            });
        }),
    );
  }

  /** The manual surface (ribbon, command, settings button): always notices. */
  private async syncNow(): Promise<void> {
    await this.runSync('manual');
  }

  /**
   * The startup run: converge on vault open when auto-sync is on and a
   * session exists (a remembered-but-keyless session waits for its login).
   */
  private maybeStartupRun(): void {
    if (!this.store.settings.autoSync || this.session === null || this.keys === null) return;
    void this.runSync('auto');
  }

  /**
   * One run, distinguished only by its NOISE: manual runs report every
   * outcome (the user asked); automatic runs (watcher, startup) speak only
   * when something needs a decision — errors, conflict copies, or a stop
   * (suspicion and aborts included, review P2: a rollback the startup run
   * swallowed silently left nothing but a status-bar word). The status bar
   * always reflects the truth.
   *
   * The run's endpoint is pinned for its whole life (review P1): built
   * once, from the session's ISSUER — a settings flip mid-run redirects
   * nothing, and a queued automatic run against a changed server URL
   * refuses to send the token anywhere at all.
   */
  private async runSync(source: 'manual' | 'auto'): Promise<void> {
    if (this.session === null || this.keys === null) {
      if (source === 'manual') {
        new Notice('Not logged in — nothing to sync.', 5_000);
      }
      this.setSyncStatus('logged out');
      return;
    }
    if (!this.store.settings.autoSync && source === 'auto') {
      return; // the watcher raced a settings flip: respect the current truth
    }
    const issuer = this.session.serverUrl;
    if (normalizeServerUrl(this.store.settings.serverUrl) !== issuer) {
      // Review P1: the token belongs to `issuer` and no other host. A
      // changed server URL means re-login on the new server — the bearer
      // credential is never sent to verify, probe, or serve the change.
      new Notice(
        `The server URL changed since login — this session's credentials are bound to ${issuer} and are never sent to another server. Update the URL back, or log in again on the new server.`,
        10_000,
      );
      this.setSyncStatus('login needed — server URL changed');
      return;
    }
    this.setSyncStatus('syncing…');
    // Review P1 (§13.37): the run pins its own ApiClient — built from the
    // session's issuer, fixed for the run's whole life, owned by this
    // launch alone. Overlapping runs (a sign-in to another server while
    // one is paused) share no mutable client: the pause resumes against
    // this endpoint, and the queued request pins the endpoint it signed
    // in with. §13.39 pins the same launch's HISTORY slice: the run
    // lives inside `historyFor(issuer)`, so a snapshot decided on another
    // server never adjudicates against this one's manifest.
    const token = this.session.token;
    const report: RunReport = await this.engine.run(
      { token, keys: this.keys },
      new ApiClient(this.transport, issuer, this.logger),
      this.store.historyFor(issuer),
    );
    if (report.loginRequired) {
      if (this.session?.token !== token) {
        // The 401 condemns the token this run was pinned to, not whatever
        // session is live now: a login (or logout) landed mid-run.
        if (source === 'manual' && this.session !== null) {
          new Notice('That sync was still using your previous session — sync again.', 10_000);
        }
        return;
      }
      // Do not leave a dead bearer token firing every five minutes. The
      // password is deliberately not persisted, so recovery is an explicit
      // user login rather than an automatic credential prompt loop. The
      // auth epoch stays put: a login already in flight must still land.
      this.session = null;
      this.keys = null;
      await this.store.clearSession();
      if (this.session !== null) return; // a login landed during the save
      this.setSyncStatus('login needed');
      new Notice('Session expired or revoked — log in again.', 10_000);
      return;
    }
    this.setSyncStatus(this.statusText(report));
    if (source === 'manual') {
      new Notice(syncReportMessage(report), 10_000);
      return;
    }
    const stops = report.outcome === 'suspicion' || report.outcome === 'aborted-restarts' || report.outcome === 'aborted-stale';
    const quiet =
      report.outcome !== 'failed' && !stops && report.errors.length === 0 && report.conflicts.length === 0;
    if (!quiet) {
      new Notice(syncReportMessage(report), 10_000);
    }
  }

  private statusText(report: RunReport): string {
    if (report.loginRequired) return 'login needed';
    switch (report.outcome) {
      case 'committed':
        return `synced · v${report.version}`;
      case 'clean':
        return 'synced';
      case 'failed':
        return 'error — see notice';
      case 'cancelled':
        return 'stopped — plugin disabled';
      default:
        return report.outcome; // suspicion / aborted-* — the notice names it
    }
  }

  private setSyncStatus(text: string): void {
    this.syncStatus?.setText(`Selective Sync: ${text}`);
  }

  /**
   * The watcher's gate: a local event matters to sync only when its path is
   * in the union the engine plans — tracked snapshot entries and live
   * select intents (a path being deselected no longer cares). Untracked
   * files never arm the timer: selectivity first, sync second.
   */
  private routeVaultEvent(path: string): void {
    if (this.session === null || this.keys === null) return;
    if (!this.store.settings.autoSync) return;
    const tracked = this.trackedOnActiveServer(path);
    if (!tracked) return;
    this.autoSync?.trigger();
  }

  // --- the persistence seam --------------------------------------------------

  private readonly persistence: Persistence = {
    load: async (): Promise<unknown | null> => this.loadData(),
    save: async (data: PluginData): Promise<void> => {
      await this.saveData(data);
    },
  };

  // --- the settings-tab actions ----------------------------------------------

  private actions(): SettingsActions {
    return {
      getSettings: (): Settings => this.store.settings,
      sessionState: (): 'logged-in' | 'logged-out' => (this.session ? 'logged-in' : 'logged-out'),
      setSettings: (patch): Promise<void> => this.store.setSettings(patch),
      testConnection: (): Promise<void> => this.testConnection(),
      registerOnServer: (): void => this.promptRegister(),
      logIn: (): void => this.promptLogin(),
      logOut: (): Promise<void> => this.logout(),
      syncNow: (): Promise<void> => this.syncNow(),
      selectionRows: (): SelectionRow[] => this.selections.rows(),
      toggleSelection: (path: string, sync: boolean): Promise<void> => this.selections.toggle(path, sync),
      removePending: (path: string): Promise<void> => this.selections.removePending(path),
    };
  }

  /**
   * A fresh client over the current settings — the FRESH-credential
   * handshakes only (review P1): login and registration carry no bearer
   * token, and changing the server URL is exactly how a user moves to a
   * new server, so those two flows follow the settings wherever they go.
   */
  private authService(): OpaqueAuth {
    const { serverUrl, username } = this.store.settings;
    return new OpaqueAuth(new ApiClient(this.transport, serverUrl, this.logger, {
      timeoutMs: COLD_START_REQUEST_TIMEOUT_MS,
    }), {
      username,
      serverUrl,
    });
  }

  /**
   * The issuer's own api (review P1, second round): a bearer token is ONLY
   * ever sent to the server that issued it — the engine's runs carry their
   * own pin (§13.30), and the other token-carrying surfaces build their
   * client here, from the session's binding, never the current settings.
   * The review reproduced both leftovers sending the token to a changed
   * URL: a "Test connection" probe and — worse — a "Log out" revocation
   * that not only leaked the credential but never actually revoked it at
   * its own server, leaving the session live at the issuer.
   */
  private issuerApi(serverUrl: string): ApiClient {
    return new ApiClient(this.transport, serverUrl, this.logger);
  }

  private promptLogin(): void {
    new PasswordModal(this.app, (password) => {
      void this.performHandshake(() => this.authService().login(password));
    }).open();
  }

  private promptRegister(): void {
    const serverUrl = this.store.settings.serverUrl;
    const username = this.store.settings.username;
    new RegisterModal(this.app, { serverUrl, username }, ({ username: reviewed, password, registrationToken }) => {
      void (async () => {
        // The binding snapshot (P2): the reviewed username is persisted
        // BEFORE any registration bytes are sent, and the handshake reads
        // its identities from settings — so the record is bound to exactly
        // what the user confirmed in the modal, never to stale settings.
        await this.store.setSettings({ username: reviewed });
        await this.performHandshake(() => this.authService().register(password, registrationToken));
      })();
    }).open();
  }

  /**
   * Handshake, key derivation, and capture under the remember-policy; one
   * notice either way.
   *
   * The token + keys persist as ONE write (review P1) — two half-saves let
   * a logout land between them and leave half the pair at rest. And the
   * epoch check serializes against logout: a sign-in that finishes after
   * the user logged out stores nothing and revokes its fresh token instead
   * (the session's survival in process memory was never this object's to
   * decide).
   */
  private async performHandshake(run: () => Promise<AuthSession>): Promise<void> {
    const epoch = this.authEpoch;
    try {
      const session = await run();
      const keys = await deriveKeys(session.exportKey);
      if (this.authEpoch !== epoch) {
        // Logged out while this sign-in was in flight. The minted token is
        // not ours to keep — revoke it at ITS OWN issuer, store nothing:
        // a settings flip mid-handshake must not redirect the revocation
        // to a server that cannot revoke it (review P1).
        try {
          await this.issuerApi(session.serverUrl).logout(session.token);
        } catch {
          // an already-dead token is a noop, not an error
        }
        new Notice('Sign-in cancelled — you logged out while it was running.', 5_000);
        this.setSyncStatus('logged out');
        return;
      }
      this.session = session;
      this.keys = keys;
      await this.store.storeCredentials(session.token, keys, session.serverUrl);
      this.setSyncStatus('idle');
      if (this.authEpoch !== epoch) {
        // Logged out mid-save: logout already revoked and cleared; discard
        // anything this write may have left at rest and disappear quietly.
        this.session = null;
        this.keys = null;
        await this.store.clearSession();
        return;
      }
      new Notice('Logged in.', 5_000);
    } catch (e) {
      // A failed relogin does not invalidate a session that was already
      // live (and may have been replaced by a concurrent successful login).
      // Actual 401 responses and explicit logout clear both live and at-rest
      // credentials; a wrong password or cold-start failure does not.
      this.noticeFailure(e);
    }
  }

  private async logout(): Promise<void> {
    // Invalidate every sign-in still in flight BEFORE reading the session:
    // one atomic view of "the user intends to be logged out".
    this.authEpoch++;
    const token = this.session?.token;
    const issuer = this.session?.serverUrl; // the revocation travels to the ISSUER — the token's own server (review P1)
    this.session = null;
    this.keys = null;
    await this.store.clearSession();
    this.setSyncStatus('logged out');
    if (token && issuer) {
      try {
        await this.issuerApi(issuer).logout(token);
      } catch {
        // an already-dead token is a noop, not an error
      }
    }
    new Notice('Logged out.', 5_000);
  }

  private async testConnection(): Promise<void> {
    const session = this.session;
    if (session === null) {
      new Notice('Not logged in — no session to test.', 5_000);
      return;
    }
    const issuer = session.serverUrl;
    if (normalizeServerUrl(this.store.settings.serverUrl) !== issuer) {
      // The probe stays home (review P1): the bound token is never sent to
      // a URL it did not come from — not to test it, not even to fail. The
      // notice says what to do instead.
      new Notice(
        `This session's credentials are bound to ${issuer} and are never sent to another server. Put the URL back to test this session, or log in again on the new server.`,
        10_000,
      );
      return;
    }
    try {
      const username = await this.issuerApi(issuer).whoami(session.token);
      const expected = this.store.settings.username;
      new Notice(
        username === expected
          ? `Connected as ${username}.`
          : `Connected as ${username} — but this plugin is configured as "${expected}". Login will fail until they match.`,
        10_000,
      );
    } catch (e) {
      this.noticeFailure(e);
    }
  }

  private noticeFailure(e: unknown): void {
    if (e instanceof AuthError) {
      new Notice(authErrorMessage(e.failure), 10_000);
      return;
    }
    new Notice(`Unexpected error: ${e instanceof Error ? e.message : String(e)}`, 10_000);
  }
}
