import { Menu, Notice, Plugin, TFile, requestUrl } from 'obsidian';
import type { App, PluginManifest, TAbstractFile, Vault } from 'obsidian';

import { AuthError, AuthSession, OpaqueAuth } from './auth';
import { deriveKeys, DerivedEncryptionKeys } from './crypto';
import { SyncEngine, SyncApi } from './engine';
import { ApiClient, Transport, TransportRequest, TransportResponse } from './http';
import { SelectionOps, SelectionRow } from './selection';
import { Persistence, PluginData, PluginState, Settings } from './state';
import { VaultStore } from './vault';
import { PasswordModal, RegisterModal, SelectiveSyncSettingTab, SettingsActions, authErrorMessage, syncReportMessage } from './ui';

// The plugin entry (plan §10): owns the host seam — `requestUrl` as the
// Transport, Obsidian's Vault as the VaultStore, loadData/saveData as the
// Persistence — and implements the settings-tab actions. M3 adds the sync
// engine wiring, the file-menu selection, and the manual run; the auto
// triggers (debounce, startup, ribbon, status bar) land with M5.

/** Obsidian's `requestUrl`: CORS-free, but the host's response shape. */
class RequestUrlTransport implements Transport {
  async request(req: TransportRequest): Promise<TransportResponse> {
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

/** The Obsidian Vault behind the engine's VaultStore seam (create/modify/trash keep the vault index coherent). */
class ObsidianVault implements VaultStore {
  constructor(private readonly vault: Vault) {}

  async read(path: string): Promise<string | null> {
    const file = this.vault.getAbstractFileByPath(path);
    return file instanceof TFile ? await this.vault.read(file) : null;
  }

  async write(path: string, contents: string): Promise<void> {
    const existing = this.vault.getAbstractFileByPath(path);
    if (existing instanceof TFile) {
      await this.vault.modify(existing, contents);
      return;
    }
    await this.vault.create(path, contents);
  }

  async remove(path: string): Promise<void> {
    const file = this.vault.getAbstractFileByPath(path);
    if (file instanceof TFile) {
      await this.vault.trash(file, false); // the vault's own trash, recoverable
    }
  }
}

export default class SelectiveSyncPlugin extends Plugin {
  private readonly transport: Transport;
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
    this.transport = transport ?? new RequestUrlTransport();
  }

  async onload(): Promise<void> {
    this.store = await PluginState.load(this.persistence);
    this.selections = new SelectionOps(this.store);
    this.engine = new SyncEngine(this.engineApi, new ObsidianVault(this.app.vault), this.store, this.deviceIdOf());
    this.addSettingTab(new SelectiveSyncSettingTab(this.app, this, this.actions()));
    this.registerEvent(
      this.app.workspace.on('file-menu', (menu: Menu, file: TAbstractFile) => {
        this.addSelectionMenuItem(menu, file.path);
      }),
    );
    const remembered = this.store.session;
    if (remembered) {
      // Key material is re-derived at the next login (M2 wire); the token alone
      // keeps the session alive across vault reopens, and cached keys ride along.
      this.session = { token: remembered.token, exportKey: '' };
      this.keys = this.store.keys ?? null;
    }
  }

  // --- the sync wiring (M3) ------------------------------------------------------

  private selections!: SelectionOps;
  private engine!: SyncEngine;

  /** The engine reads settings at call time; URL changes apply to the next run. */
  private readonly engineApi: SyncApi = {
    getManifest: (token) => this.currentApi().getManifest(token),
    putManifest: (token, base, envelope) => this.currentApi().putManifest(token, base, envelope),
    getFile: (token, id, rev) => this.currentApi().getFile(token, id, rev),
    putFile: (token, id, rev, raw) => this.currentApi().putFile(token, id, rev, raw),
    deleteFile: (token, id, rev) => this.currentApi().deleteFile(token, id, rev),
  };

  private currentApi(): ApiClient {
    const { serverUrl } = this.store.settings;
    return new ApiClient(this.transport, serverUrl);
  }

  private deviceIdOf(): string {
    return this.store.deviceId;
  }

  /** The §8 context-menu item: the path's tracking state decides the phrasing. */
  private addSelectionMenuItem(menu: Menu, path: string): void {
    const tracked = this.store.snapshot[path] !== undefined || this.store.pendingSelections[path] === true;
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

  /** A session-gated manual run (the ribbon/command of M5 call the same thing). */
  private async syncNow(): Promise<void> {
    if (this.session === null || this.keys === null) {
      new Notice('Not logged in — nothing to sync.', 5_000);
      return;
    }
    const report = await this.engine.run({ token: this.session.token, keys: this.keys });
    new Notice(syncReportMessage(report), 10_000);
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

  /** A fresh client over the current settings — URL changes apply immediately. */
  private authService(): OpaqueAuth {
    const { serverUrl, username } = this.store.settings;
    return new OpaqueAuth(new ApiClient(this.transport, serverUrl), {
      username,
      serverUrl,
    });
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
        // not ours to keep — revoke it, store nothing.
        try {
          await this.authService().logout(session.token);
        } catch {
          // an already-dead token is a noop, not an error
        }
        new Notice('Sign-in cancelled — you logged out while it was running.', 5_000);
        return;
      }
      this.session = session;
      this.keys = keys;
      await this.store.storeCredentials(session.token, keys);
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
      this.session = null;
      this.keys = null;
      this.noticeFailure(e);
    }
  }

  private async logout(): Promise<void> {
    // Invalidate every sign-in still in flight BEFORE reading the session:
    // one atomic view of "the user intends to be logged out".
    this.authEpoch++;
    const token = this.session?.token;
    this.session = null;
    this.keys = null;
    await this.store.clearSession();
    if (token) {
      try {
        await this.authService().logout(token);
      } catch {
        // an already-dead token is a noop, not an error
      }
    }
    new Notice('Logged out.', 5_000);
  }

  private async testConnection(): Promise<void> {
    const token = this.session?.token;
    if (!token) {
      new Notice('Not logged in — no session to test.', 5_000);
      return;
    }
    try {
      const username = await this.authService().whoami(token);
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
