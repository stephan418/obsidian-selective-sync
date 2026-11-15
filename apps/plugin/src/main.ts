import { Notice, Plugin, requestUrl } from 'obsidian';

import { AuthError, AuthSession, OpaqueAuth } from './auth';
import { ApiClient, Transport, TransportRequest, TransportResponse } from './http';
import { Persistence, PluginData, PluginState, Settings } from './state';
import { PasswordModal, RegisterModal, SelectiveSyncSettingTab, SettingsActions, authErrorMessage } from './ui';

// The plugin entry (plan §10): owns the host seam — `requestUrl` as the
// Transport, loadData/saveData as the Persistence — and implements the
// settings-tab actions. M1: auth lifecycle only. The sync engine, triggers,
// ribbon, and status bar arrive with the engine and UX milestones.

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

export default class SelectiveSyncPlugin extends Plugin {
  private readonly transport: Transport = new RequestUrlTransport();
  private store!: PluginState;

  /** The live session, process memory (the export key never persists). */
  private session: AuthSession | null = null;

  async onload(): Promise<void> {
    this.store = await PluginState.load(this.persistence);
    this.addSettingTab(new SelectiveSyncSettingTab(this.app, this, this.actions()));
    const remembered = this.store.session;
    if (remembered) {
      // Key material is re-derived at the next login (M2); the token alone
      // keeps the session alive across vault reopens.
      this.session = { token: remembered.token, exportKey: '' };
    }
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

  /** Handshake, session capture under the remember-policy, one notice either way. */
  private async performHandshake(run: () => Promise<AuthSession>): Promise<void> {
    try {
      this.session = await run();
      await this.store.storeSession(this.session.token);
      new Notice(this.session.exportKey ? 'Logged in.' : 'Session restored.', 5_000);
    } catch (e) {
      this.session = null;
      this.noticeFailure(e);
    }
  }

  private async logout(): Promise<void> {
    const token = this.session?.token;
    this.session = null;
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
