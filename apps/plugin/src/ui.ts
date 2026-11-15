import type { App, Plugin } from 'obsidian';
import { Modal, Notice, PluginSettingTab, Setting } from 'obsidian';

import type { AuthFailure } from './auth';
import { serverUrlProblem } from './http';
import type { Settings } from './state';

// The host-bound surface (plan §10's ui.ts), M1 subset: the password and
// registration modals, the settings-tab shell with the auth actions, and
// failure→message phrasing. The ribbon/status-bar/debounce work lands with
// the triggers milestone; polishing the tab itself is explicitly M5's.

export interface SettingsActions {
  getSettings(): Settings;
  sessionState(): 'logged-in' | 'logged-out';
  setSettings(patch: Partial<Settings>): Promise<void>;
  testConnection(): Promise<void>;
  /** Opens the registration modal (password + enrollment token). */
  registerOnServer(): void;
  /** Opens the login modal (password only). */
  logIn(): void;
  /**
   * Revoke the session (async: hits the server before the local wipe
   * completes, unlike the modal-open actions).
   */
  logOut(): Promise<void>;
}

/** One notice at a time, replace-don't-stack (plan §9). */
function inform(message: string): void {
  new Notice(message, 10_000);
}

export function authErrorMessage(failure: AuthFailure): string {
  switch (failure.kind) {
    case 'wrong-credentials':
      return 'Login failed: wrong password — or the username / server URL does not match the registration.';
    case 'not-registered':
      return 'The server has no registration yet — use "Register on server" from the device holding the full vault.';
    case 'already-registered':
      return 'The server is already registered. To re-register, the credential must be deleted on the backend by hand.';
    case 'bad-registration-token':
      return 'The server rejected the enrollment token (SYNC_REGISTRATION_TOKEN).';
    case 'throttled':
      return `Too many attempts — try again in ${failure.retryAfter} s.`;
    case 'unauthorized':
      return 'Session expired or revoked — log in again.';
    case 'network':
      return `Could not reach the server: ${failure.message}`;
    case 'insecure-url':
      return failure.message;
    case 'redirected':
      return `The server tried to redirect an authenticated request — refused. ${failure.message}`;
    case 'identity-mismatch':
      return `Registration was committed with the identity "${failure.bound.username}" @ ${failure.bound.serverUrl}, but the login handshake rejected it — these values do not match the server's SYNC_USERNAME / SYNC_SERVER_ID. Important: correcting the settings alone will NOT recover this — the credential record is permanently bound to the values above. To recover: stop the server, delete credential.bin (and sessions.json) from its data directory, start it again, and register once more.`;
    case 'unexpected':
      return `Unexpected server response (${failure.status} ${failure.code}).`;
  }
}

/** Modal: asks for the password, hands it to the callback, forgets it. */
export class PasswordModal extends Modal {
  private password = '';

  constructor(
    app: App,
    private readonly onSubmit: (password: string) => void,
  ) {
    super(app);
  }

  onOpen(): void {
    new Setting(this.contentEl)
      .setName('Password')
      .addText((text) => {
        text.inputEl.type = 'password';
        text.onChange((value) => {
          this.password = value;
        });
      });
    new Setting(this.contentEl)
      .addButton((btn) =>
        btn
          .setButtonText('Log in')
          .setCta()
          .onClick(() => {
            const password = this.password;
            this.close();
            this.onSubmit(password);
          }),
      );
  }

  onClose(): void {
    this.password = '';
  }
}

/** What the reviewed registration form hands to the caller: the binding snapshot. */
export interface RegisterSubmission {
  username: string;
  password: string;
  registrationToken: string;
}

/**
 * Modal: first-device registration. The identity about to be burned into
 * the one credential seat is the star of the form (P2): the username is
 * shown and confirmed by double entry, the server URL is displayed
 * read-only for review, and what the user confirms here is exactly what
 * the handshake will bind — settings are updated from this same snapshot
 * before any registration bytes are sent.
 */
export class RegisterModal extends Modal {
  private username = '';
  private usernameConfirm = '';
  private password = '';
  private confirm = '';
  private registrationToken = '';

  constructor(
    app: App,
    initial: { serverUrl: string; username: string },
    private readonly onSubmit: (submission: RegisterSubmission) => void,
  ) {
    super(app);
    this.username = initial.username;
    this.usernameConfirm = initial.username;
  }

  onOpen(): void {
    new Setting(this.contentEl)
      .setName('Server')
      .setDesc('The credential binds to this exact URL (SYNC_SERVER_ID). Fix it in settings first if it is wrong.');
    new Setting(this.contentEl)
      .setName('Username')
      .setDesc('Must equal SYNC_USERNAME exactly — the record is permanently bound to what is confirmed here.')
      .addText((text) => {
        text.setValue(this.username);
        text.onChange((value) => {
          this.username = value;
        });
      });
    new Setting(this.contentEl).setName('Confirm username').addText((text) => {
      text.setValue(this.usernameConfirm);
      text.onChange((value) => {
        this.usernameConfirm = value;
      });
    });
    new Setting(this.contentEl)
      .setName('Password')
      .setDesc('One secret for every device; never leaves this one in plaintext.')
      .addText((text) => {
        text.inputEl.type = 'password';
        text.onChange((value) => {
          this.password = value;
        });
      });
    new Setting(this.contentEl).setName('Confirm password').addText((text) => {
      text.inputEl.type = 'password';
      text.onChange((value) => {
        this.confirm = value;
      });
    });
    new Setting(this.contentEl)
      .setName('Enrollment token')
      .setDesc('The server operator configured SYNC_REGISTRATION_TOKEN.')
      .addText((text) => {
        text.onChange((value) => {
          this.registrationToken = value;
        });
      });
    new Setting(this.contentEl)
      .addButton((btn) =>
        btn
          .setButtonText('Register on server')
          .setCta()
          .onClick(() => this.submit()),
      );
  }

  private submit(): void {
    if (!this.username || !this.usernameConfirm || !this.password || !this.confirm || !this.registrationToken) {
      inform('Username, password, and enrollment token are all required.');
      return;
    }
    if (this.username !== this.usernameConfirm) {
      inform('The usernames do not match — the credential binds exactly what is confirmed here.');
      return;
    }
    if (this.password !== this.confirm) {
      inform('The passwords do not match.');
      return;
    }
    const submission: RegisterSubmission = {
      username: this.username,
      password: this.password,
      registrationToken: this.registrationToken,
    };
    this.close();
    this.onSubmit(submission);
  }

  onClose(): void {
    this.username = '';
    this.usernameConfirm = '';
    this.password = '';
    this.confirm = '';
    this.registrationToken = '';
  }
}

export class SelectiveSyncSettingTab extends PluginSettingTab {
  /** Notices on invalid URLs fire once per invalid stretch, not per keystroke. */
  private urlWarned = false;

  constructor(
    app: App,
    plugin: Plugin,
    private readonly actions: SettingsActions,
  ) {
    super(app, plugin);
  }

  display(): void {
    const { containerEl } = this;
    containerEl.empty();
    const settings = this.actions.getSettings();
    const storedProblem = serverUrlProblem(settings.serverUrl);

    new Setting(containerEl)
      .setName('Server')
      .setDesc(
        storedProblem ??
          'Where the sync server runs. Must equal SYNC_SERVER_ID exactly as configured there. HTTPS required outside localhost.',
      )
      .addText((text) =>
        text.setValue(settings.serverUrl).onChange((value) => {
          const url = value.trim();
          void this.actions.setSettings({ serverUrl: url });
          const problem = serverUrlProblem(url);
          if (problem === null) {
            this.urlWarned = false;
            return;
          }
          if (!this.urlWarned) {
            this.urlWarned = true;
            inform(problem);
          }
        }),
      );

    new Setting(containerEl)
      .setName('Username')
      .setDesc('Must equal SYNC_USERNAME exactly as configured on the server.')
      .addText((text) =>
        text.setValue(settings.username).onChange((value) => {
          void this.actions.setSettings({ username: value.trim() });
        }),
      );

    new Setting(containerEl)
      .setName('Session')
      .setDesc(this.actions.sessionState() === 'logged-in' ? 'Logged in' : 'Not logged in')
      .addButton((btn) => btn.setButtonText('Test connection').onClick(() => void this.act(this.actions.testConnection)))
      .addButton((btn) => btn.setButtonText('Log in').onClick(() => this.actions.logIn()))
      .addButton((btn) => btn.setButtonText('Log out').onClick(() => void this.act(() => this.actions.logOut())));

    new Setting(containerEl)
      .setName('Registration')
      .setDesc('First device only, while the server holds no credential record.')
      .addButton((btn) => btn.setButtonText('Register on server').onClick(() => this.actions.registerOnServer()));
  }

  /** Await an async action, then re-render — actions own their notices. */
  private async act(fn: () => Promise<void>): Promise<void> {
    try {
      await fn();
    } catch {
      // actions surface their own failures
    } finally {
      this.display();
    }
  }
}
