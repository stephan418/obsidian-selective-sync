import type { App, Plugin } from 'obsidian';
import { Modal, Notice, PluginSettingTab, Setting } from 'obsidian';

import type { AuthFailure } from './auth';
import type { RunReport } from './engine';
import { serverUrlProblem } from './http';
import type { SelectionRow } from './selection';
import type { Settings } from './state';

// The host-bound surface (plan §10's ui.ts): the password and registration
// modals, the settings-tab shell with the auth actions, and failure→
// message phrasing. M3 adds the sync section (run + selection list); the
// ribbon/status-bar/debounce work lands with the triggers milestone.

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
  /** A session-gated manual run; the engine's report is surfaced as one notice. */
  syncNow(): Promise<void>;
  /** The selection list (plan §8): tracked paths with pending intents folded in. */
  selectionRows(): SelectionRow[];
  /** Queue a select or deselect (context menu uses the same operation). */
  toggleSelection(path: string, sync: boolean): Promise<void>;
  /** Cancel a pending intent before the next run commits it. */
  removePending(path: string): Promise<void>;
}

/** One notice at a time, replace-don't-stack (plan §9). */
function inform(message: string): void {
  new Notice(message, 10_000);
}

/** The manual run's summary — the same phrasing M5's status bar will reuse. */
export function syncReportMessage(report: RunReport): string {
  if (report.loginRequired) return 'Sync stopped: session expired or revoked — log in again.';
  const parts: string[] = [];
  switch (report.outcome) {
    case 'committed':
      parts.push(`Synced — manifest version ${report.version}.`);
      break;
    case 'clean':
      parts.push(`In sync (version ${report.version}).`);
      break;
    case 'suspicion':
      return `Sync stopped: the served manifest version ${report.version} is below this device's high-water mark — the server may have replayed an old state. Nothing was changed.`;
    case 'aborted-restarts':
      return 'Sync aborted: referenced revisions kept vanishing mid-run (re-pulled and retried, still racing). Try again shortly.';
    case 'aborted-stale':
      return 'Sync aborted: another device kept winning the commit race — this device retried the merge five times. Try again shortly.';
    case 'cancelled':
      return 'Sync cancelled — the plugin was disabled mid-run. Nothing further was changed; the next run picks up where it stopped.';
    case 'failed':
      return 'Sync failed.';
  }
  const counts: string[] = [];
  if (report.uploaded > 0) counts.push(`${report.uploaded} uploaded`);
  if (report.pulled > 0) counts.push(`${report.pulled} pulled`);
  if (report.tombstoned > 0) counts.push(`${report.tombstoned} deleted`);
  if (report.deselected > 0) counts.push(`${report.deselected} deselected`);
  if (report.removed > 0) counts.push(`${report.removed} removed`);
  if (report.reclaimed > 0) counts.push(`${report.reclaimed} reclaimed`);
  if (counts.length > 0) parts.push(counts.join(', ') + '.');
  if (report.conflicts.length > 0) {
    parts.push(`${report.conflicts.length} conflict${report.conflicts.length === 1 ? '' : 's'} kept as copies: ${report.conflicts.join(', ')}.`);
  }
  for (const error of report.errors) {
    parts.push(`Skipped: ${error}`);
  }
  return parts.join(' ');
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
        text.inputEl.type = 'password';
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
      .setName('Sync automatically')
      .setDesc('Watch synced files and run a short moment after the vault goes quiet. Off means only “Sync now”.')
      .addToggle((toggle) =>
        toggle.setValue(settings.autoSync).onChange((value) => {
          void this.actions.setSettings({ autoSync: value });
        }),
      );

    // §13.44: the remember policy finally has a SURFACE — the setting
    // existed (and the pre-round-14 build defaulted it on) with no way
    // to see or change it. Off is the default: the toggle is the
    // deliberate opt-in that puts decryption keys at rest.
    new Setting(containerEl)
      .setName('Remember key on this device')
      .setDesc(
        'Store the decryption keys and session token in this device’s data.json. Off (default) means a password prompt on every vault reopen. On means data.json — and any vault backup containing it — is a secret: guard it like a password manager export.',
      )
      .addToggle((toggle) =>
        toggle.setValue(settings.rememberKey).onChange((value) => {
          void this.actions.setSettings({ rememberKey: value });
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

    new Setting(containerEl)
      .setName('Sync')
      .setDesc('Run the sync cycle now: pull, merge, upload, commit. Selection changes ride the next run.')
      .addButton((btn) => btn.setButtonText('Sync now').setCta().onClick(() => void this.act(this.actions.syncNow)));

    const rows = this.actions.selectionRows();
    if (rows.length > 0) {
      new Setting(containerEl).setName('Synced files').setDesc('Deselect severs the relationship — every device keeps its local copy.');
      for (const row of rows) {
        const status =
          row.pending === true
            ? 'Selecting on the next run'
            : row.pending === false
              ? 'Deselecting on the next run'
              : row.tracked
                ? 'Syncing'
                : 'Untracked';
        const stop = (row.tracked && row.pending !== false) || row.pending === true;
        const setting = new Setting(containerEl)
          .setName(row.path)
          .setDesc(status)
          .addButton((btn) =>
            btn.setButtonText(stop ? 'Stop syncing' : 'Sync this file').onClick(() =>
              void this.act(() => this.actions.toggleSelection(row.path, !stop)),
            ),
          );
        if (row.pending !== null) {
          setting.addButton((btn) =>
            btn.setButtonText('Remove pending').onClick(() => void this.act(() => this.actions.removePending(row.path))),
          );
        }
      }
    }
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
