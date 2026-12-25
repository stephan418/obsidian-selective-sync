import { type App, type Plugin } from 'obsidian';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// Runtime: the vitest alias maps 'obsidian' onto this exact module, so the
// classes under test and the classes asserted on are the same objects.
import { Notice, Setting } from './mock-obsidian';

import { Settings } from '../src/state';
import { PasswordModal, RegisterModal, RegisterSubmission, SelectiveSyncSettingTab, SettingsActions } from '../src/ui';

const fakeApp = {} as unknown as App;
const fakePlugin = {} as unknown as Plugin;

function makeActions(overrides: Partial<SettingsActions> = {}): SettingsActions {
  return {
    getSettings: (): Settings => ({
      serverUrl: 'https://sync.lan:8420',
      username: 'alice',
      autoSync: true,
      rememberKey: true,
    }),
    sessionState: () => 'logged-out',
    setSettings: vi.fn().mockResolvedValue(undefined),
    testConnection: vi.fn().mockResolvedValue(undefined),
    registerOnServer: vi.fn(),
    logIn: vi.fn(),
    logOut: vi.fn().mockResolvedValue(undefined),
    syncNow: vi.fn().mockResolvedValue(undefined),
    selectionRows: vi.fn().mockReturnValue([]),
    toggleSelection: vi.fn().mockResolvedValue(undefined),
    removePending: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

function row(name: string): Setting {
  const found = Setting.all.find((s) => s.name === name);
  if (!found) {
    throw new Error(`no Setting row named "${name}": built ${Setting.all.map((s) => s.name).join(', ')}`);
  }
  return found;
}

function onlyButton(label: string): Setting['buttons'][number] {
  const button = Setting.all.flatMap((s) => s.buttons).find((b) => b.buttonText === label);
  if (!button) throw new Error(`no button labeled "${label}"`);
  return button;
}

function renders(tab: SelectiveSyncSettingTab): number {
  return (tab.containerEl as unknown as { emptied: number }).emptied;
}

beforeEach(() => {
  Setting.reset();
  Notice.reset();
});

describe('SelectiveSyncSettingTab', () => {
  it('renders the auth surface: server, username, session, registration', () => {
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, makeActions());
    tab.display();

    expect(row('Server').texts[0].getValue()).toBe('https://sync.lan:8420');
    expect(row('Username').texts[0].getValue()).toBe('alice');
    expect(row('Session').desc).toBe('Not logged in');
    expect(row('Session').buttons.map((b) => b.buttonText)).toEqual(['Test connection', 'Log in', 'Log out']);
    expect(row('Registration').buttons[0].buttonText).toBe('Register on server');
  });

  it('reflects the logged-in state', () => {
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, makeActions({ sessionState: () => 'logged-in' }));
    tab.display();
    expect(row('Session').desc).toBe('Logged in');
  });

  it('the remember-key policy has its surface — a toggle that says what it puts at rest (§13.44)', () => {
    // The setting existed with NO row before this round (and the build
    // defaulted it ON): the review's claim — decryption keys and the
    // bearer token rest in data.json by DEFAULT, with nothing to see or
    // flip. The toggle is the deliberate opt-in now.
    const actions = makeActions();
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();

    const remember = row('Remember key on this device');
    expect(remember.toggles[0].getValue()).toBe(true); // reflects the settings
    expect(remember.desc).toContain('data.json'); // and says what lands there
    expect(remember.desc).toContain('secret');

    remember.toggles[0].fire(false);
    expect(actions.setSettings).toHaveBeenCalledWith({ rememberKey: false });
    remember.toggles[0].fire(true);
    expect(actions.setSettings).toHaveBeenCalledWith({ rememberKey: true });
  });

  it('typing the URL or username persists a trimmed patch', () => {
    const actions = makeActions();
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();

    row('Server').texts[0].fire('  https://other.lan:8420  ');
    expect(actions.setSettings).toHaveBeenCalledWith({ serverUrl: 'https://other.lan:8420' });
    expect(Notice.messages).toHaveLength(0);

    row('Username').texts[0].fire(' bob ');
    expect(actions.setSettings).toHaveBeenCalledWith({ username: 'bob' });
  });

  it('warns once per invalid-URL stretch while typing', () => {
    const actions = makeActions();
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();

    row('Server').texts[0].fire('http://lan-sync:8420');
    expect(Notice.messages).toHaveLength(1);
    expect(Notice.messages[0]).toContain('Plain HTTP');

    row('Server').texts[0].fire('http://lan-sync:8420/d');
    expect(Notice.messages).toHaveLength(1); // same invalid stretch — no repeat spam

    row('Server').texts[0].fire('https://lan-sync:8420');
    expect(Notice.messages).toHaveLength(1); // valid resets the stretch

    row('Server').texts[0].fire('http://lan-sync:8420');
    expect(Notice.messages).toHaveLength(2); // warned again
  });

  it('shows a stored insecure URL as the Server description', () => {
    const actions = makeActions({
      getSettings: (): Settings => ({
        serverUrl: 'http://sync.lan:8420',
        username: 'alice',
        autoSync: true,
        rememberKey: true,
      }),
    });
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();
    expect(row('Server').desc).toContain('Plain HTTP');
  });

  it('dispatches the button actions and re-renders after the async ones', async () => {
    const actions = makeActions();
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();
    const before = renders(tab);

    row('Session').buttons[0].fire(); // Test connection (async)
    await vi.waitFor(() => expect(renders(tab)).toBeGreaterThan(before));
    expect(actions.testConnection).toHaveBeenCalledTimes(1);

    row('Session').buttons[1].fire(); // Log in (opens the modal)
    expect(actions.logIn).toHaveBeenCalledTimes(1);

    row('Session').buttons[2].fire(); // Log out (async)
    await vi.waitFor(() => expect(renders(tab)).toBeGreaterThan(before + 1));
    expect(actions.logOut).toHaveBeenCalledTimes(1);

    row('Registration').buttons[0].fire(); // Register on server
    expect(actions.registerOnServer).toHaveBeenCalledTimes(1);
  });
});

describe('SelectiveSyncSettingTab — the sync section (M3)', () => {
  it('renders the Sync now button and calls the action', () => {
    const actions = makeActions();
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();

    expect(row('Sync').buttons[0].buttonText).toBe('Sync now');
    row('Sync').buttons[0].fire();
    expect(actions.syncNow).toHaveBeenCalledTimes(1);
    return vi.waitFor(() => expect(renders(tab)).toBeGreaterThan(0));
  });

  it('renders one row per selection with toggles — and honors the pending states', async () => {
    const actions = makeActions({
      selectionRows: () => [
        { path: 'notes/tracked.md', tracked: true, pending: null },
        { path: 'notes/selecting.md', tracked: false, pending: true },
        { path: 'notes/stopping.md', tracked: true, pending: false },
      ],
    });
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();

    expect(row('notes/tracked.md').desc).toBe('Syncing');
    expect(row('notes/selecting.md').desc).toBe('Selecting on the next run');
    expect(row('notes/stopping.md').desc).toBe('Deselecting on the next run');

    // tracked + no deselect pending → the toggle offers "Stop syncing"
    expect(row('notes/tracked.md').buttons[0].buttonText).toBe('Stop syncing');
    row('notes/tracked.md').buttons[0].fire();
    await vi.waitFor(() => expect(actions.toggleSelection).toHaveBeenCalledWith('notes/tracked.md', false));

    // a queued select that the user regrets has a Remove pending button
    expect(row('notes/selecting.md').buttons[1].buttonText).toBe('Remove pending');
    row('notes/selecting.md').buttons[1].fire();
    await vi.waitFor(() => expect(actions.removePending).toHaveBeenCalledWith('notes/selecting.md'));
  });

  it('an untracked row offers Sync; a stopping row offers Sync again', async () => {
    const actions = makeActions({
      selectionRows: () => [
        { path: 'a.md', tracked: false, pending: null },
        { path: 'b.md', tracked: true, pending: false },
      ],
    });
    const tab = new SelectiveSyncSettingTab(fakeApp, fakePlugin, actions);
    tab.display();

    for (const name of ['a.md', 'b.md']) {
      expect(row(name).buttons[0].buttonText).toBe('Sync this file');
      row(name).buttons[0].fire();
    }
    await vi.waitFor(() => {
      expect(actions.toggleSelection).toHaveBeenNthCalledWith(1, 'a.md', true);
      expect(actions.toggleSelection).toHaveBeenNthCalledWith(2, 'b.md', true);
    });
  });
});

describe('PasswordModal', () => {
  it('hands the password to the callback and forgets it on close', () => {
    const onSubmit = vi.fn();
    const modal = new PasswordModal(fakeApp, onSubmit);
    modal.open();

    row('Password').texts[0].fire('hunter2');
    onlyButton('Log in').fire();
    expect(onSubmit).toHaveBeenCalledWith('hunter2');

    expect((modal as unknown as { password: string }).password).toBe('');
  });
});

describe('RegisterModal (P2: the reviewed identity is the binding snapshot)', () => {
  const INITIAL = { serverUrl: 'https://sync.lan:8420', username: 'alice' };

  function openRegisterModal(onSubmit: (submission: RegisterSubmission) => void): RegisterModal {
    const modal = new RegisterModal(fakeApp, INITIAL, onSubmit);
    modal.open();
    return modal;
  }

  it('pre-fills the username and shows the server URL for review', () => {
    const modal = openRegisterModal(vi.fn());

    expect(row('Server').desc).toContain('SYNC_SERVER_ID');
    expect(row('Username').texts[0].getValue()).toBe('alice');
    expect(row('Confirm username').texts[0].getValue()).toBe('alice');
    expect((modal as unknown as { usernameConfirm: string }).usernameConfirm).toBe('alice');
  });

  it('masks both password fields and the enrollment token', () => {
    openRegisterModal(vi.fn());

    for (const name of ['Password', 'Confirm password', 'Enrollment token']) {
      expect(row(name).texts[0].inputEl.type).toBe('password');
    }
    expect(row('Username').texts[0].inputEl.type).toBe('text');
  });

  it('submits the confirmed identity + password + enrollment token', () => {
    const onSubmit = vi.fn();
    openRegisterModal(onSubmit);

    // Username rows pre-filled and reviewed as-is
    row('Password').texts[0].fire('correct horse battery staple');
    row('Confirm password').texts[0].fire('correct horse battery staple');
    row('Enrollment token').texts[0].fire('bootstrap-secret');
    onlyButton('Register on server').fire();

    expect(onSubmit).toHaveBeenCalledWith({
      username: 'alice',
      password: 'correct horse battery staple',
      registrationToken: 'bootstrap-secret',
    });
  });

  it('refuses a typo in the username confirmation — the record binds exactly this', () => {
    const onSubmit = vi.fn();
    openRegisterModal(onSubmit);

    row('Confirm username').texts[0].fire('alioe'); // one transposition
    row('Password').texts[0].fire('correct horse battery staple');
    row('Confirm password').texts[0].fire('correct horse battery staple');
    row('Enrollment token').texts[0].fire('bootstrap-secret');
    onlyButton('Register on server').fire();

    expect(onSubmit).not.toHaveBeenCalled();
    expect(Notice.messages.join(' ')).toContain('usernames do not match');
  });

  it('refuses mismatched passwords with a notice and no callback', () => {
    const onSubmit = vi.fn();
    openRegisterModal(onSubmit);

    row('Password').texts[0].fire('one');
    row('Confirm password').texts[0].fire('two');
    row('Enrollment token').texts[0].fire('bootstrap-secret');
    onlyButton('Register on server').fire();

    expect(onSubmit).not.toHaveBeenCalled();
    expect(Notice.messages.join(' ')).toContain('do not match');
  });

  it('refuses an incomplete form with a notice', () => {
    const onSubmit = vi.fn();
    openRegisterModal(onSubmit);

    row('Password').texts[0].fire('one');
    row('Confirm password').texts[0].fire('one');
    onlyButton('Register on server').fire(); // token empty

    expect(onSubmit).not.toHaveBeenCalled();
    expect(Notice.messages.join(' ')).toContain('required');
  });

  it('forgets every field on close', () => {
    const modal = openRegisterModal(vi.fn());
    row('Username').texts[0].fire('alice');
    row('Password').texts[0].fire('pw');
    modal.close();

    const cleared = modal as unknown as {
      username: string;
      usernameConfirm: string;
      password: string;
      confirm: string;
      registrationToken: string;
    };
    expect(cleared.username).toBe('');
    expect(cleared.usernameConfirm).toBe('');
    expect(cleared.password).toBe('');
    expect(cleared.confirm).toBe('');
    expect(cleared.registrationToken).toBe('');
  });
});
