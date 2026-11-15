// A DOM-free stand-in for the `obsidian` module (wired by vitest.config.ts's
// alias). It records what the UI built so tests can assert on it and fire
// recorded callbacks — no DOM, no host runtime. Anything a test needs from a
// component becomes an inspectable field here.

export class Notice {
  static messages: string[] = [];

  static reset(): void {
    Notice.messages.length = 0;
  }

  constructor(public readonly message: string) {
    Notice.messages.push(message);
  }
}

interface Container {
  empty(): void;
}

function mkContainer(): Container & { emptied: number } {
  return {
    emptied: 0,
    empty(): void {
      this.emptied += 1;
    },
  };
}

export class TextComponent {
  readonly inputEl: { type: string } = { type: 'text' };
  private listener: ((value: string) => void) | null = null;

  constructor(readonly containerEl: unknown) {}

  private value = '';

  setValue(value: string): this {
    this.value = value;
    return this;
  }

  getValue(): string {
    return this.value;
  }

  onChange(cb: (value: string) => void): this {
    this.listener = cb;
    return this;
  }

  /** Test helper: type into the field. */
  fire(value: string): void {
    this.setValue(value);
    this.listener?.(value);
  }
}

/** A recorded toggle (M5's auto-sync row). `fire` is the host's flip. */
export class ToggleComponent {
  private listener: ((value: boolean) => void) | null = null;
  private value = false;

  setValue(value: boolean): this {
    this.value = value;
    return this;
  }

  getValue(): boolean {
    return this.value;
  }

  onChange(cb: (value: boolean) => void): this {
    this.listener = cb;
    return this;
  }

  fire(value: boolean): void {
    this.setValue(value);
    this.listener?.(value);
  }
}

export class ButtonComponent {  private listener: (() => void) | null = null;
  buttonText = '';
  isCta = false;

  constructor(readonly containerEl: unknown) {}

  setButtonText(text: string): this {
    this.buttonText = text;
    return this;
  }

  setCta(): this {
    this.isCta = true;
    return this;
  }

  onClick(cb: () => void): this {
    this.listener = cb;
    return this;
  }

  /** Test helper: click the button. */
  fire(): void {
    this.listener?.();
  }
}

export class Setting {
  static all: Setting[] = [];

  static reset(): void {
    Setting.all.length = 0;
  }

  name = '';
  desc = '';
  texts: TextComponent[] = [];
  buttons: ButtonComponent[] = [];
  toggles: ToggleComponent[] = [];

  constructor(readonly containerEl: unknown) {
    Setting.all.push(this);
  }

  setName(name: string): this {
    this.name = name;
    return this;
  }

  setDesc(desc: string): this {
    this.desc = desc;
    return this;
  }

  addText(cb: (text: TextComponent) => void): this {
    const text = new TextComponent(this.containerEl);
    this.texts.push(text);
    cb(text);
    return this;
  }

  addButton(cb: (button: ButtonComponent) => void): this {
    const button = new ButtonComponent(this.containerEl);
    this.buttons.push(button);
    cb(button);
    return this;
  }

  addToggle(cb: (toggle: ToggleComponent) => void): this {
    const toggle = new ToggleComponent();
    this.toggles.push(toggle);
    cb(toggle);
    return this;
  }

  /** Test helper: the one button with the given label, if any. */
  button(label: string): ButtonComponent | undefined {
    return this.buttons.find((b) => b.buttonText === label);
  }
}

export class Modal {
  contentEl = mkContainer();

  constructor(readonly app: unknown) {}

  open(): void {
    this.onOpen();
  }

  close(): void {
    this.onClose();
  }

  // Subclasses override these; the recorders below call them like the host does.
  onOpen(): void {}

  onClose(): void {}
}

export class PluginSettingTab {
  containerEl = mkContainer();

  displayCount = 0;

  constructor(readonly app: unknown, readonly plugin: unknown) {}

  // The host calls display(); subclasses override it.
  display(): void {
    this.displayCount += 1;
  }
}

/**
 * The Plugin base the entrypoint extends: an in-memory data.json stand-in
 * behind loadData/saveData (structuredClone, like MemoryPersistence) and a
 * noop addSettingTab. Subclasses override onload/onunload; tests can await
 * `plugin.onload()` like the host does.
 */
export class Plugin {
  readonly app: unknown;
  readonly manifest: Record<string, unknown>;
  /** Event refs handed to registerEvent — inspectable for the wiring tests. */
  readonly events: unknown[] = [];

  private saved: unknown | null = null;

  constructor(app: unknown, manifest: Record<string, unknown> | null) {
    this.app = app;
    this.manifest = manifest ?? {};
  }

  async loadData(): Promise<unknown | null> {
    return this.saved === null ? null : structuredClone(this.saved);
  }

  async saveData(data: unknown): Promise<void> {
    this.saved = structuredClone(data);
  }

  addSettingTab(): void {}

  registerEvent(ref: unknown): void {
    this.events.push(ref);
  }

  async onload(): Promise<void> {}

  onunload(): void {}

  // --- the M5 surfaces: recorded ribbon/command/status bar ------------------------

  /** Recorded ribbon clicks — `.fire()` is the host's click. */
  addRibbonIcon(icon: string, title: string, cb: () => void): { icon: string; title: string; fire: () => void } {
    this.ribbons.push({ icon, title, fire: cb });
    return { icon, title, fire: cb };
  }

  /** Recorded palette commands — `.callback()` is the host's invocation. */
  addCommand(command: { id: string; name: string; callback: () => void }): {
    id: string;
    name: string;
    callback: () => void;
  } {
    this.commands.push({ id: command.id, name: command.name, callback: command.callback });
    return { id: command.id, name: command.name, callback: command.callback };
  }

  /** The status bar slot: text is recorded for assertions. */
  addStatusBarItem(): { setText: (text: string) => void; text: string } {
    const item = { text: '', setText(text: string): void {
      item.text = text;
    } };
    this.statusBar = item;
    return item;
  }

  readonly ribbons: Array<{ icon: string; title: string; fire: () => void }> = [];
  readonly commands: Array<{ id: string; name: string; callback: () => void }> = [];
  statusBar: { setText: (text: string) => void; text: string } | null = null;
}

// --- the file-menu surface (M3's selection wiring) --------------------------------

/** A recorded menu item — .fire() is the host's click. */
export class MenuItem {
  title = '';
  click: (() => void) | null = null;

  setTitle(title: string): this {
    this.title = title;
    return this;
  }

  setIcon(): this {
    return this;
  }

  onClick(cb: () => void): this {
    this.click = cb;
    return this;
  }

  fire(): void {
    this.click?.();
  }
}

export class Menu {
  readonly items: MenuItem[] = [];

  addItem(build: (item: MenuItem) => unknown): this {
    const item = new MenuItem();
    build(item);
    this.items.push(item);
    return this;
  }
}

/** The workspace seam: tests fire the recorded `file-menu` listener. */
export class Workspace {
  readonly listeners: Record<string, Array<(menu: Menu, file: { path: string }) => void>> = {};

  on(name: string, cb: (menu: Menu, file: { path: string }) => void): unknown {
    (this.listeners[name] ??= []).push(cb);
    return { name, cb };
  }

  /** Test helper: present a file to every recorded file-menu listener. */
  fireFileMenu(path: string): Menu {
    const menu = new Menu();
    for (const cb of this.listeners['file-menu'] ?? []) {
      cb(menu, { path });
    }
    return menu;
  }
}

/**
 * The vault event seam (M5's watcher): records `EventRef` subscriptions on
 * create/modify/delete/rename. `fire*` is the host's event. The adapter
 * surface the engine touches (`getAbstractFileByPath`) answers "no such
 * file" unless a test plants one.
 */
export class MockVault {
  readonly listeners: Record<string, Array<(file: { path: string }, oldPath?: string) => void>> = {};
  readonly planted = new Map<string, TFile>();
  /**
   * §13.43's filesystem honesty: a real host's `vault.create()` ENOENTs
   * when a parent folder does not exist, and `createFolder` makes the
   * chain. The mock models both, so the adapter's folder-walk is
   * provable off-host; content lives in these maps (seeded files with
   * no entry read as '', exactly like the host's newly-created empty
   * files).
   */
  readonly folders = new Set<string>();
  readonly contents = new Map<string, string>();
  readonly binaries = new Map<string, Uint8Array>();
  readonly createdFolders: string[] = [];

  on(name: string, cb: (file: { path: string }, oldPath?: string) => void): unknown {
    (this.listeners[name] ??= []).push(cb);
    return { name, cb };
  }

  getAbstractFileByPath(path: string): TFile | null {
    return this.planted.get(path) ?? null;
  }

  fireCreate(path: string): void {
    for (const cb of this.listeners['create'] ?? []) cb({ path });
  }

  fireModify(path: string): void {
    for (const cb of this.listeners['modify'] ?? []) cb({ path });
  }

  fireDelete(path: string): void {
    for (const cb of this.listeners['delete'] ?? []) cb({ path });
  }

  fireRename(oldPath: string, newPath: string): void {
    for (const cb of this.listeners['rename'] ?? []) cb({ path: newPath }, oldPath);
  }

  async createFolder(path: string): Promise<void> {
    if (this.folders.has(path) || this.planted.has(path)) {
      throw new Error(`Folder already exists: ${path}`);
    }
    this.folders.add(path);
    this.createdFolders.push(path);
  }

  async create(path: string, contents: string): Promise<TFile> {
    if (this.planted.has(path)) {
      throw new Error(`File already exists: ${path}`);
    }
    const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
    if (dir !== '' && !this.folders.has(dir)) {
      throw new Error(`ENOENT: no such directory: ${dir}`); // the host's create() without parents
    }
    const file = new TFile(path);
    this.planted.set(path, file);
    await this.modify(file, contents);
    return file;
  }

  async modify(file: TFile, contents: string): Promise<void> {
    if (!this.planted.has(file.path)) {
      throw new Error(`File does not exist: ${file.path}`);
    }
    this.contents.set(file.path, contents);
    this.binaries.set(file.path, new TextEncoder().encode(contents));
  }

  async read(file: TFile): Promise<string> {
    if (!this.planted.has(file.path)) {
      throw new Error(`File does not exist: ${file.path}`);
    }
    return this.contents.get(file.path) ?? '';
  }

  async readBinary(file: TFile): Promise<ArrayBuffer> {
    if (!this.planted.has(file.path)) {
      throw new Error(`File does not exist: ${file.path}`);
    }
    const bytes = this.binaries.get(file.path) ?? new TextEncoder().encode('');
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  }
}

/** Confusing-name discipline: the runtime instanceof target of the vault adapter. */
export class TFile {
  constructor(public readonly path = '') {}
}

export function requestUrl(): never {
  throw new Error('requestUrl is host-only: tests inject their own Transport');
}
