import { describe, expect, it, vi } from 'vitest';

import {
  CompositeLogger,
  DEFAULT_LOG_MAX_BYTES,
  FileLogger,
  LOG_FILE_NAME,
  Logger,
  LogFileAdapter,
  LogLevel,
  buildPluginLogger,
  consoleLogger,
} from '../src/log';
import type { TimerSeam } from '../src/triggers';

/** In-memory LogFileAdapter — the structural subset of the host's DataAdapter the file logger uses. */
class MemoryAdapter implements LogFileAdapter {
  readonly files = new Map<string, string>();
  appendCalls = 0;
  failOn: 'stat' | 'read' | 'write' | 'append' | null = null;

  private maybeFail(op: string): void {
    if (this.failOn === op) throw new Error(`adapter ${op} failed`);
  }

  async stat(path: string): Promise<{ size: number } | null> {
    this.maybeFail('stat');
    const content = this.files.get(path);
    return content === undefined ? null : { size: content.length };
  }

  async read(path: string): Promise<string> {
    this.maybeFail('read');
    return this.files.get(path) ?? '';
  }

  async write(path: string, data: string): Promise<void> {
    this.maybeFail('write');
    this.files.set(path, data);
  }

  async append(path: string, data: string): Promise<void> {
    this.maybeFail('append');
    this.appendCalls += 1;
    this.files.set(path, (this.files.get(path) ?? '') + data);
  }
}

/** Manual TimerSeam — the test decides when the debounce fires. */
class ManualTimers implements TimerSeam {
  private next = 0;
  private readonly callbacks = new Map<number, () => void>();

  set(fn: () => void, _delayMs: number): unknown {
    const handle = ++this.next;
    this.callbacks.set(handle, fn);
    return handle;
  }

  clear(handle: unknown): void {
    this.callbacks.delete(handle as number);
  }

  fireAll(): void {
    const cbs = [...this.callbacks.values()];
    this.callbacks.clear();
    for (const cb of cbs) cb();
  }

  get pendingCount(): number {
    return this.callbacks.size;
  }
}

const ISO = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/;

describe('FileLogger', () => {
  it('writes timestamped, leveled lines to the file on flush', async () => {
    const adapter = new MemoryAdapter();
    const timers = new ManualTimers();
    const logger = new FileLogger(adapter, 'dir/selective-sync.log', DEFAULT_LOG_MAX_BYTES, 1_000, timers);

    logger.log('warn', '--> GET https://h/api/whoami');
    logger.log('debug', '<-- GET https://h/api/whoami 200 in 3 ms');
    await logger.flush();

    const content = adapter.files.get('dir/selective-sync.log') ?? '';
    const lines = content.split('\n').filter((l) => l !== '');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(new RegExp(`^${ISO.source} WARN  \\[selective-sync\\] --> GET https://h/api/whoami$`));
    expect(lines[1]).toMatch(new RegExp(`^${ISO.source} DEBUG \\[selective-sync\\] <-- GET https://h/api/whoami 200 in 3 ms$`));
    expect(content.endsWith('\n')).toBe(true);
  });

  it('coalesces a burst into one append when the debounce timer fires', async () => {
    const adapter = new MemoryAdapter();
    const timers = new ManualTimers();
    const logger = new FileLogger(adapter, 'l.log', DEFAULT_LOG_MAX_BYTES, 1_000, timers);

    logger.log('debug', 'one');
    logger.log('debug', 'two');
    logger.log('debug', 'three');
    expect(timers.pendingCount).toBe(1); // one pending flush, not three

    timers.fireAll();
    await logger.flush(); // join whatever the timer's flush is doing

    expect(adapter.appendCalls).toBe(1);
    expect((adapter.files.get('l.log') ?? '').split('\n').filter((l) => l !== '')).toHaveLength(3);
  });

  it('keeps the file bounded: past the cap the oldest whole lines rotate out', async () => {
    const adapter = new MemoryAdapter();
    const maxBytes = 200;
    const logger = new FileLogger(adapter, 'l.log', maxBytes, 1_000, new ManualTimers());

    for (let i = 0; i < 20; i += 1) {
      logger.log('info', `line number ${i} with some padding to make it long enough`);
      await logger.flush();
    }

    const content = adapter.files.get('l.log') ?? '';
    expect(content.length).toBeLessThanOrEqual(maxBytes);
    expect(content.endsWith('\n')).toBe(true);
    // every remaining line is whole — starts with a timestamp, no partial head
    for (const line of content.split('\n').filter((l) => l !== '')) {
      expect(line).toMatch(new RegExp(`^${ISO.source} INFO `));
    }
    // and it holds the MOST RECENT lines, not the oldest
    expect(content).toContain('line number 19');
    expect(content).not.toContain('line number 0 ');
  });

  it('bounds the pending buffer itself when flush never runs', async () => {
    const adapter = new MemoryAdapter();
    const maxBytes = 150;
    const logger = new FileLogger(adapter, 'l.log', maxBytes, 60_000, new ManualTimers()); // timer never fired

    for (let i = 0; i < 50; i += 1) logger.log('debug', `pending line ${i} padding padding padding`);
    await logger.flush();

    const content = adapter.files.get('l.log') ?? '';
    expect(content.length).toBeLessThanOrEqual(maxBytes);
    expect(content).toContain('pending line 49');
  });

  it('never throws when the adapter fails — warns on the console, drops the chunk', async () => {
    const adapter = new MemoryAdapter();
    adapter.failOn = 'append';
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const logger = new FileLogger(adapter, 'l.log', DEFAULT_LOG_MAX_BYTES, 1_000, new ManualTimers());

    logger.log('warn', 'something important');
    await expect(logger.flush()).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledOnce();
    expect(warn.mock.calls[0][0]).toContain('could not write the log file');
    warn.mockRestore();
  });

  it('dispose disarms the timer and flushes pending lines', async () => {
    const adapter = new MemoryAdapter();
    const timers = new ManualTimers();
    const logger = new FileLogger(adapter, 'l.log', DEFAULT_LOG_MAX_BYTES, 60_000, timers);

    logger.log('warn', 'last words');
    expect(timers.pendingCount).toBe(1);
    await logger.dispose();

    expect(timers.pendingCount).toBe(0);
    expect(adapter.files.get('l.log') ?? '').toContain('last words');
  });

  it('survives a restart: appends continue the previous file instead of erasing it', async () => {
    const adapter = new MemoryAdapter();
    adapter.files.set('l.log', '2020-01-01T00:00:00.000Z WARN  [selective-sync] previous session\n');

    const logger = new FileLogger(adapter, 'l.log', DEFAULT_LOG_MAX_BYTES, 1_000, new ManualTimers());
    logger.log('info', 'new session line');
    await logger.flush();

    const content = adapter.files.get('l.log') ?? '';
    expect(content).toContain('previous session');
    expect(content).toContain('new session line');
  });
});

describe('CompositeLogger', () => {
  it('fans every line out to every sink', () => {
    const a: Array<{ level: LogLevel; message: string }> = [];
    const b: Array<{ level: LogLevel; message: string }> = [];
    const sinkA: Logger = { log: (level, message) => a.push({ level, message }) };
    const sinkB: Logger = { log: (level, message) => b.push({ level, message }) };
    const composite = new CompositeLogger([sinkA, sinkB]);

    composite.log('error', 'boom');
    expect(a).toEqual([{ level: 'error', message: 'boom' }]);
    expect(b).toEqual([{ level: 'error', message: 'boom' }]);
  });
});

describe('buildPluginLogger', () => {
  it('adds the log file in the plugin dir when the host exposes dir + adapter', () => {
    const adapter = new MemoryAdapter();
    const built = buildPluginLogger('.obsidian/plugins/selective-sync', adapter, new ManualTimers());

    expect(built.fileLogger).not.toBeNull();
    expect(built.fileLogger!.path).toBe(`.obsidian/plugins/selective-sync/${LOG_FILE_NAME}`);
    expect(built.logger).toBeInstanceOf(CompositeLogger);
  });

  it('falls back to the console only when dir or adapter is missing (tests, stripped hosts)', () => {
    expect(buildPluginLogger(undefined, new MemoryAdapter()).fileLogger).toBeNull();
    expect(buildPluginLogger('.obsidian/plugins/selective-sync', undefined).fileLogger).toBeNull();
    expect(buildPluginLogger('', new MemoryAdapter()).fileLogger).toBeNull();
    expect(buildPluginLogger(undefined, undefined).logger).toBe(consoleLogger);
  });
});
