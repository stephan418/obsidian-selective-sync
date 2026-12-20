// Client-side logging. Every HTTP call through `ApiClient` is logged here —
// method, URL, outcome, latency — through an injectable `Logger` so tests
// can capture the lines and the host stays in charge of the sink.
//
// Hard rule: headers and bodies are NEVER logged. The bearer token and the
// registration secret ride in headers, the encrypted envelopes in bodies;
// log lines carry only method, URL (validated credential-free), status,
// error codes and latency.
//
// Sinks (see buildPluginLogger): the developer console (ephemeral — Obsidian
// keeps no log file of its own, console.* only reaches the devtools console)
// and a bounded log file in the plugin's own directory
// (`.obsidian/plugins/<id>/selective-sync.log`), written through the vault
// adapter so it works on desktop and mobile alike. The file keeps the most
// recent DEFAULT_LOG_MAX_BYTES and is recoverable after a restart.

import { TimerSeam, hostTimers } from './triggers';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface Logger {
  log(level: LogLevel, message: string): void;
}

/** The host default: Obsidian's developer console — the plugin's only log surface there. */
export class ConsoleLogger implements Logger {
  log(level: LogLevel, message: string): void {
    const line = `[selective-sync] ${message}`;
    if (level === 'debug') console.debug(line);
    else if (level === 'info') console.info(line);
    else if (level === 'warn') console.warn(line);
    else console.error(line);
  }
}

export const consoleLogger: Logger = new ConsoleLogger();

/** Fan-out: every line goes to every sink. */
export class CompositeLogger implements Logger {
  constructor(private readonly sinks: Logger[]) {}

  log(level: LogLevel, message: string): void {
    for (const sink of this.sinks) sink.log(level, message);
  }
}

/**
 * The minimal adapter surface the file logger needs — a structural subset
 * of Obsidian's `DataAdapter` (`app.vault.adapter`), so the real host object
 * plugs in directly and tests fake it in memory.
 */
export interface LogFileAdapter {
  stat(path: string): Promise<{ size: number } | null>;
  read(path: string): Promise<string>;
  write(path: string, data: string): Promise<void>;
  append(path: string, data: string): Promise<void>;
}

/** The log file's name inside the plugin directory. */
export const LOG_FILE_NAME = 'selective-sync.log';

/** Cap of the log file: the most recent ~1 MiB is kept, older lines rotate out. */
export const DEFAULT_LOG_MAX_BYTES = 1024 * 1024;

/** Pending lines flush to the file this long after the last line (and on unload). */
export const LOG_FLUSH_MS = 2_000;

/**
 * A bounded, append-based log file. Lines are buffered and flushed on a
 * debounce timer (and via `dispose()` on unload), so a sync run costs one
 * append per flush, not per request. When an append would push the file
 * past `maxBytes`, the oldest content is rotated out (whole lines only), so
 * the file on disk always holds the most recent logs and never grows
 * without bound. Logging never throws: a failing adapter is reported to
 * the console and the chunk is dropped — a log must not break a sync.
 */
export class FileLogger implements Logger {
  private pending: string[] = [];
  private pendingBytes = 0;
  private timer: unknown = null;
  private flushing: Promise<void> | null = null;

  constructor(
    private readonly adapter: LogFileAdapter,
    readonly path: string,
    private readonly maxBytes: number = DEFAULT_LOG_MAX_BYTES,
    private readonly flushMs: number = LOG_FLUSH_MS,
    private readonly timers: TimerSeam = hostTimers(),
  ) {}

  log(level: LogLevel, message: string): void {
    const line = `${new Date().toISOString()} ${level.toUpperCase().padEnd(5)} [selective-sync] ${message}\n`;
    this.pending.push(line);
    this.pendingBytes += line.length;
    // Bound the buffer itself: past the cap, the oldest pending lines go first.
    while (this.pendingBytes > this.maxBytes && this.pending.length > 1) {
      this.pendingBytes -= this.pending.shift()!.length;
    }
    if (this.timer === null) {
      this.timer = this.timers.set(() => {
        this.timer = null;
        void this.flush();
      }, this.flushMs);
    }
  }

  /** Write the pending lines to the file. Serialized; never rejects. */
  flush(): Promise<void> {
    if (this.flushing !== null) return this.flushing;
    this.flushing = this.doFlush().finally(() => {
      this.flushing = null;
    });
    return this.flushing;
  }

  private async doFlush(): Promise<void> {
    const lines = this.pending;
    if (lines.length === 0) return;
    this.pending = [];
    this.pendingBytes = 0;
    const chunk = lines.join('');
    try {
      const stat = await this.adapter.stat(this.path);
      const size = stat?.size ?? 0;
      if (size + chunk.length > this.maxBytes) {
        // Rotate: keep the tail of the existing file that still fits next to
        // the new chunk, dropping at most a partial first line.
        const keep = Math.max(0, this.maxBytes - chunk.length);
        const existing = size > 0 ? await this.adapter.read(this.path) : '';
        let tail = existing.slice(-keep);
        const firstNl = tail.indexOf('\n');
        if (firstNl >= 0) tail = tail.slice(firstNl + 1);
        await this.adapter.write(this.path, tail);
      }
      await this.adapter.append(this.path, chunk);
    } catch (e) {
      console.warn(`[selective-sync] could not write the log file: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /** Disarm the timer and flush what is pending — the plugin's unload path. */
  async dispose(): Promise<void> {
    if (this.timer !== null) {
      this.timers.clear(this.timer);
      this.timer = null;
    }
    await this.flush();
  }
}

/**
 * The plugin's logger: the console always, plus the log file when the host
 * exposes both `manifest.dir` and the vault adapter (desktop and mobile;
 * absent in tests, which then log to the console only). Returns the file
 * logger too, so `onunload` can flush it.
 */
export function buildPluginLogger(
  manifestDir: string | undefined,
  adapter: LogFileAdapter | undefined,
  timers: TimerSeam = hostTimers(),
): { logger: Logger; fileLogger: FileLogger | null } {
  // `manifest.dir` is already a normalized path (`.obsidian/plugins/<id>`).
  const fileLogger =
    manifestDir !== undefined && manifestDir !== '' && adapter !== undefined
      ? new FileLogger(adapter, `${manifestDir}/${LOG_FILE_NAME}`, DEFAULT_LOG_MAX_BYTES, LOG_FLUSH_MS, timers)
      : null;
  return {
    logger: fileLogger === null ? consoleLogger : new CompositeLogger([consoleLogger, fileLogger]),
    fileLogger,
  };
}
