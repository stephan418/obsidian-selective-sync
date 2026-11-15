// The auto-sync trigger surface (M5): the compiled-in debounce (§13.7 —
// a 4 s quiet window, never a setting) plus the coalescing contract with
// the engine's single-flight. Nothing here touches the host: the timer is
// a seam so the debounce is provable off-host.

/** §13.7: the quiet window. Compiled-in, not a setting — cross-device
 * correctness constants are the app's, not the user's. */
export const DEBOUNCE_MS = 4_000;

/** One timer handle's lifecycle — `setTimeout`/`clearTimeout` in the host. */
export interface TimerSeam {
  set(fn: () => void, delayMs: number): unknown;
  clear(handle: unknown): void;
}

export function hostTimers(): TimerSeam {
  return {
    set: (fn, delayMs) => setTimeout(fn, delayMs),
    clear: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
  };
}

/**
 * The vault-quiet debounce: every `trigger()` re-arms one pending timer;
 * the fire callback runs only after the vault has been quiet for the full
 * window. Bursts during the window collapse into one run; a run already
 * in the air when the fire lands is absorbed by the engine's single-flight
 * (`engine.run` sets its dirty flag and the run's tail loop follows up),
 * so a storm of events costs at most one scheduled run plus one follow-up.
 * `cancel()` disarms whatever is pending — the plugin's unload path.
 */
export class DebouncedTrigger {
  private handle: unknown = null;

  constructor(
    private readonly delayMs: number,
    private readonly fire: () => void,
    private readonly timers: TimerSeam = hostTimers(),
  ) {}

  get pending(): boolean {
    return this.handle !== null;
  }

  trigger(): void {
    if (this.handle !== null) {
      this.timers.clear(this.handle);
    }
    this.handle = this.timers.set(() => {
      this.handle = null;
      this.fire();
    }, this.delayMs);
  }

  cancel(): void {
    if (this.handle === null) return;
    this.timers.clear(this.handle);
    this.handle = null;
  }
}
/**
 * §13.43: the idle-discovery period. A device that sits quiet still
 * learns the fleet's edits — every `REMOTE_POLL_MS` of quiet, the poll
 * asks for one automatic sync. Compiled-in, like the debounce: cadence
 * is a cross-device coherence choice, not a user preference. The gates
 * (a live session, auto-sync on) live in `runSync`, so a poll with
 * nothing to do is a no-op, not a request.
 */
export const REMOTE_POLL_MS = 5 * 60_000;

/**
 * The recurring auto-sync (§13.43): a self-re-arming timer over the
 * same seam as the debounce — testable off-host, cancellable at
 * unload (§13.31), and (per the debounce's contract) always absorbed
 * by the engine's single-flight when a run is already in the air.
 * A `cancel()` that lands between a fire's dequeue and its completion
 * stops the re-arm: nothing fires after the plugin's teardown.
 */
export class IntervalTrigger {
  private handle: unknown = null;
  private stopped = false;

  constructor(
    private readonly intervalMs: number,
    private readonly fire: () => void,
    private readonly timers: TimerSeam = hostTimers(),
  ) {}

  get running(): boolean {
    return this.handle !== null;
  }

  start(): void {
    if (this.handle !== null) return;
    this.stopped = false;
    const arm = (): void => {
      this.handle = this.timers.set(() => {
        this.handle = null;
        if (this.stopped) return;
        try {
          this.fire();
        } finally {
          if (!this.stopped) {
            arm();
          }
        }
      }, this.intervalMs);
    };
    arm();
  }

  cancel(): void {
    this.stopped = true;
    if (this.handle === null) return;
    this.timers.clear(this.handle);
    this.handle = null;
  }
}
