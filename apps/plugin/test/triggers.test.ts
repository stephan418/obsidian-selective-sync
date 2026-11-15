import { describe, expect, it } from 'vitest';

import { DEBOUNCE_MS, DebouncedTrigger, type TimerSeam } from '../src/triggers';

// The §13.7 debounce (M5): every trigger re-arms one pending timer, and the
// run fires only after the vault has been quiet for the full compiled-in
// window. The timer is a seam — these cells advance it deterministically.

class FakeTimers implements TimerSeam {
  private seq = 0;
  private readonly pending = new Map<number, { at: number; fn: () => void }>();
  now = 0;

  set(fn: () => void, delayMs: number): number {
    const handle = ++this.seq;
    this.pending.set(handle, { at: this.now + delayMs, fn });
    return handle;
  }

  clear(handle: unknown): void {
    this.pending.delete(handle as number);
  }

  /** Advance the clock one ms at a time, running jobs as they come due. */
  advance(ms: number): void {
    for (let step = 0; step < ms; step += 1) {
      this.now += 1;
      for (const [handle, job] of [...this.pending]) {
        if (job.at <= this.now) {
          this.pending.delete(handle);
          job.fn();
        }
      }
    }
  }
}

describe('the auto-sync debounce (M5)', () => {
  it('one trigger fires exactly one run, and only after the full quiet window', () => {
    const timers = new FakeTimers();
    let fired = 0;
    const trigger = new DebouncedTrigger(DEBOUNCE_MS, () => {
      fired += 1;
    }, timers);

    trigger.trigger();
    expect(trigger.pending).toBe(true);
    timers.advance(DEBOUNCE_MS - 1);
    expect(fired).toBe(0); // the window is §13.7's whole point
    timers.advance(1);
    expect(fired).toBe(1);
    expect(trigger.pending).toBe(false); // the timer handed back after firing
  });

  it('a burst of triggers coalesces into one run, fired after the LAST event', () => {
    const timers = new FakeTimers();
    let fired = 0;
    const trigger = new DebouncedTrigger(DEBOUNCE_MS, () => {
      fired += 1;
    }, timers);

    trigger.trigger(); // t=0
    timers.advance(1_000);
    trigger.trigger(); // t=1000
    timers.advance(1_000);
    trigger.trigger(); // t=2000

    timers.advance(DEBOUNCE_MS - 1);
    expect(fired).toBe(0); // t=6000 minus 1: the last event was at 2000
    timers.advance(1);
    expect(fired).toBe(1); // exactly one run after the storm
    expect(trigger.pending).toBe(false);
  });

  it('the debounce re-arms after a fire — the watcher keeps watching', () => {
    const timers = new FakeTimers();
    let fired = 0;
    const trigger = new DebouncedTrigger(DEBOUNCE_MS, () => {
      fired += 1;
    }, timers);

    trigger.trigger();
    timers.advance(DEBOUNCE_MS);
    trigger.trigger();
    timers.advance(DEBOUNCE_MS);
    expect(fired).toBe(2);
  });

  it('cancel disarms a pending trigger — the unload path', () => {
    const timers = new FakeTimers();
    let fired = 0;
    const trigger = new DebouncedTrigger(DEBOUNCE_MS, () => {
      fired += 1;
    }, timers);

    trigger.trigger();
    trigger.cancel();
    expect(trigger.pending).toBe(false);
    timers.advance(DEBOUNCE_MS * 3);
    expect(fired).toBe(0); // nothing fires after the disarm
  });
});
