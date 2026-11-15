import { describe, expect, it } from 'vitest';

import { AuthSession, AuthError, OpaqueAuth } from '../src/auth';
import { ApiClient } from '../src/http';
import { FetchTransport } from './fixtures';
import { LiveConfig, liveConfig } from './live';

// The live suite (plan §11): the plugin's own auth module drives a real
// server binary — register → login → whoami → logout, export-key stability,
// the registration lock, identity mismatch, and the GCRA 429 — the exact
// flows a vault will run. Spawning is owned by `mise run test-live`
// (SELECTIVE_SYNC_LIVE=1 + the live env vars); a default `mise run test`
// lands here skipped, with a note.

const cfg = liveConfig();

if (!cfg) {
  it('live auth suite: skipped — run via `mise run test-live` (SELECTIVE_SYNC_LIVE=1)', () => {});
}

interface LiveEnv {
  cfg: LiveConfig;
  auth: OpaqueAuth;
}

const live = cfg
  ? describe
  : describe.skip;

live('live OPAQUE auth vs the real server binary', () => {
  const PASSWORD = 'correct horse battery staple';

  let firstSession: AuthSession | null = null;

  function env(usernameOverride?: string): LiveEnv {
    const api = new ApiClient(new FetchTransport(), cfg!.baseUrl);
    return {
      cfg: cfg!,
      auth: new OpaqueAuth(api, {
        username: usernameOverride ?? cfg!.username,
        serverUrl: cfg!.baseUrl,
      }),
    };
  }

  it('register (first device) performs the handshake and lands a session', async () => {
    const { auth } = env();
    const session = await auth.register(PASSWORD, cfg!.registrationToken);
    expect(typeof session.token).toBe('string');
    expect(session.token.length).toBeGreaterThan(0);
    // RFC 9807: the export key is serenity's base64url of the 64 raw bytes
    // (unpadded, like every wasm-emitted field — plan §2), stable across
    // every later login and device.
    expect(session.exportKey).toMatch(/^[A-Za-z0-9_-]{86}$/);
    firstSession = session;
  });

  it('a fresh login derives the same export key and a distinct token', async () => {
    const { auth } = env();
    const session = await auth.login(PASSWORD);
    expect(session.exportKey).toBe(firstSession!.exportKey);
    expect(session.token).not.toBe(firstSession!.token);
    firstSession = session;
  });

  it('whoami echoes the configured username under the minted token', async () => {
    const { auth } = env();
    expect(await auth.whoami(firstSession!.token)).toBe(cfg!.username);
  });

  it('a foreign username fails client-side, before any KE3 is sent', async () => {
    const foreign = env('someone-else');
    await expect(foreign.auth.login(PASSWORD)).rejects.toMatchObject({
      failure: { kind: 'wrong-credentials' },
    });
  });

  it('logout revokes the token (whoami then answers unauthorized)', async () => {
    const { auth } = env();
    await auth.logout(firstSession!.token);
    await expect(auth.whoami(firstSession!.token)).rejects.toMatchObject({
      failure: { kind: 'unauthorized' },
    });
  });

  it('the registration lock refuses a second enrollment attempt', async () => {
    const { auth } = env();
    await expect(auth.register('a different password', cfg!.registrationToken)).rejects.toMatchObject({
      failure: { kind: 'already-registered' },
    });
  });

  it('a wrong enrollment token is refused without touching the credential', async () => {
    const { auth } = env();
    await expect(auth.register(PASSWORD, 'not-the-bootstrapped-secret')).rejects.toMatchObject({
      failure: { kind: 'bad-registration-token' },
    });
  });

  it('the GCRA budget exhausts: login eventually answers throttled with Retry-After', async () => {
    const { auth } = env();
    let throttled: AuthError | null = null;
    // Burst is 5 logins; the suite above already charged a handful — keep
    // trying until the server refuses (each attempt also proves the token
    // mints when allowed).
    for (let i = 0; i < 8 && throttled === null; i++) {
      try {
        await auth.login(PASSWORD); // proves the token mints when allowed
      } catch (e) {
        if (e instanceof AuthError && e.failure.kind === 'throttled') {
          throttled = e;
        } else {
          throw e;
        }
      }
    }
    expect(throttled).not.toBeNull();
    expect((throttled!.failure as { retryAfter: number }).retryAfter).toBeGreaterThanOrEqual(1);
  });
});
