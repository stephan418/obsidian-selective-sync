import { describe, expect, it, vi } from 'vitest';

import { AuthError, OpaqueAuth, diagnoseRegistrationLogin } from '../src/auth';
import type { AuthSession } from '../src/auth';
import { ApiClient } from '../src/http';
import type { RetryOptions } from '../src/http';
import { StubTransport } from './fixtures';

// The auth surface over the transport-refused kinds (P1): the gate fires
// before any handshake work — no secret is composed and no byte leaves.

function auth(base: string, stub: StubTransport): OpaqueAuth {
  return new OpaqueAuth(new ApiClient(stub, base), {
    username: 'alice',
    serverUrl: base,
  });
}

describe('OpaqueAuth transport gate', () => {
  it('login refuses an insecure base URL before any request', async () => {
    const stub = new StubTransport();
    await expect(auth('http://sync.lan:8420', stub).login('correct horse battery staple')).rejects.toMatchObject({
      failure: { kind: 'insecure-url' },
    });
    expect(stub.requests).toHaveLength(0);
  });

  it('registration refuses the same way — the enrollment token is never sent', async () => {
    const stub = new StubTransport();
    await expect(auth('http://sync.lan:8420', stub).register('pw', 'entry-token')).rejects.toMatchObject({
      failure: { kind: 'insecure-url' },
    });
    expect(stub.requests).toHaveLength(0);
  });

  it('a 3xx in the handshake is a refused redirect, not a followed one', async () => {
    const stub = new StubTransport([
      { status: 301, headers: { Location: 'https://evil.example/' }, text: '' },
    ]);
    await expect(auth('https://sync.lan:8420', stub).login('pw')).rejects.toMatchObject({
      failure: { kind: 'redirected' },
    });
    // exactly the KE1 — a blinded value, carrying no token — then refusal
    expect(stub.requests).toHaveLength(1);
  });
});

describe('post-registration identity diagnosis (P2)', () => {
  const bound = { client: 'alioe', server: 'https://sync.lan:8420' };

  it("re-reads a wrong-credentials right after registration as an identity mismatch — the password just built the record, it cannot be wrong", () => {
    const err = diagnoseRegistrationLogin(new AuthError({ kind: 'wrong-credentials' }), bound);
    expect(err).toBeInstanceOf(AuthError);
    expect((err as AuthError).failure).toEqual({
      kind: 'identity-mismatch',
      bound: { username: 'alioe', serverUrl: 'https://sync.lan:8420' },
    });
  });

  it('passes every other failure through untouched (network, throttle, api, …)', () => {
    const original = new AuthError({ kind: 'throttled', retryAfter: 12 });
    expect(diagnoseRegistrationLogin(original, bound)).toBe(original);

    const error = new Error('unrelated');
    expect(diagnoseRegistrationLogin(error, bound)).toBe(error);
  });
});

describe('OPAQUE cold-start retries', () => {
  const cfg = { username: 'alice', serverUrl: 'https://sync.lan:8420' };
  const session: AuthSession = { token: 'token', exportKey: 'export', serverUrl: cfg.serverUrl };

  function service(options: RetryOptions): OpaqueAuth {
    return new OpaqueAuth(new ApiClient(new StubTransport(), cfg.serverUrl), cfg, options);
  }

  function attemptSpy(auth: OpaqueAuth) {
    return vi.spyOn(
      auth as unknown as { loginAttempt: (password: string) => Promise<AuthSession> },
      'loginAttempt',
    );
  }

  it('restarts the whole handshake after a lost handle', async () => {
    const delays: number[] = [];
    const auth = service({
      maxAttempts: 3,
      baseDelayMs: 25,
      sleep: async (milliseconds) => { delays.push(milliseconds); },
    });
    const attempt = attemptSpy(auth)
      .mockRejectedValueOnce(new AuthError({ kind: 'unexpected', status: 400, code: 'bad-handle' }))
      .mockResolvedValueOnce(session);

    await expect(auth.login('pw')).resolves.toEqual(session);
    expect(attempt).toHaveBeenCalledTimes(2);
    expect(delays).toEqual([25]);
  });

  it('bounds repeated lost handles', async () => {
    const auth = service({ maxAttempts: 2, baseDelayMs: 0, sleep: async () => {} });
    const attempt = attemptSpy(auth)
      .mockRejectedValue(new AuthError({ kind: 'unexpected', status: 400, code: 'bad-handle' }));

    await expect(auth.login('pw')).rejects.toMatchObject({
      failure: { kind: 'unexpected', code: 'bad-handle' },
    });
    expect(attempt).toHaveBeenCalledTimes(2);
  });

  it('does not retry wrong credentials or throttling', async () => {
    const sleep = vi.fn();
    const auth = service({ sleep });
    const attempt = attemptSpy(auth)
      .mockRejectedValueOnce(new AuthError({ kind: 'wrong-credentials' }))
      .mockRejectedValueOnce(new AuthError({ kind: 'throttled', retryAfter: 30 }));

    await expect(auth.login('pw')).rejects.toMatchObject({ failure: { kind: 'wrong-credentials' } });
    await expect(auth.login('pw')).rejects.toMatchObject({ failure: { kind: 'throttled' } });
    expect(attempt).toHaveBeenCalledTimes(2);
    expect(sleep).not.toHaveBeenCalled();
  });

  it('does not spend more KE1 budget after an ambiguous network failure', async () => {
    const sleep = vi.fn();
    const auth = service({ maxAttempts: 4, sleep });
    const attempt = attemptSpy(auth)
      .mockRejectedValue(new AuthError({ kind: 'network', message: 'request timed out' }));

    await expect(auth.login('pw')).rejects.toMatchObject({ failure: { kind: 'network' } });
    expect(attempt).toHaveBeenCalledTimes(1);
    expect(sleep).not.toHaveBeenCalled();
  });
});
