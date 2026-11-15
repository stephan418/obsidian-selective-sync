import { describe, expect, it } from 'vitest';

import { AuthError, OpaqueAuth, diagnoseRegistrationLogin } from '../src/auth';
import { ApiClient } from '../src/http';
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
