import { describe, expect, it } from 'vitest';

import { ApiFailureError, ApiClient, headerValue, serverUrlProblem, validateServerUrl } from '../src/http';
import { StubTransport } from './fixtures';

// The wire rules (plan §3): bearer on data routes, the enrollment-token
// header on registration, JSON bodies everywhere, `{"error": <code>}`
// parsing on every non-2xx — codes are matched on, never statuses alone —
// plus the transport security gate (P1): HTTPS or loopback only, and every
// 3xx refused before the credentials can follow it.

const BASE = 'https://server.test:8420';

describe('ApiClient transport behavior', () => {
  it('attaches the bearer token, sends JSON, and parses the whoami response', async () => {
    const stub = new StubTransport([
      { status: 200, text: '{"username":"alice"}' },
    ]);
    const api = new ApiClient(stub, BASE);

    expect(await api.whoami('tok;en')).toBe('alice');

    const req = stub.last();
    expect(req.url).toBe(`${BASE}/api/whoami`);
    expect(req.method).toBe('GET');
    expect(req.headers.Authorization).toBe('Bearer tok;en');
    expect(req.headers['Content-Type']).toBe('application/json');
    expect(req.body).toBeUndefined();
  });

  it('normalizes a trailing-slash base URL', async () => {
    const stub = new StubTransport([{ status: 200, text: '{}' }]);
    const api = new ApiClient(stub, `${BASE}/`);
    await api.logout('t');
    expect(stub.last().url).toBe(`${BASE}/api/auth/logout`);
  });

  it('sends the handshake JSON bodies and the enrollment header on registration', async () => {
    const stub = new StubTransport([
      { status: 200, text: '{"response":"r"}' },
      { status: 204 },
      { status: 200, text: '{"response":"ke2","handle":"h"}' },
      { status: 200, text: '{"token":"tk"}' },
    ]);
    const api = new ApiClient(stub, BASE);

    await api.registerStart('req', 'bootstrap-secret');
    await api.registerFinish('upload', 'bootstrap-secret');
    await api.loginStart('ke1');
    await api.loginFinish('h', 'ke3');

    expect(JSON.parse(stub.requests[0].body ?? '{}')).toEqual({ request: 'req' });
    expect(stub.requests[0].headers['X-Registration-Token']).toBe('bootstrap-secret');
    expect(JSON.parse(stub.requests[1].body ?? '{}')).toEqual({ upload: 'upload' });
    expect(JSON.parse(stub.requests[2].body ?? '{}')).toEqual({ request: 'ke1' });
    expect(stub.requests[2].headers['X-Registration-Token']).toBeUndefined();
    expect(JSON.parse(stub.requests[3].body ?? '{}')).toEqual({ handle: 'h', request: 'ke3' });
  });

  it('parses {"error": code} on every non-2xx into a typed api failure', async () => {
    const stub = new StubTransport([
      { status: 401, text: '{"error":"unauthorized"}' },
    ]);
    const api = new ApiClient(stub, BASE);

    const err = await api.whoami('dead').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiFailureError);
    expect((err as ApiFailureError).failure).toEqual({ kind: 'api', status: 401, code: 'unauthorized', retryAfter: undefined });
  });

  it('maps Retry-After seconds on a throttle (case-insensitive header lookup)', async () => {
    const stub = new StubTransport([
      { status: 429, headers: { 'RETRY-AFTER': '17' }, text: '{"error":"throttled"}' },
    ]);
    const api = new ApiClient(stub, BASE);

    const err = await api.loginStart('ke1').catch((e: unknown) => e);
    expect((err as ApiFailureError).failure).toMatchObject({
      kind: 'api',
      status: 429,
      code: 'throttled',
      retryAfter: 17,
    });

    expect(headerValue({ 'RETRY-AFTER': '9' }, 'retry-after')).toBe('9');
  });

  it('classifies a non-JSON error body as the unknown code', async () => {
    const stub = new StubTransport([{ status: 502, text: '<html>bad gateway</html>' }]);
    const api = new ApiClient(stub, BASE);

    const err = await api.whoami('t').catch((e: unknown) => e);
    expect((err as ApiFailureError).failure).toEqual({
      kind: 'api',
      status: 502,
      code: 'unknown',
      retryAfter: undefined,
    });
  });

  it('classifies a thrown transport error as a network failure', async () => {
    const stub = new StubTransport([]); // empty queue -> throws
    const api = new ApiClient(stub, BASE);

    const err = await api.whoami('t').catch((e: unknown) => e);
    expect((err as ApiFailureError).failure).toMatchObject({ kind: 'network' });
  });
});

describe('transport security gate (P1)', () => {
  it('refuses to send anything toward a non-loopback http URL', async () => {
    const stub = new StubTransport();
    const api = new ApiClient(stub, 'http://sync.lan:8420');

    await expect(api.whoami('secret-bearer')).rejects.toMatchObject({
      failure: { kind: 'transport-refused', code: 'insecure-url' },
    });
    expect(stub.requests).toHaveLength(0);
  });

  it('allows loopback http and any https', async () => {
    for (const base of ['http://127.0.0.1:8420', 'http://localhost:8420', 'http://[::1]:8420', 'https://sync.lan:8420']) {
      const stub = new StubTransport([{ status: 200, text: '{"username":"alice"}' }]);
      const api = new ApiClient(stub, base);
      expect(await api.whoami('t')).toBe('alice');
      expect(stub.requests).toHaveLength(1);
    }
  });

  it('refuses any 3xx — the credentials never follow a Location', async () => {
    const stub = new StubTransport([
      { status: 307, headers: { Location: 'http://attacker.example/catch' }, text: '' },
    ]);
    const api = new ApiClient(stub, BASE);

    await expect(api.loginStart('ke1')).rejects.toMatchObject({
      failure: {
        kind: 'transport-refused',
        code: 'redirected',
        message: expect.stringContaining('never follows redirects'),
      },
    });
  });

  it('validateServerUrl: fail-closed vectors', () => {
    expect(serverUrlProblem('')).toContain('empty');
    expect(serverUrlProblem('not a url')).toContain('not a valid URL');
    expect(serverUrlProblem('ftp://sync.lan')).toContain('https');
    expect(serverUrlProblem('https://user:pass@sync.lan')).toContain('embedded credentials');
    expect(serverUrlProblem('http://sync.lan:8420')).toContain('Plain HTTP');
    // 127-prefixed lookalikes are domains, not loopback
    expect(serverUrlProblem('http://127.evil.example')).toContain('Plain HTTP');
    // WHATWG rejects an invalid IPv4 literal outright — refused as not-a-URL
    expect(serverUrlProblem('http://127.0.0.999')).toContain('not a valid URL');

    expect(serverUrlProblem('http://127.0.0.1:8420')).toBeNull();
    expect(serverUrlProblem('http://LOCALHOST:8420')).toBeNull();
    expect(serverUrlProblem('http://[::1]:8420')).toBeNull();
    expect(serverUrlProblem('https://sync.lan:8420/')).toBeNull();
    expect(validateServerUrl('  https://sync.lan:8420/  ')).toEqual({ ok: true, url: 'https://sync.lan:8420' });
  });
});

describe('data routes (M2: manifest + file revisions)', () => {
  const RAW_ENVELOPE = '{"iv":"aXY=","ct":"Y3Q="}';

  it('GET /api/manifest parses version + envelope, and the null bootstrap', async () => {
    const stub = new StubTransport([
      { status: 200, text: '{"version":0,"envelope":null}' },
      { status: 200, text: '{"version":3,"envelope":{"iv":"aXY=","ct":"Y3Q="}}' },
    ]);
    const api = new ApiClient(stub, BASE);

    expect(await api.getManifest('tk')).toEqual({ version: 0, envelope: null });
    expect(await api.getManifest('tk')).toEqual({ version: 3, envelope: { iv: 'aXY=', ct: 'Y3Q=' } });

    expect(stub.requests[0].url).toBe(`${BASE}/api/manifest`);
    expect(stub.requests[0].headers.Authorization).toBe('Bearer tk');
  });

  it('refuses a malformed manifest envelope — it can never reach the decrypt path', async () => {
    const stub = new StubTransport([{ status: 200, text: '{"version":1,"envelope":{"iv":"aXY="}}' }]);
    const api = new ApiClient(stub, BASE);
    await expect(api.getManifest('tk')).rejects.toMatchObject({
      failure: { kind: 'api', code: 'malformed-envelope' },
    });
  });

  it('PUT /api/manifest sends base_version + envelope and returns the committed version', async () => {
    const stub = new StubTransport([{ status: 200, text: '{"version":4}' }]);
    const api = new ApiClient(stub, BASE);

    await expect(api.putManifest('tk', 3, { iv: 'aXY=', ct: 'Y3Q=' })).resolves.toEqual({ version: 4 });
    const req = stub.last();
    expect(req.method).toBe('PUT');
    expect(req.url).toBe(`${BASE}/api/manifest`);
    expect(JSON.parse(req.body ?? '{}')).toEqual({
      base_version: 3,
      envelope: { iv: 'aXY=', ct: 'Y3Q=' },
    });
    expect(req.headers.Authorization).toBe('Bearer tk');
  });

  it('PUT /api/files/:id/:rev uploads the raw envelope bytes verbatim (the rev is their sha256)', async () => {
    const stub = new StubTransport([{ status: 204 }]);
    const api = new ApiClient(stub, BASE);
    const id = 'a'.repeat(64);
    const rev = 'b'.repeat(64);

    await api.putFile('tk', id, rev, RAW_ENVELOPE);
    const req = stub.last();
    expect(req.body).toBe(RAW_ENVELOPE); // NOT re-encoded or re-ordered
    expect(req.url).toBe(`${BASE}/api/files/${id}/${rev}`);
    expect(req.method).toBe('PUT');
  });

  it('an identical re-PUT is the caller’s business — the transport sends it the same way (idempotent 204)', async () => {
    const stub = new StubTransport([{ status: 204 }, { status: 204 }]);
    const api = new ApiClient(stub, BASE);
    await api.putFile('tk', 'a'.repeat(64), 'b'.repeat(64), RAW_ENVELOPE);
    await api.putFile('tk', 'a'.repeat(64), 'b'.repeat(64), RAW_ENVELOPE);
    expect(stub.requests).toHaveLength(2);
  });

  it('GET /api/files/:id/:rev returns the exact stored bytes — never re-serialized', async () => {
    const stub = new StubTransport([{ status: 200, text: RAW_ENVELOPE }]);
    const api = new ApiClient(stub, BASE);
    expect(await api.getFile('tk', 'a'.repeat(64), 'b'.repeat(64))).toBe(RAW_ENVELOPE);
    expect(stub.last().url).toBe(`${BASE}/api/files/${'a'.repeat(64)}/${'b'.repeat(64)}`);
  });

  it('DELETE /api/files/:id/:rev posts the cleanup call (idempotent by contract)', async () => {
    const stub = new StubTransport([{ status: 204 }]);
    const api = new ApiClient(stub, BASE);
    await api.deleteFile('tk', 'a'.repeat(64), 'b'.repeat(64));
    expect(stub.last().method).toBe('DELETE');
    expect(stub.last().url).toBe(`${BASE}/api/files/${'a'.repeat(64)}/${'b'.repeat(64)}`);
  });
});

describe('file-address gate (P2): ids and revs are exactly 64 lowercase hex', () => {
  const HEX = 'a'.repeat(64);
  const BODY = '{"iv":"aXY=","ct":"Y3Q="}'; // the byte-exact envelope the raw-body path uploads
  // The finding's shape: a rev that walks out of its path segment — the URL
  // parser normalizes `/api/files/<id>/../<target>` onto another route,
  // including the administrative all-revisions delete.
  const CRAFTED = `../${'e'.repeat(64)}`;

  it('refuses a crafted rev on every file route — no request is ever sent', async () => {
    const stub = new StubTransport([]);
    const api = new ApiClient(stub, BASE);
    for (const attempt of [
      () => api.getFile('tk', HEX, CRAFTED),
      () => api.putFile('tk', HEX, CRAFTED, BODY),
      () => api.deleteFile('tk', HEX, CRAFTED),
      () => api.getFile('tk', CRAFTED, 'b'.repeat(64)),
    ]) {
      await expect(attempt()).rejects.toMatchObject({
        failure: { kind: 'bad-address' },
      });
    }
    expect(stub.requests).toHaveLength(0);
  });

  it('accepts only the exact shape: uppercase, short, and non-hex addresses are all refused', async () => {
    const stub = new StubTransport([]);
    const api = new ApiClient(stub, BASE);
    const bad = [
      'A'.repeat(64), // uppercase is not a sha256 hex emit
      'a'.repeat(63), // short by one
      'a'.repeat(65), // long by one
      'g'.repeat(64), // not hex
      '',
    ];
    for (const badAddress of bad) {
      for (const attempt of [
        () => api.getFile('tk', badAddress, 'b'.repeat(64)),
        () => api.getFile('tk', 'a'.repeat(64), badAddress),
      ]) {
        await expect(attempt()).rejects.toMatchObject({ failure: { kind: 'bad-address' } });
      }
    }
    expect(stub.requests).toHaveLength(0);
  });
});
