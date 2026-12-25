import { describe, expect, it, vi } from 'vitest';

import { ApiFailureError, ApiClient, MIN_TRANSFER_BYTES_PER_SEC, headerValue, serverUrlProblem, validateServerUrl } from '../src/http';
import { TransportRedirectedError } from '../src/http';
import type { Logger, LogLevel } from '../src/log';
import { FetchTransport, StubTransport } from './fixtures';
import type { Transport } from '../src/http';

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
    const api = new ApiClient(stub, BASE, undefined, { maxAttempts: 1 });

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
  it('retries a transient network failure with bounded backoff', async () => {
    let calls = 0;
    const transport: Transport = {
      async request() {
        calls += 1;
        if (calls === 1) throw new Error('cold start');
        return { status: 200, headers: {}, text: '{"username":"alice"}' };
      },
    };
    const delays: number[] = [];
    const api = new ApiClient(transport, BASE, undefined, {
      baseDelayMs: 100,
      sleep: async (milliseconds) => { delays.push(milliseconds); },
    });

    await expect(api.whoami('t')).resolves.toBe('alice');
    expect(calls).toBe(2);
    expect(delays).toEqual([100]);
  });

  it('honors Retry-After when retrying a transient API response', async () => {
    const stub = new StubTransport([
      { status: 503, headers: { 'Retry-After': '2' }, text: '{"error":"unavailable"}' },
      { status: 200, text: '{"username":"alice"}' },
    ]);
    const delays: number[] = [];
    const api = new ApiClient(stub, BASE, undefined, {
      baseDelayMs: 10,
      maxDelayMs: 2000, // the boundary itself remains honored
      sleep: async (milliseconds) => { delays.push(milliseconds); },
    });

    await expect(api.whoami('t')).resolves.toBe('alice');
    expect(stub.requests).toHaveLength(2);
    expect(delays).toEqual([2000]);
  });

  it('surfaces excessive server retry delays without sleeping or retrying early', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2025-01-01T00:00:00Z'));
    try {
      const cases = [
        ['120', 120],
        ['Wed, 01 Jan 2025 00:05:00 GMT', 300],
      ] as const;
      for (const [header, seconds] of cases) {
        const stub = new StubTransport([
          { status: 503, headers: { 'Retry-After': header }, text: '{"error":"unavailable"}' },
          { status: 200, text: '{"username":"alice"}' },
        ]);
        const sleep = vi.fn();
        const api = new ApiClient(stub, BASE, undefined, {
          baseDelayMs: 10,
          maxDelayMs: 30_000,
          timeoutMs: 0,
          sleep,
        });

        const error = await api.whoami('t').catch((e: unknown) => e);
        expect(error).toBeInstanceOf(ApiFailureError);
        expect((error as ApiFailureError).failure).toMatchObject({
          kind: 'api',
          status: 503,
          retryAfter: seconds,
        });
        expect((error as Error).message).toContain(`retry after ${seconds}s`);
        expect(stub.requests).toHaveLength(1);
        expect(sleep).not.toHaveBeenCalled();
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it('ignores malformed Retry-After values and parses HTTP-date values', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2025-01-01T00:00:00Z'));
    try {
      for (const value of ['not-a-date', '1.5', '-1', '17junk']) {
        const malformed = new StubTransport([
          { status: 503, headers: { 'Retry-After': value }, text: '{"error":"unavailable"}' },
        ]);
        const malformedError = await new ApiClient(malformed, BASE, undefined, {
          maxAttempts: 1,
          timeoutMs: 0,
        }).whoami('t').catch((e: unknown) => e);
        expect((malformedError as ApiFailureError).failure).toMatchObject({ retryAfter: undefined });
      }

      const dated = new StubTransport([
        {
          status: 503,
          headers: { 'Retry-After': 'Wed, 01 Jan 2025 00:02:00 GMT' },
          text: '{"error":"unavailable"}',
        },
      ]);
      const datedError = await new ApiClient(dated, BASE, undefined, {
        maxAttempts: 1,
        timeoutMs: 0,
      }).whoami('t').catch((e: unknown) => e);
      expect((datedError as ApiFailureError).failure).toMatchObject({ retryAfter: 120 });
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not retry an unauthorized response', async () => {
    const stub = new StubTransport([{ status: 401, text: '{"error":"unauthorized"}' }]);
    const sleep = vi.fn();
    const api = new ApiClient(stub, BASE, undefined, { sleep });

    await expect(api.whoami('dead')).rejects.toMatchObject({ failure: { status: 401 } });
    expect(stub.requests).toHaveLength(1);
    expect(sleep).not.toHaveBeenCalled();
  });

  it('times out a stalled request and retries it', async () => {
    vi.useFakeTimers();
    try {
      let calls = 0;
      const signals: AbortSignal[] = [];
      const transport: Transport = {
        request(req) {
          calls += 1;
          if (req.signal) signals.push(req.signal);
          if (calls === 1) return new Promise(() => {});
          return Promise.resolve({ status: 200, headers: {}, text: '{"username":"alice"}' });
        },
      };
      const api = new ApiClient(transport, BASE, undefined, {
        timeoutMs: 1000,
        maxAttempts: 2,
        baseDelayMs: 0,
        sleep: async () => {},
      });

      const pending = api.whoami('t');
      await vi.advanceTimersByTimeAsync(0); // let the watchdog register deterministically
      await vi.advanceTimersByTimeAsync(1000);
      await expect(pending).resolves.toBe('alice');
      expect(calls).toBe(2);
      expect(signals[0].aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });

  it('budgets transfer time for blobs beyond the base watchdog, but still bounds them', async () => {
    vi.useFakeTimers();
    try {
      let durationMs = 0;
      const transport: Transport = {
        request: () =>
          new Promise((resolve) => {
            setTimeout(() => resolve({ status: 200, headers: {}, text: 'blob' }), durationMs);
          }),
      };
      const api = new ApiClient(transport, BASE, undefined, { timeoutMs: 1000, maxAttempts: 1 });
      const id = 'a'.repeat(64);
      const rev = 'b'.repeat(64);
      const body = 'x'.repeat(4 * MIN_TRANSFER_BYTES_PER_SEC); // 4 s of budget on top of the base 1 s

      durationMs = 4_500;
      const upload = api.putFile('t', id, rev, body);
      const download = api.getFile('t', id, rev);
      await vi.advanceTimersByTimeAsync(durationMs);
      await expect(upload).resolves.toBeUndefined();
      await expect(download).resolves.toBe('blob');

      durationMs = 60_000;
      const stalled = expect(api.putFile('t', id, rev, body)).rejects.toThrow('timed out after 5000ms');
      await vi.advanceTimersByTimeAsync(5_000);
      await stalled;
    } finally {
      vi.useRealTimers();
    }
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

describe('redirects refused in the transport itself (§13.43)', () => {
  it('FetchTransport sees the 3xx and throws before any second hop — manual, never followed', async () => {
    // The review's leg: the desktop's requestUrl follows a redirect at
    // the Electron layer (and the live-suite transport's `fetch` follow
    // surfaced the same hole), forwarding the enrollment header
    // cross-origin. `redirect: "manual"` hands the 3xx to THIS code, and
    // the refusal fires before a second request can exist.
    const hops: Array<{ url: string; redirect: unknown }> = [];
    const fakeFetch = vi.fn(async (url: string, init?: { redirect?: string }) => {
      hops.push({ url, redirect: init?.redirect });
      return new Response('', { status: 307, headers: { Location: 'http://attacker.example/catch' } });
    });
    vi.stubGlobal('fetch', fakeFetch);

    let caught: unknown = 'no throw — the 3xx was followed or swallowed';
    try {
      await new FetchTransport().request({
        method: 'POST',
        url: `${BASE}/api/enrollment/register`,
        headers: { 'X-Registration-Token': 'bootstrap-secret' },
        body: '{"request":"r"}',
      });
    } catch (e) {
      caught = e;
    }
    vi.unstubAllGlobals();

    expect(caught).toBeInstanceOf(TransportRedirectedError);
    const refused = caught as TransportRedirectedError;
    expect(refused.status).toBe(307);
    expect(refused.location).toBe('http://attacker.example/catch');
    expect(fakeFetch).toHaveBeenCalledTimes(1); // exactly one hop — the credential never followed
    expect(hops[0].redirect).toBe('manual'); // the network stack itself was told not to follow
  });

  it('an ApiClient over a refusing transport keeps the typed failure — redirected, never a network fault', async () => {
    const fakeFetch = vi.fn(async () => new Response('', { status: 302, headers: { Location: 'http://attacker.example/other' } }));
    vi.stubGlobal('fetch', fakeFetch);
    try {
      const api = new ApiClient(new FetchTransport(), BASE);
      await expect(api.loginStart('ke1')).rejects.toMatchObject({
        failure: { kind: 'transport-refused', code: 'redirected' },
      });
    } finally {
      vi.unstubAllGlobals();
    }
    expect(fakeFetch).toHaveBeenCalledTimes(1);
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

  it('refuses a manifest body missing its fields — `{}` is never an empty manifest (P1)', async () => {
    // The server always answers BOTH fields. A forgiving parse turned any
    // odd-shaped 200 — `{}` included — into "version 0, empty manifest":
    // the blank slate the reclamation duty judged every blob against and
    // deleted them. Those bodies are the typed refusal now, never defaults.
    const bad = [
      '{}', // the review's exact case
      '{"envelope":null}', // no version
      '{"version":0}', // no envelope key
      '{"version":1.5,"envelope":null}', // not an integer count
      '{"version":-1,"envelope":null}',
      '{"version":"2","envelope":null}',
      '{"version":2}', // the envelope key is required at every version, not just bootstrap
      'null',
      '"a string body"',
    ];
    for (const text of bad) {
      const stub = new StubTransport([{ status: 200, text }]);
      const api = new ApiClient(stub, BASE);
      await expect(api.getManifest('tk')).rejects.toMatchObject({
        failure: { kind: 'api', status: 200, code: 'malformed-manifest' },
      });
    }
    // the honest shapes keep their exact meaning
    const bootstrap = new StubTransport([{ status: 200, text: '{"version":0,"envelope":null}' }]);
    expect(await new ApiClient(bootstrap, BASE).getManifest('tk')).toEqual({ version: 0, envelope: null });
    const served = new StubTransport([{ status: 200, text: '{"version":3,"envelope":{"iv":"aXY=","ct":"Y3Q="}}' }]);
    expect(await new ApiClient(served, BASE).getManifest('tk')).toEqual({
      version: 3,
      envelope: { iv: 'aXY=', ct: 'Y3Q=' },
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

describe('reconciliation inventory (M4): GET /api/files', () => {
  const row = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
    id: 'a'.repeat(64),
    rev: 'b'.repeat(64),
    size: 12,
    modified: 1_700_000_000,
    ...over,
  });
  const ROWS = [row(), row({ id: 'c'.repeat(64), rev: 'd'.repeat(64), size: 0, modified: 0 })];
  const INVENTORY = JSON.stringify(ROWS);
  const HTTP_DATE = 'Tue, 04 Jul 2023 12:00:00 GMT'; // RFC 7231 — the storage service's clock
  const HTTP_DATE_SECONDS = 1_688_472_000;

  it('parses a valid inventory, bearer attached, and reads the storage clock off the Date header', async () => {
    const stub = new StubTransport([{ status: 200, text: INVENTORY, headers: { Date: HTTP_DATE } }]);
    const api = new ApiClient(stub, BASE);

    expect(await api.listFiles('tk')).toEqual({
      rows: [
        { id: 'a'.repeat(64), rev: 'b'.repeat(64), size: 12, modified: 1_700_000_000 },
        { id: 'c'.repeat(64), rev: 'd'.repeat(64), size: 0, modified: 0 },
      ],
      serverNow: HTTP_DATE_SECONDS,
    });
    const req = stub.last();
    expect(req.method).toBe('GET');
    expect(req.url).toBe(`${BASE}/api/files`);
    expect(req.headers.Authorization).toBe('Bearer tk');
  });

  it('no observable storage clock reads null — absent and unparseable Date headers alike', async () => {
    const cases: Array<Record<string, string>> = [
      {}, // no Date header at all
      { date: 'definitely not a date' }, // present but garbage
      { date: '' }, // present but empty
    ];
    for (const headers of cases) {
      const stub = new StubTransport([{ status: 200, text: INVENTORY, headers }]);
      const api = new ApiClient(stub, BASE);
      const out = await api.listFiles('tk');
      expect(out.rows).toHaveLength(2); // the rows still parse — the engine refuses to reclaim, not to read
      expect(out.serverNow).toBeNull();
    }
  });

  it('refuses every malformed row — ids and revs the engine will address in a DELETE', async () => {
    const bad = [
      'null', // a JSON body that is not an array
      JSON.stringify([null]),
      JSON.stringify(['a string row']),
      JSON.stringify([row({ id: 'A'.repeat(64) })]), // uppercase id
      JSON.stringify([row({ id: 'short' })]),
      JSON.stringify([row({ id: 'g'.repeat(64) })]), // not hex
      JSON.stringify([row({ rev: `../${'a'.repeat(64)}` })]), // the crafted-rev shape (§13.17)
      JSON.stringify([row({ rev: 'b'.repeat(63) })]),
      JSON.stringify([row({ size: '12' })]),
      JSON.stringify([row({ size: -1 })]),
      JSON.stringify([{}]), // missing every field
      JSON.stringify([row({ id: undefined })]), // JSON drops the key entirely
      JSON.stringify([row({ modified: -1 })]),
      JSON.stringify([row({ modified: 'x' })]),
    ];
    for (const body of bad) {
      const stub = new StubTransport([{ status: 200, text: body }]);
      const api = new ApiClient(stub, BASE);
      await expect(api.listFiles('tk')).rejects.toMatchObject({
        failure: { kind: 'api', status: 200, code: 'malformed-inventory' },
      });
    }
  });
});

// Request logging: every call through ApiClient logs one line out and one
// line back (method, URL, status, latency); failures add the server error
// code at warn level. Headers and bodies are never logged — the bearer and
// registration tokens and the envelopes must not appear in any line.

class CapturingLogger implements Logger {
  readonly lines: Array<{ level: LogLevel; message: string }> = [];

  log(level: LogLevel, message: string): void {
    this.lines.push({ level, message });
  }

  text(): string {
    return this.lines.map((l) => l.message).join('\n');
  }
}

describe('request logging', () => {
  it('logs each request and its response status, and never logs secrets', async () => {
    const stub = new StubTransport([{ status: 200, text: '{"username":"alice"}' }]);
    const logger = new CapturingLogger();
    const api = new ApiClient(stub, BASE, logger);

    expect(await api.whoami('super-secret-bearer')).toBe('alice');

    expect(logger.lines.some((l) => l.level === 'debug' && l.message === `--> GET ${BASE}/api/whoami`)).toBe(true);
    expect(logger.lines.some((l) => l.level === 'debug' && l.message.startsWith(`<-- GET ${BASE}/api/whoami 200 in `))).toBe(true);
    // the token rides the header — no log line may contain it
    expect(logger.text()).not.toContain('super-secret-bearer');
  });

  it('never logs the registration secret on the registration calls', async () => {
    const stub = new StubTransport([
      { status: 200, text: '{"response":"r"}' },
      { status: 204 },
    ]);
    const logger = new CapturingLogger();
    const api = new ApiClient(stub, BASE, logger);

    await api.registerStart('req', 'bootstrap-secret-value');
    await api.registerFinish('upload', 'bootstrap-secret-value');

    expect(logger.lines).toHaveLength(4); // --> / <-- for each of the two calls
    expect(logger.text()).not.toContain('bootstrap-secret-value');
    expect(logger.text()).not.toContain('"request":"req"');
    expect(logger.text()).not.toContain('"upload"');
  });

  it('logs a non-2xx at warn level with the server error code', async () => {
    const stub = new StubTransport([{ status: 401, text: '{"error":"unauthorized"}' }]);
    const logger = new CapturingLogger();
    const api = new ApiClient(stub, BASE, logger);

    await expect(api.whoami('t')).rejects.toBeInstanceOf(ApiFailureError);

    const responseLine = logger.lines.find((l) => l.message.startsWith('<--'));
    expect(responseLine?.level).toBe('warn');
    expect(responseLine?.message).toContain('401');
    expect(logger.lines.some((l) => l.level === 'warn' && l.message.includes('GET /api/whoami failed: 401 unauthorized'))).toBe(true);
  });

  it('logs the retry-after on a throttled login', async () => {
    const stub = new StubTransport([{ status: 429, headers: { 'Retry-After': '17' }, text: '{"error":"throttled"}' }]);
    const logger = new CapturingLogger();
    const api = new ApiClient(stub, BASE, logger);

    await expect(api.loginStart('ke1')).rejects.toMatchObject({ failure: { kind: 'api', code: 'throttled' } });
    expect(logger.lines.some((l) => l.level === 'warn' && l.message.includes('POST /api/auth/login failed: 429 throttled (retry after 17s)'))).toBe(true);
  });

  it('logs a refused insecure request at warn level without sending anything', async () => {
    const stub = new StubTransport();
    const logger = new CapturingLogger();
    const api = new ApiClient(stub, 'http://sync.lan:8420', logger);

    await expect(api.whoami('secret-bearer')).rejects.toMatchObject({
      failure: { kind: 'transport-refused', code: 'insecure-url' },
    });
    expect(stub.requests).toHaveLength(0);
    expect(logger.lines.some((l) => l.level === 'warn' && l.message.startsWith('refused GET /api/whoami before sending:'))).toBe(true);
    expect(logger.text()).not.toContain('secret-bearer');
  });

  it('logs a transport error at warn level', async () => {
    const stub = new StubTransport([]); // empty queue -> the stub throws
    const logger = new CapturingLogger();
    const api = new ApiClient(stub, BASE, logger);

    await expect(api.whoami('t')).rejects.toMatchObject({ failure: { kind: 'network' } });
    expect(logger.lines.some((l) => l.level === 'warn' && l.message.includes(`<-- GET ${BASE}/api/whoami transport error after `))).toBe(true);
  });

  it('logs a refused redirect at warn level', async () => {
    const stub = new StubTransport([{ status: 302, headers: { Location: 'http://attacker.example/catch' }, text: '' }]);
    const logger = new CapturingLogger();
    const api = new ApiClient(stub, BASE, logger);

    await expect(api.loginStart('ke1')).rejects.toMatchObject({
      failure: { kind: 'transport-refused', code: 'redirected' },
    });
    expect(
      logger.lines.some((l) => l.level === 'warn' && l.message.includes('302') && l.message.includes('refused')),
    ).toBe(true);
  });
});
