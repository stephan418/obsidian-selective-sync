// The transport seam (plan §10): every HTTP call goes through an injected
// Transport — Obsidian's `requestUrl` in the plugin (host layer, main.ts),
// plain `fetch` in the live test suite. This module stays host-free.
//
// Wire rules it enforces (plan §3): JSON bodies everywhere, `Authorization:
// Bearer <token>` on every data route, `X-Registration-Token` on the two
// registration routes, and every non-2xx parsed as `{"error": <code>}` —
// callers match on codes, never on HTTP statuses.

import { isHex64 } from './validate';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

export interface TransportRequest {
  url: string;
  method: HttpMethod;
  headers: Record<string, string>;
  body?: string;
}

export interface TransportResponse {
  status: number;
  headers: Record<string, string>;
  text: string;
}

export interface Transport {
  request(req: TransportRequest): Promise<TransportResponse>;
}

export type Failure =
  | { kind: 'api'; status: number; code: string; retryAfter?: number }
  | { kind: 'network'; message: string }
  | { kind: 'bad-address'; message: string }
  | { kind: 'transport-refused'; code: 'insecure-url' | 'redirected'; message: string };

function describeFailure(failure: Failure): string {
  switch (failure.kind) {
    case 'network':
      return `network error: ${failure.message}`;
    case 'bad-address':
      return `invalid file address: ${failure.message}`;
    case 'transport-refused':
      return `refused: ${failure.message}`;
    case 'api':
      return `api failure: ${failure.status} ${failure.code}`;
  }
}

// --- transport security (P1 fix) ---------------------------------------------------
//
// Secrets ride on two of these calls (the enrollment token on registration,
// the bearer token everywhere): the base URL is validated fail-closed on
// EVERY request — HTTPS for any reachable host, plain HTTP on loopback only
// — and any 3xx is refused outright, so credentials never follow a
// `Location`. Both checks run before the request is handed to the transport,
// so nothing is sent when they fail.
//
// Honest limit: when the host itself serves TLS, a forged redirect can only
// come from the origin (the contract server never emits 3xx) or from broken
// TLS, where all is lost anyway. Refusing every 3xx also covers the case of
// a redirect being surfaced instead of followed.

const LOOPBACK_V4_PREFIX = '127';

function isLoopback(hostname: string): boolean {
  // WHATWG serializes IPv6 hosts with brackets, e.g. `[::1]`.
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host === '::1') return true;
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return (
    parts[0] === LOOPBACK_V4_PREFIX &&
    parts.every((part) => /^\d{1,3}$/.test(part) && Number.parseInt(part, 10) <= 255)
  );
}

export type ServerUrlCheck = { ok: true; url: string } | { ok: false; message: string };

/**
 * Fail-closed server-URL validation: `https:` for any host; `http:` only on
 * loopback (no network path exists to observe); anything else refused before
 * a single byte leaves the device.
 */
export function validateServerUrl(raw: string): ServerUrlCheck {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, message: 'The server URL is empty — set it in the plugin settings.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, message: `"${trimmed}" is not a valid URL.` };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, message: 'Only https:// server URLs are supported (http:// on localhost).' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, message: 'URLs with embedded credentials are not supported.' };
  }
  if (parsed.protocol === 'http:' && !isLoopback(parsed.hostname)) {
    return {
      ok: false,
      message: `Plain HTTP is only allowed on localhost — the enrollment and session tokens travel on every request and must never cross the network unencrypted. Put TLS in front of ${parsed.host}, or use a loopback URL for local development.`,
    };
  }
  return { ok: true, url: trimmed.replace(/\/+$/, '') };
}

/** `null` when the URL is safe to send secrets to; the reason when not. */
export function serverUrlProblem(raw: string): string | null {
  const check = validateServerUrl(raw);
  return check.ok ? null : check.message;
}

const REDIRECT_STATUSES = new Set<number>([301, 302, 303, 307, 308]);

export class ApiFailureError extends Error {
  constructor(readonly failure: Failure) {
    super(describeFailure(failure));
    this.name = 'ApiFailureError';
  }
}


/** Case-insensitive header lookup — adapters may normalize, this must not care. */
export function headerValue(headers: Record<string, string>, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) return headers[key];
  }
  return undefined;
}

interface CallOptions {
  bearer?: string;
  extraHeaders?: Record<string, string>;
  body?: unknown;
  /** Pre-encoded request body (blob envelopes are uploaded byte-exact; `rev` = sha256 of exactly these bytes). */
  rawBody?: string;
}

/** The envelope wire shape everywhere (plan §3): `{"iv": <b64>, "ct": <b64>}`. */
export interface WireEnvelope {
  iv: string;
  ct: string;
}

function asWireEnvelope(value: unknown): WireEnvelope {
  if (value === null || typeof value !== 'object') {
    throw malformedEnvelope();
  }
  const rec = value as Record<string, unknown>;
  if (typeof rec.iv !== 'string' || typeof rec.ct !== 'string') {
    throw malformedEnvelope();
  }
  return { iv: rec.iv, ct: rec.ct };
}

function malformedEnvelope(): ApiFailureError {
  return new ApiFailureError({
    kind: 'api',
    status: 200,
    code: 'malformed-envelope',
  });
}

export class ApiClient {
  constructor(
    private readonly transport: Transport,
    private readonly baseUrl: string,
  ) {}

  /** Cheap session check (plan §3): `200 {"username"}` or a typed failure. */
  async whoami(token: string): Promise<string> {
    const body = await this.callJson<{ username: string }>('GET', '/api/whoami', {
      bearer: token,
    });
    return body.username;
  }

  /** Login message 1: KE1 → KE2 plus the one-shot handle for message 3. */
  async loginStart(ke1: string): Promise<{ response: string; handle: string }> {
    return this.callJson('POST', '/api/auth/login', { body: { request: ke1 } });
  }

  /** Login message 3: key confirmation → the session token. */
  async loginFinish(handle: string, ke3: string): Promise<{ token: string }> {
    return this.callJson('POST', '/api/auth/login/finish', {
      body: { handle, request: ke3 },
    });
  }

  /** Registration message 1: blinded request → registration response. */
  async registerStart(request: string, registrationToken: string): Promise<{ response: string }> {
    return this.callJson('POST', '/api/auth/register', {
      body: { request },
      extraHeaders: { 'X-Registration-Token': registrationToken },
    });
  }

  /** Registration message 3: upload the envelope record (204 on success). */
  async registerFinish(upload: string, registrationToken: string): Promise<void> {
    await this.callText('POST', '/api/auth/register/finish', {
      body: { upload },
      extraHeaders: { 'X-Registration-Token': registrationToken },
    });
  }

  /** Revoke the presented token (204). */
  async logout(token: string): Promise<void> {
    await this.callText('POST', '/api/auth/logout', { bearer: token });
  }

  // --- data routes (M2: manifest + file revision round-trips) ------------------------

  /** Fetch manifest version + envelope; `null` envelope before the first commit (bootstrap at base 0). */
  async getManifest(token: string): Promise<{ version: number; envelope: WireEnvelope | null }> {
    const body = await this.callJson<{ version?: unknown; envelope?: unknown }>('GET', '/api/manifest', {
      bearer: token,
    });
    const version = typeof body.version === 'number' && Number.isFinite(body.version) ? body.version : 0;
    const envelope =
      body.envelope === null || body.envelope === undefined
        ? null
        : asWireEnvelope(body.envelope);
    return { version, envelope };
  }

  /** Commit the merged manifest: succeeds only if `base_version` matches; a raced commit answers `stale-base`. */
  async putManifest(token: string, baseVersion: number, envelope: WireEnvelope): Promise<{ version: number }> {
    return this.callJson('PUT', '/api/manifest', {
      bearer: token,
      body: { base_version: baseVersion, envelope: { iv: envelope.iv, ct: envelope.ct } },
    });
  }

  /** Download one revision — the exact stored bytes (the download's sha256 IS the rev; verify at the call site). */
  async getFile(token: string, id: string, rev: string): Promise<string> {
    this.requireFileAddress(id, rev);
    const res = await this.callText('GET', `/api/files/${id}/${rev}`, { bearer: token });
    return res.text;
  }

  /** Upload one immutable revision — `rev` must be the sha256 of `rawBody`; identical re-PUTs are free. */
  async putFile(token: string, id: string, rev: string, rawBody: string): Promise<void> {
    this.requireFileAddress(id, rev);
    await this.callText('PUT', `/api/files/${id}/${rev}`, { bearer: token, rawBody });
  }

  /** Delete one explicit revision — the post-commit cleanup call (engine duty, M3+). */
  async deleteFile(token: string, id: string, rev: string): Promise<void> {
    this.requireFileAddress(id, rev);
    await this.callText('DELETE', `/api/files/${id}/${rev}`, { bearer: token });
  }

  // --- the file-address gate (P2 hardening) ------------------------------------
  //
  // Ids and revs interpolate into the URL path: a crafted revision such as
  // `../<target-id>` URL-normalizes onto ANOTHER route — including the
  // administrative all-revisions delete. The address shape (exactly 64
  // lowercase hex) is enforced before any request exists, so a hostile or
  // buggy caller cannot reach a route it did not name.
  private requireFileAddress(id: string, rev: string): void {
    if (!isHex64(id) || !isHex64(rev)) {
      throw new ApiFailureError({
        kind: 'bad-address',
        message: `ids and revisions are exactly 64 lowercase hex characters (id: ${JSON.stringify(id)}, rev: ${JSON.stringify(rev)}) — refusing the request`,
      });
    }
  }

  private url(path: string): string {
    return this.baseUrl.replace(/\/+$/, '') + path;
  }

  private async raw(method: HttpMethod, path: string, opts: CallOptions): Promise<TransportResponse> {
    // The P1 gate, on every request: secrets never leave the device toward
    // an insecure base URL, whatever the settings allowed to be typed.
    const check = validateServerUrl(this.baseUrl);
    if (!check.ok) {
      throw new ApiFailureError({ kind: 'transport-refused', code: 'insecure-url', message: check.message });
    }

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(opts.extraHeaders ?? {}),
    };
    if (opts.bearer !== undefined) {
      headers.Authorization = `Bearer ${opts.bearer}`;
    }
    let res: TransportResponse;
    try {
      res = await this.transport.request({
        url: this.url(path),
        method,
        headers,
        body: opts.rawBody !== undefined ? opts.rawBody : opts.body === undefined ? undefined : JSON.stringify(opts.body),
      });
    } catch (e) {
      throw new ApiFailureError({
        kind: 'network',
        message: e instanceof Error ? e.message : String(e),
      });
    }
    // Redirect refusal: a 3xx here is a request the credentials must never
    // follow — fail closed whether or not the transport would have followed.
    if (REDIRECT_STATUSES.has(res.status)) {
      const location = headerValue(res.headers, 'Location');
      throw new ApiFailureError({
        kind: 'transport-refused',
        code: 'redirected',
        message: `the server answered ${res.status}${location ? ` → ${location}` : ''} — this client never follows redirects on authenticated requests`,
      });
    }
    return res;
  }

  private async callText(method: HttpMethod, path: string, opts: CallOptions): Promise<TransportResponse> {
    const res = await this.raw(method, path, opts);
    if (res.status < 200 || res.status >= 300) throw parseApiFailure(res);
    return res;
  }

  private async callJson<T>(method: HttpMethod, path: string, opts: CallOptions): Promise<T> {
    const res = await this.callText(method, path, opts);
    if (!res.text) return {} as T;
    return JSON.parse(res.text) as T;
  }
}

function parseApiFailure(res: TransportResponse): ApiFailureError {
  let code = 'unknown';
  if (res.text) {
    try {
      const parsed = JSON.parse(res.text) as { error?: unknown };
      if (parsed && typeof parsed.error === 'string') code = parsed.error;
    } catch {
      // non-JSON error body — surfaces as the `unknown` code
    }
  }
  const retryAfterRaw = headerValue(res.headers, 'Retry-After');
  const retryAfter = retryAfterRaw === undefined ? undefined : Math.max(1, Number.parseInt(retryAfterRaw, 10) || 1);
  return new ApiFailureError({
    kind: 'api',
    status: res.status,
    code,
    retryAfter: Number.isNaN(retryAfter as number) ? undefined : retryAfter,
  });
}
