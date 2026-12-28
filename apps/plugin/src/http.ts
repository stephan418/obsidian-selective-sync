// The transport seam (plan §10): every HTTP call goes through an injected
// Transport — Obsidian's `requestUrl` in the plugin (host layer, main.ts),
// plain `fetch` in the live test suite. This module stays host-free.
//
// Wire rules it enforces (plan §3): JSON bodies everywhere, `Authorization:
// Bearer <token>` on every data route, `X-Registration-Token` on the two
// registration routes, and every non-2xx parsed as `{"error": <code>}` —
// callers match on codes, never on HTTP statuses.

import { Logger, consoleLogger } from './log';
import { isHex64 } from './validate';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

export interface TransportRequest {
  url: string;
  method: HttpMethod;
  headers: Record<string, string>;
  body?: string;
  /** Inactivity limit for hosts that can observe socket progress; ApiClient's watchdog bounds the whole request. */
  timeoutMs?: number;
  /** Aborted when the ApiClient watchdog fires; transports that can cancel should honor it. */
  signal?: AbortSignal;
}

export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
/** Login can wait for an image pull and S3 initialization after scale-to-zero. */
export const COLD_START_REQUEST_TIMEOUT_MS = 120_000;

/**
 * The slowest link a blob transfer is budgeted for (about 1 Mbps). The
 * watchdog cannot see progress, so its deadline grows with the bytes moved.
 */
export const MIN_TRANSFER_BYTES_PER_SEC = 128 * 1024;
/** Download sizes are unknown up front: budget for the server's default MAX_FILE_BYTES. */
export const MAX_DOWNLOAD_BUDGET_BYTES = 25 * 1024 * 1024;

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

export interface RetryOptions {
  /** Total attempts, including the initial request. */
  maxAttempts?: number;
  baseDelayMs?: number;
  /** Maximum automatic retry delay; longer server-directed waits are surfaced, not slept or shortened. */
  maxDelayMs?: number;
  /** Injectable for deterministic backoff tests. */
  sleep?: (milliseconds: number) => Promise<void>;
}

export interface ApiClientOptions extends RetryOptions {
  /** Watchdog base, extended by the transfer budget of blob bodies. 0 disables it; the default is 30 seconds. */
  timeoutMs?: number;
}

function describeFailure(failure: Failure): string {
  switch (failure.kind) {
    case 'network':
      return `network error: ${failure.message}`;
    case 'bad-address':
      return `invalid file address: ${failure.message}`;
    case 'transport-refused':
      return `refused: ${failure.message}`;
    case 'api': {
      const retry = failure.retryAfter === undefined ? '' : `; retry after ${failure.retryAfter}s`;
      return `api failure: ${failure.status} ${failure.code}${retry}`;
    }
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

/**
 * The endpoint identity (review P1): trailing-slash-normalized, exactly
 * the shape the issuer binding and the OPAQUE SYNC_SERVER_ID compare
 * against — `https://host` and `https://host/` are the same server, and
 * every binding check in the plugin answers with this one rule.
 */
export function normalizeServerUrl(raw: string): string {
  return raw.replace(/\/+$/, '');
}

export const REDIRECT_STATUSES = new Set<number>([301, 302, 303, 307, 308]);

/**
 * A 3xx refused by the TRANSPORT itself (§13.43): the desktop host's
 * `requestUrl` follows redirects Electron-side (`redirect: "follow"`)
 * before any status reaches the plugin, so the client-level refusal
 * never fires for them — and the enrollment credentials ride the
 * followed hop. Transports that can surface the 3xx (the Node HTTP
 * desktop transport, the live-suite fetch with `redirect: "manual"`)
 * throw this the moment they see one: nothing is followed, nothing is
 * forwarded. The ApiClient's refusal stays as belt-and-suspenders for
 * any transport that surfaces a 3xx without refusing.
 */
export class TransportRedirectedError extends Error {
  constructor(readonly status: number, readonly location: string | null) {
    super(`the transport refused a redirect (HTTP ${status}${location ? ` → ${location}` : ''}) — credentials never follow one`);
    this.name = 'TransportRedirectedError';
  }
}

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
  /** Auth/registration routes opt out; their own state machines own retries. */
  retry?: boolean;
  /** Response bytes to budget transfer time for, on top of the request body. */
  downloadBudgetBytes?: number;
}

/** The envelope wire shape everywhere (plan §3): `{"iv": <b64>, "ct": <b64>}`. */
export interface WireEnvelope {
  iv: string;
  ct: string;
}

/** One stored revision in the reconciliation inventory (root §8): root §10's `GET /api/files` shape. */
export interface StoredRevision {
  id: string;
  rev: string;
  size: number;
  /** Wall-clock seconds of the upload. */
  modified: number;
}

/**
 * The reconciliation inventory together with the storage service's own
 * clock, read off the response's `Date` header in the same exchange that
 * listed the stamps. The reclaim grace window may be measured ONLY against
 * this clock (review P1): a device clock a day ahead must not see another
 * device's fresh upload as a day old and delete it before its commit lands.
 * `serverNow` is null when the header is absent or unparseable — then the
 * engine performs no reclamation at all, rather than substitute any client
 * clock.
 */
export interface ServerInventory {
  rows: StoredRevision[];
  /** The storage service's clock, unix seconds — null when unobservable. */
  serverNow: number | null;
}

/** The storage clock off a response's `Date` header (RFC 7231); null when unobservable. */
function serverClock(headers: Record<string, string>): number | null {
  const raw = headerValue(headers, 'date');
  if (raw === undefined || raw.length === 0) return null;
  const at = Date.parse(raw);
  if (!Number.isFinite(at)) return null;
  return Math.floor(at / 1000);
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function malformedInventory(): ApiFailureError {
  return new ApiFailureError({
    kind: 'api',
    status: 200,
    code: 'malformed-inventory',
  });
}

function malformedManifest(): ApiFailureError {
  return new ApiFailureError({
    kind: 'api',
    status: 200,
    code: 'malformed-manifest',
  });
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
  private readonly maxAttempts: number;
  private readonly baseDelayMs: number;
  private readonly maxDelayMs: number;
  private readonly sleep: (milliseconds: number) => Promise<void>;
  private readonly timeoutMs: number;

  constructor(
    private readonly transport: Transport,
    private readonly baseUrl: string,
    private readonly logger: Logger = consoleLogger,
    options: ApiClientOptions = {},
  ) {
    this.maxAttempts = Math.max(1, Math.floor(options.maxAttempts ?? 3));
    this.baseDelayMs = Math.max(0, options.baseDelayMs ?? 250);
    this.maxDelayMs = Math.max(this.baseDelayMs, options.maxDelayMs ?? 30_000);
    this.sleep = options.sleep ?? ((milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds)));
    this.timeoutMs = Math.max(0, options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS);
  }

  /** Cheap session check (plan §3): `200 {"username"}` or a typed failure. */
  async whoami(token: string): Promise<string> {
    const body = await this.callJson<{ username: string }>('GET', '/api/whoami', {
      bearer: token,
    });
    return body.username;
  }

  /** Login message 1: KE1 → KE2 plus the one-shot handle for message 3. */
  async loginStart(ke1: string): Promise<{ response: string; handle: string }> {
    return this.callJson('POST', '/api/auth/login', { body: { request: ke1 }, retry: false });
  }

  /** Login message 3: key confirmation → the session token. */
  async loginFinish(handle: string, ke3: string): Promise<{ token: string }> {
    return this.callJson('POST', '/api/auth/login/finish', {
      body: { handle, request: ke3 },
      retry: false,
    });
  }

  /** Registration message 1: blinded request → registration response. */
  async registerStart(request: string, registrationToken: string): Promise<{ response: string }> {
    return this.callJson('POST', '/api/auth/register', {
      body: { request },
      extraHeaders: { 'X-Registration-Token': registrationToken },
      retry: false,
    });
  }

  /** Registration message 3: upload the envelope record (204 on success). */
  async registerFinish(upload: string, registrationToken: string): Promise<void> {
    await this.callText('POST', '/api/auth/register/finish', {
      body: { upload },
      extraHeaders: { 'X-Registration-Token': registrationToken },
      retry: false,
    });
  }

  /** Revoke the presented token (204). */
  async logout(token: string): Promise<void> {
    await this.callText('POST', '/api/auth/logout', { bearer: token });
  }

  // --- data routes (M2: manifest + file revision round-trips) ------------------------

  /** Fetch manifest version + envelope; `null` envelope before the first commit (bootstrap at base 0). */
  async getManifest(token: string): Promise<{ version: number; envelope: WireEnvelope | null }> {
    const body = await this.callJson<unknown>('GET', '/api/manifest', {
      bearer: token,
    });
    // The server always answers BOTH fields — `{version: N, envelope: e|null}`.
    // Anything less is not a manifest: `{}` parsed as "version 0, empty" would
    // hand the reclamation duty a blank slate to judge every blob against
    // (review P1) — a successful odd-shaped response is refused, never
    // filled in with defaults. The version must be a u64-shaped count; the
    // envelope key must exist (null is honest bootstrap; absent is malformed).
    const rec = body !== null && typeof body === 'object' ? (body as Record<string, unknown>) : {};
    if (
      typeof rec.version !== 'number' ||
      !Number.isInteger(rec.version) ||
      rec.version < 0 ||
      !('envelope' in rec)
    ) {
      throw malformedManifest();
    }
    const envelope = rec.envelope === null ? null : asWireEnvelope(rec.envelope);
    return { version: rec.version, envelope };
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
    const res = await this.callText('GET', `/api/files/${id}/${rev}`, {
      bearer: token,
      downloadBudgetBytes: MAX_DOWNLOAD_BUDGET_BYTES,
    });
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

  // --- the reconciliation inventory (root §8, engine duty M4) --------------------

  /** One stored revision as the server reports it (unix-second `modified`). */
  async listFiles(token: string): Promise<ServerInventory> {
    const res = await this.callText('GET', '/api/files', { bearer: token });
    const body: unknown = res.text ? JSON.parse(res.text) : {};
    if (!Array.isArray(body)) {
      throw malformedInventory();
    }
    const out: StoredRevision[] = [];
    for (const row of body) {
      const rec = row !== null && typeof row === 'object' ? (row as Record<string, unknown>) : {};
      if (
        typeof rec.id !== 'string' ||
        typeof rec.rev !== 'string' ||
        !isHex64(rec.id) ||
        !isHex64(rec.rev) ||
        !isCount(rec.size) ||
        !isCount(rec.modified)
      ) {
        // Same defense as the manifest decoder (§13.17): the inventory
        // names blobs the engine will address — a malformed row would
        // smuggle a crafted id into a DELETE.
        throw malformedInventory();
      }
      out.push({ id: rec.id, rev: rec.rev, size: rec.size, modified: rec.modified });
    }
    return { rows: out, serverNow: serverClock(res.headers) };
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

  private async requestWithTimeout(req: TransportRequest, downloadBudgetBytes: number): Promise<TransportResponse> {
    if (this.timeoutMs === 0) return this.transport.request(req);

    // Bodies are JSON around base64 (ASCII), so length is the byte count.
    const transferBytes = (req.body?.length ?? 0) + downloadBudgetBytes;
    const deadlineMs = this.timeoutMs + Math.ceil((transferBytes / MIN_TRANSFER_BYTES_PER_SEC) * 1000);

    const controller = new AbortController();
    const forwardAbort = () => controller.abort();
    if (req.signal?.aborted) controller.abort();
    else req.signal?.addEventListener('abort', forwardAbort, { once: true });
    const request = { ...req, signal: controller.signal };
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        // Reject first so callers get the watchdog's useful error even when
        // the transport's abort listener rejects synchronously as well.
        reject(new Error(`request timed out after ${deadlineMs}ms`));
        controller.abort();
      }, deadlineMs);
    });
    try {
      return await Promise.race([this.transport.request(request), timeout]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      req.signal?.removeEventListener('abort', forwardAbort);
    }
  }

  private async raw(method: HttpMethod, path: string, opts: CallOptions): Promise<TransportResponse> {
    // The P1 gate, on every request: secrets never leave the device toward
    // an insecure base URL, whatever the settings allowed to be typed.
    const check = validateServerUrl(this.baseUrl);
    if (!check.ok) {
      this.logger.log('warn', `refused ${method} ${path} before sending: ${check.message}`);
      throw new ApiFailureError({ kind: 'transport-refused', code: 'insecure-url', message: check.message });
    }

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(opts.extraHeaders ?? {}),
    };
    if (opts.bearer !== undefined) {
      headers.Authorization = `Bearer ${opts.bearer}`;
    }
    // Request logging: one line out, one line back — method + URL only, never
    // headers (bearer/registration tokens) or bodies (envelopes). The URL is
    // safe: validateServerUrl above refuses any URL with embedded credentials.
    const url = this.url(path);
    const startedAt = Date.now();
    this.logger.log('debug', `--> ${method} ${url}`);
    let res: TransportResponse;
    try {
      res = await this.requestWithTimeout({
        url,
        method,
        headers,
        body: opts.rawBody !== undefined ? opts.rawBody : opts.body === undefined ? undefined : JSON.stringify(opts.body),
        timeoutMs: this.timeoutMs,
      }, opts.downloadBudgetBytes ?? 0);
    } catch (e) {
      this.logger.log('warn', `<-- ${method} ${url} transport error after ${Date.now() - startedAt} ms: ${e instanceof Error ? e.message : String(e)}`);
      // §13.43: an in-transport refusal keeps its typed shape — the
      // transport refused the redirect BEFORE any second hop, and the
      // caller sees `redirected`, never an unrelated network fault.
      if (e instanceof TransportRedirectedError) {
        throw new ApiFailureError({ kind: 'transport-refused', code: 'redirected', message: e.message });
      }
      throw new ApiFailureError({
        kind: 'network',
        message: e instanceof Error ? e.message : String(e),
      });
    }
    // Redirect refusal: a 3xx here is a request the credentials must never
    // follow — fail closed whether or not the transport would have followed.
    if (REDIRECT_STATUSES.has(res.status)) {
      const location = headerValue(res.headers, 'Location');
      this.logger.log('warn', `<-- ${method} ${url} ${res.status}${location ? ` → ${location}` : ''} refused — redirects are never followed`);
      throw new ApiFailureError({
        kind: 'transport-refused',
        code: 'redirected',
        message: `the server answered ${res.status}${location ? ` → ${location}` : ''} — this client never follows redirects on authenticated requests`,
      });
    }
    this.logger.log(res.status < 400 ? 'debug' : 'warn', `<-- ${method} ${url} ${res.status} in ${Date.now() - startedAt} ms`);
    return res;
  }

  private async callText(method: HttpMethod, path: string, opts: CallOptions): Promise<TransportResponse> {
    const attempts = opts.retry === false ? 1 : this.maxAttempts;

    for (let attempt = 0; attempt < attempts; attempt++) {
      let failure: ApiFailureError;
      try {
        const res = await this.raw(method, path, opts);
        if (res.status >= 200 && res.status < 300) return res;
        failure = parseApiFailure(res);
      } catch (error) {
        if (!(error instanceof ApiFailureError)) throw error;
        failure = error;
      }

      if (attempt + 1 < attempts && isRetryableFailure(failure.failure)) {
        const delay = this.retryDelay(failure.failure, attempt);
        if (delay !== null) {
          await this.sleep(delay);
          continue;
        }
        // The origin asked us to wait longer than this client will ever
        // sleep automatically. Surface that instruction instead of either
        // parking the plugin for weeks or retrying earlier than requested.
      }
      if (failure.failure.kind === 'api') {
        const retry = failure.failure.retryAfter !== undefined ? ` (retry after ${failure.failure.retryAfter}s)` : '';
        this.logger.log('warn', `${method} ${path} failed: ${failure.failure.status} ${failure.failure.code}${retry}`);
      }
      throw failure;
    }

    throw new Error('retry loop exhausted without a result');
  }

  /** Null means the server-directed delay exceeds the automatic-wait cap. */
  private retryDelay(failure: Failure, attempt: number): number | null {
    const exponential = Math.min(this.maxDelayMs, this.baseDelayMs * 2 ** attempt);
    if (failure.kind === 'api' && failure.retryAfter !== undefined) {
      const serverDelay = failure.retryAfter * 1000;
      if (!Number.isFinite(serverDelay) || serverDelay > this.maxDelayMs) return null;
      return Math.max(exponential, serverDelay);
    }
    return exponential;
  }

  private async callJson<T>(method: HttpMethod, path: string, opts: CallOptions): Promise<T> {
    const res = await this.callText(method, path, opts);
    if (!res.text) return {} as T;
    return JSON.parse(res.text) as T;
  }
}

function isRetryableFailure(failure: Failure): boolean {
  if (failure.kind === 'network') return true;
  return failure.kind === 'api' && (failure.status === 408 || failure.status === 429 || failure.status >= 500);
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
  const retryAfter = parseRetryAfter(headerValue(res.headers, 'Retry-After'));
  return new ApiFailureError({
    kind: 'api',
    status: res.status,
    code,
    retryAfter,
  });
}

/** Parse RFC 7231 delta-seconds or an HTTP-date; malformed values are ignored. */
function parseRetryAfter(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const value = raw.trim();
  if (/^\d+$/.test(value)) {
    const seconds = Number(value);
    return Number.isSafeInteger(seconds) ? seconds : undefined;
  }
  // Date.parse alone accepts non-HTTP strings such as "1.5" and "17junk".
  // Restrict this branch to IMF-fixdate and round-trip it to reject invalid
  // calendar dates rather than interpreting malformed delta-seconds as 2001.
  if (!/^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(value)) {
    return undefined;
  }
  const at = Date.parse(value);
  if (!Number.isFinite(at) || new Date(at).toUTCString() !== value) return undefined;
  return Math.max(0, Math.ceil((at - Date.now()) / 1000));
}
