import { client, ready } from '@serenity-kit/opaque';

import { b64Decode, b64Encode, b64UrlEncode } from './crypto';
import { ApiClient, ApiFailureError, normalizeServerUrl } from './http';

// The OPAQUE client (plan §4). Identities are bound into the handshake once
// — here — and never resolved per call: client = the configured username,
// server = the configured base URL (which must equal the operator's
// SYNC_SERVER_ID; divergence surfaces as `wrong-credentials` with a correct
// password, and the settings tab's whoami hint disambiguates it).
//
// The password lives inside these function scopes only; it is never returned
// (the export key and token are) and never persisted by this module.

const KEY_STRETCHING = 'memory-constrained';

export interface AuthConfig {
  username: string;
  /** Base URL, also the OPAQUE server identity (SYNC_SERVER_ID). */
  serverUrl: string;
}

export interface AuthSession {
  /** Bearer token — base64 of 32 bytes, exactly as the server minted it. */
  token: string;
  /**
   * OPAQUE export key — base64url (unpadded) of the 64 raw bytes, exactly as
   * serenity emits it; stable across registrations, logins, and devices.
   */
  exportKey: string;
  /**
   * The issuing server (review P1): the normalized base URL this handshake
   * talked to — identical to the OPAQUE server identity (SYNC_SERVER_ID).
   * Credentials are bound to their issuer; a run pins this endpoint and a
   * settings flip must never resend the token elsewhere.
   */
  serverUrl: string;
}

export type AuthFailure =
  | { kind: 'wrong-credentials' }
  | { kind: 'not-registered' }
  | { kind: 'already-registered' }
  | { kind: 'bad-registration-token' }
  | { kind: 'throttled'; retryAfter: number }
  | { kind: 'unauthorized' }
  | { kind: 'network'; message: string }
  | { kind: 'insecure-url'; message: string }
  | { kind: 'redirected'; message: string }
  | { kind: 'identity-mismatch'; bound: { username: string; serverUrl: string } }
  | { kind: 'unexpected'; status: number; code: string };

export class AuthError extends Error {
  constructor(readonly failure: AuthFailure) {
    super(describeAuthFailure(failure));
    this.name = 'AuthError';
  }
}

function describeAuthFailure(failure: AuthFailure): string {
  switch (failure.kind) {
    case 'wrong-credentials':
      return 'login rejected: wrong password or mismatched identities';
    case 'not-registered':
      return 'the server has no registration yet';
    case 'already-registered':
      return 'the server is already registered';
    case 'bad-registration-token':
      return 'the server rejected the enrollment token';
    case 'throttled':
      return `login throttled; retry after ${failure.retryAfter}s`;
    case 'unauthorized':
      return 'session token missing, expired, or revoked';
    case 'network':
      return `network error: ${failure.message}`;
    case 'insecure-url':
      return `server URL refuses authenticated transport: ${failure.message}`;
    case 'redirected':
      return `redirect refused: ${failure.message}`;
    case 'identity-mismatch':
      return `the freshly registered credential (bound to "${failure.bound.username}" @ ${failure.bound.serverUrl}) was rejected by the login handshake — the identities do not match the server's SYNC_USERNAME / SYNC_SERVER_ID`;
    case 'unexpected':
      return `unexpected server response: ${failure.status} ${failure.code}`;
  }
}

// --- the one b64url ↔ standard-base64 boundary (plan §2) ---------------------------
// serenity's WASM emits base64url unpadded; the server's API speaks standard
// padded base64. Bytes are the pivot: decode tolerantly, encode deliberately.

export function toServer(wasmValue: string): string {
  return b64Encode(b64Decode(wasmValue));
}

export function toClient(serverValue: string): string {
  return b64UrlEncode(b64Decode(serverValue));
}

// --------------------------------------------------------------------------------

interface Identifiers {
  client: string;
  server: string;
}

// The shape mapApiFailure consumes (network failures never reach it — they
// are classified as `network` at the call site).
interface ApiFailureShape {
  status: number;
  code: string;
  retryAfter?: number;
}

function callApi<T>(p: Promise<T>): Promise<T> {
  return p.catch((e: unknown) => {
    if (e instanceof ApiFailureError) {
      if (e.failure.kind === 'api') {
        throw new AuthError(mapApiFailure(e.failure));
      }
      if (e.failure.kind === 'transport-refused') {
        // The P1 gate: no request was ever sent — nothing left the device.
        throw new AuthError({ kind: e.failure.code, message: e.failure.message });
      }
      throw new AuthError({ kind: 'network', message: e.failure.message });
    }
    throw new AuthError({ kind: 'unexpected', status: 0, code: e instanceof Error ? e.message : String(e) });
  });
}

function mapApiFailure(failure: ApiFailureShape): AuthFailure {
  switch (failure.code) {    case 'bad-registration-token':
      return { kind: 'bad-registration-token' };
    case 'registered':
      return { kind: 'already-registered' };
    case 'not-registered':
      return { kind: 'not-registered' };
    case 'throttled':
      return { kind: 'throttled', retryAfter: failure.retryAfter ?? 30 };
    case 'forbidden':
      // Failed KE3: wrong password, or the identity triplet mismatched.
      return { kind: 'wrong-credentials' };
    case 'unauthorized':
      return { kind: 'unauthorized' };
    default:
      return { kind: 'unexpected', status: failure.status, code: failure.code };
  }
}

/**
 * Post-registration diagnosis (P2). The login that follows a registration
 * cannot fail on the password — it just built the record with it. A
 * wrong-credentials there means the identities the record was bound with
 * (client username, server URL) mismatch the server's SYNC_USERNAME /
 * SYNC_SERVER_ID, and OPAQUE's envelope binding makes that permanent: no
 * amount of fixing the client's settings recovers the seat. The only way
 * out is the backend wipe-and-re-register recipe, so the failure is
 * surfaced as exactly that.
 */
export function diagnoseRegistrationLogin(e: unknown, bound: Identifiers): unknown {
  if (e instanceof AuthError && e.failure.kind === 'wrong-credentials') {
    return new AuthError({
      kind: 'identity-mismatch',
      bound: { username: bound.client, serverUrl: bound.server },
    });
  }
  return e;
}

export class OpaqueAuth {
  private readonly identifiers: Identifiers;

  constructor(
    private readonly api: ApiClient,
    cfg: AuthConfig,
  ) {
    this.identifiers = {
      client: cfg.username,
      server: normalizeServerUrl(cfg.serverUrl),
    };
  }

  /**
   * Registration (first device only) — then an immediate login, because a
   * registration mints no session. Yields the session; the export key of
   * the registration is the export key of every login that follows.
   *
   * The immediate login is also the identity verification (P2): a
   * registration carries no key confirmation of its own — the server
   * reveals nothing about SYNC_USERNAME / SYNC_SERVER_ID unless a full
   * handshake completes — so the record is bound first (under exactly the
   * reviewed identities in `this.identifiers`) and verified by the login
   * that follows. A wrong-credentials at that point cannot be the password
   * (it just built the record): it is an identity mismatch, re-diagnosed
   * below with its recovery recipe.
   */
  async register(password: string, registrationToken: string): Promise<AuthSession> {
    await ready;
    const start = client.startRegistration({ password });
    const { response } = await callApi(
      this.api.registerStart(toServer(start.registrationRequest), registrationToken),
    );
    const record = client.finishRegistration({
      password,
      registrationResponse: toClient(response),
      clientRegistrationState: start.clientRegistrationState,
      identifiers: this.identifiers,
      keyStretching: KEY_STRETCHING,
    });
    await callApi(this.api.registerFinish(toServer(record.registrationRecord), registrationToken));
    try {
      return await this.login(password);
    } catch (e) {
      throw diagnoseRegistrationLogin(e, this.identifiers);
    }
  }

  /**
   * The three-message login. `bad-handle` (the handshake state expired or
   * was consumed) restarts from KE1 exactly once — the server's GCRA
   * charges the fresh attempt.
   */
  async login(password: string): Promise<AuthSession> {
    await ready;
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.loginAttempt(password);
      } catch (e) {
        if (attempt === 0 && e instanceof AuthError && e.failure.kind === 'unexpected' && e.failure.code === 'bad-handle') {
          continue;
        }
        throw e;
      }
    }
  }

  private async loginAttempt(password: string): Promise<AuthSession> {
    const start = client.startLogin({ password });
    const { response, handle } = await callApi(this.api.loginStart(toServer(start.startLoginRequest)));
    const finish = client.finishLogin({
      clientLoginState: start.clientLoginState,
      loginResponse: toClient(response),
      password,
      identifiers: this.identifiers,
      keyStretching: KEY_STRETCHING,
    });
    // Client-side verification failed before KE3 exists: wrong password or
    // wrong identities — and no online guess was even sent.
    if (!finish) throw new AuthError({ kind: 'wrong-credentials' });
    const { token } = await callApi(this.api.loginFinish(handle, toServer(finish.finishLoginRequest)));
    return { token, exportKey: finish.exportKey, serverUrl: this.identifiers.server };
  }

  async whoami(token: string): Promise<string> {
    return callApi(this.api.whoami(token));
  }

  /** Revoke; a dead token clears quietly elsewhere (idempotent by design). */
  async logout(token: string): Promise<void> {
    await callApi(this.api.logout(token));
  }
}
