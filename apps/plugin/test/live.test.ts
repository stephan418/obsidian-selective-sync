import { describe, expect, it } from 'vitest';

import { AuthError, AuthSession, OpaqueAuth } from '../src/auth';
import {
  CryptoError,
  decryptBytes,
  deriveKeys,
  encryptBytes,
  fileAad,
  parseEnvelope,
  serializeEnvelope,
  sha256Hex,
} from '../src/crypto';
import { ApiClient } from '../src/http';
import {
  DecryptedManifest,
  decryptManifest,
  encryptManifest,
  newManifest,
  stagePushedFile,
} from '../src/manifest';
import { FetchTransport } from './fixtures';
import { LiveConfig, liveConfig } from './live';

// The live suite (plan §11): the plugin's own modules against a real server
// binary. M1 legs: register → login → whoami → logout, the registration
// lock, identity mismatch, the GCRA 429. M2 legs: a file envelope round-
// trips through the real files route (byte-exact, rev-verified, AAD-bound)
// and the manifest bootstraps at base 0 and commits through the CAS. The
// server process is managed by `mise run test-live` (SELECTIVE_SYNC_LIVE=1
// + the live env vars); a default `mise run test` stays skipped, with a note.

const cfg = liveConfig();

if (!cfg) {
  it('live suite: skipped — run via `mise run test-live` (SELECTIVE_SYNC_LIVE=1)', () => {});
}

const live = cfg ? describe : describe.skip;

live('live suite vs the real server binary', () => {
  const PASSWORD = 'correct horse battery staple';
  const DEVICE_ID = 'cafe0001';
  const NOW_SEC = Math.floor(Date.now() / 1000);

  let firstSession: AuthSession | null = null;
  /** Captured by the file leg, consumed by the manifest leg. */
  let stagedFile: { path: string; id: string; rev: string; hash: string; bytes: number } | null = null;

  function api(): ApiClient {
    return new ApiClient(new FetchTransport(), cfg!.baseUrl);
  }

  function auth(username = cfg!.username): OpaqueAuth {
    return new OpaqueAuth(api(), { username, serverUrl: cfg!.baseUrl });
  }

  // ---- M1: auth legs ------------------------------------------------------------------

  it('register (first device) performs the handshake and lands a session', async () => {
    const session = await auth().register(PASSWORD, cfg!.registrationToken);
    expect(typeof session.token).toBe('string');
    expect(session.token.length).toBeGreaterThan(0);
    expect(session.exportKey).toMatch(/^[A-Za-z0-9_-]{86}$/); // b64url of 64 raw bytes (M1 finding)
    firstSession = session;
  });

  it('a fresh login derives the same export key and a distinct token', async () => {
    const session = await auth().login(PASSWORD);
    expect(session.exportKey).toBe(firstSession!.exportKey);
    expect(session.token).not.toBe(firstSession!.token);
    firstSession = session;
  });

  it('whoami echoes the configured username under the minted token', async () => {
    expect(await auth().whoami(firstSession!.token)).toBe(cfg!.username);
  });

  // ---- M2: the data path ----------------------------------------------------------------

  it('encrypts a file envelope and round-trips it through the files route, byte-exact', async () => {
    const keys = await deriveKeys(firstSession!.exportKey);
    const plaintext = new TextEncoder().encode('# The vault\n\nselective sync round-trips');
    const path = 'notes/plan.md';
    const aad = fileAad(path, 1);
    const envelope = await encryptBytes(keys.blobKey, plaintext, aad);
    const raw = serializeEnvelope(envelope);
    const rev = await sha256Hex(raw);
    const id = await sha256Hex(path);
    const client = api();

    await client.putFile(firstSession!.token, id, rev, raw); // create-only write
    await client.putFile(firstSession!.token, id, rev, raw); // identical re-PUT: free idempotent 204

    const stored = await client.getFile(firstSession!.token, id, rev);
    expect(stored).toBe(raw); // byte-exact, never re-serialized
    expect(await sha256Hex(stored)).toBe(rev); // the verifier rule (root §8)

    const back = await decryptBytes(keys.blobKey, parseEnvelope(stored), aad);
    expect(back).toEqual(plaintext);

    // AAD binding: the captured ciphertext cannot replay onto another path or version
    await expect(
      decryptBytes(keys.blobKey, parseEnvelope(stored), fileAad('notes/other.md', 1)),
    ).rejects.toBeInstanceOf(CryptoError);

    stagedFile = { path, id, rev, hash: await sha256Hex(plaintext), bytes: plaintext.length };
  });

  it('bootstraps the manifest at base 0 and commits through the CAS — a stale base answers 409', async () => {
    const keys = await deriveKeys(firstSession!.exportKey);
    const client = api();

    const bootstrap = await client.getManifest(firstSession!.token);
    expect(bootstrap.version).toBe(0);
    expect(bootstrap.envelope).toBeNull();

    const first: DecryptedManifest = stagePushedFile(
      newManifest(),
      { path: stagedFile!.path, id: stagedFile!.id, rev: stagedFile!.rev, hash: stagedFile!.hash, bytes: stagedFile!.bytes },
      1,
      DEVICE_ID,
      NOW_SEC,
    );
    await expect(client.putManifest(firstSession!.token, 0, await encryptManifest(first, keys.manifestKey, 1))).resolves.toEqual({
      version: 1,
    });

    const served = await client.getManifest(firstSession!.token);
    expect(served.version).toBe(1);
    expect(served.envelope).not.toBeNull();
    // cross-"device" decrypt: same export key → same derived key → same manifest
    expect(await decryptManifest(served.envelope!, keys.manifestKey, 1)).toEqual(first);
    // version-bound AAD: a replay under any other version fails decryption
    await expect(decryptManifest(served.envelope!, keys.manifestKey, 2)).rejects.toBeInstanceOf(CryptoError);

    // second commit at base 1 → version 2
    const second = stagePushedFile(first, { path: 'notes/other.md', id: await sha256Hex('notes/other.md'), rev: await sha256Hex('other-rev-marker'), hash: await sha256Hex('other-hash-marker'), bytes: 7 }, 2, DEVICE_ID, NOW_SEC + 5);
    await expect(
      client.putManifest(firstSession!.token, 1, await encryptManifest(second, keys.manifestKey, 2)),
    ).resolves.toEqual({ version: 2 });

    // the stale re-commit at the consumed base is refused with the typed race code
    const staleEnvelope = await encryptManifest(second, keys.manifestKey, 3);
    await expect(client.putManifest(firstSession!.token, 1, staleEnvelope)).rejects.toMatchObject({
      failure: { status: 409, code: 'stale-base' },
    });

    const final = await client.getManifest(firstSession!.token);
    expect(final.version).toBe(2);
    const finalManifest = await decryptManifest(final.envelope!, keys.manifestKey, 2);
    expect(Object.keys(finalManifest.entries).sort()).toEqual([
      (await sha256Hex('notes/other.md')),
      stagedFile!.id,
    ].sort());
  });

  // ---- M1: the remaining auth legs --------------------------------------------------------

  it('a foreign username fails client-side, before any KE3 is sent', async () => {
    await expect(auth('someone-else').login(PASSWORD)).rejects.toMatchObject({
      failure: { kind: 'wrong-credentials' },
    });
  });

  it('logout revokes the token (whoami then answers unauthorized)', async () => {
    await auth().logout(firstSession!.token);
    await expect(auth().whoami(firstSession!.token)).rejects.toMatchObject({
      failure: { kind: 'unauthorized' },
    });
  });

  it('the registration lock refuses a second enrollment attempt', async () => {
    await expect(auth().register('a different password', cfg!.registrationToken)).rejects.toMatchObject({
      failure: { kind: 'already-registered' },
    });
  });

  it('a wrong enrollment token is refused without touching the credential', async () => {
    await expect(auth().register(PASSWORD, 'not-the-bootstrapped-secret')).rejects.toMatchObject({
      failure: { kind: 'bad-registration-token' },
    });
  });

  it('the GCRA budget exhausts: login eventually answers throttled with Retry-After', async () => {
    let throttled: AuthError | null = null;
    // Burst is 5 logins; the legs above already charged a few — keep trying
    // until the server refuses (each allowed attempt also proves the mint).
    for (let i = 0; i < 8 && throttled === null; i++) {
      try {
        firstSession = await auth().login(PASSWORD); // proves the token mints when allowed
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
