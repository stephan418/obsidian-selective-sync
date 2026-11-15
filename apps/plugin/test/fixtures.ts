import type { SyncApi } from '../src/engine';
import type { Transport, TransportRequest, TransportResponse, WireEnvelope } from '../src/http';
import { ApiFailureError } from '../src/http';
import type { Persistence } from '../src/state';

/** In-memory persistence — proves save/load behavior without a host. */
export class MemoryPersistence implements Persistence {
  data: unknown | null = null;
  saveCount = 0;

  async load(): Promise<unknown | null> {
    return this.data === null ? null : structuredClone(this.data);
  }

  async save(data: Parameters<Persistence['save']>[0]): Promise<void> {
    this.saveCount += 1;
    this.data = structuredClone(data);
  }
}

/** In-memory vault — the VaultStore seam for engine tests. */
export class MemoryVault {
  readonly files = new Map<string, string>();
  readonly removals: string[] = [];

  async read(path: string): Promise<string | null> {
    return this.files.has(path) ? this.files.get(path)! : null;
  }

  async write(path: string, contents: string): Promise<void> {
    this.files.set(path, contents);
  }

  async remove(path: string): Promise<void> {
    this.files.delete(path);
    this.removals.push(path);
  }
}

/**
 * The in-memory CAS server for engine tests: the same contract semantics
 * the real binary enforces — manifest commits race on base_version,
 * revision ids are verified, reads are byte-exact, and 404s mean
 * "superseded after your snapshot". Injection points let a test stage the
 * mid-run races (stale bases, vanished revisions, per-file failures).
 */
export class FakeSyncServer implements SyncApi {
  manifestVersion = 0;
  manifestEnvelope: WireEnvelope | null = null;
  readonly blobs = new Map<string, string>(); // `${id}/${rev}` → raw envelope
  deletions: Array<{ id: string; rev: string }> = [];
  /** Revs that "were cleaned up": GET answers 404 like the real store. */
  readonly vanishedRevs = new Set<string>();
  /** Paths whose uploads must fail (id → injected failure). */
  readonly uploadFailures = new Map<string, number>(); // id → status
  /** When set, every commit answers stale-base (a race that never ends). */
  alwaysStale = false;
  /** Fires before each getManifest answers; tests stage races here. */
  onGetManifest: ((call: number, server: FakeSyncServer) => void) | null = null;
  getManifestCalls = 0;
  putManifestCalls = 0;
  putFileCalls = 0;

  async getManifest(token: string): Promise<{ version: number; envelope: WireEnvelope | null }> {
    void token;
    this.getManifestCalls += 1;
    this.onGetManifest?.(this.getManifestCalls, this);
    return { version: this.manifestVersion, envelope: this.manifestEnvelope ? { ...this.manifestEnvelope } : null };
  }

  async putManifest(
    token: string,
    baseVersion: number,
    envelope: WireEnvelope,
  ): Promise<{ version: number }> {
    void token;
    this.putManifestCalls += 1;
    if (this.alwaysStale || baseVersion !== this.manifestVersion) {
      throw new ApiFailureError({ kind: 'api', status: 409, code: 'stale-base' });
    }
    this.manifestVersion = baseVersion + 1;
    this.manifestEnvelope = { iv: envelope.iv, ct: envelope.ct };
    return { version: this.manifestVersion };
  }

  async getFile(token: string, id: string, rev: string): Promise<string> {
    void token;
    if (this.vanishedRevs.has(rev)) {
      throw new ApiFailureError({ kind: 'api', status: 404, code: 'not-found' });
    }
    const raw = this.blobs.get(`${id}/${rev}`);
    if (raw === undefined) {
      throw new ApiFailureError({ kind: 'api', status: 404, code: 'not-found' });
    }
    return raw;
  }

  async putFile(token: string, id: string, rev: string, rawBody: string): Promise<void> {
    void token;
    this.putFileCalls += 1;
    const failure = this.uploadFailures.get(id);
    if (failure !== undefined) {
      throw new ApiFailureError({ kind: 'api', status: failure, code: failure === 413 ? 'file-too-large' : 'upload-failed' });
    }
    this.blobs.set(`${id}/${rev}`, rawBody);
  }

  async deleteFile(token: string, id: string, rev: string): Promise<void> {
    void token;
    this.blobs.delete(`${id}/${rev}`);
    this.deletions.push({ id, rev });
  }

  /** Stage a committed manifest entry: upload the blob, return shape for the test builder. */
  blobRev(id: string, rev: string): string {
    return `${id}/${rev}`;
  }
}

/** Plain `fetch` — the live suite's Transport against the spawned server. */
export class FetchTransport implements Transport {
  async request(req: TransportRequest): Promise<TransportResponse> {
    const res = await fetch(req.url, {
      method: req.method,
      headers: req.headers,
      body: req.body,
    });
    const headers: Record<string, string> = {};
    res.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });
    return { status: res.status, headers, text: await res.text() };
  }
}

/** Queued responses — unit tests assert on the recorded requests. */
export class StubTransport implements Transport {
  readonly requests: TransportRequest[] = [];

  constructor(private readonly responses: Array<Partial<TransportResponse>> = []) {}

  async request(req: TransportRequest): Promise<TransportResponse> {
    this.requests.push(req);
    const next = this.responses.shift();
    if (!next) throw new Error('StubTransport: no queued response');
    return {
      status: next.status ?? 200,
      headers: next.headers ?? {},
      text: next.text ?? '',
    };
  }

  last(): TransportRequest {
    return this.requests[this.requests.length - 1];
  }
}

