import type { Transport, TransportRequest, TransportResponse } from '../src/http';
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
