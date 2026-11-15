import { it } from 'vitest';

// Retired placeholder. The live suite consolidated into `live.test.ts` when
// the M2 data legs (file envelope round-trip + manifest CAS) joined the M1
// auth legs — two live files would double-register against the same spawned
// server and the second would lose the one credential seat.
// This file is safe to delete at commit time.

it.todo('retired — the live suite lives in live.test.ts; delete this file when convenient');
