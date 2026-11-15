// The live suite's connection config. The server process itself is managed
// outside vitest — `mise run test-live` builds the binary, spawns it on a
// random port with a throwaway data dir, waits for it, sets the env vars
// below, and tears it down afterwards. Test code stays free of any process
// or network management, and a default `mise run test` (no SELECTIVE_SYNC_LIVE)
// lands in the live suite skipped, with a note — ambient runs never spawn
// anything (plan §11).

export interface LiveConfig {
  baseUrl: string;
  username: string;
  registrationToken: string;
}

export function liveConfig(): LiveConfig | null {
  if (process.env.SELECTIVE_SYNC_LIVE !== '1') return null;
  const baseUrl = process.env.SELECTIVE_SYNC_LIVE_URL;
  const username = process.env.SELECTIVE_SYNC_LIVE_USERNAME;
  const registrationToken = process.env.SELECTIVE_SYNC_LIVE_REGISTRATION_TOKEN;
  if (!baseUrl || !username || !registrationToken) return null;
  return { baseUrl, username, registrationToken };
}
