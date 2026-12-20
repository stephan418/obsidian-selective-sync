# Selective Sync for Obsidian

Selective, end-to-end encrypted synchronization for Obsidian vaults against a
self-hosted server. You choose exactly which files sync; the server stores
nothing it can read.

- **Selective** — files sync because you selected them (context menu or the
  settings tab). Everything else in the vault is invisible to the plugin.
- **End-to-end encrypted** — file contents and the manifest are encrypted with
  keys derived from your password (via an OPAQUE / RFC 9380 handshake). The
  server holds ciphertext and can attribute nothing.
- **Self-hosted** — the companion server is in this repository
  ([`../server/`](../server/)), a single Rust binary with a data directory.
- **Multi-device** — any number of devices share one vault; conflicts resolve
  deterministically: remote wins the primary, local reads survive as
  `(sync-conflict …)` copies next to it. Nothing is ever silently lost.

## Install

Build and install into a vault:

```
mise run install <path-to-your-vault>
```

which bundles `main.js` and copies it with `manifest.json` into
`<vault>/.obsidian/plugins/selective-sync/`. The task refuses an
`obsidian://` URL (give the folder path) and refuses a path that is not
an existing vault folder, so a typo cannot quietly conjure a new tree.
Enable the plugin in Obsidian's settings (Community plugins). A manual
copy of `main.js` + `manifest.json` is equivalent.

Start the companion server first (see the server's README for the
environment variables), then in the plugin settings:

1. Set the Server URL — `https://…`, or `http://127.0.0.1:…` on loopback;
   plaintext off-loopback is refused before a byte leaves the device.
2. Set the Username — must equal the server's `SYNC_USERNAME`.
3. **Register on server** (first device only, requires the server's
   enrollment token), then **Log in** with the password.
4. Select files: right-click a file → *Selective Sync: sync this file*, or use
   the settings tab's list.
5. The status bar shows sync state; the ribbon icon and the *Sync now*
   command run a cycle on demand. Automatic sync (default on) runs a few
   seconds after the vault goes quiet and once at vault open; a quiet
   device also polls the server about every five minutes, so remote edits
   arrive without any local trigger.

## Logs

Every HTTP request the plugin makes (method, URL, status, latency — never
headers or bodies, so no tokens) is logged to two sinks:

- the developer console (`Ctrl/Cmd+Shift+I`) — ephemeral, Obsidian keeps
  no console log of its own;
- a bounded log file at `.obsidian/plugins/selective-sync/selective-sync.log`
  inside the vault folder (written through the vault adapter, so it works on
  mobile too). The file keeps the most recent ~1 MiB; older lines rotate
  out. It is flushed a couple of seconds after activity and on unload, so it
  is recoverable after a restart — attach it when reporting a sync problem.

## Security posture

- The password exists only inside a login handshake; it is never written
  to disk. *Remember key on this device* is **off by default** — the
  derived keys and the session token live in process memory only, and a
  vault reopen prompts for the password. Flip the settings-tab toggle on
  and the pair persists (as one write), wiped again when it is turned
  off or you log out.
- Treat `data.json` as a secret when *Remember key* is on: it holds both
  decryption keys and the bearer token, so the vault's `.obsidian`
  folder — and any whole-vault backup that includes it — is
  password-manager-grade material. With the toggle off (the default),
  it holds only settings, sync state, and the device id — nothing that
  opens data on the server.
- Each file is encrypted with AES-256-GCM, bound to its path and manifest
  version; the manifest is a single encrypted, version-checked,
  compare-and-swap document. A corrupted or replayed blob fails
  verification and is re-fetched, never overwritten into the vault.
- Revisions removed from the manifest are reclaimed only after a 24-hour
  grace window measured on the server's own clock, and only against a
  verified, commit-fenced manifest.
- The sync pipeline is **text-only**: files are read as raw bytes and
  decoded strictly. An attachment — an image, a PDF, anything that is not
  valid UTF-8 — is refused with a notice when you select it, and a file
  that stops being decodable later (via state left by an older build) is
  reported per file rather than synced; it is never uploaded with its
  bytes silently replaced.
- Requests never follow redirects: on desktop the plugin speaks HTTP
  through Node's own modules, which never follow, so a 3xx — one planted
  between you and the server, for instance — is refused before any
  credential travels a single followed hop. Honest mobile limitation:
  Obsidian mobile's network layer follows redirects WebView-side, where
  the plugin cannot observe or refuse them. On mobile, keep the server
  URL pinned to the real origin and treat a redirect in front of the
  server as out of policy.

## Manual: recovery after losing the credential record

The server holds exactly one credential record (`credential.bin`). The
export key — and with it every manifest and blob key — is not derived
from the password alone: it is an output of the OPAQUE exchange
(RFC 9807), anchored to the exact credential record that registration
created. Re-registering — even with the **same password** — creates a
new randomized record and derives **new** keys; the old sync then
decrypts under nothing. That is the E2E design holding its shape: the
server holds nothing that decrypts on its own, and the password alone
cannot re-create the keys either.

There are two recoveries — pick by whether the credential **record**
(or a backup of it) still exists:

### The record (or a backup of it) exists — restore it

The record *is* the keys' anchor — but it is one HALF of a pair: the
registration sealed the credential record against the server's own
OPAQUE setup (`server_setup.bin`). Restore BOTH together — a record put
back against a freshly generated setup cannot authenticate (logins
fail), exactly as a password alone cannot re-derive the keys.

1. Stop the plugin on every device (or simply make sure no cycle runs):
   the recovery should be deliberate, not raced.
2. On the server: stop it, restore the backup's `server_setup.bin` AND
   `credential.bin` into the data directory (`./data` by default)
   together — the pair is one unit; one without the other recovers
   nothing. Restoring `sessions.json` as well is optional and only
   revives old login tokens. Start the server again. No enrollment
   token is needed; nothing was registered away.
   If registration somehow already happened in the meantime and wrote a
   new setup/record, restore the backup **before** the fleet syncs, or
   treat the server state as lost (below) — a new setup means the old
   login can never authenticate again.
   If the backup does not include the manifest and blobs, the E2E sync
   is gone even though logins recover — follow the rebuild below; the
   restored pair is then just your login again.
3. On every device: log in with the original password and sync once.

### The record is lost for good — full rebuild (password or not)

Without the original record, the old sync is unopenable by design —
knowing the password does not help (see above), and nothing on the
server can help either. What survives is everything that matters: every
device's vault holds its own notes as plain files. The rebuild wipes
both sides and re-uploads from the vaults, as a fresh fleet from v1:

1. On **every device**: disable the plugin (Settings → Community
   plugins, or close Obsidian), then delete its data file
   `.obsidian/plugins/selective-sync/data.json`. This clears the
   recorded snapshot and the high-water mark; the vault's own files are
   untouched and stay exactly where they are.
2. On the server: stop it, then delete from its data directory
   (`./data` by default) `credential.bin`, `sessions.json`,
   `manifest.json`, and `blobs/` — the old blobs are unopenable junk
   now, and leaving them in place only pins storage the recovery epoch
   would shield forever. Start the server and reissue an enrollment
   token.
3. On the **first** device: enable the plugin, **Register on server** —
   any password will do, it starts a fresh lineage — log in, and
   re-select the files to sync: their current local contents upload
   encrypted under the new keys, as a fresh fleet at v1.
4. On every **other** device: enable the plugin, log in with the same
   password, and sync once — the rebuilt fleet's contents arrive.

If registration succeeds but login reports an identity mismatch, the
settings' username and the server's record disagree — fix the setting
(the modal pre-fills and double-confirms it) and log in again.

A half-followed recipe degrades to refusals, never corruption: a device
whose recorded high-water still towers over the rebuilt fleet stops at
suspicion and settles nothing (the rollback defense doing its job), and
anything encrypted under the abandoned keys fails to decrypt rather than
pretending to converge. Wiping the manifest alone does not rebuild sync
— the devices must reset their recorded state too, which is why their
step comes first.

## Checklist: in-Obsidian desktop smoke

1. Server running, plugin installed, session registered/logged in.
2. Select a note → it uploads; on a second device (another machine or
   another Obsidian profile) log in → the note appears.
3. Edit on device A → the status bar flips to *synced · v…* → the edit
   arrives on B after a few seconds of quiet.
4. Delete on A → the tombstone propagates; B's copy disappears (deselect
   instead to keep local copies everywhere).
5. Deselect → both devices keep their local copies, tracking stops.
6. Edit offline on A while B also edits the same file → the remote state
   wins the primary, A's edit survives as a `(sync-conflict …)` copy.
7. *Remember key on this device* (settings tab) is off by default → log
   in, confirm a reopen prompts again while it stays off; flip it on →
   `data.json` now holds the token and keys and a reopen skips the
   prompt; flip it back off → both wipe, and the reopen prompts again.

## Checklist: mobile smoke (Capacitor)

The bundle inlines the OPAQUE WASM, so mobile support is a WebView question.
Check on at least one real device profile:

1. The plugin loads without console errors (WASM instantiates inside the
   Capacitor WebView).
2. **Login completes** — Argon2id is deliberately memory-hungry; if the
   WebView kills the tab under the operator's memory cap, restrict use to
   desktop (symptom: the login dialog spins and dies silently).
3. requestUrl works from the mobile host (the same transport seam — with
   the security posture's caveat: the mobile WebView follows redirects the
   plugin cannot observe or refuse, so keep the URL pinned to the real
   origin).
4. A select → sync → edit-on-another-device → pull cycle converges.

## Troubleshooting

- *Sync stopped: the served manifest version … is below this device's
  high-water mark* — the server replayed an older state. Investigate the
  server before trusting it again; the plugin refuses to act on it.
- *Log in* spins — the server's GCRA throttle may ask you to wait (it
  communicates a Retry-After); wrong passwords burn budget.
- *Not logged in — nothing to sync* — no session; log in.
- Status bar *error — see notice* — the last run reported per-file errors;
  the notice names them.
- *"… is not valid UTF-8 text — the sync pipeline is text-only"* — the
  file is an attachment (an image, a PDF). Selecting it is refused up
  front; a file already staged by an older build reports this error once
  per run and stays local-only. Deselect it.
