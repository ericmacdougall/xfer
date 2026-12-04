# xfer design

xfer is an unattended file transfer daemon (`xferd`) and command line client (`xfer`) in Go. It is an independent reference design for the same class of product as a desktop or server transfer agent: resumable chunked upload and download, watch folders, a local REST API and CLI. It is designed with the aim of being deployable inside an enterprise without a security exception; whether it meets that bar has not been assessed (see `docs/VERIFICATION.md` and the known open items in `README.md`). It is not MASV software and is not affiliated with or endorsed by MASV.

## 1. Goals and non-goals

Goals:

1. Same functions: resumable chunked transfers with per-chunk checksums, crash-safe state, watch-folder automations with stable-file detection, bounded parallel workers, retry with backoff and jitter, bandwidth limits, package expiry, gated deletion, CLI plus REST.
2. Safe by default: unprivileged, authenticated, least privilege, explicit allowlists, no secrets in argv or plaintext state.
3. Agent and AI friendly: scoped tokens, dry-run, confirmation for destructive actions, rate limits, a machine-readable tool catalogue and an MCP stdio bridge.
4. Scale: multi-GB files with constant memory, hundreds of concurrent transfers, tens of thousands of watched files.
5. Testable at zero cost: every test runs against a local mock backend.

Non-goals (see the known open items in `README.md`): a production cloud service, a GUI, Windows and macOS runtime validation, real S3 SigV4, a built-in OIDC validator.

## 2. Provenance statement

xfer was built from MASV's public API documentation and generic, publicly documented S3-style multipart semantics. No MASV source code, binaries, private APIs or non-public material were used. The storage protocol in this repository (create, put part with client-supplied SHA-256, list parts, complete, ranged read) is this project's own. A `masvcloud` adapter exists only as a documented stub that maps the publicly documented upload lifecycle onto the `Backend` interface.

## 3. Architecture

```
          +-----------+   unix socket 0600 (peer uid checked)   +------------------------------+
 operator |  xfer CLI | ---------------------------------------> |            xferd             |
 agents   | xfer mcp  |   or loopback TCP, or mTLS TCP           |  api: authn, scopes, dry-run |
          +-----------+                                          |       confirm, rate, audit   |
                                                                 |  engine: scheduler, workers, |
 watch dirs  <---- poll, stable detection, allowlist ----------- |   limiter, retry, automations|
                                                                 |  journal (fsync, CRC)        |
                                                                 +--------------+---------------+
                                                                                |  Backend interface
                                                              +-----------------+------------------+
                                                              | httpbackend -> mockcloud (tests)   |
                                                              | xcloud (upload only), masvcloud    |
                                                              | (stub), S3 adapter (todo)          |
                                                              +------------------------------------+
```

Packages: `journal` (durable log), `limiter` (token bucket), `retry` (backoff), `policy` (limits, path guard, modes, admin policy), `auth` (tokens, rate, confirmation), `audit` (hash-chained log), `backend` (interface, mock server, client), `engine` (transfers, automations), `api` (REST, listeners), `config`, `daemon` (wiring, systemd notify), `client`, `cmd/xferd`, `cmd/xfer` (CLI and MCP bridge), `cmd/mockcloud`.

### 3.1 Transfer lifecycle

States: `queued -> running -> completed | failed | cancelled`, plus `paused`. A transfer record holds the source path, size, chunk size, source mtime, remote object id, and the set of durable parts.

Upload: validate path with the guard, snapshot size and mtime, create the remote upload with idempotency key = transfer id (a crash between create and journal write cannot orphan an object), reconcile with the backend's list of parts (parts that landed but were not journaled are adopted, not re-sent), upload missing parts in parallel, compute the tree hash locally (SHA-256 over the concatenated part digests) and require the backend's checksum after `complete` to match. Source deletion happens only after that verification, only if policy allows, only if the file is unchanged, and only while the backend still reports the object complete and unexpired; the source directory is synced before completion is recorded.

Download: fetch the manifest (per-chunk SHA-256 plus tree hash), pre-allocate a staging file named after the transfer id (`.<transfer-id>.xfer-part`, so two transfers to the same destination never share staging bytes), fetch missing ranges, verify each chunk's SHA-256 before it counts, `fsync` the data file and only then journal the part, finally verify, `fsync`, durably record the staging file's identity, and publish it (link(2) without overwrite, rename with overwrite). A corrupt or partial download is never visible at the destination name.

### 3.2 Crash safety

The journal is an append-only file of records `[len u32][crc32c u32][payload]`. `Append` writes then `fsync`s before returning. On open, replay stops at the first bad record and the file is truncated there, so a torn tail from a power cut or `kill -9` is discarded cleanly and later appends stay readable. A file lock prevents two daemons sharing one state directory. Compaction writes a snapshot to a temp file, `fsync`s, renames, and `fsync`s the directory.

Ordering rules that make resume correct: a part is journaled only after its data is durable (download: after `fsync` of the data file; upload: after the backend acknowledged the part), "tr" records are written under the engine lock so a stale snapshot never follows a newer one, and replay is idempotent.

Poison-transfer protection: a transfer found `running` at startup counts as an unclean shutdown. After `max_crashes` of those it is quarantined as `failed` and not retried automatically (the operator resumes it after investigating). A panic inside a worker is recovered and fails only that transfer.

### 3.3 Concurrency, memory, limits

A global resizable worker semaphore bounds in-flight parts across all transfers. `max_active` bounds running transfers; `max_queued` bounds the backlog. Chunk buffers are accounted against `memory_budget`. Chunks up to `BufferChunkMax` are read once into a pooled buffer (one read pass, hash, send). Larger chunks are streamed with a hash pass and a send pass using 256 KiB buffers, so memory does not grow with chunk size. Buffers are kept on an explicit free list capped at the budget (a `sync.Pool` doubled the heap under GC) and the daemon sets a Go soft memory limit of budget plus 192 MiB. The model is: RSS is approximately budget plus 50 to 100 MiB plus 256 KiB per worker. Absurd settings are rejected at config load and at runtime (workers 1..64 by default, never 99,999), and the administrator policy can lower the ceilings.

### 3.4 Retry, stalls, bandwidth

Retries use capped exponential backoff with full jitter and honor `Retry-After`. Errors are classified: transport errors, 5xx, 408, 429 and checksum mismatches retry; other 4xx fail the transfer immediately. A stall watchdog cancels an attempt that moves no bytes for `stall_timeout`. Upload and download rates are shared token buckets that can change live; the reader is chunked so cancel and rate changes take effect within about 100 ms.

### 3.5 Watch folders

Polling (no privileged kernel watcher). A file is uploaded when its size and mtime have been unchanged for `stable_for` across at least two scans and its mtime is older than `stable_for`. Symlinks are never followed, dotfiles and temp suffixes (`.part`, `.tmp`, `.crdownload`, and so on) are ignored, include and exclude globs apply. What was uploaded is remembered in the journal as `path|size|mtime` so restarts do not repeat work, and a changed file is a new version. Post actions: `none`, `move` (to `.xfer-done`, never overwriting) and `delete` (needs policy, scope and explicit confirmation). Scans are capped (100,000 files per scan) and honor queue back-pressure.

### 3.6 Expiry and delete gating

Every upload gets an expiry (default 7 days, clamped by `max_expiry`); the backend enforces it (410). Deleting a remote package needs: policy `allow_remote_delete`, a token with the `delete` scope, and a two-step confirmation (the first call returns a short-lived HMAC `confirm_token` bound to principal, operation and target, and a description of what would be deleted). Deleting a local source after upload needs policy `allow_source_delete`, the `delete` scope, `confirm_delete_source`, a verified upload, and an unchanged file.

## 4. Authentication, authorization, agents

- Transport: unix socket mode 0600 inside a 0700 directory (created under a restrictive umask; never 0666; a world-writable directory is refused). Optional `allowed_uids` enforced with `SO_PEERCRED` on Linux (fail closed where unsupported). TCP must be loopback unless mTLS with required client certificates (TLS 1.3) is configured; `0.0.0.0` without mTLS is refused at startup.
- Identity: per-client bearer tokens `xf_<id>_<secret>` with scopes `read, transfer, automation, settings, delete, admin, privileged`. Only a SHA-256 of the secret is stored, in a 0600 file that is refused if group or world accessible. Tokens can expire, be revoked, carry a rate limit, and be `dry_run_only`. A creator cannot grant a scope it does not hold. `admin` does not imply `delete` or `privileged`.
- mTLS is transport identity only; the API still requires a token (defense in depth).
- SSO/OIDC: the `auth.Authenticator` interface is the seam. The planned implementation validates a JWT from the enterprise IdP (JWKS cache, issuer, audience, expiry, `nbf`), maps a configured claim (for example `groups`) to scopes, and uses `sub` as the principal. Tokens would be short-lived and obtained by a device-code or workload-identity flow, so no long-lived secret sits on disk. Not implemented here.
- Agent safety: `GET /v1/tools` lists only the tools the caller's scopes allow, with JSON schemas and flags for destructive and dry-run support; `xfer mcp` serves them over MCP stdio. Dry-run (`?dry_run=true`) returns the plan without side effects. A `dry_run_only` token is forced into dry-run on mutating calls that support it and denied on the rest. Per-principal rate limiting returns 429 with `Retry-After`. `Idempotency-Key` makes retried POSTs safe. The daemon, not the bridge, enforces policy, so a confused or compromised agent cannot exceed its token.
- Input handling: JSON only, 1 MiB body cap, unknown fields rejected, trailing data rejected, errors are `{code,message,request_id}` and never include internals or host paths.
- Secrets: the backend credential comes from a systemd credential, a 0600 file, or an environment variable; there is no `--api-key` flag, and config parsing rejects unknown keys so a secret pasted into the config is an error. The journal, token store and audit log never contain the backend secret (tests grep for it).
- Audit: JSON lines, mode 0600, hash-chained (each event commits to the previous), secrets redacted. Tampering by editing or deleting a line is detected by `audit.Verify`. Events: auth failures, authorization denials, transfer create and state changes, deletions, token changes, settings changes, daemon start and stop, and privileged-mode start. Ship them off-host (journald, syslog or a collector) to make the chain meaningful against a root attacker.

## 5. Threat model (common)

Assets: files in the allowed roots, remote packages, the backend credential, API tokens, the audit trail, availability of the host.

Actors: a local unprivileged user, a compromised agent holding a scoped token, a network attacker, a malicious or buggy backend, a user who can write into a watched folder, an operator making a mistake.

| Threat | Mitigation | Evidence |
|---|---|---|
| Local user drives the daemon | 0600 socket in 0700 dir, peer uid allowlist, bearer token required | api and e2e tests |
| Token theft from disk | only hashes stored, 0600 enforced, short TTLs, revocation | auth tests |
| Path traversal and symlink escape | resolve symlinks, component-wise root check, deny list, never follow symlinks in watchers | policy tests, `FuzzGuard` |
| Resource exhaustion by settings | hard ceilings, admin policy clamps, memory budget, queue caps, body caps, rate limits | engine, api tests |
| Malicious backend | per-chunk SHA-256 verified before a chunk counts, tree hash verified, size checks, no overwrite by default, atomic rename | engine tests |
| Data loss on crash | fsync'd journal, data fsync before journal for downloads, kill -9 tests | e2e tests |
| Crash loop from a poison transfer | crash counter and quarantine, per-worker panic recovery, systemd `StartLimit*` | engine tests |
| Secret leakage | no argv or env secrets, credentials via systemd, redaction in audit, 0600 everywhere | e2e secure-defaults test |
| Destructive mistakes by agents | scopes, confirmation tokens, dry-run, policy gates default off | api tests |
| Log tampering | hash chain, off-host shipping | audit tests |

Out of scope: a compromised host kernel or root attacker (they can read anything the daemon can), side channels, and denial of service by a legitimate token holder within its rate limit.

## 6. Deployment modes

### 6.1 Unprivileged mode (default)

The daemon runs as a dedicated login-less user (`xfer`), with no capabilities, `NoNewPrivileges`, a read-only system, private `/tmp`, and write access only to the allowed roots (systemd `ReadWritePaths`). It can only read files that user can read, and the guard further restricts it to `allowed_roots`. It refuses to start as uid 0. The systemd unit scores 1.2 ("OK") in `systemd-analyze security --offline`.

Threat model: the blast radius of a daemon compromise or confused-deputy call is the allowed roots and what the `xfer` user can read; no other users' files, no system files, no ability to change ownership or permissions. Residual risks: anything inside the roots is exposed to a token holder; a file owned by another user must be shared with the service user (group or ACL) to be transferable, which is the intended friction; an attacker who can write into a watched folder can cause files to be uploaded (mitigate with folder permissions and `include` globs).

### 6.2 Privileged mode (explicit, admin opted in)

For sites that want a service that can pick up files owned by many users, for example a shared spool or a multi-user media server) the daemon has a privileged mode. It is off unless every gate is satisfied, and the daemon refuses to start otherwise, naming what is missing:

1. Config: `"mode":"privileged"`, `"privileged":{"enabled":true,"acknowledge":"I-UNDERSTAND-THIS-DAEMON-CAN-READ-ANY-FILE-IN-ITS-ROOTS"}`.
2. An administrator policy file (`policy_file`, conventionally `/etc/xfer/policy.json`) that is owned by root or the daemon owner and not group or world writable, with `"allow_privileged": true` and an explicit `"privileged_roots": [...]`. User config roots do not apply in this mode, so a user cannot widen access; there is no implicit "whole disk", and `/` is refused as a root.
3. A supported OS, and the process is root or, preferably, a dedicated user holding only `CAP_DAC_READ_SEARCH` (read any file under the roots; no write, chown or chmod). The example unit `deploy/xferd-privileged.service.example` shows this.
4. Every API call that creates a transfer, watch folder, or remote deletion also needs a token with the `privileged` scope.

Warning shown at startup and recorded in the audit log: "PRIVILEGED MODE: this daemon runs with elevated rights and can read any file under its privileged roots."

Threat model: the daemon becomes a confused-deputy risk. Anyone who obtains a token with `privileged` and `transfer` scopes can exfiltrate any file under the privileged roots to the configured backend, regardless of the file's permissions. Compromise of the daemon process is equivalent to read access to those roots (and with full root, to the whole host). Mitigations built in: explicit roots chosen by the administrator in a root-owned file, deny list (`/proc`, `/sys`, `/dev`, `/boot`, `/etc/shadow`, `/etc/sudoers`, `.ssh`, `.gnupg`, `.aws`, `.kube` and others) that applies in this mode too, the capability-only variant instead of root, separate `privileged` token scope, delete gates still default off, hash-chained audit with a startup event, `ReadOnlyPaths`/`InaccessiblePaths` in the unit. Recommended operational controls: mTLS or unix-socket-only access, short-lived tokens, off-host audit shipping, alerting on `daemon.privileged_mode` and on transfers by privileged tokens. When not to use: laptops and shared workstations, any host where the allowed roots can be expressed as a group-readable directory (use unprivileged mode with a group or ACL instead).

Not enforced by xfer and therefore the administrator's job: OS policy (SELinux, AppArmor, Windows AppLocker) that may further restrict what the process can read. On Windows the "run as a service account with backup privilege" equivalent is documented but untested here.

## 7. Enterprise deployment guide

1. Install binaries to `/usr/local/bin` from a verified release (section 8). Create the user: `systemd-sysusers deploy/xfer.sysusers`.
2. Create `/srv/xfer` (or your roots) owned by `xfer` or group-shared; list them in `allowed_roots` and in the unit's `ReadWritePaths`.
3. Put the backend credential in `/etc/xfer/backend.token` (root-owned, 0600); the unit loads it with `LoadCredential`, so the daemon sees it only as a file under `$CREDENTIALS_DIRECTORY`.
4. Install `deploy/xferd.example.json` as `/etc/xfer/xferd.json` (0640, group `xfer`). Install an administrator policy at `/etc/xfer/policy.json` (root-owned, 0644) to cap workers, memory, roots, backends and deletion org-wide. Policy can only tighten user config, except the explicit privileged grant.
5. `xferd check --config /etc/xfer/xferd.json`, then `xferd init --config ... --token-out /root/xfer-admin.token`, copy `deploy/xferd.service`, `systemctl enable --now xferd`. The unit uses `Restart=on-failure` and is enabled at boot; startup is readiness-notified (`Type=notify`).
6. Create least-privilege tokens per client: `xfer token create --label backup-job --scopes read,transfer --ttl 720h`; for agents add `--dry-run-only` and a `--rate`. Keep the bootstrap admin token offline and revoke it after creating named admin tokens.
7. Remote access: prefer the unix socket. If TCP is needed, set `tls` (cert, key, client_ca) and a TLS 1.3 client certificate per client; the daemon refuses non-loopback binds without it.
8. Monitoring: `GET /v1/stats` (active, queued, workers, buffer bytes, heap, goroutines, journal size, bytes moved, retries). Ship the audit log; run `audit.Verify` (`xferd audit-verify --config ...`) periodically.
9. Upgrades: stop gracefully (`SIGTERM` returns running transfers to the queue without a crash penalty); the journal format is versionless today, so keep backups of `/var/lib/xfer` before upgrading across minor versions. Roll back by restoring binaries; completed history is preserved.
10. Backup and restore: the state directory is the only state. Back it up while stopped, or accept that a crash-consistent copy is also valid (the journal tolerates a torn tail).
11. Multi-host: run one daemon per host with its own state directory; there is no clustering. Use idempotency keys when drivers retry.
12. Air-gapped sites: only the backend URL is contacted; no telemetry.

## 8. Signed releases plan

Build with `scripts/build-all.sh` (static, `CGO_ENABLED=0`, `-trimpath`, stripped, reproducible flags) for linux, darwin and windows on amd64 and arm64, and produce `SHA256SUMS`. Planned, not done: sign `SHA256SUMS` and each artifact with a hardware-backed key (cosign keyless via the CI OIDC identity, or minisign with an offline key); publish an SBOM (`go version -m`, CycloneDX) and SLSA provenance from CI; sign macOS binaries (Developer ID plus notarization) and Windows binaries (Authenticode) and ship an MSI/pkg for unattended installs; publish `stable` and `latest` channels with N-1 support; verify signatures in the installer and in any self-update path (there is no self-update in the daemon). `govulncheck` and dependency review in CI. The project currently has zero third-party dependencies (standard library only), which removes most supply-chain exposure.

## 9. Common transfer-agent weaknesses and how xfer addresses them

These are generic failure modes for unattended transfer agents, used as a design checklist.

| Weakness | xfer design | Proof |
|---|---|---|
| Unauthenticated local API | every `/v1` route needs a scoped token; `/healthz` reveals nothing | `TestUnauthenticatedRejected`, e2e |
| World-writable local socket, TCP on all interfaces | 0600 socket in 0700 dir; non-loopback needs mTLS | `TestUnixSocketPermissions`, `TestTCPListenRules`, `TestMutualTLSOnNonLoopback`, e2e refusal |
| Service running as root | refuses uid 0 in default mode; hardened non-root unit | `TestUnprivilegedRefusesRoot`, systemd score 1.2 |
| No restart policy or boot enablement | `Restart=on-failure`, `WantedBy`, `Type=notify`, quarantine of poison transfers | unit file, `TestPoisonTransferQuarantined` |
| A single panic takes the whole process down | per-worker and per-transfer recover | `TestPanicInWorkerFailsTransferNotProcess` |
| Secrets in argv or plaintext state | no key flag, systemd credential or 0600 file or env, no secrets in state | secure-defaults e2e, config tests |
| Unbounded worker count (unbounded memory) | hard ceiling, memory budget, GOMEMLIMIT | `TestAbsurdWorkerCountRejected`, heavy tests |
| Only completed chunks survive a crash | same granularity, but parts that landed server-side are adopted via reconcile and chunk size is configurable; streaming mode keeps memory flat for large chunks | kill -9 e2e |
| Integrity checks that can be bypassed by default | not applicable; per-chunk and tree hashes are always verified | engine tests |
| Documentation drifting from behavior | one binary behavior, strict config, `xferd check` | config tests |
| Outdated dependencies | zero third-party dependencies | `go.mod` |

## 10. Known limits

See the known open items in `README.md`. The most important: only Linux was run; only local mock backends and a companion test control plane (xcloud) were used; no real S3 or MASV; OIDC is a design; Windows and macOS are build-only; polling watchers have latency up to the poll interval; the journal has no format version; peer-credential checks are Linux only.
