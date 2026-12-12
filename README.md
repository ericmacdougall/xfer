# xfer

xfer is a reference implementation of an unattended file-transfer agent, written in Go. It has two parts:

- **`xferd`**: the transfer daemon.
- **A local control plane**: a REST API, the `xfer` CLI and an MCP stdio bridge for AI agents.

Eric MacDougall built xfer to explore how a transfer client can recover from interrupted uploads and expose the same controls to people and software agents.

It has not been deployed in production. See [Known open items](#known-open-items).

## Contents

- [Architecture](#architecture)
- [Build and test](#build-and-test)
- [Try it locally](#try-it-locally)
- [Commands](#commands)
- [Design choices](#design-choices)
- [What has been verified](#what-has-been-verified)
- [Known open items](#known-open-items)
- [Further reading](#further-reading)

## Architecture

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
                                                     +--------------------------+------------------+
                                                     | httpbackend  -> mockcloud (local test cloud) |
                                                     | xcloud       -> presigned-URL control plane  |
                                                     |                 (upload only)                |
                                                     +---------------------------------------------+
```

| Path | Role |
|---|---|
| `cmd/xferd` | Daemon (`run`, `init`, `check`, `audit-verify`) |
| `cmd/xfer` | CLI and `xfer mcp` (MCP stdio bridge) |
| `cmd/mockcloud` | Local test storage server that implements xfer's own multipart protocol |
| `internal/engine` | Transfers, scheduler, workers, automations (watch folders), post-actions |
| `internal/journal` | Append-only, fsync'd, CRC-framed state log with torn-tail repair and compaction |
| `internal/api` | REST API, listeners (unix socket, loopback TCP, mTLS), tool catalogue |
| `internal/auth` | Scoped tokens (hashed at rest), rate limits, HMAC confirmation tokens |
| `internal/audit` | Hash-chained JSON-lines audit log |
| `internal/policy` | Path guard, limits, unprivileged and privileged modes, administrator policy |
| `internal/backend` | Backend interface, HTTP client, xcloud adapter |
| `internal/limiter`, `internal/retry` | Live-adjustable token-bucket bandwidth limits; capped backoff with full jitter |
| `deploy/` | Hardened systemd units, example config and policy |
| `test/` | End-to-end tests (real daemon processes, `kill -9`), heavy and benchmark tests |

The code uses only the Go standard library; there are no third-party dependencies.

[`DESIGN.md`](DESIGN.md) has the full architecture, threat models and an enterprise deployment guide.

## Build and test

Use Go 1.27.3 or later (see [go.mod](go.mod)). The daemon stores progress in its own [Go journal](internal/journal/journal.go). It has no SQLite driver or C library dependency. A single machine can build the command binaries for all six targets. Run the race detector separately on a native host with cgo and a C toolchain.

```sh
scripts/build-all.sh --check        # disposable cross-build and checksum check
scripts/build-all.sh                # CLI and daemon binaries in release-out/
```

The [build script](scripts/build-all.sh) inspects the OS, architecture and cgo setting in all three commands for Linux, macOS and Windows on amd64 and arm64. Only the CLI and daemon go into the distribution. A successful cross-build leaves native behavior, installers and platform signing to separate checks.

```sh
go build ./...                      # all packages
go build -o bin/ ./cmd/...          # xferd, xfer, mockcloud binaries into bin/
go vet ./...
gofmt -l .                          # must print nothing
go test -race -count=1 ./...        # unit, API, fuzz seed corpora, end-to-end kill -9 tests
```

Optional, slower runs:

```sh
go test -run xxx -fuzz FuzzRequests -fuzztime 30s ./internal/api     # also FuzzReplay (journal), FuzzGuard (policy),
                                                                     # FuzzAuthenticate (auth), FuzzParse (config)
XFER_HEAVY=1 XFER_GIB=8 go test -v -run Heavy ./test                 # multi-GB sparse files, 500 concurrent transfers
XFER_BENCH=1 go test -v -run BenchmarkVsRaw ./test                   # localhost throughput versus raw HTTP PUT
XFER_RACE_BUILD=1 go test -run Kill9 ./test                          # kill -9 tests against race-instrumented daemons
```

CI (`.github/workflows/ci.yml`) runs `go build`, `go vet`, a gofmt check and `go test -race` on `ubuntu-latest`.

## Try it locally

This runs entirely on your machine against the bundled `mockcloud`, and needs no accounts.

```sh
go build -o bin/ ./cmd/...
mkdir -p /tmp/xdemo/files /tmp/xdemo/cloud
echo secret > /tmp/xdemo/backend.token && chmod 600 /tmp/xdemo/backend.token
bin/mockcloud -listen 127.0.0.1:18080 -data /tmp/xdemo/cloud -token-file /tmp/xdemo/backend.token &
cat > /tmp/xdemo/xferd.json <<JSON
{"state_dir":"/tmp/xdemo/state","listen":"unix:///tmp/xdemo/run/xferd.sock","allowed_roots":["/tmp/xdemo/files"],
 "backend":{"type":"http","url":"http://127.0.0.1:18080","token_file":"/tmp/xdemo/backend.token"}}
JSON
chmod 640 /tmp/xdemo/xferd.json
bin/xferd init --config /tmp/xdemo/xferd.json --token-out /tmp/xdemo/admin.token
bin/xferd run  --config /tmp/xdemo/xferd.json &
export XFER_SERVER=unix:///tmp/xdemo/run/xferd.sock XFER_TOKEN_FILE=/tmp/xdemo/admin.token
head -c 52428800 /dev/urandom > /tmp/xdemo/files/a.bin
bin/xfer upload /tmp/xdemo/files/a.bin --dry-run     # plan only, no side effects
bin/xfer upload /tmp/xdemo/files/a.bin --wait
bin/xfer ls
```

The daemon refuses to start as root in its default mode. It also refuses allowed roots under protected prefixes such as `/proc` or `/dev`.

## Commands

```
xfer upload FILE [--name N --expires 72h --dry-run --wait --chunk-mb N]
xfer download OBJECT_ID --dir D [--name N --overwrite --wait]
xfer ls | status ID | pause ID | resume ID | cancel ID | rm ID [--remote --yes]
xfer watch add --name N --dir D [--recursive --include G --exclude G --post none|move|delete]
xfer settings [--workers N --up-bps N --down-bps N]
xfer token create --label L --scopes read,transfer [--ttl 24h --dry-run-only --rate 5]
xfer audit | stats | whoami | tools | mcp
xferd run|init|check|audit-verify --config FILE
```

Output is JSON. When the daemon returns an error, it is printed as JSON on stderr. Errors raised by the CLI itself, such as an unreachable server, are plain text on stderr. Either way the exit code is non-zero.

## Design choices

Everything in this section is implemented in this repository.

**Resumable chunked transfer**

- Files move in fixed-size parts. Upload parts run in parallel under a global worker semaphore and a memory budget.
- An upload uses its transfer ID as the creation idempotency key. On restart the engine [checks the receipts](internal/engine/upload.go) before scheduling work. The [journal](internal/journal/journal.go) records each acknowledged part. Missing or mismatched parts return to the queue when the backend supplies a complete digest list.
- By default, uploads buffer parts when the planned chunk size is at most 16 MiB and fits the memory budget. The budget counts in-flight payload bytes. Full chunks reuse pooled buffers. A short final part allocates only its own length and stays out of the pool. The pool limits retained buffers separately, so the budget is not a bound on process memory. Larger chunks stream in two passes (hash, then send) with 256 KiB buffers.

**What if storage accepted two parts just as the connection dropped?**

The [restart test](internal/engine/resume_reconcile_test.go) uses three workers, four parts and a local HTTP server. Storage accepts parts 1 and 2, but their replies never reach the agent. The journal contains only part 3. Part 4 has never arrived. Restart the engine and inspect the PUT counts.

| Evidence at restart | Parts sent again or for the first time |
|---|---|
| Receipts for 1 and 2 match hashes of the corresponding source ranges, and 3 still matches the journal | 4 |
| Storage has different bytes for 1, with exactly the same length | 1 and 4 |
| Storage has different bytes for the already acknowledged part 3 | 3 and 4 |
| No comparable digest list is available, as with xcloud | 1, 2 and 4 |

```sh
go test -count=1 -v ./internal/engine -run '^TestResumeReconcilesConcurrentLostPartReplies$'
```

Several workers can lose a reply at once. After a restart, the amount of duplicate traffic depends on which receipts can be checked. A live retry can also repeat a PUT before a restart. The test compares the complete downloaded payload to the source. See [failure semantics](docs/FAILURE-SEMANTICS.md) for the assumptions.

**Integrity hashing**

- Each part carries a SHA-256. A download verifies every chunk before it counts, and verifies the whole-object tree hash (SHA-256 over the concatenated part digests) before the file is published.
- The HTTP backend must confirm the object identity, completed state, byte count and locally computed tree hash. A redirect cannot acknowledge a part.
- A resumed download re-hashes its already-journalled chunks before skipping them.
- With the upload-only xcloud adapter, the tree hash is computed from the agent's own part digests, and the server checks only part presence and size.

**Crash-safe state**

- Every state change is an fsync'd, CRC-framed journal record, written before the change is acknowledged.
- Download data is fsync'd before its part is journalled.
- Downloads stage in `.<transfer-id>.xfer-part` and publish with `link(2)`, which never overwrites. Overwrite is an explicit flag that uses rename.
- A transfer that keeps crashing the daemon is quarantined after 5 unclean shutdowns. A panic in a worker fails that transfer, not the process.

**Delete or move after upload is off by default**

- Deleting or moving the source needs all of these:
  - `allow_source_delete` in the config.
  - A token with the `delete` scope.
  - Explicit confirmation.
- It runs only after the upload is finalized and verified, the source is unchanged, and the backend still reports the object complete and unexpired.
- A durable "pending" record means a crash never re-uploads and never deletes early.
- Remote deletion is also off by default (`allow_remote_delete`). It uses a two-step HMAC confirmation token bound to principal, operation and target.

**Retry and flow control**

- Retries use capped exponential backoff with full jitter and honor `Retry-After`.
- Transport errors, 5xx, 408, 429 and checksum mismatches are retried. Other 4xx responses fail fast.
- A stall watchdog cancels attempts that move no bytes.
- Upload and download bandwidth limits are shared token buckets that can be changed live.

**Watch folders**

- Watch folders are polled; no privileged watcher is needed.
- A file is taken only after it has been stable across at least two scans and the quiet period.
- Symlinks are never followed, and temp and dot files are ignored.
- The journal tracks completed work. Recovery may resend a part if its acknowledgment is uncertain.

**Expiry**

- Every upload has an expiry (default 7 days, capped by `max_expiry_hours`).

**Secure by default**

- The daemon runs unprivileged and refuses to run as root in its default mode.
- Every API route requires a scoped bearer token. Only the SHA-256 of each token's secret is stored, in a 0600 file.
- The unix socket is mode 0600 inside a 0700 directory, with a peer-UID allowlist on Linux.
- Non-loopback TCP is refused unless mTLS (TLS 1.3, client certificates required) is configured.
- Request bodies are strict JSON: 1 MiB cap, unknown fields rejected.
- The backend credential comes from a systemd credential, a 0600 file or an environment variable. It is never passed on the command line or written to state.
- The audit log is hash-chained.
- Privileged mode (read any file under administrator-chosen roots) is an explicit, multi-gate opt-in. `DESIGN.md` section 6.2 covers it.

**Agent-friendly API**

- `GET /v1/tools` lists only the tools the caller's scopes allow, with JSON schemas. `xfer mcp` serves them over MCP stdio.
- `?dry_run=true` plans without side effects. `dry_run_only` tokens are forced into dry-run.
- Per-principal rate limits return 429 with `Retry-After`, and `Idempotency-Key` makes retried POSTs safe.

[`docs/FAILURE-SEMANTICS.md`](docs/FAILURE-SEMANTICS.md) states exactly what is and is not guaranteed under failure.

## What has been verified

All numbers below were **measured locally** on Linux amd64 with Go 1.27.3. The later resume checks also ran on macOS. The native Windows CI job covers journal exclusion and policy trust. All transfers used local test services. [`docs/VERIFICATION.md`](docs/VERIFICATION.md) has the details.

| Check | Result (measured locally) |
|---|---|
| `go build ./...`, `go vet ./...`, `gofmt -l .` | clean |
| `go test -race -count=1 ./...` | exit 0. 250 top-level tests and 84 subtests passed, 4 opt-in tests skipped, 0 failures. 14 packages with tests, 6 without |
| Mutation testing (deliberate defects in security and correctness checks, each expected to fail a named test) | 133 of 133 mutations caught |
| Cross-compile (linux, darwin, windows × amd64, arm64) | builds succeed |
| `kill -9` end to end (real daemon, real SIGKILL, restart, resume) | 60 MiB upload killed 3 times; the final process sent 30 of 60 MiB and the backend hash matched. The download test also matched |
| 8 GiB sparse file upload, localhost mockcloud | 2841 MB/s with 8 MiB chunks (peak RSS 164 MiB); 3261 MB/s with 64 MiB chunks (streaming, peak RSS 23 MiB) |
| 500 concurrent 6 MiB transfers | 1.6 s, 64 active workers (the ceiling), peak RSS 164 MiB |
| Engine versus raw HTTP PUT with SHA-256 on both sides (4 GiB, 16 MiB chunks, 16 workers) | 4315 vs 4381 MB/s median (98%) |
| Fuzzing, 15 s per target | 5 targets, no crashes (smoke runs, not long campaigns) |
| `systemd-analyze security --offline` | exposure 1.2 for the unprivileged unit, 2.4 for the privileged example |

The design also went through an independent review. Each finding from that review became a regression test. Those tests are the `rev*_test.go` files, named after the hardening revision that added them.

## Known open items

- **Platform limits.** The race suite runs on Linux and macOS. Windows coverage is limited to cross-builds and focused native CI tests.
  - macOS: peer-credential checks (`LOCAL_PEERCRED`) are not implemented. The unix-socket UID allowlist fails closed there, so a token is still required.
  - Windows uses an exclusive journal byte-range lock. Compaction uses directory-relative replacement on NTFS. Filesystems that refuse replacement keep the old journal locked and usable. Directory sync is skipped. There is no named-pipe transport or pipe client-SID check. Unverifiable admin policy ownership is treated as untrusted.
- **Power loss is untested.** Durability claims cover process death with the kernel alive, plus injected I/O failures.
- **Concurrent source changes.** Use a stable staging directory. Opt-in deletion or move now [checks file identity and rehashes the source](internal/engine/source_recheck_test.go), even when size and mtime match. Budget an extra full read for that action, especially on shared storage. This cannot make a pathname operation atomic with the preceding check. A writer may still race the initial open or the final unlink or rename.
- **Journal format.** There is no format version field yet.
- **Backends.**
  - No real S3 (SigV4) adapter exists.
  - The xcloud adapter is upload-only and re-sends parts that reached storage but were not journalled.
- **Not implemented.**
  - OIDC/SSO is designed behind an `Authenticator` interface but not implemented.
  - Release signing, SBOM and provenance are planned (`DESIGN.md` section 8) but not done.
- **Untested deployment paths.**
  - Privileged mode is unit-tested with euid and capability overrides, but has not been run as real root or with real `CAP_DAC_READ_SEARCH`.
  - The systemd units were analysed offline, not installed.
- **Watch-folder latency.** Watchers poll, so pickup latency is up to the poll interval plus the quiet period.
- **Test coverage gaps.** WAN, packet loss and end-to-end bandwidth-limit accuracy are untested. Fuzzing has only had short runs.

## Further reading

- [`DESIGN.md`](DESIGN.md): architecture, transfer lifecycle, threat models, deployment modes, enterprise guide, release plan.
- [`docs/FAILURE-SEMANTICS.md`](docs/FAILURE-SEMANTICS.md): journal, post-action, download and retention guarantees and their limits.
- [`docs/VERIFICATION.md`](docs/VERIFICATION.md): how each result above was produced.
- [`docs/results/`](docs/results/): captured output from the benchmark, heavy, fuzz, `kill -9` and systemd runs.

## License

MIT. See [LICENSE](LICENSE).
