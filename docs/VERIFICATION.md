# Verification

This page lists the results in `README.md` and how each was produced. Every number here was **measured locally** on Linux amd64 with Go 1.27.3. The historical benchmarks below cover Linux. The newer restart tests also ran natively on macOS. The Windows CI job checks writer exclusion and policy ownership. All transfers used local test services.

### Reproduce the current restart and build checks

```sh
scripts/build-all.sh --check
go test -race -count=1 ./...
go test -v -count=1 ./internal/engine -run 'TestResumeReconcilesConcurrentLostPartReplies|TestReplayMissingReceipt|TestUploadBindsReceiptsToPlan'
```

The restart test logs PUT counts and reads the completed object back. The replay test checks that stale progress stays invalid after compaction and that a failed journal append leaves the previous state intact. These are local tests with controlled storage. They cannot predict field throughput.

### Earlier measurements

There are three groups of results, measured at different times:

1. **Release checks**: this exact tree, run just before the initial public commit.
2. **Mutation testing**: run on the same code just before export. Since then only comments, test identifiers, a fixture path and three error-message strings have changed. The section below gives the details.
3. **Scale, benchmark, fuzz and `kill -9` runs**: from the original development machine (8-core Xeon, Linux 6.12). The captured output is in `docs/results/`.

## 1. Release checks (this tree)

```sh
go build ./...                       # exit 0
go vet ./...                         # exit 0, no findings
gofmt -l .                           # no output
go test -race -count=1 ./...         # exit 0
```

`go test -race -count=1 ./...` results:

- Packages: 14 passed, 5 have no test files (`cmd/mockcloud`, `cmd/xfer`, `cmd/xferd`, `internal/backend/mockcloud`, `internal/client`).
- Tests: 250 top-level tests and 84 subtests passed, 0 failed.
- Skipped: 4 opt-in tests (heavy, benchmark and race-build variants, which are enabled by environment variables; see `README.md`).

Cross-compile and vet, exit 0 for each target:

```sh
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go build ./... && GOOS=${t%/*} GOARCH=${t#*/} go vet ./...
done
```

The local quick start in `README.md` was also run end to end: `mockcloud`, `xferd init`, `xferd run`, then a dry-run upload and a 50 MiB upload with `--wait`. The upload completed 7 of 7 parts, and `xfer ls` listed it.

## 2. Mutation testing

The aim is to prove that the tests are not vacuous. Each mutation is a small, deliberate defect in a security or correctness check, for example:

- dropping the no-follow flag;
- skipping a directory sync;
- trusting a backend's "complete" without checking the object ID;
- keeping the oldest 1,000 transfers instead of the newest.

A mutation counts as caught only when a specific named test fails.

- **Result: 133 of 133 mutations caught.** The runs used `go test -p 4`. Six runs had to be repeated because of a toolchain setup failure on a shared build cache; that failure was unrelated to the mutations.
- In the same pass, the race suite and the darwin and windows cross-compiles exited 0.
- `scripts/mutate.sh` is the single-mutation helper: it applies one `sed` substitution, expects the named tests to fail, then restores the file. The batch driver and logs from the full run are not part of this repository.
- Since the export, every code difference from the tested tree has been checked by comparing comment-stripped Go source. The only differences are:
  - comments;
  - three runtime message strings that now say "revision" instead of an internal label;
  - renamed test functions and test-only IDs;
  - a renamed test fixture file.

  The fixture's embedded source path was rewritten and its CRC frames recomputed.

## 3. Scale, benchmark, fuzz and kill -9

These were measured on the original development machine against `mockcloud` on localhost. In discard mode, `mockcloud` verifies each part's checksum and then drops the bytes. Sparse source files read quickly, but cost the same SHA-256 work as random data.

| Test | Result | File |
|---|---|---|
| 8 GiB sparse file, 8 MiB chunks | 3.0 s, 2841 MB/s, daemon peak RSS 164 MiB | `heavy.txt` |
| 8 GiB sparse file, 64 MiB chunks (streaming) | 2.6 s, 3261 MB/s, daemon peak RSS 23 MiB | `heavy.txt` |
| 500 concurrent transfers of 6 MiB | 1.6 s (317 transfers/s), 64 active (the ceiling), peak RSS 164 MiB | `heavy.txt` |
| Sustained 4 × 8 GiB | 9.9 s, 3457 MB/s, RSS max 348 MiB with a 256 MiB buffer budget | `heavy.txt` |
| Raw PUT, no checksums | 14994 / 15637 MB/s (median / best of 5) | `bench.txt` |
| Raw PUT, SHA-256 on both sides | 4381 / 4420 MB/s | `bench.txt` |
| xfer engine (journal, verify, hash) | 4315 / 4512 MB/s (98% of raw with SHA-256) | `bench.txt` |
| `kill -9` upload, 60 MiB | killed 3 times; final process sent 30 of 60 MiB; backend hash matched | `kill9.txt` |
| `kill -9` download | resumed, hash matched | `kill9.txt` |
| Fuzzing, about 15 s per target | `FuzzRequests` 845k execs, `FuzzReplay` 63k, `FuzzGuard` 1.68M, `FuzzAuthenticate` 241k, `FuzzParse` 160k; no crashes | `fuzz.txt` |
| `systemd-analyze security --offline` | 1.2 (unprivileged unit), 2.4 (privileged example) | `systemd-analyze.txt` |

`unit-and-e2e-race.txt` has per-package coverage from that earlier run. The suite has grown since, so use section 1 for current test counts.

## Independent review and hardening

After the first version, the code went through an independent adversarial review over several revisions. Each finding was fixed, or documented as a limit, and turned into a regression test. The tests are in the `rev<N>_test.go` files, where N is the hardening revision that added them. The main changes:

- **Strict finalize.** A finalize rejection from the xcloud control plane is a permanent error, never "already done", so the source cannot be deleted after a failed delivery.
- **Durable acknowledgements.**
  - Dispatch, pause, cancel, resume, remove and automation changes are acknowledged only after their journal record is durable.
  - Part progress counts only after its record is durable.
  - Compaction is atomic with respect to every record.
- **Gated source deletion.**
  - A durable "post-action pending" record comes before any delete or move.
  - Before unlinking, the backend must confirm the exact object (ID, completeness, size, checksum, expiry), and both the planned and the recorded deadlines are checked.
  - The source directory is identified by device, inode and birth time, and is unlinked and synced through a held handle.
- **Download confinement and publish.**
  - Downloads use descriptor-relative traversal from `os.OpenRoot`, with no symlinks and identity checks at each step.
  - Publishing uses `link(2)`, so it never overwrites.
  - Identity is checked again after publishing.
  - A published file is recovered by identity after a crash.
- **Journal robustness.** Only a genuine torn tail is repaired. A plausible-looking torn record that is followed by a valid frame refuses repair, and oversized or mid-file corruption fails the open. Every open syncs the directory chain, and compaction refuses entries above the record limit.
- **Retention safety.** Retention never removes a pending, non-terminal, running or recently changed transfer. These checks are re-decided under the removal lock.

`docs/FAILURE-SEMANTICS.md` states the resulting guarantees and their limits.
