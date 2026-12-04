# Failure semantics

This document states what xfer guarantees when things go wrong, and where those guarantees stop. Statements about durability are about process death (`kill -9`, panics) with the kernel still running, plus injected I/O failures in tests. Physical power loss has not been tested.

## Journal

- The journal (`<state_dir>/journal.log`) is append-only. Each record is framed as `[length u32][crc32c u32][payload]` and is fsync'd before the operation it describes is acknowledged.
- One writer. On Unix builds it is locked with `flock`. After taking the lock, open checks that its descriptor is still the file at the journal path, so it never writes to a file that a compaction has replaced. Non-Unix builds (Windows included) have no lock, and running a second writer there is unsupported.
- Every open syncs the journal's directory and all of its ancestors before the first record is acknowledged (skipped on Windows, where the standard library cannot sync a directory). If any of them cannot be synced, the daemon refuses to record anything.
- On open, only a torn tail is repaired: a record header cut off by end of file, or a final record whose declared length is plausible (at most the 1 MiB writer maximum) and whose extent runs past, or ends exactly at, end of file with a bad checksum. If any complete, checksummed frame appears after the bad record, the repair is refused.
- These conditions fail the open as corrupt and leave the file untouched for inspection: a declared length above the writer maximum; a bad checksum in a record that ends before end of file; an invalid record followed by a valid frame. The daemon does not start until an operator repairs or moves the journal.
- Residual risk: the format cannot tell a damaged length field from a torn append when nothing valid follows it. Such a record, and everything after it, is discarded as a torn tail.
- A failed append is truncated back and the truncation is fsync'd. If the rollback itself fails, the journal refuses further appends until it is reopened.
- Compaction writes a snapshot to a temporary file, fsyncs it, locks it, renames it into place and syncs the directory. It checks every snapshot entry against the writer maximum before writing anything, and refuses (leaving the journal as it was) if one is too large.
- The journal has no format version field yet (see the known open items in `README.md`).

## Transfers and state changes

- A transfer is dispatched only after its `running` record is durable. Pause, cancel, resume, remove and automation changes are acknowledged only after their record is durable. Otherwise the call returns an error.
- Upload and download progress counts only once its part record is durable. For downloads, the chunk's data is fsync'd before its part record is written.
- A transfer found `running` at startup counts as an unclean shutdown. With auto-resume on, it is queued again while its crash count is below the limit (default 5). At the limit it is left `failed` (quarantined), and `xfer resume ID` resumes it after investigation. A panic inside a worker is recovered and fails only that transfer.
- `SIGTERM` stops gracefully: running transfers return to the queue without a crash penalty.

## Uploads, and delete or move after upload

Source deletion and move are **off by default** (`allow_source_delete: false`). Enabling them requires the policy setting, a token with the `delete` scope, and explicit confirmation.

- A delete or move runs only after the upload is finalized and its checksum verified, and only after a durable "post-action pending" record. A restart finishes a pending post-action and never uploads again.
- Before unlinking an unchanged source, on every attempt, the daemon requires all of the following:
  - The planned expiry (the one recorded when the transfer was created) and the recorded expiry are both present and not passed.
  - The backend reports the same object ID as complete, at the uploaded size, with the verified checksum where the backend reports one, and with an expiry that has not passed.

  The deadlines are checked again after the backend answers. A missing value, an unreachable backend or any mismatch keeps the source and leaves the delete pending.
- A source that is gone, or no longer matches the uploaded size and mtime, is not touched. A delete that policy no longer allows is skipped and audited.
- If the post-action fails (read-only directory, move target not a directory, and so on), the transfer ends `failed` with `post_pending: true`. `xfer resume ID` retries only the post-action.
- The source directory is identified by device, inode and, where the platform and filesystem report one, birth time. Each attempt opens the directory at the source's path, requires that identity, unlinks through the held directory handle and syncs it. If the directory at the path is a different one, or is missing, the action stays pending. Without a birth time, a recreated directory can reuse the same device and inode (ext4 does this), and a retry that would only acknowledge an earlier attempt stays pending. Directory identity checks need a Unix build. Directory sync is skipped on Windows.
- Limits: the source is checked by size and mtime and then unlinked by name. A different file placed at that name in between can be unlinked instead. The backend check is point-in-time.
- A journal from an earlier internal revision may lack the planned-expiry provenance marker. In that case the planned deadline is treated as unknown, and a delete that would unlink stays pending.

## Downloads

- A download stages in `.<transfer-id>.xfer-part` in the destination directory. Every chunk's SHA-256 is verified before it counts, and the whole-object tree hash is verified before publishing. A resumed download re-hashes the chunks the journal says are done before skipping them.
- The allowed root is opened with `os.OpenRoot`. The destination is reached one directory at a time without following symlinks, and each handle's identity is checked. On Linux the partial is opened with `openat(O_NOFOLLOW)`.
- Publishing without `--overwrite` uses `link(2)`, which never replaces an existing name: of two downloads to one name, the first to link wins. If `link(2)` is unavailable (for example on FAT or exFAT), publishing falls back to check-then-rename, which can replace a file created in between. With `--overwrite`, rename replaces the destination.
- If the daemon stops after publishing but before recording completion, the next run recognises its own published file by identity, re-hashes it against the object, and completes.

## Retention

Automatic retention (`cleanup_days`, default 7) never removes a transfer in any of these cases:

- Its post-action is pending.
- Its last durable state is not terminal.
- It is running.
- It changed after the cutoff.

These conditions are re-checked under the same lock as each removal record. `xfer rm ID` is separate and removes a finished transfer on request.

## Listing limit

`xfer ls` returns at most the 1,000 most recently created transfers, with no total and no continuation. `xfer status ID` reads any transfer by ID.
