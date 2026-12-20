# Unreleased

Operator-visible behavior changes land here during the development cycle and
are folded into `docs/releases/vX.Y.Z.md` at release time.

## cl-verify: pubkey feed lag metrics and JSON logs

`/metrics` of cl-verify now shows `verify_pubkey_feed_lag_epochs` and `verify_pubkey_feed_lag_alert` with the memory series. The process writes JSON log lines on stderr, as the other services do.

## cl-p2p: payload envelope protocols served with a store

A cl-p2p with `store_socket` and `store_uid` listens for `execution_payload_envelopes_by_range/1` and `execution_payload_envelopes_by_root/1` unless `[p2p] serve_envelopes` is false. `serve_envelopes = true` without a store is still refused. Without a store the two ids stay unregistered.

## cl-p2p: inbound cap per /24, reserved outbound slots, column fetch from more than one /24

cl-p2p admits at most 16 inbound connections from one IPv4 /24 or IPv6 /48. Inbound peers cannot take the 32 reserved outbound slots. A custody-column request prefers a peer from a /24 or /48 that has not yet served that block, when such a peer is connected.

## cl-sync: couple a block batch with its envelopes and custody columns

`cl-sync` joins a validated block batch with its envelopes and custody columns into one
`ImportBatch`. Items are keyed by block root. Columns leave in `(slot, column_index)` order.
An envelope whose custody columns are missing or incomplete is `DaPending`, and the block still imports.
A column or envelope whose slot is not the slot of its block is rejected.
A batch over 128 blocks, 16,384 columns, or 8 MiB of column SSZ is split. No item is lost.

## cl-p2p: RequestDataColumnsByRange asks a peer for the custody columns of a slot range

- `cl-p2p` serves `RequestDataColumnsByRange` on `ethswarm.p2p.v1`. The caller names the
  peer. `count * len(columns)` above 16,384 is a contract violation, and no peer is asked.
  The columns return in `(slot, column_index)` order. Give the method to `cl-sync` in the
  `[methods]` table of `/etc/ethswarm/cl-p2p.toml`.

## cl-p2p: RequestPayloadEnvelopesByRange asks a peer for the envelopes of a slot range

- `cl-p2p` serves `RequestPayloadEnvelopesByRange` on `ethswarm.p2p.v1`. The caller names the
  peer. A count above 128 is a contract violation, and no peer is asked. A missing envelope is a
  legal answer. Inbound serving of `execution_payload_envelopes_by_range/1` follows the store
  and `serve_envelopes`. Give the method to `cl-sync` in the `[methods]` table of
  `/etc/ethswarm/cl-p2p.toml`.

## Beacon API: debug state SSZ on loopback

cl-api now serves `GET /eth/v2/debug/beacon/states/{state_id}` as SSZ when the request asks for `application/octet-stream`. The route reads a stored epoch snapshot from cl-store. A state id with no stored snapshot is 404. Every other debug route stays off. The Beacon API still binds to `127.0.0.1` by default (#1547).

## cl-p2p warm restart: node key, peer DB, and discv5 table

After a restart, cl-p2p loads the same node key from the systemd credential. The peer ID stays the same.
`state_dir` keeps `peers.json`: peer IDs, addresses, last-seen times, scores, and bans.
The file is written every 30 s and on SIGTERM, through a temporary file and a rename.
After the first subscriptions, the start dials the recent high-score peers from that file.
cl-discv5 keeps `table.enrs` and `local.enr` in its `state_dir`. On start it adds each saved record before discv5 starts.
The local ENR `seq` stays the same when the record content stays the same. A content change bumps `seq` by one.
While chain.v1 is down, gossip IGNOREs without a Validate call, Status answers from the cache, and no peer is penalised.
The grace lasts 2 epochs. After 2 epochs plus 1 slot, the peer set is trimmed to 6 and only Status and Ping stay.

## Reconstruction of missing columns under CPU, memory and queue bounds

cl-chain reconstructs the missing columns of a block when that block holds at least 64 verified
columns. One block root starts at most one reconstruction. A new root is IGNORE when
`[chain.reconstruct] max_pending` jobs already wait or run. A job whose memory estimate
(`blobs × 128` cells) is above `max_job_bytes` is IGNORE. The recover lane of cl-verify uses
2 threads by default (`--lane-threads`). A supernode sets `--lane-threads 4`. Jobs of a block
that became unavailable, or whose columns finality pruned, are cancelled. `/metrics` shows
`da_reconstruct_queued`, `da_reconstruct_running`, `da_reconstruct_refused_total` and
`da_reconstruct_duration_seconds`. After reconstruction, cl-chain offers each recovered column
on `WatchPublish`. cl-p2p publishes that column only on a subscribed column subnet.

## Beacon API: request concurrency 429, state and validator cost budgets, slow SSE readers closed

The Beacon API now caps in-flight requests for all clients together and for each client IP.
A request above either cap answers 429 and sends no partial body.
A validator `id` list over the count budget answers 413 and sends no array.
A state read over the size budget answers 413 and sends no partial body.
An `/eth/v1/events` reader whose queue stays full for 5 s is closed.
One more event stream than `http_max_event_streams` still answers 503.

## Shipped in v0.9.0 without a release note

The code of the changes below is in v0.9.0. The v0.9.0 release notes do not describe them. The text of each change is the release note of its PR.

### Proposer preparation: no POST from an index registry that went stale after a revocation; re-sent once the indices are re-checked

- After rvc marks a beacon node as revoked, proposer preparation waits for the validator indices
  to pass a re-check. rvc stops proposer preparation when it detects a stale registry after a node
  revocation. While the index registry is stale, rvc sends no `prepare_beacon_proposer` POST. The
  revoked node can retain an earlier preparation. If a revocation occurs during a POST, that POST
  can reach the node with old indices. rvc sends the corrected indices after revalidation. It
  sends them in the same epoch. It does this also when the preparation for that epoch was already
  done. It does this also when the number of resolved keys does not change. If a revocation occurs
  during a preparation POST, rvc does not count that POST as done. If the registry
  stays stale until the end of the epoch, the existing end-of-epoch warning names
  `PrepareProposers`. Proposals in that window use the default fee recipient of the beacon node. A
  beacon node can keep a preparation from before the revocation until that preparation expires on
  the node. The Beacon API has no "unprepare".

### Detection record: atomic create through a temp file and hard_link, non-blocking opens, temp sweep under the lock

The process creates the doppelganger detection record (`.rvc.doppelganger_record`) through a temporary file in the keystore directory.
The process publishes the complete record with a hard link.
A crash during the first write leaves no partial record at the final name.
The next boot does not exit 12 because of that partial write.
With detection on, the next boot removes stale temporary files after the lock step.
A keystore filesystem without hard links causes boot to exit 1 with detection on.
The error message names the missing hard-link support.

### Epoch boundary runner: the builder-registration step every epoch, with the 0–29 s jitter removed

#### Builder registration is re-sent every epoch

- The epoch-boundary runner re-sends the validator registration of each builder key in every epoch. It sends the registration at the first processed slot of each epoch. No random delay (jitter) comes before it.
- A re-send carries the cached signed registration. The service signs new keys and keys with changed fee recipients or gas limits.
- From the next epoch, the service removes a key whose `builder_proposals` flag is off. The relay keeps its registration of that key. When the flag returns to true, the service signs the key again.
- The runner retries a failed registration at the next slot of the same epoch, with no new signature. One registration round has a time budget of 10 s, plus one `validator_registration_batch_delay` for each batch after the first.
- Each epoch sends one registration POST for each batch of `validator_registration_batch_size` keys.
- Each registration round, retries included, starts one batch later than the round before (#964). Thus a round that reaches its time budget does not leave out the same keys each time.
- The runner also makes the proposer preferences broadcast (Gloas-1 and later), one time per epoch, with no random delay. One preferences attempt has a time budget of 10 s.

*Changed by #1007 (W4-E6b1): the proposer preferences step no longer makes one attempt per epoch. An attempt that fails or reaches its 10 s budget runs again at the next processed slot, until the beacon node accepts both broadcasts.*

### Detection record: a reused clear record is checked for owner and mode and fsynced again before signing

With doppelganger detection on, boot checks each reused detection record for owner and mode.
Boot then fsyncs the record and the keystore directory again.
Boot refuses to start with exit 1 until you fix a record with either condition:

- Another user owns the record.
- Group or other permission bits let another user access the record.

This includes a record that another user can read.
The error names these items:

- The record path.
- The uid or mode that boot finds.
- The required owner and mode.

Change the owner to the process user. Set mode 0600.
If an upgrade changes the container user, change the record owner before you start the new version.
Boot does not write the record during this check.

### Epoch boundary runner: proposer preferences from Gloas−1 with a per-slot retry and runner-fetched proposer duties

The validator client now sends the Gloas proposer preferences and builder preferences from the epoch before Gloas, and it retries them at each slot until the beacon node accepts them. Before this change, one failed attempt left the proposals of that epoch without preferences. On a cold start, the client first fetches the proposer duties that it needs, and it does not count an empty send as done.

### Detection record: clear-detection replaces an unparseable regular record; the refusal prints the clear hint

`rvc doppelganger clear-detection` now replaces a regular record that does not parse.
This includes a truncated, zero-filled, torn, or newer-format record.
The command holds the keystore lock and makes the force-window file durable first.
The next start runs a full forward window.

The command writes and fsyncs a clear temp record.
It then exchanges that file with the old record in one atomic step and fsyncs the directory.
If the record changes after the command reads it, or if the command cannot read it, the record and the marker stay.
The replace needs Linux. On another platform, the command refuses the replace.

The command leaves these entries unchanged at `.rvc.doppelganger_record`:

- A symlink.
- A directory.
- A FIFO.

For these entries, the error names the path. The marker stays. Do these steps:

1. Stop the process.
2. Remove the named entry. Use `rm` for a symlink or a FIFO. Use `rmdir` for an empty directory. Examine a directory that is not empty before you remove it.
3. Run the command again.

```bash
rm /var/lib/rvc/keystores/.rvc.doppelganger_record      # a symlink or a FIFO only
rmdir /var/lib/rvc/keystores/.rvc.doppelganger_record   # an empty directory only
rvc doppelganger clear-detection --datadir /var/lib/rvc/keystores --confirm
```

Do not remove a valid `detected` record by hand. That action skips the force-window file.
The boot refusal of a record that does not parse now gives the `clear-detection` command.
Boot still exits 12 for that record.

### Proposer preferences: one admission fence taken before reading duties and passed through both broadcasts

#### Gloas proposer preferences use one beacon-node admission per attempt

From the epoch before Gloas, the epoch-boundary runner signs and sends the proposer preferences and the builder preferences of the local proposals. Each attempt now takes one beacon-node admission before it reads the cached proposer duties. It signs each preference of the attempt under that admission. The runner signs Gloas proposer preferences only while the beacon node that served the duties is still admitted. When that node is revoked during an attempt, rvc does not sign the remaining preferences of the attempt. The step fails. It runs again at the next slot, with a new admission and with duties that rvc fetches again.

With no admitted node, the step does these three actions:

- It logs one warning with this message:
  `skipping builder preference sign: beacon node admission revoked`
- It signs nothing.
- It retries at the next slot.

### Fallback marker: one owned file per slashing database, refused at boot and cleared only by its own keystore

**Fallback detection marker: one file for each slashing database.** If the keystore and database directories differ, the drain can write the marker beside the database. The file name is `.rvc.doppelganger_detected.<db file name>`. The file records the keystore path. Boot stops with exit code 12 if it finds the owned file or the legacy file `.rvc.doppelganger_detected`. The writes and clears of these files in one directory hold the lock file `.rvc.doppelganger_lock`. `rvc doppelganger clear-detection --datadir <keys> --slashing-db-path <db> --confirm` removes the owned file only when it belongs to `--datadir`. It keeps a file that belongs to another keystore and prints its path and owner. If the owned file cannot be read, does not parse, or records no owner, or if a legacy file exists, the command stops and prints the path. Before you remove that file, stop each validator client whose slashing database is in that directory. Make sure that its validators do not run in another place. Remove the file. Run the clear command for each of those clients before it starts again. Boot refuses a slashing database file name that starts with `.rvc.doppelganger` (exit code 1). Unless boot can show that the database directory is the keystore directory, boot also refuses these paths (exit code 1): a file name longer than 228 bytes, a missing database directory, a symlink or a `..` in the directory path, a database file that is a symlink, and a database file with more than one hard link. A symlink in the directory path is refused also when it points to the keystore directory. Use the real path of the database. For a bare file name such as `slashing.sqlite`, the marker is in the working directory. The file records the keystore path as given, made absolute, so give `--datadir` with the same path as the validator client.

**Migration:** Do not install an older release until you clear the detection. An older release does not read the owned fallback name. If both keystore writes fail, the owned fallback can be the only detection record.

Before you remove a legacy file, make sure that no client uses that directory as its keystore directory. A keystore marker has the same name.

### Detection refusal: the exact clear command on every branch, a fallback-dir probe, and a bare DB file name

#### Boot refusal prints the exact clear-detection command

Boot refuses to start if it finds detection evidence. The log prints the exact clear-detection
command for the configured keystore and slashing database, for example
`rvc doppelganger clear-detection --datadir '/var/lib/rvc/keystores' --slashing-db-path
'/var/lib/rvc/slashing_protection.sqlite' --confirm`. Each path is absolute and in single quotes,
so you can run the command from any working directory, also when a path has a space or a shell
character. If a path is not valid UTF-8 or has a control character, the log gives no command:
type each path yourself. Every refusal prints this text: a keystore marker that is present,
corrupt or unreadable, the fallback marker beside the slashing database (owned or legacy name), a
`detected` record, and a record that does not parse. Before, some of these logs printed
`<data dir>` / `<slashing db>` placeholders and some printed no command.

With doppelganger detection enabled, startup now also tests the slashing database directory when
it is not the keystore directory. The shutdown drain writes the fallback marker there when the
keystore write fails. If that directory cannot take a durable test write, startup exits 1 and the
error names the directory. A setup whose database directory is read-only to the process now
refuses to start with detection enabled. Such a setup already failed at the first database write.

A bare database file name (`--slashing-db-path slashing.sqlite`) now gets the fallback marker in
the working directory, the same as `./slashing.sqlite`.

*Changed by #1020 (W4-D3b): the shutdown drain writes the fallback marker in each round, not only when the keystore write fails.*

### Slashing protection: rvc refuses a slot or an epoch above `i64::MAX`

rvc does not sign for a slot or an epoch above `i64::MAX`. An interchange file with such a value gets HTTP 400 before the import waits for its window.

Old releases stored such a value as a negative number (`2^63` became `i64::MIN`). rvc does not change these rows, and reads them back as the large value. A row with such a target or block slot, and such a block watermark, still refuse later signatures. In v0.9.0, a row with only such a source does not refuse an attestation that surrounds it. The section "an old row with a source epoch above the limit" below has the fix.

### Liveness loop starts after the last fallible boot step, with SIGINT/SIGTERM handlers installed first

**Doppelganger: the liveness loop starts after the last boot step that can fail.** The liveness loop now starts after the last boot step, and the `SIGINT` and `SIGTERM` handlers are installed just before it starts. Before this change, the loop started in boot step 6. A later boot error (the remaining services, the keymanager API, the background tasks or the epoch-boundary runner) returned without the shutdown drain. A detection that the loop had latched was then not written, and the next start gave the detected key a fresh window. A `SIGINT` or `SIGTERM` that came after the loop started and before the drain listened had the default action and stopped the process without the drain. Now no boot step can fail after the loop starts, and both signals go to the drain. Before handler installation, the operating system stops the process when it receives either signal. The loop cannot set the latch during those boot steps. If the process cannot install the handlers, boot stops with exit 1 before the loop starts. If boot fails after it starts its tasks, it stops those tasks before it returns the error. With doppelganger detection on, the startup probe of the HTTP remote signer does not sign with a loaded key. The probe then reports each Gloas sign type as unknown.

### Detection drain pins: loop fsync failure, both paths down then recovered, drain counter, ARCH-2h sleep count

A restarted container finds that record or marker and exits 12 again.

### Detection persist: one shared persist that tries every path, used by the drain, with every failure logged

The drain attempts each configured detection path in each round. It logs each failed path with its error. `rvc_doppelganger_marker_write_failures_total` counts each failed path attempt. A round can add up to three.

*Changed by #1039 (W4-D3d2): the drain writes each path on its own blocking thread and waits at most 5 s for each path. A path whose earlier write still runs gets no new write in that round, and the drain logs and counts it as a failed path.*

### Detection persist: the running liveness loop uses the shared persist and writes the fallback marker

The running liveness loop also writes the fallback marker beside the slashing database, as well as the record and the marker in the keystore directory. It writes all three on each attempt. It requests exit 12 after these writes are complete and at least one of them is durable (the write and its fsync returned `Ok`). A keystore volume that fails no longer keeps the process up with no durable latch when the database directory can still be written. The loop logs each failed path at the error level with its `path`, its `error` and `context="liveness loop"`. It increments `rvc_doppelganger_marker_write_failures_total` one time for each failed path, as the shutdown drain does. The loop now also logs and counts a failed marker write when the record write succeeds. One attempt can add up to 3 to the counter. A loop with no keystore directory adds 1 for each attempt. The loop log line "failed to persist doppelganger detection marker; staying up and retrying" is replaced by "failed to persist the doppelganger detection on this path".

*Changed by #1039 (W4-D3d2): the loop waits at most 5 s for each path and does not write a path again while its earlier write still runs. It requests exit 12 when each path has returned or timed out and at least one path is durable.*

## Committee subscriptions: selection proofs signed concurrently (at most 32 at a time) and POSTed in chunks of 512

### Part 1 of 3 (#1043): signing and chunks

Committee subscriptions sign up to 32 selection proofs at a time. The cap is the lower value of 32 and `[duties] duty_dispatch_concurrency` (default 32). An operator who lowered it for a remote signer gets the lower value. The subscriptions go to the beacon node in chunks of 512 per POST, with a maximum of 4 chunks of one epoch in flight at the same time. If one chunk fails, the client still sends the other chunks. The step tries again in the next slot and sends only the chunks that no beacon node accepted. If a beacon node loses its admission during the pass, the client starts no new subscription POST from that pass, and the step tries again with current duties. A POST that is on the network at that time can complete. A selection proof that is in flight when a key is disabled or a beacon node loses its admission is not kept. Committee subscriptions and aggregation use the same selection proof from the selection-proof cache. For this reason, a retry or an aggregation does not sign it again. In a test with 2,000 keys and a signer that takes 2 ms, the subscriptions of one epoch take less than 1 s, not 4 s.

### Part 2 of 3 (#1044): the fenced subscription POST in the beacon-node pool

Committee subscriptions: if a beacon node loses its admission during a subscription pass, the client starts no new subscription request of that pass. This applies to each beacon node. It also applies to a request that waits for a send permit, for an earlier beacon node, or for a retry, and to a request to the beacon node whose admission is revoked. The send then fails with "beacon node admission revoked", also when an earlier beacon node gave a different error, and also when a request that started before the revocation fails or times out after it. These requests follow no HTTP redirect: a 3xx response is an error of that beacon node.

Limit: the client checks the admission just before it sends each request. A revocation after that check does not stop the request. The request is then on the network, and the beacon node can accept it.

The beacon node pool keeps a maximum of 8 subscription requests active at one time, for all beacon nodes. This is also the maximum with more than 8 beacon nodes. The other subscription requests wait in a queue in the client. A request in this queue has no connection to a beacon node. A slow beacon node then delays the later subscription requests.

A subscription request that fails after a revocation does not count against the health of a beacon node. The logs and the errors of these requests show only the HTTP status and the error class, not the response text of the beacon node.

### Part 3 of 3 (#1046): the admission and store check at the backend sign

The VC signer now checks the beacon admission and the validator store `enabled` flag just before each backend sign, and again when the backend returns. Each check reads the admission again after the store read. The check just before the backend call is the start boundary. A key that the store disables, or an admission that moves, before that check gets no signature, and the signer does not call the backend. A change that completes after that check is a change during the backend call: the backend can get the call (also a remote request that the client has queued or sent), but the signer drops the signature and returns the refusal (`BlockedByDoppelganger` for the store, `BeaconAdmissionRevoked` for the admission). The check after the backend returns reads the store flag at that time, so a disable and an enable of the key before the backend returns do not drop the signature. The use boundary is the time when the signer returns the signature. A slashable sign keeps its reserved row after a store refusal or a dropped signature. It deletes the row that it inserted after an admission refusal before BLS, as before, also when the store disabled the key at the same time. A voluntary exit does not read the store flag. A `SignerService` with no store gate, and signer-server, do not change.

## Committee subscriptions: the runner remembers subscribed epochs, sends E+1 first, and subscribes from its own fetched duties on a cold cache

Committee subscriptions are sent for the next epoch first, and then for the current epoch. The subnets of the next epoch need the most lead time, and at a start in the middle of an epoch, the current epoch is partly in the past. An epoch already sent is not sent again: when an epoch starts, the client does not send again the subscriptions that it sent for that epoch one epoch before. The client sends an epoch again after a failed POST, after a beacon node loses its admission, and after a change in the number of keys with a validator index. On a cold start, the client sends the subscriptions from the duties that it fetches itself. It does not wait for the duty warm-up.

## Detection persist: the loop and the drain write through the off-runtime persister, so a hung keystore mount still reaches the fallback and the process still exits 12

- Doppelganger detection: the liveness loop and the shutdown drain now write the detection record, the keystore marker and the fallback marker each on its own blocking thread, with a 5 s timeout for each path. A hung keystore mount no longer stops the fallback marker beside the slashing database or exit 12. After shutdown, rvc waits at most 2 s for blocking work that is still stuck, then it exits with its exit status. A write that is stuck in an uninterruptible kernel wait can still delay the exit status. When keystore locking is enabled (the default), rvc keeps the keystore lock on exit 12 until the process ends, so `rvc doppelganger clear-detection` cannot run while an old detection write can still change the keystore directory.

## Sync-committee subscriptions: the runner step, runner-fetched period duties, a prefetch of 4 epochs, and the `slot + 1` duty lookup

rvc now sends sync-committee subscriptions to its beacon nodes, so that the beacon nodes join the sync-committee subnets of the local validators. In each epoch, rvc sends them for the local members of the current sync-committee period. In the last 4 epochs of a period, it also sends them for the local members of the next period. Each subscription is valid until the end of its period. On a cold start, rvc fetches the sync-committee duties that it needs itself, and it does not wait for the duty warm-up. The warm-up now gets the duties of the next period 4 epochs before the period ends (before, 2 epochs). At the last slot of a period, the incoming sync committee signs the sync-committee messages and contributions, as the specification requires. Before this change, the outgoing committee signed them at that slot.

## Detection drain: back-off, one up-front error, repeated-signal log, and latch and durability gauges

**Doppelganger shutdown drain: back-off, one up-front error, repeated-signal warnings and a durability gauge.** When the detection latch is set and no detection record is durable yet, the drain does not exit and writes again. The wait between two failed rounds is now 1 s, then two times the wait before it, up to 30 s (1, 2, 4, 8, 16, 30, 30 … s). It was a fixed 1 s. Before the first wait, the drain logs one error with the keystore directory and the fallback marker path: "will not exit until a detection record is durable; SIGKILL now loses the latch; watch the logs, metrics are not served during shutdown". Each SIGINT or SIGTERM during a wait gives one warning, "shutdown already in progress; not exiting until a detection record is durable", and the drain continues. It does not exit on a repeated signal. The drain now sets `rvc_doppelganger_detection_latch` to 1 when it sees the latch. The new gauge `rvc_doppelganger_detection_durable` is 0 when the liveness loop starts and 1 after a write of the detection and its fsync returned `Ok`, in the loop or in the drain. The metrics server does not run during the drain, so a scrape cannot read these values or `rvc_doppelganger_marker_write_failures_total` then. Watch the logs during shutdown.

## Corrections to the v0.9.0 notes

The items below give the correct text for parts of the v0.9.0 release notes that do not agree with the code or that a W4.4 note replaces.

1. **W4-E5 (#959): the time budget of a registration round.** Section: "Builder registrations: cache signed registrations, re-send each epoch, re-sign only changes, evict flag-off keys, report failed batches, apply the batch knobs". This v0.9.0 text is not correct:

   > Until W4-E6a, a single registration round is still cut at 10 s. At the defaults, a round can send at most about 20 batches (about 10,000 builder keys) before that cut. Batches already sent stay registered, and the keys the cut left out are sent in a later round.

   W4-E6a (#1005) removed the fixed 10 s cut. One registration round now has the budget `registration_step_timeout()`: 10 s, plus one `validator_registration_batch_delay` for each batch after the first. Thus the limit of about 20 batches at the defaults does not apply. A round that fails or reaches its budget runs again at the next processed slot of the same epoch, with the cached signatures. See "Epoch boundary runner: the builder-registration step every epoch, with the 0–29 s jitter removed".

2. **W4-E4c (#994): a batch that the relay refuses.** Section: "Startup preparation is the boot epoch of the epoch-boundary task". This v0.9.0 text is not correct:

   > A batch that the relay refuses still reports success, so the boot epoch does not send it again.

   After W4-E6a (#1005), a refused batch is an error. The runner logs the WARN `Epoch builder registration failed`, with the error `<failed> of <total> builder registration batches failed`. The `BuilderRegistration` step is then `Failed`. It runs again at the next processed slot of the same epoch, with no new signature. The step runs in every epoch, not only in the boot epoch.

3. **W4-E7d (#986): the gate of proposer preparation.** Section: "Index registry: stamped with the revocation generation it was validated under; revalidated after a revocation". This v0.9.0 text is not correct:

   > Proposer preparation is gated by a follow-up change (W4-E7e).

   W4-E7e merged in #1000. While the index registry is stale after a revocation, rvc sends no `prepare_beacon_proposer` POST. After the indices pass the re-check, rvc sends the corrected indices in the same epoch. See "Proposer preparation: no POST from an index registry that went stale after a revocation; re-sent once the indices are re-checked".

4. **W4-E2b (#969): the steps of the epoch-boundary runner.** Section: "Epoch boundary runner: its own Orchestrator-tier task, woken by every processed slot, boot epoch included". This v0.9.0 text names four steps:

   > Epoch-boundary work now runs on its own task at the first processed slot of every epoch, including the epoch the validator client starts in: the circuit-breaker reset, the reorg check, `prepare_beacon_proposer`, and committee subscriptions for the current and next epoch.

   The runner now has eight steps. It runs them in this order:

   1. `BreakerReset`: the circuit-breaker reset.
   2. `ReorgCheck`: the reorg check.
   3. `DutyFetch`: the fetch of the attester, proposer and sync-committee duties that are not in the cache.
   4. `PrepareProposers`: the `prepare_beacon_proposer` POST.
   5. `CommitteeSubscriptions`: the committee subscriptions of the next epoch, then of the current epoch.
   6. `SyncCommitteeSubscriptions`: the sync-committee subscriptions (W4-E9b, #1048).
   7. `BuilderRegistration`: the builder registration, in every epoch (W4-E6a, #1005).
   8. `ProposerPreferences`: the Gloas proposer and builder preferences, from the epoch before Gloas (W4-E6a, #1005, and W4-E6b1, #1007).

5. **W4-D1d (#1010): the paragraph on a broken record.** Section: "Doppelganger detection stops the process". The text of the section "Detection record: clear-detection replaces an unparseable regular record; the refusal prints the clear hint" above replaces the v0.9.0 paragraph that starts "If the record is not a regular 4096-byte file".

6. **W4-D2b (#1016): item 746-6.** Section: "Doppelganger detection stops the process". The W4-D2b PR body changes this v0.9.0 sentence:

   > Restart-skip and a keymanager import cannot skip the
   > forward window while a marker is present or the record is `detected`.

   The new sentence is:

   > Restart-skip and a keymanager import cannot skip
   > the forward window while a marker is present, and a `detected` record stops boot before any key is
   > registered.

7. **W4-D2b (#1016): item 748-2.** Section: "Doppelganger detection stops the process". The W4-D2b PR body gives this change:

   > The first clear example and the `rm …/.rvc.doppelganger_record` recipe gain
   > `--slashing-db-path`:

   The v0.9.0 text has this first clear example:

   ```bash
   rvc doppelganger clear-detection --datadir /var/lib/rvc/keystores --confirm
   ```

   The new example is:

   ```bash
   rvc doppelganger clear-detection \
     --datadir /var/lib/rvc/keystores \
     --slashing-db-path /var/lib/rvc/slashing_protection.sqlite \
     --confirm
   ```

   The v0.9.0 text has this `rm` recipe:

   ```bash
   rm /var/lib/rvc/keystores/.rvc.doppelganger_record
   rvc doppelganger clear-detection --datadir /var/lib/rvc/keystores --confirm
   ```

   The new recipe is:

   ```bash
   rm /var/lib/rvc/keystores/.rvc.doppelganger_record
   rvc doppelganger clear-detection \
     --datadir /var/lib/rvc/keystores \
     --slashing-db-path /var/lib/rvc/slashing_protection.sqlite \
     --confirm
   ```

8. **W4-D3a (#1018): item 748-4.** Section: "Doppelganger detection stops the process". The W4-D3a note replaces this v0.9.0 sentence in the paragraph that starts "A false positive is an outage for every validator this process runs.":

   > A restarted container finds that record and exits 12 again.

   The new sentence is:

   > A restarted container finds that record or marker and exits 12 again.

9. **W4-D3e (#1049): the advice on the failure counter during the drain.** Section: "Doppelganger detection stops the process". This v0.9.0 sentence is in the text about the shutdown drain, and it is not correct:

   > Do not stop the node while that failure counter is rising.

   The metrics server does not run during the drain, so a scrape cannot read `rvc_doppelganger_marker_write_failures_total` then. Watch the logs for the line "will not exit until a detection record is durable". After that line appears, do not stop the node until it exits 12. See "Detection drain: back-off, one up-front error, repeated-signal log, and latch and durability gauges".

   The same advice at the end of the paragraph that starts "A false positive is an outage for every validator this process runs." stays. That paragraph is about the running process, and the metrics server runs then.

10. **#814: a missing `FULU_*` or `GLOAS_*` key.** Section: "Beacon-node admission compares the fork schedule". This v0.9.0 sentence is not exact:

   > A missing `FULU_*` or `GLOAS_*` key means that the fork is not scheduled.

   That is true only for `FULU_FORK_EPOCH` and `GLOAS_FORK_EPOCH`. If a node schedules the fork but has no `*_FORK_VERSION` key, startup fails. At a later re-check, the missing version alone does not revoke the node.

11. **#924: the GCP secrets of another fleet.** The title of this v0.9.0 section is not correct:

   > GCP secret provider: a strict, case-sensitive starts-with prefix, so another fleet's secrets in a shared project are never loaded

   rvc loads the secrets of another fleet if their ids start with your prefix. With an empty prefix, it reads every secret of the project as a key. Only ids that end with `-password` are not keys. Give each fleet a prefix that is not the start of the prefix of another fleet.

12. **#924: the epoch of a voluntary exit.** Section: "Exit CLI: check the BN's GVR and Capella version, refuse pre-Capella epochs, write the BLS change as an array". This v0.9.0 text is not exact:

   > The keymanager `POST /eth/v1/validator/{pubkey}/voluntary_exit` returns 400 when the explicit epoch is before Capella, or when Capella is unscheduled.

   Both cases apply only to a request with an `epoch`. Without it, rvc uses the epoch of the local clock and does not check it.

   The section also permits `--network custom` with `--genesis-validators-root`. That skips the Capella check, so use the name of the network if it has one.

13. **#924: a keystore DELETE that fails.** Section: "Keymanager DELETE: `not_active` for a key with history, the real GVR, and on-disk cleanup for an unloaded key". This v0.9.0 text is not complete:

   > If an import holds the window past the wait bound, the DELETE returns HTTP 503 with `Retry-After` and removes nothing.

   The DELETE removes no key, but the loaded keys of the request stay disabled. This is also true for two other answers: HTTP 500 if the signing drain or the export fails, and HTTP 503 without `Retry-After` if the export starts too late. `docs/keymanager-api.md` says what to do next.

14. **#773: the error that a v4 produce round keeps after a 405 or 501.** Section: "Parent lookup does not treat a mixed beacon-node failure as an empty slot". This v0.9.0 text is not complete:

   > A 500 or a timeout replaces a 405 or 501 seen earlier.

   Each later error replaces a 405 or 501 seen earlier, not only a 500 or a timeout. Examples are a 400, a parse error, a connection error, and a revocation of the node during the round. A round in which each attempted node returns 404, 405, or 501 is still "no eligible beacon node" (#775).

15. **#773: the deadline of `query_first`.** Section: "Parent lookup does not treat a mixed beacon-node failure as an empty slot". The v0.9.0 text says that a fast 500 followed by a hung peer is reported as that 500. Before #775, a 500 followed by a deadline that ended before the next node was reported as an operation timeout. Now that 500 stays the result in both cases. If the earlier answers are only 404s, the result is the operation timeout, because the next node was not asked (#775).

16. **#772: a pre-Gloas shape rejection.** Section: "Block production: the selection mode binds the response and the V4 builder list". This v0.9.0 text is not correct for a pre-Gloas slot:

   > A rejected candidate is skipped, and each shape rejection increments `rvc_block_shape_rejections_total`. When a builder-only candidate was the wrong shape, the proposal still returns a builder-only error and names that shape, even if a later candidate fails for another reason.

   Since #770, `BnManager` applies the shape of the duty when it collects the pre-Gloas candidates. A candidate of the wrong shape is dropped there, before the candidate walk. It increments `rvc_bn_produce_candidates_rejected_total{reason="shape"}`, not `rvc_block_shape_rejections_total`. When every candidate is dropped, the error gives the reason for each beacon node, not the shape. Under builder-only it is `builder-only mode: builder block production failed: beacon error: produce_block_v3: all candidates rejected: bn 0 shape`. `rvc_block_shape_rejections_total` counts only a candidate that reaches the check before signing with the wrong shape.

17. **#805: the re-org parent when every selected node has answered.** Section: "Block production: a block may build on the parent of the previous slot". This v0.9.0 text is not exact:

   > If every selected beacon node has already answered, that re-org parent is returned then, before the soft deadline, because waiting cannot bring a better block.

   When every selected node has answered, the first round ends then, before the soft deadline. The re-org-parent block is held, and it does not count as a usable block of that round. When the expected parent is known, rvc then asks the fallback nodes for a block on the primary parent: untried proposal nodes that are small lag or better, healthy, not optimistic, and execution online. That search ends 50 ms before the backstop (the budget plus 250 ms), or at the first block on the primary parent with the expected fee recipient. A primary-parent block from a fallback node ranks above the held re-org-parent block. If no fallback node gives one, rvc returns the re-org parent. `produce_block_v4` also asks the fallback nodes after it holds a re-org-parent block.

18. **#805: the first round of a duty when the parent is unknown.** Section: "Block production: a slow beacon node no longer drops a block already in hand". The v0.9.0 text says:

   > When the parent is unknown, that wider set is not used: a large-lag, optimistic, or execution-offline node is not asked for the block.

   Before this change, the round also skipped a healthy small-lag node when a node of a better tier failed the filter. For example, a synced node that is optimistic or not healthy made the round ask nobody, and the proposal failed with `NoEligibleBn`. Now, when the filter of the usual tier selection leaves nobody and the parent is unknown, the round asks each admitted proposal node outside that selection that passes the same filter: small lag or better, healthy, not optimistic, and execution online. A healthy node whose sync status is not read yet also passes. Large-lag, optimistic, and execution-offline nodes are still not asked. With an unknown parent there is no fallback round, so this round is the only chance for the proposal.

   The wait for the sync-status and health locks before that round is now inside the block-production timeout, for `produce_block_v3` and `produce_block_v4`. Before, a task that held a lock could keep the call open past the budget plus 250 ms.

## W4.4 migration: changes and steps for operators

These changes can stop a start, refuse a command, or change a log line or a metric that a script reads. Each item names the section above that describes it. The code of items 1 to 7 is already in v0.9.0. Their sections are under "Shipped in v0.9.0 without a release note".

With doppelganger detection on, boot has four new refusals with exit code 1:

| Item | Boot exits 1 when | Operator action |
|---|---|---|
| 1 | The keystore filesystem has no hard links. | Put the keystore directory on a filesystem that supports hard links. |
| 2 | A reused detection record has the wrong owner or mode. | Change the owner to the process user. Set mode 0600. |
| 3 | The slashing database path breaks a path rule. | Use the real path of the database. |
| 4 | The slashing database directory cannot take a durable test write. | Give the process write access to the slashing database directory. |

1. **Boot exits 1 when the keystore filesystem has no hard links.** Section: "Detection record: atomic create through a temp file and hard_link, non-blocking opens, temp sweep under the lock". With doppelganger detection on, the keystore filesystem must support hard links. Else boot exits 1, and the error names the missing hard-link support.
   Operator action: before you upgrade, make sure that the keystore filesystem supports hard links. Read the "Shutdown" section of `docs/running-guide.md` for the detection files.
2. **Boot exits 1 when a reused detection record has the wrong owner or mode.** Section: "Detection record: a reused clear record is checked for owner and mode and fsynced again before signing". With doppelganger detection on, boot refuses a record that another user owns or that group or other permission bits let another user access. The error names the record path, the uid or mode that boot finds, and the required owner and mode. Change the owner to the process user. Set mode 0600. If an upgrade changes the container user, change the record owner before you start the new version.
3. **Boot exits 1 for some slashing database paths.** Section: "Fallback marker: one owned file per slashing database, refused at boot and cleared only by its own keystore". Boot refuses a slashing database file name that starts with `.rvc.doppelganger`. Unless boot can show that the database directory is the keystore directory, boot also refuses these paths:
   - A file name longer than 228 bytes.
   - A missing database directory.
   - A symlink or a `..` in the directory path, also a symlink that points to the keystore directory.
   - A database file that is a symlink.
   - A database file with more than one hard link.

   Use the real path of the database.
4. **Boot exits 1 when the slashing database directory cannot take a test write.** Section: "Detection refusal: the exact clear command on every branch, a fallback-dir probe, and a bare DB file name". With doppelganger detection on, startup tests the slashing database directory when it is not the keystore directory. If that directory cannot take a durable test write, startup exits 1, and the error names the directory. A database directory that is read-only to the process now stops the start.
   Operator action: before you upgrade, make sure that the process can write to the slashing database directory. Read the "Shutdown" section of `docs/running-guide.md` for the detection files.
5. **Do not install an older release until you clear the detection.** Section: "Fallback marker: one owned file per slashing database, refused at boot and cleared only by its own keystore". An older release does not read the owned fallback name. If both keystore writes fail, the owned fallback can be the only detection record.
6. **The fallback marker has a new name, and `clear-detection` removes only the file of its own keystore.** Section: "Fallback marker: one owned file per slashing database, refused at boot and cleared only by its own keystore". The fallback marker beside the slashing database is now `.rvc.doppelganger_detected.<db file name>`, and the file records the keystore path. The running liveness loop also writes it (see "Detection persist: the running liveness loop uses the shared persist and writes the fallback marker"). Boot stops with exit code 12 if it finds the owned file or the legacy file `.rvc.doppelganger_detected`.
   - Pass `--slashing-db-path` to `rvc doppelganger clear-detection`. When the database is in the keystore directory, the option has no effect.
   - Give `--datadir` with the same path as the validator client.
   - The command stops and prints the path when the owned file cannot be read, does not parse, or records no owner, or when a legacy file exists. Then do these steps:
     1. Stop each validator client whose slashing database is in that directory.
     2. Make sure that its validators do not run in another place.
     3. Remove the file.
     4. Run the clear command for each of those clients before it starts again.

   Before you remove a legacy file, make sure that no client uses that directory as its keystore directory. A keystore marker has the same name.
7. **The recovery steps for a broken detection record change.** Section: "Detection record: clear-detection replaces an unparseable regular record; the refusal prints the clear hint". `rvc doppelganger clear-detection` now replaces a regular record that does not parse. The command can replace the record only on Linux. On another platform, it refuses to replace it. For a symlink, a directory or a FIFO at `.rvc.doppelganger_record`, the command leaves the entry and the marker. Do the three steps of that section. Do not remove a valid `detected` record by hand.
8. **`[duties] duty_dispatch_concurrency` also limits the selection proofs that committee subscriptions sign at one time.** Section: "Committee subscriptions: selection proofs signed concurrently (at most 32 at a time) and POSTed in chunks of 512". Committee subscriptions sign at most the lower value of 32 and `[duties] duty_dispatch_concurrency` (default 32) selection proofs at a time. If you lowered `duty_dispatch_concurrency` for a remote signer, the subscriptions use that lower value.
9. **The validator client sends more POSTs to the beacon node in each epoch.**
   - Section: "Epoch boundary runner: the builder-registration step every epoch, with the 0–29 s jitter removed". The runner re-sends the registration of each builder key in every epoch. Each epoch sends one registration POST for each batch of `validator_registration_batch_size` keys. The batch settings now set the number of POSTs in each epoch.
   - Section: "Sync-committee subscriptions: the runner step, runner-fetched period duties, a prefetch of 4 epochs, and the `slot + 1` duty lookup". The runner sends sync-committee subscriptions in every epoch. The beacon node must serve the standard Beacon API endpoint `POST /eth/v1/validator/sync_committee_subscriptions`.
   - Section: "Committee subscriptions: selection proofs signed concurrently (at most 32 at a time) and POSTed in chunks of 512". Committee subscriptions go to the beacon node in chunks of 512 for each POST, with a maximum of 4 chunks of one epoch in flight at the same time.

   Operator action: examine `validator_registration_batch_size` and `validator_registration_batch_delay`, because these settings now apply. Make sure that each beacon node serves the standard Beacon API endpoints for these POSTs.
10. **Committee subscription requests follow no HTTP redirect.** Section: "Committee subscriptions: selection proofs signed concurrently (at most 32 at a time) and POSTed in chunks of 512". A 3xx response to a committee subscription request is an error of that beacon node.
   Operator action: make sure that each beacon node URL answers the standard Beacon API endpoints itself, with no redirect.
11. **New and changed log lines and metrics.** Detection failures are now visible in the logs and the metrics.
    Operator action: update the alerts and the queries that read the items below. Read the "Shutdown" section of `docs/running-guide.md`.
    - Section: "Proposer preferences: one admission fence taken before reading duties and passed through both broadcasts". New WARN when no beacon node is admitted for a preferences attempt: `skipping builder preference sign: beacon node admission revoked`. The step then retries at the next slot.
    - Section: "Detection refusal: the exact clear command on every branch, a fallback-dir probe, and a bare DB file name". Each boot refusal for detection evidence now prints the exact `rvc doppelganger clear-detection` command, with absolute paths in single quotes. The `<data dir>` and `<slashing db>` placeholders are gone.
    - Section: "Detection persist: the running liveness loop uses the shared persist and writes the fallback marker". The loop log line "failed to persist doppelganger detection marker; staying up and retrying" is replaced by "failed to persist the doppelganger detection on this path". Match the new line.
    - Section: "Detection persist: one shared persist that tries every path, used by the drain, with every failure logged". `rvc_doppelganger_marker_write_failures_total` counts each failed path, in the drain and in the running liveness loop. One drain round or one loop attempt can add up to 3.
    - Section: "Committee subscriptions: selection proofs signed concurrently (at most 32 at a time) and POSTed in chunks of 512". The logs and the errors of committee subscription requests show only the HTTP status and the error class, not the response text of the beacon node.
    - Section: "Detection drain: back-off, one up-front error, repeated-signal log, and latch and durability gauges". Before the first drain wait, the drain logs one error: "will not exit until a detection record is durable; SIGKILL now loses the latch; watch the logs, metrics are not served during shutdown". Each SIGINT or SIGTERM during a wait logs one warning: "shutdown already in progress; not exiting until a detection record is durable". The new gauge `rvc_doppelganger_detection_durable` is 1 after a durable detection write. The drain now sets `rvc_doppelganger_detection_latch` to 1.
12. **During the shutdown drain, watch the logs, not the metrics.** Section: "Detection drain: back-off, one up-front error, repeated-signal log, and latch and durability gauges". The metrics server does not run during the drain. A scrape cannot read `rvc_doppelganger_marker_write_failures_total` or the two gauges then. Watch the logs for the line "will not exit until a detection record is durable". After that line appears, do not stop the node until it exits 12. The wait between two failed drain rounds now grows from 1 s to 30 s.

Operators do not need to make changes for the items below:

- While the index registry is stale after a revocation, rvc sends no `prepare_beacon_proposer` POST. It sends the corrected indices in the same epoch (W4-E7e).
- The builder registration goes out at the first processed slot of each epoch, with no random delay. The service signs only new or changed keys (W4-E6a).
- From the epoch before Gloas, the proposer preferences retry at each slot, under one beacon-node admission for each attempt (W4-E6b1, W4-E6b2).
- Committee subscriptions go for the next epoch first. An epoch already sent is not sent again. Aggregation uses the same cached selection proof (W4-E8b, W4-E8c).
- At the last slot of a sync-committee period, the incoming committee signs. The warm-up gets the duties of the next period 4 epochs before the period ends (W4-E9b).
- A crash during the first record write leaves no partial record. With a bare database file name, the fallback marker is in the working directory (W4-D1b, W4-D2a).
- The liveness loop starts after the last boot step that can fail. If the process cannot install the signal handlers, boot stops with exit 1. With detection on, the HTTP remote-signer probe reports each Gloas sign type as unknown (W4-D2c).
- Each detection path is written on its own blocking thread, with a 5 s timeout. On exit 12, rvc keeps the keystore lock until the process ends (W4-D3d2).

## DevNet: Lighthouse v8.3.3 for Gloas (produceBlockV4, the query form of payload attestation data, EIP-7688 roots)

After Gloas, rvc needs a beacon node that serves `POST /eth/v4/validator/blocks/{slot}`, `GET /eth/v1/validator/payload_attestation_data?slot=`, and the EIP-7688 progressive containers of consensus-specs `v1.7.0-beta.2` or later. Lighthouse `v8.2.x` does not. With Lighthouse `v8.2.x`, rvc proposes no block and sends no payload attestation, and its aggregates fail with `InvalidSignature`. Use Lighthouse `v8.3.0` or later. The local DevNet now uses `sigp/lighthouse:v8.3.3@sha256:53f9063d98c3d3a2d290207873f019ea2298cfc02f8cd58d87c33b04aab856d1` (the index digest) in `scripts/devnet/devnet.env` (#1051). rvc behavior does not change.

## Gloas: `prepare_beacon_proposer` and `register_validator` continue after the fork

After Gloas, rvc again sends `prepare_beacon_proposer` in each epoch. When builder registration is on, it also sends `register_validator` in each epoch. rvc sends these calls in addition to the proposer preferences. The Beacon API deprecates both calls from Gloas, and beacon-node support for them is optional after Gloas. A Lighthouse beacon node still uses this data for the fee recipient of a local payload. Before this fix, the beacon node used a junk fee recipient for rvc proposals after Gloas, and the execution fees of those blocks went to that address (#1053).

## Gloas: a stale block from one beacon node does not end the proposal

After Gloas, rvc now checks the block of each beacon node before it selects one. The checks cover the slot, the proposer, the expected parent, the bid, and the execution payload envelope of a self-build. If a block fails a check, rvc asks the next beacon node. Before this change, rvc took the first block, and a beacon node with an old head made the proposal fail (#731).

- rvc asks one beacon node at a time, as before. A builder gets at most one request from each beacon node.
- If no synced beacon node gives a usable block, rvc asks the nodes that are a few slots behind, as before Gloas.
- A block on the re-org parent is a second choice. rvc keeps it and asks the next beacon nodes, until half of the block production time is used.
- If the client cannot read a 200 answer, rvc does not ask the next beacon node, as before.

## Gloas: a refused request for the first PTC duties is not an error

In the last epoch before Gloas, rvc asks for the PTC duties of the first Gloas epoch in each slot. Lighthouse refuses these requests until the fork. Before this change, rvc logged two warnings for each refusal and lowered the health score of the beacon node (#1114).

- rvc does not log a warning for this refusal, and the health score does not change. Another error is still a warning and a health error, and so is this refusal after the fork.
- rvc still asks in each slot, so a beacon node that answers before the fork gives the duties early. In the first Gloas slot, rvc gets the duties before it makes its payload attestations.

## Gloas: the payload envelope reaches a beacon node only after its block

rvc sends a Gloas block to all beacon nodes and continues when the first node accepts it. For a self-build, rvc then sends the execution payload envelope. Before this change, a slow beacon node could receive the envelope before the block. That node refused the envelope, and rvc counted a health error for it (#1104).

- rvc now sends the envelope to a beacon node when the block send to that node ends. A node that accepted the block gets the envelope immediately.
- The wait is part of the `block_publication` timeout. A slow node does not delay the other nodes.
- If the block send to a node fails, rvc still sends the envelope to that node, because the node can get the block from its peers.

## Validators file: a per-key zero `fee_recipient` fails startup and reload

Startup now refuses a `[[validators]]` row with `fee_recipient = "0x0000000000000000000000000000000000000000"`. The error is `validator 0x<pubkey> in <path>: fee_recipient is the zero address (0x0000000000000000000000000000000000000000), which sends the EL fees and MEV rewards of this validator to the burn address.`, followed by the fix steps. A reload of the validators file refuses the same row and keeps the old values. If your file has such a row, set a real address or remove the `fee_recipient` line from that row (#1060).

## Start past genesis: `prepare_beacon_proposer` before the first local proposal

After a start past genesis, rvc now sends `prepare_beacon_proposer` before the block phase of the first processed slot, when a local key proposes in that slot. Thus the beacon node can use the configured fee recipient for that block (#1062). Before this fix, the first preparation went out only after the first slot, and a proposal in that slot could use the default fee recipient of the beacon node. rvc waits at most 1 s for this POST by default. If the POST fails or times out, or if the key has no validator index yet, rvc logs the result and continues to the block phase.

## Head events: a stalled beacon node fails over

rvc reads head events from one beacon node at a time. Before this change, rvc stayed on a node that accepted the connection and then sent nothing, or sent only comments (#615).

- If the response headers do not come in 10 s, rvc counts a failure. After three failures in sequence, rvc goes to the next beacon node, as before.
- If a node sends no newer slot for 32 slots, rvc goes to the next beacon node. With one beacon node, rvc connects again. Comments and repeated events do not count.
- The failures are cleared only after two new slots on one connection. Before this change, one event for each connection was enough to stay on a bad node.

## Beacon nodes: an unsupported endpoint does not lower the health score

A 404, 405, or 501 answer to an optional beacon node endpoint no longer adds an error to the health score of that node. The optional endpoints are `produce_block_v4`, `prepare_beacon_proposer`, `register_validator`, and the proposer and builder preferences. rvc still marks the node incapable of that call until the next success for the call. A 5xx answer, a timeout, or a connection error still lowers the score, and other calls keep the old behavior (#1061). When each node of the tier is marked incapable of a call, rvc tries all of these nodes, the healthy nodes first. Thus a node that can serve the call again is tried also when its score is low.

## Aggregation and keymanager DELETE: a disabled key signs no aggregate

rvc now checks the `enabled` flag of a key again immediately before each aggregate-and-proof signature, on each fork. A key that is disabled during the aggregate fetch gets no aggregate signature and no submission. rvc logs the warning `skipping aggregate: validator was disabled before sign (D-3)` and adds 1 to `rvc_aggregations_total{status="failed"}`. If `DELETE /eth/v1/keystores` cannot write a disable to the validators file, it returns the same HTTP 500 as before, and the signer now also refuses each key that DELETE disabled (#1036).

## Sync committee: a disabled key signs no contribution

rvc now checks the `enabled` flag of a key again immediately before each sync committee selection proof and each contribution-and-proof signature. A key that is disabled before one of these signatures does not get that signature, and rvc submits no contribution for it. rvc logs the warning `skipping sync contribution: validator was disabled before sign (D-3)` (#1069).

## Logs: text of a beacon node cannot add a log line

rvc wrote some text of a beacon node to the logs without an escape. A node could send a line break and add a false log line, or send terminal codes. Now the console log, the log file and the JSON log escape control characters and the characters that change the text direction, for example as `\n` and `\u{1b}`. A JSON reader still gets the original text. Values with more than one line now use one line in the text logs.

The last error of the `rvc` process and the text of a panic have the same escape. The error and its causes are now on one line.

## Keystores: the error for an invalid keystore has no value of the file

The error for a keystore that is not valid JSON, or that has a wrong field, could quote a value of the keystore. The error now has the kind of the problem, the line and the column. This applies to keystore files, secrets from a provider and the Keymanager API import.

## Metrics: a name for nodes behind one host

Beacon nodes that use one host and port with different paths share one `endpoint` or `bn` label. To give each node its own label, add a name to its URL: `http://proxy:5052/bn-a#geth` has the label `http://proxy:5052#geth`. A name has 1 to 32 letters, digits, `-` or `_`. rvc ignores any other name and logs a warning. rvc does not send the name to the node. At start, rvc logs a warning if nodes of `beacon_nodes` and `proposer_nodes` share a label. A label never contains a path, a query or credentials, and labels without a name do not change.

`rvc_attestations_total` now counts a partial failure in the same way as the slot result. If a node reports an index that is not in the batch, no attestation of that batch counts as `success`. An index that occurs two times counts one time.

The DevNet report now reads `rvc_slot_phase_offset_ms{phase="block"}` for K10. The deprecated `rvc_slot_phase_block_start_offset_ms` stays.

## Logs: a transport error of a beacon node does not show the request URL

reqwest adds the full request URL to the text of a transport error, for example `error sending request for url (http://node:5052/<path>/eth/v1/beacon/states/head/validators?id=0x…)`. That URL has the path of the configured endpoint and the query of the request. A hosted beacon node can keep an API key in the path. rvc now removes the URL from this text. The WARN and ERROR log lines of a failed beacon-node request, the head-event (SSE) disconnection line, and the error text that later log lines and boot errors show now have only the error class, for example `error sending request`. The `endpoint` and `bn_url` fields do not change (#1209).

## Committee subscriptions: a revocation during the wait for an aggregation selection proof

A committee subscription can wait for the selection proof that an aggregation duty signs for the same key and slot. If a beacon node loses its admission during that wait, the client sends no subscription with the duty from before the revocation, and the step tries again with current duties. The changes of #1043 and #1044 already give this behavior, and new tests now cover it (#1040). rvc behavior does not change.

## Doppelganger exit 12: a blocked secret-provider refresh does not stop the exit

When a secret-provider refresh waits for a keystore import, the shutdown drain now stops that refresh after 0.5 s and continues. Before this fix, a hung keystore mount could block the import and the refresh, and the process could hang before exit 12 (#1041). Signing stayed closed during that time. If rvc writes the deletion denylist while a refresh reads it, the refresh skips the key and tries it again in the next refresh.

## Secret providers: a refresh reads a known secret only once

Since v0.9.0, a refresh does not read a secret again when it already knows the key of its id. A new key under the same id is therefore loaded only at the next restart.

This release changes two cases. If you delete a secret and a refresh runs before you create it again under the same id, rvc now loads the new key without a restart. The old key stays loaded until a restart.

If the provider lists a pubkey for each secret, a refresh now compares that pubkey with the key that it knows for the id. When the listed pubkey changes to a pubkey that is not that key, the refresh reads the secret again and loads the new key without a restart. The old key stays loaded until a restart. If the listed pubkey names a different key than the secret has (for example a GCP secret id with an incorrect pubkey), the refresh reads that secret again only when the listed pubkey changes, not on each refresh. The GCP provider takes the listed pubkey from the secret id, thus with GCP a new key always has a new id (#1172).

## Doppelganger exit: a test for the keystore lock during the runtime shutdown

On exit 12, rvc keeps the keystore lock until the process ends. A new test shows that a second process cannot take the lock during the runtime shutdown, while a marker write still waits (#1042). rvc behavior does not change.

## Metrics: a counter for attestation signs, and `rvc_attestations_total` counts beacon node outcomes

This is part 1 of #670.

- The new counter `rvc_signer_attestation_signs_total` counts attestation signs. `status="success"` counts each signed attestation. `status="blocked"` counts each sign that slashing protection refused, or that failed on a slashing database error.
- The signer no longer writes `rvc_attestations_total`. In that family, `success` and `failed` now count beacon node outcomes only, and `skipped` counts missed slots. If an alert uses `rvc_attestations_total{status="failed"}` to find blocked signs, change it to `rvc_signer_attestation_signs_total{status="blocked"}`.
- `rvc_attestations_total{status="success"}` drops about 50% against older devnet runs. The signer no longer adds a second count for the same attestation. The K4 row of `scripts/devnet_report.py` reads this value, so K4 also drops about 50%. The number of attestations does not change.
- rvc now stops at startup when two parts of the code register the same metric name. The message shows the name. Before this change, the second registration used the first description, with no error.
- The `rvc-metrics` crate has a smaller public API. Register a metric on a `Registry`, and give that registry to `serve_metrics_on`. The process has no global registry (#1658). These items are gone from the API:
  - The global registry, `register_metric`, and the functions that declared a metric on it.
  - The `register_counter`, `register_gauge` and `register_histogram` functions and macros, and the `register_*_with` functions.
  - `create_metrics_router`, `create_metrics_router_with_health`, `serve_metrics` and `serve_metrics_with_health`.
  - The `Counter` re-export.

## Block proposals: a bare Deneb, Electra, or Fulu JSON block is not signed

From Deneb to Fulu, `POST /eth/v2/beacon/blocks` takes `signed_block`, `kzg_proofs` and `blobs`. If a beacon node returns a JSON block without `kzg_proofs` and `blobs`, rvc now rejects that block before it signs, and uses the next candidate. Such a block also does not end the wait for other beacon nodes. Before this change, rvc signed the block and published it as `{message, signature}`. A strict beacon node rejects that form, and the slot was lost (#742).

This replaces the statement in the v0.9.0 notes, section "Full blocks and one JSON block shape", that rvc publishes a bare block as `{message, signature}`.

## Remote signing: `fork_id` must agree with `current_version`

rvc-signer now rejects a gRPC or DVT block sign request if `current_version` is the version of a different fork than `fork_id`. The client gets `InvalidArgument`, and there is no slashing protection record. The check applies to mainnet, Hoodi, Holesky and Sepolia, which rvc-signer identifies from `genesis_validators_root`. rvc-signer does not know the fork versions of other networks, such as a devnet, or the Gloas version. It accepts each of these. rvc sends values that agree (#1093).

## Remote signing: the fork of the request selects the block body layout

rvc-signer and the Web3Signer client decoded a block body as Electra, and then as Deneb if that failed. They now use only the layout of the fork: `fork_id` in a gRPC or DVT request, and the active fork for a `BLOCK_V2` request. A body in the layout of another fork, a fork before Deneb, and an unknown `fork_id` are rejected before the slashing check and the signature. rvc sends the correct `fork_id`. A different gRPC client that sends a `fork_id` that does not agree with the block body now gets `InvalidArgument` (#744).

The validator client does the same check before it signs a block with a local key or a gRPC key. If the body does not have the layout of the active fork, rvc does not sign the block and does not write a slashing protection record (#1086).

## Keymanager API: DELETE removes each keystore file that rvc can load

DELETE left some unusual keystore files in the directory, for example a file with deep JSON in an unknown field. The key did not load again, because it was on the deletion denylist. Now DELETE removes these files. It also logs a warning for a file that it cannot read.

## Keymanager: a key that is deleted at the end of its import stays deleted

If a DELETE removed a key just after its import finished, rvc could start the doppelganger window of the deleted key. A deleted keystore then also got a validator row again. If the key signed on a second client, rvc could report a false doppelganger detection and stop with exit 12. Now rvc starts the window only if the key is still loaded. This applies to keystores and to remote keys.

## Keymanager: the leftover file of a failed import does not load at the next start

If a keystore import failed and rvc could not remove the new keystore file, rvc put the key in the deletion denylist and disabled it. If rvc could save neither record, the next start loaded the key and enabled it.

Now each import makes sure that the denylist file `.rvc.deleted_keys` exists before it writes the keystore. The rollback can then deny the key, also if the directories became read-only. The next start skips the key and its import password, and starts the other keys. If rvc can still save neither record, it empties the keystore file. If the import password of that file is also still on disk, the next start stops with an error that names the password file. Remove the two files, then start rvc again. If the disk accepts no write at all, rvc logs an error: remove the keystore file before a restart. If `.rvc.deleted_keys` is a symbolic link or not a regular file, imports fail.

## Validators file: a failed write in a read-only directory keeps the settings

If rvc could not save a disabled key that had a doppelganger hold, it moved `validators.toml` to `validators.toml.rejected`. If that also failed, for example in a read-only directory, rvc emptied the file. The settings of all validators were lost, and the next start stopped. Now rvc writes the current settings into the file in that case, with the key disabled. If a power loss stops this write, the file is not valid, and the next start stops. If the file is a symbolic link, rvc does not write it and logs an error.

## Remote signing: an unknown key in `[signer]` stops `rvc-signer`

`rvc-signer` refuses an unknown key in `[signer]`, `[signer.dvt]` and `[signer.http]`. Before, it ignored the key with no message.

**Risk:** a signer that starts today does not start after the upgrade if its file has such a key. The message names the key and the line. Before the upgrade, run the new `rvc-signer serve --dry-run` with your file.

- Some settings are only flags, for example `--data-dir`, `--metrics-address` and `--allowed-client-cns`. Remove them from the file.
- A key of `[signer]` at the top level of the file gives a warning. The signer still ignores it.
- `rvc-signer` still accepts the file of `rvc`. It also accepts the old key `password_dir`, with a warning.
- If the file has an error, the message no longer shows the line or the value from the file. It names the position.
- The errors for a wrong `network`, `tls_mode` or `allow_fee_recipients` also no longer show the value.

## Boot: the forks of a named network must match the preset

On `mainnet`, `hoodi`, `holesky` and `sepolia`, rvc now compares the fork epochs and fork versions that the beacon nodes agree on with built-in values, from Phase0 to Fulu. If one value differs, startup fails. The error names the fork, the beacon node value and the preset value. The `genesis_fork_version` of `/eth/v1/beacon/genesis` must also match the preset. Before, all beacon nodes could agree on a wrong schedule, and rvc signed with it. Gloas is not in the presets, and `[fork_schedule]` stays its local source. (#1326, at the end of this file, adds the Gloas pairs of Hoodi and Sepolia.)

**Operators:** a devnet or a shadow fork must use `network = "custom"`. A custom network has no preset, and rvc accepts its forks as before.

When a beacon node moves to a different chain, the log now names the genesis field that differs. Before, it could name the fork schedule and tell the operator to restart rvc.

## Keymanager API: a keystore DELETE does not damage a remote key that is imported at the same time

If an import of a remote key finished during `DELETE /eth/v1/keystores` for the same key, the DELETE could put the remote key on the deletion denylist and stop its enable task. Now the DELETE refuses such a key, as it does for each other remote key.

## Voluntary exit: the beacon node cannot change the fork version of a named network

`rvc voluntary-exit` and `rvc prepare-exit` now also compare the Capella epoch of the beacon node with the preset of the network (#902). Before, a beacon node with a later epoch could get an exit that the chain refuses. On a named network, the commands also refuse if the local clock is before Capella. Custom networks do not change.

## Sync committee: messages sign the new block when the beacon node answers 404 after its head event

Lighthouse can answer 404 for the root of a new block for a few milliseconds after it sends the head event of that block. rvc then signed the parent block, and the message did not count for the head. On a local test chain, less than half of the sync committee messages were included. Now rvc retries the lookup for up to 300 ms after the first 404. Skipped slots do not change (#1107).

The new counter `rvc_slot_context_head_fallback_total` counts the slots that use the parent root. `reason="no_head_event"` is normal for a skipped slot. If `reason="head_event"` increases, the beacon node did not give the root in time.

## Slashing protection: an old row with a source epoch above the limit now refuses a surround

Old releases could store a source epoch of `2^63` or more as a negative number. The surround check did not see such a row. Now rvc refuses each attestation that surrounds it. Only a database with such a row is affected, and the key then cannot attest above that row.

## Keymanager API: DELETE refuses a key whose history cannot be imported

Old releases could store an epoch or a slot of `2^63` or more. DELETE then removed the key and returned a history that rvc refuses to import. Now DELETE returns HTTP 500, names the key, and removes no key of the request. The keys stay disabled. `docs/keymanager-api.md` says what to do next.

## Health: `/health` and `/readyz` read the live state on each request

This is part 2 of #670, and it completes #670.

- rvc now computes the readiness on each `/health` and `/readyz` request. Before this change, rvc computed it one time, at start. rvc is ready when at least one beacon node is live, at least one key is loaded, and the slashing database is open. Thus `/readyz` becomes 200 when you add the first key, with no restart.
- A beacon node is live when its health score is above the limit and the last sync check did not find it unreachable.
- The sync check runs one time per epoch. When all beacon nodes stop, `/readyz` can take up to one epoch (about 6.4 minutes on mainnet) to fail. When a beacon node starts again, `/readyz` can take the same time to pass.
- The `/health` JSON now gives `current_slot`. Before genesis, the JSON does not have this field. The other fields and `/livez` do not change.
- In the `rvc-metrics` crate, `serve_metrics_on` now takes a `Registry` and a `HealthSource`. `new_health_status` and `SharedHealthStatus` are gone.

## Remote signing: `rvc-signer` signs for only one chain

`rvc-signer` now stores the genesis validators root in its slashing database. It then refuses each duty for another chain, also voluntary exits and the requests of DVT peers. Before, the signer never stored the root, so this check was off (#1136). Builder registrations and builder request authentication do not depend on the root, so they have no check.

**Operators:** set the root in the `[signer]` section of the configuration file of the signer, or with `--genesis-validators-root`:

```toml
[signer]
genesis_validators_root = "0x..."
```

- If you set only `network`, the signer uses the root of that network.
- **If you set both and they differ, the signer does not start.** For a custom chain, remove `network`.
- If you set neither, the signer starts as before and logs a warning. A request never sets the root.
- **The signer ignores the setting outside of `[signer]`.** Look for the warning in the log.

The signer does not start if its database belongs to another chain than the configured one. Then correct the configuration. Do not delete a database that has a signing history.

## DVT: replace the key shares that have an empty password

In `v0.8.0` and earlier releases, `rvc-signer split-key` without an output password wrote share keystores with an empty password. Anyone who can read enough of these shares can rebuild the validator key. Since `v0.9.0`, `split-key` refuses an empty output password, but the old shares still open.

**Operators:** this applies to you if you split a key without `--output-password` or `--output-password-file`.

- **If someone can have read or copied `--threshold` old shares, exit the validator now.** New shares do not help, because a new split keeps the same validator key.
- If not, replace the shares on all nodes. Stop all nodes first, and keep each slashing database. Never run the old and the new cluster at the same time. Follow the steps in `docs/running-guide.md`, in "Replace shares that have an empty password".

## DVT: an `rvc-signer` with peers signs again

An `rvc-signer` with `backend = "dvt"` and peers refused each duty of a validator client. This is fixed for the gRPC API (#1127). The HTTP API with peers still refuses each duty.

**Operators:** update all nodes of a cluster. An old node cannot sign a RANDAO reveal, a sync selection proof, a voluntary exit, a builder registration or proposer preferences for its peers. After Gloas, update `rvc` too: proposer preferences need it.

A node with peers uses its key share for a voluntary exit, a builder registration or proposer preferences only if its operator allows it. This is also true for the node that gets the request. One compromised node can thus not exit a validator or change the fee recipient of these messages. Set this on a threshold of nodes, and also on the node that `rvc` uses:

```toml
[signer.dvt]
allow_voluntary_exits = true
allow_fee_recipients = ["0x..."]
```

- The default is to refuse all of them. Set `allow_fee_recipients` if you use external builders or, after Gloas, proposer preferences.
- Turn `allow_voluntary_exits` on only for the time of an exit. The node logs each request of a peer for an exit.
- A retry of the same block or attestation through another node of the cluster now gets a signature. Before, the slashing database could refuse it.

## GCP secrets: the prefix is checked at startup

- rvc does not start with a `--gcp-secret-prefix` that no GCP secret id can have, for example a prefix with a space. Before, rvc started and loaded no GCP key.
- An empty prefix still reads every secret of the project as a key. rvc now logs a warning at startup.
- rvc logs a warning at startup if a secret provider lists no key.
- rvc logs a warning if the id of a secret names a different pubkey than its key.
- The error for a secret that is not valid hex no longer contains a character of the secret.

## Remote signing: rvc gets attestation selection proofs from a gRPC remote signer

With a gRPC remote signer, rvc could not get an attestation selection proof, so its validators were never aggregators. `rvc-signer` now has the call `SignSelectionProof`, and rvc uses it (#1133).

On Electra and Fulu, the aggregate itself needs the call `SignElectraAggregateAndProof` (#1288, next section).

**Operators:** update `rvc-signer` before `rvc`. In a DVT cluster, update all nodes. With an old `rvc-signer`, the error tells you to update it. Other duties continue.

## Remote signing: rvc signs Electra and Fulu aggregates with a gRPC remote signer

Before, rvc did not sign an aggregate on Electra and Fulu with a key of the gRPC remote signer (`--grpc-signer-url`), and the aggregation duty failed. The legacy call `SignAggregateAndProof` has no `committee_bits`. `rvc-signer` now has the call `SignElectraAggregateAndProof`, which sends the Electra `Attestation` with `committee_bits`, and rvc uses it on Electra and Fulu (#1288).

- `rvc-signer` decodes the Electra aggregate, calculates its root, and signs it on the same path and with the same checks as `SignAggregateAndProof`. It does not write to the slashing database. In a DVT cluster, the peers sign the same aggregate root with `PartialSignRoot`, as for a pre-Electra aggregate. The peers need no new call.
- `SignElectraAggregateAndProof` accepts only `fork_id` 5 (Electra) and 6 (Fulu). Another `fork_id` gets `InvalidArgument`.
- `SignAggregateAndProof` now refuses `fork_id` 5 and later with `InvalidArgument`. Before, `rvc-signer` signed the pre-Electra root for such a request. A beacon node does not accept that signature. rvc does not send such a request.
- On a known network, both aggregate calls refuse a `fork_id` that does not agree with `fork_info.current_version` with `InvalidArgument`, as the block calls do. Thus a caller cannot use a Deneb version with `fork_id` 5, or an Electra version with `fork_id` 4, to get past the fork checks.
- Before Electra, rvc signs aggregates with `SignAggregateAndProof`. From Gloas, rvc signs aggregates with `SignRoot` (#763). A Web3Signer key still signs no Electra aggregate.

**Operators:** update `rvc-signer` before `rvc`. With an old `rvc-signer`, the aggregation duty fails with the error `the remote signer has no SignElectraAggregateAndProof call: update rvc-signer`. Other duties continue.

## Slashing protection: look for old attestations with a source epoch above the target epoch

Since v0.9.0, rvc and `rvc-signer` refuse to sign an attestation whose source epoch is above its target epoch. Before that release, the HTTP, gRPC and DVT peer paths of `rvc-signer` could record such an attestation. An interchange import can also add one. Such an old row (source S, target T) stays in the slashing database. It refuses each later attestation of the key with a source below S and a target above T, because that attestation surrounds it. This is safe, but the key cannot attest until its source epoch reaches S.

Old releases could also store an epoch of `2^63` or more as a negative number. A negative source with a target of 0 or more is such a row too: its real source is above its target. The query below compares the epochs as unsigned numbers, so it finds these rows. A source of 0 or more with a negative target is not such a row.

To find such rows, run this query on the slashing database of each `rvc` and `rvc-signer`:

```sh
sqlite3 -readonly <slashing-db> \
  "SELECT pubkey, source_epoch, target_epoch FROM attestations
   WHERE (source_epoch < 0 AND target_epoch >= 0)
      OR (source_epoch > target_epoch AND (source_epoch < 0) = (target_epoch < 0));"
```

The query shows a wrapped epoch as a negative number. Its real value is the number plus `2^64`.

**Do not delete such a row.** The key signed that attestation. If it also signs an attestation that surrounds it, the two signatures together are slashable.

## Secret providers: the logs of a failed key load have no secret text

A secret-provider task that panics logs `kind=panicked` and the task id. The log line and the load summary do not have the text of the panic. A task that the runtime cancels at shutdown logs `kind=cancelled`, and `rvc_secret_provider_errors_total` counts it with `error_type="task_cancelled"`, not `task_panic`. The error for a keystore secret with an unsupported KDF, cipher, checksum or PRF, or with a hex field that is not valid, does not quote the name or the value from the keystore.

## Config file: an error in `[beacon]` or `[server]` names the full key

An error for a wrong value in `[beacon]`, `[[beacon.beacon_nodes_config]]` or `[server]` now names the full key, for example `beacon.max_body_bytes` or `beacon.beacon_nodes_config[1].url`. Before, the error named only the table. The error still does not show the value.

An unknown key that contains a backtick is now named in full. Before, the name stopped at the backtick. This also applies to the validators file and to `rvc-signer`.

## Validators file: one row for each pubkey, tables only, and errors without a builder URL

- **Two `[[validators]]` rows with the same `pubkey` fail startup and reload.** The error is `validator 0x<pubkey> has more than one [[validators]] row; keep one row for each pubkey`. Before this change, the last row won, so a later row could enable a key that an earlier row disabled. If your file has such rows, keep one row for each pubkey.
- **`[defaults]` and each `[[validators]]` row must be a table.** A header table and an inline table still load. A positional array, such as `defaults = ["0x…", 30000000, ""]`, skipped the unknown-key check. Startup and reload now refuse it with `invalid type: expected a table`. No shipped example and no file that rvc writes uses this form.
- **An unknown key error names its line.** Startup gives `unknown key `<key>` in <path> at line <n>`. A reload gives `unknown key `<key>` at line <n>`. Boot reads the file two times: one time to refuse an empty file, then one time to load it. The startup error comes from the load read. Boot does not parse the first read again to make the error, so the error describes the bytes that failed to parse.
- **Builder URL errors from the validators file and the keymanager setters do not contain the URL.** A URL can hold a credential. The error gives the list index and the reason, for example `builders[1]: malformed builder URL`. For a `[[validators]]` row, the error also names the row: `validator 0x<pubkey>: builders[1]: malformed builder URL`. The `[builder]` table of `config.toml` has the same change (#1183), see "Config file: a refused `[builder]` URL is not in the error".
- **Error text escapes more characters.** A key name or a parse message in an error escapes C1 controls (for example U+009B), U+2028, U+2029 and the bidi controls, as it already did for C0 controls. A stored key name is cut to 64 characters, and a parse message is cut to 256 characters.

## Keymanager API: a remote key import or delete does not block a runtime thread

`POST /eth/v1/remotekeys` and `DELETE /eth/v1/remotekeys` wait for the key lock on a blocking thread. Before, a remote import or delete that waited for a keystore import blocked a worker thread of the async runtime.

The one-time warning about a missing `--remote-signer-allowed-hosts` list now comes at the first remote import that is accepted. A refused import does not use it.

## Logging: `SIGHUP` reloads the log level from the config file, and `RVC_LOG_FORMAT` applies to `rvc start`

- With `--enable-log-reload`, `SIGHUP` now makes `rvc` load the config file again and install its `log_level` (#667). Before this change, `SIGHUP` read `RUST_LOG` from the environment of the process, which does not change after the start. A `RUST_LOG` value from startup, and then `--log-level`, win over the file. If the file does not load or the level is invalid, `rvc` logs a warning and keeps the active filter. `[logfile] level` is not reloaded. To let the file set the level, remove `RUST_LOG` from the environment of the service. If you used `systemctl set-environment RUST_LOG=…`, run `systemctl unset-environment RUST_LOG`.
- `rvc start --enable-log-reload` now requires `--config`. Without `--config`, rvc exits with an error. If you use the flag without a config file, add `--config` or remove the flag.
- `RVC_LOG_FORMAT=json` now applies to `rvc start` when `--log-format` is absent. Before this change, rvc ignored the variable on `rvc start`. If your environment has this variable, the console format can change. An explicit `--log-format` wins.

## Keystore passwords: an early split-key refusal, a byte minimum, and a log line without the keystore's pubkey field

- `rvc-signer split-key` refuses an output password that is empty after EIP-2335 processing before it reads the keystore. The error is `validation error: output password is empty after EIP-2335 processing`. It no longer runs the key derivation of the source keystore and creates no output directory first.
- The `rvc-keygen` minimum error says `bytes`: `Password too short after EIP-2335 processing: minimum 8 bytes, got N`. The minimum did not change.
- The warning for a keystore that opened with its unprocessed password bytes names the keystore by its truncated `pubkey` only when that field is 96 hex characters, with an optional `0x`. Other values of the field are not logged: the warning names the `uuid`.
- `docs/keygen-guide.md` lists which characters each password source removes, and the steps to re-encrypt a keystore with `rvc-keygen existing-mnemonic`.

## Keymanager API: DELETE removes files only in the keystore directory that it opened, and removes a staged keystore

- `DELETE /eth/v1/keystores` opens the keystore directory one time for each key. The list, the reads, the removals, the fsync, the removal of the import password, and the denylist entry all go through that open directory. Before, a change of the directory path, or of a parent directory, to a symlink during a DELETE could make it remove or read a file in another directory, write the denylist line into a file that a symlink named, and change the mode of that file. This needed write access to a parent of the keystore directory. A change of the path before DELETE opens the directory is not protected. See "Directory changes during a DELETE" in `docs/keymanager-api.md`.
- DELETE follows a `*.json` symlink only when its text is a relative path with no `..` and with no symlink on the way. Before, DELETE followed each link that resolved inside the directory. A link that DELETE does not follow stays, and rvc logs a warning; the denylist stops the key after a restart.
- DELETE does not follow a symlink at `.rvc.keymanager-secrets` or at `.rvc.deleted_keys`: it reports `error` instead of a removal or a write through that link. Before, DELETE followed it. Each other write of the denylist file (an import rollback, a re-import that clears an entry) also does not follow a symlink at the file or at its `.tmp` copy, and sets the mode on the open file.
- DELETE also removes a `0x<pubkey>.json.partial` file that an interrupted import left. This file holds the encrypted key.
- DELETE logs a warning with the name of each sidecar or staged file of the key that it cannot remove. Before, it ignored such a failure without a log line.
- A DELETE with no valid pubkey (for example `{"pubkeys": []}`) does not wait for the free slot window, and an import that holds the window does not make it fail with `503`.
- `docs/keymanager-api.md` now says which remote keys DELETE refuses. For a key of the gRPC remote signer, see "Keymanager API: DELETE /eth/v1/keystores refuses a key of the gRPC remote signer" below.

## Metrics: a counter for duties that the signer refused

The new counter `rvc_signer_refusals_total` counts each sign that the VC signer refused (#1236). Before this change, a doppelganger refusal or an admission refusal was in no metric. An attestation refusal was also not in `rvc_attestations_total`.

- Labels: `duty` is one of 16 values, one for each signing duty (for example `attestation`, `block`, `randao_reveal`). `reason` is `doppelganger`, `admission_revoked`, `slashing_protection` or `envelope_slot_signed`. rvc creates the 64 children at 0 at startup.
- `envelope_slot_signed` counts a second self-build envelope sign for one slot, which the per-slot envelope guard refuses.
- `doppelganger` also counts a key that the validator store disabled. `slashing_protection` also counts a slashing database error at the check, which `rvc_signer_attestation_signs_total{status="blocked"}` counts too.
- `rvc_attestations_total` does not change. `success` and `failed` count beacon node outcomes only. A `refused` status there would add to the K4 liveness check of `scripts/devnet/report.sh`, which adds all statuses together.
- To find refused attestations, use `increase(rvc_signer_refusals_total{duty="attestation"}[5m]) > 0`.
- `rvc-signer` does not write this family.

## Slashing protection: one process for each slashing database, a second process is refused

`rvc`, `rvc-signer` and each `rvc` command that opens the slashing database take an exclusive lock on `<db file>.lock` when they open it (#1235). Before this change, two processes could use one slashing database. The compensating delete of one process could then remove a reserved row that the other process still needed for protection.

- A second process on the same database stops with `slashing protection database at <path> is in use: another process holds <db file>.lock` (`SlashingError::DatabaseInUse`). It does not read or write the database. This applies to a second `rvc` or `rvc-signer`, and also to `rvc slashing prune` and `rvc voluntary-exit` / `rvc prepare-exit` against the database of a running `rvc`. Stop the other process first. To sign an exit while `rvc` runs, use `POST /eth/v1/validator/{pubkey}/voluntary_exit` of the keymanager API.
- `<db file>` is the canonical path of the database file. A relative path, a symlink to the database or to its directory, and a symlink to a database that does not exist yet all get the same lock.
- A hard link is a second path to the same database with its own lock file. Thus the open is refused with `SlashingError::HardLinked` when the database file, its `-wal` or its `-shm` has more than one link (Unix). A hard-link backup of a live database directory (for example `cp -al` or rsnapshot) also makes a second link. Remove the other link, and back up with a copy.
- A path that starts with `file:` (a SQLite URI) is refused. Give the file path. A path that is not a regular file, for example a directory, is refused with a clear error.
- The kernel releases the lock when the process stops, also after a crash or `SIGKILL`. A restart needs no manual step. Do not delete the `.lock` file. `--disable-keystore-locking` does not disable this lock.
- A second `rvc` on the same database now stops at this lock with exit status 1, before the keystore lock (exit status 14).
- The lock is advisory and works between processes on one host. On a network filesystem it possibly does not see a holder on a different host. Keep the database on a local volume.
- In one process, all handles of one database share the lock.

## Config file: a refused `[builder]` URL is not in the error

A refused URL in the `builders` list of the `[builder]` table of `config.toml` is no longer in the startup error (#1183). A URL can hold a credential, for example `https://user:password@relay`. The error gives the list index and the reason, for example `builder.builders: builders[1]: malformed builder URL (from default)`. The reasons are the same as for the validators file: `builder URL exceeds 2048 bytes`, `malformed builder URL`, and `builder URL must start with http:// or https://`. The rules that rvc uses to accept a URL did not change.

## Keymanager API: DELETE /eth/v1/keystores refuses a key of the gRPC remote signer

- `DELETE /eth/v1/keystores` refuses a key that the gRPC remote signer (`--grpc-signer-url`) holds. This includes a key that is also in the keystore directory: rvc signs such a key through the gRPC signer. The status is `error` and the message is `held by the gRPC remote signer; remove it from the remote signer configuration`. The response has no slashing-protection entry for the key. DELETE does not disable the key, remove a file, change the validators file, or write the denylist (#1233).
- Before, DELETE exported the history of such a key, wrote the key to the denylist, removed the key's row from the validators file, and returned `deleted` (when it removed a row or a local keystore), `not_active` or `not_found`. For a key that was also in the keystore directory, it also removed the local keystore. The gRPC signer still held the key. The gRPC signer has no call that removes a key, so rvc cannot stop the signer from using it. To remove the key, remove it from the gRPC remote signer or its configuration.
- A key that an earlier DELETE put on the denylist stays there, and rvc does not load it from the gRPC signer. To load it again, stop rvc, remove the line of the key from `.rvc.deleted_keys`, and start rvc. If the key had a row in the validators file, that DELETE removed the row. Put the row back before you start rvc, or the key uses the default `fee_recipient`, `gas_limit` and `graffiti`.

## Secret providers: a shutdown stops a refresh that waits for a provider or a decrypt

At shutdown, the secret-provider refresh task now stops at once, also during a refresh (#1166). Before this fix, the task continued until each provider had listed its keys and each keystore decrypt had ended, and the shutdown drain stopped it only after its time budget. A stopped refresh keeps nothing: it marks no key known, does not add to `rvc_secret_provider_keys_loaded`, and drops each key that it decrypted. The next refresh fetches those keys again and checks them against the deletion denylist and the provider listing of that time. A shutdown while rvc gives new keys to the validator store stops after the current key. A decrypt that has started continues on its blocking thread and keeps its decrypt slot until it ends, so at most two refresh decrypts use memory at the same time. The runtime shutdown waits for it for 2 s at most, as before. A keystore decrypt has no time limit of its own: a large fleet can wait for many decrypts, and a time limit would skip keys that are only in the queue.

## Secret providers: `rvc_secret_provider_keys_loaded` counts a refresh key only after the validator store accepts it

The refresh task now adds a key to `rvc_secret_provider_keys_loaded` only after the validator store accepts the key (#1253). Before this fix, the refresh task added each new key when the refresh ended, before it gave the key to the validator store. A key that the store refused (for example, because rvc could not write the validators file) stayed counted. The next refresh fetched that key again and counted it again, thus the gauge increased at each refresh interval while the store refused the key. A key that a shutdown left not offered also stayed counted. A key that the store skips without an error is counted, as before: a key that the store already has, or a key that a DELETE put on the deletion denylist during the refresh. The value that boot sets did not change.

## Slashing protection: rows that v0.1.0 and v0.2.0 wrote protect their key again (schema v4)

- v0.1.0 and v0.2.0 stored a slashing pubkey as bare hex, and an import stored the interchange
  text as given. Since v0.4.0 each lookup uses `0x` + lowercase hex only. On a database of those
  releases, the signer did not see the old attestations, blocks and watermarks of a key. It could
  sign a double vote, a surround vote or a double proposal against that history. A keystore DELETE
  exported an empty record for the key, and the whole-database export listed the old rows under a
  second pubkey.
- At the first open, rvc migrates the database to schema v4. Each `pubkey`, `signing_root` and row
  `genesis_validators_root` gets the form `0x` + lowercase hex, in one transaction. Two rows of the
  same message merge to one row. Two watermarks of one type merge to the larger value. The export
  then writes canonical roots.
- Before it changes a row, rvc writes the backup `<db file>.bak-v4.<UNIX_TS>`. A database that has
  only canonical forms gets no backup.
- rvc does not start, and changes no row and writes no backup, when one key has two different
  messages at one target epoch or slot, or when a root is not 32 bytes of hex. The error names the
  table, the row ids, the pubkey, the epoch or slot, and the columns. "Schema v4 refusal" in
  `docs/running-guide.md` gives the steps that keep the protection.
- rvc v0.4.0 and later can open a v4 database. Do not go back to v0.1.0 or v0.2.0: they look up
  bare-hex pubkeys only and do not see the migrated history.

## Keymanager API: at most two remote key calls use the blocking pool at a time

`POST /eth/v1/remotekeys` and `DELETE /eth/v1/remotekeys` run at most two remote key imports and deletes at the same time, for all requests together (#1188). A request over the limit waits in async code, not on a thread of the blocking pool. Before, many concurrent requests during a slow keystore import could each hold a blocking thread while they waited for the key lock, and other users of the blocking pool, for example the slashing database, then waited for a free thread.

The URL check of `POST /eth/v1/remotekeys` has a separate limit for its DNS lookups: at most two at the same time, and at most 5 s for a free lookup and its answer. After 5 s, the item is an `error` (`DNS resolution for <host> did not finish in 5s`). Before, a slow or unreachable DNS server could hold one blocking thread for each request until the resolver of the system gave up. A lookup that did not answer keeps its place in the limit until the resolver returns. Slow DNS does not delay `DELETE /eth/v1/remotekeys`.

## Keymanager API: `DELETE /eth/v1/keystores` shares the limit of the remote key calls

The membership snapshot, the signing-gate close and each keystore removal of `DELETE /eth/v1/keystores` now take a place in the limit of two blocking key-set calls of `POST` and `DELETE /eth/v1/remotekeys` (#1259). A request over the limit waits in async code, not on a thread of the blocking pool. Before, many concurrent DELETEs during a slow keystore import could each hold a blocking thread while they waited for the key lock.

The end of the in-flight DELETE count does not wait for the key lock any more. Before, a DELETE that the client dropped started a blocking task with no limit to end its count. At a shutdown, the end of the count of a live DELETE could also wait on a runtime thread until a slow import released the key lock.


## Proposer config URL: a document with only `default_config` is one state write

A proposer-config URL document that has `default_config` and no `proposer_config` is now applied in one state write, like a document with `proposer_config` (#768). Before, rvc set the new defaults and released the omitted owned defaults in two steps, and a reader could see a new remote fee recipient together with an old remote gas limit for a short time. Such a document that changes a default now logs the info line `proposer config url document applied` with `rows=0`. A default-only document still does not release the validators of an earlier `proposer_config`.

## Proposer config URL: the document log names the changed fields

A proposer-config URL document that changes no URL ownership now logs `proposer config url document unchanged` at debug, not at info (#769). A document that changes ownership logs one info line, `proposer config url document applied`. The line gives the row fields that the document claimed or released (`claimed_pubkeys`, `claimed_fields`, `released_fields`), the default fields (`default_claims`, `default_releases`), `released_pubkeys` and `omitted_pubkeys`. A claim is a field that the URL starts to own or gives a new value. The line has field names and counts, not values. Thus a new remote default fee recipient now shows at info.

Before, `released_pubkeys` counted each pubkey that the previous document named and the new document omits, also a pubkey that this validator client does not hold or own. On a shared fleet URL, the warn `proposer config url released multiple tracked validators` could thus show without a release. Now `released_pubkeys` counts only the rows whose URL ownership the document ended, and only two or more of them give the warn. `omitted_pubkeys` gives the old count.

## Doppelganger: a not-live answer counts only from a synced beacon node that is not syncing

With more than one beacon node, the liveness check of the doppelganger window now asks each admitted beacon node, whatever its role (#758). Before, it asked only the nodes with the `all` role. A live answer from any node still wins. A not-live answer counts only when that node is a witness: after the not-live answer, rvc reads `/eth/v1/node/syncing` from the same node, and that answer must show `is_syncing: false`, `is_optimistic: false`, `el_offline: false`, and a `sync_distance` in the Synced tier (at most 8 slots). The node must also still be admitted when rvc merges the answers.

Before, a node in the SmallLag tier (9 to 16 slots behind), or a node that reported `is_syncing: true`, could close the window with a not-live answer. Such a node may not have seen the last attestations of the epoch. Before, rvc also used the sync state from its last poll, which could be up to one poll old, and matched it to the answer by URL.

Effects:

- When no admitted node is a witness, a not-live answer does not count. The epoch stays unobserved, and the window stays open longer. A live answer still detects a doppelganger.
- Each liveness check with a not-live answer makes one more `GET /eth/v1/node/syncing` request to that node. An answer that is all live makes no extra request.
- The epoch-0 bypass of the doppelganger check needs each admitted node, whatever its role, to be a witness by the same rule, with a head in epoch 0.

## Beacon nodes: less response text in errors and logs

rvc keeps less beacon-node text in its errors and logs (#775).

- A response body that does not parse is logged only at `debug`, and the log keeps at most 128 bytes of it, cut on a UTF-8 character boundary. Bytes that are not UTF-8 show as replacement characters, and these also count in the 128 bytes. Before this change, rvc logged at most 1024 bytes of the body at `warn`. The `warn` line "Failed to parse beacon API response" stays, with the parse error and without the body.
- A parse error keeps at most 256 bytes of the decoder text, then `...`. This also applies to:
  - the value of a bad `Eth-Consensus-Version` or `Eth-Execution-Payload-Included` header;
  - a bad block field, a bad hex block body, and an unsupported consensus version of a block;
  - the `version` of an aggregate attestation;
  - the config spec values in a parse error, including the two values of a conflicting `SECONDS_PER_SLOT` and `SLOT_DURATION_MS`;
  - two beacon nodes that disagree on a hex value of genesis, such as `genesis_fork_version`.
- The genesis validators root in "genesis validators root <root> does not match configured root" keeps at most 256 bytes, then `...`.
- An HTTP error (`Beacon node returned error: <status> - <text>`) keeps at most 1024 bytes of the response text, then `...`. Before this change, it kept at most 16 KiB. rvc still reads at most 16 KiB of an error body, so a 400 answer with per-index failures parses as before. The `warn` line "Attestation submission returned 400" also keeps at most 1024 bytes.
- A numeric `execution_optimistic` in a header response is a parse error that does not include the number, as a string value already was.

## Metrics: `rvc_block_shape_rejections_total` names the configured and the effective selection mode

`rvc_block_shape_rejections_total` has a new label, `configured_mode` (#772). The `mode` label is unchanged: it is the mode that the proposal used. `configured_mode` is the selection mode of the validator. The two are different when a tripped builder circuit breaker, or `builder_proposals = false` before Gloas, makes `max-profit` or `builder-always` act as `execution-only`. Thus a rejection under a tripped `max-profit` is `{mode="execution-only", configured_mode="max-profit"}`. Before, it was `{mode="execution-only"}`, the same as a validator configured as `execution-only`.

The error of such a rejection names the two modes too: `mode execution-only (configured max-profit) rejects shape blinded`. When the two modes are the same, the text is unchanged: `mode execution-only rejects shape blinded`.

A query that adds the series of each `configured_mode` together, for example `sum by (mode, shape)`, gives the same result as before. A query that does not aggregate, or that matches two vectors on `(mode, shape)`, can now get up to three series for `mode="execution-only"`: one for each `configured_mode` (`execution-only`, `max-profit`, `builder-always`). A vector match on `(mode, shape)` can then fail with "many-to-many matching not allowed". Add `sum by (mode, shape)` to such a query, or select one `configured_mode`.

## Doppelganger: counters for liveness answers that did not count, and a decision record for a revoked live answer

Two new counters, each with the label `endpoint`, show why a doppelganger window stays open (#759):

- `rvc_doppelganger_not_live_unwitnessed_total` counts each liveness answer with a not-live entry that did not count, because the node was not a synced witness or its admission moved before the merge. Before, only the warning "doppelganger liveness unobserved" showed these answers.
- `rvc_doppelganger_liveness_revoked_in_flight_total` counts each liveness result that rvc dropped because the node was revoked while the request was in flight.

The behavior does not change. A live answer from a node that is revoked while its request is in flight is still dropped, and a not-live answer from a witness can then close that epoch. The decision record `docs/decisions/doppelganger-revoked-live-answer.md` gives the reasons: a revoked node showed a different chain identity, and a false detection stops the validator until an operator clears it. The running guide links it from "Doppelganger liveness metrics".

## Web3Signer keys: each duty is a typed Web3Signer request

Before this change, a key imported with `POST /eth/v1/remotekeys` signed no duty (#1292). rvc gave the Web3Signer client a bare signing root, and the client refused it with `unsupported remote signing type`. The key missed attestations, blocks, RANDAO reveals, sync-committee messages, aggregation and exits.

rvc now sends each duty of such a key as a typed Web3Signer request: `ATTESTATION`, `BLOCK_V2` (from Bellatrix), `RANDAO_REVEAL`, `AGGREGATION_SLOT`, `AGGREGATE_AND_PROOF`, `AGGREGATE_AND_PROOF_V2` (Electra and Fulu), `SYNC_COMMITTEE_MESSAGE`, `SYNC_COMMITTEE_SELECTION_PROOF`, `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF`, `VOLUNTARY_EXIT`, `VALIDATOR_REGISTRATION`, `PAYLOAD_ATTESTATION`, `PROPOSER_PREFERENCES` and `BUILDER_REQUEST_AUTH`. rvc verifies each signature against the signing root that it computes.

The `SYNC_COMMITTEE_MESSAGE` body now has only `beacon_block_root` and `slot`, as the Remote Signing API defines it. Before, it also had a `validator_index` of `0` and a zero `signature`, which a strict Web3Signer can refuse. The rvc signer server still accepts a body with those fields.

The Web3Signer wire has no Gloas type for a block, an aggregate or an execution payload envelope (D19). On Gloas, rvc refuses these duties for a Web3Signer key and sends no request. A block fails with `BLOCK_V2 with version GLOAS is deferred on the Web3Signer HTTP wire`. An aggregate or an envelope fails as an unsupported duty.

## Web3Signer keys: `--remote-signer-url` loads the keys of the Web3Signer at startup

Before this change, `--remote-signer-url` (`keymanager.remote_signer_url`) loaded no key (#1302). rvc only logged the URL and probed it for Gloas sign types. An operator who set the URL got no Web3Signer key and no error. Only `POST /eth/v1/remotekeys` added Web3Signer keys.

At startup, rvc now lists the keys of that Web3Signer once (`GET /api/v1/eth2/publicKeys`) and signs for them through it, on the typed request path. These keys go through doppelganger detection (when it is on), the validator-store registration and slashing protection, as keystore keys do. rvc skips a denylisted key, a key that a keystore, a secret provider or the gRPC signer already gives, and an entry that is not a BLS public key. A failed list request is logged at `error` level (`Failed to list the keys of the Web3Signer; no Web3Signer key is loaded`). rvc then starts without these keys and does not send the request again until the next start. The list request times out after 12 s, rvc does not follow a redirect, and a list body larger than 16 MiB is refused. An `http://` URL needs `RVC_REMOTE_SIGNER_ALLOW_INSECURE=true`. The error of a failed Web3Signer request (the list or a sign request) does not contain the URL, because the URL can carry credentials.

The Keymanager API lists these keys with `readonly: true`, under the URL without its credentials. `DELETE /eth/v1/remotekeys` and `DELETE /eth/v1/keystores` refuse them, with no export entry and no denylist write, because the next start loads them again. To stop signing for such a key, remove it from the Web3Signer and restart rvc. `POST /eth/v1/remotekeys` returns `duplicate` for such a key.

Operator action: if the Web3Signer at `--remote-signer-url` has keys that another validator client signs for, remove them from that Web3Signer before you upgrade. With doppelganger detection off, rvc signs for them from the first slot.

## Web3Signer keys: a refresh loads keys added to the Web3Signer after startup

Before this change, rvc listed the keys of the Web3Signer at `--remote-signer-url` only at startup (#1309). A key added to the Web3Signer later needed a restart of rvc, and a failed list at startup loaded no Web3Signer key until the next start.

rvc now lists the keys of that Web3Signer again every 384 s (one epoch of 32 slots of 12 s). The first list of the refresh is 384 s after startup. The refresh loads each listed key that no keystore, secret provider, gRPC signer or Keymanager import gives. Such a key goes through doppelganger detection (when it is on) as a key that the Keymanager API imports: it does not sign until its doppelganger window ends, with no restart skip in this run. rvc writes no doppelganger hold for the key, so a restart during the window registers it as a boot key, which then runs a new full window (#628). The validator-store registration and slashing protection apply as at startup. The refresh skips a denylisted key, an entry that is not a BLS public key, and a key that `DELETE /eth/v1/remotekeys` removed after rvc started. The line `Loaded new keys of the Web3Signer` gives the count. A failed list logs `Failed to list the keys of the Web3Signer; the next refresh tries again` at `warn` level and changes nothing. The refresh does not remove a key that the Web3Signer no longer lists: that key stays until the next start.

The Keymanager API lists a key that the refresh loads with `readonly: true`, as a startup key.

`DELETE /eth/v1/keystores` now refuses such a read-only key with its own message: `read-only: loaded from the Web3Signer of --remote-signer-url; remove the key from that Web3Signer, or remove the flag, and restart the validator client`. Before, it gave the message of an imported remote key (`delete it through /eth/v1/remotekeys`), but that endpoint also refuses a read-only key. `DELETE /eth/v1/remotekeys` gives the same message for such a key. Before, it said `loaded at startup`, which is not correct for a key that the refresh loads.

## Beacon-node admission: a gauge for unverified re-checks, and an identity probe after a link loss

Before this change, rvc read the spec and genesis of each admitted beacon node only once per epoch (#753). A node that restarted on another chain could serve duties and events until the next epoch re-check. A node whose identity reads failed stayed admitted with no signal except one log line per pass.

New gauge `rvc_bn_identity_unverified_passes{endpoint,pool}`: the number of re-check passes in sequence that gave no identity evidence for that node. The third pass revokes the node (#1099, below in this file). A pass or a probe that matches, or that finds a mismatch, sets the gauge to 0.

A link loss is a request attempt that could not connect to the node or could not send, or an event stream that broke with a transport error. rvc now gives such a node no duty and does not open its event stream until it reads the spec and genesis of the node again. The sync monitor starts this read less than one second after the loss. Each read has a 5 s limit. A match lets the node serve again. A mismatch revokes the node, as the epoch re-check does. The probe also sets `rvc_bn_admitted` of the probed node at once, and when it revokes the last admitted node it logs `no admitted beacon node; duties halted` at once. A read with no evidence keeps the node out of duties, does not revoke it, and does not count as a re-check pass; rvc tries again after 1 s, then 2 s, 4 s, 8 s and 16 s. An event stream that is open stays open when a different connection to the same node has a link loss. When every node is held out, a duty fails with `NoEligibleBn` until a probe matches. An event stream that the node ends itself is not a link loss: the node keeps serving duties, and rvc probes its identity in the same way. A mismatch revokes it. The two causes back off separately: a link loss is probed within 250 ms also while the probe of an ended stream waits for its backoff. Identity evidence from any read, for example the admission of a boot-skipped node, ends the backoff of that node, so a later link loss or stream end is probed within 250 ms too.

When no node is admitted, rvc still halts duties and stays up (`no admitted beacon node; duties halted`). It does not exit. A node that matches again is admitted on the next pass.

## Beacon nodes: a new Gloas fork that agrees with `[fork_schedule]`, and a limit for re-checks with no evidence

**Gloas before the beacon nodes upgrade (#1099).** Before this change, rvc refused to start when `[fork_schedule]` scheduled Gloas and the beacon nodes did not. A running rvc revoked each beacon node that started to schedule Gloas, so duties stopped when all the nodes got the upgrade. The operator had to upgrade all the nodes, set `[fork_schedule]` and restart rvc.

Now rvc starts when only `[fork_schedule]` schedules Gloas, if the Gloas epoch is after the current epoch. rvc signs with the Gloas epoch and version of `[fork_schedule]`. The log line `beacon nodes do not schedule Gloas yet; using [fork_schedule]` shows this. At each re-check:

- A node that schedules the same Gloas epoch and version stays admitted.
- A node that schedules a different Gloas epoch or version is revoked, as before.
- A node that does not schedule Gloas yet stays admitted until the Gloas epoch. It is revoked at the first slot of the Gloas epoch, with the log line `beacon node did not schedule the fork that starts now; node revoked`. The once-per-epoch re-check is not aligned to the epoch, so rvc does not wait for it. A node that got the upgrade after its last re-check is admitted again by the re-check that runs at that slot.

The proposer pool uses the same rule. A new fork that does not agree with `[fork_schedule]` still revokes the node, and the log line now tells the operator to put the new fork in `[fork_schedule]` and restart rvc. For a node that has already passed the Gloas epoch without Gloas, startup fails as before. Startup also fails when the Gloas epoch of `[fork_schedule]` is before the `FULU_FORK_EPOCH` of the beacon nodes, or when they do not schedule Fulu.

**Operators on Hoodi:** Gloas is at epoch 143616 (2026-12-15 19:12:24 UTC). Set this table and restart rvc before or after you upgrade the beacon nodes:

```toml
[fork_schedule]
gloas_fork_epoch = 143616
gloas_fork_version = "0x80000910"
```

Startup still fails when the beacon nodes disagree with each other at boot, for example when only some of them have the upgrade. Do not restart rvc during the upgrade of the beacon nodes. (#1326, at the end of this file, removes this limit before the Gloas epoch, and makes the table optional on Hoodi.)

**Re-checks with no evidence (SEC-005).** Before this change, a beacon node kept its admission for an unlimited time while each re-check of its spec and genesis gave no evidence (a timeout, an HTTP error, or a value that does not parse). Now the third consecutive re-check pass with no evidence revokes the node. An admission of the node outside the re-check also sets the count to zero. The re-check runs one time each epoch, thus this takes about 3 epochs. The log line is `beacon node identity re-check had no evidence for consecutive passes; node revoked`, and the new counter `rvc_bn_transient_revocations_total` (labels `endpoint` and `pool`) adds one. A pass with evidence sets the count to zero. A revoked node is admitted again at the first re-check that matches. When all the nodes of the main pool are revoked, duties stop, and they start again at the first matching re-check.

## Gloas: a restart while only some beacon nodes have the upgrade, and the Gloas pairs of Hoodi and Sepolia in the presets

**Restart during a mixed upgrade (#1326).** Before this change, rvc did not start when only some of its beacon nodes had the upgrade that schedules Gloas. The startup check of the fork schedule ran before rvc read `[fork_schedule]`. Now the local Gloas pair goes into that check. Before the Gloas epoch, a node with that pair and a node without Gloas agree, and both are admitted. rvc signs with the pair, and the re-check rule of #1099 applies to each node. The log line is `only some beacon nodes schedule the local Gloas pair`. Startup still fails when a node schedules another Gloas pair, when there is no local pair, or when the Gloas epoch has started and a node does not schedule Gloas.

**Gloas pairs in the presets.** The `hoodi` and `sepolia` presets now hold the Gloas epoch and version of the published network config:

| Network | Gloas epoch | Version | Source |
|---------|-------------|---------|--------|
| Hoodi | 143616 (2026-12-15 19:12:24 UTC) | `0x80000910` | eth-clients/hoodi `metadata/config.yaml` at `615af5e5` |
| Sepolia | 353024 | `0x90000076` | eth-clients/sepolia `metadata/config.yaml` at `ddd2eb06` |

On these networks, an empty `[fork_schedule]` uses the preset pair. This applies to the startup check, the schedule that rvc signs with, the Gloas epoch of the slashing database, and the remote-signer probe. A `[fork_schedule]` key with another value fails startup with `[fork_schedule] ... does not match <network> preset`. A beacon node that schedules another Gloas pair fails the startup check of the preset, with `beacon gloas fork ... does not match <network> preset`.

**Operators on Hoodi and Sepolia:** you do not need `[fork_schedule]`. A table with the preset values is also correct. On Sepolia, the Gloas epoch is in the past: before this change, rvc without `[fork_schedule]` did not start when the beacon nodes scheduled Gloas. `rvc-signer` also uses the preset pair (#1330, below).

**`rvc-signer` uses the preset Gloas epoch (#1330).** Before this change, `rvc-signer` read the Gloas epoch of its slashing database only from its own `[fork_schedule]`. A Hoodi or Sepolia signer without that table kept the lenient None==None rule after the Gloas epoch. Now the signer applies the rule of rvc to the network of `--network` or `[signer] network`: an empty `[fork_schedule]` uses the preset pair, and a key with another value stops the start with `[fork_schedule] ... does not match <network> preset`. A Hoodi or Sepolia signer without `[fork_schedule]` thus rejects a None==None attestation from the preset Gloas epoch. Make sure that the signer has the correct `network`: the default is `mainnet`, which has no Gloas pair. A signer without a network logs one warning at start: `no network is set; rvc-signer assumes mainnet. A Hoodi or Sepolia signer must set --network or [signer] network, so that its slashing database follows the Gloas fork`. When the configured genesis validators root, the root that the slashing database is pinned to, or the root of an attestation or block record in it is the root of `hoodi`, `holesky` or `sepolia` and no network is set, the start fails: `the genesis validators root is the <network> root, but no network is set: set --network <network> or [signer] network = "<network>" ...`. Thus a Hoodi signer that ran without `--network` and without `--genesis-validators-root` (its database has Hoodi records but no pinned root) does not start until it sets the network. A custom chain root does not stop the start, and it does not take a mainnet Gloas pair.

**The source of the local Gloas pair in the log line and the mismatch error (#1330).** The log line `beacon nodes do not schedule Gloas yet; using [fork_schedule]` now names the source of the pair: `using the hoodi preset` or `using the sepolia preset` when `[fork_schedule]` is empty. The fork schedule mismatch error names the same source after `rvc-config`, for example `rvc-config (the sepolia preset) epoch=353024`.

## Beacon-node admission: the deposit contract is identity, concurrent proposer boot probes, one pool per block duty

The chain identity that rvc agrees at startup now includes the deposit contract (`DEPOSIT_CHAIN_ID` and `DEPOSIT_CONTRACT_ADDRESS` of `/eth/v1/config/spec`) when every responding beacon node reports it (#765). Two responding nodes with different deposit contracts fail startup closed: `beacon nodes disagree on the deposit contract`. A node, in the main pool or in the proposer pool, that later reports a different deposit contract is revoked like a node on another chain. When a node at startup does not report both keys, rvc does not compare the deposit contract. Each key is compared on its own: a node whose `DEPOSIT_CHAIN_ID` differs is revoked even when its address is missing or malformed, and the reverse. An address that is not `0x` and 20 bytes of hex is no evidence. At startup, a node whose genesis read failed still has its deposit contract compared.

At startup, rvc now reads the spec and genesis of all proposer nodes at the same time. Each read ends 5 s after the pass starts. Before this change, it read the nodes one at a time with the 30 s client timeout, so each unreachable proposer node delayed the first duties by up to about 60 s.

A block duty now publishes on the pool that produced the block. Before this change, a proposer node granted between the produce and the publish got the publish of a block that the main pool produced. When the proposer pool that produced the block has no admitted node at publish time, the main pool publishes it, as before. A proposer pool whose duty fence or revocation watch holds no generation is treated as a proposer pool with no admitted node: the main pool produces and publishes. A duty whose fence was taken while the proposer pool had no revocation watch stays on the main pool. A single beacon client that no admission manager owns now fails closed in every build: it reports no admitted node, and its revocation watch never holds. Before this change, a release build gave it an open fence.

## Metrics: the `pool` label of `rvc_bn_health_tier` and `rvc_bn_admitted` (migration note for v0.9.0)

v0.9.0 added the `pool` label (`main` or `proposer`) to `rvc_bn_health_tier` and `rvc_bn_admitted`. The v0.9.0 notes do not give the migration step. When one beacon-node URL is in `beacon_nodes` and in `proposer_nodes`, that URL now has two series, one for each pool. A query that aggregates by `endpoint` only, for example `sum by (endpoint) (rvc_bn_admitted)` or `count by (endpoint) (rvc_bn_health_tier)`, then counts that URL two times. Add `pool` to the `by` clause, or select one pool, for example `rvc_bn_admitted{pool="main"}`. A URL in one pool only has one series, as before.

## Block duty: a revocation at duty start has its own message

When a beacon-node admission moves while a block duty takes its fence, for example a proposer node revoked at that time, the duty logs the WARN `beacon node admission revoked at duty start; block duty dropped` (#767). Before this change, it logged `no admitted beacon node; duties halted`, also while the main pool had an admitted node. The duty still stops before the RANDAO signature. `no admitted beacon node; duties halted` now means only that the main pool has no admitted node.

## Metrics: `rvc-signer` `/metrics` serves OpenMetrics 1.0.0

The `rvc-signer` metrics listener (default `127.0.0.1:9101`) now encodes OpenMetrics 1.0.0 text instead of Prometheus text 0.0.4 (#1405):

- `Content-Type` changes from `text/plain; version=0.0.4; charset=utf-8` to `application/openmetrics-text; version=1.0.0; charset=utf-8`.
- The response ends with `# EOF`.
- Counter `# HELP` and `# TYPE` lines use the base name without `_total` (for example `# TYPE rvc_signer_sign counter`). The sample lines keep their names (`rvc_signer_sign_total`).
- Whole-number gauge values and bucket bounds have a decimal point (`rvc_signer_keys_loaded{backend="basic"} 5.0`, `le="1.0"`). `rvc_dvt_peer_ready` stays an integer.

The sample names, the labels and the bucket bounds do not change, and this includes the DVT families. A text scraper that checks `Content-Type` or reads `# TYPE <name>_total counter` must accept OpenMetrics 1.0.0. A query that selects a whole-number bucket by its text, for example `le="1"`, must use `le="1.0"`, unless the Prometheus server already normalizes `le` (Prometheus 3).

## Docker: the `ethswarm-bn` image

The release builds, scans and publishes a fourth image, `ethswarm-bn`, for `linux/amd64` and `linux/arm64` (#1401). It contains the eight beacon-node services and `cl-node`. The entrypoint is `cl-node launch --foreground`, and the container runs as uid 10002. `crates/bn/cl-node/README.md`, "Container image", describes the mounts, the volumes and the health check.

`cl-node units` and `cl-node launch` give cl-verify its arguments, and cl-verify reads `trusted_setup_4096.json`, `network/config.yaml` and `network/genesis.ssz` below `/etc/ethswarm` (#1629). `cl-node launch` starts nothing if one of these files or a `cl-<svc>.toml` is missing, or if its service would refuse it (a symlink, or a file that another user than root can change). `cl-node units` needs the user `ethswarm-chain` on the host, or `--chain-uid`.

`cl-node launch` calls `GetHealth` of cl-api after the eight services are ready, and stops them if cl-api does not report cl-chain and its events as connected (#1629). `cl-api.toml` must give the method to the user of cl-node: `supervisor = 0` in `[callers]`, or the UID of the container. `cl-node launch` also refuses these, which it accepted before (#1630):

- a credential file that is a symlink, that others can access, that its group can write, that is over 1 MiB, or, as root, that is not root's;
- a runtime directory or a credentials directory that a user other than root and the user of `cl-node` can change, or with a symlink on its path;
- a runtime directory that another `cl-node launch` uses.

The base image, the packages, the user and the entrypoint of `rvc`, `rvc-signer` and `rvc-keygen` do not change.

## Metrics: validator client `/metrics` serves OpenMetrics 1.0.0

The validator client (`rvc`) `/metrics` endpoint now encodes OpenMetrics 1.0.0 text instead of Prometheus text 0.0.4 (#1405):

- `Content-Type` changes from `text/plain; version=0.0.4; charset=utf-8` to `application/openmetrics-text; version=1.0.0; charset=utf-8`.
- The response ends with `# EOF`.
- Counter `# HELP` and `# TYPE` lines use the base name without the trailing `_total` (for example `# TYPE rvc_attestations counter`), while sample lines keep the `_total` suffix (`rvc_attestations_total`). Gauge and histogram names do not change.
- `scripts/devnet_report.py` and `scripts/devnet_scorecard.py` parse both OpenMetrics 1.0.0 and Prometheus text 0.0.4.

Prometheus scrapes and alerts that match sample names keep working without changes. Custom text scrapers that check `Content-Type` or parse `# TYPE <name>_total counter` must accept OpenMetrics 1.0.0.

## Logs and errors: a URL shows only its scheme, host and port

In a log line, in an error and on stderr, `rvc` and `rvc-signer` now show a URL as `scheme://host[:port]/`, or as `<invalid endpoint>` (#669). The user name, the password, the path, the query and the fragment do not show, because each can hold a secret. These texts change:

- The startup lines `OpenTelemetry tracing config (endpoint: …)` and `OpenTelemetry tracing enabled (endpoint: …)`. `rvc` printed the full `--tracing-endpoint`, with its credentials. `rvc-signer` printed the path and the query. Both now print, for example, `http://jaeger:4318/` and not `http://jaeger:4318/v1/traces`. The exporter still sends to the full URL.
- The startup warning `Failed to initialize OpenTelemetry tracing`. It quoted a refused `--tracing-endpoint`.
- The `rvc` config errors for a beacon node or proposer node URL that does not start with `http://` or `https://`. They showed the path.
- The errors of `rvc health` and `rvc-signer health`. They showed the path and the query of `--url`. A malformed `--url` now fails as a failed probe, with exit code 1. Before, it was a usage error with exit code 2 and the full value.
- The warning `builder preference entry rejected`. It showed the full builder URL.
- The error of `POST /eth/v1/remotekeys` for a URL that is not `https` or `http`. It showed the scheme, which is the user name in `user:password@host`. It is now `Unsupported URL scheme`.

A URL shows as `<invalid endpoint>` if `rvc` cannot be sure that the host is not a part of the credentials. In `https://user:12/34@host`, for example, the parser reads `user` as the host. These URLs show as `<invalid endpoint>`, also if they work:

- A URL with an `@`, a `%`, a `\`, a space or a character that is not ASCII after the host, for example `http://proxy:5052/node@1` and `http://proxy:5052/a%20b`.
- A URL with a scheme other than `http`, `https` and `grpc`.
- A URL without exactly two slashes after the scheme, for example `https:/host`.

The requests to these URLs do not change. For such a beacon node URL, the host in the metric labels `endpoint` and `bn` is now `unknown`, because it could be a user name. A `#name` stays in the label, for example `unknown#geth`. To get the host back, remove these characters from the URL.

`GET /eth/v1/remotekeys` does not change. Its `url` has no credentials and no query, but it keeps the path, because a client needs the path of a Web3Signer behind a path prefix. Do not put a token in the path of `--remote-signer-url`.

Operator action: if a log rule or a script matches the path in one of these texts, change it to match the host and the port. If `rvc` ran with credentials in `--tracing-endpoint`, change them, because stderr has them.

## Doppelganger: a restart skips the window only for a key with a record of a completed window

**After the upgrade, each existing key waits one full doppelganger window at the first start**, also after a quick restart. The earlier versions did not write the record that the skip now needs. Plan the upgrade for a time when 2 to 4 epochs of missed duties are acceptable. This applies only with doppelganger detection on (the default).

Before this change, a start skipped the window of each key that had an attestation not more than 2 epochs old in the slashing database (#628). An interchange import can also write such an attestation, for a key that another client still signs for. A keystore that you copied into the directory by hand, a new key of a secret provider, and a new key of the gRPC remote signer could then sign at once.

Now the start also needs `.rvc.doppelganger_windows` in the keystore directory. rvc writes this file. It names the keys that completed a window in this installation. A missing, damaged or unreadable file gives each key a full window. A stop of more than 2 epochs, another slashing database and another chain do the same. A key leaves the file when you delete it, import it again, or disable it. Thus a key that you enable again after it was disabled runs a full window at the next start. See "Restart and the doppelganger window" in `docs/running-guide.md`.

Do not copy this file to another host. Do not copy the slashing database together with the keystore directory while the first client runs.

## Keymanager API: a warning when the client disconnects during a keystore import

When the client of `POST /eth/v1/keystores` disconnects during an import with doppelganger detection on, the key is loaded but stays disabled until a restart (#628). This behavior does not change. rvc now logs a warning that names the key: `imported key is disabled: the client disconnected before the import finished; restart rvc to enable the key`.

Operator action: on this warning, restart rvc, and send the later keystores of the same request again. See "A key import whose client disconnects" in `docs/running-guide.md`.

## Slashing monitor: a slashed key stops signing at once

When `slashed_action` is `disable-only`, rvc now disables a slashed key in memory before it writes the validators file (#1900). The key stops signing at once. This happens also when another save holds the validators-file lock, and also when the blocking pool is full. The file write, its retries, and the cancel of a doppelganger enable task run off the async worker. If every write fails, the retries and the move of the validators file off the boot path stay as they were. The key stays disabled in memory.

Operator action: none.

## Doppelganger: an import hold that ends late starts a new window

An imported key stays disabled until rvc writes its release to the validators file. When these writes failed for a long time, or when the wall clock stepped back, the release could come long after the doppelganger window of the key. The key then signed at once (#1824).

Now the key runs a new window when the release comes more than 60 seconds after its window completed. It signs nothing until that window ends, also no voluntary exit. The time that the computer sleeps counts. A wall clock that stepped back, or that moved more than 60 seconds, also starts a new window, and so does a time that rvc cannot measure. rvc logs a warning that names the key and the time. While rvc cannot take the key out of the record of completed windows (`.rvc.doppelganger_windows`), the hold stays. An import or a refresh is refused in that case, before the key is loaded, because a later start could skip its window. An import in the normal course does not change: its release comes before the window ends.

Operator action: none for the key. If the log shows `doppelganger re-enable was not persisted; retrying`, make the validators file writable. If an import answers `the key cannot leave the record of completed doppelganger windows`, or the log shows it for a refreshed key, make the keystore directory writable and import the key again. See "An import hold that ends late" in `docs/running-guide.md`.
