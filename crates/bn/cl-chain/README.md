# cl-chain

The `ethswarm.chain.v1` service: the single writer of the store env. The crate docs
(`src/lib.rs`) describe what it serves today; this file records values that need a review
outside the code.

## Mode

cl-chain runs as the beacon node. `mode` in `[chain]` is optional, and its only value is `"node"`.
Older builds also had `mode = "probe"`, which measured the chain of a reference node (#1503). cl-chain
refuses a config of that mode with exit 2, and the error names the key: `mode`, `reference_api_url` or
`columns_dir`. So no probe becomes a beacon node by an update.

### A config

Give the real IDs of the host. `src/service.rs` has the rules and the optional keys.

```toml
# /etc/ethswarm/cl-chain.toml
network = "mainnet"                     # or: network_dir = "/etc/ethswarm/network"
metrics_port = 9102

[socket]
group = 990                             # GID of ethswarm-chain

[callers]                               # the UID of each service
cl-p2p = 991
cl-store = 995
cl-sync = 996
cl-api = 997

[methods]                               # exactly these
"/ethswarm.chain.v1.ReqRespService/GetStatus" = ["cl-p2p"]
"/ethswarm.chain.v1.ReqRespService/BlocksByRange" = ["cl-p2p"]
"/ethswarm.chain.v1.ReqRespService/BlocksByRoot" = ["cl-p2p"]
"/ethswarm.chain.v1.ReqRespService/PayloadEnvelopesByRange" = ["cl-p2p"]
"/ethswarm.chain.v1.ReqRespService/PayloadEnvelopesByRoot" = ["cl-p2p"]
"/ethswarm.chain.v1.ReqRespService/DataColumnsByRange" = ["cl-p2p"]
"/ethswarm.chain.v1.ReqRespService/DataColumnsByRoot" = ["cl-p2p"]
"/ethswarm.chain.v1.GossipService/WatchSubscriptions" = ["cl-p2p"]
"/ethswarm.chain.v1.GossipService/Validate" = ["cl-p2p"]
"/ethswarm.chain.v1.EventsService/Subscribe" = ["cl-store", "cl-api"]
"/ethswarm.chain.v1.ImportService/BootstrapStream" = ["cl-sync"]
"/ethswarm.chain.v1.ImportService/ImportBatch" = ["cl-sync"]
"/ethswarm.chain.v1.ImportService/GetChainStatus" = ["cl-sync", "cl-api"]
"/ethswarm.chain.v1.QueryService/GetStateSummary" = ["cl-api"]
"/ethswarm.chain.v1.QueryService/NoteNodeValidators" = ["cl-api"]

[chain]
mode = "node"
node_id = "0x<64 hex digits>"           # our discv5 node ID: cl-discv5 logs it
verify_socket = "/run/ethswarm/cl-verify/cl-verify.sock"
verify_uid = 993                        # UID of ethswarm-verify
data_dir = "/var/lib/ethswarm-chain"    # this default
custody_groups = 4                      # this default, the least; see below for 128

[chain.engine]
uid = 994                               # UID of ethswarm-engine
```

With `custody_groups = 128` the node keeps and serves each column. When a block holds at least
64 verified columns, the node reconstructs the missing columns under `[chain.reconstruct]`
(pending cap, in-flight cap, recover lane, memory estimate). It then offers each recovered
column on `WatchPublish`. cl-p2p publishes a recovered column only on a column subnet that
this node subscribes.

cl-store reads the two envs in `data_dir`. This is one table of `/etc/ethswarm/cl-store.toml`, and not the
complete file. `crates/bn/cl-store/src/service.rs` has the other tables.

```toml
[store]
store_dir = "/var/lib/ethswarm-chain/store"
columns_dir = "/var/lib/ethswarm-chain/columns/env"
chain_uid = 990                         # UID of ethswarm-chain
```

### The custody group count

cl-chain owns the custody group count of the node. `custody_groups` is its minimum, and no other service has
a key for it. cl-p2p reads the count from cl-chain, subscribes the column subnets, and then changes the
MetaData. It gives the count to cl-discv5 for the ENR, and again every 12 s, so a restart of one of the
services does not change it.

The count never goes down. A start with `custody_groups` below 128 after a configured supernode
is refused unless the DB is wiped. A node whose validators raised the count to 128 restarts with
a lower `custody_groups` and keeps 128. A supernode needs at least 16 cores. After a start with a higher one, the
Status claims no slot before the head of that start, because the older blocks do not have the new columns.

The proposer preparation and the committee subscriptions of the Beacon API name the validators of this
node. cl-chain takes their effective balances from the latest finalized state and raises the count to
the larger of `custody_groups` and `get_validators_custody_requirement` (`fulu/validator.md`). A
validator that leaves does not lower the count.

Before an update, remove `cgc` from `/etc/ethswarm/cl-discv5.toml`, because cl-discv5 refuses it now. If it
was more than 4, write that value in `custody_groups`. Update cl-p2p and cl-discv5 together.

### From the probe of an older build

1. Stop the units of the probe, and take them out of `multi-user.target`. Do this before you replace them:
   `systemctl disable --now ethswarm-chain ethswarm-discv5 ethswarm-p2p`.
2. Make the group of the store: `groupadd --system ethswarm-chain-store`.
3. Install the units of `cl-node units` (`crates/bn/cl-node/README.md`) in place of the units of the
   probe (`ops/probe` of that build), and remove their drop-ins. The unit of the probe does not give
   cl-chain the groups of cl-engine and cl-p2p, and it does the anchor check at each start. Then run
   `systemctl daemon-reload`.
4. Write the config above, and the configs of the other services.
5. Only with a new node key: write the new `node_id` in the config, and delete
   `/var/lib/ethswarm-chain/columns/node-id`. If a node ran there before, also delete `env` in that
   directory. The two belong to the old node ID, and cl-chain refuses to start with them.
6. Run `systemctl enable --now ethswarm.target`, and install an anchor.
7. After the first good start, delete the old column env of the probe. These are the files `mdbx.dat`,
   `mdbx.lck`, `writer.guard` and `writer.guard-lck` directly in `/var/lib/ethswarm-chain/columns`.
   cl-chain does not read them, but a return to the probe needs them. Do not delete `node-id` or `env`
   there. `/etc/ethswarm/anchor-check.env` can also go.

cl-chain does not take over the MetaData `seq_number` of the probe, also if the data directory is the
same. It starts at 0, as with a new data directory, and is 1 after the anchor. A peer that holds a higher
number for this node ID ignores the new `attnets` until the number is above it. The number goes up by one
for each change of the subnets. A new node key prevents this, because it gives a new node ID (see step 5).

## Non-finality disk budget

How much unfinalized data cl-chain keeps while finality stalls, and the free space it never
eats into (`cl_chain::persist::budget`, with its core in `store_schema::budget`). The values
below are the compiled-in defaults (`DiskBudget::default()`), and `tests/fixtures/budget.toml`
holds them as a config table. Operators override each one that has a config key in the
`[chain.disk_budget]` table of `/etc/ethswarm/cl-chain.toml` (sizes in MiB). An unknown key, or a per-type cap above the
aggregate, fails the start.

**accepted**: Vera accepted the value as a ceiling in the security review of the budget, with the
caveats below the table. **proposed**: no review has ruled on the value itself.

| Value | Default | Config key | Status |
|---|---|---|---|
| Aggregate unfinalized bytes, all kinds | 48 GiB for each of the two envs | `aggregate_mib = 49152` | accepted |
| Columns | 32 GiB | `columns_mib = 32768` | accepted |
| States (compressed snapshots) | 8 GiB | `states_mib = 8192` | accepted |
| Fork-choice snapshots | 512 MiB | `fc_snapshots_mib = 512` | proposed |
| Execution payload envelopes | 4 GiB | `envelopes_mib = 4096` | accepted |
| Pending queues | 1 GiB | `pending_mib = 1024` | accepted |
| Pending items | 4,096 | `pending_items = 4096` | accepted |
| Pending items kept for the canonical chain | 25% of the pending items (1,024) | `pending_canonical_percent = 25` | proposed |
| Fork-choice snapshots kept | last 2 above finality, plus the finalized epoch | `fc_snapshots_kept = 2` | proposed |
| States kept | the newest 3 snapshots of each live leaf, plus the finalized state | none, fixed | proposed |
| Canonical headroom | 10% over the aggregate | `canonical_headroom_percent = 10` | proposed |
| Reserved free floor | max(10 GiB, 5% of the volume) | `floor_min_mib = 10240`, `floor_percent = 5` | accepted |
| Floor hysteresis | import resumes 1 GiB above the floor | `floor_hysteresis_mib = 1024` | proposed |
| Synchronous `statvfs` | before writes over 16 MiB, else once per slot | `sync_check_over_mib = 16` | proposed |

Caveats of the accepted values, and the estimates behind them:

- **Aggregate, 48 GiB.** It holds for each env on its own. The column env has the columns, and the
  store env has all other kinds. So the two together can have 96 GiB of unfinalized bytes, and
  105.6 GiB with the canonical headroom. Give the volume that space and the floor. The typed caps
  of the store env add up to 13.5 GiB, so its blocks can take 34.5 GiB before another kind gets
  less room.
- **Blocks, no cap.** Each imported block is charged in the transaction that stores it, and the
  budget never refuses one: the node must follow the chain. The bytes of the blocks count for the
  aggregate, so the other kinds of the store env get less room. Only the free floor stops the
  import of blocks. Finality takes the finalized blocks off the counter.
- **Columns, 32 GiB.** At 21 blobs a block, a column is about 44 kB. A supernode stores all 128
  columns, about 5.6 MB per slot, so the cap binds after roughly 190 epochs (about 20 hours) of
  non-finality. A node stores each column that it samples: `max(SAMPLES_PER_SLOT, custody groups)`,
  thus 8 columns at `CUSTODY_REQUIREMENT` (4 groups). That is about 352 kB per slot, so the cap
  binds after about 13.6 days. The cap is too low for the retention window of 4,096 epochs.
  That window holds finalized columns, which this budget does not bound.
- **States, 8 GiB.** Enough for the newest-3 policy with compressed snapshots. Tight for
  uncompressed ones: a raw Hoodi state is about 234 MB. The prune runs when finality advances
  and when an import stores a snapshot, so a stall still keeps only the newest 3 snapshots of
  each live leaf. Restore rebuilds those 3 epochs. At most 16 leaves keep snapshots, newest
  tip first, so many small forks cannot fill the cap. A live branch whose newest snapshot is
  older than the head still keeps its own newest 3. A branch that is no longer a leaf loses
  them.
- **Envelopes, 4 GiB.** A threshold at which envelopes are shed. Too low as a guaranteed history
  of about 20 hours of full payloads.
- **Pending, 4,096 items.** Enough together with the 1 GiB byte cap. It is a bound on stored
  rows, not on RAM.
- **Floor, max(10 GiB, 5%).** See below.

What the values bound:

- **Only unfinalized bytes count**: the stored value lengths. That undercounts the disk they
  take, since MDBX stores whole pages, keys and its own tree. The budget never refuses or
  deletes finalized data, the trusted checkpoint, the anchor's file set or the finalized state.
  It does not charge them either, with one exception: the column store counts every column above
  its finalized-slot watermark, and releases the finalized ones when the watermark passes them.
- **At the budget** a write on a side branch is ignored, but not a block. A canonical write is
  still admitted up to the aggregate plus the canonical headroom, and in that band its kind's byte
  cap does not bind it; past the band it is ignored too. The item caps bind both branches. The last
  quarter of the pending items is for canonical rows only, so a side branch cannot fill the queue.
- **Metrics and logs.** Each refusal is counted in
  `chain_disk_budget_refusals_total{kind,branch}`. `chain_disk_budget_reached` is a latch: it
  rises with a refusal and falls with the next write of any kind admitted within the caps, each
  change logged once. A prune, or a canonical write in the headroom, does not clear it, and
  another kind's write clears it while a kind is still at its cap. For the state now, compare
  `chain_disk_budget_bytes` with `chain_disk_budget_cap_bytes`. Both have a series for each kind (the
  second one only for a kind with a cap), and one with `kind="aggregate"` for each env:
  `env="columns"` and `env="store"`.
- **A column before its block's head event** is on no known branch, so it is charged as a side
  write. Only the columns of the head are charged as canonical. A column that the budget refuses is
  not stored.
- **Past the column cap a side branch with blobs does not become available.** The columns of its
  blocks are not stored, so their payloads do not count. A block on such a payload is not imported,
  and the node cannot change to that branch, also if the rest of the network does. The log has one
  warning for it until finality moves ("the disk budget refuses the columns of a block that is not
  the head"), and `chain_disk_budget_refusals_total{kind="columns",branch="side"}` goes up. To
  recover, set a higher `columns_mib`, and an `aggregate_mib` that is not below it. Make sure that
  the volume has the space. Then restart cl-chain. When the next block of the branch comes, the node
  asks its peers for the blocks, the columns and the envelopes that it misses. Finality also makes
  room.
- **Below the floor** import stops (the import gate closes) and finalized serving goes on;
  `chain_disk_floor_reached` is 1 and `chain_disk_free_bytes` shows the free space. The check
  before a large write reserves nothing: it looks at the free space as it is, without the
  writes under way. cl-chain looks once per slot, and before a block that opens an epoch, whose
  state goes to the disk too. An envelope is at most 10 MiB, less than the 16 MiB of
  `sync_check_over_mib`: its write asks for no look of its own at the default, and takes the
  result of the last one. The floor of 10 GiB or more has the room for the rows of one slot.
- **A prune does not make a file smaller.** MDBX keeps the pages of the deleted rows in the file, and
  new rows use them before the file grows. It can give back only free pages at the end of the file, so
  do not count on that. `chain_env_free_page_bytes{env}` shows the free pages of the `store` and the
  `columns` env, and cl-chain reads it once per slot. The last finality before the stop, or the age
  limit of the columns, can thus free many pages while `chain_disk_free_bytes` stays the same and the
  import stays stopped. Then the operator must give the volume more space: make it larger, or delete
  or move other files on it. Do not delete a file of `data_dir`. The import starts again at the floor
  plus 1 GiB, with no restart.
- **Envelopes**: every unfinalized one is kept; a finalized one is kept inside
  `[max(GLOAS_FORK_EPOCH, current - compute_min_epochs_for_block_requests()), current]`, and
  older ones are prunable, except the anchor's. Each import deletes at most 1,024 old ones, and
  the unused ones of the next 256 blocks of the finalized chain.
  An envelope that the budget refuses is not stored, but its payload is imported: the node
  follows the chain and has a gap in what it can serve.
- **The budget never deletes.** Pruning stays with each table's finality prune.

The column store enforces the budget for columns. A chain core the installer starts enforces it
for epoch snapshots, fork-choice snapshots and payload envelopes, and charges blocks. Pending queues
get the same admit and charge API when their writers land. No load test has validated these numbers
yet.

## Map size of the store

`store_map_gib` in `[chain]`, default 6,144 (6 TiB). It is the size that the MDBX
file can grow to. It reserves address space, not disk.

| Part | Arithmetic | Size |
|---|---|---|
| Rows in the serve window | 14,299 epochs of 32 slots | 457,568 envelopes |
| Realistic mean | 250 kB each \[est\] | 107 GiB |
| Worst mean | 10 MiB each, the largest payload | 4.4 TiB |
| Left for blocks, states and the rest | 6 TiB less the worst case | 1.6 TiB |

- **A full map.** The payload is imported, and its envelope is not stored. The log has an error, and
  `chain_envelope_map_full_total` counts it. A block that does not fit is not imported.
- **A change of the value.** Stop cl-store first. MDBX cannot change the size while another process
  has the file open, and then cl-chain does not start. cl-store takes the size from the file.

## Fast confirmation

`fast_confirmation` in `[chain]`, default `false`. It chooses the safe block that the
execution layer gets.

| Value | Safe block |
|---|---|
| `false` | the justified block. The fast confirmation rule does not run. |
| `true` | the confirmed block of the rule. The justified block until the first good update, after an update with an error in the first slot of an epoch until the next good one, after the last or the first slot of an epoch had no update, and while the confirmed block is not on the chain of the head. |

**Leave it `false` until #1841 is done.** The update runs on the thread that imports the blocks, one time in
each slot. With 1,664,885 validators it holds that thread for about 0.1 s in most slots, and for up to
about 1.2 s in the first slots of an epoch that have no block yet \[est\]. #1841 measures it on the
reference host.

A slot has its update after the attestations of the slots before, and before the attestations of the slot
are due (a quarter of the slot). Work that waits goes first. A slot that has no update is not caught up.
In the last and in the first slot of an epoch the update moves the checkpoints of the rule. If one of them
has no update, the rule starts again. It gives a confirmed block after the updates of the last slot of an
epoch and of the first slots of the two epochs after it.

The first update of an epoch checks the chain of the confirmed block again. If it has an error, the next
slots run that check, and the justified block is the safe one until then. The rule does not confirm a
block that comes after more than two epochs of empty slots. It goes on from a later justified block,
normally about two epochs after the chain justifies again.

An update after the first slot of an epoch that has no block yet needs the state at the start of that
epoch. If a pending deposit with a new key has no kept signature verdict there, each such update has an
error. The rule does not ask cl-verify for the verdict: the import of the next block does. Until that block
comes, the confirmed block does not move.

- `chain_fast_confirmation_updates_total` and `chain_fast_confirmation_errors_total`: an update with an
  error does not move the confirmed block, and the next slot has an update again.
- `chain_fast_confirmation_skipped_total{reason}`: `late` (the attestations were due), `missed` (the next
  slot came first), `old_head` (the head is older than the previous epoch) and `paused` (an update took
  the whole time that a slot has for it: no update before the last slot of the next epoch).
- `chain_fast_confirmation_seconds`: the time of one update.

The node stores the confirmed block, so a restart starts from it.

## Blocks, columns and envelopes from peers

cl-chain asks peers for a block that it does not have, for the data columns that it samples, and for a
payload envelope that gossip did not bring. It asks through the socket of cl-p2p. `p2p_socket` in
`[chain]` is that socket, default `/run/ethswarm/cl-p2p/cl-p2p.sock`. Its server must run as the `cl-p2p`
of `[callers]`. The start does not wait for cl-p2p.

The `[methods]` of cl-p2p must give cl-chain these methods of `/ethswarm.p2p.v1.NetworkService/`:

| Method | Without it |
|---|---|
| `RequestBlocksByRoot` | a block without its parent does not import |
| `RequestDataColumnsByRoot` | a payload with blobs is not available, and no block on it imports |
| `RequestPayloadEnvelopesByRoot` | a payload that gossip did not bring stays missing |
| `ConfirmDataColumns` | cl-p2p does not learn which peers send valid columns |
| `DisconnectPeer` | cl-p2p keeps the peers that send bad columns |

The log has a warning when one of them is denied. For the three requests it also has one, at most once a
minute, while cl-p2p is away or does not answer.

## An EL that does not answer

`el_offline` of `GetChainStatus` says that the EL does not answer, and cl-api passes it on in
`/eth/v1/node/syncing` and `/eth/v1/node/health`. It comes from the results of the newPayload and
forkchoiceUpdated calls (`src/engine/reach.rs` has the rules). A node without a new head sends its last
forkchoiceUpdated again one slot after the end of its last call, and never while a call is in flight.

With slots of 12 s, an EL that stops shows after at most 22 s. A cl-engine that takes connections and
hangs can add 12 s.

Two limits:

- An EL that is too slow for one call counts as offline until its next answer.
- A halted chain core makes no call, so `el_offline` stays as it was.

## Column store

cl-chain keeps the data columns in `columns/env` under `data_dir`, and cl-store reads them there. The
store is of one node ID: a start with another `node_id` is refused. The columns off the finalized chain
leave at finality, and the others after `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS`.

A block of the last `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` epochs needs its sampling columns before
its payload counts. Peers do not have to serve the columns of an older block. So the node does not ask for
them, and the envelope and the EL decide about the payload.

The column store and the block store are two files. `aggregate_mib` holds for each of them on its own,
and the metrics show the sum.
