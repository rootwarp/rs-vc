# cl-p2p

The `ethswarm.p2p.v1` service (`src/service`), the req/resp codec and control protocols (`src/rpc`), the
probe swarm (`transport::build_swarm`, `src/behaviour.rs`), and the `m2a-session` binary, which
dials one pinned reference node and nothing else.

## Config

`cl_p2p::service::config` has the rules and the optional keys, and `cl_p2p::service` has the exit codes.
The node key is the systemd credential `nodekey` (crate `node-key`), the same key as that of cl-discv5.
Install `gossip-topics.toml` of this crate as `/etc/ethswarm/gossip-topics.toml`. It names all topics of
the node, less the subnets, which cl-chain names.

```toml
# /etc/ethswarm/cl-p2p.toml
network_dir = "/etc/ethswarm/network"   # or: network = "sepolia"
metrics_port = 9101

[socket]
group = 991                             # the GID of ethswarm-p2p

[callers]                               # the ACL of p2p.v1
cl-chain = 990
cl-sync = 996
# cl-api = 997                          # the UID of ethswarm-api

[methods]
"/ethswarm.p2p.v1.NetworkService/ListPeers" = ["cl-sync"]
"/ethswarm.p2p.v1.NetworkService/RequestBlocksByRange" = ["cl-sync"]
"/ethswarm.p2p.v1.NetworkService/RequestPayloadEnvelopesByRange" = ["cl-sync"]
"/ethswarm.p2p.v1.NetworkService/RequestDataColumnsByRange" = ["cl-sync"]
"/ethswarm.p2p.v1.NetworkService/ReportPeer" = ["cl-sync"]
"/ethswarm.p2p.v1.NetworkService/RequestBlocksByRoot" = ["cl-chain"]
"/ethswarm.p2p.v1.NetworkService/RequestDataColumnsByRoot" = ["cl-chain"]
"/ethswarm.p2p.v1.NetworkService/RequestPayloadEnvelopesByRoot" = ["cl-chain"]
"/ethswarm.p2p.v1.NetworkService/ConfirmDataColumns" = ["cl-chain"]   # with RequestDataColumnsByRoot
"/ethswarm.p2p.v1.NetworkService/DisconnectPeer" = ["cl-chain"]
# For a cl-api with p2p_socket and p2p_uid in its [api] table: see "The node network routes"
# below for what they disclose. To cl-api only, and no second caller has the UID of cl-api, or cl-p2p exits 2.
# "/ethswarm.p2p.v1.NetworkService/GetNodeIdentity" = ["cl-api"]
# "/ethswarm.p2p.v1.NetworkService/ListNodePeers" = ["cl-api"]

[p2p]
chain_uid = 990                         # the UID of ethswarm-chain
discv5_uid = 992                        # the UID of ethswarm-discv5
store_socket = "/run/ethswarm/cl-store/cl-store.sock"
store_uid = 995                         # the UID of ethswarm-store
# serve_envelopes = false               # optional: on with the store; true needs the store
# listen = ["/ip4/0.0.0.0/tcp/9000", "/ip4/0.0.0.0/udp/9001/quic-v1"]
# chain_socket = "/run/ethswarm/cl-chain/cl-chain.sock"
# discv5_socket = "/run/ethswarm/cl-discv5/cl-discv5.sock"
# gossip_topics = "/etc/ethswarm/gossip-topics.toml"   (read only if root owns it)
# state_dir = "/var/lib/ethswarm-p2p"    # the unit's StateDirectory: bans.json and peers.json
# target_peers = 32  (1 to 32: our own dials)  static_peers = []
# answer_prefix_v4 = 24  answer_prefix_v6 = 48  chain_wait_ms = 30000
# mode = "public"                       # public, devnet or local: as cl-discv5's mode
# asn_table = "/etc/ethswarm/pfx2as.txt"   # with its sha256: at most 25 % of the peers of one AS
# asn_table_sha256 = "<64 hex digits>"     # without the two keys that cap is off, with a WARN
# [p2p.goodbye_ledger]  goodbye3_threshold_pct = 2.0
# [p2p.score_thresholds]                # gossipsub's peer score: these defaults
# gossip = -4000.0  publish = -8000.0  graylist = -16000.0
# accept_px = 100.0  opportunistic_graft = 5.0
```

**The node network routes.** With `p2p_socket` and `p2p_uid` in the `[api]` table of
`/etc/ethswarm/cl-api.toml`, cl-api serves `/eth/v1/node/identity`, `/eth/v1/node/peers`,
`/eth/v1/node/peers/{peer_id}` and `/eth/v1/node/peer_count`. They have no authentication. They
disclose the node's peer ID and ENR, its listen addresses (for a wildcard listen also each private
address of the host), and the peer ID, IP address and port of each peer. Thus everyone who can reach
the Beacon API can link the validator client's beacon node to its P2P identity. The defaults are
safe: loopback only, and no `p2p_socket`. If the Beacon API is on a public port
(`http_allow_non_loopback = true`), leave `p2p_socket` out, or filter these four paths in front of
it. cl-api logs a WARN at the start when both are set.

A `score_thresholds` value that is not finite is exit 2, and so is one out of its range or order:
`gossip` below 0, `publish` at most `gossip`, `graylist` below `publish`, the other two at least 0.

## Probe swarm

`transport::build_swarm(keypair, &cfg, req_resp)` builds the swarm on TCP (`nodelay`), Noise XX
and the muxers yamux then mplex (mplex under the per-connection budget), and on QUIC v1 (TLS 1.3,
its own streams). It listens on every `cfg.listen_addrs` address, TCP 9000 and QUIC on UDP 9001,
both on `0.0.0.0`, by default, and dials over the same two transports. QUIC is tried first, one
address at a time, and a failed QUIC handshake is followed by TCP (`transport::dial_opts`).
The behaviour is `connection_limits`, `peer_caps::PeerCaps`, identify (`eth2/1.0.0`, no address
cache: nothing dials an address a peer advertised), the req/resp control protocols (`req_resp`,
an `rpc::inbound::Control`), and gossipsub, which is off here and on in
`transport::build_swarm_with_gossip(keypair, &cfg, req_resp, gossip)` (see [Gossip](#gossip)).
The behaviour is `behaviour::SpecBehaviour<E>`, generic over the preset its `Control<E>`
decodes blocks with; `behaviour::Behaviour` is the one over `Mainnet` (Sepolia, Hoodi), and a
minimal-preset devnet runs it over `Minimal` (the `devnet-probe` crate).
The connection caps (`SwarmConfig::caps`): one established connection per peer, 8 pending
inbound per source (IPv4 address or IPv6 /58), 32 pending inbound in total (`PeerCaps`: the
pinned `connection_limits` has no total pending cap; a place is freed when the handshake ends,
fails or times out), 8 established inbound per IP (IPv6: per /58), 128 established inbound,
160 established in total \[est\]. `SwarmConfig::bypass` lists the peers exempt from all of
them (the reference node): `connection_limits::Behaviour::bypass_peer_id` and the same list in
`PeerCaps`; its pending connection still counts, since the peer ID is not known yet.

The owner's event loop passes every swarm event to `PeerMetrics::observe` and every identify
event to `behaviour::log_identify`. Metrics, on the registry the service passes in:

- `p2p_peers{direction="inbound"|"outbound",transport="tcp"|"quic"}`: established connections
  by who dialed and by transport (one per peer, so a direction's two series are the peer count).
  The connection caps count TCP and QUIC together.
- `p2p_dial_failures_total{reason}`: `negotiation` (no common security or muxer protocol, or
  any Noise failure but a timeout), `wrong_peer_id`, `denied`, `refused`, `timeout`,
  `transport`, `other`.

Log lines: `negotiated a stream muxer` (`muxer="/yamux/1.0.0"` or `"/mplex/6.7.0"`, `role`) per
connection (`SwarmConfig::muxer_observer`, if set, is told the same muxer and our side),
`connection established` with `peer`, `direction`, `transport` and `addr`, and identify's
`observed_addr`, the address the peer sees us on (a NAT'd host shows its public address there,
or an address nobody can dial). The peer's identify strings are logged escaped and cut at 128
chars.

## Req/resp control protocols

`rpc::inbound::Control` answers and initiates Status v2, MetaData v3, Ping v1 and Goodbye v1
(consensus-specs v1.7.0-beta.4, `phase0`/`fulu` `p2p-interface.md`), one `rpc::inbound::Duplex`
per protocol: an inbound-only and an outbound-only `request_response` behaviour, each at most 2
open streams per connection, so the peer's two and our two never take each other's slots and
a peer's third concurrent stream is reset. Those, plus `BeaconBlocksByRange` v2 (only with the
store socket), `BeaconBlocksByHead` v1, `BeaconBlocksByRoot` v2 and the column protocols
`DataColumnSidecarsByRange` v1 and
`DataColumnSidecarsByRoot` v1, are the only protocols offered without a store: any other fails
multistream-select negotiation. With a store, the MUST-support
`ExecutionPayloadEnvelopesByRange` v1 and `ExecutionPayloadEnvelopesByRoot` v1 are offered too,
unless `serve_envelopes = false` (see
[Deviations](#the-execution-payload-envelope-protocols-not-listened-for-without-a-store)).

- **Status**: sent first on every connection we dial, and answered on every one. A peer
  Status with another fork digest, or another finalized root at our finalized epoch, gets
  `Goodbye(2)` and the connection is closed once the Goodbye completed. Each verdict is a
  `ControlEvent::Status`, whose `via` says whether the peer's Status was its request (we
  answered) or its response to ours; `ControlEvent::StatusAnswered` follows once our answer to a
  peer's Status request was written to its stream. A failed exchange (a
  timeout, an error chunk) is ignored: the peer is neither valid nor invalid.
- **MetaData**: one snapshot of `ControlConfig::metadata` (`rpc::inbound::MetaDataSource`, from
  cl-chain): the `seq_number` and the fields it numbers are read together, so an answer that
  waits for its rate-limit token never pairs a bumped `seq_number` with old fields, or the
  reverse. `attnets` are the subnets of the attestation backbone that cl-chain names
  (`WatchSubscriptions`, with their `seq_number`), and `custody_group_count` is that of the custody
  columns that it names. cl-p2p subscribes the subnets of both, serves the values here, and
  gives the same ones to the ENR through cl-discv5's `UpdateEnr` (`service::record`). The count can
  go up while cl-p2p runs. No sync subnets.
- **Ping**: answered with our `seq_number`. A peer `seq_number` above that of the peer MetaData
  we hold, or any while we hold none, triggers one GetMetaData; no second one while it is open.
  A higher one announced while it is open is asked for once more as soon as it ends, if its
  answer is older. We Ping every connected peer 15 s after it connected and then 15 s after
  its last Ping ended (`rpc::inbound::PING_INTERVAL` \[est\], Lighthouse's own cadence), at
  most one in flight per peer, so two Pings are always 15 s apart, inside every client's Ping
  quota (Lighthouse: 2 per 10 s). Pings go out at once, outside the shared outbound lane: one
  per peer is within `MAX_CONCURRENT_REQUESTS`, which the spec counts per peer (`phase0`
  L1228, L1310–1312), and no slow or silent peer can hold back another's. That is what keeps
  a quiet connection up, since the swarm closes one with no open stream after 30 s
  (`transport::DEFAULT_IDLE_CONNECTION_TIMEOUT`, twice the interval).
- **Goodbye**: answered with one chunk carrying the peer's own reason (`phase0` L1461:
  "Request, Response Content: (Uint64)"; L1483: "The response MUST consist of a single
  `response_chunk`"); the connection closes once the peer closed it, or 1 s after the answer
  went out (`rpc::inbound::GOODBYE_LINGER` \[est\]). Our own Goodbye accepts an answer of one
  chunk or none (Lighthouse sends none). Once either side said Goodbye, nothing but our own
  Goodbye goes out to that peer: no Ping, and a request still waiting for a slot is dropped.
- **Custody columns** (`fulu/p2p-interface.md` L605–775): `DataColumnSidecarsByRange` v1 and
  `DataColumnSidecarsByRoot` v1 are answered from cl-chain's column store; cl-p2p opens no
  database. `ControlConfig::columns` is the source (`rpc::columns::ColumnSource`), in the
  service `rpc::columns::ChainColumns`, the `ethswarm.chain.v1.ReqRespService`
  `DataColumnsByRange`/`DataColumnsByRoot` client, whose server is `cl_chain::reqresp`. With
  `store_socket` it is `rpc::store_columns::StoreColumns`: a range goes to cl-store's
  `GetDataColumnsByRange` first (finalized columns), then to cl-chain from the slot after the
  last block that cl-store served, so a part that cl-store ends early leaves no gap. cl-chain
  serves the whole range when cl-store serves nothing. By-root requests go to cl-chain. cl-chain
  answers one chain of linked blocks in `(slot, column_index)` order with every requested
  column of each block it includes, from our `earliest_available_slot` (which also moves past
  any gap the store detects). Each chunk carries the fork digest of its sidecar's slot's epoch
  as context bytes, and every sidecar is decoded by that fork, at its slot and root, before it
  goes out. A sidecar the request did not name is dropped and counted
  (`rpc_column_unrequested_total`). A range starting below `earliest_available_slot`, or before
  `data_column_serve_range`, gets `3: ResourceUnavailable` (L652–656), never an empty success;
  so does every request with no column store. An index at or past 128, more than 16,384
  sidecars, or more than 128 identifiers is `1: InvalidRequest`. Error chunks carry a fixed
  message per code; details stay in the log.
  - **Admission** (`rpc::limits::BookedChunks`): a request books its tokens when it arrives,
    as many sidecars as it names, at most its share of what the quota delivers in 5 s (half,
    for the two streams a peer may open: `RpcLimits::column_answer_sidecars`, 756 by default)
    and what the bucket can still deliver in that window, at least one whole block. Its lookup
    waits until its first token is due, so a peer over its quota costs no lookup; the answer
    goes out at the booked tokens, and those it does not use go back once it is known, moving
    a booking behind it up. A reset gives back nothing.
  - **Places** (`rpc::limits::ColumnPlaces`): at most 8 column answers held at once
    (`RpcLimits::max_column_answers` \[est\], as many as cl-chain's reads), one per peer and 2
    per address block (`max_column_answers_per_ip` \[est\]), from the lookup until the stream's
    writer returns. An address block is an IPv4 /24 or an IPv6 /48
    (`RpcLimits::column_answer_prefixes`, `rpc::answer_bucket` \[est\]), and an IPv4-mapped IPv6
    address counts as its IPv4 address, so one host cannot take more places by using
    neighbouring addresses. Peers of one devnet network (one /24) share their 2 places too. Each holds at most 8 MiB of SSZ (`MAX_COLUMN_RESPONSE_BYTES` \[est\]) and is
    encoded one chunk at a time: an estimated 8.5 MiB per answer with its copies, about 68 MiB
    in all (`rpc_column_answers`, `rpc_column_answer_bytes`). A due chunk not written within
    1 s (`column_write_deadline` \[est\]) resets its stream and frees the place, so a requester
    that stops reading cannot hold one for the 10 s exchange timeout.
  - **Queue**: a request whose tokens are due waits up to 2 s for a place
    (`RpcLimits::column_queue_wait` \[est\]), at most 64 wait (`column_queue_len` \[est\]);
    past either it gets `2: ServerError`, counted in
    `queue_dropped_total{queue="rpc_column_queue"}`. A request waiting for its tokens is never
    refused: it waits until its stream closes. A lookup past 2 s
    (`rpc::inbound::COLUMN_LOOKUP_TIMEOUT` \[est\], cl-chain's read deadline) is
    `2: ServerError`. With a cl-store, its call has 0.8 s of that time and cl-chain's the rest up
    to 1.8 s (`rpc::store_columns` \[est\]): when cl-store stalls, cl-chain serves the whole
    range, and when cl-chain stalls, cl-store's part goes out.
  - **Answer budget**: an answer is cut at the last whole block within its sidecars and its
    8 MiB (the first block always goes), the rule cl-chain cuts by too.
  - **Residual: a requester that half-closes, then drops its stream.** A rust-libp2p
    requester that closes its write side and then drops the stream is not seen until our first
    data frame reaches it, so its answer is booked, looked up and cut as for any requester, and
    it pays for the whole cut answer, never less than an honest reader. Seeing it earlier needs
    a request-response handler that watches the stream while the lookup runs; until then this
    stays as is.
  - **Wiring**: cl-chain serves `ReqRespService` (`GetStatus`,
    `DataColumnsByRange`, `DataColumnsByRoot`) on its own Unix socket behind its method ACL,
    which lets only the caller `cl-p2p` call those three; the swarm's `ChainColumns` and
    `rpc::chain_status::ChainStatusSource` connect to it through `ipc::uds`'s peer-checked
    connector. Our Status is read from `GetStatus` afresh for every Status we send or answer
    (`StatusSource::fresh`), so its `earliest_available_slot` never lags the store; a read that
    fails or passes its 2 s deadline sends no Status and answers `2: ServerError`, never the
    cached one. The cached Status (refreshed every 12 s, each call within the same deadline)
    is what a peer's Status is judged against. Every table built for serving comes from
    `rpc::network_context_table` and carries the network's caps
    (`NetworkCaps::from_config`): without them every column answer would be
    `2: ServerError`.
- **Streamed answers** (`rpc::responder`, #234): a `Responder` given with
  `Control::with_blocks_responder` serves `BeaconBlocksByRange`; without one cl-p2p does not
  listen for the protocol. The request is checked first (a `count` above 128 or `step` 0 is
  `1: InvalidRequest`, never clamped, before any read), then its cost (by default the blocks it
  asks for) is booked on the peer's bucket, and the responder runs on its own task once the
  first booked token is due (a peer over its quota gets no store read, nor an empty answer,
  before then), handing decoded objects to a `ChunkSink`. The sink makes each chunk itself:
  the context bytes of the object's own epoch, the type's SSZ bound (capped at
  `MAX_PAYLOAD_SIZE`), at most the request's count, error codes the protocol allows and
  messages cut at 256 bytes. Chunks wait in a queue of 4 per stream and within the peer's byte
  budget (`RpcLimits::max_queued_bytes_per_peer`, 4 MiB \[est\]), so a slow reader slows the
  responder and its reads. The stream's writer sends each chunk whole at its token,
  `2: ServerError` if nothing was produced 4.5 s after the stream opened, and ends cleanly
  at the last whole chunk 9.5 s after it opened, checked before each chunk (the 5 s and 10 s
  deadlines less 500 ms, ahead of the requester's and of `request_response`'s backstop). A
  responder whose token is due between 4 s and 4.5 s gets 500 ms from it, and one whose token
  is due later gets 4.5 s from it, at most to the 9.5 s. One whose token is due past 9 s is
  never started: nothing is written, no error either (`phase0` L1269–1271), and the stream
  ends with the exchange at 10 s. A later chunk whose token is due past 9.5 s keeps the stream
  open until then, never an early close. At most 256 such
  streams are open over all peers (`RpcLimits::max_inbound_streams` \[est\]); one past them is
  answered one `2: ServerError` chunk, then closed (an error answer the requester reads as a
  failure, not a reset and not an empty answer; it holds no slot, starts no responder and
  books nothing) and counted in `rpc_inbound_streams_refused_total`. A reset, a dropped
  writer or a panicking responder frees the slot, the bytes and the task; a reset gives no
  tokens back. The column protocols keep their own path until #148 moves them onto it.
- **BeaconBlocksByRange v2 from the stores** (`rpc::blocks`, `rpc::blocks_ipc`, #146): with
  `store_socket` and `store_uid` in `[p2p]`, the service gives `Control` the production
  responder, `ByRangeResponder` over `IpcBlocks`. The first read is cl-store's `GetChainHead`: its
  finalized slot, and its block floor (`earliest_available_slot`, the lowest slot of its finalized
  slot index). A start at or below the finalized slot and below the block floor is `3`. The floor of
  our Status is not used: cl-chain derives that one from the column store, and it can be above
  blocks that we have. Otherwise the answer is split at the finalized slot: the finalized blocks
  from cl-store's `GetBlocksByRange`, then the rest from cl-chain's `ReqRespService/
  BlocksByRange` (its stamp's head chain), contiguous and ascending, each block's
  `parent_root` checked against the block before (a break ends the answer cleanly, counted in
  `rpc_block_lookup_failures_total{half, kind}`). Blocks go out as stored, decoded by their
  slot's fork, with their own epoch's digest (Fulu, BPO, Gloas). Each IPC step runs under
  2 s and has a lookup slot, which no answer keeps while its peer reads: 16 slots, 4 for the peers of
  one IP (`RpcLimits::max_block_lookups`, `max_block_lookups_per_ip` \[est\]; one past either waits
  2 s, then `2`). An answer that reads cl-chain also has one of 16 places, 4 for each IP
  (`MAX_CHAIN_ANSWERS`, `MAX_CHAIN_ANSWERS_PER_IP` \[est\]), shared with BlocksByRoot, because
  cl-chain holds the blocks of an answer until they are read (up to 8 MiB for each, outside the
  budgets of cl-p2p; cl-p2p itself never collects an answer). One past either waits 1 s, then `2`.
  `3` is for a range that we cannot serve: a start below what cl-store has
  (its `OUT_OF_RANGE`), or cl-chain's `RESOURCE_UNAVAILABLE`. Any other failure is `2`, a cl-store
  with nothing stamped or one that cannot read its env included (before the first chunk; after it
  the answer ends cleanly).
  A floor above the start of the serve window is only logged and shown in
  `rpc_block_window_gap_slots`: the window by itself refuses finalized history alone.
  `step` above 1 is one block: the first that exists at `start_slot`, `start_slot + step`, … up to
  `count` slots. It books `count` tokens. Without the store socket cl-p2p does not
  listen for the protocol, because a peer can ban a node that answers `3` to each request.
- **BeaconBlocksByHead v1 from the store** (`rpc::blocks_head`, #230; `fulu/p2p-interface.md`
  L796–863): with the store socket, `ByHeadResponder` (`ByRangeResponder::head_responder`) over
  the same `IpcBlocks`. One cl-store `GetBlocksByHead` walk per answer, finalized and
  unfinalized blocks alike (a walk by root needs no fork choice, so it is never split at the
  finalized slot): the block at `beacon_root`, then its parents, newest first, each checked to
  be the parent of the block before at a lower slot, decoded by its slot's fork and sent with
  its own epoch's digest. A `count` over 128 is served as 128 and books 128 tokens, never `1`;
  `count` 0 is an empty success that reads and books nothing; a root the store does not hold is
  a success of zero chunks. The serve window is the range responder's (the Gloas formula from
  `GLOAS_FORK_EPOCH` on), and as there it is for finalized blocks only: a finalized `beacon_root`
  below its start is `3` with fixed text, and a walk that reaches a finalized ancestor below it ends
  with success before it. The finalized slot is read at the first block below the start. The walk stops at
  `min(count, 128)` blocks whatever the store sends, streams block by block, and takes a
  lookup slot from the range responder's pool (16 for the three block protocols) for each store read, none while the
  peer reads, so slow readers cannot starve range lookups. At most 24 answers hold a cl-store
  stream, 4 for the peers of one IP (`MAX_BYHEAD_STORE_STREAMS`,
  `MAX_BYHEAD_STORE_STREAMS_PER_IP` \[est\]). One past either waits 1 s (`STORE_STREAM_WAIT`
  \[est\]) and is then `2`. cl-store holds at most 32 such walks open, each until 10 s at the
  latest. It refuses one past them `RESOURCE_EXHAUSTED`, which is `2` too, as is each other
  failure of cl-store: only a finalized `beacon_root` below the window is `3`. Its quota is its own bucket with
  BlocksByRange's values, so a held root's first block goes out whole at its token, never
  later than 5.1 s in (`RpcLimits::validate`). Without the store socket every request is an
  empty success at the peer's token: we hold nothing we can reach.
- **BeaconBlocksByRoot v2** (`rpc::blocks_root`; `phase0/p2p-interface.md` L1577–1626,
  `gloas` L1376–1394): with the store socket, `ByRootResponder`
  (`ByRangeResponder::root_responder`) over the same `IpcBlocks`. More than 128 roots is past
  the request's SSZ bound: `1: InvalidRequest`. Each root is looked up once: one cl-chain
  `BlocksByRoot` call for all of them (every block it stores above its finalized slot, on any
  branch, orphans included), then one cl-store `GetBlocksByRoot` call for the rest (the
  finalized chain), under a permit of the BlocksByHead store-stream pool (24, 4 for the peers of one
  IP, for both protocols together, so stalled BlocksByHead walks of an IP can cost its by-root
  answers their cl-store half). The answer takes its place first, then that
  permit, then its lookup slot, so one that waits for a
  permit holds no slot. With no permit free after 1 s the cl-store half fails: the answer is
  cl-chain's blocks, or `2` if there are none. cl-store reads after cl-chain, from the env that
  cl-chain writes, so a root that it names as unfinalized and that cl-chain did not serve was
  imported between the two reads: it gets no chunk, and cl-store is not asked again. The blocks go out in request order,
  a duplicate once, each with its own epoch's digest; a root neither serves gets no chunk. Each
  block is hashed and must have the root of its envelope. A
  half that fails or breaks the contract (another root, a root twice, not asked for or out of
  order, two read stamps in one cl-store answer) adds nothing and is counted
  (`rpc_block_lookup_failures_total{half, kind}`); with nothing found the answer is `2`,
  never `3`. The answer holds the blocks it found, as stored, until the last one is read,
  and never more than the peer's send budget of them (`max_queued_bytes_per_peer`, a block
  over it alone): it is the request-order prefix of the blocks found that fits, and neither
  half's stream is read past it. The answer has a lookup slot while it reads, and to its end one of
  the 16 places of the answers that read cl-chain, because it holds its blocks. It books one token per root named in its own bucket. Without the store socket every
  request is an empty success.
- **ExecutionPayloadEnvelopesByRange v1** (`rpc::envelopes_range`; `gloas/p2p-interface.md`
  L1396): on with the store socket. `serve_envelopes = false` in `[p2p]` turns it off.
  `serve_envelopes = true` without the store is refused. When it is off, cl-p2p does not listen
  for the protocol and makes no envelope call. cl-store serves the range below its finalized slot, and cl-chain serves the rest
  for the chain of its head. A block has a chunk only if its payload is on that chain. An answer ends
  before a block whose payload is on the chain and whose envelope is not stored. If that is the first
  one, the answer is `3`, because an empty success would say that the block has no payload. A `count`
  above `MAX_REQUEST_PAYLOADS` (128) is `1: InvalidRequest`. A finalized start below
  `max(GLOAS_FORK_EPOCH, current_epoch - compute_min_epochs_for_block_requests())` is `3`, and an
  unfinalized start is always served. At most 8 answers are open at once, 2 for the peers of one IP.
  One past either waits 1 s for a place and is then `2`. An overload is never `3`, because a peer can
  ban a node for it, and neither is a failure to read the finalized slot. At most 2 calls run at once,
  one for each IP. An answer whose peer does not read ends after 2 s and the time that the chunks sent
  need at the pace of a column answer \[est\]. Its first chunk can wait as long as one of 10 MiB needs
  at that pace. An answer holds at most 20 MiB: one part of 10 MiB and one queued chunk. Its bucket has the values of
  BlocksByRange.
- **ExecutionPayloadEnvelopesByRoot v1** (`rpc::envelopes_root`; `gloas/p2p-interface.md`
  L1446): `serve_envelopes` turns it on and off with by-range. cl-p2p asks cl-chain first, for the
  unfinalized envelopes on any branch, and then cl-store for the roots that cl-chain did not have.
  Each root has one chunk at most, in the order of the request. A root has no chunk when the block is
  unknown, or when no source has its envelope. Such a root does not end the answer, so the answer to
  unknown roots is an empty success. A block whose envelope came and is valid has a chunk, also when
  the chain went on without that payload. A finalized envelope from before the window of by-range has
  no chunk, and an unfinalized one is always served. When a source fails, the answer has what the
  other one found before the first-byte deadline. With no envelope found by then it is `2`, never
  `3`. More than
  `MAX_REQUEST_PAYLOADS` (128) roots is `1: InvalidRequest`. The limit of 8 answers, the calls and the
  time for a slow peer are shared with by-range. An answer holds at most 30 MiB: one part of each
  source and one queued chunk. A request books one token for each root in a bucket of its own, with
  the values of BlocksByRange.
- **Rejects**: a request that breaks the wire format gets `1: InvalidRequest` (a Goodbye's
  too), and so does a
  `BeaconBlocksByRange` request with `step` 0 or a `count` above `MAX_REQUEST_BLOCKS_DENEB` (128;
  semantically invalid, `phase0` L1286, L1514, `deneb` L876; the connection stays). `3:
  ResourceUnavailable` goes out only where the protocol specifies it: `BeaconBlocksByRange`
  (a finalized start below the serve window or the block floor of cl-store, or a range that cl-store
  or cl-chain does not have), `BeaconBlocksByHead` (a finalized `beacon_root` below the serve window),
  `ExecutionPayloadEnvelopesByRange` (a missing envelope, or a start below the window), and the
  two column protocols. `BeaconBlocksByRoot` and `ExecutionPayloadEnvelopesByRoot` never get it
  from us. An overload of cl-p2p or cl-store, and a cl-store that cannot read, is
  `2: ServerError` for every block and envelope protocol. A Status we cannot answer (no Status of
  ours yet) gets `2: ServerError`. Error chunks carry no context bytes.
- **Deadlines** (in the codec, `tokio::time::timeout`, both directions): 5 s to the first
  byte, 5 s per chunk, 10 s in total. Those are this client's own policy \[est\], taken from
  the historical phase0 values; v1.7.0-beta.4 does not define them. Phase0 (<= v1.4) allowed
  10 s per subsequent response chunk; 10 s here is the total-response ceiling.
  `request_response`'s own 10 s request timeout is only the backstop. A silent inbound stream
  is dropped at 5 s and holds one of the 2 stream slots until then.
- **Rate limits** (`rpc::limits::RateLimiter`, `ControlConfig::limits`): a token bucket per
  peer and protocol, counted in response chunks \[est\]: Status 5 at once then one per 2 s,
  MetaData and Ping 2 then one per 2 s, BeaconBlocksByRange 128 then one per 20 ms,
  BeaconBlocksByHead and BeaconBlocksByRoot the same, each in its own bucket, each column
  protocol 512 sidecars then one per
  5 ms. A peer
  over its quota gets no error chunk and its stream stays open: the stream's writer
  (`rpc::codec::InboundCodec`) charges each chunk when it is next to go and withholds it until
  its own token is free, then sends it whole (`phase0` L1269–1274). With at most 2 requests
  open, no chunk waits the requester's 5 s first-byte or per-chunk deadline. A chunk that was
  withheld but never sent (the peer left) is refunded; a sent one stays charged, so
  reconnecting does not refill the bucket. A block request books the blocks it asks for when
  it arrives (`rpc::responder::Responder::cost`) and gets none of those tokens back.
- **Outbound requests** (`rpc::limits::OutboundSemaphore`): at most 2 in flight per protocol
  across the probe (`MAX_CONCURRENT_REQUESTS`, `phase0` L309, L1228); the rest wait in a
  bounded queue per protocol (256), and a full queue IGNOREs the request (an IGNOREd Goodbye
  closes the connection at once). Pings are the exception: one per peer, sent at once, and
  `rpc_outbound_inflight{protocol="ping"}` counts them across peers.
- **Length prefix** (`p2p_wire`): checked against the type's SSZ bounds, both ends, and
  `MAX_PAYLOAD_SIZE` before a byte of the payload is read or allocated
  (`p2p_wire::rpc::protocols::ProtocolLimits`).

### What our Status advertises

The Status comes from cl-chain (`ethswarm.chain.v1.ReqRespService/GetStatus`,
`cl_chain::reqresp::ViewStatus`; `rpc::inbound::status_from_chain` maps the response):
`fork_digest` is `compute_fork_digest` at the wall-clock epoch (BPO epochs included), and the finalized
checkpoint and the head are those of cl-chain's own chain. `earliest_available_slot` covers no slot for
which the node lacks a block or one of its custody columns
(`cl_chain::reqresp::ColumnServer::earliest_available_slot`; `fulu/p2p-interface.md` L552–561,
`fulu/validator.md` L173–175). Before cl-chain has a chain there is no Status, so none is sent and none
is judged.

Metrics, on the same registry as the peer metrics (`rpc::metrics::RpcMetrics`):

- `rpc_timeouts_total{kind="ttfb"|"per_chunk"|"total"}`: exchanges that failed on a deadline.
- `rpc_invalid_data_total{direction}`: requests (inbound) or responses (outbound) that broke
  the wire format. Timeouts are never counted here.
- `p2p_goodbye_sent_total{reason, status_valid}` and `p2p_goodbye_received_total{reason,
  status_valid}`: `reason` is the code (0–255, else `other`), `status_valid` is `true`,
  `false` or `unknown` (no Status judged yet).
- `p2p_status_valid_peers`: connected peers whose last Status passed.
- `rpc_outbound_inflight{protocol}`: our requests in flight, at most 2 per protocol; Ping
  excepted, up to one per connected peer.
- `rpc_rate_limited_total{protocol}`: response chunks withheld for a peer over its quota.
- `queue_dropped_total{queue}`: items a bounded queue IGNOREd (`rpc_outbound_<protocol>`), and
  column requests refused because the column queue was full or no place freed in time
  (`rpc_column_queue`).
- `rpc_column_answers`, `rpc_column_answer_bytes`: column answers held now and their SSZ
  bytes; `rpc_column_unrequested_total`: sidecars a source handed over that the request did not
  name, dropped.
- `rpc_inbound_unsupported_total{protocol}`: peers' proposals of a protocol we leave
  unregistered, refused at negotiation; counted only with `rpc::unsupported::layer` in the
  tracing subscriber (see
  [Deviations](#the-execution-payload-envelope-protocols-not-listened-for-without-a-store)).

Every received Goodbye logs one `goodbye_received` line (`peer`, `reason`, `status_valid`,
`direction`, `unix_ms`) and emits one `ControlEvent::GoodbyeReceived`; every sent one logs
`goodbye_sent`.

### Goodbye ledger (exit 10 (a))

`peers::manager::GoodbyeLedger` counts Goodbye reason 3 ("Fault/error", `phase0` L1457–1483)
from Status-valid peers per wall-clock UTC hour. The owner's event loop feeds it each
`ControlEvent` (`observe`: a judged Status, a received Goodbye) and identify event
(`observe_identify`: the agent version), tells it when a peer disconnects and at what time
(`disconnected`), and ticks it every minute or so (`tick`), so every hour gets its line on
time (a skipped hour is still closed, with the peers connected throughout).

- **Rate**: distinct Status-valid peers that sent reason 3 in the hour ÷ distinct Status-valid
  peers seen in it (a peer whose Status passed in the hour, or one still connected and valid
  from an earlier hour). A Goodbye 3 from a peer whose Status failed or was never judged is
  logged, not counted, and a peer that sends two counts once.
- **Threshold**: N = max(2 %, 2 × the hourly p95 of the Sepolia baseline run)
  (`Threshold::from_baseline_p95`), 2 % until that baseline exists \[est, provisional\]. N is
  `goodbye3_threshold_pct` in `peers::manager::GoodbyeLedgerConfig` (a `[goodbye_ledger]` TOML
  table; unknown keys are refused, and N must be 2 to 100). `baseline_p95_pct` gives the hourly
  p95 of the closed hours a run kept.
- **Verdict**: when an hour ends, one `goodbye3_hourly` line: `hour_start_unix`,
  `status_valid_peers`, `goodbye3_senders`, `rate_pct`, `threshold_pct`, `capped`,
  `clock_stepped`, `unobserved` and `verdict`: `pass` (rate ≤ N), `fail` (logged at WARN),
  `no_peers`, or `inconclusive`: the hour's peer set reached its cap, so the rate is over a sample (and the
  hour after one that turned a Status-valid peer away is inconclusive too, until an hour turns
  none away); the wall clock moved more than 60 s away from the monotonic clock within the
  hour (`peers::manager::MAX_CLOCK_SKEW`, re-anchored at each hour close), which closes the open
  hour and opens the new one as stepped; or the ledger went more than 5 min without a call
  (`peers::manager::MAX_CALL_GAP` \[est\]: the probe paused or blocked), which leaves the open
  hour, the hours skipped and the one it resumes in `unobserved`. Only `pass` and `fail` hours
  enter `baseline_p95_pct`.
- **Context**: next to each Goodbye 3, one `goodbye3_received` line (`peer`, `agent`,
  `status_valid`, `direction`, `unix_ms`, `counted`, and the peer's `rate_limited` and
  `prunes_received` totals) and one `goodbye3_context` line per kind and protocol (`kind` is
  `rate_limited` or `prune_received`, with `protocol`, `count`, `first_unix_ms`,
  `last_unix_ms`). These are context only; nothing infers a cause from them. They come from
  `peers::context::layer`, a `tracing` layer the owner adds to its subscriber: it reads the
  rate limiter's `over quota: ... withheld` debug events and the pinned gossipsub's PRUNE event,
  for itself only, and keeps at most one entry per protocol plus one for
  PRUNE for each of at most 256 peers (`peers::context::GoodbyeContext`).
- **Memory**: one hour is open at a time. Its two peer sets hold at most 2,048 peers
  (`max_peers_per_hour` \[est\], up to 16,384): with 160 connections that is every connection
  replaced about 13 times in an hour, and about 400 KiB at about 80 bytes a peer ID. A closed
  hour keeps only its counts, for the last 168 hours (`hours_kept`, up to 720).

## Gossip

`gossip::IgnoreAll::new(&gossip_cfg, &mut registry)` builds the gossipsub of the service and of `devnet-probe` (`src/gossip`):
StrictNoSign (`ValidationMode::Anonymous`, `MessageAuthenticity::Anonymous`), manual
validation, the Altair message-id, `max_message_size()` as the RPC cap and the phase0 mesh and
cache parameters. It subscribes exactly `gossip_cfg.topics` (by default only
`/eth2/<fork_digest>/beacon_block/ssz_snappy`), so more topics are configuration, not code.
Topics, the bounded snappy transform and the message-id are `p2p-wire::gossip`: the compressed
data is held to `max_compressed_len(MAX_PAYLOAD_SIZE)`, and the snappy header's declared length
to the topic's SSZ cap before anything is decompressed. The cap is that of the fork the topic's
digest names (`TopicCaps::from_config`, BPO digests included): on a Fulu digest the column
sidecar of the largest Fulu blob limit at or before the digest (45,380 bytes at 21 blobs on
Mainnet; a BPO entry that lowers the limit keeps the larger cap, for late sidecars), on a Gloas
digest `compute_max_data_column_sidecar_size()` (44,072 bytes on Sepolia and Hoodi). A digest
off the schedule, or a Gloas topic under a Fulu digest, has no cap, and its message is refused
unread.

What this crate bounds in gossipsub:

- **Subscriptions**: per peer, only subscriptions to whitelisted topics, at most 418 plus 4;
  an RPC with more than 418 subscriptions (every topic of two fork digests: a supernode's
  first RPC lists 128 column subnets alone) has its subscriptions ignored. The whitelist is
  the topics we subscribe and, from the start, all 128 `data_column_sidecar_{subnet_id}`
  subnets of each configured fork digest, so a custody subnet subscribed after peers announced
  it still meshes with them without a reconnect. The same for the 64 attestation subnets of a
  fork digest with one, so the subnets of a rotation find their mesh. It stays within 418 topics: two digests'
  configured topics plus their 2 × 128 column and 2 × 64 attestation subnets are a subset of the two digests' topics.
- **Control-message size**: 46,898 bytes of subscriptions and control per RPC, derived from
  the two-fork topic set (418 entries for the longest topic string, 63 bytes) plus gossipsub's
  default 16 KiB for control.
- **Metric labels**: our topics only (`max_never_subscribed_topics` 0), 418 in one run.
  gossipsub never forgets a topic, so past 418 the topics of a new fork digest have no metrics: a
  supernode with 137 topics a digest gets there at its fourth digest. A backbone that rotates adds
  at most the 64 attestation subnets to a digest. With every subnet (200 topics) two digests have
  theirs, and the third only 18.
- **Topics decoded**: the transform decodes and caches only subscribed topics; a message on
  any other topic (another kind, or ours under another fork digest) is refused before its data
  is decompressed.
- **Late messages**: a message on one of the last 418 topics that we left is no error and is not
  decompressed, if it is no longer than `max_compressed_len` of the topic's cap. gossipsub drops
  it, but keeps the wire bytes of each message-id in its message cache for 6 heartbeats. All late
  messages have one message-id, so they hold at most 12,233,418 bytes together, whatever the number
  of topics and peers.
- **Payloads**: compressed data at most `max_compressed_len(MAX_PAYLOAD_SIZE)`, decompressed
  data at most the topic's SSZ cap at its fork digest, RPCs at most `max_message_size()`.
- **IHAVE**: ignored (`max_ihave_messages_heartbeat` 0), so a node gets only what its mesh pushes. #1955
  decides on lazy pull for the service.

- **Score state**: gossipsub keeps the score of a peer that left for one epoch (384 s on Mainnet,
  `retain_score`) if it is 0 or less. The application scores are of at most 1,024 peers. The
  parameters of every scored topic that the process has subscribed stay, with counters of each for
  the peers that used it, because gossipsub cannot remove them: at most 200 topics for each fork
  digest that the process has followed.

gossipsub's other internal per-peer state is bounded only by upstream's own limits.

### The verdicts of cl-chain

cl-p2p gives every message to cl-chain (`service::validate::lanes`). No key turns this off: cl-chain
gets its blocks, payload envelopes and columns only from these messages and from its own requests.
The `gossip-topics.toml` of this crate names each topic that cl-chain validates. The subnets are not
in it, because cl-chain names them.

- cl-p2p forwards a message after ACCEPT only. REJECT lowers the score of the peer that sent it. No
  verdict by the deadline, no stream, no room and an unknown verdict are IGNORE. A late ACCEPT
  changes nothing.
- An unspecified verdict breaks the contract. cl-p2p records it, the batch is IGNORE, and the
  stream is opened again.
- There are four lanes: blocks, payload envelopes, columns, and all others. Each lane has its own
  `Validate` stream, because cl-chain answers the batches of one stream in order. Thus votes or an
  envelope that wait do not hold up a block.
- The lanes hold at most 12, 12, 11.8 and 3 MiB of messages \[est\], and one peer has a quarter of a
  lane. The column room is two slots of the 128 column subnets at the blob limit of the fork, and
  never more than the cap that keeps gossip in the memory table. With the copies of gossipsub, this
  is 419 of the 1,152 MiB of `MemoryMax` (the table is at `rpc::by_root::MAX_COLUMN_BYTES`).
- `p2p_gossip_handoff_total{lane,result}` counts the messages, and
  `p2p_gossip_verdicts_total{lane,verdict}` counts the verdicts. `p2p_gossip_stream_open{lane}` is 1
  while the stream is open. The log has the reason of a REJECT at most one time each minute for each
  lane.

### Peer score

`peers::scoring` sets gossipsub v1.1's peer score. The thresholds come from
`[p2p.score_thresholds]` and are checked when the config loads; the global parameters follow the
slot and the epoch of the network. gossipsub prunes a peer with any score below 0 from every mesh,
whatever the thresholds are, so no part of the score goes below 0 for an honest peer.

Every topic that the node subscribes has parameters (`TopicParams::gloas`): `beacon_block`,
`execution_payload`, `payload_attestation_message`, `beacon_aggregate_and_proof`, `voluntary_exit`,
`proposer_slashing`, `attester_slashing`, `beacon_attestation_{subnet_id}` and
`data_column_sidecar_{subnet_id}`. `execution_payload_bid` has them too, for a topic list that names it.
`every_subscribed_topic_has_params` fails for a subscribed topic without any. Each topic gives a peer:

- **Up to 5 points** for an epoch in the mesh.
- **Up to 20 points** for first deliveries, at twice its share of the expected rate. gossipsub
  counts only the messages that we ACCEPT.
- **Nothing for a missing message.** The mesh delivery penalties have weight 0. Only a message that we
  ACCEPT counts as a delivery, so while cl-chain syncs or is away they would take every honest peer
  below 0. They need thresholds from measured rates (#1550).
- **−1,250 × n²** for n invalid messages, also those that cl-chain REJECTs, which is more than all
  topics of every live digest can give. They are forgotten in an epoch.

One subnet gives a 64th (attestations) or a 128th (columns) of the 5 and the 20 points, so all
subnets of a kind together give as much as one other topic. An invalid message costs the same on a
subnet.

The rates are the consensus-specs constants \[est\], because no capture of a network is in the
repository. In a slot:

| Topic | Messages |
|---|---|
| `beacon_block`, `execution_payload` | 1 |
| `execution_payload_bid` | 10 \[est\]: the specification has no bound |
| `payload_attestation_message` | `PTC_SIZE` |
| `voluntary_exit`, `proposer_slashing`, `attester_slashing` | as many as a block takes \[est\]: 16, 16 and 1 |
| `beacon_aggregate_and_proof` | `MAX_COMMITTEES_PER_SLOT` × 16 |
| `beacon_attestation_{subnet_id}` | active validators / `SLOTS_PER_EPOCH` / 64, for 1,000,000 validators \[est\]: 488 on Mainnet |
| `data_column_sidecar_{subnet_id}` | `NUMBER_OF_COLUMNS` / 128 = 1 for a block with blobs |

The parameters follow the subscriptions. A topic gets them when it is subscribed
(`IgnoreAll::subscribe`), under each fork digest. When we leave it, as one subnet
(`IgnoreAll::unsubscribe`) or with its digest (`IgnoreAll::retire_digest`), it gets parameters
that weigh nothing, because gossipsub cannot remove any. gossipsub also keeps each peer's counters
of the topic, and they count again when the topic comes back. So what an honest peer does around our
leaving reaches no counter: the transform makes no error of its late messages, and our LEAVE adds no
mesh delivery deficit. The invalid messages from before do count again until they decay.

What else moves a score:

- **Many peers on one IP address**: past what the caps admit, 8 inbound and our dials. Those are 2
  on a public network (below) and 32 elsewhere; static peers come on top. Each peer of the address
  then loses 100 × surplus². This is a backstop for the caps, not a lower limit.
- **GRAFTs within a PRUNE backoff**: past 836 counts, which decay to 1 % in an epoch.
- **The application score**: `PeerPenalties`. `ReportPeer` with delta `-1` records one penalty:
  the peer leaves every mesh, the connection stays, and a later dial is allowed. The score is
  kept until it decays. The minimum `int32` sends Goodbye 3 once, bans the peer ([Bans](#bans))
  and leaves the score as it was. `DisconnectPeer` with reason `INVALID_KZG`
  sends that same Goodbye, bans the peer, and rests it out of the column candidate set for one
  epoch. It does not change the score. At most 2 such disconnects a second. A peer that is not
  connected is not recorded. The last peer a column request can still ask is left connected.
  The cooldown table holds at most 1024 peers. cl-chain calls it for a column with an invalid KZG
  proof, and for one that does not match its block. `ConfirmDataColumns` says which columns of an
  answer are valid: only those count as sent for the choice of the next peer. A response chunk withheld over a quota is
  not a penalty, because a syncing peer meets that in normal use.

`score_per_mesh{hash}` on `/metrics` is the histogram of the mesh peers' scores at each heartbeat,
one per topic, with the thresholds as bounds and no peer label. `p2p_score_threshold{threshold}`
gives each active threshold, and the start logs them in one `peer score thresholds` line.

### Graylisted peers

The service reads the score of each connected peer at each heartbeat interval of gossipsub, 700 ms
(`peers::manager::GraylistWatch`). A peer below the graylist threshold gets Goodbye 3 and is banned
([Bans](#bans)). One that already had another Goodbye from us is banned too. The connection closes
when the peer answers. If it did not answer by the next heartbeat, cl-p2p closes the connection. So
the close starts at most two heartbeats, 1.4 s, after the crossing. The limit of 2 disconnects a
second does not apply. As with `DisconnectPeer`, the last peer a column request can still ask is
left connected, until there is another one.

A static peer stays connected while it is graylisted, and cl-p2p logs one warning. gossipsub ignores
its RPCs until the score has decayed, and that happens only while the peer is connected.

A peer between the publish and the graylist threshold stays connected, and gossipsub sends it none
of our own messages.

### Bans

A peer that a fatal `ReportPeer` or a `DisconnectPeer` cut off, or whose score is graylisted, is
banned for 1 h \[est\] (`peers::bans`), by its peer ID: cl-p2p does not dial it, and closes a
connection from it after the Noise handshake. Its address is only recorded, because peers can share
one. Static peers are never banned: the two calls only cut them off. A disconnect that sent no
Goodbye bans nobody.

The list has at most 1,024 peers. One more takes the place of the ban that ends first in the IPv4
/24 or IPv6 /48 with the most bans, so one subnet can push out only its own bans. An attacker with
bans in 1,024 other subnets can push out the ban of a peer that is alone in its subnet.

Each change replaces `bans.json` in `state_dir` (`persist`) before the call is answered, so the ban
survives a `kill -9`. The start reads the file first, and exits 70 if it cannot read or write it. A
file that is not a ban list is logged at ERROR and is as no bans; the first one stays as
`bans.json.bad`. A later write that fails is logged at ERROR and tried again each 5 s. cl-discv5
gets the list (`SetBannedNodes`) at the start, at each change and each 12 s.

### Inbound per subnet

One IPv4 /24 or IPv6 /48 holds at most 16 inbound connections \[est\]
(`PeerCapsConfig::max_established_incoming_per_subnet`). The per-IP cap stays 8. Inbound peers
fill the 128 inbound slots only: 32 outbound slots stay reserved for our dials
(`ConnectionCaps::max_established` less `max_established_incoming`). A column request prefers a
peer whose /24 or /48 has not yet served that block, when such a peer is available.

### Dials

On a public network (`mode = "public"`) the candidates of one IPv4 /24 or IPv6 /48 hold at most 2
dial slots and 8 of the 1,024 candidate places \[est\], so that records of one host cannot take our
dials or send them to another host's port. A slot is held while the dial or its connection lasts,
and for 60 s from the dial even when it failed. Each address of a record counts. A record that comes
again keeps its place in the list. Static peers are neither limited nor counted.

With `mode = "devnet"` or `"local"` there is no such limit, because all peers can share one address.

With `asn_table` and `asn_table_sha256` in `[p2p]`, the peers of one autonomous system (AS) hold at
most 25 % of the 160 connections (40) and 25 % of `target_peers` (8 of 32) \[est\]
(`peers::ip_asn`). These are shares of the slots, not of the peers connected now. An inbound
connection is checked when it is established, and a dial before it starts. A dial counts until it
fails. The dialer remembers at most 256 candidates of one AS. The table is a prefix-to-AS file in the
RouteViews pfx2as format (`<prefix> <length> <origin>`, IPv4 and IPv6 in one file), and the longest
prefix counts. cl-p2p reads it at the start, and refuses it (exit 2) if it is not a regular file or
its sha256 is not the configured one. It looks nothing up over the network. A file of more
than 64 MiB, 1,830,000 IPv4 prefixes or 550,000 IPv6 prefixes is refused. The table takes at most
49 MiB, and 84 MiB while it is read, before the swarm starts (`rpc::by_root::MAX_COLUMN_BYTES`). Keep
the file where only root can write: a user who can replace it can stop the start.
An address without an AS counts in its own /24 or /48. Static peers are neither limited nor counted.
The repository has no such file yet. The two keys need `mode = "public"`. Without them this cap is
off, and on a public network the start logs one warning.

## Deviations

### Invalid snappy has no message-id

`altair/p2p-interface.md` (consensus-specs v1.7.0-beta.4, §Topics and messages, L168–183): "The
`message-id` MUST be the following 20 byte value computed from the message". If `message.data` has
no valid snappy decompression, that is the first 20 bytes of `SHA256(MESSAGE_DOMAIN_INVALID_SNAPPY +
uint_to_bytes(Uint64(len(message.topic))) + message.topic + message.data)`. `phase0/p2p-interface.md`
(L564–573) has the same rule without the topic.

cl-p2p never computes the id of such a message. The pinned rust-libp2p (`6c5a10b`,
`protocols/gossipsub/src/behaviour.rs`, `handle_received_message`, L1940–1957) runs the data
transform first and calls the message-id function only on its result. When the transform fails, it
rejects the message as `ValidationError::TransformFailed` and returns. What follows from that:

- **The peer is penalised.** The message counts as invalid on its topic (P4), so the first one takes
  the peer below 0 and out of every mesh at the next heartbeat.
- **Each copy is penalised.** Without an id the message is not in the seen cache, so a second copy,
  from the same peer or from another one, counts again.
- **Nothing else sees it.** The message is neither delivered to the application nor cached, forwarded
  or announced. It counts in `invalid_messages_per_topic`.

No peer sees the difference on the wire, because we send no id of such a message: an honest client
does not forward it, and we do not ask for messages (IHAVE is ignored). An id of the
`MESSAGE_DOMAIN_INVALID_SNAPPY` domain in an IHAVE or IDONTWANT is an unknown id to us.
`p2p_wire::gossip::message_id::compute_message_id` has the full rule; the node does not
call it for gossip. `peers::scoring::tests::invalid_snappy_penalised` and
`invalid_snappy_gets_no_message_id` show both halves with two peers, so a new rust-libp2p revision
that changes this fails them. The research note of the plan (its recommendation 3)
asks for this entry; it is not in this repository, so the source above is the citation. No issue
closes this: it needs a change in rust-libp2p.

### BeaconBlocksByRange not listened for without a store

The spec makes each node serve the blocks of the serve window. A node without `store_socket` (the
devnet tools) has no blocks to serve, so it does not listen for `BeaconBlocksByRange` v2
(#1858). It answered `3` to each request before, and a peer can ban a node for that.

### The execution payload envelope protocols not listened for without a store

[6.19b] closed the deviation of [3.14] that these protocols are not served (#1553, #1609). A
cl-p2p with `store_socket` serves both. A node without `store_socket` (the
devnet tools) has no envelopes to serve, so it does not listen for either id. `serve_envelopes =
false` does the same on a node that has a store. The protocols are MUST-support,
so this entry stays for a node that does not listen:

- `/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy`:
  `gloas/p2p-interface.md` (consensus-specs v1.7.0-beta.4, §ExecutionPayloadEnvelopesByRange
  v1, L1396): its rules are those of BeaconBlocksByRange v2 with envelopes for blocks, so
  "Clients MUST keep a record of signed blocks seen on the epoch range … and clients MUST
  support serving requests of blocks on this range" (`phase0` L1527–1530), and "Clients MUST
  respond with execution payload envelopes from their view of the current fork choice"
  (L1422–1423).
- `/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy`:
  `gloas/p2p-interface.md` (§ExecutionPayloadEnvelopesByRoot v1, L1446): "Clients MUST support
  requesting payload envelopes on the epoch range" (L1483), "MUST also keep a record of all
  payload envelopes more recent than their latest finalized checkpoint and MUST support serving
  requests of these payload envelopes" (L1489–1491), and "MUST respond with at least one
  payload envelope, if they have it" (L1493).

While they are not listened for, a peer's request fails
multistream-select negotiation (`phase0` L187–196): the answer to the proposal is `na`, no handler
sees a stream, and the connection stays up. Our own requests still dial
`execution_payload_envelopes_by_root/1` and
`execution_payload_envelopes_by_range/1`. No error chunk is sent for a peer's request: `3: ResourceUnavailable`
is only valid where a protocol specifies it, not as a generic "unsupported" answer.

Each refused proposal of one of the two ids counts in
`rpc_inbound_unsupported_total{protocol}` (`execution_payload_envelopes_by_range`,
`execution_payload_envelopes_by_root`), so it shows how often peers ask. The pinned
rust-libp2p reports a failed inbound negotiation to no behaviour or handler, and names the
refused protocol only in `multistream_select`'s `Listener: rejecting protocol` debug event, so
the count is taken from that event: `rpc::unsupported::layer(metrics)` is a `tracing` layer the
owner adds to its subscriber (without it the counter stays at 0). It enables that one debug
event for itself only, and its label set is the two names above, whatever a peer proposes.

`rpc::tests::unsupported_ids_stay_unregistered` lists the two ids. A change that listens for them
on every swarm, including one without a store, takes them off that list, `rpc::unsupported` and
this section together. BeaconBlocksByHead v1 was listed here too until [6.42] (#230) served it (see
BeaconBlocksByHead v1 above).

## m2a-session

The session runs as its own OS user, has no listener and no discovery, and dials only the peer
pinned in `/etc/ethswarm/m2a-session.toml`. Noise must prove the pinned peer ID, or the dial
fails with `wrong peer ID` and no connection stays open.

The session runs in production on Linux only. On macOS, `initgroups` adds system groups (12,
61, 100, 701 and others) to every user, which the supplementary-group rule below refuses, so the
production binary refuses to run on any other platform. It checks the platform right after the
process IDs, before it reads the config, so the error names the platform.

The pre-flight checks the OS identity before anything else:

1. It refuses an effective UID of root. It also refuses a real or saved UID that differs from
   the effective UID (as after `setpriv --euid` from root), because the process could switch
   back. It refuses a GID of 0 and a real or saved GID that differs from the effective GID (as
   after `setpriv --reuid` without `--regid`). Linux reads all three IDs with `getresuid` and
   `getresgid`. macOS cannot read the saved IDs, so there only the real and effective IDs are
   compared. These checks run before the config is read and before any name-service lookup.
2. It refuses a config on a path that the session user could change. The path is walked from
   `/` without following a symlink. Each directory on it and the file must be owned by root.
   No directory may be writable by the session's effective UID, nor by group or others unless
   sticky, and the file must not be writable by that UID, group or others. Install it owned by
   root, mode 0644, in a root-owned directory. Only the mode bits are read, not ACLs.
3. It refuses a `run_as` other than the session account `m2a-session`.
4. It finds the UID and primary GID of `run_as` with `getpwnam_r`, through the system's name
   service, and refuses a `run_as` that the system does not know. It refuses every effective
   UID other than that UID, an effective GID other than that GID, and supplementary groups
   other than that GID.

So a run under a shared login account, which can hold SSH keys or the reference node's `.env`,
does not start, even with that account's own 0600 key and its own config. The `m2a-summary`
line names the user and its UID (`os_user`, `euid`), and `own_os_user` passes only for
`m2a-session`.

### Build

Build and install the deployed binary (root-owned, not writable by the session user):

```bash
cargo build --release --locked -p cl-p2p --bin m2a-session
sudo install -o root -g root -m 0755 target/release/m2a-session /usr/local/bin/m2a-session
```

`m2a-session` always runs the strict pre-flight above. The same code is also built as the test
binary `m2a-session-test`, only with the cargo feature `test-run-as`, which only cl-p2p's own
dev-dependency turns on (so `cargo test` and `cargo build --all-targets` build it). The test
binary takes a `run_as` other than `m2a-session` with that user's groups, accepts a config the
test user owns, and runs on any platform. Its first log line says `TEST BUILD`, its summary has
`"test_build": true`, and that summary fails its `production_build` check, so a gate that reads
the summary fails a test-binary run. Never deploy it.

`build.rs` also records the build commit (git's `HEAD`), the commit hash of the compiler
(`rustc -vV`) and if the build was clean. The build is clean only if four conditions are true:

- The build paths have no uncommitted change, no untracked or ignored file and no
  assume-unchanged or skip-worktree flag. The build paths are `Cargo.toml`, `Cargo.lock`,
  `rust-toolchain.toml`, `.cargo`, `proto` and the crates that the binaries compile
  (`BUILD_PATHS` in `build_support.rs`, held to cargo's resolve by a test).
- No rustflags variable, rustc wrapper or linker is set (`RUSTFLAGS`,
  `CARGO_ENCODED_RUSTFLAGS`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` or `RUSTC_LINKER`).
  Cargo gives the build script these values from each cargo config, also one outside the
  repository, and from `CARGO_TARGET_<triple>_LINKER`.
- No C or proto build variable is set (`CC`, `CXX`, `CFLAGS`, `CXXFLAGS`, `AR`, `ARFLAGS`, also
  with a target suffix or as `TARGET_<name>` and `HOST_<name>`, `CRATE_CC_NO_DEFAULTS` and
  `PROTOC`). They change the C code of ring and blst, and the proto build.
- The compiler is the official pinned one. Its release (`$RUSTC -vV`) is the `channel` of
  `rust-toolchain.toml`, its commit hash is the one of `PINNED_RUSTC` in `build_support.rs`, and
  `RUSTC` (and `CARGO_BUILD_RUSTC`, if set) is, by its canonical path, the `rustc` of the rustup
  toolchain `<channel>-*` under `$RUSTUP_HOME` (default `~/.rustup`). `RUSTC`,
  `RUSTUP_TOOLCHAIN`, a rustup override, `cargo +<toolchain>` or a wrapper can replace the pin.
  The root file pins 1.100.1 and rustup applies it in this checkout. `PINNED_RUSTC` stays
  the eth-swarm compiler `1.99.0`. The two differ, so a build of this checkout is unclean.

The Status probe refuses to dial with a build that was not clean. The summary writes the values
as `build_commit`, `build_rustc_commit` and `build_dirty`. Its `clean_build` check fails a
binary whose build was not clean, or that had no git checkout. Build the deployed binary from
a clean checkout: `build_commit` is then the commit that you post.

### Node key

The reference node trusts one peer ID, so the session needs a stable key, not an ephemeral one.
The key file holds the raw 32-byte secp256k1 secret, mode 0600, owned by the session user:

```sh
sudo -u m2a-session sh -c 'umask 077 && head -c 32 /dev/urandom > /var/lib/m2a-session/node.key'
sudo -u m2a-session m2a-session --print-peer-id    # prints 16Uiu2HAm…, no network contact
```

`--print-peer-id` reads `node_key` from the config, runs the same pre-flight as a session and
prints the peer ID on stdout.

### Config

```toml
# /etc/ethswarm/m2a-session.toml
network = "sepolia"
# The reference node, its peer ID from its /eth/v1/node/identity.
peer = "/ip4/192.0.2.10/tcp/9000/p2p/16Uiu2HAm…"
# The reference node's beacon API: plain HTTP on loopback only (localhost, 127.0.0.0/8, [::1]).
# For a remote node, tunnel it on loopback only:
# ssh -f -N -o ExitOnForwardFailure=yes -L 127.0.0.1:5052:127.0.0.1:5052 ref-host
reference_api_url = "http://127.0.0.1:5052"
node_key = "/var/lib/m2a-session/node.key"
# The reference node lists our peer ID as trusted; refused without node_key.
trusted_by_reference = true
# The OS user the session runs as: the default shown, the only value a release build takes.
run_as = "m2a-session"

[deadlines]           # optional; milliseconds, the defaults shown
ttfb_ms = 5000        # at most 5000 (client policy ceiling)
total_ms = 10000      # at most 10000 (client policy ceiling for the whole response)
per_chunk_ms = 5000   # at most 5000 (client policy ceiling)
```

Exactly one peer: `peer = "<multiaddr>"` or a `[peer]` table with one `multiaddr` key. A list,
a second peer or an unknown key is refused. `reference_api_url` (needed only by the Status
probe, not by `--dial-only`) must be `http://` to a loopback host, because the probe's verdicts
rest on its answers and plaintext over any other path could be forged on the way. `localhost`
is taken as 127.0.0.1, then ::1, and never looked up. The full rules are in
`src/m2a_session/config.rs`.

### Reference node (ops)

List our peer ID as trusted, so the reference node does not descore us for refusing its inbound
MetaData and Ping requests. For Lighthouse:

```sh
lighthouse bn --network sepolia --trusted-peers 16Uiu2HAm…   # the --print-peer-id output
```

Its p2p TCP port must be reachable from the test host:

```sh
nc -z 192.0.2.10 9000
```

### Status probe (default mode)

```sh
sudo -u m2a-session m2a-session                       # --gate-file <path> to point at the gate
```

Pre-flight first, before any dial:

- the build must be clean (see [Build](#build)): the binary refuses to dial with a build tree
  that was not clean, with a rustflags variable, a rustc wrapper, a linker or a C build
  variable set, with a compiler other than the official pinned one, or with no build commit.
  A session from such a build would fail its `clean_build` check only at the end.
- the fuzz gate file (`fuzz/run-m2a-gate.sh`; default `fuzz/artifacts/m2a-gate.json` of the
  checkout the binary was built in) must pass `fuzz/check-m2a-gate.sh`'s rules for the decoders
  this binary was built from. `build.rs` embeds `check-m2a-gate.sh --print-expected` of the
  build tree, `heads` included: the file's `head` must be the build's commit or an ancestor of
  it with the same decoder key (the script checks the same with git), so the file names a
  commit that was fuzzed. The key holds, whole, each workspace crate that the fuzz harness
  depends on, transitively (this crate too, its binaries included), from `cargo metadata`
  (`crates/tools/ci-checks/tests/fuzz_keys.rs` checks this). So a change to any of them, or a
  gate file written before they were keyed, makes the gate stale, and it must run again. A dirty
  keyed path, or a tree without the fuzz harness, embeds no expectations, and every gate file is
  refused. So does a build outside its git checkout
  (`cargo package`, a tarball, or `GIT_DIR`/`GIT_WORK_TREE` pointing elsewhere: the build
  script ignores them).
  git runs with no system or global config, so a checkout owned by another user (which needs
  `safe.directory`) also embeds no expectations.

Then: dial; check the reference API's `/eth/v1/beacon/genesis` against the pinned Sepolia
genesis; read the `eth2` digest of the node's ENR (`/eth/v1/node/identity`); sample the API
(finalized checkpoint, its block, the head); send our Status v2 at
`compute_fork_digest(genesis_validators_root, current_epoch)`; sample again (once more, with
a fresh Status, if finality moved in between); judge the peer's Status. On the same
connection: sample the node's MetaData (`/eth/v1/node/identity`), request the peer's MetaData
v3, sample again (once more if `seq_number` moved in between), and judge it field by field.
Then hold the connection 10 s and send a second Status on it (built afresh, so a hold across a
digest boundary sends the new digest).

One JSON line per step on stdout. Logs go to stderr as svc-runtime's JSON lines, through its
bounded writer: a stderr nobody reads drops lines instead of stalling the session. The
`m2a-status` line records both Status values, the digest
inputs (epoch, fork, fork version, blob parameters, genesis validators root), the ENR digest,
both API samples, the peer's `earliest_available_slot` and a verdict per field (`genesis`,
`fork_digest`, `enr_fork_digest`, `finalized_root`, `finalized_epoch`, `head_root`,
`head_slot`, `earliest_available_slot`, `connection`). The `m2a-metadata` line records the
peer's MetaData, both API samples (in the beacon API's encoding: decimal strings, `0x` hex
bitvectors), the re-run count and a verdict per field (`seq_number`, `attnets`, `syncnets`,
`custody_group_count`). Exit 0 only if every verdict of both steps passed.

### Dial check

```sh
sudo -u m2a-session m2a-session --dial-only
```

TCP, Noise XX with the pinned peer ID checked, yamux, then a disconnect. No req/resp traffic.
Exit 0 on success, 1 if the dial fails or times out (`--connect-timeout-secs`, default 30), 2 on
bad arguments, a refused config or a failed pre-flight.
