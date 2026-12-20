#!/usr/bin/env bash
# Coverage of the m2a gate's bound checks: runs `cargo fuzz coverage` per target over its corpus
# and prints the execution counts of the lines that refuse oversize input:
#   - the 10 MiB prefix check (check_declared in p2p-wire: the MAX_PAYLOAD_SIZE cap and the
#     PayloadTooLarge refusal), every target;
#   - the max_compressed_len cut-off (the payload scanner's CompressedTooLarge, at a frame body;
#     at a frame header and in the decompressor it is reported, not required), every target;
#   - the frame caps: FrameTooLarge (a frame body over MAX_FRAME_BODY_LEN, a frame claiming more
#     than 64 KiB) and TooManyEmptyFrames, every target;
#   - in cl-p2p's read_response_chunks: the chunk-count check (the limit test and the
#     TooManyChunks refusal), the ResponseTooLarge byte budget and DataAfterError,
#     blocks_by_range_resp.
# A required line with a count of 0 fails the report. Lines are found by their source text (the
# refusal itself, or the line after a unique condition), so an edit that moves one fails loudly
# instead of reporting another line.
#
# The corpus is the committed seeds (fuzz/corpus and the slow seeds of fuzz/corpus-slow, which
# the gate does not fuzz from: the ResponseTooLarge budget needs seconds per input), plus what
# the last fuzz/run-m2a-gate.sh found (fuzz/target/m2a-gate/<target>/corpus) if that is there.
#
# With --gate prefilter, the same for the nine prefilter targets and the checks of a gossip message
# (p2p-wire's decompress_bounded and Prefilter), each in every target: the size check of the
# compressed data, the snappy length check and its refusal, and the decode. The refusal of the size
# check is reported, not required: it needs over 12 MiB of data, past every -max_len.
#
# With --gate requests, the entry of each req/resp handler, which responder must execute, and of each
# parameter parser of cl-api, which api_params must execute.
#
# With --gate store, each decoder of a row of the store env and of a durable file, which store_values
# must execute.
#
# With --gate contracts, the checks of an envelope, which open_envelope must execute, the checks of a
# stream, which proto_chain_request must execute, and the handlers of each request target. With --gate
# services, the handlers of each request target.
#
# Usage: fuzz/coverage-m2a.sh [--gate m2a|prefilter|requests|store|contracts|services] [--out FILE]
#   (default fuzz/artifacts/<gate>-coverage.txt)
# Exit: 0 every required line ran, 1 one did not, 2 setup error (including an environment or
# cargo config m2a_require_clean_env refuses).
# Env: FUZZ_TOOLCHAIN, CARGO, RUSTC (see fuzz/m2a-common.sh). Works on bash 3.2.
set -euo pipefail
# shellcheck source=m2a-common.sh
. "$(dirname "$0")/m2a-common.sh"

gate=m2a
out=""
usage="Usage: fuzz/coverage-m2a.sh [--gate m2a|prefilter|requests|store|contracts|services] [--out FILE]"
while (($#)); do
  case $1 in
    --gate) (($# >= 2)) && [[ $2 == m2a || $2 == prefilter || $2 == requests || $2 == store || $2 == contracts || $2 == services ]] || { echo "$usage"; exit 2; }; gate=$2; shift 2 ;;
    --out) (($# >= 2)) || { echo "$usage"; exit 2; }; out=$2; shift 2 ;;
    *) echo "$usage"; exit 2 ;;
  esac
done
gate_select "$gate"
[[ -n $out ]] || out="$fuzz_dir/artifacts/$gate-coverage.txt"
[[ $out == /* ]] || out="$PWD/$out"
# A coverage build under foreign flags would report other code than the gate runs.
m2a_require_clean_env

wire=crates/bn/p2p-wire/src/rpc/codec.rs
rpc=crates/bn/cl-p2p/src/rpc/codec.rs
# label | file | exact source text | line offset from it | targets that must execute it
# ("all", one target, or "-" for reported only)
CHECKS=(
  "10 MiB prefix: MAX_PAYLOAD_SIZE cap|$wire|let max = max.min(MAX_PAYLOAD_SIZE);|0|all"
  "10 MiB prefix: PayloadTooLarge|$wire|_ => Err(CodecError::PayloadTooLarge { len, max }),|0|all"
  "max_compressed_len cut-off: frame body|$wire|if end > p.limit {|1|all"
  "max_compressed_len cut-off: frame header|$wire|if p.pos + FRAME_HEADER_LEN > p.limit {|1|-"
  "max_compressed_len cut-off: decompress|$wire|CodecError::CompressedTooLarge { len: n, max: limit }|0|-"
  "FrameTooLarge: frame body|$wire|return Err(CodecError::FrameTooLarge { len: body_len });|0|all"
  "FrameTooLarge: decompressed frame|$wire|return Err(CodecError::FrameTooLarge { len });|0|all"
  "TooManyEmptyFrames|$wire|return Err(CodecError::TooManyEmptyFrames {|0|all"
  "chunk count: limit reached|$rpc|if chunks.len() as u64 == max_chunks {|0|blocks_by_range_resp"
  "chunk count: TooManyChunks|$rpc|return Err(ReadError::TooManyChunks { max: max_chunks });|0|blocks_by_range_resp"
  "ResponseTooLarge: byte budget|$rpc|_ => Err(ReadError::ResponseTooLarge { budget: self.total }),|0|blocks_by_range_resp"
  "DataAfterError|$rpc|return Err(ReadError::DataAfterError);|0|blocks_by_range_resp"
)

if [[ $gate == prefilter ]]; then
  transform=crates/bn/p2p-wire/src/gossip/transform.rs
  CHECKS=(
    "size check: compressed data|$transform|if data.len() > max {|0|all"
    "size check: FrameTooLarge|$transform|return Err(TransformError::FrameTooLarge { len: data.len(), max });|0|-"
    "snappy length check: declared length|$transform|if declared > cap {|0|all"
    "snappy length check: DeclaredTooLarge|$transform|return Err(TransformError::DeclaredTooLarge { declared, cap });|0|all"
    "bounded decode|crates/bn/p2p-wire/src/gossip/prefilter.rs|Ok(match decode_for::<E>(|0|all"
  )
fi

if [[ $gate == requests ]]; then
  p2p=crates/bn/cl-p2p/src
  api=crates/bn/cl-api/src
  CHECKS=(
    "Status handler|$p2p/rpc/inbound.rs|let chunks = match self.cfg.status.status() {|0|responder"
    "MetaData handler|$p2p/rpc/inbound.rs|let chunks = success_chunk(Response::MetaData(self.local_metadata()));|0|responder"
    "Ping handler|$p2p/rpc/inbound.rs|let ours = Ping(self.local_metadata().seq_number);|0|responder"
    "Goodbye handler|$p2p/rpc/inbound.rs|let chunks = success_chunk(Response::Goodbye(Goodbye(*reason)));|0|responder"
    "BlocksByRange handler|$p2p/rpc/blocks.rs|let Request::BlocksByRange(range) = request else {|0|responder"
    "BlocksByHead handler|$p2p/rpc/blocks_head.rs|let Request::BlocksByHead(head) = request else {|0|responder"
    "BlocksByRoot handler|$p2p/rpc/blocks_root.rs|let Request::BlocksByRoot(roots) = request else {|0|responder"
    "EnvelopesByRange handler|$p2p/rpc/envelopes_range.rs|let Request::EnvelopesByRange(range) = request else {|0|responder"
    "EnvelopesByRoot handler|$p2p/rpc/envelopes_root.rs|let Request::EnvelopesByRoot(roots) = request else {|0|responder"
    "DataColumnsByRange lookup|$p2p/testkit/serve.rs|fn by_range(&self, request: &DataColumnsByRangeV1Request) -> ColumnLookup {|1|responder"
    "DataColumnsByRoot lookup|$p2p/testkit/serve.rs|fn by_root(&self, request: &DataColumnsByRootV1Request) -> ColumnLookup {|1|responder"
    "DataColumns answer check|$p2p/rpc/columns.rs|let mut outgoing: Vec<Outgoing<E>> = Vec::with_capacity(sidecars.len());|0|responder"
    "malformed request|$p2p/rpc/inbound.rs|let chunks = error_chunk(ResultCode::InvalidRequest, &error.to_string());|0|responder"
    "block and state IDs|$api/routes/beacon/id.rs|fn parse_id(raw: &str, kind: &str) -> Result<BlockId, ApiError> {|1|api_params"
    "headers query|$api/routes/beacon/mod.rs|let mut parent = None;|0|api_params"
    "validator IDs|$api/routes/beacon/states.rs|fn parse_validator_id(raw: &str) -> Result<ValidatorKey, ApiError> {|1|api_params"
    "syncing_status|$api/routes/node.rs|let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes());|0|api_params"
    "event topics|$api/sse.rs|let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes());|0|api_params"
  )
fi

if [[ $gate == store ]]; then
  schema=crates/bn/store-schema/src
  reads=crates/bn/cl-store/src
  cols=crates/bn/cl-chain-columns/src
  persist=crates/bn/cl-chain/src/persist
  choice=crates/bn/fork-choice/src
  CHECKS=(
    "schema_version: reader|$schema/version.rs|Some(found) if UPGRADED_FROM.contains(&found) => Err(Error::NeedsUpgrade { found }),|0|store_values"
    "schema_version: writer|$schema/version.rs|Some(found) if UPGRADED_FROM.contains(&found) => Ok(true),|0|store_values"
    "stamp: decode|$schema/stamp.rs|let bytes: &[u8; STAMP_LEN] =|1|store_values"
    "stamp: block not stored|$schema/stamp.rs|return Err(Error::StampBlockMissing { slot, root });|0|store_values"
    "budget counters|$schema/budget.rs|let (bytes, items) = row.split_at(8);|0|store_values"
    "confirmed_root|$persist/confirmed_root.rs|let root: [u8; 32] = row.try_into()|0|store_values"
    "envelopes_settled|$persist/envelopes.rs|let from = settled(txn)?.unwrap_or(0).max(floor);|0|store_values"
    "blocks, block_index|$schema/blocks.rs|Some((own, parent)) if own == slot => Ok(Some(Stored { slot, parent, ssz })),|0|store_values"
    "blocks: bid hashes|$schema/blocks.rs|let message = offset(0)?;|0|store_values"
    "envelopes|$schema/envelopes.rs|if slot_and_root(&ssz) != Some((slot, *root)) {|0|store_values"
    "finalized_slots|$schema/finalized.rs|let (slot, root) = row.map_err(Error::from)?;|0|store_values"
    "states: key|$reads/reader.rs|keys::decode_epoch_state_key(&key).ok_or(ReadError::Internal)?;|0|store_values"
    "states: declared length|$reads/state.rs|if len > MAX_STATE_SSZ.min(compressed.len().saturating_mul(MAX_SNAPPY_RATIO)) {|1|store_values"
    "states: cl-store decode|$reads/state.rs|let mut state = BeaconState::<E>::from_ssz_bytes_by_slot(&raw, schedule)|0|store_values"
    "states: cl-chain decode|$persist/state_snapshot.rs|let mut state = BeaconState::<E>::from_ssz_bytes(ssz)|0|store_values"
    "fc_snapshot: body|$choice/persist.rs|let slot_duration_ms = NonZeroU64::new(cur.u64()?).ok_or(PersistError::SlotDuration)?;|0|store_values"
    "fc_snapshot: last section|$choice/persist.rs|skip_checkpoint_keys(&mut cur)?;|0|store_values"
    "deposit_verdicts|$persist/deposit_verdicts.rs|if value == VALID {|0|store_values"
    "columns|$cols/reader.rs|let (slot, block_root, index) = decode_column_key(&key).ok_or_else(corrupt)?;|0|store_values"
    "column_roots, column meta rows|$cols/reader.rs|match txn.get::<[u8; 8]>(&handle, key) {|0|store_values"
    "column_links|$cols/reader.rs|match BlockLink::decode(&bytes) {|0|store_values"
    "columns: finalized range|$reads/ranges.rs|served.extend(got.into_iter().map(|0|store_values"
    "custody_columns|$cols/reader.rs|let (chunks, rest) = bytes.as_chunks::<8>();|0|store_values"
    "import.log|$persist/import_log.rs|let bytes: &[u8; RECORD_LEN] = bytes.try_into().ok()?;|0|store_values"
    "anchor|$persist/base.rs|let bytes: &[u8; 40] = bytes.try_into().ok()?;|0|store_values"
  )
fi

if [[ $gate == contracts ]]; then
  ipc=crates/bn/ipc/src
  bn=crates/bn
  CHECKS=(
    "envelope: type 0|$ipc/envelope.rs|Ok(PayloadType::Unspecified) => return Err(EnvelopeError::UnspecifiedType),|0|open_envelope"
    "envelope: unknown type|$ipc/envelope.rs|Err(_) => return Err(EnvelopeError::UnknownType(envelope.payload_type)),|0|open_envelope"
    "envelope: digest mismatch|$ipc/envelope.rs|let n = got.len().min(got_prefix.len());|0|open_envelope"
    "envelope: decode|$ipc/envelope.rs|codec::decode::<E>(kind, checked.fork, checked.ssz).map_err(EnvelopeError::Decode)|0|open_envelope"
    "FrameGuard: no hello|$ipc/frame.rs|Err(ContractError::violation(\"first frame is not hello\"))|0|proto_chain_request"
    "SeqChecker: gap or repeat|$ipc/frame.rs|let what = if seq > expected {|0|proto_chain_request"
    "stream: envelope dropped|$ipc/link.rs|dropped.push((i, reason));|0|proto_chain_request"
    "fence: another generation|$ipc/fence.rs|\"request {request_id}: generation {got:#018x}, the stream's is {:#018x}\",|0|proto_chain_request"
    "chain: Validate|$bn/cl-chain/src/gossip/server.rs|validate_place(&self.places)?,|0|proto_chain_request"
    "chain: ImportBatch|$bn/cl-chain/src/import/service.rs|served = importer.serve(request.into_inner(), &tx) => served,|0|proto_chain_request"
    "chain: Subscribe|$bn/cl-chain/src/events.rs|let kinds = Kinds::of(&self.link, &request.kinds)?;|0|proto_chain_request"
    "chain: an object at the core|$bn/cl-chain/src/gossip/dispatch.rs|Ok(Err(_)) => Err(ignore(\"the chain core stopped\")),|0|proto_chain_request"
    "chain: BlocksByRange|$bn/cl-chain/src/reqresp/blocks.rs|for root in chain.iter().rev() {|0|proto_chain_request"
    "chain: PayloadEnvelopesByRange|$bn/cl-chain/src/reqresp/envelopes.rs|full.push((slot, root));|0|proto_chain_request"
    "chain: BootstrapStream|$bn/cl-chain/src/import/bootstrap.rs|ssz.append(&mut chunk.ssz);|0|proto_chain_request"
    "store: GetBlock|$bn/cl-store/src/server.rs|Some(Id::Named(name)) if name == \"head\" => BlockRef::Head,|0|proto_store_request"
    "store: GetState|$bn/cl-store/src/state.rs|StateRef::Justified => justified(snap, stamp, ask),|0|proto_store_request"
    "store: GetBlocksByRange|$bn/cl-store/src/ranges.rs|rows.push(FinalizedRow { slot, root });|0|proto_store_request"
    "store: GetEnvelopesByRange|$bn/cl-store/src/envelopes.rs|if !answer.take(at, full, &row.ssz) {|0|proto_store_request"
    "store: GetDataColumnsByRange|$bn/cl-store/src/ranges.rs|served.extend(got.into_iter().map(|0|proto_store_request"
    "api: GetHealth|$bn/cl-api/src/health.rs|let db_readable = self.db_readable().await;|0|proto_api_request"
  )
fi

if [[ $gate == services ]]; then
  bn=crates/bn
  CHECKS=(
    "engine: GetPayload|$bn/cl-engine/src/server.rs|let id = hex_id(&req.payload_id);|0|proto_engine_request"
    "engine: ForkchoiceUpdatedGated|$bn/cl-engine/src/server.rs|let relayed = relay_gate(answer, prompt, &mut inbound, &frames, &server.link);|0|proto_engine_request"
    "p2p: GetNodeIdentity|$bn/cl-p2p/src/service/network.rs|let call = NodeCall::Identity(reply);|0|proto_p2p_request"
    "p2p: DisconnectPeer|$bn/cl-p2p/src/service/network.rs|return Ok(Response::new(pb::DisconnectPeerResponse {}));|0|proto_p2p_request"
    "p2p: RequestBlocksByRange|$bn/cl-p2p/src/service/network.rs|let _ = call.asked.send(control.ask_range(&call.ask));|0|proto_p2p_request"
    "discv5: SetBannedNodes|$bn/cl-discv5/src/server.rs|self.source.set_banned(&nodes);|0|proto_discv5_request"
    "discv5: UpdateEnr|$bn/cl-discv5/src/server.rs|let (attnets, cgc) = update_of(request.get_ref())?;|0|proto_discv5_request"
    "sync: GetSyncProgress|$bn/cl-sync/src/server.rs|let report = self.progress.borrow().clone();|0|proto_sync_request"
    "sync: StartBackfill|$bn/cl-sync/src/server.rs|self.start_backfill.notify_one();|0|proto_sync_request"
    "verify: VerifyBls|$bn/cl-verify/src/server.rs|bls::verify_request_gated(|0|proto_verify_request"
    "verify: RecoverCells|$bn/cl-verify/src/server.rs|kzg::recover_rows_gated(|0|proto_verify_request"
    "verify: BuilderKeyFeed|$bn/cl-verify/src/server.rs|builder_feed::apply(&cache, &body)|0|proto_verify_request"
  )
fi

# Resolve every check to one line number first.
lines=()
for check in "${CHECKS[@]}"; do
  IFS='|' read -r label file text offset _ <<<"$check"
  n=$(grep -cF -- "$text" "$repo/$file" || true)
  if [[ $n != 1 ]]; then
    echo "ERROR: $file: want exactly one line with '$text', found $n (update CHECKS)"
    exit 2
  fi
  lines+=($(($(grep -nF -- "$text" "$repo/$file" | cut -d: -f1) + offset)))
done

m2a_cargo metadata --locked --format-version 1 >/dev/null \
  || { echo "ERROR: fuzz/Cargo.lock does not match fuzz/Cargo.toml"; exit 2; }
host=$(m2a_rustc -vV | sed -n 's/^host: //p')
llvm_cov="$(m2a_rustc --print sysroot)/lib/rustlib/$host/bin/llvm-cov"
[[ -x $llvm_cov ]] || { echo "ERROR: $llvm_cov missing (rustup component add llvm-tools)"; exit 2; }

report=$(mktemp)
trap 'rm -f "$report"' EXIT
{
  echo "$gate fuzz coverage, HEAD $(m2a_git rev-parse HEAD)$([[ -z $(m2a_dirty_paths) ]] || echo ' (dirty)')"
  echo "decoder key: $(m2a_key_json 2>&1 || true)"
  echo "toolchain: $(m2a_rustc -V)"
} > "$report"
mkdir -p "$fuzz_dir/coverage"
fail=0
for target in "${GATE_TARGETS[@]}"; do
  dirs=("$fuzz_dir/corpus/$target")
  slow="$fuzz_dir/corpus-slow/$target"
  if [[ -d $slow ]]; then dirs+=("$slow"); fi
  found="$fuzz_dir/target/$GATE_WORK/$target/corpus"
  if [[ -d $found ]] && [[ -n $(ls -A "$found") ]]; then dirs+=("$found"); fi
  if ! m2a_cargo fuzz coverage "${M2A_BUILD_FLAGS[@]}" "$target" "${dirs[@]}" \
    > "$fuzz_dir/coverage/$target.log" 2>&1; then
    echo "ERROR: cargo fuzz coverage $target failed; see fuzz/coverage/$target.log"
    exit 2
  fi
  bin="$fuzz_dir/target/$host/coverage/$host/release/$target"
  profdata="$fuzz_dir/coverage/$target/coverage.profdata"
  files=0
  for d in "${dirs[@]}"; do files=$((files + $(find "$d" -type f | wc -l))); done
  echo "" >> "$report"
  echo "== $target ($files inputs: ${dirs[*]#"$repo/"})" >> "$report"
  i=0
  for check in "${CHECKS[@]}"; do
    IFS='|' read -r label file _ _ need <<<"$check"
    line=${lines[$i]}
    i=$((i + 1))
    count=$("$llvm_cov" show "$bin" -instr-profile="$profdata" "$repo/$file" 2>/dev/null \
      | awk -F'|' -v n="$line" '$1 + 0 == n && $1 ~ /^ *[0-9]+ *$/ && !done { gsub(/ /, "", $2); print $2; done = 1 }')
    required=0
    [[ $need == all || $need == "$target" ]] && required=1
    status=""
    if ((required)); then
      if [[ -z $count || $count == 0 ]]; then status="NOT EXECUTED"; fail=1; else status="ok"; fi
    else
      status="not required"
    fi
    printf '  %-44s %s:%-5s %10s  %s\n' "$label" "$file" "$line" "${count:--}" "$status" >> "$report"
  done
done
mkdir -p "$(dirname "$out")"
cp "$report" "$out"
cat "$out"
echo ""
echo "wrote $out"
exit $fail
