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
# Usage: fuzz/coverage-m2a.sh [--gate m2a|prefilter|requests] [--out FILE]
#   (default fuzz/artifacts/<gate>-coverage.txt)
# Exit: 0 every required line ran, 1 one did not, 2 setup error (including an environment or
# cargo config m2a_require_clean_env refuses).
# Env: FUZZ_TOOLCHAIN, CARGO, RUSTC (see fuzz/m2a-common.sh). Works on bash 3.2.
set -euo pipefail
# shellcheck source=m2a-common.sh
. "$(dirname "$0")/m2a-common.sh"

gate=m2a
out=""
usage="Usage: fuzz/coverage-m2a.sh [--gate m2a|prefilter|requests] [--out FILE]"
while (($#)); do
  case $1 in
    --gate) (($# >= 2)) && [[ $2 == m2a || $2 == prefilter || $2 == requests ]] || { echo "$usage"; exit 2; }; gate=$2; shift 2 ;;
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
