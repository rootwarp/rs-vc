//! The chain core: the single writer of the chain state.
//!
//! [`ChainCore`] holds the fork choice store and the head (see [Fork choice](#fork-choice)), the
//! pre-states ([`Snapshots`]), the states of its walks over empty slots ([`Advanced`]) and the
//! EL's verdicts ([`ExecutionStatuses`]). [`ChainCore::spawn`] moves
//! it onto one dedicated OS thread, the only mutator of that state. The thread serves the
//! queues of [`queue`] until each sender is gone, and then returns the core. Each queue is
//! bounded: an item for a full queue is refused at once ([`SubmitError::Full`]), and the caller
//! IGNOREs it. Only a gossip message that is no block waits for a place, until its deadline: a batch
//! of cl-p2p has more messages than the queue has places. The verdict of a newPayload call that ran
//! off the core comes first, then the tick of a slot start (see [Fork choice](#fork-choice)), then the
//! blocks that waited for a verdict (see [Envelope import](#envelope-import)). When more than one
//! queue holds an item, the thread serves block import first, then envelope, then a block or an
//! envelope of gossip, then each other gossip message. Each gossip item carries the time it
//! entered the queue. An item that waited [`GOSSIP_QUEUE_DEADLINE`] (500 ms) is IGNORE, and the
//! core does not validate it. These two have a gossip queue of their own,
//! with a limit for each peer and for all peers, so the commit of a valid block always has a place
//! (`core/shares.rs`). An envelope accepted on gossip that can be tried now takes a turn of its own,
//! and it and the items of those queues take turns: an item waits for one such envelope, and an
//! envelope for one item. The blocks of a backfill ([`crate::import::backfill`]) come after each other
//! queue. A data-availability wake, the end of a newPayload call and a slot start end
//! the wait of the envelopes parked for it. The tick of a store that catches up with the wall clock
//! comes last (see [Fork choice](#fork-choice)). Once each sender
//! is gone, the thread still applies the verdicts of the calls out, ends a paused import, imports the
//! blocks that waited, and tries the accepted envelopes that can be tried now, before it returns. It
//! drops an envelope that waits for something else rather than stay up for it.
//!
//! A block import first takes its deadline: the time of [`ChainCore::with_verify_timeout`]
//! ([`DEFAULT_VERIFY_TIMEOUT`] if not set) from the start of the import, or the next slot start
//! of the wall clock if that comes first. The import is paused while cl-verify has its signature sets,
//! and no other import starts (see [A paused import](#a-paused-import)), so this
//! keeps the core free for the blocks of the next slot. Then the core checks
//! the block before any state processing, because the slot loop of the transition costs one
//! `process_slot` for each slot and the queue senders have no clock and no pre-states. A check
//! marked *kept* keeps its refusal of the block root (see [Seen roots](#seen-roots)):
//!
//! - the EL contradicted itself: IGNORE (see [Envelope import](#envelope-import));
//! - the table records the bid's `parent_block_hash` `Invalid`: IGNORE. As in `on_block`, the
//!   `block_hash` of the bid is no reason: the payload of the block can be INVALID, and the block
//!   then has only its EMPTY node;
//! - no [`PayloadImportGate`] is set: IGNORE. [`ChainCore::from_anchor`] sets none, so a core
//!   that misses [`ChainCore::with_payload_gate`] commits nothing
//!   ([`PermitAll`](crate::import::block::PermitAll) is an explicit opt-in);
//! - no [`ImportStore`] is set ([`ChainCore::with_import_store`]): IGNORE;
//! - the core committed the block, or it is the anchor: nothing changes
//!   ([`Outcome::AlreadyImported`]);
//! - the block slot is more than [`MAX_FUTURE_SLOTS`] ahead of the slot of the wall clock
//!   ([`ChainCore::with_clock`], the system clock if not set), or after the current slot of the
//!   fork choice store at that clock (`on_tick` never goes back), which `on_block` refuses, or
//!   the wall clock is before genesis: IGNORE;
//! - the block slot is at or before the first slot of the finalized epoch of the store, which
//!   `on_block` refuses: IGNORE;
//! - the core refused the block before and kept the refusal: the same answer again;
//! - the parent has no pre-state, in the LRU or else in the fork choice store (see
//!   [Seen roots](#seen-roots)): IGNORE, as [`Outcome::UnknownBlock`] if the core never committed
//!   the parent;
//! - the block slot is at or before the slot of the parent block: INVALID, not kept, but IGNORE
//!   while the parent payload that the block builds on is not verified
//!   ([`Outcome::ParentPayloadUnverified`], see below);
//! - the block slot is at most [`PRE_STATE_EPOCHS`] epochs of slots after the slot of the parent
//!   pre-state, and `proposer_index` is another validator than the proposer of that slot in the
//!   lookahead of that pre-state: INVALID, not kept, but IGNORE as in the check before. The
//!   lookahead ends with the epoch after the one of the pre-state. Past it, the transition checks
//!   the proposer;
//! - the block builds on the FULL payload of its parent (`get_parent_payload_status`: the bid's
//!   `parent_block_hash` is the `block_hash` of the bid of the parent pre-state) and the fork
//!   choice store has not verified that payload (`is_payload_verified`): IGNORE, also if
//!   one of the two checks above fails, as the gossip rules check the parent payload before them.
//!   If a newPayload call is out for that payload and the block has a place to wait for it, the
//!   block goes on to the check of its proposer signature, and waits for the call after it, with no
//!   walk (see [Envelope import](#envelope-import));
//! - the block slot is more than [`PRE_STATE_EPOCHS`] epochs of slots after the slot of the
//!   parent pre-state: the far-parent path below, in place of the checks that follow here;
//! - `proposer_index` is past the registry of the pre-state: INVALID, kept;
//! - the caller of the import dropped the receiver of the answer: IGNORE. The core checks this
//!   here, at the end of [`import_block`] and before the commit, and a drop ends a paused import at
//!   once. After a drop there is no later VerifyBls call, no commit, and no kept refusal, also of an
//!   INVALID verdict;
//! - the proposer signature ([`check_proposer_signature`]), with the key and the domain of the
//!   pre-state: INVALID on an INVALID verdict (kept for that signature only), IGNORE on no
//!   verdict.
//!
//! The far-parent path first walks the empty slots between the parent pre-state and the block
//! on a copy, to the slot before the block ([`advance`](super::advance)). The wall-clock bound
//! does not stop a block at the slot of the wall clock on an old pre-state (the anchor stays
//! for good), so the walk has its own bounds, and a block that its proposer did not sign must
//! not cost a walk. In order:
//!
//! - a start more than [`MAX_ADVANCE_EPOCHS`](super::advance::MAX_ADVANCE_EPOCHS) epochs of
//!   slots before the block: IGNORE, with no VerifyBls call;
//! - `proposer_index` is past the registry of the parent pre-state: IGNORE, with no VerifyBls
//!   call. The walk can add an index, so this is no proof;
//! - the parent pre-state shows `proposer_index` slashed, or exited or withdrawable at the
//!   epoch of the block: IGNORE, with no VerifyBls call. The walk cannot change that, but it is
//!   no proof about the block. A validator that is not active yet goes on: the walk can
//!   activate it;
//! - the network schedule has no fork at the epoch of the block, or `get_domain` on the parent
//!   pre-state does not give the proposer domain of that fork for that epoch: IGNORE, with no
//!   VerifyBls call;
//! - the caller stopped waiting, before and at the end of the VerifyBls call of the proposer
//!   set: IGNORE, with no kept refusal;
//! - the proposer signature ([`check_proposer_signature_in`]), with the key of the parent
//!   pre-state and the proposer domain of the fork that the network schedule gives for the
//!   epoch of the block ([`schedule_proposer_domain`]): INVALID on an INVALID verdict (kept for
//!   that signature only), IGNORE on no verdict;
//! - the slot checks again, after that VerifyBls call, at the wall clock then: IGNORE;
//! - the walk does not fit in the admission budget of that slot of the wall clock
//!   ([`AdvanceBudget`]), which has the epochs of cl-sync apart from those of the gossip peers, and
//!   one walk in each slot for each peer and for each proposer. A walk that fits is charged in full
//!   before it starts. Else it is IGNORE, with no walk and no charge;
//! - the walk: the deadline, a caller that stopped waiting, no deposit verdict, or an error in
//!   the walk is IGNORE;
//! - the caller stopped waiting: IGNORE;
//! - `proposer_index` is not the proposer of the block slot in the lookahead of the advanced
//!   state: INVALID [`StfError::WrongProposer`], kept; a lookahead without that entry is
//!   IGNORE;
//! - `get_domain` on the advanced state does not give the proposer domain of the signature
//!   check for the epoch of the block: IGNORE, with no second VerifyBls call and no kept
//!   refusal;
//! - the key of `proposer_index` on the advanced state is not the one of the signature check:
//!   the proposer set goes to cl-verify again with it, with the same answers as above. Else the
//!   verdict holds, and there is no second VerifyBls call for it.
//!
//! Then it runs [`import_block`] on the pre-state: the pre-state of the parent, or the advanced
//! state. The core sends the signature sets to cl-verify through a [`BlsVerifier`], on the
//! Tokio runtime of the caller, with the deadline of the import: the proposer set in a first
//! VerifyBls call, the block sets in a later one that runs at the same time as the transition. The
//! deposit sets go to the [`DepositVerifier`] between them, before the walk and the transition
//! ([`deposits`]). The import is paused for each of these calls. Each call of one import gets the same
//! deadline, and no verdict by then is IGNORE. The core commits only on a VALID verdict, a post-state
//! root equal to `block.state_root`, a gate that permits the payload, a fork choice store
//! that takes the block, and a disk that keeps the block and its record
//! ([`crate::import`] has the order, and what a crash or an error between two steps leaves. An
//! import that fork choice has and the disk has not halts the core). It makes the parent pre-state the most recently used (a parent
//! pre-state that the store served stays out of the LRU), keeps the post-state as a pre-state,
//! and drops the kept walk states of each block whose pre-state is not in the LRU. There is no
//! prune of pre-states at finality yet; when one comes, it must also drop the kept walk states
//! of the parents that it prunes. On any other outcome the head and the pre-states do not
//! change, their order of use included. An INVALID outcome of the transition is kept.
//!
//! # A paused import
//!
//! The core thread does not wait for cl-verify during the import of a block. The import starts its call on
//! the runtime and is paused, and the core serves other events. `core/pause.rs` keeps what the import did
//! up to then: the verdicts that it has, the charge of its walk, the state at the end of the walk, and the
//! result of the transition. None of that is in the core before the block sets are VALID: no block in
//! fork choice, no pre-state, and nothing on disk.
//!
//! With the answer, the import runs again from its first check, and takes each step that is done from what
//! it kept. So the checks above see the core of that time: an EL contradiction, an INVALID parent payload, the
//! slot at the wall clock, a finality that moved past the block or took its parent, and a commit of the
//! same block. One of them that fails has its answer, and the block is not committed.
//!
//! During a pause:
//!
//! - the gossip queues go on, and so do the slot starts, the verdicts of the newPayload calls, the
//!   data-availability wakes and the accepted envelopes;
//! - the import queue, the envelope queue and the blocks that waited for a newPayload call wait. So a
//!   second copy of the block is [`Outcome::AlreadyImported`] after the first one, and a child finds its
//!   parent. At most one import is paused;
//! - a gossip message that names the block waits for the end of the import, as fork choice does not have the
//!   block yet. At most 1,024 of them wait, each until its own deadline. The blocks, envelopes and large
//!   operations of them have at most half of [`MAX_GOSSIP_DECODED_BYTES`],
//!   or are one message, so the other gossip has room. Past a limit, a message is IGNORE;
//! - the parts of a backfill go on. They are finalized blocks below the anchor;
//! - the update of the fast confirmation waits for the end of the import, as for each block that waits.
//!
//! A pause ends at the deadline of the import with no verdict (IGNORE), and at once when the caller drops
//! the receiver. Then the call to cl-verify ends too, before the next import starts. The stop of the core
//! drops the imports that have no caller. The signature of a direct envelope import, and the one of the
//! envelope of the anchor, are no part of this: the core thread waits for their VerifyBls call.
//!
//! # Fork choice
//!
//! The core owns a fork choice store, built from the anchor (`get_forkchoice_store`), and is
//! its only writer. The store keeps the post-state of each block until finality prunes it, on
//! top of the pre-states. A block that passed each check above goes to the store first:
//! `on_tick` with the wall clock (never back), then `on_block`, whose state transition gives the
//! post-state the core computed (no second transition, no second VerifyBls call). A refusal of
//! the store is IGNORE and not kept: the core commits nothing (a tick stays, as time passed).
//! The votes do not keep the state of their target (`core/votes.rs`), so the core keeps the state of
//! the justified checkpoint that `get_head` reads (`store_target_checkpoint_state`, with the real
//! `process_slots`).
//!
//! At each slot start of the wall clock, and after a commit, an envelope import, a payload that
//! left the store, or a refusal of the store after the tick of an import (the tick can move the
//! checkpoints or the head), the head is `get_head` of the store. The store ticks to the wall clock
//! first, with the checks of the tick of an import. So the head follows the time of that turn, not
//! of the last block import, and a proposer boost of an earlier slot has no weight in it. A new
//! finalized checkpoint prunes the EL's verdicts at the bid `parent_block_hash` of the finalized
//! block, the `finalizedBlockHash` of a forkchoiceUpdated ([`ExecutionStatuses::prune_finalized`];
//! nothing if the store has no such block). With a sink ([`ChainCore::with_forkchoice_sink`]) the
//! core sends the forkchoiceUpdated arguments of the head ([`forkchoice_args`]) when they differ
//! from the last ones it sent. If the store does not have the safe or the finalized block, the
//! core sends nothing: the arguments have no zero hash in its place. If that tick or `get_head`
//! fails, the head stays and no forkchoiceUpdated is sent, also when the safe or the finalized
//! checkpoint moved: the old head with the new safe or finalized hash is no fork choice of the
//! store. The last arguments sent stay as they were. The prune at finality still runs, as it reads
//! only the finalized checkpoint.
//!
//! The tick of a slot start needs no item, so the head loses the proposer boost of the last slot
//! also when no block comes. It is at most one in each slot, so it comes before the queues: a queue
//! that always has an item must not hold it back. A slot start that passes during an item ticks
//! right after it.
//!
//! One turn ticks the store at most [`MAX_TICK_SLOTS_PER_TURN`] slots forward, so a wall clock that
//! is far ahead does not hold the core in one turn. A store that this leaves behind the wall clock
//! ticks on in the next turns, with no wait for a slot start. These ticks come after each verdict,
//! each block to try again and each item of the queues, so they do not hold them back. The import of
//! a block ticks the store too. A block after the slot of the store is IGNORE, and it can come again.
//!
//! The store never goes back. So the core does not follow a long step ahead of the system clock at
//! once, or many short ones, because a step can be a mistake (`core/clock.rs`).
//!
//! **A later INVALID.** A newPayload verdict, or an INVALID with a `latestValidHash` that the
//! EL answers to a forkchoiceUpdated (the core takes each answer of the sink at the start of each
//! turn, [`ForkchoiceSink::take_outcome`]: the unread INVALIDs in order, then the latest), can make
//! payloads `Invalid` that the store has verified, including a non-finalized payload the EL had
//! called VALID (INVALID wins; [`ExecutionStatuses::invalid_won_alerts`]). They leave the store
//! (`invalidate_after_latest_valid_hash` walks the FULL ancestors by bid `block_hash` and drops
//! those after a `latestValidHash` only when that hash is on the chain. The walk stops at the
//! finalized checkpoint, and a justified or finalized payload stays. `invalidate_payloads` drops
//! every block whose bid hash is now `Invalid`), so `get_head`
//! offers no FULL node of their blocks and `get_weight` no vote or boost on them, and the head
//! moves at once, with its forkchoiceUpdated. An INVALID with a null `latestValidHash` that
//! answers the forkchoiceUpdated of the FULL head removes only that block's payload and records
//! no status. If the head moved on since that call, the core ignores it, with a warning. The head
//! moves once for all the answers of a turn, so no forkchoiceUpdated goes out for a head that the
//! next of them refutes. A verdict that makes no payload `Invalid`, such as an INVALID for payloads
//! that are `Invalid` already, does not scan the store.
//! [`ChainCore::payload_verified`] is `true` while the store has the payload and the LRU holds
//! the pre-state of its block; the checks of an import read the store alone
//! (`is_payload_verified`).
//!
//! **Fail closed.** While the EL contradiction is set, no block and no envelope reaches the
//! store (`on_tick`, `on_block`, `on_execution_payload_envelope` and `insert_verified_payload`
//! are not called, and the late verdict of a newPayload call is not recorded), `get_head` does
//! not run and no forkchoiceUpdated is sent: the head and the last arguments sent stay as they
//! were. The answer that sets it (newPayload or forkchoiceUpdated) moves nothing, and halts
//! the sink ([`ForkchoiceSink::halt`]): queued arguments and the retries of a lost call never
//! reach the EL, and a later answer is not read. An INVALID for the finalized payload, or with a
//! `latestValidHash` strictly below it or zero, is such a contradiction; a `latestValidHash`
//! equal to it is not ([`ExecutionStatuses`]). So is a late one that answers a forkchoiceUpdated
//! whose head a prune at finality already dropped, at or below the finalized payload
//! ([`ExecutionStatuses::record_head`]). Such an INVALID, with a non-null `latestValidHash`
//! for a payload at or below finality, latches the contradiction and records nothing also when
//! that hash has been recorded in the table again since the prune: `record_head` checks
//! finality before the table. So is INVALID_BLOCK_HASH as the answer to a
//! forkchoiceUpdated, a newPayload status: a protocol fault, which records nothing. So is a
//! verdict that makes `Invalid` a payload that the justified block builds on, down to the
//! finalized block (`is_justified_on_invalid_payload`): `get_head` starts at the justified
//! block. The core sets the contradiction before such a payload leaves the store. So is an
//! `on_tick` or `on_block` of an import that moves the justified checkpoint onto a block that
//! builds on such a payload, also one that left the store already: that import commits nothing,
//! and after such an `on_tick`, `on_block` does not run. Such a walk goes down to the finalized
//! block before that step, as the step can move the finalized checkpoint too, and after
//! `on_tick` it runs before the prune of the tick (`on_tick_unpruned`, then `prune_after_tick`),
//! which can drop a block below the new finalized block. An `Invalid` payload of the justified
//! block itself is not one: the head can move to its EMPTY node. The tick before `get_head` has the
//! same check: if it sets the contradiction, there is no new head and no forkchoiceUpdated. What
//! that turn did before the tick stays: a block is committed, and a payload is verified in the
//! store, but its envelope is IGNORE.
//!
//! # Fast confirmation
//!
//! With [`ChainCore::with_fast_confirmation`] the core updates the fast confirmation rule one time in
//! each slot, and the confirmed block gives the safe hash of the forkchoiceUpdated. The update is a turn
//! of its own after the tick of the slot start (`core/confirm.rs` has when it runs, and for how long it
//! holds the core). Without it, the justified block is the safe one. That is also so until the first
//! good update, after an error in the first slot of an epoch until the next good update, and after the
//! last or the first slot of an epoch had no update.
//!
//! The rule confirms only a block that is VALID in the sense of the Optimistic sync specification
//! (`phase0/fast-confirmation.md`, `is_one_confirmed`). That specification reads the payload in the body
//! of the block, and a Gloas block has none. Here the status of a block is that of the payload it builds
//! on, `bid.parent_block_hash`, because the safe hash of the block names that payload
//! (`gloas/fast-confirmation.md`, `get_safe_execution_block_hash`). The payload of the block itself does
//! not count, as its builder can withhold it. The safe hash names it only when a child on it is
//! confirmed, and the status of that child is the status of this payload.
//!
//! # Seen roots
//!
//! The core keeps the root of each block it committed, and of the anchor, apart from the
//! pre-states: a committed block sent again is still [`Outcome::AlreadyImported`], also once its
//! pre-state left the LRU. `get_head` reads the fork choice store, not the LRU, so such a block can still be the
//! head. Where the LRU no longer holds the pre-state of a block, the core reads it from the fork
//! choice store ([`Store::block_state`]), which holds the post-state of each block until
//! finality prunes it: such a head can still import its envelope and a child. These roots are
//! not bounded until a prune at finality exists: 32 bytes for each committed block, and the
//! overhead of the set.
//!
//! It also keeps the refusals marked *kept*, at most [`MAX_REFUSED_ROOTS`], the first refused
//! going first. Such a refusal does not change when the block comes again: it depends only on
//! the block and on the pre-state of its parent. A refusal for the proposer signature holds
//! only for that signature, as the block root does not commit to it. The core does not keep no
//! verdict (the block can come again and get a verdict in time), a parent without a pre-state
//! (it can come), a refused payload, a refusal from the EL's verdicts, the slot checks (the
//! same block passes them once its slot comes, and they cost no slot loop and no VerifyBls
//! call), a slot that is not after the finalized slot or the parent, or another proposer, found
//! before the VerifyBls call (it costs nothing to find again, and an unsigned block must not push
//! out a kept refusal), a caller that stopped waiting, a far-parent proposer past the registry of
//! the parent pre-state or one that it shows slashed, exited or withdrawable, a fork of the
//! parent pre-state or of the advanced state that is not the schedule fork, the admission
//! budget, or a refusal of the walk: a later walk can start from a nearer state, or have more
//! time or budget.
//!
//! # Envelope import
//!
//! An envelope verifies the payload of a committed block (`on_execution_payload_envelope` of
//! the store). In order:
//!
//! - the EL contradicted itself: IGNORE;
//! - the fork choice store has verified the payload of `beacon_block_root`
//!   (`is_payload_verified`), an optimistic one (SYNCING or ACCEPTED) included: nothing
//!   changes ([`Outcome::AlreadyImported`]). Its
//!   envelope sent again does not check that payload again: its status changes only through a
//!   later verdict on a descendant or a later fork-choice update;
//! - a newPayload call is out for `beacon_block_root`, or for the envelope's
//!   `payload.block_hash`: IGNORE, with no second VerifyBls call and no second newPayload;
//! - the block is not committed, or it has no pre-state in the LRU or else in the fork choice
//!   store: IGNORE, as [`Outcome::UnknownBlock`] if it is not committed;
//! - no data availability check ([`ChainCore::with_data_availability`]) or no engine
//!   ([`ChainCore::with_engine`]) is set: IGNORE;
//! - the data is not available: IGNORE, with no signature check and no newPayload slot. A
//!   direct import does not park the envelope. The caller can send it again, and a req/resp
//!   batch names it as the failed item. The core keeps an envelope that gossip accepted (see
//!   [Accepted envelopes](#accepted-envelopes));
//! - [`MAX_NEW_PAYLOAD_CALLS`] newPayload calls are out: IGNORE, with no VerifyBls call and no
//!   newPayload. This comes before the signature check, so it is no proof about the envelope,
//!   which its caller can send again once a call is back;
//! - the store does not hold the block: IGNORE;
//! - `verify_execution_payload_envelope` on the post-state of the block, up to the engine. The
//!   signature goes to cl-verify with the deadline of a block import, capped at the next slot
//!   start; a failed check is REJECT, no verdict IGNORE.
//! - cl-engine sends a call only while the EL's 6 s and its 0.5 s margin fit in the call's wait:
//!   until its send-by, 1.5 s after its start with the default wait ([`new_payload_send_by`]). A
//!   send-by at or after the next slot start: IGNORE at once, as TIMEOUT unsent. There is no call,
//!   nothing is recorded, and its caller can send it again. This is best effort: the core checks it
//!   when it admits the call, and the client's wait starts only when the task of the call first
//!   runs. A delay between the two can move the send past the slot start. cl-engine still refuses
//!   a send after the send-by of that wait.
//!
//! Else the newPayload call starts on the runtime of the core, off the core thread, with the
//! whole wait of [`ChainCore::with_engine_timeout`] ([`DEFAULT_ENGINE_TIMEOUT`], 8 s): the next
//! slot start does not cut it off. A call with no verdict by then is dropped and counts as a
//! timeout. The core goes on with its queues, and the envelope has no answer yet. The verdict
//! comes back to the core as an event of its own, served before the queues, on the core thread:
//! the task of the call writes nothing. In that turn the core applies it, fail closed:
//!
//! - the EL contradicted itself: IGNORE, and nothing is recorded (VALID, SYNCING or ACCEPTED,
//!   INVALID and a timeout alike). A newPayload call queued in cl-engine before the sink halted,
//!   or whose task started before and runs only now, still reaches the EL: a wasted call, whose
//!   verdict is refused here;
//! - the core records the verdict in its [`ExecutionStatuses`], the only writer of it. If the EL
//!   has now contradicted itself, the envelope is IGNORE. Else only the table's permit
//!   ([`ExecutionStatuses::permits_payload_import`]) imports it: INVALID is REJECT, of this payload
//!   or of the one it builds on, and no verdict is IGNORE. An INVALID makes the verified payloads it
//!   reaches leave the store (see [A later INVALID](#fork-choice));
//! - the store no longer holds the block (a prune at finality dropped it), or the block is not
//!   on the finalized chain: IGNORE, and the store gets no payload (`insert_verified_payload`).
//!   The verdict stays recorded.
//!
//! Then the payload is verified and the store ticks to the wall clock. The post-tick checks run
//! before the two writes: the envelope goes to the `envelopes` table ([`envelopes`]), and the
//! verdict to its frame. The head and its forkchoiceUpdated follow only after that frame is
//! durable, and only then does the envelope get its answer. A failed write, or no free space for the
//! envelope, drops the payload and recomputes the head without it, so no FULL forkchoiceUpdated was
//! sent. An envelope that the disk budget refuses is not stored, and its payload counts. If that tick sets the
//! EL contradiction (see [Fork choice](#fork-choice)), the envelope is IGNORE. If it finalizes a
//! checkpoint that the block does not descend from, the envelope is IGNORE too, also while the
//! store still holds the block, and the verdict stays recorded. The caller of the envelope can
//! have stopped waiting: the verdict is applied all the same.
//!
//! A block whose bid builds on the FULL payload of a block whose call is out (the bid
//! `parent_block_hash` is the payload of that call) waits for that verdict, as parent payload
//! unknown, once it passed the checks of a block import up to its proposer signature. Each block
//! root waits once. At most [`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`] blocks with the same slot and
//! proposer index wait, so a proposer that equivocates takes no place of another one, and
//! [`MAX_HELD_BLOCKS`] bounds the memory of all that wait. The order is:
//!
//! - the slot of the block and its proposer: a block at or before the finalized slot or the slot of
//!   its parent, or of another validator than the proposer of its slot, is IGNORE at once. It takes
//!   no place and costs no VerifyBls call. The last two are INVALID only once the payload is
//!   verified;
//! - the lookahead of the parent pre-state does not reach the block slot: IGNORE at once, with no
//!   VerifyBls call. Each validator could sign such a block and take its places. The block can
//!   come again once the payload is verified. Each block on the far-parent path is such a block. An
//!   honest one is rare: its parent is more than [`PRE_STATE_EPOCHS`] epochs old, and the envelope
//!   of that parent is late;
//! - the same block waits already, or one of the two bounds leaves it no place: IGNORE at once,
//!   with no VerifyBls call. This reads the unsigned message, so it only refuses;
//! - the proposer signature. Only a block that passes it takes its place: a block that its proposer
//!   did not sign takes none.
//!
//! A block that waits is neither answered nor refused meanwhile. After the verdict it goes through
//! the block import again from the start, in a turn of its own after the other verdicts that landed
//! and before the queues: after VALID, SYNCING or ACCEPTED it can commit, after INVALID or a
//! timeout it is IGNORE, never REJECT. A block on a payload that is not verified and has no call
//! out is IGNORE at once. The core keeps a copy of it only if that payload is the one of the anchor.
//!
//! An imported envelope makes its block's payload verified (VALID, or SYNCING or ACCEPTED: the
//! table keeps which). A refused one changes nothing but the record of a verdict the EL gave,
//! and the verified payloads that this record makes `Invalid` (see
//! [A later INVALID](#fork-choice)). INVALID with a `null` `latestValidHash` says that this
//! payload does not hash to the `block_hash` it claims, so it records nothing: it refuses that
//! envelope only, and the honest envelope of the block can still import.
//!
//! An EL contradiction (a VALID payload called INVALID, or the other way round) stays: the spec
//! asks for manual intervention. From the answer that sets it, that envelope included, each
//! envelope and block import is IGNORE before any state processing or VerifyBls call, and starts
//! no newPayload call. The task of a call that started before can still send it, and each later
//! verdict of a call still out is IGNORE: nothing changes.
//!
//! # The anchor payload
//!
//! Fork choice starts with no verified payload, as `get_forkchoice_store` says. So a block on the
//! FULL payload of the anchor does not import before an envelope of the anchor passed the checks of
//! [Envelope import](#envelope-import), its data and the EL included. A block on the EMPTY node of
//! the anchor imports at once. The genesis block has no envelope, so nothing of this is for it.
//!
//! The envelope comes from the provider of the anchor or from the disk
//! ([`ChainCore::with_anchor_envelope`]), else by root. The core tells the hook of
//! [`ChainCore::with_lost_envelopes`] the anchor, and asks for its columns, when a block needs the
//! payload, and at its start only if the anchor is the head. With a later head the chain went on over
//! the EMPTY node, and the payload can be one that its builder withheld: no peer has it. The envelope
//! that the core has is in the park (`core/park.rs`) as one that gossip accepted, but its signature is
//! not checked yet, and neither finality nor age drops it. If it is refused, the hook is told.
//!
//! A block on that payload is IGNORE, and after a valid proposer signature the core keeps it
//! (`core/anchor.rs`): at most [`MAX_HELD_ANCHOR_BLOCKS`](super::MAX_HELD_ANCHOR_BLOCKS) with
//! [`MAX_HELD_ANCHOR_BYTES`](super::MAX_HELD_ANCHOR_BYTES), each one once, and
//! [`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`] of one slot and proposer. It is imported in a turn of its
//! own right after the payload is verified, with no caller, and again at a later slot if that import
//! has no verdict. A core that stops starts no such import, and one that waits for its turn ends before
//! its VerifyBls call. The caller of the block does not wait for this, as a fetch has no time limit.
//! While the newPayload call of the anchor is out, the caller waits for the verdict, as for each other
//! call.
//!
//! The wait ends without the payload when finality moves past the anchor, or if the EL calls the
//! payload INVALID. An alert is a log line at level `error` and one more in
//! `da_anchor_payload_alerts_total`, once for each cause: the envelope of the provider is refused, the
//! payload is INVALID, or a block or an envelope waits for the data, or a block for the envelope, which
//! did not come for [`MISSING_ALERT_SLOTS`](super::MISSING_ALERT_SLOTS). A later loss is an alert again.
//! The blocks stay, but for an INVALID payload. A bad envelope from a peer is a warning, and no verdict
//! of the EL is neither.
//!
//! # Accepted envelopes
//!
//! After ACCEPT, a later gossip copy of an envelope is IGNORE. So the core keeps the envelope until
//! there is a verdict on it, or a finality that its block does not outlive. It has its place in the
//! park (`core/park.rs`) from ACCEPT on, also while its newPayload call is out. The verdict is VALID,
//! SYNCING or ACCEPTED, or INVALID for the payload hash of its bid, also one that the core already
//! has. After a try without one it waits:
//!
//! - for the data of its block, if that is not available, also when it goes back to not available
//!   while the newPayload call is out;
//! - for the end of the newPayload call that is out for its block or for its payload hash. Two
//!   blocks can name one payload, and each has an envelope of its own;
//! - for the next slot start after each other end: no room on the disk, too late in the slot for a call,
//!   [`MAX_NEW_PAYLOAD_CALLS`] calls out, no answer, an error or an unknown answer of the EL, or a
//!   verdict that did not get to the disk.
//!
//! An envelope is lost after [`MAX_IMPORT_TRIES`](super::MAX_IMPORT_TRIES) tries, past the age of
//! the park, or at a cap of the park, which bounds the memory. One that is refused for good, and not
//! its payload, is lost at once: a check before the engine fails, because gossip does not compare
//! each field with the state; its content does not hash to the payload of the bid
//! (INVALID_BLOCK_HASH, or INVALID with a `null` `latestValidHash`); or the EL does not take its
//! params ([`Reason::is_permanent`]). Another envelope of the block can be valid. The core tells the hook of
//! [`ChainCore::with_lost_envelopes`] once for each block, so that the payload can come by root.
//!
//! The envelopes of the newPayload calls that are out, those of direct imports too, have at most
//! [`MAX_PARKED_BYTES`] of SSZ together. Past it a direct import is IGNORE, and an accepted envelope
//! waits for the end of a call.
//!
//! # Gossip
//!
//! The core holds the [`Seen`] set beside the fork choice store. A gossip message
//! ([`crate::gossip::dispatch`]) takes two turns, and the core waits for no verdict of cl-verify
//! between them:
//!
//! - the check: the validation function of the topic on `Seen` and the store. It changes nothing,
//!   and takes the head that the core keeps: no message costs a `get_head`;
//! - the commit, only for a message whose signatures are VALID: its key goes into `Seen`. If that
//!   is ACCEPT and the message is an attester slashing, `on_attester_slashing` then takes the
//!   weight of the equivocating validators from the store. The head moves with the next head of
//!   the core, at the latest at the next slot start.
//!
//! While the head is more than an epoch behind the clock, a check of an operation that fails on the head
//! state is IGNORE: the state proves nothing about a message of a later one (`core/gossip.rs`). An exit that
//! is too early on that state is IGNORE once the clock is in the first epoch of the exit.
//!
//! The check of a data column gives the commitments of the bid of its block, for the KZG proofs that
//! cl-verify checks. Its commit has no effect on fork choice: the column goes to the column fetch.
//!
//! The check of a message that names the block of a paused import waits for the end of that import (see
//! [A paused import](#a-paused-import)).
//!
//! The check of an aggregate or of a single attestation reads the committees of its target. The
//! core keeps those of the epochs of its head, and a blocking thread of the runtime makes them,
//! never the core thread (`core/committees.rs`). A vote whose committees are not there is IGNORE.
//! The votes of an accepted one reach fork choice once their slot is over, normally at the next
//! slot start (`core/votes.rs`).
//!
//! The vote of an accepted payload attestation message goes to `on_payload_attestation_message` in the
//! turn of its commit, as the spec takes it only in its own slot. It has an effect on the head from the
//! next slot on (`should_extend_payload`), so the tick of that slot start is its new head: no message
//! costs a `get_head`. Both turns read the PTC from the `ptc_window` of a state, with no shuffle.
//!
//! The attestations of an imported block go the same way as an aggregate, in that import, and then its
//! attester slashings.
//!
//! The core thread does nothing else during a `get_head`. One block runs it three times: in
//! `on_block`, after the import and after its payload. It reads the vote index of fork choice, so it
//! reads the blocks and no validator. Medians of `cargo bench -p fork-choice --bench get_head` for
//! 1.66 million validators (Hoodi) and 64 blocks, on a busy Apple M2 Pro (load 25 to 48): 0.3 ms, and
//! 0.5 ms for a new head once a validator has equivocated. Two things in fork choice read each
//! validator: a change of the justified checkpoint (0.24 to 0.34 s), and the first head of an epoch after
//! an equivocation (up to 0.33 s). The time of a whole import at that size is not measured.
//!
//! Both have the deadline of the message. Past it, once the caller dropped the receiver, or once
//! the EL contradicted itself, the answer is IGNORE and `Seen` does not change. The turn that accepts a
//! block starts its import ([`crate::gossip::imports`]), which is an item of the import queue from
//! [`Source::Peer`]. A block with a valid signature on a FULL parent whose payload is not verified is
//! IGNORE, and the envelope and the columns of that parent are asked for by root, as after an import
//! ([`ChainCore::with_lost_envelopes`]). The dispatch asks for the block by root again, so it is imported
//! after that payload. An execution payload envelope is imported too: after a VALID
//! signature the core parks it, or queues its import, and only then commits `Seen`. ACCEPT does not wait for the data or
//! the EL. A park that refuses the envelope (the proposer already holds its share) is IGNORE and `Seen`
//! does not change, so a later copy can be accepted. Its signature is checked first, unless the hook
//! of [`ChainCore::with_lost_envelopes`] already has the block. At a global cap a parked envelope
//! makes room, first one that is not on the chain of the head. The gossip turn does not tick the
//! store.

use super::advance::{
    advance, block_proposer, walk_slots, walk_start, AdvanceBudget, Advanced, PeerKey, Source,
    MAX_ADVANCED_STATES,
};
use super::anchor::{Anchor, Missing};
use super::clock::steady;
use super::committees::{Committees, For};
use super::confirm::{ConfirmMetrics, Now, SlotUpdates};
use super::da_metrics::DaMetrics;
use super::envelope::{record, EnvelopeHooks};
use super::gossip::{
    check_column, missing_state_ignores, AcceptedBlock, Effect, HeadView, Operation, SlotStart,
};
use super::gossip_metrics::GossipMetrics;
use super::park::{Admit, EnvelopePark, Kept, Wait, MAX_PARKED_BYTES};
use super::pause::{Answer, CallOut, Steps, PAUSED};
use super::publish::{Publisher, Turn};
use super::seen::Refused;
use super::shares::{Place, Shares, MAX_GOSSIP_DECODED_BYTES};
use super::snapshot::{max_pre_states, Snapshots, PRE_STATE_EPOCHS};
use super::votes::{slash_in_block, Votes};
use crate::da::fetch::{ColumnFetch, CommittedBlock, DaStatuses};
use crate::da::sampling::DaStatus;
use crate::engine::client::{
    new_payload_send_by, FcuOutcome, NewPayload, MAX_UNREAD_INVALID, NEW_PAYLOAD_CALL_TIMEOUT,
};
use crate::engine::fcu::{
    forkchoice_args, Bid, ForkchoiceArgs, ForkchoiceSink, ForkchoiceView, PayloadStatus,
    CUSTODY_COLUMN_BYTES,
};
use crate::engine::verdict::{map_proto, ElVerdict, ExecutionStatus, ExecutionStatuses, Reason};
use crate::import::backfill::BackfillItem;
use crate::import::block::{
    check_proposer_signature, check_proposer_signature_in, import_block, permit,
    process_empty_slots, schedule_proposer_domain, Imported, NotImported, PayloadImportGate,
};
use crate::import::store::{EpochSnap, FcSnap, ImportStore, StoreError};
use crate::persist::budget::{
    Branch as DiskBranch, Budget as DiskAccount, EnvelopeWindow, FloorWatcher,
};
use crate::persist::confirmed_root;
use crate::persist::envelopes;
use crate::persist::fc_restore::{self, RestoreStats};
use crate::persist::fc_snapshot;
use crate::persist::state_snapshot::{self, opens_epoch};
use crate::verify::client::{BlsOutcome, BlsVerifier, UnixClock};
use crate::verify::deposits::{self, DepositVerdicts, DepositVerifier, MAX_DEPOSIT_VERDICTS};
use crate::verify::key_feeds::KeyFeeds;
use crate::verify::pubkey_feed::{builder_signer, BuilderFeed};
use consensus_types::gloas::{
    BeaconState, Checkpoint, DataColumnSidecar, ExecutionPayloadBid, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{
    BLSPubkey, Epoch, Hash32, KZGCommitment, Root, Slot, ValidatorIndex,
};
use consensus_types::signing::{
    SignatureSet, SignerRef, BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_PROPOSER,
};
use ethswarm_proto::verify::{BlsSet, KeyNamespace, Signer, VerifyOrigin};
use fork_choice::fcr::{self, FastConfirmation, FcrState};
use fork_choice::{
    get_ancestor, get_checkpoint_block, get_current_slot, get_current_store_epoch,
    get_forkchoice_store, get_head, insert_verified_payload, invalidate_after_latest_valid_hash,
    invalidate_payloads, is_justified_on_invalid_payload, is_payload_verified, on_block,
    on_execution_payload_envelope, on_tick_unpruned, prune_after_tick,
    store_target_checkpoint_state, DataAvailability, DataAvailabilityCheck, EnvelopeError,
    ForkChoiceNode, PayloadImport, StateProvider, Store,
};
use gossip_validation::{
    validate_beacon_block_gossip, validate_execution_payload_envelope_gossip, FinalizedWalks,
    IgnoreReason, RejectReason, Seen, SeenKey, Verdict,
};
use network_config::ChainConfig;
use prometheus_client::registry::Registry;
use ssz::Encode;
use state_transition::accessors::{get_current_epoch, get_domain};
use state_transition::caches::TransitionCaches;
use state_transition::preset::GENESIS_SLOT;
use state_transition::{state_root, BackendError, Preset, StfError};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::{pending, poll_fn, ready, Future};
use std::num::NonZeroU64;
use std::pin::pin;
#[cfg(feature = "test-hooks")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Condvar;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// The time a block or envelope import has for its VerifyBls verdicts, from the start of the
/// import \[est\]: well inside a slot, so a block that has no verdict by then is IGNOREd and can
/// come again. The next slot start of the wall clock cuts it short, so that the blocks of the next slot
/// do not wait for it.
pub const DEFAULT_VERIFY_TIMEOUT: Duration = Duration::from_secs(4);

/// The time an envelope import gives the EL's newPayload verdict, from the start of the call:
/// the wait of [`NewPayloadClient`](crate::engine::client::NewPayloadClient) for one call, 8 s.
/// That is the EL's 6 s, cl-engine's 0.5 s margin, and 1.5 s of queue wait. A shorter wait here
/// would cut off a call that cl-engine sent in time. It is one wait around the whole call, a
/// connection to cl-engine included. The call runs off the core thread, which is free at the
/// next slot start, so the call can end after it: its verdict comes back as a later turn of the
/// core (see [Envelope import](crate::core::actor#envelope-import)). A call starts only if
/// cl-engine can still send it before the next slot start ([`new_payload_send_by`]).
pub const DEFAULT_ENGINE_TIMEOUT: Duration = NEW_PAYLOAD_CALL_TIMEOUT;

/// The most blocks that wait for the verdict of a newPayload call that is out for the payload
/// they build on, across all calls and proposers \[est\]: a bound on their memory. It is the places
/// of 32 pairs of a slot and a proposer ([`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`]). A call is out
/// for 8 s at most and a slot has one proposer, so an honest chain fills the places of a few pairs,
/// and the cap of one pair binds first. A block waits only if its signer is the proposer of its slot
/// in the lookahead of its parent, and that slot is after the parent: a validator takes places only
/// for its own slots. Past it, such a block is IGNORE at once, as a block on a payload that is not
/// verified.
pub const MAX_HELD_BLOCKS: usize = 64;

/// The most blocks of one proposer at one slot that wait for the verdict of a newPayload call,
/// across all calls \[est\]. An honest proposer signs one. Two keep both blocks of an equivocation,
/// and a proposer that signs more takes no place of another one. Past it, such a block is IGNORE
/// at once.
pub const MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT: usize = 2;

/// The most newPayload calls that are out at once \[est\]: more than a live chain needs, and a
/// bound on the payloads the calls keep while the EL is slow. Past it, an envelope is IGNORE
/// before its signature goes to cl-verify. Its caller can send it again, and one that gossip accepted
/// gets its next try at a slot start. The channel of the verdicts has room for as many.
///
/// With the one forkchoiceUpdated call, it must stay below the 256 calls that cl-engine queues
/// (its `QUEUE_DEPTH`). cl-engine answers a call that finds no room without using up its `seq`,
/// and the engine clients take each answer but `STALE_SESSION` as the end of that `seq`: the next
/// call would then wait for it.
pub const MAX_NEW_PAYLOAD_CALLS: usize = 32;

/// The most slots a block can be ahead of the slot of the wall clock: one slot of clock skew
/// between the core and the proposer. The gossip rule (`MAXIMUM_GOSSIP_CLOCK_DISPARITY`) is
/// tighter, but it is for gossip validation, and no code reads that config value yet. A block
/// after the current slot of fork choice is IGNORE too, so this bound counts only while the
/// time of the store is ahead of the wall clock.
pub const MAX_FUTURE_SLOTS: u64 = 1;

/// The most slots that one turn of the core ticks the fork choice store forward \[est\]: one day of
/// 12 s slots. Fork choice ticks once for each slot, so without it a wall clock that is far ahead
/// holds the core in one turn. A restart after some hours ticks to the wall clock in one turn. A
/// longer gap takes one turn for each day (see [Fork choice](crate::core::actor#fork-choice)).
pub const MAX_TICK_SLOTS_PER_TURN: u64 = 7_200;

/// The most gossip messages that wait for the end of a paused import \[est\]. The open `Validate` streams
/// have at most 1,280 messages together, so this is more than one block normally has. Past it, a
/// message is checked at once, and the core does not know its block: IGNORE.
const MAX_WAITING_GOSSIP: usize = 1_024;

/// The most decoded bytes of the messages that wait for a paused import, if they are more than one
/// \[est\].
const MAX_WAITING_BYTES: usize = MAX_GOSSIP_DECODED_BYTES / 2;

/// The most roots of refused blocks that the core keeps \[est\]. Past it, the root refused
/// first goes.
pub const MAX_REFUSED_ROOTS: usize = 1024;

/// The head of the core: the node of `get_head` of its fork choice store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// `hash_tree_root(block.message)`.
    pub block_root: Root,
    /// `block.slot`.
    pub slot: Slot,
    /// `block.state_root`, equal to the root of the post-state the core holds.
    pub state_root: Root,
    /// The payload status of the head node.
    pub payload_status: PayloadStatus,
}

/// What the core did with an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The block is committed: its post-state is a pre-state of the core, and it is the head.
    Committed {
        /// `hash_tree_root(block.message)`.
        block_root: Root,
        /// The root of the post-state, equal to `block.state_root`.
        state_root: Root,
    },
    /// The core has it already: the block is committed (or the anchor), or the payload of the
    /// envelope's block is verified. Nothing changes (IGNORE on gossip).
    AlreadyImported {
        /// The root of the block.
        block_root: Root,
    },
    /// The payload of the envelope's block is verified: VALID, or SYNCING or ACCEPTED
    /// (optimistic).
    PayloadVerified {
        /// `envelope.beacon_block_root`.
        block_root: Root,
    },
    /// A proven invalid block (REJECT); see [`NotImported::Invalid`]. Nothing is committed.
    Invalid(StfError),
    /// A proven invalid envelope (REJECT): a failed check of `verify_execution_payload_envelope`,
    /// or an EL verdict of INVALID. Nothing is verified.
    InvalidEnvelope(BadEnvelope),
    /// No proof (IGNORE): the EL does not take this envelope ([`Reason::is_permanent`]). The same one
    /// gets the same answer until the EL changes, as after an update of its version or its
    /// configuration. Why, for the log.
    EnvelopeNotTaken(String),
    /// No verdict (IGNORE): the core never committed the parent of the block, or the block of the
    /// envelope. The item can come again after that block.
    UnknownBlock {
        /// The root of the block that is not there.
        block_root: Root,
    },
    /// No verdict (IGNORE): the block builds on the FULL payload of its parent, and that payload is
    /// not verified, or the EL found it INVALID. The block can come again after the envelope of
    /// the parent.
    ParentPayloadUnverified {
        /// `block.parent_root`.
        parent_root: Root,
        /// The slot of the parent, which is the slot of its payload too.
        parent_slot: Slot,
    },
    /// No verdict and no proof (IGNORE): why, for the log. Nothing is committed.
    Ignored(String),
}

/// What is wrong with an envelope. Each has why, for the log.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BadEnvelope {
    /// The signature is not valid, so anyone can have made this envelope.
    #[error("{0}")]
    Signature(String),
    /// The contents are not those that the block and its bid ask for. Another envelope of the block
    /// can be valid.
    #[error("{0}")]
    Contents(String),
    /// The EL called the payload of the bid, or the one it builds on, INVALID. No envelope of the
    /// block is valid.
    #[error("{0}")]
    Payload(String),
}

/// The answer to an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    /// The turn of the core that gave the answer, from 1, or 0 without a core
    /// ([`CoreQueue::ignore_until`]). Each item of the queues, each verdict
    /// of a newPayload call, each block tried again after one, each slot start and each tick of a
    /// store that catches up is a turn of its own. So is each answer of cl-verify that an import waits
    /// for, and the import gets its answer in the last of them. An envelope whose newPayload call ran off
    /// the core gets its answer in the turn of the verdict, and a block that waited for that verdict in
    /// a later turn (see [Envelope import](crate::core::actor#envelope-import)).
    pub turn: u64,
    /// What the core did.
    pub outcome: Outcome,
}

/// Why the core did not take an item. The caller IGNOREs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    /// The queue of the item is full.
    #[error("the chain core queue is full")]
    Full,
    /// [`MAX_BLOCK_CHECKS_PER_PEER`](super::MAX_BLOCK_CHECKS_PER_PEER) blocks and envelopes of the peer
    /// wait.
    #[error("the peer has its share of the chain core queue")]
    PeerShare,
    /// The core stopped.
    #[error("the chain core stopped")]
    Stopped,
}

/// Why an anchor did not install: the state root cannot be computed, or it is not
/// `block.state_root` ([`StfError::StateRootMismatch`]), or the network config lacks a value
/// that the transition reads.
#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    /// The anchor state does not hash, or not to `block.state_root`.
    #[error("anchor state: {0}")]
    State(StfError),
    /// The network config lacks `CAPELLA_FORK_VERSION`.
    #[error("network config: {0}")]
    Config(String),
    /// `get_forkchoice_store` refused the anchor.
    #[error("fork choice store: {0}")]
    Store(fork_choice::Error),
}

/// The answer channel of an item.
type Reply = oneshot::Sender<Served>;

/// Called at each step of a long start, so that the service manager can wait for it.
pub type Progress = Arc<dyn Fn() + Send + Sync>;

/// The answer of the core to a gossip item: the verdict, or why there is none (IGNORE).
pub(crate) type GossipAnswer = Result<Verdict, &'static str>;

/// The most a gossip item waits in the queue \[est\]: the 500 ms of cl-p2p. Past it, the
/// answer is IGNORE, and the core does not validate the item.
pub const GOSSIP_QUEUE_DEADLINE: Duration = Duration::from_millis(500);

/// A gossip item, and where its answer goes. Past `deadline`, or 500 ms after `enqueued`, the
/// answer is IGNORE.
struct GossipItem<E: Preset> {
    work: GossipWork<E>,
    deadline: Instant,
    /// The time the item entered the queue.
    enqueued: Instant,
    reply: oneshot::Sender<GossipAnswer>,
    /// Of the check of a block. It is back with the end of its turn.
    place: Option<Arc<Place>>,
}

impl<E: Preset> GossipItem<E> {
    /// Its deadline passed at `now`, it waited 500 ms, or nobody waits for its answer.
    fn is_over(&self, now: Instant) -> bool {
        now >= self.deadline
            || now.saturating_duration_since(self.enqueued) >= GOSSIP_QUEUE_DEADLINE
            || self.reply.is_closed()
    }

    /// Why the item is IGNORE at `now` without validation, if it is.
    fn late_reason(&self, now: Instant) -> Option<&'static str> {
        if now.saturating_duration_since(self.enqueued) >= GOSSIP_QUEUE_DEADLINE {
            Some(QUEUE_TOO_OLD)
        } else if now >= self.deadline {
            Some(TOO_LATE)
        } else {
            None
        }
    }

    fn bytes(&self) -> usize {
        self.place.as_ref().map_or(0, |place| place.bytes())
    }
}

/// What a gossip item asks (see [Gossip](#gossip)).
enum GossipWork<E: Preset> {
    /// The checks of a block that need no BLS.
    Check(Arc<SignedBeaconBlock<E>>),
    /// The checks of any other message that need no BLS.
    Operation(Operation<E>),
    /// The key of a message whose signatures are VALID, and what it does to fork choice.
    Commit(SeenKey, Option<Effect<E>>),
    /// The checks of an execution payload envelope that need no BLS. The core writes the wire
    /// signature sets into `wire` before it answers.
    Envelope {
        /// The envelope.
        envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
        /// Filled with the verify.v1 sets of the post-state. One request, one mutex.
        wire: Arc<Mutex<Vec<BlsSet>>>,
    },
    /// The checks of a data column but the one of its KZG proofs.
    Column {
        /// The column.
        sidecar: Arc<DataColumnSidecar<E>>,
        /// The subnet that it came on.
        subnet_id: u64,
        /// Filled with the commitments of the bid, if the proofs are all that is left to check.
        commitments: Arc<Mutex<Vec<KZGCommitment>>>,
    },
    /// Park or queue an envelope whose signature is VALID. `Seen` changes only when it is kept.
    Admit {
        /// The key `Seen` gets if the envelope is kept.
        seen_key: SeenKey,
        /// The envelope.
        envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
    },
}

impl<E: Preset> GossipWork<E> {
    /// The block that must be in fork choice for the checks of this message: the parent of a block, or
    /// the block that any other message names.
    fn block(&self) -> Option<Root> {
        match self {
            Self::Check(block) => Some(block.message.parent_root),
            Self::Operation(operation) => operation.block(),
            Self::Envelope { envelope, .. } => Some(envelope.message.beacon_block_root),
            Self::Column { sidecar, .. } => Some(sidecar.beacon_block_root),
            Self::Commit(..) | Self::Admit { .. } => None,
        }
    }

    /// The topic of this item, for the drop metrics.
    fn topic(&self) -> &'static str {
        match self {
            Self::Check(_) => "beacon_block",
            Self::Operation(operation) => operation.topic(),
            Self::Commit(_, Some(Effect::Import(_))) => "beacon_block",
            Self::Commit(_, Some(Effect::Slashing(_))) => "attester_slashing",
            Self::Commit(_, Some(Effect::Vote(_))) => "beacon_aggregate_and_proof",
            Self::Commit(_, Some(Effect::SingleVote(_))) => "beacon_attestation",
            Self::Commit(_, Some(Effect::PtcVote(_))) => "payload_attestation_message",
            Self::Commit(_, None) => "commit",
            Self::Envelope { .. } | Self::Admit { .. } => "execution_payload",
            Self::Column { .. } => "data_column_sidecar",
        }
    }
}

/// An item of the gossip queue.
enum GossipQueued<E: Preset> {
    Item(Box<GossipItem<E>>),
    /// [`CoreSender::gossip`].
    #[cfg(feature = "test-hooks")]
    Empty(Reply),
}

/// A hook that the core thread runs in a walk over empty slots, with the slot of the walk state
/// ([`ChainCore::with_walk_hook`]).
#[cfg(feature = "test-hooks")]
type WalkHook = Box<dyn Fn(Slot) + Send + Sync>;

/// The test hooks of a [`ChainCore`]: none in a build without the `test-hooks` feature.
#[derive(Default)]
struct Hooks {
    #[cfg(feature = "test-hooks")]
    walk: Option<WalkHook>,
    /// `tick` fails, and does not move the store, once the store time is at least this.
    #[cfg(feature = "test-hooks")]
    fail_tick_at: Option<Arc<AtomicU64>>,
    /// How many times that fault fired.
    #[cfg(feature = "test-hooks")]
    failed_ticks: Option<Arc<AtomicU64>>,
    /// Replaces [`MAX_TICK_SLOTS_PER_TURN`] for one core.
    #[cfg(feature = "test-hooks")]
    tick_cap_slots: Option<u64>,
}

impl Hooks {
    /// Runs the walk hook, if one is set.
    fn walk(&self, _slot: Slot) {
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = &self.walk {
            hook(_slot);
        }
    }
}

/// A block to import, and where its answer goes.
struct ImportItem<E: Preset> {
    block: Arc<SignedBeaconBlock<E>>,
    /// Who gave it, for the admission budget of the walks.
    source: Source,
    reply: Reply,
    /// The time the item entered the import queue.
    submitted: Instant,
}

/// A block with a place in the import queue ([`CoreSender::reserve_import`]). It holds a sender of the
/// queue, so a task that keeps it must drop it at the stop.
pub struct ReservedImport<E: Preset> {
    place: mpsc::OwnedPermit<ImportItem<E>>,
    item: ImportItem<E>,
}

impl<E: Preset> ReservedImport<E> {
    /// Queues the import.
    pub fn send(self) {
        self.place.send(self.item);
    }
}

/// An envelope to import, and where its answer goes.
struct EnvelopeItem<E: Preset> {
    envelope: Box<SignedExecutionPayloadEnvelope<E>>,
    /// [`CoreSender::envelope_with`].
    decoding: Option<OwnedSemaphorePermit>,
    reply: Reply,
}

/// Told of the block root and the slot of each envelope that must come by root
/// ([`ChainCore::with_lost_envelopes`]).
type LostHook = Box<dyn Fn(Root, Slot) + Send>;

/// Why a try to import an envelope did not verify its payload. The answer to a direct import is
/// [`Self::outcome`]. An accepted envelope stays with the core, but for [`Self::NotThisOne`] and
/// [`Self::Done`].
enum EnvelopeFail {
    /// The data is not available.
    NoData,
    /// A newPayload call is out for the block or for the payload.
    CallOut(Outcome),
    /// No verdict. A later try can give one.
    NoVerdict(Outcome),
    /// No try of this envelope can give a verdict on the payload of the bid. Another envelope can.
    NotThisOne(Outcome),
    /// A verdict, or the envelope has no use any more.
    Done(Outcome),
}

impl EnvelopeFail {
    fn outcome(self) -> Outcome {
        match self {
            Self::NoData => Outcome::Ignored("the data of the block is not available".into()),
            Self::CallOut(outcome)
            | Self::NoVerdict(outcome)
            | Self::NotThisOne(outcome)
            | Self::Done(outcome) => outcome,
        }
    }
}

/// What can end the wait of a parked envelope ([`Wait`]).
#[derive(Clone, Copy)]
enum Wake {
    /// Data availability may have changed.
    Data,
    /// A newPayload call ended.
    Call,
    /// A slot started.
    Slot,
}

/// The sending side of the queues of the core.
#[derive(Clone)]
pub struct CoreSender<E: Preset> {
    import: mpsc::Sender<ImportItem<E>>,
    envelope: mpsc::Sender<EnvelopeItem<E>>,
    /// The blocks of gossip: their checks and their commits.
    block: mpsc::Sender<GossipQueued<E>>,
    /// The share of each peer in `block`.
    shares: Shares,
    /// The other messages of gossip.
    gossip: mpsc::Sender<GossipQueued<E>>,
    /// Wakes the core to read data availability again. One wake is enough.
    data_ready: mpsc::Sender<()>,
    /// The checked blocks of a backfill. The core serves it last.
    backfill: mpsc::Sender<BackfillItem>,
    /// Queue depth, deadline drops and import latency.
    metrics: GossipMetrics,
}

impl<E: Preset> CoreSender<E> {
    /// The metrics of the queues of this sender. Register them before the core serves items.
    #[must_use]
    pub fn metrics(&self) -> GossipMetrics {
        self.metrics.clone()
    }
}

/// The receiving side of the queues of the core, for [`ChainCore::spawn`].
pub struct CoreQueue<E: Preset> {
    import: mpsc::Receiver<ImportItem<E>>,
    envelope: mpsc::Receiver<EnvelopeItem<E>>,
    block: mpsc::Receiver<GossipQueued<E>>,
    gossip: mpsc::Receiver<GossipQueued<E>>,
    /// The matching side of [`CoreSender::notify_data`].
    data_ready: mpsc::Receiver<()>,
    backfill: mpsc::Receiver<BackfillItem>,
    metrics: GossipMetrics,
}

impl<E: Preset> CoreQueue<E> {
    /// The source of the next import that comes.
    #[cfg(test)]
    pub(crate) async fn import_source(&mut self) -> Source {
        self.import.recv().await.expect("an import").source
    }

    /// The same queues, once `ready` resolves, for the time before a core serves them. Until then each
    /// item gets its answer at once: IGNORE, because of `why`.
    pub async fn ignore_until(mut self, ready: impl Future<Output = ()>, why: &str) -> Self {
        let mut ready = pin!(ready);
        loop {
            let event = tokio::select! {
                biased;
                () = &mut ready => return self,
                event = queued(&mut self, true, false) => event,
            };
            match event {
                Some(Event::Item(Item::Import(ImportItem { reply, .. })))
                | Some(Event::Item(Item::Envelope(EnvelopeItem { reply, .. }))) => {
                    answer(reply, 0, Outcome::Ignored(why.to_owned()));
                }
                // A gossip caller reads a dropped reply as IGNORE.
                Some(_) => {}
                None => {
                    ready.await;
                    return self;
                }
            }
        }
    }
}

/// The queues of the core, each with room for `capacity` items (at least 1).
pub fn queue<E: Preset>(capacity: usize) -> (CoreSender<E>, CoreQueue<E>) {
    let capacity = capacity.max(1);
    let (import, import_rx) = mpsc::channel(capacity);
    let (envelope, envelope_rx) = mpsc::channel(capacity);
    let (block, block_rx) = mpsc::channel(capacity);
    let (gossip, gossip_rx) = mpsc::channel(capacity);
    let (data_ready, data_ready_rx) = mpsc::channel(1);
    let (backfill, backfill_rx) = mpsc::channel(1);
    let metrics = GossipMetrics::default();
    (
        CoreSender {
            import,
            envelope,
            block,
            shares: Shares::of_queue(capacity),
            gossip,
            data_ready,
            backfill,
            metrics: metrics.clone(),
        },
        CoreQueue {
            import: import_rx,
            envelope: envelope_rx,
            block: block_rx,
            gossip: gossip_rx,
            data_ready: data_ready_rx,
            backfill: backfill_rx,
            metrics,
        },
    )
}

impl<E: Preset> CoreSender<E> {
    /// Queues `block` for import. The answer comes on the receiver; a receiver that closes
    /// without one means the core stopped (IGNORE). The core checks the slot of the block
    /// against the wall clock and fork choice before the slot loop (see the module docs). If
    /// the caller drops the receiver, the core stops the import: at once while the import waits for
    /// cl-verify, else at its next check of the caller (IGNORE). A block on the FULL payload of a block
    /// whose newPayload call is out waits for that call's verdict before its import.
    pub fn import(
        &self,
        block: SignedBeaconBlock<E>,
    ) -> Result<oneshot::Receiver<Served>, SubmitError> {
        submit(&self.import, |reply| ImportItem {
            block: Arc::new(block),
            source: Source::Sync,
            reply,
            submitted: Instant::now(),
        })
    }

    /// Takes a place for the import of `block` from `source`. [`ReservedImport::send`] queues it, and
    /// cannot fail. The answer comes as for [`Self::import`].
    pub fn reserve_import(
        &self,
        block: Arc<SignedBeaconBlock<E>>,
        source: Source,
    ) -> Result<(ReservedImport<E>, oneshot::Receiver<Served>), SubmitError> {
        let place = self.import.clone().try_reserve_owned();
        let place = place.map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => SubmitError::Full,
            mpsc::error::TrySendError::Closed(_) => SubmitError::Stopped,
        })?;
        let (reply, answer) = oneshot::channel();
        let item = ImportItem {
            block,
            source,
            reply,
            submitted: Instant::now(),
        };
        Ok((ReservedImport { place, item }, answer))
    }

    /// Queues `envelope` for import (see the module docs). The answer comes on the receiver; a
    /// receiver that closes without one means the core stopped (IGNORE). An envelope whose
    /// newPayload call starts is answered once its verdict is back, after the answers to later
    /// items: the call runs off the core.
    pub fn envelope(
        &self,
        envelope: SignedExecutionPayloadEnvelope<E>,
    ) -> Result<oneshot::Receiver<Served>, SubmitError> {
        self.envelope_with(envelope, None)
    }

    /// [`Self::envelope`] with the permit of its decode: it is back when the core is done with the
    /// envelope, also if the caller stopped waiting.
    pub fn envelope_with(
        &self,
        envelope: SignedExecutionPayloadEnvelope<E>,
        decoding: Option<OwnedSemaphorePermit>,
    ) -> Result<oneshot::Receiver<Served>, SubmitError> {
        submit(&self.envelope, |reply| EnvelopeItem {
            envelope: Box::new(envelope),
            decoding,
            reply,
        })
    }

    /// A place for a gossip message of `peer` that takes `bytes` when it is decoded
    /// (`core/shares.rs`). Take it before the decode, and keep it until the verdict. It waits for
    /// room until `deadline`.
    pub(crate) async fn gossip_place(
        &self,
        peer: PeerKey,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Arc<Place>, SubmitError> {
        self.shares.take(peer, bytes, deadline).await
    }

    /// Queues the gossip checks of `block` that need no BLS (see [Gossip](#gossip)).
    pub(crate) fn check_gossip_block(
        &self,
        block: Arc<SignedBeaconBlock<E>>,
        place: Arc<Place>,
        deadline: Instant,
    ) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
        let answer = submit_gossip(&self.block, GossipWork::Check(block), deadline, Some(place));
        if answer.is_ok() {
            self.metrics.queued();
        }
        answer
    }

    /// Queues the gossip checks of `operation` that need no BLS (see [Gossip](#gossip)). Waits for
    /// a place until `deadline`.
    pub(crate) async fn check_gossip_operation(
        &self,
        operation: Operation<E>,
        place: Option<Arc<Place>>,
        deadline: Instant,
    ) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
        let work = GossipWork::Operation(operation);
        let answer = wait_gossip(&self.gossip, work, deadline, place).await;
        if answer.is_ok() {
            self.metrics.queued();
        }
        answer
    }

    /// Queues the commit of `seen_key`, the key of a gossip message, with what the message does to
    /// fork choice. The caller must have a VALID verdict of cl-verify for each signature set of the
    /// message. The commit of a block needs no share of its peer: it has a signature of its proposer,
    /// and a place for its import. Each other commit waits for a place until `deadline`.
    pub(crate) async fn commit_seen(
        &self,
        seen_key: SeenKey,
        effect: Option<Effect<E>>,
        deadline: Instant,
    ) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
        let is_import = matches!(effect, Some(Effect::Import(_)));
        let work = GossipWork::Commit(seen_key, effect);
        if is_import {
            let answer = submit_gossip(&self.block, work, deadline, None);
            if answer.is_ok() {
                self.metrics.queued();
            }
            return answer;
        }
        let answer = wait_gossip(&self.gossip, work, deadline, None).await;
        if answer.is_ok() {
            self.metrics.queued();
        }
        answer
    }

    /// Queues the gossip checks of `envelope` that need no BLS. The core writes the wire
    /// sets into `wire` before it answers.
    pub(crate) fn check_gossip_envelope(
        &self,
        envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
        wire: Arc<Mutex<Vec<BlsSet>>>,
        place: Arc<Place>,
        deadline: Instant,
    ) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
        let work = GossipWork::Envelope { envelope, wire };
        let answer = submit_gossip(&self.block, work, deadline, Some(place));
        if answer.is_ok() {
            self.metrics.queued();
        }
        answer
    }

    /// Queues the gossip checks of `sidecar`, which came on subnet `subnet_id`, but the one of its KZG
    /// proofs. If the answer is Pending, the core wrote the commitments of the bid into `commitments` before
    /// it. Waits for a place until `deadline`.
    pub(crate) async fn check_gossip_column(
        &self,
        sidecar: Arc<DataColumnSidecar<E>>,
        subnet_id: u64,
        commitments: Arc<Mutex<Vec<KZGCommitment>>>,
        deadline: Instant,
    ) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
        let work = GossipWork::Column {
            sidecar,
            subnet_id,
            commitments,
        };
        let answer = wait_gossip(&self.gossip, work, deadline, None).await;
        if answer.is_ok() {
            self.metrics.queued();
        }
        answer
    }

    /// Queues the park or the import of `envelope`, whose signature is VALID. `place` is that of
    /// its checks, so the checks of other peers cannot take it in between.
    pub(crate) fn admit_gossip_envelope(
        &self,
        seen_key: SeenKey,
        envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
        place: Arc<Place>,
        deadline: Instant,
    ) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
        let work = GossipWork::Admit { seen_key, envelope };
        let answer = submit_gossip(&self.block, work, deadline, Some(place));
        if answer.is_ok() {
            self.metrics.queued();
        }
        answer
    }

    /// Asks the core to read data availability again. A wake that is already queued is enough.
    pub fn notify_data(&self) {
        let _ = self.data_ready.try_send(());
    }

    /// Stores `item` when no other queue has an item, and waits for that. `Err` says why nothing of it
    /// is stored.
    pub(crate) async fn store_backfill(
        &self,
        item: impl FnOnce(oneshot::Sender<Result<(), String>>) -> BackfillItem,
    ) -> Result<(), String> {
        let (reply, answer) = oneshot::channel();
        let stopped = || SubmitError::Stopped.to_string();
        let sent = self.backfill.send(item(reply)).await;
        sent.map_err(|_| stopped())?;
        answer.await.unwrap_or_else(|_| Err(stopped()))
    }

    /// Queues an item of the gossip queue that asks nothing: the answer is IGNORE. A test seam,
    /// to see the turns of the core.
    #[cfg(feature = "test-hooks")]
    pub fn gossip(&self) -> Result<oneshot::Receiver<Served>, SubmitError> {
        let answer = submit(&self.gossip, GossipQueued::Empty);
        if answer.is_ok() {
            self.metrics.queued();
        }
        answer
    }
}

/// Queues `work` in `queue`, with the place of its peer.
fn submit_gossip<E: Preset>(
    queue: &mpsc::Sender<GossipQueued<E>>,
    work: GossipWork<E>,
    deadline: Instant,
    place: Option<Arc<Place>>,
) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
    submit(queue, |reply| {
        GossipQueued::Item(Box::new(GossipItem {
            work,
            deadline,
            enqueued: Instant::now(),
            reply,
            place,
        }))
    })
}

/// [`submit_gossip`] for the gossip queue, which waits for a place of `queue` until `deadline`. The
/// places go in the order of the calls. The batches of the open `Validate` streams bound the calls
/// that wait.
async fn wait_gossip<E: Preset>(
    queue: &mpsc::Sender<GossipQueued<E>>,
    work: GossipWork<E>,
    deadline: Instant,
    place: Option<Arc<Place>>,
) -> Result<oneshot::Receiver<GossipAnswer>, SubmitError> {
    let permit = tokio::time::timeout_at(deadline, queue.reserve()).await;
    let permit = permit.map_err(|_| SubmitError::Full)?;
    let (reply, answer) = oneshot::channel();
    let item = GossipItem {
        work,
        deadline,
        enqueued: Instant::now(),
        reply,
        place,
    };
    let permit = permit.map_err(|_| SubmitError::Stopped)?;
    permit.send(GossipQueued::Item(Box::new(item)));
    Ok(answer)
}

/// Puts the item that `item` makes for its reply channel into `queue`, without a wait.
fn submit<T, A>(
    queue: &mpsc::Sender<T>,
    item: impl FnOnce(oneshot::Sender<A>) -> T,
) -> Result<oneshot::Receiver<A>, SubmitError> {
    let (reply, answer) = oneshot::channel();
    queue.try_send(item(reply)).map_err(|e| match e {
        TrySendError::Full(_) => SubmitError::Full,
        TrySendError::Closed(_) => SubmitError::Stopped,
    })?;
    Ok(answer)
}

/// An item of one of the queues.
enum Item<E: Preset> {
    Import(ImportItem<E>),
    Envelope(EnvelopeItem<E>),
    Gossip(GossipQueued<E>),
}

/// An import whose call is at cl-verify (see [A paused import](#a-paused-import)).
struct Paused<E: Preset> {
    item: ImportItem<E>,
    /// The root of its block.
    root: Root,
    steps: Steps<E>,
    call: CallOut,
    /// The gossip messages that name the block, at most [`MAX_WAITING_GOSSIP`], and with
    /// [`MAX_WAITING_BYTES`] together.
    waiting: Vec<GossipItem<E>>,
}

impl<E: Preset> Paused<E> {
    /// Waits for the answer of cl-verify. `Err` (why, for the log) if the call is lost, or the caller stopped
    /// waiting: then the call is over.
    async fn answer(&mut self) -> Result<Answer, String> {
        tokio::select! {
            biased;
            () = self.item.reply.closed() => {}
            answer = self.call.answer() => return answer,
        }
        self.call.end().await;
        Err(CALLER_GONE.into())
    }

    /// Keeps `item` if it names the block of this import. Else, or if it is over at `now` or has no room,
    /// gives it back. Each call ends the wait of the messages that are over.
    fn wait(&mut self, item: Box<GossipItem<E>>, now: Instant) -> Option<Box<GossipItem<E>>> {
        self.drop_over(now);
        if item.work.block() != Some(self.root) || item.is_over(now) {
            return Some(item);
        }
        let held: usize = self.waiting.iter().map(GossipItem::bytes).sum();
        let bytes = item.bytes();
        let has_room = bytes == 0 || held == 0 || held.saturating_add(bytes) <= MAX_WAITING_BYTES;
        if self.waiting.len() >= MAX_WAITING_GOSSIP || !has_room {
            return Some(item);
        }
        self.waiting.push(*item);
        None
    }

    /// Ends the wait of each message that is over at `now`.
    fn drop_over(&mut self, now: Instant) {
        if !self.waiting.iter().any(|item| item.is_over(now)) {
            return;
        }
        let waiting = std::mem::take(&mut self.waiting);
        let (over, waiting): (Vec<_>, _) = waiting.into_iter().partition(|item| item.is_over(now));
        self.waiting = waiting;
        for item in over {
            let why = item.late_reason(now).unwrap_or(TOO_LATE);
            let _ = item.reply.send(Err(why));
        }
    }
}

/// What a turn of the core serves.
enum Event<E: Preset> {
    /// The answer of cl-verify to the paused import, or why there is none.
    Resume(Result<Answer, String>),
    /// The verdict of a newPayload call that ran off the core.
    Landed(Landed),
    /// A slot start of the wall clock passed, or the store is behind the wall clock.
    SlotStart,
    /// A try of the accepted envelope of this block, in its own turn.
    Kept(Root),
    /// The update of the fast confirmation rule of this slot.
    Confirm,
    /// Data availability may have changed.
    DataReady,
    Item(Item<E>),
    /// Checked blocks below the anchor, to store.
    Backfill(BackfillItem),
    /// The states of a rebuild that ran off the core.
    Rebuilt(Rebuilt<E>),
}

/// The states of one rebuild, or why it failed.
struct Rebuilt<E: Preset> {
    root: Root,
    states: Result<Vec<(Root, BeaconState<E>)>, String>,
}

/// Rebuilds of a missing state that run off the core at once.
const MAX_STATE_REBUILDS: usize = 1;
/// Roots that wait for that rebuild.
const MAX_PENDING_REBUILDS: usize = 4;

/// A test closes this gate so the first gossip answer is IGNORE while the rebuild waits.
#[cfg(test)]
struct RebuildGate {
    go: Mutex<bool>,
    ready: Condvar,
}

#[cfg(test)]
impl RebuildGate {
    fn open() -> Self {
        Self {
            go: Mutex::new(true),
            ready: Condvar::new(),
        }
    }

    fn wait(&self) {
        let mut go = self.go.lock().unwrap_or_else(PoisonError::into_inner);
        while !*go {
            go = self.ready.wait(go).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn set(&self, go: bool) {
        *self.go.lock().unwrap_or_else(PoisonError::into_inner) = go;
        if go {
            self.ready.notify_all();
        }
    }
}

/// Opens the rebuild gate when the test ends.
#[cfg(test)]
pub(crate) struct RebuildHold(Arc<RebuildGate>);

#[cfg(test)]
impl Drop for RebuildHold {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

/// A newPayload call that is out, off the core thread (see [Envelope import](#envelope-import)).
struct Call<E: Preset> {
    /// The envelope, to store it once the EL permits the payload. The task of the call has it too.
    envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
    /// `payload.block_hash` of the envelope.
    hash: Hash32,
    /// `payload.parent_hash` of the envelope.
    parent: Hash32,
    /// Who has the envelope.
    owner: Owner,
    /// The SSZ bytes of the envelope of a direct import. The park counts those of its own.
    bytes: usize,
    /// The blocks on the FULL payload of the call, by block root, which wait for its verdict.
    held: Vec<(Root, ImportItem<E>)>,
}

/// Who has the envelope of a newPayload call.
enum Owner {
    /// The caller of a direct import, which waits for the answer. It can send the envelope again.
    /// With the permit of [`CoreSender::envelope_with`].
    Caller(Reply, Option<OwnedSemaphorePermit>),
    /// The park: gossip accepted the envelope.
    Core,
}

/// The verdict of the newPayload call of the envelope of block `root`.
struct Landed {
    root: Root,
    verdict: ElVerdict,
}

/// Sends the verdict of a call to the core once, when the task of the call drops it: the
/// verdict, or [`Reason::Timeout`] if the task ends without one (the engine wait is over, or the
/// task panicked or was dropped). So each call comes back, and the core does not wait for it in
/// vain.
struct Landing {
    root: Root,
    verdict: ElVerdict,
    /// Taken by the drop. The room for the verdict is reserved before the call starts, so the
    /// send never waits and never fails for want of room.
    room: Option<mpsc::OwnedPermit<Landed>>,
}

impl Landing {
    /// Keeps `verdict`, the EL's answer, for the core.
    fn answered(&mut self, verdict: ElVerdict) {
        self.verdict = verdict;
    }
}

impl Drop for Landing {
    fn drop(&mut self) {
        if let Some(room) = self.room.take() {
            room.send(Landed {
                root: self.root,
                verdict: self.verdict,
            });
        }
    }
}

/// A newPayload call to start: the envelope passed each check before the engine, and cl-engine
/// can send the call before the next slot start.
struct Start<E: Preset> {
    /// `latest_execution_payload_bid` of the post-state of the block.
    bid: ExecutionPayloadBid<E>,
    engine: Arc<dyn NewPayload<E>>,
    /// The room for its verdict: one of [`MAX_NEW_PAYLOAD_CALLS`].
    room: mpsc::OwnedPermit<Landed>,
}

/// The single writer of the chain state (see the module docs).
pub struct ChainCore<E: Preset> {
    config: ChainConfig,
    /// `genesis_time` of the anchor state, Unix seconds: the start of slot 0.
    genesis_time: u64,
    snapshots: Snapshots<BeaconState<E>>,
    /// The states of the walks over empty slots (see [`advance`](super::advance)).
    advanced: Advanced<BeaconState<E>>,
    /// The admission budget of those walks, on the slots of `clock`.
    budget: AdvanceBudget,
    /// The root of each block the core committed, and of the anchor (see the module docs).
    committed: HashSet<Root>,
    /// The kept refusals, by block root (see the module docs).
    refused: Refused<Outcome>,
    /// The keys of the valid gossip messages (see [Gossip](#gossip)).
    seen: Seen,
    /// The walks of the gossip checks to the finalized block.
    walks: FinalizedWalks,
    committees: Committees,
    /// What the imports keep for the next ones.
    caches: TransitionCaches,
    /// The votes that fork choice does not have yet (`core/votes.rs`).
    votes: Votes<E>,
    /// The EL's verdicts on the payloads of the imported envelopes (see the module docs).
    statuses: ExecutionStatuses,
    head: Head,
    /// The fork choice store (see [Fork choice](#fork-choice)).
    store: Store<E>,
    /// The finalized checkpoint of the store at the last prune of `statuses`.
    finalized: Checkpoint,
    /// The fast confirmation rule on `store`. Without `slot_updates` it stays
    /// [`FcrState::Rebuilding`](fcr::FcrState) and the safe block is the justified one.
    confirmation: FastConfirmation,
    /// `None` until [`Self::with_fast_confirmation`]: nothing updates `confirmation`.
    slot_updates: Option<SlotUpdates<E>>,
    /// The EL did not find the finalized payload VALID before `statuses` dropped it.
    finalized_optimistic: bool,
    /// The slot of the block of [`Self::from_anchor`]. After a restart on a finalized block, the slot
    /// of the anchor of the operator.
    anchor_slot: Slot,
    /// That block, and what waits for its payload (see [The anchor payload](#the-anchor-payload)).
    anchor: Anchor<E>,
    /// Which finalized payload envelopes the disk keeps.
    envelope_window: EnvelopeWindow,
    /// `None` until [`Self::with_publisher`]: no status, no events, and the stamp stays.
    publisher: Option<Publisher>,
    /// `None` until [`Self::with_forkchoice_sink`]: no forkchoiceUpdated without it.
    sink: Option<Box<dyn ForkchoiceSink>>,
    /// The custody columns of each forkchoiceUpdated.
    custody: watch::Receiver<[u8; CUSTODY_COLUMN_BYTES]>,
    /// The arguments of the last forkchoiceUpdated the core sent.
    sent: Option<ForkchoiceArgs>,
    verify_timeout: Duration,
    engine_timeout: Duration,
    /// `None` until [`Self::with_payload_gate`]: no block commits without a gate.
    gate: Option<Box<dyn PayloadImportGate>>,
    /// `None` until [`Self::with_import_store`]: no block commits without it.
    imports: Option<ImportStore>,
    /// `None` until [`Self::with_disk_budget`]: an import writes the block and no epoch snapshot.
    disk_budget: Option<Arc<DiskAccount>>,
    /// `None` until [`Self::with_floor`]: the free space stops no import.
    floor: Option<Arc<FloorWatcher>>,
    /// Told of each step of [`Self::restore_fork_choice`].
    restore_progress: Option<Progress>,
    /// An import reached fork choice and not the disk: the core halts (see [`crate::import`]).
    import_lost: bool,
    /// The deposit verdicts of the imports.
    deposits: DepositVerdicts,
    /// The key feeds of a running node. `None` until [`Self::with_key_feeds`].
    key_feeds: Option<KeyFeeds>,
    /// `None` until [`Self::with_data_availability`]: no envelope imports without it.
    data: Option<Box<dyn DataAvailabilityCheck + Send>>,
    /// The accepted envelopes that wait for their next try.
    park: EnvelopePark,
    /// The blocks that the hook knows, with their slots, until finality.
    told: HashMap<Root, Slot>,
    /// `None` until [`Self::with_lost_envelopes`].
    lost_hook: Option<LostHook>,
    /// The fetch of [`Self::with_column_fetch`], to tell it of blocks. `None` for a static check.
    columns: Option<ColumnFetch>,
    /// The status watch of [`Self::with_column_fetch`]. `None` for a static check.
    statuses_watch: Option<watch::Receiver<DaStatuses>>,
    /// `None` until [`Self::with_engine`]: no envelope imports without it.
    engine: Option<Arc<dyn NewPayload<E>>>,
    /// The newPayload calls that are out, by `beacon_block_root` of their envelope.
    calls: HashMap<Root, Call<E>>,
    /// Where the task of a call sends its verdict ([`Landing`]).
    landed: mpsc::Sender<Landed>,
    /// Where the core takes the verdicts.
    landing: mpsc::Receiver<Landed>,
    /// The blocks that waited for a call that is back, to import again.
    retry: VecDeque<ImportItem<E>>,
    /// The import that waits for cl-verify. At most one.
    paused: Option<Paused<E>>,
    /// The gossip messages that waited for the end of an import.
    freed: VecDeque<GossipItem<E>>,
    clock: UnixClock,
    turns: u64,
    /// The time that the ticks of this turn do not pass, in Unix milliseconds
    /// ([`MAX_TICK_SLOTS_PER_TURN`]).
    tick_limit: u64,
    /// The store time of a tick that failed and did not move. While it still matches, catch-up
    /// does not run again: a failing tick must not spin.
    tick_stuck_at: Option<u64>,
    /// Fork-choice restore at startup. [`Self::register_restore_metrics`] exports this copy.
    restore_stats: RestoreStats,
    /// Blocks whose state rebuild failed. A later use does not walk them again.
    rebuild_failed: HashSet<Root>,
    /// Roots whose state a rebuild is computing off the core.
    rebuild_inflight: HashSet<Root>,
    /// Roots that wait for a free rebuild.
    rebuild_pending: VecDeque<Root>,
    /// Where a finished rebuild sends its states.
    rebuild_tx: mpsc::Sender<Rebuilt<E>>,
    /// Where the core takes a finished rebuild.
    rebuild_rx: mpsc::Receiver<Rebuilt<E>>,
    /// Holds a rebuild until a test releases it. Open in production.
    #[cfg(test)]
    rebuild_gate: Arc<RebuildGate>,
    /// Told when a rebuild finishes, for a test that does not run the core loop.
    #[cfg(test)]
    rebuild_watch: Option<std::sync::mpsc::Sender<()>>,
    /// Rebuilds started. A failed root must not start another.
    #[cfg(test)]
    rebuild_started: u64,
    hooks: Hooks,
    /// Queue depth, deadline drops and import latency. The spawn path takes them from the queue.
    gossip_metrics: GossipMetrics,
}

impl<E: Preset> ChainCore<E> {
    /// A core on the anchor `state` and `block` of `config`'s network. The roots are computed
    /// again here: the state must have the root `block.state_root`. This is not the Bootstrap
    /// RPC; the caller checks where the anchor comes from.
    ///
    /// The core has no payload gate: it IGNOREs each block until [`Self::with_payload_gate`]
    /// sets one.
    pub fn from_anchor(
        mut state: BeaconState<E>,
        block: SignedBeaconBlock<E>,
        config: ChainConfig,
    ) -> Result<Self, AnchorError> {
        config
            .capella_fork_version()
            .map_err(|e| AnchorError::Config(e.to_string()))?;
        let Some(slot_ms) = NonZeroU64::new(config.slot_duration_ms()) else {
            return Err(AnchorError::Config("SLOT_DURATION_MS is 0".into()));
        };
        let envelope_window = envelopes::window(&config, E::slots_per_epoch(), block.message.slot);
        let computed = state_root(&mut state).map_err(AnchorError::State)?;
        if computed != block.message.state_root {
            return Err(AnchorError::State(StfError::StateRootMismatch {
                block: block.message.state_root,
                computed,
            }));
        }
        let store = get_forkchoice_store(state.clone(), block.message.clone(), slot_ms)
            .map_err(AnchorError::Store)?;
        let head = store_head(&store).map_err(AnchorError::Store)?;
        // The finalized payload of the anchor, for the contradiction check of the table.
        let mut statuses = ExecutionStatuses::new();
        if let Some(bid) = bid_of(&store, &store.finalized_checkpoint().root) {
            statuses.prune_finalized(&bid.parent_block_hash);
        }
        let (landed, landing) = mpsc::channel(MAX_NEW_PAYLOAD_CALLS);
        let (rebuild_tx, rebuild_rx) = mpsc::channel(MAX_STATE_REBUILDS);
        Ok(Self {
            config,
            genesis_time: state.genesis_time,
            snapshots: Snapshots::new(head.block_root, state, max_pre_states::<E>()),
            advanced: Advanced::new(MAX_ADVANCED_STATES),
            budget: AdvanceBudget::new(),
            committed: HashSet::from([head.block_root]),
            refused: Refused::new(MAX_REFUSED_ROOTS),
            seen: Seen::default(),
            walks: FinalizedWalks::default(),
            committees: Committees::default(),
            caches: TransitionCaches::default(),
            votes: Votes::default(),
            statuses,
            head,
            finalized: store.finalized_checkpoint().clone(),
            confirmation: FastConfirmation::new(&store, None),
            slot_updates: None,
            finalized_optimistic: true,
            anchor_slot: head.slot,
            anchor: Anchor::new(head.block_root),
            envelope_window,
            publisher: None,
            store,
            sink: None,
            custody: watch::channel([0; CUSTODY_COLUMN_BYTES]).1,
            sent: None,
            verify_timeout: DEFAULT_VERIFY_TIMEOUT,
            engine_timeout: DEFAULT_ENGINE_TIMEOUT,
            gate: None,
            imports: None,
            disk_budget: None,
            floor: None,
            restore_progress: None,
            import_lost: false,
            deposits: DepositVerdicts::new(MAX_DEPOSIT_VERDICTS),
            key_feeds: None,
            data: None,
            park: EnvelopePark::new(),
            told: HashMap::new(),
            lost_hook: None,
            columns: None,
            statuses_watch: None,
            engine: None,
            calls: HashMap::new(),
            landed,
            landing,
            retry: VecDeque::new(),
            paused: None,
            freed: VecDeque::new(),
            clock: steady(),
            turns: 0,
            tick_limit: 0,
            tick_stuck_at: None,
            restore_stats: RestoreStats::default(),
            rebuild_failed: HashSet::new(),
            rebuild_inflight: HashSet::new(),
            rebuild_pending: VecDeque::new(),
            rebuild_tx,
            rebuild_rx,
            #[cfg(test)]
            rebuild_gate: Arc::new(RebuildGate::open()),
            #[cfg(test)]
            rebuild_watch: None,
            #[cfg(test)]
            rebuild_started: 0,
            hooks: Hooks::default(),
            gossip_metrics: GossipMetrics::default(),
        })
    }

    /// The same core where each import has `timeout` for its VerifyBls verdicts: one deadline,
    /// taken at the start of the import, for each VerifyBls call of that import.
    #[must_use]
    pub fn with_verify_timeout(mut self, timeout: Duration) -> Self {
        self.verify_timeout = timeout;
        self
    }

    /// The same core with `gate` as the payload gate of each import.
    #[must_use]
    pub fn with_payload_gate(mut self, gate: impl PayloadImportGate + 'static) -> Self {
        self.gate = Some(Box::new(gate));
        self
    }

    /// The same core that keeps each imported block in `store` (see [`crate::import`]).
    #[must_use]
    pub fn with_import_store(mut self, store: ImportStore) -> Self {
        self.imports = Some(store);
        self
    }

    /// The same core that charges epoch snapshots to `budget` and prunes them when the store's
    /// finalized epoch moves. [`crate::import::install::arm_core`] loads the caller's account
    /// from the chain env and shares that [`Arc`]. Without it, an import writes the block only.
    #[must_use]
    pub fn with_disk_budget(mut self, budget: Arc<DiskAccount>) -> Self {
        self.disk_budget = Some(budget);
        self
    }

    /// The same core, whose store has its blocks and no post-state, as after a restart.
    #[cfg(test)]
    pub(crate) fn without_states(mut self) -> Self {
        let bytes = fork_choice::persist::encode_snapshot(&self.store);
        self.store = fork_choice::persist::decode_snapshot(&bytes).unwrap();
        self
    }

    /// The same core, whose envelope writes count in `metrics`. Call it after
    /// [`Self::with_import_store`].
    #[must_use]
    pub fn with_envelope_metrics(mut self, metrics: envelopes::EnvelopeMetrics) -> Self {
        if let Some(imports) = &mut self.imports {
            imports.set_envelope_metrics(metrics);
        }
        self
    }

    /// The same core, whose parked envelopes and alerts of the anchor payload count in `metrics`.
    #[must_use]
    pub fn with_da_metrics(mut self, metrics: DaMetrics) -> Self {
        self.park.set_metric(metrics.parked);
        self.anchor.set_metric(metrics.anchor_alerts);
        self
    }

    /// The same core that updates the fast confirmation rule one time in each slot (see the module
    /// docs), and counts the updates in `metrics`.
    #[must_use]
    pub fn with_fast_confirmation(mut self, metrics: ConfirmMetrics) -> Self {
        let slot_ms = self.config.slot_duration_ms();
        self.slot_updates = Some(SlotUpdates::new(metrics, slot_ms));
        self
    }

    /// The same core that takes no new block, and no envelope of [`CoreSender::envelope`], while
    /// `floor` has no room: each one is IGNORE. The core asks for the bytes of each import, so a block
    /// that opens an epoch, with a state to store, looks at the free space itself
    /// ([`FloorWatcher::before_write`]). Without it, no floor binds.
    ///
    /// An envelope of gossip is IGNORE too, before its VerifyBls call and again before its place in
    /// `Seen`. One that the core accepted before waits for room, at most as long as the park keeps
    /// it. The gate of the last look is also checked before the row of each envelope is written.
    #[must_use]
    pub fn with_floor(mut self, floor: Arc<FloorWatcher>) -> Self {
        self.floor = Some(floor);
        self
    }

    /// The same core that tells `progress` of each step of its restore.
    #[must_use]
    pub(crate) fn with_restore_progress(mut self, progress: Progress) -> Self {
        self.restore_progress = Some(progress);
        self
    }

    /// Replaces the anchor store with the newest snapshot that checks out, then replays
    /// later imports. No usable snapshot still replays `import.log` onto the anchor store
    /// and ticks it to the wall clock. No durable anchor fails startup.
    ///
    /// # Errors
    ///
    /// The disk could not be read, a tick or a replay failed, or there is no durable anchor.
    pub(crate) fn restore_fork_choice(&mut self) -> Result<(), StoreError> {
        self.restore_store()?;
        let before_restart = self.stored_confirmed_root()?;
        self.confirmation = FastConfirmation::new(&self.store, before_restart);
        Ok(())
    }

    /// The confirmed root on the disk, if there is one. A row that is not a root counts as none: the
    /// start does not need it, and the next write replaces it.
    fn stored_confirmed_root(&mut self) -> Result<Option<Root>, StoreError> {
        let Some((env, _, _)) = self.imports.as_mut().and_then(ImportStore::disk_mut) else {
            return Ok(None);
        };
        let txn = env.begin_ro_txn().map_err(StoreError::ConfirmedRoot)?;
        match confirmed_root::read(&txn) {
            Err(error @ store_schema::Error::Corrupt { .. }) => {
                tracing::warn!(%error, "the stored confirmed root is not used");
                Ok(None)
            }
            read => read.map_err(StoreError::ConfirmedRoot),
        }
    }

    /// The store of [`Self::restore_fork_choice`], and what the core keeps of it.
    fn restore_store(&mut self) -> Result<(), crate::import::store::StoreError> {
        let now = u64::try_from((self.clock)()).unwrap_or(u64::MAX);
        let progress = self.restore_progress.take();
        let progress = progress.unwrap_or_else(|| Arc::new(|| ()));
        let outcome = {
            let Some(imports) = self.imports.as_mut() else {
                return Ok(());
            };
            let Some((env, files, schedule)) = imports.disk_mut() else {
                return Ok(());
            };
            fc_restore::restore_latest(env, files, schedule, &self.config, now, &*progress)
                .map_err(|err| crate::import::store::StoreError::Restore(err.to_string()))?
        };
        self.restore_stats = outcome.stats;
        self.keep_operator_anchor()?;
        if let Some(store) = outcome.store {
            return self
                .adopt_store(store, &outcome.payloads)
                .map_err(crate::import::store::StoreError::Restore);
        }
        let caught = {
            let Some(imports) = self.imports.as_mut() else {
                return Ok(());
            };
            let Some((env, files, schedule)) = imports.disk_mut() else {
                return Ok(());
            };
            let store = &mut self.store;
            fc_restore::catch_up(env, files, schedule, &self.config, store, now, &*progress)
                .map_err(|err| crate::import::store::StoreError::Restore(err.to_string()))?
        };
        // A snapshot that was used already filled these. The anchor path leaves them unset.
        if self.restore_stats.replayed_from_slot.is_none() {
            self.restore_stats.replayed_from_slot = caught.replayed_from;
        }
        if self.restore_stats.replayed_to_slot.is_none() {
            self.restore_stats.replayed_to_slot = caught.replayed_to;
        }
        self.restore_stats.rebuilt_states = caught.rebuilt_states;
        self.restore_stats.rebuilt_transitions = caught.rebuilt_transitions;
        self.bind_store(&caught.payloads)
            .map_err(crate::import::store::StoreError::Restore)
    }

    /// The core of a finalized base still has the anchor of the operator: its status, the envelopes
    /// that the disk keeps, and the payload that it waits for follow that one, as before the restart.
    fn keep_operator_anchor(&mut self) -> Result<(), StoreError> {
        let Some((env, files, _)) = self.imports.as_mut().and_then(ImportStore::disk_mut) else {
            return Ok(());
        };
        let anchor = match files.base_root()? {
            Some((base, anchor)) if base != anchor.root => Root::from(anchor.root),
            _ => return Ok(()),
        };
        let slot = {
            let txn = env.begin_ro_txn()?;
            let stored = store_schema::blocks::stored(&txn, &anchor.0)?;
            let block = stored.ok_or(StoreError::NoBlock(anchor))?;
            block.slot
        };
        self.anchor_slot = slot;
        self.envelope_window = envelopes::window(&self.config, E::slots_per_epoch(), slot);
        self.anchor = Anchor::new(anchor);
        Ok(())
    }

    fn adopt_store(
        &mut self,
        store: Store<E>,
        notes: &[fc_restore::PayloadNote],
    ) -> Result<(), String> {
        self.store = store;
        self.bind_store(notes)
    }

    /// Copies the head, the anchor state, and the committed roots out of `self.store`, and
    /// records each replayed payload verdict. `Optimistic` does not replace a `Valid` status.
    fn bind_store(&mut self, notes: &[fc_restore::PayloadNote]) -> Result<(), String> {
        let head = store_head(&self.store).map_err(|err| err.to_string())?;
        let anchor = self.store.anchor_root();
        let anchor_state = self.store.block_state(anchor).cloned();
        let head_state = (head.block_root != anchor)
            .then(|| self.store.block_state(head.block_root).cloned())
            .flatten();
        if let Some(state) = anchor_state {
            self.snapshots = Snapshots::new(anchor, state, max_pre_states::<E>());
        }
        if let Some(state) = head_state {
            self.snapshots.insert(head.block_root, state);
        }
        let committed = self.store.block_roots().collect();
        let finalized = self.store.finalized_checkpoint().clone();
        self.committed = committed;
        self.finalized = finalized;
        self.head = head;
        for note in notes {
            let verdict = if note.optimistic {
                ElVerdict::Optimistic
            } else {
                ElVerdict::Valid
            };
            self.statuses.record(note.hash, note.parent, &verdict);
        }
        Ok(())
    }

    /// The restore gauges. A startup with no snapshot leaves them unset and the counters at 0.
    #[must_use]
    pub fn restore_stats(&self) -> RestoreStats {
        self.restore_stats
    }

    /// Rebuilds the post-state of `root` when the store holds the block and has no state.
    /// A core without a disk, or a rebuild that fails, leaves the store as it is.
    fn ensure_block_state(&mut self, root: Root) {
        if self.store.block_state(root).is_some()
            || self.store.block(root).is_none()
            || self.rebuild_failed.contains(&root)
        {
            return;
        }
        let Some(imports) = self.imports.as_mut() else {
            return;
        };
        let Some((env, files, schedule)) = imports.disk_mut() else {
            return;
        };
        if let Err(why) = fc_restore::rebuild_missing_state::<E>(
            env,
            files,
            schedule,
            &self.config,
            &mut self.store,
            root,
        ) {
            self.rebuild_failed.insert(root);
            tracing::debug!(%root, %why, "the state of a block was not rebuilt");
        }
    }

    /// The blocks whose post-state a gossip check of `work` reads.
    fn gossip_states(work: &GossipWork<E>) -> Vec<Root> {
        match work {
            GossipWork::Check(block) => vec![block.message.parent_root],
            GossipWork::Operation(operation) => operation.named_states(),
            GossipWork::Envelope { envelope, .. } | GossipWork::Admit { envelope, .. } => {
                vec![envelope.message.beacon_block_root]
            }
            GossipWork::Commit(_, _) | GossipWork::Column { .. } => Vec::new(),
        }
    }

    /// Whether `answer` failed because a block that `work` names has no state.
    fn gossip_needs_state(&self, work: &GossipWork<E>, answer: &GossipAnswer) -> bool {
        let missing = Self::gossip_states(work)
            .into_iter()
            .any(|root| self.store.block(root).is_some() && self.store.block_state(root).is_none());
        missing
            && matches!(
                answer,
                Ok(Verdict::Reject(
                    RejectReason::ParentNotValid(_) | RejectReason::BlockNotValid(_)
                ) | Verdict::Ignore(IgnoreReason::NoTargetState { .. }))
            )
    }

    /// Rebuilds each missing state that a gossip check of `work` reads.
    #[cfg(test)]
    fn ensure_gossip_states(&mut self, work: &GossipWork<E>) {
        for root in Self::gossip_states(work) {
            self.ensure_block_state(root);
        }
    }

    /// Queues a rebuild of each missing state that `work` names. The core does not wait for it.
    fn queue_gossip_rebuild(&mut self, work: &GossipWork<E>, runtime: &Handle) {
        for root in Self::gossip_states(work) {
            self.ask_rebuild(root, runtime);
        }
    }

    /// Starts a rebuild of `root`, or holds it until one finishes. A failed root is not tried again.
    fn ask_rebuild(&mut self, root: Root, runtime: &Handle) {
        if self.store.block_state(root).is_some()
            || self.store.block(root).is_none()
            || self.rebuild_failed.contains(&root)
            || self.rebuild_inflight.contains(&root)
            || self.rebuild_pending.contains(&root)
        {
            return;
        }
        if self.rebuild_inflight.len() >= MAX_STATE_REBUILDS {
            if self.rebuild_pending.len() < MAX_PENDING_REBUILDS {
                self.rebuild_pending.push_back(root);
            }
            return;
        }
        self.spawn_rebuild(root, runtime);
    }

    /// Computes the states of the walk to `root` off the core. The core installs them later.
    fn spawn_rebuild(&mut self, root: Root, runtime: &Handle) {
        let Some((env, reads, schedule)) = self.imports.as_ref().and_then(ImportStore::disk_reads)
        else {
            return;
        };
        let config = self.config.clone();
        let tx = self.rebuild_tx.clone();
        #[cfg(test)]
        let gate = Arc::clone(&self.rebuild_gate);
        #[cfg(test)]
        let watch = self.rebuild_watch.clone();
        self.rebuild_inflight.insert(root);
        #[cfg(test)]
        {
            self.rebuild_started = self.rebuild_started.saturating_add(1);
        }
        runtime.spawn_blocking(move || {
            #[cfg(test)]
            gate.wait();
            let states = fc_restore::rebuild_walk::<E>(&env, &reads, &schedule, &config, root);
            let _ = tx.blocking_send(Rebuilt { root, states });
            #[cfg(test)]
            if let Some(watch) = watch {
                let _ = watch.send(());
            }
        });
    }

    /// Installs the states of a finished rebuild, then starts the next one that waits.
    fn install_rebuilt(&mut self, done: Rebuilt<E>, runtime: &Handle) {
        self.rebuild_inflight.remove(&done.root);
        match done.states {
            Ok(states) => {
                for (root, state) in states {
                    if self.store.block(root).is_some() && self.store.block_state(root).is_none() {
                        let _ =
                            fork_choice::persist::install_block_state(&mut self.store, root, state);
                    }
                }
            }
            Err(why) => {
                self.rebuild_failed.insert(done.root);
                tracing::debug!(root = %done.root, %why, "the state of a block was not rebuilt");
            }
        }
        self.start_pending_rebuild(runtime);
    }

    /// Starts the next rebuild that waited, if one is free.
    fn start_pending_rebuild(&mut self, runtime: &Handle) {
        while self.rebuild_inflight.len() < MAX_STATE_REBUILDS {
            let Some(root) = self.rebuild_pending.pop_front() else {
                return;
            };
            if self.store.block_state(root).is_some() || self.rebuild_failed.contains(&root) {
                continue;
            }
            self.spawn_rebuild(root, runtime);
        }
    }

    /// [`Self::ensure_block_state`], for a test of a restart.
    #[cfg(test)]
    pub(crate) fn ensure_block_state_for_test(&mut self, root: Root) -> Result<(), String> {
        self.ensure_block_state(root);
        self.store
            .block_state(root)
            .map(|_| ())
            .ok_or_else(|| format!("block {root} has no state"))
    }

    /// [`Self::serve_gossip`] of `operation`, for a test of a restart.
    #[cfg(test)]
    pub(crate) fn serve_operation_for_test(
        &mut self,
        operation: Operation<E>,
        runtime: &Handle,
    ) -> GossipAnswer {
        let (reply, mut answer) = oneshot::channel();
        let item = GossipItem {
            work: GossipWork::Operation(operation),
            deadline: Instant::now() + Duration::from_secs(5),
            enqueued: Instant::now(),
            reply,
            place: None,
        };
        self.serve_gossip(item, runtime);
        answer.try_recv().expect("the gossip answer is missing")
    }

    /// Holds each rebuild until the returned guard drops.
    #[cfg(test)]
    pub(crate) fn hold_rebuilds_for_test(&self) -> RebuildHold {
        self.rebuild_gate.set(false);
        RebuildHold(Arc::clone(&self.rebuild_gate))
    }

    /// Lets a held rebuild run.
    #[cfg(test)]
    pub(crate) fn open_rebuilds_for_test(&self) {
        self.rebuild_gate.set(true);
    }

    /// Told when a rebuild finishes.
    #[cfg(test)]
    pub(crate) fn watch_rebuilds_for_test(&mut self) -> std::sync::mpsc::Receiver<()> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.rebuild_watch = Some(tx);
        rx
    }

    /// Installs each rebuild that finished.
    #[cfg(test)]
    pub(crate) fn install_rebuilds_for_test(&mut self, runtime: &Handle) {
        while let Ok(done) = self.rebuild_rx.try_recv() {
            self.install_rebuilt(done, runtime);
        }
    }

    /// Rebuilds that started.
    #[cfg(test)]
    pub(crate) fn rebuilds_started_for_test(&self) -> u64 {
        self.rebuild_started
    }

    /// `true` if a failed rebuild of `root` is remembered.
    #[cfg(test)]
    pub(crate) fn rebuild_failed_for_test(&self, root: Root) -> bool {
        self.rebuild_failed.contains(&root)
    }

    /// The gossip check of `operation`, as [`Self::serve_gossip`] runs it.
    #[cfg(test)]
    pub(crate) fn check_operation_for_test(
        &mut self,
        operation: Operation<E>,
        runtime: &Handle,
    ) -> GossipAnswer {
        let now_ms = u64::try_from((self.clock)()).unwrap_or(u64::MAX);
        let check = |core: &mut Self| {
            let (seen, config) = (&core.seen, &core.config);
            let view = HeadView {
                store: &core.store,
                head: core.head.block_root,
                statuses: &core.statuses,
                committees: RefCell::new(&mut core.committees),
                walks: RefCell::new(&mut core.walks),
                runtime,
            };
            operation.check(seen, &view, now_ms, config)
        };
        let answer = check(self);
        let work = GossipWork::Operation(operation);
        if self.gossip_needs_state(&work, &answer) {
            self.ensure_gossip_states(&work);
            let GossipWork::Operation(operation) = work else {
                return answer;
            };
            let check = |core: &mut Self| {
                let (seen, config) = (&core.seen, &core.config);
                let view = HeadView {
                    store: &core.store,
                    head: core.head.block_root,
                    statuses: &core.statuses,
                    committees: RefCell::new(&mut core.committees),
                    walks: RefCell::new(&mut core.walks),
                    runtime,
                };
                operation.check(seen, &view, now_ms, config)
            };
            check(self)
        } else {
            answer
        }
    }

    /// The gossip check of `envelope`, as [`Self::serve_gossip`] runs it.
    #[cfg(test)]
    pub(crate) fn check_envelope_for_test(
        &mut self,
        envelope: &SignedExecutionPayloadEnvelope<E>,
    ) -> GossipAnswer {
        let wire = Mutex::new(Vec::new());
        let answer = self.check_envelope(envelope, &wire);
        let root = envelope.message.beacon_block_root;
        let missing = self.store.block(root).is_some() && self.store.block_state(root).is_none();
        if missing && matches!(answer, Ok(Verdict::Reject(RejectReason::BlockNotValid(_)))) {
            self.ensure_block_state(root);
            self.check_envelope(envelope, &wire)
        } else {
            answer
        }
    }

    /// Keeps the committees of `epoch` of `state`, so a gossip check of a vote can run.
    #[cfg(test)]
    pub(crate) fn keep_committees_for_test(&mut self, state: &BeaconState<E>, epoch: Epoch) {
        self.committees
            .get(state, epoch, For::Message, |shuffle| shuffle());
    }

    /// Rebuilds the target state of each vote whose slot is over.
    fn ensure_vote_targets(&mut self) {
        let roots: Vec<Root> = self
            .votes
            .due_targets(&self.store)
            .into_iter()
            .map(|target| target.root)
            .collect();
        for root in roots {
            self.ensure_block_state(root);
        }
    }

    /// Registers [`Self::restore_stats`] in `registry`.
    pub fn register_restore_metrics(&self, registry: &mut Registry) {
        self.restore_stats.register(registry);
    }

    /// The same core that gets the deposit verdicts of each import from `verifier`. Without one,
    /// a block that needs the verdict of a well-formed deposit is IGNORE
    /// ([`deposits`]).
    #[must_use]
    pub fn with_deposit_verifier(mut self, verifier: Arc<dyn DepositVerifier>) -> Self {
        self.deposits.set_verifier(verifier);
        self
    }

    /// The same core that publishes each later finalized registry to `feeds`.
    #[must_use]
    pub fn with_key_feeds(mut self, feeds: KeyFeeds) -> Self {
        self.key_feeds = Some(feeds);
        self
    }

    /// The same core with `check` as the data availability check of each envelope import.
    #[must_use]
    pub fn with_data_availability(
        mut self,
        check: impl DataAvailabilityCheck + Send + 'static,
    ) -> Self {
        self.data = Some(Box::new(check));
        // A static check has no watch. A later [`Self::with_column_fetch`] sets one.
        self.columns = None;
        self.statuses_watch = None;
        self
    }

    /// The same core with `fetch` as the data availability check, and with its status watch.
    /// A change of that watch releases the parked envelopes. The core tells `fetch` of each block that it
    /// imports, of each new head, of each block whose payload another one needs, and of each payload that
    /// is verified. Call it before [`Self::spawn`]. [`Self::with_data_availability`] replaces the check and
    /// drops the watch.
    #[must_use]
    pub fn with_column_fetch(mut self, fetch: ColumnFetch) -> Self {
        self.statuses_watch = Some(fetch.statuses());
        self.columns = Some(fetch.clone());
        self.data = Some(Box::new(fetch));
        self
    }

    /// The same core that tells `lost` the block root and the slot of each block whose envelope must
    /// come by root. That is a block on whose FULL payload another block builds, one of an import
    /// ([`Outcome::ParentPayloadUnverified`]) or one of gossip with a valid signature
    /// ([`IgnoreReason::ParentPayloadNotVerified`]), while the core has no envelope of it: one that
    /// gossip never brought, or that came before its block or before a restart. And it is a block whose
    /// accepted envelope the core could not keep until a verdict on the payload: past
    /// [`MAX_IMPORT_TRIES`](super::MAX_IMPORT_TRIES) or
    /// [`MAX_PARKED_AGE_SLOTS`](super::MAX_PARKED_AGE_SLOTS), past a cap of the park, or because the
    /// EL refuses that envelope and not the payload. A later gossip copy does not come or is IGNORE.
    /// The block is in fork choice, and its payload is not verified and not known as INVALID. Each
    /// block is told once. The anchor is told at the start of the core too, if it is the head and the
    /// core has no envelope of it, and it can be told again: it is not after finality.
    /// `lost` runs on the core thread, so it must not wait.
    #[must_use]
    pub fn with_lost_envelopes(mut self, lost: impl Fn(Root, Slot) + Send + 'static) -> Self {
        self.lost_hook = Some(Box::new(lost));
        self
    }

    /// The same core that has `envelope` for the payload of its anchor, as the provider of the anchor
    /// gave it or as the disk kept it. Nothing of it is trusted: the core imports it in a turn of its
    /// own (see [The anchor payload](crate::core::actor#the-anchor-payload)). Nothing if the core does
    /// not wait for that payload. Call it after the restore of fork choice.
    #[must_use]
    pub fn with_anchor_envelope(mut self, envelope: SignedExecutionPayloadEnvelope<E>) -> Self {
        let root = envelope.message.beacon_block_root;
        match self.waiting_anchor() {
            Some(anchor) if anchor == root => {
                let proposer = self.proposer_of(&envelope);
                self.park.hold_unverified(envelope, proposer, Wait::Turn);
            }
            Some(_) => {
                let why = format!("the envelope is of block {root}");
                self.anchor.alert("other block", &why);
            }
            None => {}
        }
        self
    }

    /// The same core with `engine` as the newPayload call of each envelope import.
    #[must_use]
    pub fn with_engine(mut self, engine: impl NewPayload<E> + 'static) -> Self {
        self.engine = Some(Arc::new(engine));
        self
    }

    /// The same core where each newPayload call has `timeout` for the EL's verdict, off the core
    /// thread: the core does not wait for it. A call starts only if its send-by, for that wait, is
    /// before the next slot start ([`new_payload_send_by`]). `NewPayloadClient` keeps its own wait,
    /// [`DEFAULT_ENGINE_TIMEOUT`], so with a shorter `timeout` it can send a call after that.
    #[must_use]
    pub fn with_engine_timeout(mut self, timeout: Duration) -> Self {
        self.engine_timeout = timeout;
        self
    }

    /// The same core with `edit` applied to its fork choice store. A test seam that stands for
    /// the handlers of the store (`fork_choice::testing`), for example for an anchor whose
    /// envelope cannot verify. The head follows at the next commit, envelope import or slot start.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_fork_choice(mut self, edit: impl FnOnce(&mut Store<E>)) -> Self {
        edit(&mut self.store);
        self
    }

    /// The same core after `update` of its fast confirmation, on its fork choice store. A test seam that
    /// stands for the update of a slot.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_confirmation(
        mut self,
        update: impl FnOnce(&Store<E>, &mut FastConfirmation),
    ) -> Self {
        update(&self.store, &mut self.confirmation);
        self
    }

    /// The fast confirmation rule.
    #[cfg(feature = "test-hooks")]
    pub fn confirmation(&self) -> &FastConfirmation {
        &self.confirmation
    }

    /// The same core that sends each forkchoiceUpdated to `sink`, with `custody_columns` (the
    /// SSZ `CustodyColumnBits` of the advertised custody group count:
    /// [`forkchoice_custody_bits`](crate::da::custody::Custody::forkchoice_custody_bits)).
    #[must_use]
    pub fn with_forkchoice_sink(
        mut self,
        sink: impl ForkchoiceSink + 'static,
        custody_columns: [u8; CUSTODY_COLUMN_BYTES],
    ) -> Self {
        self.sink = Some(Box::new(sink));
        self.custody = watch::channel(custody_columns).1;
        self
    }

    /// The same core that reads the `custody_columns` of each forkchoiceUpdated from `custody`, in
    /// place of those of [`Self::with_forkchoice_sink`]. New ones go out with the next head.
    #[must_use]
    pub fn with_custody(mut self, custody: watch::Receiver<[u8; CUSTODY_COLUMN_BYTES]>) -> Self {
        self.custody = custody;
        self
    }

    /// The same core with `clock` (Unix milliseconds) as its wall clock, in place of the system
    /// clock and its rule for a step ahead (`core/clock.rs`).
    #[must_use]
    pub fn with_clock(mut self, clock: UnixClock) -> Self {
        self.clock = clock;
        self
    }

    /// The same core with `hook` as its walk hook, in place of an earlier one. A test seam: in
    /// a walk over empty slots (see [`advance`](super::advance)), the core thread runs `hook`
    /// with the slot of the walk state before each check of the deadline and of the caller,
    /// and once after the walk. So it runs before the walk, at each epoch boundary after the
    /// walk keeps its state, and before the check of the proposer.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_walk_hook(mut self, hook: impl Fn(Slot) + Send + Sync + 'static) -> Self {
        self.hooks.walk = Some(Box::new(hook));
        self
    }

    /// The same core whose tick advances at most `slots` slots in one turn.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_tick_cap_slots(mut self, slots: u64) -> Self {
        self.hooks.tick_cap_slots = Some(slots);
        self
    }

    /// The same core whose tick fails, without moving the store, once the store time is at
    /// least `at`. `failed` counts those failures.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_failing_tick(mut self, at: Arc<AtomicU64>, failed: Arc<AtomicU64>) -> Self {
        self.hooks.fail_tick_at = Some(at);
        self.hooks.failed_ticks = Some(failed);
        self
    }

    /// Parks `envelope` with no signature check, so a test can show that a verified copy replaces
    /// it.
    #[cfg(feature = "test-hooks")]
    pub fn plant_unverified_envelope(&mut self, envelope: SignedExecutionPayloadEnvelope<E>) {
        self.park.hold_unverified(envelope, 0, Wait::Data);
    }

    /// The same core whose park drops the oldest envelope once `cap` are held.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_park_cap(mut self, cap: usize) -> Self {
        self.park.set_cap(cap);
        self
    }

    /// Parks a verified `envelope` for `proposer`. `false` when a cap refuses it.
    #[cfg(feature = "test-hooks")]
    pub fn park_verified(
        &mut self,
        envelope: SignedExecutionPayloadEnvelope<E>,
        proposer: ValidatorIndex,
    ) -> bool {
        let kept = Kept::accepted(Arc::new(envelope));
        self.park.insert(&kept, proposer, Wait::Data, |_| true) == Admit::Take
    }

    /// `true` when a verified envelope of `root` is parked.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn envelope_is_parked(&self, root: &Root) -> bool {
        self.park.contains_verified(root)
    }

    /// The proposer key the park would use for `envelope`.
    #[cfg(feature = "test-hooks")]
    pub fn parked_proposer(&self, envelope: &SignedExecutionPayloadEnvelope<E>) -> ValidatorIndex {
        self.proposer_of(envelope)
    }

    /// The same core that keeps `state` as the state of a walk from the parent `parent_root` at
    /// the last slot of epoch `epoch - 1` (see [`advance`](super::advance)), in place of an
    /// earlier one. A test seam: a later walk from that parent can start from `state`, as from a
    /// state that a walk kept.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_advanced_state(
        mut self,
        parent_root: Root,
        epoch: Epoch,
        state: BeaconState<E>,
    ) -> Self {
        self.advanced.insert(parent_root, epoch, state);
        self
    }

    /// The same core, which tells its head, its imports and its finality to `publisher`
    /// ([`publish`](super::publish)), first the head that it has now. Call it after
    /// [`Self::with_import_store`], and after the restore of fork choice: a replay publishes nothing.
    ///
    /// # Errors
    ///
    /// The stamp of the import store cannot be read.
    pub fn with_publisher(
        mut self,
        publisher: Publisher,
    ) -> Result<Self, crate::import::store::StoreError> {
        if let Some(imports) = &self.imports {
            publisher.resume(imports)?;
        }
        self.publisher = Some(publisher);
        self.note_finality();
        self.announce();
        Ok(self)
    }

    /// The head (see [Fork choice](#fork-choice)).
    pub fn head(&self) -> Head {
        self.head
    }

    /// The fork choice store.
    pub fn fork_choice(&self) -> &Store<E> {
        &self.store
    }

    /// The arguments of the last forkchoiceUpdated the core sent.
    pub fn forkchoice_sent(&self) -> Option<ForkchoiceArgs> {
        self.sent
    }

    /// The post-state of block `block_root`, if the LRU of the core holds it as a pre-state. The
    /// fork choice store can hold it too (see [Seen roots](#seen-roots)).
    pub fn state(&self, block_root: &Root) -> Option<&BeaconState<E>> {
        self.snapshots.peek(block_root)
    }

    /// The number of shuffles that the imports ran on the core thread, because the committees that
    /// they needed were not there (`core/committees.rs`).
    pub fn import_shuffles(&self) -> usize {
        self.caches.shuffles()
    }

    /// Gets the missing deposit verdicts of `sets` by `deadline`, before the core runs. The
    /// calling thread waits for them.
    pub(crate) fn prefetch_deposits(
        &mut self,
        sets: Vec<state_transition::SignatureSet>,
        runtime: &Handle,
        deadline: Instant,
    ) {
        self.deposits.fetch(sets, runtime, deadline);
    }

    /// The deposit verdict of `set` that the core has. `None` if it is missing.
    pub fn deposit_verdict(&self, set: &state_transition::SignatureSet) -> Option<bool> {
        self.deposits.verdict(set).ok()
    }

    /// The number of votes of gossip and of blocks that fork choice never got (`core/votes.rs`).
    pub fn dropped_votes(&self) -> u64 {
        self.votes.dropped()
    }

    /// The number of pre-states the core holds, the anchor included.
    pub fn pre_states(&self) -> usize {
        self.snapshots.len()
    }

    /// `true` if the core keeps a refusal of block `block_root`, for one signature or for each
    /// (see [Seen roots](#seen-roots)).
    pub fn is_refused(&self, block_root: &Root) -> bool {
        self.refused.contains(block_root)
    }

    /// The keys of the valid gossip messages (see [Gossip](#gossip)).
    pub fn seen(&self) -> &Seen {
        &self.seen
    }

    /// `true` if the core committed block `block_root`, or it is the anchor.
    pub fn is_committed(&self, block_root: &Root) -> bool {
        self.committed.contains(block_root)
    }

    /// `true` if the payload of block `block_root` is verified and the LRU holds the pre-state of
    /// that block (see [Fork choice](#fork-choice)).
    pub fn payload_verified(&self, block_root: &Root) -> bool {
        self.snapshots.contains(block_root) && is_payload_verified(&self.store, *block_root)
    }

    /// How many envelopes a full park dropped.
    pub fn envelope_park_dropped(&self) -> u64 {
        self.park.dropped()
    }

    /// The SSZ bytes of the envelopes the park holds.
    pub fn parked_envelope_bytes(&self) -> usize {
        self.park.bytes()
    }

    /// How many envelopes the park holds.
    pub fn parked_envelopes(&self) -> usize {
        self.park.len()
    }

    /// How many blocks wait for the payload of the anchor, at most
    /// [`MAX_HELD_ANCHOR_BLOCKS`](super::MAX_HELD_ANCHOR_BLOCKS).
    pub fn blocks_on_anchor(&self) -> usize {
        self.anchor.held()
    }

    /// How many alerts there were because the payload of the anchor is not verified (see
    /// [The anchor payload](crate::core::actor#the-anchor-payload)).
    pub fn anchor_alerts(&self) -> u64 {
        self.anchor.alerts()
    }

    /// The EL's verdicts that the core recorded, and whether the EL contradicted itself.
    pub fn execution_statuses(&self) -> &ExecutionStatuses {
        &self.statuses
    }

    /// The post-state of block `parent_root` advanced to the last slot of epoch `epoch - 1`, if
    /// the core keeps it (see [`advance`](super::advance)).
    pub fn advanced_state(&self, parent_root: &Root, epoch: Epoch) -> Option<&BeaconState<E>> {
        self.advanced.peek(parent_root, epoch)
    }

    /// Moves the core onto a new OS thread that serves `queue` (see the module docs). Each
    /// VerifyBls call runs on `runtime`, which must keep running (a current-thread runtime must not
    /// block its own thread on the core). The core thread waits only for the call of an envelope import.
    /// The answer to the call of a block import comes back as a later turn (see
    /// [A paused import](crate::core::actor#a-paused-import)), and so does the verdict of a newPayload
    /// call. The thread returns the core once each sender of
    /// `queue` is gone, the queues are empty and no newPayload call is out.
    pub fn spawn<V: BlsVerifier + 'static>(
        self,
        queue: CoreQueue<E>,
        verifier: Arc<V>,
        runtime: Handle,
    ) -> std::io::Result<JoinHandle<Self>> {
        std::thread::Builder::new()
            .name("chain-core".into())
            .spawn(move || self.run(queue, &verifier, &runtime))
    }

    fn run<V: BlsVerifier + 'static>(
        mut self,
        mut queue: CoreQueue<E>,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> Self {
        self.gossip_metrics = queue.metrics.clone();
        // `false` once each sender is gone and the queues are empty: the calls out still land.
        let mut open = true;
        // `true` once that is so for the queues that a paused import leaves open. The others can have items.
        let mut drained = false;
        let mut slot_start = self.next_slot_start(runtime);
        // `true` while the cap on the ticks of a turn leaves the store behind the wall clock.
        let mut behind = false;
        // `true` after a turn of an accepted envelope: an item of the queues goes before the next.
        let mut item_first = false;
        // Before a block needs it: the envelope can take some rounds to come. With a later head, the
        // chain went on without that payload, which can be withheld.
        let head = self.head.block_root;
        if let Some(anchor) = self.waiting_anchor().filter(|anchor| *anchor == head) {
            self.need_payload(anchor);
            self.report_lost();
        }
        while open
            || self.paused.is_some()
            || !self.freed.is_empty()
            || !self.calls.is_empty()
            || !self.retry.is_empty()
            || self.park.has_turn()
        {
            drained &= self.paused.is_some();
            self.shuffle_ahead(runtime);
            let kept = self.park.next_turn(self.room_for_calls());
            // The block of a paused import goes before the update, as each block that waits.
            let confirm = self.is_confirm_due(None) && self.paused.is_none();
            let landing = &mut self.landing;
            let rebuilds = &mut self.rebuild_rx;
            let mut waits = Waits {
                paused: self.paused.as_mut(),
                retry: &mut self.retry,
                freed: &mut self.freed,
                kept,
                item_first,
                confirm,
                statuses: &mut self.statuses_watch,
            };
            let reads = open && !drained;
            let next = next_event(
                landing, rebuilds, &mut waits, &mut queue, reads, slot_start, behind,
            );
            let Some(event) = runtime.block_on(next) else {
                if !open {
                    // No verdict can come: the core holds a sender of them.
                    break;
                }
                if self.paused.is_some() {
                    // The stop: nobody waits for an import of the anchor. The others have a caller.
                    drained = true;
                    self.anchor.drop_imports();
                } else {
                    open = false;
                }
                continue;
            };
            let turn = self.begin_turn();
            // A core that stops does not stay up for another newPayload call.
            let stops = drained || queue.import.is_closed();
            match event {
                Event::Kept(_) => item_first = true,
                Event::Item(_) | Event::Backfill(_) => item_first = false,
                _ => {}
            }
            match event {
                Event::Resume(answer) => self.resume(answer, turn, verifier, runtime),
                Event::Landed(landed) => {
                    self.land(landed, turn);
                    if !stops {
                        self.wake_park(Wake::Call);
                    }
                }
                Event::Rebuilt(done) => self.install_rebuilt(done, runtime),
                Event::SlotStart => {
                    // Before the tick: a slot that starts during it gets a tick of its own.
                    slot_start = self.next_slot_start(runtime);
                    // The timer can end before the wall clock is at the slot start.
                    if self.has_new_slot() {
                        self.refresh();
                    }
                    if let Some(paused) = &mut self.paused {
                        paused.drop_over(now_on(runtime));
                    }
                    if !stops {
                        self.wake_park(Wake::Slot);
                    }
                }
                Event::Item(Item::Import(item)) => {
                    if queue.import.is_closed() {
                        self.anchor.drop_imports();
                    }
                    self.answer_import(item, turn, verifier, runtime);
                }
                Event::Kept(root) => self.try_envelope(root, verifier, runtime),
                Event::Confirm => self.confirm(),
                Event::DataReady if stops => {}
                Event::DataReady => self.wake_park(Wake::Data),
                Event::Item(Item::Envelope(item)) => {
                    self.answer_envelope(item, turn, verifier, runtime);
                }
                Event::Item(Item::Gossip(GossipQueued::Item(item))) => {
                    let item = match &mut self.paused {
                        Some(paused) => paused.wait(item, now_on(runtime)),
                        None => Some(item),
                    };
                    if let Some(item) = item {
                        self.serve_gossip(*item, runtime);
                    }
                }
                #[cfg(feature = "test-hooks")]
                Event::Item(Item::Gossip(GossipQueued::Empty(reply))) => {
                    answer(reply, turn, Outcome::Ignored("an empty gossip item".into()));
                }
                Event::Backfill(item) => self.store_backfill(item),
            }
            self.settle_anchor(stops || queue.import.is_closed());
            self.report_lost();
            behind = self.is_behind(behind);
        }
        self
    }

    /// Stores the blocks of `item` in one transaction ([`crate::import::backfill`]). An error stops no
    /// import: fork choice does not have these blocks.
    fn store_backfill(&mut self, item: BackfillItem) {
        if item.reply.is_closed() {
            return;
        }
        let wrote = (|| {
            if let Some(why) = self.halted() {
                return Err(why.to_owned());
            }
            if let Some(floor) = &self.floor {
                floor.before_part(item.bytes()).map_err(|e| e.to_string())?;
            }
            let imports = self.imports.as_mut().ok_or("the core has no store")?;
            imports
                .write_backfill(&item.blocks, &item.envelopes, item.window_start)
                .map_err(|e| e.to_string())
        })();
        let _ = item.reply.send(wrote);
    }

    /// Starts a turn, and gives its number. Before its item or verdict: the limit of its ticks, the
    /// finalized payload of the table, then the answers of the EL to forkchoiceUpdated calls.
    fn begin_turn(&mut self) -> u64 {
        self.turns += 1;
        let cap = self
            .tick_cap_slots()
            .saturating_mul(self.config.slot_duration_ms());
        self.tick_limit = self.store.time_ms().saturating_add(cap);
        self.note_finality();
        self.fcu_answers();
        self.turns
    }

    /// Imports the block of `item` and answers it in turn `turn`, or holds it, or pauses the import.
    fn answer_import<V: BlsVerifier + 'static>(
        &mut self,
        item: ImportItem<E>,
        turn: u64,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) {
        let steps = Steps::new(self.deadline(runtime));
        self.run_import(item, steps, Vec::new(), turn, verifier, runtime);
    }

    /// The paused import goes on with `answer`, in turn `turn`. `Err` ends it: IGNORE.
    fn resume<V: BlsVerifier + 'static>(
        &mut self,
        answer: Result<Answer, String>,
        turn: u64,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) {
        let Some(Paused {
            item,
            steps,
            waiting,
            ..
        }) = self.paused.take()
        else {
            return;
        };
        match answer {
            Ok(Answer::Proposer(sets, outcome)) => steps.add_proposer(sets, outcome),
            Ok(Answer::Deposits(judged)) => self.deposits.keep_judged(judged),
            Ok(Answer::Block(outcome)) => steps.add_block(outcome),
            Err(why) => {
                self.freed.extend(waiting);
                self.gossip_metrics.imported(item.submitted.elapsed());
                return self::answer(item.reply, turn, Outcome::Ignored(why));
            }
        }
        self.run_import(item, steps, waiting, turn, verifier, runtime);
    }

    /// Runs the import of `item` from its first check, with what `steps` has. If it needs an answer of
    /// cl-verify, it pauses, and `waiting` stays with it. Else, or if the caller is gone, it answers or
    /// holds the block.
    fn run_import<V: BlsVerifier + 'static>(
        &mut self,
        item: ImportItem<E>,
        steps: Steps<E>,
        waiting: Vec<GossipItem<E>>,
        turn: u64,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) {
        let mut waits = None;
        let mut outcome = self.import(&item, &steps, &mut waits, verifier, runtime);
        if let Some(mut call) = steps.take_call() {
            if !item.reply.is_closed() {
                self.paused = Some(Paused {
                    root: steps.root_of(&item.block),
                    item,
                    steps,
                    call,
                    waiting,
                });
                return;
            }
            runtime.block_on(call.end());
            outcome = Outcome::Ignored(CALLER_GONE.into());
        }
        self.freed.extend(waiting);
        let item = match waits {
            Some(block_root) => self.hold(block_root, item),
            None => Some(item),
        };
        if let Some(item) = item {
            if let Outcome::ParentPayloadUnverified { parent_root, .. } = &outcome {
                self.need_payload(*parent_root);
            }
            self.gossip_metrics.imported(item.submitted.elapsed());
            answer(item.reply, turn, outcome);
        }
    }

    /// A block builds on the payload of block `root`, which is not verified. Its envelope must come by
    /// root if the core does not have it, and its columns do not wait for their next round.
    fn need_payload(&mut self, root: Root) {
        self.park.lose(root);
        if self.is_payload_invalid(root) {
            return;
        }
        if let Some((columns, block)) = self.missing_columns(root) {
            columns.needed(block);
        }
    }

    /// The anchor, while the core waits for its payload: it is the finalized block, and its payload is
    /// not verified and not known as INVALID. The genesis block has no envelope.
    fn waiting_anchor(&self) -> Option<Root> {
        let root = self.anchor.root();
        let waits = self.anchor_slot > GENESIS_SLOT
            && !is_payload_verified(&self.store, root)
            && self.store.finalized_checkpoint().root == root
            && !self.is_payload_invalid(root);
        waits.then_some(root)
    }

    /// After a turn, what the anchor needs (`core/anchor.rs`). Once its payload is verified, the blocks
    /// that waited for it are the next to import, but not while the core `stops`: each import can take
    /// some seconds, and the stop has a deadline.
    fn settle_anchor(&mut self, stops: bool) {
        let now = self.wall_slot().unwrap_or(0);
        self.anchor.take_answers(now);
        if let Some(root) = self.waiting_anchor() {
            let is_held = self.anchor.held() > 0;
            let waits = is_held || self.park.waits_for_data(&root);
            let no_data = waits && self.data_gave_up(root);
            self.anchor.note_missing(Missing::Data, no_data, now);
            let has_envelope = self.park.contains(&root) || self.calls.contains_key(&root);
            let no_envelope = is_held && !has_envelope && self.has_data(root);
            return self
                .anchor
                .note_missing(Missing::Envelope, no_envelope, now);
        }
        let root = self.anchor.root();
        let is_final = self.store.finalized_checkpoint().root == root;
        if !is_final || !is_payload_verified(&self.store, root) {
            return self.anchor.clear();
        }
        self.anchor.verified();
        if !stops {
            let released = self.anchor.release(now).into_iter();
            self.retry.extend(released.map(|released| ImportItem {
                block: released.block,
                source: released.source,
                reply: released.reply,
                submitted: Instant::now(),
            }));
        }
    }

    /// `true` if the data of block `root` is not available, and the fetch gave up a round of it or there
    /// is none.
    fn data_gave_up(&self, root: Root) -> bool {
        match &self.columns {
            Some(columns) => columns.is_data_available(root) == DaStatus::Unavailable,
            None => self.data.is_some() && !self.has_data(root),
        }
    }

    /// Tells the operator that `fail` refuses an envelope of the anchor, if `root` is the anchor. An
    /// alert if the envelope is the one `of_provider`, or if the EL calls the payload of the bid INVALID,
    /// which holds whoever sent the envelope. Else a warning: a later copy can be good.
    fn note_refused(&mut self, root: Root, fail: &EnvelopeFail, of_provider: bool) {
        if root != self.anchor.root() || self.anchor_slot == GENESIS_SLOT {
            return;
        }
        let (cause, why) = match fail {
            EnvelopeFail::NotThisOne(Outcome::InvalidEnvelope(bad))
            | EnvelopeFail::Done(Outcome::InvalidEnvelope(bad)) => {
                let cause = match bad {
                    BadEnvelope::Signature(_) => "signature",
                    BadEnvelope::Contents(_) => "contents",
                    BadEnvelope::Payload(_) => "payload",
                };
                (cause, bad.to_string())
            }
            EnvelopeFail::NotThisOne(Outcome::EnvelopeNotTaken(why)) => ("not taken", why.clone()),
            _ => return,
        };
        if of_provider || cause == "payload" {
            self.anchor.alert(cause, &why);
        } else {
            tracing::warn!(anchor = %root, cause, %why, "an envelope of the anchor is refused");
        }
    }

    /// The column fetch and block `root`, if the data of the block is not available. The fetch can have
    /// dropped the block, so it gets the block itself.
    fn missing_columns(&self, root: Root) -> Option<(&ColumnFetch, CommittedBlock)> {
        let columns = self.columns.as_ref()?;
        if columns.is_data_available(root) == DaStatus::Available {
            return None;
        }
        Some((columns, CommittedBlock::of(root, self.store.block(root)?)))
    }

    /// Asks for the committees of the epoch of the head and of the next one, so that their shuffles
    /// run before the votes come, and at the end of the epoch for those that the first import of the
    /// next one needs (`core/committees.rs`). Not for a head before the previous epoch:
    /// a node that catches up needs no committees for gossip.
    fn shuffle_ahead(&mut self, runtime: &Handle) {
        // Late votes, and those whose shuffle ended, do not wait for the next slot start: so they
        // leave before the next shuffle below can push out their committees.
        self.ensure_vote_targets();
        if self.halted().is_none() && self.votes.is_ready(&self.store, &self.committees) {
            self.votes.apply(&mut self.store, &self.committees);
        }
        // The votes of a block can have a target whose committees nobody asked for, also while the
        // node catches up.
        if let Some((target, state)) = self.votes.first_unasked(&self.store, &self.committees) {
            self.committees
                .get(state, target.epoch, For::Message, |shuffle| {
                    runtime.spawn_blocking(shuffle);
                });
        }
        let Some(state) = self.store.block_state(self.head.block_root) else {
            return;
        };
        let epoch = get_current_epoch(state);
        if epoch + 1 < get_current_store_epoch(&self.store) {
            return;
        }
        for epoch in [epoch, epoch + 1] {
            if let Some(made) = self.caches.kept(state, epoch) {
                self.committees.put(state, epoch, made);
            }
            self.committees.get(state, epoch, For::Head, |shuffle| {
                runtime.spawn_blocking(shuffle);
            });
        }
        // A block in the last slot of the epoch ends it, and so does the next epoch.
        let last_slot = E::start_slot_at_epoch(epoch + 1) - 1;
        if state.slot == last_slot || get_current_slot(&self.store) > last_slot {
            let root = self.head.block_root;
            self.committees.get_ahead(state, root, |shuffle| {
                runtime.spawn_blocking(shuffle);
            });
        }
    }

    /// Answers a gossip item (see [Gossip](#gossip)).
    fn serve_gossip(&mut self, item: GossipItem<E>, runtime: &Handle) {
        let GossipItem {
            work,
            deadline,
            enqueued,
            reply,
            place: _place,
        } = item;
        let topic = work.topic();
        let mut accepted = None;
        let mut needs = None;
        let now = now_on(runtime);
        let answer = if now.saturating_duration_since(enqueued) >= GOSSIP_QUEUE_DEADLINE {
            self.gossip_metrics.dropped(topic);
            Err(QUEUE_TOO_OLD)
        } else if now >= deadline {
            self.gossip_metrics.dropped(topic);
            Err(TOO_LATE)
        } else if reply.is_closed() {
            Err(CALLER_GONE)
        } else if let Some(why) = self.halted() {
            Err(why)
        } else {
            let now_ms = u64::try_from((self.clock)()).unwrap_or(u64::MAX);
            let check = |core: &mut Self, work: &GossipWork<E>| {
                if let GossipWork::Envelope { envelope, wire } = work {
                    return core.check_envelope(envelope, wire);
                }
                let (seen, config) = (&core.seen, &core.config);
                let view = HeadView {
                    store: &core.store,
                    head: core.head.block_root,
                    statuses: &core.statuses,
                    committees: RefCell::new(&mut core.committees),
                    walks: RefCell::new(&mut core.walks),
                    runtime,
                };
                match work {
                    GossipWork::Check(block) => {
                        let blobs =
                            |epoch: Epoch| config.get_blob_parameters(epoch).max_blobs_per_block;
                        Ok(validate_beacon_block_gossip(
                            seen, &view, block, now_ms, &blobs,
                        ))
                    }
                    GossipWork::Operation(operation) => {
                        operation.check(seen, &view, now_ms, config)
                    }
                    GossipWork::Column {
                        sidecar,
                        subnet_id,
                        commitments,
                    } => Ok(check_column(
                        seen,
                        &view,
                        sidecar,
                        (now_ms, *subnet_id),
                        commitments,
                    )),
                    GossipWork::Envelope { .. }
                    | GossipWork::Commit(_, _)
                    | GossipWork::Admit { .. } => {
                        Err("the gossip check of this item is not a read of the store")
                    }
                }
            };
            match &work {
                GossipWork::Commit(seen_key, _) => {
                    let verdict = self.seen.resolve(seen_key.clone(), Ok(true));
                    if let Verdict::Ignore(IgnoreReason::ParentPayloadNotVerified(parent)) = verdict
                    {
                        needs = Some(parent);
                    }
                    Ok(verdict)
                }
                GossipWork::Admit { seen_key, envelope } => {
                    self.admit_envelope(seen_key.clone(), Arc::clone(envelope))
                }
                _ => {
                    let answer = check(self, &work);
                    if self.gossip_needs_state(&work, &answer) {
                        self.queue_gossip_rebuild(&work, runtime);
                    }
                    answer
                }
            }
        };
        if let (GossipWork::Commit(_, effect), Ok(Verdict::Accept)) = (work, &answer) {
            accepted = effect;
        }
        // The answer first: it has a deadline.
        let _ = reply.send(missing_state_ignores(answer));
        if let Some(parent) = needs {
            self.need_payload(parent);
        }
        match accepted {
            Some(Effect::Import(block)) => self.start_import(block),
            Some(Effect::Slashing(slashing)) => slashing.apply(&mut self.store),
            Some(Effect::Vote(vote)) => self.votes.hold(*vote),
            Some(Effect::SingleVote(vote)) => self.votes.hold_single(*vote),
            Some(Effect::PtcVote(vote)) => self.votes.apply_ptc(&vote, &mut self.store),
            None => {}
        }
    }

    /// Starts the import of a block that this turn accepted, at the start of its slot: gossip takes a
    /// block up to 500 ms before it, and an import does not.
    fn start_import(&self, block: AcceptedBlock) {
        let slot_ms = u128::from(self.config.slot_duration_ms());
        let start = u128::from(self.genesis_time) * 1000 + u128::from(block.slot) * slot_ms;
        let start = SlotStart::new(start, Arc::clone(&self.clock));
        if block.start.send(start).is_err() {
            tracing::info!(
                slot = block.slot,
                "the stop came before the import of an accepted block of gossip"
            );
        }
    }

    /// `true` if the block `block_root` can wait for the payload of its parent. If the parent is the
    /// anchor and no newPayload call is out for it, [`Anchor::has_place`] says so. Else one is out, the
    /// block does not wait already, and it has a place ([`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`],
    /// [`MAX_HELD_BLOCKS`]). A block whose caller stopped waiting is IGNORE after the verdict, so it has
    /// no place here: the same block can come from another caller.
    fn can_wait(&self, block_root: Root, block: &SignedBeaconBlock<E>) -> bool {
        let parent = block.message.parent_root;
        if !self.calls.contains_key(&parent) {
            return self.waiting_anchor() == Some(parent)
                && self.anchor.has_place(block_root, block);
        }
        let (mut held, mut of_proposer) = (0, 0);
        for (root, item) in self.calls.values().flat_map(|call| &call.held) {
            if item.reply.is_closed() {
                continue;
            }
            if *root == block_root {
                return false;
            }
            held += 1;
            of_proposer += usize::from(proposal(&item.block) == proposal(block));
        }
        of_proposer < MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT && held < MAX_HELD_BLOCKS
    }

    /// Holds `item`, the block `block_root`, for the verdict of the newPayload call that is out
    /// for the payload it builds on (see [Envelope import](#envelope-import)). Its import found a
    /// place for it ([`Self::can_wait`]) and then its proposer signature valid. Only this thread
    /// takes places, so that place is still free. `item` is given back if no such call is out. Then its
    /// parent is the anchor, which keeps the block ([`Anchor::hold`]), and its caller does not wait.
    fn hold(&mut self, block_root: Root, item: ImportItem<E>) -> Option<ImportItem<E>> {
        for call in self.calls.values_mut() {
            call.held.retain(|(_, item)| !item.reply.is_closed());
        }
        let parent = item.block.message.parent_root;
        let Some(call) = self.calls.get_mut(&parent) else {
            if self.waiting_anchor() == Some(parent) {
                let block = Arc::clone(&item.block);
                self.anchor.hold(block_root, block, item.source.clone());
            }
            return Some(item);
        };
        call.held.push((block_root, item));
        None
    }

    /// Starts the newPayload call of `signed` off the core thread (see
    /// [Envelope import](#envelope-import)). The call runs on `runtime`, with the engine wait,
    /// and its verdict comes back to the core as a later turn, which tells `owner`.
    fn send_new_payload(
        &mut self,
        signed: Arc<SignedExecutionPayloadEnvelope<E>>,
        start: Start<E>,
        owner: Owner,
        runtime: &Handle,
    ) {
        let bytes = match owner {
            Owner::Caller(..) => signed.ssz_bytes_len(),
            Owner::Core => 0,
        };
        let envelope = &signed.message;
        let root = envelope.beacon_block_root;
        let call = Call {
            envelope: Arc::clone(&signed),
            hash: envelope.payload.block_hash,
            parent: envelope.payload.parent_hash,
            owner,
            bytes,
            held: Vec::new(),
        };
        self.calls.insert(root, call);
        let Start { bid, engine, room } = start;
        let mut landing = Landing {
            root,
            verdict: ElVerdict::NotVerified(Reason::Timeout),
            room: Some(room),
        };
        let wait = self.engine_timeout;
        runtime.spawn(async move {
            let call = engine.new_payload(&signed.message, &bid);
            if let Ok(verdict) = tokio::time::timeout(wait, call).await {
                landing.answered(verdict);
            }
        });
    }

    /// The verdict of the newPayload call of block `landed.root`, back on the core thread in
    /// turn `turn`: it is applied ([`Self::apply`]), and the caller of its envelope gets the answer.
    /// An accepted envelope without a verdict stays with the core ([`Self::keep_envelope`]). Each block
    /// that waited for it is tried again in a later turn, after the verdicts that landed too.
    fn land(&mut self, landed: Landed, turn: u64) {
        let Some(call) = self.calls.remove(&landed.root) else {
            return;
        };
        let applied = self.apply(landed.root, &call, &landed.verdict);
        let of_provider =
            matches!(call.owner, Owner::Core) && !self.park.contains_verified(&landed.root);
        match &applied {
            // Also the copy that waited for the call of a direct import.
            Ok(_) => self.park.finish(&landed.root),
            Err(fail) => self.note_refused(landed.root, fail, of_provider),
        }
        match call.owner {
            // Applied also if the caller stopped waiting: the verdict is the EL's.
            Owner::Caller(reply, _decoding) => {
                answer(reply, turn, applied.unwrap_or_else(EnvelopeFail::outcome));
            }
            Owner::Core => {
                if let Err(fail) = applied {
                    self.keep_envelope(&landed.root, &fail);
                }
            }
        }
        self.retry
            .extend(call.held.into_iter().map(|(_, item)| item));
    }

    /// Applies `verdict`, the EL's answer to the newPayload call `call` of the envelope of block
    /// `root`, fail closed (see [Envelope import](#envelope-import)). The only writer of the
    /// table and of the payloads of the store here is the core thread.
    fn apply(
        &mut self,
        root: Root,
        call: &Call<E>,
        verdict: &ElVerdict,
    ) -> Result<Outcome, EnvelopeFail> {
        // No verdict counts after the latch: not VALID, SYNCING or ACCEPTED, not INVALID, and
        // not a timeout. Nothing is recorded.
        if let Some(why) = self.halted() {
            self.drop_waiting_envelopes();
            return Err(EnvelopeFail::Done(Outcome::Ignored(why.into())));
        }
        let walk = match verdict {
            ElVerdict::Invalid {
                latest_valid_hash: Some(lvh),
            } => Some((root, *lvh)),
            _ => None,
        };
        let import = record(&mut self.statuses, call.hash, call.parent, verdict);
        // The answer that set it is refused too. Else a payload this verdict made `Invalid`
        // leaves the store, and the head follows. A parked envelope must not import later.
        if self.reconcile(walk) {
            return Err(EnvelopeFail::Done(Outcome::Ignored(
                EL_CONTRADICTION.into(),
            )));
        }
        if import == PayloadImport::Refused {
            let hash = call.hash;
            let why = format!("the EL's answer {verdict:?} does not import payload {hash}");
            let invalid = format!("the EL answered INVALID for payload {hash}");
            return Err(match verdict {
                // This payload does not hash to the `block_hash` that it claims.
                ElVerdict::Invalid {
                    latest_valid_hash: None,
                } => EnvelopeFail::NotThisOne(Outcome::InvalidEnvelope(BadEnvelope::Contents(
                    invalid,
                ))),
                ElVerdict::Invalid { .. } => {
                    EnvelopeFail::Done(Outcome::InvalidEnvelope(BadEnvelope::Payload(invalid)))
                }
                // After VALID or SYNCING it is the table that refuses: the payload, or the one it
                // builds on, is `Invalid`. So no envelope of the block imports.
                ElVerdict::Valid | ElVerdict::Optimistic if self.is_payload_invalid(root) => {
                    EnvelopeFail::Done(Outcome::InvalidEnvelope(BadEnvelope::Payload(why)))
                }
                ElVerdict::Valid | ElVerdict::Optimistic => {
                    EnvelopeFail::Done(Outcome::EnvelopeNotTaken(why))
                }
                ElVerdict::NotVerified(reason) if reason.is_permanent() => {
                    tracing::warn!(%root, %why, "the EL does not take this envelope");
                    EnvelopeFail::NotThisOne(Outcome::EnvelopeNotTaken(why))
                }
                ElVerdict::NotVerified(_) => EnvelopeFail::NoVerdict(Outcome::Ignored(why)),
            });
        }
        // No second call starts for a block while one is out, so this does not happen. A
        // payload already verified changes nothing.
        if is_payload_verified(&self.store, root) {
            return Err(EnvelopeFail::Done(Outcome::Ignored(format!(
                "the payload of block {root} is already verified"
            ))));
        }
        // The status can flip while BLS or newPayload is out. Pending is not available.
        if self
            .data
            .as_deref()
            .is_none_or(|data| data.is_data_available(root) != DataAvailability::Available)
        {
            return Err(EnvelopeFail::NoData);
        }
        // The store can have moved on while the call was out: a block that a prune dropped, or
        // that is no longer on the finalized chain, gets no payload.
        // Before the tick below, so that the head of that tick counts the payload.
        if let Err(e) = insert_verified_payload(&mut self.store, root) {
            return Err(EnvelopeFail::Done(Outcome::Ignored(refused(e))));
        }
        // Tick and the post-tick checks before the verdict frame. The head and its
        // forkchoiceUpdated follow only after that frame is durable.
        let prepared = self.prepare_fork_choice();
        // That tick can set it, and then there is no head for the payload.
        if self.statuses.el_contradiction() {
            self.drop_waiting_envelopes();
            fork_choice::remove_verified_payload(&mut self.store, root);
            return Err(EnvelopeFail::Done(Outcome::Ignored(
                EL_CONTRADICTION.into(),
            )));
        }
        // It can also finalize a chain without the block, and then the payload does not count. The
        // store can still hold the block: its prune can wait.
        if !on_finalized_chain(&self.store, root) {
            fork_choice::remove_verified_payload(&mut self.store, root);
            if prepared {
                self.publish_head();
            }
            return Err(EnvelopeFail::Done(Outcome::Ignored(format!(
                "block {root} is not on the finalized chain"
            ))));
        }
        // The row of the envelope, then the verdict as the next `import.log` frame: a frame names no
        // payload that the disk refused.
        let kept = self
            .store_envelope(&call.envelope)
            .and_then(|()| self.persist_payload_verdict(root, verdict));
        if let Err(err) = kept {
            fork_choice::remove_verified_payload(&mut self.store, root);
            // The tick already ran. The head it would have published counted this payload.
            if prepared {
                self.publish_head();
            }
            return Err(EnvelopeFail::NoVerdict(Outcome::Ignored(err)));
        }
        if prepared {
            self.publish_head();
        }
        if let Some(columns) = &self.columns {
            columns.verified(root);
        }
        Ok(Outcome::PayloadVerified { block_root: root })
    }

    /// Stores `signed`, whose payload the EL permits, with the branch that its payload is on, if the
    /// free space has room for it (see [`envelopes`]). `Err` says why it is not on disk. A refusal of
    /// the disk budget is `Ok`: the payload counts, and its envelope is not stored.
    fn store_envelope(&mut self, signed: &SignedExecutionPayloadEnvelope<E>) -> Result<(), String> {
        let ssz = signed.as_ssz_bytes();
        if let Some(floor) = &self.floor {
            floor
                .before_write(ssz.len() as u64)
                .map_err(|e| e.to_string())?;
        }
        let root = signed.message.beacon_block_root;
        let branch = self.payload_branch(root, signed.message.payload.slot_number);
        let Some(imports) = self.imports.as_mut() else {
            return Ok(());
        };
        imports
            .write_envelope(&ssz, branch, self.disk_budget.as_deref())
            .map_err(|e| e.to_string())
    }

    /// The branch of the payload of block `root` at `slot`, for the disk budget. It is canonical if
    /// the chain of the head has the block and does not build on its EMPTY node. The head is the one
    /// before this payload: its own payload does not move it off its block.
    fn payload_branch(&self, root: Root, slot: Slot) -> DiskBranch {
        let finalized = self.finalized_block().map(|(slot, _)| slot);
        if finalized.is_some_and(|finalized| slot <= finalized) {
            return DiskBranch::Finalized;
        }
        let head = ForkChoiceNode {
            root: self.head.block_root,
            payload_status: fork_choice::PayloadStatus::Pending,
        };
        match get_ancestor(&self.store, head, slot) {
            Ok(node)
                if node.root == root
                    && node.payload_status != fork_choice::PayloadStatus::Empty =>
            {
                DiskBranch::Canonical
            }
            _ => DiskBranch::Side,
        }
    }

    /// The slot and the root of the block of the finalized checkpoint. `None` if the store has
    /// forgotten it.
    fn finalized_block(&self) -> Option<(Slot, Root)> {
        let root = self.store.finalized_checkpoint().root;
        Some((self.store.block_or_dropped(root)?.slot, root))
    }

    /// Appends a `Full` verdict frame for `root`. `Valid` and `Optimistic` only. No disk is a
    /// no-op. The block frame is already in the log; this one does not import it again.
    fn persist_payload_verdict(&mut self, root: Root, verdict: &ElVerdict) -> Result<(), String> {
        let el = match verdict {
            ElVerdict::Valid => crate::persist::durable::ElStatus::Valid,
            ElVerdict::Optimistic => crate::persist::durable::ElStatus::Optimistic,
            _ => return Ok(()),
        };
        let slot = self
            .store
            .block(root)
            .map(|block| block.slot)
            .ok_or_else(|| format!("block {root} is not in fork choice"))?;
        let Some(imports) = self.imports.as_mut() else {
            return Ok(());
        };
        imports
            .record_payload(root, slot, el)
            .map_err(|err| err.to_string())
    }

    /// [`Outcome::ParentPayloadUnverified`] if `block` builds on the FULL payload of its parent and
    /// that payload is not verified. `None` without a pre-state of the parent.
    fn unverified_parent(&self, block: &SignedBeaconBlock<E>) -> Option<Outcome> {
        let parent_root = block.message.parent_root;
        let state = pre_state(&self.snapshots, &self.store, &parent_root)?;
        let bid = &block.message.body.signed_execution_payload_bid.message;
        // The store alone: `payload_verified` is `false` for a parent that the LRU dropped.
        let unverified = bid.parent_block_hash == state.latest_execution_payload_bid.block_hash
            && !is_payload_verified(&self.store, parent_root);
        unverified.then_some(Outcome::ParentPayloadUnverified {
            parent_root,
            parent_slot: state.latest_block_header.slot,
        })
    }

    /// Imports `block` and commits it only if it imports (see the module docs). `reply` is the
    /// answer channel of the import: once it is closed, the import stops at the next check. Sets
    /// `waits` to the block root if the block can wait for a newPayload call that is out: the
    /// outcome is its answer only if it does not.
    fn import<V: BlsVerifier + 'static>(
        &mut self,
        item: &ImportItem<E>,
        steps: &Steps<E>,
        waits: &mut Option<Root>,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> Outcome {
        let ImportItem {
            block,
            source,
            reply,
            submitted: _,
        } = item;
        let deadline = steps.deadline();
        if let Some(why) = self.halted() {
            return Outcome::Ignored(why.into());
        }
        let bid = &block.message.body.signed_execution_payload_bid.message;
        // Only the payload that the block builds on: `on_block` has no rule for `bid.block_hash`.
        // The payload of this block can be INVALID, and then the block has only its EMPTY node.
        let hash = bid.parent_block_hash;
        if self.statuses.status(&hash) == Some(ExecutionStatus::Invalid) {
            return self.unverified_parent(block).unwrap_or_else(|| {
                Outcome::Ignored(format!("the EL found payload {hash} of the parent INVALID"))
            });
        }
        if self.gate.is_none() {
            return Outcome::Ignored("no payload gate is set".into());
        }
        if self.imports.is_none() {
            return Outcome::Ignored(NO_IMPORT_STORE.into());
        }
        // Before the slot checks: a batch that comes again can start below a newer finality.
        let block_root = steps.root_of(block);
        if self.committed.contains(&block_root) {
            return Outcome::AlreadyImported { block_root };
        }
        let slot = block.message.slot;
        if let Err(why) = self.check_slot(slot) {
            return Outcome::Ignored(why);
        }
        let finalized_slot = E::start_slot_at_epoch(self.store.finalized_checkpoint().epoch);
        if slot <= finalized_slot {
            return Outcome::Ignored(format!(
                "block slot {slot} is not after the finalized slot {finalized_slot}"
            ));
        }
        if let Some(refused) = self.refused.get(&block_root, &block.signature) {
            return refused.clone();
        }
        let parent = block.message.parent_root;
        self.ensure_block_state(parent);
        let Some(gate) = self.gate.as_deref() else {
            return Outcome::Ignored("no payload gate is set".into());
        };
        // A peek: the parent becomes the most recently used only if its child commits, so a
        // failed import does not change the order of use. A parent that the LRU dropped, such
        // as a head, gets its pre-state from the fork choice store.
        let Some(parent_state) = pre_state(&self.snapshots, &self.store, &parent) else {
            if !self.committed.contains(&parent) {
                return Outcome::UnknownBlock { block_root: parent };
            }
            return Outcome::Ignored(format!("no pre-state for the parent {parent}"));
        };
        if let Some(floor) = &self.floor {
            // One look at the volume in each import. After it, the gate tells.
            let room = if steps.looked.replace(true) {
                floor.gate().check()
            } else {
                // The states are stored compressed, so this is more than the write.
                let parent_slot = parent_state.latest_block_header.slot;
                let opens = opens_epoch(Some(parent_slot), slot, E::slots_per_epoch()).is_some();
                let state = if opens {
                    parent_state.ssz_bytes_len()
                } else {
                    0
                };
                floor.before_write((block.ssz_bytes_len() + state) as u64)
            };
            if let Err(why) = room {
                return Outcome::Ignored(why.to_string());
            }
        }
        let unverified = self.unverified_parent(block);
        // Two proofs about the message: its parent root fixes the slot of the parent block and the
        // lookahead of the parent state. So an honest block has another root, whoever signed this
        // one. Not kept: they cost no VerifyBls call to find again, and an unsigned message must
        // not push out a kept refusal. INVALID only if the parent payload is not the question: the
        // gossip rules ignore a block on a payload that is not verified before these two checks.
        let refuse = |e| unverified.clone().unwrap_or(Outcome::Invalid(e));
        let parent_slot = parent_state.latest_block_header.slot;
        if slot <= parent_slot {
            return refuse(StfError::BlockNotNewer {
                block: slot,
                latest: parent_slot,
            });
        }
        let proposer = block.message.proposer_index;
        // `Err` past the lookahead: no proof, and the transition or the walk gives the proposer.
        let scheduled = block_proposer(parent_state, slot);
        if let Ok(expected) = scheduled {
            // An index past the registry gets its own answer below.
            if proposer != expected && in_registry(parent_state, proposer) {
                return refuse(StfError::WrongProposer {
                    block: proposer,
                    expected,
                });
            }
        }
        let near =
            slot.saturating_sub(parent_state.slot) <= PRE_STATE_EPOCHS * E::slots_per_epoch();
        // With a call out for it, the block can wait, but it takes its place only once its
        // proposer signed it. A block that has no place costs no VerifyBls call. A block past the
        // lookahead, and so each far one, has none: each validator could sign such blocks and fill
        // the places.
        if let Some(outcome) = &unverified {
            if scheduled.is_err() || !self.can_wait(block_root, block) {
                return outcome.clone();
            }
        }
        // The last answer of cl-verify is there, and each check above passed again.
        if unverified.is_none() {
            if let Some(imported) = steps.take_imported() {
                if reply.is_closed() {
                    return Outcome::Ignored(CALLER_GONE.into());
                }
                let imported = imported.and_then(|imported| permit(gate, block).map(|()| imported));
                return self.finish_import(block, block_root, parent_slot, imported);
            }
        }
        // No verdict yet: the import stops, and runs again with the answer.
        let verdict = |sets: Vec<BlsSet>| steps.proposer_verdict(sets, verifier, runtime);
        let version = self.config.genesis_fork_version();
        let advanced;
        let pre = if near {
            // The slot loop can add a validator, but not an active one: its activation waits
            // for the finality of a later epoch than the one that added it, and the loop has no
            // new attestations to finalize that epoch. So an index past the registry of the
            // pre-state is never the proposer, and `process_block_header` refuses it after the
            // slot loop. Refused here, it costs no slot loop.
            if !in_registry(parent_state, proposer) {
                let invalid = Outcome::Invalid(StfError::UnknownValidator(proposer));
                return self.refused.refuse(block_root, None, invalid);
            }
            // A caller that stopped waiting gets no answer: no VerifyBls call and no commit for
            // it. This is no proof about the block, so the refusal is not kept.
            if reply.is_closed() {
                return Outcome::Ignored(CALLER_GONE.into());
            }
            // The gossip order: the signature of the proposer before the slot loop, so that a
            // block that its proposer did not sign costs one VerifyBls call and no slot loop.
            let checked = check_proposer_signature(parent_state, block, &verdict);
            if let Some(stop) = signature_stop(&mut self.refused, block_root, block, reply, checked)
            {
                return stop;
            }
            if let Some(outcome) = unverified {
                *waits = Some(block_root);
                return outcome;
            }
            if !steps.deposits_asked.replace(true) {
                let sets = deposits::prefetch(parent_state, block, version);
                if ask_deposits(&mut self.deposits, sets, steps, runtime) {
                    return Outcome::Ignored(PAUSED.into());
                }
            }
            parent_state
        } else {
            // A block far after its parent: the checks before the walk cost no `process_slots`.
            let gap = match walk_slots(&self.advanced, parent, parent_state, slot) {
                Ok(gap) => gap,
                // Past the cap: no proof about the block, so the refusal is not kept.
                Err(why) => return Outcome::Ignored(why),
            };
            // The walk can add an index to the registry, so an index past the registry of the
            // parent state is no proof here. It is not kept, and it costs no VerifyBls call.
            if !in_registry(parent_state, proposer) {
                return Outcome::Ignored(format!(
                    "proposer {proposer} is past the registry of the state of the parent {parent}"
                ));
            }
            // The walk does not unslash a validator, or move a set exit or withdrawable epoch
            // later, so such a proposer cannot propose at the block epoch. The walk can activate
            // a validator, so one that is not active yet goes on. No proof: it is not kept.
            let epoch = E::epoch_at_slot(slot);
            if let Some(why) = cannot_propose(parent_state, proposer, epoch) {
                return Outcome::Ignored(format!(
                    "proposer {proposer} {why} in the state of the parent {parent}"
                ));
            }
            // The domain of the network schedule at the block epoch. `get_domain` on the parent
            // state must give it too: else an INVALID verdict with it is no proof. The walk has
            // no fork upgrade yet, so a block that needs one can come again when it has.
            let gvr = parent_state.genesis_validators_root;
            let Some(domain) = schedule_proposer_domain(&self.config, epoch, gvr) else {
                return Outcome::Ignored(format!("the network schedule has no fork at {epoch}"));
            };
            if get_domain(parent_state, DOMAIN_BEACON_PROPOSER, Some(epoch)) != domain {
                return Outcome::Ignored(format!(
                    "the fork of the state of the parent {parent} at epoch {epoch} is not the \
                     fork of the network schedule"
                ));
            }
            if reply.is_closed() {
                return Outcome::Ignored(CALLER_GONE.into());
            }
            // A validator key does not change, so the key of the parent state is the key of
            // the block slot. A block that its proposer did not sign costs no walk.
            let checked = check_proposer_signature_in(parent_state, block, domain, &verdict);
            if let Some(stop) = signature_stop(&mut self.refused, block_root, block, reply, checked)
            {
                return stop;
            }
            // The VerifyBls call can take up to the deadline: the slot of the walk is the slot of
            // the clock after it, so the block slot is checked again against that slot.
            let wall_slot = match self.check_slot(slot) {
                Ok(wall_slot) => wall_slot,
                Err(why) => return Outcome::Ignored(why),
            };
            // The walk is charged in full before it starts, to the budgets of its source and of
            // its proposer, and gives nothing back if it stops early. A block
            // over the budget can come again in a later slot, or from a nearer kept state.
            let epochs = gap.div_ceil(E::slots_per_epoch());
            let is_charged = steps.charged.get();
            if !is_charged && !self.budget.take(wall_slot, source, proposer, epochs) {
                return Outcome::Ignored(format!(
                    "the walk of {epochs} epochs of proposer {proposer} is over the admission \
                     budget of slot {wall_slot}"
                ));
            }
            steps.charged.set(true);
            let hooks = &self.hooks;
            // On the clock of the runtime, as the deadline.
            let stop = |at: Slot| {
                hooks.walk(at);
                let _context = runtime.enter();
                if Instant::now() >= deadline {
                    Some("no time left")
                } else if reply.is_closed() {
                    Some(CALLER_GONE)
                } else {
                    None
                }
            };
            // From the start of the walk, so that its cap bounds the deposits too.
            let start = walk_start(&self.advanced, parent, parent_state, slot);
            if !steps.deposits_asked.replace(true) {
                let sets = deposits::prefetch(start, block, version);
                if ask_deposits(&mut self.deposits, sets, steps, runtime) {
                    return Outcome::Ignored(PAUSED.into());
                }
            }
            advanced = if let Some(state) = steps.walked.take() {
                state
            } else {
                let (config, deposits) = (&self.config, &self.deposits);
                self.committees.lend(start, parent, &mut self.caches);
                let caches = RefCell::new(&mut self.caches);
                let walk = |state: &mut BeaconState<E>, to: Slot| {
                    let caches = &mut *caches.borrow_mut();
                    let verdict = &no_call;
                    process_empty_slots(state, to, parent_state, config, verdict, deposits, caches)
                };
                let walked = advance(&mut self.advanced, parent, parent_state, slot, &stop, &walk);
                let state = match walked {
                    Ok(state) => state,
                    // No proof about the block, so the refusal is not kept.
                    Err(why) => return Outcome::Ignored(why),
                };
                self.hooks.walk(state.slot);
                state
            };
            if reply.is_closed() {
                return Outcome::Ignored(CALLER_GONE.into());
            }
            let expected = match block_proposer(&advanced, slot) {
                Ok(expected) => expected,
                // The lookahead of the state is at fault, not the block.
                Err(why) => return Outcome::Ignored(why),
            };
            // This check comes before the domain check below, so a block that fails both is
            // refused here and kept INVALID: `process_block_header` refuses another proposer on
            // the advanced state, and that check reads no domain.
            if proposer != expected {
                // The signature is valid, so the refusal holds for the message.
                let invalid = Outcome::Invalid(StfError::WrongProposer {
                    block: proposer,
                    expected,
                });
                return self.refused.refuse(block_root, None, invalid);
            }
            // The verdict holds for the domain that it checked. A walk with a fork upgrade can
            // give the advanced state another fork at the block epoch: no proof about the block,
            // so no second VerifyBls call and no kept refusal.
            if get_domain(&advanced, DOMAIN_BEACON_PROPOSER, Some(epoch)) != domain {
                return Outcome::Ignored(format!(
                    "the fork of the advanced state of the parent {parent} at epoch {epoch} is \
                     not the fork of the network schedule"
                ));
            }
            // The verdict holds for the key that it checked. If the advanced state gives
            // another one, the signature goes to cl-verify again with it.
            if registry_key(&advanced, proposer) != registry_key(parent_state, proposer) {
                let checked = check_proposer_signature_in(&advanced, block, domain, &verdict);
                if let Some(stop) =
                    signature_stop(&mut self.refused, block_root, block, reply, checked)
                {
                    steps.walked.set(Some(advanced));
                    return stop;
                }
            }
            &advanced
        };
        // The wait for the deposit verdicts can be long, and a caller that stopped waiting costs
        // no later VerifyBls call.
        if reply.is_closed() {
            return Outcome::Ignored(CALLER_GONE.into());
        }
        let caches = &mut self.caches;
        self.committees.lend(pre, parent, caches);
        let deposits = &self.deposits;
        // The transition does not wait for cl-verify, and nothing leaves `steps` before its answer.
        let verdict = |sets: Vec<BlsSet>| steps.check_block(sets, verifier, runtime);
        let imported = import_block(pre, block, &self.config, &verdict, deposits, gate, caches);
        let failed = steps.keep_transition(imported);
        // Before any change of the core: no commit and no kept refusal.
        if reply.is_closed() {
            return Outcome::Ignored(CALLER_GONE.into());
        }
        match failed {
            None => Outcome::Ignored(PAUSED.into()),
            Some(failed) => self.finish_import(block, block_root, parent_slot, Err(failed)),
        }
    }

    /// Commits `imported`, the transition of `block` after a VALID verdict on its sets, or refuses the
    /// block. `parent_slot` is the slot of the parent block.
    fn finish_import(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
        parent_slot: Slot,
        imported: Result<Imported<E>, NotImported>,
    ) -> Outcome {
        let slot = block.message.slot;
        let parent = block.message.parent_root;
        match imported {
            Ok(mut imported) => {
                // Fork choice first: a block that the store refuses commits nothing.
                if let Err(why) = self.store_block(block, &imported.post, &no_call) {
                    // Its tick can have moved the store: the head and the forkchoiceUpdated
                    // follow it. Nothing after a latch (`refresh`).
                    self.refresh();
                    return Outcome::Ignored(why);
                }
                // Then the disk, before the core, the EL or the caller counts the block as
                // imported. Fork choice has no undo, so a failure here halts the core.
                if let Err(why) =
                    self.keep(block, imported.block_root, &mut imported.post, parent_slot)
                {
                    tracing::error!(
                        %why,
                        slot,
                        block = %imported.block_root,
                        "{IMPORT_LOST}. Check the disk of the data directory (free space, I/O \
                         errors), then restart cl-chain: a restart is safe, each import that was \
                         acknowledged is on disk"
                    );
                    self.import_lost = true;
                    if let Some(sink) = self.sink.as_deref() {
                        sink.halt();
                    }
                    return Outcome::Ignored(format!("{IMPORT_LOST}: {why}"));
                }
                // As `add_block` of the spec's tests: the attestations, then the attester slashings.
                // One that fork choice refuses does not fail the import.
                self.votes.hold_block(block, &imported.post);
                self.votes.apply(&mut self.store, &self.committees);
                slash_in_block(&mut self.store, block, &imported.post);
                self.snapshots.promote(&parent);
                self.snapshots.insert(imported.block_root, imported.post);
                // The insert can drop the pre-state of a parent, and a parent that the store
                // served is not in the LRU. Their kept walk states go: a later child of such a
                // parent walks again from the post-state that the store serves.
                let snapshots = &self.snapshots;
                self.advanced.retain(|parent| snapshots.contains(parent));
                self.committed.insert(imported.block_root);
                tracing::info!(
                    root = %imported.block_root,
                    parent_root = %parent,
                    "block imported"
                );
                if let Some(updates) = &mut self.slot_updates {
                    updates.imported(block.message.slot);
                }
                if let Some(columns) = &self.columns {
                    columns.committed(CommittedBlock::new(imported.block_root, block));
                }
                if let Some(publisher) = &self.publisher {
                    let parent = &block.message.body.signed_execution_payload_bid.message;
                    let optimistic = self.is_optimistic(&parent.parent_block_hash);
                    publisher.block(block, imported.block_root, optimistic);
                }
                self.refresh();
                Outcome::Committed {
                    block_root: imported.block_root,
                    state_root: imported.state_root,
                }
            }
            // The proposer signature is valid, so the refusal holds for the message.
            Err(NotImported::Invalid(e)) => {
                self.refused.refuse(block_root, None, Outcome::Invalid(e))
            }
            Err(NotImported::Ignored(why)) => Outcome::Ignored(why),
        }
    }

    /// Answers a direct envelope import. Missing data is IGNORE, before a newPayload slot.
    /// Parking is for gossip: a req/resp batch must name this envelope, and a later data wake
    /// must not import it.
    fn answer_envelope<V: BlsVerifier + 'static>(
        &mut self,
        item: EnvelopeItem<E>,
        turn: u64,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) {
        let EnvelopeItem {
            envelope,
            decoding,
            reply,
        } = item;
        if let Some(why) = self.no_room() {
            return answer(reply, turn, Outcome::Ignored(why.into()));
        }
        match self.import_envelope(&envelope, false, verifier, runtime) {
            Ok(_) if envelope.ssz_bytes_len() > self.room_for_calls() => {
                let why = "the newPayload calls that are out have too many bytes";
                answer(reply, turn, Outcome::Ignored(why.into()));
            }
            Ok(start) => {
                let owner = Owner::Caller(reply, decoding);
                self.send_new_payload(Arc::from(envelope), start, owner, runtime);
            }
            Err(fail) => {
                self.note_refused(envelope.message.beacon_block_root, &fail, false);
                answer(reply, turn, fail.outcome());
            }
        }
    }

    /// The SSZ bytes that one more newPayload call can have.
    fn room_for_calls(&self) -> usize {
        let direct: usize = self.calls.values().map(|call| call.bytes).sum();
        MAX_PARKED_BYTES.saturating_sub(self.park.bytes_out().saturating_add(direct))
    }

    /// Why no envelope comes in now, at the last look at the free space ([`Self::with_floor`]).
    fn no_room(&self) -> Option<&'static str> {
        let gate = self.floor.as_ref()?.gate();
        (!gate.is_open()).then_some("the free space is below the reserved floor")
    }

    /// Gives a turn to each parked envelope whose wait `wake` ended.
    fn wake_park(&mut self, wake: Wake) {
        if self.halted().is_some() {
            self.drop_waiting_envelopes();
            return;
        }
        let now = self.wall_slot().unwrap_or(0);
        let over = self.park.waiting(|wait, root, hash| match (wake, wait) {
            (Wake::Data, Wait::Data) => self.has_data(root),
            (Wake::Call, Wait::Call) => !self.is_call_out(root, hash),
            (Wake::Slot, Wait::Slot(slot)) => slot <= now,
            _ => false,
        });
        self.park.give_turns(&over);
    }

    /// Starts the newPayload call of the accepted envelope of block `root`, or keeps it for a later
    /// try.
    fn try_envelope<V: BlsVerifier + 'static>(
        &mut self,
        root: Root,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) {
        // A direct import asks the EL again, so that a contradiction shows. A kept envelope has its
        // verdict.
        if self.is_payload_invalid(root) {
            return self.park.finish(&root);
        }
        if let Some(why) = self.no_room() {
            // Not a try: only the age of the park bounds this wait.
            let fail = EnvelopeFail::NoVerdict(Outcome::Ignored(why.into()));
            return self.keep_envelope(&root, &fail);
        }
        let Some(kept) = self.park.take(&root) else {
            return;
        };
        match self.import_envelope(&kept.envelope, kept.preverified, verifier, runtime) {
            Ok(start) => {
                self.park.count_try(&root);
                self.send_new_payload(kept.envelope, start, Owner::Core, runtime);
            }
            Err(fail) => {
                self.note_refused(root, &fail, !kept.preverified);
                if matches!(fail, EnvelopeFail::NoVerdict(_)) {
                    self.park.count_try(&root);
                }
                self.keep_envelope(&root, &fail);
            }
        }
    }

    /// Ends a try of the accepted envelope of block `root` that ended with `fail`: it waits for the
    /// end of `fail`, or it leaves the park.
    fn keep_envelope(&mut self, root: &Root, fail: &EnvelopeFail) {
        let wait = match fail {
            EnvelopeFail::Done(_) => return self.park.finish(root),
            EnvelopeFail::NotThisOne(_) => return self.park.give_up(root),
            EnvelopeFail::NoData => Wait::Data,
            EnvelopeFail::CallOut(_) => Wait::Call,
            EnvelopeFail::NoVerdict(_) => {
                Wait::Slot(self.wall_slot().unwrap_or(0).saturating_add(1))
            }
        };
        self.park.put_back(root, wait);
    }

    /// Tells the hook of [`Self::with_lost_envelopes`] the block of each envelope that was lost or
    /// missed in this turn, once for each block.
    fn report_lost(&mut self) {
        for root in self.park.take_lost() {
            let Some(block) = self.store.block(root) else {
                continue;
            };
            let slot = block.slot;
            if self.is_payload_invalid(root)
                || self.envelope_retained(root)
                || (root == self.anchor.root() && self.park.contains(&root))
                || self.told.insert(root, slot).is_some()
            {
                continue;
            }
            tracing::debug!(%root, slot, "an execution payload envelope must come by root");
            if let Some(lost) = &self.lost_hook {
                lost(root, slot);
            }
        }
    }

    /// `true` if the EL called the payload of the bid of block `root`, or the one it builds on,
    /// INVALID, for this block or for another one.
    fn is_payload_invalid(&self, root: Root) -> bool {
        let invalid = |hash| self.statuses.status(hash) == Some(ExecutionStatus::Invalid);
        self.store.block(root).is_some_and(|block| {
            let bid = &block.body.signed_execution_payload_bid.message;
            invalid(&bid.block_hash) || invalid(&bid.parent_block_hash)
        })
    }

    /// The gossip checks of `envelope` that need no BLS, and the wire sets of a pending signature.
    fn check_envelope(
        &mut self,
        envelope: &SignedExecutionPayloadEnvelope<E>,
        wire: &Mutex<Vec<BlsSet>>,
    ) -> GossipAnswer {
        let verdict = validate_execution_payload_envelope_gossip(&self.seen, &self.store, envelope);
        if let Verdict::Pending { ref bls_sets, .. } = verdict {
            if let Some(why) = self.no_room() {
                return Err(why);
            }
            self.stash_wire(envelope, bls_sets, wire)?;
            // The hook has the block, so a valid signature changes nothing.
            if self.told.contains_key(&envelope.message.beacon_block_root)
                && self.park_would_refuse(envelope)
            {
                self.park.note_full();
                return Err("the envelope park is full");
            }
        }
        Ok(verdict)
    }

    /// Keeps `envelope` and then commits `seen_key`. A refusal commits nothing.
    fn admit_envelope(
        &mut self,
        seen_key: SeenKey,
        envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
    ) -> GossipAnswer {
        if let Some(why) = self.halted().or_else(|| self.no_room()) {
            return Err(why);
        }
        let root = envelope.message.beacon_block_root;
        let hash = envelope.message.payload.block_hash;
        if !self.envelope_retained(root) {
            if self.data.is_none() {
                return Err("no data availability check is set");
            }
            if self.engine.is_none() {
                return Err("no newPayload engine is set");
            }
            let committed = self.committed.contains(&root);
            if committed {
                self.ensure_block_state(root);
            }
            if !committed || pre_state(&self.snapshots, &self.store, &root).is_none() {
                return Err("the block of the envelope is not committed");
            }
            // There is a verdict on its payload, so there is nothing to keep.
            if !self.is_payload_invalid(root) {
                let wait = self.first_wait(root, hash);
                let proposer = self.proposer_of(&envelope);
                let kept = Kept::accepted(envelope);
                let (store, head) = (&self.store, self.head.block_root);
                let on_chain = |root| is_on_chain(store, head, root);
                if self.park.insert(&kept, proposer, wait, on_chain) == Admit::Full {
                    self.park.lose(root);
                    return Err("the envelope park is full");
                }
            }
        }
        Ok(self.seen.resolve(seen_key, Ok(true)))
    }

    /// `true` if the payload of block `root` is verified, or the core keeps an accepted envelope of
    /// it, so a copy needs no new place. The envelope of a direct import is not kept. Another block
    /// with the same payload hash has an envelope of its own.
    fn envelope_retained(&self, root: Root) -> bool {
        is_payload_verified(&self.store, root) || self.park.contains_verified(&root)
    }

    /// What an envelope of block `root` and payload `hash` waits for before its first try.
    fn first_wait(&self, root: Root, hash: Hash32) -> Wait {
        if !self.has_data(root) {
            Wait::Data
        } else if self.is_call_out(root, hash) {
            Wait::Call
        } else {
            Wait::Turn
        }
    }

    /// `true` if the data of block `root` is available. Pending is not available.
    fn has_data(&self, root: Root) -> bool {
        self.data
            .as_deref()
            .is_some_and(|data| data.is_data_available(root) == DataAvailability::Available)
    }

    /// `true` if a newPayload call is out for block `root` or for payload `hash`.
    fn is_call_out(&self, root: Root, hash: Hash32) -> bool {
        self.calls.contains_key(&root) || self.calls.values().any(|call| call.hash == hash)
    }

    /// `true` if a cap of its proposer refuses `envelope`. A root the core already holds has room.
    fn park_would_refuse(&self, envelope: &SignedExecutionPayloadEnvelope<E>) -> bool {
        if self.envelope_retained(envelope.message.beacon_block_root) {
            return false;
        }
        let proposer = self.proposer_of(envelope);
        !self.park.has_room(envelope.ssz_bytes_len(), proposer)
    }

    /// The park key from the post-state: the bid's builder, or the proposer of a self-build.
    /// The envelope's `builder_index` is not verified, so it is not the key.
    fn proposer_of(&self, envelope: &SignedExecutionPayloadEnvelope<E>) -> ValidatorIndex {
        let Some(state) = pre_state(
            &self.snapshots,
            &self.store,
            &envelope.message.beacon_block_root,
        ) else {
            return ValidatorIndex::MAX;
        };
        verified_proposer(
            state.latest_execution_payload_bid.builder_index,
            state.latest_block_header.proposer_index,
        )
    }

    /// Writes the verify.v1 sets of `sets` for gossip: a validator index, or a builder with an
    /// empty inline key.
    fn stash_wire(
        &self,
        envelope: &SignedExecutionPayloadEnvelope<E>,
        sets: &[SignatureSet],
        wire: &Mutex<Vec<BlsSet>>,
    ) -> Result<(), &'static str> {
        let Some(state) = pre_state(
            &self.snapshots,
            &self.store,
            &envelope.message.beacon_block_root,
        ) else {
            return Err("the block of the envelope has no post-state");
        };
        let feed = BuilderFeed::new();
        let mut built = Vec::with_capacity(sets.len());
        for set in sets {
            let mut signers = Vec::with_capacity(set.signers().len());
            for signer in set.signers() {
                signers.push(gossip_envelope_signer(state, signer, &feed)?);
            }
            built.push(BlsSet {
                signers,
                signing_root: set.signing_root().to_vec(),
                signature: set.signature().to_vec(),
            });
        }
        if built.is_empty() {
            return Err("the envelope has no signature set");
        }
        *wire.lock().unwrap_or_else(PoisonError::into_inner) = built;
        Ok(())
    }

    /// Checks `signed` up to the engine (see the module docs). `Ok` if its newPayload call is to
    /// start, else why it does not. A gossip envelope that was already verified passes
    /// `preverified`, so this turn does not ask cl-verify again.
    fn import_envelope<V: BlsVerifier + 'static>(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope<E>,
        preverified: bool,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> Result<Start<E>, EnvelopeFail> {
        let deadline = self.deadline(runtime);
        if let Some(why) = self.halted() {
            return Err(EnvelopeFail::Done(Outcome::Ignored(why.into())));
        }
        let root = signed.message.beacon_block_root;
        // An optimistic payload too: its envelope sent again does not check it again. The store
        // alone: `payload_verified` is `false` for a block that the LRU dropped.
        if is_payload_verified(&self.store, root) {
            return Err(EnvelopeFail::Done(Outcome::AlreadyImported {
                block_root: root,
            }));
        }
        // No second VerifyBls call and no second newPayload for a block or a payload whose call
        // is out.
        let hash = signed.message.payload.block_hash;
        if self.is_call_out(root, hash) {
            return Err(EnvelopeFail::CallOut(Outcome::Ignored(format!(
                "a newPayload call for block {root} or payload {hash} is out"
            ))));
        }
        let committed = self.committed.contains(&root);
        if committed {
            self.ensure_block_state(root);
        }
        let state = pre_state(&self.snapshots, &self.store, &root).filter(|_| committed);
        let Some(state) = state else {
            if !committed {
                return Err(EnvelopeFail::Done(Outcome::UnknownBlock {
                    block_root: root,
                }));
            }
            return Err(EnvelopeFail::Done(Outcome::Ignored(format!(
                "no pre-state for the block {root} of the envelope"
            ))));
        };
        // A copy: the state can be the store's, which the envelope check below changes.
        let bid = state.latest_execution_payload_bid.clone();
        let Some(data) = self.data.as_deref() else {
            return Err(EnvelopeFail::Done(Outcome::Ignored(
                "no data availability check is set".into(),
            )));
        };
        let Some(engine) = self.engine.clone() else {
            return Err(EnvelopeFail::Done(Outcome::Ignored(
                "no newPayload engine is set".into(),
            )));
        };
        // Before a newPayload slot and before the signature. Pending is not available.
        if data.is_data_available(root) != DataAvailability::Available {
            return Err(EnvelopeFail::NoData);
        }
        // Given back if the import stops before its call starts.
        let Ok(room) = self.landed.clone().try_reserve_owned() else {
            return Err(EnvelopeFail::NoVerdict(Outcome::Ignored(format!(
                "{MAX_NEW_PAYLOAD_CALLS} newPayload calls are out"
            ))));
        };
        let verdict = |sets: Vec<BlsSet>| verify(runtime, verifier, sets, deadline);
        let (clock, genesis_time) = (&self.clock, self.genesis_time);
        let slot_ms = self.config.slot_duration_ms();
        // cl-engine can still send a call that starts now before the next slot start.
        let send_by = new_payload_send_by(self.engine_timeout);
        let in_time = || to_next_slot(clock(), genesis_time, slot_ms) > send_by;
        let hooks = EnvelopeHooks {
            verdict: &verdict,
            preverified,
            data,
            in_time: &in_time,
            send: Cell::new(None),
        };
        // The engine hook refuses the import, so the store does not change here.
        let checked = on_execution_payload_envelope(&mut self.store, &hooks, signed);
        match (hooks.send.get(), checked) {
            // Each check before the engine passed.
            (Some(true), _) => Ok(Start { bid, engine, room }),
            (Some(false), _) => Err(EnvelopeFail::NoVerdict(Outcome::Ignored(
                TIMEOUT_UNSENT.into(),
            ))),
            // The status can flap while the signature is checked. The permit is dropped.
            (None, Err(fork_choice::Error::DataUnavailable(_))) => Err(EnvelopeFail::NoData),
            // A block that fork choice no longer holds: no proof about the envelope.
            (
                None,
                Err(fork_choice::Error::InvalidEnvelope(EnvelopeError::UnknownBeaconBlock(_))),
            ) => Err(EnvelopeFail::Done(Outcome::Ignored(format!(
                "fork choice does not hold block {root}"
            )))),
            // Gossip does not compare each field with the state. The payload of the bid can come in
            // another envelope.
            (None, Err(fork_choice::Error::InvalidEnvelope(e))) => {
                let why = e.to_string();
                let bad = match e {
                    EnvelopeError::InvalidSignature => BadEnvelope::Signature(why),
                    _ => BadEnvelope::Contents(why),
                };
                Err(EnvelopeFail::NotThisOne(Outcome::InvalidEnvelope(bad)))
            }
            (None, Err(e)) => Err(EnvelopeFail::NoVerdict(Outcome::Ignored(e.to_string()))),
            // The handler asks the engine before it imports a payload.
            (None, Ok(())) => Err(EnvelopeFail::Done(Outcome::Ignored(
                "the engine was not asked".into(),
            ))),
        }
    }

    /// Writes `block` and its import record to disk, and the epoch snapshot when this core has a
    /// disk budget and `block` opens its epoch. The same transaction writes the fork-choice
    /// snapshot of the epoch that just ended, when this block is the first of a later epoch.
    /// `Err` says why the import is not on disk. A budget IGNORE still stores the block.
    fn keep(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
        post: &mut BeaconState<E>,
        parent_slot: Slot,
    ) -> Result<(), String> {
        // The head is current: `store_block` already ran. Clone the budget before borrowing the
        // store, then the import store.
        let budget = self.disk_budget.clone();
        let canonical = store_head(&self.store)
            .ok()
            .is_some_and(|head| head.block_root == block_root);
        // The checkpoint root names the latest block at or before the epoch boundary. That
        // block's epoch is the snapshot prune must keep when the boundary slot, or the epoch,
        // was empty. A block the store has already forgotten leaves only the checkpoint epoch.
        let finalized_epoch = self.store.finalized_checkpoint().epoch;
        let checkpoint_root = self.store.finalized_checkpoint().root;
        let spe = E::slots_per_epoch().max(1);
        let checkpoint_epoch = self
            .store
            .block_or_dropped(checkpoint_root)
            .map(|block| block.slot / spe)
            .unwrap_or(finalized_epoch);
        // From the post-state of the parent, also after a walk from a later state: a replay starts
        // there. A verdict that is missing here was not read, or an earlier walk read it and it was
        // dropped since. Such a far block opens an epoch, so a replay takes its stored state.
        let version = self.config.genesis_fork_version();
        let deposits = pre_state(&self.snapshots, &self.store, &block.message.parent_root)
            .map(|parent| {
                self.deposits
                    .known(deposits::prefetch(parent, block, version))
            })
            .unwrap_or_default();
        let anchor = self.store.block(self.store.anchor_root());
        let trusted = anchor.map(|b| (b.slot / spe, b.state_root.0));
        let window = self.envelope_window;
        let envelopes = self
            .finalized_block()
            .map(|(finalized_slot, _)| envelopes::Retain {
                finalized_slot,
                current_epoch: get_current_slot(&self.store) / spe,
                window: &window,
            });
        // Encode before `imports` is borrowed. No disk budget means no fork-choice snapshot.
        // `fail_before_commit` arms the hook that runs after these rows and before the commit.
        let fc_bytes = budget.as_ref().and_then(|_| {
            fc_snapshot::boundary_epoch(parent_slot / spe, block.message.slot / spe).map(|epoch| {
                let mut bytes = fork_choice::persist::encode_snapshot(&self.store);
                fork_choice::persist::set_header_epoch(&mut bytes, epoch)
                    .expect("encoded snapshot has a header");
                (epoch, bytes)
            })
        });
        let imports = self.imports.as_mut().ok_or(NO_IMPORT_STORE)?;
        let Some(budget) = budget else {
            return imports
                .write_block(block, block_root, &deposits)
                .map_err(|e| e.to_string());
        };
        let branch = if canonical {
            DiskBranch::Canonical
        } else {
            DiskBranch::Side
        };
        let fc = fc_bytes.as_ref().map(|(epoch, bytes)| FcSnap {
            epoch: *epoch,
            bytes,
        });
        let opens_epoch =
            state_snapshot::opens_epoch(Some(parent_slot), block.message.slot, spe).is_some();
        let finality_moved = finalized_epoch > imports.pruned_through();
        // A prune runs when finality moves or this block opens an epoch. Other imports skip
        // the leaf walk.
        let leaves = if opens_epoch || finality_moved {
            state_snapshot::leaf_chains(
                self.store.block_roots().filter_map(|root| {
                    self.store
                        .block(root)
                        .map(|node| (root.0, node.parent_root.0, node.slot, node.state_root.0))
                }),
                spe,
                finalized_epoch,
                state_snapshot::KEPT_EPOCHS,
            )
        } else {
            Vec::new()
        };
        imports
            .write_block_with(
                block,
                block_root,
                &deposits,
                Some(EpochSnap {
                    state: post,
                    parent_slot: Some(parent_slot),
                    slots_per_epoch: E::slots_per_epoch(),
                    branch,
                    budget: &budget,
                    finalized_epoch,
                    checkpoint_epoch,
                    fc,
                    trusted,
                    envelopes,
                    leaves,
                }),
            )
            .map_err(|e| e.to_string())
    }

    /// Arms `hook` so the next import stops after its rows are in the transaction and before
    /// the commit. `hook` returns `true` to stop. The hook is the `test-hooks` seam.
    #[cfg(test)]
    pub(crate) fn fail_before_commit(&mut self, hook: impl Fn() -> bool + Send + 'static) {
        #[cfg(feature = "test-hooks")]
        if let Some(imports) = self.imports.as_mut() {
            imports.set_before_commit(hook);
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            let _ = hook;
        }
    }

    /// [`Self::keep`], for the fork-choice snapshot tests.
    #[cfg(test)]
    pub(crate) fn keep_for_test(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
        post: &mut BeaconState<E>,
        parent_slot: Slot,
    ) -> Result<(), String> {
        self.keep(block, block_root, post, parent_slot)
    }

    /// Imports a block whose post-state the test already computed.
    ///
    /// `on_tick` uses the test clock, then `on_block` copies `post` instead of running the
    /// transition again. The payload stays out of the snapshot: [`Self::keep`] runs before
    /// [`Self::note_payload_for_test`]. The anchor is not replaced in the pre-state cache.
    /// Each deposit signature but `INVALID_SIGNATURE` is valid.
    /// `finalized_unpruned` is stored after `on_block` and before `keep`, with no prune.
    #[cfg(test)]
    pub(crate) fn import_prepared_for_test(
        &mut self,
        block: &SignedBeaconBlock<E>,
        post: &BeaconState<E>,
        parent_slot: Slot,
        finalized_unpruned: Option<Checkpoint>,
    ) -> Result<(), String> {
        let now = u64::try_from((self.clock)())
            .unwrap_or(u64::MAX)
            .max(self.store.time_ms());
        let keep_justified = |store: &mut Store<E>| {
            let justified = store.justified_checkpoint().clone();
            store_target_checkpoint_state(store, &CopyPost { post }, &justified)
                .map_err(|err| err.to_string())
        };
        self.ensure_block_state(block.message.parent_root);
        fork_choice::on_tick(&mut self.store, now).map_err(|err| err.to_string())?;
        keep_justified(&mut self.store)?;
        on_block(&mut self.store, &CopyPost { post }, block).map_err(|err| err.to_string())?;
        keep_justified(&mut self.store)?;
        let root = tree_hash::TreeHash::tree_hash_root(&block.message);
        self.votes
            .take_block(&mut self.committees, &mut self.store, block, root);
        if let Some(checkpoint) = finalized_unpruned {
            fork_choice::testing::set_justified_checkpoint(&mut self.store, checkpoint.clone());
            fork_choice::testing::set_finalized_checkpoint(&mut self.store, checkpoint.clone());
            self.pull_unrealized_for_test(checkpoint);
        }
        self.head = store_head(&self.store).map_err(|err| err.to_string())?;
        self.finalized = self.store.finalized_checkpoint().clone();
        self.committed.insert(root);
        self.snapshots.insert(root, post.clone());
        let parent = pre_state(&self.snapshots, &self.store, &block.message.parent_root);
        let version = self.config.genesis_fork_version();
        let sets = parent.map_or_else(Vec::new, |state| deposits::prefetch(state, block, version));
        self.deposits.judge_for_test(sets, |set| {
            *set.signature() != crate::persist::verdict_frame::INVALID_SIGNATURE
        });
        let mut saved = post.clone();
        self.keep(block, root, &mut saved, parent_slot)
    }

    /// The account of [`Self::with_disk_budget`].
    #[cfg(test)]
    pub(crate) fn disk_budget_for_test(&self) -> &DiskAccount {
        self.disk_budget.as_deref().expect("a disk budget")
    }

    #[cfg(test)]
    pub(crate) fn set_disk_budget_for_test(&mut self, budget: Arc<DiskAccount>) {
        self.disk_budget = Some(budget);
    }

    #[cfg(test)]
    pub(crate) fn set_envelope_metrics_for_test(&mut self, metrics: envelopes::EnvelopeMetrics) {
        if let Some(imports) = &mut self.imports {
            imports.set_envelope_metrics(metrics);
        }
    }

    #[cfg(test)]
    pub(crate) fn store_envelope_for_test(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope<E>,
    ) -> Result<(), String> {
        self.store_envelope(signed)
    }

    /// Replaces the window of the network, where Gloas is far from the genesis of a test chain.
    #[cfg(test)]
    pub(crate) fn set_envelope_window_for_test(&mut self, window: EnvelopeWindow) {
        self.envelope_window = window;
    }

    #[cfg(test)]
    pub(crate) fn writer_env_for_test(&mut self) -> Arc<store_schema::env::WriterEnv> {
        let disk = self.imports.as_mut().and_then(ImportStore::disk_mut);
        Arc::clone(disk.expect("a store on disk").0)
    }

    #[cfg(test)]
    pub(crate) fn set_forkchoice_sink_for_test(&mut self, sink: impl ForkchoiceSink + 'static) {
        self.sink = Some(Box::new(sink));
    }

    /// The EL finds the payload of block `root` INVALID, and `valid` is the latest valid one; `None`:
    /// the answer is for the forkchoiceUpdated of the head.
    #[cfg(test)]
    pub(crate) fn refute_for_test(&mut self, root: Root, valid: Option<Hash32>) {
        let Some(block) = self.store.block(root) else {
            return;
        };
        let bid = &block.body.signed_execution_payload_bid.message;
        let (hash, parent) = (bid.block_hash, bid.parent_block_hash);
        let Some(valid) = valid else {
            self.drop_head_payload(hash);
            return;
        };
        let verdict = ElVerdict::Invalid {
            latest_valid_hash: Some(valid),
        };
        record(&mut self.statuses, hash, parent, &verdict);
        self.reconcile(Some((root, valid)));
    }

    #[cfg(test)]
    pub(crate) fn apply_verdict_for_test(&mut self, root: Root) -> Outcome {
        self.data = Some(Box::new(OpenData));
        let Some(block) = self.store.block(root) else {
            return Outcome::Ignored("no block".into());
        };
        let bid = &block.body.signed_execution_payload_bid.message;
        let envelope = Arc::new(envelopes::envelope_of(block, root, 0));
        let (reply, _) = oneshot::channel();
        self.apply(
            root,
            &Call {
                envelope,
                hash: bid.block_hash,
                parent: bid.parent_block_hash,
                owner: Owner::Caller(reply, None),
                bytes: 0,
                held: Vec::new(),
            },
            &ElVerdict::Valid,
        )
        .unwrap_or_else(EnvelopeFail::outcome)
    }

    #[cfg(test)]
    #[cfg(feature = "test-hooks")]
    pub(crate) fn fail_next_verdict_for_test(&mut self) {
        if let Some((_, files, _)) = self.imports.as_mut().and_then(ImportStore::disk_mut) {
            files.fail_next_append(crate::persist::durable::AppendFault {
                sync: true,
                ..Default::default()
            });
        }
    }

    /// Sets the finalized checkpoint of the store, and nothing else: the store possibly has no
    /// block of it.
    #[cfg(test)]
    pub(crate) fn set_finalized_for_test(&mut self, checkpoint: Checkpoint) {
        fork_choice::testing::set_finalized_checkpoint(&mut self.store, checkpoint);
    }

    /// [`Self::with_publisher`] on a core that the test goes on with.
    #[cfg(test)]
    pub(crate) fn publish_for_test(&mut self, publisher: Publisher) {
        let imports = self.imports.as_ref().expect("an import store");
        publisher.resume(imports).expect("the stamp");
        self.publisher = Some(publisher);
        self.announce();
    }

    /// Waits for the write of a restart base, and for each one that its end starts.
    #[cfg(test)]
    pub(crate) fn settle_base_for_test(&mut self) -> Result<(), String> {
        while self.wait_base_for_test() {
            self.advance_base()?;
        }
        Ok(())
    }

    /// [`ImportStore::wait_base_for_test`].
    #[cfg(test)]
    pub(crate) fn wait_base_for_test(&self) -> bool {
        self.imports
            .as_ref()
            .is_some_and(ImportStore::wait_base_for_test)
    }

    #[cfg(test)]
    pub(crate) fn refresh_for_test(&mut self) {
        self.refresh();
    }

    #[cfg(test)]
    pub(crate) fn begin_turn_for_test(&mut self) {
        self.begin_turn();
    }

    #[cfg(test)]
    pub(crate) fn pull_unrealized_for_test(&mut self, checkpoint: Checkpoint) {
        fork_choice::testing::set_unrealized_justified_checkpoint(
            &mut self.store,
            checkpoint.clone(),
        );
        fork_choice::testing::set_unrealized_finalized_checkpoint(&mut self.store, checkpoint);
    }

    /// Marks `root` verified, stores an envelope of it and appends its payload-verdict frame, as
    /// [`Self::apply`] does once the execution layer has answered. `optimistic` records `ElStatus::Optimistic`.
    #[cfg(test)]
    pub(crate) fn note_payload_for_test(
        &mut self,
        root: Root,
        optimistic: bool,
    ) -> Result<(), String> {
        fork_choice::testing::mark_payload_verified(&mut self.store, root);
        let verdict = if optimistic {
            ElVerdict::Optimistic
        } else {
            ElVerdict::Valid
        };
        if let Some(block) = self.store.block(root) {
            let bid = &block.body.signed_execution_payload_bid.message;
            self.statuses
                .record(bid.block_hash, bid.parent_block_hash, &verdict);
            self.store_envelope(&envelopes::envelope_of(block, root, 0))?;
        }
        self.persist_payload_verdict(root, &verdict)
    }

    /// Moves finality to `checkpoint` and prunes, as a tick does after the checkpoints move.
    /// The boost is left in place: the caller names a descendant, or the prune does not run.
    #[cfg(test)]
    pub(crate) fn finalize_for_test(&mut self, checkpoint: Checkpoint) -> Result<(), String> {
        fork_choice::testing::set_justified_checkpoint(&mut self.store, checkpoint.clone());
        fork_choice::testing::set_unrealized_justified_checkpoint(
            &mut self.store,
            checkpoint.clone(),
        );
        fork_choice::testing::set_unrealized_finalized_checkpoint(
            &mut self.store,
            checkpoint.clone(),
        );
        fork_choice::testing::set_finalized_checkpoint(&mut self.store, checkpoint);
        prune_after_tick(&mut self.store);
        self.head = store_head(&self.store).map_err(|err| err.to_string())?;
        self.finalized = self.store.finalized_checkpoint().clone();
        Ok(())
    }

    /// The fork-choice store, for a test that compares it after a restart.
    #[cfg(test)]
    pub(crate) fn fork_choice_store(&self) -> &Store<E> {
        &self.store
    }

    /// Marks the anchor payload verified. A child that builds on a full anchor bid needs it.
    #[cfg(test)]
    pub(crate) fn mark_anchor_payload_for_test(&mut self) {
        let root = self.store.anchor_root();
        fork_choice::testing::mark_payload_verified(&mut self.store, root);
    }

    /// Fork choice of `block`, which passed each check of the core, with its post-state `post`:
    /// `on_tick` with the wall clock, then `on_block` (see [Fork choice](#fork-choice)). `Err`
    /// is why the import is IGNORE: a refusal of the store, or the EL contradiction if either
    /// moved the justified checkpoint onto an invalid payload ([`check_justified`]).
    fn store_block(
        &mut self,
        block: &SignedBeaconBlock<E>,
        post: &BeaconState<E>,
        verdict: &dyn Fn(Vec<BlsSet>) -> BlsOutcome,
    ) -> Result<(), String> {
        self.tick()?;
        self.ensure_block_state(self.store.justified_checkpoint().root);
        let provider = Provider {
            post: Some(post),
            config: &self.config,
            verdict,
            deposits: &self.deposits,
            caches: RefCell::new(&mut self.caches),
        };
        keep_justified_state(&mut self.store, &provider);
        let justified = self.store.justified_checkpoint().clone();
        let finalized = self.store.finalized_checkpoint().root;
        on_block(&mut self.store, &provider, block).map_err(refused)?;
        let sink = self.sink.as_deref();
        check_justified(&self.store, &mut self.statuses, sink, &justified, finalized)?;
        keep_justified_state(&mut self.store, &provider);
        Ok(())
    }

    /// `on_tick` of the store with the wall clock, for a block import and for [`Self::refresh`], at
    /// most to the limit of this turn ([`MAX_TICK_SLOTS_PER_TURN`]).
    /// `Err` is why the caller stops: a refusal of the store, or the EL contradiction if the tick
    /// moved the justified checkpoint onto an invalid payload ([`check_justified`]). The caller
    /// keeps the state of a justified checkpoint that moved ([`keep_justified_state`]).
    fn tick(&mut self) -> Result<(), String> {
        let before = self.store.time_ms();
        let result = self.tick_once();
        match &result {
            Err(_) if self.store.time_ms() == before => self.tick_stuck_at = Some(before),
            _ => self.tick_stuck_at = None,
        }
        result
    }

    fn tick_once(&mut self) -> Result<(), String> {
        #[cfg(feature = "test-hooks")]
        if let Some(at) = &self.hooks.fail_tick_at {
            let at = at.load(Ordering::Relaxed);
            if at != 0 && self.store.time_ms() >= at {
                if let Some(failed) = &self.hooks.failed_ticks {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
                return Err("the tick fails".into());
            }
        }
        // The time of the store never goes back.
        let now = u64::try_from((self.clock)()).unwrap_or(u64::MAX);
        let now = now.min(self.tick_limit).max(self.store.time_ms());
        let justified = self.store.justified_checkpoint().clone();
        let finalized = self.store.finalized_checkpoint().root;
        on_tick_unpruned(&mut self.store, now).map_err(refused)?;
        let sink = self.sink.as_deref();
        // Before the prune of the tick, which can drop a block below the new finalized block.
        check_justified(&self.store, &mut self.statuses, sink, &justified, finalized)?;
        prune_after_tick(&mut self.store);
        self.prune_park();
        Ok(())
    }

    /// At a slot start, and after a commit, an envelope import, a payload that left the store or an
    /// import that the store refused after its tick: the tick to the wall clock, or to the limit of
    /// the turn ([`Self::tick`]), the prune at finality, the head and the forkchoiceUpdated (see
    /// [Fork choice](#fork-choice)). Also for a store that catches up ([`Self::is_behind`]).
    /// Nothing, no tick either, while the EL contradiction is set, and no new head and no
    /// forkchoiceUpdated while the tick or `get_head` fails. [`Self::apply`] runs the tick and
    /// the post-tick checks, writes the verdict frame, and only then publishes the head.
    fn refresh(&mut self) {
        if self.prepare_fork_choice() {
            self.publish_head();
        }
    }

    /// The tick, the justified state, the votes and finality. `false` when the head stays: the
    /// core is halted, or the tick failed. No forkchoiceUpdated either way until
    /// [`Self::publish_head`].
    fn prepare_fork_choice(&mut self) -> bool {
        if self.halted().is_some() {
            return false;
        }
        let justified = self.store.justified_checkpoint().clone();
        if let Err(why) = self.tick() {
            tracing::warn!(%why, "fork choice did not tick: the head stays, no forkchoiceUpdated");
            return false;
        }
        if *self.store.justified_checkpoint() != justified {
            self.ensure_block_state(self.store.justified_checkpoint().root);
            // The epoch boundaries of `process_slots` need a verdict only for a deposit of a key
            // that is not in the registry. The import of a later block fetched it. If it is
            // missing, `get_head` fails, the head stays, and the next block import tries again.
            let verdict = |_: Vec<BlsSet>| BlsOutcome::NoVerdict("no VerifyBls call".into());
            let provider = Provider {
                post: None,
                config: &self.config,
                verdict: &verdict,
                deposits: &self.deposits,
                caches: RefCell::new(&mut self.caches),
            };
            keep_justified_state(&mut self.store, &provider);
        }
        self.ensure_vote_targets();
        self.votes.apply(&mut self.store, &self.committees);
        // It reads only the finalized checkpoint, so it does not wait for a head.
        self.note_finality();
        true
    }

    /// Writes `get_head` into [`Self::head`], sends forkchoiceUpdated when the arguments differ
    /// from the last ones sent, and then publishes the head. A FULL head is published only while
    /// its payload is still in the store, which [`Self::apply`] keeps aligned with the verdict
    /// frame.
    fn publish_head(&mut self) {
        match store_head(&self.store) {
            Ok(head) => {
                let before = std::mem::replace(&mut self.head, head);
                if before.block_root != head.block_root {
                    if let Some((columns, block)) = self.missing_columns(head.block_root) {
                        columns.committed(block);
                    }
                }
            }
            // The old head with the safe and finalized hashes of the store now is no fork choice
            // of the store: the EL gets nothing.
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "fork choice gave no head: the head stays, no forkchoiceUpdated"
                );
                return;
            }
        }
        self.send_forkchoice();
        self.announce();
    }

    /// Tells the head to the publisher, if there is one.
    fn announce(&mut self) {
        let node = self.head;
        let optimistic = bid_of(&self.store, &node.block_root).is_none_or(|bid| {
            self.is_optimistic(match node.payload_status {
                PayloadStatus::Full => &bid.block_hash,
                PayloadStatus::Empty | PayloadStatus::Pending => &bid.parent_block_hash,
            })
        });
        if let (Some(publisher), Some(imports)) = (&mut self.publisher, &mut self.imports) {
            publisher.head(Turn {
                store: &self.store,
                imports,
                head: node,
                optimistic,
                finalized_optimistic: self.finalized_optimistic,
                anchor_slot: self.anchor_slot,
            });
        }
        if let Err(why) = self.advance_base() {
            tracing::warn!(
                %why,
                "the finalized block is not the restart base yet: a restart uses the base before it"
            );
        }
    }

    /// Starts the write that makes the finalized block the restart base, once the head stamp that names it
    /// is on disk. So it runs after the publisher, and also at a start after a crash between the two. The
    /// write has a thread of its own, and a call here sees its end: each slot start gives one.
    fn advance_base(&mut self) -> Result<(), String> {
        let now = u64::try_from((self.clock)()).unwrap_or(u64::MAX);
        let Some(root) = self
            .imports
            .as_mut()
            .map(|imports| imports.poll_base(now))
            .transpose()
            .map_err(|e| e.to_string())?
            .flatten()
        else {
            return Ok(());
        };
        self.ensure_block_state(root);
        let (Some(block), Some(state)) = (self.store.block(root), self.store.block_state(root))
        else {
            return Err(format!("fork choice has no state of block {root}"));
        };
        if let Some(floor) = &self.floor {
            let bytes = state.ssz_bytes_len() as u64;
            floor.before_write(bytes).map_err(|e| e.to_string())?;
        }
        let Some(imports) = self.imports.as_mut() else {
            return Ok(());
        };
        // `on_block` keeps the state under the block whose `state_root` it has.
        imports
            .start_base(root, block.slot, state.clone(), |at| {
                fc_restore::descends(&self.store, at, root)
            })
            .map_err(|e| e.to_string())
    }

    /// The EL did not find the payload `hash`, or one that builds on it, VALID. The zero hash is no
    /// payload. `statuses` drops the finalized payload, so its answer is kept apart.
    fn is_optimistic(&self, hash: &Hash32) -> bool {
        if *hash == Hash32::ZERO {
            return false;
        }
        match self.statuses.status(hash) {
            Some(status) => status != ExecutionStatus::Valid,
            None => {
                let finalized = bid_of(&self.store, &self.finalized.root);
                finalized.is_none_or(|bid| bid.parent_block_hash != *hash)
                    || self.finalized_optimistic
            }
        }
    }

    /// The payload that the finalized block builds on, if it is VALID. The spec lets a node assume that
    /// for the anchor of the operator (`bellatrix/optimistic-sync.md`, "Checkpoint Sync"). It comes from
    /// the state, because the bid of a genesis block does not name the genesis payload.
    fn valid_finalized_payload(&self) -> Option<Hash32> {
        let root = self.store.finalized_checkpoint().root;
        let is_valid = !self.finalized_optimistic || root == self.anchor.root();
        let state = self.store.block_state(root).filter(|_| is_valid)?;
        Some(state.latest_block_hash)
    }

    /// `true` if the fast confirmation rule needs its update now. `head_slot` is the slot of the head
    /// once the waiting votes are applied.
    fn is_confirm_due(&mut self, head_slot: Option<Slot>) -> bool {
        if self.slot_updates.is_none() || self.halted().is_some() {
            return false;
        }
        let genesis_ms = u128::from(self.genesis_time) * 1000;
        let Some(since) = (self.clock)().checked_sub(genesis_ms) else {
            return false;
        };
        let slot_ms = u128::from(self.store.slot_duration_ms().get());
        let part = |ms: u128| u64::try_from(ms).unwrap_or(u64::MAX);
        let now = Now {
            slot: part(since / slot_ms),
            into_slot: Duration::from_millis(part(since % slot_ms)),
            store_slot: get_current_slot(&self.store),
            head_slot,
        };
        let updates = self.slot_updates.as_mut();
        let is_due = updates.is_some_and(|updates| updates.is_due(now));
        if !is_due && self.skip_slots() {
            // The EL has the confirmed block as the safe one, and no other turn is sure to come soon.
            self.publish_head();
        }
        is_due
    }

    /// Tells the rule which slots get no update. `true` if it gives no confirmed block any more.
    fn skip_slots(&mut self) -> bool {
        let Some(updates) = &self.slot_updates else {
            return false;
        };
        let was_ready = self.confirmation.state() == FcrState::Ready;
        let next = updates.next(get_current_slot(&self.store));
        self.confirmation.skip_to(&self.store, next);
        was_ready && self.confirmation.state() != FcrState::Ready
    }

    /// The update of the fast confirmation rule of the current slot (see
    /// [Fast confirmation](#fast-confirmation)), if it is still due. A new safe block goes to the EL.
    fn confirm(&mut self) {
        // The start of the turn can have halted the core.
        if !self.is_confirm_due(None) {
            return;
        }
        let start = std::time::Instant::now();
        self.votes.apply(&mut self.store, &self.committees);
        // The votes can move the head. `publish_head` below takes the new one, also if the rule has an
        // error or the new head is too old for it.
        let head = store_head(&self.store).unwrap_or(self.head);
        if self.is_confirm_due(Some(head.slot)) {
            if let Some(mut updates) = self.slot_updates.take() {
                let slot = get_current_slot(&self.store);
                updates.start(slot);
                let updated = self.update_confirmation(&mut updates, head, slot);
                match updated {
                    Ok(()) => self.keep_confirmed_root(&mut updates),
                    Err(error) => {
                        updates.failed();
                        tracing::warn!(%error, slot, "no fast confirmation in this slot");
                    }
                }
                updates.held(slot, start.elapsed());
                self.slot_updates = Some(updates);
            }
        }
        self.publish_head();
    }

    fn update_confirmation(
        &mut self,
        updates: &mut SlotUpdates<E>,
        head: Head,
        slot: Slot,
    ) -> Result<(), fork_choice::Error> {
        if let Some(state) = self.store.block_state(head.block_root) {
            for caches in [&mut updates.caches, &mut self.caches] {
                self.committees.lend(state, head.block_root, caches);
            }
        }
        let is_synced = updates.is_synced(head.slot, slot);
        // As in `prepare_fork_choice`: a deposit without a verdict is an error, and the import of the
        // next block fetches it.
        let verdict = |_: Vec<BlsSet>| BlsOutcome::NoVerdict("no VerifyBls call".into());
        let provider = Provider {
            post: None,
            config: &self.config,
            verdict: &verdict,
            deposits: &self.deposits,
            caches: RefCell::new(&mut updates.caches),
        };
        let finalized = self.valid_finalized_payload();
        let (store, statuses) = (&self.store, &self.statuses);
        let status = |root| block_status(store, statuses, finalized, root);
        self.confirmation.on_slot(
            store,
            &mut self.caches,
            &mut updates.sources,
            &provider,
            &status,
            is_synced,
        )
    }

    /// Stores the confirmed root for the next start, if it is another one. `None` writes nothing: the
    /// disk then still has the root of before the restart.
    fn keep_confirmed_root(&mut self, updates: &mut SlotUpdates<E>) {
        let confirmed = self.confirmation.confirmed_root(&self.store);
        let (Some(root), Some(imports)) = (confirmed, &mut self.imports) else {
            return;
        };
        if updates.stored == Some(root) {
            return;
        }
        match imports.record_confirmed_root(root) {
            Ok(()) => updates.stored = Some(root),
            Err(error) => tracing::warn!(%error, %root, "the confirmed root is not stored"),
        }
    }

    /// The confirmed block, if it can be the safe block of the head. `None` also if an error left the
    /// check of its chain owed, or if a slot that moves the checkpoints of the rule had no update.
    fn safe_root(&mut self) -> Option<Root> {
        self.skip_slots();
        self.confirmation
            .safe_root(&self.store, self.head.block_root)
    }

    /// Sends forkchoiceUpdated for the head when its arguments differ from the last ones sent. The sink
    /// of a node repeats the last ones by itself ([`crate::engine::reach`]).
    fn send_forkchoice(&mut self) {
        let confirmed = self.safe_root();
        let custody = *self.custody.borrow();
        let Some(sink) = self.sink.as_deref() else {
            return;
        };
        let view = View {
            store: &self.store,
            head: (self.head.block_root, self.head.payload_status),
            confirmed,
        };
        match forkchoice_args(&view, custody) {
            Ok(args) if self.sent != Some(args) => {
                sink.send(args);
                self.sent = Some(args);
            }
            Ok(_) => {}
            // A zero hash in its place would tell the EL that nothing is finalized.
            Err(missing) => tracing::warn!(%missing, "no forkchoiceUpdated for the new head"),
        }
    }

    /// A new finalized checkpoint of the store prunes the EL's verdicts at the bid
    /// `parent_block_hash` of its block, which the table keeps as the finalized payload. Nothing
    /// once the core halted: the table does not change then.
    fn note_finality(&mut self) {
        if self.halted().is_some() {
            return;
        }
        let finalized = self.store.finalized_checkpoint();
        if *finalized != self.finalized {
            if let Some(bid) = bid_of(&self.store, &finalized.root) {
                self.finalized_optimistic = self.is_optimistic(&bid.parent_block_hash);
                self.statuses.prune_finalized(&bid.parent_block_hash);
            }
            self.finalized = finalized.clone();
            self.feed_finalized();
        }
        self.prune_park();
    }

    /// Publishes the registries of the new finalized checkpoint to the key feeds.
    fn feed_finalized(&self) {
        let Some(feeds) = &self.key_feeds else {
            return;
        };
        let finalized = self.store.finalized_checkpoint();
        let Some(state) = self.store.block_state(finalized.root) else {
            tracing::warn!(root = %finalized.root, "no finalized state: the key feeds keep the last registry");
            return;
        };
        feeds.finalized(state.clone(), finalized.epoch);
    }

    /// Drops the parked envelopes that finality or age has passed, but for that of the anchor while the
    /// core waits for it.
    fn prune_park(&mut self) {
        let finalized = E::start_slot_at_epoch(self.store.finalized_checkpoint().epoch);
        let current = get_current_slot(&self.store);
        self.park.expire(finalized, current, self.waiting_anchor());
        self.told.retain(|_, slot| *slot > finalized);
    }

    /// Each answer of the sink that is not taken yet, in order ([`Self::fcu_answer`]): at most the
    /// INVALIDs it keeps and the latest, so answers that come meanwhile do not prolong the turn.
    /// Then the head follows, once, if a payload left the store. Nothing once the core halted: a
    /// call already on its way when the sink halted moves nothing, and if one of these answers sets
    /// the EL contradiction, the head stays, whatever the answers before it removed.
    fn fcu_answers(&mut self) {
        let mut removed = false;
        for _ in 0..=MAX_UNREAD_INVALID {
            if self.halted().is_some() {
                return;
            }
            let Some(outcome) = self.sink.as_deref().and_then(|sink| sink.take_outcome()) else {
                break;
            };
            removed |= self.fcu_answer(&outcome);
        }
        if removed {
            self.refresh();
            self.halt_on_contradiction();
        }
    }

    /// One answer to a forkchoiceUpdated (see [Fork choice](#fork-choice)). INVALID with a
    /// `latestValidHash` for the head hash sent counts, and so does INVALID with a null
    /// `latestValidHash` for the FULL head ([`Self::drop_head_payload`]). INVALID_BLOCK_HASH is a
    /// protocol fault that sets the EL contradiction ([`ExecutionStatuses::record_head`]). `true` if
    /// a payload left the store: the caller refreshes the head.
    fn fcu_answer(&mut self, outcome: &FcuOutcome) -> bool {
        let head = outcome.args.head_block_hash;
        let (Some(status), None) = (&outcome.response.status, &outcome.response.error) else {
            return false;
        };
        let verdict = map_proto(status, head);
        let walk = match verdict {
            ElVerdict::Invalid {
                latest_valid_hash: None,
            } => return self.drop_head_payload(head),
            ElVerdict::Invalid {
                latest_valid_hash: Some(lvh),
            } => self.head_root_for_hash(head).map(|root| (root, lvh)),
            ElVerdict::NotVerified(Reason::InvalidBlockHash) => None,
            ElVerdict::Valid | ElVerdict::Optimistic | ElVerdict::NotVerified(_) => return false,
        };
        self.statuses.record_head(head, &verdict);
        let removed = self.drop_invalid(walk);
        self.halt_on_contradiction();
        removed
    }

    /// The head block when its bid `block_hash` is `hash`.
    fn head_root_for_hash(&self, hash: Hash32) -> Option<Root> {
        let root = self.head.block_root;
        self.store.block(root).and_then(|block| {
            (block.body.signed_execution_payload_bid.message.block_hash == hash).then_some(root)
        })
    }

    /// A null `latestValidHash` for the FULL head `hash`: only that block leaves `store.payloads`.
    /// The execution status stays as it was, and this is not an EL contradiction. `true` if it
    /// left.
    ///
    /// Nothing leaves if `hash` is not the payload of a FULL head: the head moved on since the call.
    /// A conformant EL gives a hash here. If it is true that the payload is invalid, the newPayload
    /// of each child is INVALID too. And a VALID of a child would not bring back a payload that
    /// left.
    fn drop_head_payload(&mut self, hash: Hash32) -> bool {
        let full = self.head.payload_status == PayloadStatus::Full;
        let Some(root) = self.head_root_for_hash(hash).filter(|_| full) else {
            tracing::warn!(
                %hash,
                "ignored: INVALID without a latestValidHash for a forkchoiceUpdated that is not of \
                 the head: the EL does not conform to the Engine API"
            );
            return false;
        };
        let removed = invalidate_after_latest_valid_hash(&mut self.store, root, None);
        if removed {
            self.drop_envelopes();
        }
        removed
    }

    /// After a verdict in the table: `true` on an EL contradiction, and the sink halts. Else the
    /// invalid payloads leave the fork choice store ([`Self::drop_invalid`]), and the head follows
    /// if one did.
    fn reconcile(&mut self, walk: Option<(Root, Hash32)>) -> bool {
        if self.drop_invalid(walk) {
            self.refresh();
        }
        self.halt_on_contradiction()
    }

    /// If a payload became `Invalid`, and there is no EL contradiction, each verified payload that
    /// the table now has `Invalid` leaves the fork choice store: `true` if one did. A verdict that
    /// made no payload `Invalid` cannot invalidate a verified payload, so the store is not scanned.
    /// If the justified block builds on a payload that would leave (or left) the store, that is a
    /// contradiction too: the store stays as it was (see [Fork choice](#fork-choice)).
    fn drop_invalid(&mut self, walk: Option<(Root, Hash32)>) -> bool {
        let mut removed = false;
        let finalized = self.store.finalized_checkpoint().root;
        if !self.statuses.el_contradiction()
            && self.statuses.take_invalidated()
            && !latch_justified(&self.store, finalized, &mut self.statuses)
        {
            if let Some((root, lvh)) = walk {
                removed |= invalidate_after_latest_valid_hash(&mut self.store, root, Some(lvh));
            }
            let statuses = &self.statuses;
            let invalid = |hash: &Hash32| statuses.status(hash) == Some(ExecutionStatus::Invalid);
            removed |= invalidate_payloads(&mut self.store, invalid);
        }
        if removed {
            self.drop_envelopes();
        }
        removed
    }

    /// Deletes the stored envelopes above finality whose payload left the fork choice store. A failure
    /// leaves them on disk, where a by-root request can still get one.
    fn drop_envelopes(&mut self) {
        let Some((finalized, _)) = self.finalized_block() else {
            return;
        };
        let (store, budget) = (&self.store, self.disk_budget.as_deref());
        let verified = |root: &[u8; 32]| is_payload_verified(store, (*root).into());
        let Some(imports) = self.imports.as_mut() else {
            return;
        };
        if let Err(error) = imports.drop_envelopes(finalized, budget, verified) {
            tracing::error!(%error, "the envelopes of INVALID payloads stay on disk");
        }
    }

    /// `true` on an EL contradiction: no envelope waits any more, and the sink halts.
    fn halt_on_contradiction(&mut self) -> bool {
        if self.statuses.el_contradiction() {
            self.drop_waiting_envelopes();
            if let Some(sink) = self.sink.as_deref() {
                sink.halt();
            }
            return true;
        }
        false
    }

    /// Drops every accepted envelope that waits for a try.
    fn drop_waiting_envelopes(&mut self) {
        self.park.clear();
    }

    /// Why the core imports nothing any more, if it halted: the EL contradicted itself, or an
    /// import reached fork choice and not the disk.
    fn halted(&self) -> Option<&'static str> {
        if self.statuses.el_contradiction() {
            Some(EL_CONTRADICTION)
        } else if self.import_lost {
            Some(IMPORT_LOST)
        } else {
            None
        }
    }

    /// The deadline of the VerifyBls calls of an import that starts now: the verify timeout, or
    /// the next slot start of the wall clock if that comes first, so that the core is free for
    /// the next slot. On the clock of the timers of `runtime`. A timeout past the range of
    /// `Instant` gives no time at all.
    fn deadline(&self, runtime: &Handle) -> Instant {
        let left = to_next_slot(
            (self.clock)(),
            self.genesis_time,
            self.config.slot_duration_ms(),
        );
        let _context = runtime.enter();
        let now = Instant::now();
        now.checked_add(self.verify_timeout.min(left))
            .unwrap_or(now)
    }

    /// The next slot start of the wall clock, on the clock of the timers of `runtime`. At most one
    /// slot from now: a wall clock that is wrong, for example long before genesis, is read again.
    fn next_slot_start(&self, runtime: &Handle) -> Instant {
        let _context = runtime.enter();
        // Read before the wall clock, so that the result is not after the slot start.
        let now = Instant::now();
        let slot_ms = self.config.slot_duration_ms();
        let left = to_next_slot((self.clock)(), self.genesis_time, slot_ms);
        // Past the range of `Instant`, wait 1 s: a timer that is always due starves the queues.
        now.checked_add(left.min(Duration::from_millis(slot_ms)))
            .or_else(|| now.checked_add(Duration::from_secs(1)))
            .unwrap_or(now)
    }

    /// The most slots one turn ticks. A test can lower it.
    fn tick_cap_slots(&self) -> u64 {
        #[cfg(feature = "test-hooks")]
        if let Some(slots) = self.hooks.tick_cap_slots {
            return slots;
        }
        MAX_TICK_SLOTS_PER_TURN
    }

    /// `true` if the wall clock is in a later slot than the store: a slot to tick to.
    fn has_new_slot(&self) -> bool {
        self.check_slot(get_current_slot(&self.store).saturating_add(1))
            .is_ok()
    }

    /// `true` if the limit of this turn, or of an earlier one (`before`), stopped a tick and the store
    /// is still before the slot of the wall clock: it ticks on in a later turn. Never once the core
    /// halted, as the store does not tick then.
    fn is_behind(&self, before: bool) -> bool {
        // A tick that failed and did not move the store must not be run again at once.
        if self.tick_stuck_at == Some(self.store.time_ms()) {
            return false;
        }
        (before || self.store.time_ms() >= self.tick_limit)
            && self.halted().is_none()
            && self.has_new_slot()
    }

    /// The slot of the wall clock, `None` before genesis.
    fn wall_slot(&self) -> Option<Slot> {
        let since = (self.clock)().checked_sub(u128::from(self.genesis_time) * 1000)?;
        let slot = since.checked_div(u128::from(self.config.slot_duration_ms()))?;
        Some(Slot::try_from(slot).unwrap_or(Slot::MAX))
    }

    /// The slot of the wall clock. `Err` (why, for the log) if `slot` is more than
    /// [`MAX_FUTURE_SLOTS`] ahead of it or after the current slot of the fork choice store at
    /// that clock (`on_tick` never goes back), or if the wall clock is before genesis.
    fn check_slot(&self, slot: Slot) -> Result<Slot, String> {
        let wall_slot = self
            .wall_slot()
            .ok_or_else(|| format!("the wall clock {} ms is before genesis", (self.clock)()))?;
        if slot > wall_slot.saturating_add(MAX_FUTURE_SLOTS) {
            return Err(format!(
                "block slot {slot} is more than {MAX_FUTURE_SLOTS} slot ahead of the wall-clock \
                 slot {wall_slot}"
            ));
        }
        let current = get_current_slot(&self.store).max(wall_slot);
        if slot > current {
            return Err(format!(
                "block slot {slot} is after the current slot {current} of fork choice"
            ));
        }
        Ok(wall_slot)
    }
}

/// The park key of a post-state bid: its builder, or the block proposer when the bid is a
/// self-build.
fn verified_proposer(
    bid_builder: ValidatorIndex,
    header_proposer: ValidatorIndex,
) -> ValidatorIndex {
    if bid_builder == BUILDER_INDEX_SELF_BUILD {
        header_proposer
    } else {
        bid_builder
    }
}

/// Why a handler of the fork choice store refused, for the log.
fn refused(e: fork_choice::Error) -> String {
    format!("fork choice: {e}")
}

/// The state transition of fork choice for one block: the post-state that the core computed
/// for it, and `process_slots` with the VerifyBls calls of the import.
struct Provider<'a, E: Preset> {
    /// `None` for a tick alone, where no block goes to the store.
    post: Option<&'a BeaconState<E>>,
    config: &'a ChainConfig,
    verdict: &'a dyn Fn(Vec<BlsSet>) -> BlsOutcome,
    deposits: &'a DepositVerdicts,
    caches: RefCell<&'a mut TransitionCaches>,
}

impl<E: Preset> StateProvider<E> for Provider<'_, E> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        _: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        let post = self.post.ok_or_else(|| {
            StfError::SignatureBackend(BackendError("a tick has no post-state".into()))
        })?;
        state.clone_from(post);
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        let keys = state.clone();
        let caches = &mut *self.caches.borrow_mut();
        let (config, verdict) = (self.config, self.verdict);
        process_empty_slots(state, slot, &keys, config, verdict, self.deposits, caches)
            .map_err(|e| StfError::SignatureBackend(BackendError(e)))
    }
}

/// Keeps the state of the justified checkpoint of `store`, which `get_head` reads. In the spec
/// `on_attestation` keeps it. Here the votes do not (`core/votes.rs`). Without it, `get_head` fails.
fn keep_justified_state<E: Preset>(store: &mut Store<E>, provider: &Provider<'_, E>) {
    let justified = store.justified_checkpoint().clone();
    if let Err(e) = store_target_checkpoint_state(store, provider, &justified) {
        tracing::warn!(error = %e, "no state of the justified checkpoint");
    }
}

/// Sets the EL contradiction if the justified block of `store` builds on a payload that left
/// `store.payloads` or that `statuses` has `Invalid`, down to the block `finalized`
/// (`is_justified_on_invalid_payload`), and returns whether it did (see
/// [Fork choice](#fork-choice)).
fn latch_justified<E: Preset>(
    store: &Store<E>,
    finalized: Root,
    statuses: &mut ExecutionStatuses,
) -> bool {
    let invalid = |hash: &Hash32| statuses.status(hash) == Some(ExecutionStatus::Invalid);
    if !is_justified_on_invalid_payload(store, finalized, invalid) {
        return false;
    }
    tracing::error!(
        justified = %store.justified_checkpoint().root,
        "the justified checkpoint builds on a payload the EL found INVALID: halting"
    );
    statuses.set_contradiction();
    true
}

/// After `on_tick` (before its prune) or `on_block` of an import: if the justified checkpoint of
/// `store` moved from `justified` and [`latch_justified`] sets the EL contradiction down to
/// `finalized`, the finalized root before that step, `sink` halts and the import is IGNORE. The
/// step can move the finalized checkpoint too. A justified checkpoint that did not move was
/// checked when it moved or when a payload became `Invalid` (`reconcile`).
fn check_justified<E: Preset>(
    store: &Store<E>,
    statuses: &mut ExecutionStatuses,
    sink: Option<&dyn ForkchoiceSink>,
    justified: &Checkpoint,
    finalized: Root,
) -> Result<(), String> {
    if store.justified_checkpoint() == justified || !latch_justified(store, finalized, statuses) {
        return Ok(());
    }
    if let Some(sink) = sink {
        sink.halt();
    }
    Err(EL_CONTRADICTION.into())
}

/// The post-state of block `root` as a pre-state: the one of the LRU, else the one of the fork
/// choice store, which holds the post-state of each block until finality prunes it (see
/// [Seen roots](#seen-roots)). A peek: the order of use of the LRU does not change.
fn pre_state<'a, E: Preset>(
    snapshots: &'a Snapshots<BeaconState<E>>,
    store: &'a Store<E>,
    root: &Root,
) -> Option<&'a BeaconState<E>> {
    snapshots.peek(root).or_else(|| store.block_state(*root))
}

/// `true` if `store` holds block `root` and it descends from the finalized checkpoint: the check of
/// `insert_verified_payload`.
fn on_finalized_chain<E: Preset>(store: &Store<E>, root: Root) -> bool {
    let finalized = store.finalized_checkpoint();
    get_checkpoint_block(store, root, finalized.epoch) == Ok(finalized.root)
}

/// `true` if block `root` is the block `head`, or an ancestor of it whose payload is on the chain of
/// `head` too. That chain has no use for the payload of an EMPTY ancestor.
fn is_on_chain<E: Preset>(store: &Store<E>, head: Root, root: Root) -> bool {
    let head = ForkChoiceNode {
        root: head,
        payload_status: fork_choice::PayloadStatus::Pending,
    };
    store.block(root).is_some_and(|block| {
        get_ancestor(store, head, block.slot).is_ok_and(|ancestor| {
            ancestor.root == root && ancestor.payload_status != fork_choice::PayloadStatus::Empty
        })
    })
}

/// `get_head` of `store`, with the slot and the state root of its block.
fn store_head<E: Preset>(store: &Store<E>) -> Result<Head, fork_choice::Error> {
    let node = get_head(store)?;
    let block = store
        .block(node.root)
        .ok_or(fork_choice::Error::UnknownBlock(node.root))?;
    let payload_status = match node.payload_status {
        fork_choice::PayloadStatus::Empty => PayloadStatus::Empty,
        fork_choice::PayloadStatus::Full => PayloadStatus::Full,
        fork_choice::PayloadStatus::Pending => PayloadStatus::Pending,
    };
    Ok(Head {
        block_root: node.root,
        slot: block.slot,
        state_root: block.state_root,
        payload_status,
    })
}

/// The status of block `root` for the fast confirmation rule: that of the payload it builds on (see
/// [Fast confirmation](#fast-confirmation)). `finalized` is the payload of
/// [`ChainCore::valid_finalized_payload`], which the table does not keep. The zero hash is no payload.
fn block_status<E: Preset>(
    store: &Store<E>,
    statuses: &ExecutionStatuses,
    finalized: Option<Hash32>,
    root: Root,
) -> Option<fcr::ExecutionStatus> {
    let parent = bid_of(store, &root)?.parent_block_hash;
    if parent == Hash32::ZERO {
        return Some(fcr::ExecutionStatus::Valid);
    }
    match statuses.status(&parent) {
        Some(ExecutionStatus::Valid) => Some(fcr::ExecutionStatus::Valid),
        Some(ExecutionStatus::Optimistic) => Some(fcr::ExecutionStatus::Optimistic),
        Some(ExecutionStatus::Invalid) => Some(fcr::ExecutionStatus::Invalid),
        None => (finalized == Some(parent)).then_some(fcr::ExecutionStatus::Valid),
    }
}

/// The bid of block `root` of `store`, which holds Gloas blocks only.
fn bid_of<E: Preset>(store: &Store<E>, root: &Root) -> Option<Bid> {
    let bid = &store
        .block(*root)?
        .body
        .signed_execution_payload_bid
        .message;
    Some(Bid {
        block_hash: bid.block_hash,
        parent_block_hash: bid.parent_block_hash,
    })
}

/// The fork choice store as the view of the forkchoiceUpdated arguments, with its head.
struct View<'a, E: Preset> {
    store: &'a Store<E>,
    head: (Root, PayloadStatus),
    confirmed: Option<Root>,
}

impl<E: Preset> ForkchoiceView for View<'_, E> {
    fn head(&self) -> (Root, PayloadStatus) {
        self.head
    }

    fn bid_of(&self, root: &Root) -> Option<Bid> {
        bid_of(self.store, root)
    }

    fn finalized_root(&self) -> Root {
        self.store.finalized_checkpoint().root
    }

    fn justified_root(&self) -> Root {
        self.store.justified_checkpoint().root
    }

    fn confirmed_root(&self) -> Option<Root> {
        self.confirmed
    }
}

/// The slot and the proposer index of `block`: what its place is counted for while it waits for a
/// newPayload call ([`MAX_HELD_BLOCKS_PER_PROPOSER_PER_SLOT`]).
pub(super) fn proposal<E: Preset>(block: &SignedBeaconBlock<E>) -> (Slot, ValidatorIndex) {
    (block.message.slot, block.message.proposer_index)
}

/// `true` if validator `index` is in the registry of `state`.
fn in_registry<E: Preset>(state: &BeaconState<E>, index: ValidatorIndex) -> bool {
    registry_key(state, index).is_some()
}

/// Why validator `index` of `state` cannot propose a block at `epoch`, a later epoch than the
/// state, or `None`: it is slashed, or exited or withdrawable at `epoch`. Slots without a block
/// do not unslash a validator, or move a set exit or withdrawable epoch later. `None` for a
/// validator that is not active yet, and for an index past the registry.
fn cannot_propose<E: Preset>(
    state: &BeaconState<E>,
    index: ValidatorIndex,
    epoch: Epoch,
) -> Option<String> {
    let validator = state.validators.get(usize::try_from(index).ok()?)?;
    if validator.slashed {
        Some("is slashed".into())
    } else if validator.exit_epoch <= epoch {
        Some(format!(
            "exits at epoch {}, not after the block epoch {epoch}",
            validator.exit_epoch
        ))
    } else if validator.withdrawable_epoch <= epoch {
        Some(format!(
            "is withdrawable at epoch {}, not after the block epoch {epoch}",
            validator.withdrawable_epoch
        ))
    } else {
        None
    }
}

/// The registry key of validator `index` in `state`.
fn registry_key<E: Preset>(state: &BeaconState<E>, index: ValidatorIndex) -> Option<BLSPubkey> {
    let index = usize::try_from(index).ok()?;
    state
        .validators
        .get(index)
        .map(|validator| validator.pubkey)
}

/// The answer to an import after the VerifyBls call of its proposer set gave `checked`, or
/// `None` if the import goes on. A caller that stopped waiting during the call gets IGNORE, and
/// the core keeps no refusal, also of an INVALID verdict. An INVALID verdict is kept in
/// `refused` for that signature only, as the block root does not commit to it. No verdict is
/// IGNORE.
fn signature_stop<E: Preset>(
    refused: &mut Refused<Outcome>,
    block_root: Root,
    block: &SignedBeaconBlock<E>,
    reply: &Reply,
    checked: Result<(), NotImported>,
) -> Option<Outcome> {
    if reply.is_closed() {
        return Some(Outcome::Ignored(CALLER_GONE.into()));
    }
    match checked {
        Ok(()) => None,
        Err(NotImported::Invalid(e)) => {
            Some(refused.refuse(block_root, Some(block.signature), Outcome::Invalid(e)))
        }
        Err(NotImported::Ignored(why)) => Some(Outcome::Ignored(why)),
    }
}

/// Starts the call of an import for the verdicts of `sets` that `deposits` does not have. `false` if it has
/// each one, or there is no verifier.
fn ask_deposits<E: Preset>(
    deposits: &mut DepositVerdicts,
    sets: Vec<SignatureSet>,
    steps: &Steps<E>,
    runtime: &Handle,
) -> bool {
    let Some(call) = deposits.ask(sets, steps.deadline()) else {
        return false;
    };
    steps.start(runtime, async move { Answer::Deposits(call.await) });
    true
}

/// The time from `now_ms` (Unix milliseconds) to the start of the next slot, on a chain whose
/// slot 0 starts at `genesis_time` (Unix seconds) and whose slots last `slot_ms`. Before
/// genesis, the time to genesis.
fn to_next_slot(now_ms: u128, genesis_time: u64, slot_ms: u64) -> Duration {
    let genesis_ms = u128::from(genesis_time) * 1000;
    let slot_ms = u128::from(slot_ms.max(1));
    let next = match now_ms.checked_sub(genesis_ms) {
        Some(since) => genesis_ms + (since / slot_ms + 1) * slot_ms,
        None => genesis_ms,
    };
    Duration::from_millis(u64::try_from(next - now_ms).unwrap_or(u64::MAX))
}

/// The queues the core polls besides the three item queues.
struct Waits<'a, E: Preset> {
    /// While an import is paused, no other one starts.
    paused: Option<&'a mut Paused<E>>,
    retry: &'a mut VecDeque<ImportItem<E>>,
    freed: &'a mut VecDeque<GossipItem<E>>,
    /// The block of the accepted envelope to try next.
    kept: Option<Root>,
    /// An item of the queues goes before `kept`.
    item_first: bool,
    /// The fast confirmation rule needs its update.
    confirm: bool,
    statuses: &'a mut Option<watch::Receiver<DaStatuses>>,
}

/// The next event of the core, in this order:
///
/// - the verdict of a newPayload call;
/// - `slot_start`, if it passed;
/// - the answer to the paused import;
/// - a block of `retry`, unless an import is paused;
/// - an accepted envelope, unless an item goes first;
/// - a data-availability wake;
/// - a gossip item of `freed`;
/// - an item of `queue` while it is `open`, with the update of the fast confirmation rule before the gossip
///   queue;
/// - that accepted envelope;
/// - at once the next tick of a store that is `behind` the wall clock.
///
/// `None` once the queues are closed and empty and nothing is waiting.
async fn next_event<'a, E: Preset>(
    landing: &mut mpsc::Receiver<Landed>,
    rebuilds: &mut mpsc::Receiver<Rebuilt<E>>,
    waits: &mut Waits<'a, E>,
    queue: &mut CoreQueue<E>,
    open: bool,
    slot_start: Instant,
    behind: bool,
) -> Option<Event<E>> {
    let imports = waits.paused.is_none();
    let passed = poll_fn(|_| {
        if Instant::now() < slot_start {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    });
    tokio::select! {
        biased;
        Some(landed) = landing.recv() => Some(Event::Landed(landed)),
        Some(done) = rebuilds.recv() => Some(Event::Rebuilt(done)),
        () = passed => Some(Event::SlotStart),
        Some(answer) = resumed(&mut waits.paused) => Some(Event::Resume(answer)),
        // Polled, and so popped, only if no verdict landed.
        Some(item) = async { waits.retry.pop_front() }, if imports => {
            Some(Event::Item(Item::Import(item)))
        }
        Some(root) = ready(waits.kept), if !waits.item_first => Some(Event::Kept(root)),
        () = data_changed(waits.statuses) => Some(Event::DataReady),
        Some(item) = async { waits.freed.pop_front() } => {
            Some(Event::Item(Item::Gossip(GossipQueued::Item(Box::new(item)))))
        }
        // `None` once every sender is gone. That is the core's exit, not a disabled arm:
        // a closed channel that only disables its arm would leave the slot timer running.
        event = queued(queue, imports, waits.confirm), if open => event,
        Some(root) = ready(waits.kept) => Some(Event::Kept(root)),
        () = ready(()), if behind => Some(Event::SlotStart),
        // Wakes an idle core: polled only if there is nothing to serve.
        Some(()) = wake_at(slot_start) => Some(Event::SlotStart),
        else => None,
    }
}

/// The next item of `queue`, or a data wake on its channel. With `confirm`, [`Event::Confirm`] goes
/// before the gossip queue, which can always have an item. `None` once every sender is gone
/// and the queues are empty. A closed data channel is not a wake. Without `imports`, it leaves the blocks
/// and the envelopes to import in their queues.
async fn queued<E: Preset>(
    queue: &mut CoreQueue<E>,
    imports: bool,
    confirm: bool,
) -> Option<Event<E>> {
    tokio::select! {
        biased;
        Some(()) = queue.data_ready.recv() => Some(Event::DataReady),
        Some(item) = queue.import.recv(), if imports => Some(Event::Item(Item::Import(item))),
        Some(item) = queue.envelope.recv(), if imports => Some(Event::Item(Item::Envelope(item))),
        Some(item) = queue.block.recv() => {
            queue.metrics.dequeued();
            Some(Event::Item(Item::Gossip(item)))
        }
        () = ready(()), if confirm => Some(Event::Confirm),
        Some(item) = queue.gossip.recv() => {
            queue.metrics.dequeued();
            Some(Event::Item(Item::Gossip(item)))
        }
        Some(item) = queue.backfill.recv() => Some(Event::Backfill(item)),
        else => None,
    }
}

/// The answer to the import `paused`. `None` if no import is paused.
async fn resumed<E: Preset>(paused: &mut Option<&mut Paused<E>>) -> Option<Result<Answer, String>> {
    Some(paused.as_mut()?.answer().await)
}

/// The next change of `statuses`, or a future that never wakes when there is no watch or the
/// sender is gone. A gone sender must not spin.
async fn data_changed(statuses: &mut Option<watch::Receiver<DaStatuses>>) {
    let Some(watch) = statuses.as_mut() else {
        pending::<()>().await;
        return;
    };
    if watch.changed().await.is_err() {
        pending::<()>().await;
    }
}

/// The verify.v1 signer of an envelope on gossip. A validator is an index. A builder carries
/// its key version and the 48-byte key, and is never inline.
fn gossip_envelope_signer<E: Preset>(
    state: &BeaconState<E>,
    signer: &SignerRef,
    feed: &BuilderFeed,
) -> Result<Signer, &'static str> {
    match *signer {
        SignerRef::Validator(validator_index) => Ok(Signer {
            validator_index,
            namespace: KeyNamespace::Validator as i32,
            ..Default::default()
        }),
        SignerRef::Builder { index, version } => {
            let built = builder_signer(state, index, VerifyOrigin::Gossip, feed)
                .map_err(|_| "the builder of the envelope has no key")?;
            let builder = built
                .builder
                .as_ref()
                .ok_or("the builder signer has no builder")?;
            if builder.key_version != version {
                return Err("the builder key version does not match the post-state");
            }
            if builder.inline || builder.pubkey.len() != 48 {
                return Err("a gossip builder signer is not the index form");
            }
            Ok(built)
        }
        SignerRef::Inline(_) => Err("a gossip signer carries its key"),
    }
}

/// Waits until `at`, or `None` once the runtime shut down. The timer is in a task of its own: a
/// timer that the core thread polls panics when the runtime shuts down.
async fn wake_at(at: Instant) -> Option<()> {
    let mut timer = JoinSet::new();
    timer.spawn(tokio::time::sleep_until(at));
    timer.join_next().await?.ok()
}

/// Sends `outcome` on `reply` as the answer of turn `turn`. A caller that stopped waiting has
/// nothing to answer.
fn answer(reply: Reply, turn: u64, outcome: Outcome) {
    let _ = reply.send(Served { turn, outcome });
}

/// The verdict of `verifier` on `sets`, or none by `deadline` ([`verdict_by`]): for an envelope import.
/// The call runs on `runtime`; the core thread waits for it.
fn verify<V: BlsVerifier + 'static>(
    runtime: &Handle,
    verifier: &Arc<V>,
    sets: Vec<BlsSet>,
    deadline: Instant,
) -> BlsOutcome {
    let verifier = Arc::clone(verifier);
    let call = runtime.spawn(async move { verdict_by(&*verifier, sets, deadline).await });
    runtime
        .block_on(call)
        .unwrap_or_else(|e| BlsOutcome::NoVerdict(format!("the VerifyBls call failed: {e}")))
}

/// The verdict of `verifier` on `sets`, or none by `deadline`. A deadline that passed sends
/// nothing, and a verdict that comes at or after the deadline is no verdict: a late VALID never
/// commits.
pub(crate) async fn verdict_by<V: BlsVerifier>(
    verifier: &V,
    sets: Vec<BlsSet>,
    deadline: Instant,
) -> BlsOutcome {
    if Instant::now() >= deadline {
        return BlsOutcome::NoVerdict(format!("{NO_VERDICT_IN_TIME}: no time left"));
    }
    // The deadline of the verifier, not a second timer: it stops only a verifier that does
    // not keep its deadline. `BlsClient` closes its stream when a call that sent its
    // request is dropped, so this cannot leave a request in its window.
    let outcome = tokio::time::timeout_at(deadline, verifier.verify_sets(sets, deadline))
        .await
        .unwrap_or_else(|_| BlsOutcome::NoVerdict(NO_VERDICT_IN_TIME.into()));
    // `timeout_at` polls the call before its timer, so a verdict that is ready at the
    // deadline gets through it.
    match outcome {
        BlsOutcome::Valid | BlsOutcome::Invalid if Instant::now() >= deadline => {
            BlsOutcome::NoVerdict(format!("{NO_VERDICT_IN_TIME}: the verdict came at it"))
        }
        outcome => outcome,
    }
}

/// The verdict on a batch of a transition over empty slots: it asks for deposit verdicts only, and the core
/// has those.
fn no_call(_: Vec<BlsSet>) -> BlsOutcome {
    BlsOutcome::NoVerdict("no VerifyBls call in the empty slots".into())
}

/// The time on the clock of `runtime`, as each deadline.
pub(super) fn now_on(runtime: &Handle) -> Instant {
    let _context = runtime.enter();
    Instant::now()
}

/// Why a gossip message has no verdict that came to the core, or waited there, past its deadline.
const TOO_LATE: &str = "the chain core was busy until the deadline";

/// Why a gossip item is IGNORE after 500 ms in the queue. The core does not validate it.
const QUEUE_TOO_OLD: &str = "the gossip item waited 500 ms in the queue";

/// The no-verdict reason of a VerifyBls call without a verdict before its deadline.
pub(super) const NO_VERDICT_IN_TIME: &str = "no verdict by the deadline";

/// The IGNORE reason of each import once the EL contradicted itself.
const EL_CONTRADICTION: &str = "the EL contradicted itself: no import until manual intervention";

/// The IGNORE reason of each import without [`ChainCore::with_import_store`].
const NO_IMPORT_STORE: &str = "no import store is set";

/// The IGNORE reason of each item after an import that is in fork choice and not on disk.
const IMPORT_LOST: &str = "an import did not reach the disk: no import until a restart";

/// The IGNORE reason of an import whose caller dropped the receiver of the answer.
const CALLER_GONE: &str = "the caller stopped waiting for the answer";

/// The IGNORE reason of an envelope whose newPayload call cl-engine could not send before the
/// next slot start: no call is made, and the envelope can come again.
const TIMEOUT_UNSENT: &str =
    "TIMEOUT unsent: cl-engine cannot send the newPayload call before the next slot start";

#[cfg(test)]
struct OpenData;

#[cfg(test)]
impl DataAvailabilityCheck for OpenData {
    fn is_data_available(&self, _root: Root) -> DataAvailability {
        DataAvailability::Available
    }
}

/// A [`StateProvider`] that installs a post-state the test already computed.
#[cfg(test)]
struct CopyPost<'a, E: Preset> {
    post: &'a BeaconState<E>,
}

#[cfg(test)]
impl<E: Preset> StateProvider<E> for CopyPost<'_, E> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        _block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        *state = self.post.clone();
        Ok(())
    }

    /// Only the slot: the weights of the justified state need no more.
    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::common::{AttestationData, SingleAttestation};
    use consensus_types::Minimal;
    use state_transition::caches::CommitteeCache;
    use state_transition::testing::signed_block;
    use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
    use testkit::anchor::load_anchor;

    /// A core on the genesis block of the pinned export.
    fn genesis_core() -> ChainCore<Minimal> {
        let pinned = pinned_export().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let files = AnchorFiles::genesis(&pinned.export).unwrap();
        files.write(dir.path()).unwrap();
        let (state, block) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        ChainCore::from_anchor(state, block, pinned.config.clone()).unwrap()
    }

    /// A backfill that came first still waits for each other item. An import that cannot start in a pause
    /// does not hold it.
    #[tokio::test]
    async fn the_blocks_of_a_backfill_come_last() {
        for is_paused in [false, true] {
            let (sender, mut queue) = queue::<Minimal>(1);
            let mut store = pin!(sender.store_backfill(|reply| BackfillItem {
                blocks: Vec::new(),
                envelopes: Vec::new(),
                window_start: 1,
                reply,
            }));
            tokio::select! {
                biased;
                stored = &mut store => panic!("no core serves it: {stored:?}"),
                () = ready(()) => {}
            }
            let block = p2p_wire::testkit::gloas_block::<Minimal>(1);
            let _import = sender.import(block).unwrap();
            sender.notify_data();
            let first = queued(&mut queue, !is_paused, false).await;
            assert!(matches!(first, Some(Event::DataReady)));
            if !is_paused {
                let next = queued(&mut queue, true, false).await;
                assert!(matches!(next, Some(Event::Item(Item::Import(_)))));
            }
            let last = queued(&mut queue, !is_paused, false).await;
            assert!(matches!(last, Some(Event::Backfill(_))));
        }
    }

    #[test]
    fn the_clock_of_a_new_core_is_the_steady_one() {
        assert!(Arc::ptr_eq(&genesis_core().clock, &steady()));
    }

    /// The payload of the finalized block is VALID for the fast confirmation if the EL said so, or if that
    /// block is the anchor of the operator. Its hash is the one of the genesis state, because the bid of
    /// a genesis block does not name it.
    #[test]
    fn the_payload_of_the_anchor_is_valid_and_a_later_one_needs_the_el() {
        let mut core = genesis_core();
        let root = core.anchor.root();
        let payload = core.store.block_state(root).unwrap().latest_block_hash;
        assert!(core.finalized_optimistic);
        assert_eq!(core.valid_finalized_payload(), Some(payload));
        core.anchor = Anchor::new(Root::repeat_byte(0x11));
        assert_eq!(core.valid_finalized_payload(), None);
        core.finalized_optimistic = false;
        assert_eq!(core.valid_finalized_payload(), Some(payload));
    }

    /// The update runs no shuffle for committees that are ready. The block comes after an empty slot, so the
    /// rule reads the committees of that slot.
    #[test]
    fn the_update_takes_the_ready_committees() {
        for is_ready in [true, false] {
            let mut core = genesis_core().with_fast_confirmation(ConfirmMetrics::default());
            let anchor = core.anchor.root();
            let mut post = core.store.block_state(anchor).unwrap().clone();
            let mut block = signed_block::<Minimal>(2, 0);
            block.message.parent_root = anchor;
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            bid.parent_block_hash = post.latest_block_hash;
            let start_of =
                |slot: Slot| core.genesis_time * 1000 + slot * core.config.slot_duration_ms();
            let [at_2, at_3] = [2, 3].map(start_of);
            post.slot = 2;
            fork_choice::on_tick(&mut core.store, at_2).unwrap();
            fork_choice::testing::mark_payload_verified(&mut core.store, anchor);
            on_block(&mut core.store, &CopyPost { post: &post }, &block).unwrap();
            fork_choice::on_tick(&mut core.store, at_3).unwrap();
            let head = store_head(&core.store).unwrap();
            assert_eq!(head.slot, 2);
            if is_ready {
                core.committees
                    .get(&post, 0, For::Head, |shuffle| shuffle());
            }
            let mut updates = core.slot_updates.take().unwrap();
            core.update_confirmation(&mut updates, head, 3).unwrap();
            assert_eq!(core.caches.shuffles(), usize::from(!is_ready));
        }
    }

    /// The core keeps the walks to the finalized block, so the next message for a block walks no block.
    #[tokio::test(start_paused = true)]
    async fn the_walks_to_the_finalized_block_are_kept() {
        let mut core = genesis_core();
        let anchor = core.anchor.root();
        let mut post = core.store.block_state(anchor).unwrap().clone();
        post.slot = 1;
        let mut block = signed_block::<Minimal>(1, 0);
        block.message.parent_root = anchor;
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = post.latest_block_hash;
        let at_1 = core.genesis_time * 1000 + core.config.slot_duration_ms();
        fork_choice::on_tick(&mut core.store, at_1).unwrap();
        fork_choice::testing::mark_payload_verified(&mut core.store, anchor);
        on_block(&mut core.store, &CopyPost { post: &post }, &block).unwrap();
        core.clock = Arc::new(move || u128::from(at_1));
        let state = core.store.block_state(anchor).unwrap();
        core.committees
            .get(state, 0, For::Message, |shuffle| shuffle());
        let committee = CommitteeCache::new(state, 0).unwrap();
        let root = tree_hash::TreeHash::tree_hash_root(&block.message);
        let checkpoint = |root| Checkpoint { epoch: 0, root };
        let vote = |member: usize| SingleAttestation {
            committee_index: 0,
            attester_index: committee.committee(1, 0).unwrap()[member],
            data: AttestationData {
                slot: 1,
                index: 0,
                beacon_block_root: root,
                source: checkpoint(Root::ZERO),
                target: checkpoint(anchor),
            },
            signature: [1; 96],
        };
        let subnet_id = committee.committees_per_slot();
        for member in [0, 1] {
            let (reply, mut answer) = oneshot::channel();
            let attestation = Box::new(vote(member));
            let item = GossipItem {
                work: GossipWork::Operation(Operation::Attestation {
                    attestation,
                    subnet_id,
                }),
                deadline: Instant::now() + Duration::from_secs(1),
                enqueued: Instant::now(),
                reply,
                place: None,
            };
            core.serve_gossip(item, &Handle::current());
            let verdict = answer.try_recv().unwrap().unwrap();
            assert!(matches!(verdict, Verdict::Pending { .. }), "{verdict:?}");
            assert_eq!(core.walks.len(), 1, "the block of the vote");
        }
    }

    /// No envelope that names the genesis block is an alert, also one that the EL calls INVALID. The same
    /// one is an alert for a later anchor.
    #[test]
    fn a_refused_envelope_of_a_genesis_anchor_is_no_alert() {
        let mut core = genesis_core();
        let root = core.anchor.root();
        let bad = BadEnvelope::Payload("INVALID".into());
        let fail = EnvelopeFail::Done(Outcome::InvalidEnvelope(bad));
        core.note_refused(root, &fail, true);
        assert_eq!(core.anchor_alerts(), 0);
        core.anchor_slot = 8;
        core.note_refused(root, &fail, true);
        assert_eq!(core.anchor_alerts(), 1);
    }
    use crate::core::MAX_BLOCK_CHECKS_PER_PEER;
    use crate::persist::envelopes::envelope_of;
    use crate::testing::{gloas_block, Spec};
    use consensus_types::common::{SignedVoluntaryExit, VoluntaryExit};

    /// One peer fills the queue of the other messages, and its share of the blocks. The block of
    /// another peer has a place, and goes before them.
    #[tokio::test]
    async fn one_peer_does_not_take_the_place_of_a_block_of_another() {
        let (core, mut items) = queue::<Spec>(2 * (MAX_BLOCK_CHECKS_PER_PEER + 1));
        let deadline = Instant::now();
        let exit = || {
            Operation::VoluntaryExit(SignedVoluntaryExit {
                message: VoluntaryExit {
                    epoch: 0,
                    validator_index: 0,
                },
                signature: [0; 96],
            })
        };
        while core
            .check_gossip_operation(exit(), None, deadline)
            .await
            .is_ok()
        {}
        let check = async |peer, slot| {
            let block = Arc::new(gloas_block(slot, &[]).0);
            let place = core.gossip_place(PeerKey::new(peer), 1, deadline).await?;
            core.check_gossip_block(block, place, deadline)
        };
        for _ in 0..MAX_BLOCK_CHECKS_PER_PEER {
            check("a", 9).await.expect("the share of the peer");
        }
        assert_eq!(check("a", 9).await.unwrap_err(), SubmitError::PeerShare);
        check("b", 10).await.expect("a place of another peer");
        assert_eq!(check("c", 9).await.unwrap_err(), SubmitError::Full);
        // For the commits.
        assert_eq!(core.block.capacity(), MAX_BLOCK_CHECKS_PER_PEER + 1);

        let mut slots = Vec::new();
        for _ in 0..=MAX_BLOCK_CHECKS_PER_PEER {
            let Some(Event::Item(Item::Gossip(GossipQueued::Item(item)))) =
                queued(&mut items, true, false).await
            else {
                panic!("a gossip item");
            };
            let GossipWork::Check(block) = item.work else {
                panic!("a block goes first");
            };
            slots.push(block.message.slot);
        }
        assert_eq!(slots.last(), Some(&10));
        check("a", 9).await.expect("the share is back");
    }

    /// The messages that wait for a paused import are bounded, in number and in decoded bytes. One whose
    /// caller left, or past its deadline, makes room and does not wait itself.
    #[tokio::test]
    async fn the_messages_that_wait_for_an_import_are_bounded() {
        let root = Root::repeat_byte(1);
        let mut child = gloas_block(9, &[]).0;
        child.message.parent_root = root;
        let child = Arc::new(child);
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let with = |place| {
            let (reply, answer) = oneshot::channel();
            let item = GossipItem {
                work: GossipWork::Check(Arc::clone(&child)),
                deadline: later,
                enqueued: now,
                reply,
                place,
            };
            (Box::new(item), answer)
        };
        let message = || with(None);
        let steps = Steps::new(now);
        steps.start(&Handle::current(), std::future::pending());
        let call = steps.take_call().unwrap();
        let mut paused = Paused::<Spec> {
            item: ImportItem {
                block: Arc::clone(&child),
                source: Source::Sync,
                reply: oneshot::channel().0,
                submitted: Instant::now(),
            },
            root,
            steps,
            call,
            waiting: Vec::new(),
        };
        let mut answers = Vec::new();
        for _ in 0..MAX_WAITING_GOSSIP {
            let (item, answer) = message();
            assert!(paused.wait(item, now).is_none());
            answers.push(answer);
        }
        let (item, _answer) = message();
        let item = paused.wait(item, now).expect("no room");
        answers.pop();
        assert!(paused.wait(item, now).is_none(), "room again");
        assert!(paused.wait(message().0, now).is_some(), "its caller left");
        // A message that names another block ends the wait of the late ones too.
        paused.root = Root::repeat_byte(2);
        assert!(paused.wait(message().0, later).is_some());
        paused.root = root;
        assert!(paused.waiting.is_empty());
        assert_eq!(answers[0].try_recv(), Ok(Err(QUEUE_TOO_OLD)));
        let (item, _late) = message();
        assert!(paused.wait(item, later).is_some(), "past its deadline");

        let (core, _items) = queue::<Spec>(64);
        let mut places = Vec::new();
        for (peer, bytes) in [("a", 1), ("b", MAX_WAITING_BYTES + 1), ("c", 1)] {
            let place = core.gossip_place(PeerKey::new(peer), bytes, later).await;
            places.push(with(Some(place.unwrap())));
        }
        let [(small, _a), (large, _b), (last, _c)] = places.try_into().ok().unwrap();
        assert!(paused.wait(small, now).is_none());
        let large = paused.wait(large, now).expect("more than half together");
        assert!(paused.wait(last, now).is_none());
        paused.waiting.clear();
        assert!(paused.wait(large, now).is_none(), "one alone");
        paused.root = Root::repeat_byte(2);
        let (item, _answer) = message();
        assert!(paused.wait(item, now).is_some(), "another block");
    }

    /// One peer has only its share of the envelopes too. The envelope of another peer has a place, and goes
    /// before the other messages. A message that the dispatch still validates keeps its place.
    #[tokio::test]
    async fn one_peer_does_not_take_the_place_of_an_envelope_of_another() {
        let (core, mut items) = queue::<Spec>(2 * (MAX_BLOCK_CHECKS_PER_PEER + 1));
        let deadline = Instant::now();
        while core
            .gossip
            .try_send(GossipQueued::Empty(oneshot::channel().0))
            .is_ok()
        {}
        let signed = |slot| envelope_of(&gloas_block(slot, &[]).0.message, Root::repeat_byte(1), 0);
        let check = async |peer, slot| {
            let place = core.gossip_place(PeerKey::new(peer), 1, deadline).await?;
            let envelope = Arc::new(signed(slot));
            core.check_gossip_envelope(envelope, Arc::default(), Arc::clone(&place), deadline)?;
            Ok::<_, SubmitError>(place)
        };
        let mut places = Vec::new();
        for _ in 0..MAX_BLOCK_CHECKS_PER_PEER {
            places.push(check("a", 9).await.expect("the share of the peer"));
        }
        let refused = check("a", 9).await.err();
        assert_eq!(refused, Some(SubmitError::PeerShare));
        check("b", 10).await.expect("a place of another peer");
        for _ in 0..=MAX_BLOCK_CHECKS_PER_PEER {
            let next = queued(&mut items, true, false).await;
            let Some(Event::Item(Item::Gossip(GossipQueued::Item(item)))) = next else {
                panic!("an envelope goes first");
            };
            assert!(matches!(item.work, GossipWork::Envelope { .. }));
        }
        let refused = check("a", 9).await.err();
        assert_eq!(refused, Some(SubmitError::PeerShare), "until the verdict");
        places.clear();
        check("a", 9).await.expect("the share is back");
    }

    /// A batch with more messages than the queue has places: each one gets a place in its turn, and
    /// one whose deadline passes is refused.
    #[tokio::test(start_paused = true)]
    async fn a_gossip_message_waits_for_a_place_until_its_deadline() {
        let (core, mut items) = queue::<Spec>(2);
        let exit = |validator_index| {
            let message = VoluntaryExit {
                epoch: 0,
                validator_index,
            };
            Operation::VoluntaryExit(SignedVoluntaryExit {
                message,
                signature: [0; 96],
            })
        };
        let deadline = Instant::now() + Duration::from_millis(450);
        let mut calls = tokio::task::JoinSet::new();
        for n in 0..9 {
            let core = core.clone();
            calls.spawn(async move {
                core.check_gossip_operation(exit(n), None, deadline)
                    .await
                    .err()
            });
        }
        for _ in 0..4 {
            assert!(queued(&mut items, true, false).await.is_some());
        }
        let ended = calls.join_all().await;
        let refused = ended.iter().filter(|e| **e == Some(SubmitError::Full));
        let taken = ended.iter().filter(|e| e.is_none());
        assert_eq!((taken.count(), refused.count()), (6, 3));
        assert!(Instant::now() >= deadline, "the rest waited");
    }

    /// The slots count from genesis, in milliseconds. A genesis 5 s after a multiple of the slot
    /// length moves each slot start by 5 s.
    #[test]
    fn the_park_key_is_the_bid_builder_or_the_self_build_proposer() {
        assert_eq!(verified_proposer(7, 3), 7);
        assert_eq!(verified_proposer(BUILDER_INDEX_SELF_BUILD, 3), 3);
    }

    #[test]
    fn the_next_slot_start_counts_from_genesis() {
        let genesis_time = 1_000_001;
        let genesis_ms = 1_000_001_000;
        for (since, left) in [(0, 6_000), (1_000, 5_000), (5_999, 1), (6_000, 6_000)] {
            assert_eq!(
                to_next_slot(genesis_ms + since, genesis_time, 6_000),
                Duration::from_millis(left),
                "{since} ms after genesis"
            );
        }
        assert_eq!(
            to_next_slot(genesis_ms - 2_500, genesis_time, 6_000),
            Duration::from_millis(2_500),
            "before genesis"
        );
    }

    /// Holds a paused clock. Tokio moves a paused clock when the runtime is idle.
    #[cfg(feature = "test-hooks")]
    struct Frozen {
        _release: std::sync::mpsc::Sender<()>,
    }

    #[cfg(feature = "test-hooks")]
    fn freeze() -> Frozen {
        let (release, released) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let _ = released.recv();
        });
        Frozen { _release: release }
    }

    /// A cl-verify that answers VALID at once. The deadline tests do not need a real signature.
    struct AlwaysValid;

    impl crate::verify::client::BlsVerifier for AlwaysValid {
        async fn verify_sets(
            &self,
            _: Vec<ethswarm_proto::verify::BlsSet>,
            _: Instant,
        ) -> crate::verify::client::BlsOutcome {
            crate::verify::client::BlsOutcome::Valid
        }
    }

    fn voluntary_exit() -> Operation<Minimal> {
        Operation::VoluntaryExit(SignedVoluntaryExit {
            message: VoluntaryExit {
                epoch: 0,
                validator_index: 0,
            },
            signature: [0; 96],
        })
    }

    fn slot_one_block() -> consensus_types::gloas::SignedBeaconBlock<Minimal> {
        let pinned = pinned_export().unwrap();
        let entry = pinned
            .export
            .manifest()
            .blocks
            .iter()
            .find(|entry| entry.slot == 1)
            .expect("the export has a block at slot 1");
        let bytes = pinned.export.block_ssz(entry).unwrap();
        ssz::Decode::from_ssz_bytes(&bytes).unwrap()
    }

    #[cfg(feature = "test-hooks")]
    fn import_core() -> ChainCore<Minimal> {
        let core = genesis_core();
        let genesis_ms = u128::from(core.genesis_time) * 1000;
        let slot_ms = u128::from(core.config.slot_duration_ms());
        let anchor = core.head.block_root;
        core.with_payload_gate(crate::import::block::PermitAll)
            .with_import_store(crate::import::store::ImportStore::memory_only())
            .with_clock(Arc::new(move || genesis_ms + slot_ms))
            .with_fork_choice(|store| {
                fork_choice::testing::mark_payload_verified(store, anchor);
            })
    }

    /// Median of `samples`, in nanoseconds.
    fn median_ns(mut samples: Vec<u128>) -> u128 {
        samples.sort_unstable();
        samples[samples.len() / 2]
    }

    /// One import of the slot 1 block. `flood` keeps the gossip queue full during the import.
    #[cfg(feature = "test-hooks")]
    async fn import_latency_ns(flood: bool) -> u128 {
        let (sender, items) = queue::<Minimal>(64);
        let writer = import_core()
            .spawn(items, Arc::new(AlwaysValid), Handle::current())
            .expect("the core thread starts");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flood_task = if flood {
            let sender = sender.clone();
            let stop = Arc::clone(&stop);
            Some(tokio::spawn(async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = sender
                        .check_gossip_operation(voluntary_exit(), None, deadline)
                        .await;
                }
            }))
        } else {
            None
        };
        if flood {
            tokio::task::yield_now().await;
        }
        let start = std::time::Instant::now();
        let served = sender
            .import(slot_one_block())
            .expect("the import queue has a place")
            .await
            .expect("the core answers the import");
        let elapsed = start.elapsed().as_nanos();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(task) = flood_task {
            task.abort();
        }
        drop(sender);
        writer.join().expect("the core thread does not panic");
        assert!(
            matches!(served.outcome, Outcome::Committed { .. }),
            "the slot 1 block must commit: {:?}",
            served.outcome
        );
        elapsed
    }

    /// With a saturated gossip queue, block import latency stays within 10% of the idle case.
    #[cfg(feature = "test-hooks")]
    #[tokio::test(flavor = "multi_thread")]
    async fn import_priority() {
        let mut idle = Vec::new();
        let mut loaded = Vec::new();
        for _ in 0..8 {
            idle.push(import_latency_ns(false).await);
            loaded.push(import_latency_ns(true).await);
        }
        let idle = median_ns(idle);
        let loaded = median_ns(loaded);
        let limit = idle.saturating_mul(110) / 100 + 2_000_000;
        assert!(
            loaded <= limit,
            "import latency with a full gossip queue is {loaded} ns, idle is {idle} ns, limit is {limit} ns"
        );
    }

    /// An item that waits 500 ms in the gossip queue is IGNORE. The core does not ACCEPT it.
    /// The clock is paused, so the wait is exact.
    #[tokio::test(start_paused = true)]
    async fn gossip_deadline_ignore() {
        let (sender, items) = queue::<Minimal>(8);
        let deadline = Instant::now() + Duration::from_secs(10);
        let answer = sender
            .check_gossip_operation(voluntary_exit(), None, deadline)
            .await
            .expect("the gossip queue has a place");
        tokio::time::advance(Duration::from_millis(500)).await;
        let writer = genesis_core()
            .spawn(items, Arc::new(AlwaysValid), Handle::current())
            .expect("the core thread starts");
        let verdict = answer.await.expect("the core answers");
        drop(sender);
        writer.join().expect("the core thread does not panic");
        assert!(
            !matches!(verdict, Ok(Verdict::Accept)),
            "an item older than 500 ms must never be ACCEPT: {verdict:?}"
        );
        assert!(
            matches!(verdict, Err(why) if why.contains("500")),
            "an item older than 500 ms is IGNORE without validation: {verdict:?}"
        );
    }

    /// Queue depth and deadline drops are in the metrics registry, and an import records its time.
    #[cfg(feature = "test-hooks")]
    #[tokio::test(start_paused = true)]
    async fn queue_depth_and_drop_metrics() {
        let mut registry = prometheus_client::registry::Registry::default();
        let (sender, items) = queue::<Minimal>(8);
        sender.metrics().register_in(&mut registry);
        let deadline = Instant::now() + Duration::from_secs(10);
        let late = sender
            .check_gossip_operation(voluntary_exit(), None, deadline)
            .await
            .expect("the gossip queue has a place");
        assert!(
            sender.metrics().depth() >= 1,
            "a queued gossip item must raise the queue depth"
        );
        tokio::time::advance(Duration::from_millis(500)).await;
        let writer = import_core()
            .spawn(items, Arc::new(AlwaysValid), Handle::current())
            .expect("the core thread starts");
        let verdict = late.await.expect("the core answers");
        assert!(
            matches!(verdict, Err(why) if why.contains("500")),
            "the late item is IGNORE: {verdict:?}"
        );
        assert!(
            sender.metrics().drops("voluntary_exit") >= 1,
            "a deadline drop must count for the topic"
        );
        // Hold the clock. Else an idle runtime can pass the verify deadline.
        let _clock = freeze();
        let served = sender
            .import(slot_one_block())
            .expect("the import queue has a place")
            .await
            .expect("the core answers the import");
        assert!(
            matches!(served.outcome, Outcome::Committed { .. }),
            "the slot 1 block must commit: {:?}",
            served.outcome
        );
        drop(sender);
        writer.join().expect("the core thread does not panic");
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
        for name in [
            "chain_gossip_queue_depth",
            "chain_gossip_deadline_drops_total",
            "chain_block_import_seconds",
            "chain_block_import_duration_nanoseconds",
        ] {
            assert!(text.contains(name), "metrics must export {name}: {text}");
        }
        assert!(
            text.contains("topic=\"voluntary_exit\""),
            "drops must carry the topic: {text}"
        );
        let raw: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("chain_block_import_duration_nanoseconds{"))
            .collect();
        assert_eq!(
            raw.len(),
            1,
            "the committed import must keep one raw duration: {text}"
        );
    }
}
