//! Block import: the state transition of one block, with its signatures checked by cl-verify
//! ([`block`]), and its writes to disk ([`store`]). The chain core ([`crate::core`]) runs both,
//! on its one thread: cl-chain is the single writer.
//!
//! # The order of one import
//!
//! After the proposer signature is VALID:
//!
//! 1. **Verdict prefetch.** The deposit signatures that the transition can ask about go to
//!    cl-verify ([`crate::verify::deposits`]). A verdict that does not come stays missing.
//! 2. **State transition**, on a copy. A deposit that needs a missing verdict is IGNORE.
//! 3. **Fork choice.** `on_tick` and `on_block` on the store in memory. It can refuse the block,
//!    so it comes before the disk: a refused block is never written.
//! 4. **The `blocks` commit.** One MDBX transaction. Other rows of the import go in it too,
//!    including the deposit verdicts of step 1, which a restart replays the block with, the
//!    epoch's state snapshot when this block opens the epoch, and the states prune when finality has moved or a snapshot is stored. The stamp does not move.
//! 5. **`record_import`.** One frame of `import.log`, fsync'd. Now the block is imported.
//! 6. **The core's own state**: the pre-states, the committed roots, the head and its
//!    forkchoiceUpdated. The EL never hears of a head that a restart would not find. Then the stamp
//!    of that head, in a transaction of its own, and its events. If finality moved, another thread then
//!    makes the finalized block the restart base ([`crate::persist::durable`]).
//! 7. **The acknowledgement.**
//!
//! What a crash or an error leaves between each two steps:
//!
//! | After step | On disk | In memory | An error here |
//! |---|---|---|---|
//! | 1 | nothing | verdicts, which are facts about a signature | IGNORE; the block can come again |
//! | 2 | nothing | a post-state nobody else holds | IGNORE or INVALID; nothing changed |
//! | 3 | nothing | the block in the fork choice store | the commit failed: the core halts |
//! | 4 | the block, with no record | the same | the record failed: the core halts |
//! | 5 | the block and its record | the same | no stamp and no events until the next head |
//! | 6 | the same, and the stamp | all of the import | the caller is gone: the import stands |
//!
//! A crash loses the memory, so only the disk column counts, and a restart is correct in each row:
//!
//! - Up to step 3 the disk does not know the block. It was not acknowledged, so it comes again.
//! - After step 4 the block (and its snapshot, when this block opened the epoch) has no record.
//!   `Loaded::is_imported` is `false` for it and no reader finds it from the head: the commit
//!   carries the head stamp, it does not move it. The block comes again, and the same row is
//!   written over itself.
//! - From step 5 the import is durable, acknowledged or not. A caller that got no answer sends
//!   the block again.
//!
//! **Halt.** `on_block` has no undo. After an error in step 4 or 5 the fork choice store holds a
//! block that a restart would not find. So the core stops: each later block, envelope and gossip
//! item is IGNORE, the sink of the forkchoiceUpdated calls halts, and the head and the EL's verdicts
//! stay as they were, until a restart builds the store again from the disk.
//!
//! An operator sees one log line at level `error`, "an import did not reach the disk: no import
//! until a restart", with the slot and the root of the block and the error of the disk. The process
//! keeps running, so a supervisor does not restart it. The operator repairs the disk (free space,
//! I/O errors) and restarts cl-chain. A restart is safe: the block of the log line was not
//! acknowledged, and each acknowledged import is on disk.
//!
//! **The payload.** The envelope of the block comes later, in an import of its own
//! ([`crate::core::actor`]): its row in a transaction, then the frame of its verdict. A crash between
//! the two leaves a row whose payload is not imported. The envelope comes again, and the same row is
//! written over itself. An error in one of the two is IGNORE and the core does not halt: the payload
//! leaves the fork choice store again.
//!
//! **The stamp.** `Stamp::head_seq` is the `seq` of a HEAD event. The head is known only after step 4:
//! the votes of the block count for it, and a slot start or an envelope moves it too. So step 4 uses
//! `Update::Carry`, and [`crate::core::publish`] commits the stamp of each new head.
//!
//! **Backfill.** The blocks below the anchor have no state transition and no record: [`backfill`].
//!
//! [`bootstrap`] takes the anchor that all of this starts from, and [`install`] installs it.

pub mod backfill;
mod base;
pub mod block;
pub mod bootstrap;
pub mod columns;
pub mod install;
pub mod service;
pub mod store;
