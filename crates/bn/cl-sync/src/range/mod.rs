//! Range sync: the blocks between the anchor and a target slot, from the peers of cl-p2p.
//!
//! - [`batch`]: one `BeaconBlocksByRange` v2 request, and where it is.
//! - [`peers`]: what the peers can serve, by their Status v2.
//! - [`scheduler`]: which batch goes to which peer. No I/O and no time.
//! - [`budget`]: the bytes that it can hold.
//! - [`p2p`]: the client of `ethswarm.p2p.v1`.
//! - [`coupling`]: one block batch with its envelopes and custody columns.
//! - [`download`](mod@download): the loop that joins them.
//! - `finalized`: a run of the download that gives each batch to cl-chain.
//! - `head`: the blocks from there to the head of the peers, from one peer at a time.
//!
//! # Who has what
//!
//! The [`Scheduler`](scheduler::Scheduler) has the batches and the peers. The loop has the open calls,
//! and the blocks until they leave it in slot order. All of it is in memory. The edges of the batches
//! follow from the slots alone, so a restart that begins at the last block that cl-chain has plans the
//! same batches again, and nothing here goes to disk.
//!
//! # A batch
//!
//! ```text
//! Pending ----> InFlight ----> Downloaded ----> taken, in slot order
//!    ^            |   ^             |
//!    |  the peer  |   |             | refused
//!    +--- left ---+   +-- Failed <--+-- or no answer
//! ```
//!
//! An answer with too many bytes for us is no failure: its batch is cut in two, and both wait again.
//!
//! # A peer can lie
//!
//! Five failed attempts pause a batch until a Status update names a peer that has not failed it.
//! The failure count does not grow while it is paused. An answer is checked ([`validate`]) before it
//! is kept. The scheduler owns the queue and holds no blocks. The loop holds SSZ only: each block is
//! decoded, hashed once, and dropped. A batch stays until a later non-empty batch links, so an empty
//! lie is not given away. Empties sit outside [`MAX_BATCHES`](scheduler::MAX_BATCHES). At the end of
//! the range, blocks that link from the anchor are accepted. A fault is one `ReportPeer`
//! ([`p2p::PENALTY_DELTA`] or [`p2p::DISCONNECT_DELTA`]). An `INVALID` error chunk is a fault,
//! one penalty. A timeout, any other error chunk, a non-block, and our byte limit are retries.
//! Only a checked batch is sent on.

pub mod batch;
pub mod budget;
pub mod coupling;
pub mod download;
pub(crate) mod finalized;
pub(crate) mod head;
pub mod p2p;
pub mod peers;
pub mod scheduler;
pub mod validate;
