//! Range sync: the blocks between the anchor and a target slot, from the peers of cl-p2p.
//!
//! - [`batch`]: one `BeaconBlocksByRange` v2 request, and where it is.
//! - [`peers`]: what the peers can serve, by their Status v2.
//! - [`scheduler`]: which batch goes to which peer. No I/O and no time.
//! - [`budget`]: the bytes that it can hold.
//! - [`p2p`]: the client of `ethswarm.p2p.v1`.
//! - [`download`](mod@download): the loop that joins them.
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
//! A Status is a claim. A peer that claims too much gets a request that it cannot answer, and the
//! batch then goes to another peer. If each peer that can serve a batch has failed it, the batch waits
//! for the next Status update before one of them gets it again. An answer is not checked here against
//! the range or the chain (#1500): an answer with no block counts as downloaded.

pub mod batch;
pub mod budget;
pub mod download;
pub mod p2p;
pub mod peers;
pub mod scheduler;
