//! Range sync: the blocks between the anchor and a target slot, from the peers of cl-p2p.
//!
//! - [`batch`]: one `BeaconBlocksByRange` v2 request, and where it is.
//! - [`peers`]: what the peers can serve, by their Status v2.
//! - [`scheduler`]: which batch goes to which peer. No I/O and no time.
//!
//! The client of `ethswarm.p2p.v1` and the loop that downloads are not here yet (#1499).
//!
//! # Who has what
//!
//! The [`Scheduler`](scheduler::Scheduler) has the batches and the peers, and no block. Its caller has
//! the open calls and the blocks. All of it is in memory. The edges of the batches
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
//! # A peer can lie
//!
//! A Status is a claim. A peer that claims too much gets a request that it cannot answer, and the
//! batch then goes to another peer. If each peer that can serve a batch has failed it, the batch waits
//! for the next Status update before one of them gets it again. An answer is not checked here against
//! the range or the chain (#1500): an answer with no block counts as downloaded.

pub mod batch;
pub mod peers;
pub mod scheduler;
