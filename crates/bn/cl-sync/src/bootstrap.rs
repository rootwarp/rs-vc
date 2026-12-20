//! The caller of cl-chain's `ImportService/BootstrapStream`: it hands over the anchor that
//! [`checkpoint::fetch`](crate::checkpoint::fetch) wrote.
//!
//! [`hand_over`] takes the output directory of the fetch. `anchor.json` is its commit marker, so a
//! directory without one has no anchor. `block.ssz` and `state.ssz` must have the length and the sha256
//! that it names. The block is checked before the first byte goes out. A state has up to 512 MiB, so it is
//! read once, in chunks, and its last chunk stays here until the hash of all of them is right: cl-chain
//! installs nothing before that chunk. So the state is never whole in memory here.
//!
//! cl-chain computes each root again. It also checks the network and the fork, so nothing here does.
//!
//! # One stream
//!
//! Both hellos, the start with the block, and then the chunks. The answer can come at any time: an early
//! one ends the sending. It must carry the fence of the start, and its status must have the anchor.
//! anchor-fetch gets no payload envelope, so the start has none: cl-chain asks for it by root.
//!
//! # When the anchor goes again
//!
//! An install runs to its end, also if its client is gone. So a client with no answer does not know if
//! cl-chain has the anchor, and the same anchor again is a success if it has. `GetChainStatus` tells
//! it too, but the method ACL of cl-chain does not give it to cl-sync.
//!
//! | What came | What follows |
//! |---|---|
//! | No answer, or no cl-chain | the anchor goes again |
//! | `RESOURCE_UNAVAILABLE`, `DEADLINE_EXCEEDED`, or `OVERLOADED` (a bootstrap runs already) | the anchor goes again |
//! | Any other error, or an answer that breaks the contract | the end |
//!
//! There are [`ATTEMPTS`] in all. The wait between them is [`FIRST_RETRY`] and doubles up to
//! [`MAX_RETRY`].

use crate::checkpoint::fetch::{
    Anchor, AnchorError, FileRecord, ANCHOR_FILE, BLOCK_FILE, STATE_FILE,
};
use crate::checkpoint::outdir::Dir;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::primitives::Slot;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::Generation;
use ipc::{ContractError, Link};
use pb::bootstrap_stream_request_body::Part;
use pb::bootstrap_stream_response_body::Result as Answer;
use pb::import_service_client::ImportServiceClient;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout, timeout_at, Instant};
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::codegen::{Body, Bytes, StdError};

/// How often the anchor goes to cl-chain at most \[est\]. With the waits between them, the last one
/// starts at least 211 s after the first: an install that lost its client is done by then.
pub const ATTEMPTS: u32 = 12;

/// The wait before the second attempt \[est\].
pub const FIRST_RETRY: Duration = Duration::from_secs(1);

/// The longest wait between two attempts \[est\].
pub const MAX_RETRY: Duration = Duration::from_secs(30);

/// The time to open a stream and to send the whole anchor \[est\]. cl-chain gives up after 120 s and says
/// so, and this is for a cl-chain that does not.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(150);

/// The time from the last byte to the answer \[est\]: the hash of the state, two times up to 30 s for
/// deposit verdicts, and the write. If the boundary slot of the checkpoint is empty, there is an epoch
/// transition too: 33 to 49 s for a state of Hoodi (2026-12-14, #1559).
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(240);

/// The longest `anchor.json`. A real one has about 1 kB.
const MAX_RECORD_BYTES: u64 = 1 << 20;

/// Why cl-chain does not have the anchor, or may not have it.
#[derive(Debug, thiserror::Error)]
pub enum HandOverError {
    /// The directory is not safe to read from.
    #[error(transparent)]
    Dir(#[from] AnchorError),
    /// No fetch ended in this directory.
    #[error("{} has no {ANCHOR_FILE}, so it has no anchor", .dir.display())]
    NoAnchor {
        /// The directory.
        dir: PathBuf,
    },
    /// `anchor.json` is not a record of an anchor.
    #[error("{ANCHOR_FILE}: {0}")]
    Record(#[from] serde_json::Error),
    /// A file cannot be read, or it is not the one that `anchor.json` names.
    #[error("{file}: {why}")]
    File {
        /// The name of the file.
        file: &'static str,
        /// Why.
        why: String,
    },
    /// cl-chain refused the anchor, or one side broke the contract.
    #[error("cl-chain does not take the anchor: {0}")]
    Refused(ContractError),
    /// No attempt got an answer that says if cl-chain has the anchor. This is the last error.
    #[error("cl-chain may not have the anchor, after {ATTEMPTS} attempts: {0}")]
    NoAnswer(ContractError),
    /// cl-chain says that it has an anchor, and its status is not one of a chain with this one.
    #[error("the status of cl-chain does not have the anchor: its anchor is at slot {anchor_slot}, and its head {head_root} at slot {head_slot}")]
    OtherAnchor {
        /// `SyncStatus.anchor_slot`.
        anchor_slot: Slot,
        /// `SyncStatus.head_slot`.
        head_slot: Slot,
        /// `SyncStatus.head_root`, hex.
        head_root: String,
    },
}

impl From<ContractError> for HandOverError {
    fn from(why: ContractError) -> Self {
        Self::Refused(why)
    }
}

/// Hands the anchor in `dir`, the output directory of [`run`](crate::checkpoint::fetch::run), to the
/// cl-chain behind `transport`. `Ok` is the status of a chain that has this anchor, installed now or
/// before. It can take some minutes (see the module docs). A caller that drops it does not know if
/// cl-chain has the anchor.
///
/// # Errors
///
/// See [`HandOverError`].
pub async fn hand_over<T>(
    transport: T,
    link: &Link,
    dir: &Path,
) -> Result<pb::SyncStatus, HandOverError>
where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let anchor = {
        let dir = dir.to_owned();
        blocking(BLOCK_FILE, move || AnchorDir::open(&dir)).await?
    };
    let mut client = ImportServiceClient::new(transport);
    let mut wait = FIRST_RETRY;
    let mut left = ATTEMPTS;
    loop {
        let why = match anchor.send(&mut client, link).await {
            Err(HandOverError::Refused(why)) if can_change(&why) => why,
            end => return end,
        };
        left -= 1;
        if left == 0 {
            return Err(HandOverError::NoAnswer(why));
        }
        sleep(wait).await;
        wait = (wait * 2).min(MAX_RETRY);
    }
}

/// The same anchor can get another answer later.
fn can_change(why: &ContractError) -> bool {
    matches!(
        why.code(),
        ErrorCode::ResourceUnavailable | ErrorCode::DeadlineExceeded | ErrorCode::Overloaded
    )
}

/// The output directory of a fetch that ended with an anchor.
struct AnchorDir {
    dir: Dir,
    record: Anchor,
    /// The SSZ of the block, checked.
    block: Vec<u8>,
}

impl AnchorDir {
    fn open(path: &Path) -> Result<Self, HandOverError> {
        let none = || HandOverError::NoAnchor { dir: path.into() };
        // `open_out` creates a directory that is not there.
        if !path.is_dir() {
            return Err(none());
        }
        let dir = Dir::open_out(path)?;
        let record = match dir.open_read(ANCHOR_FILE) {
            Ok(file) => serde_json::from_reader(file.take(MAX_RECORD_BYTES))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(none()),
            Err(e) => return Err(file_error(ANCHOR_FILE, e)),
        };
        let mut anchor = Self {
            dir,
            record,
            block: Vec::new(),
        };
        let record = &anchor.record.block;
        if record.bytes > MAX_PAYLOAD_SIZE as u64 {
            let why = format!(
                "{} bytes, and one message takes {MAX_PAYLOAD_SIZE}",
                record.bytes
            );
            return Err(file_error(BLOCK_FILE, why));
        }
        let mut file = Checked::open(&anchor.dir, BLOCK_FILE, record)?;
        anchor.block = file.next()?.unwrap_or_default();
        Ok(anchor)
    }

    /// Sends the anchor on one stream, and returns the status that answers it.
    async fn send<T>(
        &self,
        client: &mut ImportServiceClient<T>,
        link: &Link,
    ) -> Result<pb::SyncStatus, HandOverError>
    where
        T: tonic::client::GrpcService<tonic::body::Body>,
        T::Error: Into<StdError>,
        T::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let deadline = Instant::now() + SEND_TIMEOUT;
        let (parts, outbound) = mpsc::channel(1);
        let open = async {
            let _ = parts
                .send(pb::BootstrapStreamRequest::hello(link.local()))
                .await;
            let answers = client.bootstrap_stream(ReceiverStream::new(outbound)).await;
            let answers = answers.map_err(|status| ContractError::from_status(&status))?;
            link.open(Inbound::from_server(answers.into_inner())).await
        };
        let mut answers = timeout_at(deadline, open).await.map_err(|_| late())??;

        let generation = Generation::from_hello(answers.peer())?;
        let mut pending = Outstanding::new(generation, 1);
        let block = self.envelope(link, PayloadType::SignedBeaconBlock, 1, self.block.clone())?;
        let (_, start) = pending.issue(|tag| {
            let start = pb::BootstrapStart {
                request_id: tag.request_id,
                generation: tag.generation.get(),
                state_bytes: self.record.state.bytes,
                block: Some(block),
                payload_envelope: None,
            };
            let hashes = start.item_hashes();
            (start, hashes)
        })?;

        let sending = timeout_at(deadline, self.send_parts(link, parts, start));
        let mut answer = pin!(answers.body());
        let answered = tokio::select! {
            answered = &mut answer => answered,
            sent = sending => {
                sent.map_err(|_| late())??;
                timeout(ANSWER_TIMEOUT, answer).await.map_err(|_| late())?
            }
        };
        let Some(answer) = answered?.map(|accepted| accepted.body) else {
            let why = "the stream ended with no answer";
            return Err(ContractError::new(ErrorCode::ResourceUnavailable, why).into());
        };
        pending
            .settle_body(&answer)
            .map_err(|e| ContractError::violation(e.to_string()))?;
        match answer.result {
            Some(Answer::Status(status)) => self.check_status(status),
            Some(Answer::Error(why)) => Err(ContractError::from(why).into()),
            None => Err(ContractError::violation("an answer with no result").into()),
        }
    }

    /// Sends `start` and the state. A stream that ended takes nothing more, and its answer says why.
    async fn send_parts(
        &self,
        link: &Link,
        parts: mpsc::Sender<pb::BootstrapStreamRequest>,
        start: pb::BootstrapStart,
    ) -> Result<(), HandOverError> {
        let frame = |part| {
            let body = pb::BootstrapStreamRequestBody { part: Some(part) };
            pb::BootstrapStreamRequest::body(body)
        };
        if parts.send(frame(Part::Start(start))).await.is_err() {
            return Ok(());
        }
        let mut state = Checked::open(&self.dir, STATE_FILE, &self.record.state)?;
        let mut offset = 0;
        // The block is envelope 1 of the stream.
        for seq in 2.. {
            let (file, chunk) = blocking(STATE_FILE, move || {
                let chunk = state.next()?;
                Ok((state, chunk))
            })
            .await?;
            state = file;
            let Some(ssz) = chunk else { break };
            let len = ssz.len() as u64;
            let envelope = self.envelope(link, PayloadType::BeaconState, seq, ssz)?;
            let chunk = pb::BootstrapStateChunk {
                state: Some(envelope),
                offset,
            };
            if parts.send(frame(Part::StateChunk(chunk))).await.is_err() {
                break;
            }
            offset += len;
        }
        Ok(())
    }

    /// An envelope of a part of the anchor. cl-chain computes the roots, so it has none.
    fn envelope(
        &self,
        link: &Link,
        payload_type: PayloadType,
        seq: u64,
        ssz: Vec<u8>,
    ) -> Result<Envelope, HandOverError> {
        let slot = self.record.slot;
        let digest = link.fork_digest_at_slot(slot).ok_or_else(|| {
            file_error(
                ANCHOR_FILE,
                format!("the network has no fork at slot {slot}"),
            )
        })?;
        Ok(Envelope {
            fork_digest: digest.to_vec(),
            slot,
            payload_type: payload_type as i32,
            seq,
            ssz,
            ..Default::default()
        })
    }

    /// `status`, if it is one of a chain with this anchor. It describes the chain as the anchor left it
    /// (`import.proto`), also if the chain is past it by now. So the anchor is the head.
    fn check_status(&self, status: pb::SyncStatus) -> Result<pb::SyncStatus, HandOverError> {
        let slot = self.record.slot;
        let head = format!("0x{}", alloy_primitives::hex::encode(&status.head_root));
        if (status.anchor_slot, status.head_slot) == (slot, slot) && head == self.record.block_root
        {
            return Ok(status);
        }
        Err(HandOverError::OtherAnchor {
            anchor_slot: status.anchor_slot,
            head_slot: status.head_slot,
            head_root: head,
        })
    }
}

/// A file that `anchor.json` names, read in chunks of at most [`MAX_PAYLOAD_SIZE`].
struct Checked {
    name: &'static str,
    file: File,
    hash: Sha256,
    want: String,
    left: u64,
}

impl Checked {
    fn open(dir: &Dir, name: &'static str, record: &FileRecord) -> Result<Self, HandOverError> {
        let opened = dir
            .open_read(name)
            .and_then(|file| Ok((file.metadata()?.len(), file)));
        let (len, file) = opened.map_err(|e| file_error(name, e))?;
        if len != record.bytes {
            let why = format!("{len} bytes, and {ANCHOR_FILE} says {}", record.bytes);
            return Err(file_error(name, why));
        }
        Ok(Self {
            name,
            file,
            hash: Sha256::new(),
            want: record.sha256.clone(),
            left: len,
        })
    }

    /// The next chunk, or `None` after the last one. The last one comes only if the sha256 of the whole
    /// file is the one of the record.
    fn next(&mut self) -> Result<Option<Vec<u8>>, HandOverError> {
        if self.left == 0 {
            return Ok(None);
        }
        let len = self.left.min(MAX_PAYLOAD_SIZE as u64);
        let mut chunk = vec![0; len as usize];
        let read = self.file.read_exact(&mut chunk);
        read.map_err(|e| file_error(self.name, e))?;
        self.hash.update(&chunk);
        self.left -= len;
        if self.left == 0 {
            let got = alloy_primitives::hex::encode(self.hash.finalize_reset());
            if got != self.want {
                let why = format!("sha256 {got}, and {ANCHOR_FILE} says {}", self.want);
                return Err(file_error(self.name, why));
            }
        }
        Ok(Some(chunk))
    }
}

/// Runs `work` on `file` on a blocking thread.
async fn blocking<R: Send + 'static>(
    file: &'static str,
    work: impl FnOnce() -> Result<R, HandOverError> + Send + 'static,
) -> Result<R, HandOverError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(file_error(file, e)))
}

fn file_error(file: &'static str, why: impl ToString) -> HandOverError {
    let why = why.to_string();
    HandOverError::File { file, why }
}

fn late() -> HandOverError {
    ContractError::new(ErrorCode::DeadlineExceeded, "cl-chain took too long").into()
}
