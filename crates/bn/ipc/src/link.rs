//! One service's side of its links: our hello, the API-version floor, the fork schedule and
//! digests envelopes are checked against, and the contract metrics.
//!
//! [`Link::open`] reads the peer's hello within the hello timeout and negotiates; the returned
//! [`Guarded`] stream then yields bodies whose envelopes have been checked: `seq` strictly
//! increasing from 1 across every envelope of the direction, and each envelope opened as far as
//! [`crate::envelope::check_envelope`]. A zero `payload_type` or a bad `seq` fails the stream
//! (`ERROR_CODE_CONTRACT_VIOLATION`); an unknown type (IGNORE) or a mismatched fork digest
//! (`ERROR_CODE_FORK_DIGEST_MISMATCH`, logged) drops that envelope and the stream goes on.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use consensus_types::EthSpec;
use ethswarm_proto::common::{Envelope, ErrorCode, Hello};
use network_config::ForkSchedule;
use tokio_stream::Stream;
use tonic::Status;

use crate::envelope::{
    check_envelope_at, Checked, DigestTable, EnvelopeError, Envelopes, ForkDigest, ForkDigests,
};
use crate::error::ContractError;
use crate::frame::{check_unary_seq, InFrame, Inbound, SeqChecker};
use crate::hello::{negotiate, system_ms, Clock, NetworkHello};

/// Time from stream open to the peer's hello unless configured otherwise.
pub const DEFAULT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// Contract counters of one service (the contract-violation metric and its neighbours).
#[derive(Debug, Default)]
pub struct ContractMetrics {
    contract_violations: AtomicU64,
    version_mismatches: AtomicU64,
    digest_mismatches: AtomicU64,
    ignored: AtomicU64,
    accepted: AtomicU64,
}

/// A point-in-time copy of [`ContractMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub contract_violations: u64,
    pub version_mismatches: u64,
    pub digest_mismatches: u64,
    /// Envelopes dropped as IGNORE (unknown `payload_type`).
    pub ignored: u64,
    /// Envelopes that passed the type, digest and seq checks.
    pub accepted: u64,
}

impl ContractMetrics {
    #[must_use]
    pub fn counts(&self) -> Counts {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        Counts {
            contract_violations: get(&self.contract_violations),
            version_mismatches: get(&self.version_mismatches),
            digest_mismatches: get(&self.digest_mismatches),
            ignored: get(&self.ignored),
            accepted: get(&self.accepted),
        }
    }

    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Where our hello comes from.
enum HelloSource {
    /// One hello for the life of the link.
    Fixed(Hello),
    /// The network's hello at the clock of each call ([`NetworkHello::at`]).
    Clock {
        network: Arc<NetworkHello>,
        clock: Clock,
    },
}

impl HelloSource {
    fn hello(&self) -> Hello {
        match self {
            Self::Fixed(hello) => hello.clone(),
            // Before genesis or Fulu there is no digest: the schedule alone. A peer with a
            // digest does not match it; a peer of the same network before genesis has none
            // either and does. That is safe: no envelope of any fork goes over a link before
            // genesis (cl-chain refuses to start then), and cl-discv5 may serve its peers then.
            Self::Clock { network, clock } => network
                .at(clock())
                .unwrap_or_else(|_| network.schedule().clone()),
        }
    }
}

struct Inner {
    local: HelloSource,
    floor: u32,
    schedule: ForkSchedule,
    digests: Box<dyn ForkDigests + Send + Sync>,
    slots_per_epoch: u64,
    metrics: ContractMetrics,
}

/// A service's contract configuration. Cloning shares the metrics.
#[derive(Clone)]
pub struct Link {
    inner: Arc<Inner>,
    hello_timeout: Duration,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("local", &self.local())
            .field("floor", &self.inner.floor)
            .field("hello_timeout", &self.hello_timeout)
            .finish_non_exhaustive()
    }
}

impl Link {
    /// `local` is the hello this side sends first on every stream; `floor` the lowest API
    /// version it accepts. Envelope epochs use `E::slots_per_epoch()`.
    pub fn new<E: EthSpec>(
        local: Hello,
        floor: u32,
        schedule: ForkSchedule,
        digests: impl ForkDigests + Send + Sync + 'static,
    ) -> Self {
        Self::with_source(
            HelloSource::Fixed(local),
            floor,
            schedule,
            digests,
            E::slots_per_epoch(),
        )
    }

    /// The link of `network` (its fork schedule and every digest of it), whose hello follows
    /// the system clock: at each stream it carries the fork digest of the wall-clock epoch, so
    /// both ends of a link stay equal across a fork or BPO digest change, whichever started
    /// first. Envelope epochs use the epoch length of the network's preset.
    ///
    /// # Errors
    ///
    /// The network's digest schedule does not make a table ([`DigestTable::new`]).
    pub fn network(network: Arc<NetworkHello>, floor: u32) -> Result<Self, ContractError> {
        Self::network_on(network, floor, Arc::new(system_ms))
    }

    /// [`Self::network`] on `clock` (Unix milliseconds).
    ///
    /// # Errors
    ///
    /// As [`Self::network`].
    pub fn network_on(
        network: Arc<NetworkHello>,
        floor: u32,
        clock: Clock,
    ) -> Result<Self, ContractError> {
        let config = network.config();
        let digests = DigestTable::new(
            network_config::digest::digest_schedule(
                config,
                &network.genesis().genesis_validators_root,
            )
            .iter()
            .map(|e| (e.epoch, e.fork, e.fork_digest))
            .collect(),
        )?;
        let schedule = *config.fork_schedule();
        let slots_per_epoch = network.slots_per_epoch();
        Ok(Self::with_source(
            HelloSource::Clock { network, clock },
            floor,
            schedule,
            digests,
            slots_per_epoch,
        ))
    }

    fn with_source(
        local: HelloSource,
        floor: u32,
        schedule: ForkSchedule,
        digests: impl ForkDigests + Send + Sync + 'static,
        slots_per_epoch: u64,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                local,
                floor,
                schedule,
                digests: Box::new(digests),
                slots_per_epoch,
                metrics: ContractMetrics::default(),
            }),
            hello_timeout: DEFAULT_HELLO_TIMEOUT,
        }
    }

    /// Whether `other` is this link or a clone of it (same configuration and metrics).
    #[must_use]
    pub fn is_same(&self, other: &Link) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The same link with another hello timeout.
    #[must_use]
    pub fn with_hello_timeout(mut self, timeout: Duration) -> Self {
        self.hello_timeout = timeout;
        self
    }

    /// The hello this side sends now: the fixed one ([`Self::new`]), or the network's hello
    /// at the clock ([`Self::network`]). Every negotiation compares the peer's hello with it.
    #[must_use]
    pub fn local(&self) -> Hello {
        self.inner.local.hello()
    }

    #[must_use]
    pub fn floor(&self) -> u32 {
        self.inner.floor
    }

    #[must_use]
    pub fn schedule(&self) -> &ForkSchedule {
        &self.inner.schedule
    }

    /// The slots per epoch the link's envelope epochs are counted in.
    #[must_use]
    pub fn slots_per_epoch(&self) -> u64 {
        self.inner.slots_per_epoch
    }

    #[must_use]
    pub fn metrics(&self) -> &ContractMetrics {
        &self.inner.metrics
    }

    #[must_use]
    pub fn hello_timeout(&self) -> Duration {
        self.hello_timeout
    }

    /// Logs `err` and counts it in the metrics.
    pub fn record(&self, err: &ContractError) {
        let m = &self.inner.metrics;
        match err.code() {
            ErrorCode::ContractViolation => ContractMetrics::bump(&m.contract_violations),
            ErrorCode::VersionMismatch => ContractMetrics::bump(&m.version_mismatches),
            ErrorCode::ForkDigestMismatch => ContractMetrics::bump(&m.digest_mismatches),
            _ => {}
        }
        let (code, name) = logged_code(err);
        tracing::warn!(code, name, detail = err.detail(), "contract error");
    }

    /// `err` recorded, as the status that fails the call or stream.
    #[must_use]
    pub fn fail(&self, err: &ContractError) -> Status {
        self.record(err);
        err.to_status()
    }

    fn recorded<T>(&self, r: Result<T, ContractError>) -> Result<T, ContractError> {
        if let Err(e) = &r {
            self.record(e);
        }
        r
    }

    /// Negotiates with the peer's hello ([`negotiate`] against our hello and floor).
    pub fn negotiate(&self, remote: &Hello) -> Result<u32, ContractError> {
        self.negotiate_as(remote, "client")
    }

    fn negotiate_as(&self, remote: &Hello, side: &'static str) -> Result<u32, ContractError> {
        let local = self.local();
        match negotiate(&local, remote, self.inner.floor) {
            Ok(version) => {
                tracing::info!(
                    local = %local.build,
                    peer = %remote.build,
                    version,
                    side,
                    "hello accepted"
                );
                Ok(version)
            }
            Err(err) => {
                tracing::warn!(
                    local = %local.build,
                    peer = %remote.build,
                    side,
                    "hello refused"
                );
                self.recorded(Err(err))
            }
        }
    }

    /// The in-line hello of a server-streaming request, which is required.
    pub fn accept_hello_field(&self, hello: Option<&Hello>) -> Result<u32, ContractError> {
        match hello {
            Some(h) => self.negotiate_as(h, "server"),
            None => self.recorded(Err(ContractError::violation(
                "server-streaming request has no hello",
            ))),
        }
    }

    /// The type and digest checks of one envelope (no seq, no decode, no metrics).
    pub fn check_envelope<'a>(&self, envelope: &'a Envelope) -> Result<Checked<'a>, EnvelopeError> {
        check_envelope_at(
            envelope,
            self.inner.slots_per_epoch,
            &self.inner.schedule,
            &self.inner.digests.as_ref(),
        )
    }

    /// The fork digest an envelope at `slot` carries: that of the fork of its epoch, as
    /// [`Self::check_envelope`] expects it. `None` if the schedule has none there.
    #[must_use]
    pub fn fork_digest_at_slot(&self, slot: u64) -> Option<ForkDigest> {
        let epoch = slot / self.inner.slots_per_epoch.max(1);
        let fork = self.inner.schedule.fork_at(epoch)?;
        self.inner.digests.fork_digest(fork, epoch)
    }

    /// Checks one envelope at its place in a stream or call: a zero type fails it, anything
    /// else that does not pass is counted and returned as the reason it is dropped.
    fn admit_envelope(&self, envelope: &Envelope) -> Result<Option<EnvelopeError>, ContractError> {
        let m = &self.inner.metrics;
        match self.check_envelope(envelope) {
            Ok(_) => {
                ContractMetrics::bump(&m.accepted);
                Ok(None)
            }
            Err(EnvelopeError::UnspecifiedType) => {
                self.recorded(Err(ContractError::violation(format!(
                    "envelope seq {}: {}",
                    envelope.seq,
                    EnvelopeError::UnspecifiedType
                ))))
            }
            Err(e) => {
                match e.to_contract_error() {
                    Some(err) => self.record(&err),
                    None => {
                        ContractMetrics::bump(&m.ignored);
                        tracing::debug!(reason = %e, "envelope ignored");
                    }
                }
                Ok(Some(e))
            }
        }
    }

    /// The envelopes of a unary call: `seq` must be 0 on each. Returns, per envelope, why it is
    /// dropped (`None`: passed).
    pub fn check_unary(
        &self,
        envelopes: &[&Envelope],
    ) -> Result<Vec<Option<EnvelopeError>>, ContractError> {
        envelopes
            .iter()
            .map(|e| {
                self.recorded(check_unary_seq(e.seq))?;
                self.admit_envelope(e)
            })
            .collect()
    }

    /// Reads the peer's hello from `inbound` within the hello timeout and negotiates.
    pub async fn open<S, T>(&self, mut inbound: Inbound<S>) -> Result<Guarded<S>, ContractError>
    where
        S: Stream<Item = Result<T, Status>> + Unpin,
        T: InFrame,
    {
        let hello = tokio::time::timeout(self.hello_timeout, inbound.hello())
            .await
            .unwrap_or_else(|_| {
                Err(ContractError::violation(format!(
                    "no hello within {:?}",
                    self.hello_timeout
                )))
            });
        let peer = self.recorded(hello)?;
        let version = self.negotiate_as(&peer, inbound.hello_side())?;
        Ok(Guarded {
            inbound,
            seq: SeqChecker::new(),
            closed: false,
            link: self.clone(),
            version,
            peer,
        })
    }
}

/// The code [`Link::record`] logs: as on the wire, with its name. An unknown peer code maps to
/// `ERROR_CODE_UNSPECIFIED` in [`ContractError::code`], so it is logged by number only.
fn logged_code(err: &ContractError) -> (i32, &'static str) {
    let name = if err.is_ignore() {
        "unknown"
    } else {
        err.code().as_str_name()
    };
    (err.raw_code(), name)
}

/// A body whose envelopes were checked, with the ones to drop.
#[derive(Clone, Debug, PartialEq)]
pub struct Accepted<B> {
    pub body: B,
    /// `(index in Envelopes::envelopes order, reason)` of every envelope not to use.
    pub dropped: Vec<(usize, EnvelopeError)>,
}

/// An inbound stream after a successful handshake.
pub struct Guarded<S> {
    inbound: Inbound<S>,
    seq: SeqChecker,
    /// The body that ends the answer came.
    closed: bool,
    link: Link,
    version: u32,
    peer: Hello,
}

impl<S, T> Guarded<S>
where
    S: Stream<Item = Result<T, Status>> + Unpin,
    T: InFrame,
    T::Body: Envelopes,
{
    /// The negotiated API version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The peer's hello.
    #[must_use]
    pub fn peer(&self) -> &Hello {
        &self.peer
    }

    /// The next body, or `None` once the peer closes its side. For an [`Envelopes::CLOSED`] answer, a
    /// body after the last one is an error, and so is an end without the last one.
    pub async fn body(&mut self) -> Result<Option<Accepted<T::Body>>, ContractError> {
        let Some(body) = self.link.recorded(self.inbound.body().await)? else {
            if T::Body::CLOSED && !self.closed {
                let why = "the answer ended without its last body";
                return self.link.recorded(Err(ContractError::violation(why)));
            }
            return Ok(None);
        };
        if self.closed {
            let why = "a body after the last one of the answer";
            return self.link.recorded(Err(ContractError::violation(why)));
        }
        self.link.recorded(body.check_shape())?;
        self.closed = T::Body::CLOSED && body.is_last();
        let mut dropped = Vec::new();
        for (i, envelope) in body.envelopes().into_iter().enumerate() {
            self.link.recorded(self.seq.check(envelope.seq))?;
            if let Some(reason) = self.link.admit_envelope(envelope)? {
                dropped.push((i, reason));
            }
        }
        Ok(Some(Accepted { body, dropped }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::DigestTable;
    use crate::frame::OutFrame;
    use consensus_types::Mainnet;
    use ethswarm_proto::chain::{ImportBatchRequest, ImportBatchRequestBody};
    use ethswarm_proto::common::PayloadType;
    use network_config::{ForkName, ScheduledFork};

    const DIGEST: [u8; 4] = [1, 2, 3, 4];

    fn link(floor: u32) -> Link {
        let schedule = ForkSchedule::new(
            ScheduledFork {
                version: [0; 4],
                epoch: 0,
            },
            ScheduledFork {
                version: [1; 4],
                epoch: 100,
            },
        )
        .unwrap();
        let digests = DigestTable::new(vec![
            (0, ForkName::Fulu, DIGEST),
            (100, ForkName::Gloas, [9; 4]),
        ])
        .unwrap();
        let hello = Hello {
            api_version: 1,
            min_api_version: 1,
            max_api_version: 2,
            ..Default::default()
        };
        Link::new::<Mainnet>(hello, floor, schedule, digests)
    }

    fn env(seq: u64, payload_type: i32, digest: [u8; 4]) -> Envelope {
        Envelope {
            seq,
            slot: 1,
            payload_type,
            fork_digest: digest.to_vec(),
            ..Default::default()
        }
    }

    fn block(seq: u64) -> Envelope {
        env(seq, PayloadType::SignedBeaconBlock as i32, DIGEST)
    }

    /// A sender stamps an envelope with the digest the receiver checks it against: the fork
    /// of its slot's epoch (32 slots), each side of the Gloas boundary.
    #[test]
    fn fork_digest_at_slot_is_what_check_envelope_expects() {
        let l = link(1);
        for (slot, digest) in [(0, DIGEST), (3199, DIGEST), (3200, [9; 4])] {
            assert_eq!(l.fork_digest_at_slot(slot), Some(digest), "slot {slot}");
            let e = Envelope {
                slot,
                ..env(1, PayloadType::SignedBeaconBlock as i32, digest)
            };
            assert!(l.check_envelope(&e).is_ok(), "slot {slot}");
        }
    }

    fn batch(blocks: Vec<Envelope>) -> ImportBatchRequest {
        ImportBatchRequest::body(ImportBatchRequestBody {
            blocks,
            ..Default::default()
        })
    }

    fn peer() -> Hello {
        let mut h = link(1).local();
        h.max_api_version = 1;
        h
    }

    fn named_link(build: &str) -> Link {
        let mut hello = link(1).local();
        hello.build = build.into();
        Link::new::<Mainnet>(
            hello,
            1,
            *link(1).schedule(),
            DigestTable::new(vec![
                (0, ForkName::Fulu, DIGEST),
                (100, ForkName::Gloas, [9; 4]),
            ])
            .unwrap(),
        )
    }

    fn capture(run: impl FnOnce()) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let writer = std::sync::Mutex::new(std::fs::File::create(&path).unwrap());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn link_open_logs_the_inbound_side() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let server = capture(|| {
            rt.block_on(async {
                let frames = vec![Ok(ImportBatchRequest::hello(peer()))];
                link(1)
                    .open(Inbound::new(tokio_stream::iter(frames)))
                    .await
                    .unwrap();
            });
        });
        assert!(
            server.contains("hello accepted") && server.contains("side=\"server\""),
            "{server}"
        );
        let client = capture(|| {
            rt.block_on(async {
                let frames = vec![Ok(ImportBatchRequest::hello(peer()))];
                link(1)
                    .open(Inbound::from_server(tokio_stream::iter(frames)))
                    .await
                    .unwrap();
            });
        });
        assert!(
            client.contains("hello accepted") && client.contains("side=\"client\""),
            "{client}"
        );
    }

    #[test]
    fn a_successful_hello_logs_the_link_name() {
        let local = named_link("cl-engine/test");
        let mut theirs = local.local();
        theirs.build = "cl-chain/test".into();
        theirs.max_api_version = 1;
        let log = capture(|| {
            assert_eq!(local.negotiate(&theirs), Ok(1));
        });
        assert!(
            log.contains("hello accepted")
                && log.contains("cl-engine/test")
                && log.contains("cl-chain/test")
                && log.contains("version")
                && log.contains("client"),
            "{log}"
        );
    }

    #[test]
    fn a_refused_hello_names_the_link() {
        let local = named_link("cl-engine/test");
        let mut theirs = local.local();
        theirs.build = "cl-chain/test".into();
        theirs.current_fork_digest = vec![9; 4];
        let log = capture(|| {
            assert!(local.negotiate(&theirs).is_err());
        });
        assert!(
            log.contains("hello refused")
                && log.contains("cl-engine/test")
                && log.contains("cl-chain/test"),
            "{log}"
        );
    }

    async fn opened(
        frames: Vec<ImportBatchRequest>,
    ) -> Result<
        Guarded<impl Stream<Item = Result<ImportBatchRequest, Status>> + Unpin>,
        ContractError,
    > {
        let mut all = vec![ImportBatchRequest::hello(peer())];
        all.extend(frames);
        link(1)
            .open(Inbound::new(tokio_stream::iter(all.into_iter().map(Ok))))
            .await
    }

    #[tokio::test]
    async fn open_negotiates_and_bodies_check_seq_across_envelopes() {
        let mut g = opened(vec![batch(vec![block(1), block(2)]), batch(vec![block(3)])])
            .await
            .unwrap();
        assert_eq!(g.version(), 1);
        assert_eq!(g.peer().max_api_version, 1);
        assert!(g.body().await.unwrap().unwrap().dropped.is_empty());
        assert!(g.body().await.unwrap().unwrap().dropped.is_empty());
        assert_eq!(g.body().await, Ok(None));
    }

    #[tokio::test]
    async fn repeated_seq_fails_the_stream() {
        let mut g = opened(vec![batch(vec![block(1), block(1)])]).await.unwrap();
        let err = g.body().await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ContractViolation);
        assert_eq!(g.link.metrics().counts().contract_violations, 1);
    }

    #[tokio::test]
    async fn zero_type_fails_unknown_type_and_bad_digest_drop() {
        let mut g = opened(vec![
            batch(vec![env(1, 99, DIGEST), env(2, 1, [7; 4]), block(3)]),
            batch(vec![env(4, 0, DIGEST)]),
        ])
        .await
        .unwrap();
        let first = g.body().await.unwrap().unwrap();
        assert_eq!(first.dropped.len(), 2);
        assert_eq!(first.dropped[0], (0, EnvelopeError::UnknownType(99)));
        assert!(matches!(
            first.dropped[1],
            (1, EnvelopeError::DigestMismatch { .. })
        ));
        assert_eq!(
            g.body().await.unwrap_err().code(),
            ErrorCode::ContractViolation
        );
        let c = g.link.metrics().counts();
        assert_eq!(
            c,
            Counts {
                contract_violations: 1,
                version_mismatches: 0,
                digest_mismatches: 1,
                ignored: 1,
                accepted: 1,
            }
        );
    }

    #[tokio::test]
    async fn gossip_message_without_payload_fails_the_stream() {
        use ethswarm_proto::chain::{GossipMessage, ValidateBatch, ValidateRequest};
        let msg = |payload| GossipMessage {
            payload,
            ..Default::default()
        };
        let l = link(1);
        let frames = vec![
            Ok(ValidateRequest::hello(peer())),
            Ok(ValidateRequest::body(ValidateBatch {
                messages: vec![msg(Some(block(1))), msg(None)],
                ..Default::default()
            })),
        ];
        let mut g = l
            .open(Inbound::new(tokio_stream::iter(frames)))
            .await
            .unwrap();
        let err = g.body().await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ContractViolation);
        assert!(err.detail().contains("payload"), "{err}");
        assert_eq!(l.metrics().counts().contract_violations, 1);
        assert_eq!(
            l.metrics().counts().accepted,
            0,
            "nothing in the batch is admitted"
        );
    }

    /// An envelope answer ends with its last body: an error, or where the next call goes on.
    #[tokio::test]
    async fn an_envelope_answer_ends_with_its_last_body_only() {
        use ethswarm_proto::{chain, store};
        async fn read<B: Envelopes, M: InFrame<Body = B> + OutFrame<Body = B>>(
            bodies: Vec<B>,
        ) -> Result<usize, ErrorCode> {
            let mut frames = vec![Ok(M::hello(peer()))];
            frames.extend(bodies.into_iter().map(|body| Ok(M::body(body))));
            let inbound = Inbound::from_server(tokio_stream::iter(frames));
            let mut stream = link(1).open(inbound).await.unwrap();
            let mut bodies = 0;
            while stream.body().await.map_err(|e| e.code())?.is_some() {
                bodies += 1;
            }
            Ok(bodies)
        }
        let cut = Err(ErrorCode::ContractViolation);

        let row = store::GetEnvelopesByRangeResponseBody {
            envelope: Some(block(1)),
            ..Default::default()
        };
        let end = store::GetEnvelopesByRangeResponseBody {
            next_slot: Some(9),
            ..Default::default()
        };
        let error = store::GetEnvelopesByRangeResponseBody {
            error: Some(crate::error::wire_error(ErrorCode::NotFound, "")),
            ..Default::default()
        };
        for (bodies, want) in [
            (vec![row.clone(), end.clone()], Ok(2)),
            (vec![row.clone(), error.clone()], Ok(2)),
            (vec![row.clone()], cut),
            (vec![], cut),
            (vec![end.clone(), row], cut),
            (vec![error, end], cut),
        ] {
            let got = read::<_, store::GetEnvelopesByRangeResponse>(bodies.clone()).await;
            assert_eq!(got, want, "{bodies:?}");
        }

        let end = chain::PayloadEnvelopesByRootResponseBody {
            item: None,
            next_index: Some(0),
        };
        let refusal = crate::error::wire_error(ErrorCode::Overloaded, "");
        let refusal = chain::PayloadEnvelopesByRootResponseBody {
            item: Some(chain::ResponseChunk {
                result: Some(chain::response_chunk::Result::Error(refusal)),
            }),
            next_index: None,
        };
        for (bodies, want) in [
            (vec![end.clone()], Ok(1)),
            (vec![refusal.clone()], Ok(1)),
            (vec![], cut),
            (vec![end.clone(), end.clone()], cut),
            (vec![refusal, end], cut),
        ] {
            let got = read::<_, chain::PayloadEnvelopesByRootResponse>(bodies.clone()).await;
            assert_eq!(got, want, "{bodies:?}");
        }
    }

    #[tokio::test]
    async fn empty_response_chunk_fails_the_stream() {
        use ethswarm_proto::p2p::{
            response_chunk, RequestBlocksByRangeResponse as Resp,
            RequestBlocksByRangeResponseBody as Body, ResponseChunk,
        };
        let chunk = |result| {
            Resp::body(Body {
                item: Some(ResponseChunk { peer: None, result }),
            })
        };
        let l = link(1);
        let frames = vec![
            Ok(Resp::hello(peer())),
            Ok(chunk(Some(response_chunk::Result::Chunk(block(1))))),
            Ok(chunk(None)),
        ];
        let mut g = l
            .open(Inbound::from_server(tokio_stream::iter(frames)))
            .await
            .unwrap();
        assert!(g.body().await.unwrap().unwrap().dropped.is_empty());
        let err = g.body().await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::ContractViolation);
        assert!(err.detail().contains("neither chunk nor error"), "{err}");
        let c = l.metrics().counts();
        assert_eq!((c.contract_violations, c.accepted), (1, 1));
    }

    #[tokio::test]
    async fn missing_or_mismatched_hello_fails_open() {
        let l = link(1);
        let body_first = Inbound::new(tokio_stream::iter(vec![Ok(batch(vec![]))]));
        assert_eq!(
            l.open(body_first).await.err().unwrap().code(),
            ErrorCode::ContractViolation
        );
        let mut other = peer();
        other.genesis_validators_root = vec![1; 32];
        let wrong = Inbound::new(tokio_stream::iter(vec![Ok(ImportBatchRequest::hello(
            other,
        ))]));
        assert_eq!(
            l.open(wrong).await.err().unwrap().code(),
            ErrorCode::VersionMismatch
        );
        let c = l.metrics().counts();
        assert_eq!((c.contract_violations, c.version_mismatches), (1, 1));
    }

    #[tokio::test]
    async fn floor_above_the_common_version_fails_open() {
        let l = link(2);
        let s = Inbound::new(tokio_stream::iter(vec![Ok(ImportBatchRequest::hello(
            peer(),
        ))]));
        assert_eq!(
            l.open(s).await.err().unwrap().code(),
            ErrorCode::VersionMismatch
        );
    }

    #[tokio::test(start_paused = true)]
    async fn no_hello_within_the_timeout_is_a_contract_violation() {
        let l = link(1).with_hello_timeout(Duration::from_millis(10));
        assert_eq!(l.hello_timeout(), Duration::from_millis(10));
        let silent = Inbound::new(tokio_stream::pending::<Result<ImportBatchRequest, Status>>());
        let err = l.open(silent).await.err().unwrap();
        assert_eq!(err.code(), ErrorCode::ContractViolation);
        assert!(err.detail().contains("no hello"));
    }

    #[test]
    fn hello_field_is_required() {
        let l = link(1);
        assert!(l.is_same(&l.clone().with_hello_timeout(Duration::from_secs(1))));
        assert!(!l.is_same(&link(1)));
        assert_eq!(
            l.accept_hello_field(None).unwrap_err().code(),
            ErrorCode::ContractViolation
        );
        assert_eq!(l.accept_hello_field(Some(&peer())), Ok(1));
        assert_eq!(l.floor(), 1);
        assert!(l.schedule().fork_at(0).is_some());
        assert!(format!("{l:?}").contains("floor"));
    }

    #[test]
    fn unary_envelopes_carry_seq_zero() {
        let l = link(1);
        assert_eq!(l.check_unary(&[&block(0)]), Ok(vec![None]));
        assert_eq!(
            l.check_unary(&[&block(1)]).unwrap_err().code(),
            ErrorCode::ContractViolation
        );
        let dropped = l.check_unary(&[&env(0, 42, DIGEST)]).unwrap();
        assert_eq!(dropped, vec![Some(EnvelopeError::UnknownType(42))]);
        assert_eq!(
            l.check_unary(&[&env(0, 0, DIGEST)]).unwrap_err().code(),
            ErrorCode::ContractViolation
        );
    }

    #[test]
    fn record_logs_the_code_as_on_the_wire() {
        let unknown = ContractError::from(ethswarm_proto::common::Error {
            code: 999,
            detail: "newer".into(),
        });
        assert_eq!(logged_code(&unknown), (999, "unknown"));
        assert_eq!(
            logged_code(&ContractError::violation("x")),
            (
                ErrorCode::ContractViolation as i32,
                "ERROR_CODE_CONTRACT_VIOLATION"
            )
        );
    }

    #[test]
    fn fail_records_and_maps_to_a_status() {
        let l = link(1);
        let status = l.fail(&ContractError::violation("x"));
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        l.record(&ContractError::new(ErrorCode::NotFound, "not counted"));
        assert_eq!(l.metrics().counts().contract_violations, 1);
    }

    /// A network link follows the clock: its hello carries the digest of the epoch of the
    /// clock at each call, so a peer that starts after a fork or BPO digest change is
    /// accepted, and a peer still on the old digest is refused.
    #[test]
    fn a_network_link_follows_the_clock_across_a_digest_change() {
        use crate::testkit::devnet::{devnet_hello, devnet_ms};
        use std::sync::atomic::AtomicU64;
        let network = Arc::new(devnet_hello("ipc/test"));
        let now = Arc::new(AtomicU64::new(devnet_ms(0)));
        let clock: crate::hello::Clock = {
            let now = Arc::clone(&now);
            Arc::new(move || u128::from(now.load(Ordering::SeqCst)))
        };
        let ours = Link::network_on(Arc::clone(&network), 1, clock).unwrap();
        let at = |slot: u64| network.at(u128::from(devnet_ms(slot))).unwrap();
        // Epoch 0: our hello is the hello of epoch 0, and a peer of epoch 0 is accepted.
        assert_eq!(ours.local(), at(0));
        assert_eq!(ours.negotiate(&at(0)), Ok(1));
        // The clock passes the digest change at epoch 1 (8 slots) and the one at epoch 2.
        now.store(devnet_ms(17), Ordering::SeqCst);
        assert_eq!(ours.local(), at(17));
        assert_ne!(at(17).current_fork_digest, at(0).current_fork_digest);
        // A peer that started after the change is accepted by the link built before it.
        let later = Link::network(Arc::clone(&network), 1).unwrap();
        let mut theirs = later.local();
        theirs.current_fork_digest = at(17).current_fork_digest;
        assert_eq!(ours.negotiate(&theirs), Ok(1));
        // A peer still on the old digest is a version mismatch.
        assert_eq!(
            ours.negotiate(&at(0)).unwrap_err().code(),
            ErrorCode::VersionMismatch
        );
        // The envelopes are checked against every digest of the schedule.
        assert_eq!(ours.schedule(), network.config().fork_schedule());
        // Before genesis there is no digest: the hello has none. A peer of the same network
        // before genesis has none either, and is accepted; a peer with a digest is not.
        now.store(0, Ordering::SeqCst);
        assert!(ours.local().current_fork_digest.is_empty());
        let mut before = at(0);
        before.current_fork_digest.clear();
        assert_eq!(ours.negotiate(&before), Ok(1));
        assert_eq!(
            ours.negotiate(&at(0)).unwrap_err().code(),
            ErrorCode::VersionMismatch
        );
    }

    #[test]
    fn a_fixed_link_keeps_its_hello() {
        let l = link(1);
        assert_eq!(l.local().max_api_version, 2);
        assert_eq!(l.local(), l.local());
    }
}
