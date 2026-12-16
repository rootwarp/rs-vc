//! #1590: an invalid-KZG peer rests out of the DA candidate set, and the gossipsub score
//! does not move.

use std::time::Duration;

use cl_p2p::peers::manager::{rotate_invalid_kzg, DaCandidates, DA_CANDIDATE_COOLDOWN};
use cl_p2p::peers::scoring::{
    global_params, thresholds, PeerPenalties, ScoreThresholds, MAX_PENALISED_PEERS,
    REPORT_PENALTY_POINTS,
};
use libp2p::PeerId;

#[tokio::test(start_paused = true)]
async fn da_candidate_cooldown() {
    let peer = PeerId::random();
    let other = PeerId::random();
    let mut da = DaCandidates::default();
    let start = tokio::time::Instant::now();
    assert_eq!(da.select([&peer, &other], start), vec![&peer, &other]);

    da.disconnect_invalid_kzg(peer, start);
    assert!(da.resting(&peer, start));
    assert!(!da.resting(&other, start));
    assert_eq!(da.select([&peer, &other], start), vec![&other]);

    tokio::time::advance(DA_CANDIDATE_COOLDOWN - Duration::from_millis(1)).await;
    let almost = tokio::time::Instant::now();
    assert!(da.resting(&peer, almost));
    assert!(da.select([&peer], almost).is_empty());

    tokio::time::advance(Duration::from_millis(1)).await;
    let done = tokio::time::Instant::now();
    assert!(!da.resting(&peer, done));
    assert_eq!(da.select([&peer, &other], done), vec![&peer, &other]);
}

#[tokio::test]
async fn no_scoring_change() {
    let params = global_params(12_000, 32);
    let before = (
        params.app_specific_weight,
        params.topic_score_cap,
        params.behaviour_penalty_weight,
        params.decay_interval,
        params.retain_score,
    );
    let gates = thresholds(&ScoreThresholds::default()).expect("the default thresholds fit");
    let before_gates = (
        gates.gossip_threshold,
        gates.publish_threshold,
        gates.graylist_threshold,
        gates.accept_px_threshold,
        gates.opportunistic_graft_threshold,
    );
    let penalties = PeerPenalties::new(&params);
    let peer = PeerId::random();
    let mut da = DaCandidates::default();
    let now = tokio::time::Instant::now();
    let score = rotate_invalid_kzg(&mut da, peer, now, &penalties);

    assert_eq!(score, 0.0);
    assert_ne!(score, -REPORT_PENALTY_POINTS);
    assert!(penalties.is_empty());
    let after = global_params(12_000, 32);
    assert_eq!(
        before,
        (
            after.app_specific_weight,
            after.topic_score_cap,
            after.behaviour_penalty_weight,
            after.decay_interval,
            after.retain_score,
        )
    );
    let gates = thresholds(&ScoreThresholds::default()).expect("the default thresholds fit");
    assert_eq!(
        before_gates,
        (
            gates.gossip_threshold,
            gates.publish_threshold,
            gates.graylist_threshold,
            gates.accept_px_threshold,
            gates.opportunistic_graft_threshold,
        )
    );
    assert!(da.select([&peer], now).is_empty());
}

#[tokio::test]
async fn resting_table_is_bounded() {
    let mut da = DaCandidates::default();
    let now = tokio::time::Instant::now();
    let peers: Vec<_> = (0..=MAX_PENALISED_PEERS)
        .map(|_| PeerId::random())
        .collect();
    for peer in &peers {
        da.disconnect_invalid_kzg(*peer, now);
    }
    let resting = peers.iter().filter(|peer| da.resting(peer, now)).count();
    assert_eq!(resting, MAX_PENALISED_PEERS);
}
