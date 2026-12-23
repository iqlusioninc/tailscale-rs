//! Exercise both WireGuard roles against the unmodified Tailscale Rust endpoint.
//! Only the network is simulated. Each side consumes the other's actual wire packets.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use iq_ts_tunnel::{Endpoint, PeerConfig, PeerId, Source};
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;

// Peer IDs are local to each endpoint. Distinct values catch accidental reuse
// of the sender's label when attributing a packet at the receiver.
const REMOTE: PeerId = PeerId(17);
const LOCAL: stock::PeerId = stock::PeerId(23);

fn endpoints(our_psk: [u8; 32], their_psk: [u8; 32]) -> (Endpoint, stock::Endpoint, NodePublicKey) {
    let ours = NodeKeyPair::random();
    let theirs = NodeKeyPair::random();
    let mut local = Endpoint::new(ours.clone());
    let mut remote = stock::Endpoint::new(theirs.clone());
    local.upsert_peer(PeerConfig::new(REMOTE, theirs.public, our_psk));
    remote.upsert_peer(stock::PeerConfig::new(LOCAL, ours.public, their_psk));
    (local, remote, theirs.public)
}

fn udp() -> Source {
    Source::Udp(([192, 0, 2, 1], 41641).into())
}

fn packet(src: u8, dst: u8, payload: u8) -> PacketMut {
    // The test hosts are 100.64.0.1 and 100.64.0.2. Swapping them preserves
    // the IPv4 header checksum. A 29-byte datagram gets three zero pad bytes.
    PacketMut::from(vec![
        0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0xb2, 0x4d, 100, 64, 0, src, 100, 64, 0, dst, 0xc0, 1,
        0xc0, 2, 0, 9, 0, 0, payload, 0, 0, 0,
    ])
}

#[test]
fn local_initiator_retries_and_flushes_the_bounded_queue_in_order() {
    let (mut local, mut remote, _) = endpoints([0; 32], [0; 32]);
    let mut now = Instant::now();
    let packets: Vec<_> = (0..35).map(|i| packet(1, 2, i)).collect();

    // Lose the first initiation. Further sends must queue behind it.
    let first = local.send(now, [(REMOTE, packets[..16].to_vec())]);
    assert_eq!(first.to_peers[&REMOTE].len(), 1);
    let more = local.send(now, [(REMOTE, packets[16..].to_vec())]);
    assert!(more.to_peers.is_empty());
    assert!(local.dispatch_events(now).to_peers.is_empty());

    // sanstun can schedule a second deadline for the retry jitter. Advance
    // only to advertised deadlines and require forward progress.
    let mut retry = Vec::new();
    for _ in 0..2 {
        let deadline = local.next_event().expect("outstanding initiation").end();
        assert!(deadline >= now);
        now = deadline;
        if let Some(batch) = local.dispatch_events(now).to_peers.remove(&REMOTE) {
            retry = batch;
            break;
        }
    }
    assert_eq!(retry.len(), 1);
    let mut response = remote.recv(now, retry);
    assert!(response.to_local.is_empty());
    let confirm = local.recv(now, udp(), response.to_peers.remove(&LOCAL).unwrap());
    assert!(confirm.to_local.is_empty());
    assert!(confirm.to_source.is_empty());

    // The upstream queue retains the newest 32 packets per peer. A separate
    // WireGuard confirmation keepalive must never appear in the IP stream.
    let received = remote.recv(now, confirm.to_peers[&REMOTE].clone());
    assert_eq!(
        received.to_local,
        HashMap::from([(LOCAL, packets[3..].to_vec())])
    );

    let reply = packet(2, 1, 100);
    let mut sent = remote.send(now, [(LOCAL, vec![reply.clone()])]);
    let received = local.recv(now, udp(), sent.to_peers.remove(&LOCAL).unwrap());
    assert_eq!(received.to_local, HashMap::from([(REMOTE, vec![reply])]));
}

#[test]
fn stock_initiator_over_derp_then_direct_udp_with_psk() {
    let (mut local, mut remote, key) = endpoints([42; 32], [42; 32]);
    let now = Instant::now();
    let hello = packet(2, 1, 1);
    let mut init = remote.send(now, [(LOCAL, vec![hello.clone()])]);
    let mut response = local.recv(
        now,
        Source::Derp(key),
        init.to_peers.remove(&LOCAL).unwrap(),
    );
    assert!(response.to_local.is_empty());
    assert!(response.to_source.is_empty());
    let mut confirm = remote.recv(now, response.to_peers.remove(&REMOTE).unwrap());
    let data = confirm.to_peers.remove(&LOCAL).unwrap();
    let received = local.recv(now, Source::Derp(key), data.clone());
    assert_eq!(received.to_local, HashMap::from([(REMOTE, vec![hello])]));

    // The direct path may duplicate a datagram already delivered over DERP.
    // The next datagram on the direct path must still be accepted.
    assert!(local.recv(now, udp(), data).to_local.is_empty());
    let next = packet(2, 1, 2);
    let mut sent = remote.send(now, [(LOCAL, vec![next.clone()])]);
    let received = local.recv(now, udp(), sent.to_peers.remove(&LOCAL).unwrap());
    assert_eq!(received.to_local, HashMap::from([(REMOTE, vec![next])]));

    let reply = packet(1, 2, 3);
    let mut sent = local.send(now, [(REMOTE, vec![reply.clone()])]);
    let received = remote.recv(now, sent.to_peers.remove(&REMOTE).unwrap());
    assert_eq!(received.to_local, HashMap::from([(LOCAL, vec![reply])]));

    // Replacing only the PSK also replaces the live session. An in-flight
    // packet belonging to the old configuration cannot cross that boundary.
    let mut pending = remote.send(now, [(LOCAL, vec![packet(2, 1, 4)])]);
    local.upsert_peer(PeerConfig::new(REMOTE, key, [43; 32]));
    let received = local.recv(
        Instant::now(),
        udp(),
        pending.to_peers.remove(&LOCAL).unwrap(),
    );
    assert!(received.to_local.is_empty());
}

#[test]
fn wrong_psk_never_releases_the_queue() {
    let (mut local, mut remote, _) = endpoints([12; 32], [13; 32]);
    let now = Instant::now();
    let mut init = local.send(now, [(REMOTE, vec![packet(1, 2, 1)])]);
    let mut response = remote.recv(now, init.to_peers.remove(&REMOTE).unwrap());
    let rejected = local.recv(now, udp(), response.to_peers.remove(&LOCAL).unwrap());
    assert!(rejected.to_peers.is_empty());
    assert!(rejected.to_local.is_empty());
    assert!(rejected.to_source.is_empty());
}

#[test]
fn removal_cancels_retries_and_discards_late_responses() {
    let (mut local, mut remote, _) = endpoints([0; 32], [0; 32]);
    let now = Instant::now();
    let mut init = local.send(now, [(REMOTE, vec![packet(1, 2, 1)])]);
    let mut response = remote.recv(now, init.to_peers.remove(&REMOTE).unwrap());
    assert!(local.next_event().is_some());
    assert!(local.remove_peer(REMOTE));
    assert!(local.next_event().is_none());
    let late = local.recv(now, udp(), response.to_peers.remove(&LOCAL).unwrap());
    assert!(late.to_peers.is_empty());
    assert!(late.to_local.is_empty());
    let events = local.dispatch_events(now + Duration::from_secs(30));
    assert!(events.to_peers.is_empty());
}

#[test]
fn replacing_a_node_key_discards_the_old_queue_even_when_the_peer_id_is_reused() {
    let ours = NodeKeyPair::random();
    let old = NodeKeyPair::random();
    let new = NodeKeyPair::random();
    let mut local = Endpoint::new(ours.clone());
    let mut remote = stock::Endpoint::new(new.clone());
    remote.upsert_peer(stock::PeerConfig::new(LOCAL, ours.public, [0; 32]));

    // Queue one packet for the former node while it is unreachable.
    local.upsert_peer(PeerConfig::new(REMOTE, old.public, [0; 32]));
    let now = Instant::now();
    let initial = local.send(now, [(REMOTE, vec![packet(1, 2, 1)])]);
    assert_eq!(initial.to_peers[&REMOTE].len(), 1);

    // Only packets addressed to the replacement node may be flushed when
    // the handshake finishes, even if the coordinator reuses the peer ID.
    local.upsert_peer(PeerConfig::new(REMOTE, new.public, [0; 32]));
    let now = Instant::now();
    let fresh = packet(1, 2, 2);
    let mut init = local.send(now, [(REMOTE, vec![fresh.clone()])]);
    let mut response = remote.recv(now, init.to_peers.remove(&REMOTE).unwrap());
    let mut confirm = local.recv(now, udp(), response.to_peers.remove(&LOCAL).unwrap());
    let received = remote.recv(now, confirm.to_peers.remove(&REMOTE).unwrap());
    assert_eq!(received.to_local, HashMap::from([(LOCAL, vec![fresh])]));
}

#[test]
fn rekey_survives_a_control_plane_refresh() {
    let (mut local, mut remote, key) = endpoints([0; 32], [0; 32]);
    let mut now = Instant::now();
    let first = packet(1, 2, 10);
    let mut init = local.send(now, [(REMOTE, vec![first.clone()])]);
    let mut response = remote.recv(now, init.to_peers.remove(&REMOTE).unwrap());
    let mut confirm = local.recv(now, udp(), response.to_peers.remove(&LOCAL).unwrap());
    let delivered = remote.recv(now, confirm.to_peers.remove(&REMOTE).unwrap());
    assert_eq!(delivered.to_local[&LOCAL], [first]);

    // Receiving data schedules a passive keepalive and cancels the early
    // retry for an unanswered packet. The next handshake is then the
    // ordinary initiator rekey, even across a repeated network map.
    let reply = packet(2, 1, 11);
    let mut sent = remote.send(now, [(LOCAL, vec![reply.clone()])]);
    assert_eq!(
        local
            .recv(now, udp(), sent.to_peers.remove(&LOCAL).unwrap())
            .to_local[&REMOTE],
        [reply]
    );
    assert!(local.upsert_peer(PeerConfig::new(REMOTE, key, [0; 32])));
    let initial = now;
    let mut saw_rekey = false;
    for _ in 0..4 {
        now = local.next_event().unwrap().end();
        let mut due = local.dispatch_events(now);
        let Some(batch) = due.to_peers.remove(&REMOTE) else {
            continue;
        };
        let mut received = remote.recv(now, batch);
        if let Some(response) = received.to_peers.remove(&LOCAL) {
            assert!(now.duration_since(initial) >= Duration::from_secs(120));
            let mut confirm = local.recv(now, udp(), response);
            let delivered = remote.recv(now, confirm.to_peers.remove(&REMOTE).unwrap());
            assert!(delivered.to_local.values().all(Vec::is_empty));
            saw_rekey = true;
            break;
        }
    }
    assert!(saw_rekey);
    let after = packet(1, 2, 12);
    let mut sent = local.send(now, [(REMOTE, vec![after.clone()])]);
    let delivered = remote.recv(now, sent.to_peers.remove(&REMOTE).unwrap());
    assert_eq!(delivered.to_local[&LOCAL], [after]);
}
