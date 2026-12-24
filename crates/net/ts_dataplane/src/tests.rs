use ipnet::IpNet;
use jiff::Timestamp;
use ts_packetfilter::{Filter, PacketInfo, filter::CapIter};
use ts_tunnel::NodePublicKey;

use super::*;

#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct Unknown;

impl ts_transport::Endpoint for Unknown {
    fn ty(&self) -> &str {
        "unknown"
    }

    fn ep_clone(&self) -> ts_transport::EndpointStorage {
        ts_transport::smallbox::smallbox![*self]
    }
}

struct Service;

impl Filter for Service {
    fn match_for(&self, info: &PacketInfo, _: CapIter) -> Option<&str> {
        (info.ip_proto == IpProto::UDP && info.port == 2022).then_some("service")
    }
}

fn packet(source: u8, port: u16) -> PacketMut {
    packet_to(source, port, [100, 64, 0, 2])
}

fn packet_to(source: u8, port: u16, dst: [u8; 4]) -> PacketMut {
    let mut bytes = Vec::new();
    etherparse::PacketBuilder::ipv4([100, 64, 0, source], dst, 64)
        .udp(12345, port)
        .write(&mut bytes, b"shellguard")
        .unwrap();
    bytes.into()
}

const ALICE: PeerId = PeerId(1);
const BOB: PeerId = PeerId(2);

fn host(last: u8) -> IpNet {
    format!("100.64.0.{last}/32").parse().unwrap()
}

fn sender_map(
    bob: NodePublicKey,
    route: bool,
    local: Option<Timestamp>,
    peer: Option<Timestamp>,
) -> NetworkMap {
    let mut map = NetworkMap::new([host(1), host(3)], 5.into(), local, Arc::new(Service));
    map.add_peer(BOB, bob, peer, route.then(|| host(2)));
    map
}

fn receiver_map(
    alice: NodePublicKey,
    source: u8,
    local: Option<Timestamp>,
    peer: Option<Timestamp>,
) -> NetworkMap {
    let mut map = NetworkMap::new([host(2)], 5.into(), local, Arc::new(Service));
    map.add_peer(ALICE, alice, peer, [host(source)]);
    map
}

/// Two real WireGuard endpoints with the underlay delivered by the test.
struct Pair {
    sender: DataPlane,
    receiver: DataPlane,
    alice: NodePublicKey,
    bob: NodePublicKey,
}

impl Pair {
    fn new() -> Self {
        let alice = NodeKeyPair::random();
        let bob = NodeKeyPair::random();
        let mut pair = Self {
            alice: alice.public,
            bob: bob.public,
            sender: DataPlane::new(alice),
            receiver: DataPlane::new(bob),
        };
        pair.sender.install(sender_map(pair.bob, true, None, None));
        pair.receiver
            .install(receiver_map(pair.alice, 1, None, None));
        let to_bob = DynEndpoint::udp("192.0.2.2:41641".parse().unwrap());
        let to_alice = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
        pair.sender.ur_out.table.insert(BOB, (3.into(), to_bob));
        pair.receiver
            .ur_out
            .table
            .insert(ALICE, (4.into(), to_alice));
        pair
    }

    fn relay(&mut self) {
        self.sender
            .ur_out
            .table
            .insert(BOB, (6.into(), DynEndpoint::derp(self.bob)));
        self.receiver
            .ur_out
            .table
            .insert(ALICE, (7.into(), DynEndpoint::derp(self.alice)));
    }

    fn send(&mut self, packets: Vec<PacketMut>) -> Vec<PacketMut> {
        let mut sent = self.sender.process_outbound(packets);
        sent.to_peers
            .remove(&self.sender.ur_out.table[&BOB])
            .unwrap()
    }

    fn receive(&mut self, packets: Vec<PacketMut>) -> InboundResult {
        let (id, ep) = self.receiver.ur_out.table[&ALICE].clone();
        self.receiver.process_inbound(id, &ep, packets)
    }

    /// Pause before Alice receives Bob's handshake response. Her data is
    /// still pending and the test can change control state or the path.
    fn answer(&mut self, hello: Vec<PacketMut>) -> Vec<PacketMut> {
        let mut reply = self.receive(hello);
        assert!(reply.to_local.is_empty());
        reply
            .to_peers
            .remove(&self.receiver.ur_out.table[&ALICE])
            .unwrap()
    }

    fn finish(&mut self, response: Vec<PacketMut>) -> Vec<PacketMut> {
        let path = self.sender.ur_out.table[&BOB].clone();
        let mut result = self.sender.process_inbound(path.0, &path.1, response);
        let sent = result.to_peers.remove(&path).unwrap_or_default();
        assert!(result.to_peers.is_empty());
        sent
    }
}

#[test]
fn direct_and_relay_ingress_enforce_both_filters() {
    for relay in [false, true] {
        let mut pair = Pair::new();
        if relay {
            pair.relay();
        }

        // Alice owns only the first address. Even that address may send only
        // to the service port. Test both checks using authenticated packets.
        let mut map = receiver_map(pair.alice, 1, None, None);
        map.add_peer(PeerId(3), NodePublicKey::random(), None, [host(3)]);
        pair.receiver.install(map);
        let permitted = packet(1, 2022);
        let hello = pair.send(vec![permitted.clone(), packet(1, 2023), packet(3, 2022)]);
        assert!(pair.sender.next_event().is_some());

        // The same initiation must still be fresh after the unsupported path
        // discarded it. STUN traffic in that batch has a separate handler.
        let mut stun = PacketMut::new(20);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        let unknown = pair.receiver.process_inbound(
            4.into(),
            &Unknown.into(),
            [hello[0].clone(), stun.clone()],
        );
        assert!(unknown.to_peers.is_empty());
        assert!(unknown.to_local.is_empty());
        assert_eq!(unknown.stun, [stun]);

        let response = pair.answer(hello);
        let packets = pair.finish(response);
        assert!(packets.len() >= 3);
        let result = pair.receive(packets);
        assert_eq!(
            result.to_local,
            HashMap::from([(5.into(), vec![permitted])])
        );
    }
}

#[test]
fn filter_changes_apply_to_established_sessions() {
    let mut pair = Pair::new();
    let data = packet(1, 2022);
    let hello = pair.send(vec![data.clone()]);
    let response = pair.answer(hello);
    let first = pair.finish(response);
    assert!(!pair.receive(first).to_local.is_empty());

    // The filter in force at delivery decides even for packets that were
    // encrypted while the old rule was still installed.
    let pending = pair.send(vec![data.clone()]);
    let mut blocked = receiver_map(pair.alice, 1, None, None);
    blocked.filter = Arc::new(ts_packetfilter::DropAllFilter);
    pair.receiver.install(blocked);
    assert!(pair.receive(pending).to_local.is_empty());

    pair.receiver
        .install(receiver_map(pair.alice, 1, None, None));
    let fresh = pair.send(vec![data.clone()]);
    assert_eq!(pair.receive(fresh).to_local[&5.into()], [data]);
}

#[test]
fn an_expired_host_route_does_not_fall_back_to_a_subnet_peer() {
    let mut pair = Pair::new();
    let mut map = NetworkMap::new([host(1)], 5.into(), None, Arc::new(Service));
    map.add_peer(BOB, pair.bob, None, ["192.0.2.0/24".parse().unwrap()]);
    map.add_peer(
        PeerId(3),
        NodePublicKey::random(),
        Some(Timestamp::UNIX_EPOCH),
        ["192.0.2.2/32".parse().unwrap()],
    );
    pair.sender.install(map);
    assert!(pair.sender.map.permits(BOB, [192, 0, 2, 3].into(), 1));
    assert!(!pair.sender.map.permits(BOB, [192, 0, 2, 2].into(), 1));
    assert!(
        pair.sender
            .process_outbound(vec![packet_to(1, 2022, [192, 0, 2, 2])])
            .to_peers
            .is_empty()
    );
}

#[test]
fn queued_packets_follow_continuous_routes_only() {
    for withdraw in [false, true] {
        let mut pair = Pair::new();
        let data = packet(1, 2022);
        let hello = pair.send(vec![data.clone()]);
        let response = pair.answer(hello);

        // Both cases finish on DERP with the same peer, address, and key.
        // Only the intermediate withdrawal should invalidate the backlog.
        if withdraw {
            pair.sender.install(sender_map(pair.bob, false, None, None));
        }
        pair.sender.install(sender_map(pair.bob, true, None, None));
        pair.relay();
        let packets = pair.finish(response);
        let delivered = pair.receive(packets).to_local;
        if withdraw {
            assert!(delivered.is_empty());
        } else {
            assert_eq!(delivered[&5.into()], std::slice::from_ref(&data));
        }

        // A fresh send must work in both cases on the established session.
        let fresh = pair.send(vec![data.clone()]);
        assert_eq!(pair.receive(fresh).to_local[&5.into()], [data]);
    }
}

#[test]
fn pending_work_cannot_outlive_its_source_or_borrow_a_longer_lease() {
    for renew in [false, true] {
        let mut pair = Pair::new();
        let end = Some(Timestamp::constant(4_102_444_800, 0));
        pair.sender.install(sender_map(pair.bob, true, None, end));
        let hello = pair.send(vec![packet(1, 2022)]);
        let response = pair.answer(hello);

        if renew {
            pair.sender.install(sender_map(pair.bob, true, None, None));
        } else {
            let mut map = NetworkMap::new([host(3)], 5.into(), None, Arc::new(Service));
            map.add_peer(BOB, pair.bob, end, [host(2)]);
            pair.sender.install(map);
            pair.sender.install(sender_map(pair.bob, true, None, end));
        }
        let encrypted = pair.finish(response);
        assert!(pair.receive(encrypted).to_local.is_empty());
        let fresh = pair.send(vec![packet(1, 2022)]);
        assert!(!pair.receive(fresh).to_local.is_empty());
    }
}

#[test]
fn new_key_and_source_ownership_take_effect_together() {
    let mut pair = Pair::new();
    let hello = pair.send(vec![packet(1, 2022)]);
    let response = pair.answer(hello);
    let old = pair.finish(response);

    // Reuse the numeric slot for a new key and address in one publication.
    // A delayed batch from the old tunnel must lose access at the same time.
    let replacement = NodeKeyPair::random();
    pair.alice = replacement.public;
    pair.receiver
        .install(receiver_map(pair.alice, 3, None, None));
    assert!(pair.receive(old).to_local.is_empty());

    let path = pair.sender.ur_out.table[&BOB].clone();
    pair.sender = DataPlane::new(replacement);
    pair.sender.install(sender_map(pair.bob, true, None, None));
    pair.sender.ur_out.table.insert(BOB, path);
    let allowed = packet(3, 2022);
    let hello = pair.send(vec![packet(1, 2022), allowed.clone()]);
    let response = pair.answer(hello);
    let packets = pair.finish(response);
    assert_eq!(pair.receive(packets).to_local[&5.into()], [allowed]);
}

#[test]
fn expiry_without_a_control_update_stops_pending_and_established_traffic() {
    // Sample one nanosecond before and exactly at the exclusive deadline.
    let end = Timestamp::constant(4_102_444_800, 123);
    let at = u64::try_from(end.as_nanosecond()).unwrap();
    for (local, peer) in [(Some(end), None), (None, Some(end))] {
        let mut pair = Pair::new();
        pair.sender.install(sender_map(pair.bob, true, local, peer));
        pair.receiver
            .install(receiver_map(pair.alice, 1, local, peer));
        assert!(pair.sender.next_event().is_some());
        assert!(pair.receiver.next_event().is_some());
        let hello = pair.send(vec![packet(1, 2022)]);
        let response = pair.answer(hello);
        pair.sender.expire(at);
        assert!(pair.finish(response).is_empty());
        assert!(
            pair.sender
                .process_outbound(vec![packet(1, 2022)])
                .to_peers
                .is_empty()
        );

        let mut pair = Pair::new();
        pair.sender.install(sender_map(pair.bob, true, local, peer));
        pair.receiver
            .install(receiver_map(pair.alice, 1, local, peer));
        // Check the final valid tick without expecting a handshake to
        // finish within one nanosecond on a running monotonic clock.
        assert!(pair.sender.map.permits(BOB, host(2).addr(), at - 1));
        assert!(pair.receiver.map.permits(ALICE, host(1).addr(), at - 1));
        let data = packet(1, 2022);
        let hello = pair.send(vec![data.clone()]);
        let response = pair.answer(hello);
        let packets = pair.finish(response);
        assert_eq!(
            pair.receive(packets).to_local[&5.into()],
            std::slice::from_ref(&data)
        );
        let late = pair.send(vec![data.clone()]);
        pair.receiver.expire(at);
        assert!(pair.receive(late).to_local.is_empty());
        pair.sender.expire(at);
        assert!(pair.sender.process_outbound(vec![data]).to_peers.is_empty());
    }
}

// The two application packets have distinct source addresses. Both are
// allowed at the final peer. Only the fresh packet was sent while it owned
// the destination, and its receipt is our positive control.
#[cfg(feature = "async_tokio")]
#[tokio::test]
async fn review_queued_plaintext_must_not_follow_reassignment() {
    let mut pair = Pair::new();
    let hello = pair.send(vec![packet(1, 2022)]);
    let answer = pair.answer(hello);
    let data = pair.finish(answer);
    assert_eq!(pair.receive(data).to_local[&5.into()].len(), 1);
    let mut receiver = NetworkMap::new([host(2)], 5.into(), None, Arc::new(Service));
    receiver.add_peer(ALICE, pair.alice, None, [host(1), host(3)]);
    pair.receiver.install(receiver);

    let (dp, _d, _s, _p) = async_tokio::DataPlane::new(NodeKeyPair::random());
    let (overlay, tx, _out) = dp.new_overlay_transport().await;
    let (underlay, mut down, _up) = dp.new_underlay_transport().await;
    std::mem::swap(&mut *dp.inner().await, &mut pair.sender);
    let mut map = sender_map(pair.bob, false, None, None);
    map.add_peer(PeerId(33), NodePublicKey::random(), None, [host(2)]);
    dp.update(|core| {
        core.install(map);
        core.ur_out.table.get_mut(&BOB).unwrap().0 = underlay;
    })
    .await;
    tx.send((overlay, vec![packet(3, 2022)])).unwrap();
    dp.update(|d| d.install(sender_map(pair.bob, false, None, None)))
        .await;
    dp.update(|d| d.install(sender_map(pair.bob, true, None, None)))
        .await;
    let fresh = packet(1, 2022);
    tx.send((overlay, vec![fresh.clone()])).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        let mut got = Vec::new();
        loop {
            dp.step().await;
            while let Ok((_, packets)) = down.try_recv() {
                let mut incoming = pair.receive(packets).to_local;
                got.extend(incoming.remove(&5.into()).unwrap_or_default());
                if got.contains(&fresh) {
                    return got;
                }
            }
        }
    })
    .await
    .expect("fresh packet must reach the current owner");
    assert_eq!(got, [fresh]);
}

#[cfg(feature = "async_tokio")]
#[tokio::test]
async fn overlay_batches_follow_paths_but_cannot_regain_a_withdrawn_route() {
    for withdraw in [false, true] {
        let mut pair = Pair::new();
        let hello = pair.send(vec![packet(1, 2022)]);
        let answer = pair.answer(hello);
        let data = pair.finish(answer);
        assert!(!pair.receive(data).to_local.is_empty());
        // Both the old and new source must be able to reach Bob.
        let mut receiver = NetworkMap::new([host(2)], 5.into(), None, Arc::new(Service));
        receiver.add_peer(ALICE, pair.alice, None, [host(1), host(3)]);
        pair.receiver.install(receiver);

        let (dp, _disco, _stun, _active) = async_tokio::DataPlane::new(NodeKeyPair::random());
        let (overlay, tx, _out) = dp.new_overlay_transport().await;
        let (underlay, mut down, _up) = dp.new_underlay_transport().await;
        std::mem::swap(&mut *dp.inner().await, &mut pair.sender);

        // Waiting for capacity does not bind a packet. Producing it does.
        let idle = tx.try_reserve().unwrap();
        let old = packet(3, 2022);
        tx.try_reserve()
            .unwrap()
            .send_with(|| ((overlay, vec![old.clone()]), ()));
        dp.update(|core| {
            if withdraw {
                core.install(sender_map(pair.bob, false, None, None));
            }
            core.install(sender_map(pair.bob, true, None, None));
            core.ur_out
                .table
                .insert(BOB, (underlay, DynEndpoint::derp(pair.bob)));
        })
        .await;
        pair.relay();
        let fresh = packet(1, 2022);
        idle.send_with(|| ((overlay, vec![fresh.clone()]), ()));

        // Drain in order until we see the fresh packet, which must always
        // arrive on DERP. The old packet survives only a pure path change.
        let delivered = tokio::time::timeout(Duration::from_secs(2), async {
            let mut packets = Vec::new();
            loop {
                dp.step().await;
                while let Ok((ep, batch)) = down.try_recv() {
                    assert_eq!(ep, DynEndpoint::derp(pair.bob));
                    packets.extend(pair.receive(batch).to_local.into_values().flatten());
                    if packets.contains(&fresh) {
                        return packets;
                    }
                }
            }
        })
        .await
        .unwrap();
        if withdraw {
            assert_eq!(delivered, [fresh]);
        } else {
            assert_eq!(delivered, [old, fresh]);
        }
    }
}

/// A rule that allows port zero must never authorize an unknown port.
struct LowPorts;

impl Filter for LowPorts {
    fn match_for(&self, info: &PacketInfo, _: CapIter) -> Option<&str> {
        (info.ip_proto == IpProto::UDP && info.port <= 1023).then_some("low ports")
    }
}

#[test]
fn ipv4_fragments_cannot_borrow_a_port_zero_grant() {
    let denied = packet(1, 2022);
    let (mut header, udp) = etherparse::Ipv4Header::from_slice(&denied).unwrap();
    header.dont_fragment = false;
    // The first fragment carries the UDP header. The second carries its data.
    let mut fragments = Vec::new();
    for (offset, payload) in [(0, &udp[..8]), (1, &udp[8..])] {
        header.fragment_offset = etherparse::IpFragOffset::try_new(offset).unwrap();
        header.more_fragments = offset == 0;
        header.set_payload_len(payload.len()).unwrap();
        let mut fragment = Vec::new();
        header.write(&mut fragment).unwrap();
        fragment.extend_from_slice(payload);
        fragments.push(PacketMut::from(fragment));
    }

    for relay in [false, true] {
        let mut pair = Pair::new();
        if relay {
            pair.relay();
        }
        let mut map = receiver_map(pair.alice, 1, None, None);
        map.filter = Arc::new(LowPorts);
        pair.receiver.install(map);
        let allowed = packet(1, 53);
        let mut packets = vec![denied.clone()];
        packets.extend(fragments.clone());
        packets.push(allowed.clone());
        let hello = pair.send(packets);
        let response = pair.answer(hello);
        let data = pair.finish(response);
        assert_eq!(pair.receive(data).to_local[&5.into()], [allowed]);
    }
}

#[test]
fn ipv6_fragment_headers_cannot_reach_the_overlay() {
    let local: IpNet = "fd7a:115c:a1e0::1/128".parse().unwrap();
    let remote: IpNet = "fd7a:115c:a1e0::2/128".parse().unwrap();
    let mut pair = Pair::new();
    let mut tx = NetworkMap::new([local], 5.into(), None, Arc::new(LowPorts));
    tx.add_peer(BOB, pair.bob, None, [remote]);
    pair.sender.install(tx);
    let mut rx = NetworkMap::new([remote], 5.into(), None, Arc::new(LowPorts));
    rx.add_peer(ALICE, pair.alice, None, [local]);
    pair.receiver.install(rx);

    let mut packet = Vec::new();
    let (IpNet::V6(src), IpNet::V6(dst)) = (local, remote) else {
        unreachable!()
    };
    etherparse::PacketBuilder::ipv6(src.addr().octets(), dst.addr().octets(), 64)
        .udp(12345, 53)
        .write(&mut packet, &[1; 24])
        .unwrap();
    let (mut header, udp) = etherparse::Ipv6Header::from_slice(&packet).unwrap();
    header.next_header = etherparse::ip_number::IPV6_FRAG;
    let mut packets = Vec::new();
    // In wire order, test the M bit, an offset of 32 bytes, and an atomic fragment.
    for bits in [1, 32, 0] {
        header.set_payload_length(8 + udp.len()).unwrap();
        let mut fragment = header.to_bytes().to_vec();
        fragment.extend_from_slice(&[17, 0, 0, bits, 0, 0, 0, 1]);
        fragment.extend_from_slice(udp);
        packets.push(PacketMut::from(fragment));
    }
    let allowed = PacketMut::from(packet);
    packets.push(allowed.clone());
    let hello = pair.send(packets);
    let response = pair.answer(hello);
    let data = pair.finish(response);
    assert_eq!(pair.receive(data).to_local[&5.into()], [allowed]);
}
