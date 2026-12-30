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

    /// Send over a fresh handshake and complete it, so the batch is encrypted.
    fn open(&mut self, packets: Vec<PacketMut>) -> Vec<PacketMut> {
        let hello = self.send(packets);
        let response = self.answer(hello);
        self.finish(response)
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

#[test]
fn a_reply_to_an_outbound_flow_passes_the_filter() {
    let mut pair = Pair::new();
    let hello = pair.send(vec![packet(1, 2022)]);
    let answer = pair.answer(hello);
    let data = pair.finish(answer);
    assert!(!pair.receive(data).to_local.is_empty());

    // Alice's rules name port 2022 only. Her request came from port 12345.
    let datagram = |to| {
        let mut bytes = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 2], [100, 64, 0, 1], 64)
            .udp(2022, to)
            .write(&mut bytes, b"reply")
            .unwrap();
        PacketMut::from(bytes)
    };
    let sent = pair
        .receiver
        .process_outbound(vec![datagram(12345), datagram(12346)]);
    let wire: Vec<_> = sent.to_peers.into_values().flatten().collect();
    let (id, ep) = pair.sender.ur_out.table[&BOB].clone();
    let back = pair.sender.process_inbound(id, &ep, wire);
    assert_eq!(back.to_local[&5.into()], [datagram(12345)]);
}

#[test]
fn answering_a_peer_does_not_outlive_its_rule() {
    let mut pair = Pair::new();
    let hello = pair.send(vec![packet(1, 2022)]);
    let answer = pair.answer(hello);
    let data = pair.finish(answer);
    assert!(!pair.receive(data).to_local.is_empty());

    let answer = |pair: &mut Pair| {
        let mut bytes = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 2], [100, 64, 0, 1], 64)
            .udp(2022, 12345)
            .write(&mut bytes, b"reply")
            .unwrap();
        let sent = pair.receiver.process_outbound(vec![bytes.into()]);
        assert!(!sent.to_peers.is_empty());
    };
    answer(&mut pair);

    let mut map = receiver_map(pair.alice, 1, None, None);
    map.filter = Arc::new(ts_packetfilter::DropAllFilter);
    pair.receiver.install(map);
    // A reply already on its way, or one the service sends unprompted.
    answer(&mut pair);

    let again = pair.send(vec![packet(1, 2022)]);
    assert!(pair.receive(again).to_local.is_empty());
}

fn datagram(from: [u8; 4], source: u16, to: [u8; 4], destination: u16) -> PacketMut {
    let mut bytes = Vec::new();
    etherparse::PacketBuilder::ipv4(from, to, 64)
        .udp(source, destination)
        .write(&mut bytes, b"reply")
        .unwrap();
    bytes.into()
}

/// Whether Alice would take Bob's answer to the request `packet(1, 2022)`.
fn holds_lease_at(pair: &Pair, now: u64) -> bool {
    let answer = datagram([100, 64, 0, 2], 2022, [100, 64, 0, 1], 12345);
    let answer = etherparse::SlicedPacket::from_ip(answer.as_ref()).unwrap();
    pair.sender.flows.admits(BOB, &answer, now)
}

#[test]
fn a_reply_lease_ends_with_what_it_was_opened_under() {
    let end = Timestamp::constant(4_102_444_800, 0);
    let original = |bob| sender_map(bob, true, None, Some(end));
    let without_local = |bob| {
        let mut map = NetworkMap::new([host(3)], 5.into(), None, Arc::new(Service));
        map.add_peer(BOB, bob, Some(end), [host(2)]);
        map
    };
    let withdrawn: [&dyn Fn(NodePublicKey) -> NetworkMap; 5] = [
        &|bob| sender_map(bob, false, None, Some(end)),
        &|_| sender_map(NodePublicKey::random(), true, None, Some(end)),
        &without_local,
        &|bob| sender_map(bob, true, None, Some(Timestamp::UNIX_EPOCH)),
        &|_| NetworkMap::new([host(1)], 5.into(), None, Arc::new(Service)),
    ];
    for change in withdrawn {
        let mut pair = Pair::new();
        pair.sender.install(original(pair.bob));
        pair.open(vec![packet(1, 2022)]);
        // Neither an identical map nor a new filter retires it.
        pair.sender.install(original(pair.bob));
        let mut filtered = original(pair.bob);
        filtered.filter = Arc::new(ts_packetfilter::DropAllFilter);
        pair.sender.install(filtered);
        assert!(holds_lease_at(&pair, pair.sender.clock.now()));

        pair.sender.install(change(pair.bob));
        assert!(!holds_lease_at(&pair, pair.sender.clock.now()));
        // Restoring what was withdrawn does not restore the lease.
        pair.sender.install(original(pair.bob));
        assert!(!holds_lease_at(&pair, pair.sender.clock.now()));
    }

    // A node's deadline retires the lease, so renewing the node afterwards
    // cannot revive it. The deadline is well inside the lease's own lifetime.
    let soon = Timestamp::now() + Duration::from_secs(60);
    let at = u64::try_from(soon.as_nanosecond()).unwrap();
    let mut pair = Pair::new();
    pair.sender
        .install(sender_map(pair.bob, true, None, Some(soon)));
    pair.open(vec![packet(1, 2022)]);
    pair.sender.expire(at - 1);
    assert!(holds_lease_at(&pair, at - 1));
    pair.sender.expire(at);
    pair.sender.install(sender_map(pair.bob, true, None, None));
    assert!(!holds_lease_at(&pair, at));
}

#[test]
fn an_answer_stays_an_answer_across_key_and_route_changes() {
    let mut pair = Pair::new();
    let hello = pair.send(vec![packet(1, 2022)]);
    let response = pair.answer(hello);
    let data = pair.finish(response);
    // Bob's policy admits Alice to port 2022.
    assert!(!pair.receive(data).to_local.is_empty());

    // Whether Bob would take Alice's datagram to `port` as a reply.
    let lease = |pair: &mut Pair, port| {
        let ours = datagram([100, 64, 0, 2], port, [100, 64, 0, 1], 12345);
        let sent = pair.receiver.process_outbound(vec![ours]);
        // A new key or route means a new session: complete its handshake.
        let (id, ep) = pair.sender.ur_out.table[&BOB].clone();
        let wire = sent.to_peers.into_values().flatten();
        let answer = pair.sender.process_inbound(id, &ep, wire);
        let (id, ep) = pair.receiver.ur_out.table[&ALICE].clone();
        let wire = answer.to_peers.into_values().flatten();
        pair.receiver.process_inbound(id, &ep, wire);
        let theirs = datagram([100, 64, 0, 1], 12345, [100, 64, 0, 2], port);
        let theirs = etherparse::SlicedPacket::from_ip(theirs.as_ref()).unwrap();
        pair.receiver
            .flows
            .admits(ALICE, &theirs, pair.receiver.clock.now())
    };
    for interim in [
        receiver_map(NodePublicKey::random(), 1, None, None),
        receiver_map(pair.alice, 3, None, None),
    ] {
        pair.receiver.install(interim);
        pair.receiver
            .install(receiver_map(pair.alice, 1, None, None));
        assert!(!lease(&mut pair, 2022));
        assert!(lease(&mut pair, 2023));
    }
}

#[test]
fn an_evicted_request_cannot_authorize_a_reply() {
    let mut pair = Pair::new();
    let mut map = sender_map(pair.bob, true, None, None);
    map.filter = Arc::new(ts_packetfilter::DropAllFilter);
    pair.sender.install(map);

    let request = |port| datagram([100, 64, 0, 1], port, [100, 64, 0, 2], 2022);
    let reply = |port| datagram([100, 64, 0, 2], 2022, [100, 64, 0, 1], port);

    // Hold the handshake response and fill Alice's 32-packet queue using
    // one packet per batch, as the SDK does. Only the first request is lost.
    let hello = pair.send(vec![request(12345)]);
    let answer = pair.answer(hello);
    for _ in 0..32 {
        pair.sender.process_outbound(vec![request(12346)]);
    }
    let data = pair.finish(answer);
    assert_eq!(
        pair.receive(data).to_local[&5.into()],
        vec![request(12346); 32]
    );

    // Bob knows both ports. One request was encrypted, the other never was.
    let sent = pair
        .receiver
        .process_outbound(vec![reply(12345), reply(12346)]);
    let (id, ep) = pair.sender.ur_out.table[&BOB].clone();
    let result = pair
        .sender
        .process_inbound(id, &ep, sent.to_peers.into_values().flatten());
    let ports: Vec<_> = result.to_local[&5.into()]
        .iter()
        .map(|p| u16::from_be_bytes([p[22], p[23]]))
        .collect();
    assert_eq!(ports, [12346]);
}

#[test]
fn a_waiting_request_grants_only_once_encrypted() {
    for withdrawn in [false, true] {
        let mut pair = Pair::new();
        let hello = pair.send(vec![packet(1, 2022)]);
        assert!(!holds_lease_at(&pair, pair.sender.clock.now()));
        if withdrawn {
            // Policy discards the waiting request. Restoring the route cannot
            // bring it back.
            pair.sender.install(sender_map(pair.bob, false, None, None));
            pair.sender.install(sender_map(pair.bob, true, None, None));
        }
        let response = pair.answer(hello);
        pair.finish(response);
        assert_eq!(holds_lease_at(&pair, pair.sender.clock.now()), !withdrawn);
    }
}

#[test]
fn a_reset_ends_its_lease_while_still_waiting() {
    let segment = |from, source, to, destination, reset: bool| {
        let builder =
            etherparse::PacketBuilder::ipv4(from, to, 64).tcp(source, destination, 0, 1024);
        let builder = if reset { builder.rst() } else { builder.syn() };
        let mut bytes = Vec::new();
        builder.write(&mut bytes, b"").unwrap();
        PacketMut::from(bytes)
    };
    let (alice, bob) = ([100, 64, 0, 1], [100, 64, 0, 2]);
    let answer = segment(bob, 22, alice, 4000, true);
    let answer = etherparse::SlicedPacket::from_ip(answer.as_ref()).unwrap();

    // A lease held while no session can carry the reset.
    let mut pair = Pair::new();
    let now = pair.sender.clock.now();
    pair.sender
        .flows
        .sealed(BOB, segment(alice, 4000, bob, 22, false).as_ref(), now);
    assert!(pair.sender.flows.admits(BOB, &answer, now));

    // Only the handshake leaves.
    pair.send(vec![segment(alice, 4000, bob, 22, true)]);
    assert!(!pair.sender.flows.admits(BOB, &answer, now));
}

/// Alice's datagrams are already in flight when Bob queues the reverse
/// request on his unconfirmed session. Confirm with the first datagram or
/// with the empty confirmation immediately preceding it in the same batch.
fn confirm_with_queued_request(pair: &mut Pair, keep_empty: bool) -> InboundResult {
    let mut wire = pair.open(vec![packet(1, 2022); 2]);
    assert_eq!(wire.len(), 3);
    if !keep_empty {
        assert_eq!(wire.remove(0).len(), 32);
    }
    let queued = datagram([100, 64, 0, 2], 2022, [100, 64, 0, 1], 12345);
    pair.receiver.process_outbound(vec![queued]);
    let incoming = packet(1, 2022);
    let parsed = etherparse::SlicedPacket::from_ip(incoming.as_ref()).unwrap();
    assert!(
        !pair
            .receiver
            .flows
            .admits(ALICE, &parsed, pair.receiver.clock.now())
    );
    pair.receive(wire)
}

#[test]
fn a_confirming_datagram_cannot_authorize_its_own_batch() {
    for keep_empty in [false, true] {
        let mut pair = Pair::new();
        let mut map = receiver_map(pair.alice, 1, None, None);
        map.filter = Arc::new(ts_packetfilter::DropAllFilter);
        pair.receiver.install(map);

        let first = confirm_with_queued_request(&mut pair, keep_empty);
        assert!(
            first.to_local.is_empty(),
            "in-flight datagram was delivered"
        );

        // Bob did send his request. A later reply now gets through.
        let (id, ep) = pair.sender.ur_out.table[&BOB].clone();
        let sent = pair
            .sender
            .process_inbound(id, &ep, first.to_peers.into_values().flatten());
        assert_eq!(
            sent.to_local[&5.into()],
            [datagram([100, 64, 0, 2], 2022, [100, 64, 0, 1], 12345)]
        );
        let later = pair.send(vec![packet(1, 2022)]);
        assert_eq!(pair.receive(later).to_local[&5.into()], [packet(1, 2022)]);
    }
}

#[test]
fn policy_admission_marks_the_port_before_publishing_the_queue() {
    let mut pair = Pair::new();
    let first = confirm_with_queued_request(&mut pair, false);
    assert_eq!(first.to_local[&5.into()], vec![packet(1, 2022); 2]);
    assert!(!first.to_peers.is_empty());
    // Policy admitted Alice to port 2022. Releasing Bob's datagram from
    // that port must not let Alice keep sending after policy is withdrawn.
    let mut map = receiver_map(pair.alice, 1, None, None);
    map.filter = Arc::new(ts_packetfilter::DropAllFilter);
    pair.receiver.install(map);
    let later = pair.send(vec![packet(1, 2022)]);
    assert!(pair.receive(later).to_local.is_empty());
}

#[test]
fn a_jailed_peer_can_reply_but_cannot_use_a_matching_rule() {
    for relay in [false, true] {
        let mut pair = Pair::new();
        if relay {
            pair.relay();
        }
        let mut map = NetworkMap::new([host(1)], 5.into(), None, Arc::new(Service));
        map.add_peer_with_access(BOB, pair.bob, None, [host(2)], PeerAccess::RepliesOnly);
        pair.sender.install(map);
        let request = pair.open(vec![packet(1, 2022)]);
        assert!(!pair.receive(request).to_local.is_empty());

        let back = |port| datagram([100, 64, 0, 2], 2022, [100, 64, 0, 1], port);
        let sent = pair
            .receiver
            .process_outbound(vec![back(2022), back(12345)]);
        let wire = sent.to_peers.into_values().flatten();
        let (id, ep) = pair.sender.ur_out.table[&BOB].clone();
        let got = pair.sender.process_inbound(id, &ep, wire);
        assert_eq!(got.to_local[&5.into()], [back(12345)]);
    }
}

#[test]
fn blocking_a_peer_retires_its_lease_and_disables_sends() {
    let mut pair = Pair::new();
    let request = pair.open(vec![packet(1, 2022)]);
    assert!(!pair.receive(request).to_local.is_empty());
    assert!(holds_lease_at(&pair, pair.sender.clock.now()));

    let mut blocked = NetworkMap::new([host(1)], 5.into(), None, Arc::new(Service));
    blocked.add_peer_with_access(BOB, pair.bob, None, [host(2)], PeerAccess::Blocked);
    pair.sender.install(blocked);
    assert!(
        pair.sender
            .process_outbound(vec![packet(1, 2022)])
            .to_peers
            .is_empty()
    );
    pair.sender.install(sender_map(pair.bob, true, None, None));
    assert!(!holds_lease_at(&pair, pair.sender.clock.now()));
}
