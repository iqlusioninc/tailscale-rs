use ts_bart::Table;
use ts_packetfilter::{Filter, PacketInfo, filter::CapIter};
use ts_tunnel::PeerConfig;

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
    let mut bytes = Vec::new();
    etherparse::PacketBuilder::ipv4([100, 64, 0, source], [100, 64, 0, 2], 64)
        .udp(12345, port)
        .write(&mut bytes, b"shellguard")
        .unwrap();
    bytes.into()
}

#[test]
fn direct_and_relay_ingress_enforce_both_filters() {
    let alice = NodeKeyPair::random();
    let bob = NodeKeyPair::random();
    for (source, destination) in [
        (
            DynEndpoint::udp("192.0.2.1:41641".parse().unwrap()),
            DynEndpoint::udp("192.0.2.2:41641".parse().unwrap()),
        ),
        (
            DynEndpoint::derp(alice.public),
            DynEndpoint::derp(bob.public),
        ),
    ] {
        let mut sender = DataPlane::new(alice.clone());
        let mut receiver = DataPlane::new(bob.clone());
        sender
            .wireguard
            .upsert_peer(PeerConfig::new(ts_tunnel::PeerId(2), bob.public, [0; 32]));
        receiver.wireguard.upsert_peer(PeerConfig::new(
            ts_tunnel::PeerId(1),
            alice.public,
            [0; 32],
        ));

        // Each end chooses its own transport ID for this path.
        let to_bob = (3.into(), destination);
        let to_alice = (4.into(), source);
        sender.ur_out.table.insert(PeerId(2), to_bob.clone());
        receiver.ur_out.table.insert(PeerId(1), to_alice.clone());

        let mut routes = Table::default();
        routes.insert(
            "100.64.0.2/32".parse().unwrap(),
            overlay_router::outbound::RouteAction::Wireguard(PeerId(2)),
        );
        sender.or_out.swap(routes);
        let mut routes = Table::default();
        routes.insert(
            "100.64.0.2/32".parse().unwrap(),
            overlay_router::inbound::RouteAction::ToOverlay(5.into()),
        );
        receiver.or_in.swap(routes);

        // Alice owns only the first address. Even that address may send only
        // to the service port. Test both checks using authenticated packets.
        let mut owners = Table::default();
        owners.insert("100.64.0.1/32".parse().unwrap(), PeerId(1));
        owners.insert("100.64.0.3/32".parse().unwrap(), PeerId(3));
        receiver.src_filter_in = Arc::new(owners);
        receiver.packet_filter = Arc::new(Service);

        let permitted = packet(1, 2022);
        let mut initiation =
            sender.process_outbound(vec![permitted.clone(), packet(1, 2023), packet(3, 2022)]);
        assert!(sender.next_event().is_some());
        let hello = initiation.to_peers.remove(&to_bob).unwrap();

        // The same initiation must still be fresh after the unsupported path
        // discarded it. STUN traffic in that batch has a separate handler.
        let mut stun = PacketMut::new(20);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        let unknown = receiver.process_inbound(
            to_alice.0,
            &Unknown.into(),
            [hello[0].clone(), stun.clone()],
        );
        assert!(unknown.to_peers.is_empty());
        assert!(unknown.to_local.is_empty());
        assert_eq!(unknown.stun, [stun]);

        let mut response = receiver.process_inbound(to_alice.0, &to_alice.1, hello);
        assert!(response.to_local.is_empty());
        let mut encrypted = sender.process_inbound(
            to_bob.0,
            &to_bob.1,
            response.to_peers.remove(&to_alice).unwrap(),
        );
        let packets = encrypted.to_peers.remove(&to_bob).unwrap();
        assert!(packets.len() >= 3);
        let result = receiver.process_inbound(to_alice.0, &to_alice.1, packets);
        assert_eq!(
            result.to_local,
            HashMap::from([(5.into(), vec![permitted])])
        );
    }
}
