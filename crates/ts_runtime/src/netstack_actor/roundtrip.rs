//! Exercise the overlay device from UDP sockets to both in-memory tunnels.

use super::device;
use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use ts_dataplane::{NetworkMap, async_tokio::DataPlane};
use ts_keys::NodeState;
use ts_transport::{DynEndpoint, PeerId};

struct Service;

impl ts_packetfilter::Filter for Service {
    fn match_for(
        &self,
        info: &ts_packetfilter::PacketInfo,
        _: ts_packetfilter::filter::CapIter,
    ) -> Option<&str> {
        (info.port == 2022).then_some("service")
    }
}

#[tokio::test]
async fn udp_over_paired_wireguard_devices() {
    tokio::time::timeout(Duration::from_secs(20), async {
        // Give each stack one address and one route to its counterpart.
        // These sockets live inside smoltcp. No host sockets are opened.
        let a = NodeState::generate().node_keys;
        let b = NodeState::generate().node_keys;
        let mut sockets = vec![];
        let mut links = vec![];
        for (i, local, other) in [(1, a.clone(), b.public), (2, b.clone(), a.public)] {
            let (dp, _disco, _stun, _active) = DataPlane::new(local);
            let (overlay, tx, rx) = dp.new_overlay_transport().await;
            let (underlay, down, up) = dp.new_underlay_transport().await;
            let address = SocketAddr::from(([100, 64, 0, i], 2022));
            let endpoint = DynEndpoint::udp(SocketAddr::from(([192, 0, 2, i], 41641)));
            let other_addr = DynEndpoint::udp(SocketAddr::from(([192, 0, 2, 3 - i], 41641)));
            let mut map = NetworkMap::new([address.ip().into()], overlay, None, Arc::new(Service));
            map.add_peer(
                PeerId(1),
                other,
                None,
                [format!("100.64.0.{}/32", 3 - i).parse().unwrap()],
            );
            dp.update(|core| {
                core.install(map);
                core.ur_out.table.insert(PeerId(1), (underlay, other_addr));
            })
            .await;

            // Drive the production device with the same Tokio runner as the
            // SDK. The test runtime owns these tasks until the test ends.
            let dev = device::OverlayDevice::new(
                overlay,
                1280,
                tx,
                Arc::new(Mutex::new(rx)).lock_owned().await,
            );
            let stack = netstack::Netstack::new(dev, Default::default());
            let channel = stack.command_channel();
            stack.spawn_tokio();
            tokio::spawn(async move {
                dp.run().await;
            });
            channel.set_ips([address.ip()]).await.unwrap();
            sockets.push((address, channel.udp_bind(address).await.unwrap()));
            links.push((underlay, endpoint, up, down));
        }

        // Cross the two underlays in memory. Each receiver observes the
        // opposite endpoint as the sender of the WireGuard datagram.
        let (i1, ep1, up1, mut down1) = links.pop().unwrap();
        let (i2, ep2, up2, mut down2) = links.pop().unwrap();
        tokio::spawn(async move {
            while let Some((_, pkts)) = down1.recv().await {
                up2.send((i2, ep1.clone(), pkts)).unwrap();
            }
        });
        tokio::spawn(async move {
            while let Some((_, pkts)) = down2.recv().await {
                up1.send((i1, ep2.clone(), pkts)).unwrap();
            }
        });

        // Alternate directions and check each sender and sequence number.
        // Wait for each receive before sending the next datagram so a
        // stalled queue cannot be mistaken for a successful transfer.
        let mut bytes = [0; 64];
        for n in 0u32..512 {
            let (src, sender) = &sockets[n as usize % 2];
            let (dst, receiver) = &sockets[1 - n as usize % 2];
            sender.send_to(*dst, &n.to_be_bytes()).await.unwrap();
            assert_eq!(receiver.recv_from(&mut bytes).await.unwrap(), (*src, 4));
            assert_eq!(&bytes[..4], &n.to_be_bytes());
        }
    })
    .await
    .unwrap();
}
