#![doc = include_str!("../README.md")]

extern crate ts_disco_protocol as disco;

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

use ts_packet::PacketMut;
use ts_packetfilter::{FilterExt, IpProto};
use ts_time::{Handle, Scheduler, TimeRange};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_tunnel::{Endpoint, NodeKeyPair, Source};

#[cfg(feature = "async_tokio")]
pub mod async_tokio;
mod flows;
#[cfg(feature = "async_tokio")]
mod generation;
mod network_map;
pub mod overlay_router;
mod packet_ident;
mod permit;
mod reply;
#[cfg(test)]
mod tests;
pub mod underlay_router;

pub use network_map::NetworkMap;
pub use packet_ident::{PacketIdent, PacketType};
pub use permit::PeerAccess;

/// Duration without traffic after which to remove a peer from the active map.
const PEER_EXPIRATION: Duration = Duration::from_secs(45);

/// A data plane subsystem that can be the subject of timer events.
pub enum Subsystem {
    /// The wireguard component.
    Wireguard,

    /// Peer activity garbage collection.
    PeerGc,
}

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    wireguard: Endpoint,
    map: NetworkMap,
    // A batch holds this allocation alive until the last authority check.
    // Reusing a peer number or restoring a route cannot recreate it.
    #[cfg(feature = "async_tokio")]
    outbound_generation: generation::Generation,
    clock: network_map::Clock,
    expiries: BTreeSet<(u64, PeerId)>,
    flows: flows::Flows,

    /// Outbound underlay router.
    pub ur_out: underlay_router::outbound::Router,

    /// Per-peer timestamps of last outgoing data packets.
    ///
    /// Used to determine whether we should be running path discovery for this peer.
    pub active_peers: HashMap<PeerId, Instant>,

    /// Events queued for future processing.
    pub events: Scheduler<Subsystem>,

    /// Next event for the wireguard subsystem.
    pub wg_next: Option<Handle<Subsystem>>,

    /// Next event for the peer gc subsystem.
    pub peer_gc_next: Option<Handle<Subsystem>>,
}

impl DataPlane {
    /// Creates a new data plane for a wireguard node key.
    pub fn new(my_key: NodeKeyPair) -> Self {
        DataPlane {
            wireguard: Endpoint::new(my_key),
            #[cfg(feature = "async_tokio")]
            outbound_generation: Default::default(),
            map: NetworkMap::new([], 0.into(), None, Arc::new(ts_packetfilter::DropAllFilter)),
            clock: network_map::Clock::new(),
            expiries: Default::default(),
            flows: Default::default(),
            ur_out: Default::default(),
            events: Default::default(),
            active_peers: Default::default(),
            wg_next: None,
            peer_gc_next: None,
        }
    }

    /// Remove padding from `packets`.
    ///
    /// Packets which do not superficially match the structure of an IPv4 or IPv6 packet are
    /// removed from `packets`.
    fn unpad_packets(packets: &mut Vec<PacketMut>) {
        packets.retain_mut(|packet| {
            if let Some(sz) = packet.get_ip_len() {
                packet.resize(sz);
                true
            } else {
                false
            }
        });
    }

    /// Processes packets originating from the local device.
    #[tracing::instrument(skip_all, fields(n_packets = packets.len()))]
    pub fn process_outbound(&mut self, packets: Vec<PacketMut>) -> OutboundResult {
        let overlay_router::outbound::Result {
            to_wireguard,
            loopback,
        } = self
            .map
            .routes
            .route(packets.into_iter().filter(|pkt| self.map.owns_source(pkt)));

        let tick = self.clock.now();
        self.expire(tick);
        let now = Instant::now();

        let to_wireguard = to_wireguard
            .into_iter()
            .filter_map(|(id, packets)| {
                let tunnel = ts_tunnel::PeerId(id.0);
                self.wireguard.peer_key(tunnel)?;
                for packet in &packets {
                    self.flows.submitted(id, packet.as_ref());
                }
                self.active_peers.insert(id, now);
                Some((tunnel, packets))
            })
            .collect::<Vec<_>>();

        // A lease begins only here, or when a waiting packet is released.
        let ts_tunnel::SendResult {
            to_peers: encrypted,
        } = self
            .wireguard
            .send_with(Instant::now(), to_wireguard, |id, packet| {
                self.flows.sealed(PeerId(id.0), packet.as_ref(), tick)
            });

        let to_peers = self
            .ur_out
            .route(encrypted.into_iter().map(|(k, v)| (PeerId(k.0), v)));

        self.ensure_events(now);

        OutboundResult { to_peers, loopback }
    }

    /// Processes one batch from a single underlay transport and sender.
    ///
    /// Keep the arrival path even when the preferred route to a peer has changed.
    /// WireGuard cookie replies must return to the sender of the triggering packet.
    pub fn process_inbound(
        &mut self,
        transport: UnderlayTransportId,
        sender: &DynEndpoint,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        let (wireguard, disco, stun) = packets.into_iter().fold(
            (vec![], vec![], vec![]),
            |(mut wg, mut disco, mut stun), pkt| {
                let ident = PacketIdent::identify(pkt.as_ref());

                match ident.ty {
                    PacketType::Disco => {
                        disco.push(pkt);
                    }
                    PacketType::StunBinding => {
                        stun.push(pkt);
                    }
                    PacketType::Wireguard | PacketType::Unknown => wg.push(pkt),
                }

                (wg, disco, stun)
            },
        );

        // A direct datagram has a source address and port. A relay supplies the
        // originating node key instead. An unknown transport cannot identify a
        // WireGuard source, but its STUN and disco packets still go to their handlers.
        let source = sender
            .as_udp()
            .map(Source::Udp)
            .or_else(|| sender.as_derp().map(Source::Derp));
        let (to_local, to_peers, to_source) = match source {
            Some(source) if !wireguard.is_empty() => {
                let tick = self.clock.now();
                self.expire(tick);
                reply::receive_batch(
                    &mut self.flows,
                    || {
                        // Keep only the parsed flow and header of each released request.
                        let mut seals = Vec::new();
                        let received = self.wireguard.recv_with_policy(
                            Instant::now(),
                            source,
                            wireguard,
                            |id, pkt| self.map.release(PeerId(id.0), pkt, self.clock.now()),
                            |id, pkt| seals.extend(flows::sending(PeerId(id.0), pkt.as_ref())),
                        );
                        (received, seals)
                    },
                    |flows, received| {
                        let local =
                            Self::admit_inbound(&self.map, &self.clock, flows, received.to_local);
                        (local, received.to_peers, received.to_source)
                    },
                    |flows, seals| {
                        for (flow, header) in seals {
                            flows.record_seal(flow, header, tick);
                        }
                    },
                )
            }
            _ => Default::default(),
        };

        let now = Instant::now();

        let to_peers = to_peers
            .into_iter()
            .map(|(k, v)| (ts_transport::PeerId(k.0), v))
            .inspect(|(id, _)| {
                self.active_peers.insert(*id, now);
            });

        let to_peers = self
            .ur_out
            .route_replies(transport, sender, to_peers, to_source);

        self.ensure_events(now);

        InboundResult {
            to_local,
            to_peers,
            disco,
            stun,
        }
    }

    /// Check and route the entire batch against the leases it arrived with.
    fn admit_inbound(
        map: &NetworkMap,
        clock: &network_map::Clock,
        flows: &mut flows::Flows,
        to_local: HashMap<ts_tunnel::PeerId, Vec<PacketMut>>,
    ) -> overlay_router::inbound::Result {
        let to_local = to_local
            .into_iter()
            .filter_map(
                |(peer_id, mut packets)| -> Option<(ts_tunnel::PeerId, Vec<PacketMut>)> {
                    Self::unpad_packets(&mut packets);
                    if packets.is_empty() {
                        None
                    } else {
                        Some((peer_id, packets))
                    }
                },
            )
            .map(|(peer_id, mut packets)| {
                let _span = tracing::trace_span!(
                    "src_filter_inbound",
                    peer_id = ?peer_id,
                    n_packet = packets.len(),
                )
                .entered();

                packets.retain(|packet| {
                    let Some(src) = packet.get_src_addr() else {
                        tracing::trace!("does not look like ip packet");
                        return false;
                    };
                    let verdict = map.permits(PeerId(peer_id.0), src, clock.now());
                    tracing::trace!(?src, verdict);
                    verdict
                });

                (PeerId(peer_id.0), packets)
            })
            .map(|(peer, mut v)| {
                let _span =
                    tracing::trace_span!("packet_filter_inbound", n_packet = v.len()).entered();

                v.retain(|pkt| {
                    let Ok(pkt) = etherparse::SlicedPacket::from_ip(pkt.as_ref()) else {
                        tracing::trace!("does not look like ip packet");
                        return false;
                    };
                    let reply = flows.admits(peer, &pkt, clock.now());

                    // The stack can reassemble a different transport packet
                    // after this check. Until reassembly is authenticated and
                    // precedes policy, reject fragments at the IP boundary.
                    let (proto, src, dst) = match pkt.net {
                        Some(etherparse::NetSlice::Ipv4(ip)) if !ip.is_payload_fragmented() => (
                            IpProto::new(ip.payload().ip_number.0 as _),
                            ip.header().source_addr().into(),
                            ip.header().destination_addr().into(),
                        ),
                        Some(etherparse::NetSlice::Ipv6(ip)) => {
                            // Reject the header itself, even behind other
                            // extensions or with an apparently zero offset.
                            if ip.extensions().clone().into_iter().any(|ext| {
                                matches!(ext, etherparse::Ipv6ExtensionSlice::Fragment(_))
                            }) {
                                return false;
                            }
                            (
                                IpProto::new(ip.payload().ip_number.0 as _),
                                ip.header().source_addr().into(),
                                ip.header().destination_addr().into(),
                            )
                        }
                        _ => return false,
                    };

                    // Zero is a matchable port. Never use it to represent
                    // a missing port on a protocol that requires one.
                    let dst_port = match (proto, pkt.transport) {
                        (IpProto::UDP, Some(etherparse::TransportSlice::Udp(udp))) => {
                            udp.destination_port()
                        }
                        (IpProto::TCP, Some(etherparse::TransportSlice::Tcp(tcp))) => {
                            tcp.destination_port()
                        }
                        (IpProto::TCP | IpProto::UDP, _) => return false,
                        _ => 0,
                    };

                    let info = ts_packetfilter::PacketInfo {
                        ip_proto: proto,
                        port: dst_port,
                        src,
                        dst,
                    };

                    // TODO(npry): wire in nodecaps
                    let caps = [];
                    let verdict = map.admits(peer, reply, || map.filter.can_access(&info, caps));
                    if verdict && !reply && info.ip_proto == IpProto::UDP {
                        flows.serves(peer, info.port);
                    }

                    tracing::trace!(?info, ?caps, reply, verdict);

                    verdict
                });

                v
            });

        // Routing consumes the lazy iterator, including the record of UDP
        // service ports reached through policy, before we publish any leases.
        map.local.route(to_local.flatten())
    }

    /// Return the next time at which [`DataPlane::process_events`] must be called.
    ///
    /// [`DataPlane::process_outbound`], [`DataPlane::process_inbound`] and
    /// [`DataPlane::process_events`] may all update the next event time. Callers should prefer
    /// calling `next_event` as needed to get a correct result, rather than store the returned
    /// value.
    pub fn next_event(&self) -> Option<Instant> {
        self.events
            .next_dispatch()
            .into_iter()
            .chain(self.next_expiry())
            .min()
    }

    /// Process all queued events that are due for processing.
    ///
    /// Must be called at least as often as dictated by [`DataPlane::next_event`] for the
    /// data plane to function correctly. It is harmless to call it more frequently.
    pub fn process_events(&mut self) -> underlay_router::outbound::Result {
        self.expire(self.clock.now());
        let mut to_peers = HashMap::new();
        let now = Instant::now();
        let mut should_gc = false;

        for event in self.events.dispatch(now) {
            match event {
                Subsystem::Wireguard => {
                    let res = self.wireguard.dispatch_events(now);
                    to_peers.extend(
                        res.to_peers
                            .into_iter()
                            .map(|(id, pkts)| (ts_transport::PeerId(id.0), pkts))
                            .inspect(|(id, _)| {
                                self.active_peers.insert(*id, now);
                            }),
                    );
                }
                Subsystem::PeerGc => should_gc = true,
            }
        }

        if should_gc {
            let _span =
                tracing::trace_span!("peer gc", n_active_peers_pre = self.active_peers.len())
                    .entered();

            self.active_peers.retain(|id, &mut last_traffic| {
                let elapsed = now - last_traffic;
                let keep = elapsed < PEER_EXPIRATION;

                if !keep {
                    tracing::trace!(peer_id = %id, ?elapsed, "peer expired");
                }

                keep
            });

            tracing::trace!(n_active_peers_post = self.active_peers.len());

            // remove so ensure_peer_gc sees there's no pending event and reschedules it
            self.peer_gc_next = None;
        }

        let to_peers = self.ur_out.route(to_peers);
        self.ensure_events(now);

        to_peers
    }

    fn ensure_events(&mut self, now: Instant) {
        self.ensure_wg();
        self.ensure_peer_gc(now);
    }

    fn ensure_wg(&mut self) {
        self.wg_next = self
            .wireguard
            .next_event()
            .map(|tr| self.events.add(tr, Subsystem::Wireguard));
    }

    fn ensure_peer_gc(&mut self, now: Instant) {
        if self.active_peers.is_empty() {
            self.peer_gc_next = None;
        } else if self.peer_gc_next.is_none() {
            self.peer_gc_next = Some(self.events.add(
                TimeRange::new_around(now + Duration::from_secs(10), Duration::from_millis(2500)),
                Subsystem::PeerGc,
            ));
        }
    }
}

/// The result of processing outbound packets.
pub struct OutboundResult {
    /// Packets to be sent into underlay transports for transmission.
    pub to_peers: underlay_router::outbound::Result,

    /// Packets to be looped back and delivered to overlay transports.
    pub loopback: overlay_router::inbound::Result,
}

/// The result of processing inbound packets.
pub struct InboundResult {
    /// Decrypted packets to be delivered to overlay transports.
    pub to_local: overlay_router::inbound::Result,
    /// Encrypted packets to be sent to wireguard peers by the underlay.
    pub to_peers: underlay_router::outbound::Result,

    /// Encrypted disco packets to be handled externally.
    pub disco: Vec<PacketMut>,

    /// STUN packets to be handled externally.
    pub stun: Vec<PacketMut>,
}
