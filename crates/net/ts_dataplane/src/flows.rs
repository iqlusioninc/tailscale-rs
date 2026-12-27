//! Reply leases for the flows this node opens.
//!
//! The packet filter states which packets a peer may send unprompted. A reply
//! is addressed to an ephemeral port which no rule names, so it is admitted by
//! the request it answers, on a lease which [`reply`] grants. The caller has
//! already checked that the peer owns the source address.
//!
//! Each protocol has its own bounded table, which drops the flow this node has
//! least recently encrypted a packet for. Traffic from a peer does not reorder
//! them.

use std::{collections::HashMap, net::IpAddr, num::NonZeroUsize};

use etherparse::{Icmpv4Type, Icmpv6Type, NetSlice, SlicedPacket, TransportSlice};
use lru::LruCache;
use ts_transport::PeerId;

use crate::reply::{self, Header, Lease, Protocol, Served};

type Flow = reply::Flow<PeerId, IpAddr>;
type Table = LruCache<Flow, Lease>;

/// The flow header of a packet and its source and destination addresses.
fn parse(packet: &SlicedPacket<'_>) -> Option<(Header, IpAddr, IpAddr)> {
    let (v6, src, dst): (bool, IpAddr, IpAddr) = match packet.net.as_ref()? {
        NetSlice::Ipv4(ip) => (
            false,
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        NetSlice::Ipv6(ip) => (
            true,
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        _ => return None,
    };
    let header = match packet.transport.as_ref()? {
        TransportSlice::Udp(udp) => Header::Udp {
            source: udp.source_port(),
            destination: udp.destination_port(),
        },
        TransportSlice::Tcp(tcp) => Header::Tcp {
            source: tcp.source_port(),
            destination: tcp.destination_port(),
            syn: tcp.syn(),
            ack: tcp.ack(),
            rst: tcp.rst(),
        },
        // Each ICMP belongs to one IP version.
        TransportSlice::Icmpv4(icmp) if !v6 => match icmp.icmp_type() {
            Icmpv4Type::EchoRequest(echo) => Header::EchoRequest { id: echo.id },
            Icmpv4Type::EchoReply(echo) => Header::EchoReply { id: echo.id },
            _ => return None,
        },
        TransportSlice::Icmpv6(icmp) if v6 => match icmp.icmp_type() {
            Icmpv6Type::EchoRequest(echo) => Header::EchoRequest { id: echo.id },
            Icmpv6Type::EchoReply(echo) => Header::EchoReply { id: echo.id },
            _ => return None,
        },
        _ => return None,
    };
    Some((header, src, dst))
}

/// The flow and header of a packet which this node sends to `peer`.
pub(super) fn sending(peer: PeerId, packet: &[u8]) -> Option<(Flow, Header)> {
    let (header, src, dst) = parse(&SlicedPacket::from_ip(packet).ok()?)?;
    Some((reply::outbound(peer, header, src, dst), header))
}

pub(crate) struct Flows {
    tcp: Table,
    udp: Table,
    echo: Table,
    /// Never evicted: forgetting one of these would let an answer pass for a
    /// request. An entry lasts as long as its peer is installed.
    served: HashMap<PeerId, Served>,
}

impl Default for Flows {
    fn default() -> Self {
        Self::with_capacity(4096, 4096, 256)
    }
}

impl Flows {
    pub(crate) fn with_capacity(tcp: usize, udp: usize, echo: usize) -> Self {
        let table = |n| LruCache::new(NonZeroUsize::new(n).expect("capacity is not zero"));
        Self {
            tcp: table(tcp),
            udp: table(udp),
            echo: table(echo),
            served: HashMap::new(),
        }
    }

    fn table(&mut self, protocol: Protocol) -> &mut Table {
        match protocol {
            Protocol::Tcp => &mut self.tcp,
            Protocol::Udp => &mut self.udp,
            Protocol::Echo => &mut self.echo,
        }
    }

    /// Note that this node has asked to send `packet` to `peer`.
    pub(crate) fn submitted(&mut self, peer: PeerId, packet: &[u8]) {
        let Some((flow, header)) = sending(peer, packet) else {
            return;
        };
        let table = self.table(flow.protocol);
        if reply::submitted(table.peek(&flow).copied(), header).is_none() {
            table.pop(&flow);
        }
    }

    /// Note that `packet` has been encrypted for `peer`.
    pub(crate) fn sealed(&mut self, peer: PeerId, packet: &[u8], now: u64) {
        let Some((flow, header)) = sending(peer, packet) else {
            return;
        };
        self.record_seal(flow, header, now);
    }

    /// Apply a successful encryption after any packets which caused it
    /// have passed through admission.
    pub(super) fn record_seal(&mut self, flow: Flow, header: Header, now: u64) {
        let served = flow.protocol == Protocol::Udp
            && self
                .served
                .get(&flow.peer)
                .is_some_and(|ports| ports.contains(flow.local.1));
        let table = self.table(flow.protocol);
        match reply::sealed(table.peek(&flow).copied(), header, served, now) {
            Some(lease) => table.put(flow, lease),
            None => table.pop(&flow),
        };
    }

    /// Whether a packet from `peer` answers a flow this node holds a lease on.
    pub(crate) fn admits(&self, peer: PeerId, packet: &SlicedPacket<'_>, now: u64) -> bool {
        parse(packet).is_some_and(|(header, src, dst)| {
            let flow = reply::inbound(peer, header, src, dst);
            let table = match flow.protocol {
                Protocol::Tcp => &self.tcp,
                Protocol::Udp => &self.udp,
                Protocol::Echo => &self.echo,
            };
            reply::admits(table.peek(&flow).copied(), header, now)
        })
    }

    /// Note a datagram to local `port` which policy, not a lease, admitted.
    pub(crate) fn serves(&mut self, peer: PeerId, port: u16) {
        self.served.entry(peer).or_default().insert(port);
    }

    /// Retire each lease for which `keep`, given its peer and its local and
    /// remote addresses, is false.
    pub(crate) fn retain(&mut self, keep: impl Fn(PeerId, IpAddr, IpAddr) -> bool) {
        for table in [&mut self.tcp, &mut self.udp, &mut self.echo] {
            let retired: Vec<Flow> = table
                .iter()
                .map(|(flow, _)| *flow)
                .filter(|flow| !keep(flow.peer, flow.local.0, flow.remote.0))
                .collect();
            for flow in retired {
                table.pop(&flow);
            }
        }
    }

    /// Drop what was learned about peers which are no longer installed.
    pub(crate) fn retain_peers(&mut self, present: impl Fn(PeerId) -> bool) {
        self.served.retain(|peer, _| present(*peer));
    }
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    const PEER: PeerId = PeerId(1);
    const US: [u8; 4] = [100, 64, 0, 1];
    const THEM: [u8; 4] = [100, 64, 0, 2];

    fn udp(src: [u8; 4], from: u16, dst: [u8; 4], to: u16) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(src, dst, 64)
            .udp(from, to)
            .write(&mut out, b"")
            .unwrap();
        out
    }

    fn tcp(src: [u8; 4], from: u16, dst: [u8; 4], to: u16, flags: &str) -> Vec<u8> {
        let mut builder = PacketBuilder::ipv4(src, dst, 64).tcp(from, to, 0, 1024);
        for flag in flags.chars() {
            builder = match flag {
                'S' => builder.syn(),
                'A' => builder.ack(1),
                'R' => builder.rst(),
                _ => panic!("unknown flag"),
            };
        }
        let mut out = Vec::new();
        builder.write(&mut out, b"").unwrap();
        out
    }

    fn admits(flows: &Flows, peer: PeerId, packet: &[u8], now: u64) -> bool {
        flows.admits(peer, &SlicedPacket::from_ip(packet).unwrap(), now)
    }

    #[test]
    fn a_reply_must_match_the_request() {
        let mut flows = Flows::default();
        let reply = udp(THEM, 53, US, 4000);
        assert!(!admits(&flows, PEER, &reply, 0));
        flows.sealed(PEER, &udp(US, 4000, THEM, 53), 0);
        assert!(admits(&flows, PEER, &reply, 0));
        assert!(!admits(&flows, PeerId(2), &reply, 0));
        assert!(!admits(&flows, PEER, &udp(THEM, 54, US, 4000), 0));
        assert!(!admits(&flows, PEER, &udp(THEM, 53, US, 4001), 0));
        assert!(!admits(&flows, PEER, &tcp(THEM, 53, US, 4000, "A"), 0));
        // The deadline is exclusive, and only sending renews it.
        assert!(admits(&flows, PEER, &reply, reply::UDP_IDLE - 1));
        assert!(!admits(&flows, PEER, &reply, reply::UDP_IDLE));
    }

    #[test]
    fn tcp_follows_the_connection_this_node_opens() {
        let mut flows = Flows::default();
        let from_them = |flags| tcp(THEM, 80, US, 4000, flags);
        let ours = |flags| tcp(US, 4000, THEM, 80, flags);

        // Serving a connection opens nothing: policy admitted it.
        flows.sealed(PEER, &ours("SA"), 0);
        flows.sealed(PEER, &ours("A"), 0);
        assert!(!admits(&flows, PEER, &from_them("A"), 0));

        flows.sealed(PEER, &ours("S"), 0);
        for (flags, admitted) in [("SA", true), ("A", true), ("RA", true), ("S", false)] {
            assert_eq!(
                admits(&flows, PEER, &from_them(flags), 0),
                admitted,
                "{flags}"
            );
        }
        // Unanswered, the attempt lapses. Once acknowledged, it lasts.
        assert!(!admits(&flows, PEER, &from_them("SA"), reply::TCP_OPENING));
        flows.sealed(PEER, &ours("A"), 1);
        assert!(admits(&flows, PEER, &from_them("A"), reply::TCP_IDLE));
        assert!(!admits(&flows, PEER, &from_them("A"), 1 + reply::TCP_IDLE));
        // Our reset ends it, and a later segment does not bring it back.
        flows.sealed(PEER, &ours("R"), 2);
        flows.sealed(PEER, &ours("A"), 3);
        assert!(!admits(&flows, PEER, &from_them("A"), 3));
    }

    #[test]
    fn an_echo_reply_must_carry_the_request_identifier() {
        let mut flows = Flows::default();
        let (mut request, mut reply, mut other) = (Vec::new(), Vec::new(), Vec::new());
        PacketBuilder::ipv4(US, THEM, 64)
            .icmpv4_echo_request(7, 1)
            .write(&mut request, b"")
            .unwrap();
        for (id, out) in [(7, &mut reply), (8, &mut other)] {
            PacketBuilder::ipv4(THEM, US, 64)
                .icmpv4_echo_reply(id, 1)
                .write(out, b"")
                .unwrap();
        }
        flows.sealed(PEER, &request, 0);
        assert!(admits(&flows, PEER, &reply, 0));
        assert!(!admits(&flows, PEER, &other, 0));
        assert!(!admits(&flows, PEER, &reply, reply::ECHO_WAIT));
    }

    #[test]
    fn a_full_table_forgets_only_its_own_protocol() {
        let mut flows = Flows::with_capacity(1, 1, 1);
        flows.sealed(PEER, &tcp(US, 4000, THEM, 80, "S"), 0);
        flows.sealed(PEER, &udp(US, 4000, THEM, 53), 0);
        flows.sealed(PEER, &udp(US, 4001, THEM, 53), 0);
        assert!(!admits(&flows, PEER, &udp(THEM, 53, US, 4000), 0));
        assert!(admits(&flows, PEER, &udp(THEM, 53, US, 4001), 0));
        assert!(admits(&flows, PEER, &tcp(THEM, 80, US, 4000, "SA"), 0));
    }

    #[test]
    fn a_served_port_opens_nothing_however_full_the_tables_are() {
        let mut flows = Flows::with_capacity(1, 1, 1);
        flows.serves(PEER, 53);
        for port in 0..200 {
            flows.serves(PeerId(2), port);
            flows.sealed(PEER, &udp(US, 10_000 + port, THEM, 9), 0);
        }
        flows.sealed(PEER, &udp(US, 53, THEM, 4000), 0);
        assert!(!admits(&flows, PEER, &udp(THEM, 4000, US, 53), 0));
        // More ports than the set holds: the peer gets no UDP replies at all.
        assert!(!flows.served[&PEER].contains(54));
        flows.sealed(PeerId(2), &udp(US, 60_000, THEM, 9), 0);
        assert!(!admits(&flows, PeerId(2), &udp(THEM, 9, US, 60_000), 0));
        // Only removing the peer from the map forgets it.
        flows.retain_peers(|peer| peer != PEER);
        flows.sealed(PEER, &udp(US, 53, THEM, 4000), 0);
        assert!(admits(&flows, PEER, &udp(THEM, 4000, US, 53), 0));
    }
}
