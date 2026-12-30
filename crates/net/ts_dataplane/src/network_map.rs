//! A single control-plane publication for one local device.
//!
//! Peer keys and both directions of the overlay share an address table.
//! The underlay may change UDP paths or relays independently. It cannot
//! add or restore an overlay route.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};

use ipnet::IpNet;
use jiff::Timestamp;
use ts_bart::RoutingTable;
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, PeerId};
use ts_tunnel::{NodePublicKey, PeerConfig};

use crate::{
    DataPlane, PeerAccess,
    overlay_router::{inbound, outbound},
    permit::permits,
};

// Tailscale reserves these ranges for node identities. A route to a
// subnet in or around them does not assign addresses to its router.
// https://tailscale.com/docs/reference/reserved-ip-addresses
const TAILNET: [IpNet; 2] = [
    IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    IpNet::new_assert(
        IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0)),
        48,
    ),
];

fn host(prefix: IpNet) -> bool {
    prefix.prefix_len() == prefix.max_prefix_len()
}

fn inside_tailnet(prefix: IpNet) -> bool {
    TAILNET.iter().any(|range| range.contains(&prefix))
}

#[derive(PartialEq)]
struct Node {
    access: PeerAccess,
    key: NodePublicKey,
    until: Option<u64>,
}

/// Complete overlay authority. Construct from one committed control view.
/// Keep an expired node's prefixes in the table so a less specific route
/// cannot take over its traffic.
pub struct NetworkMap {
    peers: HashMap<PeerId, Node>,
    local_until: Option<u64>,
    // Canonical inputs to both tries, independent of record order. None
    // denotes a local prefix. Compare the full set rather than a digest
    // when deciding whether a queued batch may keep its generation.
    #[cfg(feature = "async_tokio")]
    grants: std::collections::BTreeSet<(Option<PeerId>, IpNet)>,
    pub(super) routes: outbound::Router,
    pub(super) local: inbound::Router,
    pub(super) filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,
}

// Use unsigned Unix nanoseconds for the portable policy. Bounds outside
// this interval round down to zero (already expired) or the last tick.
// An omitted full-record deadline or Go's zero time means no expiry.
fn deadline(value: Option<Timestamp>) -> Option<u64> {
    let end = value?;
    // Go's zero time is 0001-01-01T00:00:00Z. Before 1970 the Gregorian
    // calendar has 1969 full years plus one day per leap year.
    const DAYS: i64 = 1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400;
    if end == Timestamp::constant(-DAYS * 86400, 0) {
        return None;
    }
    Some(end.as_nanosecond().clamp(0, u64::MAX as i128) as u64)
}

impl NetworkMap {
    /// Restrict the control record's accepted routes to the identities
    /// assigned in its Addresses field. An exact tailnet host must occur
    /// in both sets. No exit node is selected by this SDK, so a default
    /// route never confers authority in either direction.
    pub fn node_routes(accepted: &[IpNet], addresses: [IpAddr; 2]) -> impl Iterator<Item = IpNet> {
        accepted.iter().copied().filter(move |&prefix| {
            prefix.prefix_len() != 0
                && (!inside_tailnet(prefix) || (host(prefix) && addresses.contains(&prefix.addr())))
        })
    }

    /// Start a publication with the local node's addresses and filter.
    pub fn new(
        local_routes: impl IntoIterator<Item = IpNet>,
        transport: OverlayTransportId,
        local_expiry: Option<Timestamp>,
        filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,
    ) -> Self {
        let mut table = ts_bart::Table::default();
        let mut routes = outbound::Router::default();
        #[cfg(feature = "async_tokio")]
        let mut grants = std::collections::BTreeSet::new();
        // A route covering a whole tailnet range loses to the longer
        // reservation. Only explicit hosts may override it for peers.
        for range in TAILNET {
            table.insert(range, inbound::RouteAction::Drop);
            routes.reserve(range);
        }
        for prefix in local_routes {
            if prefix.prefix_len() == 0 {
                continue;
            }
            if host(prefix) {
                routes.reserve(prefix);
            }
            #[cfg(feature = "async_tokio")]
            grants.insert((None, prefix.trunc()));
            table.insert(prefix, inbound::RouteAction::ToOverlay(transport));
        }
        let mut local = inbound::Router::default();
        local.swap(table);
        Self {
            peers: HashMap::new(),
            local_until: deadline(local_expiry),
            #[cfg(feature = "async_tokio")]
            grants,
            routes,
            local,
            filter,
        }
    }

    /// Install the node and its accepted prefixes together. Supply each
    /// peer once. The same longest-prefix match selects an outbound peer
    /// and authenticates ownership of an inbound source address.
    /// Tailnet host routes are explicit identity grants. Use
    /// [`Self::node_routes`] to derive them from control records.
    pub fn add_peer(
        &mut self,
        id: PeerId,
        key: NodePublicKey,
        expires: Option<Timestamp>,
        routes: impl IntoIterator<Item = IpNet>,
    ) {
        self.add_peer_with_access(id, key, expires, routes, PeerAccess::Filtered);
    }

    /// Install a peer under its own admission policy. Even a blocked record
    /// must reserve its addresses against a less specific route.
    pub fn add_peer_with_access(
        &mut self,
        id: PeerId,
        key: NodePublicKey,
        expires: Option<Timestamp>,
        routes: impl IntoIterator<Item = IpNet>,
        access: PeerAccess,
    ) {
        let node = Node {
            access,
            key,
            until: deadline(expires),
        };
        assert!(self.peers.insert(id, node).is_none(), "duplicate peer ID");
        for prefix in routes {
            if prefix.prefix_len() != 0 && (host(prefix) || !inside_tailnet(prefix)) {
                #[cfg(feature = "async_tokio")]
                self.grants.insert((Some(id), prefix.trunc()));
                self.routes.insert(prefix, id);
            }
        }
    }

    /// Compare exactly the inputs to outbound routing and lifetime checks.
    /// An inbound filter update or path change does not reroute plaintext.
    #[cfg(feature = "async_tokio")]
    fn outbound_grants(&self) -> impl PartialEq + '_ {
        (self.local_until, &self.peers, &self.grants)
    }

    pub(super) fn permits(&self, id: PeerId, address: IpAddr, now: u64) -> bool {
        let Some(node) = self.peers.get(&id) else {
            return false;
        };
        node.access != PeerAccess::Blocked
            && permits(
                id.0,
                self.routes.owner(address).map(|owner| owner.0),
                now,
                self.local_until,
                node.until,
            )
    }

    pub(super) fn admits(&self, id: PeerId, reply: bool, rule: impl FnOnce() -> bool) -> bool {
        self.peers
            .get(&id)
            .is_some_and(|node| node.access.admits(reply, rule))
    }

    pub(super) fn release(&self, id: PeerId, packet: &PacketMut, now: u64) -> bool {
        if !self.owns_source(packet) {
            return false;
        }
        packet
            .get_dst_addr()
            .is_some_and(|dst| self.permits(id, dst, now))
    }

    pub(super) fn owns_source(&self, packet: &PacketMut) -> bool {
        packet
            .get_src_addr()
            .is_some_and(|addr| self.local.owns(addr))
    }
}

/// Unix time can jump forward or backward. Use the later of fresh wall
/// time and elapsed monotonic time since the last advance. A clock rollback
/// cannot revive expired keys or delay the next scheduled expiry.
pub(super) struct Clock {
    tick: Instant,
    unix: u64,
}

impl Clock {
    pub(super) fn new() -> Self {
        Self {
            tick: Instant::now(),
            unix: 0,
        }
    }

    fn projected(&self, at: Instant) -> u64 {
        let elapsed = at.duration_since(self.tick).as_nanos();
        self.unix
            .saturating_add(u64::try_from(elapsed).unwrap_or(u64::MAX))
    }

    pub(super) fn now(&self) -> u64 {
        let wall = Timestamp::now().as_nanosecond();
        let wall = u64::try_from(wall).unwrap_or(u64::MAX);
        wall.max(self.projected(Instant::now()))
    }

    fn observe(&mut self, now: u64, at: Instant) {
        // Only advance the anchor. Resetting it on every batch during a
        // rollback would lose the time between sampling and publication.
        if now > self.projected(at) {
            self.tick = at;
            self.unix = now;
        }
    }
}

impl DataPlane {
    /// Check the installed key and both lifetimes for an auxiliary service.
    /// This does not authorize an IP packet or establish address ownership.
    pub fn has_live_peer(&self, id: PeerId, key: NodePublicKey) -> bool {
        let now = self.clock.now();
        self.wireguard.peer_key(ts_tunnel::PeerId(id.0)) == Some(key)
            && self.map.local_until.is_none_or(|end| now < end)
            && self.map.peers.get(&id).is_some_and(|node| {
                node.key == key
                    && node.access != PeerAccess::Blocked
                    && node.until.is_none_or(|end| now < end)
            })
    }

    /// Use authenticated control time as a lower bound on the policy clock.
    /// An old sample cannot extend a lease or restore an expired peer.
    pub fn observe_control_time(&mut self, time: Timestamp) {
        if let Some(tick) = deadline(Some(time)) {
            self.expire(tick.max(self.clock.now()));
        }
    }

    /// Publish all the changes under the same exclusive access that drives
    /// packet processing. Only the serialized control consumer calls this.
    pub fn install(&mut self, next: NetworkMap) {
        let now = self.clock.now();
        self.expire(now);
        // Release every old key first. This permits a key to move to a new
        // ID without inheriting an old session or its queue.
        for (&id, prev) in &self.map.peers {
            if next
                .peers
                .get(&id)
                .is_none_or(|node| node.key != prev.key || node.access == PeerAccess::Blocked)
            {
                self.wireguard.remove_peer(ts_tunnel::PeerId(id.0));
            }
        }

        // A reply lease needs the key it was opened under, the local address
        // it names, and the peer's ownership of the other.
        self.flows.retain(|id, local, remote| {
            let key = |map: &NetworkMap| map.peers.get(&id).map(|node| node.key);
            key(&self.map) == key(&next) && next.local.owns(local) && next.permits(id, remote, now)
        });
        self.flows.retain_peers(|id| next.peers.contains_key(&id));

        self.expiries.clear();
        for (&id, node) in &next.peers {
            if node.access == PeerAccess::Blocked {
                continue;
            }
            let tunnel = ts_tunnel::PeerId(id.0);
            let until = node.until.into_iter().chain(next.local_until).min();
            if let Some(end) = until {
                if now >= end {
                    self.wireguard.remove_peer(tunnel);
                    continue;
                }
                self.expiries.insert((end, id));
            }
            if !self
                .wireguard
                .upsert_peer(PeerConfig::new(tunnel, node.key, [0; 32]))
            {
                tracing::warn!(?id, "could not install WireGuard peer");
                continue;
            }

            // Each tunnel owns its 32-packet backlog. Drop a packet at
            // the first withdrawal, even if the same route returns before
            // the handshake completes. A renewal cannot lengthen its lease.
            let same_lease =
                self.map.local_until == next.local_until && self.map.peers.get(&id) == Some(node);
            self.wireguard
                .retain_queued(tunnel, |pkt| same_lease && next.release(id, pkt, now));
        }
        // An intervening withdrawal is final for batches already queued,
        // even if control later publishes the original routes again.
        #[cfg(feature = "async_tokio")]
        self.outbound_generation
            .advance(self.map.outbound_grants(), next.outbound_grants());
        self.map = next;
        self.ensure_wg();
    }

    pub(super) fn expire(&mut self, now: u64) {
        self.clock.observe(now, Instant::now());
        while let Some(&(end, id)) = self.expiries.first() {
            if end > now {
                break;
            }
            self.expiries.pop_first();
            self.wireguard.remove_peer(ts_tunnel::PeerId(id.0));
            self.flows.retain(|peer, _, _| peer != id);
        }
    }

    pub(super) fn next_expiry(&self) -> Option<Instant> {
        let &(end, _) = self.expiries.first()?;
        let remaining = end.saturating_sub(self.clock.now());
        Instant::now().checked_add(Duration::from_nanos(remaining))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefixes<const N: usize>(items: [&str; N]) -> [IpNet; N] {
        items.map(|s| s.parse().unwrap())
    }

    #[test]
    fn advertised_routes_require_assigned_tailnet_hosts() {
        let accepted = prefixes([
            "100.64.0.1/32",
            "fd7a:115c:a1e0::1/128",
            "100.64.0.9/32",
            "fd7a:115c:a1e0::9/128",
            "100.64.0.0/24",
            "fd7a:115c:a1e0::/64",
            "0.0.0.0/0",
            "::/0",
            "192.0.2.0/24",
            "2001:db8::/64",
        ]);
        let assigned = [accepted[0].addr(), accepted[1].addr()];
        assert_eq!(
            NetworkMap::node_routes(&accepted, assigned).collect::<Vec<_>>(),
            [accepted[0], accepted[1], accepted[8], accepted[9]]
        );
        // A node record alone cannot restore a withdrawn host route.
        assert!(
            NetworkMap::node_routes(&accepted[2..8], assigned)
                .next()
                .is_none()
        );
    }

    #[test]
    fn a_blocked_record_still_shadows_a_covering_subnet() {
        let mut map = NetworkMap::new(
            prefixes(["100.64.0.2/32"]),
            5.into(),
            None,
            Arc::new(ts_packetfilter::DropAllFilter),
        );
        let (router, blocked) = (PeerId(1), PeerId(2));
        map.add_peer(
            router,
            NodePublicKey::random(),
            None,
            prefixes(["192.0.2.0/24"]),
        );
        map.add_peer_with_access(
            blocked,
            NodePublicKey::random(),
            None,
            prefixes(["192.0.2.4/32"]),
            PeerAccess::Blocked,
        );
        let host = "192.0.2.4".parse().unwrap();
        assert!(!map.permits(router, host, 0));
        assert!(!map.permits(blocked, host, 0));
        assert!(map.permits(router, "192.0.2.5".parse().unwrap(), 0));
    }

    #[test]
    fn covering_routes_cannot_claim_reserved_or_local_addresses() {
        let local = prefixes(["100.64.0.2/32", "fd7a:115c:a1e0::2/128", "192.0.2.2/32"]);
        let mut map = NetworkMap::new(
            local,
            5.into(),
            None,
            Arc::new(ts_packetfilter::DropAllFilter),
        );
        let peer = PeerId(1);
        let routes = prefixes([
            "0.0.0.0/0",
            "::/0",
            "100.0.0.0/8",
            "fd00::/8",
            "100.64.0.0/24",
            "fd7a:115c:a1e0::/64",
            "100.64.0.1/32",
            "fd7a:115c:a1e0::1/128",
            "192.0.2.0/24",
            "2001:db8::/64",
        ]);
        map.add_peer(
            peer,
            NodePublicKey::random(),
            None,
            routes.into_iter().chain(local),
        );
        // The node keeps its own addresses and the other hosts on both
        // approved subnets. Every lookup uses the production route table.
        for ip in [
            "100.64.0.1",
            "fd7a:115c:a1e0::1",
            "192.0.2.1",
            "2001:db8::1",
        ] {
            assert!(map.permits(peer, ip.parse().unwrap(), 0), "{ip}");
        }
        for ip in [
            "100.64.0.2",
            "fd7a:115c:a1e0::2",
            "192.0.2.2",
            "100.64.0.9",
            "fd7a:115c:a1e0::9",
            "198.51.100.10",
            "2001:db8:1234::1",
        ] {
            let addr = ip.parse().unwrap();
            assert_eq!(map.routes.owner(addr), None, "{ip}");
            assert!(!map.permits(peer, addr, 0), "{ip}");
        }
    }

    #[cfg(feature = "async_tokio")]
    #[test]
    fn outbound_authority_does_not_depend_on_publication_order() {
        let nodes = [
            (
                PeerId(1),
                NodePublicKey::random(),
                prefixes(["100.64.0.1/32", "192.0.2.0/24"]),
            ),
            (
                PeerId(2),
                NodePublicKey::random(),
                prefixes(["100.64.0.3/32", "192.0.2.7/32"]),
            ),
        ];
        let build = |order: [usize; 2]| {
            let mut map = NetworkMap::new(
                prefixes(["100.64.0.2/32"]),
                5.into(),
                None,
                Arc::new(ts_packetfilter::DropAllFilter),
            );
            for i in order {
                let (id, key, routes) = nodes[i];
                map.add_peer(id, key, None, routes);
            }
            map
        };
        let left = build([0, 1]);
        let right = build([1, 0]);
        assert!(left.outbound_grants() == right.outbound_grants());
        assert!(right.permits(PeerId(2), "192.0.2.7".parse().unwrap(), 0));
    }

    #[test]
    fn a_clock_rollback_does_not_extend_the_lease() {
        let mut clock = Clock::new();
        let start = clock.tick;
        clock.observe(100, start);
        clock.observe(20, start + Duration::from_nanos(10));
        assert_eq!(clock.projected(start + Duration::from_nanos(11)), 111);
    }

    #[test]
    fn go_zero_time_and_explicit_expiry_are_distinct() {
        assert_eq!(deadline(None), None);
        assert_eq!(
            deadline(Some("0001-01-01T00:00:00Z".parse().unwrap())),
            None
        );
        assert_eq!(deadline(Some(Timestamp::UNIX_EPOCH)), Some(0));
        assert_eq!(
            deadline(Some(Timestamp::constant(1, 23))),
            Some(1_000_000_023)
        );
    }
}
