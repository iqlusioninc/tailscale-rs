//! Peer delta update tracking.

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::RoutingTable;
use ts_control::Node;
use ts_dataplane::{NetworkMap, PeerAccess, async_tokio::DataPlane};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_transport::{OverlayTransportId, PeerId};

use crate::{
    Error,
    control_runner::{MapUpdate, continuity},
    env::Env,
    netstack_actor::LocalAddresses,
    peer_set::{self, PeerSet},
    waiter::Waiter,
};

/// Actor that tracks peer delta updates and emits new states.
pub struct PeerTracker {
    dataplane: Arc<DataPlane>,
    transport: OverlayTransportId,
    session: Option<Arc<()>>,
    local: Option<Node>,
    peers: PeerSet,
    incarnation: Incarnation,
    filter: ts_packetfilter::CheckingFilter<
        ts_packetfilter::HashbrownFilter,
        ts_bart_packetfilter::BartFilter,
    >,
    installed_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,
    // A queue exists only while a first map or interactive login is pending.
    // After a terminal refusal the committed empty table is authoritative.
    pending_requests: Option<Vec<Waiter<Self>>>,
    env: Env,
}

/// Identifies one tracker instance. A replacement has no base for deltas, so
/// a control session which sees this change must start again.
#[derive(Clone, Debug)]
pub(crate) struct Incarnation(Arc<()>);

impl PartialEq for Incarnation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("peer tracker");

fn node_routes(node: &Node) -> impl Iterator<Item = ipnet::IpNet> {
    let address = &node.tailnet_address;
    NetworkMap::node_routes(
        &node.accepted_routes,
        [address.ipv4.addr().into(), address.ipv6.addr().into()],
    )
}

impl PeerTracker {
    fn peer_by_name_opt(&self, name: &str) -> Option<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);
        let peers = &txn.Peers;
        let nodes: Vec<&Node> = peers.into_iter().map(|(_, node)| node).collect();
        let tailnet = self.local.as_ref().and_then(|n| n.tailnet.as_deref());

        peer_set::find_by_name(nodes.into_iter(), name, tailnet).cloned()
    }

    fn peer_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        // An address identifies a peer only if exactly one published record
        // claims that host. Leave longest-prefix matching to get_route.
        if self
            .local
            .as_ref()
            .is_some_and(|local| local.tailnet_address.contains(ip))
        {
            return None;
        }
        txn.Peers
            .indexes()
            .tailnet_ip
            .with(&ipnet::IpNet::from(ip), |rows| {
                let (_, peer) = rows.next()?;
                rows.next().is_none().then(|| peer.clone())
            })?
    }

    /// Get the nodes with the most specific route which covers `ip`.
    fn get_route(&self, ip: IpAddr) -> Vec<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        // Not `lookup_prefix`: in ts_bart 0.8.1 it also returns routes which
        // do not cover the query.
        let Some(ids) = txn.Peers.indexes().route.inner().0.lookup(ip) else {
            return Vec::new();
        };

        ids.iter().filter_map(|id| txn.Peers.get(id)).collect()
    }
}

impl kameo::Actor for PeerTracker {
    type Args = (Env, Arc<DataPlane>, OverlayTransportId);
    type Error = Error;

    async fn on_start(
        (env, dataplane, transport): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        let tracker = Self {
            dataplane,
            transport,
            session: None,
            local: None,
            peers: Default::default(),
            incarnation: Incarnation(Arc::new(())),
            filter: Default::default(),
            installed_filter: Arc::new(ts_packetfilter::DropAllFilter),
            pending_requests: Some(Vec::new()),
            env,
        };
        // The packet core and peer table outlive a supervised tracker. A
        // replacement has lost the base for deltas, so it keeps neither.
        // An ordinary control reconnect does not restart the tracker.
        let stale = tracker
            .dataplane
            .update(|core| {
                core.install(tracker.empty_map());
                tracker.publish_peers(None)
            })
            .await;
        tracker.env.publish(LocalAddresses(None)).await?;
        if !stale.deletions.is_empty() {
            tracker.env.publish(Arc::new(stale)).await?;
        }
        tracker.env.register(None, &slf).await?;
        Ok(tracker)
    }
}

// For messages with arguments, a struct is generated with the args as fields. They aren't
// documented, and we can't apply attributes directly to the fields. Hence, wrap in a module where
// docs are turned off everywhere.
#[allow(missing_docs)]
mod msg_impl {
    use std::net::IpAddr;

    use kameo::prelude::DelegatedReply;

    use super::*;

    #[kameo::messages]
    impl PeerTracker {
        /// Lookup a peer by name.
        ///
        /// Wait for an initial map or a definitive refusal from control.
        #[message(ctx)]
        pub async fn peer_by_name(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            name: String,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if let Some(pending) = &mut self.pending_requests {
                tracing::debug!(query = name, "no peer state seen yet, queueing request");

                Waiter::queue(pending, sender, move |tracker| {
                    tracker.peer_by_name_opt(&name)
                });

                return deleg;
            }

            sender.send(self.peer_by_name_opt(&name));

            deleg
        }

        /// Lookup all peers that accept packets addressed to the given IP.
        ///
        /// This includes the peer's tailnet address and any subnet routes it provides. Only
        /// the peers with the most specific subnet route match that covers `ip` will be
        /// returned.
        ///
        /// E.g., suppose:
        ///
        /// - We're querying for `10.1.2.3`
        /// - `PeerA` and `PeerB` have accepted routes for `10.1.2.0/24`
        /// - `PeerC` has an accepted route for `10.1.0.0/16`
        ///
        /// Only `PeerA` and `PeerB` will be returned, since they have the most specific
        /// prefix match.
        #[message(ctx)]
        pub fn peer_by_accepted_route(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Vec<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if let Some(pending) = &mut self.pending_requests {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                Waiter::queue(pending, sender, move |tracker| tracker.get_route(ip));

                return deleg;
            }

            sender.send(self.get_route(ip));

            deleg
        }

        /// Lookup the peer that has the given tailnet IP address.
        #[message(ctx)]
        pub fn peer_by_tailnet_ip(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if let Some(pending) = &mut self.pending_requests {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                Waiter::queue(pending, sender, move |tracker| {
                    tracker.peer_by_tailnet_ip_opt(ip)
                });

                return deleg;
            }

            sender.send(self.peer_by_tailnet_ip_opt(ip));

            deleg
        }
    }
}

pub use msg_impl::*;

#[derive(Debug, Clone, Default)]
pub(crate) struct PeerState {
    pub deletions: HashSet<PeerId>,
    dataplane: Weak<DataPlane>,
}

pub(crate) struct ProbeTarget {
    pub node: NodePublicKey,
    pub disco: DiscoPublicKey,
    pub endpoints: Vec<SocketAddr>,
}

impl PeerState {
    /// The bus retains notifications after a key expires. Resolve the
    /// destination afresh before each round, including during control loss.
    pub(crate) async fn probe_target(&self, env: &Env, id: PeerId) -> Option<ProbeTarget> {
        let dp = self.dataplane.upgrade()?;
        let core = dp.inner().await;
        env.kv_store().Peers.with(KV_OWNER, &id, |node| {
            if !core.has_live_peer(id, node.node_key) {
                return None;
            }
            Some(ProbeTarget {
                node: node.node_key,
                disco: node.disco_key?,
                endpoints: node.underlay_addresses.clone(),
            })
        })?
    }
}

#[derive(Clone)]
pub(crate) enum MapCommand {
    /// A continuation is valid only at the tracker which acknowledged its base.
    Apply(MapUpdate, Option<Incarnation>),
    /// Interactive login may still supply a new map.
    Withdraw,
    /// No more updates are expected. Finish lookups against the empty table.
    Reject,
}

/// The tracker's committed view after processing a control frame.
pub(crate) struct MapReceipt {
    pub(crate) holder: Incarnation,
    pub(crate) local: Option<Node>,
}

impl PeerTracker {
    fn receipt(&self) -> MapReceipt {
        MapReceipt {
            holder: self.incarnation.clone(),
            local: self.local.clone(),
        }
    }
}

impl Message<MapCommand> for PeerTracker {
    type Reply = Result<MapReceipt, ()>;

    async fn handle(
        &mut self,
        command: MapCommand,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // Only approved frames can supply a map. A machine denial clears
        // the same state as an explicit refusal from either HTTP endpoint.
        let frame = match &command {
            MapCommand::Apply(update, expected) => {
                // Refuse before anything changes: a replacement tracker would
                // take this delta for a whole map.
                if !continuity::extends(expected.as_ref(), &self.incarnation) {
                    return Err(());
                }
                update.state.as_ref().ok().map(|msg| (&update.session, msg))
            }
            MapCommand::Withdraw | MapCommand::Reject => None,
        };
        if let Some((_, decoded)) = frame
            && decoded.update.peer_update.is_none()
            && decoded.update.node.is_none()
            && decoded.update.packetfilter.is_none()
        {
            // Keepalives may carry a clock sample, but never change the
            // session which owns the current nodes or filter.
            if let Some(time) = decoded.control_time {
                self.dataplane
                    .update(|core| core.observe_control_time(time))
                    .await;
            }
            return Ok(self.receipt());
        }

        // This is the single writer for overlay authority. Each message
        // merges a delta into the preceding complete view. Underlay actors
        // still publish paths independently, but can never publish grants.
        let dataplane = self.dataplane.clone();
        let changes = dataplane
            .update(|core| {
                let Some((session, decoded)) = frame else {
                    self.reset(None);
                    self.peers = PeerSet::default();
                    core.install(self.empty_map());
                    return Some(self.publish_peers(None));
                };
                if let Some(time) = decoded.control_time {
                    core.observe_control_time(time);
                }
                let msg = &decoded.update;
                // ControlRunner reconnects while this actor stays alive.
                // A fresh stream starts empty. Never combine its peer map
                // with a local identity or named rules from a prior stream.
                let fresh = self
                    .session
                    .as_ref()
                    .is_none_or(|old| !Arc::ptr_eq(old, session));
                if fresh {
                    self.reset(Some(session.clone()));
                }
                if let Some(node) = &msg.node {
                    self.local = Some(node.clone());
                }
                if let Some((rules, map)) = &msg.packetfilter {
                    ts_packetfilter_state::apply_update(&mut self.filter, rules.clone(), map);
                    self.installed_filter = Arc::new(self.filter.clone());
                }

                let empty = ts_control::PeerUpdate::Full(Vec::new());
                let update = msg.peer_update.as_ref().or(fresh.then_some(&empty));
                if let Some(update) = update {
                    self.peers = self.peers.next(update, fresh, &decoded.access);
                }
                let local_key = self.local.as_ref().map(|n| n.node_key);
                // The local key is one of those which can contest a peer's.
                let changes =
                    (update.is_some() || msg.node.is_some()).then(|| self.publish_peers(local_key));

                if let Some(local) = &self.local {
                    let mut next = NetworkMap::new(
                        node_routes(local),
                        self.transport,
                        local.node_key_expiry,
                        self.installed_filter.clone(),
                    );
                    for (peer, access) in self.peers.admissions(local_key) {
                        next.add_peer_with_access(
                            peer.id,
                            peer.node.node_key,
                            peer.node.node_key_expiry,
                            node_routes(&peer.node),
                            access,
                        );
                    }
                    core.install(next);
                } else if fresh {
                    // A partial first frame must withdraw the old map too.
                    core.install(self.empty_map());
                }
                changes
            })
            .await;

        // Only answer after the packet core and peer indexes agree. Keep
        // existing waiters across repeated challenges. A terminal refusal
        // resolves them even if no usable map ever arrived.
        if matches!(command, MapCommand::Withdraw) {
            self.pending_requests.get_or_insert_default();
        } else if changes.is_some() {
            self.service_pending_requests();
        }
        // The same writer publishes the local addresses after the packet
        // commit. A partial first frame can also clear the previous node.
        if self.local.is_none() || frame.is_some_and(|(_, decoded)| decoded.update.node.is_some()) {
            let addresses = self.local.as_ref().map(|node| {
                let addr = &node.tailnet_address;
                [addr.ipv4.addr().into(), addr.ipv6.addr().into()]
            });
            self.env
                .publish(LocalAddresses(addresses))
                .await
                .map_err(|_| ())?;
        }
        if let Some(state) = changes
            && let Err(e) = self.env.publish(Arc::new(state)).await
        {
            tracing::error!(error = %e, "publishing peer state update");
        }
        Ok(self.receipt())
    }
}

impl PeerTracker {
    fn reset(&mut self, session: Option<Arc<()>>) {
        self.session = session;
        self.local = None;
        self.filter = Default::default();
        self.installed_filter = Arc::new(ts_packetfilter::DropAllFilter);
    }

    fn empty_map(&self) -> NetworkMap {
        NetworkMap::new(
            [],
            self.transport,
            None,
            Arc::new(ts_packetfilter::DropAllFilter),
        )
    }

    /// Replace the peer table, which other actors read, in one transaction.
    fn publish_peers(&self, local: Option<NodePublicKey>) -> PeerState {
        let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);
        let mut deletions: HashSet<PeerId> = txn.Peers.iter().map(|(id, _)| *id).collect();
        txn.Peers.clear();
        for (peer, access) in self.peers.admissions(local) {
            if access != PeerAccess::Blocked {
                deletions.remove(&peer.id);
                txn.Peers.insert(peer.id, peer.node.clone());
            } else {
                tracing::warn!(node_key = %peer.node.node_key, "peer excluded from network access");
            }
        }
        let peer_count = txn.Peers.len();
        // No index of this table rejects a row.
        match txn.commit() {
            Ok(_) => tracing::debug!(peer_count, n_delete = deletions.len(), "new peer state"),
            Err(error) => tracing::error!(%error, "publishing the peer table"),
        }
        PeerState {
            deletions,
            dataplane: Arc::downgrade(&self.dataplane),
        }
    }
}

impl PeerTracker {
    fn service_pending_requests(&mut self) {
        let Some(pending) = self.pending_requests.take() else {
            return;
        };

        if !pending.is_empty() {
            tracing::debug!(n_pending = pending.len(), "servicing pending peer lookups");
        }

        for req in pending {
            req.resolve(self);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spawn;
    use futures::{FutureExt, StreamExt};

    struct PendingCount;

    impl Message<PendingCount> for PeerTracker {
        type Reply = usize;

        async fn handle(&mut self, _: PendingCount, _: &mut Context<Self, usize>) -> usize {
            self.pending_requests.as_ref().unwrap().len()
        }
    }

    #[tokio::test]
    async fn canceled_name_lookups_do_not_accumulate_during_login() {
        let state = ts_keys::NodeState::generate();
        let (dp, _disco, _stun, _peers) = DataPlane::new(state.node_keys.clone());
        let tracker = PeerTracker::spawn((Env::new(state), Arc::new(dp), 5.into()));
        let query = || PeerByName {
            name: "a.example".into(),
        };
        let live = tracker.ask(query()).enqueue().await.unwrap();
        for _ in 0..64 {
            let pending = tracker.ask(query()).enqueue().await.unwrap();
            // Wait for the query to reach the queue before dropping its receiver.
            assert!(tracker.ask(PendingCount).await.unwrap() <= 8);
            drop(pending);
        }
        tracker.ask(MapCommand::Reject).await.unwrap();
        assert!(live.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn terminal_refusal_completes_waiters_across_interactive_challenges() {
        let state = ts_keys::NodeState::generate();
        let (dp, _disco, _stun, _peers) = DataPlane::new(state.node_keys.clone());
        let tracker = PeerTracker::spawn((Env::new(state), Arc::new(dp), 5.into()));
        let ip = "100.64.0.1".parse().unwrap();

        let mut name = tracker
            .ask(PeerByName {
                name: "a.example".into(),
            })
            .enqueue()
            .await
            .unwrap();
        tracker.ask(MapCommand::Withdraw).await.unwrap();
        let mut address = tracker.ask(PeerByTailnetIp { ip }).enqueue().await.unwrap();
        let mut routes = tracker
            .ask(PeerByAcceptedRoute { ip })
            .enqueue()
            .await
            .unwrap();

        // The acknowledgement means the tracker has handled all three
        // requests. Another login challenge must keep all waiters pending.
        tracker.ask(MapCommand::Withdraw).await.unwrap();
        assert!((&mut name).now_or_never().is_none());
        assert!((&mut address).now_or_never().is_none());
        assert!((&mut routes).now_or_never().is_none());

        tracker.ask(MapCommand::Reject).await.unwrap();
        assert!(matches!(name.now_or_never(), Some(Ok(None))));
        assert!(matches!(address.now_or_never(), Some(Ok(None))));
        assert!(matches!(routes.now_or_never(), Some(Ok(nodes)) if nodes.is_empty()));
    }

    #[tokio::test]
    async fn peers_can_exchange_names_within_one_delta() {
        let state = ts_keys::NodeState::generate();
        let (dp, _disco, _stun, _peers) = DataPlane::new(state.node_keys.clone());
        let tracker = PeerTracker::spawn((Env::new(state), Arc::new(dp), 5.into()));

        let [a, b] = [7, 8].map(|id| (id, ts_keys::NodeKeyPair::random().public));
        let peer = |(id, key): (u64, ts_keys::NodePublicKey), name: &str| {
            serde_json::json!({"ID":id,"StableID":format!("n{id}"),"Name":name,"Key":key.to_string(),
                "Addresses":[format!("100.64.0.{id}/32"), format!("fd7a:115c:a1e0::{id}/128")]})
        };
        let mut bytes = Vec::new();
        for map in [
            serde_json::json!({"Peers":[peer(a, "a.example."), peer(b, "b.example.")]}),
            serde_json::json!({"PeersChanged":[peer(a, "b.example."), peer(b, "a.example.")]}),
        ] {
            let map = map.to_string();
            bytes.extend(u32::try_from(map.len()).unwrap().to_le_bytes());
            bytes.extend(map.into_bytes());
        }

        let mut updates =
            std::pin::pin!(crate::control_runner::map_updates(Arc::new(()), &bytes[..]));
        while let Some(update) = updates.next().await {
            tracker.ask(MapCommand::Apply(update, None)).await.unwrap();
        }
        for (name, id) in [("a.example", 8), ("b.example", 7)] {
            let peer = tracker.ask(PeerByName { name: name.into() }).await.unwrap();
            assert_eq!(peer.map(|peer| peer.id), Some(id), "{name}");
        }
    }

    #[tokio::test]
    async fn address_and_route_lookups_follow_removal_and_reuse() {
        let state = ts_keys::NodeState::generate();
        let (dp, _disco, _stun, _peers) = DataPlane::new(state.node_keys.clone());
        let tracker = PeerTracker::spawn((Env::new(state), Arc::new(dp), 5.into()));

        let peer = |id: u64, host: u64| {
            serde_json::json!({"ID":id,"StableID":format!("n{id}"),"Name":format!("p{id}.example."),
                "Key":ts_keys::NodeKeyPair::random().public.to_string(),
                "Addresses":[format!("100.64.0.{host}/32"), format!("fd7a:115c:a1e0::{host}/128")],
                "AllowedIPs":[format!("100.64.0.{host}/32"), format!("10.{host}.0.0/16")]})
        };
        let mut bytes = Vec::new();
        for map in [
            serde_json::json!({"Peers":[peer(1, 7), peer(2, 8)]}),
            // Peer 1 leaves, and a new one takes over peer 2's addresses.
            serde_json::json!({"PeersRemoved":[1, 2], "PeersChanged":[peer(3, 8)]}),
        ] {
            let map = map.to_string();
            bytes.extend(u32::try_from(map.len()).unwrap().to_le_bytes());
            bytes.extend(map.into_bytes());
        }

        let mut updates =
            std::pin::pin!(crate::control_runner::map_updates(Arc::new(()), &bytes[..]));
        while let Some(update) = updates.next().await {
            tracker.ask(MapCommand::Apply(update, None)).await.unwrap();
        }
        for (ip, id) in [("100.64.0.7", None), ("100.64.0.8", Some(3))] {
            let ip: IpAddr = ip.parse().unwrap();
            let peer = tracker.ask(PeerByTailnetIp { ip }).await.unwrap();
            assert_eq!(peer.map(|peer| peer.id), id, "{ip}");
        }
        // No route covers 10.7.0.1 any more, though a neighbouring one remains.
        for (ip, ids) in [("10.7.0.1", vec![]), ("10.8.0.1", vec![3])] {
            let ip: IpAddr = ip.parse().unwrap();
            let peers = tracker.ask(PeerByAcceptedRoute { ip }).await.unwrap();
            let found: Vec<_> = peers.iter().map(|peer| peer.id).collect();
            assert_eq!(found, ids, "{ip}");
        }
    }
}
