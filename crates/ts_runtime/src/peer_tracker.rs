//! Peer delta update tracking.

use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
    reply::ReplySender,
};
use ts_bart::RoutingTable;
use ts_control::Node;
use ts_dataplane::{NetworkMap, async_tokio::DataPlane};
use ts_transport::{OverlayTransportId, PeerId};

use crate::{Error, control_runner::MapUpdate, env::Env, kv, netstack_actor::LocalAddresses};

/// Actor that tracks peer delta updates and emits new states.
pub struct PeerTracker {
    dataplane: Arc<DataPlane>,
    transport: OverlayTransportId,
    session: Option<Arc<()>>,
    local: Option<Node>,
    filter: ts_packetfilter::CheckingFilter<
        ts_packetfilter::HashbrownFilter,
        ts_bart_packetfilter::BartFilter,
    >,
    installed_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,
    // A queue exists only while a first map or interactive login is pending.
    // After a terminal refusal the committed empty table is authoritative.
    pending_requests: Option<Vec<Pending>>,
    env: Env,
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
        let name = name.trim_end_matches('.');
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);
        let indexes = txn.Peers.indexes();

        indexes
            .fqdn
            .get(name)
            .or_else(|| indexes.hostname.get(name))
            .map(|(_, node)| node)
    }

    fn peer_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let id = *txn.Peers.indexes().tailnet_ip.inner().0.lookup(ip)?;
        txn.Peers.get(&id)
    }

    /// Get the nodes with the closest matching route.
    fn get_route(&self, route: ipnet::IpNet) -> Vec<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let Some(ids) = txn.Peers.indexes().route.inner().0.lookup_prefix(route) else {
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
            filter: Default::default(),
            installed_filter: Arc::new(ts_packetfilter::DropAllFilter),
            pending_requests: Some(Vec::new()),
            env,
        };
        // The packet core outlives a supervised tracker. A replacement
        // has lost the base for deltas, so it cannot keep the old map.
        // An ordinary control reconnect does not restart the tracker.
        tracker
            .dataplane
            .update(|core| core.install(tracker.empty_map()))
            .await;
        tracker.env.publish(LocalAddresses(None)).await?;
        tracker.env.register(None, &slf).await?;
        Ok(tracker)
    }
}

enum Pending {
    PeerByName(PeerByName, ReplySender<Option<Node>>),
    AcceptedRoute(PeerByAcceptedRoute, ReplySender<Vec<Node>>),
    TailnetIp(PeerByTailnetIp, ReplySender<Option<Node>>),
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

                pending.push(Pending::PeerByName(PeerByName { name }, sender));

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

                pending.push(Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, sender));

                return deleg;
            }

            sender.send(self.get_route(ip.into()));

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

                pending.push(Pending::TailnetIp(PeerByTailnetIp { ip }, sender));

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
}

#[derive(Clone)]
pub(crate) enum MapCommand {
    Apply(MapUpdate),
    /// Interactive login may still supply a new map.
    Withdraw,
    /// No more updates are expected. Finish lookups against the empty table.
    Reject,
}

impl Message<MapCommand> for PeerTracker {
    type Reply = Result<(), ()>;

    async fn handle(
        &mut self,
        command: MapCommand,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // Only approved frames can supply a map. A machine denial clears
        // the same state as an explicit refusal from either HTTP endpoint.
        let frame = match &command {
            MapCommand::Apply(update) => {
                update.state.as_ref().ok().map(|msg| (&update.session, msg))
            }
            MapCommand::Withdraw | MapCommand::Reject => None,
        };
        if let Some((_, msg)) = frame
            && msg.peer_update.is_none()
            && msg.node.is_none()
            && msg.packetfilter.is_none()
        {
            return Ok(());
        }

        // This is the single writer for overlay authority. Each message
        // merges a delta into the preceding complete view. Underlay actors
        // still publish paths independently, but can never publish grants.
        let dataplane = self.dataplane.clone();
        let changes = dataplane
            .update(|core| {
                let Some((session, msg)) = frame else {
                    self.reset(None);
                    core.install(self.empty_map());
                    return self
                        .update_peers(&ts_control::PeerUpdate::Full(Vec::new()), true)
                        .map(Some)
                        .ok_or(());
                };
                // ControlRunner can reconnect while this actor stays alive.
                // A fresh stream starts empty. Never combine its peer map
                // with a local identity or named rules from a prior stream.
                let fresh = self
                    .session
                    .as_ref()
                    .is_none_or(|old| !Arc::ptr_eq(old, session));
                if fresh {
                    self.reset(Some(session.clone()));
                }

                let empty = ts_control::PeerUpdate::Full(Vec::new());
                let peers = msg.peer_update.as_ref().or(fresh.then_some(&empty));
                let changes = match peers {
                    Some(update) => match self.update_peers(update, fresh) {
                        Some(state) => Some(state),
                        None => {
                            // A rejected delta leaves no trustworthy base for
                            // the next partial update. Withdraw and stop.
                            core.install(self.empty_map());
                            return Err(());
                        }
                    },
                    None => None,
                };
                if let Some(node) = &msg.node {
                    self.local = Some(node.clone());
                }
                if let Some((rules, map)) = &msg.packetfilter {
                    ts_packetfilter_state::apply_update(&mut self.filter, rules.clone(), map);
                    self.installed_filter = Arc::new(self.filter.clone());
                }
                if let Some(local) = &self.local {
                    let mut next = NetworkMap::new(
                        node_routes(local),
                        self.transport,
                        local.node_key_expiry,
                        self.installed_filter.clone(),
                    );
                    let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;
                    for (id, peer) in peers {
                        next.add_peer(*id, peer.node_key, peer.node_key_expiry, node_routes(peer));
                    }
                    core.install(next);
                } else if fresh {
                    // A partial first frame must withdraw the old map too.
                    core.install(self.empty_map());
                }
                Ok(changes)
            })
            .await;

        let Ok(changes) = changes else {
            ctx.stop();
            return Err(());
        };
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
        if self.local.is_none() || frame.is_some_and(|(_, msg)| msg.node.is_some()) {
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
        Ok(())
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

    fn update_peers(&self, peer_update: &ts_control::PeerUpdate, fresh: bool) -> Option<PeerState> {
        let mut upserts = HashSet::new();
        let mut deletions = HashSet::default();

        {
            let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);

            match peer_update {
                ts_control::PeerUpdate::Full(new_nodes) => {
                    tracing::trace!("full peer update");

                    let new_ids = new_nodes
                        .iter()
                        .map(|x| &x.stable_id)
                        .collect::<HashSet<_>>();

                    txn.Peers.retain(|id, peer| {
                        let retain = new_ids.contains(&peer.stable_id);

                        if !retain {
                            deletions.insert(*id);
                        }

                        retain
                    });

                    for node in new_nodes {
                        let peer_id = upsert_peer(&mut txn, node);
                        upserts.insert(peer_id);
                    }
                }

                ts_control::PeerUpdate::Delta {
                    patch,
                    remove,
                    upsert,
                } => {
                    tracing::trace!("delta peer update");
                    if fresh {
                        // A leading delta has no base. Only its complete
                        // upserts can supply peers for this session.
                        txn.Peers.retain(|id, _| {
                            deletions.insert(*id);
                            false
                        });
                    }

                    for peer in remove {
                        let Some(id) = txn.Peers.indexes().control_id().delete(peer) else {
                            tracing::error!(control_node_id = peer, "removed peer was unknown");
                            continue;
                        };
                        deletions.insert(id);
                    }

                    for peer in upsert {
                        let id = upsert_peer(&mut txn, peer);

                        upserts.insert(id);
                    }

                    for update in patch {
                        if txn
                            .Peers
                            .indexes()
                            .control_id()
                            .with_mut(&update.id, |id, node| {
                                node.apply_update(update);
                                upserts.insert(*id);
                            })
                            .is_none()
                        {
                            tracing::warn!(?update, "no peer for update");
                        };
                    }
                }
            }

            let peer_count = txn.Peers.len();

            match txn.commit() {
                Ok(_) => {
                    tracing::debug!(
                        n_upsert = upserts.len(),
                        n_delete = deletions.len(),
                        peer_count,
                        "new peer state"
                    );
                }
                Err(e @ ts_kv_store::Error::NonUniqueIndexKey(_)) => {
                    tracing::error!(error = %e, "discarding peer update");
                    return None;
                }
                Err(ts_kv_store::Error::TransactionFailed) => {
                    tracing::error!("peer transaction failed");
                    return None;
                }
            }
        }

        Some(PeerState { deletions })
    }
}

fn upsert_peer(txn: &mut kv::Transaction, peer: &Node) -> PeerId {
    static NEXT_PEER_ID: AtomicU32 = AtomicU32::new(0);

    txn.Peers
        .indexes()
        .stable_id()
        .upsert(&peer.stable_id, peer, || {
            PeerId(NEXT_PEER_ID.fetch_add(1, Ordering::Relaxed))
        })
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
            match req {
                Pending::PeerByName(PeerByName { name }, reply) => {
                    reply.send(self.peer_by_name_opt(&name));
                }
                Pending::TailnetIp(PeerByTailnetIp { ip }, reply) => {
                    reply.send(self.peer_by_tailnet_ip_opt(ip));
                }
                Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, reply) => {
                    reply.send(self.get_route(ip.into()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spawn;
    use futures::FutureExt;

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
}
