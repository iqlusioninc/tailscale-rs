use std::{collections::HashMap, sync::Arc};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};

use crate::{
    Error,
    env::Env,
    multiderp::DerpTransportMap,
    path_discoverer::{BestPathMap, BestPaths},
    peer_tracker::PeerState,
};

pub struct RouteUpdater {
    /// Map of all available DERP regions to the ID of the underlay transport that handles that
    /// region.
    derp_transport_map: DerpTransportMap,
    best_paths: Arc<BestPathMap>,
    env: Env,
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("route updater");

impl RouteUpdater {
    fn build_peer_routes(&self) -> PeerRoutesInner {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;

        tracing::trace!(
            n_peers = peers.len(),
            "reconstructing routes for peer update"
        );

        let mut routes = PeerRoutesInner::default();

        for (id, peer) in peers {
            let span = tracing::trace_span!(
                "peer_route_update",
                peer_key = %peer.node_key,
                region = ?peer.derp_region,
                underlay_transport = tracing::field::Empty,
                ep = tracing::field::Empty,
                peer_id = ?id,
            )
            .entered();

            let (transport_id, ep) = if let Some((transport_id, ep)) = self.best_paths.get(id) {
                (*transport_id, ep.clone())
            } else if let Some(region) = peer.derp_region
                && let Some(transport_id) = self.derp_transport_map.0.get(&region)
            {
                (*transport_id, DynEndpoint::derp(peer.node_key))
            } else {
                // If we would log this error because we don't have a derp map or the peer just
                // doesn't have a home region set in control, skip doing so because it'll be spammy.
                if !self.derp_transport_map.0.is_empty() && peer.derp_region.is_some() {
                    tracing::error!("no region stored in multiderp, no underlay route");
                }

                continue;
            };

            routes
                .underlay_routes
                .insert(*id, (transport_id, ep.clone()));

            span.record("underlay_transport", tracing::field::debug(&transport_id));
            span.record("ep", tracing::field::debug(&ep));

            tracing::trace!(?ep, ?transport_id, "selected route for peer");
        }

        routes
    }

    async fn publish_peer_routes(&mut self) {
        let new_routes = self.build_peer_routes();

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(new_routes),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
        }
    }
}

impl kameo::Actor for RouteUpdater {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<DerpTransportMap>(&slf).await?;
        env.subscribe::<BestPaths>(&slf).await?;

        env.register(None, &slf).await?;

        Ok(Self {
            derp_transport_map: Default::default(),
            best_paths: Default::default(),
            env,
        })
    }
}

#[derive(Clone)]
pub struct PeerRouteUpdate {
    pub inner: Arc<PeerRoutesInner>,
}

#[derive(Default)]
pub struct PeerRoutesInner {
    pub underlay_routes: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,
}

impl Message<Arc<PeerState>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, _msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        self.publish_peer_routes().await;
    }
}

impl Message<DerpTransportMap> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: DerpTransportMap, _ctx: &mut Context<Self, Self::Reply>) {
        if self.derp_transport_map.0 == msg.0 {
            return;
        }

        tracing::debug!("derp transport map changed, building new routes");

        self.derp_transport_map = msg;
        self.publish_peer_routes().await;
    }
}

impl Message<BestPaths> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        BestPaths(new_bps): BestPaths,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.best_paths == new_bps {
            tracing::trace!("no change to best paths, skip");
            return;
        }

        self.best_paths = new_bps;

        self.publish_peer_routes().await;
    }
}
