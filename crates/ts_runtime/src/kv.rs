use core::{borrow::Borrow, hash::Hash, slice};

use ipnet::IpNet;
use smallvec::{SmallVec, smallvec};
use ts_bart::{RouteModification, RoutingTable, RoutingTableExt};
use ts_control::{DerpRegion, Node};
use ts_derp::RegionId;
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_kv_store::{
    TxnId,
    schema::index::{IndexMaintenance, MultiIndexRead},
};
use ts_transport::PeerId;

use crate::{control_runner, derp_latency, peer_tracker};

// Control's records are not trusted to be unique. PeerTracker excludes
// contested ones before publishing, and no index here may panic.
ts_kv_store::store! {
    tables: {
        Peers(
            PeerId => Node;
            peer_tracker::KV_OWNER;
            index(node_key: NodePublicKey; replace);
            index(disco_key: DiscoPublicKey = |node: &Node| node.disco_key; multi);
            index(
                tailnet_ip: IpNet = |node: &Node| [node.tailnet_address.ipv4.into(), node.tailnet_address.ipv6.into()];
                multi
            );
            index(route: IpNet = |node: &Node| node.accepted_routes.clone(); custom_multi(BartRouteIndex));
        ),

        // Control
        DerpMap(
            RegionId => DerpRegion;
            control_runner::KV_OWNER;
        ),
        DerpLatency(
            RegionId => f64;
            derp_latency::KV_OWNER;
        ),
    }
}

type PeerIds = SmallVec<[PeerId; 2]>;

#[derive(Default)]
pub struct BartRouteIndex(pub ts_bart::Table<PeerIds>);

impl IndexMaintenance<IpNet, PeerId> for BartRouteIndex {
    fn insert(&mut self, key: IpNet, base_key: PeerId, _txn_id: TxnId) {
        self.0.modify(key, |ids| match ids {
            Some(ids) => {
                if !ids.contains(&base_key) {
                    ids.push(base_key);
                }
                RouteModification::Noop
            }
            None => RouteModification::Insert(smallvec![base_key]),
        });
    }

    fn remove<R>(&mut self, key: &IpNet, base_key: &R, _txn_id: TxnId)
    where
        PeerId: Borrow<R>,
        R: ?Sized + Eq,
    {
        self.0.modify(*key, |ids| match ids {
            Some(ids) => {
                ids.retain(|id| Borrow::<R>::borrow(id) != base_key);
                if ids.is_empty() {
                    RouteModification::Remove
                } else {
                    RouteModification::Noop
                }
            }
            None => RouteModification::Noop,
        });
    }

    fn clear(&mut self, _txn_id: TxnId) {
        self.0.clear();
    }

    fn commit(&mut self, _txn_id: TxnId) {}
}

impl MultiIndexRead<IpNet, PeerId> for BartRouteIndex {
    type BaseKeys<'a> = slice::Iter<'a, PeerId>;

    fn get<Q>(&self, key: &Q, _txn_id: TxnId) -> Option<Self::BaseKeys<'_>>
    where
        IpNet: Borrow<Q>,
        Q: ?Sized + Hash + Eq + ToOwned<Owned = IpNet>,
    {
        self.0
            .lookup_prefix_exact(key.to_owned())
            .map(|ids| ids.iter())
    }
}

pub fn has_derp_map(notifications: &[Notification]) -> bool {
    notifications
        .iter()
        .any(|n| matches!(n, Notification::DerpMap(_)))
}

pub fn has_derp_latency(notifications: &[Notification]) -> bool {
    notifications
        .iter()
        .any(|n| matches!(n, Notification::DerpLatency(_)))
}
