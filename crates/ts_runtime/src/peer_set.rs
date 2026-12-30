//! The peer records of a netmap, and the conflicts among them.
//!
//! Control supplies records one at a time, so a valid update may pass through
//! states in which two records share a name or key. [`PeerSet::next`] computes
//! the whole result before anything observes it, and conflicts are judged only
//! on that result.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::atomic::{AtomicU32, Ordering},
};

use ts_control::{Node, NodeId, PeerUpdate, StableNodeId};
use ts_dataplane::PeerAccess;
use ts_keys::NodePublicKey;
use ts_transport::PeerId;

#[derive(Clone, Debug)]
pub(crate) struct Peer {
    pub id: PeerId,
    pub node: Node,
    access: PeerAccess,
}

/// At most one record per `NodeID` and per stable identity.
#[derive(Clone, Debug, Default)]
pub(crate) struct PeerSet {
    records: BTreeMap<NodeId, Peer>,
    stable: HashMap<StableNodeId, NodeId>,
}

impl PeerSet {
    /// The set after `update`: removals, then replacements, then patches, as
    /// the Go client orders them. A stable identity keeps its [`PeerId`].
    ///
    /// The first update of a map session has no base, so only its complete
    /// records can supply peers.
    #[must_use]
    pub(crate) fn next(
        &self,
        update: &PeerUpdate,
        fresh: bool,
        access: &HashMap<NodeId, PeerAccess>,
    ) -> Self {
        match update {
            PeerUpdate::Full(nodes) => {
                let mut next = Self::default();
                for node in nodes {
                    next.replace(node, self, access);
                }
                next
            }
            PeerUpdate::Delta {
                patch,
                upsert,
                remove,
            } => {
                let mut next = if fresh { Self::default() } else { self.clone() };
                for id in remove {
                    if next.remove(*id).is_none() && !fresh {
                        tracing::warn!(control_node_id = id, "removed peer was unknown");
                    }
                }
                for node in upsert {
                    next.replace(node, self, access);
                }
                for change in patch {
                    match next.records.get_mut(&change.id) {
                        Some(peer) => peer.node.apply_update(change),
                        None => tracing::warn!(control_node_id = change.id, "no peer to patch"),
                    }
                }
                next
            }
        }
    }

    fn remove(&mut self, id: NodeId) -> Option<Peer> {
        let peer = self.records.remove(&id)?;
        self.stable.remove(&peer.node.stable_id);
        Some(peer)
    }

    fn replace(&mut self, node: &Node, before: &Self, access: &HashMap<NodeId, PeerAccess>) {
        // A missing decision must never confer ordinary network access.
        let access = access.get(&node.id).copied().unwrap_or(PeerAccess::Blocked);
        self.remove(node.id);
        if let Some(old) = self.stable.get(&node.stable_id) {
            self.remove(*old);
        }
        let id = before
            .stable
            .get(&node.stable_id)
            .and_then(|old| before.records.get(old))
            .map_or_else(new_peer_id, |peer| peer.id);
        self.stable.insert(node.stable_id.clone(), node.id);
        let node = node.clone();
        self.records.insert(node.id, Peer { id, node, access });
    }

    /// Every record, in a fixed order, and its effective restriction.
    ///
    /// A tunnel is identified by its node key, so records which claim the same
    /// key, or `local`'s, cannot be told apart. None of them is admitted.
    pub(crate) fn admissions(
        &self,
        local: Option<NodePublicKey>,
    ) -> impl Iterator<Item = (&Peer, PeerAccess)> {
        let mut seen: HashSet<NodePublicKey> = local.into_iter().collect();
        let contested: HashSet<NodePublicKey> = self
            .records
            .values()
            .map(|peer| peer.node.node_key)
            .filter(|key| !seen.insert(*key))
            .collect();
        self.records.values().map(move |peer| {
            let key = peer.node.node_key;
            let access = if Some(key) == local || contested.contains(&key) {
                PeerAccess::Blocked
            } else {
                peer.access
            };
            (peer, access)
        })
    }
}

fn new_peer_id() -> PeerId {
    static NEXT_PEER_ID: AtomicU32 = AtomicU32::new(0);
    PeerId(NEXT_PEER_ID.fetch_add(1, Ordering::Relaxed))
}

/// The one record which `name` identifies, as a fully qualified name or else a
/// bare hostname. An ambiguous name identifies none.
///
/// As with MagicDNS, a bare hostname which several tailnets share means the one
/// in `tailnet`, the local node's own.
pub(crate) fn find_by_name<'a>(
    nodes: impl Iterator<Item = &'a Node> + Clone,
    name: &str,
    tailnet: Option<&str>,
) -> Option<&'a Node> {
    fn only<'a>(mut nodes: impl Iterator<Item = &'a Node>) -> Option<&'a Node> {
        nodes.next().filter(|_| nodes.next().is_none())
    }

    let name = name.trim_end_matches('.');
    let full = nodes
        .clone()
        .filter(|n| n.fqdn_opt(false).as_deref() == Some(name));
    if full.clone().next().is_some() {
        return only(full);
    }
    let bare = nodes.filter(|n| n.hostname == name);
    only(bare.clone())
        .or_else(|| only(bare.filter(|n| tailnet.is_some() && n.tailnet.as_deref() == tailnet)))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn node(id: NodeId, stable: &str, name: &str) -> Node {
        let json = format!(
            r#"{{"ID":{id},"StableID":"{stable}","Name":"{name}.",
                 "Addresses":["100.64.0.{id}/32","fd7a:115c:a1e0::{id}/128"]}}"#
        );
        let mut node = Node::from(&serde_json::from_str::<ts_control_serde::Node>(&json).unwrap());
        node.node_key = ts_keys::NodeKeyPair::random().public;
        node
    }

    fn delta(upsert: Vec<Node>, remove: Vec<NodeId>) -> PeerUpdate {
        PeerUpdate::Delta {
            patch: Vec::new(),
            upsert,
            remove,
        }
    }

    fn id_of(set: &PeerSet, node: NodeId) -> PeerId {
        set.records[&node].id
    }

    fn ordinary(nodes: &[Node]) -> HashMap<NodeId, PeerAccess> {
        nodes.iter().map(|n| (n.id, PeerAccess::Filtered)).collect()
    }

    #[test]
    fn a_name_swap_keeps_both_identities() {
        let [a, b] = [node(1, "a", "x.example"), node(2, "b", "y.example")];
        let nodes = vec![a.clone(), b.clone()];
        let access = ordinary(&nodes);
        let first = PeerSet::default().next(&PeerUpdate::Full(nodes), true, &access);
        let (mut a2, mut b2) = (a.clone(), b.clone());
        (a2.hostname, b2.hostname) = (b.hostname.clone(), a.hostname.clone());
        for update in [
            PeerUpdate::Full(vec![a2.clone(), b2.clone()]),
            delta(vec![a2.clone(), b2.clone()], Vec::new()),
        ] {
            let next = first.next(&update, false, &access);
            assert_eq!(id_of(&next, 1), id_of(&first, 1));
            assert_eq!(id_of(&next, 2), id_of(&first, 2));
            assert_eq!(next.records[&1].node.hostname, "y");
            assert_eq!(next.records[&2].node.hostname, "x");
        }
    }

    #[test]
    fn identity_follows_the_stable_id() {
        let first = PeerSet::default().next(
            &PeerUpdate::Full(vec![node(1, "a", "x.e")]),
            true,
            &HashMap::new(),
        );
        assert_eq!(first.records[&1].access, PeerAccess::Blocked);
        // The same stable identity under a new NodeID replaces the record.
        let next = first.next(
            &delta(vec![node(9, "a", "x.e")], Vec::new()),
            false,
            &HashMap::new(),
        );
        assert_eq!(next.records.len(), 1);
        assert_eq!(id_of(&next, 9), id_of(&first, 1));
        // A different identity reusing the NodeID is a different peer.
        let reused = next.next(
            &delta(vec![node(9, "b", "x.e")], Vec::new()),
            false,
            &HashMap::new(),
        );
        assert_ne!(id_of(&reused, 9), id_of(&next, 9));
        assert!(!reused.stable.contains_key(&StableNodeId("a".into())));
        // Removal frees both keys.
        let empty = reused.next(&delta(Vec::new(), vec![9]), false, &HashMap::new());
        assert!(empty.records.is_empty() && empty.stable.is_empty());
    }

    #[test]
    fn a_new_session_does_not_inherit_records_from_a_delta() {
        let first = PeerSet::default().next(
            &PeerUpdate::Full(vec![node(1, "a", "x.e"), node(2, "b", "y.e")]),
            true,
            &HashMap::new(),
        );
        let next = first.next(
            &delta(vec![node(2, "b", "y.e")], Vec::new()),
            true,
            &HashMap::new(),
        );
        assert_eq!(next.records.len(), 1);
        assert_eq!(id_of(&next, 2), id_of(&first, 2));
    }

    #[test]
    fn contested_keys_admit_nobody() {
        let [a, mut b, c] = [
            node(1, "a", "x.e"),
            node(2, "b", "y.e"),
            node(3, "c", "z.e"),
        ];
        b.node_key = a.node_key;
        let local = c.node_key;
        let nodes = vec![a, b, c, node(4, "d", "w.e")];
        let access = ordinary(&nodes);
        let set = PeerSet::default().next(&PeerUpdate::Full(nodes), true, &access);
        let admitted: Vec<_> = set
            .admissions(Some(local))
            .map(|(peer, access)| (peer.node.id, access != PeerAccess::Blocked))
            .collect();
        assert_eq!(admitted, [(1, false), (2, false), (3, false), (4, true)]);
    }

    #[test]
    fn ambiguous_names_identify_nobody() {
        let nodes = [
            node(1, "a", "x.ours"),
            node(2, "b", "x.theirs"),
            node(3, "c", "dup.ours"),
            node(4, "d", "dup.ours"),
        ];
        let find = |name| find_by_name(nodes.iter(), name, Some("ours")).map(|n| n.id);
        assert_eq!(find("x.theirs."), Some(2));
        assert_eq!(find("x"), Some(1));
        assert_eq!(find("dup.ours"), None);
        assert_eq!(find("dup"), None);
        assert_eq!(find("absent"), None);
        assert_eq!(find_by_name(nodes.iter(), "x", None), None);
    }
}
