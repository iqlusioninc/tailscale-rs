//! Preserve local machine approval, expiry, and peer changes through ts_control 0.8.1.
//!
//! Its public node omits MachineAuthorized and Expired. Its decoder keeps
//! only the last patch per ID on deltas and no patches on full peer lists.
//! Use upstream wire types for patches and ignore map changes on keepalives.
//! Retire this adapter once the upstream decoder preserves those fields
//! and applies the patches in order.

use std::collections::{HashMap, HashSet};

use futures::{Stream, StreamExt, stream};
use jiff::Timestamp;
use serde::{Deserialize, de::IgnoredAny};
use tokio::io::{AsyncRead, AsyncReadExt};
use ts_control::{NodeId, PeerUpdate, StateUpdate};

// Match the Go client's wire limit in control/controlclient/direct.go.
const MAX_FRAME: u32 = 256 << 20;

/// Neither failure carries data that could be installed as a map.
#[derive(Clone, Copy, Debug)]
pub(crate) enum MapFailure {
    MachineDenied,
    LostSync,
}

use MapFailure::{LostSync, MachineDenied};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Marks<Peers, Patches> {
    keep_alive: Option<bool>,
    node: Option<Mark>,
    peers: Option<Peers>,
    peers_changed: Option<Peers>,
    peers_changed_patch: Option<Patches>,
}

type FullMarks<'a> = Marks<Vec<Mark>, Vec<ts_control_serde::PeerChange<'a>>>;
type LocalMarks = Marks<IgnoredAny, IgnoredAny>;

#[derive(Deserialize)]
struct Mark {
    #[serde(rename = "ID")]
    id: NodeId,
    #[serde(rename = "Expired", default)]
    expired: bool,
    #[serde(rename = "MachineAuthorized")]
    machine_authorized: Option<bool>,
}

impl<Peers, Patches> Marks<Peers, Patches> {
    // A missing Node leaves the existing self record unchanged. When
    // control replaces it, Go's tailcfg.Node omits MachineAuthorized
    // for false. Only explicit approval on that replacement suffices.
    // Peer records cannot speak for the local machine.
    fn machine_denied(&self) -> bool {
        self.keep_alive != Some(true)
            && self
                .node
                .as_ref()
                .is_some_and(|node| node.machine_authorized != Some(true))
    }
}

impl FullMarks<'_> {
    fn apply(self, update: &mut StateUpdate, expired: &mut HashSet<NodeId>) {
        // tailcfg.MapResponse allows ping and browser requests on
        // keepalives, but never changes map state or expiry history.
        if self.keep_alive == Some(true) {
            update.node = None;
            update.peer_update = None;
            update.packetfilter = None;
            update.derp = None;
            update.dial_plan = None;
            return;
        }
        if self.node.is_some_and(|m| m.expired)
            && let Some(local) = &mut update.node
        {
            local.node_key_expiry = Some(Timestamp::UNIX_EPOCH);
        }

        let changes = self.peers_changed_patch.unwrap_or_default();
        let (marks, nodes) = match &mut update.peer_update {
            Some(PeerUpdate::Full(nodes)) => {
                expired.clear();
                // Patches follow Peers even when both arrive in one frame.
                if !changes.is_empty() {
                    let mut by_id: HashMap<_, _> = nodes.iter_mut().map(|n| (n.id, n)).collect();
                    for change in &changes {
                        if let Some(node) = by_id.get_mut(&change.node_id) {
                            node.apply_update(&change.into());
                        }
                    }
                }
                (self.peers, nodes)
            }
            Some(PeerUpdate::Delta {
                upsert,
                patch,
                remove,
            }) => {
                for id in remove {
                    expired.remove(id);
                }
                if !changes.is_empty() {
                    // Keep unrelated status updates. Replace the coalesced
                    // patches with the original ordered field updates so
                    // e.g. Online cannot overwrite an earlier key rotation.
                    let ids: HashSet<_> = changes.iter().map(|c| c.node_id).collect();
                    patch.retain(|c| !ids.contains(&c.id));
                    patch.extend(changes.iter().map(ts_control::NodeUpdate::from));
                }
                (self.peers_changed, upsert)
            }
            None => return,
        };

        // Expired and KeyExpiry are independent. Only a new complete
        // record (or removal) can clear explicit expiry. The Unix epoch
        // is a denied deadline, distinct from Go's year-one zero time.
        for mark in marks.unwrap_or_default() {
            if mark.expired {
                expired.insert(mark.id);
            } else {
                expired.remove(&mark.id);
            }
        }
        for node in nodes {
            if expired.contains(&node.id) {
                node.node_key_expiry = Some(Timestamp::UNIX_EPOCH);
            }
        }
        if let Some(PeerUpdate::Delta { patch, .. }) = &mut update.peer_update {
            for change in patch {
                if expired.contains(&change.id) {
                    change.node_key_expiry = Some(Timestamp::UNIX_EPOCH);
                }
            }
        }
    }
}

/// Pair each update with its exact wire bytes. Never publish a partial frame.
pub(super) fn map_stream(
    reader: impl AsyncRead + Unpin,
) -> impl Stream<Item = Result<StateUpdate, MapFailure>> {
    let state = Some((reader, HashSet::new()));
    stream::unfold(state, async |state| {
        let (mut reader, mut expired) = state?;
        let len = reader.read_u32_le().await.ok()?;
        if len > MAX_FRAME {
            tracing::error!(len, "oversized control frame");
            return None;
        }

        // Retain the prefix for the upstream reader. Grow the buffer only
        // as bytes arrive, even when the advertised frame is large.
        let mut frame = len.to_le_bytes().to_vec();
        let n = (&mut reader)
            .take(u64::from(len))
            .read_to_end(&mut frame)
            .await
            .ok()?;
        if n != len as usize {
            return None;
        }
        let json = &frame[4..];
        let marks = match serde_json::from_slice::<FullMarks>(json) {
            Ok(marks) => marks,
            Err(_) => {
                // A peer field can fail typed decoding even in valid Go
                // JSON. Check local approval independently on this slow path.
                let error = match serde_json::from_slice::<LocalMarks>(json) {
                    Ok(marks) if marks.keep_alive == Some(true) => return None,
                    Ok(marks) if marks.machine_denied() => MachineDenied,
                    _ => LostSync,
                };
                return Some((Err(error), None));
            }
        };
        if marks.machine_denied() {
            return Some((Err(MachineDenied), None));
        }
        let Some(mut state) = std::pin::pin!(ts_control::client::map_stream(&frame[..]))
            .next()
            .await
        else {
            if marks.keep_alive == Some(true) {
                return None;
            }
            // A complete update was lost, so the previous map is no
            // longer a reliable base, even for offline use.
            return Some((Err(LostSync), None));
        };
        marks.apply(&mut state, &mut expired);
        Some((Ok(state), Some((reader, expired))))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(json: &str) -> Vec<u8> {
        let mut bytes = (json.len() as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(json.as_bytes());
        bytes
    }

    #[tokio::test]
    async fn only_self_replacement_changes_machine_approval() {
        let mut bytes = frame(r#"{"Node":{"ID":1,"MachineAuthorized":true}}"#);
        bytes.extend(frame(
            r#"{"PeersChanged":[{"ID":2,"MachineAuthorized":false}]}"#,
        ));
        bytes.extend(frame(r#"{"KeepAlive":true,"Node":{"ID":1}}"#));
        bytes.extend(frame(r#"{"Node":null}"#));
        bytes.extend(frame(r#"{"Node":{"ID":1,"MachineAuthorized":false}}"#));
        // A subsequent frame on this stream cannot reinstate approval.
        bytes.extend(frame(r#"{"Node":{"ID":1,"MachineAuthorized":true}}"#));

        let mut updates = std::pin::pin!(map_stream(&bytes[..]));
        let first = updates.next().await.unwrap().unwrap();
        assert_eq!(first.node.unwrap().node_key_expiry, None);
        for _ in 0..3 {
            let delta = updates.next().await.unwrap().unwrap();
            assert!(delta.node.is_none());
        }
        assert!(matches!(updates.next().await, Some(Err(MachineDenied))));
        assert!(updates.next().await.is_none());
    }

    #[tokio::test]
    async fn missing_approval_overrides_a_future_deadline_or_an_invalid_peer() {
        for bytes in [
            frame(r#"{"Node":{"ID":1,"KeyExpiry":"2099-01-01T00:00:00Z"}}"#),
            frame(r#"{"Node":{"ID":1,"MachineAuthorized":null},"Peers":[{"ID":7}]}"#),
            frame(r#"{"Node":{"ID":1},"Peers":[{"ID":7,"KeyExpiry":"invalid"}]}"#),
        ] {
            let mut updates = std::pin::pin!(map_stream(&bytes[..]));
            assert!(matches!(updates.next().await, Some(Err(MachineDenied))));
            assert!(updates.next().await.is_none());
        }
    }

    fn approved_updates(bytes: &[u8]) -> impl Stream<Item = StateUpdate> {
        map_stream(bytes).map(|frame| frame.expect("unexpected machine denial"))
    }

    #[tokio::test]
    async fn explicit_expiry_survives_both_map_shapes() {
        let mut bytes = frame(
            r#"{
            "Node":{"ID":1,"MachineAuthorized":true,"Expired":true},
            "Peers":[{"ID":2,"Expired":true,"KeyExpiry":"2099-01-01T00:00:00Z"},{"ID":3}],
            "PeersChanged":[{"ID":3,"Expired":true}]
        }"#,
        );
        bytes.extend(frame(
            r#"{
            "PeersChanged":[{"ID":3,"Expired":true}],
            "PeersChangedPatch":[
                {"NodeID":2,"KeyExpiry":"2099-01-01T00:00:00Z"},
                {"NodeID":3,"KeyExpiry":"2099-01-01T00:00:00Z"}
            ]
        }"#,
        ));
        let mut updates = std::pin::pin!(approved_updates(&bytes));
        let first = updates.next().await.unwrap();
        let expired = Some(Timestamp::UNIX_EPOCH);
        assert_eq!(first.node.unwrap().node_key_expiry, expired);
        let Some(PeerUpdate::Full(peers)) = first.peer_update else {
            panic!()
        };
        assert_eq!(peers[0].node_key_expiry, expired);
        assert_eq!(peers[1].node_key_expiry, None);
        let Some(PeerUpdate::Delta { upsert, patch, .. }) =
            updates.next().await.unwrap().peer_update
        else {
            panic!()
        };
        assert_eq!(upsert[0].node_key_expiry, expired);
        // Node 2 was explicitly expired in the previous frame.
        assert_eq!(patch[0].node_key_expiry, expired);
        assert_eq!(patch[1].node_key_expiry, expired);
        assert!(updates.next().await.is_none());
    }

    #[tokio::test]
    async fn key_and_expiry_survive_sparse_patches_and_full_lists() {
        let key = ts_keys::NodeKeyPair::random().public;
        let changes = format!(
            r#"[{{"NodeID":7,"Key":"{key}"}},{{"NodeID":7,"KeyExpiry":"1970-01-01T00:00:00Z"}},{{"NodeID":7,"Online":true}}]"#
        );
        let mut bytes = frame(&format!(
            r#"{{"Peers":[{{"ID":7}},{{"ID":8}}],"PeersChangedPatch":{changes}}}"#
        ));
        bytes.extend(frame(&format!(
            r#"{{"PeersChangedPatch":{changes},"OnlineChange":{{"8":true}}}}"#
        )));
        let mut updates = std::pin::pin!(approved_updates(&bytes));
        let Some(PeerUpdate::Full(full)) = updates.next().await.unwrap().peer_update else {
            panic!()
        };
        let Some(PeerUpdate::Delta { patch, .. }) = updates.next().await.unwrap().peer_update
        else {
            panic!()
        };
        let mut applied = full[0].clone();
        applied.node_key = ts_keys::NodeKeyPair::random().public;
        applied.node_key_expiry = None;
        for change in patch.iter().filter(|c| c.id == 7) {
            applied.apply_update(change);
        }
        for peer in [&full[0], &applied] {
            assert_eq!(peer.node_key, key);
            assert_eq!(peer.node_key_expiry, Some(Timestamp::UNIX_EPOCH));
        }
        assert!(patch.iter().any(|c| c.id == 8));
        assert_eq!(full[1].node_key_expiry, None);
    }

    #[tokio::test]
    async fn fresh_records_restore_ordered_deadline_updates() {
        // A replacement clears explicit expiry. Each subsequent patch
        // changes only the fields it supplies, in wire order.
        let mut bytes = frame(r#"{"Peers":[{"ID":7,"Expired":true}]}"#);
        bytes.extend(frame(
            r#"{
                "Peers":[{"ID":7,"Endpoints":["192.0.2.1:41641"]}],
                "PeersChangedPatch":[
                    {"NodeID":7,"KeyExpiry":"1970-01-01T00:00:00Z"},
                    {"NodeID":7,"Online":true},
                    {"NodeID":7,"KeyExpiry":"2099-01-01T00:00:00Z"}
                ]
            }"#,
        ));
        let mut updates = std::pin::pin!(approved_updates(&bytes));
        drop(updates.next().await.unwrap());
        let Some(PeerUpdate::Full(peers)) = updates.next().await.unwrap().peer_update else {
            panic!()
        };
        let peer = &peers[0];
        assert_eq!(
            peer.node_key_expiry,
            Some("2099-01-01T00:00:00Z".parse().unwrap())
        );
        assert_eq!(peer.status, ts_control::NodeStatus::Online);
        assert_eq!(
            peer.underlay_addresses,
            ["192.0.2.1:41641".parse::<std::net::SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn a_deadline_patch_cannot_clear_explicit_expiry() {
        let deadline = r#"{"PeersChangedPatch":[{"NodeID":7,"KeyExpiry":"2099-01-01T00:00:00Z"}]}"#;
        let mut bytes = frame(r#"{"Peers":[{"ID":7,"Expired":true}]}"#);
        bytes.extend(frame(r#"{"KeepAlive":true}"#));
        bytes.extend(frame(deadline));
        bytes.extend(frame(r#"{"PeersChanged":[{"ID":7,"Expired":false}]}"#));
        bytes.extend(frame(deadline));
        let mut updates = std::pin::pin!(approved_updates(&bytes));
        drop(updates.next().await.unwrap());
        drop(updates.next().await.unwrap());
        let Some(PeerUpdate::Delta { patch, .. }) = updates.next().await.unwrap().peer_update
        else {
            panic!()
        };
        assert_eq!(patch[0].node_key_expiry, Some(Timestamp::UNIX_EPOCH));
        drop(updates.next().await.unwrap());
        let Some(PeerUpdate::Delta { patch, .. }) = updates.next().await.unwrap().peer_update
        else {
            panic!()
        };
        assert_eq!(
            patch[0].node_key_expiry,
            Some("2099-01-01T00:00:00Z".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn interrupted_frames_and_bad_keepalives_do_not_revoke() {
        let mut truncated = frame(r#"{"Peers":[]}"#);
        truncated.pop();
        for bytes in [
            truncated,
            (MAX_FRAME + 1).to_le_bytes().to_vec(),
            frame(r#"{"KeepAlive":true,"Peers":[{"ID":7,"Expired":"bad"}]}"#),
            frame(r#"{"KeepAlive":true,"Peers":[{"ID":7,"KeyExpiry":"bad"}]}"#),
        ] {
            assert!(
                std::pin::pin!(map_stream(&bytes[..]))
                    .next()
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn undecodable_complete_frames_invalidate_the_delta_base() {
        for mut bytes in [
            frame(r#"{"Node":{"MachineAuthorized":false}}"#),
            frame(r#"{"Peers":[{"ID":1,"Expired":"true"}]}"#),
            frame(r#"{"Peers":[{"ID":1,"KeyExpiry":"invalid"}]}"#),
            frame(
                r#"{"PeersChangedPatch":[{"NodeID":7,"KeyExpiry":"1970-01-01T00:00:00Z","CapMap":{"https://example.org/a?b=1\u0026c=2":[]}}]}"#,
            ),
        ] {
            bytes.extend(frame(r#"{"PeersRemoved":[8]}"#));
            let mut stream = std::pin::pin!(map_stream(&bytes[..]));
            assert!(matches!(stream.next().await, Some(Err(LostSync))));
            assert!(stream.next().await.is_none());
        }
    }
}
