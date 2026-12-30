//! Decode control maps without losing per-peer restrictions or clock samples.
//!
//! This stands in for `ts_control::client::map_stream` 0.8.1, which drops
//! `MachineAuthorized` and `Expired`, keeps only the last patch per node on
//! deltas and none on full lists, never times out, and fails the whole map on
//! one JSON string escape (see [`lend`](super::lend)). The wire types and their
//! conversions are upstream's. Retire it once upstream does all of the above.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::Duration,
};

use bumpalo::Bump;
use futures::{Stream, stream};
use jiff::Timestamp;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use ts_control::{
    FilterUpdate, Node, NodeId, NodeStatus, NodeUpdate, PeerUpdate, StateUpdate, convert_derp_map,
};
use ts_control_serde::MapResponse;
use ts_dataplane::PeerAccess;
use ts_packetfilter_state::rules_to_pf;

use super::lend;

// Match the Go client's wire limit in control/controlclient/direct.go.
const MAX_FRAME: u32 = 256 << 20;

/// Go's `watchdogTimeout`. The map request asks for keepalives, so this much
/// silence, whether before the response or within a frame, means the session
/// is dead.
pub(super) const WATCHDOG: Duration = Duration::from_secs(120);

/// The deadline of a record control declares `Expired`, whatever its
/// `KeyExpiry` says. Unlike Go's year-one zero time, the epoch is a deadline.
const EXPIRED: Timestamp = Timestamp::UNIX_EPOCH;

/// A failed frame never supplies data that could be installed as a map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MapFailure {
    MachineDenied,
    UnsupportedTailnetLock,
    LostSync,
}

use MapFailure::{LostSync, MachineDenied};

/// Preserve facts which ts_control 0.8.1 drops during conversion. Every
/// complete peer record has a decision, even if both flags were omitted.
/// A sparse patch has no decision and keeps the one on the installed peer.
#[derive(Debug)]
pub(crate) struct Frame {
    pub(crate) update: StateUpdate,
    pub(crate) access: HashMap<NodeId, PeerAccess>,
    pub(crate) control_time: Option<Timestamp>,
}

/// What decides local approval, read alone when the rest of a map cannot be.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Approval {
    keep_alive: Option<bool>,
    node: Option<ApprovalNode>,
}

#[derive(Deserialize)]
struct ApprovalNode {
    #[serde(rename = "MachineAuthorized")]
    machine_authorized: Option<bool>,
}

/// Decode one complete map, tracking which records control declared expired.
/// `None` is an unreadable keepalive: it ends the stream and says nothing
/// about the map.
fn decode(json: &[u8], expired: &mut HashSet<NodeId>) -> Option<Result<Frame, MapFailure>> {
    let arena = Bump::new();
    let mut map = match lend::from_slice::<MapResponse>(json, &arena) {
        Ok(map) => map,
        Err(error) => {
            // A peer field can fail typed decoding even in valid Go JSON.
            // Check local approval independently on this slow path.
            let failure = match serde_json::from_slice::<Approval>(json) {
                Ok(Approval {
                    keep_alive: Some(true),
                    ..
                }) => return None,
                Ok(Approval {
                    node: Some(node), ..
                }) if node.machine_authorized != Some(true) => MachineDenied,
                // A complete update was lost, so the previous map is no
                // longer a reliable base, even for offline use.
                _ => LostSync,
            };
            // The message can quote the map, which is not ours to log.
            tracing::error!(kind = ?error.classify(), column = error.column(), ?failure, "unreadable map");
            return Some(Err(failure));
        }
    };

    let control_time = map.control_time;
    let mut access = HashMap::new();
    let ping = map.ping_request.take();
    let pop_browser_url = map.pop_browser_url.and_then(|url| url.parse().ok());
    // A keepalive can carry a clock sample, a ping or a browser request.
    // It cannot change the map or explicit expiry flags.
    if map.keep_alive == Some(true) {
        return Some(Ok(Frame {
            control_time,
            access,
            update: StateUpdate {
                derp: None,
                node: None,
                peer_update: None,
                ping,
                packetfilter: None,
                pop_browser_url,
                dial_plan: None,
            },
        }));
    }

    // A missing Node leaves the existing self record unchanged. When control
    // replaces it, Go omits MachineAuthorized for false. Only explicit
    // approval on the replacement suffices.
    if map.node.as_ref().is_some_and(|n| !n.machine_authorized) {
        return Some(Err(MachineDenied));
    }
    // This SDK cannot verify Tailnet Lock signatures. Do not accept
    // traffic on the strength of an unsigned map once lock is required.
    if map.tka_info.as_ref().is_some_and(|info| !info.disabled) {
        tracing::error!("Tailnet Lock is enabled but unsupported by this SDK");
        return Some(Err(MapFailure::UnsupportedTailnetLock));
    }
    let node = map.node.as_ref().map(|wire| {
        let mut node = Node::from(wire);
        if wire.expired {
            node.node_key_expiry = Some(EXPIRED);
        }
        node
    });

    let packetfilter = packet_filter(&map);
    let changes = map.peers_changed_patch.unwrap_or_default();
    // `Expired` and `KeyExpiry` are independent. Only a new complete record,
    // or removal, clears an explicit expiry.
    let mut records = |wire: &[ts_control_serde::Node<'_>], expired: &mut HashSet<NodeId>| {
        wire.iter()
            .map(|wire| {
                access.insert(
                    wire.id,
                    PeerAccess::from_control(wire.is_jailed, wire.unsigned_peer_api_only),
                );
                if wire.expired {
                    expired.insert(wire.id);
                } else {
                    expired.remove(&wire.id);
                }
                Node::from(wire)
            })
            .collect::<Vec<_>>()
    };
    let expire = |nodes: &mut [Node], expired: &HashSet<NodeId>| {
        for node in nodes.iter_mut().filter(|n| expired.contains(&n.id)) {
            node.node_key_expiry = Some(EXPIRED);
        }
    };

    let peer_update = if let Some(full) = &map.peers {
        expired.clear();
        let mut nodes = records(full, expired);
        // Patches follow Peers even when both arrive in one frame.
        if !changes.is_empty() {
            let mut by_id: HashMap<_, _> = nodes.iter_mut().map(|n| (n.id, n)).collect();
            for change in &changes {
                if let Some(node) = by_id.get_mut(&change.node_id) {
                    node.apply_update(&change.into());
                }
            }
        }
        expire(&mut nodes, expired);
        Some(PeerUpdate::Full(nodes))
    } else {
        let remove = map.peers_removed.unwrap_or_default();
        for id in &remove {
            expired.remove(id);
        }
        let changed = map.peers_changed.unwrap_or_default();
        let mut upsert = records(&changed, expired);
        expire(&mut upsert, expired);

        let mut status = BTreeMap::new();
        for (id, seen) in map.peer_seen_change {
            status.insert(
                id,
                match seen {
                    true => NodeStatus::new(Some(false), None),
                    false => NodeStatus::Unknown,
                },
            );
        }
        for (id, online) in map.online_change {
            status.insert(id, NodeStatus::new(Some(online), None));
        }
        // A patch replaces the coarse status entry for its node. The patches
        // themselves stay in wire order, so that e.g. Online cannot discard
        // an earlier key rotation.
        for change in &changes {
            status.remove(&change.node_id);
        }
        let mut patch: Vec<_> = status
            .into_iter()
            .map(|(id, status)| NodeUpdate {
                id,
                status,
                ..Default::default()
            })
            .chain(changes.iter().map(NodeUpdate::from))
            .collect();
        for change in patch.iter_mut().filter(|c| expired.contains(&c.id)) {
            change.node_key_expiry = Some(EXPIRED);
        }

        (!remove.is_empty() || !upsert.is_empty() || !patch.is_empty()).then_some(
            PeerUpdate::Delta {
                patch,
                upsert,
                remove,
            },
        )
    };

    Some(Ok(Frame {
        control_time,
        access,
        update: StateUpdate {
            derp: map.derp_map.as_ref().map(|d| convert_derp_map(d).collect()),
            node,
            peer_update,
            ping,
            packetfilter,
            pop_browser_url,
            dial_plan: map.control_dial_plan.map(Into::into),
        },
    }))
}

/// As `ts_control`'s private function of the same name.
fn packet_filter(map: &MapResponse<'_>) -> Option<FilterUpdate> {
    if map.packet_filter.is_none() && map.packet_filters.is_empty() {
        return None;
    }
    Some((
        map.packet_filter
            .as_ref()
            .map(|rules| rules_to_pf(rules).collect()),
        map.packet_filters
            .iter()
            .map(|(name, rules)| {
                let rules = rules.as_ref().map(|rules| rules_to_pf(rules).collect());
                (name.to_string(), rules)
            })
            .collect(),
    ))
}

/// Read one frame. The buffer grows only as bytes arrive, whatever length is
/// advertised.
async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let len = reader.read_u32_le().await.ok()?;
    if len > MAX_FRAME {
        tracing::error!(len, "oversized control frame");
        return None;
    }
    let mut frame = Vec::new();
    let n = reader
        .take(u64::from(len))
        .read_to_end(&mut frame)
        .await
        .ok()?;
    (n == len as usize).then_some(frame)
}

/// Decode complete frames until the stream ends, goes silent, or fails. A
/// partial frame is never published.
pub(super) fn map_stream(
    reader: impl AsyncRead + Unpin,
) -> impl Stream<Item = Result<Frame, MapFailure>> {
    let state = Some((reader, HashSet::new()));
    stream::unfold(state, async |state| {
        let (mut reader, mut expired) = state?;
        let frame = tokio::time::timeout(WATCHDOG, read_frame(&mut reader))
            .await
            .inspect_err(|_| tracing::warn!("control map stream timed out"))
            .ok()??;
        match decode(&frame, &mut expired)? {
            Ok(update) => Some((Ok(update), Some((reader, expired)))),
            Err(failure) => Some((Err(failure), None)),
        }
    })
}

#[cfg(test)]
mod tests {
    use futures::StreamExt;

    use super::*;

    fn frame(json: &str) -> Vec<u8> {
        let mut bytes = (json.len() as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(json.as_bytes());
        bytes
    }

    #[test]
    fn only_an_enabled_lock_in_a_map_requires_verification() {
        let mut expired = HashSet::new();
        for msg in [
            br#"{}"#.as_slice(),
            br#"{"TKAInfo":{"Disabled":true}}"#,
            br#"{"KeepAlive":true,"TKAInfo":{"Disabled":false}}"#,
        ] {
            assert!(matches!(decode(msg, &mut expired), Some(Ok(_))));
        }
        assert!(matches!(
            decode(br#"{"TKAInfo":{}}"#, &mut expired),
            Some(Err(MapFailure::UnsupportedTailnetLock))
        ));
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
        let first = updates.next().await.unwrap().unwrap().update;
        assert_eq!(first.node.unwrap().node_key_expiry, None);
        for _ in 0..3 {
            let delta = updates.next().await.unwrap().unwrap().update;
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
            frame(r#"{"Node":{"MachineAuthorized":false}}"#),
        ] {
            let mut updates = std::pin::pin!(map_stream(&bytes[..]));
            assert!(matches!(updates.next().await, Some(Err(MachineDenied))));
            assert!(updates.next().await.is_none());
        }
    }

    fn approved_updates(bytes: &[u8]) -> impl Stream<Item = StateUpdate> {
        map_stream(bytes).map(|frame| frame.expect("unexpected machine denial").update)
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
        let expired = Some(EXPIRED);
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
            assert_eq!(peer.node_key_expiry, Some(EXPIRED));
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
        assert_eq!(patch[0].node_key_expiry, Some(EXPIRED));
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
    async fn escaped_strings_decode_wherever_control_puts_them() {
        // Go escapes `&`, `<` and `>` by default, and quotes and controls must
        // be escaped by any encoder.
        let bytes = frame(
            r#"{
            "Node":{"ID":1,"MachineAuthorized":true,"Name":"a\u0026b.example.",
                    "Hostinfo":{"Hostname":"Tom \u0026 \"Jerry\""}},
            "Peers":[{"ID":7,"StableID":"n\u0026","Name":"p\u003cq.example.",
                      "Tags":["tag:a\u0026b"],
                      "CapMap":{"https://example.org/?a=1\u0026b=\"2\"":["\u0026"]}}],
            "UserProfiles":[{"ID":1,"DisplayName":"Tom \u0026 \"Jerry\"\n"}],
            "PacketFilter":[{"SrcIPs":["cap:https://example.org/a\u0026b"],
                             "DstPorts":[{"IP":"100.64.0.2","Ports":{"First":22,"Last":22}}]},
                            {"SrcIPs":["100.64.0.1"],
                             "CapGrant":[{"Dsts":["100.64.0.2/32"],
                                          "CapMap":{"https://example.org/?x\u0026y":["\u003e"]}}]}],
            "Health":["a \"quoted\" warning"]
        }"#,
        );
        let update = std::pin::pin!(approved_updates(&bytes))
            .next()
            .await
            .unwrap();
        assert_eq!(update.node.unwrap().hostname, "a&b");
        let Some(PeerUpdate::Full(peers)) = update.peer_update else {
            panic!()
        };
        assert_eq!(peers[0].stable_id.0, "n&");
        assert_eq!(peers[0].hostname, "p<q");
        assert_eq!(peers[0].tags, ["tag:a&b"]);
        let capability = r#"https://example.org/?a=1&b="2""#;
        // Capability values are raw JSON, which stays as control sent it.
        assert_eq!(peers[0].node_capabilities[capability], [r#""\u0026""#]);
        let rules = update.packetfilter.unwrap().0.unwrap();
        assert_eq!(rules[0].src.caps, ["https://example.org/a&b"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_stream_ends() {
        let (_server, client) = tokio::io::duplex(64);
        let started = tokio::time::Instant::now();
        assert!(std::pin::pin!(map_stream(client)).next().await.is_none());
        assert_eq!(started.elapsed(), WATCHDOG);
    }

    #[tokio::test]
    async fn undecodable_complete_frames_invalidate_the_delta_base() {
        for mut bytes in [
            frame(r#"{"Peers":[{"ID":1,"Expired":"true"}]}"#),
            frame(r#"{"Peers":[{"ID":1,"KeyExpiry":"invalid"}]}"#),
            frame(r#"{"PeersRemoved":["7"]}"#),
            frame(r#"{"Peers":[]} trailing"#),
            frame("not a map"),
        ] {
            bytes.extend(frame(r#"{"PeersRemoved":[8]}"#));
            let mut stream = std::pin::pin!(map_stream(&bytes[..]));
            assert!(matches!(stream.next().await, Some(Err(LostSync))));
            assert!(stream.next().await.is_none());
        }
    }
}
