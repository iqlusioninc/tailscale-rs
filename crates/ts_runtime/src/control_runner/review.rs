//! Policy probes. Framed control streams feed the
//! production peer tracker, packet filter and two real WireGuard endpoints.
//! No credentials or network I/O. Red tests specify the desired denials.

use futures::StreamExt;
use serde_json::{Value, json};
use std::sync::Arc;
use ts_dataplane::{DataPlane, NetworkMap};
use ts_keys::{NodeKeyPair, NodeState};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, PeerId};

use crate::{Env, PeerTracker, Spawn};

fn packet(src: u8, port: u16) -> PacketMut {
    // IPv4 UDP to 100.64.0.2 with a one-byte payload.
    let mut b = vec![
        0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, src, 100, 64, 0, 2, 0x30, 0x39, 0, 0,
        0, 9, 0, 0, 65,
    ];
    b[22..24].copy_from_slice(&port.to_be_bytes());
    let mut sum = b[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u32::from(u16::from_be_bytes(*p)))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    b[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    b.into()
}

enum Change {
    PeerRestriction(&'static str, bool, bool),
    ControlTime(bool, bool),
    RequireLock,
    SelfApproval(Option<bool>, bool),
    None,
    Reconnect(super::Failure),
    Established(super::Failure),
    Reauthorize,
    Expire,
    RotateThenOnline,
    ExpireThenOnline,
    FullAndExpire,
    ExplicitThenFuture,
    FreshRecord,
    Session {
        named: bool,
        fresh: bool,
        mutations: Value,
        port: u16,
    },
}

async fn deliver(default_route: bool, allowed_src: u8, relay: bool, change: Change) -> Vec<u8> {
    let alice = NodeKeyPair::random();
    let state = NodeState::generate();
    let bob = state.node_keys.public;
    let (dp, _d, _s, _p) = ts_dataplane::async_tokio::DataPlane::new(state.node_keys.clone());
    let dp = Arc::new(dp);
    let env = Env::new(state);
    let tracker = PeerTracker::spawn((env.clone(), dp.clone(), 5.into()));

    let mut routes = vec!["100.64.0.1/32"];
    if default_route {
        routes.push("0.0.0.0/0");
    }
    let peer = json!({"ID":7,"StableID":"n7","Name":"a.example.","Key":alice.public.to_string(),
        "KeyExpiry":"2099-01-01T00:00:00Z","Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],"AllowedIPs":routes});
    let mut updates = vec![
        json!({"Node":{"ID":2,"StableID":"n2","Key":bob.to_string(),"MachineAuthorized":true,
           "Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"]},
        "Peers":[peer],
        "PacketFilter":[{"SrcIPs":[format!("100.64.0.{allowed_src}")],"IPProto":[17],
            "DstPorts":[{"IP":"100.64.0.2","Ports":{"First":2022,"Last":2022}}]}]}),
    ];
    let mut delay_replacement = false;
    let mut replacement = None;
    let expired = json!({"NodeID":7,"KeyExpiry":"1970-01-01T00:00:00Z"});
    let online = json!({"NodeID":7,"Online":true});
    let mut port = 2022;
    let mut split = 0;
    let reauthorize = matches!(change, Change::Reauthorize);
    let mut reconnect = None;
    let mut established = None;
    match change {
        Change::PeerRestriction(field, established, restore) => {
            let mut restricted = peer.clone();
            restricted[field] = json!(true);
            if established {
                updates.push(json!({"PeersChanged":[restricted]}));
                delay_replacement = true;
            } else {
                updates.push(json!({"Peers":[restricted]}));
                updates.push(json!({"PeersChangedPatch":[online]}));
                if restore {
                    updates.push(json!({"PeersChanged":[peer]}));
                }
            }
        }
        Change::ControlTime(local, keepalive) => {
            let end = jiff::Timestamp::now()
                .checked_add(std::time::Duration::from_secs(600))
                .unwrap()
                .to_string();
            if local {
                updates[0]["Node"]["KeyExpiry"] = json!(end);
            } else {
                updates[0]["Peers"][0]["KeyExpiry"] = json!(end);
            }
            if keepalive {
                updates.push(json!({"KeepAlive":true,"ControlTime":end}));
                delay_replacement = true;
            } else {
                updates[0]["ControlTime"] = json!(end);
                // An older clock sample and a fresh copy of the same node
                // cannot restore the expired grant.
                let mut older = updates[0].clone();
                older["ControlTime"] = json!(jiff::Timestamp::now().to_string());
                updates.push(older);
            }
        }
        Change::RequireLock => {
            updates.push(
                json!({"TKAInfo":{"Head":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}),
            );
            delay_replacement = true;
        }
        Change::Session {
            named,
            fresh,
            mutations,
            port: probe,
        } => {
            port = probe;
            if named {
                let rules = updates[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("PacketFilter")
                    .unwrap();
                updates[0]["PacketFilters"] = json!({"temporary": rules});
            }
            if fresh {
                split = updates.len();
                updates.push(json!({"KeepAlive":true}));
            }
            let mut next = json!({"Node": updates[0]["Node"], "Peers": [peer]});
            next.as_object_mut()
                .unwrap()
                .extend(mutations.as_object().unwrap().clone());
            updates.push(next);
        }
        Change::None => {}
        Change::SelfApproval(approval, after_handshake) => {
            let mut node = updates[0]["Node"].clone();
            if let Some(value) = approval {
                node["MachineAuthorized"] = json!(value);
            } else {
                node.as_object_mut().unwrap().remove("MachineAuthorized");
            }
            updates.push(json!({"Node": node}));
            delay_replacement = after_handshake;
        }
        Change::Reconnect(result) => reconnect = Some(result),
        Change::Established(result) => established = Some(result),
        Change::Reauthorize => {
            reconnect = Some(super::Failure::Pending(
                "https://invalid.invalid/login".parse().unwrap(),
            ))
        }
        Change::Expire => updates.push(json!({"PeersChangedPatch":[expired]})),
        Change::RotateThenOnline => updates.push(json!({"PeersChangedPatch":[
            {"NodeID":7,"Key":NodeKeyPair::random().public.to_string()},online]})),
        Change::ExpireThenOnline => updates.push(json!({"PeersChangedPatch":[expired,online]})),
        Change::FullAndExpire => {
            updates.push(json!({"Peers":[peer],"PeersChangedPatch":[expired]}))
        }
        Change::ExplicitThenFuture | Change::FreshRecord => {
            let mut denied = peer.clone();
            denied["Expired"] = Value::Bool(true);
            updates.push(json!({"PeersChanged":[denied]}));
            updates.push(
                json!({"PeersChangedPatch":[{"NodeID":7,"KeyExpiry":"2099-01-01T00:00:00Z"}]}),
            );
            if matches!(change, Change::FreshRecord) {
                updates.push(json!({"PeersChanged":[peer]}));
            }
        }
    }

    let mut id = None;
    for frames in [&updates[..split], &updates[split..]] {
        if frames.is_empty() {
            continue;
        }
        let mut bytes = Vec::new();
        for v in frames {
            let frame = serde_json::to_vec(v).unwrap();
            bytes.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_le_bytes());
            bytes.extend(frame);
        }
        let mut stream = std::pin::pin!(super::map_updates(Arc::new(()), &bytes[..]));
        for (index, _) in frames.iter().enumerate() {
            let update = stream.next().await.unwrap();
            if delay_replacement && index + 1 == frames.len() {
                replacement = Some(update);
                continue;
            }
            tracker
                .ask(super::MapCommand::Apply(update, None))
                .await
                .unwrap();
            // Remember the original path even if a later frame on
            // this same stream removes the peer before the handshake.
            let txn = env
                .kv_store()
                .begin_ro_transaction(crate::peer_tracker::KV_OWNER);
            if let Some((peer_id, _)) = txn.Peers.into_iter().next() {
                id = Some(*peer_id);
            }
        }
        assert!(stream.next().await.is_none());
    }
    let mut id = id.expect("first map includes the peer");

    if let Some(failure) = reconnect {
        use super::{Failure, RegState};
        let offline = matches!(failure, Failure::Unavailable(_));
        let interactive = matches!(failure, Failure::Pending(_));
        let mut state = RegState::NotRegistered {
            pending_auth_requests: Vec::new(),
        };
        state.refusal(&tracker, failure).await.unwrap();
        assert_eq!(matches!(state, RegState::NotRegistered { .. }), offline);
        assert_eq!(matches!(state, RegState::AuthRequired(_)), interactive);
        // No sleep or bus flush between the decision and the check.
        assert_eq!(
            env.kv_store()
                .begin_ro_transaction(crate::peer_tracker::KV_OWNER)
                .Peers
                .get(&id)
                .is_some(),
            offline
        );
    }

    if reauthorize {
        // A complete map in the next session can authorize the node again.
        let frame = serde_json::to_vec(&updates[0]).unwrap();
        let mut wire = u32::try_from(frame.len()).unwrap().to_le_bytes().to_vec();
        wire.extend(frame);
        let mut stream = std::pin::pin!(super::map_updates(Arc::new(()), &wire[..]));
        tracker
            .ask(super::MapCommand::Apply(stream.next().await.unwrap(), None))
            .await
            .unwrap();
        let txn = env
            .kv_store()
            .begin_ro_transaction(crate::peer_tracker::KV_OWNER);
        let new_id = *txn.Peers.into_iter().next().unwrap().0;
        assert_ne!(id, new_id);
        id = new_id;
    }
    let Some(Exchange {
        mut a,
        to_a,
        to_b,
        mut received,
    }) = first_packet(&dp, id, alice, bob, relay, port).await
    else {
        return Vec::new();
    };
    if established.is_some() || replacement.is_some() {
        // Prove that data has crossed this session before the decision.
        // The next packet uses the same tunnel, without a new handshake.
        assert_eq!(
            received
                .values()
                .flatten()
                .map(|p| p[15])
                .collect::<Vec<_>>(),
            [1]
        );
        if let Some(update) = replacement {
            tracker
                .ask(super::MapCommand::Apply(update, None))
                .await
                .unwrap();
        } else if let Some(failure) = established {
            let mut state = super::RegState::NotRegistered {
                pending_auth_requests: Vec::new(),
            };
            state.refusal(&tracker, failure).await.unwrap();
        }
        let data = a
            .process_outbound(vec![packet(1, port)])
            .to_peers
            .remove(&(5.into(), to_b))
            .unwrap();
        received = dp
            .inner()
            .await
            .process_inbound(4.into(), &to_a, data)
            .to_local;
    }
    received.into_values().flatten().map(|p| p[15]).collect()
}

pub(super) struct Exchange {
    a: DataPlane,
    to_a: DynEndpoint,
    to_b: DynEndpoint,
    pub(super) received: ts_dataplane::overlay_router::inbound::Result,
}

// Also exercise the packet boundary after the HTTP/2 control actor retires.
pub(super) async fn first_packet(
    dp: &ts_dataplane::async_tokio::DataPlane,
    id: PeerId,
    alice: NodeKeyPair,
    bob: ts_keys::NodePublicKey,
    relay: bool,
    port: u16,
) -> Option<Exchange> {
    // Only the simulated remote controls its source. The receiver uses
    // the real control-plane route and a rule for exactly one source IP.
    let mut a = DataPlane::new(alice.clone());
    let mut m = NetworkMap::new(
        ["100.64.0.0/24".parse().unwrap()],
        4.into(),
        None,
        Arc::new(ts_packetfilter::DropAllFilter),
    );
    m.add_peer(PeerId(50), bob, None, ["100.64.0.2/32".parse().unwrap()]);
    a.install(m);
    let to_a = if relay {
        DynEndpoint::derp(alice.public)
    } else {
        DynEndpoint::udp("192.0.2.1:41641".parse().unwrap())
    };
    let to_b = if relay {
        DynEndpoint::derp(bob)
    } else {
        DynEndpoint::udp("192.0.2.2:41641".parse().unwrap())
    };
    a.ur_out.table.insert(PeerId(50), (5.into(), to_b.clone()));
    dp.inner()
        .await
        .ur_out
        .table
        .insert(id, (4.into(), to_a.clone()));
    let hello = a
        .process_outbound(vec![packet(1, port), packet(2, port), packet(9, port)])
        .to_peers
        .remove(&(5.into(), to_b.clone()))
        .unwrap();
    let answer = dp
        .inner()
        .await
        .process_inbound(4.into(), &to_a, hello)
        .to_peers
        .remove(&(4.into(), to_a.clone()))?;
    let data = a
        .process_inbound(5.into(), &to_b, answer)
        .to_peers
        .remove(&(5.into(), to_b.clone()))
        .unwrap();
    let received = dp
        .inner()
        .await
        .process_inbound(4.into(), &to_a, data)
        .to_local;
    Some(Exchange {
        a,
        to_a,
        to_b,
        received,
    })
}

#[tokio::test]
async fn positive_and_negative_controls() {
    assert_eq!(deliver(false, 1, false, Change::None).await, [1]);
    assert_eq!(deliver(false, 1, true, Change::None).await, [1]);
    assert!(deliver(false, 2, false, Change::None).await.is_empty());
    assert!(deliver(false, 1, false, Change::Expire).await.is_empty());
    assert_eq!(deliver(false, 1, false, Change::FreshRecord).await, [1]);
}
#[tokio::test]
async fn rotation_survives_an_online_change() {
    assert!(
        deliver(false, 1, false, Change::RotateThenOnline)
            .await
            .is_empty()
    );
}
#[tokio::test]
async fn expiry_survives_an_online_change() {
    assert!(
        deliver(false, 1, false, Change::ExpireThenOnline)
            .await
            .is_empty()
    );
}
#[tokio::test]
async fn expiry_follows_a_full_list() {
    assert!(
        deliver(false, 1, false, Change::FullAndExpire)
            .await
            .is_empty()
    );
}
#[tokio::test]
async fn a_new_deadline_does_not_revoke_the_expired_flag() {
    assert!(
        deliver(false, 1, false, Change::ExplicitThenFuture)
            .await
            .is_empty()
    );
}
#[tokio::test]
async fn default_route_never_owns_local_identity() {
    let direct = deliver(true, 2, false, Change::None).await;
    let relay = deliver(true, 2, true, Change::None).await;
    assert_eq!((direct, relay), (vec![], vec![]));
}
#[tokio::test]
async fn default_route_does_not_grant_an_unassigned_tailnet_identity() {
    let direct = deliver(true, 9, false, Change::None).await;
    let relay = deliver(true, 9, true, Change::None).await;
    assert_eq!((direct, relay), (vec![], vec![]));
}

#[tokio::test]
async fn filters_are_scoped_to_one_control_session() {
    let dns = json!({"PacketFilters": {"only-dns": [{
        "SrcIPs": ["100.64.0.1"], "IPProto": [17],
        "DstPorts": [{"IP": "100.64.0.2", "Ports": {"First": 53, "Last": 53}}]
    }]}});
    for relay in [false, true] {
        for named in [false, true] {
            for (fresh, mutations, port, want) in [
                // A full Peers list alone does not start a new session.
                (false, json!({}), 2022, vec![1]),
                (false, dns.clone(), 2022, vec![1]),
                (
                    false,
                    json!({"KeepAlive":true,"PacketFilters":{"*":null}}),
                    2022,
                    vec![1],
                ),
                (true, dns.clone(), 2022, vec![]),
                (true, dns.clone(), 53, vec![1]),
                (true, json!({}), 2022, vec![]),
                (true, json!({"PacketFilter":[]}), 2022, vec![]),
                (true, json!({"PacketFilters":{"*":null}}), 2022, vec![]),
            ] {
                let got = deliver(
                    false,
                    1,
                    relay,
                    Change::Session {
                        named,
                        fresh,
                        mutations: mutations.clone(),
                        port,
                    },
                )
                .await;
                assert_eq!(
                    got, want,
                    "relay={relay} named={named} fresh={fresh} port={port} map={mutations}"
                );
            }
        }
    }
}

#[tokio::test]
async fn partial_first_map_cannot_reuse_nodes() {
    for relay in [false, true] {
        for mut mutations in [
            json!({"Node": null}),
            json!({"Peers": null}),
            json!({"Peers": null, "OnlineChange": {"7": true}}),
        ] {
            // Even an explicit new allow rule needs both nodes in its stream.
            mutations["PacketFilter"] = json!([{
                "SrcIPs":["100.64.0.1"], "IPProto":[17],
                "DstPorts":[{"IP":"100.64.0.2","Ports":{"First":2022,"Last":2022}}]
            }]);
            let got = deliver(
                false,
                1,
                relay,
                Change::Session {
                    named: false,
                    fresh: true,
                    mutations,
                    port: 2022,
                },
            )
            .await;
            assert!(got.is_empty());
        }
    }
}

#[tokio::test]
async fn registration_refusal_withdraws_the_previous_map() {
    use super::Failure;
    for relay in [false, true] {
        assert_eq!(deliver(false, 1, relay, Change::Reauthorize).await, [1]);
        for failure in [
            Failure::Rejected,
            Failure::Pending("https://invalid.invalid/login".parse().unwrap()),
        ] {
            assert!(
                deliver(false, 1, relay, Change::Reconnect(failure))
                    .await
                    .is_empty()
            );
        }
        assert_eq!(
            deliver(
                false,
                1,
                relay,
                Change::Reconnect(Failure::Unavailable(None))
            )
            .await,
            [1]
        );
    }
}

#[tokio::test]
async fn established_tunnel_tracks_the_registration_decision() {
    use super::Failure;
    for relay in [false, true] {
        for failure in [
            Failure::Rejected,
            Failure::Pending("https://invalid.invalid/login".parse().unwrap()),
            Failure::Unavailable(None),
        ] {
            let offline = matches!(failure, Failure::Unavailable(_));
            let packets = deliver(false, 1, relay, Change::Established(failure)).await;
            assert_eq!(packets, if offline { vec![1] } else { vec![] });
        }
    }
}

#[tokio::test]
async fn self_replacement_requires_machine_approval() {
    // The entire self node is present. Go omits MachineAuthorized when false.
    // A delta without Node is different and must retain the existing approval.
    let mut failures = Vec::new();
    for relay in [false, true] {
        for established in [false, true] {
            for status in [Some(true), Some(false), None] {
                let delivered =
                    deliver(false, 1, relay, Change::SelfApproval(status, established)).await;
                if status == Some(true) {
                    assert_eq!(delivered, [1]);
                } else if !delivered.is_empty() {
                    failures.push((relay, established, status));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "delivered after loss of machine approval (relay, established, authorization) {failures:?}"
    );
}

#[tokio::test]
async fn peer_restrictions_override_a_matching_rule() {
    let mut admitted = Vec::new();
    for relay in [false, true] {
        for field in ["IsJailed", "UnsignedPeerAPIOnly"] {
            for established in [false, true] {
                let change = Change::PeerRestriction(field, established, false);
                if !deliver(false, 1, relay, change).await.is_empty() {
                    admitted.push((field, relay, established));
                }
            }
            let restored = Change::PeerRestriction(field, false, true);
            assert_eq!(deliver(false, 1, relay, restored).await, [1]);
        }
    }
    assert!(
        admitted.is_empty(),
        "delivered (restriction, relay, established) {admitted:?}"
    );
}

#[tokio::test]
async fn a_slow_local_clock_cannot_extend_a_known_deadline() {
    let mut admitted = Vec::new();
    for local in [false, true] {
        for keepalive in [false, true] {
            let change = Change::ControlTime(local, keepalive);
            if !deliver(false, 1, false, change).await.is_empty() {
                admitted.push((local, keepalive));
            }
        }
    }
    assert!(
        admitted.is_empty(),
        "delivered (local deadline, keepalive) {admitted:?}"
    );
}

#[tokio::test]
async fn enabling_tailnet_lock_withdraws_unsigned_access() {
    assert!(
        deliver(false, 1, false, Change::RequireLock)
            .await
            .is_empty()
    );
}
