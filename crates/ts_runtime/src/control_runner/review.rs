//! Policy probes. All control frames go through one stream, then the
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

fn packet(src: u8) -> PacketMut {
    // IPv4 UDP to 100.64.0.2:2022 with a one-byte payload.
    let mut b = vec![
        0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, src, 100, 64, 0, 2, 0x30, 0x39, 7,
        230, 0, 9, 0, 0, 65,
    ];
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
    None,
    Expire,
    RotateThenOnline,
    ExpireThenOnline,
    FullAndExpire,
    ExplicitThenFuture,
    FreshRecord,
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
    let mut updates = vec![json!({"Node":{"ID":2,"StableID":"n2","Key":bob.to_string(),
           "Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"]},
        "Peers":[peer],
        "PacketFilter":[{"SrcIPs":[format!("100.64.0.{allowed_src}")],"IPProto":[17],
            "DstPorts":[{"IP":"100.64.0.2","Ports":{"First":2022,"Last":2022}}]}]})];
    let expired = json!({"NodeID":7,"KeyExpiry":"1970-01-01T00:00:00Z"});
    let online = json!({"NodeID":7,"Online":true});
    match change {
        Change::None => {}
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

    let mut bytes = Vec::new();
    for v in &updates {
        let frame = serde_json::to_vec(v).unwrap();
        bytes.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_le_bytes());
        bytes.extend(frame);
    }
    let mut stream = std::pin::pin!(super::expiry::map_stream(&bytes[..]));
    for _ in &updates {
        tracker
            .ask(Arc::new(stream.next().await.unwrap()))
            .await
            .unwrap();
    }
    let id = *env
        .kv_store()
        .begin_ro_transaction(crate::peer_tracker::KV_OWNER)
        .Peers
        .into_iter()
        .next()
        .unwrap()
        .0;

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
        .process_outbound(vec![packet(1), packet(2), packet(9)])
        .to_peers
        .remove(&(5.into(), to_b.clone()))
        .unwrap();
    let Some(answer) = dp
        .inner()
        .await
        .process_inbound(4.into(), &to_a, hello)
        .to_peers
        .remove(&(4.into(), to_a.clone()))
    else {
        return Vec::new();
    };
    let data = a
        .process_inbound(5.into(), &to_b, answer)
        .to_peers
        .remove(&(5.into(), to_b))
        .unwrap();
    let received = dp
        .inner()
        .await
        .process_inbound(4.into(), &to_a, data)
        .to_local;
    received.into_values().flatten().map(|p| p[15]).collect()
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
