use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
};

use futures_util::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message, StreamMessage},
};
use ts_dataplane::async_tokio::{
    ActivePeers, DiscoBatch, FromUnderlay, OverlayTx, Rx, StunBatch, ToOverlay, ToUnderlay, Tx,
};
use ts_disco_protocol::{CallMeMaybe, MessageType, Packet, Ping, Plaintext, Pong};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, UnderlayTransportId};
use zerocopy::FromBytes;

use crate::{Error, Task, env::Env, route_updater::PeerRouteUpdate};

pub struct DataplaneActor {
    dataplane: Arc<ts_dataplane::async_tokio::DataPlane>,
    env: Env,
}

#[kameo::messages]
impl DataplaneActor {
    #[message]
    pub async fn new_overlay_transport(
        &self,
    ) -> (
        OverlayTransportId,
        OverlayTx,
        Rx<ToOverlay>,
        Arc<ts_dataplane::async_tokio::DataPlane>,
    ) {
        let (id, tx, rx) = self.dataplane.new_overlay_transport().await;
        (id, tx, rx, self.dataplane.clone())
    }

    #[message]
    pub async fn new_underlay_transport(
        &self,
    ) -> (UnderlayTransportId, Rx<ToUnderlay>, Tx<FromUnderlay>) {
        self.dataplane.new_underlay_transport().await
    }

    /// Send a message directly to an underlay transport, bypassing the routing layer.
    #[message]
    pub async fn send_underlay(
        &self,
        underlay_id: UnderlayTransportId,
        endpoint: DynEndpoint,
        bufs: Vec<PacketMut>,
    ) -> bool {
        self.dataplane
            .send_underlay(underlay_id, endpoint, bufs)
            .await
    }
}

pub type DiscoPacket = yoke::Yoke<&'static Packet<Plaintext>, ts_packet::Packet>;

#[derive(Clone)]
pub struct IncomingDiscoMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub packet: DiscoPacket,
}

impl Debug for IncomingDiscoMsg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.packet.get().fmt(f)
    }
}

impl AsRef<Packet<Plaintext>> for IncomingDiscoMsg {
    fn as_ref(&self) -> &Packet<Plaintext> {
        self.packet.get()
    }
}

const DISCO_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("discovery admission");

impl DataplaneActor {
    // Decryption identifies a discovery key. Check its association with
    // a current node before publishing to either discovery consumer.
    async fn admit_disco(&self, msg: &IncomingDiscoMsg) -> bool {
        let packet = msg.packet.get();
        let claimed = match (packet.ty(), msg.sender.as_udp(), msg.sender.as_derp()) {
            (Some(MessageType::Ping), Some(_), _) => {
                let Some(ping) = packet.as_msg::<Ping>() else {
                    return false;
                };
                Some(ping.node_key)
            }
            (Some(MessageType::CallMeMaybe), _, Some(node))
                if packet.as_msg::<CallMeMaybe>().is_some() =>
            {
                Some(node)
            }
            // Pongs carry no node key. Only the actor holding the
            // outstanding transaction can use this as a probe result.
            (Some(MessageType::Pong), Some(_), _) if packet.as_msg::<Pong>().is_some() => None,
            _ => return false,
        };

        // PeerTracker commits the index and the tunnels under this lock.
        // More than one node can have the same discovery key.
        let core = self.dataplane.inner().await;
        let txn = self.env.kv_store().begin_ro_transaction(DISCO_OWNER);
        txn.Peers
            .indexes()
            .disco_key
            .with(packet.sender_pubkey(), |mut rows| {
                Iterator::any(&mut rows, |(id, node)| {
                    claimed.is_none_or(|key| key == node.node_key)
                        && core.has_live_peer(*id, node.node_key)
                })
            })
            .unwrap_or(false)
    }
}

struct DiscoInternal(DiscoBatch);

#[derive(Debug, Clone)]
#[expect(dead_code)]
pub struct IncomingStunMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub pkt: ts_packet::Packet,
}

struct StunInternal(StunBatch);

impl kameo::Actor for DataplaneActor {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (dataplane, disco, stun, active_peers) =
            ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());

        let dataplane = Arc::new(dataplane);

        slf.attach_stream(
            tokio_stream::wrappers::UnboundedReceiverStream::new(disco).map(DiscoInternal),
            (),
            (),
        );

        slf.attach_stream(
            tokio_stream::wrappers::UnboundedReceiverStream::new(stun).map(StunInternal),
            (),
            (),
        );

        slf.attach_stream(
            tokio_stream::wrappers::WatchStream::new(active_peers),
            (),
            (),
        );

        env.subscribe::<PeerRouteUpdate>(&slf).await?;

        let task_dataplane = dataplane.clone();

        Task::spawn_link(&slf, async move {
            task_dataplane.run().await;
        })
        .await;

        tracing::trace!("dataplane running");
        env.register(None, &slf).await?;

        Ok(Self { dataplane, env })
    }
}

impl Message<StreamMessage<DiscoInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<DiscoInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (transport_id, ep, bufs) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for mut buf in bufs {
            let pkt = tracing::debug_span!(
                "disco_ingest",
                ?transport_id,
                ?ep,
                sender_disco = tracing::field::Empty
            )
            .in_scope::<_, Option<IncomingDiscoMsg>>(|| {
                let pkt = Packet::from_encrypted_bytes_mut(buf.as_mut()).ok()?;
                tracing::Span::current()
                    .record("sender_disco", tracing::field::display(pkt.sender_pubkey()));

                // A public header can reject work cheaply, never authorize it.
                // Release the read transaction before doing any decryption.
                let known = self
                    .env
                    .kv_store()
                    .begin_ro_transaction(DISCO_OWNER)
                    .Peers
                    .indexes()
                    .disco_key
                    .with(pkt.sender_pubkey(), |rows| rows.next().is_some())
                    .unwrap_or(false);
                if !known {
                    return None;
                }
                pkt.decrypt_in_place(&self.env.keys.disco_keys.private)
                    .ok()?;

                let pkt = yoke::Yoke::<&'static Packet<Plaintext>, _>::try_attach_to_cart(
                    buf.freeze(),
                    |buf| Packet::<Plaintext>::ref_from_bytes(buf).map_err(|_| ()),
                )
                .ok()?;

                let pkt = IncomingDiscoMsg {
                    transport: transport_id,
                    sender: ep.clone(),
                    packet: pkt,
                };

                tracing::trace!(?pkt, "decrypted disco message");

                Some(pkt)
            });

            if let Some(pkt) = pkt
                && self.admit_disco(&pkt).await
            {
                self.env.publish_noretain(pkt).await.unwrap();
            }
        }
    }
}

impl Message<StreamMessage<StunInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<StunInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (transport_id, ep, pkts) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for pkt in pkts {
            self.env
                .publish_noretain(IncomingStunMsg {
                    transport: transport_id,
                    pkt: pkt.freeze(),
                    sender: ep.clone(),
                })
                .await
                .unwrap();
        }
    }
}

impl Message<StreamMessage<ActivePeers, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<ActivePeers, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let peers = match msg {
            StreamMessage::Next(pkt) => pkt,
            StreamMessage::Finished(_) => {
                // TODO(npry): apply to all stream msg handlers
                tracing::warn!("active peers stream died, killing dataplane");
                ctx.stop();
                return;
            }
            StreamMessage::Started(_) => {
                return;
            }
        };

        tracing::debug!(active_peers = ?peers, "new active_peers");

        self.env.publish(peers).await.unwrap();
    }
}

impl Message<PeerRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!("applying peer route update");

        let dp = &mut *self.dataplane.inner().await;

        dp.ur_out.table = msg.inner.underlay_routes.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PeerTracker, control_runner::map_updates, disco::Disco, peer_tracker::MapCommand,
        retained_bus::Publish,
    };
    use serde_json::json;
    use ts_keys::NodeState;

    #[derive(Default, kameo::Actor)]
    struct Inbox(usize);

    impl Message<IncomingDiscoMsg> for Inbox {
        type Reply = ();
        async fn handle(&mut self, _: IncomingDiscoMsg, _: &mut Context<Self, ()>) {
            self.0 += 1;
        }
    }

    #[kameo::messages]
    impl Inbox {
        #[message]
        fn take_count(&mut self) -> usize {
            std::mem::take(&mut self.0)
        }
    }

    #[tokio::test]
    async fn discovery_requires_a_live_pair_of_node_and_disco_keys() {
        let env = Env::new(NodeState::generate());
        let actor = DataplaneActor::spawn(env.clone());
        let (overlay, _tx, _rx, core) = actor.ask(NewOverlayTransport).await.unwrap();
        let tracker = PeerTracker::spawn((env.clone(), core, overlay));
        let inbox = Inbox::spawn_default();
        env.subscribe::<IncomingDiscoMsg>(&inbox).await.unwrap();

        let alice = NodeState::generate();
        let bob = NodeState::generate();
        let udp = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
        let relay = DynEndpoint::derp(alice.node_keys.public);
        let target = &env.keys.disco_keys.public;
        let ping = |who: &NodeState, claimed: &NodeState| {
            Disco::mk_pkt::<Ping>(
                Ping::size_with_padding(0),
                &who.disco_keys,
                target,
                |ping| {
                    ping.node_key = claimed.node_keys.public;
                },
            )
        };
        let offer = |who: &NodeState| {
            Disco::mk_pkt::<CallMeMaybe>(
                CallMeMaybe::size_for_endpoint_count(1),
                &who.disco_keys,
                target,
                |list| {
                    list.endpoints[0] = udp.as_udp().unwrap().into();
                },
            )
        };
        let count = async |sender: &DynEndpoint, bytes: bytes::Bytes| {
            let batch = DiscoInternal((
                1.into(),
                sender.clone(),
                vec![PacketMut::from(bytes.as_ref())],
            ));
            actor.ask(StreamMessage::Next(batch)).await.unwrap();
            // Drain the bus before reading the receiving actor's mailbox.
            env.bus.ask(Publish::unretained(())).await.unwrap();
            inbox.ask(TakeCount).await.unwrap()
        };
        let install = async |expired: bool| {
            let node = |id: u8, keys: &NodeState| {
                json!({
                    "ID":id, "StableID":format!("n{id}"), "MachineAuthorized":true,
                    "Addresses":[format!("100.64.0.{id}/32"),format!("fd7a:115c:a1e0::{id}/128")],
                    "Key":keys.node_keys.public.to_string(), "DiscoKey":keys.disco_keys.public.to_string(),
                    "Expired":expired && id == 1,
                })
            };
            let frame = json!({"Node":node(3,&env.keys), "Peers":[node(1,&alice), node(2,&bob)]})
                .to_string();
            let mut buf = (frame.len() as u32).to_le_bytes().to_vec();
            buf.extend_from_slice(frame.as_bytes());
            let update = std::pin::pin!(map_updates(Arc::new(()), &buf[..]))
                .next()
                .await
                .unwrap();
            tracker.ask(MapCommand::Apply(update, None)).await.unwrap();
        };

        let before = count(&udp, ping(&alice, &alice)).await;
        install(false).await;
        assert_eq!(count(&udp, ping(&alice, &alice)).await, 1);
        assert_eq!(count(&relay, offer(&alice)).await, 1);
        let wrong_node = count(&udp, ping(&alice, &bob)).await;
        let wrong_relay = count(&relay, offer(&bob)).await;
        let wrong_path = count(&udp, offer(&alice)).await;
        install(true).await;
        let expired = count(&udp, ping(&alice, &alice)).await;
        assert_eq!(
            [before, wrong_node, wrong_relay, wrong_path, expired],
            [0; 5]
        );
    }
}
