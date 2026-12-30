use bytes::{Bytes, BytesMut};
use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_disco_protocol::{MessageType, Ping, Pong};
use ts_keys::{DiscoKeyPair, DiscoPublicKey};
use ts_transport::DynEndpoint;
use ts_util::fmt::IterFmt;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::{dataplane::IncomingDiscoMsg, env::Env};

pub struct Disco {
    env: Env,
}

impl kameo::Actor for Disco {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<IncomingDiscoMsg>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self { env })
    }
}

#[derive(Clone)]
pub struct SendDisco {
    pub buf: Bytes,
    pub ep: DynEndpoint,
}

impl Message<IncomingDiscoMsg> for Disco {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(ty = ?msg.packet.get().ty(), sender = ?msg.sender))]
    async fn handle(&mut self, msg: IncomingDiscoMsg, _ctx: &mut Context<Self, Self::Reply>) {
        let pkt = msg.packet.get();

        match pkt.ty() {
            Some(MessageType::CallMeMaybe) => {
                if !msg.sender.is_disco_coordinator() {
                    tracing::warn!("call me maybe received but from non-derp endpoint");
                    return;
                };

                let Some(cmm) = pkt.as_msg::<ts_disco_protocol::CallMeMaybe>() else {
                    return;
                };

                for ep in &cmm.endpoints {
                    let addr = ep.socket_addr();
                    let ep = DynEndpoint::udp(ep.socket_addr());

                    let tx_id = rand::random();

                    let buf = Self::mk_pkt::<Ping>(
                        Ping::size_with_padding(0),
                        &self.env.keys.disco_keys,
                        pkt.sender_pubkey(),
                        |ping| {
                            ping.node_key = self.env.keys.node_keys.public;
                            ping.tx_id = tx_id;
                        },
                    );

                    tracing::debug!(
                        %addr,
                        ?ep,
                        tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&tx_id)),
                        "sent callmemaybe response ping"
                    );

                    self.env
                        .publish_noretain(SendDisco {
                            buf: buf.clone(),
                            ep,
                        })
                        .await
                        .unwrap();
                }
            }
            Some(MessageType::Ping) => {
                let Some(ping) = pkt.as_msg::<Ping>() else {
                    return;
                };
                tracing::debug!(?ping, "got ping");

                let Some(sender) = msg.sender.as_udp() else {
                    tracing::warn!(?ping, "ping is from non-udp peer, bail");
                    return;
                };

                let buf = Self::mk_pkt::<Pong>(
                    Pong::size(),
                    &self.env.keys.disco_keys,
                    pkt.sender_pubkey(),
                    |pong| {
                        pong.tx_id = ping.tx_id;
                        pong.src = sender.into();
                    },
                );

                self.env
                    .publish_noretain(SendDisco {
                        buf,
                        ep: msg.sender,
                    })
                    .await
                    .unwrap();
            }
            Some(MessageType::Pong) => {
                // ignore, handled by path discovery
            }
            Some(_ty) => {
                tracing::trace!("unhandled disco type");
            }
            None => {
                tracing::warn!("unknown disco type");
            }
        }
    }
}

impl Disco {
    pub fn mk_pkt<Msg>(
        payload_size: usize,
        disco_keys: &DiscoKeyPair,
        rcpt_key: &DiscoPublicKey,
        f: impl FnOnce(&mut Msg),
    ) -> Bytes
    where
        Msg: ?Sized
            + ts_disco_protocol::Message
            + Immutable
            + TryFromBytes
            + IntoBytes
            + KnownLayout,
    {
        let msg_size = ts_disco_protocol::Packet::size_for_message(payload_size);
        let mut buf = BytesMut::zeroed(msg_size);

        let resp = ts_disco_protocol::Packet::init_from_bytes::<Msg>(&mut buf, f).unwrap();

        resp.encrypt_in_place(&disco_keys.private, rcpt_key, rand::random())
            .unwrap();

        buf.freeze()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spawn;
    use ts_disco_protocol::{Packet, Plaintext};
    use ts_keys::NodeState;
    use zerocopy::FromBytes;

    // Version zero permits reading the discriminator even when a legacy
    // ping omits its node key, or an endpoint list has a partial entry.
    #[derive(Immutable, FromBytes, IntoBytes, KnownLayout)]
    #[repr(transparent)]
    struct LegacyPing([u8; 12]);
    impl ts_disco_protocol::Message for LegacyPing {
        const TYPE: MessageType = MessageType::Ping;
    }

    #[derive(Immutable, FromBytes, IntoBytes, KnownLayout)]
    #[repr(transparent)]
    struct PartialOffer(u8);
    impl ts_disco_protocol::Message for PartialOffer {
        const TYPE: MessageType = MessageType::CallMeMaybe;
    }

    fn decrypted(bytes: Bytes, local: &NodeState, sender: DynEndpoint) -> IncomingDiscoMsg {
        let mut buf = ts_packet::PacketMut::from(bytes.as_ref());
        Packet::from_encrypted_bytes_mut(&mut buf)
            .unwrap()
            .decrypt_in_place(&local.disco_keys.private)
            .unwrap();
        let packet = yoke::Yoke::try_attach_to_cart(buf.freeze(), |b| {
            Packet::<Plaintext>::ref_from_bytes(b).map_err(|_| ())
        })
        .unwrap();
        IncomingDiscoMsg {
            transport: 1.into(),
            sender,
            packet,
        }
    }

    #[tokio::test]
    async fn a_short_ping_does_not_kill_discovery() {
        let env = Env::new(NodeState::generate());
        let remote = NodeState::generate();
        let bytes = Disco::mk_pkt::<LegacyPing>(
            12,
            &remote.disco_keys,
            &env.keys.disco_keys.public,
            |_| {},
        );
        let packet = decrypted(
            bytes,
            &env.keys,
            DynEndpoint::udp("192.0.2.1:41641".parse().unwrap()),
        );
        assert_eq!(packet.packet.get().ty(), Some(MessageType::Ping));
        assert!(packet.packet.get().as_msg::<Ping>().is_none());
        let disco = Disco::spawn(env);
        disco.ask(packet).await.unwrap();
    }

    #[tokio::test]
    async fn a_partial_endpoint_does_not_kill_discovery() {
        let env = Env::new(NodeState::generate());
        let remote = NodeState::generate();
        let bytes = Disco::mk_pkt::<PartialOffer>(
            1,
            &remote.disco_keys,
            &env.keys.disco_keys.public,
            |_| {},
        );
        let packet = decrypted(bytes, &env.keys, DynEndpoint::derp(remote.node_keys.public));
        assert_eq!(packet.packet.get().ty(), Some(MessageType::CallMeMaybe));
        assert!(
            packet
                .packet
                .get()
                .as_msg::<ts_disco_protocol::CallMeMaybe>()
                .is_none()
        );
        let disco = Disco::spawn(env);
        disco.ask(packet).await.unwrap();
    }
}
