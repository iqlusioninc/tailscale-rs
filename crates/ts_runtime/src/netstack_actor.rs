use std::sync::Arc;

use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message},
};
use netstack::{
    HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::sync::Mutex;
use ts_dataplane::async_tokio::{OverlayTx, Rx, ToOverlay};
use ts_transport::OverlayTransportId;

use crate::{Error, env::Env, task::Task};

mod device;
#[cfg(test)]
mod roundtrip;

pub struct NetstackActor {
    channel: Channel,
}

impl kameo::Actor for NetstackActor {
    type Args = (
        Env,
        netstack::netcore::Config,
        OverlayTransportId,
        OverlayTx,
        Arc<Mutex<Rx<ToOverlay>>>,
    );
    type Error = Error;

    async fn on_start(
        (env, config, id, netstack_up, netstack_down): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        // The supervised task owns the receiver until cancellation. Its
        // replacement can then take over the same channel on restart.
        let dev = device::OverlayDevice::new(
            id,
            config.mtu,
            netstack_up.clone(),
            netstack_down.lock_owned().await,
        );
        let mut netstack = netstack::Netstack::new(dev, config);
        let channel = netstack.command_channel();

        Task::spawn_link(&slf, async move {
            tokio::select! {
                () = netstack.run_tokio() => {},
                () = netstack_up.closed() => tracing::warn!("overlay shut down"),
            }
        })
        .await;

        env.register(None, &slf).await?;

        Ok(Self { channel })
    }
}

/// Get a netstack command channel.
#[derive(Debug, Copy, Clone)]
pub struct GetChannel;

impl Message<GetChannel> for NetstackActor {
    type Reply = (Channel,);

    async fn handle(
        &mut self,
        _: GetChannel,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        (self.channel.clone(),)
    }
}

impl Message<Arc<ts_control::StateUpdate>> for NetstackActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(self_node) = &msg.node else {
            return;
        };

        tracing::debug!(new_tailnet_ips = ?self_node.tailnet_address);

        if let Err(e) = self
            .channel
            .set_ips([
                self_node.tailnet_address.ipv4.addr().into(),
                self_node.tailnet_address.ipv6.addr().into(),
            ])
            .await
        {
            tracing::error!(error = %e, "setting netstack ips");
        }
    }
}
