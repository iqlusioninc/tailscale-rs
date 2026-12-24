//! Bind each outgoing IP packet to the overlay when smoltcp constructs it.
//!
//! A byte pipe between the IP device and the overlay would delay the
//! authority check until a second task picked up the bytes. Reserve space
//! directly in the bounded overlay queue and build the packet in its slot.

use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use futures::future::BoxFuture;
use netstack::{
    netcore::AsyncWakeDevice,
    smoltcp::{
        phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium},
        time::Instant,
    },
};
use tokio::sync::OwnedMutexGuard;
use ts_dataplane::async_tokio::{OverlayPermit, OverlayTx, Rx, ToOverlay};
use ts_packet::PacketMut;
use ts_transport::OverlayTransportId;

pub(super) struct OverlayDevice {
    id: OverlayTransportId,
    mtu: usize,
    tx: OverlayTx,
    rx: OwnedMutexGuard<Rx<ToOverlay>>,
    batch: std::vec::IntoIter<PacketMut>,
    slot: Option<OverlayPermit>,
    waiting: Option<BoxFuture<'static, Option<OverlayPermit>>>,
}

impl OverlayDevice {
    pub(super) fn new(
        id: OverlayTransportId,
        mtu: usize,
        tx: OverlayTx,
        rx: OwnedMutexGuard<Rx<ToOverlay>>,
    ) -> Self {
        Self {
            id,
            mtu,
            tx,
            rx,
            batch: Default::default(),
            slot: None,
            waiting: None,
        }
    }
}

impl AsyncWakeDevice for OverlayDevice {
    fn poll_tx(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let dev = self.get_mut();
        // Readiness promises that the next transmit will obtain a token.
        // Hold capacity across polls, without binding any packet yet.
        if dev.slot.is_none() && dev.waiting.is_none() {
            dev.slot = dev.tx.try_reserve();
            if dev.slot.is_none() {
                dev.waiting = Some(Box::pin(dev.tx.reserve()));
            }
        }
        if let Some(waiting) = &mut dev.waiting {
            dev.slot = ready!(waiting.as_mut().poll(cx));
            dev.waiting = None;
        }
        // When the data plane closes, the actor's separate closure
        // notification terminates the task.
        if dev.slot.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn poll_rx(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // A receive token must come with space for a possible reply.
        // Keep the next packet intact while waiting for that space.
        while self.batch.len() == 0 {
            let Some(batch) = ready!(self.rx.poll_recv(cx)) else {
                return Poll::Pending;
            };
            self.batch = batch.into_iter();
        }
        self.poll_tx(cx)
    }
}

impl phy::Device for OverlayDevice {
    type RxToken<'a> = Inbound;
    type TxToken<'a> = Outbound;

    fn receive(&mut self, now: Instant) -> Option<(Inbound, Outbound)> {
        // A synchronous caller may skip the readiness check. In that
        // case take only what is already available, without waiting.
        while self.batch.len() == 0 {
            self.batch = self.rx.try_recv().ok()?.into_iter();
        }
        let reply = self.transmit(now)?;
        Some((Inbound(self.batch.next()?), reply))
    }

    fn transmit(&mut self, _: Instant) -> Option<Outbound> {
        // smoltcp can emit several packets after a single readiness check.
        let slot = self.slot.take().or_else(|| self.tx.try_reserve())?;
        Some(Outbound(self.id, slot))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }
}

pub(super) struct Inbound(PacketMut);

impl phy::RxToken for Inbound {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0.as_ref())
    }
}

pub(super) struct Outbound(OverlayTransportId, OverlayPermit);

impl phy::TxToken for Outbound {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.1.send_with(|| {
            let mut packet = PacketMut::new(len);
            let result = f(packet.as_mut());
            ((self.0, vec![packet]), result)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{future::poll_fn, sync::Arc};

    use netstack::smoltcp::phy::{Device, RxToken, TxToken};
    use tokio::sync::{Mutex, mpsc};
    use ts_dataplane::async_tokio::DataPlane;
    use ts_keys::NodeState;

    use super::*;

    #[tokio::test]
    async fn receive_waits_for_reply_capacity_and_keeps_batch_order() {
        let (plane, _disco, _stun, _activity) = DataPlane::new(NodeState::generate().node_keys);
        let (id, tx, _down) = plane.new_overlay_transport().await;
        let (feed, rx) = mpsc::unbounded_channel();
        let rx = Arc::new(Mutex::new(rx)).lock_owned().await;
        let mut device = OverlayDevice::new(id, 1280, tx.clone(), rx);

        // Fill the outbound queue, then make input ready. A wakeup must
        // follow when a reply slot becomes available, even with no more I/O.
        let mut held: Vec<_> = std::iter::from_fn(|| tx.try_reserve()).collect();
        feed.send(vec![PacketMut::new(1), PacketMut::new(2)])
            .unwrap();
        {
            let mut next = tokio_test::task::spawn(poll_fn(|cx| Pin::new(&mut device).poll_rx(cx)));
            assert!(next.poll().is_pending());
            drop(held.pop().unwrap());
            assert!(next.is_woken());
            assert!(next.poll().is_ready());
        }

        // A competing sender cannot steal the slot promised by poll_rx.
        assert!(tx.try_reserve().is_none());
        let (first, unused) = device.receive(Instant::ZERO).unwrap();
        assert_eq!(first.consume(|buf| buf.len()), 1);
        drop(unused);
        let (second, reply) = device.receive(Instant::ZERO).unwrap();
        assert_eq!(second.consume(|buf| buf.len()), 2);
        assert_eq!(reply.consume(3, |buf| buf.len()), 3);
        assert!(device.transmit(Instant::ZERO).is_none());
    }
}
