//! The packet processing dataplane, as a tokio task.

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    ops::{Deref, DerefMut},
    sync::{Arc, atomic::AtomicU32},
};

use tokio::sync::{Mutex, mpsc, watch};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

use crate::{InboundResult, OutboundResult, generation::Generation, underlay_router};

// NOTE(npry): this used to have unique types for each queue, but the names got confusing due to
// having to think about the cartesian product of PacketType x QueueDirection x Network
// (this is a "sender handle for receive packets on the overlay", vs. "receive handle for sender
// packets on the overlay", etc.). It wasn't always clear to distinguish what referred to the
// channel direction (sender/receiver) and what referred to the actual traffic kind (packets
// received _from_ the underlay are different from packets sent _to_ the underlay). So now we name
// the packet type here (to/from overlay/underlay) and use separate helper types to make the channel
// directions easier to name.

/// Packet batches sent to an overlay.
pub type ToOverlay = Vec<PacketMut>;
/// Packet batches received from an overlay.
pub type FromOverlay = (OverlayTransportId, Vec<PacketMut>);

// The SDK sends one packet per batch. Reserve room before smoltcp builds it
// so congestion can stop the producer without staging unbound plaintext.
const OVERLAY_CAPACITY: usize = 256;

struct Pending {
    generation: Generation,
    batch: FromOverlay,
}

/// Bounded input to the data plane. An opaque allocation identifies one
/// uninterrupted assignment of outbound addresses, keys, and deadlines.
/// Queues hold only that identity, never a copy of the old network map.
#[derive(Clone, Debug)]
pub struct OverlayTx {
    tx: mpsc::Sender<Pending>,
    current: watch::Sender<Generation>,
}

/// Space for one batch. An idle reservation carries no authority to send.
pub struct OverlayPermit {
    slot: mpsc::OwnedPermit<Pending>,
    current: watch::Sender<Generation>,
}

impl OverlayTx {
    /// Wait until the data plane stops accepting packets.
    pub async fn closed(&self) {
        self.tx.closed().await;
    }

    /// Enqueue a batch without waiting. A full channel returns the batch.
    pub fn send(&self, batch: FromOverlay) -> Result<(), mpsc::error::TrySendError<FromOverlay>> {
        use mpsc::error::TrySendError::{Closed, Full};
        let generation = self.current.borrow().clone();
        self.tx
            .try_send(Pending { generation, batch })
            .map_err(|err| match err {
                Full(p) => Full(p.batch),
                Closed(p) => Closed(p.batch),
            })
    }

    /// Try to reserve a slot for a synchronous packet producer.
    pub fn try_reserve(&self) -> Option<OverlayPermit> {
        Some(OverlayPermit {
            slot: self.tx.clone().try_reserve_owned().ok()?,
            current: self.current.clone(),
        })
    }

    /// Wait for queue space or shutdown without polling a timer.
    pub fn reserve(&self) -> impl Future<Output = Option<OverlayPermit>> + Send + 'static {
        let Self { tx, current } = self.clone();
        async move {
            Some(OverlayPermit {
                slot: tx.reserve_owned().await.ok()?,
                current,
            })
        }
    }
}

impl OverlayPermit {
    /// Capture the generation before writing any plaintext. If the map
    /// changes inside the producer, the consumer will reject the batch.
    pub fn send_with<R>(self, build: impl FnOnce() -> (FromOverlay, R)) -> R {
        let generation = self.current.borrow().clone();
        let (batch, result) = build();
        self.slot.send(Pending { generation, batch });
        result
    }
}

/// Packet batches sent to an underlay.
pub type ToUnderlay = (DynEndpoint, Vec<PacketMut>);
/// Packet batches received from an underlay.
pub type FromUnderlay = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);

/// A batch of disco packets received from an underlay transport.
pub type DiscoBatch = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);
/// A batch of stun packets received from an underlay transport.
pub type StunBatch = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);

/// Hashset where membership indicates that a peer has had activity recently and we should run
/// path discovery.
pub type ActivePeers = Arc<HashSet<PeerId>>;

/// Shorthand for a sender channel.
pub type Tx<T> = mpsc::UnboundedSender<T>;

/// Shorthand for a receiver channel.
pub type Rx<T> = mpsc::UnboundedReceiver<T>;

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    core_state: Mutex<CoreState>,
    poll_state: Mutex<PollState>,

    transports_changed: tokio::sync::Notify,

    // These are the senders handed out in new_*_transport, just held here so we can clone them, we
    // never send to them.
    underlay_down: Tx<FromUnderlay>,
    overlay_up: OverlayTx,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,
}

struct CoreState {
    /// The synchronous core of the data plane.
    sync: crate::DataPlane,

    /// Queues to write packets to overlay transports.
    overlay_transports: HashMap<OverlayTransportId, Tx<ToOverlay>>,
    /// Queues to write packets to underlay transports.
    underlay_transports: HashMap<UnderlayTransportId, Tx<ToUnderlay>>,

    /// Send handle for disco packets received from underlays.
    disco_out: Tx<DiscoBatch>,
    /// Send handle for stun packets received from underlays.
    stun_out: Tx<StunBatch>,

    /// Send handle for peer activity changes.
    peer_activity_out: watch::Sender<ActivePeers>,
}

/// State that must be held during async polling.
struct PollState {
    /// Queue for packets entering the data plane ("coming down") from overlay transports.
    from_overlay: mpsc::Receiver<Pending>,
    /// Queue for packets entering the data plane ("coming up") from underlay transports.
    from_underlay: Rx<FromUnderlay>,
}

impl DataPlane {
    /// Create a new data plane for a wireguard node key.
    ///
    /// The caller must configure overlay/underlay output queues for the data plane to be useful,
    /// otherwise all it can do is drop packets.
    ///
    /// The second and third elements of the return tuple are output queues for disco and
    /// STUN messages, respectively. The fourth element represents the set of peers with recent
    /// outgoing traffic, as tracked by the dataplane.
    pub fn new(
        my_key: NodeKeyPair,
    ) -> (
        Self,
        Rx<DiscoBatch>,
        Rx<StunBatch>,
        watch::Receiver<ActivePeers>,
    ) {
        let (tx, overlay_down) = mpsc::channel(OVERLAY_CAPACITY);
        let (underlay_down, underlay_up) = mpsc::unbounded_channel();

        let (disco_tx, disco_rx) = mpsc::unbounded_channel();
        let (stun_tx, stun_rx) = mpsc::unbounded_channel();
        let (peer_tx, peer_rx) = watch::channel(Default::default());

        let sync = crate::DataPlane::new(my_key);
        let overlay_up = OverlayTx {
            tx,
            current: watch::Sender::new(sync.outbound_generation.clone()),
        };

        let dp = Self {
            underlay_down,
            overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),

            transports_changed: tokio::sync::Notify::new(),

            core_state: Mutex::new(CoreState {
                sync,
                stun_out: stun_tx,
                disco_out: disco_tx,
                peer_activity_out: peer_tx,
                overlay_transports: Default::default(),
                underlay_transports: Default::default(),
            }),

            poll_state: Mutex::new(PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
            }),
        };

        (dp, disco_rx, stun_rx, peer_rx)
    }

    /// Allocate a new underlay transport.
    ///
    /// The channels handed back are for an underlay to receive messages from the dataplane
    /// (`ToUnderlay`) and send messages to the dataplane (`FromUnderlay`).
    pub async fn new_underlay_transport(
        &self,
    ) -> (UnderlayTransportId, Rx<ToUnderlay>, Tx<FromUnderlay>) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::unbounded_channel();

        {
            let mut rest = self.core_state.lock().await;
            rest.underlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_waiters();

        (id, rx, self.underlay_down.clone())
    }

    /// Allocate a new overlay transport.
    ///
    /// The channels handed back are for an overlay to send messages to the dataplane
    /// (`FromOverlay`) and receive messages from the dataplane (`ToOverlay`).
    pub async fn new_overlay_transport(&self) -> (OverlayTransportId, OverlayTx, Rx<ToOverlay>) {
        let id = self
            .next_overlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::unbounded_channel();

        {
            let mut rest = self.core_state.lock().await;
            rest.overlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_waiters();

        (id, self.overlay_up.clone(), rx)
    }

    /// Send packets directly to an underlay transport by id.
    ///
    /// This is typically used to bypass the routing layer in order to directly send e.g. disco
    /// packets.
    pub async fn send_underlay(
        &self,
        underlay_transport_id: UnderlayTransportId,
        ep: DynEndpoint,
        buf: Vec<PacketMut>,
    ) -> bool {
        let state = self.core_state.lock().await;
        let Some(transport) = state.underlay_transports.get(&underlay_transport_id) else {
            return false;
        };

        transport.send((ep, buf)).is_ok()
    }

    /// Run the data plane forever, moving packets from the input queues to output queues.
    pub async fn run(&self) -> Infallible {
        loop {
            self.step().await;
        }
    }

    /// Run the data plane for a single step.
    #[tracing::instrument(skip_all)]
    pub async fn step(&self) {
        enum SelectResult {
            OverlayDown(Pending),
            UnderlayUp(FromUnderlay),
            TransportsChanged,
            Event,
        }

        // process in two phases:
        //
        // - SELECT: wait for underlying i/o or timer to make progress: don't lock the
        //      user-modifiable (core) state. self.transports_changed is used to break out of this
        //      state if the caller changes the underlying transports
        // - UPDATE: lock the user-modifiable state and actually write out the packets produced
        //      in the SELECT phase (if any)
        //
        // designed this way to ensure that users can add and remove transports at any time without
        // having to wait for the network or a timer to make progress (which may never happen)

        let select_result = {
            let next_event = {
                let state = self.core_state.lock().await;
                state.sync.next_event()
            };

            let mut poll_state = self.poll_state.lock().await;

            let PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
                ..
            } = &mut *poll_state;

            tokio::select! {
                overlay_pkts = overlay_down.recv() => {
                    SelectResult::OverlayDown(overlay_pkts.unwrap())
                }

                underlay_pkts = underlay_up.recv() => {
                    let (id, ep, underlay_pkts) = underlay_pkts.unwrap();
                    tracing::trace!(underlay_id = ?id, from_ep = ?ep, n_underlay_pkts = underlay_pkts.len());

                    SelectResult::UnderlayUp((id, ep, underlay_pkts))
                }

                _ = self.transports_changed.notified() => {
                    tracing::trace!("transports changed");

                    SelectResult::TransportsChanged
                }

                _ = option_sleep_until(next_event.map(Into::into)) => {
                    tracing::trace!("event");

                    SelectResult::Event
                }
            }
        };

        let mut core = self.core_state.lock().await;

        // To avoid cloning the active peer map repeatedly to compare it against the last state,
        // compare the length before and after processing packets. It can only grow unless a GC ran
        // (in process_events), so in all other cases no length change means no change at all.
        let active_peer_count = core.sync.active_peers.len();
        let mut possible_gc = false;

        let (to_peers, to_local) = match select_result {
            SelectResult::OverlayDown(Pending {
                generation,
                batch: (_, overlay_down),
            }) => {
                // Dequeue and dispatch straddle the core lock. Compare here,
                // under that lock, then route and enforce the current time.
                if !core.sync.outbound_generation.admits(&generation) {
                    return;
                }
                let OutboundResult { to_peers, loopback } =
                    core.sync.process_outbound(overlay_down);

                (Some(to_peers), Some(loopback))
            }
            SelectResult::UnderlayUp((underlay_id, ep, pkts)) => {
                let InboundResult {
                    to_local,
                    to_peers,
                    disco,
                    stun,
                } = core.sync.process_inbound(underlay_id, &ep, pkts);

                if !disco.is_empty()
                    && core
                        .disco_out
                        .send((underlay_id, ep.clone(), disco))
                        .is_err()
                {
                    tracing::warn!("disco packets dropped: no receiver");
                }

                if !stun.is_empty() && core.stun_out.send((underlay_id, ep, stun)).is_err() {
                    tracing::warn!("stun packets dropped: no receiver");
                }

                (Some(to_peers), Some(to_local))
            }
            SelectResult::Event => {
                let to_peers = core.sync.process_events();
                possible_gc = true;

                (Some(to_peers), None)
            }
            SelectResult::TransportsChanged => (None, None),
        };

        if possible_gc || core.sync.active_peers.len() != active_peer_count {
            // only consider membership in the map for whether the peer should be considered
            // active, time-based expiration is only enforced by gc.
            let new_active_peers = core
                .sync
                .active_peers
                .keys()
                .copied()
                .collect::<HashSet<_>>();

            core.peer_activity_out.send_if_modified(|cur| {
                if &new_active_peers == cur.as_ref() {
                    tracing::trace!("no active peers change");
                    return false;
                }

                tracing::trace!("active peers updated");

                *cur = Arc::new(new_active_peers);
                true
            });
        }

        if let Some(to_peers) = to_peers {
            write_to_underlay(&core, to_peers).await;
        }

        if let Some(to_local) = to_local {
            write_to_overlay(&core, to_local).await;
        }
    }

    /// Apply an ordered control update under the packet-processing lock.
    /// A new credential deadline can precede the current sleep. A stored
    /// notification also covers an update between deadline lookup and wait.
    pub async fn update<R>(&self, apply: impl FnOnce(&mut crate::DataPlane) -> R) -> R {
        let result = apply(&mut *self.inner().await);
        self.transports_changed.notify_one();
        result
    }

    /// Get a mutable reference to the inner [`crate::DataPlane`].
    ///
    /// Primarily intended for mutating the routing tables.
    ///
    /// The returned value is a mutex guard, so limit how long it's held.
    pub async fn inner(&self) -> impl DerefMut<Target = crate::DataPlane> {
        CoreGuard {
            core: self.core_state.lock().await,
            current: &self.overlay_up.current,
        }
    }
}

// Publish the generation before unlocking, including for direct users of
// inner(). A concurrent producer can only capture the old generation (then
// fail closed at dispatch) or the one belonging to this complete update.
struct CoreGuard<'a> {
    core: tokio::sync::MutexGuard<'a, CoreState>,
    current: &'a watch::Sender<Generation>,
}

impl Deref for CoreGuard<'_> {
    type Target = crate::DataPlane;
    fn deref(&self) -> &Self::Target {
        &self.core.sync
    }
}

impl DerefMut for CoreGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.core.sync
    }
}

impl Drop for CoreGuard<'_> {
    fn drop(&mut self) {
        let next = &self.core.sync.outbound_generation;
        if !next.admits(&self.current.borrow()) {
            self.current.send_replace(next.clone());
        }
    }
}

async fn write_to_overlay(slf: &CoreState, packets: HashMap<OverlayTransportId, Vec<PacketMut>>) {
    for (id, packets) in packets {
        if let Some(queue) = slf.overlay_transports.get(&id) {
            tracing::trace!(overlay_id = ?id, n_packets = packets.len(), "overlay packets");
            queue.send(packets).unwrap();
        }
    }
}

async fn write_to_underlay(slf: &CoreState, packets: underlay_router::outbound::Result) {
    for ((tid, endpoint), packets) in packets {
        tracing::trace!(underlay_id = ?tid, ?endpoint, n_packets = packets.len(), "underlay data packets");

        if let Some(queue) = slf.underlay_transports.get(&tid) {
            queue.send((endpoint, packets)).unwrap();
        }
    }
}

async fn option_sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => core::future::pending().await,
    }
}
