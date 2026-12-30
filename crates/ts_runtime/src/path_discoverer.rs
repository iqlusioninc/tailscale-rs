//! Peer path discovery agent.
//!
//! [`PathDiscoverer`] is the top-level supervisor responsible for creating [`PeerPd`] actors in
//! response to [`ActivePeers`] updates (one [`PeerPd`] per peer we are trying to perform path
//! discovery for). As a reminder, [`ActivePeers`] is the set of peers (tracked and published by the
//! dataplane) that have recent _outgoing_ traffic (this node is trying to send packets to the
//! peer). Peers not part of the [`ActivePeers`] set have no retained path information.
//!
//! [`PeerPd`]'s job is to generate disco traffic to attempt to reach the peer through an avenue
//! other than DERP. Currently, this means probing for UDP connectivity by measuring RTT of a disco
//! ping/pong. A `CallMeMaybe` message is sent to the peer before pings go out to attempt to get it
//! to open a reverse path. Once a path is found, it's published to the bus and interested actors
//! may consume it -- most importantly, the route updater will update the underlay route table to
//! use the discovered path, meaning that dataplane traffic will begin using it. If more than one
//! path is found, the path with the lowest RTT latency is selected and published as the best path
//! for this peer.
//!
//! [`PeerPd`]s attempt to perform path discovery immediately on startup and on a repeating time
//! interval thereafter. Currently, the timeout period for ping responses _is_ this interval
//! (`PROBE_PERIOD`). After each interval, the in-flight state is wiped and a new set of
//! `CallMeMaybe` and `Ping` messages go out; hence, if pongs take more time than the interval to
//! come back, the [`PeerPd`] will never record them.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message},
    supervision::RestartPolicy,
};
use kameo_actors::scheduler::SetInterval;
use smol_str::SmolStr;
use tokio::time::MissedTickBehavior;
use ts_dataplane::async_tokio::ActivePeers;
use ts_disco_protocol::{CallMeMaybe, Ping, Pong};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_util::fmt::IterFmt;

use crate::{
    Error,
    dataplane::IncomingDiscoMsg,
    direct::NewEndpoints,
    disco::{Disco, SendDisco},
    env::Env,
    peer_tracker::PeerState,
};

/// Top-level actor responsible for coordinating path discovery for peers.
///
/// Spawns per-peer child actors to handle discovery, then aggregates and debounces results.
pub struct PathDiscoverer {
    active_peers: ActivePeers,
    best_paths: BestPathMap,
    env: Env,
}

type DirectPath = (UnderlayTransportId, DynEndpoint);
pub type BestPathMap = HashMap<PeerId, DirectPath>;

#[derive(Clone)]
pub struct BestPaths(pub Arc<BestPathMap>);

#[derive(Clone)]
struct PeerBestPath {
    peer: PeerId,
    ep: Option<DirectPath>,
}

impl kameo::Actor for PathDiscoverer {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<ActivePeers>(&slf).await?;
        env.subscribe::<PeerBestPath>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            env,
            best_paths: Default::default(),
            active_peers: Default::default(),
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.best_paths.clear();
        self.publish_best_paths().await;

        Ok(())
    }
}

impl PathDiscoverer {
    async fn publish_best_paths(&self) {
        self.env
            .publish(BestPaths(Arc::new(self.best_paths.clone())))
            .await
            .unwrap();
    }
}

impl Message<ActivePeers> for PathDiscoverer {
    type Reply = ();

    async fn handle(&mut self, msg: ActivePeers, ctx: &mut Context<Self, Self::Reply>) {
        for &to_create in msg.difference(&self.active_peers) {
            tracing::trace!(peer_id = ?to_create, "spawning actor for active peer");

            let aref = PeerPd::supervise(ctx.actor_ref(), (self.env.clone(), to_create))
                .restart_policy(RestartPolicy::Transient)
                .spawn()
                .await;

            aref.wait_for_startup_result().await.unwrap();
        }

        let mut any_deleted = false;
        for to_delete in self.active_peers.difference(&msg) {
            // deletions are handled by the PeerPds themselves
            any_deleted = any_deleted || self.best_paths.remove(to_delete).is_some();
        }

        if any_deleted {
            self.publish_best_paths().await;
        }

        self.active_peers = msg;
    }
}

impl Message<PeerBestPath> for PathDiscoverer {
    type Reply = ();

    async fn handle(
        &mut self,
        PeerBestPath { peer, ep }: PeerBestPath,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let changed = match ep {
            Some(ep) => {
                let ret = self.best_paths.insert(peer, ep.clone());
                ret != Some(ep)
            }
            None => self.best_paths.remove(&peer).is_some(),
        };

        if !changed {
            return;
        }

        self.publish_best_paths().await;
    }
}

type TxId = [u8; 12];

const PROBE_PERIOD: Duration = Duration::from_millis(5_000);

/// Duration after which peers' "seen endpoints" are cleaned up if they haven't sent traffic.
const SEEN_ENDPOINTS_TIMEOUT: Duration = Duration::from_millis(30_000);

enum ProbeState {
    /// This probe is in-flight with the given transaction id. It was sent at `sent`.
    InFlight { transaction: TxId, sent: Instant },
    /// This probe succeeded, measuring the indicated `latency`.
    Success {
        /// The round-trip latency measured by this probe.
        latency: Duration,
        /// The transport used to perform this probe.
        transport: UnderlayTransportId,
    },
}

/// A response must confirm the address probed in this transaction.
/// Leave a mismatched transaction available for a later valid reply.
fn confirm_probe(
    probes: &mut HashMap<DynEndpoint, ProbeState>,
    endpoint: &DynEndpoint,
    tx: TxId,
    transport: UnderlayTransportId,
) -> bool {
    let Some(entry) = probes.get_mut(endpoint) else {
        return false;
    };
    let ProbeState::InFlight { sent, transaction } = &entry else {
        return false;
    };
    if *transaction != tx {
        return false;
    }
    *entry = ProbeState::Success {
        latency: sent.elapsed(),
        transport,
    };
    true
}

/// Finish one round and report whether the route updater needs a new path.
/// An unanswered round withdraws the direct path so the peer can use DERP.
fn update_best_path(
    selected: &mut Option<DirectPath>,
    probes: &mut HashMap<DynEndpoint, ProbeState>,
) -> bool {
    // Prefer the current path on equal round-trip times. Hash table iteration
    // order should never cause a working route to flap between tied endpoints.
    let best = probes
        .drain()
        .filter_map(|(ep, state)| match state {
            ProbeState::Success { latency, transport } => Some((latency, (transport, ep))),
            ProbeState::InFlight { .. } => None,
        })
        .min_by_key(|(latency, path)| (*latency, Some(path) != selected.as_ref()))
        .map(|(_, path)| path);

    // The path includes both the transport and the endpoint. A new latency
    // measurement alone doesn't change the route.
    let changed = *selected != best;
    *selected = best;
    changed
}

/// Single-peer path discovery agent.
struct PeerPd {
    peer_id: PeerId,
    peers: Arc<PeerState>,
    target: Option<(NodePublicKey, DiscoPublicKey)>,

    /// Indicates whether we've had enough information to send probes yet.
    ///
    /// If not, we try to immediately send a probe whenever we get new information that might make
    /// this possible.
    ///
    /// This is used as a heuristic improvement to reduce the delay to first probe in the common
    /// case. When [`PeerPd`] spawns, there is _usually_ enough info in the system (in retained bus
    /// messages) to immediately start sending probes for the peer. But since bus messages are sent
    /// asynchronously and with no guaranteed order, we will need to wait briefly (milliseconds at
    /// most in a normal system) for all of them to be delivered/until we have enough local info to
    /// actually send the probes. The message handlers for [`PeerState`] and [`NewEndpoints`] thus
    /// _try_ to call [`PeerPd::start_probes`] only if this field is `false`; that function
    /// evaluates whether it has enough info to actually send the probes, and if so, sets this field
    /// to `true` (preventing anything other than the scheduled probe intervals from triggering
    /// probes).
    started_probing: bool,

    /// Records for current-generation probes (in-flight, or newly succeeded).
    current_probes: HashMap<DynEndpoint, ProbeState>,
    /// Direct path published after the last completed round, if any.
    selected: Option<DirectPath>,

    this_node_endpoints: Arc<[ts_control::Endpoint]>,

    /// Endpoints for which we've seen disco traffic arrive from this peer, mapped to the instant at
    /// which we most recently saw that traffic.
    ///
    /// We always try to reach out back to the peer over these endpoints, even if they're not
    /// sent by control or in a `CallMeMaybe`.
    seen_peer_endpoints: HashMap<DynEndpoint, Instant>,

    env: Env,
}

impl PeerPd {
    pub fn actor_name(peer_id: PeerId) -> SmolStr {
        smol_str::format_smolstr!("peerpd_{}", peer_id.0)
    }

    async fn start_probes(&mut self) {
        let target = self.peers.probe_target(&self.env, self.peer_id).await;
        let keys = target.as_ref().map(|peer| (peer.node, peer.disco));
        if self.target != keys {
            // Do not let a successful old probe or learned address cross
            // a withdrawal or key rotation under the same stable peer ID.
            self.target = keys;
            self.current_probes.clear();
            self.seen_peer_endpoints.clear();
        }

        // Close the previous round even if we cannot start another one.
        if update_best_path(&mut self.selected, &mut self.current_probes) {
            self.env
                .publish_noretain(PeerBestPath {
                    peer: self.peer_id,
                    ep: self.selected.clone(),
                })
                .await
                .unwrap();
        }

        let Some(target) = target else { return };
        let disco_key = target.disco;
        if self.this_node_endpoints.is_empty() {
            tracing::trace!("no node endpoints, skip");
            return;
        }

        self.started_probing = true;

        // Only DERP carries the node key of the coordinating sender.
        let ep = DynEndpoint::derp(target.node);
        let cmm_pkt = Disco::mk_pkt::<CallMeMaybe>(
            CallMeMaybe::size_for_endpoint_count(self.this_node_endpoints.len()),
            &self.env.keys.disco_keys,
            &disco_key,
            |cmm| {
                for (tgt, ep) in cmm
                    .endpoints
                    .iter_mut()
                    .zip(self.this_node_endpoints.iter())
                {
                    *tgt = ep.endpoint.into();
                }
            },
        );

        self.env
            .publish_noretain(SendDisco {
                ep: ep.clone(),
                buf: cmm_pkt,
            })
            .await
            .unwrap();

        tracing::trace!(?ep, sent_eps = ?self.this_node_endpoints, "sent callmemaybe");

        let mut eps = self
            .seen_peer_endpoints
            .keys()
            .cloned()
            .collect::<HashSet<_>>();
        eps.extend(target.endpoints.into_iter().map(DynEndpoint::udp));
        for ep in eps {
            Self::send_disco_ping(&self.env, ep, disco_key, &mut self.current_probes).await;
        }
    }

    // this is an associated fn because we need to do a partial reborrow through self
    #[tracing::instrument(skip_all, fields(?ep, %disco_key, tx_id = tracing::field::Empty))]
    async fn send_disco_ping(
        env: &Env,
        ep: DynEndpoint,
        disco_key: DiscoPublicKey,
        probe_state: &mut HashMap<DynEndpoint, ProbeState>,
    ) {
        // TODO(npry): this currently makes the implicit, awkward, and not-generally-correct
        //   assumption that at most one underlay transport id can carry traffic of a given endpoint
        //   type. this isn't a problem currently because derp (the transport that can currently
        //   have multiple transport ids) doesn't exchange ping/pong traffic, and udp only has one
        //   transport id at the moment, so there's no race (currently, the first latency
        //   report for a given endpoint will win). that's fine conceptually -- we want the fastest
        //   endpoint -- but we should be able to measure all paths concurrently/unambiguously.
        //   intend to refactor so that transaction id allocation occurs in the transport --
        //   probably it reports back to us that it's issued a ping (with timestamp + txid), so we
        //   can correlate it to a possible returned pong

        let tx_id = rand::random();
        tracing::Span::current()
            .record("tx_id", tracing::field::debug(IterFmt::contiguous(&tx_id)));

        let ping_buf = Disco::mk_pkt::<Ping>(
            Ping::size_with_padding(0),
            &env.keys.disco_keys,
            &disco_key,
            |msg| {
                msg.node_key = env.keys.node_keys.public;
                msg.tx_id = tx_id;
            },
        );

        env.publish_noretain(SendDisco {
            ep: ep.clone(),
            buf: ping_buf,
        })
        .await
        .unwrap();

        probe_state.insert(
            ep,
            ProbeState::InFlight {
                sent: Instant::now(),
                transaction: tx_id,
            },
        );

        tracing::trace!(tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&tx_id)), "sent disco ping");
    }

    fn gc_seen_endpoints(&mut self) {
        let now = Instant::now();

        self.seen_peer_endpoints.retain(|_k, &mut v| {
            let age = now - v;

            age <= SEEN_ENDPOINTS_TIMEOUT
        });
    }
}

/// Periodic maintenance message triggering probes.
#[derive(Clone, Copy)]
struct ScheduleProbe;

impl kameo::Actor for PeerPd {
    type Args = (Env, PeerId);
    type Error = Error;

    async fn on_start(
        (env, peer_id): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<ActivePeers>(&slf).await?;
        env.subscribe::<IncomingDiscoMsg>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<NewEndpoints>(&slf).await?;

        env.scheduler
            .ask(
                SetInterval::new(slf.downgrade(), PROBE_PERIOD, ScheduleProbe)
                    .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .send()
            .await?;

        env.register(Some(Self::actor_name(peer_id)), &slf).await?;

        Ok(Self {
            env,
            peer_id,
            started_probing: false,
            selected: None,
            this_node_endpoints: Default::default(),
            peers: Default::default(),
            target: None,
            current_probes: Default::default(),
            seen_peer_endpoints: Default::default(),
        })
    }
}

impl Message<ScheduleProbe> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, _: ScheduleProbe, _: &mut Context<Self, Self::Reply>) {
        self.gc_seen_endpoints();
        self.start_probes().await;
    }
}

impl Message<Arc<PeerState>> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, _: &mut Context<Self, Self::Reply>) {
        let removed = state.deletions.contains(&self.peer_id);
        self.peers = state;
        if removed {
            self.target = None;
            self.current_probes.clear();
            self.seen_peer_endpoints.clear();
        }
        if !self.started_probing {
            self.start_probes().await;
        }
    }
}

impl Message<NewEndpoints> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, msg: NewEndpoints, _ctx: &mut Context<Self, Self::Reply>) {
        self.this_node_endpoints = msg.0;

        if !self.started_probing {
            self.start_probes().await;
        }
    }
}

impl Message<ActivePeers> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, msg: ActivePeers, ctx: &mut Context<Self, Self::Reply>) {
        if !msg.contains(&self.peer_id) {
            tracing::debug!(peer_id = %self.peer_id, "peer went inactive, stopping path discovery");
            ctx.stop();
        }
    }
}

impl Message<IncomingDiscoMsg> for PeerPd {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(sender = ?msg.sender, transport_id = ?msg.transport))]
    async fn handle(&mut self, msg: IncomingDiscoMsg, _ctx: &mut Context<Self, Self::Reply>) {
        let pkt = msg.packet.get();

        let Some((node, disco)) = self.target else {
            return;
        };
        if *pkt.sender_pubkey() != disco || msg.sender.as_udp().is_none() {
            return;
        }

        if let Some(ping) = pkt.as_msg::<Ping>() {
            // Two nodes may share a discovery key. Only the named node
            // should learn a new endpoint from this ping.
            if ping.node_key == node {
                self.seen_peer_endpoints.insert(msg.sender, Instant::now());
            }
            return;
        }

        let Some(pong) = pkt.as_msg::<Pong>() else {
            return;
        };

        tracing::trace!("got pong");

        if confirm_probe(
            &mut self.current_probes,
            &msg.sender,
            pong.tx_id,
            msg.transport,
        ) {
            self.seen_peer_endpoints.insert(msg.sender, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_probed_endpoint_can_confirm_a_transaction_once() {
        let a = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
        let b = DynEndpoint::udp("192.0.2.2:41641".parse().unwrap());
        let flight = |transaction| ProbeState::InFlight {
            sent: Instant::now(),
            transaction,
        };
        let mut probes =
            HashMap::from([(a.clone(), flight([1; 12])), (b.clone(), flight([2; 12]))]);
        assert!(!confirm_probe(&mut probes, &b, [1; 12], 1.into()));
        assert!(!confirm_probe(&mut probes, &a, [3; 12], 1.into()));
        assert!(confirm_probe(&mut probes, &a, [1; 12], 1.into()));
        assert!(!confirm_probe(&mut probes, &a, [1; 12], 2.into()));
        let mut selected = None;
        assert!(update_best_path(&mut selected, &mut probes));
        assert_eq!(selected, Some((1.into(), a)));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_peer_stops_receiving_discovery_offers() {
        use crate::{
            PeerTracker, control_runner::map_updates, peer_tracker::MapCommand,
            retained_bus::Publish,
        };
        use futures::StreamExt;
        use serde_json::json;
        use ts_control::{Endpoint, EndpointType};
        use ts_keys::NodeState;

        #[derive(kameo::Actor)]
        struct Capture(tokio::sync::mpsc::UnboundedSender<DynEndpoint>);
        impl Message<SendDisco> for Capture {
            type Reply = ();
            async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, ()>) {
                self.0.send(msg.ep).unwrap();
            }
        }
        struct Flush;
        impl Message<Flush> for Capture {
            type Reply = ();
            async fn handle(&mut self, _: Flush, _: &mut Context<Self, ()>) {}
        }

        let env = Env::new(NodeState::generate());
        let remote = NodeState::generate();
        let (dp, _d, _s, _p) =
            ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
        let tracker = PeerTracker::spawn((env.clone(), Arc::new(dp), 5.into()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let capture = Capture::spawn(Capture(tx));
        env.subscribe::<SendDisco>(&capture).await.unwrap();
        let flush = async || {
            env.bus.ask(Publish::unretained(())).await.unwrap();
            capture.ask(Flush).await.unwrap();
        };

        let install = async |expired| {
            let frame = json!({
                "Node":{"ID":1,"StableID":"n1","Key":env.keys.node_keys.public.to_string(),
                    "MachineAuthorized":true,"Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"]},
                "Peers":[{"ID":2,"StableID":"n2","Key":remote.node_keys.public.to_string(),
                    "DiscoKey":remote.disco_keys.public.to_string(),"Expired":expired,
                    "Endpoints":["192.0.2.2:41641"],"Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"]}]
            }).to_string();
            let mut buf = (frame.len() as u32).to_le_bytes().to_vec();
            buf.extend_from_slice(frame.as_bytes());
            let update = std::pin::pin!(map_updates(Arc::new(()), &buf[..]))
                .next()
                .await
                .unwrap();
            tracker.ask(MapCommand::Apply(update, None)).await.unwrap();
            flush().await;
        };
        install(false).await;
        let id = {
            let txn = env
                .kv_store()
                .begin_ro_transaction(crate::peer_tracker::KV_OWNER);
            *txn.Peers.iter().next().unwrap().0
        };
        let actor = PeerPd::spawn((env.clone(), id));
        actor.wait_for_startup_result().await.unwrap();
        flush().await;
        actor
            .ask(NewEndpoints(Arc::from([Endpoint {
                endpoint: "192.0.2.1:41641".parse().unwrap(),
                ty: EndpointType::Local,
            }])))
            .await
            .unwrap();
        flush().await;
        let expected = [
            DynEndpoint::derp(remote.node_keys.public),
            DynEndpoint::udp("192.0.2.2:41641".parse().unwrap()),
        ];
        let mut drain = || std::iter::from_fn(|| rx.try_recv().ok()).collect::<Vec<_>>();
        assert_eq!(drain(), expected);
        install(true).await;
        actor.ask(ScheduleProbe).await.unwrap();
        flush().await;
        assert!(drain().is_empty(), "probed a peer after explicit expiry");
        install(false).await;
        actor.ask(ScheduleProbe).await.unwrap();
        flush().await;
        assert_eq!(drain(), expected);
    }

    fn success(ms: u64) -> ProbeState {
        ProbeState::Success {
            latency: Duration::from_millis(ms),
            transport: UnderlayTransportId(1),
        }
    }

    #[test]
    fn direct_path_falls_back_to_derp_then_recovers() {
        let ep = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
        let direct = Some((UnderlayTransportId(1), ep.clone()));
        let mut selected = None;
        let mut probes = HashMap::from([(ep.clone(), success(5))]);
        assert!(update_best_path(&mut selected, &mut probes));
        assert_eq!(selected, direct);

        // A timeout must publish one withdrawal, even when later rounds
        // also receive no answers.
        probes.insert(
            ep.clone(),
            ProbeState::InFlight {
                transaction: [0; 12],
                sent: Instant::now(),
            },
        );
        assert!(update_best_path(&mut selected, &mut probes));
        assert_eq!(selected, None);
        assert!(probes.is_empty());
        assert!(!update_best_path(&mut selected, &mut probes));

        probes.insert(ep, success(9));
        assert!(update_best_path(&mut selected, &mut probes));
        assert_eq!(selected, direct);
    }

    #[test]
    fn direct_path_changes_only_when_the_winner_changes() {
        let a = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
        let b = DynEndpoint::udp("192.0.2.2:41641".parse().unwrap());
        let mut selected = None;
        let mut round = |a_ms, b_ms| {
            let mut probes =
                HashMap::from([(a.clone(), success(a_ms)), (b.clone(), success(b_ms))]);
            let changed = update_best_path(&mut selected, &mut probes);
            (changed, selected.clone().unwrap().1)
        };
        assert_eq!(round(1, 5), (true, a.clone()));
        assert_eq!(round(2, 4), (false, a.clone()));
        assert_eq!(round(3, 3), (false, a.clone()));
        assert_eq!(round(4, 2), (true, b.clone()));
        assert_eq!(round(5, 5), (false, b.clone()));
    }
}
