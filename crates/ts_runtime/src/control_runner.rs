use core::net::{Ipv4Addr, Ipv6Addr};
use std::{sync::Arc, time::Duration};

use futures::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, StreamMessage},
    prelude::{Message, ReplySender},
    reply::DelegatedReply,
    supervision::RestartPolicy,
};
use tokio::sync::oneshot;
use tokio_util::task::AbortOnDropHandle;
use ts_control::{
    ControlDialer, DialPlan, Endpoint, Error as ControlError, Node, StateUpdate,
    client::{HttpConn, handle_ping},
};

use crate::{
    Task,
    derp_latency::{self, DerpLatencyMeasurer},
    direct,
    env::Env,
    kv,
};

mod expiry;
mod registration;
use registration::Failure;

use crate::{PeerTracker, peer_tracker::MapCommand};

/// A fresh map request has no resume handle. Its deltas can only refer
/// to state from this response. Keep the identity on every frame, even
/// across initial keepalives and a supervised actor restart.
#[derive(Clone, Debug)]
pub(crate) struct MapUpdate {
    pub(crate) session: Arc<()>,
    pub(crate) state: Result<Arc<StateUpdate>, expiry::MapFailure>,
}

fn map_updates(
    session: Arc<()>,
    reader: impl tokio::io::AsyncRead + Unpin,
) -> impl futures::Stream<Item = MapUpdate> {
    expiry::map_stream(reader).map(move |state| MapUpdate {
        session: session.clone(),
        state: state.map(Arc::new),
    })
}

// Kameo keeps the mailbox across a supervised restart. The actor ID
// therefore identifies neither a registration attempt nor its reader.
// Give each on_start a fresh tag and keep it through the final EOF.
type MapEvent = StreamMessage<MapUpdate, (), Arc<()>>;
type MapReader = tokio::task::JoinHandle<
    Result<futures::stream::BoxStream<'static, MapUpdate>, kameo::error::SendError<MapEvent>>,
>;

// Bound optional HTTP requests independently of the long-lived stream.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

struct ActiveMap {
    conn: HttpConn,
    reader: MapReader,
    // Never cancel a POST to send newer endpoints. Its response could
    // withdraw authority. Remember only that a newer snapshot is needed.
    post: Option<EndpointPost>,
    dirty: bool,
    ping: Option<AbortOnDropHandle<()>>,
}

impl Drop for ActiveMap {
    fn drop(&mut self) {
        // Waiting for the mailbox to close would outlive this incarnation.
        self.reader.abort();
    }
}

/// Actor responsible for maintaining the connection to control.
///
/// Delivers map responses in order to the peer tracker.
pub struct ControlRunner {
    params: Params,
    session: Arc<()>,
    state: RegState,

    endpoints: Vec<Endpoint>,

    self_node: Option<Node>,
    pending_node_requests: Vec<PendingNodeRequest>,
}

/// The response to [`AuthUrl`]: what the state of control server auth is.
#[derive(Clone, PartialEq, Eq, kameo::Reply)]
pub enum AuthResponse {
    /// The device is authorized.
    Authorized,
    /// The device is not authorized and an interactive auth URL is provided.
    InteractiveAuthRequired(url::Url),
    /// Control denied access, removed the node, or failed to supply a
    /// usable registration response. There is no interactive login URL.
    KeyRejected,
}

impl core::fmt::Debug for AuthResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Authorized => "Authorized",
            Self::InteractiveAuthRequired(_) => "InteractiveAuthRequired(<redacted>)",
            Self::KeyRejected => "KeyRejected",
        })
    }
}

enum RegState {
    NotRegistered {
        pending_auth_requests: Vec<ReplySender<AuthResponse>>,
    },
    AuthRequired(url::Url),
    Registered(ActiveMap),
    AuthKeyRejected,
}

async fn withdraw(
    tracker: &ActorRef<PeerTracker>,
    withdrawal: MapCommand,
) -> Result<(), crate::Error> {
    // Submit directly to the supervised tracker, waiting for capacity
    // instead of forwarding through a second, nonblocking mailbox.
    // A restart can drop an ask. Retrying an empty map is idempotent.
    loop {
        match tracker.ask(withdrawal.clone()).await {
            Err(kameo::error::SendError::ActorStopped) => continue,
            result => break result?,
        }
    }
    Ok(())
}

impl RegState {
    // An explicit challenge or denial supersedes any offline map.
    // A connection error says nothing about a previously issued lease.
    async fn refusal(
        &mut self,
        tracker: &ActorRef<PeerTracker>,
        failure: Failure,
    ) -> Result<(), crate::Error> {
        let (state, response, withdrawal) = match failure {
            Failure::Pending(url) => (
                Self::AuthRequired(url.clone()),
                AuthResponse::InteractiveAuthRequired(url),
                MapCommand::Withdraw,
            ),
            Failure::Rejected => (
                Self::AuthKeyRejected,
                AuthResponse::KeyRejected,
                MapCommand::Reject,
            ),
            Failure::Unavailable => return Ok(()),
        };
        withdraw(tracker, withdrawal).await?;
        self.update(state, response);
        Ok(())
    }

    /// Update this to `new_state`, sending `value_for_pending` to any pending auth
    /// requests.
    fn update(&mut self, new_state: Self, value_for_pending: AuthResponse) {
        let old_state = core::mem::replace(self, new_state);

        if let RegState::NotRegistered {
            pending_auth_requests,
        } = old_state
        {
            for req in pending_auth_requests {
                req.send(value_for_pending.clone());
            }
        }
    }
}

/// Control runner args.
#[derive(Clone)]
pub struct Params {
    #[cfg(test)]
    pub(crate) connection: Option<HttpConn>,

    /// The one supervised writer of packet authority.
    pub(crate) tracker: ActorRef<PeerTracker>,

    /// Control config.
    pub(crate) config: ts_control::Config,

    /// Auth key (if needed).
    pub(crate) auth_key: Option<String>,

    /// The [`Env`] for this actor.
    pub(crate) env: Env,
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("control");

#[doc(hidden)]
#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),
}

// Only the current actor can authorize another registration attempt.
// In particular, a stale challenge must not start another followup.
#[derive(kameo::Reply)]
struct Followup(Option<url::Url>);

struct RegisterResult {
    session: Arc<()>,
    result: Result<HttpConn, Failure>,
}

// The mailbox only wakes the actor. The active stream owns the decision,
// including when EOF was queued first or the mailbox is full.
struct EndpointReady {
    session: Arc<()>,
}

struct EndpointPost {
    task: AbortOnDropHandle<()>,
    outcome: oneshot::Receiver<Result<(), Failure>>,
}

impl EndpointPost {
    async fn finish(self) -> Result<(), Failure> {
        // Abort requests that are still waiting for HTTP. The task sends
        // its outcome synchronously after reading the status, before its
        // next await. Cancellation cannot erase an already observed denial.
        self.task.abort();
        self.outcome.await.unwrap_or(Err(Failure::Unavailable))
    }
}

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let dial = params.env.ask::<DialerActor, _>(
            None,
            DialNext {
                url: params.config.server_url.clone(),
            },
            true,
        );
        #[cfg(test)]
        let dial = async {
            match &params.connection {
                Some(conn) => Ok(conn.clone()),
                None => dial.await,
            }
        };
        let client = dial.await?;

        let session = Arc::new(());
        Task::supervise_with(&slf, {
            let session = session.clone();
            let aref = slf.downgrade();
            let client = client.clone();
            let params = params.clone();

            move || {
                let aref = aref.clone();
                let session = session.clone();
                let client = client.clone();
                let params = params.clone();

                async move {
                    let mut followup = None;

                    loop {
                        let result = registration::register(&params, followup, &client).await;
                        let Some(aref) = aref.upgrade() else {
                            return;
                        };
                        // Wait for withdrawal before sending a followup.
                        let reply = aref
                            .ask(RegisterResult {
                                session: session.clone(),
                                result: result.map(|_| client.clone()),
                            })
                            .await;
                        let Ok(Followup(Some(url))) = reply else {
                            return;
                        };
                        followup = Some(url);
                    }
                }
            }
        })
        .restart_policy(RestartPolicy::Transient)
        .spawn()
        .await;

        params.env.subscribe::<direct::NewEndpoints>(&slf).await?;
        params
            .env
            .subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        DerpLatencyMeasurer::supervise(&slf, params.env.clone())
            .spawn()
            .await;

        params.env.register(None, &slf).await?;

        Ok(Self {
            session,
            state: RegState::NotRegistered {
                pending_auth_requests: Default::default(),
            },
            params,
            endpoints: Default::default(),
            self_node: None,
            pending_node_requests: Default::default(),
        })
    }
}

#[kameo::messages]
impl ControlRunner {
    /// Fetch the IPv4 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv4(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
    ) -> DelegatedReply<Option<Ipv4Addr>> {
        if matches!(self.state, RegState::AuthKeyRejected) {
            return ctx.reply(None);
        }
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv4.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv4(replier));
        }

        deleg
    }

    /// Fetch the IPv6 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv6(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
    ) -> DelegatedReply<Option<Ipv6Addr>> {
        if matches!(self.state, RegState::AuthKeyRejected) {
            return ctx.reply(None);
        }
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv6.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv6(replier));
        }

        deleg
    }

    /// Fetch the self node for this tailscale device.
    #[message(ctx)]
    pub fn self_node(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
    ) -> DelegatedReply<Option<Node>> {
        if matches!(self.state, RegState::AuthKeyRejected) {
            return ctx.reply(None);
        }
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.clone()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::SelfNode(replier));
        }

        deleg
    }

    /// Wait for a report of whether interactive auth is needed, and if so, what the URL is.
    #[message(ctx)]
    pub fn auth_url(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<AuthResponse>>,
    ) -> DelegatedReply<AuthResponse> {
        match &mut self.state {
            RegState::Registered(..) => ctx.reply(AuthResponse::Authorized),
            RegState::AuthRequired(u) => {
                ctx.reply(AuthResponse::InteractiveAuthRequired(u.clone()))
            }
            RegState::NotRegistered {
                pending_auth_requests,
            } => {
                let (deleg, replier) = ctx.reply_sender();
                if let Some(replier) = replier {
                    pending_auth_requests.push(replier);
                }

                deleg
            }
            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),
        }
    }
}

impl Params {
    // Request the map stream or update this node's endpoints on control.
    fn map_request(
        &self,
        endpoints: &[Endpoint],
        stream: bool,
        conn: &HttpConn,
    ) -> impl Future<Output = Result<impl tokio::io::AsyncRead + Send + Unpin + use<>, Failure>> + use<>
    {
        let mut mrb = ts_control::MapRequestBuilder::new(&self.env.keys);

        mrb = if stream {
            mrb.as_stream()
        } else {
            mrb.as_request()
        };

        mrb = mrb.endpoints(endpoints.to_vec());

        if let Some(hostname) = self.config.hostname.as_deref() {
            mrb = mrb.hostname(hostname);
        }

        let store = self.env.kv_store();
        if let Some(id) = derp_latency::preferred_region(store, KV_OWNER) {
            mrb = mrb.preferred_derp(id);
        }

        if !store.DerpLatency.is_empty() {
            mrb = store.DerpLatency.with_iter(KV_OWNER, |latencies| {
                mrb.derp_latencies(
                    latencies.map(|(id, latency)| (ts_netcheck::latency_map_key(*id), *latency)),
                )
            });
        }

        let client_name = self.config.format_client_name();

        let mut request = mrb.build();
        let host_info = request.host_info.get_or_insert_default();
        host_info.app = &client_name;
        host_info.ipn_version = ts_control::PKG_VERSION;

        registration::map(&self.config, request, conn)
    }
}

impl ControlRunner {
    async fn failed<R: kameo::reply::Reply>(
        &mut self,
        failure: Failure,
        ctx: &mut Context<Self, R>,
    ) -> Followup {
        if matches!(failure, Failure::Unavailable) {
            // A new runner will reconnect. Only the transport was lost.
            ctx.stop();
            return Followup(None);
        }
        if self
            .state
            .refusal(&self.params.tracker, failure)
            .await
            .is_err()
        {
            tracing::error!("failed to withdraw the previous map");
            ctx.stop();
            return Followup(None);
        }

        self.self_node = None;
        if let RegState::AuthRequired(url) = &self.state {
            // Address requests can still complete after interactive login.
            return Followup(Some(url.clone()));
        }
        for request in self.pending_node_requests.drain(..) {
            match request {
                PendingNodeRequest::Ipv4(sender) => sender.send(None),
                PendingNodeRequest::Ipv6(sender) => sender.send(None),
                PendingNodeRequest::SelfNode(sender) => sender.send(None),
            }
        }
        Followup(None)
    }

    fn update_map_request(&mut self, ctx: &mut Context<Self, ()>) {
        let RegState::Registered(active) = &mut self.state else {
            return;
        };
        if active.post.is_some() {
            active.dirty = true;
            return;
        }

        let post = self
            .params
            .map_request(&self.endpoints, false, &active.conn);
        let session = self.session.clone();
        let runner = ctx.actor_ref().downgrade();
        let (complete, outcome) = oneshot::channel();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let result = tokio::time::timeout(REQUEST_TIMEOUT, post)
                .await
                .unwrap_or(Err(Failure::Unavailable))
                .map(drop);
            if complete.send(result).is_ok()
                && let Some(runner) = runner.upgrade()
            {
                let _sent = runner.tell(EndpointReady { session }).await;
            }
        }));
        active.post = Some(EndpointPost { task, outcome });
    }
}

impl Message<EndpointReady> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: EndpointReady, ctx: &mut Context<Self, ()>) {
        let RegState::Registered(active) = &mut self.state else {
            return;
        };
        if !Arc::ptr_eq(&self.session, &msg.session) {
            return;
        }
        let Some(post) = active.post.take() else {
            return;
        };
        match post.finish().await {
            // An unavailable endpoint POST says nothing about the map
            // stream. Do not interrupt it or extend any existing lease.
            Ok(()) | Err(Failure::Unavailable) => {
                if core::mem::take(&mut active.dirty) {
                    self.update_map_request(ctx);
                }
            }
            Err(failure) => {
                self.failed(failure, ctx).await;
            }
        }
    }
}

impl Message<RegisterResult> for ControlRunner {
    type Reply = Followup;

    async fn handle(
        &mut self,
        msg: RegisterResult,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if !Arc::ptr_eq(&self.session, &msg.session)
            || !matches!(
                self.state,
                RegState::NotRegistered { .. } | RegState::AuthRequired(_)
            )
        {
            return Followup(None);
        }

        let conn = match msg.result {
            Ok(conn) => conn,
            Err(failure) => return self.failed(failure, ctx).await,
        };
        let reader = match self.params.map_request(&self.endpoints, true, &conn).await {
            Ok(reader) => reader,
            Err(failure) => return self.failed(failure, ctx).await,
        };
        let stream = map_updates(self.session.clone(), reader);
        let reader = ctx
            .actor_ref()
            .attach_stream(stream.boxed(), (), self.session.clone());
        self.state.update(
            RegState::Registered(ActiveMap {
                conn,
                reader,
                post: None,
                dirty: false,
                ping: None,
            }),
            AuthResponse::Authorized,
        );
        Followup(None)
    }
}

enum PendingNodeRequest {
    Ipv4(ReplySender<Option<Ipv4Addr>>),
    Ipv6(ReplySender<Option<Ipv6Addr>>),
    SelfNode(ReplySender<Option<Node>>),
}

enum StreamEnd {
    Disconnected,
    LostSync,
}

impl ControlRunner {
    async fn end_stream(&mut self, reason: StreamEnd, ctx: &mut Context<Self, ()>) {
        // EOF can overtake a queued endpoint notification. Check the
        // completed status before retaining any offline authority.
        if let RegState::Registered(active) = &mut self.state
            && let Some(post) = active.post.take()
            && let Err(Failure::Rejected) = post.finish().await
        {
            self.failed(Failure::Rejected, ctx).await;
            return;
        }
        // A missed update invalidates the base for deltas. Wait for a
        // fresh map without treating a decode error as a login refusal.
        if matches!(reason, StreamEnd::LostSync)
            && withdraw(&self.params.tracker, MapCommand::Withdraw)
                .await
                .is_err()
        {
            tracing::error!("failed to withdraw an undecodable map");
        }
        ctx.stop();
    }
}

impl Message<MapEvent> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: MapEvent, ctx: &mut Context<Self, Self::Reply>) {
        let RegState::Registered(active) = &mut self.state else {
            return;
        };
        let update = match msg {
            StreamMessage::Next(update) if Arc::ptr_eq(&update.session, &self.session) => update,
            StreamMessage::Finished(session) if Arc::ptr_eq(&session, &self.session) => {
                self.end_stream(StreamEnd::Disconnected, ctx).await;
                return;
            }
            // The old reader may already have queued frames or EOF.
            _ => return,
        };

        // Reject the whole frame before publishing its addresses, peers,
        // or policy. Wait for the same withdrawal as a control refusal.
        let msg = match &update.state {
            Ok(msg) => msg,
            Err(expiry::MapFailure::MachineDenied) => {
                self.failed(Failure::Rejected, ctx).await;
                return;
            }
            Err(expiry::MapFailure::LostSync) => {
                self.end_stream(StreamEnd::LostSync, ctx).await;
                return;
            }
        };

        if self
            .params
            .tracker
            .ask(MapCommand::Apply(update.clone()))
            .await
            .is_err()
        {
            tracing::error!("failed to install network map");
            ctx.stop();
            return;
        }

        // A diagnostic echo also waits for HTTP. Permit one at a time
        // without holding up any later map frames.
        if msg.ping.is_some() && active.ping.as_ref().is_none_or(|ping| ping.is_finished()) {
            let msg = msg.clone();
            let url = self.params.config.server_url.clone();
            let conn = active.conn.clone();
            active.ping = Some(AbortOnDropHandle::new(tokio::spawn(async move {
                let ping = handle_ping(&msg, &url, &conn);
                let _ = tokio::time::timeout(REQUEST_TIMEOUT, ping).await;
            })));
        }

        if let Some(dial_plan) = &msg.dial_plan
            && self
                .params
                .env
                .ask::<DialerActor, _>(
                    None,
                    UpdateDialPlan {
                        dial_plan: dial_plan.clone(),
                    },
                    true,
                )
                .await
                .unwrap()
        {
            tracing::trace!(new_dial_plan = ?dial_plan);
        }

        if let Some(node) = msg.node.as_ref() {
            self.self_node = Some(node.clone());
        }

        if let Some(derp_map) = &msg.derp {
            let mut txn = self.params.env.kv_store().begin_transaction(KV_OWNER);
            txn.DerpMap.clear();
            for (id, region) in derp_map {
                txn.DerpMap.insert(*id, region.clone());
            }
            txn.commit().unwrap();
        }

        if let Some(node) = &self.self_node {
            for req in self.pending_node_requests.drain(..) {
                match req {
                    PendingNodeRequest::Ipv4(sender) => {
                        sender.send(Some(node.tailnet_address.ipv4.addr()));
                    }
                    PendingNodeRequest::Ipv6(sender) => {
                        sender.send(Some(node.tailnet_address.ipv6.addr()));
                    }
                    PendingNodeRequest::SelfNode(sender) => {
                        sender.send(Some(node.clone()));
                    }
                }
            }
        }
    }
}

impl Message<direct::NewEndpoints> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: direct::NewEndpoints, ctx: &mut Context<Self, Self::Reply>) {
        if self.endpoints == msg.0.as_ref() {
            return;
        }

        self.endpoints = msg.0.to_vec();
        self.update_map_request(ctx);
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_latency(&notifications) {
                    self.update_map_request(ctx);
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, resubscribing");
                self.params
                    .env
                    .subscribe_store::<kv::DerpLatency>(ctx.actor_ref(), KV_OWNER);
            }
            _ => {}
        }
    }
}

/// Control server dialer.
pub struct DialerActor {
    dialer: ControlDialer,
    env: Env,
}

impl kameo::Actor for DialerActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.register(None, &slf).await?;

        Ok(Self {
            dialer: Default::default(),
            env,
        })
    }
}

#[kameo::messages]
impl DialerActor {
    #[message]
    async fn dial_next(&mut self, url: url::Url) -> Result<HttpConn, ts_control::Error> {
        self.dialer
            .full_connect_next(&url, &self.env.keys.machine_keys)
            .await
    }

    #[message]
    fn update_dial_plan(&mut self, dial_plan: DialPlan) -> bool {
        self.dialer.update_dial_plan(&dial_plan)
    }
}

#[cfg(test)]
mod review;
