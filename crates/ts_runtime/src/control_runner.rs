use core::net::{Ipv4Addr, Ipv6Addr};
use std::{sync::Arc, time::Duration};

use futures::{StreamExt, future::BoxFuture};
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    message::{Context, StreamMessage},
    prelude::Message,
    reply::DelegatedReply,
};
use tokio::{io::AsyncRead, sync::oneshot, time::timeout};
use tokio_util::task::AbortOnDropHandle;
use ts_control::{
    ControlDialer, DialPlan, Endpoint, Error as ControlError, Node,
    client::{HttpConn, handle_ping},
};

use crate::{
    derp_latency::{self, DerpLatencyMeasurer},
    direct,
    env::Env,
    kv,
};

mod backoff;
pub(crate) mod continuity;
mod lend;
mod map_stream;
mod registration;
mod report;
mod schedule;
use backoff::Backoff;
use map_stream::WATCHDOG;
use registration::Failure;
use report::Report;

use crate::{
    PeerTracker,
    peer_tracker::{Incarnation, MapCommand},
    waiter::Waiter,
};

/// A fresh map request has no resume handle. Its deltas can only refer
/// to state from this response. Keep the identity on every frame, even
/// across initial keepalives.
#[derive(Clone, Debug)]
pub(crate) struct MapUpdate {
    pub(crate) session: Arc<()>,
    pub(crate) state: Result<Arc<map_stream::Frame>, map_stream::MapFailure>,
}

pub(crate) fn map_updates(
    session: Arc<()>,
    reader: impl tokio::io::AsyncRead + Unpin,
) -> impl futures::Stream<Item = MapUpdate> {
    map_stream::map_stream(reader).map(move |state| MapUpdate {
        session: session.clone(),
        state: state.map(Arc::new),
    })
}

// The mailbox outlives each control session, including across a supervised
// restart. Give every session a fresh tag and keep it through the final EOF.
type MapEvent = StreamMessage<MapUpdate, (), Arc<()>>;
type MapReader = tokio::task::JoinHandle<
    Result<futures::stream::BoxStream<'static, MapUpdate>, kameo::error::SendError<MapEvent>>,
>;

// Bound optional HTTP requests independently of the long-lived stream.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

// A login takes the user a while. Bound the wait anyway, as a silently dead
// connection would never answer.
const FOLLOWUP_TIMEOUT: Duration = Duration::from_secs(600);

struct ActiveMap {
    conn: HttpConn,
    reader: MapReader,
    // Never cancel a POST to send newer endpoints. Its response could
    // withdraw authority. Remember only that a newer snapshot is needed.
    post: Option<EndpointPost>,
    // Consecutive POSTs which control did not answer, for backoff.
    failures: u32,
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
/// Delivers map responses in order to the peer tracker. An outage, however
/// long, retires only the current session: the runner starts another, and
/// installed authority stands until control withdraws it or it expires.
pub struct ControlRunner {
    params: Params,
    session: Arc<()>,
    state: RegState,
    // The attempt to establish `session`. Dropping it cancels the attempt.
    connector: Option<AbortOnDropHandle<()>>,
    backoff: Backoff,
    // The tracker instance which holds this session's map.
    holder: Option<Incarnation>,
    report: Report,
    // The subscription first reports the current table, even when empty.
    had_latencies: bool,

    endpoints: Vec<Endpoint>,

    self_node: Option<Node>,
    pending_node_requests: Vec<Waiter<Option<Node>>>,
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
        pending_auth_requests: Vec<Waiter<AuthResponse>>,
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
    // A restart can drop an ask. Retrying an empty map is idempotent. A
    // tracker which is gone for good has nobody left to tell.
    loop {
        match tracker.ask(withdrawal.clone()).await {
            Err(kameo::error::SendError::ActorStopped) if tracker.is_alive() => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            result => break result.map(drop)?,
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
            Failure::Unavailable(_) => return Ok(()),
        };
        let withdrawn = withdraw(tracker, withdrawal).await;
        self.update(state, response);
        withdrawn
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
                req.resolve(&value_for_pending);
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

type Reader = Box<dyn AsyncRead + Send + Unpin>;

// What the connector does next. Only the current session is told to continue,
// so a stale challenge cannot start another followup.
#[derive(kameo::Reply)]
enum Next {
    Done,
    // Wait for the interactive login at this URL.
    Followup(url::Url),
    // Send the map request, without holding up the actor.
    Map(HttpConn, BoxFuture<'static, Result<Reader, Failure>>),
}

struct RegisterResult {
    session: Arc<()>,
    result: Result<HttpConn, Failure>,
}

struct MapStarted {
    session: Arc<()>,
    conn: HttpConn,
    result: Result<Reader, Failure>,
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
        self.outcome
            .await
            .unwrap_or(Err(Failure::Unavailable(None)))
    }
}

/// One attempt at a session: dial, register, then request the map. Every
/// decision is the runner's. This task only waits on the network.
async fn connect(
    params: Params,
    session: Arc<()>,
    runner: WeakActorRef<ControlRunner>,
    delay: Duration,
    mut followup: Option<url::Url>,
) {
    tokio::time::sleep(delay).await;
    let conn = params.dial().await;
    loop {
        let result = match &conn {
            Some(conn) => {
                let limit = match followup {
                    Some(_) => FOLLOWUP_TIMEOUT,
                    None => WATCHDOG,
                };
                let attempt = registration::register(&params, followup.take(), conn);
                match timeout(limit, attempt).await {
                    Ok(result) => result.map(|()| conn.clone()),
                    Err(_) => Err(Failure::Unavailable(None)),
                }
            }
            None => Err(Failure::Unavailable(None)),
        };
        // Hold the actor only while asking, so that it can stop meanwhile.
        let Some(actor) = runner.upgrade() else {
            return;
        };
        // Wait for any withdrawal before sending a followup.
        let next = actor
            .ask(RegisterResult {
                session: session.clone(),
                result,
            })
            .await;
        drop(actor);
        match next {
            Ok(Next::Followup(url)) => followup = Some(url),
            Ok(Next::Map(conn, request)) => {
                // Go's watchdog covers the initial response too.
                let result = timeout(WATCHDOG, request)
                    .await
                    .unwrap_or(Err(Failure::Unavailable(None)));
                if let Some(actor) = runner.upgrade() {
                    let message = MapStarted {
                        session,
                        conn,
                        result,
                    };
                    let _sent = actor.tell(message).await;
                }
                return;
            }
            Ok(Next::Done) | Err(_) => return,
        }
    }
}

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        params.env.subscribe::<direct::NewEndpoints>(&slf).await?;
        params
            .env
            .subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        DerpLatencyMeasurer::supervise(&slf, params.env.clone())
            .spawn()
            .await;

        params.env.register(None, &slf).await?;

        let mut runner = Self {
            session: Arc::new(()),
            state: RegState::NotRegistered {
                pending_auth_requests: Default::default(),
            },
            connector: None,
            backoff: Default::default(),
            holder: None,
            report: Report::default(),
            had_latencies: false,
            params,
            endpoints: Default::default(),
            self_node: None,
            pending_node_requests: Default::default(),
        };
        // Connect in a task: the actor must stay responsive, including to a
        // stop request, for as long as control is unreachable.
        runner.reconnect(&slf, None);
        Ok(runner)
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
            Waiter::queue(&mut self.pending_node_requests, replier, |node| {
                node.as_ref().map(|n| n.tailnet_address.ipv4.addr())
            });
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
            Waiter::queue(&mut self.pending_node_requests, replier, |node| {
                node.as_ref().map(|n| n.tailnet_address.ipv6.addr())
            });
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
            Waiter::queue(&mut self.pending_node_requests, replier, Clone::clone);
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
                    Waiter::queue(pending_auth_requests, replier, Clone::clone);
                }

                deleg
            }
            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),
        }
    }
}

impl Params {
    async fn dial(&self) -> Option<HttpConn> {
        #[cfg(test)]
        if let Some(conn) = &self.connection {
            return Some(conn.clone());
        }
        let dial = DialNext {
            url: self.config.server_url.clone(),
        };
        self.env
            .ask::<DialerActor, _>(None, dial, true)
            .await
            .inspect_err(|error| tracing::warn!(%error, "connecting to control"))
            .ok()
    }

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
    /// Retire this session, if any, and start the next. Installed authority
    /// stands, subject to its original deadlines.
    fn reconnect(&mut self, runner: &ActorRef<Self>, asked: Option<Duration>) {
        if matches!(self.state, RegState::AuthKeyRejected) {
            return;
        }
        self.session = Arc::new(());
        self.holder = None;
        if matches!(self.state, RegState::Registered(_)) {
            // Dropping the map cancels its reader and requests.
            self.state = RegState::NotRegistered {
                pending_auth_requests: Vec::new(),
            };
        }
        // Keep waiting on the login URL the user already has.
        let followup = match &self.state {
            RegState::AuthRequired(url) => Some(url.clone()),
            _ => None,
        };
        let delay = self.backoff.next(asked);
        tracing::debug!(?delay, "connecting to control");
        let attempt = connect(
            self.params.clone(),
            self.session.clone(),
            runner.downgrade(),
            delay,
            followup,
        );
        self.connector = Some(AbortOnDropHandle::new(tokio::spawn(attempt)));
    }

    async fn failed<R: kameo::reply::Reply>(
        &mut self,
        failure: Failure,
        ctx: &mut Context<Self, R>,
    ) -> Next {
        if let Failure::Unavailable(asked) = failure {
            // Only the transport was lost.
            self.reconnect(ctx.actor_ref(), asked);
            return Next::Done;
        }
        if self
            .state
            .refusal(&self.params.tracker, failure)
            .await
            .is_err()
        {
            // The tracker withdraws the packet map before announcing it.
            tracing::error!("failed to announce the withdrawal");
        }

        self.self_node = None;
        if let RegState::AuthRequired(url) = &self.state {
            // Address requests can still complete after interactive login.
            return Next::Followup(url.clone());
        }
        for request in core::mem::take(&mut self.pending_node_requests) {
            request.resolve(&None);
        }
        Next::Done
    }

    fn report_changed(&mut self, ctx: &mut Context<Self, ()>) {
        self.report = self.report.changed();
        self.report_owed(ctx);
    }

    /// Write what control is owed, unless there is no stream to write beside
    /// or a write is already outstanding.
    fn report_owed(&mut self, ctx: &mut Context<Self, ()>) {
        let RegState::Registered(active) = &mut self.state else {
            return;
        };
        if active.post.is_some() {
            return;
        }
        let Some(writing) = self.report.write() else {
            return;
        };
        self.report = writing;

        let post = self
            .params
            .map_request(&self.endpoints, false, &active.conn);
        let failures = active.failures;
        let session = self.session.clone();
        let runner = ctx.actor_ref().downgrade();
        let (complete, outcome) = oneshot::channel();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let result = timeout(REQUEST_TIMEOUT, post)
                .await
                .unwrap_or(Err(Failure::Unavailable(None)))
                .map(drop);
            // A POST which went unanswered is sent again, after a delay.
            let delay = match &result {
                Err(Failure::Unavailable(asked)) => Some(backoff::wait(failures, *asked)),
                _ => None,
            };
            if complete.send(result).is_ok() {
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                if let Some(runner) = runner.upgrade() {
                    let _sent = runner.tell(EndpointReady { session }).await;
                }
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
            Ok(()) => {
                active.failures = 0;
                self.report = self.report.acknowledged();
                self.report_owed(ctx);
            }
            // An unavailable endpoint POST says nothing about the map
            // stream. Do not interrupt it or extend any existing lease.
            Err(Failure::Unavailable(_)) => {
                active.failures = active.failures.saturating_add(1);
                self.report_owed(ctx);
            }
            Err(failure) => {
                self.failed(failure, ctx).await;
            }
        }
    }
}

impl Message<RegisterResult> for ControlRunner {
    type Reply = Next;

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
            return Next::Done;
        }

        let conn = match msg.result {
            Ok(conn) => conn,
            Err(failure) => return self.failed(failure, ctx).await,
        };
        // Any login is complete. Queries now wait for the map.
        if matches!(self.state, RegState::AuthRequired(_)) {
            self.state = RegState::NotRegistered {
                pending_auth_requests: Vec::new(),
            };
        }
        let request = self.params.map_request(&self.endpoints, true, &conn);
        Next::Map(
            conn,
            Box::pin(async move { request.await.map(|r| Box::new(r) as Reader) }),
        )
    }
}

impl Message<MapStarted> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: MapStarted, ctx: &mut Context<Self, ()>) {
        if !Arc::ptr_eq(&self.session, &msg.session)
            || !matches!(self.state, RegState::NotRegistered { .. })
        {
            return;
        }
        let reader = match msg.result {
            Ok(reader) => reader,
            Err(failure) => {
                self.failed(failure, ctx).await;
                return;
            }
        };
        let stream = map_updates(self.session.clone(), reader);
        let reader = ctx
            .actor_ref()
            .attach_stream(stream.boxed(), (), self.session.clone());
        self.state.update(
            RegState::Registered(ActiveMap {
                conn: msg.conn,
                reader,
                post: None,
                failures: 0,
                ping: None,
            }),
            AuthResponse::Authorized,
        );
        self.backoff.connected();
        self.report_owed(ctx);
    }
}

enum StreamEnd {
    Disconnected,
    LostSync,
}

impl ControlRunner {
    async fn end_stream(&mut self, reason: StreamEnd, ctx: &mut Context<Self, ()>) {
        // EOF can overtake a queued endpoint notification. Check the
        // completed status before retaining any offline authority.
        let mut asked = None;
        if let RegState::Registered(active) = &mut self.state
            && let Some(post) = active.post.take()
        {
            match post.finish().await {
                Ok(()) => self.report = self.report.acknowledged(),
                Err(Failure::Rejected) => {
                    self.failed(Failure::Rejected, ctx).await;
                    return;
                }
                Err(Failure::Unavailable(wait)) => asked = wait,
                Err(Failure::Pending(_)) => {}
            }
        }
        // A missed update invalidates the base for deltas. Wait for a
        // fresh map without treating a decode error as a login refusal.
        if matches!(reason, StreamEnd::LostSync) {
            if withdraw(&self.params.tracker, MapCommand::Withdraw)
                .await
                .is_err()
            {
                tracing::error!("failed to announce the withdrawal");
            }
            self.self_node = None;
        }
        self.reconnect(ctx.actor_ref(), asked);
    }
}

impl Message<MapEvent> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: MapEvent, ctx: &mut Context<Self, Self::Reply>) {
        if !matches!(self.state, RegState::Registered(_)) {
            return;
        }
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
            Err(
                map_stream::MapFailure::MachineDenied
                | map_stream::MapFailure::UnsupportedTailnetLock,
            ) => {
                self.failed(Failure::Rejected, ctx).await;
                return;
            }
            Err(map_stream::MapFailure::LostSync) => {
                self.end_stream(StreamEnd::LostSync, ctx).await;
                return;
            }
        };

        let apply = MapCommand::Apply(update.clone(), self.holder.clone());
        match self.params.tracker.ask(apply).await {
            Ok(receipt) => {
                self.holder = Some(receipt.holder);
                self.self_node = receipt.local;
            }
            Err(_) => {
                tracing::error!("the peer tracker lost the map");
                self.end_stream(StreamEnd::LostSync, ctx).await;
                return;
            }
        }
        let RegState::Registered(active) = &mut self.state else {
            return;
        };

        // A diagnostic echo also waits for HTTP. Permit one at a time
        // without holding up any later map frames.
        if msg.update.ping.is_some() && active.ping.as_ref().is_none_or(|ping| ping.is_finished()) {
            let msg = msg.clone();
            let url = self.params.config.server_url.clone();
            let conn = active.conn.clone();
            active.ping = Some(AbortOnDropHandle::new(tokio::spawn(async move {
                let ping = handle_ping(&msg.update, &url, &conn);
                let _ = tokio::time::timeout(REQUEST_TIMEOUT, ping).await;
            })));
        }

        if let Some(dial_plan) = &msg.update.dial_plan {
            let update = UpdateDialPlan {
                dial_plan: dial_plan.clone(),
            };
            match self
                .params
                .env
                .ask::<DialerActor, _>(None, update, true)
                .await
            {
                Ok(true) => tracing::trace!(new_dial_plan = ?dial_plan),
                Ok(false) => {}
                Err(error) => tracing::warn!(%error, "updating the dial plan"),
            }
        }

        if let Some(derp_map) = &msg.update.derp {
            let mut txn = self.params.env.kv_store().begin_transaction(KV_OWNER);
            txn.DerpMap.clear();
            for (id, region) in derp_map {
                txn.DerpMap.insert(*id, region.clone());
            }
            if let Err(error) = txn.commit() {
                tracing::error!(%error, "storing the DERP map");
            }
        }

        if self.self_node.is_some() {
            for req in core::mem::take(&mut self.pending_node_requests) {
                req.resolve(&self.self_node);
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
        self.report_changed(ctx);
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
                    let present = !self.params.env.kv_store().DerpLatency.is_empty();
                    // Skip an initial empty snapshot, but report removals too.
                    let had = core::mem::replace(&mut self.had_latencies, present);
                    if had || present {
                        self.report_changed(ctx);
                    }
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
        // This actor serves one dial at a time, so none may hang it.
        let dial = self
            .dialer
            .full_connect_next(&url, &self.env.keys.machine_keys);
        timeout(REQUEST_TIMEOUT, dial).await.unwrap_or_else(|_| {
            Err(ControlError::NetworkError(
                ts_control::Operation::ConnectToControlServer,
            ))
        })
    }

    #[message]
    fn update_dial_plan(&mut self, dial_plan: DialPlan) -> bool {
        self.dialer.update_dial_plan(&dial_plan)
    }
}

#[cfg(test)]
mod recovery;
#[cfg(test)]
mod review;
