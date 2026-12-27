//! Reconnection across control outages, and the peer table across updates.

use std::{
    convert::Infallible,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

use futures::{StreamExt, stream};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{Request, Response, body::Incoming, server::conn::http2::Builder, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::{sync::mpsc, time::Instant};

use super::*;
use crate::peer_tracker::PeerByTailnetIp;

struct Supervisor;

impl kameo::Actor for Supervisor {
    type Args = ();
    type Error = Infallible;

    async fn on_start(_: (), _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self)
    }
}

async fn start(
    env: &Env,
    server_url: url::Url,
    connection: Option<HttpConn>,
) -> (
    ActorRef<Supervisor>,
    ActorRef<PeerTracker>,
    ActorRef<ControlRunner>,
) {
    let (core, ..) = ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
    let supervisor = Supervisor::spawn(());
    let tracker = PeerTracker::supervise(&supervisor, (env.clone(), Arc::new(core), 5.into()))
        .spawn()
        .await;
    DialerActor::supervise(&supervisor, env.clone())
        .spawn()
        .await;
    let params = Params {
        connection,
        tracker: tracker.clone(),
        config: ts_control::Config {
            server_url,
            ..Default::default()
        },
        auth_key: None,
        env: env.clone(),
    };
    let runner = ControlRunner::supervise(&supervisor, params).spawn().await;
    (supervisor, tracker, runner)
}

type Frames = mpsc::UnboundedSender<Value>;

/// What the test server does with one map request.
enum Session {
    /// Never answer.
    Mute,
    /// Send these frames, then end the stream.
    Ends(Vec<Value>),
    /// Send these frames, then whatever the test sends, until dropped.
    Stays(Vec<Value>),
}

struct Script {
    registrations: AtomicUsize,
    writes: Mutex<Vec<Value>>,
    // Registration attempts answered with 503, counting from the second.
    outage: usize,
    sessions: Mutex<std::collections::VecDeque<Session>>,
    // Reports each map request, with the handle of a stream left open.
    maps: mpsc::UnboundedSender<(Instant, Option<Frames>)>,
}

fn frame(map: &Value) -> Result<hyper::body::Frame<bytes::Bytes>, Infallible> {
    let body = map.to_string();
    let len = u32::try_from(body.len()).unwrap().to_le_bytes();
    let wire = [&len[..], body.as_bytes()].concat();
    Ok(hyper::body::Frame::data(wire.into()))
}

fn full(env: &Env, peers: &[u8]) -> Value {
    let peers = peers
        .iter()
        .map(|id| {
            json!({"ID":id,"StableID":format!("n{id}"),
                "Key":ts_keys::NodeKeyPair::random().public.to_string(),
                "Addresses":[format!("100.64.0.{id}/32"), format!("fd7a:115c:a1e0::{id}/128")]})
        })
        .collect::<Vec<_>>();
    json!({"Node":{"ID":2,"StableID":"n2","Key":env.keys.node_keys.public.to_string(),
            "MachineAuthorized":true,
            "Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"]},
        "Peers":peers})
}

async fn serve(
    script: Arc<Script>,
    request: Request<Incoming>,
) -> Result<Response<UnsyncBoxBody<bytes::Bytes, Infallible>>, Infallible> {
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let request: Value = serde_json::from_slice(&body).unwrap();
    let reply = |status, body: String| {
        Ok(Response::builder()
            .status(status)
            .body(Full::new(bytes::Bytes::from(body)).boxed_unsync())
            .unwrap())
    };
    if path == "/machine/register" {
        let attempt = script.registrations.fetch_add(1, Relaxed);
        let down = (1..=script.outage).contains(&attempt);
        let body = json!({"MachineAuthorized":true,"NodeKeyExpired":false,"AuthURL":"","Error":""});
        return reply(if down { 503 } else { 200 }, body.to_string());
    }
    if request["Stream"] != true {
        script.writes.lock().unwrap().push(request);
        return reply(200, String::new());
    }
    let session = script.sessions.lock().unwrap().pop_front();
    let (frames, later) = mpsc::unbounded_channel();
    let later = stream::unfold(later, async |mut later| {
        later.recv().await.map(|map| (frame(&map), later))
    });
    let (body, open) = match session {
        Some(Session::Ends(maps)) => (stream::iter(maps).map(|m| frame(&m)).boxed(), None),
        Some(Session::Stays(maps)) => (
            stream::iter(maps).map(|m| frame(&m)).chain(later).boxed(),
            Some(frames),
        ),
        Some(Session::Mute) | None => {
            script.maps.send((Instant::now(), None)).unwrap();
            return std::future::pending().await;
        }
    };
    script.maps.send((Instant::now(), open)).unwrap();
    Ok(Response::new(StreamBody::new(body).boxed_unsync()))
}

/// A control server following `sessions`, and a runner connected to it.
async fn scripted(
    env: &Env,
    outage: usize,
    sessions: Vec<Session>,
) -> (
    Arc<Script>,
    mpsc::UnboundedReceiver<(Instant, Option<Frames>)>,
    (
        ActorRef<Supervisor>,
        ActorRef<PeerTracker>,
        ActorRef<ControlRunner>,
    ),
) {
    let (maps, requests) = mpsc::unbounded_channel();
    let script = Arc::new(Script {
        registrations: AtomicUsize::new(0),
        writes: Mutex::new(Vec::new()),
        outage,
        sessions: Mutex::new(sessions.into()),
        maps,
    });
    let (client, server) = tokio::io::duplex(1 << 16);
    let served = script.clone();
    let service = service_fn(move |request| serve(served.clone(), request));
    tokio::spawn(
        Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(server), service),
    );
    let connection = ts_http_util::http2::connect(client).await.unwrap();
    let url = "https://invalid.invalid/".parse().unwrap();
    let actors = start(env, url, Some(connection)).await;
    (script, requests, actors)
}

async fn has_peer(tracker: &ActorRef<PeerTracker>, id: u8) -> bool {
    let ip = format!("100.64.0.{id}").parse().unwrap();
    tracker.ask(PeerByTailnetIp { ip }).await.unwrap().is_some()
}

async fn until_peer(tracker: &ActorRef<PeerTracker>, id: u8, present: bool) {
    while has_peer(tracker, id).await != present {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_long_outage_is_survived_and_later_removals_apply() {
    let env = Env::new(ts_keys::NodeState::generate());
    let before = full(&env, &[7]);
    let after = full(&env, &[7, 8]);
    // Eight refused attempts are more than a supervisor's restart budget.
    let (script, mut requests, (_supervisor, tracker, runner)) = scripted(
        &env,
        8,
        vec![Session::Ends(vec![before]), Session::Stays(vec![after])],
    )
    .await;

    tokio::time::timeout(Duration::from_secs(600), async {
        let (lost, _) = requests.recv().await.unwrap();
        until_peer(&tracker, 7, true).await;
        // The stream has ended. Authority outlives it throughout the outage.
        while script.registrations.load(Relaxed) < 6 {
            assert!(has_peer(&tracker, 7).await);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (back, frames) = requests.recv().await.unwrap();
        assert_eq!(script.registrations.load(Relaxed), 10);
        // 1+2+4+8+16+30+30+30+30 seconds, less at most half to jitter.
        assert!(
            (75..=152).contains(&(back - lost).as_secs()),
            "{:?}",
            back - lost
        );
        until_peer(&tracker, 8, true).await;

        let frames = frames.unwrap();
        frames.send(json!({"PeersRemoved":[8]})).unwrap();
        until_peer(&tracker, 8, false).await;
        assert!(has_peer(&tracker, 7).await);
        assert!(runner.is_alive());
    })
    .await
    .unwrap();
}

struct CountWaiters;

impl kameo::message::Message<CountWaiters> for ControlRunner {
    type Reply = (usize, usize);
    async fn handle(
        &mut self,
        _: CountWaiters,
        _: &mut kameo::message::Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let RegState::NotRegistered {
            pending_auth_requests,
        } = &self.state
        else {
            panic!("expected pending map")
        };
        (
            pending_auth_requests.len(),
            self.pending_node_requests.len(),
        )
    }
}

#[tokio::test(start_paused = true)]
async fn canceled_queries_do_not_accumulate_across_retries() {
    let env = Env::new(ts_keys::NodeState::generate());
    let (_script, mut requests, (_supervisor, _tracker, runner)) = scripted(
        &env,
        2,
        vec![Session::Mute, Session::Stays(vec![full(&env, &[7])])],
    )
    .await;
    tokio::time::timeout(Duration::from_secs(240), async {
        requests.recv().await.unwrap();
        let live_auth = runner.ask(AuthUrl).enqueue().await.unwrap();
        let live_addr = runner.ask(Ipv4).enqueue().await.unwrap();
        for _ in 0..256 {
            let auth = runner.ask(AuthUrl).enqueue().await.unwrap();
            let addr = runner.ask(Ipv4).enqueue().await.unwrap();
            // Let both queries reach the actor before canceling them.
            runner.ask(CountWaiters).await.unwrap();
            drop((auth, addr));
        }
        let (auth, addr) = runner.ask(CountWaiters).await.unwrap();
        // Some canceled entries can remain until the next growth.
        assert!(auth <= 8 && addr <= 8, "auth={auth}, addr={addr}");
        // One map timeout and two registration failures later, neither
        // surviving caller should have to repeat the query.
        let (_, _open) = requests.recv().await.unwrap();
        assert_eq!(live_auth.await.unwrap(), AuthResponse::Authorized);
        assert_eq!(
            live_addr.await.unwrap(),
            Some("100.64.0.2".parse().unwrap())
        );
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn silence_is_bounded_by_the_watchdog() {
    let env = Env::new(ts_keys::NodeState::generate());
    let (_script, mut requests, (_supervisor, tracker, _runner)) = scripted(
        &env,
        0,
        vec![
            Session::Mute,
            Session::Stays(vec![full(&env, &[7])]),
            Session::Stays(vec![full(&env, &[8])]),
        ],
    )
    .await;

    tokio::time::timeout(Duration::from_secs(900), async {
        // No response to the initial request.
        let (first, _) = requests.recv().await.unwrap();
        let (second, frames) = requests.recv().await.unwrap();
        assert!((120..=125).contains(&(second - first).as_secs()));
        until_peer(&tracker, 7, true).await;

        // Each frame, however small, restarts the watchdog.
        let frames = frames.unwrap();
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(100)).await;
            frames.send(json!({"KeepAlive":true})).unwrap();
        }
        assert!(requests.try_recv().is_err());
        let quiet = Instant::now();

        // Then nothing: the stream is abandoned and its sender finds it closed.
        let (third, _open) = requests.recv().await.unwrap();
        assert!(
            (120..=185).contains(&(third - quiet).as_secs()),
            "{:?}",
            third - quiet
        );
        frames.closed().await;
        until_peer(&tracker, 8, true).await;
        assert!(!has_peer(&tracker, 7).await);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_peer_lookup_requires_a_unique_host_address() {
    let env = Env::new(ts_keys::NodeState::generate());
    let mut map = full(&env, &[7, 8, 9, 10]);
    map["Peers"][1]["Addresses"][0] = map["Peers"][0]["Addresses"][0].clone();
    map["Peers"][2]["Addresses"][0] = json!("100.64.1.9/24");
    map["Peers"][3]["Addresses"][0] = map["Node"]["Addresses"][0].clone();
    let (_script, mut requests, (_supervisor, tracker, _runner)) =
        scripted(&env, 0, vec![Session::Stays(vec![map])]).await;

    tokio::time::timeout(Duration::from_secs(10), async {
        let (_, frames) = requests.recv().await.unwrap();
        let lookup = async |addr: &str| {
            let ip = addr.parse().unwrap();
            tracker
                .ask(PeerByTailnetIp { ip })
                .await
                .unwrap()
                .map(|n| n.id)
        };
        // Conflicting IPv4 records retain their independent IPv6 identities.
        assert_eq!(lookup("fd7a:115c:a1e0::7").await, Some(7));
        assert_eq!(lookup("fd7a:115c:a1e0::8").await, Some(8));
        assert_eq!(lookup("100.64.0.7").await, None);
        assert_eq!(lookup("100.64.1.91").await, None);
        assert_eq!(lookup("100.64.0.2").await, None);

        frames.unwrap().send(json!({"PeersRemoved":[8]})).unwrap();
        while lookup("fd7a:115c:a1e0::8").await.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(lookup("100.64.0.7").await, Some(7));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn startup_does_not_depend_on_control() {
    let env = Env::new(ts_keys::NodeState::generate());
    // The listener is dropped at once, so connections are refused.
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let url = format!("http://{address}/").parse().unwrap();
    let (supervisor, _tracker, runner) = start(&env, url, None).await;

    tokio::time::timeout(Duration::from_secs(1), env.wait::<ControlRunner>(None))
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(supervisor.is_alive() && runner.is_alive());
}

fn table(env: &Env) -> Vec<(ts_transport::PeerId, ts_control::Node)> {
    let txn = env
        .kv_store()
        .begin_ro_transaction(crate::peer_tracker::KV_OWNER);
    txn.Peers
        .into_iter()
        .map(|(id, node)| (*id, node.clone()))
        .collect()
}

#[tokio::test]
async fn simultaneous_renames_and_key_conflicts_keep_the_session() {
    let env = Env::new(ts_keys::NodeState::generate());
    let [k7, k8] = [(); 2].map(|()| ts_keys::NodeKeyPair::random().public);
    let peer = |id: u8, name: &str, key: ts_keys::NodePublicKey| {
        json!({"ID":id,"StableID":format!("n{id}"),"Name":format!("{name}.example."),
            "Key":key.to_string(),
            "Addresses":[format!("100.64.0.{id}/32"), format!("fd7a:115c:a1e0::{id}/128")]})
    };
    let mut first = full(&env, &[]);
    first["Peers"] = json!([peer(7, "x", k7), peer(8, "y", k8)]);
    let (_script, mut requests, (_supervisor, tracker, _runner)) =
        scripted(&env, 0, vec![Session::Stays(vec![first])]).await;

    // The admitted peers as (NodeID, hostname, key), with their `PeerId`s.
    let view = || {
        let mut rows = table(&env);
        rows.sort_by_key(|(_, node)| node.id);
        rows.into_iter()
            .map(|(id, node)| ((node.id, node.hostname, node.node_key), id))
            .unzip::<_, _, Vec<_>, Vec<_>>()
    };
    let row = |id, name: &str, key| (id, name.to_owned(), key);
    let settle = async |want: Vec<(i64, String, ts_keys::NodePublicKey)>| {
        while view().0 != want {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        view().1
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        let (_, frames) = requests.recv().await.unwrap();
        let frames = frames.unwrap();
        let ids = settle(vec![row(7, "x", k7), row(8, "y", k8)]).await;
        let update = |peers: Value| frames.send(json!({"PeersChanged":peers})).unwrap();

        // Names, then keys, change hands within one update.
        update(json!([peer(7, "y", k7), peer(8, "x", k8)]));
        assert_eq!(settle(vec![row(7, "y", k7), row(8, "x", k8)]).await, ids);
        update(json!([peer(7, "y", k8), peer(8, "x", k7)]));
        assert_eq!(settle(vec![row(7, "y", k8), row(8, "x", k7)]).await, ids);
        let name = || "x.example".into();
        let found = tracker.ask(crate::peer_tracker::PeerByName { name: name() });
        assert_eq!(found.await.unwrap().unwrap().id, 8);

        // Two records claim one key: neither is admitted until that ends.
        update(json!([peer(8, "x", k8)]));
        settle(Vec::new()).await;
        let found = tracker.ask(crate::peer_tracker::PeerByName { name: name() });
        assert!(found.await.unwrap().is_none());
        update(json!([peer(8, "x", k7)]));
        assert_eq!(settle(vec![row(7, "y", k8), row(8, "x", k7)]).await, ids);

        // All of this happened on one map session.
        assert!(requests.try_recv().is_err());
    })
    .await
    .unwrap();
}

struct Crash;

impl kameo::message::Message<Crash> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _: Crash, _: &mut kameo::message::Context<Self, ()>) {
        panic!("injected tracker failure");
    }
}

#[tokio::test]
async fn a_restarted_tracker_gets_a_complete_map() {
    let env = Env::new(ts_keys::NodeState::generate());
    let (_script, mut requests, (_supervisor, tracker, _runner)) = scripted(
        &env,
        0,
        vec![
            Session::Stays(vec![full(&env, &[7])]),
            Session::Stays(vec![full(&env, &[8])]),
        ],
    )
    .await;

    tokio::time::timeout(Duration::from_secs(10), async {
        let (_, frames) = requests.recv().await.unwrap();
        until_peer(&tracker, 7, true).await;

        // The replacement keeps nothing its predecessor installed.
        tracker.tell(Crash).await.unwrap();
        while !table(&env).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The runner finds out from the next frame, and starts again.
        frames.unwrap().send(json!({"KeepAlive":true})).unwrap();
        until_peer(&tracker, 8, true).await;
        assert!(!has_peer(&tracker, 7).await);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_fresh_peer_map_retires_the_previous_self_node() {
    let env = Env::new(ts_keys::NodeState::generate());
    let before = full(&env, &[7]);
    let mut after = full(&env, &[8]);
    let mut replacement = after.as_object_mut().unwrap().remove("Node").unwrap();
    replacement["Addresses"] = json!(["100.64.0.3/32", "fd7a:115c:a1e0::3/128"]);
    let (_script, mut requests, (_supervisor, tracker, runner)) = scripted(
        &env,
        0,
        vec![Session::Stays(vec![before]), Session::Stays(vec![after])],
    )
    .await;

    tokio::time::timeout(Duration::from_secs(15), async {
        let (_, first) = requests.recv().await.unwrap();
        until_peer(&tracker, 7, true).await;
        assert_eq!(
            runner.ask(Ipv4).await.unwrap(),
            Some("100.64.0.2".parse().unwrap())
        );
        drop(first);
        let (_, second) = requests.recv().await.unwrap();
        let second = second.unwrap();
        until_peer(&tracker, 8, true).await;
        assert!(!has_peer(&tracker, 7).await);

        // PeerTracker already cleared the old local identity. The SDK must
        // wait for this stream's Node, even if it began with a peer list.
        let answer = runner.ask(Ipv4).enqueue().await.unwrap();
        second.send(json!({"Node":replacement})).unwrap();
        assert_eq!(answer.await.unwrap(), Some("100.64.0.3".parse().unwrap()));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn restart_never_publishes_a_delta_without_its_base() {
    let env = Env::new(ts_keys::NodeState::generate());
    let mut base = full(&env, &[7, 8, 9]);
    // 7 and 8 share a key. Neither is eligible before or after the refresh.
    base["Peers"][1]["Key"] = base["Peers"][0]["Key"].clone();
    let mut changed = base["Peers"][0].clone();
    changed["Name"] = json!("renamed.example.");
    let delta = json!({"Node":base["Node"], "PeersChanged":[changed]});
    let (_script, mut requests, (_supervisor, tracker, _runner)) = scripted(
        &env,
        0,
        vec![
            Session::Stays(vec![base.clone()]),
            Session::Stays(vec![base]),
        ],
    )
    .await;

    tokio::time::timeout(Duration::from_secs(10), async {
        let (_, first) = requests.recv().await.unwrap();
        until_peer(&tracker, 9, true).await;
        assert!(!has_peer(&tracker, 7).await);
        tracker.tell(Crash).await.unwrap();
        while !table(&env).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // The replacement owes this lookup a response from a complete map.
        let ip = "100.64.0.7".parse().unwrap();
        let pending = tracker.ask(PeerByTailnetIp { ip }).enqueue().await.unwrap();
        first.unwrap().send(delta).unwrap();
        let (_, _second) = requests.recv().await.unwrap();
        until_peer(&tracker, 9, true).await;
        assert!(!has_peer(&tracker, 7).await);
        assert_eq!(pending.await.unwrap().map(|node| node.id), None);
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn endpoint_changes_during_an_outage_get_a_writable_post() {
    let env = Env::new(ts_keys::NodeState::generate());
    let (script, mut requests, (_supervisor, tracker, runner)) = scripted(
        &env,
        2,
        vec![
            Session::Ends(vec![full(&env, &[7])]),
            Session::Stays(vec![full(&env, &[8])]),
        ],
    )
    .await;
    tokio::time::timeout(Duration::from_secs(30), async {
        requests.recv().await.unwrap();
        while script.registrations.load(Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Endpoint changes while registration is failing. With v68 and
        // later, control can ignore endpoints on a streaming request.
        for port in [4242, 4243] {
            let ep = Endpoint {
                endpoint: ([127, 0, 0, 1], port).into(),
                ty: ts_control::EndpointType::Local,
            };
            runner
                .ask(direct::NewEndpoints(Arc::from([ep])))
                .await
                .unwrap();
        }
        let (_, _open) = requests.recv().await.unwrap();
        until_peer(&tracker, 8, true).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let writes = script.writes.lock().unwrap();
        assert_eq!(
            writes.last().map(|post| &post["Endpoints"]),
            Some(&json!(["127.0.0.1:4243"]))
        );
    })
    .await
    .unwrap();
}
