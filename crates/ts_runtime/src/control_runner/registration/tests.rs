//! No network or credentials. A duplex HTTP/2 connection exercises the
//! same serialization, headers and reply handling used after dialing.
use std::{
    convert::Infallible,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

use http_body_util::BodyExt;
use hyper::{Request, Response, body::Incoming, server::conn::http2::Builder, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;

use super::*;

const MARKER: &str = "synthetic-registration-marker";
const LINK: &str = "https://invalid.invalid/synthetic-registration-marker";

fn reply(approved: bool, expired: bool, error: &str, url: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "MachineAuthorized": approved, "NodeKeyExpired": expired,
        "Error": error, "AuthURL": url, "User": {"ID": 1},
        "Login": {"ID": 1, "Provider": "test", "LoginName": "test"}
    }))
    .unwrap()
}

#[test]
fn only_unambiguous_approval_succeeds() {
    for approved in [false, true] {
        for expired in [false, true] {
            for error in ["", MARKER] {
                for url in ["", LINK] {
                    let result = decision(&reply(approved, expired, error, url));
                    if !error.is_empty() || expired {
                        assert!(matches!(result, Err(Failure::Rejected)));
                    } else if !url.is_empty() {
                        assert!(matches!(result, Err(Failure::Pending(u)) if u.as_str() == LINK));
                    } else if approved {
                        assert!(result.is_ok());
                    } else {
                        assert!(matches!(result, Err(Failure::Rejected)));
                    }
                }
            }
        }
    }
    for invalid in [
        "garbage",
        "file:///tmp/path",
        "https://name:pass@invalid.invalid/",
    ] {
        assert!(matches!(
            decision(&reply(true, false, "", invalid)),
            Err(Failure::Rejected)
        ));
    }
    assert!(matches!(decision(b"{}"), Err(Failure::Rejected)));
}

#[test]
fn go_registration_status_is_independent_of_profile_encoding() {
    // encoding/json escapes HTML metacharacters. The caller needs the
    // original URL, including its query string, for a followup.
    let approved = br#"{"User":{"DisplayName":"A \u0026 B"},"Login":{},
        "NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"",
        "NodeKeySignature":null,"Error":""}"#;
    assert!(decision(approved).is_ok());
    let pending = br#"{"NodeKeyExpired":false,"MachineAuthorized":true,
        "AuthURL":"https://invalid.invalid/a?x=1\u0026y=2","Error":""}"#;
    assert!(matches!(decision(pending), Err(Failure::Pending(url))
        if url.query() == Some("x=1&y=2")));

    let mut status: serde_json::Value = serde_json::from_slice(approved).unwrap();
    for field in ["MachineAuthorized", "NodeKeyExpired", "Error", "AuthURL"] {
        let mut incomplete = status.clone();
        incomplete.as_object_mut().unwrap().remove(field);
        assert!(matches!(
            decision(&serde_json::to_vec(&incomplete).unwrap()),
            Err(Failure::Rejected)
        ));
    }

    status["NodeKeySignature"] = json!("");
    assert!(decision(&serde_json::to_vec(&status).unwrap()).is_ok());
    status["NodeKeySignature"] = json!("AQID");
    assert!(matches!(
        decision(&serde_json::to_vec(&status).unwrap()),
        Err(Failure::Rejected)
    ));
}

static LEAK: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Probe;
impl log::Log for Probe {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        let message = record.args().to_string();
        if message.contains(MARKER) {
            LEAK.store(true, Relaxed);
        }
        if message.contains("registration probe active") {
            ACTIVE.store(true, Relaxed);
        }
    }
    fn flush(&self) {}
}

async fn exchange(
    params: &Params,
    status: StatusCode,
    body: Vec<u8>,
    url: Option<Url>,
) -> Result<(), Failure> {
    let (a, b) = tokio::io::duplex(8192);
    let key = params.env.keys.node_keys.public;
    let followup = url.clone();
    let server = tokio::spawn(async move {
        let service = service_fn(move |req: Request<Incoming>| {
            let body = body.clone();
            let followup = followup.clone();
            async move {
                assert_eq!(req.method(), hyper::Method::POST);
                assert_eq!(req.uri().path(), "/machine/register");
                assert_eq!(req.headers()["ts-lb"], key.to_string());
                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(v["NodeKey"], key.to_string());
                assert_eq!(v["Ephemeral"], true);
                assert_eq!(v["Auth"]["AuthKey"], MARKER);
                assert_eq!(v["Followup"].as_str(), followup.as_ref().map(Url::as_str));
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .body(BytesBody::from(body))
                        .unwrap(),
                )
            }
        });
        let _result = Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(b), service)
            .await;
    });
    let client = ts_http_util::http2::connect(a).await.unwrap();
    let result = register(params, url, &client).await;
    drop(client);
    server.abort();
    if let Err(err) = server.await {
        assert!(err.is_cancelled(), "{err}");
    }
    result
}

#[tokio::test]
async fn no_credentials_in_diagnostics_even_with_log_always() {
    // Feature unification can enable the log bridge even under NoSubscriber.
    log::set_logger(&Probe).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    let _guard = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());
    tracing::info!("registration probe active");
    assert!(ACTIVE.load(Relaxed));
    let config = crate::Config {
        control_config: ts_control::Config {
            ephemeral: true,
            server_url: "https://invalid.invalid/".parse().unwrap(),
            ..Default::default()
        },
        keys: ts_keys::NodeState::generate(),
        auth_key: Some(MARKER.to_owned()),
    };
    assert!(!format!("{config:?}").contains(MARKER));
    let env = crate::Env::new(config.keys);
    let (core, _disco, _stun, _peers) =
        ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
    use crate::Spawn;
    let tracker = crate::PeerTracker::spawn((env.clone(), std::sync::Arc::new(core), 5.into()));
    let params = Params {
        connection: None,
        tracker,
        config: config.control_config,
        auth_key: config.auth_key,
        env,
    };
    let pending = exchange(&params, StatusCode::OK, reply(false, false, "", LINK), None).await;
    let Err(Failure::Pending(url)) = pending else {
        panic!("expected pending auth")
    };
    let response = super::super::AuthResponse::InteractiveAuthRequired(url.clone());
    assert!(!format!("{response:?}").contains(MARKER));
    assert!(
        exchange(
            &params,
            StatusCode::OK,
            reply(true, false, "", ""),
            Some(url)
        )
        .await
        .is_ok()
    );
    for (status, body) in [
        (StatusCode::OK, reply(true, false, MARKER, LINK)),
        (StatusCode::OK, vec![b' '; MAX_REPLY + 1]),
        (StatusCode::ACCEPTED, reply(true, false, "", "")),
        (StatusCode::UNAUTHORIZED, MARKER.as_bytes().to_vec()),
        (StatusCode::FORBIDDEN, MARKER.as_bytes().to_vec()),
    ] {
        assert!(matches!(
            exchange(&params, status, body, None).await,
            Err(Failure::Rejected)
        ));
    }
    for status in [
        StatusCode::NOT_FOUND,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        assert!(matches!(
            exchange(&params, status, reply(false, false, MARKER, ""), None).await,
            Err(Failure::Unavailable(_))
        ));
    }
    assert!(!LEAK.load(Relaxed));
}

#[tokio::test]
async fn map_refusal_differs_from_an_outage() {
    let keys = ts_keys::NodeState::generate();
    let config = ts_control::Config {
        server_url: "https://invalid.invalid/".parse().unwrap(),
        ..Default::default()
    };
    for status in [
        StatusCode::OK,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let (a, b) = tokio::io::duplex(8192);
        let node = keys.node_keys.public;
        let server = tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                assert_eq!(req.uri().path(), "/machine/map");
                assert_eq!(req.headers()["ts-lb"], node.to_string());
                let response = Response::builder()
                    .status(status)
                    .body(BytesBody::from("body"))
                    .unwrap();
                async move {
                    let _body = req.into_body().collect().await.unwrap();
                    Ok::<_, Infallible>(response)
                }
            });
            let _result = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(b), service)
                .await;
        });
        let client = ts_http_util::http2::connect(a).await.unwrap();
        for builder in [
            ts_control::MapRequestBuilder::new(&keys).as_stream(),
            ts_control::MapRequestBuilder::new(&keys).as_request(),
        ] {
            let result = map(&config, builder.build(), &client).await;
            match status {
                StatusCode::OK => assert!(result.is_ok()),
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                    assert!(matches!(result, Err(Failure::Unavailable(_))))
                }
                _ => assert!(matches!(result, Err(Failure::Rejected))),
            }
        }
        server.abort();
        if let Err(err) = server.await {
            assert!(err.is_cancelled(), "{err}");
        }
    }
}

#[test]
fn rate_limits_carry_the_wait_control_asked_for() {
    let asked = |status, header| match Endpoint::Map.check(status, header) {
        Err(Failure::Unavailable(wait)) => wait,
        _ => panic!("expected an outage"),
    };
    let seconds = |n| Some(std::time::Duration::from_secs(n));
    let (limited, busy) = (
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_eq!(asked(limited, Some("90")), seconds(90));
    assert_eq!(asked(busy, Some(" 5 ")), seconds(5));
    assert_eq!(asked(busy, None), None);
    assert_eq!(asked(StatusCode::INTERNAL_SERVER_ERROR, Some("90")), None);
    for unusable in [
        None,
        Some("0"),
        Some("3601"),
        Some("soon"),
        Some("Thu, 01 Jan 1970 00:00:00 GMT"),
    ] {
        let wait = asked(limited, unusable).unwrap();
        assert!((5..10).contains(&wait.as_secs()), "{unusable:?}");
    }
    let later = jiff::Timestamp::now() + std::time::Duration::from_secs(100);
    let date = later.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
    let wait = asked(limited, Some(&date)).unwrap();
    assert!((98..=100).contains(&wait.as_secs()), "{wait:?}");
}

fn local_frame(key: ts_keys::NodePublicKey, last: u8) -> Vec<u8> {
    let node = json!({"ID":2, "StableID":"n2", "Key":key.to_string(), "MachineAuthorized":true,
        "Addresses":[format!("100.64.0.{last}/32"),"fd7a:115c:a1e0::2/128"]});
    let body = serde_json::to_vec(&json!({"Node":node, "Peers":[]})).unwrap();
    let mut frame = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    frame.extend(body);
    frame
}

#[tokio::test]
async fn removal_on_an_endpoint_update_stops_the_active_reader() {
    exercise_removal(false).await;
}

#[tokio::test]
async fn terminal_refusal_resolves_peer_lookups() {
    exercise_removal(true).await;
}

async fn exercise_removal(check_lookups: bool) {
    use super::super::{
        AuthResponse, AuthUrl, ControlRunner, EndpointReady, Ipv4, MapEvent, Next, RegisterResult,
        map_updates,
    };
    use crate::{Env, PeerTracker, Spawn, direct::NewEndpoints};
    use futures::{StreamExt, stream};
    use http_body_util::{Full, StreamBody};
    use std::{sync::Arc, time::Duration};
    use ts_control::{Endpoint, EndpointType};

    let env = Env::new(ts_keys::NodeState::generate());
    let node = env.keys.node_keys.public;
    let (a, b) = tokio::io::duplex(8192);
    // The server keeps streaming until the client drops its reader.
    let (shutdown, mut closed) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let shutdown = Arc::new(std::sync::Mutex::new(Some(shutdown)));
        let service = service_fn(move |req: Request<Incoming>| {
            let shutdown = shutdown.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let response = if parts.uri.path() == "/machine/register" {
                    Response::new(
                        Full::new(bytes::Bytes::from(reply(true, false, "", ""))).boxed_unsync(),
                    )
                } else if request["Stream"] == true {
                    let guard = shutdown.lock().unwrap().take().unwrap();
                    let frame = hyper::body::Frame::data(bytes::Bytes::from(local_frame(node, 2)));
                    let stream = stream::once(async { Ok::<_, Infallible>(frame) }).chain(
                        stream::once(async move {
                            let _guard = guard;
                            std::future::pending().await
                        }),
                    );
                    Response::new(StreamBody::new(stream).boxed_unsync())
                } else {
                    Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(bytes::Bytes::new()).boxed_unsync())
                        .unwrap()
                };
                Ok::<_, Infallible>(response)
            }
        });
        let _result = Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(b), service)
            .await;
    });
    let (core, _disco, _stun, _peers) =
        ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
    let tracker = PeerTracker::spawn((env.clone(), Arc::new(core), 5.into()));
    let runner = ControlRunner::spawn(Params {
        connection: Some(ts_http_util::http2::connect(a).await.unwrap()),
        tracker: tracker.clone(),
        config: ts_control::Config {
            server_url: "https://invalid.invalid/".parse().unwrap(),
            ..Default::default()
        },
        auth_key: None,
        env,
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        assert_eq!(runner.ask(AuthUrl).await.unwrap(), AuthResponse::Authorized);
        let ip = Some("100.64.0.2".parse().unwrap());
        assert_eq!(runner.ask(Ipv4).await.unwrap(), ip);

        // Model the messages retained in the mailbox of an earlier runner.
        let old = Arc::new(());
        let bytes = local_frame(node, 3);
        let mut old_stream = std::pin::pin!(map_updates(old.clone(), &bytes[..]));
        let frame = old_stream.next().await.unwrap();
        runner.ask(MapEvent::Next(frame.clone())).await.unwrap();
        runner.ask(MapEvent::Finished(old.clone())).await.unwrap();
        runner
            .ask(EndpointReady {
                session: old.clone(),
            })
            .await
            .unwrap();
        let stale = RegisterResult {
            session: old,
            result: Err(Failure::Pending(
                "https://invalid.invalid/old".parse().unwrap(),
            )),
        };
        assert!(matches!(runner.ask(stale).await, Ok(Next::Done)));
        assert_eq!(runner.ask(Ipv4).await.unwrap(), ip);
        assert_eq!(
            closed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );

        let endpoint = Endpoint {
            endpoint: "127.0.0.1:4242".parse().unwrap(),
            ty: EndpointType::Local,
        };
        runner
            .ask(NewEndpoints(Arc::from([endpoint])))
            .await
            .unwrap();
        // NewEndpoints acknowledges scheduling. Closure of the live
        // stream confirms that the runner has processed the HTTP 404.
        assert!(closed.await.is_err());
        runner.ask(MapEvent::Next(frame)).await.unwrap();
        assert_eq!(
            runner.ask(AuthUrl).await.unwrap(),
            AuthResponse::KeyRejected
        );
        assert_eq!(runner.ask(Ipv4).await.unwrap(), None);
        if check_lookups {
            use crate::peer_tracker::{PeerByAcceptedRoute, PeerByName, PeerByTailnetIp};

            // The runner stays rejected and its reader is gone. There is no
            // next map to complete requests waiting for an initial snapshot.
            let addr = "100.64.0.1".parse().unwrap();
            let delay = Duration::from_secs(1);
            let (name, ip, route) = tokio::join!(
                tokio::time::timeout(
                    delay,
                    tracker.ask(PeerByName {
                        name: "a.example".into()
                    })
                ),
                tokio::time::timeout(delay, tracker.ask(PeerByTailnetIp { ip: addr })),
                tokio::time::timeout(delay, tracker.ask(PeerByAcceptedRoute { ip: addr })),
            );
            assert_eq!(
                (name.is_err(), ip.is_err(), route.is_err()),
                (false, false, false),
                "lookups timed out after terminal refusal (name, IP, route)"
            );
            assert!(name.unwrap().unwrap().is_none());
            assert!(ip.unwrap().unwrap().is_none());
            assert!(route.unwrap().unwrap().is_empty());
        }
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn endpoint_post_does_not_block_streamed_peer_removal() {
    exercise_stream(Change::RemovePeer).await;
}

#[tokio::test]
async fn requiring_tailnet_lock_retires_the_running_map() {
    exercise_stream(Change::RequireLock).await;
}

#[tokio::test]
async fn loss_of_approval_cancels_endpoint_updates() {
    exercise_stream(Change::DenyDuringPost).await;
}

#[tokio::test]
async fn loss_of_approval_cancels_ping_and_pending_endpoint_update() {
    exercise_stream(Change::DenyDuringPing).await;
}

#[tokio::test]
async fn endpoint_refusal_takes_precedence_over_newer_endpoints() {
    exercise_stream(Change::RejectPost).await;
}

#[tokio::test(start_paused = true)]
async fn endpoint_timeout_keeps_the_stream_and_flushes_latest_endpoints() {
    exercise_stream(Change::Timeout).await;
}

#[tokio::test]
async fn eof_cannot_discard_a_completed_endpoint_refusal() {
    exercise_stream(Change::EofAndReject).await;
}

#[tokio::test]
async fn self_denial_survives_an_escaped_capability_in_a_peer_patch() {
    exercise_stream(Change::EscapedPeer).await;
}

#[tokio::test]
async fn unreadable_expiry_patch_requires_a_fresh_map() {
    exercise_stream(Change::UnreadableExpiry).await;
}

#[tokio::test]
async fn eof_during_an_unanswered_post_preserves_the_existing_lease() {
    exercise_stream(Change::EofOnly).await;
}

#[derive(Clone, Copy)]
enum Change {
    EofAndReject,
    EofOnly,
    EscapedPeer,
    UnreadableExpiry,
    RemovePeer,
    RequireLock,
    DenyDuringPost,
    DenyDuringPing,
    RejectPost,
    Timeout,
}

async fn exercise_stream(change: Change) {
    use super::super::{AuthResponse, AuthUrl, ControlRunner, Ipv4};
    use crate::peer_tracker::PeerState;
    use crate::{Env, PeerTracker, Spawn, direct::NewEndpoints, peer_tracker::PeerByName};
    use futures::{StreamExt, stream};
    use http_body_util::{Full, StreamBody};
    use std::{sync::Arc, time::Duration};
    use tokio::sync::{Notify, mpsc, oneshot};
    use ts_control::{Endpoint, EndpointType};

    // Model an actor that is still handling a message when two independent
    // HTTP/2 streams complete. Both results are queued before it resumes.
    struct FinishBoth(Arc<Notify>, oneshot::Sender<StatusCode>);
    impl kameo::message::Message<FinishBoth> for ControlRunner {
        type Reply = ();
        async fn handle(&mut self, msg: FinishBoth, _: &mut kameo::message::Context<Self, ()>) {
            let super::super::RegState::Registered(active) = &mut self.state else {
                panic!()
            };
            // Joining the reader confirms that Kameo enqueued EOF.
            // Only then let HTTP finish and queue the endpoint notice.
            msg.0.notify_one();
            drop((&mut active.reader).await.unwrap().unwrap());
            msg.1.send(StatusCode::NOT_FOUND).unwrap();
            (&mut active.post.as_mut().unwrap().task).await.unwrap();
        }
    }

    // Observe the committed deletion independently of the stalled HTTP/2 stream.
    #[derive(kameo::Actor)]
    struct Deletion(Arc<Notify>);

    impl kameo::message::Message<Arc<PeerState>> for Deletion {
        type Reply = ();

        async fn handle(
            &mut self,
            state: Arc<PeerState>,
            _: &mut kameo::message::Context<Self, ()>,
        ) {
            if !state.deletions.is_empty() {
                self.0.notify_one();
            }
        }
    }

    fn data(v: serde_json::Value) -> Result<hyper::body::Frame<bytes::Bytes>, Infallible> {
        // encoding/json escapes an ampersand in a string by default.
        let body = serde_json::to_string(&v)
            .unwrap()
            .replace('&', r"\u0026")
            .into_bytes();
        let mut frame = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
        frame.extend(body);
        Ok(hyper::body::Frame::data(frame.into()))
    }
    let env = Env::new(ts_keys::NodeState::generate());
    let node = env.keys.node_keys.public;
    let remote_keys = ts_keys::NodeKeyPair::random();
    let remote = remote_keys.public;
    let deleted = Arc::new(Notify::new());
    let watcher = Deletion::spawn(Deletion(deleted.clone()));
    env.subscribe::<Arc<PeerState>>(&watcher).await.unwrap();
    let (a, b) = tokio::io::duplex(8192);
    // Give the test control over each outstanding HTTP response. Dropping
    // the server-side receiver also makes request cancellation observable.
    let (posts, mut replies) = mpsc::channel(3);
    // After losing the stream, hold back the next snapshot until the test has
    // observed the loss. The next session uses the same test connection.
    let (restarted, mut snapshots) = mpsc::channel(1);
    let remove = Arc::new(Notify::new());
    let server = tokio::spawn({
        let remove = remove.clone();
        let seen_stream = Arc::new(AtomicBool::new(false));
        async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let (posts, remove) = (posts.clone(), remove.clone());
                let (seen_stream, restarted) = (seen_stream.clone(), restarted.clone());
                async move {
                    let (parts, body) = req.into_parts();
                    let body = body.collect().await.unwrap().to_bytes();
                    let request = if parts.uri.path() == "/ping" {
                        assert!(body.starts_with(b"HTTP/1.1 200"));
                        json!({})
                    } else {
                        serde_json::from_slice(&body).unwrap()
                    };
                    let response = if parts.uri.path() == "/machine/register" {
                        Response::new(
                            Full::new(bytes::Bytes::from(reply(true, false, "", "")))
                                .boxed_unsync(),
                        )
                    } else if request["Stream"] == true {
                        let mut initial = json!({"Node":{"ID":2,"StableID":"n2","Key":node.to_string(),"MachineAuthorized":true,
                            "Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"]},
                            "Peers":[{"ID":7,"Key":remote.to_string(),"StableID":"n7","Name":"a.example.",
                                       "Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],"AllowedIPs":["100.64.0.1/32"]}]});
                        initial["PacketFilter"] = json!([{"SrcIPs":["100.64.0.1"],"IPProto":[17],
                            "DstPorts":[{"IP":"100.64.0.2","Ports":{"First":2022,"Last":2022}}]}]);
                        if matches!(change, Change::DenyDuringPing) {
                            // Base64 for GET /echo HTTP/1.1 followed by a blank line.
                            initial["PingRequest"] = json!({
                                "URL":"https://invalid.invalid/ping","URLIsNoise":true,
                                "Types":"c2n","Payload":"R0VUIC9lY2hvIEhUVFAvMS4xDQoNCg=="
                            });
                        }
                        let next = match change {
                            Change::RequireLock => {
                                json!({"TKAInfo":{"Head":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}})
                            }
                            Change::UnreadableExpiry => {
                                json!({"PeersChangedPatch":[{"NodeID":7,"KeyExpiry":"not a time"}]})
                            }
                            Change::EscapedPeer => {
                                let mut replacement = initial["Node"].clone();
                                replacement["MachineAuthorized"] = json!(false);
                                json!({"Node":replacement,"PeersChangedPatch":[{"NodeID":7,
                                    "CapMap":{"https://example.org/cap?a=\"1\"":[]}}]})
                            }
                            Change::EofOnly
                            | Change::EofAndReject
                            | Change::RemovePeer
                            | Change::RejectPost
                            | Change::Timeout => {
                                json!({"PeersRemoved":[7]})
                            }
                            Change::DenyDuringPost | Change::DenyDuringPing => {
                                let mut replacement = initial["Node"].clone();
                                replacement
                                    .as_object_mut()
                                    .unwrap()
                                    .remove("MachineAuthorized");
                                json!({"Node":replacement})
                            }
                        };
                        let rest = async move {
                            remove.notified().await;
                            if matches!(change, Change::EofOnly | Change::EofAndReject) {
                                stream::empty().boxed()
                            } else {
                                stream::iter([data(next)]).chain(stream::pending()).boxed()
                            }
                        };
                        let updates = stream::once(async move {
                            if seen_stream.swap(true, Relaxed) {
                                let (resume, wait) = oneshot::channel();
                                restarted.send(resume).await.unwrap();
                                wait.await.unwrap();
                            }
                            data(initial)
                        })
                        .chain(stream::once(rest).flatten());
                        Response::new(StreamBody::new(updates).boxed_unsync())
                    } else {
                        let (release, status) = oneshot::channel::<StatusCode>();
                        posts
                            .send((request["Endpoints"].clone(), release))
                            .await
                            .unwrap();
                        Response::builder()
                            .status(status.await.unwrap())
                            .body(Full::new(bytes::Bytes::new()).boxed_unsync())
                            .unwrap()
                    };
                    Ok::<_, Infallible>(response)
                }
            });
            let _result = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(b), service)
                .await;
        }
    });
    let (core, _disco, _stun, _peers) =
        ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());
    let core = Arc::new(core);
    let kv = env.kv_store().clone();
    let tracker = PeerTracker::spawn((env.clone(), core.clone(), 5.into()));
    let params = Params {
        connection: Some(ts_http_util::http2::connect(a).await.unwrap()),
        tracker: tracker.clone(),
        config: ts_control::Config {
            server_url: "https://invalid.invalid/".parse().unwrap(),
            ..Default::default()
        },
        auth_key: None,
        env,
    };
    let runner = ControlRunner::spawn(params);
    let deadline = if matches!(change, Change::Timeout) {
        super::super::REQUEST_TIMEOUT + Duration::from_secs(5)
    } else {
        Duration::from_secs(5)
    };
    tokio::time::timeout(deadline, async {
        assert_eq!(runner.ask(AuthUrl).await.unwrap(), AuthResponse::Authorized);
        assert!(runner.ask(Ipv4).await.unwrap().is_some());
        let query = || PeerByName {
            name: "a.example".into(),
        };
        assert!(tracker.ask(query()).await.unwrap().is_some());
        let endpoints = |port| {
            NewEndpoints(Arc::from([Endpoint {
                endpoint: ([127, 0, 0, 1], port).into(),
                ty: EndpointType::Local,
            }]))
        };
        // ts_http_util serializes requests until response headers arrive.
        // Hold the ping or the endpoint POST, never wait for both of them.
        let mut reply = if matches!(change, Change::DenyDuringPing) {
            let (first, reply) = replies.recv().await.unwrap();
            assert!(first.is_null());
            runner.ask(endpoints(4242)).await.unwrap();
            reply
        } else {
            runner.tell(endpoints(4242)).await.unwrap();
            let (first, reply) = replies.recv().await.unwrap();
            assert_eq!(first, json!(["127.0.0.1:4242"]));
            reply
        };
        runner.ask(endpoints(4243)).await.unwrap();
        runner.ask(endpoints(4244)).await.unwrap();

        if matches!(
            change,
            Change::EofAndReject | Change::EofOnly | Change::EscapedPeer | Change::UnreadableExpiry
        ) {
            let id = *kv
                .begin_ro_transaction(crate::peer_tracker::KV_OWNER)
                .Peers
                .into_iter()
                .next()
                .unwrap()
                .0;
            if matches!(change, Change::EofAndReject) {
                runner.ask(FinishBoth(remove.clone(), reply)).await.unwrap();
            } else {
                remove.notify_one();
            }
            // Once the next session asks for a map, the runner has handled
            // the end of this one.
            let resume = match change {
                Change::EofOnly => Some(snapshots.recv().await.unwrap()),
                _ => {
                    deleted.notified().await;
                    None
                }
            };
            let exchange = super::super::review::first_packet(
                &core,
                id,
                remote_keys.clone(),
                node,
                false,
                2022,
            )
            .await;
            if matches!(change, Change::EofOnly) {
                drop(resume);
                assert_eq!(exchange.unwrap().received.values().flatten().count(), 1);
                assert!(tracker.ask(query()).await.unwrap().is_some());
                return;
            }

            assert!(exchange.is_none(), "a fresh tunnel survived withdrawal");
            assert!(
                kv.begin_ro_transaction(crate::peer_tracker::KV_OWNER)
                    .Peers
                    .into_iter()
                    .next()
                    .is_none()
            );
            if matches!(change, Change::UnreadableExpiry) {
                // A new registration alone cannot restore the previous map.
                // A queued lookup and packet delivery recover with a fresh one.
                let resume = snapshots.recv().await.unwrap();
                let pending = tracker.ask(query()).enqueue().await.unwrap();
                resume.send(()).unwrap();
                assert!(pending.await.unwrap().is_some());
                let new_id = *kv
                    .begin_ro_transaction(crate::peer_tracker::KV_OWNER)
                    .Peers
                    .into_iter()
                    .next()
                    .unwrap()
                    .0;
                assert_ne!(id, new_id);
                let recovered = super::super::review::first_packet(
                    &core,
                    new_id,
                    remote_keys,
                    node,
                    false,
                    2022,
                )
                .await
                .unwrap();
                assert_eq!(recovered.received.values().flatten().count(), 1);
            } else {
                assert!(tracker.ask(query()).await.unwrap().is_none());
                assert_eq!(
                    runner.ask(AuthUrl).await.unwrap(),
                    AuthResponse::KeyRejected
                );
            }
            return;
        }
        if matches!(change, Change::RejectPost) {
            // No streamed deletion. The in-flight POST alone must retire
            // the map, even though a newer address is waiting to be sent.
            reply.send(StatusCode::NOT_FOUND).unwrap();
            deleted.notified().await;
            assert_eq!(
                runner.ask(AuthUrl).await.unwrap(),
                AuthResponse::KeyRejected
            );
            assert!(tracker.ask(query()).await.unwrap().is_none());
            assert!(replies.try_recv().is_err());
            return;
        }

        // Both the packet commit and the lookup must finish before the
        // server answers any outstanding request. No scheduling sleeps.
        remove.notify_one();
        deleted.notified().await;
        assert!(tracker.ask(query()).await.unwrap().is_none());
        if matches!(
            change,
            Change::RequireLock | Change::DenyDuringPost | Change::DenyDuringPing
        ) {
            assert_eq!(
                runner.ask(AuthUrl).await.unwrap(),
                AuthResponse::KeyRejected
            );
            assert!(runner.ask(Ipv4).await.unwrap().is_none());
            reply.closed().await;
            assert!(replies.try_recv().is_err());
        } else {
            // Only the newest snapshot follows a temporary POST failure.
            if matches!(change, Change::Timeout) {
                tokio::time::advance(super::super::REQUEST_TIMEOUT).await;
                reply.closed().await;
            } else {
                reply.send(StatusCode::SERVICE_UNAVAILABLE).unwrap();
            }
            let (last, finish) = replies.recv().await.unwrap();
            assert_eq!(last, json!(["127.0.0.1:4244"]));
            assert_eq!(runner.ask(AuthUrl).await.unwrap(), AuthResponse::Authorized);
            assert!(runner.ask(Ipv4).await.unwrap().is_some());
            finish.send(StatusCode::OK).unwrap();
        }
    })
    .await
    .unwrap();
    server.abort();
}
