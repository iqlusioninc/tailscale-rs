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
            Err(Failure::Unavailable)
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
                    assert!(matches!(result, Err(Failure::Unavailable)))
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

fn local_frame(key: ts_keys::NodePublicKey, last: u8) -> Vec<u8> {
    let node = json!({"ID":2, "StableID":"n2", "Key":key.to_string(),
        "Addresses":[format!("100.64.0.{last}/32"),"fd7a:115c:a1e0::2/128"]});
    let body = serde_json::to_vec(&json!({"Node":node, "Peers":[]})).unwrap();
    let mut frame = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    frame.extend(body);
    frame
}

#[tokio::test]
async fn removal_on_an_endpoint_update_stops_the_active_reader() {
    use super::super::{
        AuthResponse, AuthUrl, ControlRunner, Followup, Ipv4, MapEvent, RegisterResult, map_updates,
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
    let runner = ControlRunner::spawn(Params {
        connection: Some(ts_http_util::http2::connect(a).await.unwrap()),
        tracker: PeerTracker::spawn((env.clone(), Arc::new(core), 5.into())),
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
        let stale = RegisterResult {
            session: old,
            result: Err(Failure::Pending(
                "https://invalid.invalid/old".parse().unwrap(),
            )),
        };
        assert!(matches!(runner.ask(stale).await, Ok(Followup(None))));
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
        runner.ask(MapEvent::Next(frame)).await.unwrap();
        assert_eq!(
            runner.ask(AuthUrl).await.unwrap(),
            AuthResponse::KeyRejected
        );
        assert_eq!(runner.ask(Ipv4).await.unwrap(), None);
        assert!(closed.await.is_err());
    })
    .await
    .unwrap();
    server.abort();
}
