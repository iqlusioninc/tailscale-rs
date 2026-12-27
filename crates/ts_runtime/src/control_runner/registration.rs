//! Narrow adapter for ts_control 0.8.1. Keep upstream's dialer, authenticated
//! HTTP/2 connection and wire types. Its register helper traces the serialized
//! key and ignores negative fields when MachineAuthorized is true.

use std::time::Duration;

use jiff::Timestamp;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use ts_capabilityversion::CapabilityVersion;
use ts_control::client::HttpConn;
use ts_control_serde::{HostInfo, RegisterAuth, RegisterRequest};
use ts_http_util::{BytesBody, ClientExt, HeaderName, ResponseExt, StatusCode};
use url::Url;

use super::Params;

// Much larger than an ordinary registration, including a followup URL.
// Enforce this while streaming, independently of the Content-Length header.
const MAX_REPLY: usize = 1 << 20;

pub(super) enum Failure {
    Pending(Url),
    Rejected,
    /// Nothing was decided. Control may ask for a delay before trying again.
    Unavailable(Option<Duration>),
}

// Only these fields in tailcfg.RegisterResponse decide admission. Go's
// JSON encoder can escape characters in both profile data and the URL.
// Borrowed &str fields cannot decode those escapes. Skip the profile
// entirely and require the four status fields emitted even at zero values.
// No Debug implementation here, as both strings can be sensitive.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Admission {
    machine_authorized: bool,
    node_key_expired: bool,
    #[serde(rename = "AuthURL")]
    auth_url: String,
    error: String,
    node_key_signature: Option<String>,
}

fn decision(body: &[u8]) -> Result<(), Failure> {
    // Never log errors containing data from either body. Control's Error
    // takes precedence over *all* other fields, including an auth URL.
    let reply: Admission = serde_json::from_slice(body).map_err(|_| Failure::Rejected)?;
    // A signature asks the client to re-sign and retry with a new node
    // key (control/controlclient/direct.go). This SDK cannot do so.
    if !reply.error.is_empty()
        || reply.node_key_expired
        || reply.node_key_signature.is_some_and(|s| !s.is_empty())
    {
        return Err(Failure::Rejected);
    }
    if !reply.auth_url.is_empty() {
        let url = Url::parse(&reply.auth_url).map_err(|_| Failure::Rejected)?;
        if !matches!(url.scheme(), "https" | "http")
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Failure::Rejected);
        }
        return Err(Failure::Pending(url));
    }
    reply
        .machine_authorized
        .then_some(())
        .ok_or(Failure::Rejected)
}

#[derive(Clone, Copy)]
enum Endpoint {
    Register,
    Map,
}

impl Endpoint {
    fn path(self) -> &'static str {
        match self {
            Self::Register => "machine/register",
            Self::Map => "machine/map",
        }
    }

    fn check(self, status: StatusCode, retry_after: Option<&str>) -> Result<(), Failure> {
        match (self, status) {
            (_, StatusCode::OK) => Ok(()),
            (_, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => Err(Failure::Rejected),
            // Tailscale controlclient.ErrNodeRemoved and Headscale's
            // map handler use 404 for a deleted node or its owner. A
            // missing registration endpoint has no such meaning.
            (Self::Map, StatusCode::NOT_FOUND) => Err(Failure::Rejected),
            // No other success status carries the required response.
            (_, status) if status.is_success() => Err(Failure::Rejected),
            // In particular, rate limiting and service outages establish
            // nothing about existing grants, even with an error body.
            // As in Go, 429 is a rate limit, as is 503 with Retry-After.
            (_, StatusCode::TOO_MANY_REQUESTS) => {
                Err(Failure::Unavailable(Some(retry_delay(retry_after))))
            }
            (_, StatusCode::SERVICE_UNAVAILABLE) if retry_after.is_some() => {
                Err(Failure::Unavailable(Some(retry_delay(retry_after))))
            }
            _ => Err(Failure::Unavailable(None)),
        }
    }
}

/// The wait a `Retry-After` header asks for. As Go's client, fall back to a few
/// seconds if it is absent, unreadable, past, or more than an hour.
fn retry_delay(header: Option<&str>) -> Duration {
    header
        .and_then(|value| match value.trim().parse() {
            Ok(seconds) => Some(Duration::from_secs(seconds)),
            Err(_) => {
                let at = jiff::fmt::rfc2822::parse(value.trim()).ok()?.timestamp();
                Duration::try_from(at.duration_since(Timestamp::now())).ok()
            }
        })
        .filter(|wait| !wait.is_zero() && *wait <= Duration::from_secs(3600))
        .unwrap_or_else(|| Duration::from_secs(rand::random_range(5..10)))
}

async fn post(
    client: &HttpConn,
    config: &ts_control::Config,
    endpoint: Endpoint,
    node_key: ts_keys::NodePublicKey,
    body: Vec<u8>,
) -> Result<impl AsyncRead + Send + Unpin + 'static + use<>, Failure> {
    let url = config
        .server_url
        .join(endpoint.path())
        .map_err(|_| Failure::Unavailable(None))?;
    let node = node_key
        .to_string()
        .parse()
        .map_err(|_| Failure::Unavailable(None))?;
    let headers = [(HeaderName::from_static("ts-lb"), node)];
    let response = client
        .post(&url, headers, BytesBody::from(body))
        .await
        .map_err(|_| Failure::Unavailable(None))?;
    let retry_after = response.headers().get("retry-after");
    endpoint.check(response.status(), retry_after.and_then(|v| v.to_str().ok()))?;
    Ok(response.into_read())
}

pub(super) fn map(
    config: &ts_control::Config,
    request: ts_control::MapRequest<'_>,
    client: &HttpConn,
) -> impl Future<Output = Result<impl AsyncRead + Send + Unpin + use<>, Failure>> + use<> {
    // Serialize the borrowed map before handing the network operation
    // to another task. The task needs neither the actor nor its auth key.
    let node = request.node_key;
    let body = serde_json::to_vec(&request).map_err(|_| Failure::Unavailable(None));
    let client = client.clone();
    let config = config.clone();
    async move { post(&client, &config, Endpoint::Map, node, body?).await }
}

pub(super) async fn register(
    params: &Params,
    followup: Option<Url>,
    client: &HttpConn,
) -> Result<(), Failure> {
    let config = &params.config;
    let keys = &params.env.keys;
    let request = RegisterRequest {
        version: CapabilityVersion::CURRENT,
        node_key: keys.node_keys.public,
        nl_key: Some(keys.network_lock_keys.public),
        hostinfo: HostInfo {
            hostname: config.hostname.as_deref(),
            app: &config.format_client_name(),
            ipn_version: ts_control::PKG_VERSION,
            ..Default::default()
        },
        auth: params.auth_key.as_deref().map(RegisterAuth::from),
        followup,
        ephemeral: config.ephemeral,
        ..Default::default()
    };
    let body = serde_json::to_vec(&request).map_err(|_| Failure::Unavailable(None))?;
    let response = post(client, config, Endpoint::Register, request.node_key, body).await?;
    let mut body = Vec::new();
    response
        .take((MAX_REPLY + 1) as u64)
        .read_to_end(&mut body)
        .await
        .map_err(|_| Failure::Unavailable(None))?;
    if body.len() > MAX_REPLY {
        return Err(Failure::Rejected);
    }
    decision(&body)
}

#[cfg(test)]
mod tests;
