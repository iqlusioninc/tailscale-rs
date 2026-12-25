//! Narrow adapter for ts_control 0.8.1. Keep upstream's dialer, authenticated
//! HTTP/2 connection and wire types. Its register helper traces the serialized
//! key and ignores negative fields when MachineAuthorized is true.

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
    Unavailable,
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

    fn check(self, status: StatusCode) -> Result<(), Failure> {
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
            _ => Err(Failure::Unavailable),
        }
    }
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
        .map_err(|_| Failure::Unavailable)?;
    let node = node_key
        .to_string()
        .parse()
        .map_err(|_| Failure::Unavailable)?;
    let headers = [(HeaderName::from_static("ts-lb"), node)];
    let response = client
        .post(&url, headers, BytesBody::from(body))
        .await
        .map_err(|_| Failure::Unavailable)?;
    endpoint.check(response.status())?;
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
    let body = serde_json::to_vec(&request).map_err(|_| Failure::Unavailable);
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
    let body = serde_json::to_vec(&request).map_err(|_| Failure::Unavailable)?;
    let response = post(client, config, Endpoint::Register, request.node_key, body).await?;
    let mut body = Vec::new();
    response
        .take((MAX_REPLY + 1) as u64)
        .read_to_end(&mut body)
        .await
        .map_err(|_| Failure::Unavailable)?;
    if body.len() > MAX_REPLY {
        return Err(Failure::Rejected);
    }
    decision(&body)
}

#[cfg(test)]
mod tests;
