//! Last check on a decrypted source or a pending packet's destination.
//!
//! The caller holds the data plane lock, so the peer's tunnel, the address
//! lookup, and both node deadlines belong to one publication. A missing
//! owner denies access. A missing deadline means the full control record
//! has no finite bound. All finite times are Unix nanoseconds.

/// A peer number is meaningful only for the lifetime of its installed key.
/// Replacing the key destroys the tunnel and its queue before installing it.
pub(crate) fn permits(
    peer: u32,
    owner: Option<u32>,
    now: u64,
    local_until: Option<u64>,
    remote_until: Option<u64>,
) -> bool {
    owner == Some(peer)
        && local_until.is_none_or(|end| now < end)
        && remote_until.is_none_or(|end| now < end)
}

/// The most traffic a control record allows, even under a wildcard packet rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAccess {
    /// The packet filter may authorize new flows.
    Filtered,
    /// Only replies to locally initiated flows can reach the overlay.
    RepliesOnly,
    /// Reserve the peer's routes without installing a tunnel.
    Blocked,
}

impl PeerAccess {
    /// Read the restrictions before converting the wire node to a public SDK node.
    /// This SDK has no peer API, so an API-only peer has no usable service.
    pub fn from_control(jailed: bool, unsigned_peer_api_only: bool) -> Self {
        if unsigned_peer_api_only {
            Self::Blocked
        } else if jailed {
            Self::RepliesOnly
        } else {
            Self::Filtered
        }
    }

    /// A filter can authorize new traffic only for an unrestricted peer.
    pub(crate) fn admits(self, reply: bool, rule: impl FnOnce() -> bool) -> bool {
        match self {
            Self::Blocked => false,
            Self::RepliesOnly => reply,
            Self::Filtered => reply || rule(),
        }
    }
}
