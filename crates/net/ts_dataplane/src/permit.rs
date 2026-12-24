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
