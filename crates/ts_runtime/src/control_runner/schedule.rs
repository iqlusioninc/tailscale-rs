//! Delays between control connection attempts, before jitter.

use std::time::Duration;

// The ceiling of the Go client's reconnect delay.
pub(super) const MAX_DELAY: Duration = Duration::from_secs(30);

// Go's `maxRetryWindow`: the longest control can ask a client to wait.
pub(super) const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

/// The delay before the attempt at `position` in its series: none for the first,
/// then doubling up to [`MAX_DELAY`].
pub(super) fn delay(position: u32) -> Duration {
    match position.checked_sub(1) {
        None => Duration::ZERO,
        Some(doublings) => Duration::from_secs(1 << doublings.min(5)).min(MAX_DELAY),
    }
}

/// Wait at least as long as control asked, within [`MAX_RETRY_AFTER`].
pub(super) fn honor(delay: Duration, asked: Option<Duration>) -> Duration {
    asked.map_or(delay, |asked| delay.max(asked.min(MAX_RETRY_AFTER)))
}
