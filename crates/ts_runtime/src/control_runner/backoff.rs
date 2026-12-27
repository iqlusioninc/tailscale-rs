//! Spacing of control connection attempts.

use std::time::Duration;

use tokio::time::Instant;

use super::schedule::{delay, honor};

// A session which lasted this long ends the series of failures before it.
const SETTLED: Duration = Duration::from_secs(60);

/// The position of the next attempt in its series.
#[derive(Default)]
pub(super) struct Backoff {
    position: u32,
    connected: Option<Instant>,
}

impl Backoff {
    /// Note that the latest attempt produced a session.
    pub(super) fn connected(&mut self) {
        self.connected = Some(Instant::now());
    }

    /// How long to wait before the next attempt.
    pub(super) fn next(&mut self, asked: Option<Duration>) -> Duration {
        if self
            .connected
            .take()
            .is_some_and(|since| since.elapsed() >= SETTLED)
        {
            self.position = 0;
        }
        let wait = wait(self.position, asked);
        self.position = self.position.saturating_add(1);
        wait
    }
}

/// The jittered [`delay`] at `position`, but no sooner than control asked.
pub(super) fn wait(position: u32, asked: Option<Duration>) -> Duration {
    honor(
        delay(position).mul_f64(rand::random_range(0.5..=1.0)),
        asked,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn delays_double_to_a_ceiling_and_reset_once_settled() {
        let mut backoff = Backoff::default();
        assert_eq!(backoff.next(None), Duration::ZERO);
        for seconds in [1, 2, 4, 8, 16, 30, 30] {
            let ceiling = Duration::from_secs(seconds);
            let delay = backoff.next(None);
            assert!(delay >= ceiling / 2 && delay <= ceiling);
        }
        // A session which ends at once does not restart the series.
        backoff.connected();
        assert!(backoff.next(None) >= Duration::from_secs(15));
        backoff.connected();
        tokio::time::advance(SETTLED).await;
        assert_eq!(backoff.next(None), Duration::ZERO);
    }

    #[test]
    fn control_can_ask_for_longer_within_limits() {
        let ask = |seconds| wait(1, Some(Duration::from_secs(seconds)));
        assert_eq!(ask(90), Duration::from_secs(90));
        assert_eq!(ask(u64::MAX), Duration::from_secs(300));
        assert!(ask(0) >= Duration::from_millis(500));
    }
}
