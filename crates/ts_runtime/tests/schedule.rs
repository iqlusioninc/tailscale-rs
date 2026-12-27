//! Check the bounds on reconnection delays.

use std::time::Duration;

#[path = "../src/control_runner/schedule.rs"]
mod schedule;

use schedule::{MAX_DELAY, MAX_RETRY_AFTER, delay, honor};

fn bounded_and_monotonic(position: u32) {
    let this = delay(position);
    assert!(this <= MAX_DELAY);
    assert!(this.is_zero() == (position == 0));
    assert!(this <= delay(position.saturating_add(1)));
}

// Control can lengthen a delay, within its limit, and never shorten it.
fn honored(own: Duration, asked: Option<Duration>) {
    let wait = honor(own, asked);
    assert!(wait >= own);
    match asked {
        None => {
            assert!(wait == own);
        }
        Some(asked) => {
            assert!(wait >= asked.min(MAX_RETRY_AFTER));
            assert!(wait == own || wait == asked.min(MAX_RETRY_AFTER));
        }
    }
}

#[test]
fn delays_are_bounded_and_monotonic() {
    for position in (0..=64).chain([u32::MAX - 1, u32::MAX]) {
        bounded_and_monotonic(position);
    }
}

#[test]
fn requested_delays_are_honored_within_limits() {
    let seconds = [0, 1, 30, 299, 300, 301, u64::MAX].map(Duration::from_secs);
    for own in seconds {
        honored(own, None);
        for asked in seconds {
            honored(own, Some(asked));
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn delay_is_bounded_and_monotonic() {
    bounded_and_monotonic(kani::any());
}

#[cfg(kani)]
#[kani::proof]
fn requested_delay_is_honored_within_limits() {
    let asked: Option<Duration> = kani::any();
    kani::cover!(asked.is_some_and(|asked| asked > MAX_RETRY_AFTER));
    honored(kani::any(), asked);
}
