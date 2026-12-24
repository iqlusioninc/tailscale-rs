//! Identify an uninterrupted sequence of equivalent outbound grants.
//!
//! The last pending batch keeps its allocation alive. Even if control
//! withdraws and restores the same route, a later allocation cannot
//! compare equal to one that is still held by a queue or producer.

use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub(crate) struct Generation(Arc<()>);

impl Generation {
    /// Compare the complete grants at each installation. Neither a clock
    /// nor a wrapping counter is needed to distinguish separate lifetimes.
    pub(crate) fn advance<T: PartialEq>(&mut self, before: T, after: T) {
        if before != after {
            *self = Self::default();
        }
    }

    /// Check the packet's original generation under the dispatch lock.
    pub(crate) fn admits(&self, queued: &Self) -> bool {
        Arc::ptr_eq(&self.0, &queued.0)
    }
}
