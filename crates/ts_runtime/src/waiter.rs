//! A query waiting for control to supply a state or a final refusal.
//!
//! A client may time out and retry while control is unavailable indefinitely.
//! Kameo exposes cancellation on the boxed sender. Keep it paired with the
//! function producing its original reply type.

use kameo::{
    message::BoxReply,
    reply::{BoxReplySender, Reply, ReplySender},
};

type Answer<S> = Box<dyn FnOnce(&S) -> BoxReply + Send + Sync>;

pub(crate) struct Waiter<S> {
    sender: BoxReplySender,
    answer: Answer<S>,
}

impl<S> Waiter<S> {
    pub(crate) fn queue<T: Reply<Ok = T>>(
        queue: &mut Vec<Self>,
        sender: ReplySender<T>,
        answer: impl FnOnce(&S) -> T + Send + Sync + 'static,
    ) {
        let sender = sender.boxed();
        if sender.is_closed() {
            return;
        }
        // Before growing, reclaim entries whose callers have gone away.
        // Leave room for a burst of arrivals to amortize the next scan.
        if queue.len() == queue.capacity() {
            queue.retain(|waiter| !waiter.sender.is_closed());
            queue.reserve(queue.len());
        }
        queue.push(Self {
            sender,
            answer: Box::new(move |state| Box::new(answer(state))),
        });
    }

    pub(crate) fn resolve(self, state: &S) {
        // In particular, don't scan all peers for an abandoned name lookup.
        if !self.sender.is_closed() {
            drop(self.sender.send(Ok((self.answer)(state))));
        }
    }
}
