//! Check that no change to this node's endpoints or latencies is forgotten
//! before control acknowledges a write which carries it.
//!
//! The state space is finite: the test and the proof each cover every step
//! from every state satisfying [`invariant`], so over histories of any length.

#[path = "../src/control_runner/report.rs"]
mod report;

use report::Report;

/// What the runner believes, beside what is true of control.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
struct World {
    report: Report,
    /// Control has acknowledged the latest snapshot.
    delivered: bool,
    /// The outstanding write, and whether it carries the latest snapshot.
    write: Option<bool>,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Event {
    Change,
    /// A session can write: a stream started, or a write ended.
    Ready,
    Acknowledged,
    /// The write failed, timed out, or went with its session.
    Lost,
}

fn step(mut world: World, event: Event) -> World {
    match event {
        Event::Change => {
            world.report = world.report.changed();
            world.delivered = false;
            world.write = world.write.map(|_| false);
        }
        // The runner starts a write only when none is outstanding.
        Event::Ready => {
            if world.write.is_none()
                && let Some(writing) = world.report.write()
            {
                world.report = writing;
                world.write = Some(true);
            }
        }
        Event::Acknowledged => {
            if let Some(latest) = world.write.take() {
                world.report = world.report.acknowledged();
                world.delivered |= latest;
            }
        }
        Event::Lost => world.write = None,
    }
    world
}

fn invariant(world: World) -> bool {
    // Nothing is settled which control lacks, and only an acknowledgement of
    // the latest snapshot can settle it.
    (world.report != Report::Settled || world.delivered)
        && match world.write {
            Some(true) => world.report == Report::Writing,
            Some(false) => world.report == Report::Superseded,
            None => true,
        }
}

fn check(world: World, event: Event) {
    let next = step(world, event);
    assert!(invariant(next));
    // With no write outstanding, an undelivered snapshot goes out next.
    if next.write.is_none() && !next.delivered {
        assert!(step(next, Event::Ready).write == Some(true));
    }
}

fn start() -> World {
    World {
        report: Report::default(),
        delivered: true,
        write: None,
    }
}

#[test]
fn no_change_is_forgotten() {
    use Report::*;
    assert!(invariant(start()));
    for report in [Settled, Owed, Writing, Superseded] {
        for delivered in [false, true] {
            for write in [None, Some(false), Some(true)] {
                let world = World {
                    report,
                    delivered,
                    write,
                };
                if invariant(world) {
                    for event in [
                        Event::Change,
                        Event::Ready,
                        Event::Acknowledged,
                        Event::Lost,
                    ] {
                        check(world, event);
                    }
                }
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn every_step_keeps_the_change_owed() {
        assert!(invariant(start()));
        let world: World = kani::any();
        kani::assume(invariant(world));
        let event: Event = kani::any();
        check(world, event);

        let next = step(world, event);
        kani::cover!(world.report != Report::Settled && next.report == Report::Settled);
        kani::cover!(world.write == Some(false) && next.write.is_none() && !next.delivered);
    }

    /// The negative control, which must fail: counting the endpoints on a
    /// stream request as delivered forgets a change.
    #[kani::proof]
    #[kani::should_panic]
    fn settling_on_a_stream_request_would_forget_a_change() {
        let world: World = kani::any();
        kani::assume(invariant(world));
        let opened = World {
            report: Report::Settled,
            ..world
        };
        assert!(invariant(opened));
    }
}
