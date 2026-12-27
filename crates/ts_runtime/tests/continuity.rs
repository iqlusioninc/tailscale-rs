//! Check that no map frame builds on a base its tracker does not hold.
//!
//! The world here mirrors the runner and `PeerTracker`, reduced to what decides
//! whether a base is present. Streams and tracker instances are numbered. Each
//! step is proved from any state satisfying [`invariant`], so the claim holds
//! over histories of any length.

#[path = "../src/control_runner/continuity.rs"]
mod continuity;

use continuity::extends;

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
struct World {
    /// The runner's current stream.
    stream: u8,
    /// The tracker which last acknowledged a frame of it.
    holder: Option<u8>,
    /// Whether a map frame of it has been applied.
    based: bool,
    /// The tracker's instance.
    instance: u8,
    /// The stream whose map the tracker holds.
    built: Option<u8>,
}

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Event {
    Reconnect,
    /// The supervisor replaces the tracker.
    Restart,
    /// A refusal or a lost update, after which the runner reconnects.
    Withdraw,
    /// A frame carrying no map content.
    Keepalive,
    Map,
}

/// The production rule, or the flawed one of the negative control.
type Rule = fn(Option<&u8>, &u8) -> bool;

fn start() -> World {
    World {
        stream: 0,
        holder: None,
        based: false,
        instance: 0,
        built: None,
    }
}

fn reconnect(world: World) -> World {
    World {
        stream: world.stream + 1,
        holder: None,
        based: false,
        ..world
    }
}

fn step(mut world: World, event: Event, rule: Rule) -> World {
    match event {
        Event::Reconnect => reconnect(world),
        Event::Restart => World {
            instance: world.instance + 1,
            built: None,
            ..world
        },
        Event::Withdraw => reconnect(World {
            built: None,
            ..world
        }),
        Event::Keepalive | Event::Map => {
            if !rule(world.holder.as_ref(), &world.instance) {
                // Refused before the tracker changes.
                return reconnect(World {
                    built: None,
                    ..world
                });
            }
            if matches!(event, Event::Map) {
                // The tracker takes a frame of a stream it does not hold for a
                // whole map.
                let fresh = world.built != Some(world.stream);
                assert!(
                    !world.based || !fresh,
                    "a delta was applied without its base"
                );
                world.built = Some(world.stream);
                world.based = true;
            }
            world.holder = Some(world.instance);
            world
        }
    }
}

fn invariant(world: World) -> bool {
    world.holder.is_none_or(|holder| holder <= world.instance)
        && (!world.based || world.holder.is_some())
        && (!world.based
            || world.holder != Some(world.instance)
            || world.built == Some(world.stream))
}

/// Every history of `depth` events from `world`.
#[cfg(test)]
fn explore(world: World, depth: u32) {
    assert!(invariant(world), "{world:?}");
    if depth > 0 {
        for event in [
            Event::Reconnect,
            Event::Restart,
            Event::Withdraw,
            Event::Keepalive,
            Event::Map,
        ] {
            explore(step(world, event, extends), depth - 1);
        }
    }
}

#[test]
fn no_history_builds_on_a_missing_base() {
    explore(start(), 7);
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any state satisfying [`invariant`] which a further event can follow.
    fn reachable() -> World {
        let world: World = kani::any();
        kani::assume(invariant(world));
        // Fewer than 255 streams and instances.
        kani::assume(world.stream < u8::MAX && world.instance < u8::MAX);
        world
    }

    #[kani::proof]
    fn every_step_preserves_continuity() {
        assert!(invariant(start()));
        let world = reachable();
        let event: Event = kani::any();
        let next = step(world, event, extends);
        assert!(invariant(next));

        let delivered = matches!(event, Event::Map);
        kani::cover!(delivered && world.based && next.based, "a delta");
        kani::cover!(delivered && !world.based && next.based, "a first map");
        kani::cover!(
            delivered && world.holder.is_some_and(|id| id != world.instance),
            "a frame after a restart"
        );
    }

    /// The negative control, which must fail: checking the instance only after
    /// applying a frame lets a restarted tracker take a delta for a whole map.
    #[kani::proof]
    #[kani::should_panic]
    fn applying_before_the_check_would_lose_the_base() {
        step(reachable(), kani::any(), |_, _| true);
    }
}
