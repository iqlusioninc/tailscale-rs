//! Compare ownership, expiry, and queued packet continuity with Shikaku.

#[path = "../src/generation.rs"]
mod generation;

#[path = "../src/permit.rs"]
mod permit;

use shikaku::{Facts, Program};

fn compare(flags: [bool; 3], peers: [u32; 2], times: [u64; 3]) -> bool {
    let [routed, local, remote] = flags;
    let [peer, owner] = peers;
    let [now, local_end, remote_end] = times;
    let allowed = permit::permits(
        peer,
        routed.then_some(owner),
        now,
        local.then_some(local_end),
        remote.then_some(remote_end),
    );

    // Pass the raw words even when a flag is false. The policy must ignore
    // inactive fields independently of Rust's representation of None.
    let facts = Facts {
        flags: &flags,
        words: &[peer.into(), owner.into(), now, local_end, remote_end],
        ids: &[],
    };
    let bytes: &[u8; 42] = include_bytes!("shikaku/packet.shkc");
    let policy = Program::validate(bytes).unwrap();
    assert!(policy.evaluate(facts, 19) == Ok(allowed));
    allowed
}

#[test]
fn ownership_and_exclusive_deadlines() {
    for routed in [false, true] {
        for owner in [0, u32::MAX] {
            for local in [false, true] {
                for remote in [false, true] {
                    for now in [0, 1, 2, u64::MAX] {
                        let yes = compare([routed, local, remote], [0, owner], [now, 1, 2]);
                        let live = match now {
                            0 => true,
                            1 => !local,
                            _ => !local && !remote,
                        };
                        assert_eq!(yes, routed && owner == 0 && live);
                    }
                }
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(20)]
fn packet_matches_shikaku() {
    let flags = kani::any();
    let peers = kani::any();
    let times = kani::any();
    let yes = compare(flags, peers, times);

    // Isolate each reason to deny by keeping the other conditions valid.
    let [routed, local, remote] = flags;
    let [peer, owner] = peers;
    let [now, local_end, remote_end] = times;
    let owned = routed && peer == owner;
    let live = now < local_end && now < remote_end;
    kani::cover!(yes && local && remote, "two live deadlines");
    kani::cover!(yes && !local && !remote && now == u64::MAX, "no deadlines");
    kani::cover!(!yes && !routed && peer == owner && live, "no route");
    kani::cover!(!yes && routed && peer != owner && live, "different owner");
    kani::cover!(
        !yes && owned && local && now == local_end && now < remote_end,
        "local expiry"
    );
    kani::cover!(
        !yes && owned && remote && now == remote_end && now < local_end,
        "remote expiry"
    );
}

// Model each map with three arbitrary equality labels. Production compares
// the local deadline, the entire peer map, and the exact set of prefixes.
// The labels preserve equality without modeling a hash table or IP trie.
fn continuous(words: [u64; 9]) -> bool {
    let [a, b, c, d, e, f, g, h, i] = words;
    let mut current = generation::Generation::default();
    let queued = current.clone();
    current.advance((a, b, c), (d, e, f));
    current.advance((d, e, f), (g, h, i));
    let admitted = current.admits(&queued);

    let bytes: &[u8; 50] = include_bytes!("shikaku/continuity.shkc");
    let policy = Program::validate(bytes).unwrap();
    let facts = Facts {
        flags: &[],
        words: &words,
        ids: &[],
    };
    assert!(policy.evaluate(facts, 23) == Ok(admitted));
    admitted
}

#[test]
fn restoration_does_not_reauthorize_a_queued_batch() {
    assert!(continuous([0; 9]));
    for i in 0..9 {
        let mut words = [0; 9];
        words[i] = u64::MAX;
        assert!(!continuous(words));
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(24)]
fn continuity_matches_shikaku() {
    let words = kani::any();
    let admitted = continuous(words);
    let [a, b, c, d, e, f, g, h, i] = words;
    let original = (a, b, c);
    let restored = original == (g, h, i) && !admitted;
    kani::cover!(admitted, "both publications preserve authority");
    kani::cover!(
        restored && a != d && b == e && c == f,
        "local deadline restored"
    );
    kani::cover!(restored && a == d && b != e && c == f, "peer set restored");
    kani::cover!(restored && a == d && b == e && c != f, "route restored");
    kani::cover!(
        !admitted && original == (d, e, f) && f != i,
        "late withdrawal"
    );
}

fn check_restriction([jailed, api_only, reply, allow]: [bool; 4]) -> bool {
    let access = permit::PeerAccess::from_control(jailed, api_only);
    let mut consulted = false;
    let admitted = access.admits(reply, || {
        consulted = true;
        allow
    });
    assert_eq!(admitted, !api_only && (reply || (!jailed && allow)));
    assert_eq!(consulted, !api_only && !jailed && !reply);
    assert_eq!(access == permit::PeerAccess::Blocked, api_only);
    admitted
}

#[test]
fn restrictions_bound_rules_and_replies() {
    for bits in 0u8..16 {
        check_restriction(std::array::from_fn(|i| bits & (1 << i) != 0));
    }
}

#[cfg(kani)]
#[kani::proof]
fn restricted_peers_cannot_borrow_a_rule() {
    let flags = kani::any();
    let [jailed, api_only, reply, allow] = flags;
    let admitted = check_restriction(flags);
    kani::cover!(
        jailed && !api_only && !reply && allow && !admitted,
        "rule cannot override jail"
    );
    kani::cover!(jailed && reply && admitted, "a jailed peer can answer");
    kani::cover!(
        api_only && reply && allow && !admitted,
        "no service for an API-only peer"
    );
    kani::cover!(!reply && allow && admitted, "an ordinary peer can initiate");
}
