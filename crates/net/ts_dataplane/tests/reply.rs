//! Check the reply lease decisions: what gains authority, what may spend it,
//! and that forgetting a lease can only refuse more.

#[path = "../src/reply.rs"]
mod reply;

#[cfg(test)]
use reply::{ECHO_WAIT, TCP_OPENING};
use reply::{
    Header, Lease, Served, TCP_IDLE, UDP_IDLE, admits, inbound, outbound, receive_batch, sealed,
    submitted,
};
use shikaku::{Facts, Program};

fn policy(bytes: &[u8], flags: &[bool], words: &[u64], fuel: usize) -> bool {
    let facts = Facts {
        flags,
        words,
        ids: &[],
    };
    Program::validate(bytes).unwrap().evaluate(facts, fuel) == Ok(true)
}

/// The production admission, compared with admit.shk.
fn admitted(lease: Option<Lease>, header: Header, now: u64) -> bool {
    let yes = admits(lease, header, now);
    let (syn, ack) = match header {
        Header::Tcp { syn, ack, .. } => (syn, ack),
        _ => (false, false),
    };
    let echo_request = matches!(header, Header::EchoRequest { .. });
    let flags = [lease.is_some(), syn, ack, echo_request];
    let words = [lease.map_or(0, |lease| lease.until), now];
    let bytes: &[u8; 30] = include_bytes!("shikaku/admit.shkc");
    assert!(policy(bytes, &flags, &words, 13) == yes);
    yes
}

/// The production lease after sending, compared with open.shk.
fn after(lease: Option<Lease>, header: Header, served: bool, now: u64) -> Option<Lease> {
    let next = sealed(lease, header, served, now);
    let (tcp, syn, ack, rst) = match header {
        Header::Tcp { syn, ack, rst, .. } => (true, syn, ack, rst),
        _ => (false, false, false, false),
    };
    let udp = matches!(header, Header::Udp { .. });
    let echo_request = matches!(header, Header::EchoRequest { .. });
    let flags = [
        lease.is_some(),
        tcp,
        syn,
        ack,
        rst,
        udp,
        served,
        echo_request,
    ];
    let words = [lease.map_or(0, |lease| lease.until), now];
    let bytes: &[u8; 48] = include_bytes!("shikaku/open.shkc");
    assert!(policy(bytes, &flags, &words, 22) == next.is_some());
    next
}

/// Whether encrypting `header` sends a request, which alone can create a lease.
fn requests(header: Header, served: bool) -> bool {
    match header {
        Header::Tcp { syn, ack, rst, .. } => syn && !ack && !rst,
        Header::Udp { .. } => !served,
        Header::EchoRequest { .. } => true,
        Header::EchoReply { .. } => false,
    }
}

/// Encryption creates authority only for a request, and always for a bounded
/// time.
fn gains(lease: Option<Lease>, header: Header, served: bool, now: u64) {
    let held = lease.is_some_and(|lease| now < lease.until);
    if let Some(next) = after(lease, header, served, now) {
        assert!(held || requests(header, served));
        // It is the lease as it was, or one for a bounded time from now.
        assert!(lease == Some(next) || (next.until >= now && next.until - now <= TCP_IDLE));
    }
}

/// Asking to send gains nothing: it keeps the lease, or a reset ends it.
fn asks(lease: Option<Lease>, header: Header) {
    let next = submitted(lease, header);
    let reset = matches!(header, Header::Tcp { rst: true, .. });
    assert!(next == if reset { None } else { lease });
}

/// Packets which were only ever submitted, each then discarded, authorize no
/// reply. `submit` is the rule applied to each.
fn unsent<const N: usize>(
    submit: impl Fn(Option<Lease>, Header) -> Option<Lease>,
    headers: [Header; N],
    back: Header,
    now: u64,
) {
    let lease = headers.into_iter().fold(None, submit);
    assert!(!admitted(lease, back, now));
}

/// Project the batch onto an arbitrary packet's flow. The entire effect of
/// publishing released requests on that flow is an arbitrary replacement
/// lease. This includes opening, renewal, eviction and no change.
fn check_batch(before: Option<Lease>, after: Option<Lease>, packet: Header, now: u64) -> bool {
    let mut current = before;
    let (observed, yes) = receive_batch(
        &mut current,
        || (packet, after),
        |lease, header| (*lease, admits(*lease, header, now)),
        |lease, replacement| *lease = replacement,
    );
    assert!(yes == admits(before, packet, now));
    assert!(observed == before);
    // Discarding the updates entirely would also satisfy the first two checks.
    assert!(current == after);
    yes
}

/// `a` permits no more than `b`. Having no lease is the least of all.
fn at_most(a: Option<Lease>, b: Option<Lease>) -> bool {
    match (a, b) {
        (None, _) => true,
        // Spelled out because Kani 0.68.0 misreads `<=` on symbolic booleans.
        (Some(a), Some(b)) => a.until <= b.until && (!a.established || b.established),
        (Some(_), None) => false,
    }
}

/// Every step preserves [`at_most`], and admission respects it. So, over any
/// history, dropping leases at any points admits no packet which keeping them
/// would refuse. Treating a port as served never adds authority either.
fn forgetting(
    [a, b]: [Option<Lease>; 2],
    [out, back]: [Header; 2],
    served: bool,
    [then, now]: [u64; 2],
) {
    if !at_most(a, b) {
        return;
    }
    assert!(at_most(
        sealed(a, out, served, then),
        sealed(b, out, served, then)
    ));
    assert!(at_most(
        sealed(a, out, true, then),
        sealed(a, out, false, then)
    ));
    assert!(at_most(submitted(a, out), submitted(b, out)));
    assert!(!admitted(a, back, now) || admitted(b, back, now));
}

/// Whether the second packet may spend the flow of the first, asserting what
/// that implies.
fn matches_flow(peers: [u32; 2], headers: [Header; 2], addresses: [u32; 4]) -> bool {
    let [to, from] = peers;
    let [request, response] = headers;
    let [src, dst, back_src, back_dst] = addresses;
    let same = outbound(to, request, src, dst) == inbound(from, response, back_src, back_dst);
    if same {
        assert!(from == to && back_src == dst && back_dst == src);
        match (request, response) {
            (
                Header::Udp {
                    source,
                    destination,
                },
                Header::Udp {
                    source: back_source,
                    destination: back_destination,
                },
            )
            | (
                Header::Tcp {
                    source,
                    destination,
                    ..
                },
                Header::Tcp {
                    source: back_source,
                    destination: back_destination,
                    ..
                },
            ) => {
                assert!(back_source == destination && back_destination == source);
            }
            // Their ping and this node's answer to it share a flow as well.
            // Sending an answer creates no lease, and a ping spends none.
            (Header::EchoRequest { id }, Header::EchoReply { id: back })
            | (Header::EchoReply { id }, Header::EchoRequest { id: back }) => {
                assert!(back == id);
            }
            // Two pings, or two answers, only for identifier zero.
            (
                Header::EchoRequest { id } | Header::EchoReply { id },
                Header::EchoRequest { id: back } | Header::EchoReply { id: back },
            ) => {
                assert!(id == 0 && back == 0);
            }
            _ => panic!("flows of different protocols matched"),
        }
    }
    same
}

/// Inserting a port keeps every port already there.
fn remembers<const N: usize>(mut ports: Served<N>, new: u16, old: u16) {
    let was = ports.contains(old);
    ports.insert(new);
    assert!(ports.contains(new));
    assert!(!was || ports.contains(old));
}

#[cfg(test)]
fn headers() -> Vec<Header> {
    let mut out = Vec::new();
    for source in [0, 1] {
        out.push(Header::EchoRequest { id: source });
        out.push(Header::EchoReply { id: source });
        for destination in [0, 1] {
            out.push(Header::Udp {
                source,
                destination,
            });
            for flags in 0..8 {
                out.push(Header::Tcp {
                    source,
                    destination,
                    syn: flags & 1 != 0,
                    ack: flags & 2 != 0,
                    rst: flags & 4 != 0,
                });
            }
        }
    }
    out
}

#[cfg(test)]
fn leases() -> Vec<Option<Lease>> {
    let mut out = vec![None];
    for until in [0, 5, 6, u64::MAX] {
        for established in [false, true] {
            out.push(Some(Lease { established, until }));
        }
    }
    out
}

#[cfg(test)]
const TIMES: [u64; 5] = [0, 4, 5, 6, u64::MAX];

#[test]
fn only_a_request_gains_authority() {
    for lease in leases() {
        for header in headers() {
            for served in [false, true] {
                for now in TIMES {
                    gains(lease, header, served, now);
                    admitted(lease, header, now);
                }
            }
        }
    }
    // Each kind of request, its lifetime, and the exclusive deadline.
    for (header, lifetime) in [
        (tcp(true, false, false), TCP_OPENING),
        (udp(), UDP_IDLE),
        (Header::EchoRequest { id: 7 }, ECHO_WAIT),
    ] {
        let lease = after(None, header, false, 100).unwrap();
        assert_eq!(lease.until, 100 + lifetime);
    }
    for header in [
        tcp(true, true, false),
        tcp(false, true, false),
        tcp(true, false, true),
        Header::EchoReply { id: 7 },
    ] {
        assert_eq!(after(None, header, false, 100), None);
    }
}

#[cfg(test)]
fn tcp(syn: bool, ack: bool, rst: bool) -> Header {
    Header::Tcp {
        source: 1,
        destination: 2,
        syn,
        ack,
        rst,
    }
}

#[cfg(test)]
fn udp() -> Header {
    Header::Udp {
        source: 1,
        destination: 2,
    }
}

#[test]
fn only_encryption_gains_authority() {
    for header in headers() {
        for lease in leases() {
            asks(lease, header);
        }
        for now in TIMES {
            unsent(submitted, [header, tcp(true, false, false)], udp(), now);
        }
    }
}

#[test]
fn a_batch_spends_only_prior_leases() {
    for before in leases() {
        for after in leases() {
            for packet in headers() {
                for now in TIMES {
                    check_batch(before, after, packet, now);
                }
            }
        }
    }
}

#[test]
fn forgetting_only_refuses() {
    for a in leases() {
        for b in leases() {
            for out in headers() {
                for now in TIMES {
                    for back in [tcp(false, true, false), udp(), Header::EchoReply { id: 1 }] {
                        forgetting([a, b], [out, back], false, [4, now]);
                        forgetting([a, b], [out, back], true, [4, now]);
                    }
                }
            }
        }
    }
    // The negative control: forgetting that a port serves the peer would turn
    // the next answer from it into a request. That is why nothing evicts it.
    assert_eq!(sealed(None, udp(), true, 0), None);
    assert!(sealed(None, udp(), false, 0).is_some());
}

#[test]
fn a_reply_matches_its_request() {
    for request in headers() {
        for response in headers() {
            for bits in 0..64_u32 {
                let [to, from, a, b, c, d] = core::array::from_fn(|i| (bits >> i) & 1);
                matches_flow([to, from], [request, response], [a, b, c, d]);
            }
        }
    }
}

#[test]
fn served_ports_are_never_forgotten() {
    let mut ports = Served::<2>::default();
    for port in [9, 9, 3] {
        remembers(ports, port, 9);
        ports.insert(port);
    }
    assert!(!ports.contains(4));
    ports.insert(4);
    // Full: it reads as every port.
    ports.insert(5);
    assert!([0, 4, 5, 9, u16::MAX].iter().all(|p| ports.contains(*p)));
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(14)]
    fn admission_matches_shikaku() {
        let lease: Option<Lease> = kani::any();
        let header: Header = kani::any();
        let now = kani::any();
        let yes = admitted(lease, header, now);
        assert!(!yes || lease.is_some_and(|lease| now < lease.until));

        kani::cover!(
            yes && matches!(header, Header::Tcp { syn: true, .. }),
            "SYN-ACK"
        );
        kani::cover!(yes && matches!(header, Header::Udp { .. }), "datagram");
        kani::cover!(
            yes && matches!(header, Header::EchoReply { .. }),
            "echo reply"
        );
        kani::cover!(lease.is_none() && !yes, "no lease");
        kani::cover!(
            lease.is_some_and(|lease| now == lease.until) && !yes,
            "expired"
        );
        kani::cover!(
            lease.is_some_and(|lease| now < lease.until) && !yes,
            "a request on a live lease"
        );
    }

    #[kani::proof]
    #[kani::unwind(23)]
    fn only_a_request_gains_authority() {
        let lease: Option<Lease> = kani::any();
        let header: Header = kani::any();
        let served = kani::any();
        let now = kani::any();
        gains(lease, header, served, now);

        let next = sealed(lease, header, served, now);
        kani::cover!(lease.is_none() && next.is_some(), "opened");
        kani::cover!(
            lease.is_none() && served && matches!(header, Header::Udp { .. }) && next.is_none(),
            "answer opens nothing"
        );
        kani::cover!(lease.is_some() && next.is_none(), "retired or expired");
    }

    #[kani::proof]
    fn a_batch_spends_only_prior_leases() {
        let before: Option<Lease> = kani::any();
        let after: Option<Lease> = kani::any();
        let packet: Header = kani::any();
        let now = kani::any();
        let yes = check_batch(before, after, packet, now);
        let later = admits(after, packet, now);
        kani::cover!(
            matches!(packet, Header::Udp { .. }) && before.is_none() && !yes && later,
            "the confirming datagram is refused, a later one can pass"
        );
        kani::cover!(
            before.is_some_and(|old| old.until == now) && !yes && later,
            "renewal cannot rescue a packet at the deadline"
        );
        kani::cover!(
            yes && after.is_none(),
            "a later eviction cannot deny a reply"
        );
    }

    /// Negative control. The old callback published a queued UDP request
    /// before checking the very datagram which confirmed the session.
    #[kani::proof]
    #[kani::should_panic]
    fn publishing_first_can_admit_the_confirming_packet() {
        let (source, destination) = kani::any();
        let request = Header::Udp {
            source,
            destination,
        };
        let packet = Header::Udp {
            source: destination,
            destination: source,
        };
        let now = kani::any();
        let early = sealed(None, request, false, now);
        assert!(admits(early, packet, now) == admits(None, packet, now));
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn forgetting_only_refuses() {
        let leases: [Option<Lease>; 2] = kani::any();
        let headers: [Header; 2] = kani::any();
        let served = kani::any();
        let times = kani::any();
        forgetting(leases, headers, served, times);

        kani::cover!(
            leases[0].is_none() && admits(leases[1], headers[1], times[1]),
            "eviction refuses"
        );
    }

    #[kani::proof]
    fn submission_only_narrows() {
        let lease: Option<Lease> = kani::any();
        let header: Header = kani::any();
        asks(lease, header);
        kani::cover!(
            lease.is_some() && submitted(lease, header).is_none(),
            "reset"
        );
        kani::cover!(lease.is_some() && submitted(lease, header) == lease, "kept");
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn an_unsent_request_authorizes_nothing() {
        let headers: [Header; 3] = kani::any();
        unsent(submitted, headers, kani::any(), kani::any());
    }

    /// The negative control, which must fail: granting when the application
    /// asks authorizes replies to a request which never left.
    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::should_panic]
    fn granting_at_submission_would_authorize_the_unsent() {
        let headers: [Header; 1] = kani::any();
        let early = |lease, header| sealed(lease, header, false, 0);
        unsent(early, headers, kani::any(), 0);
    }

    #[derive(kani::Arbitrary)]
    enum Step {
        /// The application asks to send, and the packet may wait or be lost.
        Submit(Header),
        /// A packet is encrypted for the peer.
        Seal {
            header: Header,
            served: bool,
        },
        /// The table made room, the peer's key or route changed, or its
        /// deadline passed. The flows table removes the lease for each.
        Evict,
        Retire,
        Revoke,
    }

    /// Over any four steps of one flow, a packet is admitted only on the
    /// strength of a request encrypted since the lease was last removed.
    #[kani::proof]
    #[kani::unwind(5)]
    fn admission_traces_to_a_live_request() {
        let mut lease = None;
        let mut now = 0_u64;
        let mut requested = None;
        for _ in 0..4 {
            let at: u64 = kani::any();
            kani::assume(at >= now);
            now = at;
            match kani::any() {
                Step::Submit(header) => {
                    lease = submitted(lease, header);
                    if lease.is_none() {
                        requested = None;
                    }
                }
                Step::Seal { header, served } => {
                    lease = sealed(lease, header, served, now);
                    if lease.is_none() {
                        requested = None;
                    } else if requests(header, served) {
                        requested = Some(now);
                    }
                }
                Step::Evict | Step::Retire | Step::Revoke => {
                    lease = None;
                    requested = None;
                }
            }
        }
        let header = kani::any();
        let at: u64 = kani::any();
        kani::assume(at >= now);
        if admits(lease, header, at) {
            assert!(requested.is_some());
        }
        kani::cover!(admits(lease, header, at), "admitted at the end");
        kani::cover!(
            requested.is_some_and(|since| at.saturating_sub(since) > UDP_IDLE)
                && admits(lease, header, at),
            "kept alive by later traffic"
        );
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn a_reply_matches_its_request() {
        let peers: [u32; 2] = kani::any();
        let headers: [Header; 2] = kani::any();
        let same = matches_flow(peers, headers, kani::any());
        kani::cover!(same && matches!(headers[0], Header::Udp { .. }), "UDP");
        kani::cover!(
            same && matches!(headers[0], Header::EchoRequest { id } if id != 0),
            "echo"
        );
        kani::cover!(!same && peers[0] != peers[1], "another peer");
    }

    /// Any set reachable by up to three insertions, at a capacity of two.
    #[kani::proof]
    #[kani::unwind(4)]
    fn served_ports_are_never_forgotten() {
        let mut ports = Served::<2>::default();
        for _ in 0..3 {
            if kani::any() {
                ports.insert(kani::any());
            }
        }
        let old = kani::any();
        let new = kani::any();
        kani::cover!(ports.contains(old) && old != new, "kept");
        kani::cover!(!ports.contains(old), "absent");
        remembers(ports, new, old);
    }

    /// The negative control, which must fail: forgetting that a port is served
    /// does create authority.
    #[kani::proof]
    #[kani::should_panic]
    fn forgetting_a_served_port_would_grant() {
        let header: Header = kani::any();
        let now = kani::any();
        let remembered = sealed(None, header, true, now);
        let forgotten = sealed(None, header, false, now);
        assert!(at_most(forgotten, remembered));
    }
}
