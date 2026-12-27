//! Which packets open a reply lease, keep it, or spend it.
//!
//! Only encrypting a request for its peer gains authority. Asking to send one
//! does not, as it may be discarded first. Everything else keeps, shortens or
//! spends it, so a table which forgets a lease, whether to make room or because
//! its peer changed, can only refuse more. The one thing which must not be
//! forgotten is which UDP ports serve a peer ([`Served`]), since a datagram
//! does not say whether it asks or answers.
//!
//! Peers and addresses are opaque here, so a proof over any types covers the
//! ones the data plane uses. Times are nanoseconds on the data plane's clock.

const SECOND: u64 = 1_000_000_000;

/// How long an unanswered connection attempt holds its lease.
pub(crate) const TCP_OPENING: u64 = 120 * SECOND;
/// How long an established connection keeps it after this node last sent.
pub(crate) const TCP_IDLE: u64 = 24 * 3600 * SECOND;
/// How long a datagram keeps it.
pub(crate) const UDP_IDLE: u64 = 120 * SECOND;
/// How long an echo request waits for its reply.
pub(crate) const ECHO_WAIT: u64 = 30 * SECOND;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Protocol {
    Tcp,
    Udp,
    Echo,
}

/// The transport header fields which matter to a flow.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) enum Header {
    Udp {
        source: u16,
        destination: u16,
    },
    Tcp {
        source: u16,
        destination: u16,
        syn: bool,
        ack: bool,
        rst: bool,
    },
    EchoRequest {
        id: u16,
    },
    EchoReply {
        id: u16,
    },
}

/// A flow as this node sees it. An echo identifier takes the place of the
/// requester's port.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Flow<P, A> {
    pub(crate) peer: P,
    pub(crate) protocol: Protocol,
    pub(crate) local: (A, u16),
    pub(crate) remote: (A, u16),
}

fn parts(header: Header) -> (Protocol, u16, u16) {
    match header {
        Header::Udp {
            source,
            destination,
        } => (Protocol::Udp, source, destination),
        Header::Tcp {
            source,
            destination,
            ..
        } => (Protocol::Tcp, source, destination),
        Header::EchoRequest { id } => (Protocol::Echo, id, 0),
        Header::EchoReply { id } => (Protocol::Echo, 0, id),
    }
}

/// The flow of a packet which this node sends to `peer` from `src` to `dst`.
pub(crate) fn outbound<P, A>(peer: P, header: Header, src: A, dst: A) -> Flow<P, A> {
    let (protocol, source, destination) = parts(header);
    Flow {
        peer,
        protocol,
        local: (src, source),
        remote: (dst, destination),
    }
}

/// The flow of a packet which `peer` sends from `src` to `dst`.
pub(crate) fn inbound<P, A>(peer: P, header: Header, src: A, dst: A) -> Flow<P, A> {
    let (protocol, source, destination) = parts(header);
    Flow {
        peer,
        protocol,
        local: (dst, destination),
        remote: (src, source),
    }
}

/// Authority to receive the replies of one flow, strictly before `until`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) struct Lease {
    pub(crate) established: bool,
    pub(crate) until: u64,
}

/// One incoming batch may unlock any number of queued requests. A packet
/// already in that batch cannot be a reply to any of them.
///
/// Hold the exclusive borrow across all three phases. The tunnel can report
/// successful encryptions but cannot consult or update the flow table.
/// Admission must consume the batch before making those updates visible.
pub(crate) fn receive_batch<S, Packets, Seals, R>(
    flows: &mut S,
    receive: impl FnOnce() -> (Packets, Seals),
    admit: impl FnOnce(&mut S, Packets) -> R,
    publish: impl FnOnce(&mut S, Seals),
) -> R {
    let (packets, seals) = receive();
    let routed = admit(flows, packets);
    publish(flows, seals);
    routed
}

/// The lease of its flow once this node has asked to send `header`, which may
/// yet be discarded. Asking to reset a connection ends its lease, and nothing
/// else changes.
pub(crate) fn submitted(lease: Option<Lease>, header: Header) -> Option<Lease> {
    lease.filter(|_| !matches!(header, Header::Tcp { rst: true, .. }))
}

/// The lease of its flow once `header` is encrypted for the peer. `served`
/// says that policy has let the peer send unprompted to the sending UDP port.
pub(crate) fn sealed(
    lease: Option<Lease>,
    header: Header,
    served: bool,
    now: u64,
) -> Option<Lease> {
    let live = lease.filter(|lease| now < lease.until);
    let lasting = |established, lifetime| Lease {
        established,
        until: now.saturating_add(lifetime),
    };
    match header {
        Header::Tcp { rst: true, .. } => None,
        Header::Tcp {
            syn: true,
            ack: false,
            ..
        } => Some(lasting(false, TCP_OPENING)),
        // A SYN-ACK answers the peer's connection.
        Header::Tcp { syn: true, .. } => live,
        Header::Tcp { ack, .. } => live.map(|old| match old.established || ack {
            true => lasting(true, TCP_IDLE),
            false => lasting(false, TCP_OPENING),
        }),
        // An answer keeps what this node opened itself, and opens nothing.
        Header::Udp { .. } if served => live.map(|_| lasting(false, UDP_IDLE)),
        Header::Udp { .. } => Some(lasting(false, UDP_IDLE)),
        Header::EchoRequest { .. } => Some(lasting(false, ECHO_WAIT)),
        Header::EchoReply { .. } => live,
    }
}

/// Whether a packet from the peer may spend the lease of its [`inbound`] flow.
pub(crate) fn admits(lease: Option<Lease>, header: Header, now: u64) -> bool {
    lease.is_some_and(|lease| now < lease.until)
        && match header {
            // A bare SYN begins a connection, which only policy permits.
            Header::Tcp { syn, ack, .. } => ack || !syn,
            Header::Udp { .. } | Header::EchoReply { .. } => true,
            Header::EchoRequest { .. } => false,
        }
}

/// The local UDP ports to which policy has let one peer send unprompted.
///
/// The set only grows. Once full it reads as every port.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Served<const N: usize = 64> {
    ports: [u16; N],
    len: usize,
    full: bool,
}

impl<const N: usize> Default for Served<N> {
    fn default() -> Self {
        Self {
            ports: [0; N],
            len: 0,
            full: false,
        }
    }
}

impl<const N: usize> Served<N> {
    pub(crate) fn contains(&self, port: u16) -> bool {
        self.full || self.ports[..self.len].contains(&port)
    }

    pub(crate) fn insert(&mut self, port: u16) {
        if self.contains(port) {
            return;
        }
        match self.ports.get_mut(self.len) {
            Some(slot) => {
                *slot = port;
                self.len += 1;
            }
            None => self.full = true,
        }
    }
}
