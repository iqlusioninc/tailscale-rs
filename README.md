# iq-tailscale

This unofficial fork of the [Tailscale Rust SDK 0.8.1](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca)
uses [iq-sanstun](https://crates.io/crates/iq-sanstun) for WireGuard data packets.
It keeps the Rust `tailscale::Device` API and the upstream control client, peer
discovery, DERP transport, packet filters, and smoltcp network stack.

> [!WARNING]
> This implementation is experimental and has not had an independent security
> review. Upstream also cautions against relying on the SDK for production
> privacy. Use an isolated test tailnet for evaluation.

## Using the SDK

Use the published package under the existing Rust import name `tailscale`.

```toml
[dependencies]
tailscale = { package = "iq-tailscale", version = "0.1.0" }
```

Each crate has its own version. In `0.1.0+0.8.1`, the fork version is
`0.1.0` and the upstream baseline is `0.8.1`. Cargo matches requirements
against the fork version. The suffix records provenance and makes no
promise of API compatibility with upstream.

One `Device` represents a tailnet node. Its UDP sockets carry IP traffic over
that node's WireGuard sessions. In ShellGuard the socket carries encrypted
ShellGuard datagrams. Each layer creates a separate interface, controls its
own keys, and rekeys independently. Sharing the implementation does not reduce
encapsulation overhead. The outer tunnel uses standard WireGuard even if a
consumer enables the optional hybrid handshake for an inner connection.

## What the fork owns

One Git repository contains the four packages below. The other upstream
sources remain in place to simplify merging future releases. They are
outside this fork's Cargo workspace. Use the workspace root for Cargo
commands. The control client, DERP, discovery, packet filters, and network
stack resolve from the matching upstream crates on crates.io. The other
language bindings and upstream release tools are outside the supported build.

| Package | Responsibility |
| --- | --- |
| iq-ts-tunnel | Adapt packet batches, bounded queues, and timer deadlines to iq-sanstun. |
| iq-ts-dataplane | Preserve the underlay sender, route cookie replies, and check source ownership and tailnet policy before local delivery. |
| iq-ts-runtime | Merge control updates into one network map and track direct UDP and DERP paths separately. |
| iq-tailscale | Expose the Rust SDK using the forked runtime. |

A direct packet carries the observed UDP address and port. DERP identifies the
sender by node key. Each installed peer therefore receives a private random
128-bit cookie label for that relay origin. Port zero separates these labels
from accepted UDP sources. A label never goes on the network. The data plane
sends a cookie challenge back through the actual transport and endpoint that
supplied the packet. Authenticated replies use ordinary peer routing.

## Packet ownership and expiry

The runtime installs the local addresses, peer keys, accepted prefixes,
deadlines, and packet filter together. A single longest-prefix lookup selects
the outbound peer and checks who owns a decrypted source. A path change
only changes how to reach the peer.

Peer restrictions bound the packet filter. An `IsJailed` peer can answer a
locally initiated exchange under a reply lease. Even a matching filter rule
cannot let it start one. The SDK has no peer API, so an `UnsignedPeerAPIOnly`
record reserves its routes but gets no tunnel. A sparse patch keeps the
restriction until a complete replacement arrives. Low-level callers
installing control records should use `NetworkMap::add_peer_with_access`.
The existing `add_peer` assumes an ordinary peer.

The SDK cannot verify Tailnet Lock signatures. When a map reports that
Tailnet Lock is enabled, the runtime withdraws the map and reports a
terminal refusal. This check depends on an honest control server. Do not
use this SDK where Tailnet Lock is required.

A fresh control stream starts with no inherited packet rules, peers, or
local identity. The SDK does not request stream resumption. It keeps the
last map subject to its deadlines during disconnection and replaces it
atomically on the first node, peer or filter update of the new stream.
Keepalives cannot replace the map. A control time sample, including one
on a keepalive, can advance the clock used to enforce existing deadlines.
An older sample cannot move it back. Without a sample, accurate expiry
still depends on the local clock. The SDK reports the local node which the
peer tracker holds, so a new map without one withdraws the previous identity.
Updates within one stream can omit unchanged fields, even when supplying a
complete peer list.

Inbound filtering requires a complete TCP or UDP header. The SDK drops
fragmented inner IPv4 packets and inner IPv6 packets carrying a Fragment
header, including atomic fragments. Otherwise a stack could reassemble a
datagram for a port the filter never authorized. Keep inner datagrams within
the overlay MTU. This restriction leaves outer transport handling unchanged.

Node addresses and routed subnets carry different authority. Within
[Tailscale's address ranges](https://tailscale.com/docs/reference/reserved-ip-addresses),
the runtime accepts only an exact host route for an address assigned to
that node. A broader subnet cannot claim an unassigned address. The local
node's own host routes and ambiguous prefixes shared by different peers
are excluded from remote routing. The SDK has no exit node selector, so
it ignores both IPv4 and IPv6 default routes.

The smoltcp device reserves space in a bounded Tokio queue before writing
an outgoing packet. The SDK uses one packet per batch and 256 batch slots.
The packet takes the current outbound generation when its construction
starts. Changing a key, peer restriction, deadline, or route invalidates queued
batches even if the original map returns. This drops unrelated pending
batches on an authority change. A path change or a filter-only update
preserves the generation. Low-level users receive an `OverlayTx` and can
wait for space with `reserve` or handle a full queue from `send`.

This generation check begins when the IP packet is built. A successful
UDP socket send can leave bytes in the socket buffer while the device waits
for capacity. If an address changes hands before packet construction, those
bytes can reach its new owner. Applications that require peer identity across
address changes should authenticate the application session independently.

The SDK sleeps until the next I/O event, WireGuard timer, or local or remote
key deadline. Expiry retires sessions even when control is disconnected.
An unanswered handshake buffers at most 32 outgoing packets per peer.
Replacing a key, removing a peer, or changing either deadline discards the
backlog. Withdrawing an address drops affected packets even if the address
returns before the handshake completes. The SDK checks queued packets again
just before encryption.

The runtime uses the upstream dialer, authenticated HTTP/2 connection, and
request types. It submits `machine/register` and `machine/map` directly to
keep keys, responses, and login URLs out of registration diagnostics.
Applications must also keep interactive login URLs out of their logs.

The runtime reads the status fields of Go's `tailcfg.RegisterResponse`
independently of user profiles. It requires affirmative machine approval,
no error, no expired key, and no outstanding login. It rejects requests to
re-sign a node key, which this SDK does not implement. Registration replies
are limited to 1 MiB. Approval also requires HTTP 200 on the map stream.
The first usable map may arrive later.

Registration establishes authority. The control stream maintains it.
The runtime can use a map offline only if it has accounted for every
complete authorization decision it received.

When a map replaces the local `Node`, that record must include
`MachineAuthorized: true`. Go omits the field for false. A delta without
a local node leaves approval unchanged. Keepalives and changes to other
nodes cannot change local machine approval.

Control can withdraw authority through either endpoint with HTTP 401 or
403. On `machine/map`, HTTP 404 also signals a removed node. This applies
to endpoint updates as well as streaming requests. A denial, malformed
registration success, or request for login withdraws the previous map
before the caller learns the result. A transport outage, rate limit, or
server outage leaves the last map subject to its existing deadlines.

The control actor can process a withdrawal while waiting for an endpoint
update or a diagnostic ping. Each stream allows one endpoint update and
one ping in flight, each with a 30-second timeout. Further endpoint changes
coalesce into the latest snapshot. Control may ignore the endpoints on a
streaming map request, so each change of endpoints or latencies stays owed,
across reconnections, until control acknowledges an update which carried it.
Overlapping pings are skipped. A timeout
or temporary error on an endpoint update leaves the stream running. A
refusal takes precedence over any queued update. Each endpoint task records
its outcome on the stream before notifying the actor. When the stream ends,
the actor cancels outstanding work and checks for an already received
refusal before keeping an offline map. A replacement ignores old notices.

An interrupted frame leaves the last complete map subject to its existing
deadlines. A complete update that fails decoding could contain a revocation.
The runtime withdraws packet authority and requests a fresh map. Peer
lookups wait for that map, even after registration succeeds again.
If decoding a peer field fails, the runtime checks local machine approval
separately so an explicit denial still ends the login. Keepalives carry
no map changes.

The upstream wire types borrow their strings, which `serde_json` can supply
only for text which needs no unescaping. Go escapes `&`, `<` and `>` as well as
quotes and backslashes. The runtime decodes each map frame through a
[deserializer](crates/ts_runtime/src/control_runner/lend.rs) which keeps
unescaped strings in a per-frame arena and lends them, so the published
upstream types decode escaped strings.

Transport and server failures are retried without limit. The first retry is
immediate. Later ones wait up to 1, 2, 4, 8, 16 and then 30 seconds, with
jitter. A session lasting a minute starts the series again. A 429, or a 503
with `Retry-After`, can lengthen a registration wait up to 300 seconds.
Registration, the map request and each map frame must arrive within 120
seconds. `Device::new` does not wait for control.

Only the peer tracker installs maps. It computes the whole effect of an update
before publishing it, so peers may exchange names, keys or addresses. Records
which share a node key, among themselves or with the local node, are all left
out of the data plane until control resolves them. An ambiguous name resolves
to no peer, except that a bare hostname shared by several tailnets means the
one in the local node's own. `Device::peer_by_tailnet_ip` requires a unique
host address and excludes the local node. Use `Device::peers_with_route` for
covering routes. A peer keeps its identifier while its stable ID persists.

The tracker starts empty after a restart, and the control connection then
requests a complete map. Each later frame of a stream names the tracker which
holds its base. Any other tracker refuses it before changing anything, so a
delta never passes for a whole map. The tracker acknowledges each packet policy
change. Peer lookups wait during interactive login. Before growing a queue
of pending queries, the runtime drops requests whose callers have canceled.
On terminal refusal the tracker clears its
indexes and answers both pending and new lookups with no matches. Use
`Device::is_authorized` to distinguish refusal from an ordinary lookup miss.
The retained bus carries addresses for the netstack and cannot replay a grant.

Withdrawal removes WireGuard peers and invalidates pending overlay sends.
It cannot recall packets already handed off, erase data buffered in a
socket, or close application sessions. Applications that require session
termination on revocation must enforce that separately.

The upstream `ts_control` 0.8.1 node omits `MachineAuthorized`, `Expired`,
`IsJailed`, and `UnsignedPeerAPIOnly`. The decoder can lose sparse changes
for the same node. The runtime reads the flags and ordered
`PeersChangedPatch` records alongside the upstream decoder.
It applies patches after the full nodes in each frame. A future `KeyExpiry`
alone cannot undo explicit expiry. A fresh node record can clear the flag.
It also ignores map changes on keepalives. Remove this adapter once the
upstream client preserves these fields and applies the same ordering rules.

## Path discovery

If Linux denies permission to open the rtnetlink route monitor, the runtime
logs a warning and omits local interface hints. This can limit direct
connectivity. STUN and DERP continue independently.

A discovery key must belong to a live peer. The runtime checks the message
body before dispatch. A UDP ping must name a matching node key. Legacy
pings without a node key are ignored. A `CallMeMaybe` offer must arrive over
DERP from the matching node. A pong can select a direct path only for an
outstanding transaction at the probed UDP endpoint. A changed source
address requires a new probe.

Each scheduled probe round looks up the current node and discovery keys
and checks both key deadlines before advertising local endpoints. This
does not recall messages already handed to a transport. Discovery never
authorizes an overlay packet.

## Replies

For an ordinary peer the filter names what it may send unprompted.
A locally initiated exchange gives the peer a temporary reply lease.
It covers the same flow with the addresses and ports reversed.
Replies need no filter rule.

A packet counts as sent once it is encrypted for the peer. One still waiting for
a handshake grants nothing, and one which policy or a full queue discards never
does. If an inbound batch completes the handshake, packets already in that
batch cannot use leases opened or renewed by releasing the queue. The underlay
may yet lose an encrypted packet, which the data plane cannot see.

| This node sends | A lease lasts |
| --- | --- |
| A TCP SYN | 120 seconds while the connection opens, then 24 hours from each later segment sent. A reset ends it as soon as the application asks to send one. |
| A UDP datagram | 120 seconds from each datagram sent. |
| An ICMP echo request | 30 seconds, for the same identifier. |

A lease never admits a bare SYN or an echo request. A SYN-ACK or an echo reply
sent creates none. UDP cannot tell an answer from a request, so the data plane
remembers each local port to which policy has admitted a peer's datagram.
Sending from such a port renews a lease but creates none: answering a peer does
not let it keep sending after its rule is removed. A peer which has used 64
ports counts as having used all of them. This memory lasts while the peer
remains installed. After the peer is removed and added again, a datagram sent
from a formerly served port opens a lease like any other.

A lease ends when its peer is removed, changes key, expires or loses the remote
address, or when this node loses the local address. A filter change does not end
it, since it rests on what this node sent. The tables hold 4096 TCP, 4096 UDP
and 256 echo leases and drop the one least recently sent on. ICMP errors remain
subject to the filter, although stock Tailscale admits them.

A TCP connection which receives for more than 24 hours while sending nothing,
or a UDP flow which does so for more than 120 seconds, stops being admitted.
Stock Tailscale admits any TCP segment other than a SYN, so it has no such
TCP limit.

## Validation

Run on Rust stable. The four packages declare Rust 1.92 as their minimum.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo tree -p iq-tailscale --edges normal --locked
cargo package --workspace --locked
typos
```

CI also runs Clippy and the tests on Rust 1.92, and the Kani proofs.

Only the interoperability tests depend on the original `ts_tunnel`. They
exchange actual WireGuard messages with that independent implementation in
both directions. They simulate the underlay. The upstream control protocol
still depends on `ts_noise`.

The [Shikaku checks](crates/net/ts_dataplane/tests/shikaku/README.md)
compare the Rust ownership, deadline, queue generation and reply lease
decisions with compiled rules. The linked page states what each Kani proof
covers. `./scripts/kani.sh` runs them with Kani 0.68.0, including the rules for
recovering the control connection and the bounds on its delays. Shikaku is a
test dependency. The proofs assume correct input facts and serialized map
updates and packet batches. Kani also checks that a batch can spend only
leases held before publishing its own queue releases. Separate tests exercise
control decoding, recovery, route selection, queue backpressure, and dispatch
through real tunnel endpoints.

The ignored SDK tests require a disposable test tailnet, appropriate policy,
and a test key in `TS_RS_TEST_AUTHKEY`. Run them explicitly with
`cargo test --locked -p iq-tailscale --test basic -- --ignored`. They check
registration and local sockets. Before deployment, also test a second node
running stock Tailscale over direct UDP and DERP separately, switch paths
during traffic, and verify rekey, detach, resume, and revocation.

## Release

The workspace uses local paths for development. Cargo replaces them with
registry dependencies when packaging. Each crate includes the upstream BSD
license and patent notice. See the
[release guide](https://github.com/iqlusioninc/tailscale-rs/blob/main/RELEASING.md)
for upstream synchronization, versioning, and per-crate tags.
