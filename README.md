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

The package name distinguishes this fork from upstream. Existing Rust imports
can continue to use `tailscale`. For a sibling checkout, use the dependency below.
After publishing, omit the path and keep the same version.

```toml
[dependencies]
tailscale = { package = "iq-tailscale", path = "../iq-tailscale", version = "=0.8.1" }
```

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
the outbound peer and checks who owns a decrypted source. The tailnet filter
still decides which incoming traffic reaches local sockets. A path change
only changes how to reach the peer.

A fresh control stream starts with no inherited packet rules, peers or
local identity. The SDK does not request stream resumption. It keeps the
last map subject to its deadlines during disconnection and replaces it
atomically on the first node, peer or filter update of the new stream.
Keepalives cannot change this state. Updates within one stream can omit
unchanged fields, even when supplying a complete peer list.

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
starts. Changing any peer key, deadline, or route invalidates queued batches
even if the original map returns. This deliberately drops unrelated pending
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
coalesce into the latest snapshot. Overlapping pings are skipped. A timeout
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

Only the peer tracker installs maps. It starts empty after a restart and
acknowledges each packet policy change. Peer lookups wait during interactive
login. On terminal refusal the tracker clears its indexes and answers both
pending and new lookups with no matches. Use `Device::is_authorized` to
distinguish refusal from an ordinary lookup miss. The retained bus carries
addresses for the netstack and cannot replay a grant.

Withdrawal removes WireGuard peers and invalidates pending overlay sends.
It cannot recall packets already handed off, erase data buffered in a
socket, or close application sessions. Applications that require session
termination on revocation must enforce that separately.

The upstream `ts_control` 0.8.1 node omits `MachineAuthorized` and `Expired`.
The decoder can lose sparse changes for the same node. The runtime reads the flags
and ordered `PeersChangedPatch` records alongside the upstream decoder.
It applies patches after the full nodes in each frame. A future `KeyExpiry`
alone cannot undo explicit expiry. A fresh node record can clear the flag.
It also ignores map changes on keepalives. Remove this adapter once the
upstream client preserves these fields and applies the same ordering rules.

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

Only the interoperability tests depend on the original `ts_tunnel`. They
exchange actual WireGuard messages with that independent implementation in
both directions. They simulate the underlay. The upstream control protocol
still depends on `ts_noise`.

The [Shikaku checks](crates/net/ts_dataplane/tests/shikaku/README.md)
compare the Rust ownership and deadline predicate and the queue generation
across two updates with compiled rules.
The linked instructions reproduce the Kani proof and rebuild the bytecode.
Shikaku is a test dependency. The proofs assume correct input facts and
sequential map updates. Separate tests exercise control decoding, route
selection, queue backpressure, and dispatch through real tunnel endpoints.

The ignored SDK tests require a disposable test tailnet, appropriate policy,
and a test key in `TS_RS_TEST_AUTHKEY`. Run them explicitly with
`cargo test --locked -p iq-tailscale --test basic -- --ignored`. They check
registration and local sockets. Before deployment, also test a second node
running stock Tailscale over direct UDP and DERP separately, switch paths
during traffic, and verify rekey, detach, resume, and revocation.

## Release

Review the four package archives and publish in the order in the table.
The workspace records both local paths and exact versions. Cargo replaces the
paths with normal registry dependencies in the packaged manifests. No
downstream workspace override is required. The upstream BSD license and
patent notice accompany each crate.
