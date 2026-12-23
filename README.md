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
| iq-ts-runtime | Reconcile peer updates and discard obsolete sessions before reassigning node keys. |
| iq-tailscale | Expose the Rust SDK using the forked runtime. |

A direct packet carries the observed UDP address and port. DERP identifies the
sender by node key. Each installed peer therefore receives a private random
128-bit cookie label for that relay origin. Port zero separates these labels
from accepted UDP sources. A label never goes on the network. The data plane
sends a cookie challenge back through the actual transport and endpoint that
supplied the packet. Authenticated replies use ordinary peer routing.

Each active peer has at most one timer in an ordered set. The SDK sleeps until
the first deadline or the next I/O event. An unanswered handshake buffers at
most 32 outgoing packets per peer. Replacing a key or removing a peer drops
those packets, its sessions, and the pending timer.

## Validation

Run on Rust stable. The four packages declare Rust 1.92 as their minimum.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo tree -p iq-tailscale --edges normal --locked
cargo package --workspace --locked
```

Only the interoperability tests depend on the original `ts_tunnel`. They
exchange actual WireGuard messages with that independent implementation in
both directions. They simulate the underlay. The upstream control protocol
still depends on `ts_noise`.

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
