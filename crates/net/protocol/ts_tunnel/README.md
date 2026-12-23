# iq-ts-tunnel

This crate connects the Tailscale Rust data plane to [iq-sanstun](https://crates.io/crates/iq-sanstun).
It is part of an experimental, unofficial fork. It has not been independently reviewed.

An endpoint holds one WireGuard interface and one tunnel per configured peer.
The caller installs peers from its control plane. Each packet received from the
underlay carries its UDP origin or DERP sender key. A cookie challenge returns on
that exact path. The caller routes other WireGuard traffic by peer ID.

The endpoint authenticates packets and reports the sending peer. The caller
must check each decrypted IP packet against that peer's allowed source addresses
and enforce the tailnet packet filter before delivery. The SDK performs those
checks in iq-ts-dataplane.

After each batch, arm the timer for the earliest deadline from
`Endpoint::next_event`. On expiry, call `Endpoint::dispatch_events` and
send its output. An idle endpoint needs no timer.

The integration tests exchange wire packets with the unmodified upstream
`ts_tunnel` crate in memory. That dependency is only used for testing.
