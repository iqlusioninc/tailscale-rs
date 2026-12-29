# Working on iq-tailscale

This is an independent Rust fork based on tailscale-rs 0.8.1. Scope changes
to the SDK and the three packages in its WireGuard dependency chain. Consume
the other upstream crates at the matching release. Track upstream changes to
the runtime, routing, and SDK when upgrading. Keep the upstream LICENSE and
PATENTS files in each package.

Keep the WireGuard implementation in iq-sanstun. Keep control-plane Noise
in the upstream control client. Never infer a peer or grant service access
from an underlay address. Check source ownership and packet policy on every
incoming IP packet. Route cookie replies to their exact ingress transport.
Drive deadlines from the earliest pending timer. Idle peers need no polling.

Run the checks in README.md. Keep stock ts_tunnel confined to interoperability
tests. Run live tests only with explicit test credentials and authorization.
Record changes in CHANGELOG.md. Do not submit changes upstream on the user's
behalf.

Version each published crate independently as `<fork>+<upstream>`.
Use only the fork version in Cargo requirements. When integrating upstream,
record the exact revision and affected crates in CHANGELOG.md. See
[RELEASING.md](RELEASING.md) for version selection and publication.
