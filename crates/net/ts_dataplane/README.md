# iq-ts-dataplane

Packet processing for the unofficial iq-tailscale SDK fork. Incoming batches carry their transport and sender through cookie handling. After WireGuard authentication, both the source address and the packet filter must allow delivery.

The core of the data plane is synchronous and non-blocking, so that it can be wrapped in
the user's choice of sync/async runtimes.
