# iq-ts-dataplane

Packet processing for the experimental, unofficial iq-tailscale SDK fork.
Incoming batches carry their transport and sender through cookie handling.
After WireGuard authentication, the peer must own the source address and
either the packet filter or a live reply lease must permit delivery.

The core of the data plane is synchronous and non-blocking, so that it can be wrapped in
the user's choice of sync/async runtimes.
