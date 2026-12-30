# iq-ts-runtime

Runtime for the experimental, unofficial iq-tailscale SDK fork. The peer
tracker installs addresses, keys, deadlines, routes, and packet policy
together in the iq-sanstun data plane.

On Linux, if a sandbox denies permission to open the rtnetlink route
monitor, the runtime logs a warning and omits local interface hints.
This can limit direct connectivity. STUN and DERP run independently.
Other errors still fail monitor startup.
