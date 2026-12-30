# Packet authorization checks

Each `.shk` rule here is compiled to Shikaku bytecode and compared with the production
function which makes the same decision. Kani runs that comparison over
symbolic inputs. Shikaku is a test dependency only.

# Packet ownership and expiry

The [harness](../packet.rs) compares the [production check](../../src/permit.rs)
with [packet.shk](packet.shk) compiled to 42 bytes. Each decision requires a
route to the expected peer and a time strictly before both finite deadlines.
Times are Unix nanoseconds. An absent deadline leaves that side unbounded.

Run `cargo test --locked -p iq-ts-dataplane --test packet` at the repository
root for 64 boundary cases. Kani checks every assignment of three flags,
two 32-bit peer numbers, and three 64-bit times. The unwind bound of 20
covers all 19 instructions and loop termination. Six covers exercise
admission, missing and changed ownership, and each expiry boundary.

## Peer restrictions

The same harness checks all 16 combinations of jail, API-only access, a
reply lease and a matching rule. `restricted_peers_cannot_borrow_a_rule`
checks the production decision against an independent Boolean expression
in Rust. It also checks that restricted peers cannot invoke the filter.
Four covers exercise denial by each restriction, a permitted reply and
ordinary rule admission. This check uses Kani directly. It assumes the
decoder, ownership check and reply lookup supplied the correct facts.
The runtime tests exercise the complete map and packet path.

## Two updates while a batch waits

The [second rule](continuity.shk) compares the grant at enqueue, at one
intermediate publication, and at dispatch. It requires equality on each
adjacent pair. The first and last may match even when a grant disappeared
in between. In that case the old batch must still be dropped.

The [production generation](../../src/generation.rs) keeps an allocation
alive while a batch is pending. It replaces that allocation on a change of
outbound grants. The harness runs this exact code with three arbitrary
64-bit labels per snapshot. Equal labels represent equal local deadlines,
peer sets (including keys, restrictions and deadlines), or route sets respectively.
The labels model equality only. Production compares the complete inputs.
The fixture is 50 bytes and 23 instructions. An unwind bound of 24 covers
the last instruction and loop termination.

Both checks assume correct facts. Kani models the reference counts
sequentially. The checks exclude concurrent scheduling, address selection,
control decoding, clock conversion, authentication, and the tailnet filter.
The queue comparison covers two publications, with no claim of induction
over an arbitrary history.

# Reply leases

A lease is authority to receive the replies of one flow before a deadline.
The [production rules](../../src/reply.rs) decide what asking to send a
packet, and then encrypting it, do to a lease, and what a received packet may
spend. Only encryption gains authority. [open.shk](open.shk) states whether
an encrypted packet leaves its flow with a lease (48 bytes, 22 instructions).
[admit.shk](admit.shk) states whether a received packet may spend one
(30 bytes, 13 instructions). Neither rule states lifetimes or the
established bit. Kani checks those in the [harness](../reply.rs).

| Harness | Claim | Domain |
| --- | --- | --- |
| `admission_matches_shikaku` | Admission equals `admit.shk` and needs an unexpired lease. | Any lease, header and time. |
| `only_a_request_gains_authority` | The result equals `open.shk`. Only a request creates a lease, and a changed one ends within the TCP idle limit. | Any lease, header, served bit and time. |
| `a_batch_spends_only_prior_leases` | Each packet sees the original lease. The release takes effect after admission. | Any header, time and pair of optional leases. |
| `publishing_first_can_admit_the_confirming_packet` | Negative control. Publishing first admits a datagram already in flight. | A UDP request and its reverse, any ports and time. |
| `submission_only_narrows` | Asking to send keeps a lease, or a reset ends it. | Any lease and header. |
| `an_unsent_request_authorizes_nothing` | Packets which are only ever submitted admit no reply. | Three headers of one flow, any reply and time. |
| `granting_at_submission_would_authorize_the_unsent` | Negative control. It must fail. | One header, any reply. |
| `forgetting_only_refuses` | One step preserves "permits no more than", and admission respects it. | Any pair of leases in that relation, any headers and times. |
| `admission_traces_to_a_live_request` | An admitted packet follows a request encrypted since the lease was last removed. | Four steps of one flow: submit, seal, evict, retire or revoke. |
| `a_reply_matches_its_request` | Equal flows mean the same peer with addresses and ports reversed. | Two 32-bit peers and addresses, any two headers. |
| `served_ports_are_never_forgotten` | Insertion keeps every port already present. | Any three optional insertions at capacity two. |
| `forgetting_a_served_port_would_grant` | Negative control. It must fail. | Any header and time. |

`only_a_request_gains_authority` and `forgetting_only_refuses` together are why
eviction is safe. Since a single
step preserves the relation from any state, removing leases at arbitrary
points of an arbitrary history never admits a packet which keeping them would
refuse. Kani checks the step. Composing steps into histories is induction
outside the tool.

That argument does not extend to the served ports. A datagram does not say
whether it asks or answers, so forgetting that a port serves a peer would let
an answer open a lease. The data plane never evicts this set while the peer is
installed, and a full set reads as every port. Removing a peer drops the set.
If the same peer returns, the next datagram sent to it from such a port opens
a lease like any other.

## Queue release during admission

The [data plane](../../src/lib.rs) and the harness call the same
[`receive_batch`](../../src/reply.rs) function. It borrows the flow table
throughout processing. The receive callback can report encrypted requests
but has no access to the table. The admission callback consumes the whole
batch and records UDP ports reached through policy. Only then does the last
callback publish the reported encryptions.

Kani selects an arbitrary packet and models the combined effect of all
released requests on its flow as an arbitrary replacement lease, including
no lease. It checks that the observed lease and the reply decision are
exactly those from before publication, and that the replacement takes effect.
This covers renewals at the deadline as well as new leases. A separate
filter rule can still allow the packet.

This proof checks the order of the callbacks. It assumes serialized batches,
a monotonic clock, and correct input facts. It abstracts the callbacks'
internals, including parsing, [flow tables](../../src/flows.rs),
[map installation](../../src/network_map.rs), source checks and the
[tunnel's encryption reports](../../../protocol/ts_tunnel/src/endpoint.rs).
[Endpoint tests](../../src/tests.rs) exercise the wiring with and without the
empty confirmation, including a policy change after the queue drains.

Kani 0.68.0 reports `a <= b` on symbolic booleans as differing from
`!a || b`, unlike native execution. The harness writes the implication out.

# Control recovery

These rules of `ts_runtime` have no Shikaku counterpart. Each harness includes
the production source and checks one step from any state satisfying its
invariant, so the claim holds over histories of any length.

| Harness | Production rule | Claim |
| --- | --- | --- |
| [continuity](../../../../ts_runtime/tests/continuity.rs) | [Which tracker may apply a frame](../../../../ts_runtime/src/control_runner/continuity.rs) | No delta is applied without its base, across reconnections, tracker restarts and withdrawals. |
| [report](../../../../ts_runtime/tests/report.rs) | [What control is still owed](../../../../ts_runtime/src/control_runner/report.rs) | No change is settled before control acknowledges a write which carried it, and an unsent one goes out at the next chance. |

Each has a negative control which must fail. The continuity world is a model of
the runner and the peer tracker, with fewer than 255 streams and restarts. Both
assume that the actors call these rules as the model does, and that messages are
handled one at a time. That wiring, and the runner taking its local identity
from the tracker, are covered by the tests in
[recovery.rs](../../../../ts_runtime/src/control_runner/recovery.rs), not Kani.

# Reproduce

From the repository root, with Kani 0.68.0, run `./scripts/kani.sh`. It checks
the harnesses in five files, including the recovery rules and reconnection
delays of `ts_runtime`, each file as a package of its own under `target/kani`.
The SDK is not built.

Rebuild the bytecode with Lean 4.37.1 and [Shikaku at f33e8d5](https://github.com/shikaku-lang/shikaku/tree/f33e8d51656406efffba49e0254f5588fbc931b039896d04849bd37eca60d743).
In its `lean/` directory, with `fixture` set to this directory, run

```sh
lake build
out=$(mktemp -d)
for rule in admit continuity open packet; do
    lake env lean --run Main.lean compile "$fixture/$rule.shk" "$out/$rule.shkc"
    cmp "$out/$rule.shkc" "$fixture/$rule.shkc"
done
(cd "$fixture" && sha256sum --check <<'EOF'
37618a6ba17f26350dd385216ac87d19df60aa8d209768c6c8f254bead3bb610  admit.shk
a5754d865670ee68651802256666259d637869eae04c1b436cc5b803ddcf098d  admit.shkc
df2e5cf5566ede8470acc405b68664b779c347d8e33f1c22eb56650d93c0f66b  continuity.shk
3d8502e5bc44ea550112c09fba00fb1c9aa9962bbe151b6eeeff209a68bcbcb3  continuity.shkc
4bd910a234e207e07648a93a918a0b17cbeec301fc649f281da2f80c2492e68e  open.shk
ff34d0e80c36839e87760ef83b0b521ac12706421996988132edcf11332d2dd7  open.shkc
b1e1621409259743f5302f7168492075c020297feec5a65cbcfcf385c5f9f959  packet.shk
1c828043456dd718a580def26b9109de350c248add22cc2b9865a4eda280df5b  packet.shkc
EOF
)
```
