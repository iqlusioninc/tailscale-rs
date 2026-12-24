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

## Two updates while a batch waits

The [second rule](continuity.shk) compares the grant at enqueue, at one
intermediate publication, and at dispatch. It requires equality on each
adjacent pair. The first and last may match even when a grant disappeared
in between. In that case the old batch must still be dropped.

The [production generation](../../src/generation.rs) keeps an allocation
alive while a batch is pending. It replaces that allocation on a change of
outbound grants. The harness runs this exact code with three arbitrary
64-bit labels per snapshot. Equal labels represent equal local deadlines,
peer sets (including keys and deadlines), or route sets respectively.
The labels model equality only. Production compares the complete inputs.
The fixture is 50 bytes and 23 instructions. An unwind bound of 24 covers
the last instruction and loop termination.

Both checks assume correct facts. Kani models the reference counts
sequentially. The checks exclude concurrent scheduling, address selection,
control decoding, clock conversion, authentication, and the tailnet filter.
The queue comparison covers two publications, with no claim of induction
over an arbitrary history.

## Reproduce the comparison

From the repository root, use a temporary manifest to compile only the
predicate, generation, harness, and Shikaku's VM with Kani 0.68.0. The ordinary SDK
build has no Shikaku dependency.

```sh
proof=$(mktemp -d)
ln -s "$PWD/crates/net/ts_dataplane" "$proof/dataplane"
cat > "$proof/Cargo.toml" <<'EOF'
[package]
name = "check-packet"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
path = "dataplane/tests/packet.rs"

[dependencies]
shikaku = "=0.1.0"
EOF
(cd "$proof" && cargo kani --lib --output-format terse)
```

Rebuild the fixture with Lean 4.37.1 and [Shikaku at f33e8d5](https://github.com/shikaku-lang/shikaku/tree/f33e8d51656406efffba49e0254f5588fbc931b039896d04849bd37eca60d743).
In its `lean/` directory, using the same temporary directory, run

```sh
fixture="$proof/dataplane/tests/shikaku"
lake build
lake env lean --run Main.lean compile "$fixture/packet.shk" "$proof/rebuilt.shkc"
cmp "$proof/rebuilt.shkc" "$fixture/packet.shkc"
lake env lean --run Main.lean compile "$fixture/continuity.shk" "$proof/continuity.shkc"
cmp "$proof/continuity.shkc" "$fixture/continuity.shkc"
(cd "$fixture" && sha256sum --check <<'EOF'
df2e5cf5566ede8470acc405b68664b779c347d8e33f1c22eb56650d93c0f66b  continuity.shk
3d8502e5bc44ea550112c09fba00fb1c9aa9962bbe151b6eeeff209a68bcbcb3  continuity.shkc
b1e1621409259743f5302f7168492075c020297feec5a65cbcfcf385c5f9f959  packet.shk
1c828043456dd718a580def26b9109de350c248add22cc2b9865a4eda280df5b  packet.shkc
EOF
)
```
