#!/bin/sh
# Run each Kani harness against the production sources it includes, without
# building the SDK. Needs Kani 0.68.0.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)

for harness in \
    crates/net/ts_dataplane/tests/packet.rs \
    crates/net/ts_dataplane/tests/reply.rs \
    crates/ts_runtime/tests/continuity.rs \
    crates/ts_runtime/tests/report.rs \
    crates/ts_runtime/tests/schedule.rs; do
    name=$(basename "$harness" .rs)
    package="$root/target/kani/$name"
    mkdir -p "$package"
    ln -sfn "$root/crates" "$package/crates"
    # The empty workspace table keeps this package out of the repository's.
    cat >"$package/Cargo.toml" <<EOF
[package]
name = "check-$name"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
path = "$harness"

[dependencies]
shikaku = "=0.1.0"

[workspace]
EOF
    (cd "$package" && cargo kani --lib --output-format terse)
done
