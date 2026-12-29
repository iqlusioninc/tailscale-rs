# Releasing iq-tailscale

Each package declares its own version in its `Cargo.toml`. All four began
at `0.1.0+0.8.1` because the corresponding upstream packages all shipped
as `0.8.1` at [the fork point](https://github.com/tailscale/tailscale-rs/tree/b6775217e8b2180dea9cc1c5dc55b117505de6ca).

## Choose a version

The part before `+` describes compatibility for users of this fork. The
part after it records the last upstream release integrated for that crate.
For a crate currently at `0.1.0+0.8.1`, these are independent examples.

| Change | New package version |
| --- | --- |
| Fix a bug locally | `0.1.1+0.8.1` |
| Break the fork's API on the same upstream base | `0.2.0+0.8.1` |
| Integrate upstream 0.8.2 without breaking our API | `0.1.1+0.8.2` |
| Integrate upstream 0.9.0 and break our API | `0.2.0+0.9.0` |

Cargo [ignores build metadata in requirements](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#version-metadata).
The [registry index](https://doc.rust-lang.org/cargo/reference/registry-index.html)
also ignores it when checking uniqueness. Always advance the fork version
for a new publication, even if only the upstream baseline changed.

Record the affected packages, upstream version, and exact upstream commit
in [CHANGELOG.md](CHANGELOG.md) at each sync. For a cherry-pick, record the
commit and keep the previous baseline until that release is integrated.
Leave other packages' versions alone.

Use ordinary compatible requirements between fork crates. A tunnel fix
at `0.1.1+0.8.1` satisfies `version = "0.1.0"`. If the data plane needs a
new API, raise its minimum tunnel requirement in the root manifest and
release the data plane too. Check whether it exposes changed tunnel types
in its own public API before choosing its version. Keep the exact pins on
the unmodified upstream packages separate.

## First publication

Refresh the lockfile with `cargo update --workspace`. Run the
[SDK checks](README.md#validation) on the reviewed commit, including live
tests with a disposable tailnet before deployment. Review the normalized
manifests, `LICENSE`, and `PATENTS` in each archive under `target/package`.

```sh
cargo publish --workspace --dry-run --locked --registry crates-io
```

The first publication creates the four crates using an authenticated
crates.io account. Cargo publishes the tunnel, data plane, runtime, and SDK
in dependency order. Run the following once from the same clean checkout.

```sh
cargo publish --workspace --locked --registry crates-io
```

Confirm all four entries in the registry. The optional shared tag
`v0.1.0+0.8.1` for this initial release does not trigger publication.

## Subsequent releases

Configure [Trusted Publishing](https://crates.io/docs/trusted-publishing)
on each crate for repository `iqlusioninc/tailscale-rs`, workflow
`publish.yml`, and GitHub environment `crates-io`. Restrict deployments
to the package release tags. All four crates trust the same workflow and
environment, so the token can publish any of them. The workflow selects
one crate per tag.

Once CI passes, push `<package>/v<full-version>` at the reviewed commit.
For example, `iq-ts-tunnel/v0.1.1+0.8.1` publishes only the tunnel.
The workflow checks the entire tag against the package manifest and
dry-runs that package before requesting a short-lived token.

When updating several crates, publish dependencies first and wait for
each version to appear in the registry before tagging its dependents.
For a partial first release, publish only the missing packages with
`cargo publish --locked --registry crates-io -p <package>` from the
same commit, in dependency order.
