# RJ006 dependency audit

On 2026-11-29, cargo-deny 0.22.2 checked STPT 0.7.7-2 at commit `2cf71c2`. Each command ran on Windows and selected one release target's dependency graph. Both exited with code 0.

```text
cargo deny --locked --config deny.toml --target x86_64-pc-windows-msvc check --show-stats
cargo deny --locked --config deny.toml --target x86_64-unknown-linux-gnu check --show-stats
```

The audited [Cargo.lock](../Cargo.lock) has Git blob ID `ded50f33be6290aca7ed3afae3776ae4d10209ae`. The checks used the project's [deny.toml](../deny.toml). The local RustSec database was at [ab9242e](https://github.com/RustSec/advisory-db/commit/ab9242e9d6f90f5921c88571c444e89fe3c190fe) after the runs.

| Check | Windows x86-64 MSVC | Linux x86-64 GNU |
|---|---|---|
| Advisories | Passed | Passed |
| Bans | 1 duplicate-version warning | 1 duplicate-version warning |
| Licenses | Passed, 106 informational notes | Passed, 127 informational notes |
| Sources | Passed | Passed |

## Duplicate versions of syn

Both graphs contain `syn 2.0.119` and `syn 3.0.10` as build-time dependencies of procedural macros. For example, `x509-parser` pulls in `asn1-rs-derive 0.6.0`, whose manifest requires `syn = "2.0"`. The CLI uses `clap_derive 4.6.9`, which requires `syn = "3.0.10"`. On Linux, `fuser` also pulls in consumers of both major versions through `num_enum_derive` and `ref-cast-impl`.

Retain both versions. Their consumers' declared version ranges do not overlap. Keep the warning enabled and revisit it when updating the macro dependencies. This audit required no new policy exception.
