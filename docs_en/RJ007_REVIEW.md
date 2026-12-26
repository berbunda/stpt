# RJ007 mutation testing of Server authentication and Account rights

On 2026-11-29, cargo-mutants 27.1.0 ran on Windows x86-64 against isolated copies of STPT 0.7.7-2 at `2ffef1f`. Tests used the locked dependencies, local QUIC endpoints and fresh Ed25519 certificates and CRLs issued by the OpenSSL CLI. Each run first passed its unmodified baseline.

| Initial run with existing tests | Selected | Caught | Survived | Failed to compile | Timed out |
|---|---:|---:|---:|---:|---:|
| TLS identity policy and verifier, CA grant matching, Account decision and rights mask | 23 | 15 | 6 | 2 | 0 |
| Certificate purpose, CRL validity and issuer, user leaf lifetime and URI extraction | 5 | 4 | 0 | 1 | 0 |

The existing tests detected changes to the rights mask, method selection, the binding between the authenticated key and the certified key, and certificate validity checks. Three generated variants had no executable behavior: Rust rejected two `||` substitutions in let chains and could no longer infer the iterator item type after deletion of the URI match arm.

## The six survivors

| Mutation | Why the initial tests passed | Test that caught it on rerun |
|---|---|---|
| `Authority::same_anchor` always true, always false, or equality inverted (3) | The initial user grant configuration had a single issuer. | `certificate_grants_follow_the_issuing_anchor` uses the same key, Account and URI with two CAs and different rights. It checks both allowed and denied rights, refuses another Account, and requires a duplicate-grant error when two bundle paths name the same CA. All three variants failed. |
| Invert the comparison with the expected Server fingerprint in CA mode | The initial CA login supplied a trust anchor but no additional fingerprint. | `organizational_ca_login_and_revocation` now logs in with the actual Server fingerprint and checks for a fingerprint mismatch with a different one. Both attempts use the same valid chain and destination. |
| Weaken the raw-key algorithm check in `verify_server_cert` | End-to-end TLS could still reject the classical key during signature negotiation. | `required_ml_dsa_rejects_even_a_matching_ed25519_fingerprint` exercises the rustls verifier callback directly. A matching fingerprint cannot admit Ed25519 under the required ML-DSA policy or produce a trusted outcome. |
| Inherit the provider's default cipher suites | The CLI scenarios checked login outcomes without inspecting the negotiated suite. | The existing `tls::tests::profile` checks the suite selected by a real in-memory TLS handshake. Including that unit test caught the variant. |

Across the initial runs and focused reruns, tests caught each of the 25 viable variants at least once. This covers selected decisions in RI006–RI007 on Windows. Linux execution and exhaustive mutation of TLS, certificate parsing and authorization remain outside this run.

## Repeating the checks

Run from a clean checkout. The line selectors refer to the audited revision. The first command enables the OpenSSL-dependent certificate scenario together with the trust integration suite. The second selects the additional certificate checks.

```text
cargo mutants --no-shuffle --cargo-arg=--locked --cargo-arg=--test=trust --cargo-arg=--test=certificates -f src/tls.rs -f src/authorized.rs -f src/pki.rs -F "src/tls.rs:(154|230|236|248|249|254):|src/authorized.rs:(206|246|307|311|315):|Authority::same_anchor|Rights::permits" -- -- --include-ignored
cargo mutants --no-shuffle --cargo-arg=--locked --cargo-arg=--test=certificates -f src/pki.rs -F "src/pki.rs:(258:16|270:45|312:40|328:12|338:13):" -- -- --include-ignored
```

With the new tests applied, the following reruns cover all six survivors:

```text
cargo mutants --cargo-arg=--locked --cargo-arg=--test=certificates -f src/pki.rs -F "Authority::same_anchor" -- -- --ignored --exact certificate_grants_follow_the_issuing_anchor
cargo mutants --cargo-arg=--locked --cargo-arg=--test=certificates -f src/tls.rs -F "src/tls.rs:230:29:" -- -- --ignored --exact organizational_ca_login_and_revocation
cargo mutants --cargo-arg=--locked --cargo-arg=--bin=stpt -f src/tls.rs -F "src/tls.rs:(25:9|249:40):" -- -- tls::tests
```

cargo-mutants 27.1.0 also emitted the two TLS provider field deletions in both TLS-file reruns. The certificate-only rerun caught the fingerprint inversion and group change but still missed the cipher-suite change. The TLS unit rerun caught all three variants it executed, including the cipher-suite change.
