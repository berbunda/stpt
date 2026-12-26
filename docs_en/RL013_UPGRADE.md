# Updating Quinn, quinn-proto and rustls

Run this review when any of the three packages, their features or the TLS provider changes. Start with a clean checkout of the candidate. Keep the two [RL011 patches](../patches/) tied to their exact crate versions. The [release procedure](RK004_RELEASE.md) uses the committed sources in `vendor/`.

## Prepare the sources

1. Record the revision, `rustc -Vv`, `cargo -V`, target, lockfile and dependency graph. Run the existing RL012 check before editing. Save all results outside the checkout.
2. Select the target versions and review upstream release notes and source changes since each pinned version. Obtain each `NAME-VERSION.crate` from the Cargo registry cache or the crates.io download endpoint `https://crates.io/api/v1/crates/NAME/VERSION/download`. Compare the SHA-256 of the original bytes with `cksum` for that exact version in the crates.io index. Stop on any mismatch. Keep these records independently of the new [manifest](../patches/SHA256SUMS).
3. Compare the old and new **unmodified** package trees, including manifests, default features, build scripts and licenses. Map every old patch hunk to the new source. Drop a hunk when upstream now provides the required behavior and the corresponding checks pass. Record the replacement symbol and evidence. Resolve conflicts by reviewing the new code. Do not ignore rejects, whitespace changes or offsets.

## Inspect the implementation

Follow the actual call sites even if names move. Passing loopback tests cannot establish the order of every TLS error path.

| [AsyncUdpSocket](../vendor/quinn/src/runtime.rs) | Ordinary default | [Public listener](../src/quic.rs) | What to inspect |
|---|---|---|---|
| `silent_until_client_hello` | false | true | All stateless replies must pass through [respond](../vendor/quinn/src/endpoint.rs). Suppress Version Negotiation, Retry and rejection output. Initialize the wait flag separately for each incoming Server Connection. |
| `accepts_handshake` | true | selected ALPN equals `stpt` | In [State::drive_transmit](../vendor/quinn/src/connection.rs), check the gate before polling or sending queued packets, including ACKs. Missing or unknown handshake data must keep output blocked. |
| `allow_alpn_close` | false | true | In `ConnectionDriver::poll`, only local `TransportError` with code `TransportErrorCode::crypto(120)` may release the pending close 0x0178. Check the subsequent wake and send. A peer `ConnectionClosed` with the same code must leave the gate closed. |

Trace every socket send and retry, including buffered sends and wakeups after timer expiry. Verify that only public Server sockets use `ListenerSocket`. Clients, ordinary Quinn endpoints and the [private link](../src/transport_process.rs) retain the defaults. Check loss, timeout and draining while output is blocked.

- **quinn-proto.** Inspect `src/crypto/rustls.rs` in the resolved registry package. `read_handshake` can expose data on SNI alone during HelloRetryRequest. `handshake_data` must report the current ALPN on a later read. Follow alert mapping, peer close handling, endpoint responses, per-Connection routing and timer progress. A quinn-proto-only update still needs both send paths reviewed.
- **rustls.** Trace [TLS 1.3](../vendor/rustls/src/server/tls13.rs) from share selection through `emit_server_hello` and `start_and_complete` to `emit_encrypted_extensions` and [process_common](../vendor/rustls/src/server/hs.rs). Check every source of alert 120. Missing or unusable shares must never release the ALPN close. If ALPN becomes visible or that alert can occur before exchange completion, stop and revise the admission check before shipping.
- **Provider.** Verify [profile selection](../src/tls.rs), group registration and the [hybrid layout](../vendor/rustls/src/crypto/aws_lc_rs/pq/mod.rs). Baseline selects X25519MLKEM768. Enhanced selects SecP384r1MLKEM1024 (0x11ED), P-384 first in both shares and the combined secret. The layout uses 97 classical bytes and 1568 post-quantum bytes per share. Preserve upstream QUIC v1 Initial handling and test all three traffic suites separately.

## Regenerate and resolve

For each patched crate, work outside the repository in a fresh directory. Put the verified upstream contents in `a/` and the reviewed result in `b/`. Strip the package prefix and omit only the [RL011 metadata](RL008_REVIEW.md#rl011) on both sides. Compare the complete inventory. Preserve upstream bytes and use LF for checkout text. Review any new binary files or exclusions before changing [the verifier](../tools/verify_vendor.py).

```text
git -c core.autocrlf=false diff --no-index --no-prefix --no-color --no-ext-diff --no-renames --full-index --diff-algorithm=myers -U3 a b
```

Save stdout as raw bytes in `patches/NAME-VERSION.patch`. Exit 1 means differences, 0 means no delta, and higher values indicate an error. Use byte-preserving redirection or Python `subprocess.run` with captured bytes. Inspect headers and hunks. When a whole patch becomes unnecessary, reconcile the dependency source, manifest and verifier together. Replace the corresponding `vendor/NAME` tree with the reviewed files, including removals. Remove obsolete patch versions. Record each archive and patch SHA-256 as lowercase hex, two spaces and the basename, with LF endings.

Update the exact Quinn path dependency, rustls version and `[patch.crates-io]` entry in [Cargo.toml](../Cargo.toml) as applicable. Keep quinn-proto registry-resolved within Quinn's `dependencies.proto` requirement. For a targeted registry change use `cargo update -p quinn-proto --precise VERSION`. If the required release falls outside Quinn’s allowed range, select a compatible Quinn release first. Resolve changed path dependencies with `cargo check` and inspect the complete [lockfile](../Cargo.lock) diff. Review new transitive packages, checksums, duplicate versions, unused overrides and feature changes. Cache dependencies for each target before the offline runs.

```text
cargo tree --locked --offline -e normal -f "{p} {f}" --prefix none
python -B tools/verify_vendor.py
python -B tools/test_verify_vendor.py
```

Check the graph against the intended paths and features. Before RL012, ensure the Git index reflects additions and removals under `vendor/`. For RL011, apply each patch twice to independent extractions, compare both results with the candidate and build offline from the reconstructed sources. RL012 checks file contents and paths, including unexpected files. It trusts the reviewed manifest. Supply `--archives DIR` to both Python commands if needed.

## Exercise both platforms

Run on Windows 11 and Debian-based Linux using a private temporary directory. Set `STPT_RL008_BIN` to the absolute debug executable in the active target directory (`stpt.exe` or `stpt`). The first build enables cleanup counters. Rebuild normally before testing public and private behavior.

```text
cargo build --locked --offline --features rl010
cargo test --locked --offline --bin stpt rl010_cleanup -- --ignored --nocapture
cargo build --locked --offline
cargo test --locked --offline --bin stpt pl007
cargo test --locked --offline --bin stpt rl008 -- --include-ignored --skip rl010_cleanup --nocapture --test-threads=1
```

Follow [RL008](RL008_REVIEW.md#rl008) in a separate disposable copy to compare `rl008::ordinary_quinn` against unmodified Quinn. Keep the same rustls, quinn-proto and features. Run `cargo test --locked --offline --bin stpt rl008::ordinary_quinn -- --nocapture` in the control copy. Compare each profile and case, including error codes. Check [RL009](RL008_REVIEW.md#rl009) by Connection ID and [RL010](RL008_REVIEW.md#rl010) against each idle baseline. Retain the graph, checksums, commands, results and any findings for RL014. Confirm `git status --porcelain` is empty after the rehearsal.

## Rehearsal record

2026-12-19 · STPT 0.7.33-10. This was a rehearsal at the existing versions. A clean clone of a local snapshot included pending files absent from the base commit. Git tree `b58a43276cd27e8d31ff3ffafa3a87ad4626c81e` identifies the local inputs before this documentation change. Rust and Cargo 1.100.1 were used on Windows 11 (`x86_64-pc-windows-msvc`) and Debian 12 in Docker (`x86_64-unknown-linux-gnu`).

| Package | Version | Source | Resolved normal features on both targets |
|---|---|---|---|
| Quinn | 0.11.12 | `vendor/quinn` | `aws-lc-rs,runtime-tokio,rustls-aws-lc-rs` |
| quinn-proto | 0.11.19 | crates.io | `aws-lc-rs,rustls-aws-lc-rs` |
| rustls | 0.23.48 | `vendor/rustls` | `aws-lc-rs,aws_lc_rs,std` |

- SHA-256 of the [lockfile](../Cargo.lock) after CRLF-to-LF normalization was `ba0286c73e158c0523568a9fec3226abb12aa9d738840d14746b727d2c2a1c9d`. The quinn-proto archive matched the registry checksum in that lockfile, `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`. Quinn declared `0.11.18` as its compatible range. Cargo selected 0.11.19.
- Both [archive and patch pairs](../patches/SHA256SUMS) matched. Regeneration reproduced the patches byte for byte. Two clean reconstructions matched 28 Quinn and 116 rustls files each. The first built offline on Windows, the second on Debian. The clean Windows clone passed all eight RL012 cases.
- Source review confirmed both send paths still need gating. SNI can precede ALPN, the key exchange precedes both ALPN failure branches, and a local alert must be distinguished from a peer close. All three hooks and the 0x11ED registration remain necessary for these versions.
- All 52 files under quinn-proto's `src/` matched the archive. [quic_initial](../vendor/rustls/src/crypto/mod.rs) matched published rustls. With TLS 1.2 disabled, the compiler reports an unreachable `else` in this upstream code.

### Archive and patch SHA-256

```text
4051e23e9185c255a7e33ef59cdbca87a22d359052eecd22fc6b901fb37d9d11  quinn-0.11.12.crate
8f500722f17495aef59b0768eb78ffaf06e1b939085cf16b353556e1563f0a5b  quinn-0.11.12.patch
86c8de8f13bac4bb046743409c751e2343621c0293a805c143ede57c5c95c3f8  rustls-0.23.48.crate
d95fb6c7a0a461f6137855982fedbf439d8eda826f6b0e58f335f00ed914a573  rustls-0.23.48.patch
```

### Test results

Each platform passed three PL007 tests and four RL008–RL009 tests. All 26 ordinary endpoint outcomes matched unmodified Quinn. In all 16 RL009 cases the held Connection waited for its own admission and completed its handshake.

RL010 passed on both platforms in direct and separate modes for both profiles. Each of the four configurations ran three batches with the normal 60 s timeout. Public endpoints peaked at 12 Connections and 12 timers. Both counts returned to zero, task counts returned to baseline and control authentication succeeded after all 12 batches per platform.

RL012 also passed all eight cases on Debian 13 with Python 3.12 and Git 2.47.3 using files from the same clone. The rehearsal checkout remained clean. The review found no new patch defects.
