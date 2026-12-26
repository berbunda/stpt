# Quinn admission and vendored dependency review

Planned on 2026-12-16 for [RL008–RL014](ROADMAP.md#12-tier-rl--release-preparation). The [test plan](TESTS.md#quinn-and-rustls-patches) defines the evidence for each task. RL008 passed on 2026-12-17. RL009–RL014 closed on 2026-12-19.

The starting point is STPT 0.7.33-4 with Quinn 0.11.12, quinn-proto 0.11.19 and rustls 0.23.48. Keep the existing Quinn integration. The [PL007 review](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/PL007_REVIEW.md) records the current coverage and the separate resource finding.

## RL008

Check both public send paths against [PROTOCOL §§6.2–6.3 and 9.5](https://github.com/berbunda/stpt-protocol/blob/main/specs_en/PROTOCOL.md). Quinn suppresses stateless replies in [endpoint.rs](../vendor/quinn/src/endpoint.rs) and defers Connection output in [connection.rs](../vendor/quinn/src/connection.rs). A server name alone can expose handshake data before acceptance. [ListenerSocket](../src/quic.rs) therefore checks the selected ALPN.

The local TLS alert 120 is an exception. In the pinned rustls Server, the hybrid exchange completes before ALPN selection. Confirm this ordering on upgrades. Only a local no_application_protocol error after share acceptance may release the pending QUIC close 0x0178. Preserve default Quinn behavior and private transport semantics.

### Results on 2026-12-17

STPT 0.7.33-6 passed all three [RL008 tests](../src/rl008.rs) and all three [PL007 tests](../src/pl007.rs) on Windows 11 amd64 and Debian 12 amd64 (Docker). Each platform covered baseline and enhanced with direct and separate-process Servers.

- Each of the four combinations passed 14 relay cases. Eight produced zero Server datagrams over 450 ms each. These covered an unsupported version, classical and wrong hybrid groups, a missing usable share with valid SNI, incompatible signatures, a peer close and both ALPN failures without a usable share. Each fresh control succeeded through the same socket. Two additional peer-close tests confirmed Quinn decoded 0x0178 in the incoming direction.
- Repeating the first Initial and withholding the second for 100 ms while forwarding later fragments elicited no early ACK or other reply. Releasing the fragment completed the handshake.
- With a usable share, absent and disjoint ALPN each produced peer close 0x0178 without a trust decision. PL007 checked the corresponding local TLS alert 120 and negotiated all three traffic suites per profile. All three preference orders also completed through the relay.
- Authentication with the original exporter, opening a second bidirectional stream and observing application close 1 passed in both modes. These checks cover metadata, stream credit and close propagation through the private transport.
- All 26 ordinary endpoint outcomes matched upstream Quinn 0.11.12 on each platform. Each profile returned Version Negotiation, completed five handshakes including the missing-share retry and matched seven local and remote errors (0x128 for groups, 0x131 for signatures and 0x178 for ALPN).

### Reproduction

Run `cargo build --locked` and set `STPT_RL008_BIN` to the absolute path of the resulting debug executable. Use a regular OS Account with a private temporary directory.

```text
cargo test --locked --bin stpt pl007
cargo test --locked --bin stpt rl008 -- --include-ignored --skip rl010_cleanup --nocapture --test-threads=1
```

The relay deadline is 8 s per case including its control. The authenticated check has 12 s. Retain the printed Initial IDs and directional counts. For the upstream comparison, point the Quinn dependency in a disposable copy at the extracted 0.11.12 crate and omit the three STPT-only methods from the ListenerSocket implementation. Keep the rustls patch. Run only `rl008::ordinary_quinn` with `--nocapture` and compare the ordinary endpoint output by profile and case.

## RL009

2026-12-19 · STPT 0.7.33-8 passed 16 cases each on Windows 11 and Debian 12 (Docker). For each profile and Server mode, the test held the first or second Connection while the other negotiated `stpt` or received close 0x0178 for disjoint ALPN.

Both Connections shared one Client socket and one relay address. After forwarding the first Initial of each Connection, the relay held the remaining fragments of one ClientHello until 150 ms after the active attempt finished. The Server sent zero datagrams to the held ID before release in every case. Each held handshake then succeeded within the 8 s deadline for the pair.

Use the RL008 build and environment variable above. The [test](../src/rl008.rs) reports S>C counts in Client ID order and a combined C>S count. Quinn switches IDs on NEW_CONNECTION_ID. The rotated counter tracks short-header datagrams with new IDs separately. Before release only the successful peer can supply a replacement ID.

`cargo test --locked --bin stpt rl009_isolation -- --ignored --nocapture`

## RL010

2026-12-19 · STPT 0.7.33-10. The initial authenticated control left one live Quinn timer five seconds after Connection closure. The control writer waited forever after the reply queue closed. It now waits for Connection closure. This affects the public Connection in direct mode and the core side of the private Connection in separate mode.

The [test](../src/rl010_test.rs) samples idle state before the first Client. An authenticated control before and after each of three batches opens an additional stream and checks close code 1. Each batch leaves four partial ClientHellos until the normal 60 s timeout, cancels four attempts with CONNECTION_CLOSE and checks four ALPN rejections with code 0x0178. The test allows 66 s after the last attempt and 5 s after a control. The last five samples must agree on tasks, timers and Connections.

RL003 observations below use maxima across both profiles and three batches. Idle bytes are the maximum across profiles for each batch. Sampling every 100 ms can miss short peaks. Tokio tasks and heap bytes are process-wide. Timers and Connections are per Quinn endpoint. In separate mode public and link share a process and core runs separately. Live Rust allocations exclude independent native allocations and allocator reserves. The test allows up to 16 KiB above the first drained batch for runtime caches. Load limits and signer saturation remain with RL003.

| OS | Mode | Endpoint | Tasks / timers / Connections, peak | Initial and final | Peak bytes | Idle bytes after batches 1 / 2 / 3 |
|---|---|---|---|---|---:|---|
| Windows 11 | direct | public | 21 / 12 / 12 | 5 / 0 / 0 | 655347 | 384115 / 384667 / 386491 |
| Windows 11 | separate | public | 32 / 12 / 12 | 5 / 0 / 0 | 949438 | 309033 / 310225 / 312049 |
| Windows 11 | separate | link | 32 / 8 / 8 | 5 / 0 / 0 | 949438 | 309033 / 310225 / 312049 |
| Windows 11 | separate | core | 14 / 8 / 8 | 6 / 0 / 0 | 512436 | 300890 / 301442 / 301958 |
| Debian 12 (Docker) | direct | public | 21 / 12 / 12 | 5 / 0 / 0 | 3519396 | 3248464 / 3248908 / 3250732 |
| Debian 12 (Docker) | separate | public | 29 / 12 / 12 | 5 / 0 / 0 | 820948 | 191212 / 191212 / 193036 |
| Debian 12 (Docker) | separate | link | 29 / 8 / 8 | 5 / 0 / 0 | 820948 | 191212 / 191212 / 193036 |
| Debian 12 (Docker) | separate | core | 14 / 8 / 8 | 6 / 0 / 0 | 500117 | 287741 / 288737 / 288845 |

The largest increase from batch one to batch three was 3,016 bytes. A separate Debian 12 run used a disposable copy with a 7 s idle timeout and 12 batches. It allowed 3 s beyond the timeout and 3 s after each control, requiring 15 samples with four pending Connections instead of 100. An initial 4 s timeout left too little time for 15 samples. All 12 batches passed. The largest first-to-last increase was 4,980 bytes. Small steps occurred after batch seven. This sample cannot rule out slow growth. Repeat the measurement under load in RL003.

Build the diagnostic Server with `cargo build --locked --features rl010`. Set `STPT_RL008_BIN` to its absolute path and run `cargo test --locked --bin stpt rl010_cleanup -- --ignored --nocapture`.

## RL011

2026-12-19 · STPT 0.7.33-10. [SHA256SUMS](../patches/SHA256SUMS) pins the archives and patches. Both archive hashes matched the corresponding version's `cksum` in the local crates.io index.

- [Quinn 0.11.12](../patches/quinn-0.11.12.patch) changes both send paths and adds AsyncUdpSocket hooks. The patch also removes trailing spaces from five lines in `examples/README.md` to match the current tree. Retained 28 of 30 files.
- [rustls 0.23.48](../patches/rustls-0.23.48.patch) adds and registers SecP384r1MLKEM1024 (0x11ED). QUIC Initial code matches upstream. Retained 116 of 119 files.

For each version, take the named `.crate` from the Cargo cache. Verify both archive and patch against the manifest. Extract into an empty directory outside any Git checkout. Omit only the package-root `.cargo_vcs_info.json` and `Cargo.lock`, plus `.clippy.toml` for rustls. Keep both Cargo manifests and the licenses. Leave STPT's own `Cargo.lock` intact.

Run from the extracted package root with the absolute patch path

```text
git -c core.autocrlf=false apply -p1 <absolute-patch-path>
```

Compare relative paths and bytes against `vendor/quinn` or `vendor/rustls`. All files in these versions are text. Normalize only checkout CRLF to LF for comparison. Preserve trailing spaces and final newlines. Hash archives and patches as raw bytes. Git stores the patches and manifest with LF.

Each patch applied to two independent copies. All 144 files matched across both copies and the working tree under these rules. The first reconstruction passed `cargo build --locked --offline` on Windows 11. The second passed the same build and three PL007 tests in a Debian 12 container without networking.

## RL012

2026-12-19 · The [RL005 check](../tools/verify_vendor.py) requires Git, Python 3.11 or later and both [RL011](#rl011) `.crate` archives. Run the first command from the checkout root. The second runs the [disposable checkout tests](../tools/test_verify_vendor.py).

```text
python -B tools/verify_vendor.py
python -B tools/test_verify_vendor.py
```

Both commands work offline. They search `$CARGO_HOME/registry/cache/index.crates.io-*/` by default (normally under `~/.cargo`). For missing or ambiguous cache entries, append `--archives DIR` pointing to a directory containing both files. Cargo may leave these path dependencies out of the cache even after a successful build.

Versions come from `Cargo.lock`. The check trusts [SHA256SUMS](../patches/SHA256SUMS) at the reviewed revision. It verifies the raw archive and patch hashes before use and reconstructs both trees using the RL011 rules. It checks working files for content and the Git index for path membership. Ignored files under `vendor/` also count. Exit status zero means a match. Failures identify the archive, patch or path.

On Windows 11 and Debian 13 (Docker) all 144 files matched and all eight checks passed. Clean, CRLF and restored copies passed. A changed archive checksum, altered patch, trailing space, extra file and missing file each failed independently. Snapshots of `Cargo.lock`, `patches/` and `vendor/` matched before and after.

## RL013

2026-12-19 · The [upgrade procedure and rehearsal record](RL013_UPGRADE.md) cover archive verification, dependency and feature resolution, inspection of both send paths and TLS ordering, patch regeneration and the RL008–RL012 checks. The current versions still require all three AsyncUdpSocket hooks. Reassess each hook at the next upgrade. In particular, trace how quinn-proto reports SNI and ALPN and how rustls processes the key share before alert 120.

## RL014

**2026-12-19 · STPT 0.7.33-10.** No outstanding Quinn or rustls patch defect remained after RL008–RL013. The implementation and patches were left unchanged. At closure, all 300 files covering source, tests, tools, dependencies, patches and Cargo inputs matched the [clean RL013 snapshot](RL013_UPGRADE.md) after CRLF normalization. The transport results below come from the Windows 11 and Debian 12 rehearsal logs.

- **Admission and isolation.** [RL008](#rl008) confirmed the PL007 fix. The Server previously suppressed an ALPN error after accepting the share. [pl007_alpn_close](../src/pl007.rs) now checks local alert 120 and peer close 0x0178. All 26 ordinary endpoint outcomes matched upstream Quinn on each platform. In all 16 [RL009](#rl009) cases per platform, the held ID received no reply before fragment release.
- **Cleanup.** [RL010](#rl010) found a defect in the [STPT control writer](../src/server.rs). Five seconds after closure one timer remained with zero open Connections. The writer now waits for the specific Connection to close instead of waiting indefinitely. Follow the [RL010 reproduction steps](#rl010) to run [rl010_cleanup](../src/rl010_test.rs). After the initial control and each of 12 batches per platform, task counts returned to baseline and timer and Connection counts returned to zero.
- **Vendored sources.** Both [RL011 reconstructions](#rl011) matched the working tree and built offline. Both [RL012 commands](#rl012) ran again on Windows at closure. All 144 files matched and all eight cases passed.

**Scope.** [RL003](ROADMAP.md) still covers global and per-source pre-authentication bounds, signer saturation, recovery and longer memory observation under load. RL014 does not grant release approval.
