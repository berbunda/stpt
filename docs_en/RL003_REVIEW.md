# RL003 load and recovery

2026-12-19 · STPT 0.7.33-11 through 0.7.33-18 · Windows 11, Debian 12 (offline Docker) and Debian 13.8, amd64

The [PL007 finding](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/PL007_REVIEW.md) concerned unbounded dispatch. [Admission](../src/preauth.rs) precedes task creation in both modes and retains a hard 64-permit ceiling. IPv4 addresses (including mapped forms) and native IPv6 /64 prefixes share eight-per-group and eight-per-second budgets. Handshake, HELLO and authentication use separate partitions; the final eight places in each partition and in the global pool are available only to source groups not already represented there. Fixed stage deadlines shorten at half and three-quarter occupancy without extending the absolute 60-second permit lifetime. Upstream rate limits remain useful as defense in depth.

## A3 candidate 0.7.33-18

**PASS for A3.** Codex reviewed the Client, Server, Transport and separate signer on 2026-12-19. This decision covers this revision only. Other release rows and final wire approval remain separate.

```text
git refs/candidates/0.7.33-18  a5ed4ae30e3ea763426261525f21566648c02a1f
SHA256 source18.tgz          6823aedb4ce8ff74c69adad98e205636d5eb3810a58230ecc59a53e05d1bfc9c
SHA256 stpt.exe              c867d34d2780a536a71856287c8b910704a7b959d3b55706455e2f62d0f43907
SHA256 stpt (Linux)          d9c32a2b80a6fc9a5ba69c4187f82af6d35af10848048b645fbc8a4dd5485e8e
SHA256 target/rc18/SHA256SUMS d68004c2911e18bf022ee8c5e472627b961e2ed932ca0a0830880fa4922fe2b8
```

Windows 11 and Debian 13.8 amd64 used locked offline debug builds with Rust 1.100.1 from the same Git archive. Windows ran the general suite locally and privileged cases on the VM after matching the executable and test hashes. Debian ran on the VM with private loopback, IPv6 and a namespace-local mapping for the absolute name `localhost.`. The Linux hash covers the unpacked executable. Local evidence in `target/rc18` includes the Git bundle, draft-114 files, logs, VM summaries and fixture generator. Load and recovery used separately hashed builds with `rl010`.

| Check | Debian | Windows |
|---|---:|---:|
| Standard Rust tests passed | 548 | 521 |
| Additional integration tests passed with restartable defaults | 108 | 134 |
| Certificate cases passed across both modes | 4/4 | 4/4 |
| Lost first Initial and redaction, Baseline and Enhanced in both modes | 4/4 | 4/4 |
| OS IPC with distinct signer and transport identities | 4/4 | 4/4 |
| RL003 load batches, 12 per profile and mode | 48/48 | 48/48 |
| RL010 recovery batches, three per profile and mode | 12/12 | 12/12 |

The additional integration runs set restartable transport only where the test left it unspecified. Explicit mode settings stayed intact. The counts exclude separate harnesses, filtered child processes and the targeted runs below.

- [Draft-114](https://github.com/berbunda/stpt-protocol/blob/main/specs_en/PROTOCOL.md) permits CHANNEL_REJECTED in REQUEST_RESULT. The [controlled peer](../src/rl007.rs) checked the original ID and a subsequent list on the same Connection on both wire versions. History decoding, certificate revocation and both CDDL corpora passed, including 84 probes per corpus. No wire version changed.
- The [binding prototype](../tests/binding_prototype.rs) now admits both SHA-256 suites. Server isolation and the standalone scenario passed. Service loss closes the endpoint with INTERNAL_ERROR. An orderly signal uses SERVER_SHUTDOWN. Busy UDP ports produced one transport diagnostic under `-q` in both modes. The Linux logging test checks the actual key file and the listener's logging target.
- Both platforms passed fragmented Initials, malformed frames, 100,000 parser inputs each, stalled peers, forwarding cancellation, interrupted transfer, the real idle timer and authenticated slot reuse. The load checks observed 8 pending attempts per IP and 64 overall. [RL010](../src/rl010_test.rs) waits for eight admitted attempts before cancelling four and verifies four remain before the rejection probes. The 100-sample requirement and idle, heap and reconnect checks remain in force.
- Debian passed all 20 account database checks and ten prolonged disconnects during replacement under Landlock. Both runs covered FUSE revocation with open descriptors, Session isolation, service failure cleanup, Account permissions and mandatory audit. Windows passed seven S4U checks and the mandatory audit marker check. FUSE and S4U apply only to their respective platforms.
- Windows rejected an alternate-credential launch from SSH before readiness with exit 0xC0000142. A separate OS process reproduced the initialization failure. The elevated interactive fixture verified the authorization SID, login, read-only policy and private key denial. All temporary Accounts and tasks were removed. Windows retained 14 loaded profiles. No forced unload was attempted.

Intermediate candidate 0.7.33-17 was rejected. Two RL007 tests still used the old scope, the Debian isolation test exposed a race between shutdown and service loss, and one load check saw one pending core Connection at sampling time. The first Debian DNS fixture also lacked the absolute local name. All results above come from fresh runs on 0.7.33-18.

## A3 candidate 0.7.33-16

**FAIL. Hold the program release.** Codex reviewed the Client, Server, Transport and separate signer on 2026-12-19. The matrix covered direct and restartable transport, Baseline and Enhanced, Windows 11 and Debian 13.8 on amd64. Offline locked debug builds used Rust 1.100.1. Load and cleanup used separate builds with `rl010`. Local evidence in `target/rc16` includes the Git bundle, logs, VM summaries and diagnostic changes. The Linux digest below covers the unpacked executable.

```text
git refs/candidates/0.7.33-16  c66bd4d37825f2be184ac6ff8dc05ba25a50bb3a
SHA256 source16.tgz          050511dd1a8f7be8015118eb74bd8842d0f8399af625bdec9e83e763a1df82bf
SHA256 stpt.exe              99f2567f0da05a941a4429200e2e42cd5f71605a57b45de59b7702e3b3c95d72
SHA256 stpt (Linux)          6e9173f748798c4bb6ccd3bba3655efe9163f11c74a4df5db5676893d0ed3b57
SHA256 target/rc16/SHA256SUMS 4f3fdbd16376f5c863a805f5c29bfc4cf0dbdd106b539083bed5f1842baf2c40
```

### Findings

1. On both systems in both modes, `organizational_ca_login_and_revocation` failed. Changing a live grant from `list` to `none` and back yielded exit codes 0, 255, 0. Access was denied correctly. For refused `SESSION_LIST`, the [Server](../src/server.rs) sends `CHANNEL_REJECTED` as specified in §12.6. The [Client](../src/control.rs) reports `PROTOCOL_VIOLATION` because §13.2 limits code 7 to streams. Reconcile the two sections and the implementations. Issuing anchor checks passed. The remaining revocation checks passed in all four diagnostic runs after changing only the expected refusal diagnostics in a test copy.
2. Windows Baseline with restartable transport failed [RL010](../src/rl010_test.rs) twice, in batches 3 and 2. Fewer than 100 public listener samples showed four timers and four connections together. Recovery remains unverified for this case. This alone does not establish a leak. Debian passed.
3. The default suite passed 520 standard tests on Windows and 548 on Debian. The separate [binding prototype](../tests/binding_prototype.rs) failed on both with `NoInitialCipherSuite`. Its ChaCha20-only provider excludes AES-128-GCM for QUIC v1 Initials. Server isolation passed. Both diagnostic runs passed with both SHA-256 suites enabled in the fixture (`probe2.diff`). Neither diagnostic change is in the candidate.
4. Additional restartable integration runs set the mode only where unspecified. Windows passed 133 tests. Debian passed 106 with two failures. A busy port produced two lines under `-q` instead of one. The configured logging test expected direct Server key creation and listener messages in a different logging context. Windows emitted one line but classified the bind failure as `certificate` instead of `transport`.
5. On the Windows VM the authorization Account test encountered EOF twice over SSH before readiness. The unmodified test passed in an interactive session. After Account and task removal Windows retained 14 loaded profiles.

### Coverage

- Both systems passed fragmented and lost Initial checks (eight first-packet losses), malformed input, stalled peers, interrupted transfer, forwarding cancellation, redaction and admission slot reuse. RL003 passed 12 batches per profile and mode with limits of 8 per IP and 64 total. Separate signer IPC saturation passed all four combinations per VM with distinct Accounts.
- Debian passed all 20 password database cases and ten disconnects during replacement under Landlock, FUSE revocation and isolation, Session ownership and service recovery. Windows passed seven restartable S4U tests and the mandatory audit check. FUSE and S4U apply only to their respective platforms.

## Loopback results for 0.7.33-11

Baseline and Enhanced passed in direct and restartable modes on each OS. Each combination ran 12 batches of ten partial Initials from one IP. Eight remained pending and none received a reply. Another IP authenticated in every batch. The first batch expired after the 60 s deadline. The next eleven cancelled the eight accepted attempts. Finally eight IPs filled 64 slots. A ninth IP received no reply. After cancellation a fresh control succeeded.

| Platform | Batches | Largest increase in live Rust bytes after drain relative to batch one |
| --- | ---: | ---: |
| Windows 11 | 48 | 8,524 |
| Debian 12 | 48 | 9,368 |

At drain, tasks returned to baseline and timers and open Connections reached zero, stable for five samples at 100 ms intervals. The [RL010](RL008_REVIEW.md#rl010) allowance is 16 KiB per process. These samples exclude native allocations and cannot exclude slower growth.

Eight simultaneous completed TLS handshakes held all source slots. A ninth attempt waited through 1.6 s, then authenticated after the first obtained stream credit while all eight stayed connected. An earlier serial test reached only seven connections in eight seconds on the Debian relay. Concurrent startup avoids spending the first client's HELLO budget on serial setup. The follow-up below identifies and fixes the delay.

The [signer test](../src/tls_signer.rs) stalls one worker request, fills 16 waiting slots and checks immediate rejection. A shared 500 ms test deadline expires all 17 jobs. Stale jobs never start IPC. Fresh requests produce signatures of the expected lengths for both algorithms through the real request handler over an in-memory pipe. Production uses a three-second deadline including queue time. The listener tests use local keys.

## Linux receive buffer

In 0.7.33-12 the [serial test](../src/rl010_test.rs) holds eight TLS Connections open and requires all eight handshakes within eight seconds. Measurements below are elapsed milliseconds per series on the same Debian loopback fixture. The first two columns use a temporary build logging datagram sizes and timing. The last uses the regular debug build with RL010 counters.

| Profile and transport | Before | Fixed with tracing | Fixed |
| --- | ---: | ---: | ---: |
| Baseline direct | 44 | 41 | 39 |
| Baseline separate | 8,048 | 41 | 38 |
| Enhanced direct | 49 | 49 | 44 |
| Enhanced separate | 8,054 | 49 | 53 |

Linux GRO combined two 1,200-byte Initials. On the separate public listener the trace showed a 1,472-byte receive with stride 1,200, then a retransmission about one second later. The supervisor's inherited seccomp policy prevented quinn-udp 0.5.16 from binding its probe socket. It reported one segment even though GRO was enabled on the inherited UDP socket. [Quinn](../vendor/quinn/src/endpoint.rs) sized the receive buffer from that count. The [listener](../src/quic.rs) now allows at least 64 segments on Linux. The full 2,400 bytes arrived together. This costs about 2.83 MiB per affected endpoint with the current 32-entry batch. No change to seccomp, vendor code or wire behavior was required.

All 48 Debian load batches and the 64-slot checks passed again with the larger buffer. The largest increase after drain relative to batch one was 9,812 bytes. PL007 passed on both platforms.

## Separate signer over OS IPC

[The IPC test](../src/tls_signer/ipc_tests.rs) delays acknowledgment of a public-key response from a disposable `tls-signer` process. The production worker has one active exchange and 16 waiting jobs. One of 18 calls returned busy within one second. After acknowledgment all 17 signatures verified with the service public key. A second unacknowledged request expired in about three seconds. A new signature verified without restarting the service.

- Debian 12 used separate non-root accounts and an abstract Unix socket. The transport could not read the key. Both algorithms passed with the ordinary worker and with the public child's signing sandbox. In all four [listener cases](../src/rl010_test.rs), a control authenticated before contention, another waited through a 500 ms hold and completed on release, and a fresh control authenticated on the same server.
- Windows 11 used a separate signer process and the authenticated named pipe for both algorithms. The test client used the pipe owner's SID. This checks IPC and queue recovery. The following run adds distinct Windows identities.

## Windows accounts

On 2026-12-19 the [end-to-end test](../tests/tls_signer_windows.ps1) passed all four cases on a Windows 11 Pro VM with STPT 0.7.33-13. Both Baseline (ML-DSA-65) and Enhanced (ML-DSA-87) passed with direct and restartable transport. The signer ran under the elevated operator account. Each case used a fresh standard account for the Server and its public transport. The script checked the process SIDs, including the public child in restartable mode. All traffic stayed on loopback.

- A fingerprint-pinned client authenticated and listed Sessions. The [independent ACL probe](../tests/windows_server.rs) under the transport SID opened the configuration and received Windows error 5 when opening the private key.
- Under that same transport SID the [IPC probe](../src/tls_signer/ipc_tests.rs) saturated the signing queue, verified all 17 accepted signatures and checked recovery after the service deadline. While it held the named pipe again, a fresh client remained pending for 500 ms, then completed after release.
- With the signer stopped, a new client timed out with exit 255. The old 20 s test guard ended too early for the 60 s QUIC idle timer. The new guard allows 75 s and checks the diagnostic. After restarting only the signer with the original SID and key, another pinned login succeeded on the original UDP port with the original Server and transport processes still alive.

To reproduce, build with `cargo build --locked` and `cargo test --locked --bin stpt --test windows_server --no-run`. On a disposable Windows VM, use elevated Windows PowerShell to run the script with `-Binary` pointing to stpt.exe, `-TestBinary` to the windows_server test executable and `-IpcBinary` to the stpt unit test executable. Run each of `-Algorithm ml-dsa-65` and `-Algorithm ml-dsa-87` once without and once with `-Restartable`. The script removes its temporary account and files.

## A3 on the working build

**Linux Account lookup fixed in 0.7.33-16.** On Debian 13.8 the old Server refused a valid key after a byte-identical replacement of `/etc/passwd` until restart. The [new lookup](../src/authorization_service/passwd.rs) checks the current file at login and broker approval without extending Landlock access to `/etc`. The seccomp filter is unchanged. The fallback covers local glibc Accounts with `files` first in NSS and no action overrides. It requires a regular root-owned, world-readable file up to 8 MiB with no group or other write access. It refuses symlinks, absent entries and unverifiable replacements.

On a Debian test VM run `sudo bash tools/rl003-passwd.sh "$USER" "$PWD/target/debug/stpt"` as a regular local user with sudo access. The [fixture](../tools/rl003-passwd.sh) confines bind mounts to a private mount namespace. All 20 checks passed. For each profile and transport mode, the same running Server returned client exit codes 0, 0, 255, 255 and 0 for the original database, an identical replacement, a missing Account, a group-writable file and a restored copy. No restart was needed.

Five prolonged disconnect scenarios passed in each mode with an identical replacement mounted 18 seconds into the run. The restartable run used a temporary copy of the terminal tests with only the default Server setting changed to `restartable_transport=true`. On each VM, both profiles and modes also passed separate signer saturation and recovery. Windows verified isolation under separate SIDs and recovery after signer restart.

**Fixed in 0.7.33-15.** A blocked QUIC write could outlive the Attachment queue timeout. Ordinary terminal writes now renew the stall deadline on partial progress, including replay and exit. The test waits for a TIMEOUT reset without reading or restoring credit. It hit the 15 s guard before the fix and passed three times in 1.06–1.57 s afterwards with a 500 ms test limit. The Initial relay also forwards the final close after successful handshakes so later tests do not consume slots left by the fixture. Admission limits are unchanged.

- On 0.7.33-16, Windows passed 369 unit and 124 integration tests. Debian 13.8 passed 430 unit and 108 integration tests. The Debian unit and forwarding suites used private loopback with IPv6 and a local mapping for `localhost.` (trailing dot). Five prolonged disconnect tests passed, including covered output, full-screen redraw and replay loss.
- On both systems, run [rl003_loss.py](../tools/rl003_loss.py) with the executable path as its argument. All four combinations per system recovered from dropping the first 1200-byte Initial. The pinned command succeeded. Neither its random marker nor the sampled private key lines appeared in diagnostics. Both systems passed fragmented Initial and isolation tests, 100,000 parser inputs each, stalled peers, forwarding cancellation and interrupted transfer checks.
- Debian passed all eleven FUSE lifecycle cases, including consent revocation with open descriptors. Broker and authorization loss each released two mounts and 14 tracked processes and allowed authentication on the same port. Tests also covered PTY survival, foreign Account denial, protected history and mandatory audit refusal during journal contention.
- On the Windows 11 VM, [session_accounts_windows.ps1](../tests/session_accounts_windows.ps1) ran on 0.7.33-16 with default options and separately with -AccountAccess, -ServiceLoss and -AuditLoss. Seven tests and the audit check passed. Owners recovered ConPTY Sessions, other Accounts were denied, service failures released the port and stopping the collector prevented a fresh command from creating its marker. Windows still reported 14 loaded profiles after the test Accounts and tasks were removed.

## Reproduction

Run as a regular OS user with loopback addresses 127.0.0.1 through 127.0.0.10. Build with `cargo build --locked --features rl010`. Set `STPT_RL008_BIN` to the absolute debug executable path and run `cargo test --locked --bin stpt -- rl003 --skip rl003_ipc --include-ignored --nocapture --test-threads=1`.

On Windows run `cargo test --locked --bin stpt -- rl003_ipc --ignored --nocapture`. In a fresh offline Debian container, build the test executable with `cargo test --locked --bin stpt --no-run`. As container root, run `sh tools/rl003-ipc.sh /absolute/path/to/stpt /absolute/path/to/test-executable`. The [fixture](../tools/rl003-ipc.sh) creates two accounts inside the disposable container.

Repeat [A3](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/RELEASE_CRITERIA.md) on each new candidate, including Windows Account separation and a separate `rl010_cleanup` run with the same instrumented executable.
