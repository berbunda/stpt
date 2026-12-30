# RL002 — A2 review

2026-12-28 · Codex · **A2 BLOCKED**. The [ledger](RL002_PL006.csv) now covers 46 of 446 PL006 occurrences across the recorded revisions. The remaining 400 occurrences, further PK003 variants and native checks are open. This review uses draft-118 and program 0.7.33-23, source commit `a4a615f2117c777abe82777d28e8099fe7ecd802`. See `recheck_23` and `native_g4_23` in [results](RL002_RESULTS.json) for the individual runs and SHA-256 digests.

## Mount negotiation on -23

2026-12-28 · Both profiles passed on Windows 11 and the Debian 13.8 VM over loopback. See `mount_hello_23` in [results](RL002_RESULTS.json). The 240 Server exchanges cover two profiles, four backend conditions and 30 offers per condition.

- **L1574.1 · Client · BOTH.** A peer captured CLIENT_HELLO from login with and without a consent interface. Without it neither Client offered 2 or 3. With it Windows offered 2 only and Debian offered both. The Linux offer of 3 is nested inside the branch offering 2.
- **L1574.2 · Server · BOTH.** Cross absent capability 2 and limits 0, 1, 65535 and 65536 with absent capability 3, null, text “1” and unsigned 0, 2 and 1. Only Debian with a working backend selected 3, only for unsigned 1 with a valid limit and selected 2. Removing CAP_SYS_ADMIN or masking /dev/fuse in a private mount namespace independently suppressed 3. L1580.2 remains open for failures during installation.

Apply the [probe](../tools/rl002-mount.patch) to a disposable source copy and the [profile patch](../tools/rl002-mount-enhanced.patch) on top for Enhanced. Use separate Cargo targets or force recompilation in the same source directory. Run the binary test harness with `rl002_mount_ --test-threads=1 --nocapture` and RL002_BACKEND=false on Windows, true as root on Debian. Repeat only rl002_mount_selection in fresh Debian processes with false under `setpriv --bounding-set=-sys_admin` and separately with a read-only bind of /proc/version over /dev/fuse inside a private mount namespace. Keep artifacts in target/rl002/mount23. The recorded runs exclude an initial reused Windows build and a mismatched Enhanced test key on Debian.

## Native G4 on -23

2026-12-28 · Debian 13.8 amd64 VM with systemd and /dev/fuse. Both [terminal tests](../tests/terminal.rs) passed on Baseline and Enhanced. The [results](RL002_RESULTS.json) under `native_g4_23` record commit `b6e5505`, the profile runs and hashes. Both builds produced the same STPT executable as the -23 Debian CLI matrix. Only the Enhanced test harness used the [G4 patch](../tools/rl002-g4.patch).

Each profile exercised 11 mount lifecycle paths. In the local, detach and Session termination cases a neighboring mount continued to read new data. Separately, losing the broker or authorization service removed both mounts, their controls, kernel connections and all 14 tracked processes per case. A replacement Server authenticated on the same loopback port. After both runs we checked that the two temporary Accounts, staging directories and the 12 logged mount paths and their controls were absent.

- **L1580.1 · Server · BOTH.** [Target::spawn and helper](../src/fuse_mount.rs) create fresh root-owned directories in a checked /tmp, reject existing names and recheck ownership, type and permissions. The worker enters the pinned private mount namespace. The test checked different paths and namespaces for neighboring Sessions and denied reads from outside the target.
- **L1608.1 · Client · BOTH.** The [consent UI](../src/consent.rs) keeps the revocation prompt live. The [Client](../src/reverse.rs) observes its closure while waiting for START and during service. Enter revoked both an idle mount and one with a read pending.
- **L1610.3 · Server · BOTH.** Direct I/O, zero entry and attribute lifetimes and rejection of mapped reads prevent serving cached content. Neither shared nor private mappings could populate pages. After revocation, attempts to read through a previously used descriptor and by relative name in the busy directory failed.
- **SAMPLE.** L1580.2 still needs negative installation cases for missing isolation or protection. L1608.2 needs independent teardown observations for all triggers. L1610.4 needs a deliberately delayed native unmount and a read before removal. These three remain BLOCKED.

Repeat the -21 native procedure below with -23 sources, `CARGO_PROFILE_DEV_DEBUG=0` and an isolated Cargo target directory. Keep the executable and temporary directory at the compiled paths. Store the merged run log and binaries under `target/rl002/g4-23` for `python tools/check_rl002.py --logs`.

## Debian integration on -23

[Run all 12 integration targets](../tools/rl002-integration.sh) in a disposable Debian 12 container as tester with fresh Cargo directories. The first run (`debian.log`) passed 118 tests with 16 ignored and one failure at `tests/forwarding.rs:205`. The allowed SOCKS request returned 4 instead of 0. The earlier permission errors did not recur.

The resolver in [native.rs](../src/forwarding/native.rs) uses absolute names. With networking disabled, `getent ahosts localhost` succeeded but `getent ahosts localhost.` exited 2. Adding the absolute loopback alias in the container made the latter succeed. With that one change, all 12 targets passed (`clean.log`). The ten standard harnesses reported 119 passed and 16 ignored. The two custom targets were binding_prototype and fido_cli. The SOCKS test covered both allow and deny. No host DNS or program change was needed.

Run from the program repository with the local image and cached registry. Omit `--add-host localhost.:127.0.0.1` to reproduce the first run.

```sh
git archive --format=tar --output=source.tar a4a615f2117c777abe82777d28e8099fe7ecd802
docker run --rm --init --network none --pull=never --add-host localhost.:127.0.0.1 \
  -v "$PWD/source.tar:/source.tar:ro" -v "$PWD/tools/rl002-integration.sh:/run-tests.sh:ro" \
  -v stpt-registry:/registry:ro -w / stpt-rl002:bookworm sh /run-tests.sh
```

## Client terminal checks on -23

Append [the fixture](../tools/rl002-terminal.rs) to `src/client.rs` in a disposable copy only. Run `cargo test --locked --offline --bin stpt -- rl002_terminal:: --test-threads=1`. Both tests passed on Windows and Debian. SHARED covers profile-independent Client logic. The loopback PTY probe used the default transport.

- L783.1 and L787.1. In a child with a controlled environment, the interactive, shell and direct command constructors produced decodable CHANNEL_OPEN messages. Only LANG, LC_TIME and the empty LC_EMPTY survived in the environment. The decoder rejects attach-only keys 7–9 on creation. The CLI adds only detach timeout and, for the interactive case, cover. Existing Session attachment remains separate (L786.1).
- L813.2. The real input sender received two local EOF events interleaved with Ctrl-D and binary data. The peer read through FIN and recovered exactly `04 ff 41` in plain and covered PTY modes with no TERMINAL_EOF. This does not cover non-PTY EOF (L813.1) or native terminal drivers.

## CLI matrix on -23

All eight combinations passed on one host with Windows 11 and Docker Debian. Each of four Client/Server pairs ran Baseline and Enhanced. The [runner](../tools/rl002.py) checked login, commands, files, TCP forwarding, plain and covered reattachment, G4 refusal before prompting and login after a profile mismatch. Each run recorded the version and SHA-256 of both binaries. Build both from the same unmodified archive using `cargo build --locked --offline --bin stpt`, with `CARGO_PROFILE_DEV_DEBUG=0` on Debian 12. The wire version was `0xFF000001`. External ingress and native FUSE were outside this run.

Windows separately passed 38 tests across six targets (auth, cli_reference, config, logging, roles, trust) including mandatory explicit ports. Local logs are in `target/rl002/recheck23`. Run `python tools/check_rl002.py --logs` with the earlier evidence directories also present.

## Earlier evidence on -22

2026-12-22 · Codex · **A2 BLOCKED**. Version 0.7.33-22 fixes L514.2. Of 15 occurrences reviewed, 14 passed in the scopes below. L188.1 remains BLOCKED. All eight CLI cells passed again on -22 with Windows Firewall enabled.

## Debian 12 and HELLO on -22

See `linux_22` in [results](RL002_RESULTS.json) for hashes and summaries. All 303 archived files matched the working tree. Docker tests ran without external networking on `rust:1.100.1-slim-bookworm`. The initial root run passed 432 tests and failed three. Installing procps and Python 3 resolved the process group and history failures. One of 435 still failed, including in isolation. In `rh001_authenticated_event_review` the forwarding fixture selects the current account. With auditing active, `Account::lookup` excludes root and the fixture receives `Reset(7)` while waiting for the terminal reply.

As an ordinary user the binary suite passed 435 tests with 18 ignored. Separate runs passed seven of those 18, including RJ005, 61 seconds of idle TCP and the parser campaign. Four ran as root covering RH002 protected storage, process launch and signals across accounts, and RH003 with the CLI and `SUDO_USER=tester` for an ordinary Session account.

The separate integration run failed on 10 targets. The reused Cargo directory /build/tmp contained existing files and produced permission errors. Repeat with a fresh writable directory before attributing individual failures to the product. See `linux_22.integration.targets` for all 12 target results. The [rerun script](../tools/rl002-integration.sh) creates fresh Cargo directories inside a disposable container, copies the local registry and runs the tests as tester. See the -23 rerun above.

Append the [HELLO tests](../tools/rl002-hello.rs) to `src/hello.rs` in a disposable copy only. The command below passed 12 tests. The shared checks are independent of TLS profile.

- L441.1. Both decoders accepted 2³²−1 and rejected 2³² and 2⁶⁴−1 with PROTOCOL_VIOLATION. Version selection is checked separately.
- L502.1–2. Across 16 GREASE values, 64 subsets of capabilities 1–6 and file channel limits of 0 and 8, all 2,048 answers matched those without GREASE. A GREASE-only version list yielded no common version.
- L666.1. The largest of 1,024 offers occupied 57 bytes. The Client passes the initial limit of 65,535 to `write_message`. L666.2 stays SAMPLE pending coverage of all send paths beyond the `checked_frame` boundary test.
- L448.1 stays SAMPLE. The fixture checks selection of 1, 2, 5 and 6. Policy-dependent additions of 3 and 4 in the Server need separate checks.

```
cargo test --locked --offline --bin stpt -- hello:: server_hello_rejects_unoffered_and_grease_capabilities --test-threads=1 --nocapture
```

## Forwarding and mounts on -22

- L1638.3 · SHARED. In both directions `State::outgoing` uses one deadline for opening the QUIC stream and waiting for CONNECTED (default 10 seconds). In `nonroot.log`, `stream_credit_starvation_is_bounded_and_rule_cancel_releases_listener` passed. With zero Client credit and a 300 ms fixture deadline, the TCP socket accepted by the Server reached EOF within one second. All 64 flow slots were available again. After rule cancellation a new connection was refused. The Client uses the same path without a separate timing measurement.
- L1636.1 and L1638.2 · SAMPLE. Mode selection and quotas have partial coverage. Full parameter coverage and service availability under load remain open.
- L1636.2 and L1638.1 · SOURCE. The Client grants 64 bidirectional streams in `client::perform` before opening the rule. Wire ordering remains to be verified.

## Terminal on -22

- L783.1 and L813.2 · SOURCE. The Client filters the environment to LANG and LC_* and skips the end-of-input event for a PTY in both plain and covered input. Environment parsing and PTY launch tests do not capture all sent messages.
- L811.1 · SAMPLE. Debian passed opaque byte transfer in both directions, splits inside multibyte characters in the filter and a control sequence spanning replay and live output. End-to-end splits within characters and lines on both input and output remain open.

## CLI matrix and Windows Firewall on -22

The `rerun_22` section in [results](RL002_RESULTS.json) references the `handshake_22` source archive. All 303 files matched the working tree. Both dev builds used `cargo build --locked --offline --bin stpt` without fixture patches. The Debian 12 build also used `strip --strip-debug`. Each of four logs records version 0.7.33-22 and the expected SHA-256 for both executables. All eight mismatched profile attempts timed out and subsequent matching logins succeeded.

MpsSvc was running and the active network was Private. Before the run, after each pair and at final verification all three firewall profiles were enabled with default inbound Block and outbound Allow. ActiveStore had no program rule matching the exact path of `target/rl002/bin22/stpt.exe`. No firewall log event referenced that path during the interval. No settings were changed. The Cargo test executable `stpt-bc5e1e48987b5dd8.exe` has a different rule path.

The Windows Server listened on 127.0.0.1. A Baseline sample recorded a UDP socket bound there by the matrix executable. The Debian Client reached Windows via `host.docker.internal`. The Debian Server port was published only on host 127.0.0.1. Both Debian peers shared a container. This covers single-host exchanges. External ingress and Public networks remain untested. Rule snapshots do not establish per-packet filtering decisions.

## PL006 on -22 · draft-114

See `handshake_22` in [results](RL002_RESULTS.json). Working tree only. Six focused tests passed on each of Windows 11 and Docker Debian 12, including Baseline and Enhanced. The clean Windows binary suite passed 373 with 16 ignored.

- **L514.2 · C · FAIL on -21, PASS on -22.** With [4, 1] the -21 Client accepted the answer and the fixture closed with NoError. The [Client](../src/client.rs) now rejects the entire list if any method from 1 through 3 appears, before installing capabilities or sending AUTH_REQUEST. The peer observed PROTOCOL_VIOLATION with an empty reason for [4, 1], [2, 4], [5, 3, 4] and [5]. Separate tests accepted [4] and [0, 99, 5, 4].
- **L514.3 · C.** When configured for a certificate and offered only method 4, the Client stopped before reading the certificate. The peer observed no login request. Two software-key logins used method 4. Method 5 login and certificate revocation were exercised in both profiles.
- **L174.1, L181.1, L186.1 · C.** Four in-memory QUIC TLS exchanges per profile reused the configurations. The first ClientHello contained exactly one group, one nonempty share of that group (0x11EC or 0x11ED) and only ALPN `stpt`. SNI was absent for 127.0.0.1 and ::1 and present for localhost.
- **L178.1–3, L192.1–3 · C/S.** Each full exchange included Certificate and a fresh CertificateVerify. Neither ClientHello nor ServerHello carried a PSK. No early_data offer, acceptance or ticket was observed. Both configurations disable early data. On two distinct Client connections the peer verified both method 4 signatures and distinct exporters. Server `serve_connection` calls `authenticate` with the current connection binding before granting rights.
- **L181.2–3, L182.1.** In both profiles missing ALPN in EncryptedExtensions produced NoApplicationProtocol before key verification. After admission the Server rejected absent and unrelated ALPN with 0x0178. A Server configured for `STPT` caused first contact to fail without adding trust and a later attempt to leave the existing pin file byte-identical. L182.1 applies to the Client. In `trust_command` replacement also follows a successful connection.
- **L188.1 · C · BLOCKED.** Both profiles rejected `ech=true` as an unknown field. Retry after ECH rejection cannot be observed while the Client lacks this option.

Certificate tests require OpenSSL and use temporary issuers. Build each profile separately on Debian 12 with `--no-run --message-format=json` and run the reported `executable` before rebuilding. On Debian 13 use an unprivileged user, `--init`, a writable `/build/tmp` and the same path to `/build/debug/stpt`. An initial read-only directory prevented fixture startup. Count only `lbase2ca.log` and `lplus2ca.log`.

Apply the [handshake tests](../tools/rl002-handshake.patch) in an LF copy with `git -c core.autocrlf=false apply`. For the second certificate run apply the [Enhanced fixture](../tools/rl002-ca-enhanced.patch) only in the test copy. To reproduce on -21 port only the change to `server_hello_fields_and_methods`. Use `red2.log`. An earlier run reused a stale test executable and is excluded.

```
cargo test --locked --offline --bin stpt -- rl002_alpn_required rl002_tls_flights rl002_login_and_trust pl007_alpn_close pl007_flights server_hello_fields_and_methods --test-threads=1 --nocapture
cargo test --locked --offline --test certificates -- organizational_ca_login_and_revocation --ignored --test-threads=1
```

## Rerun on -21

See `rerun_21` in [results](RL002_RESULTS.json) for the new matrix, hashes and selections. The top-level version and matrix describe the earlier A5 pair -19 (`18a2a7496213184636cc5b8a183988af92899741`). Do not sign that pair. Keep logs private.

Repeated the entire pair table below with unpatched working-tree dev builds on Windows 11 and Docker Debian 13.8 on one host. Linux was built on Debian 12 with debug sections stripped. All 303 source archive files matched the working tree. The logs are under `target/rl002/bin21`. Each log has two Clients sharing one Server. Every pair passed G4 refusal before prompting and both plain and covered reattachment. Malformed sizes were checked separately.

## PL006 occurrences

The [ledger](RL002_PL006.csv) follows the English PL006 index. Each of 304 MUST (M) and 142 MUST NOT (N) entries has a line, left-to-right ordinal, section and Client and Server results for both profiles. A dash excludes a role from the current check. The original clause conditions apply. Shared format rules include emission and receiver validation.

- PASS is scoped to the listed branch and revision. SHARED (20) uses common code across profiles. BOTH (26) uses explicit profile exercises. These cover 46 distinct occurrences.
- BLOCKED includes 35 partial observations (SAMPLE), 5 source observations (SOURCE), one isolated wire 1 result (V1) and 359 inspection routes (ROUTE). ROUTE names modules and related tests to inspect. Binding assertions to individual conditions remains open. CLI success cannot qualify the remaining branches.

L232.1 covers rejection of zero lengths with 1-, 2-, 4- and 8-byte prefixes in both directions. On send, `Message::encode` always produces a two-element array. Terminal, Channel and forwarding paths use `Codec::encode` with that encoder or a worker. `Parser::request` rejects empty replies before framing.

Scope of draft and shared-code passes

- L154.1 and L441.2 cover exclusion of version zero and refusal of invalid selections. L514.1 checks method 4 advertisement. L167.1, L222.1, L274.1 and L275.1 cover QUIC v1 and initial stream limits. L173.1 and L174.2 cover three TLS suites and Server group selection in both profiles.
- L233.1–2, L251.1 and L667.1 cover the preallocation guard, 65,535-byte boundary, deterministic encoding and depth 16.
- L2029.2–3 cover retention of cover choice across retries. L2040.1–3 cover padding and sizing across N from 0 to 254 and rejection on both receive paths. Timing and side effects remain open.

Run the two clean selections below. Apply the [zero-length patch](../tools/rl002-zero.patch) in a separate LF copy only for the last test. Windows passed 16, 50 and 3 tests, Debian 12 passed 17, 51 and 3. Isolated PL006 and PL009 runs cannot qualify the draft. Local log verification needs Python 3.11+.

```
python tools/check_rl002.py --logs
cargo test --locked --offline --bin stpt -- cover::tests wire:: pl009 rl007 pl006 --test-threads=1
cargo test --locked --offline --bin stpt -- hello:: tls::tests cbor:: quic::tests::connection_and_stream_limits file_protocol:: terminal_filter:: auth::tests terminal::tests --test-threads=1
cargo test --locked --offline --bin stpt -- rl002_cell_frame_sizes server_hello_fields_and_methods ip_address_is_not_sent_as_sni --test-threads=1
```

## Controlled checks on 0.7.33-21

**S09, PJ005 line 2040 occurrence 3 — FAIL on -19 by source comparison, reproduced on -20, fixed on -21.** The receiver lost the QUIC prefix width and allowed extra body fields. The [framing reader](../src/wire.rs) now checks the two-byte prefix and 263-byte payload before the worker can discard extensions. [Cell validation](../src/cover.rs) also requires exactly one key. Both receive paths refused four- and eight-byte prefixes and an extra key with PROTOCOL_VIOLATION. A longer length prefix remains legal for ordinary terminal data. The old CLI matrix cannot qualify the fix.

Use two disposable copies of -21. In the Enhanced copy apply [peer configuration](../tools/rl002-enhanced.patch) first. In both apply [test instrumentation](../tools/rl002-probes.patch), [UDP and cover checks](../tools/rl002-idle.patch), [rule quota](../tools/rl002-rules.patch) and [timing](../tools/rl002-timing.patch) in order and run only the serial selection below. The counters are process-wide and the reply barrier reserves IDs 9000–9015 for this run. Keep all patches out of distributed builds. The checks use loopback QUIC with pinned keys. PL006 idle tests use isolated wire 1. The new peer tests use the draft.

```
cargo test --offline --locked --bin stpt -- rl002_ rj005 channel_data file_channels_limit protocol_vectors rl007_request_scope request_result_correlation_and_fields no_hello_times_out hello_then_authentication_deadline missing_answer_times_out authentication_results pl006_client pl006_server rule_quota_is_shared_by_five partial_channel_open_has_absolute --test-threads=1 --nocapture
```

Per fixture configuration, 35 tests passed on Windows and 38 on Debian. Without patches, the Windows binary suite passed 373 with 16 ignored and the Debian selection passed 29 with one ignored. On both systems separate runs passed `rj005_trace` and `release_parser_fuzz` (100,000 inputs each). The unpatched runs also check the extra-key rejection directly at the worker boundary. See [run digests](RL002_RESULTS.json) under `followup`.

The following PASS results apply to the stated subcases on Windows 11 and Debian 12 amd64 in each profile. The line and occurrence numbers refer to draft-114 and the PL006 index.

- W01, W02 · C/S · 232.1, 233.1–2. The PK002 suite covers nine lengths, 40 messages and 24 rejections. In each direction the shared reader decoded 6,091 two-write splits and a batch of 40 frames in order. QUIC may combine writes. These are framing checks across message types, independent of application sequencing. A SESSION_LIST extension reached 65,535 bytes, another reached depth 16. Length 65,536 returned LIMIT_EXCEEDED while the body was withheld. Depth 17, duplicate keys, invalid UTF-8, trailing data and non-minimal CBOR integers were rejected.
- W03 · S. A reset before opening preserved control. An empty FIN closed with code 1. Kind 77 produced RESET_STREAM and STOP_SENDING with code 7. A new list request succeeded on the same Connection after both scoped cases.
- W04 · C/S · 316.1. Client `Connection::request` serializes calls, increments the ID and rejects unsolicited results. The controlled Client held 16 pending lists. The 17th received code 6. Releasing replies in reverse order yielded one matching success per ID and a successful retry of the refused ID. A separate duplicate pending ID closed with code 1.
- W05 · C/S · 619.1, sampled paths. Withheld CLIENT_HELLO, SERVER_HELLO, authentication and AUTH_RESULT separately triggered code 5 with an empty reason at configured 300 ms deadlines. PL006 observed QUIC TimedOut at a three-second idle setting. On the draft, 16 peer-side observations took 300.44–312.26 ms. The test allows ±75 ms for delivery and scheduling.
- A02 · S · 572.1, 573.1, method 4. Two rounds of unknown Account, ungranted key and invalid signature advanced each of three counters once per attempt in `Authorizer::decide`. Five identical negative results, no extra stream credit observed in 50 ms windows, then AUTH_FAILED with empty reason. These checks do not establish equal execution time.
- S08, H05 · S · 2029.1, takeover. To isolate the global limit of 32 covered Attachments, the test allows 33 Attachments to one PTY and uses distinct Connections. Read-only takeover received code 7, full capacity code 6, both with reset and stop. Control remained live. Releasing one slot admitted a fresh covered Attachment. The original plain Attachment still exchanged input and output with the same process.

## Additional draft checks on -21

See `combined-w-*` and `suite-l-*` in `followup.logs`. The suffix identifies the Server profile in the Server test. The Client test explicitly exercises both profiles in each copy.

`python tools/check_rl002.py --logs` checks the hashes and run summaries of all 11 logs in `followup.logs`. For the eight profile logs it also compares the names of passing tests with the recorded lists. It checks hashes for two more logs in `reattach` and six in `joint_native_cli`. This reads saved evidence without running STPT.

- W05 · C/S · §13.3. A loopback UDP relay counted packets in both directions and recorded timing without storing payloads. In 12 observations the interval from the last datagram to client-side TimedOut was 2.9703–3.0153 s at a 3 s setting. No packets arrived from 500 ms after authentication through 300 ms after expiry. The production Server timer was not timed independently.
- S08 · C · 2029.2–3. Without selection 6, `login_to_offer` and `attach_again` failed locally with no observed AUTH_REQUEST or Channel open. With selection 6, three attempts carried the same Session ID, offset 3 and key 10 set to true. `worth_retrying` refused retry for code 7 and permitted it for 6. The test invoked the repeat with unchanged parameters. Source inspection of the outer `reattach` loop confirmed it takes cover from `self.mode.cover`.

Follow-up on -21, Windows 11 and Debian 12, Baseline and Enhanced. In the Baseline copy apply the [loop patch](../tools/rl002-loop.patch) after the earlier patches and run the command below. See `reattach` in RL002_RESULTS.json for log digests.

- S08 · C · 2029.2–3 · PASS within `Terminal::reattach`. The test supplies terminal state after a QUIC timeout. No open was observed without selection 6. Code 7 stopped the loop. In a separate call two code 6 refusals preceded success. Every open retained the Session ID, offset 3 and key 10 set to true. After confirming Attachment 12 the peer received a detach request for 11.
- W05 · C · 621.1 · PASS for shutdown and reconnect decisions. The peer sent code 7 with reason SERVER_SHUTDOWN. Copies of the event exercised four phrases at codes 7 and 8. Only code 8 indicated shutdown. No variant counted as transit loss.

```
cargo test --offline --locked --bin stpt -- rl002_w05_s08_client peer_reason_is_escaped --test-threads=1 --nocapture
```

- H05 · S · forwarding rules. Four Connections held eight rules each for one Account. The fifth received LIMIT and FIN for rule 33. Before release all five received successful SESSION_LIST results for ID 1. After one rule finished, the fifth Connection received a successful READY. A separate trickled partial CHANNEL_OPEN timed out with control still responsive.

## Live recovery and admission on -21

Windows 11 and Docker Debian 12, both profiles, draft-114. All 18 serial checks passed per configuration. See `live_recovery_and_limits` in [results](RL002_RESULTS.json).

- S08 · C/S · PASS for a live covered PTY. `rl002_live_resume` stopped relaying UDP after the first marker. Following a three-second idle timeout, `Terminal::reattach` logged in directly to the pinned Server. Same Session, new Attachment, matching byte offset (ConPTY 111, Linux 11). The first marker did not repeat. Output produced during loss and the reply to fresh input each appeared once, followed by exit 5. This probe drives the Client in process and sends one input cell directly.
- Debian CLI · `cargo test --locked --offline --test terminal -- rj005_covered_resume_after_outage --ignored --nocapture` as a regular Bash user. Start from clean -21 for Baseline and apply only [PTY settings](../tools/rl002-pty.patch) for Enhanced. Both passed with the default idle timeout (70.93 and 71.75 s total). The split UTF-8 character survived replay, input during loss was discarded and one Attachment remained. The CLI test is Unix-only.
- W05 · S · 621.1 · PASS for peer application closes before HELLO and after authentication. Codes 7 and 8 each carried an empty phrase, SERVER_SHUTDOWN, timed out or bytes FF 1B. All 16 cases reached `End::Lost(ApplicationClosed)` with the sent code and local close reason zero at the audit call. A fresh login and SESSION_LIST succeeded on the same Server each time. This samples the decision before journal delivery.
- H05 · kinds 1–5. Repeated the 32 covered Attachments, two Server file Channels, one local file slot and 32 rules per Account. With one pending kind 3 create prompt, the Client reset and stopped a second proposal with code 6. Extra QUIC credit exposed the application limit. Cancelling closed the prompt and allowed another proposal. The test uses a supplied binding. With one negotiated kind 5 flow to a real loopback socket, the Server returned reset and stop 6 for the excess flow. Cancellation closed TCP and allowed a fresh flow. SESSION_LIST succeeded during each saturation cycle.
- Separate checks cover 16 pending control requests, rule and flow reservations at 256 and 2048 globally, zero stream or receive credit, stalled TCP output and cancellation.

For the serial selection below continue from the two instrumented copies above (loop patch in Baseline only). Apply [load](../tools/rl002-load.patch) then [live](../tools/rl002-live.patch) in both and [credit](../tools/rl002-credit.patch) in Enhanced only. On Linux first run `cargo build --offline --locked --bin stpt` and export `RL002_NETWORK_BINARY` as the absolute path to the resulting debug executable before compiling tests. The test harness cannot dispatch the normal network helper via /proc/self/exe. Run as an unprivileged user. The control tap and close observer require serial execution.

```
cargo test --locked --offline --bin stpt -- rl002_live_resume stalled_tcp_writer_does default_global_limits_reject zero_receive_credit_cancellation rl002_server_reason rl002_flow_limit rl002_reverse_limit global_flow_limit_and_stop live_rule_and_flow_limits stream_credit_starvation pending_flow_timeout rule_quota_is_shared file_channels_limit cancellation_and_connection_loss_release local_limit_and_server_fin caller_and_binding_loss rl002_s08 rl002_w04 --test-threads=1 --nocapture
```

## Joint load, native G4 and Windows CLI on -21

2026-12-21 · PASS for the following draft-114 checks in Baseline and Enhanced. See `joint_native_cli` in [results](RL002_RESULTS.json) for the debug binaries, tools and six local logs.

### H05 · control and terminal queues

On Windows 11 and Docker Debian 12, continue from the instrumented copies in the preceding section. Apply [joint load](../tools/rl002-joint.patch) then [PTY pressure](../tools/rl002-pressure.patch). Keep the Linux helper setting. The two test barriers and IDs 9100–9117 require this isolated serial selection. All four tests passed per configuration.

```
cargo test --locked --offline --bin stpt -- rl002_joint rl002_reverse_limit rl002_flow_limit rl002_w04 --test-threads=1 --nocapture
```

One authenticated Connection carried a covered PTY, a file Channel, a pending consent prompt with a supplied binding, a dynamic rule and a connected TCP flow. The test held the writer on request 9100. Fifteen successes and one refusal filled all 16 reply slots. At the second refusal the outstanding set still had 16 entries. Pausing PTY event consumption while maintaining cover ticks filled all eight live slots and blocked the next delivery.

With both queues full, an independent authenticated observer reached the one-Attachment limit. An extra file Channel and flow also got code 6, and a second rule got LIMIT. The extra reverse proposal had already received reset and stop 6 before the barriers. Resuming PTY consumption delivered 16 numbered lines in order and the input marker while the reply writer remained paused. Releasing the writer returned 18 unique IDs, 16 successes and two code 6 results. Retrying 9117 succeeded. The prompt, flow and file slot admitted new work after release. These are controlled queue bounds, not a throughput or memory benchmark.

### P04 and H05 · native G4

Debian 13.8 VM, restartable transport, separate temporary Session and transport Accounts. Build the [terminal harness](../tests/terminal.rs) on clean -21 for Baseline. Apply only [G4 profile settings](../tools/rl002-g4.patch) for Enhanced. The Debian 12 build used `cargo test --locked --offline --test terminal --no-run` and `strip --strip-debug`. Preserve the compiled paths for the program and test scratch directory. On the FUSE host run each harness as root with `STPT_FUSE_TEST_ACCOUNT` and `STPT_TEST_TRANSPORT_ACCOUNT` set to distinct unprivileged users and arguments `--ignored --nocapture --test-threads=1 fuse_mount_revokes service_loss_releases_two_live_fuse_mounts`.

Both tests passed per profile. Eleven lifecycle cases covered consent, read-only access, the occupied reverse slot, namespace isolation and revocation including a pending read and an open descriptor. A neighboring mount survived unrelated teardown. Separately, broker loss and authorization service loss each removed two mounts, controls, kernel connections and 14 tracked processes. A replacement Server authenticated on the same port. Temporary Accounts and staging files were removed.

### S08 · Windows CLI

Run [the loopback probe](../tools/rl002_outage.py) with `python tools/rl002_outage.py target/debug/stpt.exe` after a clean debug build. The Windows 11 Client used pipes for local input and output and a real remote ConPTY on the same host. Both profiles reported loss after 60.04 s of UDP silence. The CLI automatically reauthenticated through the relay with a new UDP source, retained the shell variable and listed one Attachment. Pre-loss, replay and fresh markers each appeared once. Input during reconnection produced no result. Both shells exited with code 5. The recorded rerun includes cleanup after inherited log handles closed.

## Pair matrix on -19, -21 and -22

Client → Server | Baseline | Enhanced
---|---|---
Windows → Windows | PASS | PASS
Windows → Debian | PASS | PASS
Debian → Windows | PASS | PASS
Debian → Debian | PASS | PASS

Windows 11 build 26300 and Docker Desktop Debian 13.8, both amd64 on one host. Direct UDP via loopback, published loopback port or `host.docker.internal`. Debian peers share a container. Pinned raw Server key, disposable user keys, Windows process Account and unprivileged Debian test Account. Product defaults for deadlines and quotas. Mismatched profile timed out with exit 255, then a matching login succeeded. UDP silence is checked separately by `public_servers`.

Each cell covers method 4 with ML-DSA-44/65/87, separate stdout and stderr with exit 3, a 1 MiB push/stat/pull/remove with matching hashes at all three points, and a create/list key allowed to execute but denied file metadata and attach. The CLI reports a file interruption. The controlled peer checks the rejection code in `key_rights_are_bound_to_each_authenticated_connection`.

Observed capability effects in every cell, inferred from operations without a complete HELLO trace

- 1 and 2 worked. The paired consent fixture approved a 110,000-byte read and create separately. Collision preserved the destination and denial returned no data. 3 was unavailable.
- 4 carried a 200,000-byte local flow with a digest reply after TCP half-close. 5 returned `SESSION_NOT_FOUND` for a synthetic ID. Retention needs separate evidence.
- 6 was requested per Attachment. Both ordinary and covered PTY runs detached and resumed the same shell, verified by computing 317 + 109 from saved state.

## Reproduction

Verify both payload hashes before execution. Use Windows Python 3.11+ with assertions, Docker Desktop Linux containers and local `python:3.12-slim` (image ID `5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`). Run from the program repository with [driver](../tools/rl002.py) and [Client helper](../tools/rl002_client.py).

For -22 put the verified executables in a new directory. Preserve earlier logs. The [snapshot script](../tools/rl002-firewall.ps1) reads the firewall settings and records them locally. The earlier payload directories were `bin` for -19 and `bin21` for -21.

```powershell
$payload = 'target/rl002/bin22-repeat'
./tools/rl002-firewall.ps1 $payload before
foreach ($server in 'Windows','Debian') {
    foreach ($profile in 'baseline','enhanced') {
        $tag = "$server-$profile"
        python -B -u tools/rl002.py $payload $server $profile *> "$payload/$tag.log"
        $status = $LASTEXITCODE
        ./tools/rl002-firewall.ps1 $payload $tag
        if ($status -ne 0) { throw "CLI failed ($tag)" }
    }
}
./tools/rl002-firewall.ps1 $payload after
```

## Separate suites

Rust 1.100.1, frozen -19 source, `cargo test --locked --offline`, four test threads. Windows passed 521 with 28 ignored. Linux passed 548 with 34 ignored. Count only unfiltered harness summaries. Both standalone harnesses also exited successfully. Linux executables were built with `--no-run --message-format=json` on Debian 12 and run as a Bash user on Debian 13.8 with procps, OpenSSL and an init process to reap children.

Additional runs overlap the ignored lists. Two CA tests passed per OS (Linux `CERT 0` in `linux3.log`). Six transport, cleanup, timer and cover checks passed per OS and five Linux outage tests passed. Ten privileged Linux checks passed immediately. The eleventh failed at the harness inspection of `/proc/PID/exe`, then passed with SYS_PTRACE confined to the isolated container (`owner.log`).

Enhanced fixture run only — apply the [test peer patch](../tools/rl002-enhanced.patch) in a disposable copy with PL009 tests (-20). Both peer key checks must use Enhanced. Correcting two Baseline expectations yielded 33 passes on Windows and 37 on Debian 12. This selection includes profile-independent vectors. No candidate binary changed.

```
cargo test --locked --offline --bin stpt -- pl005 pl006 pl009 rl007 key_rights_are_bound failed_attempts_are_uniform hello_then_authentication control_violations_after channel_must_start file_channels_limit channel_open_client_role forwarding_without_capability key_can_list terminal_channel::rj005 protocol_vectors channel_open_mount rh003_entire rh003_retention rj005_replay rj005_input --test-threads=2
```

## Gates

- G1 — both roles refused `ech=true` as an unknown field. Server ECH unavailable.
- G2, G3 — Windows ConPTY and native file transfer succeeded in both profiles.
- G4 — mount refused without capability 3 in all eight runs on each revision. No pending consent connection in 200 ms. Native Debian FUSE passed on -21 and -23 in both profiles above.
- G5 — no atomic echo evidence on either backend. Input recording stays suppressed. See [recording](../src/audit/recording.rs) and H02.
- G6 — retired. [FIDO CLI](../tests/fido_cli.rs) and legacy key rejection passed.
- G7 — explicit trust, issuer binding and revocation exercised in [certificate tests](../tests/certificates.rs) with OpenSSL 4.1.1 on Windows and 3.5.10 on Debian.

## PK003 evidence and open checks

The [43 scenarios](https://github.com/berbunda/stpt-protocol/blob/main/specs_en/CONFORMANCE.md) cover 35 Client and 39 Server IDs. B requires independent C and S observations. For -21 each aggregate row remains BLOCKED until its variants are documented for the applicable roles, profiles and systems. The middle column identifies related passing tests or matrix effects. The last column gives a priority check or missing record for each ID. Some tests already exercise parts of these checks.

ID / role | Evidence | Verify or document
---|---|---
T01 B | `public_servers`, `8/8` | Client suite traces
T02 S | `pl007_partial_initial`, `public_servers` | profile-specific egress records
T03 B | `pl007_alpn_close`, `G1` | IP and ALPN traces per role
T04 C | `changed_key_is_refused_and_kept` | unknown key and enrollment sequence
T05 C | `planned_rotation_requires_old_signature_and_live_successor` | concurrent pin change
T06 B | `connection_and_stream_limits`, `pl006_server` | both control half-closes
T07 B | `pl005_candidate`, `pl006_client`, `pl006_server` | separate draft and v1 traces
T08 B | `PL009`, `pl006_capabilities` | bind inactive cases to each release build
W01 B | `rl002_w01_w02` | role-specific application traces
W02 B | `rl002_w01_w02` | error scope at each endpoint
W03 B | `rl002_w03` | Client cancellation and rejection handling
W04 B | `rl002_w04`, `rl007_request_scope` | repeat on frozen revision
W05 B | `missing_answer_times_out`, `authentication_results`, `rl002_w05`, `rl002_server_reason` | repeat on frozen revision
A01 B | `8/8`, `negotiation_and_proof` | proof mutations by role
A02 S | `rl002_a02` | repeat on frozen revision and review timing
A03 S | `8/8`, `key_rights_are_bound_to_each_authenticated_connection` | each denial followed by same-connection control
A04 B | `G7` | Enhanced CA paths and CRL variants
S01 B | `8/8`, `terminal_signal_ids_and_types` | EOF, resize, signal and FIN ordering
S02 S | `retained_session_refuses_a_foreign_authenticated_account` | foreign versus missing IDs for all actions
S03 B | `attachments_share_output_and_input` | stale IDs and read-only input
S04 B | `8/8`, `rj005_covered_resume_after_outage` | live migration and changed-key retry
S05 B | `rj005_replay_live_and_offset` | future offset and retained exit
S06 S | `rj005_stalled_cover_write` | healthy observer and cleanup after expiry
S07 C | `terminal_output_filters_replay_and_live_by_destination` | split controls across gaps
S08 B | `rl002_s08`, `rl002_w05_s08_client`, `rl002_live_resume`, `rl002_outage.py` | repeat on frozen builds
S09 B | `rl002_cell_frame_sizes`, `rj005_trace` | repeat fixed framing on release builds
F01 B | `8/8`, `windows_files_cli_roundtrip_management_and_private_publication` | outside-root refusal and same-connection recovery
F02 B | `8/8`, `file_end_upload_result_and_publication` | empty file and bad final count or digest
F03 B | `8/8`, `deadline_and_length_limits_abort_only_the_channel` | withheld receipt and READY
F04 B | `binding_busy_expiry_and_quotas_do_not_disclose_records` | changed download prefix and foreign token per profile
F05 B | `windows_files_resume_cross_connection_busy_consumed_cancel_and_parent_pin` | lost result and no retry
P01 B | `8/8`, `client_refuses_stale_target_and_revokes_at_each_deadline` | remote imitation of consent
P02 B | `8/8`, `caller_and_binding_loss_cancel_before_start_and_lost_result_is_unknown` | replace approved object before START
P03 B | `8/8`, `offsets_length_and_digest_are_checked_before_publication` | empty transfers and corrupt end in both directions
P04 B | `G4`, `fuse_mount_revokes` | repeat both capability paths on frozen builds
R01 B | `8/8`, `live_rule_and_flow_limits_are_enforced_at_connection_account_and_global_scope` | remote two-flow traces
R02 B | `8/8`, `cancellation_and_connection_loss_release_server_slots` | cancel during active transfer
R03 C | `socks_server_dns_and_policy_refusal`, `socks_ipv6_pipeline_contains_only_application_bytes` | delay target success
H01 S | `mandatory_audit_blocks_exec_until_journal_recovers` | Windows elevated collector
H02 S | `rh002_native_terminal_review`, `G5` | output replay and disclosure per platform
H03 B | `rh003_entire_page_validated_and_capability_checked` | 65 entries and stalled cursor
H04 S | `rh003_native_vault_and_cli` | revoke between preparation and release
H05 B | `rl002_s08`, `file_channels_limit_close_and_control_independence`, `rule_quota_is_shared_by_five`, `rl002_reverse_limit`, `rl002_flow_limit`, `rl002_joint` | repeat joint load on frozen builds
