# STPT Test Plans

## Source publication check · 0.7.33-23 · 2026-12-26

`cargo test --locked --offline --no-fail-fast` completed on Windows (4 test threads) and in a Debian Bookworm container (2 test threads, unprivileged test account, no external network). Totals include the top-level, unfiltered Rust test summaries only.

| Environment | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| Windows | 526 | 0 | 28 |
| Debian | 554 | 0 | 34 |

The initial Debian run failed `socks_server_dns_and_policy_refusal`. The resolver could resolve `localhost` but failed on the absolute query `localhost.`. Add `--add-host localhost.:127.0.0.1` to the isolated Docker run. The full rerun passed with the same program and test sources. Both builds reported an unreachable `else` in vendored rustls.

These checks do not cover the ignored scenarios or qualify a release. See the [A2 coverage report](RL002_REVIEW.md), [A3](RL003_REVIEW.md), [A4](RL004_REVIEW.md) and [A5](RL005_REVIEW.md) for the revisions and environments actually reviewed.

## Session continuity after a Client IP address change

Status: planned (2026-11-08). Related items: RD007, RD008; protocol §15.12.

Goal: verify that changing the Client's IP address preserves the running Session, either through QUIC connection migration or automatic reattach after Connection loss.

### Setup

- Test Windows 11 and Linux Clients against a Linux Server whose address remains reachable from both Client networks.
- Use a trusted Server key and an authorized user key. Keep the Server running throughout each scenario.
- Leave `detach_timeout` unset and allow enough `reattach_timeout` for the test.
- Start `stpt -v connect ACCOUNT@HOST --name ip-change`. Record the Session ID (`STPT_SESSION`) and shell PID (`echo $$`). Run a numbered output loop; repeat with a full-screen application such as `htop`.
- Record Client and Server logs, old and new Client addresses as seen by the Server, outage duration and time until output resumes.

### Scenarios

- [ ] **Migration with active output:** switch Wi-Fi to a mobile hotspot (or otherwise replace the Client IP) with an outage shorter than the 60 s idle timeout. Verify output and input continue on the same Connection, with the same Session ID and shell PID. Check the migration log and updated Client address.
- [ ] **Migration while idle:** change the IP while the terminal is idle, then type a command. Verify the Connection migrates and input/output resume; repeat by switching back to the original network.
- [ ] **Reattach after a long outage:** disconnect the Client for clearly longer than 60 s, then restore connectivity with a different IP. Verify `connection lost` followed by `attached again`, full authentication on a new Connection, and the same Session ID and shell PID. Verify no new Session is created.
- [ ] **Input during reattach:** after `connection lost` appears, type a harmless distinctive command before connectivity returns. Verify it is discarded and does not execute after reattach; newly typed commands must work.
- [ ] **Output and screen recovery:** verify numbered output resumes without gaps or duplicates when it fits the replay buffer. Repeat with more than 256 KiB of output during the outage and verify the lost-byte notice. With `htop`, verify redraw, keyboard input and terminal resize after recovery.

### Evidence and existing checks

For each scenario, record the application version, Client/Server OS, network transition, Session ID and PID before/after, observed Connection migration or reattach, recovery time and pass/fail result. These planned checks have not been run as part of creating this file.

- `tests/network_change.sh`: existing Linux network-namespace migration checks (`sudo bash tests/network_change.sh target/debug/stpt`); requires root. Complements the real Windows Wi-Fi/hotspot test.
- Ignored loss tests in `tests/terminal.rs`: existing automatic-reattach checks (`cargo test --test terminal -- --ignored` on Linux); take more than a minute per scenario. They complement testing an actual IP change.

## RL007 request result scope

Draft-114 update. Code 7 is now a valid request failure. RL007 checks the next request on the same Connection. The results below describe draft-112.

2026-12-17 · Windows amd64 · stpt 0.7.33-5 · draft-112 §§8.4 and 13.2

[PL008 finding 1](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/PL008_DECISION.md#finding-1--wrong-error-scope) reproduced with the original Client logic on the first reply, code 7. After the fix the [controlled peer](../src/rl007.rs) passed on both draft 0xFF000001 and isolated candidate 1. The peer uses [independent framing and proof verification](../src/pl006.rs), baseline QUIC, a raw Server key and fresh method 4 authentication.

For each version ten Connections ended in an intentional protocol violation. The peer observed application close 1 and the Client reported PROTOCOL_VIOLATION for codes 1, 3, 4, 5, 7, 8 and 10, an absent code, a boolean code and a mismatched request ID. The first reply matches the PL008 counterexample. Before the ID mismatch, the peer also answered eight SESSION_DETACH requests targeting a specific Attachment.

| Reply code | Observed Client result | Next SESSION_LIST on the same Connection |
|---|---|---|
| 0 | Success | Empty page |
| 2, 6, 9, 11 | Original request error | Empty page after each |
| 12, 0xF0000000, uint64 maximum | INTERNAL_ERROR (2) | Empty page after each |

The [history decoder and independent parser checks](../src/wire/parser_fuzz.rs) cover the same numeric failures. The 100,000-case parser campaign passed separately. The binary suite passed 365 tests with eight ignored, including the separately run campaign among those eight. The suite repeated PL005 version negotiation and PL007 transport regressions. These results address the shared W4 and W6 defect. The publication decision remains on hold pending reassessment.

```text
cargo test --offline --locked --bin stpt rl007
cargo test --offline --locked --bin stpt release_parser_fuzz -- --ignored
cargo test --offline --locked --bin stpt
cargo check --offline --locked --bin stpt
```

## Quinn and rustls patches

Planned on 2026-12-16. See the [review and acceptance criteria](RL008_REVIEW.md) and [release tasks](ROADMAP.md). Existing coverage in [quic.rs](../src/quic.rs), [pl007.rs](../src/pl007.rs) and [tls.rs](../src/tls.rs) is the starting point.

### Transport checks

Run on Windows 11 and Debian-based Linux with both public transport profiles. Cover direct and separate-process Servers. Use a controlled local peer and relay. Record datagrams in both directions, Connection IDs, local and peer errors, deadlines and the observation interval. Include a successful control handshake on the same path for each silence check.

- [x] **RL008 · Admission.** Exercise partial, reordered and repeated Initials, incompatible groups, missing shares with valid SNI and incompatible Server signatures. Expect zero Server datagrams before acceptance, including ACK, Retry, HelloRetryRequest and close. Deliver the remaining valid fragments and verify completion without an early ACK.
- [x] **RL008 · Stateless output.** Exercise the endpoint response path with an unsupported QUIC version. Verify that an ordinary Quinn endpoint produces Version Negotiation for the fixture and the public STPT listener stays silent.
- [x] **RL008 · ALPN.** With a usable share, omit ALPN and offer a disjoint list separately. Verify local alert 120 and peer close 0x0178 without an established Connection or trust change. Repeat with an unusable share and expect silence. A peer-originated 0x0178 before admission must leave output blocked.
- [x] **RL008 · Defaults.** Compare an ordinary endpoint with unmodified Quinn for the same handshake and error cases. Verify the private channel still carries metadata, stream limits and close events. Repeat the three traffic suite checks for each public profile.
- [x] **RL009 · Isolation.** Interleave two Connection IDs on one Client UDP socket. Complete one handshake while holding the other partial. Only the admitted Connection may receive output. Repeat with reversed order and with an ALPN failure on one attempt. Complete the held handshake to verify independent progress.
- [x] **RL010 · Cleanup.** Establish idle resource counts, then repeat incomplete, rejected and cancelled handshakes. Allow timeout and draining to finish. Verify pending tasks, timers and Connection counts return to baseline, memory does not grow across repeated batches and a fresh Client succeeds. Record peak and final counts for RL003.

### Patch and upgrade checks

- [x] **RL011 · Reproduction.** Apply each patch twice in separate clean copies of its verified crate. Compare both outputs with each other and the expected vendor tree. Build offline with the locked dependencies already cached.
- [x] **RL012 · Detection.** Verify a clean comparison succeeds. In disposable copies independently change an archive checksum, alter a patch, then modify, add and remove a vendor file in separate runs. Each discrepancy must fail with the affected crate or path. Verify the original checkout remains unchanged.
- [x] **RL013 · Upgrade rehearsal.** Follow the documented procedure from a clean checkout. Check resolved versions and features, both Quinn send paths and rustls share acceptance before ALPN. Repeat RL008–RL012 and record versions, checksums, commands and results.
- [x] **RL014 · Findings.** Link each confirmed issue to a reproducer and before/after results. Repeat the affected transport and vendor checks after fixes. If none are confirmed, record the reviewed evidence.

## PL009

2026-12-20, 0.7.33-20. See the [W5 matrix](https://github.com/berbunda/stpt-protocol/blob/main/docs_en/PL009_REVIEW.md). The [Client](../src/pl009_client.rs) and [Server](../src/pl009_server.rs) tests scope version 1 to the test task. To reproduce the CLI checks in an isolated offline copy, set only WIRE_VERSION in src/hello.rs to 1. Keep the original value in the working tree. Native Linux history requires Python 3.

```text
cargo test --locked --offline --bin stpt -- pl009 pl006 rl007 rh003_ channel_open_mount mount_selection file_api_requires rj005_ --test-threads=1
cargo test --locked --offline --test fs cli_roundtrip_and_management
cargo test --locked --offline --test terminal reverse_file_requests
cargo test --locked --offline --test forwarding local_and_remote_binary_data_and_half_close
cargo test --locked --offline --test terminal rj005_covered_resume_after_outage -- --ignored
```
