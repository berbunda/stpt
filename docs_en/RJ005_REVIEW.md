# RJ005 terminal cover review

STPT 0.7.29-0, 2026-12-12. The opt-in profile implements [PJ005](https://github.com/berbunda/stpt-protocol/blob/main/specs_en/PROTOCOL.md#keystroke-timing-pj005-draft). Both sides require a writable PTY. The Client refuses a missing selection before opening the terminal and requests cover again on automatic resume.

## Loopback measurements

Run `cargo test --offline --locked --bin stpt rj005_trace -- --ignored --nocapture` separately from the other tests. [The fixture](../src/client/cover_tests.rs) uses the Client input task, the Server output task and a synthetic echo over a local QUIC pair. After 300 ms of warmup it samples Quinn's outgoing UDP counters for two seconds of silence and two seconds with ten irregular one-byte inputs. Each row gives the entire two-second interval. Echo delay runs from local input submission to decoded echo. The fixture excludes terminal rendering, shell work and network path delay.

| Platform | Cover | Input | Client bytes / datagrams | Server bytes / datagrams | Echo range, ms |
|---|---|---|---:|---:|---:|
| Windows | Off | Idle | 0 / 0 | 0 / 0 | — |
| Windows | Off | Typing | 831 / 20 | 449 / 10 | 0.38–1.08 |
| Windows | On | Idle | 30,884 / 102 | 30,855 / 101 | — |
| Windows | On | Typing | 31,000 / 100 | 31,027 / 101 | 30.90–47.23 |
| Ubuntu | Off | Idle | 0 / 0 | 0 / 0 | — |
| Ubuntu | Off | Typing | 831 / 20 | 450 / 10 | 0.84–1.90 |
| Ubuntu | On | Idle | 31,190 / 103 | 31,163 / 102 | — |
| Ubuntu | On | Typing | 31,027 / 101 | 31,000 / 100 | 23.84–40.32 |

The test also samples the 60 ms after each scheduled input and the corresponding idle interval. In ordinary mode every typing window had two outgoing Client datagrams and one Server datagram. Every idle window had zero. With cover, Ubuntu recorded three per direction in every window. Windows recorded three in 37 of 40 directional samples, two in both directions for one typing window and four in one idle Client window.

This removes the simple silence-versus-burst signal in this sample. The counts come from endpoints, without a packet capture. They cannot exclude timing correlations at finer resolution or on other paths. Scheduling jitter can push observed echo delay above two ticks. Control traffic, other Attachments, congestion and application effects remain observable. Continuous traffic can keep an idle Connection alive.

## Functional checks

- [Codec and clock](../src/cover.rs) exercise all 255 valid counts, malformed lengths, count 255, nonzero padding, wrong modes, capability selection and worker round trips. Four deterministic data patterns on the simulated clock each produce 500 frames and 132,500 stream bytes per direction in ten seconds. Missed slots expire.
- [QUIC tests](../src/client/cover_tests.rs) cover an idle cell, a 255-byte paste split at 254, resize ordering, migration, local detach and a split UTF-8 character across replay and live output. The offset advances by real bytes only. The [blocked sender test](../src/attachment.rs) uses zero send credit and checks TIMEOUT.
- [Linux PTY](../src/server.rs) checks real input and exit, rejected takeover of a pipe, simultaneous covered Attachments, FIN on detach and rejection of ordinary data. [Windows ConPTY](../tests/windows_server.rs) checks a covered login shell, terminal reports, output and exit.
- On Ubuntu, `cargo test --offline --locked --test terminal rj005 -- --ignored` passed twice. [The outage test](../tests/terminal.rs) cuts traffic through the 60 s QUIC idle timeout, checks replay across a UTF-8 boundary, drops disconnected input, confirms a single remaining Attachment and checks the remote exit code.
- `cargo test --offline --locked --tests --no-fail-fast` passed on Windows and Ubuntu. Standard harness totals excluding nested subprocesses were 489 passed on Windows and 521 on Ubuntu. The separate `release_parser_fuzz` campaign passed 100,000 cases per platform.
