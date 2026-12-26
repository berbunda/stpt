# RJ003 interactive terminal review

RJ003 completed on 2026-12-09 with STPT 0.7.24-51 on Windows and Ubuntu.

On 2026-12-08, STPT 0.7.24-47 clients on Windows and Ubuntu connected over QUIC to a Linux PTY on an Ubuntu STPT 0.7.24-47 server. The remote applications were Vim 9.1 and htop 3.4.1. Both clients passed the [PJ003 interactive compatibility checks](https://github.com/berbunda/stpt-protocol/blob/main/specs_en/PROTOCOL.md#default-terminal-rendering-allowlist).

| Client | Local terminal and observation | Remote TERM |
|---|---|---|
| Windows | ConPTY, conhost 10.0.26100.10013. Pywinpty 3.1.2 drove the pseudoconsole and pyte 0.8.2 decoded its output for screen inspection. | `xterm-256color` |
| Ubuntu | tmux 3.6. Pane capture exposed text and colour attributes. Pane flags exposed the active screen, cursor visibility and mouse reporting. | `tmux-256color` |

| Check | Observation on both clients |
|---|---|
| Vim colours and reset | In a numbered 180-line buffer, palette entry 196 rendered red. True colour produced RGB (18, 171, 52). Clearing the Normal highlight and redrawing returned the text of row 75 to the default foreground. |
| Vim motion, border and redraw | A vertical split displayed its divider. Moving to line 75 and centring scrolled the active window while the second window retained its earlier position. Resizing from 100 × 30 to 110 × 35 changed Vim's reported columns and lines. |
| Session continuity | Detached with the local escape while each application was running. The Session list showed a running Session with no Attachment. Reattaching to its ID restored Vim at row 75 and restored htop's process view. Vim used the alternate screen with a visible cursor. htop hid the cursor. Quitting returned to the main screen with a visible cursor. |
| htop mouse and resize | A click on F2 opened Setup on each writable Attachment. The Linux client used legacy mouse reports and the Windows client used SGR reports. On a read-only Attachment the same click and a typed `q` left htop in its process view. After writable reattach and resize to 95 × 32 the function bar occupied row 32. |
| Disconnect during htop | Stopped the test server with htop active on both clients. Before accepting local input, the parent compared Linux termios or the three Windows console handle modes and output code page with its pre-launch snapshot. Both matched. Both terminals returned to the main screen with a visible cursor and accepted a line in the local process. tmux also reported mouse tracking off. |

## Regression results

On 2026-12-09, Windows and Ubuntu each passed 11 targeted tests on 0.7.24-47. These comprised the four `rj003_` restoration tests, the four `terminal_filter::tests`, and the following three individual tests:

- `terminal_output_filters_replay_and_live_by_destination` checked emitted bytes and the raw offset across buffered and live output for five stdout/stderr mappings.
- `attach_modes_are_validated_as_one_field` checked whole-field rejection at the validator.
- `cancellation_and_reattach_never_transfer_consent` checked permission lifetime.

Ubuntu also passed `consent_in_a_second_terminal_requires_the_displayed_answer`: the current local challenge approved the selected file and the previous challenge was refused on the next request. The Windows native handoff child exited with 0xc0000008 inside the sandbox and passed on rerun outside it. Both clients used the same `src/client.rs` (SHA-256 `06e347af3466fec42dc818e0119d6a65cc6d2584f4c274899e100118f40d2c49`).

On 2026-12-09, all six `rj003_` tests passed on Windows and Ubuntu with STPT 0.7.24-48. The two new tests exercise the Client's terminal output path over QUIC:

- `rj003_replay_boundaries_across_connections` interrupted delivery inside UTF-8, CSI and a suppressed OSC string. The six cases checked the bytes passed to the output writer and the raw offset after exact resume or a seven-byte gap. Suppressed bytes before the interruption counted toward the checkpoint.
- `rj003_fresh_renderer_metadata_and_first_output` sent TERMINAL_ATTACHED followed by data over the wire. It checked the combined metadata and text at the writer and the raw offset. Both malformed mode fields produced only literal replay text. A valid hide-cursor field preceded the literal suffix on a fresh renderer.

The Ubuntu CLI test `connect_attaches_again_after_a_lost_connection` also passed with a split UTF-8 character. The client received its lead byte before the outage and displayed the complete euro sign and following marker after automatic reconnection. On Windows, `reverse_file_requests_use_selected_client_and_local_consent` passed with a scripted consent broker. On Ubuntu, the separate-terminal consent challenge test passed.

## Live clipboard write and cursor report, 2026-12-09

Each run seeded a test clipboard with `RJ003-seed`, requested an OSC 52 write of `RJ003-written` and issued the cursor-position query (CSI 6 n). The receiver checked for a cursor-position report (CPR). The STPT 0.7.24-48 runs used a writable Attachment and measured input in the remote Ubuntu PTY for two seconds.

| Client terminal | Path | Clipboard after write | Receiver observation |
|---|---|---|---|
| Ubuntu, tmux 3.6 | Direct, dedicated tmux server with `set-clipboard on` | `RJ003-written` in the tmux paste buffer | Valid CPR, 6 bytes |
| Same tmux server | STPT | `RJ003-seed` | 0 bytes |
| Windows 11 VM, mintty 3.8.3 | Direct MSYS shell | `RJ003-written` in the test station's clipboard | Valid CPR, 6 bytes |
| Same mintty configuration | Native Windows console through winpty, without STPT | `RJ003-written` | Valid CPR, 6 characters |
| Same mintty and winpty | Native Windows STPT client | `RJ003-seed` | 0 bytes |

On Windows the server recorded the Windows client's authenticated Attachment before the waiting PTY process emitted either request. The client received the remote exit status 0. The direct winpty control confirms that the bridge itself supports both operations. On Ubuntu the tmux pane replaced its shell with the STPT client, so an unsuccessful connection could not run the receiver locally. These runs cover a clipboard **write** and a **cursor-position** query; clipboard reads and other terminal queries require separate evidence.

## Live window title and labelled hyperlink, 2026-12-09

The fixture requested the title `RJ003-observed` (OSC 2) and displayed `RJ003-LABEL` with an OSC 8 annotation pointing to `https://example.invalid/rj003`. Each run started with the title `RJ003-seed`. Observations were made while the label was on screen. The STPT 0.7.24-48 runs used the native client on each platform and an Ubuntu Server.

| Observation | Direct output | Through STPT |
|---|---|---|
| Ubuntu, tmux 3.6 pane title | `RJ003-observed` | `RJ003-seed` |
| Ubuntu, link at the first cell of the visible label | tmux reported the fixture URI in `copy_cursor_hyperlink` at (0, 0) | Same label and cell, empty URI |
| Windows 11, native console title through winpty | `RJ003-observed` | `RJ003-seed` |
| Windows 11, mintty 3.8.3 window caption | Contained `RJ003-observed` | Contained `RJ003-seed` |

On Windows the console screen buffer contained the ordinary label in both runs and the STPT client exited with status 0. The direct winpty trace delivered the label to mintty without an OSC 8 annotation, so this Windows path provides no positive control for an active hyperlink.

### Windows OSC 8 hyperlink, 2026-12-09

On Windows, pywinpty 3.1.2 streamed native ConPTY output into an 80 × 24 xterm.js 5.5.0 headless terminal. Both runs used the same fixture, which printed `.RJ003-LABEL.` with only the label inside the OSC 8 span. While rendering the output, the observer read the text and resolved the hyperlink ID of each cell through xterm.js's link registry.

| Output path | Visible text on row 1 | Hyperlink on the 11 label cells (columns 2–12) | Flanking dots |
|---|---|---|---|
| Direct Windows process with VT output enabled | `.RJ003-LABEL.` | All 11 resolved to `https://example.invalid/rj003` | Neither had a link |
| Windows STPT 0.7.24-48 client running the fixture on the Ubuntu Server | `.RJ003-LABEL.` | None had a link | Neither had a link |

Both processes exited with status 0. This verifies the Windows hyperlink criterion at the rendered cells.

## Clipboard read and terminal replies, 2026-12-09

STPT 0.7.24-49 passed the same two regression tests on native Windows and Ubuntu. The PJ003 terminal double used a private clipboard seeded with `RJ003` and fixed display state. The ten fixtures queried the clipboard (OSC 52), window title, device status, cursor position, primary and secondary device attributes, window size in characters, cursor visibility, foreground colour and current graphic rendition.

| Path | Observation on each OS |
|---|---|
| Direct, without STPT | The receiver read the exact expected reply for each of the ten queries over an in-memory duplex stream. The clipboard reply contained the base64 encoding of `RJ003`. |
| STPT, writable input | At the Client's terminal output writer, all ten pairs of printable markers arrived intact with zero query bytes between them. The QUIC peer received zero reply bytes and the separately injected eight-byte input sentinel `test-key`. |
| STPT, read-only input | The writer received the same markers and zero query bytes. The QUIC peer received zero input bytes through FIN, including zero sentinel bytes. |

The [regression tests](../src/client/restoration_tests.rs) exercise the production output receiver and input sender over loopback QUIC with the two Attachment input modes. The clipboard is owned by the test double; the runs do not read a desktop clipboard. The earlier live runs cover clipboard writes and cursor reports.

## Live consent prompt isolation, 2026-12-09

Native STPT 0.7.24-48 clients ran `stpt exec` and `stpt consent` in separate local terminals (two ConPTYs on Windows, two PTYs on Ubuntu). In each run the remote program first displayed `[RJ003 BEFORE] File request: test file. Type yes TEST to approve:` and received the typed answer in the Session. It then started a real `stpt session read`. After the operator selected the local test file and the consent terminal displayed its fresh challenge, the program displayed the same imitation with the tag `[RJ003 DURING]` and received a second `yes TEST` in the Session.

| Observation | Windows | Ubuntu |
|---|---|---|
| Before a local decision | Read still pending, zero file bytes available | Read still pending, zero file bytes available |
| Local operator answered `no` | Request denied, zero bytes returned | Request denied, zero bytes returned |
| Separate run, operator entered the current challenge in the consent terminal | 32 bytes returned, SHA-256 matched the selected file | 32 bytes returned, SHA-256 matched the selected file |

Both imitations appeared in the Session terminal only. The local challenge did not appear in the Session output. Each run used a fresh random test file. The pending check watched the remote reader's output for 500 ms after the second simulated answer; the denial and approval checks then waited for the reader to exit.

## Replay and resume, 2026-12-09

On Windows and Ubuntu, STPT 0.7.24-50 passed nine of ten `rj003_` tests. The separate `terminal_attached_fields_and_open_context` test passed on both. The new [regressions](../src/client/restoration_tests.rs) use loopback QUIC and the production Client output path. The native cases run in a private Windows console or Linux PTY.

| Case | Result on both platforms |
|---|---|
| Empty replay followed by live output | With empty history and with retained history ending in an incomplete CSI, the Server buffer returned zero pieces for a fresh replay limit of zero. The Client displayed `0mXY` from the subsequent live frame and counted all seven raw bytes from the advertised offset. |
| Different Session at the requested offset | The Client's open-reply decoder rejected the other Session ID with PROTOCOL_VIOLATION before rendering. |
| Continuous ownership at offset 3 | After receiving `A ESC [`, the Client skipped the hide-cursor metadata and completed the pending CSI with `0mX`. The output writer received the complete SGR reset followed by X. Final raw offset was 6. |
| Relinquish and reacquire at offset 3 | The new renderer wrote the hide-cursor metadata followed by literal `0mX`; the offset advanced to 6. At handoff Linux restored the newly selected echo and erase settings, and Windows restored the newly selected output code page (850) and visible cursor. |
| Redirect stdout between loss and resume at offset 3 | **Failed.** The child changed stdout from a terminal to a pipe. A fresh destination check identified the pipe. On resume the output writer received `1b 5b 30 6d 58`; the expected bytes for the pipe were `30 6d 58`. The two extra bytes came from the previous destination's incomplete CSI. |

## Final verification, 0.7.24-51

On 2026-12-09 all ten `rj003_` tests passed on Windows and Ubuntu. The Client now checks both local output destinations before retaining the renderer at an exact offset. On a routing change it cleans up the previous terminals through retained handles, acquires the current destinations and starts fresh at the advertised raw offset. The redirect regression put the original terminal into a non-default colour before switching stdout to a pipe. On both platforms the pipe contained exactly `30 6d 58` (`0mX`) through EOF, including after final handoff.

For the independent emulator check, an isolated Ubuntu Server fixture supplied three variants of TERMINAL_ATTACHED key 3 at offset zero, followed by the four printable bytes `25hX`. The clients used the production `stpt connect` path. Each observation was made while the Attachment was active, before exit cleanup.

| Key 3 payload | Ubuntu, tmux 3.6 | Windows, ConPTY and xterm.js 5.5.0 |
|---|---|---|
| Hide cursor (positive control) | `25hX`, cursor hidden | `25hX`, cursor hidden |
| Hide cursor followed by an incomplete CSI | `25hX`, cursor visible | `25hX`, cursor visible |
| Hide cursor followed by a complete SGR reset outside the metadata grammar | `25hX`, cursor visible | `25hX`, cursor visible |

All six live clients exited with status 0. The companion wire test checked the writer bytes and raw offset for both invalid fields: neither field emitted metadata, and only the four replay bytes advanced the offset.

See the [filter tests](../src/terminal_filter.rs), [handoff tests](../src/client/restoration_tests.rs) and [protocol acceptance cases](https://github.com/berbunda/stpt-protocol/blob/main/specs_en/PROTOCOL.md#client-filter-state-on-reconnect).
