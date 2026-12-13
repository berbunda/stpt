use super::*;

// This terminal double has its own clipboard and fixed display state. It has
// no access to the operating system clipboard or to a user's terminal.
const SYNTHETIC_CLIPBOARD: &[u8] = b"UkowMDM="; // base64("RJ003")
const QUERY_REPLIES: &[(&str, &[u8], &[u8])] = &[
    ("clipboard", b"\x1b]52;c;?\x07", b"\x1b]52;c;UkowMDM=\x07"),
    ("title", b"\x1b[21t", b"\x1b]lRJ003-title\x1b\\"),
    ("status", b"\x1b[5n", b"\x1b[0n"),
    ("cursor", b"\x1b[6n", b"\x1b[4;7R"),
    ("primary attributes", b"\x1b[c", b"\x1b[?1;2c"),
    ("secondary attributes", b"\x1b[>c", b"\x1b[>0;1;0c"),
    ("window size", b"\x1b[18t", b"\x1b[8;24;80t"),
    ("cursor visibility", b"\x1b[?25$p", b"\x1b[?25;1$y"),
    (
        "foreground colour",
        b"\x1b]10;?\x07",
        b"\x1b]10;rgb:ffff/ffff/ffff\x07",
    ),
    ("rendition", b"\x1bP$qm\x1b\\", b"\x1bP1$r0m\x1b\\"),
];

fn synthetic_reply(output: &[u8], clipboard: &[u8]) -> Vec<u8> {
    let mut replies = Vec::new();
    for &(_, query, reply) in QUERY_REPLIES {
        for bytes in output.windows(query.len()) {
            if bytes == query {
                if query == QUERY_REPLIES[0].1 {
                    replies.extend_from_slice(b"\x1b]52;c;");
                    replies.extend_from_slice(clipboard);
                    replies.push(7);
                } else {
                    replies.extend_from_slice(reply);
                }
            }
        }
    }
    replies
}

#[tokio::test]
async fn rj003_query_direct_control() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for &(name, query, expected) in QUERY_REPLIES {
        let (mut receiver, mut emulator) = tokio::io::duplex(256);
        receiver.write_all(query).await.unwrap();
        receiver.shutdown().await.unwrap();
        let mut observed = Vec::new();
        emulator.read_to_end(&mut observed).await.unwrap();
        emulator
            .write_all(&synthetic_reply(&observed, SYNTHETIC_CLIPBOARD))
            .await
            .unwrap();
        emulator.shutdown().await.unwrap();
        let mut reply = Vec::new();
        receiver.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, expected, "{name}");
    }
}

#[tokio::test]
async fn rj003_queries_at_emulator_and_server() {
    use crate::files::tests::Pair;
    for read_only in [false, true] {
        let pair = Pair::start().await;
        let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
        // Make the bidirectional stream visible to the peer before it sends output.
        wire::write_message(&mut input, &terminal::eof(), DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let (mut send, mut peer_input) = pair.server.accept_bi().await.unwrap();
        wire::read_message(&mut peer_input, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        for &(_, query, _) in QUERY_REPLIES {
            let data = [b"<".as_slice(), query, b">"].concat();
            wire::write_message(
                &mut send,
                &terminal::data(TERMINAL_DATA, &data),
                DEFAULT_MESSAGE_LIMIT,
            )
            .await
            .unwrap();
        }
        wire::write_message(
            &mut send,
            &Exit::Code(0).to_message(),
            DEFAULT_MESSAGE_LIMIT,
        )
        .await
        .unwrap();
        let mut observed = Vec::new();
        let result = receive_output_to(
            &mut recv,
            (true, false),
            &mut Modes::new(),
            &mut 0,
            &mut DisplayOutput::new(true, true, true),
            |bytes| observed.write_all(bytes),
            |_| panic!("unexpected stderr"),
        )
        .await;
        assert!(matches!(result, Ok(Exit::Code(0))));
        let clipboard = SYNTHETIC_CLIPBOARD.to_vec();
        let replies = synthetic_reply(&observed, &clipboard);
        let (keys, inputs) = mpsc::channel(2);
        if !replies.is_empty() {
            keys.send(Input::Data(replies)).await.unwrap();
        }
        // A separate input sentinel distinguishes a working writable return path
        // from the mandatory input suppression on a read-only Attachment.
        keys.send(Input::Data(b"test-key".to_vec())).await.unwrap();
        drop(keys);
        let (detach, _) = tokio::sync::oneshot::channel();
        let (_stop, stopped) = tokio::sync::oneshot::channel();
        let server = async {
            let mut data = Vec::new();
            while let Some(message) = wire::read_message(&mut peer_input, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
            {
                assert_eq!(message.kind, TERMINAL_DATA);
                data.extend_from_slice(terminal::data_of(&message).unwrap());
            }
            data
        };
        let (_, data) = tokio::join!(
            send_input(
                input,
                LocalInput {
                    inputs,
                    escape: Escape::new()
                },
                InputMode {
                    cover: false,
                    pty: true,
                    read_only
                },
                DEFAULT_MESSAGE_LIMIT,
                detach,
                stopped
            ),
            server
        );
        assert_eq!(observed, b"<>".repeat(QUERY_REPLIES.len()));
        assert_eq!(clipboard, SYNTHETIC_CLIPBOARD);
        assert_eq!(
            data,
            if read_only {
                b"".as_slice()
            } else {
                b"test-key"
            }
        );
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum End {
    Exit,
    Detach,
    Loss,
    Resume,
}

#[test]
fn rj003_fallbacks_only_for_addressed_settings() {
    let mut record = crate::terminal_restoration::Restoration::default();
    record.delivered(
        b"\x1b[?47h\x1b[?7;1006;2004h\x1b=\x1b[4h\x1b[5 q\x1b[2;5r\x1b[34m\x1b(0\x1b)0\x0e",
    );
    assert_eq!(
        record.cleanup(),
        b"\x1b[?47l\x1b[?7h\x1b[?1006l\x1b[?2004l\x1b>\x1b[4l\x1b[0 q\x1b[r\x1b[0m\x1b(B\x1b)B\x0f"
    );
    let mut record = crate::terminal_restoration::Restoration::default();
    record.delivered(b"\x1b[?1049h\x1b[?1049l");
    assert!(record.cleanup().is_empty());
}

#[tokio::test]
async fn rj003_handoff_routes_cleanup_to_its_terminal() {
    use crate::files::tests::Pair;
    for (out_tty, err_tty, shared) in [
        (true, true, true),
        (true, true, false),
        (true, false, false),
        (false, true, false),
        (false, false, false),
    ] {
        let pair = Pair::start().await;
        let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
        input.finish().unwrap();
        let (mut send, _) = pair.server.accept_bi().await.unwrap();
        for frame in [
            terminal::data(TERMINAL_DATA, b"\x1b[4h\x1b]title\x1b[?7h\x07"),
            terminal::data(TERMINAL_STDERR, b"\x1b[3 q"),
            Exit::Code(0).to_message(),
        ] {
            wire::write_message(&mut send, &frame, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap();
        }
        let mut display = DisplayOutput::new(out_tty, err_tty, shared);
        let result = receive_output_to(
            &mut recv,
            (false, false),
            &mut Modes::new(),
            &mut 0,
            &mut display,
            |_| Ok(()),
            |_| Ok(()),
        )
        .await;
        assert!(matches!(result, Ok(Exit::Code(0))));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        display
            .handoff(|b| out.write_all(b), |b| err.write_all(b))
            .unwrap();
        let expected_out: &[u8] = if shared {
            b"\x1b[4l\x1b[0 q"
        } else if out_tty {
            b"\x1b[4l"
        } else {
            b""
        };
        assert_eq!(out, expected_out);
        assert_eq!(
            err,
            if err_tty && !shared {
                b"\x1b[0 q".as_slice()
            } else {
                b""
            }
        );
    }
}

#[tokio::test]
async fn rj003_handoff_and_continuous_resume() {
    for end in [End::Exit, End::Detach, End::Loss, End::Resume] {
        for expose in [true, false] {
            check_handoff(end, expose, false).await;
        }
    }
}

#[tokio::test]
async fn rj003_empty_replay_to_live() {
    use crate::buffer::{OutputBuffer, Replay};
    use crate::files::tests::Pair;

    for history in [b"".as_slice(), b"old output ending in \x1b["] {
        let mut buffer = OutputBuffer::new(1024);
        if !history.is_empty() {
            buffer.push(TERMINAL_DATA, history.into());
        }
        let (start, replay) = buffer.replay(Replay::Fresh(0)).unwrap();
        assert!(replay.is_empty());
        assert_eq!(start, history.len() as u64);

        let pair = Pair::start().await;
        let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
        input.finish().unwrap();
        let (mut send, _) = pair.server.accept_bi().await.unwrap();
        let header = Attached {
            session: SessionId([1; 16]),
            attachment: 2,
            offset: start,
            modes: Vec::new(),
        };
        wire::write_message(&mut send, &header.to_message(), DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let header = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        let mut offset = Attached::from_message(&header).unwrap().offset;
        let mut display = DisplayOutput::new(true, true, true);
        let mut output = Vec::new();
        let live = b"0mX\x1b[6nY";
        buffer.push(TERMINAL_DATA, live.as_slice().into());
        for frame in [
            terminal::data(TERMINAL_DATA, live),
            Exit::Code(0).to_message(),
        ] {
            wire::write_message(&mut send, &frame, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap();
        }
        let result = receive_output_to(
            &mut recv,
            (true, false),
            &mut Modes::new(),
            &mut offset,
            &mut display,
            |bytes| output.write_all(bytes),
            |_| panic!("unexpected stderr"),
        )
        .await;
        assert!(matches!(result, Ok(Exit::Code(0))));
        assert_eq!(output, b"0mXY");
        assert_eq!(offset, buffer.end());
    }
}

#[tokio::test]
async fn rj003_fresh_renderer_metadata_and_first_output() {
    use crate::files::tests::Pair;
    for (offset, metadata, data, expected) in [
        (
            0,
            b"\x1b[?25l\x1b[".as_slice(),
            b"25hX".as_slice(),
            b"25hX".as_slice(),
        ),
        (91, b"\x1b[?25l\x1b[0m", b"25hX", b"25hX"),
        (91, b"\x1b[?25l", b"0mX", b"\x1b[?25l0mX"),
        (91, b"", b"marker\x1b[6nend", b"markerend"),
        (0, b"", b"live", b"live"),
    ] {
        let pair = Pair::start().await;
        let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
        input.finish().unwrap();
        let (mut send, _) = pair.server.accept_bi().await.unwrap();
        let header = Attached {
            session: SessionId([1; 16]),
            attachment: 1,
            offset,
            modes: metadata.to_vec(),
        };
        for frame in [
            header.to_message(),
            terminal::data(TERMINAL_DATA, data),
            Exit::Code(0).to_message(),
        ] {
            wire::write_message(&mut send, &frame, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap();
        }
        let header = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        let attached = Attached::from_message(&header).unwrap();
        let mut next = attached.offset;
        let mut modes = Modes::new();
        let mut display = DisplayOutput::new(true, true, true);
        let mut output = Vec::new();
        display
            .apply_attach_modes(&mut modes, &attached.modes, |bytes| output.write_all(bytes))
            .unwrap();
        let result = receive_output_to(
            &mut recv,
            (true, false),
            &mut modes,
            &mut next,
            &mut display,
            |bytes| output.write_all(bytes),
            |_| panic!("unexpected stderr"),
        )
        .await;
        assert!(matches!(result, Ok(Exit::Code(0))));
        assert_eq!(output, expected);
        assert_eq!(next, offset + data.len() as u64);
    }
}

#[tokio::test]
async fn rj003_replay_boundaries_across_connections() {
    use crate::files::tests::Pair;

    for (prefix, suffix, continuous, fresh_suffix) in [
        (&b"\xe2"[..], &b"\x82\xacX"[..], "€X", "��X"),
        (b"\x1b[", b"0mX", "\x1b[0mX", "0mX"),
        (b"\x1b]discard", b"marker\x1b[6nend", "", "markerend"),
    ] {
        for gap in [0, 7] {
            let session = SessionId([1; 16]);
            let (input, _inputs) = mpsc::channel(1);
            let mut terminal = Terminal {
                session,
                mode: InputMode {
                    cover: false,
                    pty: true,
                    read_only: true,
                },
                input,
                display: DisplayOutput::new(true, true, true),
                modes: Modes::new(),
                offset: 19,
                terminated: Box::pin(std::future::pending()),
            };
            let mut output = Vec::new();
            let first = [b"A\x1b]hidden\x07".as_slice(), prefix].concat();
            let pair = Pair::start().await;
            let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
            input.finish().unwrap();
            let (mut send, _) = pair.server.accept_bi().await.unwrap();
            wire::write_message(
                &mut send,
                &terminal::data(TERMINAL_DATA, &first),
                DEFAULT_MESSAGE_LIMIT,
            )
            .await
            .unwrap();
            let result = receive_output_to(
                &mut recv,
                (true, false),
                &mut terminal.modes,
                &mut terminal.offset,
                &mut terminal.display,
                |bytes| {
                    output.extend_from_slice(bytes);
                    pair.server.close(quic::NO_ERROR, b"");
                    Ok(())
                },
                |_| panic!("unexpected stderr"),
            )
            .await;
            assert!(matches!(
                result,
                Err(Received::Stream(StreamError::Lost(_)))
            ));
            assert_eq!(output, b"A");
            let checkpoint = 19 + first.len() as u64;
            assert_eq!(terminal.offset, checkpoint);
            let start = checkpoint + gap;
            terminal
                .attached_again(&Attached {
                    session,
                    attachment: 2,
                    offset: start,
                    modes: Vec::new(),
                })
                .unwrap();

            let pair = Pair::start().await;
            let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
            input.finish().unwrap();
            let (mut send, _) = pair.server.accept_bi().await.unwrap();
            for frame in [
                terminal::data(TERMINAL_DATA, suffix),
                Exit::Code(0).to_message(),
            ] {
                wire::write_message(&mut send, &frame, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap();
            }
            let result = receive_output_to(
                &mut recv,
                (true, false),
                &mut terminal.modes,
                &mut terminal.offset,
                &mut terminal.display,
                |bytes| output.write_all(bytes),
                |_| panic!("unexpected stderr"),
            )
            .await;
            assert!(matches!(result, Ok(Exit::Code(0))));
            let expected = if gap == 0 { continuous } else { fresh_suffix };
            assert_eq!(output, [b"A", expected.as_bytes()].concat());
            assert_eq!(terminal.offset, start + suffix.len() as u64);
        }
    }
}

async fn check_handoff(end: End, expose: bool, native: bool) {
    use crate::files::tests::Pair;
    let pair = Pair::start().await;
    let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
    wire::write_message(&mut input, &terminal::eof(), DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    let (mut send, mut peer_input) = pair.server.accept_bi().await.unwrap();
    wire::read_message(&mut peer_input, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();

    let mut display = if native {
        DisplayOutput::local().unwrap()
    } else {
        DisplayOutput::new(true, true, true)
    };
    // Initial emulator: hidden cursor, non-default G1 designation. G1 is untouched.
    if !native || cfg!(unix) || !expose {
        display.records[0].initial_visibility = expose.then_some(false);
    }
    let mut modes = Modes::new();
    let mut offset = 0;
    let mut output = Vec::new();
    let remote = b"\x1b[?1049h\x1b[?1000;25h\x1b[1mX\x1b[";
    wire::write_message(
        &mut send,
        &terminal::data(TERMINAL_DATA, remote),
        DEFAULT_MESSAGE_LIMIT,
    )
    .await
    .unwrap();
    if end == End::Exit {
        wire::write_message(
            &mut send,
            &Exit::Code(37).to_message(),
            DEFAULT_MESSAGE_LIMIT,
        )
        .await
        .unwrap();
    }
    let (keys, inputs) = mpsc::channel(2);
    let (detach, mut detached) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let sender = tokio::spawn(send_input(
        input,
        LocalInput {
            inputs,
            escape: Escape::new(),
        },
        InputMode {
            cover: false,
            pty: true,
            read_only: false,
        },
        DEFAULT_MESSAGE_LIMIT,
        detach,
        stopped,
    ));
    let received = receive_output_to(
        &mut recv,
        (true, false),
        &mut modes,
        &mut offset,
        &mut display,
        |bytes| {
            output.extend_from_slice(bytes);
            if native {
                console::write_out(bytes)?;
            }
            match end {
                End::Detach => keys.try_send(Input::Data(b"~.".to_vec())).unwrap(),
                End::Loss | End::Resume => pair.server.close(quic::NO_ERROR, b""),
                End::Exit => {}
            }
            Ok(())
        },
        |_| panic!("unexpected stderr"),
    );
    tokio::select! {
        result = received => match end {
            End::Exit => assert!(matches!(result, Ok(Exit::Code(37)))),
            End::Loss | End::Resume => assert!(matches!(result, Err(Received::Stream(StreamError::Lost(_))))),
            End::Detach => panic!("expected local detach"),
        },
        result = &mut detached => { result.unwrap(); assert_eq!(end, End::Detach); }
        () = tokio::time::sleep(Duration::from_secs(5)) => panic!("timed out: {end:?}"),
    }
    let _ = stop.send(());
    sender.await.unwrap();
    assert_eq!(offset, remote.len() as u64);
    assert_eq!(output, &remote[..remote.len() - 2]);
    if end == End::Detach {
        assert!(
            wire::read_message(&mut peer_input, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .is_none()
        );
        assert!(keys.try_send(Input::Data(b"local".to_vec())).is_err());
    }
    if end == End::Resume {
        let session = SessionId([1; 16]);
        let mut terminal = Terminal {
            session,
            mode: InputMode {
                cover: false,
                pty: true,
                read_only: true,
            },
            input: keys,
            display,
            modes,
            offset,
            terminated: Box::pin(std::future::pending()),
        };
        terminal
            .attached_again(&Attached {
                session,
                attachment: 2,
                offset,
                modes: b"\x1b[?25l".to_vec(),
            })
            .unwrap();
        display = terminal.display;
        let pair = Pair::start().await;
        let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
        input.finish().unwrap();
        let (mut send, _) = pair.server.accept_bi().await.unwrap();
        for message in [
            terminal::data(TERMINAL_DATA, b"31mY\x1b["),
            Exit::Code(37).to_message(),
        ] {
            wire::write_message(&mut send, &message, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap();
        }
        let result = receive_output_to(
            &mut recv,
            (true, false),
            &mut terminal.modes,
            &mut offset,
            &mut display,
            |bytes| {
                if native {
                    console::write_out(bytes)?;
                }
                output.write_all(bytes)
            },
            |_| panic!("unexpected stderr"),
        )
        .await;
        assert!(matches!(result, Ok(Exit::Code(37))));
        assert_eq!(output, [remote.as_slice(), b"31mY"].concat());
    }
    let mut cleanup = Vec::new();
    display
        .handoff(
            |bytes| {
                if native {
                    console::write_out(bytes)?;
                }
                cleanup.write_all(bytes)
            },
            |_| panic!("unexpected stderr cleanup"),
        )
        .unwrap();
    // Screen first; no G1 designation, cursor motion, erase or unrelated mode resets.
    let visibility = if expose { b'l' } else { b'h' };
    assert_eq!(
        cleanup,
        [
            b"\x1b[?1049l\x1b[?25".as_slice(),
            &[visibility],
            b"\x1b[?1000l\x1b[0m"
        ]
        .concat()
    );
    assert_eq!(display.render(false, b"31m"), b"31m");
}

// Run in the private terminal owned by the native handoff test.
#[derive(Clone, Copy, PartialEq)]
enum Ownership {
    Continuous,
    Reacquired,
    Redirected,
}

async fn check_same_offset(
    ownership: Ownership,
    change_local: impl Fn(),
    check_local: impl FnOnce(),
) {
    use crate::files::tests::Pair;
    let session = SessionId([1; 16]);
    let (keys, _inputs) = mpsc::channel(1);
    let mut state = Terminal {
        session,
        mode: InputMode {
            cover: false,
            pty: true,
            read_only: true,
        },
        input: keys,
        display: DisplayOutput::acquire(true).unwrap(),
        modes: Modes::new(),
        offset: 0,
        terminated: Box::pin(std::future::pending()),
    };
    assert!(state.display.stdout.is_some());
    let mut delivered = Vec::new();
    for (phase, payload) in [b"A\x1b[".as_slice(), b"0mX"].into_iter().enumerate() {
        let pair = Pair::start().await;
        let (mut send_open, mut recv) = pair.client.open_bi().await.unwrap();
        let open = Open {
            session: Some(session),
            resume: (phase == 1 && ownership != Ownership::Reacquired).then_some(3),
            ..Default::default()
        };
        wire::write_message(&mut send_open, &open.to_message(), DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let (mut send, mut request) = pair.server.accept_bi().await.unwrap();
        let request = wire::read_message(&mut request, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request, open.to_message());
        let header = Attached {
            session,
            attachment: phase as u64 + 1,
            offset: if phase == 0 { 0 } else { 3 },
            modes: if phase == 0 {
                vec![]
            } else {
                b"\x1b[?25l".to_vec()
            },
        };
        wire::write_message(&mut send, &header.to_message(), DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let message = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        let attached = Attached::from_open_reply(&message, &open).unwrap();
        if phase == 1 && ownership != Ownership::Reacquired {
            state.attached_again(&attached).unwrap();
        } else {
            state.offset = attached.offset;
            state
                .display
                .apply_attach_modes(&mut state.modes, &attached.modes, |bytes| {
                    delivered.extend_from_slice(bytes);
                    console::write_out(bytes)
                })
                .unwrap();
        }
        wire::write_message(
            &mut send,
            &terminal::data(TERMINAL_DATA, payload),
            DEFAULT_MESSAGE_LIMIT,
        )
        .await
        .unwrap();
        if phase == 1 {
            wire::write_message(
                &mut send,
                &Exit::Code(0).to_message(),
                DEFAULT_MESSAGE_LIMIT,
            )
            .await
            .unwrap();
        }
        let result = receive_output_to(
            &mut recv,
            (true, false),
            &mut state.modes,
            &mut state.offset,
            &mut state.display,
            |bytes| {
                delivered.extend_from_slice(bytes);
                console::write_out(bytes)?;
                if phase == 0 {
                    pair.server.close(quic::NO_ERROR, b"");
                }
                Ok(())
            },
            |_| panic!("unexpected stderr"),
        )
        .await;
        if phase == 0 {
            assert!(matches!(
                result,
                Err(Received::Stream(StreamError::Lost(_)))
            ));
            assert_eq!(state.offset, 3);
            assert_eq!(delivered, b"A");
            if ownership == Ownership::Reacquired {
                state.display.release().unwrap();
                change_local();
                state.display = DisplayOutput::acquire(true).unwrap();
                state.modes = Modes::new();
            } else if ownership == Ownership::Redirected {
                // Cleanup for this screen must not be written to the new pipe.
                console::write_out(b"\x1b[31m").unwrap();
                state.display.records[0].delivered(b"\x1b[31m");
                change_local();
                assert!(DisplayOutput::local().unwrap().stdout.is_none());
            }
        } else {
            assert!(matches!(result, Ok(Exit::Code(0))));
        }
    }
    assert_eq!(state.offset, 6);
    assert_eq!(
        delivered,
        match ownership {
            Ownership::Reacquired => b"A\x1b[?25l0mX".as_slice(),
            Ownership::Continuous => b"A\x1b[0mX",
            Ownership::Redirected => b"A0mX",
        }
    );
    state.display.release().unwrap();
    check_local();
}

#[test]
fn rj003_native_terminal_handoff() {
    run_native_case("rj003_native_terminal_handoff", false);
}

#[test]
fn rj003_changed_stdout_at_resume() {
    run_native_case("rj003_changed_stdout_at_resume", true);
}

fn run_native_case(name: &str, redirect: bool) {
    // OS modes and standard handles are process-wide. Always use an isolated child.
    use std::process::Command;
    const CHILD: &str = "STPT_RJ003_NATIVE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        native::run(
            |end, expose| runtime.block_on(check_handoff(end, expose, true)),
            &runtime,
            redirect,
        );
        return;
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            &format!("client::restoration_tests::{name}"),
            "--nocapture",
        ])
        .env(CHILD, "1");
    #[cfg(unix)]
    let pty = nix::pty::openpty(None, None).unwrap();
    #[cfg(unix)]
    {
        let stdin = std::fs::File::from(pty.slave);
        command.stdin(stdin.try_clone().unwrap()).stdout(stdin);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}: {} {}",
        result.status,
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[cfg(unix)]
mod native {
    use super::*;
    use nix::sys::termios::*;
    pub(super) fn run(
        mut check: impl FnMut(End, bool),
        runtime: &tokio::runtime::Runtime,
        redirect: bool,
    ) {
        if redirect {
            use std::os::fd::{AsFd, AsRawFd};
            let original = io::stdout().as_fd().try_clone_to_owned().unwrap();
            let (mut read, write) = std::io::pipe().unwrap();
            runtime.block_on(check_same_offset(
                Ownership::Redirected,
                || {
                    // Only this isolated child owns the standard handles.
                    assert_eq!(unsafe { nix::libc::dup2(write.as_raw_fd(), 1) }, 1);
                },
                || {},
            ));
            assert_eq!(unsafe { nix::libc::dup2(original.as_raw_fd(), 1) }, 1);
            drop(write);
            let mut raw = Vec::new();
            std::io::Read::read_to_end(&mut read, &mut raw).unwrap();
            assert_eq!(raw, b"0mX");
            return;
        }
        let input = io::stdin();
        let mut original = tcgetattr(&input).unwrap();
        original.local_flags.remove(LocalFlags::ECHO);
        original.local_flags.insert(LocalFlags::ICANON);
        original.control_chars[SpecialCharacterIndices::VERASE as usize] = 8;
        tcsetattr(&input, SetArg::TCSANOW, &original).unwrap();
        for end in [End::Exit, End::Detach, End::Loss, End::Resume] {
            for expose in [true, false] {
                console::write_out(b"\x1b[?25l\x1b)0\x1b[4h").unwrap();
                check_emulator(false);
                let console = Console::setup(true).unwrap();
                assert!(
                    !tcgetattr(&input)
                        .unwrap()
                        .local_flags
                        .contains(LocalFlags::ICANON)
                );
                check(end, expose);
                drop(console);
                assert_eq!(tcgetattr(&input).unwrap(), original);
                check_emulator(!expose);
            }
        }
        runtime.block_on(check_same_offset(
            Ownership::Continuous,
            || unreachable!(),
            || assert_eq!(tcgetattr(&input).unwrap(), original),
        ));
        let mut changed = original.clone();
        changed.local_flags.insert(LocalFlags::ECHO);
        changed.control_chars[SpecialCharacterIndices::VERASE as usize] = 127;
        runtime.block_on(check_same_offset(
            Ownership::Reacquired,
            || tcsetattr(&input, SetArg::TCSANOW, &changed).unwrap(),
            || assert_eq!(tcgetattr(&input).unwrap(), changed),
        ));
    }

    // Optional independent observer for the private tmux acceptance run.
    fn check_emulator(visible: bool) {
        if std::env::var_os("STPT_RJ003_OBSERVE_TMUX").is_none() {
            return;
        }
        let expected = format!("{} 1 0", u8::from(visible));
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let result = std::process::Command::new("tmux")
                .args([
                    "display-message",
                    "-p",
                    "-t",
                    &std::env::var("TMUX_PANE").unwrap(),
                    "#{cursor_flag} #{insert_flag} #{alternate_on}",
                ])
                .output()
                .unwrap();
            let value = String::from_utf8_lossy(&result.stdout);
            if result.status.success() && value.trim() == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "tmux reported {value:?}, expected {expected}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Console::*;

    pub(super) fn run(
        mut check: impl FnMut(End, bool),
        runtime: &tokio::runtime::Runtime,
        redirect: bool,
    ) {
        let device = |name| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(name)
                .unwrap()
        };
        let input = device("CONIN$");
        let output = device("CONOUT$");
        let (input, output) = (input.as_raw_handle(), output.as_raw_handle());
        let get_mode = |h| {
            let mut value = 0;
            assert_ne!(unsafe { GetConsoleMode(h, &mut value) }, 0);
            value
        };
        // This child owns a private, windowless native console. Keep stderr on a pipe.
        unsafe {
            assert_ne!(SetStdHandle(STD_INPUT_HANDLE, input), 0);
            assert_ne!(SetStdHandle(STD_OUTPUT_HANDLE, output), 0);
            if redirect {
                let (mut read, write) = std::io::pipe().unwrap();
                runtime.block_on(check_same_offset(
                    Ownership::Redirected,
                    || {
                        assert_ne!(SetStdHandle(STD_OUTPUT_HANDLE, write.as_raw_handle()), 0);
                    },
                    || {},
                ));
                assert_ne!(SetStdHandle(STD_OUTPUT_HANDLE, output), 0);
                drop(write);
                let mut raw = Vec::new();
                std::io::Read::read_to_end(&mut read, &mut raw).unwrap();
                assert_eq!(raw, b"0mX");
                return;
            }
            let input_mode = (get_mode(input) | ENABLE_LINE_INPUT) & !ENABLE_ECHO_INPUT;
            let output_mode = get_mode(output) & !ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            assert_ne!(SetConsoleMode(input, input_mode), 0);
            assert_ne!(SetConsoleMode(output, output_mode), 0);
            assert_ne!(SetConsoleOutputCP(437), 0);
            for end in [End::Exit, End::Detach, End::Loss, End::Resume] {
                for expose in [true, false] {
                    let cursor = CONSOLE_CURSOR_INFO {
                        dwSize: 33,
                        bVisible: 0,
                    };
                    assert_ne!(SetConsoleCursorInfo(output, &cursor), 0);
                    assert_ne!(SetConsoleTextAttribute(output, 0x5e), 0);
                    let console = Console::setup(true).unwrap();
                    assert_eq!(GetConsoleOutputCP(), 65001);
                    assert_eq!(get_mode(input) & ENABLE_LINE_INPUT, 0);
                    check(end, expose);
                    assert_eq!(console::cursor_visibility(false), Some(!expose));
                    assert_eq!(console::text_attributes(false), Some(0x5e));
                    drop(console);
                    assert_eq!(get_mode(input), input_mode);
                    assert_eq!(get_mode(output), output_mode);
                    assert_eq!(GetConsoleOutputCP(), 437);
                }
            }
            runtime.block_on(check_same_offset(
                Ownership::Continuous,
                || unreachable!(),
                || assert_eq!(GetConsoleOutputCP(), 437),
            ));
            runtime.block_on(check_same_offset(
                Ownership::Reacquired,
                || {
                    assert_ne!(SetConsoleOutputCP(850), 0);
                    assert_ne!(
                        SetConsoleCursorInfo(
                            output,
                            &CONSOLE_CURSOR_INFO {
                                dwSize: 33,
                                bVisible: 1
                            }
                        ),
                        0
                    );
                },
                || {
                    assert_eq!(GetConsoleOutputCP(), 850);
                    assert_eq!(console::cursor_visibility(false), Some(true));
                },
            ));
        }
    }
}
