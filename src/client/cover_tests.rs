use super::*;
use crate::{cover, files::tests::Pair, session::Event};

#[tokio::test]
async fn rj005_replay_live_and_offset() {
    let pair = Pair::start().await;
    let (mut input, mut recv) = pair.client.open_bi().await.unwrap();
    input.finish().unwrap();
    let (send, _) = pair.server.accept_bi().await.unwrap();
    let (tx, rx) = mpsc::channel(2);
    let mut prefix = vec![b'a'; 253];
    prefix.push(0xe2);
    let replay = vec![(TERMINAL_DATA, prefix.clone().into())];
    tx.send(Event::Output((TERMINAL_DATA, vec![0x82, 0xac].into())))
        .await
        .unwrap();
    tx.send(Event::Exit(Exit::Code(0))).await.unwrap();
    let task = tokio::spawn(crate::attachment::test_output(send, rx, true, replay));
    let mut offset = 9;
    let mut out = Vec::new();
    let result = receive_output_to(
        &mut recv,
        (true, true),
        &mut Modes::new(),
        &mut offset,
        &mut DisplayOutput::new(true, true, true),
        |bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        },
        |_| panic!(),
    )
    .await;
    assert!(matches!(result, Ok(Exit::Code(0))));
    prefix.extend([0x82, 0xac]);
    assert_eq!(out, prefix);
    assert_eq!(offset, 265);
    task.await.unwrap();
}

#[tokio::test]
async fn rj005_input_order_and_migration() {
    let pair = Pair::start().await;
    let (send, _recv) = pair.client.open_bi().await.unwrap();
    let (keys, inputs) = mpsc::channel(4);
    let (detach, detached) = tokio::sync::oneshot::channel();
    let (_stop, stopped) = tokio::sync::oneshot::channel();
    let sender = tokio::spawn(covered_input(
        send,
        LocalInput {
            inputs,
            escape: Escape::new(),
        },
        DEFAULT_MESSAGE_LIMIT,
        detach,
        stopped,
    ));
    let (_send, mut recv) = pair.server.accept_bi().await.unwrap();
    let idle = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert!(cover::data(&idle, true).unwrap().is_empty());
    pair.rebind_client();
    keys.send(Input::Data(vec![b'x'; 255])).await.unwrap();
    keys.send(Input::Resize(DEFAULT_SIZE)).await.unwrap();
    keys.send(Input::Data(b"y\r~.".to_vec())).await.unwrap();
    let mut lengths = Vec::new();
    while let Some(m) = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
    {
        if m.kind == wire::TERMINAL_RESIZE {
            lengths.push(0);
        } else {
            let b = cover::data(&m, true).unwrap();
            if !b.is_empty() {
                lengths.push(b.len());
            }
        }
    }
    assert_eq!(lengths, [254, 1, 0, 2]);
    detached.await.unwrap();
    sender.await.unwrap();
}

/// Compare real QUIC counters in equal idle and synthetic typing windows.
/// No local keyboard or remote shell is involved.
#[tokio::test]
#[ignore = "RJ005 loopback measurement"]
async fn rj005_trace() {
    for covered in [false, true] {
        let pair = Pair::start().await;
        let (mut send, mut recv) = pair.client.open_bi().await.unwrap();
        wire::write_message(&mut send, &terminal::eof(), DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let (peer, mut input) = pair.server.accept_bi().await.unwrap();
        wire::read_message(&mut input, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let (keys, inputs) = mpsc::channel(4);
        let (detach, _detached) = tokio::sync::oneshot::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let sender = tokio::spawn(send_input(
            send,
            LocalInput {
                inputs,
                escape: Escape::new(),
            },
            InputMode {
                pty: true,
                read_only: false,
                cover: covered,
            },
            DEFAULT_MESSAGE_LIMIT,
            detach,
            stopped,
        ));
        let (tx, rx) = mpsc::channel(8);
        let output = tokio::spawn(crate::attachment::test_output(peer, rx, covered, vec![]));
        let echo = tokio::spawn(async move {
            while let Some(m) = wire::read_message(&mut input, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
            {
                let b = cover::data(&m, covered).unwrap();
                if !b.is_empty() {
                    tx.send(Event::Output((TERMINAL_DATA, b.into())))
                        .await
                        .unwrap();
                }
            }
            tx.send(Event::Exit(Exit::Code(0))).await.unwrap();
        });
        let (times, mut replies) = mpsc::channel(16);
        let reader = tokio::spawn(async move {
            while let Some(m) = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
            {
                if m.kind == TERMINAL_EXIT {
                    break;
                }
                for _ in cover::data(&m, covered).unwrap() {
                    times.send(Instant::now()).await.unwrap();
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stats = || [pair.client.stats().udp_tx, pair.server.stats().udp_tx];
        for active in [false, true] {
            let before = stats();
            let start = tokio::time::Instant::now();
            let mut delays = Vec::new();
            let mut windows = [Vec::new(), Vec::new()];
            for ms in [70, 207, 388, 620, 794, 1091, 1311, 1462, 1697, 1850] {
                let scheduled = start + Duration::from_millis(ms);
                tokio::time::sleep_until(scheduled).await;
                let sample = stats();
                if active {
                    let sent = Instant::now();
                    keys.send(Input::Data(vec![b'x'])).await.unwrap();
                    delays.push(
                        timeout(Duration::from_secs(1), replies.recv())
                            .await
                            .unwrap()
                            .unwrap()
                            .duration_since(sent)
                            .as_micros(),
                    );
                }
                tokio::time::sleep_until(scheduled + Duration::from_millis(60)).await;
                let end = stats();
                for i in 0..2 {
                    windows[i].push(end[i].datagrams - sample[i].datagrams);
                }
            }
            tokio::time::sleep_until(start + Duration::from_secs(2)).await;
            let after = stats();
            for i in 0..2 {
                println!("60 ms datagrams {:?}", windows[i]);
                println!(
                    "covered={covered} typing={active} endpoint={i} UDP bytes={} datagrams={}",
                    after[i].bytes - before[i].bytes,
                    after[i].datagrams - before[i].datagrams
                );
            }
            if active {
                println!("echo us {delays:?}");
            }
        }
        stop.send(()).unwrap();
        sender.await.unwrap();
        echo.await.unwrap();
        output.await.unwrap();
        reader.await.unwrap();
    }
}
