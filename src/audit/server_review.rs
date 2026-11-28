// Exercised inside server::tests with real QUIC peers.
#[test]
fn rh001_authenticated_event_review() {
    // Isolate the process-wide Server journal from all other tests.
    const NAME: &str = "server::tests::rh001_authenticated_event_review";
    if std::env::var_os("STPT_RH001_REVIEW_CHILD").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("STPT_RH001_REVIEW_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let captured = lines.clone();
    let offline = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let device = offline.clone();
    let fail_result = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_once = fail_result.clone();
    let missing = Arc::new(std::sync::Mutex::new(None));
    let lost_result = missing.clone();
    crate::audit::review_writer(move |line| {
        if line.contains("session.list completed")
            && fail_once.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            *lost_result.lock().unwrap() =
                Some(line.split_ascii_whitespace().nth(3).unwrap().to_owned());
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        if device.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        }
        captured.lock().unwrap().push(line.to_owned());
        Ok(())
    });
    no_hello_times_out();
    failed_attempts_are_uniform_and_limited();
    rg_review::authenticated_forward_rule_survives_terminal_detach_and_session_termination();
    crate::reverse::tests::caller_and_binding_loss_cancel_before_start_and_lost_result_is_unknown();
    let (session, key_a, key_b) = crate::quic::runtime()
        .unwrap()
        .block_on(review_reattach(&offline, &fail_result));
    crate::quic::runtime()
        .unwrap()
        .block_on(crate::files::review_publication(&Default::default()));
    crate::audit::stop();
    let log = lines.lock().unwrap().join("");
    let lost = missing.lock().unwrap().clone().unwrap();
    let left: Vec<_> = log
        .lines()
        .filter(|l| l.split_ascii_whitespace().nth(3) == Some(lost.as_str()))
        .collect();
    assert_eq!(left.len(), 1);
    assert!(left[0].contains("session.list admission"));
    for event in [
        "handshake timeout",
        "authentication refused",
        "authentication accepted",
        "session.create completed",
        "attachment ended",
        "session.terminate completed",
        "forward.dynamic.rule active",
        "forward.dynamic.rule closed",
        "forward.dynamic.flow refused",
        "client.file unknown",
        "client.file peer_approved",
        "audit recovered",
        "history.read refused",
        "session expired",
        "file.write failed",
        "file.write completed",
    ] {
        assert!(log.contains(event), "missing {event}\n{log}");
    }
    let uploads: Vec<_> = log
        .lines()
        .filter(|l| l.contains("file.write"))
        .map(|l| l.split_ascii_whitespace().collect::<Vec<_>>())
        .collect();
    let ids: std::collections::HashSet<_> = uploads.iter().map(|v| v[3]).collect();
    assert_eq!(ids.len(), 2);
    for id in ids {
        let states: Vec<_> = uploads
            .iter()
            .filter(|v| v[3] == id)
            .map(|v| v[5])
            .collect();
        assert!(
            states == ["admission", "accepted", "failed"]
                || states == ["admission", "accepted", "completed"]
        );
    }
    let actor_on = |kind: &str, key: &str| {
        log.lines()
            .any(|line| line.contains(kind) && line.contains(&session) && line.ends_with(key))
    };
    assert!(actor_on("session.create completed", &key_a));
    assert!(actor_on("session.attach completed", &key_b));
    assert!(actor_on("session.terminate completed", &key_b));
    assert!(
        log.lines()
            .filter(|l| l.contains("session expired"))
            .all(|l| l.ends_with("- -"))
    );
    assert!(
        log.lines()
            .filter(|l| l.contains("authentication refused"))
            .all(|l| l.ends_with("- -"))
    );
    assert!(!log.contains("Start-Sleep") && !log.contains("sleep 30") && !log.contains("../alice"));
}
async fn review_reattach(
    offline: &std::sync::atomic::AtomicBool,
    fail_result: &std::sync::atomic::AtomicBool,
) -> (String, String, String) {
    use crate::terminal::{Attached, Command, Open};
    #[cfg(windows)]
    let account = crate::process::Account::current_name().unwrap();
    #[cfg(unix)]
    let account = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    let first = Peer::start_as(Deadlines::DEFAULT, &account).await;
    let _auth = first.authenticated().await;
    let b = Arc::new(UserKey::generate());
    crate::authorized::test_support::keys_file(
        first.keys_dir.as_ref().unwrap(),
        &account,
        &format!(
            "{}\n{}\n",
            first.user.public_key().to_base64(),
            b.public_key().to_base64()
        ),
    );
    let open = Open {
        command: Some(Command::Line(
            if cfg!(windows) {
                "Start-Sleep -Seconds 25"
            } else {
                "sleep 25"
            }
            .into(),
        )),
        ..Default::default()
    };
    async fn attach(p: &Peer, open: &Open) -> (quinn::SendStream, quinn::RecvStream, Attached) {
        let (mut s, mut r) = p.connection.open_bi().await.unwrap();
        wire::write_message(&mut s, &open.to_message(), DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let m = wire::read_message(&mut r, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        (s, r, Attached::from_message(&m).unwrap())
    }
    let (_s, _r, created) = attach(&first, &open).await;
    first.connection.close(Code::NoError.varint(), b"");
    let second = Peer::connect(first.addr, first.server_key.clone(), b.clone(), &account).await;
    let (mut control, mut reply) = second.authenticated().await;
    let (_s, _r, again) = attach(
        &second,
        &Open {
            session: Some(created.session),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(created.session, again.session);
    quic::rebind(&second.endpoint, second.addr).unwrap();
    let term = crate::listing::terminate_request(1, again.session, true);
    wire::write_message(&mut control, &term, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    let res = wire::read_message(&mut reply, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res.field(1).and_then(Value::as_uint), Some(0));
    let (mut exp, mut out, _) = attach(
        &second,
        &Open {
            detach_timeout: Some(0),
            ..open.clone()
        },
    )
    .await;
    exp.finish().unwrap();
    while wire::read_message(&mut out, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .is_some()
    {}
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (_term, _output, live) = attach(&second, &open).await;
    offline.store(true, std::sync::atomic::Ordering::SeqCst);
    let list = crate::listing::list_request(1, None, None);
    wire::write_message(&mut control, &list, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    let res = wire::read_message(&mut reply, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        res.field(1).and_then(Value::as_uint),
        Some(Code::InternalError as u64)
    );
    let term = crate::listing::terminate_request(1, live.session, true);
    wire::write_message(&mut control, &term, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    let res = wire::read_message(&mut reply, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res.field(1).and_then(Value::as_uint), Some(0));
    offline.store(false, std::sync::atomic::Ordering::SeqCst);
    fail_result.store(true, std::sync::atomic::Ordering::SeqCst);
    wire::write_message(&mut control, &list, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    let res = wire::read_message(&mut reply, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res.field(1).and_then(Value::as_uint), Some(0));
    wire::write_message(
        &mut control,
        &Message::new(0x4030, vec![]),
        DEFAULT_MESSAGE_LIMIT,
    )
    .await
    .unwrap();
    assert_eq!(second.closed_with().await, Some(Code::ProtocolViolation));
    (
        created.session.to_string(),
        first.user.public_key().fingerprint().to_string(),
        b.public_key().fingerprint().to_string(),
    )
}
