// Runs in server::tests so all terminal traffic follows authenticated QUIC.
#[test]
fn rh002_native_terminal_review() {
    const NAME: &str = "server::tests::rh002_native_terminal_review";
    if std::env::var_os("STPT_RH002_CHILD").is_none() {
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env("STPT_RH002_CHILD", "1")
                .status()
                .unwrap()
                .success()
        );
        return;
    }
    crate::quic::runtime().unwrap().block_on(async {
        timeout(Duration::from_secs(50), recording_scenarios())
            .await
            .expect("RH002 deadline")
    });
}
async fn recording_scenarios() {
    use crate::terminal::{self, Attached, Command, Open, Size};
    use crate::wire::{TERMINAL_DATA, TERMINAL_EXIT, TERMINAL_STDERR};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    #[cfg(windows)]
    let account = crate::process::Account::current_name().unwrap();
    #[cfg(unix)]
    let account = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    let active = Arc::new(AtomicBool::new(false));
    let flag = active.clone();
    let owner = account.clone();
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = lines.clone();
    let (entered, stalled) = mpsc::channel();
    let (resume, gate) = mpsc::channel();
    let recorder = crate::audit::recording::review(
        move || {
            if flag.load(Ordering::Acquire) {
                [owner.clone()].into()
            } else {
                Default::default()
            }
        },
        move |line| {
            if line.contains("HOLD-WRITER") {
                entered.send(()).unwrap();
                gate.recv_timeout(Duration::from_secs(8)).unwrap();
            }
            if line != "tick\n" {
                log.lock().unwrap().push(line.into());
            }
            Ok(())
        },
    );
    async fn attach(p: &Peer, open: Open) -> (quinn::SendStream, quinn::RecvStream, Attached) {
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
    async fn through(r: &mut quinn::RecvStream, marker: &[u8]) {
        let mut output = Vec::new();
        loop {
            let m = wire::read_message(r, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(m.kind, TERMINAL_DATA | TERMINAL_STDERR),
                "expected {:?}, got {}",
                marker,
                m.kind
            );
            output.extend_from_slice(terminal::data_of(&m).unwrap());
            if output.windows(marker.len()).any(|w| w == marker) {
                return;
            }
        }
    }
    async fn send(s: &mut quinn::SendStream, data: &[u8]) {
        wire::write_message(
            s,
            &terminal::data(TERMINAL_DATA, data),
            DEFAULT_MESSAGE_LIMIT,
        )
        .await
        .unwrap();
    }
    async fn ended(r: &mut quinn::RecvStream) {
        loop {
            let m = wire::read_message(r, DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            if m.kind == TERMINAL_EXIT {
                break;
            }
            assert!(matches!(m.kind, TERMINAL_DATA | TERMINAL_STDERR));
        }
    }
    let p = Peer::start_as(Deadlines::DEFAULT, &account).await;
    let _control = p.authenticated().await;
    let script = if cfg!(windows) {
        "[Console]::WriteLine('OLD-OUTPUT'); $null=[Console]::ReadLine(); [Console]::WriteLine('SHARED-OUTPUT'); $null=[Console]::ReadLine(); Start-Sleep -Milliseconds 900; [Console]::Error.WriteLine(('FINAL-SECRET'+[char]27+'[2J'))"
    } else {
        "printf 'OLD-OUTPUT\n'; read -r x; printf 'SHARED-OUTPUT\n'; read -r x; sleep 1; printf 'FINAL-SECRET\\033[2J\n' >&2"
    };
    let (mut s, mut r, created) = attach(
        &p,
        Open {
            command: Some(Command::Line(script.into())),
            ..Default::default()
        },
    )
    .await;
    through(&mut r, b"OLD-OUTPUT").await;
    active.store(true, Ordering::Release);
    while !recorder.permits(&account) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let other = Peer::connect(p.addr, p.server_key.clone(), p.user.clone(), &account).await;
    let _other_control = other.authenticated().await;
    let (mut second, mut reader, _) = attach(
        &other,
        Open {
            session: Some(created.session),
            read_only: Some(true),
            ..Default::default()
        },
    )
    .await;
    send(&mut s, b"PRIVATE-STDIN\n").await;
    through(&mut r, b"SHARED-OUTPUT").await;
    through(&mut reader, b"SHARED-OUTPUT").await;
    send(&mut second, b"READONLY-SECRET\n").await;
    assert_eq!(other.closed_with().await, Some(Code::ProtocolViolation));
    send(&mut s, b"OTHER-PRIVATE\n").await;
    s.finish().unwrap();
    quic::rebind(&p.endpoint, p.addr).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (_resumed, mut replay, _) = attach(
        &p,
        Open {
            session: Some(created.session),
            resume: Some(0),
            ..Default::default()
        },
    )
    .await;
    ended(&mut replay).await;
    let script = if cfg!(windows) {
        "[Console]::Error.WriteLine('PTY-FINAL')"
    } else {
        "printf 'PTY-FINAL\n' >&2"
    };
    let (_s, mut r, _) = attach(
        &p,
        Open {
            command: Some(Command::Line(script.into())),
            term: Some("xterm".into()),
            size: Some(Size {
                columns: 80,
                rows: 24,
                width: 0,
                height: 0,
            }),
            ..Default::default()
        },
    )
    .await;
    ended(&mut r).await;
    // Exercise two writable Attachments at successive native PTY reads.
    crate::audit::recording::SHORT_WRITE
        .set(tokio::sync::Notify::new())
        .unwrap();
    let interactive = if cfg!(windows) {
        "[Console]::WriteLine('FIRST-READ'); $null=[Console]::ReadKey($true); [Console]::WriteLine('SECOND-READ'); $null=[Console]::ReadKey($false); [Console]::WriteLine('THIRD-READ'); $null=[Console]::ReadKey($false); [Console]::WriteLine('INPUT-DONE')"
    } else {
        "stty -echo -icanon min 1; printf 'FIRST-READ'; dd bs=1 count=1 of=/dev/null 2>/dev/null; stty echo; printf 'SECOND-READ'; dd bs=1 count=1 of=/dev/null 2>/dev/null; printf 'THIRD-READ'; dd bs=1 count=1 of=/dev/null 2>/dev/null; printf 'INPUT-DONE'"
    };
    let (mut primary, mut display, target) = attach(
        &p,
        Open {
            command: Some(Command::Line(interactive.into())),
            term: Some("xterm".into()),
            size: Some(Size {
                columns: 80,
                rows: 24,
                width: 0,
                height: 0,
            }),
            ..Default::default()
        },
    )
    .await;
    through(&mut display, b"FIRST-READ").await;
    let writer_peer = Peer::connect(p.addr, p.server_key.clone(), p.user.clone(), &account).await;
    let _writer_control = writer_peer.authenticated().await;
    let (mut writable, _display, _) = attach(
        &writer_peer,
        Open {
            session: Some(target.session),
            ..Default::default()
        },
    )
    .await;
    send(&mut primary, b"xy").await;
    through(&mut display, b"SECOND-READ").await;
    send(&mut writable, b"z").await;
    through(&mut display, b"THIRD-READ").await;
    crate::audit::recording::SHORT_WRITE
        .get()
        .unwrap()
        .notify_one();
    through(&mut display, b"INPUT-DONE").await;
    ended(&mut display).await;
    let id = created.session;
    let inject = |data: &'static [u8]| {
        crate::audit::recording::output(&account, id, false, &(TERMINAL_DATA, Arc::from(data)))
    };
    inject(b"HOLD-WRITER");
    stalled.recv_timeout(Duration::from_secs(5)).unwrap();
    for _ in 0..67 {
        inject(b"LOST-OR-REVOKED");
    }
    let pressure = if cfg!(windows) {
        "[Console]::WriteLine('LIVE-UNDER-PRESSURE')"
    } else {
        "printf LIVE-UNDER-PRESSURE"
    };
    let (_s, mut live, _) = attach(
        &p,
        Open {
            command: Some(Command::Line(pressure.into())),
            ..Default::default()
        },
    )
    .await;
    through(&mut live, b"LIVE-UNDER-PRESSURE").await;
    ended(&mut live).await;
    active.store(false, Ordering::Release);

    while recorder.permits(&account) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    inject(b"DISABLED");
    active.store(true, Ordering::Release);
    while !recorder.permits(&account) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    resume.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    inject(b"AFTER-ENABLE");
    drop(recorder);
    let log = lines.lock().unwrap().join("");
    assert!(
        log.lines()
            .all(|l| l.starts_with("gap ") || l.contains(" out ")),
        "{log}"
    );
    for omitted in [
        "OLD-OUTPUT",
        "PRIVATE",
        "READONLY",
        "LOST-OR-REVOKED",
        "DISABLED",
    ] {
        assert!(!log.contains(omitted), "{log}");
    }
    for once in ["SHARED-OUTPUT", "FINAL-SECRET", "PTY-FINAL", "AFTER-ENABLE"] {
        assert_eq!(log.matches(once).count(), 1, "{log}");
    }
    assert!(log.contains("out stderr FINAL-SECRET%1B[2J"), "{log}");
    assert!(
        log.lines()
            .any(|l| l.contains(" out pty ") && l.contains("PTY-FINAL")),
        "{log}"
    );
    assert!(
        log.lines().any(|l| l.starts_with("gap ")
            && l.split_whitespace()
                .last()
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 4),
        "{log}"
    );
}
