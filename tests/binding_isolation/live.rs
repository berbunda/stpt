//! Exercise the installed Server role. Both logins use the same key and Account.
use super::*;
use std::path::Path;
async fn exchange(tx: &mut quinn::SendStream, rx: &mut quinn::RecvStream, m: Message) -> Message {
    wire::write_message(tx, &m, wire::DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    wire::read_message(rx, wire::DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap()
}
async fn list(tx: &mut quinn::SendStream, rx: &mut quinn::RecvStream, id: u64) {
    let m = exchange(tx, rx, msg(wire::SESSION_LIST, vec![Value::Uint(id)])).await;
    assert_eq!(m.kind, wire::REQUEST_RESULT);
    assert_eq!(m.field(0), Some(&Value::Uint(id)));
    assert_eq!(m.field(1), Some(&Value::Uint(0)));
}
async fn rule(conn: &quinn::Connection, port: u16) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();
    let target = Value::Array(vec![
        Value::Array(vec![Value::Uint(1), Value::Bytes(vec![127, 0, 0, 1])]),
        Value::Uint(port.into()),
    ]);
    let ready = exchange(
        &mut tx,
        &mut rx,
        msg(
            wire::CHANNEL_OPEN,
            vec![Value::Uint(4), Value::Uint(1), target],
        ),
    )
    .await;
    assert_eq!(
        (ready.kind, ready.field(0)),
        (0x4020, Some(&Value::Uint(0)))
    );
    (tx, rx)
}
async fn flow(conn: &quinn::Connection, id: u64) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut tx, rx) = conn.open_bi().await.unwrap();
    let open = msg(wire::CHANNEL_OPEN, vec![Value::Uint(5), Value::Uint(id)]);
    wire::write_message(&mut tx, &open, wire::DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    (tx, rx)
}
async fn denied_flow(conn: &quinn::Connection, foreign: u64) {
    let (_tx, mut rx) = flow(conn, foreign).await;
    assert!(
        matches!(rx.read(&mut [0;1]).await,Err(quinn::ReadError::Reset(c)) if c==wire::Code::ChannelRejected.varint())
    );
}
async fn own_flow(
    conn: &quinn::Connection,
    id: u64,
    listener: &tokio::net::TcpListener,
    marker: u8,
) -> (Vec<usize>, Vec<usize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut tx, mut rx) = flow(conn, id).await;
    let connected = wire::read_message(&mut rx, wire::DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (connected.kind, connected.field(0)),
        (0x4021, Some(&Value::Uint(0)))
    );
    let (mut target, _) = listener.accept().await.unwrap();
    let mut inbound = Vec::new();
    let mut outbound = Vec::new();
    for sequence in 0..3u8 {
        let bytes = vec![marker ^ sequence; usize::from(marker) * 11 + usize::from(sequence)];
        wire::write_message(
            &mut tx,
            &msg(0x4022, vec![Value::Bytes(bytes.clone())]),
            wire::DEFAULT_MESSAGE_LIMIT,
        )
        .await
        .unwrap();
        let mut received = vec![0; bytes.len()];
        target.read_exact(&mut received).await.unwrap();
        assert_eq!(received, bytes);
        inbound.push(bytes.len());

        let response = vec![!marker ^ sequence; bytes.len() + 37];
        target.write_all(&response).await.unwrap();
        let mut received = Vec::new();
        while received.len() < response.len() {
            let m = wire::read_message(&mut rx, wire::DEFAULT_MESSAGE_LIMIT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(m.kind, 0x4022);
            let Some(Value::Bytes(chunk)) = m.field(0) else {
                panic!("missing flow data")
            };
            assert!(!chunk.is_empty());
            received.extend_from_slice(chunk);
            outbound.push(chunk.len());
        }
        assert_eq!(received, response);
    }
    tx.finish().unwrap();
    assert_eq!(target.read(&mut [0]).await.unwrap(), 0);
    target.shutdown().await.unwrap();
    assert!(
        wire::read_message(&mut rx, wire::DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .is_none()
    );
    (inbound, outbound)
}
type FlowSizes = (Vec<usize>, Vec<usize>);

async fn foreign_channels(a: &quinn::Connection, b: &quinn::Connection) -> (FlowSizes, FlowSizes) {
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rule_a = rule(a, first.local_addr().unwrap().port()).await;
    let id_a = u64::from(rule_a.0.id());
    // This also consumes B's matching stream number, so B's live rule gets a distinct ID.
    denied_flow(b, id_a).await;
    let rule_b = rule(b, second.local_addr().unwrap().port()).await;
    let id_b = u64::from(rule_b.0.id());
    assert_ne!(id_a, id_b);
    tokio::join!(denied_flow(a, id_b), denied_flow(b, id_a));
    // Any stray TCP connect would be first in the listener backlog and fail the marker check.
    tokio::join!(
        own_flow(a, id_a, &first, 0xa1),
        own_flow(b, id_b, &second, 0xb2)
    )
}
pub(super) async fn check() {
    #[cfg(windows)]
    let account = std::env::var("USERNAME").unwrap();
    #[cfg(target_os = "linux")]
    let account = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    let user = auth::UserKey::generate();
    let conf = common::server_config(
        "rj001-live",
        &format!(
            "log_level='trace'\n[forwarding.accounts.'{account}']\nlocal=true\ntargets=[{{network='127.0.0.1/32'}}]"
        ),
    );
    let dir = Path::new(&conf).parent().unwrap();
    let keys = dir.join("authorized_keys").join(&account);
    std::fs::write(&keys, user.public_key().to_base64()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let fp = common::stpt(&["server", "--config", &conf, "--fingerprint"]);
    assert!(fp.status.success(), "{}", common::stderr(&fp));
    let pin = common::stdout(&fp).parse().unwrap();
    let server = common::RunningServer::start(&["--config", &conf, "--listen", "127.0.0.1:0"]);
    let addr = ([127, 0, 0, 1], server.port).into();
    let endpoint = quic::client(addr).unwrap();
    let login = async |replay: Option<Message>| {
        let check = tls::ServerKeyCheck::new(tls::Expected {
            stored: None,
            fingerprint: Some(pin),
        });
        let conn = quic::connect(&endpoint, addr, "localhost", check)
            .await
            .unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        let hello = msg(
            wire::CLIENT_HELLO,
            vec![
                Value::Array(vec![Value::Uint(0xff00_0001)]),
                Value::Map(vec![(
                    Value::Uint(4),
                    Value::Map(vec![
                        (Value::Uint(0), Value::Uint(1)),
                        (Value::Uint(1), Value::Uint(2)),
                        (Value::Uint(2), Value::Uint(4)),
                        (Value::Uint(3), Value::Array(vec![Value::Uint(1)])),
                    ]),
                )]),
            ],
        );
        assert_eq!(
            exchange(&mut tx, &mut rx, hello).await.kind,
            wire::SERVER_HELLO
        );
        if let Some(replay) = replay {
            assert!(!auth::result_from_message(&exchange(&mut tx, &mut rx, replay).await).unwrap());
        }
        let signed = user
            .request(&auth::exporter(&conn).unwrap(), &account)
            .to_message();
        assert!(auth::result_from_message(&exchange(&mut tx, &mut rx, signed).await).unwrap());
        (conn, tx, rx)
    };
    let (a, mut ax, mut ar) = login(None).await;
    list(&mut ax, &mut ar, 17).await;
    let (b, mut bx, mut br) = login(None).await;
    tokio::join!(list(&mut ax, &mut ar, 81), list(&mut bx, &mut br, 19));
    let (flow_a, flow_b) = foreign_channels(&a, &b).await;
    let pids = loop {
        let pids = server.worker_pids("Connection worker ready");
        if pids.len() >= 2 {
            break pids;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(pids.len(), 2);
    assert_ne!(pids[0], pids[1]);
    // Only an IPC round trip emits this event. A transport-side parser bypass would fail.
    let mut opens = server.worker_pids("Connection worker parsed CHANNEL_OPEN");
    while opens.len() < 7 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        opens = server.worker_pids("Connection worker parsed CHANNEL_OPEN");
    }
    assert_eq!(opens.iter().filter(|&&pid| pid == pids[0]).count(), 3);
    assert_eq!(opens.iter().filter(|&&pid| pid == pids[1]).count(), 4);
    for (pid, (incoming, outgoing)) in pids.iter().zip([flow_a, flow_b]) {
        for (direction, expected) in [("decode", incoming), ("encode", outgoing)] {
            let event =
                format!("Connection worker processed Channel data direction=\"{direction}\" size=");
            // Log collection runs independently of QUIC. Wait for the last completed frame.
            assert!(server.wait_for_log(&format!("{event}{} pid={pid}", expected.last().unwrap())));
            assert_eq!(server.worker_data_sizes(&event, *pid), expected);
        }
    }
    let authorities = server.worker_pids("Authorization service ready");
    let [authority] = authorities.as_slice() else {
        panic!("expected one authorization service")
    };
    assert!(!pids.contains(authority));
    assert_ne!(*authority, server.pid());
    #[cfg(windows)]
    for i in 0..2 {
        windows_denials(
            pids[i],
            pids[1 - i],
            server.pid(),
            *authority,
            &dir.join("server_key"),
        );
    }
    #[cfg(target_os = "linux")]
    {
        for pid in &pids {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            for (key, value) in [
                ("PPid", server.pid().to_string()),
                ("Seccomp", "2".into()),
                ("NoNewPrivs", "1".into()),
            ] {
                assert!(status.lines().any(|line| {
                    line.split_once(':')
                        .is_some_and(|(k, v)| k == key && v.trim() == value)
                }));
            }
        }
    }
    terminate(pids[0]);
    assert!(
        matches!(a.closed().await,quinn::ConnectionError::ApplicationClosed(c) if c.error_code==wire::Code::InternalError.varint())
    );
    list(&mut bx, &mut br, 81).await;
    // Existing B retains its login policy. The same key on C now grants no rights.
    std::fs::write(
        &keys,
        format!("allow=none {}\n", user.public_key().to_base64()),
    )
    .unwrap();
    let replay = user
        .request(&auth::exporter(&b).unwrap(), &account)
        .to_message();
    let (c, mut cx, mut cr) = login(Some(replay)).await;
    let mut claimed = msg(wire::SESSION_LIST, vec![Value::Uint(81)]);
    claimed
        .body
        .push((Value::Uint(90), Value::Uint(u16::MAX.into())));
    let result = exchange(&mut cx, &mut cr, claimed).await;
    assert_eq!(result.kind, wire::REQUEST_RESULT);
    assert_eq!(result.field(0), Some(&Value::Uint(81)));
    assert_eq!(
        result.field(1),
        Some(&Value::Uint(wire::Code::ChannelRejected as u64))
    );
    list(&mut bx, &mut br, 81).await;
    denied_flow(&c, 0).await;
    terminate(*authority);
    for conn in [b, c] {
        assert!(
            matches!(conn.closed().await,quinn::ConnectionError::ApplicationClosed(c) if c.error_code==wire::Code::InternalError.varint())
        );
    }

    println!(
        "live Server: same Account, two worker PIDs, foreign flows denied both ways, own TCP targets reached, isolated worker loss, Connection-bound authorization, service loss closes both Connections"
    );
}

fn terminate(pid: u32) {
    #[cfg(target_os = "linux")]
    {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::Threading::*;
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        assert!(!h.is_null());
        let h = OwnedHandle::from_raw_handle(h);
        assert_ne!(TerminateProcess(h.as_raw_handle(), 1), 0);
    }
}

#[cfg(windows)]
fn windows_denials(worker: u32, sibling: u32, server: u32, authority: u32, key: &Path) {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{Foundation::ERROR_ACCESS_DENIED, Security::*, System::Threading::*};
    // Exercise the exact primary token of the live worker on this synchronous test thread.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, worker);
        assert!(!h.is_null());
        let h = OwnedHandle::from_raw_handle(h);
        let mut raw = std::ptr::null_mut();
        assert_ne!(
            OpenProcessToken(h.as_raw_handle(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw),
            0
        );
        let token = OwnedHandle::from_raw_handle(raw);
        assert_ne!(ImpersonateLoggedOnUser(token.as_raw_handle()), 0);
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                assert_ne!(unsafe { RevertToSelf() }, 0);
            }
        }
        let _revert = Revert;
        for pid in [sibling, server, authority] {
            for right in [PROCESS_DUP_HANDLE, PROCESS_VM_READ, 0x40000] {
                let handle = OpenProcess(right, 0, pid);
                assert!(
                    handle.is_null(),
                    "worker could open process {pid}, mask {right:#x}"
                );
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(ERROR_ACCESS_DENIED as i32)
                );
            }
        }
        assert_eq!(
            std::fs::File::open(key).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
