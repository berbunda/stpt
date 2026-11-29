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
pub(super) async fn check() {
    #[cfg(windows)]
    let account = std::env::var("USERNAME").unwrap();
    #[cfg(target_os = "linux")]
    let account = nix::unistd::User::from_uid(nix::unistd::geteuid())
        .unwrap()
        .unwrap()
        .name;
    let user = auth::UserKey::generate();
    let conf = common::server_config("rj001-live", "log_level='debug'");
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
    let login = || async {
        let check = tls::ServerKeyCheck::new(tls::Expected {
            stored: None,
            fingerprint: Some(pin),
        });
        let conn = quic::connect(&endpoint, addr, "localhost", check, false)
            .await
            .unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        let hello = msg(
            wire::CLIENT_HELLO,
            vec![Value::Array(vec![Value::Uint(0xff00_0001)])],
        );
        assert_eq!(
            exchange(&mut tx, &mut rx, hello).await.kind,
            wire::SERVER_HELLO
        );
        let signed = user
            .request(&auth::exporter(&conn).unwrap(), &account)
            .to_message();
        assert!(auth::result_from_message(&exchange(&mut tx, &mut rx, signed).await).unwrap());
        (conn, tx, rx)
    };
    let (a, mut ax, mut ar) = login().await;
    list(&mut ax, &mut ar, 17).await;
    let (b, mut bx, mut br) = login().await;
    tokio::join!(list(&mut ax, &mut ar, 81), list(&mut bx, &mut br, 19));
    let pids = loop {
        let pids = server.worker_pids();
        if pids.len() >= 2 {
            break pids;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(pids.len(), 2);
    assert_ne!(pids[0], pids[1]);
    #[cfg(windows)]
    for i in 0..2 {
        windows_denials(pids[i], pids[1 - i], server.pid(), &dir.join("server_key"));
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
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pids[0] as i32),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
    }
    #[cfg(windows)]
    unsafe {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::Threading::*;
        let h = OpenProcess(PROCESS_TERMINATE, 0, pids[0]);
        assert!(!h.is_null());
        let h = OwnedHandle::from_raw_handle(h);
        assert_ne!(TerminateProcess(h.as_raw_handle(), 1), 0);
    }
    assert!(
        matches!(a.closed().await,quinn::ConnectionError::ApplicationClosed(c) if c.error_code==wire::Code::InternalError.varint())
    );
    list(&mut bx, &mut br, 81).await;
    b.close(0u32.into(), b"");
    println!(
        "live Server: same Account, two worker PIDs, independent requests and isolated worker loss"
    );
}

#[cfg(windows)]
fn windows_denials(worker: u32, sibling: u32, server: u32, key: &Path) {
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
        for pid in [sibling, server] {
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
