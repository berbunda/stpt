// Native Session leader fixture. The terminal stream is independent of the reporting socket.
#[cfg(windows)]
fn history_shell() -> String {
    let helper = include_str!("stpt_history.ps1");
    format!(
        "{helper}\n{}",
        r#"
[Console]::WriteLine(([char]27 + ']133;A'))
foreach ($flags in @('011','101','110')) {
    if (Send-StptHistoryLine 'private' ($flags[0] -eq '1') ($flags[1] -eq '1') ($flags[2] -eq '1')) {exit 21}
}
if (Send-StptHistoryLine 'private' $true 'false' $true) {exit 21}
$childScript = (Get-Command Send-StptHistoryLine).Definition
$childScript = "function Send-StptHistoryLine { " + $childScript + ' }; if (Send-StptHistoryLine "foreign" $true $true $true) {exit 22}'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
& powershell.exe -NoProfile -EncodedCommand $encoded
if ($LASTEXITCODE) {exit 22}
if (!(Send-StptHistoryLine ("final" + [char]10 + "line" + [char]27) $true $true $true)) {exit 23}
"#
    )
}
#[cfg(target_os = "linux")]
fn history_shell() -> String {
    let script = format!(
        "{}\n{}",
        include_str!("stpt_history.py"),
        r#"
print('\x1b]133;A', flush=True)
assert not report_submitted('private',submitted=True,history_allowed=False,all_input_echoed=True)
assert not report_submitted('mixed',submitted=True,history_allowed=True,all_input_echoed=False)
assert not report_submitted('uncertain')
def send(raw, length):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as ch:
            ch.settimeout(2)
            ch.connect('\0'+os.environ['STPT_HISTORY_ENDPOINT'])
            ch.sendall(struct.pack('>BH',7,length)+raw)
            ok=ch.recv(1)==b'\x01'
            if ok: ch.sendall(b'\0')
            return ok
    except OSError: return False
child=os.fork()
if child==0:
    os._exit(1 if send(b'foreign',7) else 0)
assert os.waitpid(child,0)[1]==0
assert not send(b'\xff',1)
assert not send(b'x'*4097,4097)
line='final\nline\x1b'
accepted=report_submitted(line,submitted=True,history_allowed=True,all_input_echoed=True)
if os.environ['STPT_REVIEW_ROOT']=='1':
    assert accepted
else:
    assert not accepted
    assert send(line.encode(),len(line))
"#
    );
    format!(
        "export STPT_REVIEW_ROOT={}; exec python3 -c '{}'",
        u8::from(nix::unistd::geteuid().is_root()),
        script.replace('\'', "'\\''")
    )
}

async fn history_login(p: &Peer) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut s, mut r) = p.connection.open_bi().await.unwrap();
    let mut offer = ClientHello::ours();
    offer
        .capabilities
        .push((crate::history::CAP, Value::Uint(1)));
    s.write_all(&hello_frame(&offer)).await.unwrap();
    let hello = ServerHello::from_message(
        &wire::read_message(&mut r, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    hello.check(&offer).unwrap();
    assert!(crate::history::selected(&hello.capabilities));
    s.write_all(&p.request(&p.user, &p.account)).await.unwrap();
    assert!(auth_result(&mut r).await);
    (s, r)
}
async fn history_read(
    control: &mut (quinn::SendStream, quinn::RecvStream),
    id: crate::terminal::SessionId,
    after: u64,
) -> Message {
    let m = crate::history::request(11, id, after);
    wire::write_message(&mut control.0, &m, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap();
    wire::read_message(&mut control.1, DEFAULT_MESSAGE_LIMIT)
        .await
        .unwrap()
        .unwrap()
}
#[cfg(any(windows, target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rh003_authenticated_native_history() {
    timeout(
        Duration::from_secs(65),
        history_scenarios(crate::history::Service::review(), None),
    )
    .await
    .expect("history review deadline");
}
#[cfg(any(windows, target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "native production vault, privileged collector on Windows or root Server on Linux, STPT_RH003_CLI"]
async fn rh003_native_vault_and_cli() {
    #[cfg(target_os = "linux")]
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("SUDO_USER").is_ok_and(|u| u != "root")
    );
    let cli = std::env::var_os("STPT_RH003_CLI").expect("path to native stpt binary");
    let h = crate::history::Service::new(crate::history::crypto::Vault::start().unwrap());
    timeout(Duration::from_secs(90), history_scenarios(h, Some(cli)))
        .await
        .unwrap();
}
#[cfg(any(windows, target_os = "linux"))]
async fn history_scenarios(h: Arc<crate::history::Service>, cli: Option<std::ffi::OsString>) {
    use crate::{
        history::{self, Page},
        terminal::{Command, Open, SessionId},
    };
    #[cfg(windows)]
    let owner = crate::process::Account::current_name().unwrap();
    #[cfg(target_os = "linux")]
    let owner = std::env::var("SUDO_USER")
        .ok()
        .filter(|_| nix::unistd::geteuid().is_root())
        .unwrap_or_else(|| {
            nix::unistd::User::from_uid(nix::unistd::geteuid())
                .unwrap()
                .unwrap()
                .name
        });
    let store = Store::with_history(Policy::DEFAULT, Some(h.clone()));
    let make = store.clone();
    let foreign = "rh003-foreign";
    let p = Peer::serve_accounts(&owner, &[foreign], |authorizer| Shared {
        forwarding: Default::default(),
        forward_budget: Default::default(),
        file_workers: crate::files::WorkerPool::new(crate::files::DEFAULT_SERVER_CAP),
        file_resume: Default::default(),
        max_file_size: crate::file_protocol::DEFAULT_MAX_SIZE,
        file_timeout: Duration::from_secs(60),
        max_file_channels: crate::files::DEFAULT_SERVER_CAP,
        deadlines: Deadlines::DEFAULT,
        authorizer,
        store: make,
    })
    .await;
    let user = Arc::new(UserKey::generate());
    crate::authorized::test_support::keys_file(
        p.keys_dir.as_ref().unwrap(),
        foreign,
        &format!("{} other\n", user.public_key().to_base64()),
    );
    let other = Peer::connect(p.addr, p.server_key.clone(), user, foreign).await;
    let mut alice = history_login(&p).await;
    let mut bob = history_login(&other).await;
    let policy = history::Policy {
        read_accounts: [owner.clone(), foreign.into()].into(),
        ..Default::default()
    };
    h.apply(policy.clone());
    let key = crate::authorized::KeyInfo {
        key: p.user.public_key().fingerprint().0,
        label: None,
    };
    let create = |cmd| {
        let store = store.clone();
        let key = key.clone();
        let owner = owner.clone();
        async move {
            store
                .create(
                    &owner,
                    #[cfg(windows)]
                    &crate::windows_security::current_sid_text().unwrap(),
                    key,
                    crate::cbor::Value::Bytes(vec![]),
                    &Open {
                        command: Some(Command::Line(cmd)),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
        }
    };
    let empty = create("echo ordinary".into()).await;
    let empty_page = history_read(&mut alice, empty.id, 0).await;
    assert_eq!(
        history::decode(&empty_page, 0).unwrap().unwrap(),
        (vec![], false)
    );
    let policy = history::Policy {
        disclosed_collect_accounts: [owner.clone()].into(),
        ..policy
    };
    h.apply(policy.clone());
    let session = create(history_shell()).await;
    while session.state() == crate::session::State::Running {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let sid = session.id;
    for after in [None, Some(0), Some(1), Some(u64::MAX)] {
        let mut fields = vec![
            (0, Value::Uint(11)),
            (1, Value::Bytes(sid.0.to_vec())),
            (99, Value::Bool(true)),
        ];
        if let Some(after) = after {
            fields.push((2, Value::Uint(after)));
        }
        let request = Message::new(wire::SESSION_HISTORY, fields);
        wire::write_message(&mut alice.0, &request, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap();
        let read = wire::read_message(&mut alice.1, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.kind, wire::REQUEST_RESULT);
        assert_eq!(read.field(0), Some(&Value::Uint(11)));
        let cursor = after.unwrap_or(0);
        let expected = if cursor == 0 {
            vec![(1, "final\nline\u{1b}")]
        } else {
            vec![]
        };
        assert_eq!(
            history::decode(&read, cursor).unwrap().unwrap(),
            (expected, false)
        );
    }
    let valid_session = Value::Bytes(sid.0.to_vec());
    for (session, cursor) in [
        (None, None),
        (Some(Value::Uint(1)), None),
        (Some(Value::Bytes(vec![0; 15])), None),
        (Some(Value::Bytes(vec![0; 17])), None),
        (Some(valid_session.clone()), Some(Value::Nint(0))),
        (Some(valid_session), Some(Value::Bytes(vec![1]))),
    ] {
        let peer = p.again().await;
        let (mut send, _recv) = history_login(&peer).await;
        let mut fields = vec![(0, Value::Uint(1))];
        if let Some(id) = session {
            fields.push((1, id));
        }
        if let Some(after) = cursor {
            fields.push((2, after));
        }
        wire::write_message(
            &mut send,
            &Message::new(wire::SESSION_HISTORY, fields),
            DEFAULT_MESSAGE_LIMIT,
        )
        .await
        .unwrap();
        assert_eq!(peer.closed_with().await, Some(Code::ProtocolViolation));
    }
    if let Some(cli) = cli {
        let dir = p.keys_dir.as_ref().unwrap();
        let key_path = dir.join("fixture-key.pem");
        let (key, _) =
            ServerKey::load_or_create(&key_path, crate::identity::ServerAlgorithm::MlDsa65)
                .unwrap();
        crate::authorized::test_support::keys_file(
            dir,
            &owner,
            &format!(
                "{} test\n{} cli\n",
                p.user.public_key().to_base64(),
                key.public_key().to_base64()
            ),
        );
        let run = tokio::process::Command::new(cli)
            .arg("history")
            .arg(format!("{}@{}", owner, p.addr))
            .arg(sid.to_string())
            .arg("--identity")
            .arg(&key_path)
            .arg("--fingerprint")
            .arg(p.server_key.fingerprint().to_string())
            .env("APPDATA", dir)
            .env("XDG_CONFIG_HOME", dir)
            .output()
            .await
            .unwrap();
        std::fs::remove_file(key_path).unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(
            String::from_utf8(run.stdout).unwrap().trim_end(),
            r"1 final\nline\u{1b}"
        );
    }
    let denied = control::request_result(11, Code::SessionNotFound);
    assert_eq!(history_read(&mut bob, sid, 0).await, denied);
    assert_eq!(
        history_read(&mut alice, SessionId::generate(), 0).await,
        denied
    );
    let context = crate::requests::Context {
        account: owner.clone(),
        store: store.clone(),
        audit: Default::default(),
        peer_limit: DEFAULT_MESSAGE_LIMIT,
    };
    let prepared = Page::prepare(11, sid, 0, &context).await;
    h.apply(history::Policy::default());
    assert_eq!(history_read(&mut alice, sid, 0).await, denied);
    h.apply(policy);
    async fn release(page: Page) -> Message {
        let pair = crate::files::tests::Pair::start().await;
        let (mut s, mut r) = pair.client.open_bi().await.unwrap();
        s.write_all(b"r").await.unwrap();
        let (mut send, _) = pair.server.accept_bi().await.unwrap();
        page.write(&mut send).await.unwrap();
        wire::read_message(&mut r, DEFAULT_MESSAGE_LIMIT)
            .await
            .unwrap()
            .unwrap()
    }
    assert_eq!(release(prepared).await, denied);
    let restored = crate::requests::Context {
        account: owner.clone(),
        store: Store::with_history(Policy::DEFAULT, Some(h.clone())),
        audit: Default::default(),
        peer_limit: DEFAULT_MESSAGE_LIMIT,
    };
    assert_eq!(
        release(Page::prepare(11, sid, 0, &restored).await).await,
        denied
    );
    let prepared = Page::prepare(11, sid, 0, &context).await;
    h.corrupt_last(sid);
    assert_eq!(
        history_read(&mut alice, sid, 0).await,
        control::request_result(11, Code::InternalError)
    );
    session.terminate(&store, true).await;
    assert_eq!(release(prepared).await, denied);
    assert_eq!(history_read(&mut alice, sid, 0).await, denied);
    empty.terminate(&store, true).await;
    for authenticated in [false, true] {
        let peer = p.again().await;
        let (mut s, _r) = if authenticated {
            peer.authenticated().await
        } else {
            peer.hello().await
        };
        s.write_all(&frame(&history::request(5, sid, 0).encode()))
            .await
            .unwrap();
        assert_eq!(peer.closed_with().await, Some(Code::ProtocolViolation));
    }
}
