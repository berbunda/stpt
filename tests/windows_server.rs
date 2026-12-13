//! Native Windows Server, ConPTY and process-tree integration.
#![cfg(windows)]
#![allow(dead_code)]
#[path = "../src/auth.rs"]
mod auth;
#[path = "../src/cbor.rs"]
mod cbor;
mod common;
#[path = "../src/control.rs"]
mod control;
#[path = "../src/file_protocol.rs"]
mod file_protocol;
#[path = "../src/identity.rs"]
mod identity;
#[path = "../src/pki.rs"]
mod pki;
#[path = "../src/quic.rs"]
mod quic;
#[path = "../src/terminal.rs"]
mod terminal;
#[path = "../src/tls.rs"]
mod tls;
use common::windows_security;
#[path = "../src/wire.rs"]
mod wire;
mod hello {
    pub const AUTH_PUBLICKEY_ML_DSA: u64 = 4;
}
use cbor::Value;
use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use wire::Message;

#[test]
#[ignore = "launched under the transport Account by tls_signer_windows.ps1"]
fn transport_account_key_access() {
    let sid = windows_security::current_sid_text().unwrap();
    assert_eq!(sid, std::env::var("STPT_TEST_TRANSPORT_SID").unwrap());
    drop(std::fs::File::open("server.toml").unwrap());
    let error = std::fs::File::open("private/server_key").unwrap_err();
    assert_eq!(error.raw_os_error(), Some(5));
    println!("transport={sid} key-open=ERROR_ACCESS_DENIED");
}

struct Setup {
    server: RunningServer,
    home: PathBuf,
    config: String,
    account: String,
    fp: String,
    destination: String,
}
impl Setup {
    fn new(name: &str) -> Self {
        Self::with_config(name, "")
    }
    fn with_config(name: &str, extra: &str) -> Self {
        let config = server_config(name, extra);
        let fp = stdout(&stpt(&["server", "--fingerprint", "--config", &config]));
        let mut user = vec![0u16; 257];
        let mut length = user.len() as u32;
        assert_ne!(
            unsafe {
                windows_sys::Win32::System::WindowsProgramming::GetUserNameW(
                    user.as_mut_ptr(),
                    &mut length,
                )
            },
            0
        );
        let account = String::from_utf16(&user[..length as usize - 1]).unwrap();
        std::fs::write(
            Path::new(&config)
                .with_file_name("authorized_keys")
                .join(&account),
            format!("{TEST_USER_KEY_LINE}\n"),
        )
        .unwrap();
        let home = dir(&format!("{name}-home"));
        user_key(&home);
        let server = RunningServer::start(&["--listen", "127.0.0.1:0", "--config", &config]);
        let destination = format!("{account}@127.0.0.1:{}", server.port);
        Self {
            server,
            home,
            config,
            account,
            fp,
            destination,
        }
    }
    fn fs(&self, command: &str, args: &[&str]) -> std::process::Output {
        let mut a = vec!["fs", command, &self.destination, "--fingerprint", &self.fp];
        a.extend_from_slice(args);
        stpt_in(&self.home, &a)
    }
    fn ok(&self, command: &str, args: &[&str]) -> String {
        let out = self.fs(command, args);
        assert!(out.status.success(), "{command} {args:?}: {}", stderr(&out));
        stdout(&out)
    }
    fn exec(&self, argv: &[&str]) -> std::process::Output {
        let mut args = vec!["exec", &self.destination, "--fingerprint", &self.fp];
        args.extend_from_slice(argv);
        stpt_in(&self.home, &args)
    }
    fn probe(&self) -> PathBuf {
        let source = Path::new(&self.config).with_file_name("probe.rs");
        std::fs::write(&source,r#"fn main(){let args:Vec<_>=std::env::args().skip(1).collect();if args.first().map(String::as_str)==Some("tree"){let child=std::process::Command::new(std::env::current_exe().unwrap()).arg("wait").spawn().unwrap();std::fs::write(&args[1],child.id().to_string()).unwrap();println!("tree-ready");loop{std::thread::sleep(std::time::Duration::from_secs(1));}}if args.first().map(String::as_str)==Some("wait"){loop{std::thread::sleep(std::time::Duration::from_secs(1));}}println!("{:?}",args);eprintln!("probe-stderr");std::process::exit(17);}"#).unwrap();
        let exe = source.with_extension("exe");
        let out = Command::new("rustc")
            .arg(&source)
            .arg("-o")
            .arg(&exe)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        exe
    }
}
#[test]
fn keygen_to_authenticated_exec() {
    let setup = Setup::new("win-keygen-login");
    let home = dir("win-generated-identity");
    let generate = || stpt_in(&home, &["keygen", "--label", "рабочий ключ"]);
    let result = generate();
    assert!(result.status.success(), "{}", stderr(&result));
    let public = stdout(&result);
    assert_eq!(public.lines().count(), 1);
    assert!(public.ends_with(" рабочий ключ"));
    assert!(!generate().status.success());

    let login = || {
        stpt_in(
            &home,
            &[
                "exec",
                &setup.destination,
                "--fingerprint",
                &setup.fp,
                "--",
                "cmd.exe",
                "/d",
                "/c",
                "echo generated-key-login",
            ],
        )
    };
    assert!(stderr(&login()).contains("did not accept the key"));
    let file = Path::new(&setup.config)
        .with_file_name("authorized_keys")
        .join(&setup.account);
    std::fs::write(file, result.stdout).unwrap();
    let out = login();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "generated-key-login");
}

struct Raw {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}
impl Raw {
    async fn login(s: &Setup) -> Self {
        Self::login_as(
            s.server.port,
            &s.fp,
            &s.account,
            &s.home.join("stpt/id_ml_dsa"),
        )
        .await
    }

    async fn login_as(port: u16, fingerprint: &str, account: &str, key_path: &Path) -> Self {
        Self::login_profile(port, fingerprint, account, key_path, false).await
    }

    async fn login_profile(
        port: u16,
        fingerprint: &str,
        account: &str,
        key_path: &Path,
        cover: bool,
    ) -> Self {
        let address = ([127, 0, 0, 1], port).into();
        let endpoint = quic::client(address).unwrap();
        let check = tls::ServerKeyCheck::new(tls::Expected {
            stored: None,
            fingerprint: Some(fingerprint.parse().unwrap()),
        });
        let connection = quic::connect(&endpoint, address, "localhost", check)
            .await
            .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let hello = Message::new(
            wire::CLIENT_HELLO,
            vec![
                (0, Value::Array(vec![Value::Uint(0xff000001)])),
                (
                    1,
                    if cover {
                        Value::Map(vec![(Value::Uint(6), Value::Bool(true))])
                    } else {
                        Value::Map(vec![(
                            Value::Uint(1),
                            Value::Map(vec![
                                (Value::Uint(0), Value::Uint(1)),
                                (Value::Uint(1), Value::Uint(8)),
                            ]),
                        )])
                    },
                ),
            ],
        );
        wire::write_message(&mut send, &hello, 65535).await.unwrap();
        assert_eq!(
            wire::read_message(&mut recv, 65535)
                .await
                .unwrap()
                .unwrap()
                .kind,
            wire::SERVER_HELLO
        );
        let key = auth::UserKey::load(key_path).unwrap();
        wire::write_message(
            &mut send,
            &key.request(&auth::exporter(&connection).unwrap(), account)
                .to_message(),
            65535,
        )
        .await
        .unwrap();
        assert!(
            auth::result_from_message(
                &wire::read_message(&mut recv, 65535).await.unwrap().unwrap()
            )
            .unwrap()
        );
        Self {
            endpoint,
            connection,
            send,
            recv,
        }
    }
    async fn file(&self, q: &Message) -> (quinn::SendStream, quinn::RecvStream, Message) {
        let (mut send, mut recv) = self.connection.open_bi().await.unwrap();
        wire::write_message(
            &mut send,
            &Message::new(wire::CHANNEL_OPEN, vec![(0, Value::Uint(2))]),
            65535,
        )
        .await
        .unwrap();
        assert_eq!(
            wire::read_message(&mut recv, 65535)
                .await
                .unwrap()
                .unwrap()
                .kind,
            wire::FILES_READY
        );
        wire::write_message(&mut send, q, 65535).await.unwrap();
        let first = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
        (send, recv, first)
    }
    async fn open(
        &self,
        open: terminal::Open,
    ) -> (quinn::SendStream, quinn::RecvStream, terminal::Attached) {
        let (mut send, mut recv) = self.connection.open_bi().await.unwrap();
        wire::write_message(&mut send, &open.to_message(), 65535)
            .await
            .unwrap();
        let m = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
        assert_eq!(m.kind, wire::TERMINAL_ATTACHED);
        let a = terminal::Attached::from_message(&m).unwrap();
        (send, recv, a)
    }
    async fn close(self) {
        self.connection.close(wire::Code::NoError.varint(), b"");
        self.endpoint.wait_idle().await;
    }
}
async fn read_until(recv: &mut quinn::RecvStream, needle: &str) -> Vec<u8> {
    let mut output = Vec::new();
    while !String::from_utf8_lossy(&output).contains(needle) {
        let m = wire::read_message(recv, 65535).await.unwrap().unwrap();
        assert!(
            m.kind == wire::TERMINAL_DATA || m.kind == wire::TERMINAL_STDERR,
            "{m:?}"
        );
        output.extend_from_slice(terminal::data_of(&m).unwrap());
    }
    output
}
#[test]
fn windows_exec_preserves_argv_stdout_stderr_and_exit() {
    let s = Setup::new("win-exec");
    let exe = s.probe();
    let args = [
        "",
        "hello space",
        "a'b",
        "\"quoted\"",
        "& $() %PATH% | >",
        "東京",
        "trailing\\",
        "line\nnext",
    ];
    let mut command = vec!["--no-shell", exe.to_str().unwrap()];
    command.extend(args);
    let out = s.exec(&command);
    assert_eq!(out.status.code(), Some(17), "{}", stderr(&out));
    assert_eq!(stdout(&out), format!("{args:?}"));
    assert_eq!(stderr(&out), "probe-stderr");
    let batch = Path::new(&s.config).with_file_name("explicit.cmd");
    std::fs::write(&batch, "@echo batch-executed\r\n").unwrap();
    let rejected = s.exec(&["--no-shell", batch.to_str().unwrap()]);
    assert_eq!(rejected.status.code(), Some(255));
    assert!(stderr(&rejected).contains("batch files require an explicit shell"));
    let out = s.exec(&["Write-Output 'shell-ready'; exit 23"]);
    assert_eq!(out.status.code(), Some(23), "{}", stderr(&out));
    assert!(stdout(&out).contains("shell-ready"));
    let foreign = format!("not-the-account@127.0.0.1:{}", s.server.port);
    let out = stpt_in(
        &s.home,
        &[
            "exec",
            &foreign,
            "--fingerprint",
            &s.fp,
            "Write-Output denied",
        ],
    );
    assert_eq!(out.status.code(), Some(255));
    let out = stpt_in(
        &s.home,
        &["fs", "stat", &s.destination, "--fingerprint", &s.fp, r"C:\"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "directory\t-");
}
#[test]
fn invalid_pipe_input_closes_connection() {
    let setup = Setup::new("win-invalid-pipe-input");
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let resize = terminal::Size {
                columns: 132,
                rows: 40,
                width: 0,
                height: 0,
            }
            .resize_message();
            for message in [
                terminal::data(wire::TERMINAL_DATA, &[0xff]),
                terminal::data(wire::TERMINAL_STDERR, &[0xff]),
                resize,
                terminal::signal(8),
                terminal::signal(15),
                terminal::Exit::Code(17).to_message(),
                Message::new(wire::TERMINAL_SIGNAL, vec![(0, Value::Text("1".into()))]),
            ] {
                let client = Raw::login(&setup).await;
                let open = terminal::Open {
                    command: Some(terminal::Command::Line("Start-Sleep -Seconds 30".into())),
                    ..Default::default()
                };
                let (mut send, _recv, _) = client.open(open).await;
                if message.kind == wire::TERMINAL_DATA {
                    wire::write_message(&mut send, &terminal::eof(), wire::DEFAULT_MESSAGE_LIMIT)
                        .await
                        .unwrap();
                }
                wire::write_message(&mut send, &message, wire::DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap();
                let quinn::ConnectionError::ApplicationClosed(close) =
                    client.connection.closed().await
                else {
                    panic!("expected application close for invalid pipe input");
                };
                assert_eq!(close.error_code, wire::Code::ProtocolViolation.varint());
            }
        })
        .await
        .unwrap();
    });
}

#[test]
fn terminal_eof_closes_only_pipe_input() {
    let setup = Setup::new("win-pipe-eof");
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let client = Raw::login(&setup).await;
            let open = terminal::Open {
                command: Some(terminal::Command::Line(
                    "$v=[Console]::In.ReadToEnd(); [Console]::Write('after-eof:'+$v); exit 17"
                        .into(),
                )),
                ..Default::default()
            };
            let (mut send, mut recv, _) = client.open(open).await;
            for message in [terminal::data(wire::TERMINAL_DATA, b"abc"), terminal::eof()] {
                wire::write_message(&mut send, &message, wire::DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap();
            }
            let mut out = Vec::new();
            loop {
                let frame = wire::read_message(&mut recv, wire::DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .unwrap();
                if frame.kind == wire::TERMINAL_EXIT {
                    assert_eq!(
                        terminal::Exit::from_message(&frame).unwrap(),
                        terminal::Exit::Code(17)
                    );
                    break;
                }
                assert_eq!(frame.kind, wire::TERMINAL_DATA);
                out.extend_from_slice(terminal::data_of(&frame).unwrap());
            }
            assert_eq!(out, b"after-eof:abc");
            assert!(
                wire::read_message(&mut recv, wire::DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap()
                    .is_none()
            );
            send.finish().unwrap();
            client.close().await;
        })
        .await
        .unwrap();
    });
}

#[test]
fn terminal_eof_on_conpty_or_twice_closes_connection() {
    let setup = Setup::new("win-invalid-eof");
    quic::runtime().unwrap().block_on(async {
        for pty in [true, false] {
            tokio::time::timeout(Duration::from_secs(15), async {
                let client = Raw::login(&setup).await;
                let open = terminal::Open {
                    command: Some(terminal::Command::Line("Start-Sleep -Seconds 30".into())),
                    term: pty.then(|| "xterm".into()),
                    size: pty.then_some(terminal::Size {
                        columns: 80,
                        rows: 24,
                        width: 0,
                        height: 0,
                    }),
                    ..Default::default()
                };
                let (mut send, _recv, _) = client.open(open).await;
                wire::write_message(&mut send, &terminal::eof(), wire::DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap();
                if !pty {
                    wire::write_message(&mut send, &terminal::eof(), wire::DEFAULT_MESSAGE_LIMIT)
                        .await
                        .unwrap();
                }
                let quinn::ConnectionError::ApplicationClosed(close) =
                    client.connection.closed().await
                else {
                    panic!("expected application close, PTY={pty}");
                };
                assert_eq!(close.error_code, wire::Code::ProtocolViolation.varint());
            })
            .await
            .unwrap();
        }
    });
}

#[test]
fn conpty_input_resize_and_exit_over_authenticated_quic() {
    let s = Setup::new("win-conpty");
    quic::runtime().unwrap().block_on(async{
        tokio::time::timeout(Duration::from_secs(20),async{
            let client=Raw::login(&s).await;
            let open=terminal::Open{command:Some(terminal::Command::Line("Write-Output 'conpty-ready'; $value=Read-Host; Write-Output ('got-'+$value); Write-Output ('size='+[Console]::WindowWidth+'x'+[Console]::WindowHeight); exit 19".into())),term:Some("xterm-256color".into()),size:Some(terminal::Size{columns:80,rows:24,width:0,height:0}),..Default::default()};
            let(send,mut recv,attached)=client.open(open).await;
            assert_eq!(attached.offset, 0);
            let initial = read_until(&mut recv,"conpty-ready").await;
            drop(send);drop(recv);client.close().await;
            let client=Raw::login(&s).await;
            let(mut send,mut recv,again)=client.open(terminal::Open{session:Some(attached.session),takeover:Some(true),..Default::default()}).await;
            assert_eq!(again.session, attached.session);
            assert_ne!(again.attachment, attached.attachment);
            let replay = read_until(&mut recv,"conpty-ready").await;
            let marker = b"conpty-ready";
            let position = |bytes: &[u8]| bytes.windows(marker.len()).position(|w| w == marker).unwrap() as u64;
            assert_eq!(again.offset + position(&replay), position(&initial));
            wire::write_message(&mut send,&terminal::Size{columns:132,rows:40,width:0,height:0}.resize_message(),65535).await.unwrap();
            wire::write_message(&mut send,&terminal::data(wire::TERMINAL_DATA,"значение東京\r".as_bytes()),65535).await.unwrap();let mut output=Vec::new();
            loop{let m=wire::read_message(&mut recv,65535).await.unwrap().unwrap();if m.kind==wire::TERMINAL_EXIT{assert_eq!(terminal::Exit::from_message(&m).unwrap(),terminal::Exit::Code(19));break;}output.extend_from_slice(terminal::data_of(&m).unwrap());}
            let output=String::from_utf8_lossy(&output);assert!(output.contains("got-значение東京"),"{output}");assert!(output.contains("size=132x40"),"{output}");send.finish().unwrap();client.close().await;
        }).await.unwrap();
    });
}
/// Uses one provisioned Server and two independently authorized Windows identities.
/// The command reads back its real token SID before reporting a successful creation.
#[test]
#[ignore = "requires a Windows Server with two provisioned Session accounts"]
fn two_windows_accounts_cannot_attach_to_each_others_retained_sessions() {
    two_account_reconnect(false, None);
}

#[test]
#[ignore = "requires a Windows Server with two provisioned S4U accounts"]
fn two_s4u_accounts_reconnect_to_their_own_conpty_sessions() {
    two_account_reconnect(true, None);
}

#[test]
#[ignore = "terminates the dedicated S4U fixture supervisor"]
fn supervisor_loss_with_two_sessions_and_suspended_transport() {
    two_account_reconnect(true, Some("supervisor"));
}

#[test]
#[ignore = "terminates one Session broker in a dedicated S4U fixture"]
fn s4u_session_broker_loss() {
    two_account_reconnect(true, Some("broker"));
}

#[test]
#[ignore = "terminates the authorization service in a dedicated S4U fixture"]
fn s4u_authorization_service_loss() {
    two_account_reconnect(true, Some("authorization"));
}

#[test]
#[ignore = "requires session_accounts_windows.ps1 -AccountAccess"]
fn s4u_account_service_access() {
    let env = |name| std::env::var(name).unwrap();
    let port = env("STPT_TEST_PORT").parse().unwrap();
    let pid: u32 = env("STPT_TEST_AUTH_PID").parse().unwrap();
    let expected_sid = env("STPT_TEST_OWNER_SID");
    let script = format!(
        "$target={pid}\n{}",
        include_str!("account_process_windows.ps1")
    );
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            let client = Raw::login_as(
                port,
                &env("STPT_TEST_FINGERPRINT"),
                &env("STPT_TEST_OWNER"),
                Path::new(&env("STPT_TEST_OWNER_KEY")),
            )
            .await;
            let (_send, mut recv, _) = client
                .open(terminal::Open {
                    command: Some(terminal::Command::Line(script)),
                    term: Some("xterm".into()),
                    size: Some(terminal::Size {
                        columns: 160,
                        rows: 30,
                        width: 0,
                        height: 0,
                    }),
                    ..Default::default()
                })
                .await;
            let bytes = read_until(&mut recv, "access-probe-finished").await;
            let output = String::from_utf8_lossy(&bytes);
            for right in [4096, 16, 64, 1] {
                let prefix = format!("sid={expected_sid} pid={pid} right={right} win32=");
                let (_, tail) = output
                    .split_once(&prefix)
                    .unwrap_or_else(|| panic!("{output}"));
                let code = tail.split(|c: char| !c.is_ascii_digit()).next().unwrap();
                eprintln!("{prefix}{code}");
                assert!(code == "5" || (right == 4096 && code == "0"), "{output}");
            }
            client.close().await;
        })
        .await
        .unwrap()
    });
}

fn two_account_reconnect(pty: bool, fault: Option<&str>) {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let port = env("STPT_TEST_PORT").parse().unwrap();
    let fingerprint = env("STPT_TEST_FINGERPRINT");
    let users = [env("STPT_TEST_OWNER"), env("STPT_TEST_FOREIGN")];
    let sids = [env("STPT_TEST_OWNER_SID"), env("STPT_TEST_FOREIGN_SID")];
    let keys = [env("STPT_TEST_OWNER_KEY"), env("STPT_TEST_FOREIGN_KEY")];
    assert_ne!(sids[0], sids[1]);
    let login =
        async |i: usize| Raw::login_as(port, &fingerprint, &users[i], Path::new(&keys[i])).await;
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(120), async {
            let mut ids = Vec::new();
            let mut shells = Vec::new();
            let mut live=Vec::new();
            for (i,sid) in sids.iter().enumerate() {
                let peer = login(i).await;
                let open = terminal::Open {
                    command: (!pty).then(||terminal::Command::Line("Write-Output ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value); while ($null -ne ($line = [Console]::ReadLine())) { [Console]::WriteLine($line) }".into())),
                    term:pty.then(||"xterm-256color".into()),
                    size:pty.then_some(terminal::Size{columns:100,rows:30,width:0,height:0}),
                    detach_timeout: Some(60),
                    ..Default::default()
                };
                let (mut send, mut recv, attached) = peer.open(open).await;
                if pty {
                    let probe = b"$oldPid=$PID; $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; Write-Output ('shellPID='+$PID+' sid='+$sid+' width='+[Console]::WindowWidth); $saved=Read-Host; Write-Output ('saved='+$saved); $next=Read-Host; Write-Output ('resumed='+$saved+'/'+$next+'/'+[Console]::WindowWidth+'/'+($oldPid -eq $PID)); exit 23\r";
                    wire::write_message(&mut send,&terminal::data(wire::TERMINAL_DATA,probe),65535).await.unwrap();
                    let output=read_until(&mut recv,&format!("sid={sid} width=100")).await;
                    let output=String::from_utf8_lossy(&output);
                    let shell: u32=output.rsplit_once("shellPID=").unwrap().1.split_whitespace().next().unwrap().parse().unwrap();
                    shells.push(shell);
                    let data=terminal::data(wire::TERMINAL_DATA,format!("before-{i}\r").as_bytes());
                    wire::write_message(&mut send,&data,65535).await.unwrap();
                    read_until(&mut recv,&format!("saved=before-{i}")).await;
                }else{read_until(&mut recv, &format!("{sid}\r\n")).await;}
                ids.push(attached.session);
                if pty && std::env::var_os("STPT_TEST_SUPERVISOR_PID").is_some(){live.push((peer,send,recv));}else{peer.close().await;}
            }
            if let Some(role) = fault {
                assert_ne!(ids[0], ids[1]);
                assert_eq!(live.len(), 2);
                let result = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-Command", include_str!("suspended_transport_windows.ps1")])
                    .env("STPT_TEST_FAULT", role)
                    .env("STPT_CRASH_SHELLS", format!("{} {}", shells[0], shells[1]))
                    .env("STPT_CRASH_SESSIONS", format!("{} {}", ids[0], ids[1]))
                    .output().unwrap();
                assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
                eprintln!("{}", String::from_utf8_lossy(&result.stdout));
                for (peer, _, _) in live {
                    peer.connection.closed().await;
                }
                return;
            }
            if !live.is_empty(){
                let script=r#"
$ErrorActionPreference='Stop'
$parent=[int]$env:STPT_TEST_SUPERVISOR_PID
function Transport {
    Get-CimInstance Win32_Process -Filter "Name='stpt.exe'" |
        Where-Object { $_.ExecutablePath -eq $env:STPT_TEST_BINARY -and $_.CommandLine -match '__stpt-transport-s4u ' } |
        ForEach-Object {
            $sid=(Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid
            if($sid -ne $env:STPT_TEST_NETWORK_SID -or $sid -eq $env:STPT_TEST_BROKER_SID){throw "unexpected public transport SID $sid"}
            $_
        }
}
function Brokers {
    Get-CimInstance Win32_Process -Filter "ParentProcessId=$parent AND Name='stpt.exe'" |
        Where-Object { $_.CommandLine -match '__stpt-session-os-broker(?: |"|$)' } |
        ForEach-Object {
            $sid=(Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid
            if($sid -ne $env:STPT_TEST_BROKER_SID){throw "unexpected broker SID $sid"}
            $_.ProcessId
        } | Sort-Object
}
$brokers=@(Brokers)
if($brokers.Count -ne 2){throw "expected two live Session OS brokers, found $brokers"}
$old=@(Transport)
if($old.Count -ne 1){throw 'expected one QUIC transport child'}
Stop-Process -Id $old[0].ProcessId -Force
$probe=[Net.Sockets.UdpClient]::new()
try {
    $probe.Client.ExclusiveAddressUse=$true
    $probe.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,[int]$env:STPT_TEST_PORT))
    throw "Public UDP port was released after transport exit"
} catch [Net.Sockets.SocketException] {
    if($_.Exception.SocketErrorCode -notin 'AddressAlreadyInUse','AccessDenied'){throw}
} finally {$probe.Dispose()}
$clock=[Diagnostics.Stopwatch]::StartNew()
do{
    $new=@(Transport)
    if($new.Count -eq 1 -and $new[0].ProcessId -ne $old[0].ProcessId){
        if(Compare-Object $brokers @(Brokers)){throw "Session brokers changed across transport restart"}
        Write-Output "Session OS broker PIDs $brokers, SID $env:STPT_TEST_BROKER_SID; network SID $env:STPT_TEST_NETWORK_SID"
        Write-Output "Retained UDP port $env:STPT_TEST_PORT, QUIC transport PID $($old[0].ProcessId) -> $($new[0].ProcessId)"
        exit 0
    }
    Start-Sleep -Milliseconds 100
}while($clock.Elapsed.TotalSeconds -lt 10)
exit 1
"#;
                let result=std::process::Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command",script]).output().unwrap();
                assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
                eprintln!("{}",String::from_utf8_lossy(&result.stdout));
                drop(live);
            }
            assert_ne!(ids[0], ids[1]);
            for i in 0..2 {
                let peer = login(i).await;
                let (mut tx, mut rx) = peer.connection.open_bi().await.unwrap();
                let foreign = terminal::Open {session: Some(ids[1-i]), ..Default::default()};
                wire::write_message(&mut tx, &foreign.to_message(), 65535).await.unwrap();
                assert!(matches!(rx.read(&mut [0]).await, Err(quinn::ReadError::Reset(c)) if c == wire::Code::SessionNotFound.varint()));
                let own = terminal::Open {session: Some(ids[i]), ..Default::default()};
                let (mut tx, mut rx, attached) = peer.open(own).await;
                assert_eq!(attached.session, ids[i]);
                if pty {
                    let size=terminal::Size{columns:132,rows:40,width:0,height:0};
                    wire::write_message(&mut tx,&size.resize_message(),65535).await.unwrap();
                    let data=terminal::data(wire::TERMINAL_DATA,format!("after-{i}\r").as_bytes());
                    wire::write_message(&mut tx,&data,65535).await.unwrap();
                    read_until(&mut rx,&format!("resumed=before-{i}/after-{i}/132/True")).await;
                } else {
                let marker = format!("reattached-{i}");
                let data = terminal::data(wire::TERMINAL_DATA, format!("{marker}\r\n").as_bytes());
                wire::write_message(&mut tx,&data,65535).await.unwrap();
                read_until(&mut rx,&format!("{marker}\r\n")).await;
                wire::write_message(&mut tx,&terminal::eof(),65535).await.unwrap();
                }
                loop {
                    let frame=wire::read_message(&mut rx,65535).await.unwrap().unwrap();
                    if frame.kind == wire::TERMINAL_EXIT {
                        assert_eq!(terminal::Exit::from_message(&frame).unwrap(),terminal::Exit::Code(if pty{23}else{0}));
                        break;
                    }
                    // PowerShell can flush its progress stream to stderr during exit.
                    assert_eq!(frame.kind, if pty{wire::TERMINAL_DATA}else{wire::TERMINAL_STDERR});
                    terminal::data_of(&frame).unwrap();
                }
                tx.finish().unwrap();
                peer.close().await;
            }
        }).await.unwrap();
    });
}

#[test]
#[ignore = "requires two provisioned S4U accounts and history and audit collectors"]
fn s4u_session_local_and_history_require_the_target_job() {
    let get = |name| std::env::var(name).unwrap();
    let port = get("STPT_TEST_PORT").parse().unwrap();
    let fingerprint = get("STPT_TEST_FINGERPRINT");
    let users = [get("STPT_TEST_OWNER"), get("STPT_TEST_FOREIGN")];
    let keys = [get("STPT_TEST_OWNER_KEY"), get("STPT_TEST_FOREIGN_KEY")];
    let exe = get("STPT_TEST_BINARY");
    let home = get("STPT_TEST_CLIENT_HOME");
    let script = format!(
        "{}\n$exe='{}'\n{}",
        include_str!("../src/history/stpt_history.ps1"),
        exe.replace('\'', "''"),
        r#"
$child='function Send-StptHistoryLine { '+(Get-Command Send-StptHistoryLine).Definition+' }; if (Send-StptHistoryLine "descendant" $true $true $true) { exit 91 }; exit 0'
$encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
$original=$env:STPT_SESSION
if ($env:STPT_HISTORY_ENDPOINT -ne ("\\.\pipe\stpt-history-"+$original)) { exit 92 }
& powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded
if ($LASTEXITCODE -ne 0) { exit 93 }
[Console]::WriteLine("ready="+$original)
while ($null -ne ($target=[Console]::ReadLine())) {
    $env:STPT_SESSION=$target
    $env:STPT_HISTORY_ENDPOINT="\\.\pipe\stpt-history-"+$target
    $attachments=(& $exe session attachments 2>$null)
    $local=($LASTEXITCODE -eq 0 -and $attachments -eq "1")
    $history=Send-StptHistoryLine ("from-"+$original) $true $true $true
    [Console]::WriteLine("result="+$local+"/"+$history)
}
"#
    );
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(120), async {
            let mut connections = Vec::new();
            for i in 0..2 {
                connections
                    .push(Raw::login_as(port, &fingerprint, &users[i], Path::new(&keys[i])).await);
            }
            // Two Sessions under each SID distinguish a Job check from an Account ACL.
            let mut sessions = Vec::new();
            let mut ids = Vec::new();
            for peer in &connections {
                for _ in 0..2 {
                    let (tx, mut rx, attached) = peer
                        .open(terminal::Open {
                            command: Some(terminal::Command::Line(script.clone())),
                            ..Default::default()
                        })
                        .await;
                    let id = attached.session.to_string();
                    read_until(&mut rx, &format!("ready={id}")).await;
                    sessions.push((tx, rx));
                    ids.push(id);
                }
            }
            for (i, (tx, rx)) in sessions.iter_mut().enumerate() {
                for target in [i, i ^ 1, i ^ 2] {
                    let data = terminal::data(
                        wire::TERMINAL_DATA,
                        format!("{}\r\n", ids[target]).as_bytes(),
                    );
                    wire::write_message(tx, &data, 65535).await.unwrap();
                    let expected = if i == target {
                        "result=True/True"
                    } else {
                        "result=False/False"
                    };
                    read_until(rx, expected).await;
                }
            }
            for (i, id) in ids.iter().enumerate() {
                let owner = i / 2;
                for user in [owner, 1 - owner] {
                    let result = tokio::process::Command::new(&exe)
                        .args([
                            "history",
                            &format!("{}@127.0.0.1:{port}", users[user]),
                            id,
                            "--identity",
                            &keys[user],
                            "--fingerprint",
                            &fingerprint,
                        ])
                        .env("APPDATA", &home)
                        .output()
                        .await
                        .unwrap();
                    assert_eq!(
                        result.status.success(),
                        user == owner,
                        "{}",
                        String::from_utf8_lossy(&result.stderr)
                    );
                    if user == owner {
                        let output = String::from_utf8(result.stdout).unwrap();
                        let lines = output.lines().collect::<Vec<_>>();
                        assert_eq!(lines.len(), 1, "{output}");
                        assert!(lines[0].ends_with(&format!("from-{id}")), "{output}");
                    } else {
                        assert!(result.stdout.is_empty());
                    }
                }
            }
            for (mut tx, _) in sessions {
                wire::write_message(&mut tx, &terminal::eof(), 65535)
                    .await
                    .unwrap();
            }
            for peer in connections {
                peer.close().await;
            }
        })
        .await
        .unwrap()
    })
}

#[test]
fn session_survives_connection_and_force_termination_kills_descendants() {
    let s = Setup::new("win-session");
    let exe = s.probe();
    let pidfile = Path::new(&s.config).with_file_name("child.pid");
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let first = Raw::login(&s).await;
            let open = terminal::Open {
                command: Some(terminal::Command::Argv(vec![
                    exe.to_str().unwrap().into(),
                    "tree".into(),
                    pidfile.to_str().unwrap().into(),
                ])),
                name: Some("retained".into()),
                ..Default::default()
            };
            let (send, mut recv, attached) = first.open(open).await;
            read_until(&mut recv, "tree-ready").await;
            drop(send);
            drop(recv);
            first.close().await;
            let out = stpt_in(
                &s.home,
                &["sessions", &s.destination, "--fingerprint", &s.fp],
            );
            assert!(out.status.success(), "{}", stderr(&out));
            assert!(stdout(&out).contains("retained"));
            let second = Raw::login(&s).await;
            let (mut send, mut recv, _) = second
                .open(terminal::Open {
                    session: Some(attached.session),
                    takeover: Some(true),
                    ..Default::default()
                })
                .await;
            read_until(&mut recv, "tree-ready").await;
            let pid: u32 = std::fs::read_to_string(&pidfile).unwrap().parse().unwrap();
            use windows_sys::Win32::{Foundation::*, System::Threading::*};
            let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            assert!(!process.is_null());
            let out = stpt_in(
                &s.home,
                &[
                    "terminate",
                    &s.destination,
                    "--fingerprint",
                    &s.fp,
                    "--force",
                    "retained",
                ],
            );
            assert!(out.status.success(), "{}", stderr(&out));
            assert_eq!(unsafe { WaitForSingleObject(process, 3000) }, WAIT_OBJECT_0);
            unsafe { CloseHandle(process) };
            loop {
                let m = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
                if m.kind == wire::TERMINAL_EXIT {
                    break;
                }
            }
            send.finish().unwrap();
            second.close().await;
        })
        .await
        .unwrap();
    });
}

#[test]
fn terminal_signal_windows_mappings() {
    let setup = Setup::new("win-signal-mappings");
    quic::runtime().unwrap().block_on(async {
        let client = Raw::login(&setup).await;
        for pty in [true, false] {
            for id in [3, 4, 5] {
                tokio::time::timeout(Duration::from_secs(15), async {
                    let line = "Write-Output 'ready'; $v=[Console]::ReadLine(); Write-Output ('alive-'+$v); Start-Sleep -Seconds 60; exit 42";
                    let open = terminal::Open {
                        command: Some(terminal::Command::Line(line.into())),
                        term: pty.then(|| "xterm".into()),
                        size: pty.then_some(terminal::Size { columns:80,rows:24,width:0,height:0 }),
                        ..Default::default()
                    };
                    let (mut send, mut recv, _) = client.open(open).await;
                    read_until(&mut recv, "ready").await;
                    for ignored in [1, 2, 6, 7] {
                        if ignored == 1 && pty { continue; } // ConPTY INT has its own interrupt test.
                        wire::write_message(&mut send,&terminal::signal(ignored),65535).await.unwrap();
                    }
                    wire::write_message(&mut send,&terminal::data(wire::TERMINAL_DATA, if pty { b"ok\r" } else { b"ok\r\n" }),65535).await.unwrap();
                    read_until(&mut recv, "alive-ok").await;
                    wire::write_message(&mut send,&terminal::signal(id),65535).await.unwrap();
                    loop {
                        let m=wire::read_message(&mut recv,65535).await.unwrap().unwrap();
                        if m.kind == wire::TERMINAL_EXIT {
                            assert_eq!(terminal::Exit::from_message(&m).unwrap(),terminal::Exit::Code(1));
                            break;
                        }
                    }
                    send.finish().unwrap();
                }).await.unwrap_or_else(|_| panic!("timeout for signal {id}, PTY={pty}"));
            }
        }
        client.close().await;
    });
}

#[test]
fn conpty_explicit_interrupt_stops_foreground_command() {
    let s = Setup::new("win-conpty-int");
    quic::runtime().unwrap().block_on(async{
        tokio::time::timeout(Duration::from_secs(10),async{
            let client=Raw::login(&s).await;
            let open=terminal::Open{command:Some(terminal::Command::Line("Write-Output 'interrupt-ready'; Start-Sleep -Seconds 60; Write-Output 'must-not-run'".into())),term:Some("xterm".into()),size:Some(terminal::Size{columns:80,rows:24,width:0,height:0}),..Default::default()};
            let(mut send,mut recv,_)=client.open(open).await;read_until(&mut recv,"interrupt-ready").await;
            wire::write_message(&mut send,&terminal::signal(terminal::SIGNAL_INT),65535).await.unwrap();
            let mut output=Vec::new();loop{let m=wire::read_message(&mut recv,65535).await.unwrap().unwrap();if m.kind==wire::TERMINAL_EXIT{break;}output.extend_from_slice(terminal::data_of(&m).unwrap());}
            assert!(!String::from_utf8_lossy(&output).contains("must-not-run"));send.finish().unwrap();client.close().await;
        }).await.unwrap();
    });
}
#[test]
fn supervisor_exit_releases_the_transport_and_exclusive_listener() {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::*};

    let s = Setup::with_config("win-supervisor-loss", "restartable_transport=true");
    assert!(s.server.wait_for_log("QUIC transport ready"));
    let pids = s.server.worker_pids("QUIC transport ready");
    assert_eq!(pids.len(), 1);
    let handle = |pid, rights| {
        let raw = unsafe { OpenProcess(rights, 0, pid) };
        assert!(!raw.is_null());
        unsafe { OwnedHandle::from_raw_handle(raw) }
    };
    let transport = handle(pids[0], PROCESS_SYNCHRONIZE);
    let supervisor = handle(s.server.pid(), PROCESS_TERMINATE);
    let addr = ([127, 0, 0, 1], s.server.port).into();
    assert!(quic::bind_udp(addr, true).is_err());
    assert_ne!(
        unsafe { TerminateProcess(supervisor.as_raw_handle(), 1) },
        0
    );
    assert_eq!(
        unsafe { WaitForSingleObject(transport.as_raw_handle(), 10000) },
        WAIT_OBJECT_0
    );
    quic::bind_udp(addr, true).unwrap();
}

#[test]
fn service_loss_stops_both_sessions_and_releases_listener() {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::*};
    for role in ["Session OS broker ready", "Authorization service ready"] {
        let s = Setup::with_config(
            "win-service-loss",
            "restartable_transport=true\nlog_level='debug'",
        );
        let exe = s.probe();
        quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(Duration::from_secs(30), async {
                let mut live = Vec::new();
                for index in 0..2 {
                    let client = Raw::login(&s).await;
                    let file = s.home.join(format!("child-{index}.pid"));
                    let (send, mut recv, _) = client
                        .open(terminal::Open {
                            command: Some(terminal::Command::Argv(vec![
                                exe.display().to_string(),
                                "tree".into(),
                                file.display().to_string(),
                            ])),
                            ..Default::default()
                        })
                        .await;
                    read_until(&mut recv, "tree-ready").await;
                    let pid = std::fs::read_to_string(file).unwrap().parse().unwrap();
                    let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
                    assert!(!raw.is_null());
                    live.push((client, send, recv, unsafe {
                        OwnedHandle::from_raw_handle(raw)
                    }));
                }
                let pid = s.server.worker_pids(role)[0];
                let raw = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
                assert!(!raw.is_null());
                let victim = unsafe { OwnedHandle::from_raw_handle(raw) };
                assert_ne!(unsafe { TerminateProcess(victim.as_raw_handle(), 1) }, 0);
                assert!(s.server.wait_for_log("lost"));
                let supervisor = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, s.server.pid()) };
                if !supervisor.is_null() {
                    let supervisor = unsafe { OwnedHandle::from_raw_handle(supervisor) };
                    assert_eq!(
                        unsafe { WaitForSingleObject(supervisor.as_raw_handle(), 10000) },
                        WAIT_OBJECT_0
                    );
                }
                for (client, _, _, child) in live {
                    assert_eq!(
                        unsafe { WaitForSingleObject(child.as_raw_handle(), 3000) },
                        WAIT_OBJECT_0
                    );
                    client.connection.closed().await;
                }
                let addr = format!("127.0.0.1:{}", s.server.port);
                let _replacement =
                    RunningServer::start(&["--listen", &addr, "--config", &s.config]);
                Raw::login(&s).await.close().await;
            })
            .await
            .unwrap()
        });
    }
}

#[test]
fn server_process_exit_closes_job_and_kills_session_tree() {
    let s = Setup::new("win-shutdown-job");
    let exe = s.probe();
    let pidfile = Path::new(&s.config).with_file_name("shutdown-child.pid");
    quic::runtime().unwrap().block_on(async move {
        tokio::time::timeout(Duration::from_secs(15), async move {
            let client = Raw::login(&s).await;
            let open = terminal::Open {
                command: Some(terminal::Command::Argv(vec![
                    exe.to_str().unwrap().into(),
                    "tree".into(),
                    pidfile.to_str().unwrap().into(),
                ])),
                ..Default::default()
            };
            let (send, mut recv, _) = client.open(open).await;
            read_until(&mut recv, "tree-ready").await;
            let pid: u32 = std::fs::read_to_string(pidfile).unwrap().parse().unwrap();
            use windows_sys::Win32::{Foundation::*, System::Threading::*};
            let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            assert!(!raw.is_null());
            drop(s);
            assert_eq!(unsafe { WaitForSingleObject(raw, 3000) }, WAIT_OBJECT_0);
            unsafe { CloseHandle(raw) };
            drop(send);
            drop(recv);
            client.close().await;
        })
        .await
        .unwrap();
    });
}

#[test]
fn conpty_login_shell_accepts_commands_and_sets_utf8_terminal_environment() {
    conpty_shell(false);
}

#[test]
fn rj005_conpty_shell() {
    conpty_shell(true);
}

fn conpty_shell(cover: bool) {
    let s = Setup::new(if cover {
        "win-cover-shell"
    } else {
        "win-login-shell"
    });
    let input = |bytes: &[u8]| {
        if !cover {
            return terminal::data(wire::TERMINAL_DATA, bytes);
        }
        let mut field = vec![0; 255];
        field[0] = bytes.len() as u8;
        field[1..=bytes.len()].copy_from_slice(bytes);
        Message::new(0x4040, vec![(0, Value::Bytes(field))])
    };
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let client = Raw::login_profile(
                s.server.port,
                &s.fp,
                &s.account,
                &s.home.join("stpt/id_ml_dsa"),
                cover,
            )
            .await;
            let open = terminal::Open {
                cover,
                term: Some("xterm-256color".into()),
                size: Some(terminal::Size {
                    columns: 100,
                    rows: 30,
                    width: 0,
                    height: 0,
                }),
                ..Default::default()
            };
            let (mut send, mut recv, _) = client.open(open).await;
            wire::write_message(
                &mut send,
                &input(b"Write-Output ('TERM='+$env:TERM); Write-Output 'login-ready'; exit 0\r"),
                65535,
            )
            .await
            .unwrap();
            let mut output = Vec::new();
            let mut reports = 0;
            loop {
                let m = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
                if m.kind == wire::TERMINAL_EXIT {
                    assert_eq!(
                        terminal::Exit::from_message(&m).unwrap(),
                        terminal::Exit::Code(0)
                    );
                    break;
                }
                let bytes = terminal::data_of(&m).unwrap();
                if cover {
                    assert_eq!(m.kind, 0x4040);
                    assert_eq!(bytes.len(), 255);
                    let end = 1 + usize::from(bytes[0]);
                    assert!(bytes[end..].iter().all(|&b| b == 0));
                    output.extend_from_slice(&bytes[1..end]);
                } else {
                    output.extend_from_slice(bytes);
                }
                let queries = output.windows(4).filter(|w| *w == b"\x1b[6n").count();
                while reports < queries {
                    wire::write_message(&mut send, &input(b"\x1b[1;1R"), 65535)
                        .await
                        .unwrap();
                    reports += 1;
                }
            }
            let out = String::from_utf8_lossy(&output);
            assert!(out.contains("TERM=xterm-256color"), "{out}");
            assert!(out.contains("login-ready"));
            send.finish().unwrap();
            client.close().await;
        })
        .await
        .unwrap();
    });
}

fn path_value(path: &Path) -> Value {
    let text = path.to_str().unwrap();
    assert_eq!(&text[1..3], ":\\");
    Value::Array(vec![
        Value::Uint(1),
        Value::Text(text[..1].to_ascii_uppercase()),
        Value::Array(
            text[3..]
                .split('\\')
                .filter(|s| !s.is_empty())
                .map(|s| Value::Text(s.into()))
                .collect(),
        ),
    ])
}

#[test]
#[ignore = "requires a separate elevated audit collector pinned to the test Server PID"]
fn rh001_concurrent_publication_audit() {
    let s = Setup::with_config("rh001-native-windows", "[audit]\nmandatory=true");
    let target = s.home.join("private-name-rh001");
    quic::runtime().unwrap().block_on(async {
        let (a, b) = tokio::join!(Raw::login(&s), Raw::login(&s));
        let q = Message::new(
            wire::FILE_REQUEST,
            vec![
                (0, Value::Uint(0)),
                (1, Value::Uint(2)),
                (2, path_value(&target)),
                (5, Value::Uint(0)),
            ],
        );
        let ((mut sa, mut ra, ma), (mut sb, mut rb, mb)) = tokio::join!(a.file(&q), b.file(&q));
        assert_eq!(
            (ma.kind, mb.kind),
            (file_protocol::ACCEPTED, file_protocol::ACCEPTED)
        );
        let end = file_protocol::end(
            0,
            file_protocol::Status::Ok,
            0,
            Some(*blake3::hash(&[]).as_bytes()),
        );
        for (tx, rx, expected) in [
            (&mut sa, &mut ra, file_protocol::Status::Ok),
            (&mut sb, &mut rb, file_protocol::Status::Exists),
        ] {
            wire::write_message(tx, &end, 65535).await.unwrap();
            let m = wire::read_message(rx, 65535).await.unwrap().unwrap();
            assert_eq!(file_protocol::status(&m).unwrap(), expected);
        }
        // This durable admission follows both worker results in the audit queue.
        Raw::login(&s).await.close().await;
        tokio::join!(a.close(), b.close());
    });
    assert!(target.is_file());
}
fn upload_request(path: &Path, mode: Value) -> Message {
    Message::new(
        wire::FILE_REQUEST,
        vec![
            (0, Value::Uint(0)),
            (1, Value::Uint(2)),
            (2, path_value(path)),
            (5, Value::Uint(6)),
            (6, Value::Uint(1)),
            (7, mode),
        ],
    )
}
#[test]
fn file_request_unknown_operation_keeps_channel_open() {
    use file_protocol as p;
    let setup = Setup::new("win-unknown-file-op");
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let client = Raw::login(&setup).await;
            let request = |id, kind| {
                Message::new(
                    wire::FILE_REQUEST,
                    vec![
                        (0, Value::Uint(id)),
                        (1, Value::Uint(kind)),
                        (2, path_value(&setup.home)),
                    ],
                )
            };
            let (mut tx, mut rx, result) = client.file(&request(0, 99)).await;
            assert_eq!(result, p::result(0, p::Status::Unsupported, None));
            wire::write_message(&mut tx, &request(1, 3), 65535)
                .await
                .unwrap();
            let result = wire::read_message(&mut rx, 65535).await.unwrap().unwrap();
            assert_eq!(result.kind, p::RESULT);
            p::id(&result, 1).unwrap();
            assert_eq!(p::status(&result).unwrap(), p::Status::Ok);
            client.close().await;
        })
        .await
        .unwrap();
    });
}

#[test]
fn windows_files_cli_roundtrip_management_and_private_publication() {
    let s = Setup::new("win-files-cli");
    let data = dir("win-files-cli-data");
    let source = data.join("source");
    let remote = data.join("東京.txt");
    let copy = data.join("copy");
    let bytes: Vec<_> = (0..150000).map(|n| (n % 251) as u8).collect();
    std::fs::write(&source, &bytes).unwrap();
    for hash in ["blake3", "sha256"] {
        s.ok(
            "push",
            &[
                source.to_str().unwrap(),
                remote.to_str().unwrap(),
                "--hash",
                hash,
            ],
        );
        windows_security::check_private(&remote).unwrap();
        s.ok(
            "pull",
            &[
                remote.to_str().unwrap(),
                copy.to_str().unwrap(),
                "--hash",
                hash,
            ],
        );
        assert_eq!(std::fs::read(&copy).unwrap(), bytes);
        assert_eq!(s.ok("stat", &[remote.to_str().unwrap()]), "file\t150000");
        assert!(s.ok("list", &[data.to_str().unwrap()]).contains("東京.txt"));
        assert!(
            stderr(&s.fs(
                "push",
                &[source.to_str().unwrap(), remote.to_str().unwrap()]
            ))
            .contains("ALREADY_EXISTS")
        );
        assert!(
            stderr(&s.fs(
                "push",
                &[
                    source.to_str().unwrap(),
                    remote.to_str().unwrap(),
                    "--replace"
                ]
            ))
            .contains("UNSUPPORTED")
        );
        s.ok("remove", &[remote.to_str().unwrap()]);
        s.ok("remove", &[copy.to_str().unwrap()]);
    }
    let moved = data.join("moved");
    let folder = data.join("folder");
    s.ok("mkdir", &[folder.to_str().unwrap()]);
    assert_eq!(s.ok("list", &[folder.to_str().unwrap()]), "");
    s.ok(
        "rename",
        &[source.to_str().unwrap(), moved.to_str().unwrap()],
    );
    std::fs::write(&source, b"old").unwrap();
    assert!(
        stderr(&s.fs(
            "rename",
            &[moved.to_str().unwrap(), source.to_str().unwrap()]
        ))
        .contains("ALREADY_EXISTS")
    );
    s.ok(
        "rename",
        &[
            moved.to_str().unwrap(),
            source.to_str().unwrap(),
            "--replace",
        ],
    );
    assert_eq!(std::fs::read(&source).unwrap(), bytes);
    std::fs::write(folder.join("child"), b"x").unwrap();
    assert!(stderr(&s.fs("remove", &[folder.to_str().unwrap()])).contains("NOT_EMPTY"));
    s.ok("remove", &[folder.join("child").to_str().unwrap()]);
    s.ok("remove", &[folder.to_str().unwrap()]);
    for hash in ["blake3", "sha256"] {
        std::fs::write(&source, []).unwrap();
        s.ok(
            "push",
            &[
                source.to_str().unwrap(),
                remote.to_str().unwrap(),
                "--hash",
                hash,
            ],
        );
        s.ok(
            "pull",
            &[
                remote.to_str().unwrap(),
                copy.to_str().unwrap(),
                "--hash",
                hash,
            ],
        );
        assert_eq!(std::fs::metadata(&copy).unwrap().len(), 0);
        s.ok("remove", &[remote.to_str().unwrap()]);
        s.ok("remove", &[copy.to_str().unwrap()]);
    }
    assert!(std::fs::read_dir(&data).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".stpt-")
    }));
}
#[test]
fn windows_files_resume_cross_connection_busy_consumed_cancel_and_parent_pin() {
    use file_protocol as p;
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let s = Setup::new("win-files-resume");
            let data = dir("win-files-resume-data");
            let target = data.join("target");
            let client = Raw::login(&s).await;
            let fresh = upload_request(&target, Value::Array(vec![Value::Uint(0)]));
            let (mut send, mut recv, a) = client.file(&fresh).await;
            assert_eq!(a.kind, p::ACCEPTED, "{a:?}");
            let token = a.field(3).unwrap().as_array().unwrap()[0].clone();
            let resume = upload_request(&target, Value::Array(vec![Value::Uint(1), token]));
            let (_, _, busy) = client.file(&resume).await;
            assert_eq!(p::status(&busy).unwrap(), p::Status::ResumeBusy);
            assert!(
                std::fs::rename(&data, data.with_extension("moved")).is_err(),
                "pinned parent must not move"
            );
            wire::write_message(&mut send, &p::data(0, 0, b"abc".to_vec()), 65535)
                .await
                .unwrap();
            loop {
                if std::fs::read_dir(&data)
                    .unwrap()
                    .filter_map(Result::ok)
                    .any(|e| {
                        e.file_name().to_string_lossy().starts_with(".stpt-upload-")
                            && std::fs::metadata(e.path()).is_ok_and(|m| m.len() == 3)
                    })
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            send.reset(wire::Code::Timeout.varint()).unwrap();
            recv.stop(wire::Code::Timeout.varint()).unwrap();
            let second = Raw::login(&s).await;
            let (mut send, mut recv, a) = loop {
                let a = second.file(&resume).await;
                if a.2.kind == p::RESULT && p::status(&a.2).unwrap() == p::Status::ResumeBusy {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
                break a;
            };
            assert_eq!(a.kind, p::ACCEPTED, "{a:?}");
            assert_eq!(a.field(3).unwrap().as_array().unwrap()[1], Value::Uint(3));
            wire::write_message(&mut send, &p::data(0, 3, b"def".to_vec()), 65535)
                .await
                .unwrap();
            let mut h = p::Hash::new(1).unwrap();
            h.update(b"abcdef");
            wire::write_message(
                &mut send,
                &p::end(0, p::Status::Ok, 6, Some(h.finish())),
                65535,
            )
            .await
            .unwrap();
            assert_eq!(
                p::status(&wire::read_message(&mut recv, 65535).await.unwrap().unwrap()).unwrap(),
                p::Status::Ok
            );
            let (_, _, a) = second.file(&resume).await;
            assert_eq!(p::status(&a).unwrap(), p::Status::ResumeUnavailable);
            assert_eq!(std::fs::read(&target).unwrap(), b"abcdef");
            send.finish().unwrap();
            let _ = wire::read_message(&mut recv, 65535).await;
            let cancel = data.join("cancel");
            let (mut send, mut recv, a) = second
                .file(&upload_request(&cancel, Value::Array(vec![Value::Uint(0)])))
                .await;
            let token = a.field(3).unwrap().as_array().unwrap()[0].clone();
            send.reset(wire::Code::NoError.varint()).unwrap();
            recv.stop(wire::Code::NoError.varint()).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (_, _, a) = second
                .file(&upload_request(
                    &cancel,
                    Value::Array(vec![Value::Uint(1), token]),
                ))
                .await;
            assert_eq!(p::status(&a).unwrap(), p::Status::ResumeUnavailable);
            let (open_send, mut terminal, attached) = client
                .open(terminal::Open {
                    command: Some(terminal::Command::Line(
                        "Write-Output 'files-and-terminal'; exit 0".into(),
                    )),
                    ..Default::default()
                })
                .await;
            let _ = attached.session;
            read_until(&mut terminal, "files-and-terminal").await;
            drop(open_send);
            client.close().await;
            second.close().await;
        })
        .await
        .unwrap();
    });
}

#[test]
fn windows_files_reparse_metadata_and_native_name_refusals() {
    use file_protocol as p;
    let s = Setup::new("win-files-paths");
    let data = dir("win-files-paths-data");
    let real = data.join("real");
    std::fs::create_dir(&real).unwrap();
    let source = real.join("source");
    std::fs::write(&source, b"kept").unwrap();
    let junction = data.join("junction");
    let out = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&real)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(s.ok("stat", &[junction.to_str().unwrap()]), "symlink\t-");
    assert!(
        s.ok("list", &[data.to_str().unwrap()])
            .contains("symlink\t-\tjunction")
    );
    for (op, args) in [
        ("list", vec![junction.clone()]),
        ("stat", vec![junction.join("source")]),
        ("pull", vec![junction.join("source"), data.join("copy")]),
        ("mkdir", vec![junction.join("new")]),
        ("push", vec![source.clone(), junction.join("upload")]),
    ] {
        let args: Vec<_> = args.iter().map(|p| p.to_str().unwrap()).collect();
        assert!(stderr(&s.fs(op, &args)).contains("UNSUPPORTED"), "{op}");
    }
    let renamed = data.join("renamed-junction");
    s.ok(
        "rename",
        &[junction.to_str().unwrap(), renamed.to_str().unwrap()],
    );
    s.ok("remove", &[renamed.to_str().unwrap()]);
    assert_eq!(std::fs::read(&source).unwrap(), b"kept");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&source)
        .unwrap();
    file.set_modified(std::time::UNIX_EPOCH - Duration::new(1, 123456700))
        .unwrap();
    drop(file);
    let mut permissions = std::fs::metadata(&source).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&source, permissions).unwrap();
    quic::runtime().unwrap().block_on(async {
        let client = Raw::login(&s).await;
        let request = |path| {
            Message::new(
                wire::FILE_REQUEST,
                vec![(0, Value::Uint(0)), (1, Value::Uint(3)), (2, path)],
            )
        };
        let (_, _, m) = client.file(&request(path_value(&source))).await;
        assert_eq!(p::status(&m).unwrap(), p::Status::Ok);
        let meta = p::validate_metadata(m.field(2).unwrap(), 1).unwrap();
        assert_eq!(meta.readonly, Some(true));
        assert_eq!(meta.modified, Some((-2, 876543300)));
        let (_, _, m) = client
            .file(&request(Value::Array(vec![
                Value::Uint(0),
                Value::Array(vec![]),
            ])))
            .await;
        assert_eq!(p::status(&m).unwrap(), p::Status::Unsupported);
        for name in ["NUL", "x:stream", "..", "trailing."] {
            let mut path = path_value(&source);
            if let Value::Array(a) = &mut path
                && let Value::Array(names) = &mut a[2]
            {
                *names.last_mut().unwrap() = Value::Text(name.into());
            }
            let (_, _, m) = client.file(&request(path)).await;
            assert_eq!(p::status(&m).unwrap(), p::Status::InvalidPath);
        }
        client.close().await;
    });
    assert!(!s.fs("remove", &[source.to_str().unwrap()]).status.success());
    let mut permissions = std::fs::metadata(&source).unwrap().permissions();
    #[allow(
        clippy::permissions_set_readonly_false,
        reason = "Windows-only attribute restoration"
    )]
    permissions.set_readonly(false);
    std::fs::set_permissions(&source, permissions).unwrap();
    use std::os::windows::ffi::OsStringExt;
    let odd = real.join(std::ffi::OsString::from_wide(&[0xd800]));
    std::fs::write(&odd, b"unrepresentable").unwrap();
    assert!(stderr(&s.fs("list", &[real.to_str().unwrap()])).contains("UNSUPPORTED"));
    std::fs::remove_file(odd).unwrap();
}
fn spawn_file_worker() -> std::process::Child {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    // Match the Server's pipe-only worker: console events must not end an IPC request.
    Command::new(env!("CARGO_BIN_EXE_stpt"))
        .args(["__stpt-file-worker", "65535", "1048576"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn windows_worker_integrity_race_and_forced_exit_clean_staging() {
    use file_protocol as p;
    let data = dir("win-files-worker-data");
    let target = data.join("target");
    for force in [false, true] {
        let mut child = spawn_file_worker();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let q = upload_request(&target, Value::Array(vec![Value::Uint(0)]));
        p::write_ipc(&mut input, &q).unwrap();
        assert_eq!(p::read_ipc(&mut output).unwrap().unwrap().kind, p::ACCEPTED);
        p::write_ipc(&mut input, &p::data(0, 0, b"abcdef".to_vec())).unwrap();
        if force {
            child.kill().unwrap();
            child.wait().unwrap();
        } else {
            p::write_ipc(&mut input, &p::end(0, p::Status::Ok, 6, Some([0; 32]))).unwrap();
            assert_eq!(
                p::status(&p::read_ipc(&mut output).unwrap().unwrap()).unwrap(),
                p::Status::Integrity
            );
            drop(input);
            assert!(child.wait().unwrap().success());
        }
        assert!(!target.exists());
        assert!(std::fs::read_dir(&data).unwrap().all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".stpt-upload-")
        }));
    }
    let mut child = spawn_file_worker();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    p::write_ipc(
        &mut input,
        &upload_request(&target, Value::Array(vec![Value::Uint(0)])),
    )
    .unwrap();
    assert_eq!(p::read_ipc(&mut output).unwrap().unwrap().kind, p::ACCEPTED);
    std::fs::write(&target, b"raced").unwrap();
    p::write_ipc(&mut input, &p::data(0, 0, b"abcdef".to_vec())).unwrap();
    let mut h = p::Hash::new(1).unwrap();
    h.update(b"abcdef");
    p::write_ipc(&mut input, &p::end(0, p::Status::Ok, 6, Some(h.finish()))).unwrap();
    assert_eq!(
        p::status(&p::read_ipc(&mut output).unwrap().unwrap()).unwrap(),
        p::Status::Exists
    );
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read(target).unwrap(), b"raced");
}
#[test]
fn windows_server_restart_discards_retained_token_and_stage() {
    use file_protocol as p;
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let mut s = Setup::new("win-files-restart");
            let data = dir("win-files-restart-data");
            let target = data.join("target");
            let client = Raw::login(&s).await;
            let (mut send, mut recv, a) = client
                .file(&upload_request(&target, Value::Array(vec![Value::Uint(0)])))
                .await;
            assert_eq!(a.kind, p::ACCEPTED);
            let token = a.field(3).unwrap().as_array().unwrap()[0].clone();
            send.reset(wire::Code::Timeout.varint()).unwrap();
            recv.stop(wire::Code::Timeout.varint()).unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            let new = RunningServer::start(&["--listen", "127.0.0.1:0", "--config", &s.config]);
            let old = std::mem::replace(&mut s.server, new);
            old.stop();
            client.close().await;
            loop {
                if std::fs::read_dir(&data).unwrap().all(|e| {
                    !e.unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".stpt-upload-")
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let client = Raw::login(&s).await;
            let (_, _, a) = client
                .file(&upload_request(
                    &target,
                    Value::Array(vec![Value::Uint(1), token]),
                ))
                .await;
            assert_eq!(p::status(&a).unwrap(), p::Status::ResumeUnavailable);
            assert!(!target.exists());
            client.close().await;
        })
        .await
        .unwrap();
    });
}

#[test]
fn windows_download_resume_verifies_prefix_and_full_hash_both_algorithms() {
    use file_protocol as p;
    let s = Setup::new("win-files-download-resume");
    let data = dir("win-files-download-resume-data");
    let source = data.join("source");
    std::fs::write(&source, b"abcdef").unwrap();
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(12), async {
            let client = Raw::login(&s).await;
            for algorithm in [1, 2] {
                for offset in [3, 6] {
                    let mut prefix = p::Hash::new(algorithm).unwrap();
                    prefix.update(&b"abcdef"[..offset]);
                    let request = |digest| {
                        Message::new(
                            wire::FILE_REQUEST,
                            vec![
                                (0, Value::Uint(0)),
                                (1, Value::Uint(1)),
                                (2, path_value(&source)),
                                (6, Value::Uint(algorithm)),
                                (
                                    7,
                                    Value::Array(vec![
                                        Value::Uint(2),
                                        Value::Uint(6),
                                        Value::Uint(offset as u64),
                                        Value::Bytes(digest),
                                    ]),
                                ),
                            ],
                        )
                    };
                    let (_, _, m) = client.file(&request(vec![0; 32])).await;
                    assert_eq!(p::status(&m).unwrap(), p::Status::ResumeUnavailable);
                    let (mut send, mut recv, a) =
                        client.file(&request(prefix.finish().to_vec())).await;
                    assert_eq!(a.kind, p::ACCEPTED);
                    let mut suffix = Vec::new();
                    let end = loop {
                        let m = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
                        if m.kind == p::END {
                            break m;
                        }
                        assert_eq!(m.kind, p::DATA);
                        if let Value::Bytes(b) = m.field(2).unwrap() {
                            suffix.extend_from_slice(b);
                        }
                    };
                    assert_eq!(suffix, &b"abcdef"[offset..]);
                    let mut full = p::Hash::new(algorithm).unwrap();
                    full.update(b"abcdef");
                    assert_eq!(
                        p::verify_end(&end, 0, 6, 6, full.finish()).unwrap(),
                        p::Status::Ok
                    );
                    wire::write_message(
                        &mut send,
                        &Message::new(p::RECEIVED, vec![(0, Value::Uint(0)), (1, Value::Uint(0))]),
                        65535,
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        p::status(&wire::read_message(&mut recv, 65535).await.unwrap().unwrap())
                            .unwrap(),
                        p::Status::Ok
                    );
                    send.finish().unwrap();
                    let _ = wire::read_message(&mut recv, 65535).await;
                }
            }
            let q = Message::new(
                wire::FILE_REQUEST,
                vec![
                    (0, Value::Uint(0)),
                    (1, Value::Uint(1)),
                    (2, path_value(&source)),
                ],
            );
            let (mut send, mut recv, a) = client.file(&q).await;
            assert_eq!(p::size(&a, 1).unwrap(), 6);
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&source)
                .unwrap()
                .write_all(b"appended after acceptance")
                .unwrap();
            let mut count = 0;
            let mut hash = p::Hash::new(1).unwrap();
            loop {
                let m = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
                if m.kind == p::DATA {
                    let bytes = p::bytes(&m, 0, count, 6).unwrap();
                    hash.update(bytes);
                    count += bytes.len() as u64;
                } else {
                    assert_eq!(count, 6);
                    assert_eq!(
                        p::verify_end(&m, 0, count, 6, hash.finish()).unwrap(),
                        p::Status::Ok
                    );
                    break;
                }
            }
            wire::write_message(&mut send, &p::receipt(0, p::Status::Ok), 65535)
                .await
                .unwrap();
            assert_eq!(
                p::status(&wire::read_message(&mut recv, 65535).await.unwrap().unwrap()).unwrap(),
                p::Status::Ok
            );
            send.finish().unwrap();
            let _ = wire::read_message(&mut recv, 65535).await;
            std::fs::File::create(&source)
                .unwrap()
                .set_len(32 * 1024 * 1024)
                .unwrap();
            let q = Message::new(
                wire::FILE_REQUEST,
                vec![
                    (0, Value::Uint(0)),
                    (1, Value::Uint(1)),
                    (2, path_value(&source)),
                ],
            );
            let (mut send, mut recv, a) = client.file(&q).await;
            let length = p::size(&a, 1).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&source)
                .unwrap()
                .set_len(0)
                .unwrap();
            let mut count = 0;
            loop {
                let m = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
                if m.kind == p::DATA {
                    count += p::bytes(&m, 0, count, length).unwrap().len() as u64;
                } else {
                    assert_eq!(m.kind, p::END);
                    assert!(count < length);
                    assert_eq!(p::status(&m).unwrap(), p::Status::Io);
                    assert_eq!(p::size(&m, 2).unwrap(), count);
                    break;
                }
            }
            wire::write_message(&mut send, &p::receipt(0, p::Status::Io), 65535)
                .await
                .unwrap();
            assert_eq!(
                p::status(&wire::read_message(&mut recv, 65535).await.unwrap().unwrap()).unwrap(),
                p::Status::Io
            );
            send.finish().unwrap();
            let _ = wire::read_message(&mut recv, 65535).await;
            client.close().await;
        })
        .await
        .unwrap();
    });
}
#[test]
fn windows_file_deadline_retains_upload_and_server_policy_applies() {
    use file_protocol as p;
    let s = Setup::with_config("win-files-policy", "file_timeout=1\nmax_file_size=6\n");
    let data = dir("win-files-policy-data");
    let source = data.join("large");
    std::fs::write(&source, b"too large").unwrap();
    assert!(
        stderr(&s.fs(
            "push",
            &[
                source.to_str().unwrap(),
                data.join("target").to_str().unwrap()
            ]
        ))
        .contains("LIMIT_EXCEEDED")
    );
    quic::runtime().unwrap().block_on(async{tokio::time::timeout(Duration::from_secs(8),async{
 let client=Raw::login(&s).await;let target=data.join("target");let(_send,mut recv,a)=client.file(&upload_request(&target,Value::Array(vec![Value::Uint(0)]))).await;assert_eq!(a.kind,p::ACCEPTED);let token=a.field(3).unwrap().as_array().unwrap()[0].clone();assert!(matches!(wire::read_message(&mut recv,65535).await,Err(wire::StreamError::Reset(code)) if code==wire::Code::Timeout.varint()));
 let(mut send,mut recv,a)=loop{let a=client.file(&upload_request(&target,Value::Array(vec![Value::Uint(1),token.clone()]))).await;if a.2.kind==p::RESULT&&p::status(&a.2).unwrap()==p::Status::ResumeBusy{tokio::time::sleep(Duration::from_millis(10)).await;continue;}break a;};assert_eq!(a.kind,p::ACCEPTED);send.reset(wire::Code::NoError.varint()).unwrap();recv.stop(wire::Code::NoError.varint()).unwrap();client.close().await;
 }).await.unwrap();});
    let off = Setup::with_config("win-files-disabled", "max_file_channels=0\n");
    assert!(
        stderr(&off.fs("stat", &[data.to_str().unwrap()]))
            .contains("file capability was not selected")
    );
}

#[test]
fn windows_upload_keeps_private_acl_and_checks_destination_authority_at_publication() {
    let s = Setup::new("win-files-acl");
    let data = dir("win-files-acl-data");
    let source = data.join("source");
    std::fs::write(&source, b"abcdef").unwrap();
    let target = data.join("public-parent-upload");
    let out = Command::new("icacls.exe")
        .arg(&data)
        .args(["/grant", "*S-1-1-0:(OI)(CI)F"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    s.ok(
        "push",
        &[source.to_str().unwrap(), target.to_str().unwrap()],
    );
    windows_security::check_private(&target).unwrap();
    check_denied_publication(&data, &s.account, || Ok(()));
}

#[test]
fn windows_worker_returns_access_after_ctrl_break() {
    use std::os::windows::process::CommandExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent, GetConsoleProcessList, SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    const CHILD: &str = "STPT_TEST_CTRL_BREAK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // A hidden console of our own keeps the broadcast away from Cargo and other tests.
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_worker_returns_access_after_ctrl_break",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            stderr(&out)
        );
        return;
    }

    let mut pid = 0;
    assert_eq!(unsafe { GetConsoleProcessList(&mut pid, 1) }, 1);
    assert_eq!(pid, std::process::id());
    static RECEIVED: AtomicBool = AtomicBool::new(false);
    unsafe extern "system" fn on_break(event: u32) -> i32 {
        if event == CTRL_BREAK_EVENT {
            RECEIVED.store(true, Ordering::Release);
            return 1;
        }
        0
    }
    assert_ne!(unsafe { SetConsoleCtrlHandler(Some(on_break), 1) }, 0);
    let data = dir("win-files-ctrl-break");
    check_denied_publication(&data, "*S-1-1-0", || {
        if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let start = std::time::Instant::now();
        while !RECEIVED.load(Ordering::Acquire) {
            if start.elapsed() >= Duration::from_secs(5) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Ctrl+Break delivery",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });
}

fn check_denied_publication(
    data: &Path,
    account: &str,
    after_deny: impl FnOnce() -> std::io::Result<()>,
) {
    use file_protocol as p;
    let dest = data.join("denied");
    let mut child = spawn_file_worker();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    p::write_ipc(
        &mut input,
        &upload_request(&dest, Value::Array(vec![Value::Uint(0)])),
    )
    .unwrap();
    assert_eq!(p::read_ipc(&mut output).unwrap().unwrap().kind, p::ACCEPTED);
    let out = Command::new("icacls.exe")
        .arg(data)
        .arg("/deny")
        .arg(format!("{account}:(WD)"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let mut hash = p::Hash::new(1).unwrap();
    hash.update(b"abcdef");
    let result = (|| {
        after_deny()?;
        p::write_ipc(&mut input, &p::data(0, 0, b"abcdef".to_vec()))?;
        p::write_ipc(
            &mut input,
            &p::end(0, p::Status::Ok, 6, Some(hash.finish())),
        )?;
        p::read_ipc(&mut output)
            .map_err(|e| std::io::Error::other(e.reason))?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
    })();
    let before_close = child.try_wait();
    drop(input);
    let exit = child.wait();
    let out = Command::new("icacls.exe")
        .arg(data)
        .args(["/remove:d", account])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let exit = exit.expect("wait for file worker");
    let result = result.unwrap_or_else(|error| {
        panic!("file worker {}: {error} before publication result (before closing stdin: {before_close:?}, final exit: {exit})", child.id())
    });
    assert!(exit.success(), "file worker exited with {exit}");
    assert_eq!(result.kind, p::RESULT);
    assert_eq!(p::status(&result).unwrap(), p::Status::Access, "{result:?}");
    assert!(!dest.exists());
}

#[test]
fn file_fin_cancels_only_channel_under_download_backpressure() {
    use file_protocol as p;
    let s = Setup::with_config("re-review-fin", "file_timeout=1\n");
    let data = dir("re-review-fin-data");
    let source = data.join("source");
    std::fs::File::create(&source)
        .unwrap()
        .set_len(32 * 1024 * 1024)
        .unwrap();
    quic::runtime().unwrap().block_on(async{tokio::time::timeout(Duration::from_secs(8),async{
 let client=Raw::login(&s).await;let request=Message::new(wire::FILE_REQUEST,vec![(0,Value::Uint(0)),(1,Value::Uint(1)),(2,path_value(&source))]);let(mut send,mut recv,a)=client.file(&request).await;assert_eq!(a.kind,p::ACCEPTED);send.finish().unwrap();
 tokio::time::sleep(Duration::from_millis(2500)).await;
 assert!(matches!(wire::read_message(&mut recv,65535).await,Err(wire::StreamError::Reset(code)) if code==wire::Code::NoError.varint()),"FIN must cancel the active operation without a Connection error");
 assert!(client.connection.close_reason().is_none());let stat=Message::new(wire::FILE_REQUEST,vec![(0,Value::Uint(0)),(1,Value::Uint(3)),(2,path_value(&source))]);let(_,_,m)=client.file(&stat).await;assert_eq!(p::status(&m).unwrap(),p::Status::Ok);client.close().await;
 }).await.unwrap();});
}

#[test]
#[ignore = "manual Tier RE >4GiB scenario; sparse source and bounded hash sink"]
fn review_download_above_four_gib() {
    use file_protocol as p;
    let s = Setup::new("re-review-large");
    let data = dir("re-review-large-data");

    let length = (1u64 << 32) + 65536;
    let source = data.join("large-sparse");
    let file = std::fs::File::create(&source).unwrap();
    file.set_len(length).unwrap();
    drop(file);
    quic::runtime().unwrap().block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(600), async {
            let client = Raw::login(&s).await;
            let request = Message::new(
                wire::FILE_REQUEST,
                vec![
                    (0, Value::Uint(0)),
                    (1, Value::Uint(1)),
                    (2, path_value(&source)),
                ],
            );
            let (mut send, mut recv, a) = client.file(&request).await;
            assert_eq!(a.kind, p::ACCEPTED);
            assert_eq!(p::size(&a, 1).unwrap(), length);
            let mut count = 0u64;
            let mut hash = p::Hash::new(1).unwrap();
            loop {
                let m = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
                if m.kind == p::DATA {
                    let bytes = p::bytes(&m, 0, count, length).unwrap();
                    assert!(bytes.iter().all(|b| *b == 0));
                    hash.update(bytes);
                    count += bytes.len() as u64;
                } else {
                    assert_eq!(count, length);
                    assert_eq!(
                        p::verify_end(&m, 0, count, length, hash.finish()).unwrap(),
                        p::Status::Ok
                    );
                    break;
                }
            }
            wire::write_message(&mut send, &p::receipt(0, p::Status::Ok), 65535)
                .await
                .unwrap();
            assert_eq!(
                p::status(&wire::read_message(&mut recv, 65535).await.unwrap().unwrap()).unwrap(),
                p::Status::Ok
            );
            send.finish().unwrap();
            let _ = wire::read_message(&mut recv, 65535).await;
            client.close().await;
        })
        .await
        .unwrap();
    });
    std::fs::remove_file(&source).unwrap();
}

#[test]
fn file_fin_during_upload_keeps_connection_usable() {
    use file_protocol as p;
    let s = Setup::new("re-review-upload-fin");
    let data = dir("re-review-upload-fin-data");
    let target = data.join("target");
    quic::runtime().unwrap().block_on(async{tokio::time::timeout(Duration::from_secs(8),async{let client=Raw::login(&s).await;let(mut send,mut recv,a)=client.file(&upload_request(&target,Value::Array(vec![Value::Uint(0)]))).await;assert_eq!(a.kind,p::ACCEPTED);send.finish().unwrap();assert!(matches!(wire::read_message(&mut recv,65535).await,Err(wire::StreamError::Reset(code)) if code==wire::Code::NoError.varint()),"interrupted upload must be Channel-local");assert!(client.connection.close_reason().is_none());let q=Message::new(wire::FILE_REQUEST,vec![(0,Value::Uint(0)),(1,Value::Uint(3)),(2,path_value(&target))]);let(_,_,m)=client.file(&q).await;assert_eq!(p::status(&m).unwrap(),p::Status::NotFound);client.close().await;}).await.unwrap();});
}

#[test]
fn session_local_lists_and_pins_the_requested_attachment() {
    let s = Setup::new("win-rf002");
    let exe = env!("CARGO_BIN_EXE_stpt");
    let list = s.exec(&["--no-shell", exe, "session", "attachments"]);
    assert!(list.status.success(), "{}", stderr(&list));
    assert_eq!(stdout(&list), "1");
    let unsupported = s.exec(&["--no-shell", exe, "session", "read"]);
    assert!(!unsupported.status.success());
    assert!(
        stderr(&unsupported).contains("Attachment 1: client file access was not negotiated"),
        "{}",
        stderr(&unsupported)
    );
    quic::runtime().unwrap().block_on(async {
        let mut first = Raw::login(&s).await;
        let second = Raw::login(&s).await;
        let exe = exe.replace('\'', "''");
        let script = [
            "$null=[Console]::ReadLine()".to_owned(),
            format!("& '{exe}' session attachments"),
            format!("& '{exe}' session read"),
            format!("& '{exe}' session mount --attachment 2"),
            "Write-Output 'shared-done'".into(),
            "$null=[Console]::ReadLine()".into(),
            format!("& '{exe}' session read --attachment 2"),
            format!("& '{exe}' session read"),
            "Write-Output 'detached-done'".into(),
        ]
        .join("; ");
        let (mut send, mut recv, a) = first
            .open(terminal::Open {
                command: Some(terminal::Command::Line(script)),
                ..Default::default()
            })
            .await;
        let (_s2, _r2, b) = second
            .open(terminal::Open {
                session: Some(a.session),
                read_only: Some(true),
                ..Default::default()
            })
            .await;
        assert_eq!(b.attachment, 2);
        // Same OS Account, correct public Session ID, outside this Session Job.
        let foreign = Command::new(env!("CARGO_BIN_EXE_stpt"))
            .env("STPT_SESSION", a.session.to_string())
            .args(["session", "attachments"])
            .output()
            .unwrap();
        assert!(!foreign.status.success());
        assert!(foreign.stdout.is_empty());

        let go = terminal::data(wire::TERMINAL_DATA, b"go\r\n");
        wire::write_message(&mut send, &go, 65535).await.unwrap();
        let buf = tokio::time::timeout(
            Duration::from_secs(15),
            read_until(&mut recv, "shared-done"),
        )
        .await
        .unwrap();
        let out = String::from_utf8_lossy(&buf).replace("\r\n", "\n");
        for expected in [
            "1\n2\n",
            "several live Attachments",
            "Attachment 2: client file access was not negotiated",
        ] {
            assert!(out.contains(expected), "{out}");
        }
        let detach = Message::new(
            wire::SESSION_DETACH,
            vec![
                (0, Value::Uint(1)),
                (1, Value::Bytes(a.session.0.to_vec())),
                (2, Value::Uint(b.attachment)),
            ],
        );
        wire::write_message(&mut first.send, &detach, 65535)
            .await
            .unwrap();
        let result = wire::read_message(&mut first.recv, 65535)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.field(1), Some(&Value::Uint(0)));
        wire::write_message(&mut send, &go, 65535).await.unwrap();
        let buf = tokio::time::timeout(
            Duration::from_secs(15),
            read_until(&mut recv, "detached-done"),
        )
        .await
        .unwrap();
        let out = String::from_utf8_lossy(&buf);
        assert!(out.contains("Attachment is not live"), "{out}");
        assert!(
            out.contains("Attachment 1: client file access was not negotiated"),
            "{out}"
        );
        first.close().await;
        second.close().await;
    });
}

#[test]
fn reverse_file_requests_use_selected_client_and_local_consent() {
    let s = Setup::new("win-reverse-files");
    common::reverse::scenario(&s.home, &s.destination, &s.fp);
}
