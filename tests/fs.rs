//! Real CLI/Server file service and fault injection into the Account worker.
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/cbor.rs"]
mod cbor;
mod common;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/file_protocol.rs"]
mod file_protocol;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/wire.rs"]
mod wire;

#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/auth.rs"]
mod auth;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/identity.rs"]
mod identity;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/pki.rs"]
mod pki;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/quic.rs"]
mod quic;
#[cfg(unix)]
#[allow(dead_code)]
#[path = "../src/tls.rs"]
mod tls;
#[cfg(unix)]
mod hello {
    pub const AUTH_PUBLICKEY_ML_DSA: u64 = 4;
}

#[cfg(unix)]
mod server {
    use super::{
        cbor::Value,
        common::*,
        file_protocol as p,
        wire::{self, Message},
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    struct Setup {
        server: RunningServer,
        config: String,
        home: PathBuf,
        dest: String,
        fp: String,
        data: PathBuf,
    }
    impl Setup {
        fn new(name: &str, account: Option<&str>, extra: &str) -> Self {
            Self::with_binary(name, account, extra, None)
        }
        fn with_binary(
            name: &str,
            account: Option<&str>,
            extra: &str,
            binary: Option<&Path>,
        ) -> Self {
            let config = server_config(name, extra);
            #[cfg(target_os = "linux")]
            if name == "transport-restart-pty" {
                std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let fp = stdout(&stpt(&["server", "--fingerprint", "--config", &config]));
            #[cfg(target_os = "linux")]
            if name == "transport-restart-pty"
                && let Ok(net) = std::env::var("STPT_TEST_TRANSPORT_ACCOUNT")
            {
                let net = nix::unistd::User::from_name(&net).unwrap().unwrap();
                nix::unistd::chown(
                    &Path::new(&config).with_file_name("server_key"),
                    Some(net.uid),
                    Some(net.gid),
                )
                .unwrap();
            }
            let account = account.map(str::to_owned).unwrap_or_else(|| {
                String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
                    .unwrap()
                    .trim()
                    .to_owned()
            });
            let keys = Path::new(&config)
                .with_file_name("authorized_keys")
                .join(&account);
            std::fs::write(&keys, format!("{TEST_USER_KEY_LINE}\n")).unwrap();
            std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o644)).unwrap();
            let port = if name == "transport-restart-pty" {
                std::env::var("STPT_TEST_LISTEN_PORT")
                    .ok()
                    .map(|p| p.parse::<u16>().unwrap())
                    .unwrap_or(0)
            } else {
                0
            };
            let address = format!("127.0.0.1:{port}");
            let arguments = ["--listen", &address, "--config", &config];
            let server = match binary {
                Some(binary) => RunningServer::start_binary(binary, &arguments),
                None => RunningServer::start(&arguments),
            };
            let home = dir(&format!("{name}-home"));
            user_key(&home);
            let data = dir(&format!("{name}-data"));
            Self {
                config,
                dest: format!("{account}@127.0.0.1:{}", server.port),
                server,
                home,
                fp,
                data,
            }
        }
        fn fs(&self, command: &str, args: &[&str]) -> std::process::Output {
            let mut a = vec![
                "fs",
                command,
                self.dest.as_str(),
                "--fingerprint",
                self.fp.as_str(),
            ];
            a.extend_from_slice(args);
            stpt_in(&self.home, &a)
        }
        fn ok(&self, command: &str, args: &[&str]) -> String {
            let out = self.fs(command, args);
            assert!(out.status.success(), "{}", stderr(&out));
            stdout(&out)
        }
    }
    fn text(path: &Path) -> &str {
        path.to_str().unwrap()
    }
    #[test]
    fn cli_roundtrip_and_management() {
        let s = Setup::new("fs-cli", None, "");
        let local = s.data.join("source");
        let remote = s.data.join("remote");
        let copy = s.data.join("copy");
        let bytes: Vec<_> = (0..150000).map(|n| (n % 251) as u8).collect();
        std::fs::write(&local, &bytes).unwrap();
        s.ok("push", &[text(&local), text(&remote)]);
        assert_eq!(std::fs::metadata(&remote).unwrap().mode() & 0o777, 0o600);
        s.ok("pull", &[text(&remote), text(&copy)]);
        assert_eq!(std::fs::read(&copy).unwrap(), bytes);
        assert_eq!(s.ok("stat", &[text(&remote)]), "file\t150000");
        assert!(
            s.ok("list", &[text(&s.data)])
                .contains("file\t150000\tremote")
        );
        assert!(stderr(&s.fs("push", &[text(&local), text(&remote)])).contains("ALREADY_EXISTS"));
        assert!(
            stderr(&s.fs("push", &[text(&local), text(&remote), "--replace"]))
                .contains("UNSUPPORTED")
        );
        assert_eq!(std::fs::read(&remote).unwrap(), bytes);
        assert!(!s.fs("pull", &[text(&remote), text(&copy)]).status.success());
        std::fs::write(&copy, b"old").unwrap();
        s.ok("pull", &[text(&remote), text(&copy), "--replace"]);
        assert_eq!(std::fs::read(&copy).unwrap(), bytes);
        let moved = s.data.join("moved");
        s.ok("rename", &[text(&remote), text(&moved)]);
        assert!(stderr(&s.fs("rename", &[text(&moved), text(&copy)])).contains("ALREADY_EXISTS"));
        s.ok("rename", &[text(&moved), text(&copy), "--replace"]);
        let folder = s.data.join("folder");
        s.ok("mkdir", &[text(&folder)]);
        assert_eq!(s.ok("list", &[text(&folder)]), "");
        std::fs::write(folder.join("child"), b"x").unwrap();
        assert!(stderr(&s.fs("remove", &[text(&folder)])).contains("NOT_EMPTY"));
        s.ok("remove", &[text(&folder.join("child"))]);
        s.ok("remove", &[text(&folder)]);
        let link = s.data.join("link");
        std::os::unix::fs::symlink(&copy, &link).unwrap();
        assert_eq!(s.ok("stat", &[text(&link)]), "symlink\t-");
        s.ok("remove", &[text(&link)]);
        assert!(copy.exists());
        let sessions = stpt_in(&s.home, &["sessions", &s.dest, "--fingerprint", &s.fp]);
        assert!(sessions.status.success());
        assert!(!stdout(&sessions).contains("150000"));
        let _ = &s.server;
    }
    #[test]
    fn empty_files_and_explicit_sha256() {
        let s = Setup::new("fs-empty", None, "");
        let local = s.data.join("empty");
        std::fs::write(&local, []).unwrap();
        for hash in ["blake3", "sha256"] {
            let remote = s.data.join(hash);
            let copy = s.data.join(format!("{hash}-copy"));
            s.ok("push", &[text(&local), text(&remote), "--hash", hash]);
            s.ok("pull", &[text(&remote), text(&copy), "--hash", hash]);
            assert_eq!(std::fs::metadata(copy).unwrap().len(), 0);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn worker_uses_running_image_after_server_binary_is_unlinked() {
        let location = dir("fs-server-image");
        let binary = location.join("stpt");
        std::fs::copy(env!("CARGO_BIN_EXE_stpt"), &binary).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = Setup::with_binary("fs-unlinked-image", None, "", Some(&binary));
        std::fs::remove_file(&binary).unwrap();
        let local = s.data.join("source");
        let remote = s.data.join("destination");
        std::fs::write(&local, b"running image").unwrap();
        s.ok("push", &[text(&local), text(&remote)]);
        assert_eq!(std::fs::read(&remote).unwrap(), b"running image");
    }
    #[test]
    fn policy_and_local_source_failures() {
        let s = Setup::new("fs-policy", None, "max_file_size = 2\n");
        let source = s.data.join("source");
        let dest = s.data.join("dest");
        std::fs::write(&source, b"too long").unwrap();
        assert!(stderr(&s.fs("push", &[text(&source), text(&dest)])).contains("LIMIT_EXCEEDED"));
        assert!(!dest.exists());
        let fifo = s.data.join("fifo");
        nix::unistd::mkfifo(
            &fifo,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        assert!(!s.fs("push", &[text(&fifo), text(&dest)]).status.success());
        assert!(!s.fs("stat", &["relative"]).status.success());
        assert!(!s.fs("stat", &["/tmp/../etc"]).status.success());
    }
    #[test]
    fn account_permissions_are_not_server_permissions() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let s = Setup::new("fs-account", Some("nobody"), "");
        std::fs::set_permissions(&s.data, std::fs::Permissions::from_mode(0o777)).unwrap();
        let source = s.data.join("source");
        std::fs::write(&source, b"account data").unwrap();
        let dest = s.data.join("dest");
        s.ok("push", &[text(&source), text(&dest)]);
        assert_eq!(
            std::fs::metadata(&dest).unwrap().uid(),
            nix::unistd::User::from_name("nobody")
                .unwrap()
                .unwrap()
                .uid
                .as_raw()
        );
        let secret = s.data.join("secret");
        std::fs::write(&secret, b"private root bytes").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let local = s.data.join("stolen");
        assert!(stderr(&s.fs("pull", &[text(&secret), text(&local)])).contains("ACCESS_DENIED"));
        assert!(!local.exists());
    }
    fn path(path: &Path) -> Value {
        use std::os::unix::ffi::OsStrExt;
        Value::Array(vec![
            Value::Uint(0),
            Value::Array(
                path.as_os_str()
                    .as_bytes()
                    .split(|b| *b == b'/')
                    .filter(|b| !b.is_empty())
                    .map(|b| Value::Bytes(b.to_vec()))
                    .collect(),
            ),
        ])
    }
    struct Worker {
        child: Child,
        input: Option<std::process::ChildStdin>,
        output: std::process::ChildStdout,
    }
    impl Worker {
        fn new() -> Self {
            let mut child = Command::new(env!("CARGO_BIN_EXE_stpt"))
                .args(["__stpt-file-worker", "65535", "8589934592"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            Self {
                input: child.stdin.take(),
                output: child.stdout.take().unwrap(),
                child,
            }
        }
        fn send(&mut self, m: &Message) {
            p::write_ipc(self.input.as_mut().unwrap(), m).unwrap();
        }
        fn recv(&mut self) -> Message {
            p::read_ipc(&mut self.output).unwrap().unwrap()
        }
        fn upload(&mut self, path: &Path, length: u64) {
            self.send(&Message::new(
                wire::FILE_REQUEST,
                vec![
                    (0, Value::Uint(0)),
                    (1, Value::Uint(2)),
                    (2, self::path(path)),
                    (5, Value::Uint(length)),
                ],
            ));
            assert_eq!(self.recv().kind, p::ACCEPTED);
        }
    }
    impl Drop for Worker {
        fn drop(&mut self) {
            drop(self.input.take());
            let _ = std::io::copy(&mut self.output, &mut std::io::sink());
            let _ = self.child.wait();
        }
    }
    #[test]
    fn worker_write_failure_aborts_and_cleans_instead_of_sending_result() {
        use std::os::unix::process::CommandExt;
        let data = dir("re-review-write-failure");
        let target = data.join("target");
        let mut command = Command::new(env!("CARGO_BIN_EXE_stpt"));
        command
            .args(["__stpt-file-worker", "65535", "1048576"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        // SAFETY: only async-signal-safe setrlimit/signal calls in the fork child.
        unsafe {
            command.pre_exec(|| {
                let limit = nix::libc::rlimit {
                    rlim_cur: 128,
                    rlim_max: 128,
                };
                if nix::libc::setrlimit(nix::libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                nix::libc::signal(nix::libc::SIGXFSZ, nix::libc::SIG_IGN);
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        p::write_ipc(
            &mut input,
            &Message::new(
                wire::FILE_REQUEST,
                vec![
                    (0, Value::Uint(0)),
                    (1, Value::Uint(2)),
                    (2, path(&target)),
                    (5, Value::Uint(256)),
                ],
            ),
        )
        .unwrap();
        assert_eq!(p::read_ipc(&mut output).unwrap().unwrap().kind, p::ACCEPTED);
        p::write_ipc(&mut input, &p::data(0, 0, vec![1; 256])).unwrap();
        let failure = p::read_ipc(&mut output).unwrap().unwrap();
        assert_eq!(failure.kind, 0);
        assert_ne!(failure.kind, p::RESULT);
        drop(input);
        assert!(!child.wait().unwrap().success());
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);
    }
    #[test]
    fn worker_integrity_failure_and_interrupt_never_publish() {
        let dir = dir("fs-worker-integrity");
        let target = dir.join("target");
        {
            let mut worker = Worker::new();
            worker.upload(&target, 3);
            worker.send(&p::data(0, 0, b"abc".to_vec()));
            worker.send(&p::end(0, p::Status::Ok, 3, Some([0; 32])));
            assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Integrity);
        }
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        {
            let mut worker = Worker::new();
            worker.upload(&target, (1u64 << 32) + 1);
            drop(worker.input.take());
            assert_eq!(worker.recv().kind, 0);
        }
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }
    #[test]
    fn worker_bad_offsets_and_non_utf8_names() {
        use std::os::unix::ffi::OsStringExt;
        let dir = dir("fs-worker-offset");
        let target = dir.join(std::ffi::OsString::from_vec(vec![0xff]));
        {
            let mut worker = Worker::new();
            worker.upload(&target, 3);
            worker.send(&p::data(0, 1, b"abc".to_vec()));
            let fatal = worker.recv();
            assert_eq!(fatal.kind, 0);
            assert_eq!(
                fatal.field(0),
                Some(&Value::Uint(wire::Code::ProtocolViolation as u64))
            );
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        {
            let mut worker = Worker::new();
            worker.upload(&target, 0);
            worker.send(&p::end(
                0,
                p::Status::Ok,
                0,
                Some(p::Hash::new(1).unwrap().finish()),
            ));
            assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Ok);
        }
        assert!(target.exists());
    }
    #[test]
    fn worker_source_eof_and_reuse_after_refusal() {
        let dir = dir("fs-worker-source");
        let source = dir.join("source");
        std::fs::write(&source, vec![0u8; 1024 * 1024]).unwrap();
        let mut worker = Worker::new();
        worker.send(&Message::new(
            wire::FILE_REQUEST,
            vec![(0, Value::Uint(0)), (1, Value::Uint(1)), (2, path(&source))],
        ));
        assert_eq!(worker.recv().kind, p::ACCEPTED);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&source)
            .unwrap()
            .set_len(0)
            .unwrap();
        let mut count = 0;
        loop {
            let m = worker.recv();
            if m.kind == p::DATA {
                count += match m.field(2).unwrap() {
                    Value::Bytes(b) => b.len() as u64,
                    _ => panic!(),
                };
            } else {
                assert_eq!(m.kind, p::END);
                assert_eq!(p::size(&m, 2).unwrap(), count);
                assert_eq!(p::status(&m).unwrap(), p::Status::Io);
                break;
            }
        }
        worker.send(&p::receipt(0, p::Status::Io));
        assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Io);
        worker.send(&Message::new(
            wire::FILE_REQUEST,
            vec![(0, Value::Uint(1)), (1, Value::Uint(3)), (2, path(&source))],
        ));
        assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Ok);
        std::fs::File::create(&source)
            .unwrap()
            .set_len(65536)
            .unwrap();
        worker.send(&Message::new(
            wire::FILE_REQUEST,
            vec![(0, Value::Uint(2)), (1, Value::Uint(1)), (2, path(&source))],
        ));
        assert_eq!(worker.recv().kind, p::ACCEPTED);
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
            let m = worker.recv();
            if m.kind == p::DATA {
                let bytes = p::bytes(&m, 2, count, 65536).unwrap();
                assert!(bytes.iter().all(|b| *b == 0));
                hash.update(bytes);
                count += bytes.len() as u64;
            } else {
                assert_eq!(count, 65536);
                assert_eq!(
                    p::verify_end(&m, 2, count, 65536, hash.finish()).unwrap(),
                    p::Status::Ok
                );
                break;
            }
        }
        worker.send(&p::receipt(2, p::Status::Ok));
        assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Ok);
    }
    fn request(
        kind: u64,
        path: &Path,
        resume: Value,
        length: Option<u64>,
        algorithm: u64,
    ) -> Message {
        let mut fields = vec![
            (0, Value::Uint(0)),
            (1, Value::Uint(kind)),
            (2, self::path(path)),
            (6, Value::Uint(algorithm)),
            (7, resume),
        ];
        if let Some(n) = length {
            fields.push((5, Value::Uint(n)));
        }
        Message::new(wire::FILE_REQUEST, fields)
    }
    #[test]
    fn worker_resume_upload_rehashes_prefix_and_handles_offset_at_end() {
        for algorithm in [1, 2] {
            let dir = dir(&format!("resume-upload-{algorithm}"));
            let target = dir.join("target");
            let mut worker = Worker::new();
            let mut q = request(
                2,
                &target,
                Value::Array(vec![Value::Uint(0)]),
                Some(6),
                algorithm,
            );
            worker.send(&q);
            let accepted = worker.recv();
            let a = accepted.field(3).unwrap().as_array().unwrap();
            let token = a[0].clone();
            assert_eq!(a[1], Value::Uint(0));
            worker.send(&p::data(0, 0, b"abc".to_vec()));
            worker.send(&Message::new(1, vec![]));
            assert_eq!(worker.recv().kind, 1);
            assert!(!target.exists());
            q.body.retain(|(k, _)| *k != Value::Uint(7));
            q.body
                .push((Value::Uint(7), Value::Array(vec![Value::Uint(1), token])));
            worker.send(&q);
            let accepted = worker.recv();
            let mut hash = p::Hash::new(algorithm).unwrap();
            hash.update(b"abc");
            let a = accepted.field(3).unwrap().as_array().unwrap();
            assert_eq!(a[1], Value::Uint(3));
            assert_eq!(a[2], Value::Bytes(hash.clone().finish().to_vec()));
            worker.send(&p::data(0, 3, b"def".to_vec()));
            worker.send(&Message::new(1, vec![]));
            assert_eq!(worker.recv().kind, 1);
            worker.send(&q);
            let accepted = worker.recv();
            assert_eq!(
                accepted.field(3).unwrap().as_array().unwrap()[1],
                Value::Uint(6)
            );
            hash.update(b"def");
            worker.send(&p::end(0, p::Status::Ok, 6, Some(hash.finish())));
            assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Ok);
            assert_eq!(std::fs::read(&target).unwrap(), b"abcdef");
        }
    }
    #[test]
    fn worker_resume_rejects_changed_parent_and_download_prefix() {
        let dir = dir("resume-parent");
        let parent = dir.join("parent");
        std::fs::create_dir(&parent).unwrap();
        let target = parent.join("target");
        let mut worker = Worker::new();
        let q = request(2, &target, Value::Array(vec![Value::Uint(0)]), Some(3), 1);
        worker.send(&q);
        let token = worker.recv().field(3).unwrap().as_array().unwrap()[0].clone();
        worker.send(&p::data(0, 0, b"abc".to_vec()));
        worker.send(&Message::new(1, vec![]));
        worker.recv();
        std::fs::rename(&parent, dir.join("old-parent")).unwrap();
        std::fs::create_dir(&parent).unwrap();
        worker.send(&request(
            2,
            &target,
            Value::Array(vec![Value::Uint(1), token]),
            Some(3),
            1,
        ));
        assert_eq!(
            p::status(&worker.recv()).unwrap(),
            p::Status::ResumeUnavailable
        );
        assert!(!target.exists());
        drop(worker);
        let source = dir.join("source");
        std::fs::write(&source, b"abcdef").unwrap();
        for algorithm in [1, 2] {
            for (length, offset, good) in [(6, 3, true), (6, 6, true), (7, 3, true), (6, 3, false)]
            {
                let mut worker = Worker::new();
                let mut hash = p::Hash::new(algorithm).unwrap();
                hash.update(if good { &b"abcdef"[..offset] } else { b"bad" });
                worker.send(&request(
                    1,
                    &source,
                    Value::Array(vec![
                        Value::Uint(2),
                        Value::Uint(length),
                        Value::Uint(offset as u64),
                        Value::Bytes(hash.clone().finish().to_vec()),
                    ]),
                    None,
                    algorithm,
                ));
                let first = worker.recv();
                if length != 6 || !good {
                    assert_eq!(p::status(&first).unwrap(), p::Status::ResumeUnavailable);
                    continue;
                }
                assert_eq!(first.kind, p::ACCEPTED);
                assert_eq!(
                    first.field(3),
                    Some(&Value::Array(vec![Value::Uint(offset as u64)]))
                );
                let mut count = offset as u64;
                loop {
                    let m = worker.recv();
                    if m.kind == p::DATA {
                        let bytes = p::bytes(&m, 0, count, 6).unwrap();
                        hash.update(bytes);
                        count += bytes.len() as u64;
                    } else {
                        assert_eq!(
                            p::verify_end(&m, 0, count, 6, hash.finish()).unwrap(),
                            p::Status::Ok
                        );
                        break;
                    }
                }
                worker.send(&p::receipt(0, p::Status::Ok));
                assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Ok);
            }
        }
    }
    #[test]
    fn cli_resume_opt_in_roundtrip_leaves_no_partial_or_token() {
        let s = Setup::new("fs-cli-resume", None, "");
        let source = s.data.join("source");
        let remote = s.data.join("remote");
        let copy = s.data.join("copy");
        let data = vec![93; 150000];
        std::fs::write(&source, &data).unwrap();
        let push = s.data.join("push-state");
        let pull = s.data.join("pull-state");
        s.ok(
            "push",
            &[text(&source), text(&remote), "--resume-state", text(&push)],
        );
        s.ok(
            "pull",
            &[text(&remote), text(&copy), "--resume-state", text(&pull)],
        );
        assert_eq!(std::fs::read(copy).unwrap(), data);
        for dir in [push, pull] {
            assert!(!dir.join("record").exists());
            assert!(!dir.join("data").exists());
        }
    }
    struct Raw {
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        _control: (quinn::SendStream, quinn::RecvStream),
    }
    impl Raw {
        async fn login(s: &Setup) -> Self {
            let addr = format!("127.0.0.1:{}", s.server.port).parse().unwrap();
            let endpoint = super::quic::client(addr).unwrap();
            let check = super::tls::ServerKeyCheck::new(super::tls::Expected {
                stored: None,
                fingerprint: Some(s.fp.parse().unwrap()),
            });
            let connection = super::quic::connect(&endpoint, addr, "localhost", check)
                .await
                .unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let hello = Message::new(
                wire::CLIENT_HELLO,
                vec![
                    (0, Value::Array(vec![Value::Uint(0xff000001)])),
                    (
                        1,
                        Value::Map(vec![(
                            Value::Uint(1),
                            Value::Map(vec![
                                (Value::Uint(0), Value::Uint(1)),
                                (Value::Uint(1), Value::Uint(8)),
                            ]),
                        )]),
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
            let key = super::auth::UserKey::load(&s.home.join("stpt/id_ml_dsa")).unwrap();
            let account = s.dest.split('@').next().unwrap();
            let q = key.request(&super::auth::exporter(&connection).unwrap(), account);
            wire::write_message(&mut send, &q.to_message(), 65535)
                .await
                .unwrap();
            assert!(
                super::auth::result_from_message(
                    &wire::read_message(&mut recv, 65535).await.unwrap().unwrap()
                )
                .unwrap()
            );
            Self {
                endpoint,
                connection,
                _control: (send, recv),
            }
        }
        async fn open(&self, q: &Message) -> (quinn::SendStream, quinn::RecvStream, Message) {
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
        async fn close(self) {
            self.connection.close(wire::Code::NoError.varint(), b"");
            self.endpoint.wait_idle().await;
        }
    }
    #[test]
    #[ignore = "manual Tier RE >4GiB scenario; sparse source and bounded hash sink"]
    fn review_download_above_four_gib() {
        let s = Setup::new("re-review-large", None, "");

        let length = (1u64 << 32) + 65536;
        let source = s.data.join("large-sparse");
        let file = std::fs::File::create(&source).unwrap();
        file.set_len(length).unwrap();
        drop(file);
        super::quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(600), async {
                let client = Raw::login(&s).await;
                let request = Message::new(
                    wire::FILE_REQUEST,
                    vec![(0, Value::Uint(0)), (1, Value::Uint(1)), (2, path(&source))],
                );
                let (mut send, mut recv, a) = client.open(&request).await;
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
                    p::status(&wire::read_message(&mut recv, 65535).await.unwrap().unwrap())
                        .unwrap(),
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
        let s = Setup::new("re-review-upload-fin", None, "");
        let target = s.data.join("target");
        super::quic::runtime().unwrap().block_on(async{tokio::time::timeout(std::time::Duration::from_secs(8),async{let client=Raw::login(&s).await;let fresh=request(2,&target,Value::Array(vec![Value::Uint(0)]),Some(6),1);let(mut send,mut recv,a)=client.open(&fresh).await;assert_eq!(a.kind,p::ACCEPTED);send.finish().unwrap();assert!(matches!(wire::read_message(&mut recv,65535).await,Err(wire::StreamError::Reset(code)) if code==wire::Code::NoError.varint()),"interrupted upload must be Channel-local");assert!(client.connection.close_reason().is_none());let q=Message::new(wire::FILE_REQUEST,vec![(0,Value::Uint(0)),(1,Value::Uint(3)),(2,path(&target))]);let(_,_,m)=client.open(&q).await;assert_eq!(p::status(&m).unwrap(),p::Status::NotFound);client.close().await;}).await.unwrap();});
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root for protected audit storage"]
    fn mandatory_audit_blocks_exec_until_journal_recovers() {
        let audit = PathBuf::from("/root").join(format!("stpt-rj001-audit-{}", std::process::id()));
        std::fs::create_dir(&audit).unwrap();
        let settings = format!("[audit]\ndirectory='{}'\nmandatory=true", audit.display());
        let account =
            std::env::var("STPT_TEST_OWNER").expect("set STPT_TEST_OWNER to a login Account");
        let user = nix::unistd::User::from_name(&account).unwrap().unwrap();
        assert!(!user.uid.is_root());
        let s = Setup::new("rj001-audit", Some(&account), &settings);
        nix::unistd::chown(&s.data, Some(user.uid), Some(user.gid)).unwrap();
        let marker = s.data.join("marker");
        let exec = || {
            stpt_in(
                &s.home,
                &[
                    "exec",
                    &s.dest,
                    "--fingerprint",
                    &s.fp,
                    "--no-shell",
                    "/usr/bin/touch",
                    text(&marker),
                ],
            )
        };
        let baseline = exec();
        assert!(baseline.status.success(), "{}", stderr(&baseline));
        std::fs::remove_file(&marker).unwrap();
        let lock = std::fs::File::open(audit.join("events")).unwrap();
        lock.try_lock().unwrap();
        assert_eq!(exec().status.code(), Some(255));
        assert!(!marker.try_exists().unwrap());
        drop(lock);
        assert!(exec().status.success() && marker.is_file());
        drop(s);
        std::fs::remove_dir_all(audit).unwrap();
    }

    #[test]
    #[ignore = "requires root and a separate nobody Account"]
    fn rh001_concurrent_publication_audit() {
        assert!(nix::unistd::geteuid().is_root());
        let directory =
            PathBuf::from("/root").join(format!("stpt-rh001-transfer-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let settings = format!(
            "[audit]\ndirectory='{}'\nmandatory=true",
            directory.display()
        );
        let s = Setup::new("rh001-upload", Some("nobody"), &settings);
        let user = nix::unistd::User::from_name("nobody").unwrap().unwrap();
        let data = PathBuf::from("/tmp").join(format!("stpt-rh001-upload-{}", std::process::id()));
        std::fs::create_dir(&data).unwrap();
        nix::unistd::chown(&data, Some(user.uid), Some(user.gid)).unwrap();
        let target = data.join("private-name-rh001");
        super::quic::runtime().unwrap().block_on(async {
            let a = Raw::login(&s).await;
            let b = Raw::login(&s).await;
            let q = Message::new(
                wire::FILE_REQUEST,
                vec![
                    (0, Value::Uint(0)),
                    (1, Value::Uint(2)),
                    (2, path(&target)),
                    (5, Value::Uint(0)),
                ],
            );
            let ((mut sa, mut ra, ma), (mut sb, mut rb, mb)) = tokio::join!(a.open(&q), b.open(&q));
            assert_eq!((ma.kind, mb.kind), (p::ACCEPTED, p::ACCEPTED));
            let end = p::end(0, p::Status::Ok, 0, Some(*blake3::hash(&[]).as_bytes()));
            for (tx, rx, expected) in [
                (&mut sa, &mut ra, p::Status::Ok),
                (&mut sb, &mut rb, p::Status::Exists),
            ] {
                wire::write_message(tx, &end, 65535).await.unwrap();
                let m = wire::read_message(rx, 65535).await.unwrap().unwrap();
                assert_eq!(p::status(&m).unwrap(), expected);
            }
            tokio::join!(a.close(), b.close());
        });
        drop(s);
        let log = std::fs::read_to_string(directory.join("events")).unwrap();
        assert!(log.contains("file.write completed 0") && log.contains("file.write failed 3"));
        assert!(!log.contains("private-name-rh001"));
        std::fs::remove_dir_all(directory).unwrap();
        std::fs::remove_dir_all(data).unwrap();
    }
    #[test]
    fn file_fin_cancels_only_channel_under_download_backpressure() {
        super::quic::runtime().unwrap().block_on(async{tokio::time::timeout(std::time::Duration::from_secs(8),async{
            let s=Setup::new("re-review-fin",None,"file_timeout=1\n");let source=s.data.join("source");std::fs::File::create(&source).unwrap().set_len(32*1024*1024).unwrap();let client=Raw::login(&s).await;
            let request=Message::new(wire::FILE_REQUEST,vec![(0,Value::Uint(0)),(1,Value::Uint(1)),(2,path(&source))]);let(mut send,mut recv,a)=client.open(&request).await;assert_eq!(a.kind,p::ACCEPTED);send.finish().unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
            assert!(matches!(wire::read_message(&mut recv,65535).await,Err(wire::StreamError::Reset(code)) if code==wire::Code::NoError.varint()),"FIN must cancel the active operation without a Connection error");
            assert!(client.connection.close_reason().is_none());let stat=Message::new(wire::FILE_REQUEST,vec![(0,Value::Uint(0)),(1,Value::Uint(3)),(2,path(&source))]);let(_,_,m)=client.open(&stat).await;assert_eq!(p::status(&m).unwrap(),p::Status::Ok);client.close().await;
        }).await.unwrap();});
    }
    #[test]
    fn server_retention_timeout_busy_cancel_and_consumed_token() {
        super::quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
                let s = Setup::new("resume-server", None, "file_timeout=2\n");
                let target = s.data.join("target");
                let client = Raw::login(&s).await;
                let fresh = request(2, &target, Value::Array(vec![Value::Uint(0)]), Some(6), 1);
                let (mut send, mut recv, accepted) = client.open(&fresh).await;
                assert_eq!(accepted.kind, p::ACCEPTED);
                let token = accepted.field(3).unwrap().as_array().unwrap()[0].clone();
                let resume = request(
                    2,
                    &target,
                    Value::Array(vec![Value::Uint(1), token]),
                    Some(6),
                    1,
                );
                let (_, _, busy) = client.open(&resume).await;
                assert_eq!(p::status(&busy).unwrap(), p::Status::ResumeBusy);
                wire::write_message(&mut send, &p::data(0, 0, b"abc".to_vec()), 65535)
                    .await
                    .unwrap();
                // Wait for the complete DATA message to reach staging: a QUIC
                // reset may legitimately discard unacknowledged DATA.
                loop {
                    let written = std::fs::read_dir(&s.data)
                        .unwrap()
                        .filter_map(Result::ok)
                        .filter(|e| e.file_name().to_string_lossy().starts_with(".stpt-"))
                        .any(|e| {
                            std::fs::metadata(e.path().join("data")).is_ok_and(|m| m.len() == 3)
                        });
                    if written {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                // Peer TIMEOUT explicitly qualifies; connection remains usable.
                send.reset(wire::Code::Timeout.varint()).unwrap();
                recv.stop(wire::Code::Timeout.varint()).unwrap();
                let second = Raw::login(&s).await;
                let (mut send, mut recv, accepted) = loop {
                    let attempt = second.open(&resume).await;
                    if attempt.2.kind == p::RESULT
                        && p::status(&attempt.2).unwrap() == p::Status::ResumeBusy
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        continue;
                    }
                    break attempt;
                };
                assert_eq!(accepted.kind, p::ACCEPTED);
                assert_eq!(
                    accepted.field(3).unwrap().as_array().unwrap()[1],
                    Value::Uint(3)
                );
                assert!(!target.exists());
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
                    p::status(&wire::read_message(&mut recv, 65535).await.unwrap().unwrap())
                        .unwrap(),
                    p::Status::Ok
                );
                let (_, _, unavailable) = second.open(&resume).await;
                assert_eq!(
                    p::status(&unavailable).unwrap(),
                    p::Status::ResumeUnavailable
                );
                assert_eq!(std::fs::read(&target).unwrap(), b"abcdef");
                send.finish().unwrap();
                let _ = wire::read_message(&mut recv, 65535).await;
                // Explicit cancellation must discard, never retain, another upload.
                let cancel_target = s.data.join("cancelled");
                let q = request(
                    2,
                    &cancel_target,
                    Value::Array(vec![Value::Uint(0)]),
                    Some(6),
                    1,
                );
                let (mut send, mut recv, a) = second.open(&q).await;
                let token = a.field(3).unwrap().as_array().unwrap()[0].clone();
                wire::write_message(&mut send, &p::data(0, 0, b"abc".to_vec()), 65535)
                    .await
                    .unwrap();
                send.reset(wire::Code::NoError.varint()).unwrap();
                recv.stop(wire::Code::NoError.varint()).unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                let q = request(
                    2,
                    &cancel_target,
                    Value::Array(vec![Value::Uint(1), token]),
                    Some(6),
                    1,
                );
                let (_, _, a) = second.open(&q).await;
                assert_eq!(p::status(&a).unwrap(), p::Status::ResumeUnavailable);
                assert!(!cancel_target.exists());
                client.close().await;
                second.close().await;
            })
            .await
            .unwrap();
        });
    }
    #[test]
    fn server_deadline_retains_and_restart_discards_unpublished_staging() {
        super::quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(12),async {
                let mut s=Setup::new("resume-restart",None,"file_timeout=1\n");let target=s.data.join("target");let client=Raw::login(&s).await;
                let q=request(2,&target,Value::Array(vec![Value::Uint(0)]),Some(6),1);
                let(mut send,mut recv,a)=client.open(&q).await;let token=a.field(3).unwrap().as_array().unwrap()[0].clone();
                wire::write_message(&mut send,&p::data(0,0,b"abc".to_vec()),65535).await.unwrap();
                assert!(matches!(wire::read_message(&mut recv,65535).await,Err(wire::StreamError::Reset(c)) if c==wire::Code::Timeout.varint()));
                assert!(!target.exists());assert_eq!(std::fs::read_dir(&s.data).unwrap().count(),1);
                client.close().await;
                let replacement=RunningServer::start(&["--listen","127.0.0.1:0","--config",&s.config]);
                let old=std::mem::replace(&mut s.server,replacement);assert_eq!(old.stop(),Some(0));
                s.dest=format!("{}@127.0.0.1:{}",s.dest.split('@').next().unwrap(),s.server.port);
                let client=Raw::login(&s).await;let q=request(2,&target,Value::Array(vec![Value::Uint(1),token]),Some(6),1);
                let(_,_,a)=client.open(&q).await;assert_eq!(p::status(&a).unwrap(),p::Status::ResumeUnavailable);
                assert_eq!(std::fs::read_dir(&s.data).unwrap().count(),0);assert!(!target.exists());client.close().await;
            }).await.unwrap();
        });
    }
    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires root and two local test users with login shells"]
    fn retained_session_refuses_a_foreign_authenticated_account() {
        assert!(nix::unistd::geteuid().is_root());
        super::quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(45), async {
                let owner_name = std::env::var("STPT_TEST_OWNER").expect("set STPT_TEST_OWNER");
                let foreign_name = std::env::var("STPT_TEST_FOREIGN").expect("set STPT_TEST_FOREIGN");
                let uid = |name: &str| nix::unistd::User::from_name(name).unwrap().unwrap().uid;
                assert_ne!(uid(&owner_name), uid(&foreign_name));
                assert!(!uid(&owner_name).is_root() && !uid(&foreign_name).is_root());
                let mut s = Setup::new("session-owner-reconnect", Some(&owner_name), "log_level='debug'");
                let owner_destination = s.dest.clone();
                let keys = Path::new(&s.config).with_file_name("authorized_keys");
                std::fs::copy(keys.join(&owner_name), keys.join(&foreign_name)).unwrap();
                let owner = Raw::login(&s).await;
                let (mut tx, mut rx) = owner.connection.open_bi().await.unwrap();
                let create = Message::new(wire::CHANNEL_OPEN, vec![
                    (0, Value::Uint(1)), (1, Value::Null),
                    (3, Value::Array(vec![Value::Text("/bin/cat".into())])),
                ]);
                wire::write_message(&mut tx, &create, 65535).await.unwrap();
                let attached = wire::read_message(&mut rx, 65535).await.unwrap().unwrap();
                assert_eq!(attached.kind, wire::TERMINAL_ATTACHED);
                let id = attached.field(0).unwrap().clone();
                let attach = Message::new(wire::CHANNEL_OPEN, vec![(0, Value::Uint(1)), (1, id.clone())]);
                let pids = s.server.worker_pids("Session output service ready");
                assert_eq!(pids.len(), 1);
                let status = std::fs::read_to_string(format!("/proc/{}/status", pids[0])).unwrap();
                let ids: Vec<_> = status.lines().find_map(|s| s.strip_prefix("Uid:")).unwrap()
                    .split_whitespace().map(|s| s.parse::<u32>().unwrap()).collect();
                assert_eq!(ids, [uid(&owner_name).as_raw(); 4]);
                owner.close().await;
                s.dest = format!("{foreign_name}@127.0.0.1:{}", s.server.port);
                let foreign = Raw::login(&s).await;
                let (mut tx, mut rx) = foreign.connection.open_bi().await.unwrap();
                wire::write_message(&mut tx, &attach, 65535).await.unwrap();
                assert!(matches!(rx.read(&mut [0]).await, Err(quinn::ReadError::Reset(code)) if code == wire::Code::SessionNotFound.varint()));
                foreign.close().await;
                s.dest = owner_destination;
                let owner = Raw::login(&s).await;
                let (mut tx, mut rx) = owner.connection.open_bi().await.unwrap();
                wire::write_message(&mut tx, &attach, 65535).await.unwrap();
                let attached = wire::read_message(&mut rx, 65535).await.unwrap().unwrap();
                assert_eq!(attached.kind, wire::TERMINAL_ATTACHED);
                assert_eq!(attached.field(0), Some(&id));
                let marker = b"after reconnect";
                let data = Message::new(wire::TERMINAL_DATA, vec![(0, Value::Bytes(marker.to_vec()))]);
                wire::write_message(&mut tx, &data, 65535).await.unwrap();
                let mut received = Vec::new();
                while received.len() < marker.len() {
                    let echoed = wire::read_message(&mut rx, 65535).await.unwrap().unwrap();
                    assert_eq!(echoed.kind, wire::TERMINAL_DATA);
                    let Some(Value::Bytes(bytes)) = echoed.field(0) else { panic!("missing terminal data") };
                    received.extend_from_slice(bytes);
                }
                assert_eq!(received, marker);
                owner.close().await;
            }).await.unwrap();
        });
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn transport_refuses_root_and_its_supervisors_account() {
        let own = nix::unistd::User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .unwrap()
            .name;
        for account in ["root", own.as_str()] {
            let config = server_config(
                "transport-identity-denied",
                &format!("restartable_transport=true\ntransport_account={account:?}"),
            );
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
            let log = server_until_listening(&["--config", &config, "--listen", "127.0.0.1:0"])
                .join("\n");
            assert!(log.contains("distinct non-root UID"), "{log}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn owner_returns_to_live_pty_after_transport_is_killed() {
        let owner = std::env::var("STPT_TEST_OWNER").ok();
        let mut config = "restartable_transport=true".to_owned();
        if let Ok(net) = std::env::var("STPT_TEST_TRANSPORT_ACCOUNT") {
            config.push_str(&format!("\ntransport_account={net:?}"));
        }
        let s = Setup::new("transport-restart-pty", owner.as_deref(), &config);
        super::quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(30), restart_and_attach(&s))
                .await
                .unwrap()
        });
    }

    #[cfg(target_os = "linux")]
    async fn restart_and_attach(s: &Setup) {
        let client = Raw::login(&s).await;
        let original_binding = super::auth::exporter(&client.connection).unwrap();
        let (mut send, mut recv) = client.connection.open_bi().await.unwrap();
        let size = Value::Map(vec![
            (Value::Uint(0), Value::Text("xterm".into())),
            (Value::Uint(1), Value::Uint(80)),
            (Value::Uint(2), Value::Uint(24)),
        ]);
        let script = "stty -echo; trap 'echo signalled:$$' USR1; read saved; echo saved:$saved:$$:$(tty); while ! read next; do :; done; echo resumed:$saved:$next:$$:$(tty):$(stty size); exit 37";
        let open = Message::new(
            wire::CHANNEL_OPEN,
            vec![
                (0, Value::Uint(1)),
                (1, Value::Null),
                (2, size),
                (3, Value::Text(script.into())),
            ],
        );
        wire::write_message(&mut send, &open, 65535).await.unwrap();
        let attached = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
        assert_eq!(attached.kind, wire::TERMINAL_ATTACHED);
        let id = attached.field(0).unwrap().clone();
        async fn line(recv: &mut quinn::RecvStream, prefix: &str) -> String {
            let mut data = Vec::new();
            loop {
                let m = wire::read_message(recv, 65535).await.unwrap().unwrap();
                assert_eq!(m.kind, wire::TERMINAL_DATA);
                let Some(Value::Bytes(b)) = m.field(0) else {
                    panic!("missing terminal bytes")
                };
                data.extend_from_slice(b);
                if let Some((_, tail)) = String::from_utf8_lossy(&data).split_once(prefix)
                    && let Some((value, _)) = tail.split_once('\n')
                {
                    return value.trim().into();
                }
            }
        }
        let input = |text: &str| {
            Message::new(
                wire::TERMINAL_DATA,
                vec![(0, Value::Bytes(text.as_bytes().into()))],
            )
        };
        wire::write_message(&mut send, &input("first\n"), 65535)
            .await
            .unwrap();
        let shell = line(&mut recv, "saved:first:").await;
        assert!(shell.contains(":/dev/pts/"), "{shell}");
        let brokers = s.server.worker_pids("Session OS broker ready");
        assert_eq!(brokers.len(), 1);
        let broker = brokers[0];
        let shell_pid = shell.split_once(':').unwrap().0.parse::<u32>().unwrap();
        let proc_status = |pid| std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let broker_status = proc_status(broker);
        s.server.assert_server_sandbox();
        assert!(
            broker_status.lines().any(|l| l == "Seccomp:\t2"),
            "{broker_status}"
        );
        assert!(
            broker_status.lines().any(|l| l == "NoNewPrivs:\t1"),
            "{broker_status}"
        );
        let status = proc_status(shell_pid);
        assert!(
            status.lines().any(|l| l == format!("PPid:\t{broker}")),
            "{status}"
        );
        let account = s.dest.split_once('@').unwrap().0;
        let uid = nix::unistd::User::from_name(account)
            .unwrap()
            .unwrap()
            .uid
            .to_string();
        assert!(
            status
                .lines()
                .find(|l| l.starts_with("Uid:"))
                .unwrap()
                .split_whitespace()
                .skip(1)
                .all(|n| n == uid)
        );
        let children = s.server.worker_pids("QUIC transport ready");
        assert_eq!(children.len(), 1);
        let pid = children[0];
        let check_transport = |pid| {
            for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
                let status = std::fs::read_to_string(task.unwrap().path().join("status")).unwrap();
                assert!(status.lines().any(|line| line == "Seccomp:\t2"), "{status}");
                assert!(
                    status.lines().any(|line| line == "NoNewPrivs:\t1"),
                    "{status}"
                );
            }
            if let Ok(net) = std::env::var("STPT_TEST_TRANSPORT_ACCOUNT") {
                let net = nix::unistd::User::from_name(&net).unwrap().unwrap();
                let status = proc_status(pid);
                let check = |field: &str, value: &str| {
                    let actual = status
                        .lines()
                        .find_map(|l| l.strip_prefix(field))
                        .unwrap()
                        .trim();
                    assert_eq!(actual, value, "{field} for PID {pid}");
                };
                let uid = net.uid.to_string();
                check("Uid:", &[uid.as_str(); 4].join("\t"));
                check("Groups:", "");
                for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
                    check(field, "0000000000000000");
                }
                check("NoNewPrivs:", "1");
                assert!(proc_status(broker).lines().any(|l| l == "Uid:\t0\t0\t0\t0"));
                assert!(!net.uid.is_root());
                eprintln!(
                    "Verified transport PID {pid}, UID {uid}, empty groups and zero capabilities; broker PID {broker}, UID 0"
                );
            }
        };
        let socket_inode = || {
            let address = format!("0100007F:{:04X}", s.server.port);
            let udp = std::fs::read_to_string("/proc/net/udp").unwrap();
            let mut rows = udp
                .lines()
                .filter(|l| l.split_whitespace().nth(1) == Some(address.as_str()));
            let inode = rows
                .next()
                .unwrap()
                .split_whitespace()
                .nth(9)
                .unwrap()
                .to_owned();
            assert!(rows.next().is_none());
            inode
        };
        let inode = socket_inode();
        let held = |pid| {
            std::fs::read_dir(format!("/proc/{pid}/fd"))
                .unwrap()
                .flatten()
                .filter_map(|f| std::fs::read_link(f.path()).ok())
                .any(|target| target == std::path::PathBuf::from(format!("socket:[{inode}]")))
        };
        assert!(held(s.server.pid()));
        check_transport(pid);
        assert!(
            std::fs::read_to_string(format!("/proc/{pid}/status"))
                .unwrap()
                .lines()
                .any(|l| l == format!("PPid:\t{}", s.server.pid()))
        );
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        )
        .unwrap();
        let replacement = loop {
            let pids = s.server.worker_pids("QUIC transport ready");
            if pids.len() == 2 {
                break pids[1];
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        };
        assert_ne!(pid, replacement);
        check_transport(replacement);
        assert_eq!(socket_inode(), inode);
        assert!(held(s.server.pid()));
        eprintln!(
            "Public UDP port {}, kernel socket inode {inode} before and after restart",
            s.server.port
        );
        let owner = Raw::login(&s).await;
        assert_ne!(
            super::auth::exporter(&owner.connection).unwrap(),
            original_binding
        );
        let (mut tx, mut rx) = owner.connection.open_bi().await.unwrap();
        wire::write_message(
            &mut tx,
            &Message::new(
                wire::CHANNEL_OPEN,
                vec![(0, Value::Uint(1)), (1, id.clone())],
            ),
            65535,
        )
        .await
        .unwrap();
        let a = wire::read_message(&mut rx, 65535).await.unwrap().unwrap();
        assert_eq!(a.kind, wire::TERMINAL_ATTACHED);
        assert_eq!(a.field(0), Some(&id));
        let signal = Message::new(wire::TERMINAL_SIGNAL, vec![(0, Value::Uint(6))]);
        wire::write_message(&mut tx, &signal, 65535).await.unwrap();
        assert_eq!(line(&mut rx, "signalled:").await, shell_pid.to_string());
        let resize = Message::new(
            wire::TERMINAL_RESIZE,
            vec![(1, Value::Uint(101)), (2, Value::Uint(42))],
        );
        wire::write_message(&mut tx, &resize, 65535).await.unwrap();
        wire::write_message(&mut tx, &input("second\n"), 65535)
            .await
            .unwrap();
        assert_eq!(
            line(&mut rx, "resumed:first:second:").await,
            format!("{shell}:42 101")
        );
        eprintln!(
            "QUIC transport PID {pid} -> {replacement}, broker {broker}, shell UID {uid}, shell PID and PTY {shell}"
        );
        let exit = wire::read_message(&mut rx, 65535).await.unwrap().unwrap();
        assert_eq!(exit.kind, wire::TERMINAL_EXIT);
        assert_eq!(exit.field(0), Some(&Value::Uint(37)));
        owner.close().await;
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn service_loss_stops_both_sessions_and_releases_listener() {
        use nix::{
            sys::signal::{Signal, kill},
            unistd::Pid,
        };
        use std::time::Duration;

        for role in ["Session OS broker ready", "Authorization service ready"] {
            let s = Setup::new(
                "service-loss",
                None,
                "restartable_transport=true\nlog_level='debug'",
            );
            super::quic::runtime().unwrap().block_on(async {
                tokio::time::timeout(Duration::from_secs(40), async {
                    let mut live = Vec::new();
                    for i in 0..2 {
                        let client = Raw::login(&s).await;
                        let path = s.data.join(format!("session-{i}.pid"));
                        let script = format!("echo $$ > '{}'; exec sleep 120", path.display());
                        let (mut send, mut recv) = client.connection.open_bi().await.unwrap();
                        let open = Message::new(
                            wire::CHANNEL_OPEN,
                            vec![
                                (0, Value::Uint(1)),
                                (1, Value::Null),
                                (3, Value::Text(script)),
                            ],
                        );
                        wire::write_message(&mut send, &open, 65535).await.unwrap();
                        let attached = wire::read_message(&mut recv, 65535).await.unwrap().unwrap();
                        assert_eq!(attached.kind, wire::TERMINAL_ATTACHED);
                        let pid = loop {
                            if let Some(pid) = std::fs::read_to_string(&path)
                                .ok()
                                .and_then(|v| v.trim().parse::<u32>().ok())
                            {
                                break pid;
                            }
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        };
                        live.push((client, send, recv, pid));
                    }
                    let victims = s.server.worker_pids(role);
                    assert!(!victims.is_empty(), "{role}");
                    kill(Pid::from_raw(victims[0] as i32), Signal::SIGKILL).unwrap();
                    assert!(s.server.wait_for_log("lost"), "{role}");
                    for (client, _, _, pid) in live {
                        client.connection.closed().await;
                        while Path::new(&format!("/proc/{pid}")).exists() {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                    let addr = format!("127.0.0.1:{}", s.server.port);
                    let _replacement =
                        RunningServer::start(&["--listen", &addr, "--config", &s.config]);
                    Raw::login(&s).await.close().await;
                })
                .await
                .expect(role);
            });
        }
    }

    #[test]
    fn root_server_hides_upload_token_from_another_authenticated_account() {
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        super::quic::runtime().unwrap().block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut s = Setup::new("resume-foreign-account", None, "");
                let keys = Path::new(&s.config)
                    .with_file_name("authorized_keys")
                    .join("nobody");
                std::fs::write(&keys, format!("{TEST_USER_KEY_LINE}\n")).unwrap();
                std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o644)).unwrap();
                let owner = Raw::login(&s).await;
                let path = s.data.join("target");
                let q = request(2, &path, Value::Array(vec![Value::Uint(0)]), Some(6), 1);
                let (mut send, mut recv, a) = owner.open(&q).await;
                let token = a.field(3).unwrap().as_array().unwrap()[0].clone();
                let q = request(
                    2,
                    &path,
                    Value::Array(vec![Value::Uint(1), token]),
                    Some(6),
                    1,
                );
                let (_, _, a) = owner.open(&q).await;
                assert_eq!(p::status(&a).unwrap(), p::Status::ResumeBusy);
                s.dest = format!("nobody@127.0.0.1:{}", s.server.port);
                let foreign = Raw::login(&s).await;
                let (_, _, a) = foreign.open(&q).await;
                assert_eq!(p::status(&a).unwrap(), p::Status::ResumeUnavailable);
                assert!(a.field(2).is_none());
                send.reset(wire::Code::NoError.varint()).unwrap();
                recv.stop(wire::Code::NoError.varint()).unwrap();
                owner.close().await;
                foreign.close().await;
            })
            .await
            .unwrap();
        });
    }
    #[test]
    fn native_posix_cli_metadata_symlink_and_creation_policy() {
        use std::ffi::OsString;
        use std::fs::{File, FileTimes};
        use std::os::unix::ffi::OsStringExt;
        use std::time::{Duration, UNIX_EPOCH};
        let s = Setup::new("fs-metadata", None, "");
        let file = s
            .data
            .join(OsString::from_vec(vec![b'n', 0xff, b'\\', b'\n']));
        std::fs::write(&file, b"abc").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o6751)).unwrap();
        File::open(&file)
            .unwrap()
            .set_times(FileTimes::new().set_modified(UNIX_EPOCH - Duration::from_millis(500)))
            .unwrap();
        let invoke = |command: &str, path: &Path, metadata: bool| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_stpt"));
            c.args(["fs", command, &s.dest, "--fingerprint", &s.fp])
                .arg(path);
            if metadata {
                c.arg("--metadata");
            }
            c.env("APPDATA", &s.home)
                .env("HOME", &s.home)
                .env("XDG_CONFIG_HOME", &s.home)
                .output()
                .unwrap()
        };
        let meta = invoke("stat", &file, true);
        assert!(meta.status.success(), "{}", stderr(&meta));
        assert_eq!(stdout(&meta), "file\t3\t[-1,500000000]\t751\t-");
        let plain = invoke("stat", &file, false);
        assert_eq!(stdout(&plain), "file\t3");
        let list = invoke("list", &s.data, true);
        assert!(list.status.success(), "{}", stderr(&list));
        assert!(stdout(&list).contains("n\\xff\\\\\\n\t[-1,500000000]\t751\t-"));
        let link = s.data.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let meta = invoke("stat", &link, true);
        assert!(meta.status.success());
        let fields = stdout(&meta);
        let parts: Vec<_> = fields.split('\t').collect();
        assert_eq!(parts[0], "symlink");
        assert_eq!(parts[1], "-");
        assert_eq!(parts[3], "777");
        let target = s.data.join("uploaded");
        let out = Command::new(env!("CARGO_BIN_EXE_stpt"))
            .args(["fs", "push", &s.dest, "--fingerprint", &s.fp])
            .arg(&file)
            .arg(&target)
            .env("HOME", &s.home)
            .env("XDG_CONFIG_HOME", &s.home)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        let meta = std::fs::metadata(&target).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert!(meta.mtime() >= 0);
        assert_eq!(std::fs::read(target).unwrap(), b"abc");
        let sparse = s.data.join("sparse");
        File::create(&sparse)
            .unwrap()
            .set_len(p::DEFAULT_MAX_SIZE + 1)
            .unwrap();
        assert_eq!(
            s.ok("stat", &[text(&sparse)]),
            format!("file\t{}", p::DEFAULT_MAX_SIZE + 1)
        );
    }
    #[test]
    fn worker_paths_distinguish_shape_content_and_unsupported_kind() {
        let mut worker = Worker::new();
        let windows = Value::Array(vec![
            Value::Uint(1),
            Value::Text("C".into()),
            Value::Array(vec![Value::Text("Data".into())]),
        ]);
        let message = |id: u64, path: Value| {
            Message::new(
                wire::FILE_REQUEST,
                vec![(0, Value::Uint(id)), (1, Value::Uint(3)), (2, path)],
            )
        };
        worker.send(&message(0, windows));
        assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Unsupported);
        for (id, name) in [
            (1, b"..".to_vec()),
            (2, b"a/b".to_vec()),
            (3, b"a\0b".to_vec()),
            (4, vec![]),
        ] {
            let posix = Value::Array(vec![Value::Uint(0), Value::Array(vec![Value::Bytes(name)])]);
            worker.send(&message(id, posix));
            assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::InvalidPath);
        }
        let malformed = Value::Array(vec![
            Value::Uint(0),
            Value::Array(vec![Value::Text("wrong type".into())]),
        ]);
        let root = Value::Array(vec![Value::Uint(0), Value::Array(vec![])]);
        worker.send(&Message::new(
            wire::FILE_REQUEST,
            vec![(0, Value::Uint(5)), (1, Value::Uint(99)), (2, root.clone())],
        ));
        assert_eq!(worker.recv(), p::result(5, p::Status::Unsupported, None));
        worker.send(&message(6, root));
        assert_eq!(p::status(&worker.recv()).unwrap(), p::Status::Ok);
        worker.send(&message(7, malformed));
        let failure = worker.recv();
        assert_eq!(failure.kind, 0);
        assert_eq!(
            failure.field(0),
            Some(&Value::Uint(wire::Code::ProtocolViolation as u64))
        );
    }
}
