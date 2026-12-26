//! Use only a disposable local signer. Holding its sole IPC channel blocks other clients.
use super::*;
use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_87, UnparsedPublicKey};

pub(crate) async fn occupy(c: &Config) -> io::Result<impl AsyncRead + AsyncWrite + Unpin> {
    #[cfg(target_os = "linux")]
    let mut pipe = linux::connect(c, linux::uid(&c.signer_account)?.as_raw()).await?;
    #[cfg(windows)]
    let mut pipe = windows::connect(c).await?;
    // A public-key reply confirms that the service is waiting for our ACK.
    pipe.write_u8(PUBLIC).await?;
    let n = pipe.read_u16().await? as usize;
    if !(1..=MAX_REPLY).contains(&n) {
        return Err(invalid());
    }
    pipe.read_exact(&mut vec![0; n]).await?;
    Ok(pipe)
}

fn saturate(c: &Config, algo: ServerAlgorithm, child: bool) {
    let rt = runtime().unwrap();
    let remote = signing_worker(c, algo, child).unwrap();
    let verifier = match algo {
        ServerAlgorithm::MlDsa65 => &ML_DSA_65,
        ServerAlgorithm::MlDsa87 => &ML_DSA_87,
    };
    let check = |i: u8| {
        let msg = transcript(&[i; 32]);
        let sig = remote.sign(&msg)?;
        UnparsedPublicKey::new(verifier, &remote.spki[22..])
            .verify(&msg, &sig)
            .unwrap();
        Ok::<(), rustls::Error>(())
    };
    check(0).unwrap();
    let mut pipe = rt
        .block_on(async { tokio::time::timeout(DEADLINE, occupy(c)).await })
        .unwrap()
        .unwrap();
    std::thread::scope(|scope| {
        let (send, recv) = mpsc::channel();
        let launch = |i| {
            let send = send.clone();
            let check = &check;
            scope.spawn(move || send.send(check(i)).unwrap());
        };
        launch(1);
        // Give the worker a head start on its blocked OS exchange.
        std::thread::sleep(Duration::from_millis(100));
        for i in 2..=(QUEUE_SIZE + 2) as u8 {
            launch(i);
        }
        let error = recv
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains("busy"), "{error}");
        assert!(matches!(recv.try_recv(), Err(mpsc::TryRecvError::Empty)));
        rt.block_on(pipe.write_u8(1)).unwrap();
        drop(pipe);
        for _ in 0..=QUEUE_SIZE {
            recv.recv_timeout(DEADLINE).unwrap().unwrap();
        }
    });
    // Let the service's own read deadline expire, without an ACK.
    let mut stalled = rt
        .block_on(async { tokio::time::timeout(DEADLINE, occupy(c)).await })
        .unwrap()
        .unwrap();
    let start = std::time::Instant::now();
    let closed = rt
        .block_on(async {
            tokio::time::timeout(DEADLINE + Duration::from_secs(2), stalled.read_u8()).await
        })
        .unwrap();
    assert!(closed.is_err() && start.elapsed() >= Duration::from_secs(2));
    check(99).unwrap();
    println!(
        "{algo:?} child={child} busy=1 verified=17 stalled={:?} recovered",
        start.elapsed()
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an isolated two-user signer fixture from tools/rl003-ipc.sh"]
fn rl003_ipc() {
    let (cfg, _) = config::load_server(Some(Path::new("/tmp/rl003/server.toml"))).unwrap();
    let c = cfg.tls_signer.as_ref().unwrap();
    native::check_identity(c, false).unwrap();
    assert_eq!(
        std::fs::File::open(key_path(&cfg).unwrap())
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    for child in [false, true] {
        saturate(c, cfg.signature_algorithm().unwrap(), child);
    }
}

#[cfg(windows)]
#[test]
#[ignore = "requires STPT_RL008_BIN and a local account"]
fn rl003_ipc() {
    use std::{
        io::BufRead,
        os::windows::process::CommandExt,
        process::{Child, Command, Stdio},
    };
    struct Service(Child, std::path::PathBuf);
    impl Drop for Service {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
    for profile in ["baseline", "enhanced"] {
        let name = format!("rl003-{}-{profile}", std::process::id());
        let root = std::env::temp_dir().join(&name);
        std::fs::create_dir(&root).unwrap();
        crate::windows_security::make_private(&root).unwrap();
        let path = root.join("server.toml");
        let key = root.join("key");
        let sid = crate::windows_security::current_sid_text().unwrap();
        // Exercise owner access without creating an OS account or granting Users access.
        std::fs::write(&path,format!("identity_key={key:?}\ntransport_profile='{profile}'\n[tls_signer]\nendpoint='{name}'\nsigner_account='{sid}'\ntransport_account='S-1-5-18'\n")).unwrap();
        crate::windows_security::make_private(&path).unwrap();
        let (cfg, _) = config::load_server(Some(&path)).unwrap();
        let child = Command::new(std::env::var_os("STPT_RL008_BIN").unwrap())
            .args(["tls-signer", "--config"])
            .arg(&path)
            .creation_flags(0x08000000)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut service = Service(child, root);
        let stderr = service.0.stderr.take().unwrap();
        let (ready, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stderr)
                .lines()
                .map_while(Result::ok)
            {
                if line.contains("TLS signer ready") {
                    let _ = ready.send(());
                } else {
                    eprintln!("{line}");
                }
            }
        });
        rx.recv_timeout(Duration::from_secs(15))
            .expect("TLS signer startup");
        saturate(
            cfg.tls_signer.as_ref().unwrap(),
            cfg.signature_algorithm().unwrap(),
            false,
        );
    }
}

#[cfg(windows)]
#[test]
#[ignore = "run only via tests/tls_signer_windows.ps1 in a disposable Windows VM"]
fn windows_transport_signer() {
    let (cfg, _) = config::load_server(Some(Path::new("server.toml"))).unwrap();
    let c = cfg.tls_signer.as_ref().unwrap();
    native::check_identity(c, false).unwrap();
    assert_eq!(
        std::fs::File::open(key_path(&cfg).unwrap())
            .unwrap_err()
            .raw_os_error(),
        Some(5)
    );
    saturate(c, cfg.signature_algorithm().unwrap(), false);
    let rt = runtime().unwrap();
    rt.block_on(async {
        let mut pipe = tokio::time::timeout(DEADLINE, occupy(c))
            .await
            .unwrap()
            .unwrap();
        println!("RL003 holding signer");
        std::io::Write::flush(&mut std::io::stdout()).unwrap();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "release");
        pipe.write_u8(1).await.unwrap();
    });
}
