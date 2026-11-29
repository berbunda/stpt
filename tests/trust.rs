//! Server Identity and trust store (PROTOCOL.md §9): Server key, first contact,
//! out-of-band fingerprint, changed key, `stpt trust`.

mod common;

use common::{dir, stderr, stdout, stpt_in};

#[test]
fn trust_list_and_remove() {
    let home = dir("trust-list");
    std::fs::create_dir_all(home.join("stpt")).unwrap();
    std::fs::write(
        home.join("stpt").join("known_servers"),
        "# test\nhost.example:843 AAAA\n[::1]:900 AAAAAAAA\n",
    )
    .unwrap();

    let out = stpt_in(&home, &["trust", "list"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let list = stdout(&out);
    let lines: Vec<_> = list.lines().collect();
    assert_eq!(lines.len(), 2, "{list}");
    assert!(lines[0].starts_with("host.example:843 SHA256:"), "{list}");
    assert!(lines[1].starts_with("[::1]:900 SHA256:"), "{list}");

    let out = stpt_in(&home, &["trust", "remove", "HOST.example"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = stpt_in(&home, &["trust", "list"]);
    assert_eq!(stdout(&out), lines[1]);

    let out = stpt_in(&home, &["trust", "remove", "host.example"]);
    assert_eq!(out.status.code(), Some(255));
    assert_eq!(
        stderr(&out),
        "stpt: trust store: no entry for host.example:843"
    );
}

#[test]
fn damaged_trust_store_is_an_error() {
    let home = dir("trust-damaged");
    std::fs::create_dir_all(home.join("stpt")).unwrap();
    let path = home.join("stpt").join("known_servers");
    std::fs::write(&path, "host.example:843\n").unwrap();
    let out = stpt_in(&home, &["trust", "list"]);
    assert_eq!(out.status.code(), Some(255));
    assert_eq!(
        stderr(&out),
        format!(
            "stpt: trust store: {}:1: expected HOST:PORT KEY",
            path.display()
        )
    );
}

#[test]
fn ml_dsa_server_identity_and_downgrade_policy() {
    use common::{RunningServer, server_config};

    let home = dir("pq-trust-client");
    common::user_key(&home);
    let pq = server_config("pq-trust-server", "identity_algorithm = 'ml-dsa-65'");
    let ed = server_config("pq-trust-classic", "");
    let fingerprint = |config: &str| {
        let out = stpt_in(&home, &["server", "--config", config, "--fingerprint"]);
        assert!(out.status.success(), "{}", stderr(&out));
        stdout(&out)
    };
    #[cfg(windows)]
    let account = std::env::var("USERNAME").unwrap();
    #[cfg(unix)]
    let account = stdout(
        &std::process::Command::new("id")
            .arg("-un")
            .output()
            .unwrap(),
    );
    let authorized = std::path::Path::new(&pq)
        .with_file_name("authorized_keys")
        .join(&account);
    std::fs::write(&authorized, common::TEST_USER_KEY_LINE).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(authorized, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let pq_fp = fingerprint(&pq);
    assert_eq!(pq_fp, fingerprint(&pq));
    let ed_fp = fingerprint(&ed);
    let start =
        |config: &str, addr: &str| RunningServer::start(&["--config", config, "--listen", addr]);
    let classic = start(&ed, "127.0.0.1:0");
    let address = format!("127.0.0.1:{}", classic.port);
    let dest = format!("{account}@{address}");
    let login = |opts: &[&str]| {
        let mut args = vec!["sessions", &dest];
        args.extend_from_slice(opts);
        stpt_in(&home, &args)
    };
    let pins = home.join("stpt/known_servers");
    let denied = login(&["--require-ml-dsa-65", "--fingerprint", &ed_fp]);
    assert!(!denied.status.success());
    assert!(!pins.exists());
    drop(classic);

    let server = start(&pq, &address);
    for opts in [
        &[
            "--require-x25519mlkem768",
            "--require-ml-dsa-65",
            "--fingerprint",
            pq_fp.as_str(),
        ][..],
        &[],
    ] {
        let out = login(opts);
        assert!(out.status.success(), "{}", stderr(&out));
    }
    let before = std::fs::read(&pins).unwrap();
    assert!(stdout(&stpt_in(&home, &["trust", "list"])).contains(&pq_fp));
    drop(server);
    let _replacement = start(&ed, &address);
    let denied = login(&["--fingerprint", &ed_fp]);
    assert!(!denied.status.success());
    assert!(!stderr(&denied).contains("did not accept the key"));
    assert_eq!(std::fs::read(pins).unwrap(), before);
}

#[test]
fn planned_rotation_requires_old_signature_and_live_successor() {
    use common::{RunningServer, server_config};
    use std::path::Path;

    let home = dir("rotation-client");
    let old = server_config("rotation-old", "");
    let new = server_config("rotation-new", "");
    let fp = |config: &str| {
        let out = stpt_in(&home, &["server", "--fingerprint", "--config", config]);
        assert!(out.status.success(), "{}", stderr(&out));
        stdout(&out)
    };
    let old_fp = fp(&old);
    let new_fp = fp(&new);
    let generated = stpt_in(&home, &["keygen", "--label", "rotation test"]);
    assert!(generated.status.success());
    #[cfg(windows)]
    let account = std::env::var("USERNAME").unwrap();
    #[cfg(unix)]
    let account = stdout(
        &std::process::Command::new("id")
            .arg("-un")
            .output()
            .unwrap(),
    );
    for config in [&old, &new] {
        let keys = Path::new(config)
            .with_file_name("authorized_keys")
            .join(&account);
        std::fs::write(&keys, &generated.stdout).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(keys, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let start =
        |config: &str, bind: &str| RunningServer::start(&["--listen", bind, "--config", config]);
    let server = start(&old, "127.0.0.1:0");
    let address = format!("127.0.0.1:{}", server.port);
    let dest = format!("{account}@{address}");
    let login = |extra: &[&str]| {
        let mut args = vec!["sessions", &dest];
        args.extend_from_slice(extra);
        stpt_in(&home, &args)
    };
    let old_key = Path::new(&old).with_file_name("server_key");
    let new_key = Path::new(&new).with_file_name("server_key");
    let issue = |addr: &str| {
        let out = stpt_in(
            &home,
            &[
                "rotation-proof",
                addr,
                "--old-key",
                old_key.to_str().unwrap(),
                "--new-key",
                new_key.to_str().unwrap(),
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        stdout(&out)
    };
    let proof = issue(&address);
    let rotate = |token: &str| {
        stpt_in(
            &home,
            &[
                "trust",
                "rotate",
                &address,
                token,
                "--require-x25519mlkem768",
            ],
        )
    };
    assert!(!rotate(&proof).status.success()); // empty store
    assert!(login(&["--fingerprint", &old_fp]).status.success());
    let pins = home.join("stpt/known_servers");
    let before = std::fs::read(&pins).unwrap();
    assert!(!rotate(&proof).status.success()); // live Server still has the old key
    assert_eq!(std::fs::read(&pins).unwrap(), before);
    drop(server);
    let successor = start(&new, &address);
    assert!(!login(&["--fingerprint", &new_fp]).status.success());
    let mut tampered = proof.clone().into_bytes();
    tampered[80] = if tampered[80] == b'A' { b'B' } else { b'A' };
    for bad in [
        "invalid",
        &issue("elsewhere.example:843"),
        std::str::from_utf8(&tampered).unwrap(),
    ] {
        assert!(!rotate(bad).status.success());
        assert_eq!(std::fs::read(&pins).unwrap(), before);
    }
    let out = rotate(&proof);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), format!("{address} {new_fp}"));
    assert!(login(&[]).status.success());
    assert!(!login(&["--fingerprint", &old_fp]).status.success());
    let after = std::fs::read(&pins).unwrap();
    assert!(!rotate(&proof).status.success()); // replay
    drop(successor);
    let _retired = start(&old, &address);
    assert!(!login(&[]).status.success());
    assert_eq!(std::fs::read(&pins).unwrap(), after);
}

#[cfg(unix)]
mod server {
    use super::*;
    use common::{RunningServer, server_config};

    /// `stpt server --fingerprint`: creates the key at the first call.
    fn fingerprint(config: &str) -> (String, String) {
        let out = stpt_in(
            &dir("trust-fp-home"),
            &["server", "--fingerprint", "--config", config],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        (stdout(&out), stderr(&out))
    }

    #[test]
    fn server_key_is_created_once_and_private() {
        use std::os::unix::fs::PermissionsExt;

        let config = server_config("trust-key", "");
        let (fp, log) = fingerprint(&config);
        assert!(fp.starts_with("SHA256:") && fp.len() == 50, "{fp}");
        assert!(log.contains("Server key created"), "{log}");
        let (again, log) = fingerprint(&config);
        assert_eq!(again, fp);
        assert!(!log.contains("created"), "{log}");

        let key = std::path::Path::new(&config).with_file_name("server_key");
        let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
        let out = stpt_in(
            &dir("trust-fp-home"),
            &["server", "--fingerprint", "--config", &config],
        );
        assert_eq!(out.status.code(), Some(255));
        assert!(
            stderr(&out).contains("permissions 640 are too open"),
            "{}",
            stderr(&out)
        );
    }

    #[test]
    fn first_contact_fingerprint_and_changed_key() {
        let config = server_config("trust-flow", "");
        let (fp, _) = fingerprint(&config);
        let server = RunningServer::start(&["--listen", "127.0.0.1:0", "--config", &config]);
        let port = server.port;
        let address = format!("127.0.0.1:{port}");
        let dest = format!("alice@{address}");
        let home = dir("trust-flow-home");
        common::user_key(&home);
        let reached_auth = |out: &std::process::Output| {
            stderr(out).starts_with("stpt: the Server did not accept the key")
        };

        // First contact without a terminal and without --fingerprint: refused.
        let out = stpt_in(&home, &["connect", &dest]);
        assert_eq!(out.status.code(), Some(255));
        let err = stderr(&out);
        assert!(
            err.starts_with(&format!(
                "stpt: the key of the Server {address} is not known\n  fingerprint: {fp}\n"
            )),
            "{err}"
        );
        assert_eq!(stdout(&stpt_in(&home, &["trust", "list"])), "");

        // A wrong fingerprint: refused, nothing stored.
        let wrong = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        let out = stpt_in(&home, &["connect", &dest, "--fingerprint", wrong]);
        assert_eq!(out.status.code(), Some(255));
        let err = stderr(&out);
        assert!(err.contains("does not match --fingerprint"), "{err}");
        assert!(err.contains(&format!("presented: {fp}")), "{err}");
        assert_eq!(stdout(&stpt_in(&home, &["trust", "list"])), "");

        // The right fingerprint: the Connection is established and the key stored.
        let out = stpt_in(&home, &["connect", &dest, "--fingerprint", &fp]);
        assert!(reached_auth(&out), "{}", stderr(&out));
        assert_eq!(
            stdout(&stpt_in(&home, &["trust", "list"])),
            format!("{address} {fp}")
        );

        // Known key: no fingerprint needed.
        let out = stpt_in(&home, &["sessions", &dest]);
        assert!(reached_auth(&out), "{}", stderr(&out));

        // Same address, new Server key: refused, both fingerprints shown.
        drop(server);
        let config = server_config("trust-flow-new", "");
        let (new_fp, _) = fingerprint(&config);
        let _server = RunningServer::start(&["--listen", &address, "--config", &config]);
        let out = stpt_in(&home, &["connect", &dest, "--fingerprint", &new_fp]);
        assert_eq!(out.status.code(), Some(255));
        let err = stderr(&out);
        assert!(
            err.starts_with(&format!(
                "stpt: the key of the Server {address} has changed"
            )),
            "{err}"
        );
        assert!(err.contains(&format!("stored:    {fp}\n")), "{err}");
        assert!(err.contains(&format!("presented: {new_fp}\n")), "{err}");
        assert!(
            err.ends_with(&format!("stpt trust remove {address}")),
            "{err}"
        );

        // Replacing the key is a separate explicit action.
        let out = stpt_in(&home, &["trust", "remove", &address]);
        assert!(out.status.success(), "{}", stderr(&out));
        let out = stpt_in(&home, &["connect", &dest, "--fingerprint", &new_fp]);
        assert!(reached_auth(&out), "{}", stderr(&out));
        assert_eq!(
            stdout(&stpt_in(&home, &["trust", "list"])),
            format!("{address} {new_fp}")
        );
    }
}
