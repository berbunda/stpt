//! User authentication between the real Client and Server (PROTOCOL.md §12).

mod common;

#[test]
fn keygen_validates_label_before_creating_custom_identity() {
    use common::{dir, stderr, stdout, stpt_in};
    let home = dir("auth-keygen-custom");
    let path = home.join("custom identity");
    let identity = path.to_str().unwrap();
    for bad in ["", " padded", "bad\nline", &"я".repeat(33)] {
        let out = stpt_in(&home, &["keygen", "-i", identity, "--label", bad]);
        assert_eq!(out.status.code(), Some(2));
        assert!(!path.exists());
    }
    let out = stpt_in(&home, &["keygen", "-i", identity]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out).len(), 2632);
    assert!(path.is_file());
    assert!(!home.join("stpt/id_ml_dsa").exists());
}

#[test]
fn user_key_parameter_sets_and_legacy_refusal() {
    use common::{dir, stderr, stdout, stpt_in};
    let home = dir("auth-user-parameters");
    for (algorithm, encoded_len) in [
        ("ml-dsa-44", 1780),
        ("ml-dsa-65", 2632),
        ("ml-dsa-87", 3488),
    ] {
        let path = home.join(algorithm);
        let args = [
            "keygen",
            "--algorithm",
            algorithm,
            "-i",
            path.to_str().unwrap(),
        ];
        let out = stpt_in(&home, &args);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out).len(), encoded_len);
        let before = std::fs::read(&path).unwrap();
        assert!(!stpt_in(&home, &args).status.success());
        assert!(std::fs::read(&path).unwrap() == before);
    }
    let path = common::user_key(&home);
    std::fs::write(&path,"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIPSgAC0ev0Odcs+ZVkJmGoVuFuG4QdHWbwBYaB3GW1Qp\n-----END PRIVATE KEY-----\n").unwrap();
    let out = stpt_in(&home, &["sessions", "alice@127.0.0.1:1"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("expected an ML-DSA user key"),
        "{}",
        stderr(&out)
    );
}

#[cfg(unix)]
mod server {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::common::{RunningServer, dir, server_config, stderr, stdout, stpt_in};

    /// The Account the tests run as: it exists on this system.
    fn account() -> String {
        let out = std::process::Command::new("id")
            .arg("-un")
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn user_key_authorization() {
        let config = server_config("auth-flow", "");
        let out = stpt_in(
            &dir("auth-fp"),
            &["server", "--fingerprint", "--config", &config],
        );
        let fingerprint = stdout(&out);
        let server = RunningServer::start(&["--listen", "127.0.0.1:0", "--config", &config]);
        #[cfg(target_os = "linux")]
        server.assert_server_sandbox();
        let account = account();
        let dest = format!("{account}@127.0.0.1:{}", server.port);
        let home = dir("auth-home");
        let login = || stpt_in(&home, &["sessions", &dest, "--fingerprint", &fingerprint]);

        // No user key: the Client says how to create one, before it connects.
        let err = stderr(&login());
        assert!(err.starts_with("stpt: no user key at "), "{err}");
        assert!(err.contains("stpt keygen"), "{err}");

        // A key the Server does not know: refused, with the line to add.
        let generated = stpt_in(&home, &["keygen", "--label", "test key"]);
        assert!(generated.status.success(), "{}", stderr(&generated));
        let line = stdout(&generated);
        let encoded = line.strip_suffix(" test key").unwrap();
        let key = home.join("stpt/id_ml_dsa");
        assert!(!stpt_in(&home, &["keygen"]).status.success());
        let err = stderr(&login());
        assert!(
            err.starts_with("stpt: the Server did not accept the key SHA256:"),
            "{err}"
        );
        assert!(
            err.contains(&format!("for the Account {account}\n")),
            "{err}"
        );
        assert!(err.ends_with(encoded), "{err}");

        // The administrator authorizes the key: the Connection is Authenticated.
        let keys = Path::new(&config).with_file_name("authorized_keys");
        let file = keys.join(&account);
        std::fs::write(&file, &generated.stdout).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let out = login();
        assert!(out.status.success(), "{}", stderr(&out));

        // Two generated identities, one real Account. Listing remains available
        // to the observer while only the original identity can run a process.
        let observer = dir("auth-observer");
        let generated_observer = stpt_in(&observer, &["keygen", "--label", "observer"]);
        assert!(generated_observer.status.success());
        std::fs::write(
            &file,
            format!("{line}\nallow=list {}\n", stdout(&generated_observer)),
        )
        .unwrap();
        let args = [
            "exec",
            &dest,
            "--fingerprint",
            &fingerprint,
            "--no-shell",
            "/usr/bin/id",
            "-un",
        ];
        let refused = stpt_in(&observer, &args);
        assert!(!refused.status.success());
        assert!(
            stderr(&refused).contains("CHANNEL_REJECTED"),
            "{}",
            stderr(&refused)
        );
        let allowed = stpt_in(&home, &args);
        assert!(allowed.status.success(), "{}", stderr(&allowed));
        assert_eq!(stdout(&allowed), account);
        assert!(
            stpt_in(
                &observer,
                &["sessions", &dest, "--fingerprint", &fingerprint]
            )
            .status
            .success()
        );

        // A file others may change is ignored.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(stderr(&login()).starts_with("stpt: the Server did not accept the key"));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

        // Another Account with the same key: refused like an unknown key.
        let other = format!("no-such-account-stpt@127.0.0.1:{}", server.port);
        let out = stpt_in(&home, &["sessions", &other, "--fingerprint", &fingerprint]);
        assert!(stderr(&out).starts_with("stpt: the Server did not accept the key"));

        // A user key readable by others is refused before connecting.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = stderr(&login());
        assert!(err.contains("permissions 644 are too open"), "{err}");

        // --identity selects another key file.
        let moved = home.join("other_key");
        std::fs::rename(&key, &moved).unwrap();
        std::fs::set_permissions(&moved, std::fs::Permissions::from_mode(0o600)).unwrap();
        let out = stpt_in(
            &home,
            &[
                "sessions",
                &dest,
                "--fingerprint",
                &fingerprint,
                "-i",
                moved.to_str().unwrap(),
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
    }
}
