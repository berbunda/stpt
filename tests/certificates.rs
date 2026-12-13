//! PI006 interoperability with certificates and CRLs issued by OpenSSL.
mod common;

use common::{RunningServer, dir, server_config, stderr, stpt_in};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn eventually(mut condition: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !condition() {
        assert!(
            std::time::Instant::now() < deadline,
            "policy did not take effect"
        );
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
}

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "openssl {args:?}: {}", stderr(&out));
}

fn authority(base: &Path, name: &str) -> PathBuf {
    let dir = base.join(name);
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("index"), "").unwrap();
    fs::write(dir.join("serial"), "1000\n").unwrap();
    fs::write(dir.join("crlnumber"), "1000\n").unwrap();
    fs::write(dir.join("openssl.cnf"), "[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\nserial=serial\ncrlnumber=crlnumber\nnew_certs_dir=.\ncertificate=root.pem\nprivate_key=root.key\ndefault_md=default\ndefault_days=1\ndefault_crl_days=7\npolicy=subject\nunique_subject=no\n[subject]\ncommonName=supplied\n").unwrap();
    openssl(
        &dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ed25519",
            "-noenc",
            "-keyout",
            "root.key",
            "-out",
            "root.pem",
            "-days",
            "7",
            "-subj",
            &format!("/CN={name}"),
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    crl(&dir);
    dir
}

fn crl(dir: &Path) {
    openssl(
        dir,
        &[
            "ca",
            "-config",
            "openssl.cnf",
            "-gencrl",
            "-out",
            "list.pem",
        ],
    );
    let mut bundle = fs::read(dir.join("root.pem")).unwrap();
    bundle.extend(fs::read(dir.join("list.pem")).unwrap());
    fs::write(dir.join("bundle.pem"), bundle).unwrap();
}

fn issue(dir: &Path, name: &str, key: &Path, usage: &str, san: &str, days: &str) -> PathBuf {
    openssl(
        dir,
        &[
            "req",
            "-new",
            "-key",
            key.to_str().unwrap(),
            "-subj",
            &format!("/CN={name}"),
            "-out",
            "request.pem",
        ],
    );
    openssl(dir, &["req", "-in", "request.pem", "-verify", "-noout"]);
    fs::write(dir.join("leaf.cnf"),format!("[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName={san}\n")).unwrap();
    let file = format!("{name}.pem");
    openssl(
        dir,
        &[
            "ca",
            "-batch",
            "-config",
            "openssl.cnf",
            "-extfile",
            "leaf.cnf",
            "-extensions",
            "leaf",
            "-in",
            "request.pem",
            "-out",
            &file,
            "-notext",
            "-days",
            days,
        ],
    );
    dir.join(file)
}

#[test]
#[ignore = "requires the OpenSSL CLI for fresh ML-DSA user certificates and CRLs"]
fn certificate_grants_follow_the_issuing_anchor() {
    let config = server_config("cert-grant-scope", "");
    let work = Path::new(&config).parent().unwrap();
    let first = authority(work, "first");
    let second = authority(work, "second");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for policy in [
            PathBuf::from(&config),
            first.join("bundle.pem"),
            second.join("bundle.pem"),
        ] {
            fs::set_permissions(policy, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let key = work.join("user.key");
    openssl(
        work,
        &["genpkey", "-algorithm", "ML-DSA-65", "-out", "user.key"],
    );
    let cert = |issuer: &Path| {
        issue(
            issuer,
            "user",
            &key,
            "clientAuth",
            "URI:urn:stpt:alice",
            "1",
        )
    };
    let first_cert = cert(&first);
    let second_cert = cert(&second);
    let grant = |bundle: &Path, rights: &str| {
        format!(
            "[[user_ca]]\nbundle = {bundle:?}\n[[user_ca.grants]]\naccount = 'alice'\nuri = 'urn:stpt:alice'\nrights = '{rights}'\n"
        )
    };
    let first_grant = grant(&first.join("bundle.pem"), "list");
    let configure = |second_bundle: &Path| {
        fs::write(
            &config,
            first_grant.clone() + &grant(second_bundle, "create"),
        )
        .unwrap();
    };
    let check = |cert: &Path, account: &str, right: &str| {
        common::stpt(&[
            "cert",
            "check",
            cert.to_str().unwrap(),
            "--config",
            &config,
            "--account",
            account,
            "--right",
            right,
        ])
    };

    configure(&second.join("bundle.pem"));
    for (cert, allowed, denied) in [
        (&first_cert, "list", "create"),
        (&second_cert, "create", "list"),
    ] {
        let result = check(cert, "alice", allowed);
        assert!(result.status.success(), "{}", stderr(&result));
        assert!(stderr(&check(cert, "alice", denied)).contains("requested right is not granted"));
        assert!(stderr(&check(cert, "bob", allowed)).contains("no grant for this Account"));
    }

    // Bundle paths can differ while identifying the same trust anchor.
    let alias = work.join("same-anchor.pem");
    fs::copy(first.join("bundle.pem"), &alias).unwrap();
    configure(&alias);
    let duplicate = check(&first_cert, "alice", "list");
    assert!(!duplicate.status.success());
    assert!(stderr(&duplicate).contains("duplicate certificate grant for the same CA"));
}

#[test]
#[ignore = "requires OpenSSL with ML-DSA support for Server certificates and CRLs"]
fn organizational_ca_login_and_revocation() {
    let home = dir("cert-client");
    #[cfg(windows)]
    common::windows_security::make_private(&home).unwrap();
    let config = server_config("cert-server", "log_level='debug'");
    let work = Path::new(&config).parent().unwrap();
    let cli = |args: &[&str]| stpt_in(&home, args);
    let user_key = home.join("stpt/id_ml_dsa");
    let server_identity = cli(&["server", "--config", &config, "--fingerprint"]);
    assert!(
        server_identity.status.success(),
        "{}",
        stderr(&server_identity)
    );
    let server_fingerprint = common::stdout(&server_identity);
    assert!(cli(&["keygen"]).status.success());
    let original_key = fs::read(&user_key).unwrap();
    let exported = work.join("exported.key");
    let export = || {
        cli(&[
            "cert",
            "export-key",
            user_key.to_str().unwrap(),
            "--out",
            exported.to_str().unwrap(),
        ])
    };
    assert!(export().status.success());
    assert!(!export().status.success());
    assert!(fs::read(&user_key).unwrap() == original_key);
    for (key, public) in [(&user_key, "original.pub"), (&exported, "exported.pub")] {
        openssl(
            work,
            &[
                "pkey",
                "-in",
                key.to_str().unwrap(),
                "-pubout",
                "-out",
                public,
            ],
        );
    }
    assert_eq!(
        fs::read(work.join("original.pub")).unwrap(),
        fs::read(work.join("exported.pub")).unwrap()
    );
    let server_ca = authority(work, "server-ca");
    let user_ca = authority(work, "user-ca");
    issue(
        &user_ca,
        "exported",
        &exported,
        "clientAuth",
        "URI:urn:stpt:alice",
        "1",
    );
    let server_cert = issue(
        &server_ca,
        "host",
        &work.join("server_key"),
        "serverAuth",
        "IP:127.0.0.1",
        "3",
    );
    let user = issue(
        &user_ca,
        "user",
        &user_key,
        "clientAuth",
        "URI:urn:stpt:alice",
        "1",
    );
    let other = issue(
        &user_ca,
        "other",
        &user_key,
        "clientAuth",
        "URI:urn:stpt:Alice",
        "1",
    );
    let long = issue(
        &user_ca,
        "long",
        &user_key,
        "clientAuth",
        "URI:urn:stpt:alice",
        "2",
    );
    let wrong_usage = issue(
        &user_ca,
        "wrong-usage",
        &user_key,
        "serverAuth",
        "URI:urn:stpt:alice",
        "1",
    );
    #[cfg(windows)]
    let account = std::env::var("USERNAME").unwrap();
    #[cfg(unix)]
    let account = common::stdout(&Command::new("id").arg("-un").output().unwrap());
    let original = fs::read_to_string(&config).unwrap();
    let server_policy = format!(
        "{original}\ncertificate_chain = {:?}\n[[user_ca]]\nbundle = {:?}\n[[user_ca.grants]]\naccount = {:?}\nuri = 'urn:stpt:alice'\nrights = 'list'\n",
        server_cert,
        user_ca.join("bundle.pem"),
        account
    );
    fs::write(&config, &server_policy).unwrap();
    let wrong_host = issue(
        &server_ca,
        "wrong-host",
        &work.join("server_key"),
        "serverAuth",
        "DNS:wrong.example",
        "3",
    );
    let start = |bind: &str| RunningServer::start(&["--config", &config, "--listen", bind]);
    let server = start("127.0.0.1:0");
    let addr = format!("127.0.0.1:{}", server.port);
    let dest = format!("{account}@{addr}");
    let client_config = home.join("stpt/config.toml");
    let policy = |host: &str, bundle: &Path| {
        fs::write(
            &client_config,
            format!("[server_ca]\n{host:?} = {bundle:?}\n"),
        )
        .unwrap()
    };
    let run = |cmd: &str, dest: &str, cert: &Path| {
        cli(&[cmd, dest, "--user-certificate", cert.to_str().unwrap()])
    };
    let login = |cert: &Path| run("sessions", &dest, cert);
    let pins = home.join("stpt/known_servers");
    assert!(!login(&user).status.success());
    policy(&addr, &user_ca.join("bundle.pem"));
    assert!(!login(&user).status.success());
    policy(&addr, &server_ca.join("bundle.pem"));
    let ok = login(&user);
    assert!(ok.status.success(), "{}", stderr(&ok));
    let login_with_fingerprint = |fp: &str| {
        cli(&[
            "sessions",
            &dest,
            "--user-certificate",
            user.to_str().unwrap(),
            "--fingerprint",
            fp,
        ])
    };
    let matching = login_with_fingerprint(&server_fingerprint);
    assert!(matching.status.success(), "{}", stderr(&matching));
    let mismatch = login_with_fingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert!(!mismatch.status.success());
    assert!(
        stderr(&mismatch).contains("does not match --fingerprint"),
        "{}",
        stderr(&mismatch)
    );
    assert!(!pins.exists());
    drop(server);
    fs::write(
        &config,
        server_policy.replace(&format!("{server_cert:?}"), &format!("{wrong_host:?}")),
    )
    .unwrap();
    let wrong_server = start(&addr);
    assert!(!login(&user).status.success());
    drop(wrong_server);
    fs::write(&config, &server_policy).unwrap();
    let server = start(&addr);
    #[cfg(target_os = "linux")]
    {
        let pids = server.worker_pids("Authorization service ready");
        assert_eq!(pids.len(), 1);
        let tasks = fs::read_dir(format!("/proc/{}/task", pids[0])).unwrap();
        let mut count = 0;
        for task in tasks {
            let status = fs::read_to_string(task.unwrap().path().join("status")).unwrap();
            assert!(status.lines().any(|line| line == "Seccomp:\t2"), "{status}");
            assert!(
                status.lines().any(|line| line == "NoNewPrivs:\t1"),
                "{status}"
            );
            count += 1;
        }
        assert!(count >= 2, "authority dispatcher and IPC reader");
    }
    let check_user = |right: &str| {
        cli(&[
            "cert",
            "check",
            user.to_str().unwrap(),
            "--account",
            &account,
            "--config",
            &config,
            "--right",
            right,
        ])
    };
    let check_host = |cert: &Path| {
        cli(&[
            "cert",
            "check",
            cert.to_str().unwrap(),
            "--server",
            &addr,
            "--config",
            client_config.to_str().unwrap(),
        ])
    };
    let checked = check_user("list");
    assert!(checked.status.success(), "{}", stderr(&checked));
    assert!(common::stdout(&checked).contains("URI: urn:stpt:alice"));
    assert!(!check_user("create").status.success());
    assert!(check_host(&server_cert).status.success());
    assert!(!check_host(&wrong_host).status.success());
    let restricted_policy = server_policy.replace("rights = 'list'", "rights = 'none'");
    #[cfg(unix)]
    {
        let replacement = work.join("server.toml.new");
        fs::write(&replacement, &restricted_policy).unwrap();
        fs::set_permissions(&replacement, fs::metadata(&config).unwrap().permissions()).unwrap();
        fs::rename(replacement, &config).unwrap();
    }
    #[cfg(not(unix))]
    fs::write(&config, &restricted_policy).unwrap();
    eventually(|| stderr(&login(&user)).contains("CHANNEL_REJECTED"));
    assert!(!check_user("list").status.success());
    fs::write(&config, "invalid [").unwrap();
    assert!(server.wait_for_log("certificate policy reload failed"));
    assert!(stderr(&login(&user)).contains("CHANNEL_REJECTED"));
    fs::write(&config, &server_policy).unwrap();
    eventually(|| login(&user).status.success());
    // A replacement CA bundle missing its required CRL must preserve a positive
    // grant as well. A fresh TLS login exercises the currently active rules.
    let bundle = user_ca.join("bundle.pem");
    let good = fs::read(&bundle).unwrap();
    fs::write(&bundle, fs::read(user_ca.join("root.pem")).unwrap()).unwrap();
    assert!(server.wait_for_log("CA bundle requires a CRL"));
    assert!(login(&user).status.success());
    fs::write(&bundle, good).unwrap();
    // A validly signed list outside its time window cannot establish revocation status.
    for (issued, next) in [
        ("20000101000000Z", "20000102000000Z"),
        ("20990101000000Z", "20990102000000Z"),
    ] {
        openssl(
            &server_ca,
            &[
                "ca",
                "-config",
                "openssl.cnf",
                "-gencrl",
                "-crl_lastupdate",
                issued,
                "-crl_nextupdate",
                next,
                "-out",
                "invalid-list.pem",
            ],
        );
        let mut bundle = fs::read(server_ca.join("root.pem")).unwrap();
        bundle.extend(fs::read(server_ca.join("invalid-list.pem")).unwrap());
        fs::write(server_ca.join("test-bundle.pem"), bundle).unwrap();
        policy(&addr, &server_ca.join("test-bundle.pem"));
        assert!(!login(&user).status.success());
    }
    policy(&addr, &server_ca.join("root.pem"));
    assert!(!login(&user).status.success());
    policy(&addr, &server_ca.join("bundle.pem"));
    assert!(stderr(&run("connect", &dest, &user)).contains("CHANNEL_REJECTED"));
    for bad in [&other, &long, &wrong_usage] {
        assert!(stderr(&login(bad)).contains("certificate authentication refused"));
    }
    fs::write(&pins, format!("{addr} {}\n", common::TEST_USER_KEY_LINE)).unwrap();
    assert!(stderr(&login(&user)).contains("raw-key pin"));
    fs::remove_file(&pins).unwrap();
    // Validate an intermediate path and require status for both the issuer and the leaf.
    let delegated = authority(work, "issuing-ca");
    openssl(
        &user_ca,
        &[
            "req",
            "-new",
            "-key",
            delegated.join("root.key").to_str().unwrap(),
            "-subj",
            "/CN=issuing-ca",
            "-out",
            "sub.req",
        ],
    );
    fs::write(user_ca.join("sub.cnf"),"[ca_ext]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n").unwrap();
    openssl(
        &user_ca,
        &[
            "ca",
            "-batch",
            "-config",
            "openssl.cnf",
            "-extfile",
            "sub.cnf",
            "-extensions",
            "ca_ext",
            "-in",
            "sub.req",
            "-out",
            "sub.pem",
            "-notext",
        ],
    );
    fs::copy(user_ca.join("sub.pem"), delegated.join("root.pem")).unwrap();
    crl(&delegated);
    let leaf = issue(
        &delegated,
        "delegated-user",
        &user_key,
        "clientAuth",
        "URI:urn:stpt:alice",
        "1",
    );
    let mut chain = fs::read(&leaf).unwrap();
    chain.extend(fs::read(user_ca.join("sub.pem")).unwrap());
    fs::write(&leaf, chain).unwrap();
    assert!(!login(&leaf).status.success()); // issuer's CRL missing
    let publish = || {
        crl(&user_ca);
        let mut bundle = fs::read(user_ca.join("bundle.pem")).unwrap();
        bundle.extend(fs::read(delegated.join("list.pem")).unwrap());
        fs::write(user_ca.join("bundle.pem"), bundle).unwrap();
    };
    publish();
    eventually(|| login(&leaf).status.success());
    openssl(
        &user_ca,
        &["ca", "-config", "openssl.cnf", "-revoke", "sub.pem"],
    );
    publish();
    eventually(|| stderr(&login(&leaf)).contains("certificate authentication refused"));
    openssl(
        &user_ca,
        &["ca", "-config", "openssl.cnf", "-revoke", "user.pem"],
    );
    crl(&user_ca);
    eventually(|| stderr(&login(&user)).contains("certificate authentication refused"));
    assert!(!check_user("list").status.success());
    openssl(
        &server_ca,
        &["ca", "-config", "openssl.cnf", "-revoke", "host.pem"],
    );
    crl(&server_ca);
    let refused = login(&user);
    assert!(!refused.status.success());
    assert!(!stderr(&refused).contains("certificate authentication refused"));
    assert!(!pins.exists());
}
