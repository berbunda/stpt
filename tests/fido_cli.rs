//! Standalone integration test. Copies of this test executable model only the
//! libfido2 command boundary. No software authenticator is linked into STPT.
#[allow(
    unused_imports,
    reason = "shared Windows helpers also contain libtest cases"
)]
mod common;
use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn fixture(name: &str, args: &[String]) {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let fields: Vec<_> = input.lines().collect();
    match (name, args.first().map(String::as_str)) {
        ("fido2-cred", Some("-M")) => {
            assert_eq!(args[2], "eddsa");
            assert_eq!(fields.len(), 4);
            assert_eq!(fields[1], "stpt.invalid");
            assert_eq!(STANDARD.decode(fields[0]).unwrap().len(), 32);
            assert_eq!(STANDARD.decode(fields[3]).unwrap().len(), 32);
            let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            let key = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
            fs::write(&args[1], der.as_ref()).unwrap();
            // Packed Ed25519 self-attestation, with a non-discoverable credential.
            let mut auth = digest(&SHA256, fields[1].as_bytes()).as_ref().to_vec();
            auth.extend([0x41, 0, 0, 0, 0]);
            auth.extend([0; 16]);
            auth.extend([0, 32]);
            auth.extend(STANDARD.decode(fields[3]).unwrap());
            // COSE_Key: OKP, EdDSA, Ed25519, x.
            auth.extend([0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 0x20]);
            auth.extend(key.public_key().as_ref());
            let mut cbor = vec![0x58, auth.len() as u8];
            cbor.extend(&auth);
            auth.extend(STANDARD.decode(fields[0]).unwrap());
            println!(
                "{}\n{}\npacked\n{}\n{}\n{}",
                fields[0],
                fields[1],
                STANDARD.encode(cbor),
                fields[3],
                STANDARD.encode(key.sign(&auth).as_ref())
            );
            fs::write(Path::new(&args[1]).with_extension("id"), fields[3]).unwrap();
        }
        ("fido2-cred", Some("-V")) => {
            assert_eq!(args[1], "eddsa");
            assert_eq!(fields[2], "packed");
            if let Some(verifier) = std::env::var_os("STPT_TEST_FIDO2_VERIFY") {
                use std::{io::Write, process::Stdio};
                let mut child = Command::new(verifier)
                    .args(args)
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(input.as_bytes())
                    .unwrap();
                assert!(child.wait().unwrap().success());
                return;
            }
            let cbor = STANDARD.decode(fields[3]).unwrap();
            let key = &cbor[cbor.len() - 32..];
            let mut signed = cbor[2..].to_vec();
            signed.extend(STANDARD.decode(fields[0]).unwrap());
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key)
                .verify(&signed, &STANDARD.decode(fields[5]).unwrap())
                .unwrap();
            let mut spki = vec![
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            spki.extend(key);
            println!(
                "{}\n-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
                fields[4],
                STANDARD.encode(spki)
            );
        }
        ("fido2-assert", Some("-G")) => {
            assert_eq!(args[1], "-p");
            let device = Path::new(&args[2]);
            assert_eq!(fields.len(), 3);
            assert_eq!(
                fields[2],
                fs::read_to_string(device.with_extension("id")).unwrap()
            );
            let key = Ed25519KeyPair::from_pkcs8(&fs::read(device).unwrap()).unwrap();
            let mut auth = digest(&SHA256, fields[1].as_bytes()).as_ref().to_vec();
            auth.extend([1, 0, 0, 0, 0]);
            let mut signed = auth.clone();
            signed.extend(STANDARD.decode(fields[0]).unwrap());
            let mut cbor = vec![0x58, 37];
            cbor.extend(auth);
            println!(
                "{}\n{}\n{}\n{}",
                fields[0],
                fields[1],
                STANDARD.encode(cbor),
                STANDARD.encode(key.sign(&signed).as_ref())
            );
        }
        _ => panic!("unexpected fixture invocation"),
    }
}

fn run() {
    use common::{RunningServer, dir, server_config, stderr, stdout};
    let home = dir("fido-integration-home");
    let device_path = home.join("fixture-device");
    let real = std::env::var("STPT_TEST_FIDO2_DEVICE").ok();
    let device = real.as_deref().unwrap_or(device_path.to_str().unwrap());
    if real.is_none() {
        for name in ["fido2-cred", "fido2-assert"] {
            fs::copy(
                std::env::current_exe().unwrap(),
                home.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)),
            )
            .unwrap();
        }
    }
    let cli = |args: &[&str]| -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_stpt"));
        cmd.env("APPDATA", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env("HOME", &home);
        if real.is_none() {
            cmd.env("STPT_FIDO2_TOOLS", &home);
        }
        cmd.args(args).output().unwrap()
    };
    let descriptor = home.join("credential");
    let identity = descriptor.to_str().unwrap();
    let generate = || {
        cli(&[
            "keygen",
            "--fido-device",
            device,
            "-i",
            identity,
            "--label",
            "test token",
        ])
    };
    let out = generate();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!generate().status.success());
    let public = stdout(&out);
    assert!(public.starts_with("fido2:MCow") && public.ends_with(" test token"));
    let config = server_config("fido-integration-server", "");
    let fp = stdout(&cli(&["server", "--config", &config, "--fingerprint"]));
    let server = RunningServer::start(&["--config", &config, "--listen", "127.0.0.1:0"]);
    #[cfg(unix)]
    let account = stdout(&Command::new("id").arg("-un").output().unwrap());
    #[cfg(windows)]
    let account = std::env::var("USERNAME").unwrap();
    let target = format!("{account}@127.0.0.1:{}", server.port);
    let login = |command: &str| {
        cli(&[
            command,
            &target,
            "--fingerprint",
            &fp,
            "-i",
            identity,
            "--fido-device",
            device,
        ])
    };
    let install = |line: &str| {
        let path = Path::new(&config)
            .with_file_name("authorized_keys")
            .join(&account);
        fs::write(&path, line).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    };
    install(public.strip_prefix("fido2:").unwrap());
    assert!(stderr(&login("sessions")).contains("did not accept the key"));
    install(&format!("allow=list {public}"));
    let out = login("sessions");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&login("connect")).contains("CHANNEL_REJECTED"));
    drop(server);
    if real.is_none() {
        fs::remove_file(device_path).unwrap();
    }
}

fn main() {
    let executable: PathBuf = std::env::current_exe().unwrap();
    let name = executable.file_stem().unwrap().to_str().unwrap();
    if matches!(name, "fido2-cred" | "fido2-assert") {
        fixture(name, &std::env::args().skip(1).collect::<Vec<_>>());
    } else {
        run();
        println!("FIDO2 registration and authenticated Account operations passed");
    }
}
