//! Log level options and log output on standard error.

mod common;

use common::server_config;
use common::{config_file, stderr, stpt};

#[test]
fn client_debug_shows_configuration_source() {
    let out = stpt(&["-vv", "trust", "list"]);
    let err = stderr(&out);
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("DEBUG no configuration file, built-in defaults"),
        "{err}"
    );
}

#[test]
fn client_default_level_hides_debug() {
    let path = config_file("logging-default", "");
    let out = stpt(&["trust", "list", "--config", &path]);
    assert!(out.status.success());
    assert_eq!(stderr(&out), "");
}

#[test]
fn quiet_and_verbose_conflict() {
    let out = stpt(&["-q", "connect", "alice@host:2222", "-v"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--quiet cannot be used with --verbose"));
}

#[cfg(unix)]
#[test]
fn server_log_level_from_configuration() {
    for (name, separate, target) in [
        ("logging-server", false, "server"),
        ("logging-transport", true, "transport_process"),
    ] {
        let path = server_config(
            name,
            &format!("log_level = \"debug\"\nrestartable_transport={separate}\n"),
        );
        let lines = common::server_until_listening(&["--config", &path, "--listen", "127.0.0.1:0"]);
        let log = lines.join("\n");
        assert!(
            log.contains("DEBUG stpt::config: configuration file read"),
            "{log}"
        );
        // The separate child owns key creation and does not inherit the core subscriber.
        assert!(
            std::path::Path::new(&path)
                .with_file_name("server_key")
                .is_file()
        );
        if !separate {
            assert!(
                log.contains("INFO stpt::server: Server key created path="),
                "{log}"
            );
        }
        assert!(
            log.contains(&format!("INFO stpt::{target}: listening listen=127.0.0.1:")),
            "{log}"
        );
    }
}

#[test]
fn server_quiet_shows_only_the_error() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    for separate in [false, true] {
        let path = server_config(
            &format!("logging-quiet-{separate}"),
            &format!("restartable_transport={separate}"),
        );
        let out = stpt(&["server", "-q", "--listen", &addr, "--config", &path]);
        assert_eq!(out.status.code(), Some(255));
        let err = stderr(&out);
        assert!(
            err.starts_with(&format!("stpt: transport: {addr}: ")),
            "{err}"
        );
        assert_eq!(err.lines().count(), 1, "{err}");
    }
}
