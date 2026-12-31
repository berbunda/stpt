mod attachment;
mod audit;
mod auth;
mod authorization_service;
mod authorized;
mod buffer;
mod cbor;
mod channel_data;
mod channel_open;
mod cli;
mod client;
mod commands;
mod config;
#[cfg(any(target_os = "linux", windows))]
mod connection_worker;
mod consent;
mod console;
mod control;
mod cover;
mod destination;
mod display;
mod error;

mod file_checkpoint;
mod file_client;
mod file_protocol;
mod file_resume;
#[cfg(unix)]
#[path = "file_storage_unix.rs"]
mod file_storage;
#[cfg(windows)]
#[path = "file_storage_windows.rs"]
mod file_storage;
mod file_worker;
mod files;
mod forwarding;
#[cfg(target_os = "linux")]
mod fuse_mount;
mod hello;
mod history;
mod identity;
#[cfg(target_os = "linux")]
mod linux_sandbox;
mod listener_broker;
mod listing;
mod logging;
mod modes;
mod permissions;
mod pki;
mod preauth;
#[cfg(unix)]
mod process;
#[cfg(windows)]
#[path = "process_windows.rs"]
mod process;
#[cfg(unix)]
mod pty;
#[cfg(windows)]
#[path = "pty_windows.rs"]
mod pty;
mod quic;
mod requests;
mod reverse;
#[cfg(test)]
mod rl008;
#[cfg(all(feature = "rl010", debug_assertions, not(test)))]
mod rl010;
mod rotation;
mod server;
mod session;
mod session_local;
mod session_output;
mod session_registry;
mod terminal;
mod terminal_filter;
mod terminal_restoration;
mod tls;
#[cfg(any(windows, target_os = "linux"))]
mod tls_signer;
mod transport_process;
mod trust;
#[cfg(windows)]
mod windows_pipe;
#[cfg(windows)]
mod windows_security;
#[cfg(windows)]
mod windows_service;
#[cfg(windows)]
mod windows_session;
mod wire;

#[cfg(test)]
#[path = "wire/parser_fuzz.rs"]
mod parser_fuzz;

#[cfg(test)]
#[path = "wire/vectors.rs"]
mod protocol_vectors;

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(server::launcher::ROLE)) {
        return if server::launcher::run().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__stpt-mount-custodian"))
    {
        return if fuse_mount::broker::custodian().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__stpt-fuse-probe")) {
        return if fuse_mount::probe() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(unix)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(listener_broker::ROLE)) {
        return match listener_broker::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("stpt listener broker: {error}");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(transport_process::TASK_ROLE))
    {
        return match transport_process::task_entry() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("stpt transport: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(session::broker::ROLE)) {
        return session::broker::entry();
    }
    #[cfg(windows)]
    if let Some(role) = std::env::args().nth(1)
        && matches!(
            role.as_str(),
            windows_session::WORKER | windows_session::CLIENT
        )
    {
        std::process::exit(windows_session::entry(&role));
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(transport_process::ROLE))
    {
        return match transport_process::child() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("stpt transport: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(session_output::ROLE)) {
        return if session_output::run().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(authorization_service::ROLE))
    {
        return if authorization_service::run().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(any(target_os = "linux", windows))]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(connection_worker::ROLE))
    {
        return if connection_worker::run().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(unix)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__stpt-network-worker"))
    {
        return forwarding::native::helper();
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__stpt-mount-tree")) {
        return if reverse::mount_client::helper().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__stpt-fuse")) {
        return match fuse_mount::helper() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__stpt-native-exec")) {
        return process::native_exec();
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__stpt-file-worker")) {
        return crate::file_worker::main();
    }
    match cli::run(cli::Cli::parse_args()) {
        Ok(code) => code,
        Err(e) => {
            // Standard error may be gone (closed terminal window); eprintln would panic.
            let _ = writeln!(std::io::stderr(), "stpt: {e}");
            ExitCode::from(e.exit_code())
        }
    }
}
