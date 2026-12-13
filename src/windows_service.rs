//! Windows own-process service. Only ServiceMain publishes status to SCM.
use crate::{cli::Common, process::Account, windows_pipe, windows_security, windows_session};
use std::{
    ffi::c_void,
    io,
    process::ExitCode,
    ptr,
    sync::{OnceLock, mpsc},
};
use windows_sys::{
    Win32::{Foundation::*, Security::CheckTokenMembership, System::Services::*},
    core::w,
};

enum Event {
    Ready,
    Stop,
    Finished(u32),
}

static OPTIONS: OnceLock<Common> = OnceLock::new();
static EVENTS: OnceLock<mpsc::Sender<Event>> = OnceLock::new();
static STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(crate) fn active() -> bool {
    OPTIONS.get().is_some()
}

pub(crate) fn ready() {
    if let Some(tx) = EVENTS.get() {
        let _ = tx.send(Event::Ready);
    }
}

pub(crate) async fn stop() -> &'static str {
    STOP.notified().await;
    "service stop"
}

pub(crate) fn dispatch(common: Common) -> io::Result<ExitCode> {
    OPTIONS
        .set(common)
        .map_err(|_| io::ErrorKind::AlreadyExists)?;
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: w!("STPT").cast_mut(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // The terminated table and static name live until the dispatcher returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ExitCode::SUCCESS)
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(tx) = EVENTS.get() {
                let _ = tx.send(Event::Stop);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn status(state: u32, error: u32) -> SERVICE_STATUS {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if error == 0 {
            NO_ERROR
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: error,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 30_000 } else { 0 },
    }
}

// Sessions for the default Account inherit the service token.
fn check_account() -> io::Result<()> {
    windows_session::check_local_account(
        &Account::current_name()?,
        &windows_security::current_sid_text()?,
    )?;
    let admins = windows_pipe::sid("S-1-5-32-544")?;
    let mut member = 0;
    // A null token queries the effective token. The SID is live throughout the call.
    if unsafe { CheckTokenMembership(ptr::null_mut(), admins.0, &mut member) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if member != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn run() -> u32 {
    if check_account().is_err() {
        return 1;
    }
    match crate::server::run(None, false, OPTIONS.get().expect("dispatcher options")) {
        Ok(code) if code == ExitCode::SUCCESS => 0,
        _ => 2,
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let (tx, rx) = mpsc::channel();
    if EVENTS.set(tx.clone()).is_err() {
        return;
    }
    // The control handler needs no context and never touches the SCM status handle.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(w!("STPT"), Some(control), ptr::null()) };
    if handle.is_null() {
        return;
    }
    let report = |state, error| {
        // Only this thread reports, and never uses the handle after STOPPED.
        unsafe { SetServiceStatus(handle, &status(state, error)) != 0 }
    };
    if !report(SERVICE_START_PENDING, 0) {
        return;
    }
    let worker = std::thread::Builder::new().spawn(move || {
        let result = std::panic::catch_unwind(run).unwrap_or(3);
        let _ = tx.send(Event::Finished(result));
    });
    let Ok(worker) = worker else {
        report(SERVICE_STOPPED, 3);
        return;
    };
    let mut state = SERVICE_START_PENDING;
    let mut error = 3;
    while let Ok(event) = rx.recv() {
        match event {
            Event::Ready if state == SERVICE_START_PENDING => {
                if report(SERVICE_RUNNING, 0) {
                    state = SERVICE_RUNNING;
                } else {
                    STOP.notify_one();
                }
            }
            Event::Stop if state == SERVICE_RUNNING => {
                state = SERVICE_STOP_PENDING;
                report(state, 0);
                STOP.notify_one();
            }
            Event::Finished(code) => {
                error = if code == 0 && state != SERVICE_STOP_PENDING {
                    3
                } else {
                    code
                };
                break;
            }
            _ => {}
        }
    }
    let _ = worker.join();
    report(SERVICE_STOPPED, error);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_running_accepts_controls() {
        for state in [SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED] {
            assert_eq!(status(state, 0).dwControlsAccepted, 0);
        }
        let running = status(SERVICE_RUNNING, 0);
        assert_eq!(
            running.dwControlsAccepted,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        );
        assert_eq!(running.dwCheckPoint, 0);
        assert_eq!(running.dwWaitHint, 0);
        assert_eq!(
            status(SERVICE_STOPPED, 2).dwWin32ExitCode,
            ERROR_SERVICE_SPECIFIC_ERROR
        );
    }
}
