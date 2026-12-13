#![allow(dead_code, reason = "every test crate uses a part of the helpers")]

pub mod reverse;
#[cfg(windows)]
#[allow(dead_code)]
#[path = "../../src/windows_security.rs"]
pub mod windows_security;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Runs `stpt` with a new empty user directory, so the user's own Client
/// configuration and trust store are never read.
pub fn stpt(args: &[&str]) -> Output {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let n = CALLS.fetch_add(1, Ordering::Relaxed);
    stpt_in(&dir(&format!("home-{}-{n}", std::process::id())), args)
}

/// Runs `stpt` with `home` as the user directory: the Client configuration and
/// trust store are in `home/stpt` on every platform.
pub fn stpt_in(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_stpt"))
        .args(args)
        .env("APPDATA", home)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .output()
        .expect("run stpt")
}

pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).trim_end().to_owned()
}

pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim_end().to_owned()
}

/// ML-DSA-65 fixture using the public test seed 00..1f. Never use outside tests.
pub const TEST_USER_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n-----END PRIVATE KEY-----\n";
pub const TEST_USER_KEY_LINE: &str = "MIIHsjALBglghkgBZQMEAxIDggehAEhoPZGXjjHrPd24sEc0gtK4il9iWUn9j1ilYeaWvUwn0Fs427Lt8B5mTv2Bvh6ok2iM5oqi1RxZWPi7xutOie5n0sAyCVTVchLKxyKf8dbq8DkovVFRH42I2EdzbH3icw1ZeOVBBxMWCXiGdxG/VTmgv8TDUMK+VyuvDuLi+xbM/qCAKNmaxJrrt1k33c4RHNq2L/886ouiIz0eVvvFxaHnJt5j+t0q8BaxGRd/o9lxotkncXP85VtndFrwt8IdWX2+uT5qMvNBxJpai+noJQiNHyqkUVXWyK4VNn5OsAO4/feFEHGUlzn5//CQI+r0UQTSqEpFkG7tRnGkTcKNJ5h7tV32np6FYfYagKcmmVA4Zf7Zt+5yqOF6GcQIFE9LKa/vcDHDpthXFhC0LJ9CEkWojxl+FoErAxFZtluWh+Wz6TTFIlrpinm6c9Kzmdc1EO/60Z5TuEUPC6j84QEv2Y0mCnSqqhP64kmgBrHDT1uguILyY3giL7NvIoPCQ/D/618btBSgpw1V49QKVrbLyIrh8Dt7KILZje6ijhRcne39jq8c7y7ZSosFD4lk9G0eoNDCpD4N2mGCrb9PbtF1tnQiV4Wb8i86QX7PH52JMXteU51YevFrnhMT4EUU/6ZLqLP/K4Mh+IEcs/sCLI9kTnCkuAovv+5gSrtzeQkeqObFx038AoNma0DAeThwAoIEoTa/XalWjreY00kDi9sMEeA0ReeEfLUGnHXPKKxgHHeZ2VghDdvLIm5Rr++fHeR7Bzhz1tP5dFa+3ghQgudKKYss1I9LMJMVXzZsj6YBxq+FjfoywISRsqKYh/kDNZSaXW7apnmIKjqV1r9tlwoiH0udPYy/OEr4GqyV4rMpTgR4msg3J6XcBFWflq9B2KBTUW/u7rxSdG62qygZ4JEIcQ2DXwEfpjBlhyrTNNXN/7KyMQUH6S/Jk64xfal/TzCc2vD2ftmdkCFVdgg4SflTskbX/ts/22dnmFClrUBOZBR/t89Pau3dBa+0uDSWjR/ogBSWDc5dlCI2Um4SpHjWnl++aXAxCzCMBoRQGM/HsqtDChOmsax7sCzMuz2RGsLxEGhhP74Cm/3OAs9c04lQ7XLIOUTt+8dWFa+H+GTAUfPFVFbFQShjpAwG0dq1Yr3/BXG408ORe70wCIC7pemYI5uV+pG31kFtTzmLOtvNMJg+01krTZ731CNv0A9Q2YqlOiNaxBcnIPd9lhcmcpgM/o/3pacCeD7cK6MbIlkBWhEvx/RoqcL5RkA5AC0w72eLTLeYvBFiFr96mnwYugO3tY/QdRXTEVBJ02FL56B+dEMAdQ3x0sWHUziQWer8PXhczdMcB2SL7cA6XDuK1G0GTVnBPVc3Ryn8TilTYuKlGRIEUwQovBUir6KP9f4WVeMEylvIwnrQ4MajndTfKJVsFLOMyTaCzv5AK71egtKcRk5E6103tI/FaN/gzG6OFrrqBeUTVZDxkpTnPoNnsCFtu4FQMLneVZE/CAOcQjUcWeVRXdWvjgiaFeYl6Pbe5jk4bEZJfXomMoh3TeWBp96WKbQbRCQUH5ePuDMSCO/ew8bg3jm8VwY/Pc1sRwNzwIiR6inLx8xtZIO4iJCDrOhqp7UbHCz+birRjZfONvvFbqQvrpfmp6wRSGRHjDZt8eux57EakJhQT9WXW98fSdxwACtjwXOanSY/utQHP2qfbCuK9LTDMqEDoM/6Xe6y0GLKPCFf02ACa+fFFk9KRCTvdJSIBNZvRkh3MsggLHlUeGR7TqcdYnwIYCTMo1SkHwh3s48Zs3dK0glcjaU7Bp4hx2ri0gB+FnGe1ACA0zT32lLp9aWZBDnK8IOpW4M/Aq0QoIwabQ8mDAByhb1KL0dwOlrvRlKH0lOxisIlFDFiEP9WaBSxD4eik9bxmdPDlZmQ0MEmi09Q1fn877vyN70MKLgBgtZll0HxTxC/uyG7oSq2IKojlvVsBoa06pAXmQIkIWsv6K12xKkUju+ahqNjWmqne8Hc+2+6Wad9/am3Uw3AyoZIyNlzc44Burjwi0kF6EqkZBvWAkEM2XUgJl8vIx8rNeFesvoE0r2U1ad6uvHg4WEBCpkAh/W0bqmIsrwFEv2g+pI9rdbEXFMB0JSDZzJltasuEPS6Ug9rutVkpcPV4nvbCA99IOEylqMYGVTDnGSclD6+F99cH3quCo/hJsR3WFpdTWSKDQCLavXozTG+aakpbU8/0l7YbyIeS5P2X1kplnUzYkuSNXUMMHB1ULWFNtEJpxMcWlu+SlcVVnwSU0rsdmB2Huu5+uKJHHdFibgOVmrVV93vc2cZa3In6phw7wnd/seda5MZpoebUgXXa/erpazzOvtZ0X/FTmg4PWvloI6bZtpT3N4Ai7KUuFgr0TLNzEmVn9vCHlJyGIDIrQNSx58DpDu9hMTN/cbFKQBeHnzZo0mnFoo1Vpul3qgYlo1akUZr1uZOIL9iQXGYr8ToHCjdd+1AKCMjmLUvvehryE9HW5AWcQziqrwRoGtNuskB7BbPNlyj8tU4E5SKaToPk+ecRspdWm3KPSjKUK0YvRP8pVBZ3ZsYX3n5xHGWpOgbIQS8RgoFHgLy6ERP";

/// Writes the test user key as the default user key of `home`, owner only.
pub fn user_key(home: &Path) -> PathBuf {
    let path = home.join("stpt").join("id_ml_dsa");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, TEST_USER_KEY).unwrap();
    #[cfg(windows)]
    windows_security::make_private(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

/// Directory for files of one test, created empty.
pub fn dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Writes a configuration file and returns its path as text.
pub fn config_file(name: &str, text: &str) -> String {
    let path = dir(name).join("config.toml");
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

/// Writes a Server configuration whose key file and authorized keys directory
/// (`authorized_keys`, empty) are in the test directory.
pub fn server_config(name: &str, text: &str) -> String {
    let dir = dir(name);
    #[cfg(windows)]
    windows_security::make_private(&dir).unwrap();
    let key = dir.join("server_key");
    let keys = dir.join("authorized_keys");
    std::fs::create_dir_all(&keys).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let path = dir.join("server.toml");
    let text = format!(
        "identity_key = {:?}\nauthorized_keys = {:?}\n{text}",
        key.to_str().unwrap(),
        keys.to_str().unwrap()
    );
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

/// Runs `stpt server` until it logs `listening`, then kills it; returns the log lines
/// up to that one. If the Server exits before, all its lines.
#[cfg(unix)]
pub fn server_until_listening(args: &[&str]) -> Vec<String> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let mut server = Command::new(env!("CARGO_BIN_EXE_stpt"))
        .arg("server")
        .args(args)
        .stderr(Stdio::piped())
        .spawn()
        .expect("run stpt");
    let mut lines = Vec::new();
    for line in BufReader::new(server.stderr.take().unwrap()).lines() {
        let line = line.unwrap();
        let done = line.contains("listening");
        lines.push(line);
        if done {
            break;
        }
    }
    let _ = server.kill();
    server.wait().unwrap();
    lines
}

/// `stpt server` running until dropped.
pub struct RunningServer {
    child: std::process::Child,
    pub port: u16,
    /// Startup and runtime log lines, collected while the Server runs.
    log: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl RunningServer {
    #[cfg(target_os = "linux")]
    pub fn kill_test_server(&mut self) {
        self.child.kill().unwrap();
    }

    #[cfg(target_os = "linux")]
    pub fn has_exited(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    /// Starts `stpt server` with `args` and waits until it listens.
    pub fn start(args: &[&str]) -> Self {
        Self::start_binary(Path::new(env!("CARGO_BIN_EXE_stpt")), args)
    }

    /// Starts an isolated executable copy for lifecycle tests.
    pub fn start_binary(binary: &Path, args: &[&str]) -> Self {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;

        let mut command = Command::new(binary);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut child = command
            .arg("server")
            .args(args)
            .stderr(Stdio::piped())
            .spawn()
            .expect("run stpt");
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut log = Vec::new();
        let port = loop {
            let Some(line) = lines.next() else {
                let _ = child.kill();
                panic!("Server exited before listening: {log:?}");
            };
            let line = line.unwrap();
            if line.contains("listening") {
                break line.rsplit(':').next().unwrap().parse().unwrap();
            }
            log.push(line);
        };
        // Keep reading, so the Server never blocks on a full pipe.
        let log = std::sync::Arc::new(std::sync::Mutex::new(log));
        let collected = log.clone();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                collected.lock().unwrap().push(line);
            }
        });
        Self { child, port, log }
    }

    pub fn worker_pids(&self, event: &str) -> Vec<u32> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|line| {
                line.split_once(event)
                    .and_then(|(_, rest)| rest.split_once(" pid="))
                    .and_then(|(_, pid)| pid.trim().parse().ok())
            })
            .collect()
    }
    pub fn worker_data_sizes(&self, event: &str, pid: u32) -> Vec<usize> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|line| {
                let (_, rest) = line.split_once(event)?;
                let (size, owner) = rest.split_once(" pid=")?;
                (owner.trim().parse::<u32>().ok()? == pid).then(|| size.parse().unwrap())
            })
            .collect()
    }
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    #[cfg(target_os = "linux")]
    pub fn assert_server_sandbox(&self) {
        let tasks = std::fs::read_dir(format!("/proc/{}/task", self.pid())).unwrap();
        let mut checked = 0;
        for task in tasks {
            let path = task.unwrap().path().join("status");
            let status = match std::fs::read_to_string(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                result => result.unwrap(),
            };
            assert!(status.lines().any(|l| l == "Seccomp:\t2"), "{status}");
            assert!(status.lines().any(|l| l == "NoNewPrivs:\t1"), "{status}");
            checked += 1;
        }
        assert!(checked > 0);
    }

    /// Waits up to 5 s for a log line containing `text`.
    pub fn wait_for_log(&self, text: &str) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if self.log.lock().unwrap().iter().any(|l| l.contains(text)) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        false
    }

    /// Stops the Server with TERM, as systemd does; returns its exit code.
    #[allow(unreachable_code)]
    pub fn stop(mut self) -> Option<i32> {
        #[cfg(windows)]
        {
            self.child.kill().unwrap();
            return self.child.wait().unwrap().code();
        }
        #[cfg(unix)]
        let pid = self.child.id().to_string();
        #[cfg(unix)]
        let sent = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
        #[cfg(unix)]
        assert!(sent.success());
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "Server still runs"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

/// Stops the Server with TERM, so its Sessions end with it; KILL would leave their
/// processes running.
impl Drop for RunningServer {
    fn drop(&mut self) {
        // Stopped already (`stop`): its process ID may belong to another process now.
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
        #[cfg(unix)]
        {
            let pid = self.child.id().to_string();
            let _ = Command::new("kill").args(["-TERM", &pid]).status();
        }
        #[cfg(windows)]
        {
            let _ = self.child.kill();
        }
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(10) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
