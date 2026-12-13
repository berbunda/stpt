//! Processes of a Session and the credential-isolated file worker (Unix).
//!
//! The Server starts the login shell or the command of a Session as the Account: in a
//! new session (`setsid`), with a PTY slave as controlling terminal and as standard
//! input, output and error, or with three pipes; groups, group and user of the
//! Account; working directory its home (`/` if that fails); an environment built from
//! scratch, so nothing of the Server's own environment reaches the Account: the
//! Server's own variables, the system-wide login environment (as pam_env gives it to
//! sshd and login) and the variables the Client may set.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use nix::sys::signal::{SigHandler, Signal, kill};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Gid, Pid, Uid, User};
use tokio::process::{Child, Command};

/// PATH of the Account's processes, as Debian's `login.defs` sets it.
const PATH_USER: &str = "/usr/local/bin:/usr/bin:/bin";
const PATH_ROOT: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Shell of an Account without one in the user database.
const DEFAULT_SHELL: &str = "/bin/sh";

/// Files with the system-wide environment of a login, read by pam_env for sshd and
/// login: `/etc/environment` (e.g. PATH), the locale of systemd systems and of
/// Debian. `KEY=VALUE` lines; a later file wins.
pub const SYSTEM_ENVIRONMENT: [&str; 3] = [
    "/etc/environment",
    "/etc/locale.conf",
    "/etc/default/locale",
];

/// Variables only the Server sets; neither system files nor the Client change them.
const SERVER_VARIABLES: [&str; 7] = [
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "STPT_SESSION",
    "STPT_LOCAL_FD",
];

/// The system-wide login environment from `files`; missing files are skipped. Blocks.
pub fn system_environment(files: &[&str]) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = Vec::new();
    for file in files {
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::warn!(file, error = %e, "system environment not read");
                continue;
            }
        };
        for (name, value) in parse_environment(&text) {
            env.retain(|(n, _)| *n != name);
            env.push((name, value));
        }
    }
    env
}

/// `KEY=VALUE` lines as pam_env reads them: `#` comments, an optional `export `,
/// the value optionally in single or double quotes, no expansion. Invalid names and
/// the Server's own variables are skipped.
fn parse_environment(text: &str) -> Vec<(String, String)> {
    let unquote = |value: &str| {
        for quote in ['"', '\''] {
            if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
                return value[1..value.len() - 1].to_owned();
            }
        }
        value.to_owned()
    };
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('#') {
                return None;
            }
            let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
            let (name, value) = line.split_once('=')?;
            let name = name.trim_end();
            let valid = name.bytes().enumerate().all(|(i, b)| {
                b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
            });
            if name.is_empty() || !valid || SERVER_VARIABLES.contains(&name) {
                return None;
            }
            let value = unquote(value.trim());
            (!value.contains('\0')).then(|| (name.to_owned(), value))
        })
        .collect()
}

/// An operating system Account, as found in the user database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub(crate) uid: Uid,
    gid: Gid,
    groups: Vec<Gid>,
    home: PathBuf,
    shell: PathBuf,
}

impl Account {
    /// Executes the same binary directly as the Account, without its login shell.
    /// Credentials change only in the fork/exec child, never on a Tokio thread.
    pub fn file_worker(&self, peer_limit: u64, max_size: u64) -> io::Result<Child> {
        self.worker_command("__stpt-file-worker")?
            .arg(peer_limit.to_string())
            .arg(max_size.to_string())
            .spawn()
    }
    pub fn network_worker(
        &self,
        operation: &str,
        value: &str,
        ipc: std::os::fd::OwnedFd,
    ) -> io::Result<Child> {
        self.worker_command("__stpt-network-worker")?
            .arg(operation)
            .arg(value)
            .stdin(Stdio::from(ipc))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }
    pub(crate) fn worker_command(&self, helper: &str) -> io::Result<Command> {
        let root = nix::unistd::geteuid().is_root();
        if !root
            && (self.uid != nix::unistd::geteuid()
                || !self.groups.contains(&nix::unistd::getegid())
                || nix::unistd::getgroups()?
                    .iter()
                    .any(|g| !self.groups.contains(g)))
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        // On Linux exec the image already running, including after unlink or a
        // package update. Resolving its original pathname after dropping UID can
        // fail when a parent directory is private to the Server administrator.
        #[cfg(target_os = "linux")]
        let executable = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let executable = std::env::current_exe()?;
        let mut c = Command::new(executable);
        c.arg(helper)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let (uid, gid, groups) = (self.uid, self.gid, self.groups.clone());
        // SAFETY: only async-signal-safe credential/session syscalls before exec;
        // the vector is prepared in the parent and never mutated by this closure.
        unsafe {
            c.pre_exec(move || {
                nix::unistd::setsid()?;
                if root {
                    nix::unistd::setgroups(&groups)?;
                    nix::unistd::setgid(gid)?;
                    nix::unistd::setuid(uid)?;
                }
                Ok(())
            });
        }
        Ok(c)
    }

    /// Looks the Account up (`getpwnam`, `getgrouplist`); blocks.
    pub fn lookup(name: &str) -> io::Result<Option<Account>> {
        let Some(user) = User::from_name(name)? else {
            return Ok(None);
        };
        if crate::audit::enabled() && user.uid.is_root() {
            return Ok(None);
        }
        let c_name = CString::new(name).map_err(|_| io::ErrorKind::InvalidInput)?;
        let groups = nix::unistd::getgrouplist(&c_name, user.gid)?;
        let shell = if user.shell.as_os_str().is_empty() {
            PathBuf::from(DEFAULT_SHELL)
        } else {
            user.shell
        };
        Ok(Some(Account {
            name: user.name,
            uid: user.uid,
            gid: user.gid,
            groups,
            home: user.dir,
            shell,
        }))
    }
}

/// What a Session runs (§14.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Program {
    /// The Account's shell as a login shell.
    LoginShell,
    /// A command line, run by the Account's shell with `-c`.
    Shell(String),
    /// An argument vector, not empty: each element reaches the program unchanged.
    Argv(Vec<String>),
}

/// Standard input, output and error of the processes.
pub enum Io {
    /// The slave of a PTY with its terminal type; it becomes the controlling terminal.
    Pty { slave: OwnedFd, term: String },
    /// Three pipes, available on the Child.
    Pipes,
}

nix::ioctl_write_int_bad!(set_controlling_terminal, nix::libc::TIOCSCTTY);

/// Starts `program` as `account` in a new session, which is also its own process
/// group (§14.9). `env` holds further variables in rising precedence: the system
/// environment, those taken from the Client (already checked against the allowlist)
/// and `STPT_SESSION`. The Server must run as root, or as the Account itself.
#[cfg(any(not(target_os = "linux"), test))]
pub fn spawn(
    account: &Account,
    program: &Program,
    env: &[(String, String)],
    io: Io,
) -> io::Result<Child> {
    spawn_in(
        account,
        program,
        env,
        io,
        #[cfg(target_os = "linux")]
        None,
    )
}
pub fn spawn_in(
    account: &Account,
    program: &Program,
    env: &[(String, String)],
    io: Io,
    #[cfg(target_os = "linux")] namespace: Option<std::sync::Arc<std::fs::File>>,
) -> io::Result<Child> {
    let switch_user = nix::unistd::geteuid().is_root();
    if !switch_user && account.uid != nix::unistd::geteuid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the Server runs neither as root nor as the Account",
        ));
    }

    let mut command = command(account, program);
    // The Session owns the Child until the program exits; if the Server drops it
    // earlier (shutdown), the program must not outlive the Session (§15.8).
    command.kill_on_drop(true);
    command
        .env_clear()
        .env("HOME", &account.home)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("SHELL", &account.shell)
        .env(
            "PATH",
            if account.uid.is_root() {
                PATH_ROOT
            } else {
                PATH_USER
            },
        )
        .envs(env.iter().map(|(name, value)| (name, value)));
    let pty = matches!(io, Io::Pty { .. });
    match io {
        Io::Pty { slave, term } => command
            .env("TERM", term)
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave)),
        Io::Pipes => command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    };

    let local_fd = env
        .iter()
        .find(|(k, _)| k == "STPT_LOCAL_FD")
        .and_then(|(_, v)| v.parse::<i32>().ok());
    #[cfg(target_os = "linux")]
    let parent = nix::unistd::getpid();
    let uid = account.uid;
    let gid = account.gid;
    let groups = account.groups.clone();
    let home = CString::new(account.home.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "home directory contains NUL"))?;
    // SAFETY: the closure runs in the child between fork and exec. It only makes
    // system calls and does not allocate: everything it needs is prepared here.
    // `signal` installs no handler, it only restores default dispositions.
    unsafe {
        command.pre_exec(move || {
            #[cfg(target_os = "linux")]
            if let Some(ref ns) = namespace
                && nix::libc::setns(
                    std::os::fd::AsRawFd::as_raw_fd(ns.as_ref()),
                    nix::libc::CLONE_NEWNS,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(fd) = local_fd
                && nix::libc::fcntl(fd, nix::libc::F_SETFD, 0) < 0
            {
                return Err(io::Error::last_os_error());
            }
            // Signals the Server ignores stay ignored across exec (a Server started in
            // the background by a shell ignores INT and QUIT), and a shell cannot even
            // trap them then. The Account's programs start with the default
            // dispositions, as after a login.
            for signal in Signal::iterator() {
                if !matches!(signal, Signal::SIGKILL | Signal::SIGSTOP) {
                    nix::sys::signal::signal(signal, SigHandler::SigDfl)?;
                }
            }
            nix::unistd::setsid()?;
            if pty {
                // Standard input is the slave already; it becomes the controlling terminal.
                set_controlling_terminal(0, 0)?;
            }
            if switch_user {
                nix::unistd::setgroups(&groups)?;
                nix::unistd::setgid(gid)?;
                nix::unistd::setuid(uid)?;
            }
            #[cfg(target_os = "linux")]
            {
                // Credential switches clear PDEATHSIG. Arm it after dropping privileges
                // and check the parent to cover broker death during startup.
                nix::sys::prctl::set_pdeathsig(Signal::SIGKILL)?;
                if nix::unistd::getppid() != parent {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
            if nix::unistd::chdir(home.as_c_str()).is_err() {
                nix::unistd::write(
                    std::io::stderr(),
                    b"stpt: cannot change to the home directory, starting in /\n",
                )?;
                nix::unistd::chdir("/")?;
            }
            Ok(())
        });
    }
    command.spawn()
}

/// Sends `signal` to the process group `group` with the permissions of `account`
/// (§14.9): the result is that of kill(2) called by the Account, so it never reaches a
/// process the Account could not signal itself (e.g. one started with sudo). As root,
/// a child process takes the groups, group and user of the Account and signals; it
/// runs no program, so it makes system calls only.
#[cfg(any(test, not(target_os = "linux")))]
pub async fn signal_group(account: &Account, group: Pid, signal: Signal) -> io::Result<()> {
    let account = account.clone();
    tokio::task::spawn_blocking(move || signal_group_sync(&account, group, signal)).await?
}

// The broker runs on its own OS thread and may wait directly for this short-lived child.
pub(crate) fn signal_group_sync(account: &Account, group: Pid, signal: Signal) -> io::Result<()> {
    let target = Pid::from_raw(-group.as_raw());
    if !nix::unistd::geteuid().is_root() {
        // A Server not running as root runs as the Account itself (`spawn`).
        return Ok(kill(target, signal)?);
    }
    let (uid, gid, groups) = (account.uid, account.gid, account.groups.clone());
    {
        // SAFETY: the child makes system calls only, allocates nothing and ends with
        // _exit; everything it needs is prepared before the fork.
        match unsafe { nix::unistd::fork() }? {
            ForkResult::Child => {
                let result = nix::unistd::setgroups(&groups)
                    .and_then(|()| nix::unistd::setgid(gid))
                    .and_then(|()| nix::unistd::setuid(uid))
                    .and_then(|()| kill(target, signal));
                let code = result.map_or_else(|errno| errno as i32, |()| 0);
                // SAFETY: ends the child without running any code of the parent.
                unsafe { nix::libc::_exit(code) }
            }
            ForkResult::Parent { child } => match waitpid(child, None)? {
                WaitStatus::Exited(_, 0) => Ok(()),
                WaitStatus::Exited(_, errno) => Err(io::Error::from_raw_os_error(errno)),
                other => Err(io::Error::other(format!("signal helper: {other:?}"))),
            },
        }
    }
}

/// The process groups that have processes in the session `session` (Linux: from
/// /proc). A process that left it (`setsid`) is not counted.
#[cfg(any(test, not(target_os = "linux")))]
pub fn groups_in_session(session: Pid) -> Vec<Pid> {
    let mut groups = std::collections::BTreeSet::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // "pid (comm) state ppid pgrp session ...": comm may hold any character, so
        // the fields are counted after its last ')'.
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if let (Some(group), Some(sid)) = (fields.get(2), fields.get(3))
            && sid.parse() == Ok(session.as_raw())
            && let Ok(group) = group.parse()
        {
            groups.insert(group);
        }
    }
    groups.into_iter().map(Pid::from_raw).collect()
}

/// The command for `program`: a login shell gets `-` before the name of the shell as
/// its argument 0, as login(1) and sshd start it. An argument vector also goes
/// through the Account's shell, quoted, so a disabled or restricted shell (`nologin`,
/// `git-shell`) keeps its effect.
fn command(account: &Account, program: &Program) -> Command {
    let mut command = Command::new(&account.shell);
    match program {
        Program::LoginShell => command.arg0(login_name(&account.shell)),
        Program::Shell(line) => command.arg("-c").arg(line),
        Program::Argv(argv) => {
            let line: Vec<String> = argv.iter().map(|a| quote(a)).collect();
            command.arg("-c").arg(line.join(" "))
        }
    };
    command
}

/// Quotes an argument for a POSIX shell: in single quotes, `'` as `'\''`.
fn quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', r"'\''"))
}

fn login_name(shell: &Path) -> std::ffi::OsString {
    let mut name = std::ffi::OsString::from("-");
    name.push(shell.file_name().unwrap_or(OsStr::new("sh")));
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::{Master, Pty, Size};
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    const SIZE: Size = Size {
        columns: 80,
        rows: 24,
        width: 0,
        height: 0,
    };

    fn me() -> Account {
        let name = User::from_uid(nix::unistd::geteuid())
            .unwrap()
            .unwrap()
            .name;
        Account::lookup(&name).unwrap().unwrap()
    }

    async fn output(master: &Master) -> String {
        let mut out = Vec::new();
        let mut buf = [0; 1024];
        loop {
            match master.read(&mut buf).await.unwrap() {
                0 => return String::from_utf8(out).unwrap(),
                n => out.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// Runs `program` on a new PTY; output and exit status.
    async fn run(
        account: &Account,
        program: Program,
        env: &[(String, String)],
    ) -> (String, std::process::ExitStatus) {
        let Pty { master, slave } = Pty::open(SIZE).unwrap();
        let term = "xterm-256color".to_owned();
        let mut child = spawn(account, &program, env, Io::Pty { slave, term }).unwrap();
        let out = output(&master).await;
        (out, child.wait().await.unwrap())
    }

    #[test]
    fn unknown_account() {
        assert!(Account::lookup("stpt-no-such-account").unwrap().is_none());
    }

    #[test]
    fn account_of_root() {
        let root = Account::lookup("root").unwrap().unwrap();
        assert!(root.uid.is_root());
        assert_eq!(root.home, Path::new("/root"));
        assert!(root.groups.contains(&root.gid));
    }

    #[test]
    fn environment_file_format() {
        let text = "# comment\n\
                    PATH=\"/usr/local/bin:/usr/bin:/snap/bin\"\n\
                    export LANG='en_US.UTF-8'\n\
                    \n\
                    LC_TIME = C\n\
                    EMPTY=\n\
                    1BAD=x\n\
                    BAD-NAME=x\n\
                    no equals sign\n\
                    HOME=/elsewhere\n\
                    TERM=vt100\n\
                    PLAIN=a \"b\" c\n";
        let env = parse_environment(text);
        let expected = [
            ("PATH", "/usr/local/bin:/usr/bin:/snap/bin"),
            ("LANG", "en_US.UTF-8"),
            ("LC_TIME", "C"),
            ("EMPTY", ""),
            ("PLAIN", "a \"b\" c"),
        ];
        let env: Vec<(&str, &str)> = env.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(env, expected);
    }

    #[test]
    fn later_environment_files_win() {
        let dir = std::env::temp_dir().join(format!("stpt-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("environment");
        let second = dir.join("locale");
        std::fs::write(&first, "PATH=/a\nLANG=C\n").unwrap();
        std::fs::write(&second, "LANG=en_US.UTF-8\n").unwrap();
        let missing = dir.join("missing");
        let files = [&first, &missing, &second].map(|p| p.to_str().unwrap().to_owned());
        let files: Vec<&str> = files.iter().map(String::as_str).collect();
        let env = system_environment(&files);
        let owned = |n: &str, v: &str| (n.to_owned(), v.to_owned());
        assert_eq!(env, [owned("PATH", "/a"), owned("LANG", "en_US.UTF-8")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn later_variables_win() {
        let env = [
            ("PATH", "/opt/bin:/usr/bin:/bin"),
            ("LANG", "C"),
            ("LANG", "C.UTF-8"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()));
        let line = "echo \"$PATH $LANG\"".to_owned();
        let (out, _) = run(&me(), Program::Shell(line), &env).await;
        assert_eq!(out, "/opt/bin:/usr/bin:/bin C.UTF-8\r\n");
    }

    #[test]
    fn login_shell_name() {
        assert_eq!(login_name(Path::new("/bin/bash")), "-bash");
    }

    #[tokio::test]
    async fn command_on_controlling_terminal() {
        let me = me();
        // /dev/tty opens only on a controlling terminal.
        let line = "exec 3</dev/tty && echo ctty; pwd; echo $TERM; exit 3".to_owned();
        let (out, status) = run(&me, Program::Shell(line), &[]).await;
        let home = me.home.to_str().unwrap();
        assert_eq!(out, format!("ctty\r\n{home}\r\nxterm-256color\r\n"));
        assert_eq!(status.code(), Some(3));
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote(""), "''");
    }

    #[tokio::test]
    async fn argument_vector_unchanged() {
        let argv = ["printf", "%s|", "a b", "$HOME", "it's", "*", ""].map(String::from);
        let (out, status) = run(&me(), Program::Argv(argv.to_vec()), &[]).await;
        assert_eq!(out, "a b|$HOME|it's|*||");
        assert!(status.success());
    }

    #[tokio::test]
    async fn environment_from_scratch() {
        let env = [("LANG".to_owned(), "C.UTF-8".to_owned())];
        let (out, _) = run(&me(), Program::Argv(vec!["env".to_owned()]), &env).await;
        let mut names: Vec<&str> = out.lines().map(|l| l.split('=').next().unwrap()).collect();
        // The shell that starts env adds these itself.
        names.retain(|n| !["PWD", "SHLVL", "_"].contains(n));
        names.sort();
        assert_eq!(
            names,
            ["HOME", "LANG", "LOGNAME", "PATH", "SHELL", "TERM", "USER"]
        );
    }

    #[tokio::test]
    async fn pipes_without_terminal_in_own_process_group() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let line = "exec 3</dev/tty || echo no-ctty; \
                    [ \"$(ps -o pgid= -p $$ | tr -d ' ')\" = $$ ] && echo own-group; \
                    env | grep -c ^TERM=; read x; echo got $x >&2; exit 4"
            .to_owned();
        let mut child = spawn(&me(), &Program::Shell(line), &[], Io::Pipes).unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"hi\n").await.unwrap();
        drop(stdin);
        let (mut out, mut err) = (String::new(), String::new());
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .await
            .unwrap();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .await
            .unwrap();
        assert_eq!(out, "no-ctty\nown-group\n0\n");
        assert!(err.ends_with("got hi\n"), "{err}");
        assert_eq!(child.wait().await.unwrap().code(), Some(4));
    }

    /// Starts `line` with pipes as `account` and waits until it printed `ready`.
    async fn running(account: &Account, line: &str) -> Child {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let line = format!("{line}; echo ready; while :; do sleep 0.1; done");
        let mut child = spawn(account, &Program::Shell(line), &[], Io::Pipes).unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut lines = BufReader::new(stdout).lines();
        assert_eq!(lines.next_line().await.unwrap().as_deref(), Some("ready"));
        child.stdout = None;
        child
    }

    fn group_of(child: &Child) -> Pid {
        Pid::from_raw(child.id().unwrap() as i32)
    }

    #[tokio::test]
    async fn signal_to_own_group() {
        let me = me();
        let mut child = running(&me, "trap 'exit 3' USR1").await;
        signal_group(&me, group_of(&child), Signal::SIGUSR1)
            .await
            .unwrap();
        assert_eq!(child.wait().await.unwrap().code(), Some(3));
        let gone = signal_group(&me, group_of_exited(), Signal::SIGUSR1).await;
        assert_eq!(gone.unwrap_err().raw_os_error(), Some(nix::libc::ESRCH));
    }

    #[tokio::test]
    async fn signals_ignored_by_the_server_are_default_for_the_account() {
        let me = me();
        // As for a Server started in the background by a shell.
        // SAFETY: ignoring a signal installs no handler.
        unsafe { nix::sys::signal::signal(Signal::SIGQUIT, SigHandler::SigIgn) }.unwrap();
        let mut child = running(&me, "trap 'exit 3' QUIT").await;
        unsafe { nix::sys::signal::signal(Signal::SIGQUIT, SigHandler::SigDfl) }.unwrap();
        signal_group(&me, group_of(&child), Signal::SIGQUIT)
            .await
            .unwrap();
        let waiting = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait());
        let status = waiting.await.expect("QUIT still ignored");
        assert_eq!(status.unwrap().code(), Some(3));
    }

    #[tokio::test]
    async fn groups_of_a_terminal_session() {
        let me = me();
        let Pty {
            master: _master,
            slave,
        } = Pty::open(SIZE).unwrap();
        let line = "sleep 30 & sleep 30 & echo ready; while :; do sleep 0.1; done".to_owned();
        let term = "dumb".to_owned();
        let child = spawn(&me, &Program::Shell(line), &[], Io::Pty { slave, term }).unwrap();
        let leader = Pid::from_raw(child.id().unwrap() as i32);
        let start = std::time::Instant::now();
        while groups_in_session(leader).is_empty() {
            assert!(start.elapsed().as_secs() < 5);
        }
        // A non-interactive shell (no job control) keeps its jobs in its own group.
        assert_eq!(groups_in_session(leader), [leader]);
        let gone = group_of_exited();
        assert!(groups_in_session(gone).is_empty());
    }

    /// A process group that no longer exists.
    fn group_of_exited() -> Pid {
        let mut child = std::process::Command::new("true")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        Pid::from_raw(pid as i32)
    }

    /// As root: `sudo target/debug/deps/stpt-* --ignored signal_with_account_permissions`.
    #[tokio::test]
    #[ignore = "needs root"]
    async fn signal_with_account_permissions() {
        let mut nobody = Account::lookup("nobody").unwrap().unwrap();
        nobody.shell = PathBuf::from("/bin/sh");
        let mut own = running(&nobody, "true").await;
        signal_group(&nobody, group_of(&own), Signal::SIGTERM)
            .await
            .unwrap();
        let status = own.wait().await.unwrap();
        assert_eq!(status.signal(), Some(nix::libc::SIGTERM));

        // A process group of root: the Account may not signal it.
        let mut root = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let group = Pid::from_raw(root.id() as i32);
        let refused = signal_group(&nobody, group, Signal::SIGKILL).await;
        assert_eq!(refused.unwrap_err().raw_os_error(), Some(nix::libc::EPERM));
        assert!(root.try_wait().unwrap().is_none(), "root process survived");
        root.kill().unwrap();
        root.wait().unwrap();
    }

    #[tokio::test]
    async fn signal_ends_process() {
        let line = "kill -TERM $$".to_owned();
        let (_, status) = run(&me(), Program::Shell(line), &[]).await;
        assert_eq!(status.signal(), Some(nix::libc::SIGTERM));
    }

    #[tokio::test]
    async fn login_shell_reads_input() {
        let me = me();
        let Pty { master, slave } = Pty::open(SIZE).unwrap();
        let term = "dumb".to_owned();
        let mut child = spawn(&me, &Program::LoginShell, &[], Io::Pty { slave, term }).unwrap();
        master.write_all(b"echo \"<$0>\"; exit 7\n").await.unwrap();
        let out = output(&master).await;
        let name = login_name(&me.shell);
        assert!(
            out.contains(&format!("<{}>", name.to_str().unwrap())),
            "{out}"
        );
        assert_eq!(child.wait().await.unwrap().code(), Some(7));
    }

    /// As root: `sudo target/debug/deps/stpt-* --ignored as_other_account`.
    #[tokio::test]
    #[ignore = "needs root"]
    async fn as_other_account() {
        let mut nobody = Account::lookup("nobody").unwrap().unwrap();
        // The shell of nobody is nologin: it also refuses an argument vector.
        let (out, status) = run(&nobody, Program::Argv(vec!["id".to_owned()]), &[]).await;
        assert!(
            out.ends_with("This account is currently not available.\r\n"),
            "{out}"
        );
        assert_eq!(status.code(), Some(1));

        nobody.shell = PathBuf::from("/bin/sh");
        let line = "id -u; id -g; id -G; pwd".to_owned();
        let (out, status) = run(&nobody, Program::Shell(line), &[]).await;
        let groups: Vec<String> = nobody.groups.iter().map(|g| g.to_string()).collect();
        // The home of nobody does not exist, so the shell starts in /.
        let expected = format!(
            "stpt: cannot change to the home directory, starting in /\r\n{}\r\n{}\r\n{}\r\n/\r\n",
            nobody.uid,
            nobody.gid,
            groups.join(" ")
        );
        assert_eq!(out, expected);
        assert!(status.success());
    }
}
