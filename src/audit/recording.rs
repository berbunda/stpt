//! PH002. Only the Session output pump can submit content. Neither PTY backend
//! has atomic echo evidence for accepted input, so there is no input producer.
use super::{Context, open};
use crate::{buffer::Piece, terminal::SessionId, wire::TERMINAL_STDERR};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

pub(crate) const LIMIT: u64 = 8 * 1024 * 1024;
const AGE: Duration = Duration::from_secs(24 * 3600);
const POLL: Duration = Duration::from_millis(250);

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[cfg(unix)]
    directory: PathBuf,
    #[cfg(unix)]
    max_bytes: Option<u64>,
    /// List only Accounts already notified of output capture and retention.
    #[serde(default)]
    disclosed_output_accounts: BTreeSet<String>,
}

struct Chunk {
    observed: u64,
    owner: String,
    session: SessionId,
    generation: u64,
    stream: &'static str,
    bytes: Arc<[u8]>,
}
impl Chunk {
    fn line(&self) -> String {
        format!(
            "{} {} {} out {} {}\n",
            self.observed,
            URL_SAFE_NO_PAD.encode(&self.owner),
            self.session,
            self.stream,
            display_bytes(&self.bytes)
        )
    }
}

/// Reversible ASCII presentation. Escape the escape character itself, every
/// control (including CR/LF and ESC), and all non-ASCII terminal input.
fn display_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len());
    for &byte in bytes {
        if (0x20..=0x7e).contains(&byte) && !matches!(byte, b'%' | b'.') {
            text.push(char::from(byte));
        } else {
            write!(&mut text, "%{byte:02X}").unwrap();
        }
    }
    text
}

#[derive(Default)]
struct Policy {
    accounts: BTreeMap<String, u64>,
    generation: u64,
}
impl Policy {
    fn update(&mut self, accounts: &BTreeSet<String>) {
        self.accounts.retain(|name, _| accounts.contains(name));
        for name in accounts {
            if !self.accounts.contains_key(name) {
                self.generation += 1;
                self.accounts.insert(name.clone(), self.generation);
            }
        }
    }
    fn permits(&self, chunk: &Chunk) -> bool {
        self.accounts.get(&chunk.owner) == Some(&chunk.generation)
    }
}
fn signal_loss() {
    if let Some(notice) = super::DIAGNOSTIC.get() {
        let _ = notice.try_send("terminal recording");
    }
}
struct Recorder {
    policy: Mutex<Policy>,
    send: mpsc::SyncSender<Chunk>,
    loss: Mutex<super::Loss>,
    stopping: AtomicBool,
}
static RECORDER: OnceLock<Arc<Recorder>> = OnceLock::new();

pub fn output(owner: &str, session: SessionId, pty: bool, piece: &Piece) {
    let Some(r) = RECORDER.get() else { return };
    r.output(owner, session, pty, piece);
}
impl Recorder {
    fn output(&self, owner: &str, session: SessionId, pty: bool, piece: &Piece) {
        let policy = self.policy.lock().unwrap();
        let Some(&generation) = policy.accounts.get(owner) else {
            return;
        };
        let stream = if pty {
            "pty"
        } else if piece.0 == TERMINAL_STDERR {
            "stderr"
        } else {
            "stdout"
        };
        let chunk = Chunk {
            observed: super::utc(),
            owner: owner.into(),
            session,
            generation,
            stream,
            bytes: piece.1.clone(),
        };
        if self.send.try_send(chunk).is_err() {
            self.lost();
        }
    }
    fn lost(&self) {
        let mut loss = self.loss.lock().unwrap();
        let now = super::utc();
        if loss.count == 0 {
            loss.first = now;
        }
        loss.last = now;
        loss.count = loss.count.saturating_add(1);
        signal_loss();
    }
    fn update(&self, accounts: BTreeSet<String>) {
        let mut p = self.policy.lock().unwrap();
        if p.accounts.keys().eq(accounts.iter()) {
            return;
        }
        p.update(&accounts);
        Context::default().event(super::reference(), "recording.policy", "changed", 0);
    }
}

// Keep a single bounded segment. Deleting and recreating resets its creation
// time on Unix; Windows file-name tunnelling can preserve an older birth time,
// which only shortens retention. Never truncate or follow an unchecked object.
pub(super) fn persist(directory: &Path, limit: u64, line: &str) -> io::Result<()> {
    persist_at(directory, limit, line, SystemTime::now())
}
fn persist_at(directory: &Path, limit: u64, line: &str, now: SystemTime) -> io::Result<()> {
    let path = directory.join("transcript");
    let mut file = open(&path)?;
    if limit < 64 * 1024 {
        return Err(io::Error::other("recording requires at least 65536 bytes"));
    }
    let metadata = file.metadata()?;
    let created = metadata.created()?;
    let size = metadata.len();
    if size != 0
        && (now.duration_since(created).unwrap_or(AGE) >= AGE
            || size.saturating_add(line.len() as u64 + 3) > limit)
    {
        drop(file);
        fs::remove_file(&path)?;
        file = open(&path)?;
    }
    if line != "tick\n" {
        // A failed partial append cannot merge two records.
        writeln!(file, "\n{} .", line.trim_end_matches('\n'))?;
        file.sync_all()?;
    }
    Ok(())
}

pub(crate) fn read_config(path: &Path) -> io::Result<crate::config::ServerConfig> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        if !path.is_absolute()
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(io::Error::other(
                "recording requires an absolute configuration path",
            ));
        }
        for directory in path.ancestors().skip(1) {
            let m = fs::symlink_metadata(directory)?;
            if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                return Err(io::Error::other("unprotected recording policy directory"));
            }
        }
        let file = fs::File::options()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other("unprotected recording policy"));
        }
        file
    };
    #[cfg(windows)]
    let file = {
        let f = crate::windows_security::open_read(path)?;
        crate::windows_security::check_admin_handle(&f, false)?;
        f
    };
    let mut text = String::new();
    file.take(1024 * 1024 + 1).read_to_string(&mut text)?;
    if text.len() > 1024 * 1024 {
        return Err(io::Error::other("recording policy too large"));
    }
    toml::from_str(&text).map_err(io::Error::other)
}
fn read_policy(path: &Path) -> io::Result<Config> {
    read_config(path)?
        .recording
        .ok_or_else(|| io::Error::other("recording policy removed"))
}

pub struct Worker(Arc<Recorder>, Vec<thread::JoinHandle<()>>);
impl Drop for Worker {
    fn drop(&mut self) {
        self.0.stopping.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(3);
        for worker in self.1.drain(..) {
            worker.thread().unpark();
            while !worker.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            if worker.is_finished() {
                let _ = worker.join();
            } else {
                tracing::error!("terminal recorder shutdown deadline expired");
            }
        }
    }
}
pub fn start(path: PathBuf) -> io::Result<Worker> {
    #[cfg(windows)]
    let pins = super::windows::pin_directories(
        path.parent()
            .ok_or_else(|| io::Error::other("missing policy directory"))?,
        false,
    )?;
    #[cfg(unix)]
    let config = read_policy(&path)?;
    #[cfg(windows)]
    read_policy(&path)?;
    #[cfg(unix)]
    let append = {
        let directory = config.directory.clone();
        let limit = config.max_bytes.unwrap_or(LIMIT);
        let lock = open(&directory.join("recorder.lock"))?;
        lock.try_lock()?;
        move |line: &str| {
            let _hold = &lock;
            persist(&directory, limit, line)
        }
    };
    #[cfg(windows)]
    let mut append = {
        let mut producer = super::windows::Producer::connect_service(true)?;
        move |line: &str| producer.append(line)
    };
    append("tick\n")?;
    spawn(
        move || {
            #[cfg(windows)]
            let _hold = &pins;
            let current = read_policy(&path).ok();
            #[cfg(unix)]
            let current = current
                .filter(|c| c.directory == config.directory && c.max_bytes == config.max_bytes);
            current
                .map(|c| c.disclosed_output_accounts)
                .unwrap_or_default()
        },
        append,
        64,
    )
}
fn spawn(
    mut policy: impl FnMut() -> BTreeSet<String> + Send + 'static,
    mut append: impl FnMut(&str) -> io::Result<()> + Send + 'static,
    capacity: usize,
) -> io::Result<Worker> {
    let (send, recv) = mpsc::sync_channel(capacity);
    let r = Arc::new(Recorder {
        send,
        policy: Default::default(),
        loss: Default::default(),
        stopping: false.into(),
    });
    r.update(policy());
    let observer = Arc::clone(&r);
    let watcher = thread::Builder::new()
        .name("stpt-recording-policy".into())
        .spawn(move || {
            while !observer.stopping.load(Ordering::Acquire) {
                observer.update(policy());
                thread::park_timeout(POLL);
            }
        })?;
    let writer = Arc::clone(&r);
    let worker = thread::Builder::new()
        .name("stpt-recording".into())
        .spawn(move || {
            loop {
                let stopping = writer.stopping.load(Ordering::Acquire);
                let work = if stopping {
                    recv.try_recv().ok()
                } else {
                    recv.recv_timeout(POLL).ok()
                };
                let gap = std::mem::take(&mut *writer.loss.lock().unwrap());
                let mut degraded = gap.count != 0;
                if gap.count > 0
                    && append(&format!("gap {} {} {}\n", gap.first, gap.last, gap.count)).is_err()
                {
                    let mut pending = writer.loss.lock().unwrap();
                    if pending.count == 0 {
                        *pending = gap;
                    } else {
                        pending.first = gap.first;
                        pending.count = pending.count.saturating_add(gap.count);
                    }
                }
                let drained = stopping && work.is_none();
                match work {
                    Some(c) => {
                        let line = c.line();
                        // Release to the sink only after formatting, against the
                        // latest applied policy. Revocation can proceed while
                        // the sink completes a previously released append.
                        let authorized = writer.policy.lock().unwrap().permits(&c);
                        if authorized && append(&line).is_err() {
                            writer.lost();
                            degraded = true;
                        }
                    }
                    None => {
                        degraded |= append("tick\n").is_err();
                    }
                }
                if degraded {
                    signal_loss();
                }
                if drained {
                    break;
                }
            }
        })
        .inspect_err(|_| r.stopping.store(true, Ordering::Release))?;
    if RECORDER.set(r.clone()).is_err() {
        r.stopping.store(true, Ordering::Release);
        return Err(io::Error::other("recorder already active"));
    }
    Ok(Worker(r, vec![watcher, worker]))
}

#[cfg(test)]
pub(crate) fn review(
    policy: impl FnMut() -> BTreeSet<String> + Send + 'static,
    append: impl FnMut(&str) -> io::Result<()> + Send + 'static,
) -> Worker {
    spawn(policy, append, 64).unwrap()
}
#[cfg(test)]
impl Worker {
    pub(crate) fn permits(&self, owner: &str) -> bool {
        self.0.policy.lock().unwrap().accounts.contains_key(owner)
    }
}

#[cfg(all(unix, test))]
#[test]
#[ignore = "requires root-owned directory on native Linux"]
fn rh002_native_protected_storage() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    assert!(nix::unistd::geteuid().is_root());
    let directory = PathBuf::from("/root").join(format!("stpt-rh002-{}", SessionId::generate()));
    fs::create_dir(&directory).unwrap();
    let path = directory.join("transcript");
    let config = directory.join("server.toml");
    fs::write(
        &config,
        format!(
            "[recording]\ndirectory = '{}'\ndisclosed_output_accounts = ['alice']\n",
            directory.display()
        ),
    )
    .unwrap();
    assert!(
        read_policy(&config)
            .unwrap()
            .disclosed_output_accounts
            .contains("alice")
    );
    let worker = start(config.clone()).unwrap();
    let emit = |marker: &'static [u8]| {
        output(
            "alice",
            SessionId([1; 16]),
            false,
            &(TERMINAL_STDERR, Arc::from(marker)),
        )
    };
    emit(b"BEFORE-REVOKE");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fs::read_to_string(&path).unwrap().contains("BEFORE-REVOKE") {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    fs::set_permissions(&config, fs::Permissions::from_mode(0o666)).unwrap();
    while worker.permits("alice") {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    emit(b"UNSAFE-POLICY");
    drop(worker);
    assert!(!fs::read_to_string(&path).unwrap().contains("UNSAFE-POLICY"));
    fs::remove_file(directory.join("recorder.lock")).unwrap();
    assert!(read_policy(&config).is_err());
    for i in 0..4 {
        persist(&directory, 65536, &format!("{i} {}\n", "x".repeat(24000))).unwrap();
    }
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.len() <= 65536 && text.contains("3 ") && !text.contains("0 "));
    let m = fs::metadata(&path).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    persist_at(&directory, LIMIT, "tick\n", m.created().unwrap() + AGE).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    fs::remove_file(&path).unwrap();
    symlink(&config, &path).unwrap();
    assert!(persist(&directory, LIMIT, "PRIVATE").is_err());
    assert!(!fs::read_to_string(&config).unwrap().contains("PRIVATE"));
    fs::remove_file(path).unwrap();
    fs::remove_file(config).unwrap();
    fs::remove_dir(directory).unwrap();
}

// Isolated native acceptance test. Limit one specific PTY write to one byte,
// then hold its suffix while the process changes its echo behavior.
#[cfg(test)]
pub(crate) static SHORT_WRITE: OnceLock<tokio::sync::Notify> = OnceLock::new();
#[cfg(test)]
pub(crate) fn review_write_size(data: &[u8]) -> usize {
    if SHORT_WRITE.get().is_some() && data == b"xy" {
        1
    } else {
        data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rh002_generation_and_display() {
        let mut policy = Policy::default();
        let owners = BTreeSet::from(["alice".into()]);
        policy.update(&owners);
        let chunk = Chunk {
            observed: 1,
            owner: "alice".into(),
            session: SessionId([1; 16]),
            stream: "stderr",
            generation: policy.accounts["alice"],
            bytes: Arc::from(&b"one\x1b[2J\r\n%\xff"[..]),
        };
        assert!(policy.permits(&chunk));
        policy.update(&Default::default());
        policy.update(&owners);
        assert!(!policy.permits(&chunk));
        assert!(
            chunk
                .line()
                .ends_with(" out stderr one%1B[2J%0D%0A%25%FF\n")
        );
    }
}
