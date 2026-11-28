//! Server metadata audit (PH001/PH004). Producers never pass messages or diagnostics.
use crate::identity::Fingerprint;
use crate::terminal::SessionId;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Write};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub mod recording;
#[cfg(windows)]
pub mod windows;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    directory: Option<PathBuf>,
    #[serde(default)]
    mandatory: bool,
    segment_bytes: Option<u64>,
}

static LOG: OnceLock<Journal> = OnceLock::new();
static NEXT: AtomicU64 = AtomicU64::new(1);
pub fn reference() -> u64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone, Default)]
pub struct Context {
    pub connection: Option<u64>,
    pub actor: Option<Arc<(String, Fingerprint)>>,
    pub session: Option<SessionId>,
    pub attachment: Option<u64>,
}

struct Record {
    context: Context,
    operation: u64,
    event: &'static str,
    outcome: &'static str,
    reason: u64,
    time: u64,
}
fn utc() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
impl Record {
    fn line(&self, run: SessionId, seq: u64) -> String {
        let c = &self.context;
        let actor = c.actor.as_ref().map_or_else(
            || "- -".to_owned(),
            |a| format!("{} {}", URL_SAFE_NO_PAD.encode(a.0.as_bytes()), a.1),
        );
        let field = |n: Option<u64>| n.map_or_else(|| "-".to_owned(), |v| v.to_string());
        let session = c.session.map_or_else(|| "-".to_owned(), |s| s.to_string());
        format!(
            "{} {run} {seq} {} {} {} {} {} {session} {} {actor}\n",
            self.time,
            self.operation,
            self.event,
            self.outcome,
            self.reason,
            field(c.connection),
            field(c.attachment)
        )
    }
}
struct Work {
    record: Record,
    ack: Option<Ack>,
}
enum Ack {
    Admission(tokio::sync::oneshot::Sender<bool>),
    Shutdown(mpsc::SyncSender<bool>),
}
impl Ack {
    fn send(self, ok: bool) {
        match self {
            Self::Admission(reply) => {
                let _ = reply.send(ok);
            }
            Self::Shutdown(reply) => {
                let _ = reply.try_send(ok);
            }
        }
    }
}
#[derive(Default)]
struct Loss {
    first: u64,
    last: u64,
    count: u64,
}
static DIAGNOSTIC: OnceLock<mpsc::SyncSender<&'static str>> = OnceLock::new();
pub(crate) fn history_loss() {
    if let Some(s) = DIAGNOSTIC.get() {
        let _ = s.try_send("session history");
    }
}
impl Loss {
    fn add(&mut self, time: u64) {
        if self.count == 0 {
            self.first = time;
            if let Some(notice) = DIAGNOSTIC.get() {
                let _ = notice.try_send("metadata");
            }
        }
        self.last = time;
        self.count = self.count.saturating_add(1);
    }
}
struct Journal {
    send: mpsc::SyncSender<Work>,
    loss: Arc<Mutex<Loss>>,
    mandatory: bool,
}
impl Journal {
    fn submit(&self, work: Work) -> bool {
        let time = work.record.time;
        if self.send.try_send(work).is_err() {
            self.loss.lock().unwrap().add(time);
            return false;
        }
        true
    }
}
struct Storage {
    directory: PathBuf,
    limit: u64,
}
impl Storage {
    fn append(&self, line: &str) -> io::Result<()> {
        let current = self.directory.join("events");
        let mut file = open(&current)?;
        // Single writer, including across overlapping Server processes.
        file.try_lock()?;
        let frame = format!("\n{} .\n", line.trim_end_matches('\n'));
        if file.metadata()?.len().saturating_add(frame.len() as u64) > self.limit {
            let previous = self.directory.join("events.previous");
            #[cfg(unix)]
            std::fs::rename(&current, previous)?;
            #[cfg(windows)]
            windows::rotate(&current, &previous)?;
            file = open(&current)?;
            file.try_lock()?;
        }
        file.write_all(frame.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}
#[cfg(unix)]
fn open(path: &Path) -> io::Result<File> {
    use nix::libc::{O_NOFOLLOW, O_NONBLOCK};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !nix::unistd::Uid::effective().is_root()
        || !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(io::Error::other(
            "audit requires an absolute root-controlled path",
        ));
    }
    for directory in path
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let m = std::fs::symlink_metadata(directory)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(io::Error::other("unprotected audit directory"));
        }
    }
    let f = File::options()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 || m.nlink() != 1 {
        return Err(io::Error::other("unprotected audit file"));
    }
    Ok(f)
}
#[cfg(windows)]
use windows::open;

pub fn start(config: Config) -> io::Result<()> {
    if config.segment_bytes.is_some_and(|n| n < 4096) {
        return Err(io::Error::other(
            "audit segments require at least 4096 bytes",
        ));
    }
    #[cfg(unix)]
    let (lock, storage) = {
        let storage = Storage {
            directory: config
                .directory
                .ok_or_else(|| io::Error::other("missing audit.directory"))?,
            limit: config.segment_bytes.unwrap_or(8 * 1024 * 1024),
        };
        let lock = open(&storage.directory.join("writer.lock"))?;
        lock.try_lock()?;
        (lock, storage)
    };
    #[cfg(windows)]
    let mut storage = {
        if config.directory.is_some() || config.segment_bytes.is_some() {
            return Err(io::Error::other(
                "configure the protected directory and segment size on audit-collector",
            ));
        }
        windows::Producer::connect()?
    };
    let run = SessionId::generate();
    let start = Context::default().record(0, "audit", "started", 0);
    storage.append(&start.line(run, 1))?;
    let policy = Context::default().record(
        0,
        "audit.policy",
        if config.mandatory {
            "mandatory"
        } else {
            "best_effort"
        },
        0,
    );
    storage.append(&policy.line(run, 2))?;
    storage.append(
        &Context::default()
            .record(0, "audit.destination", "opened", 0)
            .line(run, 3),
    )?;
    start_writer(config.mandatory, run, move |line| {
        #[cfg(unix)]
        let _hold = &lock;
        storage.append(line)
    })
}
fn start_writer(
    mandatory: bool,
    run: SessionId,
    mut append: impl FnMut(&str) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    // A full diagnostic pipe must never stall a QUIC task, cleanup or the writer.
    let (notice, notifications) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("stpt-audit-diagnostic".into())
        .spawn(move || {
            let mut last = None::<std::time::Instant>;
            while let Ok(facility) = notifications.recv() {
                if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    last = Some(std::time::Instant::now());
                    tracing::error!(facility, "protected audit destination degraded");
                }
            }
        })?;
    DIAGNOSTIC
        .set(notice)
        .map_err(|_| io::Error::other("audit already started"))?;
    let (send, recv) = mpsc::sync_channel::<Work>(256);
    let loss = Arc::new(Mutex::new(Loss::default()));
    let pending = loss.clone();
    std::thread::Builder::new()
        .name("stpt-audit".into())
        .spawn(move || {
            let mut seq = 3u64;
            loop {
                let work = match recv.recv_timeout(Duration::from_secs(1)) {
                    Ok(work) => Some(work),
                    Err(mpsc::RecvTimeoutError::Timeout) => None,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                let gap = std::mem::take(&mut *pending.lock().unwrap());
                let mut result = Ok(());
                if gap.count > 0 {
                    seq += 1;
                    result = append(&format!(
                        "{} {run} {seq} 0 audit recovered 0 - - - - - {} {} {}\n",
                        utc(),
                        gap.first,
                        gap.last,
                        gap.count
                    ));
                }
                if result.is_err() {
                    let mut l = pending.lock().unwrap();
                    if l.count == 0 {
                        *l = gap;
                    } else {
                        l.first = gap.first;
                        l.count = l.count.saturating_add(gap.count);
                    }
                } else if let Some(work) = &work {
                    seq += 1;
                    result = append(&work.record.line(run, seq));
                }
                let Some(work) = work else { continue };
                if result.is_err() {
                    pending.lock().unwrap().add(work.record.time);
                }
                if let Some(ack) = work.ack {
                    ack.send(result.is_ok());
                }
            }
        })?;
    LOG.set(Journal {
        send,
        loss,
        mandatory,
    })
    .map_err(|_| io::Error::other("audit already started"))
}
#[cfg(unix)]
pub fn enabled() -> bool {
    LOG.get().is_some()
}
impl Context {
    fn record(
        &self,
        operation: u64,
        event: &'static str,
        outcome: &'static str,
        reason: u64,
    ) -> Record {
        Record {
            context: self.clone(),
            operation,
            event,
            outcome,
            reason,
            time: utc(),
        }
    }
    pub fn event(&self, operation: u64, event: &'static str, outcome: &'static str, reason: u64) {
        if let Some(log) = LOG.get() {
            log.submit(Work {
                record: self.record(operation, event, outcome, reason),
                ack: None,
            });
        }
    }
    async fn confirmed(
        &self,
        log: &Journal,
        operation: u64,
        event: &'static str,
        outcome: &'static str,
    ) -> bool {
        let (ack, rx) = tokio::sync::oneshot::channel();
        log.submit(Work {
            record: self.record(operation, event, outcome, 0),
            ack: Some(Ack::Admission(ack)),
        }) && matches!(
            tokio::time::timeout(Duration::from_secs(2), rx).await,
            Ok(Ok(true))
        )
    }
    pub async fn admit(&self, operation: u64, event: &'static str) -> bool {
        let Some(log) = LOG.get() else { return true };
        if log.mandatory {
            let allowed = self.confirmed(log, operation, event, "admission").await;
            if !allowed {
                self.event(operation, event, "refused", 2);
            }
            allowed
        } else {
            self.event(operation, event, "admission", 0);
            true
        }
    }
}
pub fn stop() {
    let Some(log) = LOG.get() else {
        return;
    };
    let until = std::time::Instant::now() + Duration::from_secs(2);
    let (ack, reply) = mpsc::sync_channel(1);
    let mut last = Work {
        record: Context::default().record(0, "audit", "stopped", 0),
        ack: Some(Ack::Shutdown(ack)),
    };
    loop {
        match log.send.try_send(last) {
            Ok(()) => {
                if reply.recv_timeout(until.saturating_duration_since(std::time::Instant::now()))
                    == Ok(true)
                {
                    return;
                }
                break;
            }
            Err(mpsc::TrySendError::Full(work)) if std::time::Instant::now() < until => {
                last = work;
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    tracing::error!("audit shutdown record unconfirmed");
}

/// Cancellation drops the future; preserve an unknown final outcome in that case.
pub struct Operation {
    ctx: Context,
    id: u64,
    name: &'static str,
    done: bool,
}
impl Operation {
    pub async fn begin(ctx: &Context, name: &'static str) -> Option<Self> {
        let id = reference();
        if !ctx.admit(id, name).await {
            return None;
        }
        Some(Self {
            ctx: ctx.clone(),
            id,
            name,
            done: false,
        })
    }
    pub fn stage(&self, outcome: &'static str, reason: u64) {
        self.ctx.event(self.id, self.name, outcome, reason);
    }
    pub fn finish(&mut self, outcome: &'static str, reason: u64) {
        if !self.done {
            self.stage(outcome, reason);
            self.done = true;
        }
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        if !self.done {
            self.stage("unknown", 2);
        }
    }
}

#[cfg(test)]
pub(crate) fn review_writer(append: impl FnMut(&str) -> io::Result<()> + Send + 'static) {
    start_writer(true, SessionId::generate(), append).unwrap();
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rh001_fields_and_clock_rollback() {
        let run = SessionId::generate();
        let first = Context {
            connection: Some(reference()),
            ..Default::default()
        };
        let mut denied = first.record(reference(), "authentication", "refused", 4);
        denied.time = 2000;
        let session = SessionId::generate();
        let key = crate::auth::ed25519_spki(&[1; 32]).fingerprint();
        let second = Context {
            connection: Some(reference()),
            actor: Some(Arc::new(("alice\nforged".into(), key))),
            session: Some(session),
            attachment: Some(2),
        };
        let mut action = second.record(reference(), "session.terminate", "completed", 0);
        action.time = 1000;
        let a = denied.line(run, 8);
        let b = action.line(run, 9);
        assert!(a.ends_with("- -\n"));
        assert_eq!(b.lines().count(), 1);
        assert!(!b.contains("forged"));
        assert!(b.contains(&session.to_string()) && b.ends_with(&format!(" {key}\n")));
        assert!(
            a.starts_with(&format!("2000 {run} 8 ")) && b.starts_with(&format!("1000 {run} 9 "))
        );
        assert_ne!(run, SessionId::generate());
    }

    #[test]
    fn rh001_queue_pressure_and_durable_ack() {
        let (send, rx) = mpsc::sync_channel(1);
        let j = Journal {
            send,
            mandatory: true,
            loss: Default::default(),
        };
        let c = Context::default();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let ack=c.confirmed(&j,1,"file.write","admission");
            tokio::pin!(ack);
            // An enqueued admission with no persistence acknowledgement cannot dispatch.
            tokio::select! {r=&mut ack=>panic!("early ack {r}"),_=tokio::time::sleep(Duration::from_millis(10))=>{}}
            for i in 0..1000 {
                assert!(!j.submit(Work{record:c.record(i,"authentication","refused",4),ack:None}));
            }
            assert_eq!(j.loss.lock().unwrap().count,1000);
            rx.recv().unwrap().ack.unwrap().send(false);
            assert!(!ack.await);
        });
    }

    #[cfg(unix)]
    #[test]
    fn rh001_root_storage_rotation_and_substitution() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        if !nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = PathBuf::from("/root").join(format!("stpt-rh001-{}", SessionId::generate()));
        std::fs::create_dir(&dir).unwrap();
        let s = Storage {
            directory: dir.clone(),
            limit: 4096,
        };
        for seq in 1..150 {
            s.append(
                &Context::default()
                    .record(1, "file.write", "completed", 0)
                    .line(SessionId([1; 16]), seq),
            )
            .unwrap();
        }
        for p in ["events", "events.previous"] {
            let m = std::fs::metadata(dir.join(p)).unwrap();
            assert!(m.len() <= 4096);
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
        }
        let sentinel = dir.join("sentinel");
        std::fs::write(&sentinel, b"intact").unwrap();
        std::fs::rename(dir.join("events"), dir.join("saved")).unwrap();
        symlink(&sentinel, dir.join("events")).unwrap();
        assert!(s.append("test").is_err());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"intact");
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn rh001_same_token_file_refused() {
        assert!(
            start(Config {
                directory: Some(std::env::temp_dir()),
                mandatory: true,
                segment_bytes: Some(4096)
            })
            .is_err()
        );
    }
}
