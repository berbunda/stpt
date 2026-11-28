//! PH003. Session reports and reads have independent Account policy. Only
//! ciphertext survives a report, and only for the lifetime of its Session.
use crate::{
    cbor::Value,
    control,
    session::Store,
    terminal::SessionId,
    wire::{self, Code, Failure, Message},
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub mod crypto;
mod local;
#[cfg(test)]
mod tests;
pub use local::Endpoint;
pub const CAP: u64 = 5;
const MAX_LINE: usize = 4096;
const MAX_PAGE: usize = 64;
const AGE: Duration = Duration::from_secs(24 * 3600);
pub fn selected(caps: &crate::hello::Capabilities) -> bool {
    caps.iter()
        .any(|(id, v)| *id == CAP && v == &Value::Uint(1))
}
pub fn request(id: u64, session: SessionId, after: u64) -> Message {
    Message::new(
        wire::SESSION_HISTORY,
        vec![
            (0, Value::Uint(id)),
            (1, Value::Bytes(session.0.to_vec())),
            (2, Value::Uint(after)),
        ],
    )
}
fn page_result(id: u64, rows: Vec<Value>, more: bool) -> Message {
    Message::new(
        wire::REQUEST_RESULT,
        vec![
            (0, Value::Uint(id)),
            (1, Value::Uint(0)),
            (2, Value::Array(rows)),
            (3, Value::Bool(more)),
        ],
    )
}
type Decoded<'a> = Result<(Vec<(u64, &'a str)>, bool), u64>;
pub fn decode(m: &Message, mut after: u64) -> Result<Decoded<'_>, Failure> {
    let bad = || Failure::violation("invalid Session history result");
    if m.kind != wire::REQUEST_RESULT {
        return Err(bad());
    }
    let status = m.field(1).and_then(Value::as_uint).ok_or_else(bad)?;
    if status != 0 {
        if m.field(2).is_some() || m.field(3).is_some() {
            return Err(bad());
        }
        return Ok(Err(status));
    }
    let rows = m.field(2).and_then(Value::as_array).ok_or_else(bad)?;
    let Some(Value::Bool(more)) = m.field(3) else {
        return Err(bad());
    };
    if rows.len() > MAX_PAGE || (*more && rows.is_empty()) {
        return Err(bad());
    }
    let mut result = Vec::with_capacity(rows.len());
    for row in rows {
        let Some([Value::Uint(id), Value::Text(text)]) = row.as_array() else {
            return Err(bad());
        };
        if *id <= after || !(1..=MAX_LINE).contains(&text.len()) {
            return Err(bad());
        }
        result.push((*id, text.as_str()));
        after = *id;
    }
    Ok(Ok((result, *more)))
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    pub disclosed_collect_accounts: BTreeSet<String>,
    pub read_accounts: BTreeSet<String>,
}
#[derive(Default)]
struct Access {
    next: u64,
    accounts: BTreeMap<String, u64>,
}
impl Access {
    fn apply(&mut self, names: &BTreeSet<String>) -> bool {
        if self.accounts.keys().eq(names.iter()) {
            return false;
        }
        self.accounts.retain(|n, _| names.contains(n));
        for name in names {
            if !self.accounts.contains_key(name) {
                self.next += 1;
                self.accounts.insert(name.clone(), self.next);
            }
        }
        true
    }
}
#[derive(Clone)]
struct Entry {
    id: u64,
    created: Instant,
    data: Arc<[u8]>,
}
struct Book {
    owner: String,
    last: u64,
    bytes: usize,
    entries: VecDeque<Entry>,
}
impl Book {
    fn pop(&mut self) {
        if let Some(e) = self.entries.pop_front() {
            self.bytes -= e.data.len()
        }
    }
    fn expire(&mut self, now: Instant) {
        while self
            .entries
            .front()
            .is_some_and(|e| now.duration_since(e.created) >= AGE)
        {
            self.pop()
        }
    }
}
#[derive(Default)]
struct Index {
    collect: Access,
    read: Access,
    books: BTreeMap<SessionId, Book>,
    active_reports: BTreeMap<String, usize>,
}
pub struct Service {
    index: Mutex<Index>,
    vault: crypto::Vault,
    readers: Arc<tokio::sync::Semaphore>,
}
fn binding(session: SessionId, id: u64) -> [u8; 24] {
    let mut b = [0; 24];
    b[..16].copy_from_slice(&session.0);
    b[16..].copy_from_slice(&id.to_be_bytes());
    b
}
struct Intake {
    service: Arc<Service>,
    owner: String,
}
impl Drop for Intake {
    fn drop(&mut self) {
        let mut index = self.service.index.lock().unwrap();
        let count = index.active_reports.get_mut(&self.owner).unwrap();
        *count -= 1;
        if *count == 0 {
            index.active_reports.remove(&self.owner);
        }
    }
}
impl Service {
    #[cfg(test)]
    pub(crate) fn review() -> Arc<Self> {
        Self::new(crypto::Vault::Local(crypto::Key::generate().unwrap()))
    }
    #[cfg(test)]
    pub(crate) fn corrupt_last(&self, id: SessionId) {
        self.index
            .lock()
            .unwrap()
            .books
            .get_mut(&id)
            .unwrap()
            .entries
            .back_mut()
            .unwrap()
            .data = Arc::from([0]);
    }
    pub(super) fn new(vault: crypto::Vault) -> Arc<Self> {
        Arc::new(Self {
            index: Default::default(),
            vault,
            readers: Arc::new(tokio::sync::Semaphore::new(16)),
        })
    }
    pub fn start(path: PathBuf) -> io::Result<Arc<Self>> {
        #[cfg(windows)]
        let pins = crate::audit::windows::pin_directories(
            path.parent()
                .ok_or_else(|| io::Error::other("missing policy directory"))?,
            false,
        )?;
        let read = move || {
            #[cfg(windows)]
            let _hold = &pins;
            crate::audit::recording::read_config(&path).map(|c| c.history.unwrap_or_default())
        };
        let service = Self::new(crypto::Vault::start()?);
        service.apply(read()?);
        let weak = Arc::downgrade(&service);
        std::thread::Builder::new()
            .name("stpt-history-policy".into())
            .spawn(move || {
                while let Some(s) = weak.upgrade() {
                    s.apply(read().unwrap_or_default());
                    for book in s.index.lock().unwrap().books.values_mut() {
                        book.expire(Instant::now())
                    }
                    drop(s);
                    std::thread::sleep(Duration::from_millis(250));
                }
            })?;
        Ok(service)
    }
    pub(crate) fn apply(&self, p: Policy) {
        let mut i = self.index.lock().unwrap();
        for (changed, category) in [
            (
                i.collect.apply(&p.disclosed_collect_accounts),
                "history.collect.policy",
            ),
            (i.read.apply(&p.read_accounts), "history.read.policy"),
        ] {
            if changed {
                crate::audit::Context::default().event(
                    crate::audit::reference(),
                    category,
                    "changed",
                    0,
                );
            }
        }
    }
    pub fn register(&self, owner: &str, id: SessionId) -> bool {
        let mut i = self.index.lock().unwrap();
        if !i.collect.accounts.contains_key(owner) {
            return false;
        }
        if i.books.len() >= 32 || i.books.values().filter(|b| b.owner == owner).count() >= 4 {
            loss(id);
            return false;
        }
        i.books.insert(
            id,
            Book {
                owner: owner.into(),
                last: 0,
                bytes: 0,
                entries: Default::default(),
            },
        );
        true
    }
    pub fn remove(&self, id: SessionId) {
        self.index.lock().unwrap().books.remove(&id);
    }
    fn intake(self: &Arc<Self>, owner: &str) -> Option<Intake> {
        let mut i = self.index.lock().unwrap();
        if i.active_reports.values().sum::<usize>() >= 32
            || i.active_reports.get(owner).copied().unwrap_or(0) >= 4
        {
            return None;
        }
        *i.active_reports.entry(owner.to_owned()).or_default() += 1;
        Some(Intake {
            service: self.clone(),
            owner: owner.to_owned(),
        })
    }
    fn generation(&self, owner: &str) -> Option<u64> {
        self.index
            .lock()
            .unwrap()
            .collect
            .accounts
            .get(owner)
            .copied()
    }
    // One bound intake task per book. A reported line is admitted whole or omitted.
    fn report(&self, owner: &str, session: SessionId, generation: u64, raw: &[u8]) -> bool {
        if !(1..=MAX_LINE).contains(&raw.len()) || std::str::from_utf8(raw).is_err() {
            return false;
        }
        let id = {
            let mut i = self.index.lock().unwrap();
            if i.collect.accounts.get(owner) != Some(&generation) {
                return false;
            }
            let Some(b) = i.books.get_mut(&session).filter(|b| b.owner == owner) else {
                return false;
            };
            let Some(next) = b.last.checked_add(1) else {
                return false;
            };
            b.last = next;
            next
        };
        let Ok(sealed) = self.vault.transform(true, &binding(session, id), raw) else {
            loss(session);
            return false;
        };
        let mut i = self.index.lock().unwrap();
        if i.collect.accounts.get(owner) != Some(&generation) {
            return false;
        }
        let Some(b) = i.books.get_mut(&session) else {
            return false;
        };
        b.expire(Instant::now());
        while b.entries.len() >= 256 || b.bytes + sealed.len() > 256 * 1024 {
            b.pop()
        }
        b.bytes += sealed.len();
        b.entries.push_back(Entry {
            id,
            created: Instant::now(),
            data: sealed.into(),
        });
        true
    }
    fn page(
        &self,
        owner: &str,
        session: SessionId,
        id: u64,
        after: u64,
        limit: u64,
    ) -> Result<(Message, u64), Code> {
        let (entries, generation) = {
            let mut i = self.index.lock().map_err(|_| Code::InternalError)?;
            let generation = *i.read.accounts.get(owner).ok_or(Code::SessionNotFound)?;
            let entries = if let Some(b) = i.books.get_mut(&session) {
                if b.owner != owner {
                    return Err(Code::SessionNotFound);
                }
                b.expire(Instant::now());
                b.entries
                    .iter()
                    .filter(|e| e.id > after)
                    .take(MAX_PAGE + 1)
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            (entries, generation)
        };
        let mut rows = Vec::new();
        let mut more = false;
        let mut encoded = page_result(id, Vec::new(), false).encode().len();
        for entry in entries {
            if rows.len() == MAX_PAGE {
                more = true;
                break;
            }
            let raw = self
                .vault
                .transform(false, &binding(session, entry.id), &entry.data)
                .map_err(|_| Code::InternalError)?;
            let text = String::from_utf8(raw).map_err(|_| Code::InternalError)?;
            let row = Value::Array(vec![Value::Uint(entry.id), Value::Text(text)]);
            // At entry 24 the CBOR array length needs a second byte.
            encoded += crate::cbor::encode(&row).len() + usize::from(rows.len() == 23);
            if encoded as u64 > limit {
                if rows.is_empty() {
                    return Err(Code::InternalError);
                }
                more = true;
                break;
            }
            rows.push(row);
        }
        Ok((page_result(id, rows, more), generation))
    }
}
fn loss(session: SessionId) {
    crate::audit::Context {
        session: Some(session),
        ..Default::default()
    }
    .event(crate::audit::reference(), "history.collect", "lost", 0);
    crate::audit::history_loss();
}
pub struct Page {
    id: u64,
    session: SessionId,
    owner: String,
    generation: Option<u64>,
    message: Message,
    audit: crate::audit::Context,
    op: u64,
    store: Arc<Store>,
    _permit: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
}
impl Page {
    pub async fn prepare(
        id: u64,
        session: SessionId,
        after: u64,
        c: &crate::requests::Context,
    ) -> Self {
        let mut audit = c.audit.clone();
        let op = crate::audit::reference();
        let owned = c.store.get(&c.account, session).is_some();
        if owned {
            audit.session = Some(session)
        }
        let mut permit = None;
        let admitted = audit.admit(op, "history.read").await;
        let result = if let Some(h) = c.store.history.clone().filter(|_| owned) {
            let generation = h
                .index
                .lock()
                .unwrap()
                .read
                .accounts
                .get(&c.account)
                .copied();
            if generation.is_none() {
                Err(Code::SessionNotFound)
            } else if !admitted {
                Err(Code::InternalError)
            } else if let Ok(p) = h.readers.clone().try_acquire_owned() {
                let hold = Arc::new(p);
                permit = Some(hold.clone());
                let owner = c.account.clone();
                let limit = c.peer_limit;
                tokio::task::spawn_blocking(move || {
                    let _hold = hold;
                    h.page(&owner, session, id, after, limit)
                })
                .await
                .unwrap_or(Err(Code::InternalError))
            } else {
                Err(Code::LimitExceeded)
            }
        } else {
            Err(Code::SessionNotFound)
        };
        let (message, generation) = match result {
            Ok((m, g)) => (m, Some(g)),
            Err(code) => (control::request_result(id, code), None),
        };
        Self {
            id,
            session,
            owner: c.account.clone(),
            generation,
            message,
            audit,
            op,
            store: c.store.clone(),
            _permit: permit,
        }
    }
    pub async fn write(self, send: &mut quinn::SendStream) -> Result<(), wire::StreamError> {
        let mut bytes = wire::frame(&self.message.encode());
        let mut code = self.message.field(1).and_then(Value::as_uint).unwrap();
        let mut pending = self.generation;
        let n = std::future::poll_fn(|cx| {
            // These locks span only the synchronous attempt to release the first
            // frame bytes to QUIC. No lock survives Pending or a flow-control wait.
            self.store.with_owner(&self.owner, self.session, |owned| {
                let policy = self.store.history.as_ref().map(|h| h.index.lock().unwrap());
                if let Some(g) = pending
                    && (!owned
                        || policy
                            .as_ref()
                            .and_then(|i| i.read.accounts.get(&self.owner))
                            .copied()
                            != Some(g))
                {
                    pending = None;
                    code = Code::SessionNotFound as u64;
                    bytes = wire::frame(
                        &control::request_result(self.id, Code::SessionNotFound).encode(),
                    );
                }
                Pin::new(&mut *send).poll_write(cx, &bytes)
            })
        })
        .await?;
        self.audit.event(
            self.op,
            "history.read",
            if code == 0 { "completed" } else { "refused" },
            code,
        );
        send.write_all(&bytes[n..]).await?;
        Ok(())
    }
}
