//! File Channel lifecycle and bounded relay to an Account-owned filesystem worker.
//! Payload grammar: file_protocol; operations: file_worker; CLI: file_client.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout, timeout_at};

use crate::cbor::Value;
use crate::hello::Capabilities;
use crate::wire::{self, Code, DEFAULT_MESSAGE_LIMIT, Failure, Message, StreamError};

pub const CAPABILITY: u64 = 1;
pub const KIND: u64 = 2;
pub const DEFAULT_SERVER_CAP: u32 = 8;
pub const GLOBAL_WORKER_CAP: u32 = 32;
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const BULK_PRIORITY: i32 = -1;
const MAX_OPERATION_LIFETIME: Duration = Duration::from_secs(48 * 60 * 60);
const TRANSFER_RATE_GRACE: Duration = Duration::from_secs(60);
const TRANSFER_RATE_WINDOW: Duration = Duration::from_secs(30);
const MIN_TRANSFER_BYTES_PER_SECOND: u64 = 64 * 1024;
const MIN_TRANSFER_WINDOW_BYTES: u64 =
    MIN_TRANSFER_BYTES_PER_SECOND * TRANSFER_RATE_WINDOW.as_secs();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OperationExpiry {
    Idle,
    Lifetime,
    Throughput,
}

pub(crate) struct TransferWindow {
    started: Instant,
    bytes: u64,
    remaining: u64,
    paused_at: Option<Instant>,
}

impl TransferWindow {
    fn new(now: Instant, remaining: u64) -> Self {
        Self {
            started: now + TRANSFER_RATE_GRACE,
            bytes: 0,
            remaining,
            paused_at: None,
        }
    }

    fn pause(&mut self, now: Instant) {
        self.paused_at = Some(now);
    }

    fn resume(&mut self, now: Instant, remaining: u64) {
        if let Some(paused_at) = self.paused_at.take() {
            self.started += now.duration_since(paused_at);
        }
        self.remaining = remaining;
    }

    fn advance(&mut self, now: Instant) -> bool {
        if now < self.started + TRANSFER_RATE_WINDOW {
            return true;
        }
        let complete_windows =
            now.duration_since(self.started).as_secs() / TRANSFER_RATE_WINDOW.as_secs();
        if self.bytes < MIN_TRANSFER_WINDOW_BYTES || complete_windows > 1 {
            return false;
        }
        self.started += TRANSFER_RATE_WINDOW;
        self.bytes = 0;
        true
    }

    fn record(&mut self, now: Instant, bytes: u64) -> bool {
        if now < self.started {
            self.remaining = self.remaining.saturating_sub(bytes);
            return true;
        }
        if !self.advance(now) {
            return false;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.remaining = self.remaining.saturating_sub(bytes);
        true
    }
}

struct OperationProgress {
    active: bool,
    hard_deadline: Instant,
    last_progress: Instant,
    transfer: Option<TransferWindow>,
    retained_transfer: Option<TransferWindow>,
    expiry: Option<OperationExpiry>,
}

impl OperationProgress {
    fn new(now: Instant, hard_deadline: Instant) -> Self {
        Self {
            active: true,
            hard_deadline,
            last_progress: now,
            transfer: None,
            retained_transfer: None,
            expiry: None,
        }
    }

    fn with_retained(
        now: Instant,
        hard_deadline: Instant,
        retained_transfer: Option<TransferWindow>,
    ) -> Self {
        Self {
            retained_transfer,
            ..Self::new(now, hard_deadline)
        }
    }

    fn begin(&mut self, now: Instant) {
        *self = Self::new(now, now + MAX_OPERATION_LIFETIME);
    }

    fn start_transfer(&mut self, now: Instant, remaining: u64) {
        if remaining == 0 {
            self.retained_transfer = None;
            self.transfer = None;
        } else if let Some(mut retained) = self.retained_transfer.take() {
            retained.resume(now, remaining);
            self.transfer = Some(retained);
        } else {
            self.transfer = Some(TransferWindow::new(now, remaining));
        }
    }

    fn check(&mut self, now: Instant, idle: Duration) -> Option<OperationExpiry> {
        if let Some(expiry) = self.expiry {
            return Some(expiry);
        }
        if !self.active {
            return None;
        }
        let expiry = if now >= self.hard_deadline {
            Some(OperationExpiry::Lifetime)
        } else if self
            .transfer
            .as_mut()
            .is_some_and(|rate| !rate.advance(now))
        {
            Some(OperationExpiry::Throughput)
        } else if now.duration_since(self.last_progress) >= idle {
            Some(OperationExpiry::Idle)
        } else {
            None
        };
        self.expiry = expiry;
        expiry
    }

    fn record(
        &mut self,
        now: Instant,
        idle: Duration,
        active: bool,
        payload: u64,
    ) -> Option<OperationExpiry> {
        if let Some(expiry) = self.check(now, idle) {
            return Some(expiry);
        }
        if payload > 0
            && self
                .transfer
                .as_mut()
                .is_some_and(|rate| !rate.record(now, payload))
        {
            self.expiry = Some(OperationExpiry::Throughput);
            return self.expiry;
        }
        if self
            .transfer
            .as_ref()
            .is_some_and(|rate| rate.remaining == 0)
        {
            self.transfer = None;
        }
        self.last_progress = now;
        self.active = active;
        if !active {
            self.transfer = None;
        }
        None
    }
}

fn payload_bytes(message: &Message) -> u64 {
    match (message.kind, message.field(2)) {
        (crate::file_protocol::DATA, Some(Value::Bytes(bytes))) => bytes.len() as u64,
        _ => 0,
    }
}

#[derive(Clone)]
pub struct WorkerPool {
    global: Arc<Semaphore>,
    accounts: Arc<Mutex<HashMap<String, AccountSemaphores>>>,
    per_account: usize,
}

struct AccountSemaphores {
    workers: Weak<Semaphore>,
    lookups: Weak<Semaphore>,
}

struct AccountQuota {
    workers: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
}

struct WorkerSlots {
    global: OwnedSemaphorePermit,
    account: OwnedSemaphorePermit,
}

struct WorkerAdmission {
    _lookup: OwnedSemaphorePermit,
    _workers: Arc<Semaphore>,
    slots: Option<WorkerSlots>,
}

impl WorkerAdmission {
    fn complete(mut self) -> Option<WorkerSlots> {
        self.slots.take()
    }
}

impl WorkerPool {
    pub fn new(max_per_account: u32) -> Self {
        Self {
            global: Arc::new(Semaphore::new(GLOBAL_WORKER_CAP as usize)),
            accounts: Default::default(),
            // One global slot is always outside any single Account's quota.
            per_account: max_per_account.min(GLOBAL_WORKER_CAP - 1) as usize,
        }
    }

    pub(crate) fn global(&self) -> Arc<Semaphore> {
        self.global.clone()
    }

    fn account(&self, account: &str) -> AccountQuota {
        let mut accounts = self.accounts.lock().unwrap();
        if let Some(entry) = accounts.get_mut(account)
            && let Some(workers) = entry.workers.upgrade()
        {
            let lookups = entry.lookups.upgrade().unwrap_or_else(|| {
                let lookups = Arc::new(Semaphore::new(self.per_account));
                entry.lookups = Arc::downgrade(&lookups);
                lookups
            });
            return AccountQuota { workers, lookups };
        }
        accounts.retain(|_, entry| {
            entry.workers.strong_count() > 0 || entry.lookups.strong_count() > 0
        });
        let quota = AccountQuota {
            workers: Arc::new(Semaphore::new(self.per_account)),
            lookups: Arc::new(Semaphore::new(self.per_account)),
        };
        accounts.insert(
            account.to_owned(),
            AccountSemaphores {
                workers: Arc::downgrade(&quota.workers),
                lookups: Arc::downgrade(&quota.lookups),
            },
        );
        quota
    }

    fn admit(&self, account: &str, resuming: bool) -> Option<WorkerAdmission> {
        let quota = self.account(account);
        let lookup = quota.lookups.clone().try_acquire_owned().ok()?;
        let slots = if resuming {
            // A parked worker already owns its Account and global slots.
            None
        } else {
            let account_slot = quota.workers.clone().try_acquire_owned().ok()?;
            let global = self.global.clone().try_acquire_owned().ok()?;
            Some(WorkerSlots {
                global,
                account: account_slot,
            })
        };
        Some(WorkerAdmission {
            _lookup: lookup,
            _workers: quota.workers,
            slots,
        })
    }
}

pub fn parameters(max_channels: u64) -> Value {
    Value::Map(vec![
        (Value::Uint(0), Value::Uint(1)),
        (Value::Uint(1), Value::Uint(max_channels)),
    ])
}

pub(crate) fn parse(value: &Value) -> Option<u64> {
    let entries = value.as_map()?;
    if !entries.iter().all(|(k, _)| k.is_int()) {
        return None;
    }
    let field = |key| {
        entries
            .iter()
            .find(|(k, _)| *k == Value::Uint(key))
            .map(|(_, v)| v)
    };
    if field(0)?.as_uint()? != 1 {
        return None;
    }
    field(1)?.as_uint().filter(|n| *n > 0)
}

pub fn selected(caps: &Capabilities) -> Option<u64> {
    caps.iter()
        .find(|(id, _)| *id == CAPABILITY)
        .and_then(|(_, v)| parse(v))
}

pub fn select(offered: &Capabilities, cap: u32) -> Capabilities {
    match (selected(offered), cap) {
        (Some(max), 1..) => vec![(CAPABILITY, parameters(max.min(u64::from(cap))))],
        _ => Vec::new(),
    }
}

pub fn check_selection(answer: &Capabilities, offer: &Capabilities) -> Result<(), Failure> {
    if answer.iter().any(|(id, _)| *id == CAPABILITY) {
        match (selected(answer), selected(offer)) {
            (Some(max), Some(offered)) if max <= offered => {}
            _ => return Err(Failure::violation("invalid file capability selection")),
        }
    }
    Ok(())
}

fn abort(send: &mut SendStream, recv: &mut RecvStream, code: Code) {
    let _ = send.reset(code.varint());
    let _ = recv.stop(code.varint());
}

/// One Connection's negotiated file budget. Permits live through both directions.
#[derive(Clone)]
pub struct Budget(Arc<Semaphore>);

impl Budget {
    pub fn new(max: u32) -> Self {
        Self(Arc::new(Semaphore::new(max as usize)))
    }

    fn acquire(&self) -> Result<OwnedSemaphorePermit, Failure> {
        self.0
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure::new(Code::LimitExceeded, "file Channel limit exceeded"))
    }
}

/// Server side, called only after authentication and capability checks.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "test-only envelope without a filesystem service")
)]
pub async fn serve(
    send: SendStream,
    recv: RecvStream,
    peer_limit: u64,
    budget: &Budget,
) -> Result<(), Failure> {
    serve_inner(send, recv, peer_limit, budget, None).await
}

pub struct Service<'a> {
    pub codec: crate::channel_data::Codec,
    pub audit: &'a crate::audit::Context,
    pub account: &'a str,
    pub max_size: u64,
    pub timeout: Duration,
    pub workers: WorkerPool,
    pub resume: Arc<crate::file_resume::Store>,
}

fn observe_worker_reply(op: &mut crate::audit::Operation, m: &Message) {
    use crate::file_protocol as p;
    if m.kind == p::ACCEPTED {
        op.stage("accepted", 0);
    }
    if m.kind == p::RESULT {
        let status = p::status(m).unwrap_or(p::Status::Io);
        op.finish(
            if status == p::Status::Ok {
                "completed"
            } else {
                "failed"
            },
            status as u64,
        );
    }
}
#[cfg(test)]
pub(crate) async fn review_publication(ctx: &crate::audit::Context) {
    use crate::file_protocol as p;
    // Two independent Channels can both use wire request 0.
    let (a, b) = tokio::join!(
        crate::audit::Operation::begin(ctx, "file.write"),
        crate::audit::Operation::begin(ctx, "file.write")
    );
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    observe_worker_reply(&mut a, &p::accepted(0, 3, 1));
    observe_worker_reply(&mut b, &p::accepted(0, 3, 1));
    observe_worker_reply(&mut b, &p::result(0, p::Status::Exists, None));
    observe_worker_reply(&mut a, &p::result(0, p::Status::Ok, None));
}

pub async fn serve_account(
    send: SendStream,
    recv: RecvStream,
    peer_limit: u64,
    budget: &Budget,
    service: Service<'_>,
) -> Result<(), Failure> {
    serve_inner(send, recv, peer_limit, budget, Some(service)).await
}

async fn serve_inner(
    mut send: SendStream,
    mut recv: RecvStream,
    peer_limit: u64,
    budget: &Budget,
    service: Option<Service<'_>>,
) -> Result<(), Failure> {
    let _permit = match budget.acquire() {
        Ok(permit) => permit,
        Err(_) => {
            abort(&mut send, &mut recv, Code::LimitExceeded);
            return Ok(());
        }
    };
    let _ = send.set_priority(BULK_PRIORITY);
    let codec = service
        .as_ref()
        .map(|s| s.codec.clone())
        .unwrap_or_default();
    let ready = Message::new(wire::FILES_READY, vec![]);
    if let Err(error) = codec.write(&mut send, &ready, peer_limit).await {
        return server_error(error, &mut send, &mut recv);
    }
    let next = tokio::select! {
        message = codec.read(&mut recv, DEFAULT_MESSAGE_LIMIT) => message,
        _ = send.stopped() => { abort(&mut send, &mut recv, Code::NoError); return Ok(()); }
    };
    match next {
        Ok(None) => {
            if send.finish().is_ok() {
                // Retain the slot until the peer acknowledges our FIN or resets.
                if timeout(OPEN_TIMEOUT, send.stopped()).await.is_err() {
                    abort(&mut send, &mut recv, Code::Timeout);
                }
            }
            Ok(())
        }
        Ok(Some(message)) if message.kind == wire::FILE_REQUEST => {
            if let Some(service) = service {
                return worker_relay(send, recv, peer_limit, message, service).await;
            }
            // An envelope-only test peer or unsupported platform has no worker.
            abort(&mut send, &mut recv, Code::InternalError);
            Ok(())
        }
        Ok(Some(message)) => Err(Failure::violation(format!(
            "message type {} on idle file Channel",
            message.kind
        ))),
        Err(error) => server_error(error, &mut send, &mut recv),
    }
}

fn server_error(
    error: StreamError,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<(), Failure> {
    match error {
        StreamError::Failure(failure) => Err(failure),
        StreamError::Reset(_) | StreamError::Lost(_) => {
            abort(send, recv, Code::NoError);
            Ok(())
        }
    }
}

/// Client side file Channel, shared by the explicit `fs` commands.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "idle lifecycle API is also used by protocol tests"
    )
)]
pub struct Channel {
    pub(super) connection: Connection,
    pub(super) send: SendStream,
    pub(super) recv: RecvStream,
    _permit: OwnedSemaphorePermit,
    closed: bool,
}

async fn worker_relay(
    mut send: SendStream,
    mut recv: RecvStream,
    peer_limit: u64,
    initial: Message,
    service: Service<'_>,
) -> Result<(), Failure> {
    use crate::file_protocol as p;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let request_started = Instant::now();
    let initial_hard_deadline = request_started + MAX_OPERATION_LIFETIME;
    let request = p::Request::parse(&initial)?;
    let resume_mode = request
        .resume
        .as_ref()
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_uint);
    let retained = request.kind == 2 && resume_mode.is_some_and(|n| n <= 1);
    let resuming = retained && resume_mode == Some(1);
    if resuming {
        service.resume.expire();
    }
    let operation_hard_deadline = if resuming {
        service
            .resume
            .hard_deadline(&request)
            .unwrap_or(initial_hard_deadline)
    } else {
        initial_hard_deadline
    };
    let exchange = std::sync::Mutex::new(p::Exchange::new(&request)?);
    let begin = |kind, resume| {
        let name = match (kind, resume) {
            (1, true) => "file.read.resume",
            (2, true) => "file.write.resume",
            (1, _) => "file.read",
            (2, _) => "file.write",
            (3, _) => "file.stat",
            (4, _) => "file.list",
            (5, _) => "file.mkdir",
            (6, _) => "file.remove",
            (7, _) => "file.rename",
            _ => "file.unsupported",
        };
        crate::audit::Operation::begin(service.audit, name)
    };
    let op = match timeout_at(
        operation_hard_deadline.min(request_started + service.timeout),
        begin(request.kind, request.resume.is_some()),
    )
    .await
    {
        Ok(Some(op)) => op,
        Ok(None) => {
            abort(&mut send, &mut recv, Code::InternalError);
            return Ok(());
        }
        Err(_) => {
            abort(&mut send, &mut recv, Code::Timeout);
            return Ok(());
        }
    };
    let operation = std::sync::Mutex::new(op);
    let admission = match service.workers.admit(service.account, resuming) {
        Some(admission) => admission,
        None => {
            operation
                .lock()
                .unwrap()
                .finish("refused", Code::LimitExceeded as u64);
            abort(&mut send, &mut recv, Code::LimitExceeded);
            return Ok(());
        }
    };
    let account = service.account.to_owned();
    // Keep this Account's admission charged even if an NSS lookup outlives cancellation.
    let lookup =
        tokio::task::spawn_blocking(move || (crate::process::Account::lookup(&account), admission));
    let joined = tokio::select! {
        result=timeout_at(operation_hard_deadline.min(Instant::now()+service.timeout),lookup)=>match result {Ok(r)=>r,Err(_)=>{service.resume.expire();operation.lock().unwrap().finish("timeout",Code::Timeout as u64);abort(&mut send,&mut recv,Code::Timeout);return Ok(());}},
        _=send.stopped()=>{operation.lock().unwrap().finish("cancelled",0);abort(&mut send,&mut recv,Code::NoError);return Ok(());},
    };
    let (account, admission) = match joined {
        Ok(result) => result,
        Err(_) => {
            operation
                .lock()
                .unwrap()
                .finish("failed", Code::InternalError as u64);
            abort(&mut send, &mut recv, Code::InternalError);
            return Ok(());
        }
    };
    let account = match account {
        Ok(Some(a)) => a,
        _ => {
            operation
                .lock()
                .unwrap()
                .finish("refused", Code::ChannelRejected as u64);
            abort(&mut send, &mut recv, Code::ChannelRejected);
            return Ok(());
        }
    };
    let worker_slots = admission.complete();
    let (lease, parked) = if retained {
        match service.resume.acquire(&account, &request) {
            Ok((l, w)) => (Some(l), w),
            Err(status) => {
                operation.lock().unwrap().finish("refused", status as u64);
                let response = p::result(request.id, status, None);
                let refusal = service.codec.write(&mut send, &response, peer_limit);
                match timeout_at(
                    operation_hard_deadline.min(Instant::now() + service.timeout),
                    refusal,
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        return Err(Failure::new(Code::InternalError, "resume refusal"));
                    }
                    Err(_) => {
                        abort(&mut send, &mut recv, Code::Timeout);
                        return Ok(());
                    }
                }
                let _ = send.finish();
                return Ok(());
            }
        }
    } else {
        (None, None)
    };
    let lease = std::sync::Mutex::new(lease);
    let mut worker = if let Some(w) = parked {
        debug_assert!(worker_slots.is_none());
        w
    } else {
        let Some(worker_slots) = worker_slots else {
            operation
                .lock()
                .unwrap()
                .finish("failed", Code::InternalError as u64);
            abort(&mut send, &mut recv, Code::InternalError);
            return Ok(());
        };
        let mut child = match account.file_worker(peer_limit, service.max_size) {
            Ok(c) => c,
            Err(_) => {
                operation
                    .lock()
                    .unwrap()
                    .finish("failed", Code::ChannelRejected as u64);
                tracing::warn!("file worker start failed");
                abort(&mut send, &mut recv, Code::ChannelRejected);
                return Ok(());
            }
        };
        crate::file_resume::Worker {
            input: child.stdin.take(),
            output: child.stdout.take(),
            child: Some(child),
            permit: Some(worker_slots.global),
            account_permit: Some(worker_slots.account),
            hard_deadline: operation_hard_deadline,
            transfer: None,
        }
    };
    let hard_deadline = worker.hard_deadline;
    if Instant::now() >= hard_deadline {
        operation
            .lock()
            .unwrap()
            .finish("timeout", Code::Timeout as u64);
        abort(&mut send, &mut recv, Code::Timeout);
        return Ok(());
    }
    let retained_transfer = worker.transfer.take();
    let stdin = worker.input.as_mut().unwrap();
    let stdout = worker.output.as_mut().unwrap();
    let progress = std::sync::Mutex::new(OperationProgress::with_retained(
        request_started,
        hard_deadline,
        retained_transfer,
    ));
    let stopped = send.stopped();
    let result = {
        let input = async {
            let first = initial.encode();
            stdin
                .write_all(&(first.len() as u32).to_be_bytes())
                .await
                .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
            stdin
                .write_all(&first)
                .await
                .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
            if progress
                .lock()
                .unwrap()
                .record(Instant::now(), service.timeout, true, 0)
                .is_some()
            {
                return Err(StreamError::Reset(Code::Timeout.varint()));
            }
            loop {
                let Some(mut message) =
                    service.codec.read(&mut recv, DEFAULT_MESSAGE_LIMIT).await?
                else {
                    // FIN between frames interrupts an outstanding operation.
                    // Do not inject a private close command into DATA/receipt
                    // parsing, which would turn cancellation into a Connection error.
                    if exchange.lock().unwrap().active() {
                        return Err(StreamError::Reset(Code::NoError.varint()));
                    }
                    let b = Message::new(2, vec![]).encode();
                    stdin
                        .write_all(&(b.len() as u32).to_be_bytes())
                        .await
                        .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
                    stdin
                        .write_all(&b)
                        .await
                        .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
                    return Ok::<_, StreamError>(());
                };
                exchange.lock().unwrap().incoming(&message)?;
                if message.kind == wire::FILE_REQUEST {
                    progress.lock().unwrap().begin(Instant::now());
                    let q = p::Request::parse(&message)?;
                    let Some(op) = begin(q.kind, q.resume.is_some()).await else {
                        return Err(StreamError::Reset(Code::InternalError.varint()));
                    };
                    *operation.lock().unwrap() = op;
                }
                if message.kind == p::END {
                    lease.lock().unwrap().take();
                }
                if message.kind == wire::FILE_REQUEST && message.field(7).is_some() {
                    // Retention is admitted on a fresh Channel only.
                    message.body.retain(|(k, _)| *k != Value::Uint(7));
                    message
                        .body
                        .push((Value::Uint(7), Value::Array(vec![Value::Uint(99)])));
                }
                let payload = payload_bytes(&message);
                let b = message.encode();
                stdin
                    .write_all(&(b.len() as u32).to_be_bytes())
                    .await
                    .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
                stdin
                    .write_all(&b)
                    .await
                    .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
                let active = exchange.lock().unwrap().active();
                if progress
                    .lock()
                    .unwrap()
                    .record(Instant::now(), service.timeout, active, payload)
                    .is_some()
                {
                    return Err(StreamError::Reset(Code::Timeout.varint()));
                }
            }
        };
        let output = async {
            loop {
                let mut prefix = [0; 4];
                match stdout.read_exact(&mut prefix).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok::<_, StreamError>(());
                    }
                    Err(_) => return Err(StreamError::Reset(Code::InternalError.varint())),
                }
                let n = u32::from_be_bytes(prefix) as usize;
                if n == 0 || n > 65535 {
                    return Err(StreamError::Reset(Code::InternalError.varint()));
                }
                let mut b = vec![0; n];
                stdout
                    .read_exact(&mut b)
                    .await
                    .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
                let m = Message::decode(&b)
                    .map_err(|_| StreamError::Reset(Code::InternalError.varint()))?;
                if m.kind == 0 {
                    let code = m
                        .field(0)
                        .and_then(crate::cbor::Value::as_uint)
                        .and_then(Code::from_value)
                        .unwrap_or(Code::InternalError);
                    return if code == Code::ProtocolViolation {
                        Err(
                            Failure::violation("file worker rejected invalid operation exchange")
                                .into(),
                        )
                    } else {
                        Err(StreamError::Reset(code.varint()))
                    };
                }
                let (active, remaining) = {
                    let mut exchange = exchange.lock().unwrap();
                    exchange.outgoing(&m)?;
                    let remaining = if m.kind == p::ACCEPTED {
                        exchange.transfer_remaining()
                    } else {
                        None
                    };
                    (exchange.active(), remaining)
                };
                if matches!(m.kind, p::ACCEPTED | p::RESULT) {
                    observe_worker_reply(&mut operation.lock().unwrap(), &m);
                }
                if m.kind == p::RESULT {
                    lease.lock().unwrap().take();
                }
                if m.kind == p::ACCEPTED
                    && let Some(l) = lease.lock().unwrap().as_ref()
                    && let Some(a) = m.field(3).and_then(Value::as_array)
                    && let Value::Bytes(token) = &a[0]
                {
                    l.token(token.clone());
                }
                service.codec.write(&mut send, &m, peer_limit).await?;
                let now = Instant::now();
                let mut state = progress.lock().unwrap();
                if let Some(remaining) = remaining {
                    state.start_transfer(now, remaining);
                }
                if state
                    .record(now, service.timeout, active, payload_bytes(&m))
                    .is_some()
                {
                    return Err(StreamError::Reset(Code::Timeout.varint()));
                }
            }
        };
        let deadline = async {
            let mut tick = tokio::time::interval(service.timeout.min(Duration::from_secs(1)));
            loop {
                tick.tick().await;
                if let Some(expiry) = progress
                    .lock()
                    .unwrap()
                    .check(Instant::now(), service.timeout)
                {
                    return expiry;
                }
            }
        };
        tokio::pin!(input, output, deadline, stopped);
        let mut input_finished = false;
        loop {
            tokio::select! {
                r=&mut input, if !input_finished=>match r {
                    Ok(())=>input_finished=true,
                    Err(e)=>break Err(e),
                },
                r=&mut output=>break if input_finished { r } else {
                    r.and_then(|()|Err(StreamError::Reset(Code::InternalError.varint())))
                },
                stopped=&mut stopped=>break match stopped {
                    Ok(Some(code))=>Err(StreamError::Reset(code)),
                    Err(error)=>Err(quinn::WriteError::from(error).into()),
                    _=>Err(StreamError::Reset(Code::NoError.varint())),
                },
                _=&mut deadline=>break Err(StreamError::Reset(Code::Timeout.varint())),
            }
        }
    };
    let mut progress = progress.into_inner().unwrap();
    let timeout_can_retain = matches!(progress.expiry, None | Some(OperationExpiry::Idle));
    let eligible = timeout_can_retain
        && Instant::now() < progress.hard_deadline
        && (matches!(&result,Err(StreamError::Reset(c)) if *c==Code::Timeout.varint())
            || matches!(
                &result,
                Err(StreamError::Lost(
                    quinn::ConnectionError::TimedOut
                        | quinn::ConnectionError::Reset
                        | quinn::ConnectionError::TransportError(_)
                ))
            ));
    if eligible && exchange.lock().unwrap().retaining() {
        if let Some(lease) = lease.into_inner().unwrap() {
            worker.hard_deadline = progress.hard_deadline;
            let checkpoint = async {
                let b = Message::new(1, vec![]).encode();
                stdin.write_all(&(b.len() as u32).to_be_bytes()).await?;
                stdin.write_all(&b).await?;
                let mut prefix = [0; 4];
                stdout.read_exact(&mut prefix).await?;
                let n = u32::from_be_bytes(prefix) as usize;
                if n == 0 || n > 65535 {
                    return Err(std::io::Error::other("checkpoint limit"));
                }
                let mut b = vec![0; n];
                stdout.read_exact(&mut b).await?;
                if !Message::decode(&b).is_ok_and(|m| m.kind == 1) {
                    return Err(std::io::Error::other("checkpoint refused"));
                }
                Ok::<_, std::io::Error>(())
            };
            if matches!(
                timeout_at(
                    progress
                        .hard_deadline
                        .min(Instant::now() + Duration::from_secs(2)),
                    checkpoint,
                )
                .await,
                Ok(Ok(()))
            ) {
                if let Some(transfer) = progress.transfer.as_mut() {
                    transfer.pause(Instant::now());
                }
                worker.transfer = progress.transfer.take();
                lease.park(worker);
            }
        }
    } else {
        drop(lease);
        // EOF lets the Account-owned worker remove private staging.
        worker.input.take();
        if result.is_ok() {
            let wait = timeout_at(
                progress
                    .hard_deadline
                    .min(Instant::now() + Duration::from_secs(2)),
                worker.child.as_mut().unwrap().wait(),
            )
            .await;
            if matches!(wait, Ok(Ok(status)) if status.success()) {
                let _ = send.finish();
                let _ = timeout_at(
                    progress.hard_deadline.min(Instant::now() + OPEN_TIMEOUT),
                    send.stopped(),
                )
                .await;
                return Ok(());
            }
            if wait.is_err() && Instant::now() >= progress.hard_deadline {
                abort(&mut send, &mut recv, Code::Timeout);
                return Ok(());
            }
        }
    }
    match result {
        Err(StreamError::Failure(f)) => Err(f),
        Err(StreamError::Reset(code)) => {
            let _ = send.reset(code);
            let _ = recv.stop(code);
            Ok(())
        }
        _ => {
            abort(&mut send, &mut recv, Code::InternalError);
            Ok(())
        }
    }
}

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "idle lifecycle API is also used by protocol tests"
    )
)]
impl Channel {
    pub(super) fn abort(&mut self, code: Code) {
        abort(&mut self.send, &mut self.recv, code);
        self.closed = true;
    }
    /// Caller holds an authenticated Connection and its selected file budget.
    pub async fn open(
        connection: &Connection,
        peer_limit: u64,
        budget: &Budget,
        deadline: Duration,
    ) -> Result<Self, StreamError> {
        let permit = budget.acquire()?;
        // Waiting for QUIC stream credit is bounded too; no stream exists yet.
        let (send, recv) = timeout(deadline, connection.open_bi())
            .await
            .map_err(|_| Failure::new(Code::Timeout, "waiting for file stream credit"))?
            .map_err(StreamError::Lost)?;
        let mut channel = Self {
            connection: connection.clone(),
            send,
            recv,
            _permit: permit,
            closed: false,
        };
        let _ = channel.send.set_priority(BULK_PRIORITY);
        let result = timeout(deadline, async {
            wire::write_message(
                &mut channel.send,
                &Message::new(wire::CHANNEL_OPEN, vec![(0, Value::Uint(KIND))]),
                peer_limit,
            )
            .await?;
            let ready = wire::read_message(&mut channel.recv, DEFAULT_MESSAGE_LIMIT)
                .await?
                .ok_or_else(|| Failure::violation("file Channel ended before FILES_READY"))?;
            if ready.kind != wire::FILES_READY {
                return Err(Failure::violation("expected FILES_READY").into());
            }
            Ok::<_, StreamError>(())
        })
        .await;
        match result {
            Ok(Ok(())) => Ok(channel),
            Ok(Err(error)) => {
                if let StreamError::Failure(failure) = &error {
                    connection.close(failure.code.varint(), b"");
                }
                Err(error)
            }
            Err(_) => {
                abort(&mut channel.send, &mut channel.recv, Code::Timeout);
                channel.closed = true;
                Err(StreamError::Reset(Code::Timeout.varint()))
            }
        }
    }

    /// Watches an idle Channel for Server FIN and replies with Client FIN.
    /// File-operation code must own the reader instead while an operation runs.
    pub async fn wait_closed(mut self) -> Result<(), StreamError> {
        let message = tokio::select! {
            message = wire::read_message(&mut self.recv, DEFAULT_MESSAGE_LIMIT) => message,
            stopped = self.send.stopped() => {
                return match stopped.map_err(quinn::WriteError::from)? {
                    Some(code) => Err(StreamError::Reset(code)),
                    None => Err(Failure::new(Code::InternalError, "unexpected finished idle file sender").into()),
                };
            }
        };
        let failure = match message {
            Ok(None) => return self.close().await,
            Ok(Some(_)) => Failure::violation("message on idle file Channel"),
            Err(StreamError::Failure(failure)) => failure,
            Err(error) => return Err(error),
        };
        self.connection.close(failure.code.varint(), b"");
        Err(failure.into())
    }

    /// Graceful idle close, waiting for both directions before releasing the slot.
    pub async fn close(mut self) -> Result<(), StreamError> {
        let result = timeout(OPEN_TIMEOUT, async {
            self.send
                .finish()
                .map_err(|e| Failure::new(Code::InternalError, format!("file FIN: {e}")))?;
            if wire::read_message(&mut self.recv, DEFAULT_MESSAGE_LIMIT)
                .await?
                .is_some()
            {
                return Err(Failure::violation("message while closing idle file Channel").into());
            }
            let stopped = self.send.stopped().await.map_err(quinn::WriteError::from)?;
            if let Some(code) = stopped {
                return Err(StreamError::Reset(code));
            }
            Ok::<_, StreamError>(())
        })
        .await;
        match result {
            Ok(Ok(())) => {
                self.closed = true;
                Ok(())
            }
            Ok(Err(error)) => {
                if let StreamError::Failure(failure) = &error {
                    self.connection.close(failure.code.varint(), b"");
                }
                Err(error)
            }
            Err(_) => {
                abort(&mut self.send, &mut self.recv, Code::Timeout);
                self.closed = true;
                Err(StreamError::Reset(Code::Timeout.varint()))
            }
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        if !self.closed {
            abort(&mut self.send, &mut self.recv, Code::NoError);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hello::{ClientHello, ServerHello};

    #[test]
    fn negotiation_narrows_and_preserves_terminal_only_peers() {
        let offer = ClientHello::with_files(20);
        let answer = ServerHello::answer_with_files(&offer, 8).unwrap();
        assert_eq!(selected(&answer.capabilities), Some(8));
        answer.check(&offer).unwrap();
        let default_offer = ClientHello::with_files(1);
        assert_eq!(
            selected(
                &ServerHello::answer_with_files(&default_offer, 8)
                    .unwrap()
                    .capabilities
            ),
            Some(1)
        );
        assert!(
            ServerHello::answer_with_files(&offer, 0)
                .unwrap()
                .capabilities
                .is_empty()
        );
        assert!(
            ServerHello::answer_with_files(&ClientHello::ours(), 8)
                .unwrap()
                .capabilities
                .is_empty()
        );
        ServerHello::answer(&offer).unwrap().check(&offer).unwrap();
        assert_eq!(
            selected(
                &ClientHello::from_message(&Message::decode(&offer.to_message().encode()).unwrap())
                    .unwrap()
                    .capabilities
            ),
            Some(20)
        );
    }

    #[test]
    fn malformed_offers_are_ignored_and_bad_selections_rejected() {
        let good = ClientHello::with_files(2);
        let invalid = [
            Value::Null,
            Value::Array(vec![]),
            Value::Map(vec![]),
            parameters(0),
            Value::Map(vec![
                (Value::Uint(0), Value::Uint(2)),
                (Value::Uint(1), Value::Uint(1)),
            ]),
            Value::Map(vec![(Value::Uint(0), Value::Uint(1))]),
            Value::Map(vec![
                (Value::Uint(0), Value::Uint(1)),
                (Value::Uint(1), Value::Text("1".into())),
            ]),
            Value::Map(vec![(Value::Text("0".into()), Value::Uint(1))]),
        ];
        for value in invalid {
            let mut offer = good.clone();
            offer.capabilities = vec![(CAPABILITY, value.clone())];
            assert!(
                ServerHello::answer_with_files(&offer, 8)
                    .unwrap()
                    .capabilities
                    .is_empty()
            );
            let mut answer = ServerHello::answer(&good).unwrap();
            answer.capabilities = vec![(CAPABILITY, value)];
            assert_eq!(
                answer.check(&good).unwrap_err().code,
                Code::ProtocolViolation
            );
        }
        let mut excessive = ServerHello::answer(&good).unwrap();
        excessive.capabilities = vec![(CAPABILITY, parameters(3))];
        assert_eq!(
            excessive.check(&good).unwrap_err().code,
            Code::ProtocolViolation
        );
        // Unknown integer fields remain extensible.
        let mut extended = parameters(2);
        if let Value::Map(entries) = &mut extended {
            entries.push((Value::Nint(0), Value::Null));
        }
        assert_eq!(selected(&vec![(CAPABILITY, extended)]), Some(2));
    }

    #[test]
    fn account_worker_quota_spans_connections_and_reserves_global_capacity() {
        let pool = WorkerPool::new(DEFAULT_SERVER_CAP);
        let alice: Vec<_> = (0..DEFAULT_SERVER_CAP)
            .map(|_| pool.admit("alice", false).unwrap().complete().unwrap())
            .collect();
        assert!(pool.admit("alice", false).is_none());
        assert!(pool.admit("bob", false).is_some());
        drop(alice);

        let pool = WorkerPool::new(u32::MAX);
        let alice: Vec<_> = (0..GLOBAL_WORKER_CAP - 1)
            .map(|_| pool.admit("alice", false).unwrap().complete().unwrap())
            .collect();
        assert!(pool.admit("alice", false).is_none());
        assert!(pool.admit("bob", false).is_some());
        drop(alice);
    }

    #[test]
    fn parked_worker_retains_account_quota() {
        let pool = WorkerPool::new(1);
        let slots = pool.admit("alice", false).unwrap().complete().unwrap();
        let worker = crate::file_resume::Worker {
            child: None,
            input: None,
            output: None,
            permit: Some(slots.global),
            account_permit: Some(slots.account),
            hard_deadline: Instant::now() + MAX_OPERATION_LIFETIME,
            transfer: None,
        };
        assert!(pool.admit("alice", false).is_none());
        assert!(pool.admit("bob", false).is_some());
        drop(worker);
        assert!(pool.admit("alice", false).is_some());
    }

    #[test]
    fn cancellation_and_worker_drop_release_all_permits() {
        let pool = WorkerPool::new(1);
        let admission = pool.admit("alice", false).unwrap();
        assert_eq!(
            pool.global.available_permits(),
            GLOBAL_WORKER_CAP as usize - 1
        );
        assert!(pool.admit("alice", false).is_none());
        drop(admission);
        assert_eq!(pool.global.available_permits(), GLOBAL_WORKER_CAP as usize);

        let slots = pool.admit("alice", false).unwrap().complete().unwrap();
        let worker = crate::file_resume::Worker {
            child: None,
            input: None,
            output: None,
            permit: Some(slots.global),
            account_permit: Some(slots.account),
            hard_deadline: Instant::now() + MAX_OPERATION_LIFETIME,
            transfer: None,
        };
        drop(worker);
        assert_eq!(pool.global.available_permits(), GLOBAL_WORKER_CAP as usize);
        assert!(pool.admit("alice", false).is_some());
    }

    #[test]
    fn absolute_lifetime_survives_progress_and_resume() {
        let started = Instant::now();
        let hard_deadline = started + MAX_OPERATION_LIFETIME;
        let mut progress = OperationProgress::new(started, hard_deadline);
        assert_eq!(
            progress.record(
                hard_deadline - Duration::from_secs(1),
                MAX_OPERATION_LIFETIME,
                true,
                1,
            ),
            None
        );
        assert_eq!(
            progress.record(hard_deadline, MAX_OPERATION_LIFETIME, true, 1,),
            Some(OperationExpiry::Lifetime)
        );

        let resumed = started + Duration::from_secs(60 * 60);
        let mut progress = OperationProgress::new(resumed, hard_deadline);
        assert_eq!(
            progress.check(hard_deadline, MAX_OPERATION_LIFETIME),
            Some(OperationExpiry::Lifetime)
        );
    }

    #[test]
    fn transfer_windows_reject_slow_and_allow_healthy_payloads() {
        let started = Instant::now();
        let hard_deadline = started + MAX_OPERATION_LIFETIME;
        let idle = Duration::from_secs(60 * 60);
        let first_sample = started + TRANSFER_RATE_GRACE + Duration::from_secs(10);
        let first_boundary = started + TRANSFER_RATE_GRACE + TRANSFER_RATE_WINDOW;

        let mut slow = OperationProgress::new(started, hard_deadline);
        slow.start_transfer(started, MIN_TRANSFER_WINDOW_BYTES * 2);
        assert_eq!(
            slow.record(first_sample, idle, true, MIN_TRANSFER_WINDOW_BYTES - 1),
            None
        );
        assert_eq!(
            slow.check(first_boundary, idle),
            Some(OperationExpiry::Throughput)
        );

        let mut healthy = OperationProgress::new(started, hard_deadline);
        healthy.start_transfer(started, MIN_TRANSFER_WINDOW_BYTES * 2);
        assert_eq!(
            healthy.record(first_sample, idle, true, MIN_TRANSFER_WINDOW_BYTES),
            None
        );
        assert_eq!(healthy.check(first_boundary, idle), None);
        assert_eq!(
            healthy.record(
                first_boundary + Duration::from_secs(10),
                idle,
                true,
                MIN_TRANSFER_WINDOW_BYTES,
            ),
            None
        );
        assert!(healthy.transfer.is_none());

        let mut short = OperationProgress::new(started, hard_deadline);
        short.start_transfer(started, 1);
        assert_eq!(
            short.record(first_boundary - Duration::from_secs(1), idle, true, 1,),
            None
        );
        assert_eq!(short.check(first_boundary, idle), None);
    }

    #[test]
    fn resumed_transfer_continues_original_rate_window() {
        let started = Instant::now();
        let hard_deadline = started + MAX_OPERATION_LIFETIME;
        let idle = Duration::from_secs(60 * 60);
        let mut original = OperationProgress::new(started, hard_deadline);
        original.start_transfer(started, MIN_TRANSFER_WINDOW_BYTES * 2);
        let first_sample = started + TRANSFER_RATE_GRACE + Duration::from_secs(10);
        assert_eq!(
            original.record(first_sample, idle, true, MIN_TRANSFER_WINDOW_BYTES / 2,),
            None
        );
        let paused_at = first_sample + Duration::from_secs(5);
        let mut retained = original.transfer.take().unwrap();
        retained.pause(paused_at);

        let resumed_at = paused_at + Duration::from_secs(60 * 60);
        let remaining = retained.remaining;
        let mut resumed =
            OperationProgress::with_retained(resumed_at, hard_deadline, Some(retained));
        resumed.start_transfer(resumed_at, remaining);
        let shifted_boundary =
            started + TRANSFER_RATE_GRACE + TRANSFER_RATE_WINDOW + Duration::from_secs(60 * 60);
        assert_eq!(
            resumed.record(
                shifted_boundary - Duration::from_secs(1),
                idle,
                true,
                MIN_TRANSFER_WINDOW_BYTES / 2 - 1,
            ),
            None
        );
        assert_eq!(
            resumed.check(shifted_boundary, idle),
            Some(OperationExpiry::Throughput)
        );
    }

    pub(crate) struct Pair {
        _server: quinn::Endpoint,
        _client: quinn::Endpoint,
        pub(crate) server: Connection,
        pub(crate) client: Connection,
    }

    impl Pair {
        pub(crate) fn rebind_client(&self) {
            crate::quic::rebind(&self._client, self.client.remote_address()).unwrap();
        }

        pub(crate) async fn start() -> Self {
            let key = crate::identity::ServerKey::generate();
            let server = crate::quic::listen("127.0.0.1:0".parse().unwrap(), &key).unwrap();
            let addr = server.local_addr().unwrap();
            let client = crate::quic::client(addr).unwrap();
            let check = crate::tls::ServerKeyCheck::new(crate::tls::Expected {
                stored: Some(key.public_key()),
                fingerprint: None,
            });
            let (outbound, inbound) = tokio::join!(
                crate::quic::connect(&client, addr, "localhost", check),
                async { crate::quic::accept(server.accept().await.unwrap()).await }
            );
            let inbound = inbound.unwrap();
            inbound.set_max_concurrent_bi_streams(quinn::VarInt::from_u32(10));
            Self {
                _server: server,
                _client: client,
                server: inbound,
                client: outbound.unwrap(),
            }
        }
    }

    #[tokio::test]
    async fn opening_timeout_resets_only_stream_and_releases_slot() {
        timeout(Duration::from_secs(3), async {
            let pair = Pair::start().await;
            let server = pair.server.clone();
            let task = tokio::spawn(async move {
                let (send, mut recv) = server.accept_bi().await.unwrap();
                assert_eq!(wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await.unwrap().unwrap().kind, wire::CHANNEL_OPEN);
                assert!(matches!(wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await, Err(StreamError::Reset(code)) if code == Code::Timeout.varint()));
                assert_eq!(send.stopped().await.unwrap(), Some(Code::Timeout.varint()));
            });
            let budget = Budget::new(1);
            let error = Channel::open(&pair.client, DEFAULT_MESSAGE_LIMIT, &budget, Duration::from_millis(50)).await;
            assert!(matches!(error, Err(StreamError::Reset(code)) if code == Code::Timeout.varint()));
            assert_eq!(budget.0.available_permits(), 1);
            task.await.unwrap();
            assert!(pair.client.close_reason().is_none());
        }).await.unwrap();
    }

    #[tokio::test]
    async fn repeated_files_ready_closes_connection() {
        timeout(Duration::from_secs(3), async {
            let pair = Pair::start().await;
            let server = pair.server.clone();
            let task = tokio::spawn(async move {
                let (mut send, mut recv) = server.accept_bi().await.unwrap();
                let open = wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await.unwrap().unwrap();
                assert_eq!(open.kind, wire::CHANNEL_OPEN);
                assert_eq!(crate::control::channel_kind(&open), Ok(KIND));
                let ready = Message::new(wire::FILES_READY, vec![]);
                for _ in 0..2 {
                    wire::write_message(&mut send, &ready, DEFAULT_MESSAGE_LIMIT).await.unwrap();
                }
                server.closed().await
            });
            let budget = Budget::new(1);
            let channel = Channel::open(&pair.client, DEFAULT_MESSAGE_LIMIT, &budget, OPEN_TIMEOUT).await.unwrap();
            assert!(matches!(channel.wait_closed().await, Err(StreamError::Failure(f)) if f.code == Code::ProtocolViolation));
            assert!(matches!(task.await.unwrap(), quinn::ConnectionError::ApplicationClosed(c) if c.error_code == Code::ProtocolViolation.varint()));
        }).await.unwrap();
    }

    #[tokio::test]
    async fn invalid_ready_or_fin_before_ready_closes_connection() {
        for bytes in [
            Some(wire::frame(
                &Message::new(wire::TERMINAL_ATTACHED, vec![]).encode(),
            )),
            None,
        ] {
            timeout(Duration::from_secs(3), async {
                let pair = Pair::start().await;
                let server = pair.server.clone();
                let task = tokio::spawn(async move {
                    let (mut send, mut recv) = server.accept_bi().await.unwrap();
                    wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await.unwrap();
                    if let Some(bytes) = bytes { send.write_all(&bytes).await.unwrap(); }
                    else { send.finish().unwrap(); }
                    server.closed().await
                });
                let budget = Budget::new(1);
                assert!(matches!(Channel::open(&pair.client, DEFAULT_MESSAGE_LIMIT, &budget, Duration::from_secs(1)).await,
                    Err(StreamError::Failure(failure)) if failure.code == Code::ProtocolViolation));
                assert_eq!(budget.0.available_permits(), 1);
                assert!(matches!(task.await.unwrap(), quinn::ConnectionError::ApplicationClosed(close) if close.error_code == Code::ProtocolViolation.varint()));
            }).await.unwrap();
        }
    }

    #[tokio::test]
    async fn cancelling_open_resets_both_directions_and_returns_slot() {
        timeout(Duration::from_secs(3), async {
            let pair = Pair::start().await;
            let (opened, opening) = tokio::sync::oneshot::channel();
            let server = pair.server.clone();
            let task = tokio::spawn(async move {
                let (send, mut recv) = server.accept_bi().await.unwrap();
                wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap();
                opened.send(()).unwrap();
                assert!(
                    matches!(wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await,
                    Err(StreamError::Reset(code)) if code == Code::NoError.varint())
                );
                assert_eq!(send.stopped().await.unwrap(), Some(Code::NoError.varint()));
            });
            let budget = Budget::new(1);
            let client_budget = budget.clone();
            let client = pair.client.clone();
            let pending = tokio::spawn(async move {
                Channel::open(
                    &client,
                    DEFAULT_MESSAGE_LIMIT,
                    &client_budget,
                    Duration::from_secs(60),
                )
                .await
            });
            opening.await.unwrap();
            pending.abort();
            assert!(pending.await.is_err());
            task.await.unwrap();
            assert_eq!(budget.0.available_permits(), 1);
            assert!(pair.client.close_reason().is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_and_connection_loss_release_server_slots() {
        timeout(Duration::from_secs(3), async {
            let pair = Pair::start().await;
            let budget = Budget::new(1);
            let client_budget = Budget::new(1);
            let server = pair.server.clone();
            let serving_budget = budget.clone();
            let task = tokio::spawn(async move {
                let (send, mut recv) = server.accept_bi().await.unwrap();
                wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap();
                serve(send, recv, DEFAULT_MESSAGE_LIMIT, &serving_budget)
                    .await
                    .unwrap();
            });
            let mut channel = Channel::open(
                &pair.client,
                DEFAULT_MESSAGE_LIMIT,
                &client_budget,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            // STOP_SENDING alone must wake an idle Server even if Client send remains open.
            channel.recv.stop(Code::NoError.varint()).unwrap();
            task.await.unwrap();
            assert_eq!(budget.0.available_permits(), 1);
            assert!(pair.client.close_reason().is_none());
            drop(channel);

            let server = pair.server.clone();
            let serving_budget = budget.clone();
            let task = tokio::spawn(async move {
                let (send, mut recv) = server.accept_bi().await.unwrap();
                wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT)
                    .await
                    .unwrap();
                serve(send, recv, DEFAULT_MESSAGE_LIMIT, &serving_budget)
                    .await
                    .unwrap();
            });
            let _channel = Channel::open(
                &pair.client,
                DEFAULT_MESSAGE_LIMIT,
                &client_budget,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            pair.client.close(Code::NoError.varint(), b"");
            task.await.unwrap();
            assert_eq!(budget.0.available_permits(), 1);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn local_limit_and_server_fin() {
        timeout(Duration::from_secs(3), async {
            let pair = Pair::start().await;
            let budget = Budget::new(1);
            let server = pair.server.clone();
            let task = tokio::spawn(async move {
                let (mut send, mut recv) = server.accept_bi().await.unwrap();
                wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await.unwrap();
                wire::write_message(&mut send, &Message::new(wire::FILES_READY, vec![ (99, Value::Null) ]), DEFAULT_MESSAGE_LIMIT).await.unwrap();
                send.finish().unwrap();
                assert!(wire::read_message(&mut recv, DEFAULT_MESSAGE_LIMIT).await.unwrap().is_none());
            });
            let channel = Channel::open(&pair.client, DEFAULT_MESSAGE_LIMIT, &budget, Duration::from_secs(1)).await.unwrap();
            assert!(matches!(Channel::open(&pair.client, DEFAULT_MESSAGE_LIMIT, &budget, Duration::from_secs(1)).await,
                Err(StreamError::Failure(failure)) if failure.code == Code::LimitExceeded));
            channel.wait_closed().await.unwrap();
            task.await.unwrap();
            assert_eq!(budget.0.available_permits(), 1);
            assert!(pair.client.close_reason().is_none());
        }).await.unwrap();
    }
}
