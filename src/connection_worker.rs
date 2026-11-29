//! One private worker for authenticated control and Channel traffic per Connection. The transport selects the pipe;
//! the worker reply has no field for an Account, Connection or permission set.
use crate::wire::{self, Code, Failure, Message, StreamError};
use std::{
    io::{self, Read, Write},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as native;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as native;

pub(crate) const ROLE: &str = "__stpt-connection-worker";
const READY: u8 = 255;
const MAX_REPLY: usize = 128;
const DEADLINE: Duration = Duration::from_secs(5);
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);

pub(crate) struct Worker {
    child: native::Child,
    _slot: tokio::sync::SemaphorePermit<'static>,
}

fn internal(e: impl std::fmt::Display) -> Failure {
    Failure::new(Code::InternalError, format!("Connection worker: {e}"))
}
impl Worker {
    pub(crate) async fn start() -> Result<Self, Failure> {
        let slot = SLOTS
            .try_acquire()
            .map_err(|_| Failure::new(Code::LimitExceeded, "Connection worker limit"))?;
        let mut child = native::spawn().await.map_err(internal)?;
        tokio::time::timeout(DEADLINE, async {
            // libtest prints its banner when the test executable plays the worker role.
            #[cfg(all(test, target_os = "linux"))]
            for _ in 0..256 {
                if child.output.read_u8().await? == READY {
                    return Ok(());
                }
            }
            #[cfg(not(all(test, target_os = "linux")))]
            if child.output.read_u8().await? == READY {
                return Ok(());
            }
            Err(io::Error::other("invalid worker startup"))
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        tracing::debug!(pid = child.id(), "Connection worker ready");
        Ok(Self { child, _slot: slot })
    }
    pub(crate) fn bind(mut self, connection: quinn::Connection) -> Parser {
        let (sender, mut queue) = tokio::sync::mpsc::channel::<Job>(16);
        tokio::spawn(async move {
            loop {
                let job = tokio::select! {
                    biased;
                    _ = connection.closed() => return,
                    _ = self.child.output.read_u8() => break,
                    job = queue.recv() => match job {
                        Some(job) => job,
                        None => return,
                    },
                };
                if job.answer.is_closed() {
                    continue;
                }
                // Finish a started exchange even if the stream's opening deadline has expired.
                // Its one-shot reply can never be consumed by a different stream.
                let result = tokio::select! {
                    _ = connection.closed() => return,
                    result = tokio::time::timeout(DEADLINE, self.exchange(job.operation, &job.payload)) => result,
                };
                match result {
                    Ok(Ok(bytes)) => {
                        if matches!(job.operation, Operation::ChannelOpen) {
                            tracing::trace!(
                                pid = self.child.id(),
                                "Connection worker parsed CHANNEL_OPEN"
                            );
                        }
                        let record = match job.operation {
                            Operation::Decode => Some(("decode", bytes.as_slice())),
                            Operation::Encode => Some(("encode", job.payload.as_slice())),
                            _ => None,
                        };
                        if tracing::enabled!(tracing::Level::TRACE)
                            && let Some((direction, record)) = record
                            && let Some((header, rest)) = record.split_first_chunk::<4>()
                            && let Some(size) =
                                rest.len().checked_sub(u32::from_be_bytes(*header) as usize)
                            && size > 0
                        {
                            tracing::trace!(
                                direction,
                                size,
                                pid = self.child.id(),
                                "Connection worker processed Channel data"
                            );
                        }
                        let _ = job.answer.send(bytes);
                    }
                    _ => break,
                }
            }
            connection.close(Code::InternalError.varint(), b"");
        });
        Parser(sender)
    }

    async fn exchange(&mut self, operation: Operation, payload: &[u8]) -> io::Result<Vec<u8>> {
        self.child.input.write_u8(operation as u8).await?;
        self.child.input.write_u32(payload.len() as u32).await?;
        self.child.input.write_all(payload).await?;
        self.child.input.flush().await?;
        let len = self.child.output.read_u32().await? as usize;
        if len > operation.limit() {
            return Err(io::Error::other("oversize worker reply"));
        }
        let mut bytes = vec![0; len];
        self.child.output.read_exact(&mut bytes).await?;
        Ok(bytes)
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum Operation {
    Control = 1,
    ChannelOpen = 2,
    Decode = 3,
    Encode = 4,
}
impl Operation {
    fn input_limit(self) -> usize {
        wire::DEFAULT_MESSAGE_LIMIT as usize + if matches!(self, Self::Encode) { 4 } else { 0 }
    }

    fn limit(self) -> usize {
        match self {
            Self::Control => MAX_REPLY,
            Self::ChannelOpen | Self::Encode => wire::DEFAULT_MESSAGE_LIMIT as usize,
            Self::Decode => wire::DEFAULT_MESSAGE_LIMIT as usize + 4,
        }
    }
}
struct Job {
    operation: Operation,
    payload: Vec<u8>,
    answer: tokio::sync::oneshot::Sender<Vec<u8>>,
}
#[derive(Clone, Debug)]
pub(crate) struct Parser(tokio::sync::mpsc::Sender<Job>);
impl Parser {
    pub(crate) async fn read(
        &self,
        recv: &mut quinn::RecvStream,
        operation: Operation,
    ) -> Result<Option<Message>, StreamError> {
        let Some(payload) = wire::read_payload(recv, wire::DEFAULT_MESSAGE_LIMIT).await? else {
            return Ok(None);
        };
        Ok(Some(Message::decode(
            &self.request(operation, payload).await?,
        )?))
    }

    pub(crate) async fn request(
        &self,
        operation: Operation,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, Failure> {
        if payload.len() > operation.input_limit() {
            return Err(internal("oversize IPC request"));
        }
        let (answer, reply) = tokio::sync::oneshot::channel();
        self.0
            .send(Job {
                operation,
                payload,
                answer,
            })
            .await
            .map_err(|_| internal("worker exited"))?;
        let bytes = reply.await.map_err(internal)?;
        if bytes.is_empty() {
            return Err(Failure::violation(
                "invalid frame from authenticated Client",
            ));
        }
        Ok(bytes)
    }
}
pub(crate) fn run() -> io::Result<()> {
    #[cfg(windows)]
    {
        let pipe = native::channel()?;
        parse(pipe.try_clone()?, pipe)
    }
    #[cfg(target_os = "linux")]
    {
        native::verify_or_confine()?;
        parse(io::stdin().lock(), io::stdout().lock())
    }
}

fn parse(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    output.write_all(&[READY])?;
    output.flush()?;
    loop {
        let mut tag = [0];
        if input.read(&mut tag)? == 0 {
            return Ok(());
        }
        let operation = match tag[0] {
            1 => Operation::Control,
            2 => Operation::ChannelOpen,
            3 => Operation::Decode,
            4 => Operation::Encode,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let mut header = [0; 4];
        input.read_exact(&mut header)?;
        let len = u32::from_be_bytes(header);
        if len == 0 || len as usize > operation.input_limit() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut payload = vec![0; len as usize];
        input.read_exact(&mut payload)?;
        let reply = match operation {
            Operation::Encode => crate::channel_data::unpack(&payload).map(|m| m.encode()),
            Operation::Decode => crate::channel_data::decode_record(&payload),
            Operation::Control => Message::decode(&payload).map(|m| canonical_request(m).encode()),
            Operation::ChannelOpen => Message::decode(&payload).map(|m| {
                crate::channel_open::Opening::parse(&m)
                    .into_reply()
                    .encode()
            }),
        }
        .unwrap_or_default();
        if reply.len() > operation.limit() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        output.write_all(&(reply.len() as u32).to_be_bytes())?;
        output.write_all(&reply)?;
        output.flush()?;
    }
}

// Discard unrecognized fields before the reply can reach the privileged decoder.
// A malformed request retains its kind for state/negotiation checks and audit, with
// the mandatory request ID absent so admission always rejects it.
fn canonical_request(m: Message) -> Message {
    use crate::requests::Request;
    let invalid = || Message::new(m.kind, vec![]);
    let Ok(id) = crate::control::request_id(&m) else {
        return invalid();
    };
    match crate::requests::parse(&m) {
        Ok(Request::List { only, after }) => crate::listing::list_request(id, only, after),
        Ok(Request::History { session, after }) => crate::history::request(id, session, after),
        Ok(Request::Terminate { session, force }) => {
            crate::listing::terminate_request(id, session, force)
        }
        Ok(Request::Detach {
            session,
            attachment,
        }) => crate::listing::detach_request(id, session, attachment),
        Err(_) => invalid(),
    }
}
#[cfg(test)]
#[test]
fn parser_entry() {
    if std::env::args_os().any(|a| a == "--exact")
        && std::env::args_os().any(|a| a == "connection_worker::parser_entry")
    {
        std::process::exit(run().err().map_or(0, |e| e.raw_os_error().unwrap_or(1)));
    }
}

#[cfg(test)]
#[tokio::test]
async fn distinct_native_workers_start() {
    let a = Worker::start().await.unwrap();
    let b = Worker::start().await.unwrap();
    assert_ne!(a.child.id(), b.child.id());
    #[cfg(windows)]
    for (own, foreign) in [(&a, &b), (&b, &a)] {
        own.child.check_pipe_access(&own.child, true);
        own.child.check_pipe_access(&foreign.child, false);
    }
}

#[cfg(test)]
#[test]
fn channel_ipc_keeps_large_parameters_and_refusal_codes() {
    use crate::{
        cbor::Value,
        channel_open::Opening,
        terminal::{Command, Open},
    };
    let open = Open {
        command: Some(Command::Line("x".repeat(60_000))),
        ..Open::default()
    };
    let invalid = Message::new(
        wire::CHANNEL_OPEN,
        vec![
            (0, Value::Uint(crate::control::TERMINAL)),
            (1, Value::Null),
            (
                4,
                Value::Map(vec![(
                    Value::Text("X".into()),
                    Value::Text("y".repeat(4097)),
                )]),
            ),
        ],
    );
    let mut input = vec![];
    for message in [open.to_message(), invalid] {
        let payload = message.encode();
        input.push(Operation::ChannelOpen as u8);
        input.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        input.extend_from_slice(&payload);
    }
    let mut output = vec![];
    parse(input.as_slice(), &mut output).unwrap();
    assert_eq!(output[0], READY);
    let mut bytes = &output[1..];
    let mut next = || {
        let mut length = [0; 4];
        Read::read_exact(&mut bytes, &mut length).unwrap();
        let (reply, rest) = bytes.split_at(u32::from_be_bytes(length) as usize);
        bytes = rest;
        Opening::from_reply(&Message::decode(reply).unwrap()).unwrap()
    };
    assert!(matches!(next(),Opening::Terminal(Ok(actual)) if actual==open));
    assert!(matches!(next(),Opening::Terminal(Err(f)) if f.code==Code::LimitExceeded));
    assert!(bytes.is_empty());
}
