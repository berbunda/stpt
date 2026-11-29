//! One private authenticated control parser per Connection. The transport selects the pipe;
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
    pub(crate) async fn read(
        &mut self,
        recv: &mut quinn::RecvStream,
    ) -> Result<Message, StreamError> {
        let payload = tokio::select! {
            _ = self.child.output.read_u8() => return Err(internal("unsolicited reply or worker exit").into()),
            frame = async {
                let mut first = [0];
                match recv.read_exact(&mut first).await {
                    Ok(()) => wire::read_started_payload(recv,wire::DEFAULT_MESSAGE_LIMIT,first[0]).await,
                    Err(quinn::ReadExactError::FinishedEarly(0)) => Err(Failure::violation("control stream ended").into()),
                    Err(e) => Err(e.into())
                }
            } => frame?,
        };
        let reply = tokio::time::timeout(DEADLINE, async {
            self.child
                .input
                .write_all(&(payload.len() as u32).to_be_bytes())
                .await?;
            self.child.input.write_all(&payload).await?;
            self.child.input.flush().await?;
            let length = self.child.output.read_u8().await? as usize;
            if length > MAX_REPLY {
                return Err(io::Error::other("oversize worker reply"));
            }
            let mut reply = vec![0; length];
            self.child.output.read_exact(&mut reply).await?;
            Ok(reply)
        })
        .await
        .map_err(internal)?
        .map_err(internal)?;
        if reply.is_empty() {
            return Err(Failure::violation("invalid authenticated control message").into());
        }
        Ok(Message::decode(&reply)?)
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
        let mut header = [0; 4];
        if input.read(&mut header[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut header[1..])?;
        let len = u32::from_be_bytes(header);
        if len == 0 || u64::from(len) > wire::DEFAULT_MESSAGE_LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut payload = vec![0; len as usize];
        input.read_exact(&mut payload)?;
        let reply = Message::decode(&payload)
            .map(canonical_request)
            .map(|m| m.encode())
            .unwrap_or_default();
        if reply.len() > MAX_REPLY {
            return Err(io::ErrorKind::InvalidData.into());
        }
        output.write_all(&[reply.len() as u8])?;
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
