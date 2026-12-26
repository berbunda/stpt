//! Server side of a terminal Channel (Unix and Windows; PROTOCOL.md §14, §15.9): it creates a
//! Session or attaches to one, then relays between the Channel and the Session as
//! one of its Attachments. The Session outlives the Channel: the Client's FIN is a
//! detach (§14.10).

use std::sync::Arc;
use std::time::SystemTime;

#[cfg(windows)]
use crate::process::Signal;
#[cfg(unix)]
use nix::sys::signal::Signal;
use quinn::{RecvStream, SendStream};
use tokio::sync::{mpsc, watch};

use crate::authorized::KeyInfo;
use crate::buffer::Replay;
use crate::cbor::Value;
use crate::session::{AttachRequest, AttachmentInfo, Event, Session, Store};
use crate::terminal::{self, Attached, Exit, Open};
use crate::wire::{
    Code, DEFAULT_MESSAGE_LIMIT, Failure, Message, StreamError, TERMINAL_DATA, TERMINAL_EOF,
    TERMINAL_RESIZE, TERMINAL_SIGNAL,
};

/// A terminal Channel stream with what the Server knows about its Connection.
pub struct Channel {
    pub codec: crate::channel_data::Codec,
    pub rights: crate::authorization_service::Grant,
    pub audit: crate::audit::Context,
    #[cfg(target_os = "linux")]
    pub mount: bool,
    pub reverse: Option<Arc<tokio::sync::Semaphore>>,
    pub max_size: u64,
    pub progress: std::time::Duration,
    pub send: SendStream,
    pub recv: RecvStream,
    /// Message size limit of the Client.
    pub peer_limit: u64,
    /// The Account of the Connection (§12.4) and the key it authenticated with.
    pub account: String,
    pub key: KeyInfo,
    pub connection: quinn::Connection,
}

/// How a terminal Channel ends badly.
#[derive(Debug)]
pub enum Stop {
    /// The Client violated the protocol: the Connection is closed (§0.2).
    Close(Failure),
    /// A local error: only this stream is reset with the code (§14.10).
    Reset(Failure),
    /// The Client reset or stopped the stream, or the Connection is gone.
    Gone,
}

impl From<StreamError> for Stop {
    fn from(error: StreamError) -> Self {
        match error {
            StreamError::Failure(f) if f.code == Code::InternalError => Self::Reset(f),
            StreamError::Failure(f) => Self::Close(f),
            StreamError::Reset(_) | StreamError::Lost(_) => Self::Gone,
        }
    }
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        Self::Close(failure)
    }
}

/// Serves a terminal Channel whose CHANNEL_OPEN was `open`. `Err(failure)`: the
/// Connection is to be closed with it.
pub async fn serve(
    mut channel: Channel,
    open: Result<Open, Failure>,
    store: &Arc<Store>,
) -> Result<(), Failure> {
    let open = match open {
        Ok(open) => open,
        Err(failure) => {
            channel.audit.event(
                crate::audit::reference(),
                "terminal.open",
                "refused",
                failure.code as u64,
            );
            reject(&mut channel, failure);
            return Ok(());
        }
    };
    let operation = crate::audit::reference();
    let (right, action) = if open.session.is_none() {
        (crate::authorized::Right::Create, "session.create")
    } else {
        (crate::authorized::Right::Attach, "session.attach")
    };
    if !channel
        .rights
        .permits(&channel.connection, right, &channel.account)
        .await?
    {
        channel
            .audit
            .event(operation, action, "refused", Code::ChannelRejected as u64);
        reject(
            &mut channel,
            Failure::new(Code::ChannelRejected, "operation denied for this key"),
        );
        return Ok(());
    }
    channel.audit.session = open
        .session
        .filter(|id| store.get(&channel.account, *id).is_some());
    if !channel.audit.admit(operation, action).await {
        reject(
            &mut channel,
            Failure::new(Code::ChannelRejected, "admission unavailable"),
        );
        return Ok(());
    }
    // Reserve before create or takeover. The permit follows this relay, not the Session.
    static COVER_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
    let _permit = if open.cover {
        match COVER_SLOTS.try_acquire() {
            Ok(slot) => Some(slot),
            Err(_) => {
                channel
                    .audit
                    .event(operation, action, "refused", Code::LimitExceeded as u64);
                reject(
                    &mut channel,
                    Failure::new(Code::LimitExceeded, "terminal-cover capacity"),
                );
                return Ok(());
            }
        }
    } else {
        None
    };
    let (session, attachment) = match attach(&channel, &open, store).await {
        Ok(attached) => attached,
        Err(failure) => {
            channel
                .audit
                .event(operation, action, "refused", failure.code as u64);
            reject(&mut channel, failure);
            return Ok(());
        }
    };
    let id = attachment.id;
    channel.audit.session = Some(session.id);
    channel.audit.attachment = Some(id);
    channel.audit.event(operation, action, "completed", 0);
    channel.audit.event(operation, "attachment", "attached", 0);
    tracing::info!(
        remote = %crate::transport_process::remote(&channel.connection),
        session = %session.id,
        attachment = id,
        offset = attachment.offset,
        "attached"
    );
    let result = relay(&mut channel, &session, attachment, store, open.cover).await;
    match &result {
        Ok(_) => channel.audit.event(operation, "attachment", "ended", 0),
        Err(Stop::Gone) => channel.audit.event(operation, "attachment", "lost", 0),
        Err(Stop::Reset(f) | Stop::Close(f)) => {
            channel
                .audit
                .event(operation, "attachment", "failed", f.code as u64)
        }
    }
    session.detach(id);
    let remote = crate::transport_process::remote(&channel.connection);
    match result {
        Ok(end) => {
            tracing::info!(%remote, session = %session.id, attachment = id, %end, "Attachment ended");
            Ok(())
        }
        Err(Stop::Close(failure)) => Err(failure),
        Err(Stop::Reset(failure)) => {
            tracing::warn!(%remote, session = %session.id, code = failure.code.name(), "Channel reset");
            let _ = channel.send.reset(failure.code.varint());
            let _ = channel.recv.stop(failure.code.varint());
            Ok(())
        }
        Err(Stop::Gone) => {
            tracing::info!(%remote, session = %session.id, attachment = id, "Attachment lost");
            Ok(())
        }
    }
}

/// Creates the Session or finds the one to attach to, and adds this Attachment.
async fn attach(
    channel: &Channel,
    open: &Open,
    store: &Arc<Store>,
) -> Result<(Arc<Session>, crate::session::Attachment), Failure> {
    let proof = channel.rights.registry_proof(&channel.connection)?;
    let info = AttachmentInfo {
        codec: channel.codec.clone(),
        audit: channel.audit.clone(),
        #[cfg(target_os = "linux")]
        mount: channel.mount,
        reverse: channel.reverse.clone(),
        max_size: channel.max_size,
        progress: channel.progress,
        peer_limit: channel.peer_limit,
        attached: SystemTime::now(),
        key: channel.key.clone(),
        connection: channel.connection.clone(),
    };
    let Some(id) = open.session else {
        let session = store
            .create(
                &channel.account,
                #[cfg(windows)]
                &channel.rights.sid,
                channel.key.clone(),
                proof.clone(),
                open,
            )
            .await?;
        // The creator receives all output from the start.
        let request = AttachRequest {
            creator: true,
            proof,
            replay: Replay::Resume(0),
            read_only: false,
            takeover: false,
            size: None,
            info,
        };
        let attachment = session
            .attach(request, session.id, &channel.account)
            .await?;
        return Ok((session, attachment));
    };
    let session = store.get(&channel.account, id);
    #[cfg(windows)]
    let session = session.filter(|s| s.owner_sid() == channel.rights.sid);
    let session =
        session.ok_or_else(|| Failure::new(Code::SessionNotFound, "attach: no such Session"))?;
    if open.cover && !session.pty() {
        return Err(Failure::new(
            Code::ChannelRejected,
            "terminal-cover requires a PTY",
        ));
    }
    let request = AttachRequest {
        creator: false,
        proof,
        replay: match open.resume {
            Some(offset) => Replay::Resume(offset),
            None => Replay::Fresh(store.policy.fresh_replay),
        },
        read_only: open.read_only.unwrap_or(false),
        takeover: open.takeover.unwrap_or(false),
        size: open.size,
        info,
    };
    let attachment = session.attach(request, id, &channel.account).await?;
    Ok((session, attachment))
}

/// Rejects the Channel: RESET_STREAM and STOP_SENDING with the code (§8.3).
fn reject(channel: &mut Channel, failure: Failure) {
    tracing::info!(
        remote = %crate::transport_process::remote(&channel.connection),
        code = failure.code.name(),
        "terminal Channel rejected"
    );
    let _ = channel.send.reset(failure.code.varint());
    let _ = channel.recv.stop(failure.code.varint());
}

/// How an Attachment ended.
enum End {
    /// The exit status was sent; `confirmed` if the Client's FIN followed (§15.7).
    Exited { exit: Exit, confirmed: bool },
    /// The Client ended its direction.
    Detached,
    /// The Server ended the Attachment with this code (§14.10).
    ByServer(Code),
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exited { exit, confirmed } => {
                let how = if *confirmed {
                    "confirmed"
                } else {
                    "not confirmed"
                };
                write!(f, "exit status sent ({how}): {exit:?}")
            }
            Self::Detached => f.write_str("detached by the Client"),
            Self::ByServer(code) => write!(f, "ended by the Server: {}", code.name()),
        }
    }
}

/// Sends TERMINAL_ATTACHED and the replay, then relays until the program exits,
/// the Client detaches or the Server ends the Attachment.
async fn relay(
    channel: &mut Channel,
    session: &Arc<Session>,
    attachment: crate::session::Attachment,
    store: &Store,
    cover: bool,
) -> Result<End, Stop> {
    let codec = &channel.codec;
    let limit = channel.peer_limit;
    let send = &mut channel.send;
    let attached = Attached {
        session: session.id,
        attachment: attachment.id,
        offset: attachment.offset,
        modes: attachment.modes.clone(),
    };
    let stall = store.policy.stall_limit;
    write_terminal(codec, send, &attached.to_message(), limit, stall).await?;
    let ended = if cover {
        let input = input(
            codec,
            session,
            attachment.id,
            false,
            true,
            &mut channel.recv,
        );
        covered_output(
            codec,
            send,
            attachment,
            limit,
            || {
                let session = session.clone();
                tokio::spawn(async move { session.redraw().await });
            },
            store.policy.stall_limit,
            input,
        )
        .await?
    } else {
        for (kind, data) in &attachment.replay {
            write_terminal(codec, send, &terminal::data(*kind, data), limit, stall).await?;
        }
        if attachment.redraw {
            let session = session.clone();
            tokio::spawn(async move { session.redraw().await });
        }
        match attachment.exited {
            Some(exit) => {
                write_terminal(codec, send, &exit.to_message(), limit, stall).await?;
                Ended::Exit(exit)
            }
            None => {
                let (mut events, mut end) = (attachment.events, attachment.end);
                let read_only = attachment.read_only;
                let input = input(
                    codec,
                    session,
                    attachment.id,
                    read_only,
                    false,
                    &mut channel.recv,
                );
                let output = output(codec, send, &mut events, &mut end, limit, stall);
                match first(input, output).await? {
                    None => {
                        let _ = channel.send.finish();
                        return Ok(End::Detached);
                    }
                    Some(ended) => ended,
                }
            }
        }
    };
    match ended {
        Ended::Exit(exit) => {
            let _ = channel.send.finish();
            // Messages of the Client that crossed TERMINAL_EXIT are ignored; its FIN
            // confirms the exit status (§14.10, §15.7).
            let confirmation = async {
                loop {
                    match channel.recv.read_chunk(usize::MAX, true).await {
                        Ok(Some(_)) => continue,
                        Ok(None) => break true,
                        Err(_) => break false,
                    }
                }
            };
            let confirmed = if cover {
                tokio::time::timeout(store.policy.stall_limit, confirmation)
                    .await
                    .unwrap_or(false)
            } else {
                confirmation.await
            };
            if confirmed {
                session.exit_delivered(store);
            }
            Ok(End::Exited { exit, confirmed })
        }
        Ended::ByServer(Code::NoError) => {
            let _ = channel.send.finish();
            Ok(End::ByServer(Code::NoError))
        }
        Ended::ByServer(code) => {
            let _ = channel.send.reset(code.varint());
            let _ = channel.recv.stop(code.varint());
            Ok(End::ByServer(code))
        }
    }
}

/// Runs input and output until one of them ends: `None` at the Client's FIN,
/// `Some` when output ended.
async fn first(
    input: impl Future<Output = Result<(), Stop>>,
    output: impl Future<Output = Result<Ended, Stop>>,
) -> Result<Option<Ended>, Stop> {
    tokio::select! {
        result = input => result.map(|()| None),
        result = output => result.map(Some),
    }
}

enum Ended {
    Exit(Exit),
    ByServer(Code),
}

/// Reset the inactivity deadline on each partial write. A full stream window
/// can block even the last replay frame, with no further Session events.
async fn write_terminal(
    codec: &crate::channel_data::Codec,
    send: &mut SendStream,
    message: &Message,
    limit: u64,
    stall: std::time::Duration,
) -> Result<(), Stop> {
    let payload = codec.encode(message).await.map_err(StreamError::from)?;
    let frame = crate::wire::checked_frame(&payload, limit)?;
    let mut remaining = frame.as_slice();
    while !remaining.is_empty() {
        let n = tokio::time::timeout(stall, send.write(remaining))
            .await
            .map_err(|_| Stop::Reset(Failure::new(Code::Timeout, "terminal write stalled")))?
            .map_err(StreamError::from)?;
        remaining = &remaining[n..];
    }
    Ok(())
}

/// Sends the Session's output and finally its exit status, unless the Server ends
/// the Attachment first.
async fn output(
    codec: &crate::channel_data::Codec,
    send: &mut SendStream,
    events: &mut mpsc::Receiver<Event>,
    end: &mut watch::Receiver<Option<Code>>,
    limit: u64,
    stall: std::time::Duration,
) -> Result<Ended, Stop> {
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(Event::Output((kind, data))) => {
                    write_terminal(codec, send, &terminal::data(kind, &data), limit, stall).await?;
                }
                Some(Event::Exit(exit)) => {
                    write_terminal(codec, send, &exit.to_message(), limit, stall).await?;
                    return Ok(Ended::Exit(exit));
                }
                // The Session dropped this Attachment; its reason follows on `end`.
                None => {
                    let _ = end.wait_for(Option::is_some).await;
                    return Ok(Ended::ByServer(end.borrow().unwrap_or(Code::NoError)));
                }
            },
            changed = end.changed() => {
                let code = if changed.is_ok() { *end.borrow() } else { None };
                return Ok(Ended::ByServer(code.unwrap_or(Code::NoError)));
            }
        }
    }
}

/// Consume replay and then the bounded live queue on the same clock.
/// A slow writer holds just one piece plus the current frame.
async fn covered_output(
    codec: &crate::channel_data::Codec,
    send: &mut SendStream,
    mut attachment: crate::session::Attachment,
    limit: u64,
    mut request_redraw: impl FnMut(),
    stall: std::time::Duration,
    input: impl Future<Output = Result<(), Stop>>,
) -> Result<Ended, Stop> {
    // Poll input between writes. A Client FIN must never cancel a partial frame.
    tokio::pin!(input);
    use crate::cover;
    let mut clock = cover::Clock::new();
    let mut replay = attachment.replay.into_iter();
    let mut piece = None;
    let mut pos = 0;
    let mut exit = attachment.exited;
    let mut redraw = attachment.redraw;
    loop {
        tokio::select! {
            biased;
            changed = attachment.end.changed() => {
                let code = if changed.is_ok() { *attachment.end.borrow() } else { None };
                return Ok(Ended::ByServer(code.unwrap_or(Code::NoError)));
            }
            () = clock.tick() => {}
            result = &mut input => {
                result?;
                return Ok(Ended::ByServer(Code::NoError));
            }
        }
        let mut data = Vec::with_capacity(cover::MAX);
        while data.len() < cover::MAX {
            if piece.is_none() {
                piece = replay.next();
                if piece.is_none() {
                    if redraw {
                        redraw = false;
                        request_redraw();
                    }
                    if exit.is_some() {
                        break;
                    }
                    match attachment.events.try_recv() {
                        Ok(Event::Output(next)) => piece = Some(next),
                        Ok(Event::Exit(status)) => {
                            exit = Some(status);
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            return Ok(Ended::ByServer(
                                attachment.end.borrow().unwrap_or(Code::NoError),
                            ));
                        }
                    }
                }
            }
            let (_, bytes) = piece.as_ref().unwrap();
            let take = (cover::MAX - data.len()).min(bytes.len() - pos);
            data.extend_from_slice(&bytes[pos..pos + take]);
            pos += take;
            if pos == bytes.len() {
                piece = None;
                pos = 0;
            }
        }
        let finishing = if data.is_empty() { exit } else { None };
        let message = match finishing {
            Some(status) => status.to_message(),
            None => cover::cell(&data),
        };
        tokio::time::timeout(stall, codec.write(send, &message, limit))
            .await
            .map_err(|_| {
                Stop::Reset(Failure::new(Code::Timeout, "terminal-cover write stalled"))
            })??;
        if let Some(status) = finishing {
            return Ok(Ended::Exit(status));
        }
        clock.sent(tokio::time::Instant::now());
    }
}

/// Input of the Client until its FIN (§14.7–§14.9, §15.9).
async fn input(
    codec: &crate::channel_data::Codec,
    session: &Session,
    id: u64,
    read_only: bool,
    cover: bool,
    recv: &mut RecvStream,
) -> Result<(), Stop> {
    let pty = session.pty();
    let mut eof = false;
    while let Some(message) = codec.read(recv, DEFAULT_MESSAGE_LIMIT).await? {
        let violation =
            |reason: &str| -> Result<(), Stop> { Err(Failure::violation(reason).into()) };
        if read_only
            && matches!(
                message.kind,
                TERMINAL_DATA | TERMINAL_EOF | TERMINAL_RESIZE | TERMINAL_SIGNAL
            )
        {
            return violation("input on a read-only Attachment");
        }
        match message.kind {
            TERMINAL_DATA if eof => return violation("TERMINAL_DATA after TERMINAL_EOF"),
            TERMINAL_DATA | crate::cover::CELL => {
                let data = crate::cover::data(&message, cover)?;
                if !data.is_empty() {
                    session.input(id, data).await;
                }
            }
            TERMINAL_EOF if pty => return violation("TERMINAL_EOF on a Channel with a PTY"),
            TERMINAL_EOF if eof => return violation("second TERMINAL_EOF"),
            TERMINAL_EOF => {
                eof = true;
                if session.writable(id) {
                    session.close_input().await;
                }
            }
            TERMINAL_RESIZE if !pty => return violation("TERMINAL_RESIZE without a PTY"),
            // §14.8: between the input sent before and after it.
            TERMINAL_RESIZE => session.resize(id, terminal::Size::from_resize(&message)?),
            // §14.9: also after TERMINAL_EOF.
            TERMINAL_SIGNAL => {
                let signal = signal_of(&message)?;
                if session.writable(id) {
                    session.signal(signal).await;
                }
            }
            kind => {
                return Err(Failure::violation(format!(
                    "message type {kind} on a terminal Channel from the Client"
                ))
                .into());
            }
        }
    }
    Ok(())
}

/// The signal of a TERMINAL_SIGNAL: an id the Client may send, not one marked
/// "report only" (§14.9).
pub(crate) fn signal_of(message: &Message) -> Result<Signal, Failure> {
    let invalid = || Failure::violation("TERMINAL_SIGNAL: invalid signal id");
    match message.field(0) {
        Some(Value::Uint(id @ 1..=terminal::MAX_SENDABLE_SIGNAL)) => terminal::platform_signal(*id)
            .and_then(|number| Signal::try_from(number).ok())
            .ok_or_else(invalid),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
pub(crate) async fn test_output(
    mut send: SendStream,
    mut events: mpsc::Receiver<Event>,
    cover: bool,
    replay: Vec<crate::buffer::Piece>,
) {
    let (_keep, mut end) = watch::channel(None);
    let codec = crate::channel_data::Codec::default();
    let result = if cover {
        let attachment = crate::session::Attachment {
            id: 1,
            read_only: false,
            offset: 0,
            replay,
            exited: None,
            events,
            end,
            redraw: false,
            modes: vec![],
        };
        covered_output(
            &codec,
            &mut send,
            attachment,
            DEFAULT_MESSAGE_LIMIT,
            || unreachable!(),
            std::time::Duration::from_secs(2),
            std::future::pending(),
        )
        .await
    } else {
        output(
            &codec,
            &mut send,
            &mut events,
            &mut end,
            DEFAULT_MESSAGE_LIMIT,
            std::time::Duration::from_secs(2),
        )
        .await
    };
    assert!(matches!(result, Ok(Ended::Exit(Exit::Code(0)))));
    send.finish().unwrap();
}

#[tokio::test]
async fn rj005_stalled_cover_write() {
    let pair = crate::files::tests::Pair::start().await;
    let (mut client, _recv) = pair.client.open_bi().await.unwrap();
    client.write_all(&[1]).await.unwrap();
    let (mut send, _input) = pair.server.accept_bi().await.unwrap();
    pair.server.set_send_window(0);
    let (_keep, end) = watch::channel(None);
    let (_events, events) = mpsc::channel(1);
    let attachment = crate::session::Attachment {
        id: 1,
        read_only: false,
        offset: 0,
        replay: vec![],
        exited: None,
        events,
        end,
        redraw: false,
        modes: vec![],
    };
    let codec = crate::channel_data::Codec::default();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        covered_output(
            &codec,
            &mut send,
            attachment,
            DEFAULT_MESSAGE_LIMIT,
            || unreachable!(),
            std::time::Duration::from_millis(100),
            std::future::pending(),
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result,Err(Stop::Reset(f)) if f.code==Code::Timeout));
}
