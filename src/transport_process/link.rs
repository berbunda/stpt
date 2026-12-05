//! A private datagram link carried by the two inherited process pipes. No OS
//! socket is bound for the internal QUIC endpoint.
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
};

pub(super) fn address(core: bool) -> SocketAddr {
    ([127, 0, 0, 1], if core { 1 } else { 2 }).into()
}
#[derive(Debug)]
pub(super) struct Link {
    core: bool,
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
}
impl Link {
    pub(super) fn start(
        mut input: impl AsyncRead + Unpin + Send + 'static,
        mut output: impl AsyncWrite + Unpin + Send + 'static,
        core: bool,
    ) -> (Arc<Self>, oneshot::Receiver<()>) {
        let (outgoing, mut writes) = mpsc::channel::<Vec<u8>>(128);
        let (reads, incoming) = mpsc::channel(128);
        let (end, ended) = oneshot::channel();
        tokio::spawn(async move {
            let read = async {
                loop {
                    let n = input.read_u16().await? as usize;
                    if n == 0 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let mut data = vec![0; n];
                    input.read_exact(&mut data).await?;
                    reads
                        .send(data)
                        .await
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                }
                #[allow(unreachable_code)]
                Ok::<(), io::Error>(())
            };
            let write = async {
                while let Some(data) = writes.recv().await {
                    output.write_u16(data.len() as u16).await?;
                    output.write_all(&data).await?;
                    output.flush().await?;
                }
                Ok::<(), io::Error>(())
            };
            tokio::select! {_=read=>{},_=write=>{}}
            let _ = end.send(());
        });
        (
            Arc::new(Self {
                core,
                outgoing,
                incoming: Mutex::new(incoming),
            }),
            ended,
        )
    }
}
#[derive(Debug)]
struct Writable;
impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncUdpSocket for Link {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        if t.contents.len() > u16::MAX as usize {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match self.outgoing.try_send(t.contents.to_vec()) {
            // A full bounded datagram queue behaves like a congested UDP link.
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(data) = ready!(self.incoming.lock().unwrap().poll_recv(cx)) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let n = data.len().min(bufs[0].len());
        bufs[0][..n].copy_from_slice(&data[..n]);
        meta[0] = RecvMeta {
            addr: address(!self.core),
            len: n,
            stride: n,
            ..Default::default()
        };
        Poll::Ready(Ok(1))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(address(self.core))
    }
}
