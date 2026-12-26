//! Opt-in debug Server only. No sample storage on the measured side.
use quinn::{
    AsyncTimer, AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, ServerConfig, TokioRuntime,
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    future::Future,
    io,
    net::UdpSocket,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

static LIVE: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static HEAP: Heap = Heap;
struct Heap;

// SAFETY: pass the original layout and pointer through to System. The
// accounting operations cannot allocate, unwind or re-enter the allocator.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            LIVE.fetch_add(layout.size(), Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(p, layout) }
    }
}

#[derive(Debug, Default)]
struct Meter(Arc<AtomicUsize>);
#[derive(Debug)]
struct Timer(Pin<Box<dyn AsyncTimer>>, Arc<AtomicUsize>);
impl Drop for Timer {
    fn drop(&mut self) {
        self.1.fetch_sub(1, Relaxed);
    }
}
impl AsyncTimer for Timer {
    fn reset(mut self: Pin<&mut Self>, t: Instant) {
        self.0.as_mut().reset(t);
    }
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        self.0.as_mut().poll(cx)
    }
}
impl Runtime for Meter {
    fn new_timer(&self, t: Instant) -> Pin<Box<dyn AsyncTimer>> {
        self.0.fetch_add(1, Relaxed);
        Box::pin(Timer(TokioRuntime.new_timer(t), self.0.clone()))
    }
    fn spawn(&self, f: Pin<Box<dyn Future<Output = ()> + Send>>) {
        TokioRuntime.spawn(f);
    }
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        TokioRuntime.wrap_udp_socket(socket)
    }
    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
}

pub fn observe(
    config: EndpointConfig,
    server: Option<ServerConfig>,
    socket: Arc<dyn AsyncUdpSocket>,
    role: &'static str,
) -> io::Result<Endpoint> {
    let meter = Arc::new(Meter::default());
    let endpoint = Endpoint::new_with_abstract_socket(config, server, socket, meter.clone())?;
    let ep = endpoint.clone();
    tokio::spawn(async move {
        let metrics = tokio::runtime::Handle::current().metrics();
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let sample = format!(
                "RL010 {role} {} {} {} {}\n",
                metrics.num_alive_tasks(),
                meter.0.load(Relaxed),
                ep.open_connections(),
                LIVE.load(Relaxed)
            );
            use std::io::Write;
            if io::stderr().write_all(sample.as_bytes()).is_err() {
                break;
            }
        }
    });
    Ok(endpoint)
}
