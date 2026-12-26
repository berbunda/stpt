//! One budget per public listener, charged to the original IP through authentication.
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};

const TOTAL: usize = 64;
const SOURCE: usize = 8;

#[derive(Default)]
struct Counts {
    total: usize,
    sources: HashMap<IpAddr, usize>,
}

#[derive(Default)]
pub(crate) struct Limits(Arc<Mutex<Counts>>);
pub(crate) struct Permit(Arc<Mutex<Counts>>, IpAddr);

impl Limits {
    fn reserve(&self, ip: IpAddr) -> Option<Permit> {
        let ip = ip.to_canonical();
        let mut counts = self.0.lock().unwrap();
        if counts.total >= TOTAL || counts.sources.get(&ip).copied().unwrap_or(0) >= SOURCE {
            return None;
        }
        counts.total += 1;
        *counts.sources.entry(ip).or_default() += 1;
        Some(Permit(self.0.clone(), ip))
    }

    pub(crate) async fn next(
        &self,
        endpoint: &quinn::Endpoint,
    ) -> Option<(quinn::Incoming, Permit)> {
        while let Some(incoming) = endpoint.accept().await {
            if let Some(slot) = self.reserve(incoming.remote_address().ip()) {
                return Some((incoming, slot));
            }
            // Dropping Incoming would send a refusal before admission.
            incoming.ignore();
        }
        None
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.0.lock().unwrap();
        counts.total -= 1;
        let n = counts.sources.get_mut(&self.1).unwrap();
        *n -= 1;
        if *n == 0 {
            counts.sources.remove(&self.1);
        }
    }
}

#[cfg(test)]
#[test]
fn rl003_limits() {
    let limits = Limits::default();
    let mut held = Vec::new();
    for i in 1..=TOTAL / SOURCE {
        let ip = IpAddr::from([127, 0, 0, i as u8]);
        for _ in 0..SOURCE {
            held.push(limits.reserve(ip).unwrap());
        }
        assert!(limits.reserve(ip).is_none());
        assert!(
            limits
                .reserve(format!("::ffff:127.0.0.{i}").parse().unwrap())
                .is_none()
        );
    }
    let other = "::1".parse().unwrap();
    assert!(limits.reserve(other).is_none());
    held.pop();
    held.push(limits.reserve(other).unwrap());
    drop(held);
    let counts = limits.0.lock().unwrap();
    assert_eq!(counts.total, 0);
    assert!(counts.sources.is_empty());
}
