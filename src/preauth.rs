//! One bounded, fair budget per public listener, charged through authentication.
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::time::Instant;

const TOTAL: usize = 64;
const SOURCE: usize = 8;
const NEW_SOURCE_RESERVE: usize = 8;
const RATE_BURST: usize = 8;
const RATE_TOTAL: usize = TOTAL * 4;
const RATE_WINDOW: Duration = Duration::from_secs(1);

pub(crate) const ABSOLUTE: Duration = Duration::from_secs(60);
pub(crate) const HANDSHAKE_IDLE: Duration = Duration::from_secs(15);
pub(crate) const HELLO_IDLE: Duration = Duration::from_secs(10);
pub(crate) const AUTH_IDLE: Duration = Duration::from_secs(60);

const STAGE_LIMITS: [usize; Stage::COUNT] = [24, 16, 24];
const STAGE_RESERVES: [usize; Stage::COUNT] = [8, 8, 8];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    Handshake,
    Hello,
    Authentication,
}

impl Stage {
    const COUNT: usize = 3;

    const fn index(self) -> usize {
        self as usize
    }

    pub(crate) const fn idle(self) -> Duration {
        match self {
            Self::Handshake => HANDSHAKE_IDLE,
            Self::Hello => HELLO_IDLE,
            Self::Authentication => AUTH_IDLE,
        }
    }
}

/// IPv4 addresses (including mapped IPv4) and native IPv6 /64 prefixes are the
/// admission groups. Rotating interface identifiers must not create new budgets.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Source {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

impl Source {
    fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(ip) => Self::V4(ip),
            IpAddr::V6(ip) => {
                let mut prefix = [0; 8];
                prefix.copy_from_slice(&ip.octets()[..8]);
                Self::V6(prefix)
            }
        }
    }
}

#[derive(Default)]
struct Active {
    total: usize,
    stages: [usize; Stage::COUNT],
}

struct Rate {
    admitted: VecDeque<Instant>,
}

#[derive(Default)]
struct Counts {
    total: usize,
    stages: [usize; Stage::COUNT],
    sources: HashMap<Source, Active>,
    admitted: VecDeque<Instant>,
    rates: HashMap<Source, Rate>,
}

#[derive(Default)]
pub(crate) struct Limits(Arc<Mutex<Counts>>);

pub(crate) struct Permit {
    counts: Arc<Mutex<Counts>>,
    source: Source,
    stage: Stage,
    acquired: Instant,
}

fn has_capacity(used: usize, limit: usize, reserved: usize, source_used: usize) -> bool {
    used < limit && (used < limit - reserved || source_used == 0)
}

fn adaptive(maximum: Duration, used: usize, limit: usize) -> Duration {
    if used * 4 >= limit * 3 {
        maximum / 4
    } else if used * 2 >= limit {
        maximum / 2
    } else {
        maximum
    }
}

impl Limits {
    fn reserve(&self, ip: IpAddr) -> Option<Permit> {
        self.reserve_at(ip, Instant::now())
    }

    fn reserve_at(&self, ip: IpAddr, now: Instant) -> Option<Permit> {
        let source = Source::from_ip(ip);
        let mut counts = self.0.lock().unwrap();

        counts.rates.retain(|_, rate| {
            while rate
                .admitted
                .front()
                .is_some_and(|at| now.saturating_duration_since(*at) >= RATE_WINDOW)
            {
                rate.admitted.pop_front();
            }
            !rate.admitted.is_empty()
        });
        while counts
            .admitted
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= RATE_WINDOW)
        {
            counts.admitted.pop_front();
        }

        let active = counts.sources.get(&source);
        let source_total = active.map_or(0, |active| active.total);
        let source_handshakes = active.map_or(0, |active| active.stages[Stage::Handshake.index()]);
        if counts.total >= TOTAL
            || source_total >= SOURCE
            || !has_capacity(counts.total, TOTAL, NEW_SOURCE_RESERVE, source_total)
            || !has_capacity(
                counts.stages[Stage::Handshake.index()],
                STAGE_LIMITS[Stage::Handshake.index()],
                STAGE_RESERVES[Stage::Handshake.index()],
                source_handshakes,
            )
        {
            return None;
        }

        if counts.admitted.len() >= RATE_TOTAL {
            return None;
        }
        let rate = counts.rates.entry(source).or_insert_with(|| Rate {
            admitted: VecDeque::new(),
        });
        if rate.admitted.len() >= RATE_BURST {
            return None;
        }
        rate.admitted.push_back(now);
        counts.admitted.push_back(now);

        counts.total += 1;
        counts.stages[Stage::Handshake.index()] += 1;
        let active = counts.sources.entry(source).or_default();
        active.total += 1;
        active.stages[Stage::Handshake.index()] += 1;
        Some(Permit {
            counts: self.0.clone(),
            source,
            stage: Stage::Handshake,
            acquired: now,
        })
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

impl Permit {
    pub(crate) fn stage(&self) -> Stage {
        self.stage
    }

    pub(crate) fn absolute_deadline(&self) -> Instant {
        self.acquired + ABSOLUTE
    }

    /// A fixed no-progress deadline for the current stage. It is shortened under
    /// pressure and never extends the permit's absolute lifetime.
    pub(crate) fn deadline(&self, maximum_idle: Duration) -> Instant {
        let counts = self.counts.lock().unwrap();
        let stage = self.stage.index();
        let idle = adaptive(maximum_idle, counts.stages[stage], STAGE_LIMITS[stage]);
        drop(counts);
        (Instant::now() + idle).min(self.absolute_deadline())
    }

    /// Move one permit between partitions without changing the global or source
    /// charge. Near a stage limit, only a source not represented in that stage may
    /// consume its reserved capacity.
    pub(crate) fn advance(&mut self, next: Stage) -> bool {
        if next == self.stage {
            return true;
        }
        if next.index() != self.stage.index() + 1 {
            return false;
        }
        let mut counts = self.counts.lock().unwrap();
        let source_used = counts.sources[&self.source].stages[next.index()];
        if !has_capacity(
            counts.stages[next.index()],
            STAGE_LIMITS[next.index()],
            STAGE_RESERVES[next.index()],
            source_used,
        ) {
            return false;
        }
        counts.stages[self.stage.index()] -= 1;
        counts.stages[next.index()] += 1;
        let active = counts.sources.get_mut(&self.source).unwrap();
        active.stages[self.stage.index()] -= 1;
        active.stages[next.index()] += 1;
        self.stage = next;
        true
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap();
        counts.total -= 1;
        counts.stages[self.stage.index()] -= 1;
        let active = counts.sources.get_mut(&self.source).unwrap();
        active.total -= 1;
        active.stages[self.stage.index()] -= 1;
        if active.total == 0 {
            counts.sources.remove(&self.source);
        }
    }
}

#[cfg(test)]
#[test]
fn rl003_limits() {
    let now = Instant::now();

    // IPv4-mapped addresses share the IPv4 address budget.
    let limits = Limits::default();
    let mut held = Vec::new();
    for _ in 0..SOURCE {
        held.push(
            limits
                .reserve_at("127.0.0.1".parse().unwrap(), now)
                .unwrap(),
        );
    }
    assert!(
        limits
            .reserve_at("::ffff:127.0.0.1".parse().unwrap(), now)
            .is_none()
    );
    drop(held);

    // Native IPv6 interface identifiers share one /64 budget.
    let limits = Limits::default();
    let mut held = Vec::new();
    for suffix in 1..=SOURCE {
        held.push(
            limits
                .reserve_at(format!("2001:db8:1:2::{suffix}").parse().unwrap(), now)
                .unwrap(),
        );
    }
    assert!(
        limits
            .reserve_at("2001:db8:1:2::ffff".parse().unwrap(), now)
            .is_none()
    );
    held.push(
        limits
            .reserve_at("2001:db8:1:3::1".parse().unwrap(), now)
            .unwrap(),
    );
    drop(held);

    // Released permits remain rate-limited for the bounded rolling window.
    let limits = Limits::default();
    for _ in 0..RATE_BURST {
        drop(
            limits
                .reserve_at("192.0.2.1".parse().unwrap(), now)
                .unwrap(),
        );
    }
    assert!(
        limits
            .reserve_at("192.0.2.1".parse().unwrap(), now)
            .is_none()
    );
    drop(
        limits
            .reserve_at("192.0.2.1".parse().unwrap(), now + RATE_WINDOW)
            .unwrap(),
    );

    // Eight source groups cannot consume an entire stage; an unrelated group can
    // still reach authentication while all attacker permits remain held.
    let limits = Limits::default();
    let mut attackers = Vec::new();
    for group in 1..=8 {
        let ip = IpAddr::from([198, 51, 100, group]);
        for _ in 0..SOURCE {
            let Some(mut permit) = limits.reserve_at(ip, now) else {
                continue;
            };
            assert!(permit.advance(Stage::Hello));
            if permit.advance(Stage::Authentication) {
                attackers.push(permit);
            }
        }
    }
    assert_eq!(attackers.len(), 22);
    let mut legitimate = limits
        .reserve_at("203.0.113.1".parse().unwrap(), now)
        .unwrap();
    assert!(legitimate.advance(Stage::Hello));
    assert!(legitimate.advance(Stage::Authentication));
    attackers.push(legitimate);
    drop(attackers);

    // Distinct groups may use every partition, but never exceed the hard ceiling.
    let limits = Limits::default();
    let mut held = Vec::new();
    for group in 1..=TOTAL {
        let ip = format!("2001:db8:{group:x}::1").parse().unwrap();
        let mut permit = limits.reserve_at(ip, now).unwrap();
        if group <= STAGE_LIMITS[Stage::Authentication.index()] {
            assert!(permit.advance(Stage::Hello));
            assert!(permit.advance(Stage::Authentication));
        } else if group
            <= STAGE_LIMITS[Stage::Authentication.index()] + STAGE_LIMITS[Stage::Hello.index()]
        {
            assert!(permit.advance(Stage::Hello));
        }
        held.push(permit);
    }
    assert!(
        limits
            .reserve_at("2001:db8:ffff::1".parse().unwrap(), now)
            .is_none()
    );
    drop(held);
    let counts = limits.0.lock().unwrap();
    assert_eq!(counts.total, 0);
    assert_eq!(counts.stages, [0; Stage::COUNT]);
    assert!(counts.sources.is_empty());
}
