//! Throughput-driven transmit rate adaptation.
//!
//! The radio reports no per-frame fate (data goes out without ACKs), so the
//! one signal is what the peer's TCP acknowledges: [`Node`](crate::Node)
//! feeds [`RateControl::on_ack`] the bytes a peer newly acknowledged, and
//! [`RateControl::rate_for`] answers with the rate to send at.
//!
//! Measured on one phone towards one Mac, the best rate is neither the
//! highest nor stable from run to run (the Mac's channel schedule shifts),
//! so the controller hill-climbs on measured goodput instead of trusting a
//! table. Per peer, over windows of [`WINDOW_US`]:
//!
//! - A window that acknowledged less than [`MIN_WINDOW_BYTES`] says nothing
//!   (no bulk transfer is running): the rate stays, a probe in progress is
//!   dropped.
//! - Goodput at the current rate feeds a per-rate EWMA. After a rung's
//!   `probe_every` (starting at [`GOOD_WINDOWS`]) good windows in a row,
//!   that rung is probed. The ladder is coarse (OFDM 24, MCS 4, MCS 7 for
//!   HT) because a neighbour of nearly equal speed would otherwise hide
//!   everything above it; a rejected probe is followed by one of the
//!   next rung up, and so on round, not by the same one again.
//! - The first window after any rate switch is skipped (it mostly carries
//!   the old rate's frames). A probe is adopted when two probe windows in
//!   a row reach [`PROBE_GAIN_PCT`]% of the current rate's EWMA, or one
//!   reaches [`PROBE_STRONG_PCT`]%, and rejected at the first window that
//!   reaches neither. A rejected rung doubles its own interval, up to
//!   [`MAX_PROBE_US`].
//! - Goodput under [`COLLAPSE_PCT`]% of the rate's own EWMA for
//!   [`COLLAPSE_WINDOWS`] windows in a row steps one rate down and keeps
//!   the failed rate from being probed for [`COOLDOWN_US`]. The bottom of
//!   the ladder is never left.
//! - A rate's EWMA halves for every [`HALF_LIFE_US`] since it was last
//!   updated, and one older than that at the current rate is reseeded
//!   instead of trusted.
//!
//! Pure and deterministic: the caller supplies time and does the I/O.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::ip::{FlowKey, TcpAck};
use crate::tlv::HtCapabilities;
use crate::{MacAddr, Time, TxRate};

/// Length of one measurement window.
pub const WINDOW_US: u64 = 1_500_000;
/// Acknowledged bytes a window needs to count: below it, no bulk transfer.
pub const MIN_WINDOW_BYTES: u64 = 64 * 1024;
/// Good windows in a row at a rate before the first probe above it.
pub const GOOD_WINDOWS: u32 = 3;
/// A probe is adopted when two probe windows in a row reach this
/// percentage of the current rate's EWMA...
pub const PROBE_GAIN_PCT: u64 = 110;
/// ...or when one reaches this much.
pub const PROBE_STRONG_PCT: u64 = 140;
/// A window at or above this percentage of the EWMA is good.
const GOOD_PCT: u64 = 75;
/// Longest wait between probes after failed ones.
pub const MAX_PROBE_US: u64 = 30_000_000;
/// A window under this percentage of the rate's EWMA is a collapse.
pub const COLLAPSE_PCT: u64 = 50;
/// Collapsed windows in a row that step the rate down.
pub const COLLAPSE_WINDOWS: u32 = 2;
/// How long a rate that collapsed is left alone.
pub const COOLDOWN_US: u64 = 10_000_000;
/// An EWMA halves every this long without an update.
pub const HALF_LIFE_US: u64 = 20_000_000;
/// The EWMA moves 1/2^EWMA_SHIFT of the way to each new window.
const EWMA_SHIFT: u32 = 2;
/// The most one ACK may credit; a bigger jump is a resynchronised flow.
pub const MAX_ACK_STEP: u64 = 8 << 20;
/// TCP flows tracked per peer.
pub const MAX_FLOWS: usize = 64;
/// Rate changes kept for the host to log.
const MAX_CHANGES: usize = 64;

const OFDM_12: TxRate = TxRate::Legacy(24);
const OFDM_24: TxRate = TxRate::Legacy(48);
const OFDM_36: TxRate = TxRate::Legacy(72);

/// The HT rungs above OFDM 24, far enough apart in speed that one cannot
/// hide the next: a ladder of every MCS got stuck behind MCS 3, which runs
/// at nearly OFDM 24's goodput and never beat the adoption margin.
const HT_RUNGS: [u8; 2] = [4, 7];

/// The rates to climb for a peer: with announced HT, 24 Mbit/s then MCS 4
/// and 7 (those the peer receives); without, 12, 24 and 36 Mbit/s.
fn ladder(ht: Option<&HtCapabilities>) -> (Vec<TxRate>, usize) {
    match ht {
        Some(h) => {
            let mut l = alloc::vec![OFDM_24];
            for mcs in HT_RUNGS {
                let r = TxRate::Ht { mcs, sgi: false };
                if r.for_peer(Some(h)) == r {
                    l.push(r);
                }
            }
            (l, 0)
        }
        None => (alloc::vec![OFDM_12, OFDM_24, OFDM_36], 1),
    }
}

/// Why the rate changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A probe of the next rate up began.
    Probe,
    /// The probe did well enough: the new rate is kept.
    Adopt,
    /// The probe did not (or the window was idle): back to the old rate.
    Revert,
    /// The rate collapsed: one step down.
    StepDown,
}

/// One change of the rate in use, for the host to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateChange {
    pub peer: MacAddr,
    pub at: Time,
    pub from: TxRate,
    pub to: TxRate,
    pub reason: Reason,
    /// Goodput of the window that ended, in bytes per second.
    pub window_bps: u64,
    /// The EWMA of the rate that was current before, in bytes per second.
    pub from_ewma_bps: u64,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    /// Bytes per second; 0 when unknown.
    ewma: u64,
    at: Time,
    cool_until: Time,
    /// Good windows at the rung below needed before probing this one: it
    /// doubles each time a probe of it is rejected.
    probe_every: u32,
}

impl Slot {
    fn decayed(&self, now: Time) -> u64 {
        let halvings = now.since(self.at) / HALF_LIFE_US;
        if halvings >= 64 {
            0
        } else {
            self.ewma >> halvings
        }
    }

    fn blend(&mut self, now: Time, bps: u64) {
        let old = self.decayed(now);
        self.ewma = if old == 0 {
            bps
        } else {
            // old + (bps - old) / 4, without going negative.
            old - (old >> EWMA_SHIFT) + (bps >> EWMA_SHIFT)
        };
        self.at = now;
    }

    fn set(&mut self, now: Time, bps: u64) {
        self.ewma = bps;
        self.at = now;
    }
}

struct PeerState {
    ladder: Vec<TxRate>,
    /// What the ladder was built from; a change rebuilds it.
    key: Option<u32>,
    slots: Vec<Slot>,
    cur: usize,
    probing: Option<usize>,
    window_start: Time,
    window_bytes: u64,
    good: u32,
    collapses: u32,
    /// Probe windows so far that reached [`PROBE_GAIN_PCT`].
    probe_hits: u32,
    /// The next window began with a rate switch, so it mostly carries the
    /// old rate's frames in flight: it's skipped.
    settle: bool,
    /// The rung whose probe was last rejected; the next probe is the next
    /// one above it, wrapping to the lowest above the current.
    last_rejected: usize,
    last_bps: u64,
}

impl PeerState {
    fn new(ht: Option<&HtCapabilities>, now: Time) -> PeerState {
        let (ladder, cur) = ladder(ht);
        PeerState {
            slots: alloc::vec![
                Slot {
                    probe_every: GOOD_WINDOWS,
                    ..Slot::default()
                };
                ladder.len()
            ],
            ladder,
            key: ht.map(|h| h.rx_mcs),
            cur,
            probing: None,
            window_start: now,
            window_bytes: 0,
            good: 0,
            collapses: 0,
            probe_hits: 0,
            settle: false,
            last_rejected: 0,
            last_bps: 0,
        }
    }

    /// Forgets probe back-off and the rejection order, after the base rate
    /// moved.
    fn reset_probing(&mut self) {
        for slot in &mut self.slots {
            slot.probe_every = GOOD_WINDOWS;
        }
        self.last_rejected = 0;
        self.probe_hits = 0;
    }

    /// The rung to probe next: of those above the current one, not cooling
    /// down and due, the first after the one last rejected.
    fn pick_probe(&self, now: Time) -> Option<usize> {
        let above: Vec<usize> = (self.cur + 1..self.ladder.len()).collect();
        let start = above
            .iter()
            .position(|&r| r > self.last_rejected)
            .unwrap_or(0);
        (0..above.len())
            .map(|i| above[(start + i) % above.len()])
            .find(|&r| self.slots[r].cool_until <= now && self.good >= self.slots[r].probe_every)
    }

    fn rate(&self) -> TxRate {
        self.ladder[self.probing.unwrap_or(self.cur)]
    }

    /// Closes the window if it's over.
    fn roll(&mut self, peer: MacAddr, now: Time, changes: &mut Vec<RateChange>) {
        let elapsed = now.since(self.window_start);
        if elapsed < WINDOW_US {
            return;
        }
        let (before, base) = (self.rate(), self.ladder[self.cur]);
        let ewma = self.slots[self.cur].decayed(now);
        // A window that ran long had a gap in it (nobody called): its
        // average means nothing.
        let reason = if self.settle {
            self.settle = false;
            None
        } else if elapsed <= 2 * WINDOW_US && self.window_bytes >= MIN_WINDOW_BYTES {
            self.judge(now, self.window_bytes.saturating_mul(1_000_000) / elapsed)
        } else {
            self.probing.take().map(|_| {
                self.probe_hits = 0;
                self.settle = true;
                Reason::Revert
            })
        };
        let bps = self.last_bps;
        self.window_start = now;
        self.window_bytes = 0;
        // Adopting the rate being probed leaves the rate in use as it was;
        // it's reported as the base rate moving up.
        let from = if reason == Some(Reason::Adopt) {
            base
        } else {
            before
        };
        if let Some(reason) =
            reason.filter(|_| reason == Some(Reason::Adopt) || self.rate() != before)
        {
            if changes.len() == MAX_CHANGES {
                changes.remove(0);
            }
            changes.push(RateChange {
                peer,
                at: now,
                from,
                to: self.rate(),
                reason,
                window_bps: bps,
                from_ewma_bps: ewma,
            });
        }
    }

    /// Acts on a window that carried a transfer, at `bps` bytes per second.
    fn judge(&mut self, now: Time, bps: u64) -> Option<Reason> {
        self.last_bps = bps;
        let cur = self.cur;
        if let Some(p) = self.probing {
            let base = self.slots[cur].decayed(now);
            let strong = bps.saturating_mul(100) >= base.saturating_mul(PROBE_STRONG_PCT);
            let gain = bps.saturating_mul(100) >= base.saturating_mul(PROBE_GAIN_PCT);
            if strong || (gain && self.probe_hits >= 1) {
                self.probing = None;
                self.cur = p;
                self.slots[p].set(now, bps);
                self.good = 0;
                self.collapses = 0;
                self.reset_probing();
                return Some(Reason::Adopt);
            }
            if gain {
                // Promising, but once could be noise: one more window.
                self.probe_hits = 1;
                return None;
            }
            self.probing = None;
            self.probe_hits = 0;
            self.settle = true;
            self.good = 0;
            self.slots[p].blend(now, bps);
            let max = (MAX_PROBE_US / WINDOW_US) as u32;
            self.slots[p].probe_every = (self.slots[p].probe_every * 2).min(max);
            self.last_rejected = p;
            return Some(Reason::Revert);
        }
        let base = self.slots[cur].decayed(now);
        if base == 0 || now.since(self.slots[cur].at) >= HALF_LIFE_US {
            // Nothing trustworthy to compare with: take this as the start.
            self.slots[cur].set(now, bps);
            self.good += 1;
            return None;
        }
        if bps.saturating_mul(100) < base.saturating_mul(COLLAPSE_PCT) {
            self.good = 0;
            self.collapses += 1;
            if self.collapses < COLLAPSE_WINDOWS {
                return None;
            }
            self.collapses = 0;
            if cur == 0 {
                self.slots[0].set(now, bps);
                return None;
            }
            self.slots[cur].ewma = 0;
            self.slots[cur].cool_until = now.plus(COOLDOWN_US);
            self.cur = cur - 1;
            self.settle = true;
            self.reset_probing();
            return Some(Reason::StepDown);
        }
        self.collapses = 0;
        self.slots[cur].blend(now, bps);
        self.good = if bps.saturating_mul(100) >= base.saturating_mul(GOOD_PCT) {
            self.good + 1
        } else {
            0
        };
        if let Some(next) = self.pick_probe(now) {
            self.probing = Some(next);
            self.good = 0;
            self.probe_hits = 0;
            self.settle = true;
            return Some(Reason::Probe);
        }
        None
    }
}

/// Per-peer rate adaptation.
#[derive(Default)]
pub struct RateControl {
    peers: BTreeMap<MacAddr, PeerState>,
    changes: Vec<RateChange>,
}

impl RateControl {
    pub fn new() -> RateControl {
        RateControl::default()
    }

    /// `acked_bytes` newly acknowledged by `peer` at `now`. Ignored until a
    /// frame has been sent to it.
    pub fn on_ack(&mut self, peer: MacAddr, now: Time, acked_bytes: u64) {
        if let Some(st) = self.peers.get_mut(&peer) {
            st.roll(peer, now, &mut self.changes);
            st.window_bytes = st.window_bytes.saturating_add(acked_bytes);
        }
    }

    /// The rate for the next unicast data frame to `peer`, which announced
    /// `ht` (or nothing).
    pub fn rate_for(&mut self, peer: MacAddr, ht: Option<&HtCapabilities>, now: Time) -> TxRate {
        use alloc::collections::btree_map::Entry;
        let key = ht.map(|h| h.rx_mcs);
        let st = match self.peers.entry(peer) {
            Entry::Occupied(mut e) => {
                if e.get().key != key {
                    e.insert(PeerState::new(ht, now));
                }
                e.into_mut()
            }
            Entry::Vacant(e) => e.insert(PeerState::new(ht, now)),
        };
        st.roll(peer, now, &mut self.changes);
        st.rate()
    }

    /// Drops what's known of `peer`.
    pub fn forget(&mut self, peer: MacAddr) {
        self.peers.remove(&peer);
    }

    /// The rate in use towards `peer` (a probe's, while one runs).
    pub fn current(&self, peer: MacAddr) -> Option<TxRate> {
        self.peers.get(&peer).map(PeerState::rate)
    }

    /// The EWMA of goodput at `peer`'s current base rate, in bytes per
    /// second, once a transfer has been measured.
    pub fn goodput(&self, peer: MacAddr) -> Option<u64> {
        let st = self.peers.get(&peer)?;
        Some(st.slots[st.cur].ewma).filter(|&g| g > 0)
    }

    /// Goodput of the last window that carried a transfer, bytes per second.
    pub fn last_window(&self, peer: MacAddr) -> Option<u64> {
        let st = self.peers.get(&peer)?;
        Some(st.last_bps).filter(|&g| g > 0)
    }

    /// Each rung's EWMA at `now`, in bytes per second (0 when unknown).
    pub fn ewma_table(&self, peer: MacAddr, now: Time) -> Vec<(TxRate, u64)> {
        self.peers.get(&peer).map_or_else(Vec::new, |st| {
            st.ladder
                .iter()
                .zip(&st.slots)
                .map(|(r, s)| (*r, s.decayed(now)))
                .collect()
        })
    }

    /// Takes the rate changes since the last call.
    pub fn take_changes(&mut self) -> Vec<RateChange> {
        core::mem::take(&mut self.changes)
    }
}

/// One TCP flow's highest acknowledgment seen.
struct Flow {
    key: FlowKey,
    ack: u32,
    seen: Time,
}

/// A peer's TCP flows and how far each has been acknowledged, which turns
/// ACK numbers into newly acknowledged bytes.
#[derive(Default)]
pub struct AckTracker {
    flows: Vec<Flow>,
}

impl AckTracker {
    pub fn new() -> AckTracker {
        AckTracker::default()
    }

    /// Bytes `a` newly acknowledges on its flow. A flow's first ACK, a
    /// SYN's (which only sets the baseline), a duplicate or older one and
    /// a jump past [`MAX_ACK_STEP`] credit nothing. Sequence numbers wrap.
    pub fn observe(&mut self, now: Time, a: &TcpAck) -> u64 {
        if let Some(f) = self.flows.iter_mut().find(|f| f.key == a.flow) {
            f.seen = now;
            if a.syn {
                f.ack = a.ack;
                return 0;
            }
            let step = a.ack.wrapping_sub(f.ack);
            if step == 0 || step >= 1 << 31 {
                return 0;
            }
            f.ack = a.ack;
            return if u64::from(step) <= MAX_ACK_STEP {
                u64::from(step)
            } else {
                0
            };
        }
        if self.flows.len() >= MAX_FLOWS
            && let Some(i) = (0..self.flows.len()).min_by_key(|&i| self.flows[i].seen)
        {
            self.flows.swap_remove(i);
        }
        self.flows.push(Flow {
            key: a.flow,
            ack: a.ack,
            seen: now,
        });
        0
    }

    /// Flows tracked.
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: MacAddr = MacAddr([0x86, 0x08, 0x04, 0x8a, 0x2b, 0xf4]);
    const S: u64 = 1_000_000;

    fn ht() -> HtCapabilities {
        HtCapabilities::ONE_STREAM
    }

    fn mcs(n: u8) -> TxRate {
        TxRate::Ht { mcs: n, sgi: false }
    }

    /// Runs a transfer for `secs` over a link whose goodput in bytes per
    /// second is `link(rate, t)`, one 100 ms step at a time.
    fn run(
        rc: &mut RateControl,
        ht: Option<&HtCapabilities>,
        t: &mut Time,
        secs: u64,
        mut link: impl FnMut(TxRate, Time) -> u64,
    ) {
        for _ in 0..secs * 10 {
            let rate = rc.rate_for(PEER, ht, *t);
            *t = t.plus(S / 10);
            rc.on_ack(PEER, *t, link(rate, *t) / 10);
        }
    }

    /// A link where MCS 4 is no faster than OFDM 24 and MCS 7 is 1.5x.
    fn phone(rate: TxRate) -> u64 {
        match rate {
            TxRate::Legacy(48) => 400_000,
            TxRate::Ht { mcs: 4, .. } => 420_000,
            TxRate::Ht { mcs: 7, .. } => 600_000,
            _ => 100_000,
        }
    }

    /// Cheap deterministic noise: 100 minus up to `spread` percent, steady
    /// for a tenth of a second.
    fn noise(t: Time, spread: u64) -> u64 {
        let x = (t.0 / 100_000).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        100 - (x >> 40) % (spread + 1)
    }

    /// The same, one draw per window: what a probe window really sees.
    fn window_noise(t: Time, spread: u64) -> u64 {
        let x = (t.0 / WINDOW_US + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        100 - (x >> 40) % (spread + 1)
    }

    #[test]
    fn starts_at_ofdm_24_for_ht_peers_and_12_to_36_without() {
        let mut rc = RateControl::new();
        assert_eq!(rc.rate_for(PEER, Some(&ht()), Time(S)), TxRate::Legacy(48));
        let other = MacAddr([2, 0, 0, 0, 0, 9]);
        assert_eq!(rc.rate_for(other, None, Time(S)), TxRate::Legacy(48));
        let (l, start) = ladder(None);
        assert_eq!((l, start), (alloc::vec![OFDM_12, OFDM_24, OFDM_36], 1));
        let (l, start) = ladder(Some(&ht()));
        assert_eq!(l, [OFDM_24, mcs(4), mcs(7)]);
        assert_eq!(start, 0);
        // A peer that receives only MCS 0-4 gets a shorter ladder.
        let low = HtCapabilities {
            rx_mcs: 0x1f,
            ..ht()
        };
        assert_eq!(ladder(Some(&low)).0, [OFDM_24, mcs(4)]);
        let only7 = HtCapabilities {
            rx_mcs: 0x80,
            ..ht()
        };
        assert_eq!(ladder(Some(&only7)).0, [OFDM_24, mcs(7)]);
        let none = HtCapabilities {
            rx_mcs: 0x0f,
            ..ht()
        };
        assert_eq!(ladder(Some(&none)).0, [OFDM_24]);
    }

    fn count(ch: &[RateChange], reason: Reason) -> usize {
        ch.iter().filter(|c| c.reason == reason).count()
    }

    #[test]
    fn reaches_mcs7_past_a_neighbour_of_equal_speed() {
        for spread in [0, 15, 30] {
            let mut rc = RateControl::new();
            let mut t = Time(S);
            let h = ht();
            run(&mut rc, Some(&h), &mut t, 120, |r, t| {
                phone(r) * window_noise(t, spread) / 100
            });
            assert_eq!(rc.current(PEER), Some(mcs(7)), "spread {spread}");
            let ch = rc.take_changes();
            assert!(
                ch.iter()
                    .any(|c| c.reason == Reason::Adopt && c.to == mcs(7)),
                "spread {spread}"
            );
            assert_eq!(count(&ch, Reason::StepDown), 0, "spread {spread}");
        }
    }

    #[test]
    fn a_modest_gain_needs_two_windows_in_a_row() {
        // MCS 7 at 1.2x: below the single-window bar, above the pair's.
        let link = |r: TxRate, _: Time| match r {
            TxRate::Ht { mcs: 7, .. } => 480_000,
            _ => 400_000,
        };
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 60, link);
        assert_eq!(rc.current(PEER), Some(mcs(7)));
        // The probe lasts the skipped window and two measured ones.
        let ch = rc.take_changes();
        let probe = ch
            .iter()
            .find(|c| c.to == mcs(7) && c.reason == Reason::Probe)
            .unwrap();
        let adopt = ch
            .iter()
            .find(|c| c.reason == Reason::Adopt && c.to == mcs(7))
            .unwrap();
        assert!(adopt.at.since(probe.at) >= 3 * WINDOW_US);
    }

    #[test]
    fn a_rejected_probe_is_followed_by_the_next_rung_up() {
        // Neither rung helps.
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 40, |_, _| 400_000);
        let ch = rc.take_changes();
        let probed: Vec<TxRate> = ch
            .iter()
            .filter(|c| c.reason == Reason::Probe)
            .map(|c| c.to)
            .collect();
        assert_eq!(&probed[..2], [mcs(4), mcs(7)]);
        // A reject comes after the skipped window and one measured one.
        let p = ch.iter().find(|c| c.reason == Reason::Probe).unwrap();
        let r = ch.iter().find(|c| c.reason == Reason::Revert).unwrap();
        assert!(r.at.since(p.at) >= 2 * WINDOW_US);
        assert!(rc.current(PEER).is_some());
    }

    #[test]
    fn rungs_that_are_all_alike_leave_it_at_24_without_churn() {
        for spread in [0, 10, 20] {
            let mut rc = RateControl::new();
            let mut t = Time(S);
            let h = ht();
            run(&mut rc, Some(&h), &mut t, 180, |_, t| {
                400_000 * window_noise(t, spread) / 100
            });
            let ch = rc.take_changes();
            // Back-off spaces the probes out: a few, not one per cycle.
            let probes = count(&ch, Reason::Probe);
            assert!(probes <= 14, "spread {spread}: {probes} probes");
            assert_eq!(count(&ch, Reason::Adopt), 0, "spread {spread}");
            assert_eq!(count(&ch, Reason::StepDown), 0, "spread {spread}");
        }
    }

    #[test]
    fn heavy_noise_on_alike_rungs_may_move_but_does_not_thrash() {
        // Goodput swinging 60-100% window to window: a lucky pair of
        // windows can adopt an equal rung, which costs nothing, but the
        // controller must not churn.
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 180, |_, t| {
            400_000 * window_noise(t, 40) / 100
        });
        let ch = rc.take_changes();
        assert!(ch.len() <= 30, "{} changes", ch.len());
    }

    #[test]
    fn faster_rungs_that_deliver_less_are_not_kept() {
        let link = |r: TxRate, t: Time| match r {
            TxRate::Legacy(48) => 400_000,
            _ => 150_000,
        } * noise(t, 10)
            / 100;
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 120, link);
        let ch = rc.take_changes();
        assert_eq!(count(&ch, Reason::Adopt), 0);
        assert_eq!(count(&ch, Reason::StepDown), 0);
        assert!(count(&ch, Reason::Probe) <= 12);
        assert!(rc.goodput(PEER).unwrap() > 350_000);
    }

    #[test]
    fn a_top_rate_that_collapses_steps_down_and_does_not_oscillate() {
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        // MCS 7 stops delivering after 60 s.
        let link = |r: TxRate, t: Time| match r {
            TxRate::Ht { mcs: 7, .. } if t.0 > 60 * S => 100_000,
            r => phone(r) * noise(t, 10) / 100,
        };
        run(&mut rc, Some(&h), &mut t, 60, link);
        assert_eq!(rc.current(PEER), Some(mcs(7)));
        rc.take_changes();
        run(&mut rc, Some(&h), &mut t, 90, link);
        let ch = rc.take_changes();
        let down: Vec<_> = ch.iter().filter(|c| c.reason == Reason::StepDown).collect();
        assert_eq!(down.len(), 1, "{ch:?}");
        assert_eq!((down[0].from, down[0].to), (mcs(7), mcs(4)));
        assert_eq!(count(&ch, Reason::Adopt), 0, "{ch:?}");
        // Retries of MCS 7 are few and spaced out.
        let retries = ch
            .iter()
            .filter(|c| c.reason == Reason::Probe && c.to == mcs(7))
            .count();
        assert!(retries <= 4, "{retries}");
        assert!(ch.len() <= 14, "{} changes: {ch:?}", ch.len());
    }

    #[test]
    fn a_collapse_to_the_bottom_rate_stays_there() {
        // Everything above OFDM 24 fails after 30 s, OFDM 24 itself drops.
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 30, |r, _| phone(r));
        run(&mut rc, Some(&h), &mut t, 60, |r, _| match r {
            TxRate::Legacy(48) => 250_000,
            _ => 100_000,
        });
        let ch = rc.take_changes();
        assert_eq!(
            rc.current(PEER)
                .map(|r| r == OFDM_24 || r == mcs(4) || r == mcs(7)),
            Some(true)
        );
        assert!(rc.goodput(PEER).unwrap() <= 260_000);
        assert!(count(&ch, Reason::StepDown) >= 1);
    }

    #[test]
    fn never_goes_below_the_bottom_of_the_ladder() {
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 20, |_, _| 400_000);
        run(&mut rc, Some(&h), &mut t, 60, |_, _| 30_000);
        // 30 KB/s is under the 64 KiB per 1.5 s floor: idle, not collapse.
        assert_eq!(rc.current(PEER), Some(OFDM_24));
        // A collapse to a still-measurable rate at the bottom stays there.
        run(&mut rc, Some(&h), &mut t, 20, |_, _| 400_000);
        run(&mut rc, Some(&h), &mut t, 20, |_, _| 100_000);
        assert_eq!(rc.current(PEER), Some(OFDM_24));
        let mut rc = RateControl::new();
        let mut t = Time(S);
        run(&mut rc, None, &mut t, 20, |_, _| 300_000);
        run(&mut rc, None, &mut t, 40, |r, _| {
            if r == OFDM_12 { 100_000 } else { 60_000 }
        });
        assert_eq!(rc.current(PEER), Some(OFDM_12));
    }

    #[test]
    fn idle_traffic_changes_nothing() {
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 30, |r, _| phone(r));
        let before = rc.current(PEER);
        rc.take_changes();
        // Trickles and gaps: acks well under the floor, then silence.
        run(&mut rc, Some(&h), &mut t, 60, |_, _| 5_000);
        t = t.plus(120 * S);
        assert_eq!(rc.rate_for(PEER, Some(&h), t), before.unwrap_or(OFDM_24));
        assert!(rc.take_changes().iter().all(|c| c.reason == Reason::Revert));
    }

    #[test]
    fn a_fresh_peer_with_no_traffic_stays_at_the_start() {
        let mut rc = RateControl::new();
        let h = ht();
        for i in 0..100 {
            assert_eq!(rc.rate_for(PEER, Some(&h), Time(S + i * S)), OFDM_24);
        }
        assert!(rc.take_changes().is_empty());
        assert_eq!(rc.goodput(PEER), None);
    }

    #[test]
    fn a_non_ht_peer_climbs_only_the_legacy_ladder() {
        let mut rc = RateControl::new();
        let mut t = Time(S);
        run(&mut rc, None, &mut t, 100, |r, _| match r {
            TxRate::Legacy(72) => 500_000,
            TxRate::Legacy(48) => 400_000,
            _ => 200_000,
        });
        assert_eq!(rc.current(PEER), Some(OFDM_36));
        assert!(rc.take_changes().iter().all(|c| matches!(
            c.to,
            TxRate::Legacy(24) | TxRate::Legacy(48) | TxRate::Legacy(72)
        )));
    }

    #[test]
    fn an_idle_probe_is_dropped_not_adopted() {
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 8, |_, _| 400_000);
        // Whatever is probing now ends with the transfer.
        run(&mut rc, Some(&h), &mut t, 10, |_, _| 0);
        let cur = rc.current(PEER).unwrap();
        assert!(rc.goodput(PEER).is_some());
        assert!(cur == OFDM_24 || cur == mcs(3));
    }

    #[test]
    fn forgetting_a_peer_resets_it() {
        let mut rc = RateControl::new();
        let mut t = Time(S);
        let h = ht();
        run(&mut rc, Some(&h), &mut t, 60, |r, _| phone(r));
        assert_ne!(rc.current(PEER), Some(OFDM_24));
        rc.forget(PEER);
        assert_eq!(rc.current(PEER), None);
        assert_eq!(rc.rate_for(PEER, Some(&h), t), OFDM_24);
    }

    fn ack(sport: u16, ack: u32, syn: bool) -> TcpAck {
        TcpAck {
            flow: FlowKey::new([1; 16], [2; 16], sport, 8770),
            ack,
            syn,
        }
    }

    #[test]
    fn ack_numbers_become_bytes_across_wraparound() {
        let mut t = AckTracker::new();
        let now = Time(S);
        assert_eq!(
            t.observe(now, &ack(1, u32::MAX - 999, false)),
            0,
            "baseline"
        );
        assert_eq!(t.observe(now, &ack(1, u32::MAX - 499, false)), 500);
        // Across the wrap: MAX-499 -> 1500 is 2000 bytes.
        assert_eq!(t.observe(now, &ack(1, 1500, false)), 2000);
        // Duplicate and older (even across the wrap) credit nothing.
        assert_eq!(t.observe(now, &ack(1, 1500, false)), 0);
        assert_eq!(t.observe(now, &ack(1, 1000, false)), 0);
        assert_eq!(t.observe(now, &ack(1, u32::MAX - 10, false)), 0);
        assert_eq!(t.observe(now, &ack(1, 2500, false)), 1000);
        // An absurd jump is a resync, not goodput; the next ACK counts again.
        assert_eq!(t.observe(now, &ack(1, 2500 + (1 << 30), false)), 0);
        assert_eq!(t.observe(now, &ack(1, 3500 + (1 << 30), false)), 1000);
    }

    #[test]
    fn syns_only_set_the_baseline() {
        let mut t = AckTracker::new();
        let now = Time(S);
        assert_eq!(t.observe(now, &ack(1, 100, true)), 0);
        assert_eq!(t.observe(now, &ack(1, 101, false)), 1);
        // The ports reused: a new handshake rebases instead of crediting.
        assert_eq!(t.observe(now, &ack(1, 5_000_000, true)), 0);
        assert_eq!(t.observe(now, &ack(1, 5_001_000, false)), 1000);
        // Flows are separate.
        assert_eq!(t.observe(now, &ack(2, 7, false)), 0);
        assert_eq!(t.observe(now, &ack(1, 5_002_000, false)), 1000);
    }

    #[test]
    fn the_flow_table_is_bounded_and_drops_the_idlest() {
        let mut t = AckTracker::new();
        for i in 0..MAX_FLOWS as u16 {
            t.observe(Time(S + i as u64), &ack(i, 1000, false));
        }
        assert_eq!(t.len(), MAX_FLOWS);
        // Flow 0 is the idlest; flow 1 is refreshed, so it survives.
        t.observe(Time(10 * S), &ack(1, 1100, false));
        for i in 0..200u16 {
            t.observe(Time(11 * S + i as u64), &ack(1000 + i, 1000, false));
            assert!(t.len() <= MAX_FLOWS);
        }
        assert_eq!(t.len(), MAX_FLOWS);
        // The refreshed flow was newer than the 64 originals' stamps but
        // older than the new ones, so it went too: its next ACK baselines.
        let mut u = AckTracker::new();
        for i in 0..MAX_FLOWS as u16 {
            u.observe(Time(S + i as u64), &ack(i, 1000, false));
        }
        u.observe(Time(10 * S), &ack(7, 1100, false)); // refresh 7
        u.observe(Time(11 * S), &ack(900, 1, false)); // evicts flow 0
        assert_eq!(u.observe(Time(12 * S), &ack(7, 1200, false)), 100);
        assert_eq!(u.observe(Time(12 * S), &ack(0, 2000, false)), 0, "evicted");
    }
}
