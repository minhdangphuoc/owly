//! [`Node`]: an AWDL node as a state machine driven by explicit time.
//!
//! It runs what legacy's daemon ran on its event loop: a
//! PSF every 110 TU and a MIF in the middle of every slot, the peer table
//! swept and the election run every second, the channel sequence derived
//! from the sync master's, and data sent only in the slots a peer shares
//! with us, clear of the slot edges. Beyond legacy it holds a peer's TCP SYN
//! until the peer is valid, and sends each valid peer an ICMPv6 echo now
//! and then.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::channel::{Channel, Encoding, SLOTS, Sequence};
use crate::election::{Election, Ranking};
use crate::frame::{self, Frame, Received};
use crate::ip::Ipv6Packet;
use crate::peer::{Peer, PeerInfo};
use crate::rate::TxRate;
use crate::rate_control::{AckTracker, RateChange, RateControl};
use crate::sync::{Clock, MULTICAST_GUARD_US, SLOT_US, UNICAST_GUARD_US};
use crate::tlv::{self, Advert, HtCapabilities, Own};
use crate::{MacAddr, TU, Time};

/// What a node is given.
#[derive(Debug)]
pub enum Input<'a> {
    /// A frame the radio received at `rx_time`, from its 802.11 MAC header
    /// on, without FCS, with its signal strength if the radio reports it.
    Frame {
        rx_time: Time,
        rssi: Option<i8>,
        bytes: &'a [u8],
    },
    /// The timer the node last asked for expired; or just the time now.
    Timer(Time),
    /// A packet the IP stack wants sent.
    Outbound { now: Time, packet: Ipv6Packet },
    /// Off-channel visit state reported by the radio driver (`on_channel`:
    /// `Some(ch)` on arrival, `None` when back on the home channel).
    RadioChannel {
        now: Time,
        on_channel: Option<Channel>,
        disabled: bool,
    },
}

/// What a node asks of its host, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send `frame` now. `at` is the time the node decided to, from the
    /// input it was handling.
    Transmit { at: Time, frame: Frame },
    /// Ask the radio to visit `channel` for `dwell_ms` milliseconds now.
    Visit { channel: Channel, dwell_ms: u16 },
    /// Call back with [`Input::Timer`] at this time, replacing any timer
    /// asked for before. Every input's actions end with one.
    ArmTimer(Time),
    /// A peer turned valid: give it a neighbour entry (NET-2), before the
    /// packets that follow.
    PeerUp(PeerInfo),
    /// A valid peer went quiet and was dropped.
    PeerDown(MacAddr),
    /// Hand this packet to the IP stack.
    Deliver(Ipv6Packet),
}

/// How a radio is present on AWDL: its home channel, and how it advertises or hops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioConstraints {
    pub channel: Channel,
    pub presence: Presence,
}

/// How the radio's channel relates to the slots it advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// The radio stays on `channel`, which it shares with something else
    /// (an AP), and advertises the master's slots on it and no others
    /// (AWDL-12). It ranks masters by counter first, as legacy did in shared
    /// mode.
    Share,
    /// The radio stays on `channel` and has it to itself: it advertises it
    /// in every slot (AWDL-12), sends multicast in any slot and unicast in
    /// every slot a peer is there. It ranks masters by metric first, as Apple
    /// devices do (AWDL-9), so it can impose its schedule.
    Fixed,
    /// The station stays associated on `channel` (e.g. 36) and visits a social
    /// channel (default `Channel`, e.g. 44) during the sync master's AW slots.
    Visit(Channel),
}

impl Presence {
    /// How a radio present this way ranks masters.
    pub const fn ranking(self) -> Ranking {
        match self {
            Presence::Share | Presence::Visit(_) => Ranking::CounterFirst,
            Presence::Fixed => Ranking::MetricFirst,
        }
    }
}

/// A node's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The AWDL address (AWDL-2).
    pub addr: MacAddr,
    /// The host name for the ARPA TLV.
    pub name: String,
    pub radio: RadioConstraints,
    /// The data rate towards peers that receive it (see [`TxRate::for_peer`]).
    pub rate: TxRate,
    /// Choose the unicast data rate per peer from the throughput its TCP
    /// acknowledgments show ([`RateControl`]), instead of sending at
    /// `rate`. Action frames and multicast stay at the basic rate. Off by
    /// default.
    pub adaptive_rate: bool,
    /// Send unicast data once, without waiting for an ACK. On by default
    /// for [`Presence::Fixed`], as legacy sent on every fixed radio (patch
    /// `owl-05`): a peer visits our channel for a slot or two, and a frame
    /// the hardware retries past the visit (15 times over 75-140 ms on an
    /// AX201) holds up every frame behind it. Lost, it costs a TCP
    /// retransmission instead.
    pub no_ack: bool,
    /// Accept a peer's Block Ack session (AWDL-15).
    pub accept_addba: bool,
    /// Send unicast packets to one peer as A-MSDUs, up to the peer's limit.
    pub amsdu: bool,
    /// The largest frame the radio takes, MAC header included.
    pub max_frame: usize,
    /// Peers heard more weakly than this, in dBm, aren't taken on; known
    /// ones are kept down to 5 dB below. `None` takes any.
    pub rssi_threshold: Option<i8>,
    /// Send each valid peer an ICMPv6 echo every few seconds.
    pub neighbour_echo: bool,
    /// Most peers tracked: [`MAX_PEERS`] by default.
    pub max_peers: usize,
    /// Send each broadcast or multicast frame as one unicast copy per peer,
    /// for radios whose firmware never sends group frames from an ad-hoc
    /// cell and resets when its queue stalls (Intel 8265).
    pub unicast_groups: bool,
}

impl Config {
    /// Legacy's defaults.
    pub fn new(addr: MacAddr, name: &str, radio: RadioConstraints) -> Config {
        let no_ack = radio.presence == Presence::Fixed;
        Config {
            addr,
            name: name.into(),
            radio,
            rate: TxRate::BASIC,
            adaptive_rate: false,
            no_ack,
            accept_addba: false,
            amsdu: false,
            max_frame: 2304,
            rssi_threshold: Some(-65),
            neighbour_echo: true,
            max_peers: MAX_PEERS,
            unicast_groups: false,
        }
    }
}

/// Counters, for diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_action: u64,
    pub rx_data: u64,
    pub rx_malformed: u64,
    pub tx_action: u64,
    pub tx_unicast: u64,
    pub tx_multicast: u64,
    pub tx_amsdu: u64,
    pub delivered: u64,
    pub dropped_no_peer: u64,
    pub dropped_queue_full: u64,
    pub dropped_expired: u64,
    pub syn_held: u64,
    pub syn_released: u64,
    pub no_overlap: u64,
    pub peers_evicted: u64,
}

/// Announced in the Version TLV: macOS, as legacy announced.
const DEVCLASS: u8 = tlv::devclass::MACOS;
/// What the HT Capabilities TLV announces.
const HT: HtCapabilities = HtCapabilities::ONE_STREAM;
/// PSFs every 110 TU (§3.2).
const PSF_INTERVAL_TU: u16 = 110;
/// Peers unheard for this long are dropped: 5 s, as legacy patch `owl-07`
/// raised it from 2, since a busy iPhone can miss several of our slots in a
/// row.
const PEER_TIMEOUT_US: u64 = 5_000_000;
/// Off-channel visits see fewer MIFs, so allow a longer quiet window before dropping a peer.
const VISIT_PEER_TIMEOUT_US: u64 = 30_000_000;
/// How often the peer table is swept and the election run.
const TICK_US: u64 = 1_000_000;
/// How often each valid peer gets an ICMPv6 echo.
const ECHO_US: u64 = 3_000_000;
/// The echoes' identifier and payload.
const ECHO_ID: u16 = 0x4f77;
const ECHO_PAYLOAD: &[u8] = b"owly";
/// Packets waiting longer than this for their slot are dropped.
const PACKET_EXPIRY_US: u64 = 2_000_000;
/// A held SYN waits this long for its peer to turn valid.
const SYN_HOLD_US: u64 = 2_000_000;
/// Unicast packets waiting for their peer's slot at most. Beyond it the
/// oldest is dropped, so a host should stop handing in packets while
/// [`Node::backlog`] is this long, as legacy stopped reading `awdl0`.
pub const UNICAST_QUEUE: usize = 128;
/// Multicast packets waiting at most, as many as legacy kept.
const MULTICAST_QUEUE: usize = 16;
const HELD_SYNS: usize = 128;
/// Most peers tracked by default. A new one beyond this takes the place of
/// the peer heard from longest ago, so spoofed peers can't lock a real one
/// out: a real peer is heard every few hundred milliseconds, and keeping
/// hundreds of fakes fresher than that takes more airtime than the channel
/// has (SEC-11).
pub const MAX_PEERS: usize = 512;
/// Frames sent for one input at most; the rest follow half a millisecond
/// later, so the host's queue isn't flooded.
const BURST: usize = 64;
const BURST_PAUSE_US: u64 = 500;
/// The most packets in one A-MSDU.
const AMSDU_PACKETS: usize = 8;
/// What a peer that announces no HT capabilities is assumed to take.
const AMSDU_DEFAULT_MAX: usize = 3839;
/// Lead time before a visited slot starts so the kernel ROC grant lands on time.
const VISIT_LEAD_US: u64 = 18_000;
/// Initial stay on the home channel before starting off-channel discovery hops.
const VISIT_INITIAL_HOME_WAIT_US: u64 = 2_500_000;
/// Discovery sweep period when no peer on a social channel is synced yet (coprime with 1048.6 ms).
const VISIT_DISCOVERY_US: u64 = 350_000;
const VISIT_DISCOVERY_DWELL_MS: u16 = 80;
const VISIT_MIN_REQ_GAP_US: u64 = 150_000;

struct Queued {
    packet: Ipv6Packet,
    at: Time,
}

/// An AWDL node.
pub struct Node {
    cfg: Config,
    clock: Clock,
    election: Election,
    sequence: Sequence,
    peers: BTreeMap<MacAddr, Peer>,
    rates: RateControl,
    acks: BTreeMap<MacAddr, AckTracker>,
    unicast: VecDeque<Queued>,
    multicast: VecDeque<Queued>,
    held: VecDeque<Queued>,
    seq: u16,
    awdl_seq: u16,
    echo_seq: u16,
    next_psf: Time,
    next_mif: Time,
    next_tick: Time,
    next_echo: Time,
    /// Set when a burst was cut short.
    resume: Option<Time>,
    /// The sync master and its channel, while its sequence has no slot on
    /// ours (a shared radio).
    no_overlap: Option<(MacAddr, u8)>,
    /// Off-channel hopping state for [`Presence::Visit`].
    active_visit_ch: Channel,
    visit_windows: [(u8, u8); 2],
    home_synced: bool,
    radio_on: Option<Channel>,
    visit_until: Option<Time>,
    visit_hard_end: Option<Time>,
    last_visit_req: Option<Time>,
    next_disc_visit: Time,
    disc_step: u8,
    pending_dwell_ms: u16,
    visit_disabled: bool,
    stats: Stats,
}

fn default_visit_sequence(ch: Channel) -> Sequence {
    let mut s = Sequence::empty(Encoding::OpClass);
    let slot = ch.slot();
    s.slots[0] = slot;
    s.slots[1] = slot;
    s.slots[9] = slot;
    s.slots[10] = slot;
    s
}

/// Picks up to two `1..=2`-slot windows on a social channel from `theirs`, separated by >= 3 slots.
fn pick_visit_windows(theirs: &Sequence, preferred: Channel, home: u8) -> (Channel, Sequence, [(u8, u8); 2]) {
    let mut order = [preferred.0, 44, 149, 6];
    // Prefer a social channel that carries multicast slot 0 or 10 if preferred has none in `theirs`.
    if theirs.count(preferred.0) == 0 {
        for cand in [44u8, 149, 6] {
            if cand != home && (theirs.channel(0) == cand || theirs.channel(10) == cand) {
                order[0] = cand;
                break;
            }
        }
    }
    let mut chosen = 0u8;
    for c in order {
        if c != 0 && c != home && matches!(c, 6 | 44 | 149) && theirs.count(c) > 0 {
            chosen = c;
            break;
        }
    }
    if chosen == 0 {
        if home != 0 && theirs.count(home) > 0 {
            return (preferred, theirs.intersect(home).0, [(0, 0); 2]);
        }
        return (preferred, default_visit_sequence(preferred), [(0, 0); 2]);
    }
    // Extract 1..=2-slot chunks on `chosen`, preferring chunks that cover slot 0 or 10.
    let mut cands: Vec<(u8, u8, bool)> = Vec::new();
    let mut i = 0usize;
    while i < SLOTS {
        if theirs.channel(i) != chosen {
            i += 1;
            continue;
        }
        let len = if i + 1 < SLOTS && theirs.channel(i + 1) == chosen { 2 } else { 1 };
        let mcast = (i..i + len).any(|s| s == 0 || s == 10);
        cands.push((i as u8, len as u8, mcast));
        i += len;
    }
    cands.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)).then_with(|| a.0.cmp(&b.0)));

    let well_spaced = |a: (u8, u8), b: (u8, u8)| -> bool {
        let a_end = a.0 + a.1;
        let b_end = b.0 + b.1;
        let gap1 = (b.0 as usize + SLOTS).saturating_sub(a_end as usize) % SLOTS;
        let gap2 = (a.0 as usize + SLOTS).saturating_sub(b_end as usize) % SLOTS;
        a.0 != b.0 && gap1 >= 3 && gap2 >= 3
    };

    let mut wins = [(0u8, 0u8); 2];
    if let Some(&(s0, l0, _)) = cands.first() {
        wins[0] = (s0, l0);
        for &(s1, l1, _) in cands.iter().skip(1) {
            if well_spaced(wins[0], (s1, l1)) {
                wins[1] = (s1, l1);
                break;
            }
        }
    }
    let mut ours = Sequence::empty(theirs.encoding);
    for &(start, len) in &wins {
        for off in 0..len {
            let idx = (start + off) as usize % SLOTS;
            ours.slots[idx] = theirs.slots[idx];
        }
    }
    (Channel(chosen), ours, wins)
}

impl Node {
    pub fn new(cfg: Config, now: Time) -> Node {
        let clock = Clock::new(now);
        let sequence = Sequence::fixed(cfg.radio.channel);
        let active_visit_ch = cfg.radio.channel;
        Node {
            election: Election::own(cfg.addr),
            sequence,
            next_psf: now.plus(PSF_INTERVAL_TU as u64 * TU),
            next_mif: now,
            next_tick: now.plus(TICK_US),
            next_echo: now.plus(ECHO_US),
            clock,
            cfg,
            peers: BTreeMap::new(),
            rates: RateControl::new(),
            acks: BTreeMap::new(),
            unicast: VecDeque::new(),
            multicast: VecDeque::new(),
            held: VecDeque::new(),
            seq: 0,
            awdl_seq: 0,
            echo_seq: 0,
            resume: None,
            no_overlap: None,
            active_visit_ch,
            visit_windows: [(0, 0); 2],
            home_synced: false,
            radio_on: None,
            visit_until: None,
            visit_hard_end: None,
            last_visit_req: None,
            next_disc_visit: now.plus(VISIT_INITIAL_HOME_WAIT_US),
            disc_step: 0,
            pending_dwell_ms: 0,
            visit_disabled: false,
            stats: Stats::default(),
        }
    }

    /// Takes one input and returns what to do about it, ending with the
    /// time to be called back.
    pub fn handle(&mut self, input: Input) -> impl Iterator<Item = Action> + use<> {
        let mut out = Vec::new();
        let now = match input {
            Input::Frame {
                rx_time,
                rssi,
                bytes,
            } => {
                self.receive(rx_time, rssi, bytes, &mut out);
                rx_time
            }
            Input::Timer(now) => now,
            Input::Outbound { now, packet } => {
                self.enqueue(now, packet, &mut out);
                now
            }
            Input::RadioChannel {
                now,
                on_channel,
                disabled,
            } => {
                self.on_radio_channel(now, on_channel, disabled);
                now
            }
        };
        self.service(now, &mut out);
        out.push(Action::ArmTimer(self.deadline(now)));
        out.into_iter()
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers.values()
    }

    /// The adaptive rate controller, for diagnostics.
    pub fn rate_control(&self) -> &RateControl {
        &self.rates
    }

    /// Takes the rate changes made since the last call, for the host to log.
    pub fn take_rate_changes(&mut self) -> Vec<RateChange> {
        self.rates.take_changes()
    }

    pub fn peer(&self, mac: MacAddr) -> Option<&Peer> {
        self.peers.get(&mac)
    }

    /// What a host is told about `peer`: its identity and how its announced
    /// sequence relates to our radio's channel and to the master we follow.
    pub fn describe(&self, mac: MacAddr) -> PeerInfo {
        let Some(peer) = self.peers.get(&mac) else {
            return Peer::new(mac, Time(0)).info();
        };
        let mut info = peer.info();
        let ref_ch = if self.visiting_mode().is_some() {
            self.active_visit_ch.0
        } else {
            self.cfg.radio.channel.0
        };
        if let Some(s) = peer.sequence {
            info.overlap_slots = Some(if ref_ch == 0 { 0 } else { s.count(ref_ch) as u8 });
            info.dominant_channel = Some(s.dominant(ref_ch)).filter(|c| *c != 0);
        }
        info.sync_master = self.election.sync == mac;
        info
    }

    pub fn election(&self) -> &Election {
        &self.election
    }

    /// The channel sequence it advertises.
    pub fn sequence(&self) -> &Sequence {
        &self.sequence
    }

    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Whether a frame to `to` may go now: for a host that couldn't send
    /// one when asked and wants to try again.
    pub fn may_send(&self, to: MacAddr, now: Time) -> bool {
        self.send_wait(to, now) == Some(0)
    }

    /// How long until a frame to `to` may go, 0 for now; `None` when `to`
    /// is no longer a peer, so the frame never will.
    pub fn send_wait(&self, to: MacAddr, now: Time) -> Option<u64> {
        if to.is_multicast() {
            return Some(self.multicast_wait(now));
        }
        self.peers.get(&to).map(|p| self.unicast_wait(p, now))
    }

    /// Unicast packets waiting for their peer's slot (see [`UNICAST_QUEUE`]).
    pub fn backlog(&self) -> usize {
        self.unicast.len()
    }

    /// While the radio shares its channel and the sync master's sequence has
    /// no slot on it: the master, and the channel it's on most. The node
    /// keeps advertising what it had meanwhile.
    pub fn no_overlap(&self) -> Option<(MacAddr, u8)> {
        self.no_overlap
    }

    fn next_seq(&mut self) -> u16 {
        let s = self.seq;
        self.seq = (s + 1) & 0x0fff;
        s
    }

    fn initial_home_listen(&self) -> bool {
        matches!(self.cfg.radio.presence, Presence::Visit(_))
            && !self.visit_disabled
            && !self.home_synced
            && self.last_visit_req.is_none()
            && self.radio_on.is_none()
            && self.visit_windows[0].1 == 0
    }

    fn fixed(&self) -> bool {
        self.cfg.radio.presence == Presence::Fixed
            || (matches!(self.cfg.radio.presence, Presence::Visit(_))
                && (self.visit_disabled
                    || self.initial_home_listen()
                    || (self.home_synced && self.radio_on.is_none())))
    }

    fn visiting_mode(&self) -> Option<Channel> {
        match self.cfg.radio.presence {
            Presence::Visit(vc)
                if !self.visit_disabled && !self.home_synced && !self.initial_home_listen() =>
            {
                Some(vc)
            }
            _ => None,
        }
    }

    fn in_visit_tx_window(&self, now: Time) -> bool {
        self.radio_on.is_some()
            && self
                .visit_until
                .is_some_and(|end| now.plus(UNICAST_GUARD_US) < end)
    }

    fn on_radio_channel(&mut self, now: Time, on_channel: Option<Channel>, disabled: bool) {
        if disabled {
            self.visit_disabled = true;
            self.radio_on = None;
            self.visit_until = None;
            self.visit_hard_end = None;
            self.adopt_sequence();
            return;
        }
        if self.visit_disabled {
            self.visit_disabled = false;
            self.adopt_sequence();
        }
        match on_channel {
            Some(ch) => {
                self.radio_on = Some(ch);
                let stay_ms = self.pending_dwell_ms.saturating_sub(10).max(10) as u64;
                let hard_ms = self.pending_dwell_ms.saturating_add(60).max(80) as u64;
                self.visit_until = Some(now.plus(stay_ms * 1000));
                self.visit_hard_end = Some(now.plus(hard_ms * 1000));
                // Announce immediately upon arrival so the peer refreshes us inside its slot.
                self.next_mif = now;
                self.next_psf = self.next_psf.min(now.plus(8_000));
            }
            None => {
                self.radio_on = None;
                self.visit_until = None;
                self.visit_hard_end = None;
            }
        }
    }

    fn discovery_channel(&self, vc: Channel) -> Channel {
        let home = self.cfg.radio.channel.0;
        let cand = match self.disc_step % 4 {
            0 | 1 => vc.0,
            2 => if vc.0 == 149 { 44 } else { 149 },
            _ => if vc.0 == 6 { 44 } else { 6 },
        };
        if cand != home && matches!(cand, 6 | 44 | 149) {
            Channel(cand)
        } else {
            vc
        }
    }

    fn next_visit_at(&self, now: Time) -> Option<(Time, Channel, u16)> {
        if self.visit_disabled {
            let vc = match self.cfg.radio.presence {
                Presence::Visit(vc) => vc,
                _ => return None,
            };
            let at = self
                .last_visit_req
                .map_or(now, |t| t.plus(1_000_000));
            return Some((at, vc, VISIT_DISCOVERY_DWELL_MS));
        }
        let vc = match self.cfg.radio.presence {
            Presence::Visit(vc) if !self.visit_disabled && !self.home_synced => vc,
            _ => return None,
        };
        if self.radio_on.is_some() {
            return None;
        }
        let earliest = self
            .last_visit_req
            .map_or(now, |t| t.plus(VISIT_MIN_REQ_GAP_US));
        if self.visit_windows[0].1 == 0 {
            let at = self.next_disc_visit.max(earliest);
            return Some((at, self.discovery_channel(vc), VISIT_DISCOVERY_DWELL_MS));
        }
        let cur_slot = self.clock.slot(now);
        let to_next = self.clock.next_slot_us(now);
        let period_us = SLOTS as u64 * SLOT_US;
        let mut best: Option<(Time, Channel, u16)> = None;
        for &(start_slot, len) in &self.visit_windows {
            if len == 0 {
                continue;
            }
            let next_slot = (cur_slot + 1) % SLOTS;
            let ahead = (start_slot as usize + SLOTS - next_slot) % SLOTS;
            let mut win_start = now.plus(to_next + ahead as u64 * SLOT_US);
            let mut req_at = win_start.minus(VISIT_LEAD_US);
            if req_at.plus(8_000) < earliest {
                win_start = win_start.plus(period_us);
                req_at = win_start.minus(VISIT_LEAD_US);
            }
            let req_at = req_at.max(earliest);
            // Kernel stay is dwell - 10 ms (134 ms for a 131.1 ms 2-slot window) and away_ms is
            // dwell + 2..11 ms; with 500 ms duty cap per 1000 ms window, back-to-back cycles fit easily.
            let dwell_ms = if len >= 2 { 144 } else { 88 };
            if best.is_none_or(|(b, _, _)| req_at < b) {
                best = Some((req_at, self.active_visit_ch, dwell_ms));
            }
        }
        best
    }

    /// Whether multicast may go in `slot`. A fixed radio is on its channel in
    /// every slot. A shared one goes only where it announces its channel, in
    /// AWDL's multicast slots (0 and 10) when it has one of them, else in any
    /// slot it has: sent where nobody on our channel is listening, it is lost.
    fn multicast_slot(&self, slot: usize) -> bool {
        if self.fixed() {
            return true;
        }
        let on = |s: usize| self.sequence.channel(s) != 0;
        if on(0) || on(10) {
            matches!(slot % crate::channel::SLOTS, 0 | 10) && on(slot)
        } else {
            on(slot)
        }
    }

    fn receive(&mut self, now: Time, rssi: Option<i8>, bytes: &[u8], out: &mut Vec<Action>) {
        let parsed = match frame::parse(bytes) {
            Ok(p) => p,
            Err(_) => {
                self.stats.rx_malformed += 1;
                return;
            }
        };
        match parsed {
            Received::Action {
                header,
                subtype,
                tlvs,
                ..
            } if header.src != self.cfg.addr => {
                self.rx_action(now, rssi, header.src, subtype, tlvs, out)
            }
            Received::AddBaRequest {
                header,
                token,
                params,
                timeout,
            } if self.cfg.accept_addba
                && header.dst == self.cfg.addr
                && self.peers.contains_key(&header.src) =>
            {
                let seq = self.next_seq();
                let bytes =
                    frame::addba_response(self.cfg.addr, header.src, seq, token, params, timeout);
                out.push(Action::Transmit {
                    at: now,
                    frame: Frame {
                        bytes,
                        to: header.src,
                        rate: TxRate::BASIC,
                        no_ack: false,
                    },
                });
            }
            Received::Data {
                header,
                amsdu,
                body,
            } if header.src != self.cfg.addr => self.rx_data(now, &header, amsdu, body, out),
            _ => {}
        }
    }

    fn rx_action(
        &mut self,
        now: Time,
        rssi: Option<i8>,
        src: MacAddr,
        subtype: u8,
        tlvs: &[u8],
        out: &mut Vec<Action>,
    ) {
        let known = self.peers.contains_key(&src);
        if let (Some(threshold), Some(r)) = (self.cfg.rssi_threshold, rssi) {
            let floor = if known {
                threshold.saturating_sub(5)
            } else {
                threshold
            };
            if r < floor {
                return;
            }
        }
        // Parsed whole before anything changes.
        let Ok(advert) = Advert::parse(tlvs) else {
            self.stats.rx_malformed += 1;
            return;
        };
        if !known && self.peers.len() >= self.cfg.max_peers.max(1) {
            self.evict_stalest(out);
        }
        self.stats.rx_action += 1;
        let ours = self.election.sync == src;
        let peer = self.peers.entry(src).or_insert_with(|| Peer::new(src, now));
        peer.last_seen = now;
        if rssi.is_some() {
            peer.rssi = rssi;
        }
        let up = peer.absorb(&advert, subtype == frame::subtype::MIF);
        if let Some(s) = advert.sync {
            peer.sync_offset_us =
                Some(self.clock.error_tu(now, s.next_tu, s.aw_counter) * TU as i64);
            // AWDL-7: follow the master's schedule.
            if ours {
                self.clock.update(now, s.next_tu, s.aw_counter);
            }
        }
        if up {
            if matches!(self.cfg.radio.presence, Presence::Visit(_)) && !self.visit_disabled {
                let ranking = self.cfg.radio.presence.ranking();
                self.election.run(
                    self.peers.values().filter(|p| p.valid).map(|p| &p.election),
                    ranking,
                );
                if self.election.sync == src
                    && let Some(s) = advert.sync
                {
                    self.clock.update(now, s.next_tu, s.aw_counter);
                }
                self.adopt_sequence();
            }
            let info = self.describe(src);
            out.push(Action::PeerUp(info));
            self.release_syns(src, out);
        }
    }

    fn rx_data(
        &mut self,
        now: Time,
        header: &frame::Header,
        amsdu: bool,
        body: &[u8],
        out: &mut Vec<Action>,
    ) {
        let msdus = match frame::msdus(header, amsdu, body) {
            Ok(m) => m,
            Err(_) => {
                self.stats.rx_malformed += 1;
                return;
            }
        };
        self.stats.rx_data += 1;
        let src = header.src;
        let peer = self.peers.get_mut(&src);
        let (known, valid) = match peer {
            Some(p) => {
                // Data proves a peer is still there: an iPhone deep in a
                // transfer can go seconds between the action frames we hear
                // (patch `owl-07`).
                p.last_seen = now;
                (true, p.valid)
            }
            None => (false, false),
        };
        for m in msdus {
            // NET-3: IPv6 only. And never another node's unicast, which a
            // monitor hears too.
            if m.ethertype != 0x86dd || !(m.dst == self.cfg.addr || m.dst.is_multicast()) {
                continue;
            }
            let packet = Ipv6Packet {
                dst: m.dst,
                src: m.src,
                data: m.payload.to_vec(),
            };
            if valid {
                if packet.dst == self.cfg.addr && packet.is_echo_reply(ECHO_ID) {
                    continue;
                }
                if self.cfg.adaptive_rate
                    && packet.dst == self.cfg.addr
                    && let Some(a) = packet.tcp_ack()
                {
                    let acked = self.acks.entry(src).or_default().observe(now, &a);
                    if acked > 0 {
                        self.rates.on_ack(src, now, acked);
                    }
                }
                self.stats.delivered += 1;
                out.push(Action::Deliver(packet));
            } else if packet.is_bare_syn_to(self.cfg.addr) {
                // A phone can open its connection before the MIF that makes
                // it valid. Delivered now, the kernel's answer would wait on
                // a neighbour entry that doesn't exist yet.
                self.hold_syn(now, packet);
            } else if known {
                // Legacy handed on data from any peer in its table.
                self.stats.delivered += 1;
                out.push(Action::Deliver(packet));
            }
        }
    }

    fn hold_syn(&mut self, now: Time, packet: Ipv6Packet) {
        if self.held.iter().any(|q| q.packet == packet) {
            return;
        }
        if self.held.len() == HELD_SYNS {
            self.held.pop_front();
        }
        self.stats.syn_held += 1;
        self.held.push_back(Queued { packet, at: now });
    }

    fn release_syns(&mut self, src: MacAddr, out: &mut Vec<Action>) {
        let held = core::mem::take(&mut self.held);
        for q in held {
            if q.packet.src == src {
                self.stats.syn_released += 1;
                self.stats.delivered += 1;
                out.push(Action::Deliver(q.packet));
            } else {
                self.held.push_back(q);
            }
        }
    }

    fn enqueue(&mut self, now: Time, packet: Ipv6Packet, out: &mut Vec<Action>) {
        if packet.dst == self.cfg.addr {
            out.push(Action::Deliver(packet));
            return;
        }
        let queue = if packet.dst.is_multicast() {
            if self.multicast.len() == MULTICAST_QUEUE {
                self.multicast.pop_front();
                self.stats.dropped_queue_full += 1;
            }
            &mut self.multicast
        } else {
            if !self.peers.contains_key(&packet.dst) {
                self.stats.dropped_no_peer += 1;
                return;
            }
            if self.unicast.len() == UNICAST_QUEUE {
                self.unicast.pop_front();
                self.stats.dropped_queue_full += 1;
            }
            &mut self.unicast
        };
        queue.push_back(Queued { packet, at: now });
    }

    fn service(&mut self, now: Time, out: &mut Vec<Action>) {
        if self.visit_hard_end.is_some_and(|end| now >= end) {
            self.radio_on = None;
            self.visit_until = None;
            self.visit_hard_end = None;
        }
        if now >= self.next_tick {
            self.tick(now, out);
            while self.next_tick <= now {
                self.next_tick = self.next_tick.plus(TICK_US);
            }
        }
        if let Some((req_at, ch, dwell_ms)) = self.next_visit_at(now)
            && now >= req_at
        {
            self.last_visit_req = Some(now);
            self.pending_dwell_ms = dwell_ms;
            if !self.visit_disabled && self.visit_windows[0].1 == 0 {
                self.active_visit_ch = ch;
                self.sequence = default_visit_sequence(ch);
                self.disc_step = self.disc_step.wrapping_add(1);
            }
            self.next_disc_visit = now.plus(VISIT_DISCOVERY_US);
            out.push(Action::Visit {
                channel: ch,
                dwell_ms,
            });
        }
        // In Visit mode, hold action frames while an off-channel switch is in flight.
        let switching = self.visiting_mode().is_some()
            && self.radio_on.is_none()
            && self.last_visit_req.is_some_and(|t| now.since(t) < 25_000);
        if now >= self.next_psf {
            if !switching {
                let f = self.action_frame(now, frame::subtype::PSF);
                out.push(Action::Transmit { at: now, frame: f });
            }
            let interval = PSF_INTERVAL_TU as u64 * TU;
            while self.next_psf <= now {
                self.next_psf = self.next_psf.plus(interval);
            }
        }
        if now >= self.next_mif {
            if !switching {
                // In the middle of the slot (or immediately on visit arrival).
                let f = self.action_frame(now, frame::subtype::MIF);
                out.push(Action::Transmit { at: now, frame: f });
            }
            self.next_mif = now.plus(self.clock.next_slot_us(now) + SLOT_US / 2);
        }
        if self.cfg.neighbour_echo && now >= self.next_echo {
            self.next_echo = now.plus(ECHO_US);
            self.echo_seq = self.echo_seq.wrapping_add(1);
            let peers: Vec<MacAddr> = self
                .peers
                .values()
                .filter(|p| p.valid)
                .map(|p| p.mac)
                .collect();
            for mac in peers {
                let p = Ipv6Packet::echo_request(
                    self.cfg.addr,
                    mac,
                    ECHO_ID,
                    self.echo_seq,
                    ECHO_PAYLOAD,
                );
                self.enqueue(now, p, out);
            }
        }
        self.resume = None;
        let mut sent = 0;
        self.send_multicast(now, &mut sent, out);
        self.send_unicast(now, &mut sent, out);
        if sent >= BURST {
            self.resume = Some(now.plus(BURST_PAUSE_US));
        }
    }

    /// Drops the peer heard from longest ago. The election runs without it
    /// at the next tick, as for one that timed out.
    fn evict_stalest(&mut self, out: &mut Vec<Action>) {
        let Some(stalest) = self.peers.values().min_by_key(|p| p.last_seen) else {
            return;
        };
        let (mac, valid) = (stalest.mac, stalest.valid);
        self.peers.remove(&mac);
        self.forget_rate(mac);
        self.stats.peers_evicted += 1;
        if valid {
            out.push(Action::PeerDown(mac));
        }
    }

    fn forget_rate(&mut self, mac: MacAddr) {
        self.rates.forget(mac);
        self.acks.remove(&mac);
    }

    fn tick(&mut self, now: Time, out: &mut Vec<Action>) {
        let timeout_us = if matches!(self.cfg.radio.presence, Presence::Visit(_)) {
            VISIT_PEER_TIMEOUT_US
        } else {
            PEER_TIMEOUT_US
        };
        let gone: Vec<(MacAddr, bool)> = self
            .peers
            .values()
            .filter(|p| now.since(p.last_seen) > timeout_us)
            .map(|p| (p.mac, p.valid))
            .collect();
        for (mac, valid) in gone {
            self.peers.remove(&mac);
            self.forget_rate(mac);
            if valid {
                out.push(Action::PeerDown(mac));
            }
        }
        // Packets for a peer that's gone never go, and would hold up the
        // host until they expired.
        let before = self.unicast.len();
        let peers = &self.peers;
        self.unicast.retain(|q| peers.contains_key(&q.packet.dst));
        self.stats.dropped_no_peer += (before - self.unicast.len()) as u64;
        let expired = |q: &Queued, limit: u64| now.since(q.at) >= limit;
        let before = self.unicast.len() + self.multicast.len();
        self.unicast.retain(|q| !expired(q, PACKET_EXPIRY_US));
        self.multicast.retain(|q| !expired(q, PACKET_EXPIRY_US));
        self.stats.dropped_expired += (before - self.unicast.len() - self.multicast.len()) as u64;
        self.held.retain(|q| !expired(q, SYN_HOLD_US));
        let ranking = self.cfg.radio.presence.ranking();
        self.election.run(
            self.peers.values().filter(|p| p.valid).map(|p| &p.election),
            ranking,
        );
        self.adopt_sequence();
    }

    /// The sequence to advertise: derived from the sync master's, as the
    /// radio's presence allows.
    fn adopt_sequence(&mut self) {
        let home = self.cfg.radio.channel;
        let master = if self.election.is_master() {
            None
        } else {
            self.peers.get(&self.election.sync).and_then(|p| p.sequence)
        };
        self.no_overlap = None;
        if self.visit_disabled {
            self.home_synced = false;
            self.visit_windows = [(0, 0); 2];
            self.sequence = Sequence::fixed(home);
            return;
        }
        self.sequence = match (self.cfg.radio.presence, master) {
            (Presence::Fixed, _) | (Presence::Share, None) => {
                self.home_synced = false;
                Sequence::fixed(home)
            }
            (Presence::Share, Some(theirs)) => {
                self.home_synced = false;
                let (ours, kept) = theirs.intersect(home.0);
                if kept == 0 {
                    // Rather than announce that we're never available,
                    // which would have the phone stop addressing us, keep
                    // what we had.
                    self.stats.no_overlap += 1;
                    self.no_overlap = Some((self.election.sync, theirs.dominant(0)));
                    return;
                }
                ours
            }
            (Presence::Visit(vc), None) => {
                self.home_synced = false;
                self.visit_windows = [(0, 0); 2];
                if self.last_visit_req.is_none() && self.radio_on.is_none() {
                    self.active_visit_ch = home;
                    Sequence::fixed(home)
                } else {
                    self.active_visit_ch = vc;
                    default_visit_sequence(vc)
                }
            }
            (Presence::Visit(vc), Some(theirs)) => {
                let (chosen, visit_seq, wins) = pick_visit_windows(&theirs, vc, home.0);
                let home_slots = if home.0 == 0 { 0 } else { theirs.count(home.0) };
                if home_slots >= 1 {
                    self.home_synced = true;
                    self.active_visit_ch = home;
                    self.visit_windows = [(0, 0); 2];
                    Sequence::fixed(home)
                } else {
                    self.home_synced = false;
                    self.active_visit_ch = chosen;
                    self.visit_windows = wins;
                    visit_seq
                }
            }
        };
    }

    fn action_frame(&mut self, now: Time, subtype: u8) -> Frame {
        let seq = self.next_seq();
        let tx_channel = self.radio_on.unwrap_or(self.cfg.radio.channel);
        let master_channel = if self.visiting_mode().is_some() {
            self.active_visit_ch
        } else {
            self.cfg.radio.channel
        };
        let own = Own {
            addr: self.cfg.addr,
            name: &self.cfg.name,
            devclass: DEVCLASS,
            channel: tx_channel.0,
            master_channel,
            next_tu: self.clock.next_slot_tu(now),
            aw_counter: self.clock.current_aw(now),
            psf_interval_tu: PSF_INTERVAL_TU,
            sequence: &self.sequence,
            election: &self.election,
            ht: Some(HT),
        };
        let mif = subtype == frame::subtype::MIF;
        let bytes = frame::action_frame(self.cfg.addr, seq, subtype, now.micros() as u32, |out| {
            tlv::put_all(out, &own, mif)
        });
        self.stats.tx_action += 1;
        Frame {
            bytes,
            to: MacAddr::BROADCAST,
            rate: TxRate::BASIC,
            no_ack: false,
        }
    }

    /// The channel we're on in slot `slot` as far as sending goes.
    fn own_channel(&self, slot: usize) -> u8 {
        if self.fixed() {
            self.cfg.radio.channel.0
        } else {
            self.sequence.channel(slot)
        }
    }

    fn same_channel(&self, peer: &Peer, t: Time) -> bool {
        let slot = self.clock.slot(t);
        let own = self.own_channel(slot);
        let theirs = peer.sequence.map_or(0, |s| s.channel(slot));
        own != 0 && own == theirs
    }

    /// AWDL-16: how long until unicast to `peer` may go, 0 for now: in a
    /// slot both are on the same channel, clear of the 3 TU guard at its
    /// edges unless the neighbouring slot is shared too.
    fn unicast_wait(&self, peer: &Peer, now: Time) -> u64 {
        if self.home_synced && self.radio_on.is_some() {
            return self
                .visit_hard_end
                .map_or(SLOT_US, |end| end.since(now))
                .min(self.clock.next_slot_us(now));
        }
        if self.visiting_mode().is_some() {
            if let Some(ch) = self.radio_on
                && self.in_visit_tx_window(now)
            {
                let slot = self.clock.slot(now);
                let theirs = peer.sequence.map_or(0, |s| s.channel(slot));
                if theirs == ch.0 {
                    return 0;
                }
            }
            return self
                .next_visit_at(now)
                .map_or(SLOT_US, |(at, _, _)| at.since(now).saturating_add(VISIT_LEAD_US))
                .min(self.clock.next_slot_us(now));
        }
        let next = self.clock.next_slot_us(now);
        if !self.same_channel(peer, now) {
            return next;
        }
        let g = UNICAST_GUARD_US;
        if next < g {
            if self.same_channel(peer, now.plus(SLOT_US)) {
                0
            } else {
                next + g
            }
        } else if SLOT_US - next < g {
            if self.same_channel(peer, now.minus(SLOT_US)) {
                0
            } else {
                g - (SLOT_US - next)
            }
        } else {
            0
        }
    }

    /// AWDL-16: how long until multicast may go: in slots 0 and 10, where
    /// Apple devices send it, that we announce, clear of a 16 TU guard. A fixed radio sends
    /// it in any slot with the unicast guard, since the first AW may be all
    /// a peer spends on its channel (patch `owl-03`).
    fn multicast_wait(&self, now: Time) -> u64 {
        if self.home_synced && self.radio_on.is_some() {
            return self
                .visit_hard_end
                .map_or(SLOT_US, |end| end.since(now))
                .min(self.clock.next_slot_us(now));
        }
        if self.visiting_mode().is_some() {
            if self.in_visit_tx_window(now) {
                let slot = self.clock.slot(now);
                if self.visit_windows[0].1 == 0 || self.multicast_slot(slot) {
                    return 0;
                }
            }
            return self
                .next_visit_at(now)
                .map_or(SLOT_US, |(at, _, _)| at.since(now).saturating_add(VISIT_LEAD_US))
                .min(self.clock.next_slot_us(now));
        }
        let guard = if self.fixed() {
            UNICAST_GUARD_US
        } else {
            MULTICAST_GUARD_US
        };
        let wait = self.clock.edge_wait(now, guard);
        if wait > 0 || self.multicast_slot(self.clock.slot(now)) {
            return wait;
        }
        self.clock.next_slot_us(now) + guard
    }

    fn send_multicast(&mut self, now: Time, sent: &mut usize, out: &mut Vec<Action>) {
        while *sent < BURST && self.multicast_wait(now) == 0 {
            let Some(q) = self.multicast.pop_front() else {
                break;
            };
            let seq = self.next_seq();
            let awdl_seq = self.awdl_seq;
            self.awdl_seq = self.awdl_seq.wrapping_add(1);
            let bytes =
                frame::data_frame(self.cfg.addr, q.packet.dst, seq, awdl_seq, &q.packet.data);
            self.stats.tx_multicast += 1;
            *sent += 1;
            out.push(Action::Transmit {
                at: now,
                frame: Frame {
                    bytes,
                    to: q.packet.dst,
                    rate: self.cfg.rate.for_peer(None),
                    no_ack: false,
                },
            });
        }
    }

    fn send_unicast(&mut self, now: Time, sent: &mut usize, out: &mut Vec<Action>) {
        if self.unicast.is_empty() {
            return;
        }
        let mut waiting: VecDeque<Queued> = VecDeque::new();
        let mut items: VecDeque<Queued> = core::mem::take(&mut self.unicast);
        let mut blocked: Vec<MacAddr> = Vec::new();
        while let Some(q) = items.pop_front() {
            let dst = q.packet.dst;
            let peer_ref = self.peers.get(&dst);
            let open = *sent < BURST
                && !blocked.contains(&dst)
                && peer_ref.is_some_and(|p| self.unicast_wait(p, now) == 0);
            let Some(peer) = peer_ref.filter(|_| open) else {
                if !blocked.contains(&dst) {
                    blocked.push(dst);
                }
                waiting.push_back(q);
                continue;
            };
            let rate = if self.cfg.adaptive_rate {
                self.rates.rate_for(dst, peer.ht.as_ref(), now)
            } else {
                self.cfg.rate.for_peer(peer.ht.as_ref())
            };
            let mut batch = Vec::from([q]);
            if self.cfg.amsdu && peer.ht.is_some() {
                let limit = peer
                    .ht
                    .map_or(AMSDU_DEFAULT_MAX, |h| h.max_amsdu())
                    .min(self.cfg.max_frame.saturating_sub(frame::HEADER_LEN + 2));
                let mut len = frame::amsdu_subframe_len(batch[0].packet.data.len());
                let mut rest = VecDeque::new();
                while let Some(next) = items.pop_front() {
                    let add = frame::amsdu_subframe_len(next.packet.data.len()) + 3;
                    if next.packet.dst == dst && batch.len() < AMSDU_PACKETS && len + add <= limit {
                        len += add;
                        batch.push(next);
                    } else {
                        rest.push_back(next);
                    }
                }
                items = rest;
            }
            let seq = self.next_seq();
            let awdl_seq = self.awdl_seq;
            self.awdl_seq = self.awdl_seq.wrapping_add(batch.len() as u16);
            let bytes = if batch.len() == 1 {
                frame::data_frame(self.cfg.addr, dst, seq, awdl_seq, &batch[0].packet.data)
            } else {
                let packets: Vec<&[u8]> = batch.iter().map(|q| q.packet.data.as_slice()).collect();
                self.stats.tx_amsdu += 1;
                frame::amsdu_frame(self.cfg.addr, dst, seq, awdl_seq, &packets)
            };
            self.stats.tx_unicast += batch.len() as u64;
            *sent += 1;
            out.push(Action::Transmit {
                at: now,
                frame: Frame {
                    bytes,
                    to: dst,
                    rate,
                    no_ack: self.cfg.no_ack || self.home_synced || self.fixed(),
                },
            });
        }
        self.unicast = waiting;
    }

    /// When to be called back.
    fn deadline(&self, now: Time) -> Time {
        let mut t = self.next_tick.min(self.next_psf).min(self.next_mif);
        if self.cfg.neighbour_echo {
            t = t.min(self.next_echo);
        }
        if let Some(r) = self.resume {
            t = t.min(r);
        }
        if let Some(end) = self.visit_hard_end {
            t = t.min(end);
        }
        if let Some((req_at, _, _)) = self.next_visit_at(now) {
            t = t.min(req_at);
        }
        if !self.multicast.is_empty() {
            t = t.min(now.plus(self.multicast_wait(now).max(1)));
        }
        let mut seen: Vec<MacAddr> = Vec::new();
        for q in &self.unicast {
            if seen.contains(&q.packet.dst) {
                continue;
            }
            seen.push(q.packet.dst);
            if let Some(p) = self.peers.get(&q.packet.dst) {
                t = t.min(now.plus(self.unicast_wait(p, now).max(1)));
            }
        }
        t.max(now)
    }
}
