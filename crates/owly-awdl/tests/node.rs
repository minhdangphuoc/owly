//! `Node` against frames crafted as an iPhone sends them: what it takes a
//! peer for, what it advertises (AWDL-12), when it sends (AWDL-16), and
//! what it hands the IP stack.

use owly_awdl::channel::{Encoding, SLOTS};
use owly_awdl::election::Election;
use owly_awdl::frame::{self, subtype};
use owly_awdl::sync::{SLOT_US, UNICAST_GUARD_US};
use owly_awdl::tlv::{self, HtCapabilities, Own};
use owly_awdl::{
    Action, Channel, Config, Input, Ipv6Packet, MacAddr, Node, Presence, RadioConstraints,
    Sequence, TU, Time, TxRate,
};

const US: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const PHONE: MacAddr = MacAddr([0x86, 0x08, 0x04, 0x8a, 0x2b, 0xf4]);
const START: Time = Time(10_000_000);

fn node(channel: u8, presence: Presence) -> Node {
    let radio = RadioConstraints {
        channel: Channel(channel),
        presence,
    };
    Node::new(Config::new(US, "owly", radio), START)
}

fn seq(channels: [u8; SLOTS]) -> Sequence {
    let mut s = Sequence::empty(Encoding::OpClass);
    for (slot, c) in s.slots.iter_mut().zip(channels) {
        if c != 0 {
            *slot = Channel(c).slot();
        }
    }
    s
}

/// An iPhone's action frame: master of its own tree with metric 600, at the
/// start of its AW `aw_counter`'s slot.
fn phone_frame(kind: u8, sequence: &Sequence, aw_counter: u16, next_tu: u16) -> Vec<u8> {
    frame_from(PHONE, kind, sequence, aw_counter, next_tu)
}

/// The same frame from any address.
fn frame_from(
    mac: MacAddr,
    kind: u8,
    sequence: &Sequence,
    aw_counter: u16,
    next_tu: u16,
) -> Vec<u8> {
    let mut e = Election::own(mac);
    e.self_metric = 600;
    e.master_metric = 600;
    let own = Own {
        addr: mac,
        name: "iPhone",
        devclass: tlv::devclass::IOS,
        channel: sequence.channel(0),
        master_channel: Channel(149),
        next_tu,
        aw_counter,
        psf_interval_tu: 110,
        sequence,
        election: &e,
        ht: Some(HtCapabilities::ONE_STREAM),
    };
    frame::action_frame(mac, 1, kind, 0, |out| {
        tlv::put_all(out, &own, kind == subtype::MIF)
    })
}

fn feed(n: &mut Node, at: Time, bytes: &[u8]) -> Vec<Action> {
    n.handle(Input::Frame {
        rx_time: at,
        rssi: Some(-40),
        bytes,
    })
    .collect()
}

fn tick(n: &mut Node, at: Time) -> Vec<Action> {
    n.handle(Input::Timer(at)).collect()
}

/// Has the phone become our master: a MIF, then the election's tick.
fn meet(n: &mut Node, sequence: &Sequence) -> Time {
    let t = START.plus(100_000);
    let a = feed(n, t, &phone_frame(subtype::MIF, sequence, 400, 64));
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::PeerUp(p) if p.mac == PHONE))
    );
    let t = START.plus(1_000_000);
    // Heard again just before the tick, so its phase is current.
    feed(n, t, &phone_frame(subtype::PSF, sequence, 400 + 4 * 14, 64));
    tick(n, t);
    assert_eq!(n.election().sync, PHONE);
    t
}

fn tcp_syn() -> Ipv6Packet {
    let mut seg = vec![0u8; 20];
    seg[12] = 5 << 4;
    seg[13] = 0x02;
    let mut data = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
    data.extend(PHONE.link_local().octets());
    data.extend(US.link_local().octets());
    data.extend(seg);
    Ipv6Packet {
        dst: US,
        src: PHONE,
        data,
    }
}

fn data_from_phone(p: &Ipv6Packet) -> Vec<u8> {
    frame::data_frame(PHONE, p.dst, 9, 9, &p.data)
}

fn transmits(actions: &[Action]) -> Vec<&frame::Frame> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Transmit { frame, .. } => Some(frame),
            _ => None,
        })
        .collect()
}

const PHONE_SEQ: [u8; SLOTS] = [149, 149, 149, 0, 0, 0, 0, 0, 6, 149, 149, 0, 0, 0, 0, 0];

// spec: AWDL-12
#[test]
fn a_fixed_radio_advertises_its_channel_in_every_slot() {
    let mut n = node(6, Presence::Fixed);
    meet(&mut n, &seq(PHONE_SEQ));
    assert_eq!(n.sequence().channels(), [6; SLOTS]);
}

// spec: AWDL-12
#[test]
fn a_shared_radio_advertises_only_the_masters_slots_on_its_channel() {
    let mut n = node(6, Presence::Share);
    meet(&mut n, &seq(PHONE_SEQ));
    let mut want = [0; SLOTS];
    want[8] = 6;
    assert_eq!(n.sequence().channels(), want);
    assert_eq!(n.no_overlap(), None);
    // A master with no slot on our channel: what we had stands, and the
    // host hears which channel the master is on instead.
    let mut n = node(44, Presence::Share);
    meet(&mut n, &seq(PHONE_SEQ));
    assert_eq!(n.sequence().channels(), [44; SLOTS]);
    assert!(n.stats().no_overlap > 0);
    assert_eq!(n.no_overlap(), Some((PHONE, 149)));
}

// spec: AWDL-17
#[test]
fn a_peer_is_valid_once_it_has_sent_a_mif_with_its_version() {
    let mut n = node(6, Presence::Fixed);
    let s = seq(PHONE_SEQ);
    let a = feed(&mut n, START, &phone_frame(subtype::PSF, &s, 400, 64));
    assert!(!a.iter().any(|a| matches!(a, Action::PeerUp(_))));
    assert!(!n.peer(PHONE).unwrap().valid);
    let a = feed(
        &mut n,
        START.plus(1000),
        &phone_frame(subtype::MIF, &s, 400, 63),
    );
    let up: Vec<_> = a
        .iter()
        .filter(|a| matches!(a, Action::PeerUp(_)))
        .collect();
    assert_eq!(up.len(), 1);
    let Action::PeerUp(info) = up[0] else {
        unreachable!()
    };
    assert_eq!(
        (info.mac, info.name.as_str(), info.devclass, info.rssi),
        (PHONE, "iPhone", 2, Some(-40))
    );
    // Only once.
    let a = feed(
        &mut n,
        START.plus(2000),
        &phone_frame(subtype::MIF, &s, 400, 62),
    );
    assert!(!a.iter().any(|a| matches!(a, Action::PeerUp(_))));
}

// spec: SEC-11
#[test]
fn spoofed_peers_cannot_fill_the_table() {
    let mut n = node(6, Presence::Fixed);
    let s = seq(PHONE_SEQ);
    let fake = |i: usize| MacAddr([0x02, 0xff, 0, 0, (i >> 8) as u8, i as u8]);
    for i in 0..owly_awdl::MAX_PEERS {
        let at = START.plus(i as u64 * 1000);
        feed(&mut n, at, &frame_from(fake(i), subtype::MIF, &s, 400, 64));
    }
    // The phone takes the place of the fake heard from longest ago.
    let at = START.plus(owly_awdl::MAX_PEERS as u64 * 1000);
    let a = feed(&mut n, at, &phone_frame(subtype::MIF, &s, 400, 64));
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::PeerDown(m) if *m == fake(0)))
    );
    assert!(
        a.iter()
            .any(|a| matches!(a, Action::PeerUp(p) if p.mac == PHONE))
    );
    assert!(n.peer(fake(0)).is_none());
    assert!(n.peer(fake(1)).is_some());
    assert_eq!(n.stats().peers_evicted, 1);
}

// spec: AWDL-18
#[test]
fn a_syn_before_the_mif_is_held_until_the_peer_is_valid() {
    let mut n = node(6, Presence::Fixed);
    let s = seq(PHONE_SEQ);
    feed(&mut n, START, &phone_frame(subtype::PSF, &s, 400, 64));
    let syn = tcp_syn();
    let a = feed(&mut n, START.plus(10), &data_from_phone(&syn));
    assert!(!a.iter().any(|a| matches!(a, Action::Deliver(_))), "{a:?}");
    // Even from a peer we've never heard.
    let a = feed(&mut n, START.plus(20), &data_from_phone(&syn));
    assert!(!a.iter().any(|a| matches!(a, Action::Deliver(_))));
    let a = feed(
        &mut n,
        START.plus(30),
        &phone_frame(subtype::MIF, &s, 400, 63),
    );
    let up = a
        .iter()
        .position(|a| matches!(a, Action::PeerUp(_)))
        .expect("up");
    let delivered: Vec<usize> = a
        .iter()
        .enumerate()
        .filter(|(_, a)| matches!(a, Action::Deliver(p) if *p == syn))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(delivered.len(), 1, "the duplicate is held once");
    assert!(up < delivered[0], "the neighbour entry comes first");
}

// spec: AWDL-18
#[test]
fn held_syns_expire() {
    let mut n = node(6, Presence::Fixed);
    feed(&mut n, START, &data_from_phone(&tcp_syn()));
    tick(&mut n, START.plus(3_000_000));
    let a = feed(
        &mut n,
        START.plus(3_100_000),
        &phone_frame(subtype::MIF, &seq(PHONE_SEQ), 400, 63),
    );
    assert!(!a.iter().any(|a| matches!(a, Action::Deliver(_))));
}

// spec: AWDL-17, NET-3
#[test]
fn data_reaches_the_stack_only_from_peers_and_only_for_us() {
    let mut n = node(6, Presence::Fixed);
    let mut packet = Ipv6Packet::echo_request(PHONE, US, 1, 1, b"hi");
    // From a stranger: dropped.
    assert!(
        !feed(&mut n, START, &data_from_phone(&packet))
            .iter()
            .any(|a| matches!(a, Action::Deliver(_)))
    );
    meet(&mut n, &seq(PHONE_SEQ));
    let t = START.plus(1_100_000);
    let a = feed(&mut n, t, &data_from_phone(&packet));
    assert!(a.contains(&Action::Deliver(packet.clone())));
    // To someone else, which a monitor overhears.
    packet.dst = MacAddr([0x02, 9, 9, 9, 9, 9]);
    assert!(
        !feed(&mut n, t, &data_from_phone(&packet))
            .iter()
            .any(|a| matches!(a, Action::Deliver(_)))
    );
    // To a multicast group.
    packet.dst = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
    assert!(feed(&mut n, t, &data_from_phone(&packet)).contains(&Action::Deliver(packet.clone())));
    // Data keeps the peer alive without action frames (patch owl-07).
    let late = t.plus(4_500_000);
    feed(&mut n, late, &data_from_phone(&packet));
    assert!(
        !tick(&mut n, late.plus(1_000_000))
            .iter()
            .any(|a| matches!(a, Action::PeerDown(_)))
    );
    assert!(tick(&mut n, late.plus(5_100_000)).contains(&Action::PeerDown(PHONE)));
}

#[test]
fn what_the_stack_sends_to_nobody_is_dropped_and_to_us_comes_back() {
    let mut n = node(6, Presence::Fixed);
    let p = Ipv6Packet::echo_request(US, PHONE, 1, 1, b"x");
    let a: Vec<Action> = n
        .handle(Input::Outbound {
            now: START,
            packet: p,
        })
        .collect();
    assert!(transmits(&a).iter().all(|f| f.to != PHONE));
    assert_eq!(n.stats().dropped_no_peer, 1);
    let to_self = Ipv6Packet::echo_request(US, US, 1, 1, b"x");
    let a: Vec<Action> = n
        .handle(Input::Outbound {
            now: START,
            packet: to_self.clone(),
        })
        .collect();
    assert!(a.contains(&Action::Deliver(to_self)));
}

// spec: AWDL-16
#[test]
fn unicast_goes_only_in_shared_slots_clear_of_their_edges() {
    let mut n = node(6, Presence::Share);
    let phone = seq(PHONE_SEQ);
    let mut t = meet(&mut n, &phone);
    let p = Ipv6Packet::echo_request(US, PHONE, 1, 1, b"payload");
    let mut sent_at = None;
    n.handle(Input::Outbound { now: t, packet: p })
        .for_each(drop);
    for _ in 0..(32 * SLOT_US / 256) {
        t = t.plus(256);
        let a = tick(&mut n, t);
        if transmits(&a)
            .iter()
            .any(|f| f.to == PHONE && f.bytes.ends_with(b"payload"))
        {
            sent_at = Some(t);
            break;
        }
    }
    let t = sent_at.expect("never sent");
    let c = n.clock();
    assert_eq!(c.slot(t), 8, "slot 8 is the one both are on 6");
    let into = SLOT_US - c.next_slot_us(t);
    assert!(into >= UNICAST_GUARD_US, "{into} µs into the slot");
}

// spec: AWDL-12, AWDL-16
#[test]
fn a_fixed_radio_sends_unicast_in_every_slot_its_peer_is_on_its_channel_without_acks() {
    let mut phone = PHONE_SEQ;
    phone[3] = 6;
    let mut n = node(6, Presence::Fixed);
    let mut t = meet(&mut n, &seq(phone));
    let mut slots = std::collections::BTreeSet::new();
    for i in 0..6 {
        let p = Ipv6Packet::echo_request(US, PHONE, 1, i, b"payload");
        n.handle(Input::Outbound { now: t, packet: p })
            .for_each(drop);
        let mut sent = false;
        for _ in 0..(32 * SLOT_US / 256) {
            t = t.plus(256);
            let a = tick(&mut n, t);
            let ours = transmits(&a)
                .into_iter()
                .find(|f| f.to == PHONE && f.bytes.ends_with(b"payload"))
                .cloned();
            if let Some(f) = ours {
                assert!(f.no_ack, "patch owl-05: sent once, without an ACK");
                slots.insert(n.clock().slot(t));
                sent = true;
                break;
            }
        }
        assert!(sent, "packet {i} never sent");
        // Into the next slot, so the next packet finds the other one.
        t = t.plus(SLOT_US);
    }
    assert_eq!(slots.into_iter().collect::<Vec<_>>(), [3, 8]);
    // A shared radio waits for ACKs.
    let radio = n.config().radio.clone();
    let shared = RadioConstraints {
        presence: Presence::Share,
        ..radio
    };
    assert!(!Config::new(US, "owly", shared).no_ack);
}

#[test]
fn packets_for_a_peer_that_went_are_dropped_with_it() {
    // On 44, where the phone never is, so nothing goes.
    let mut n = node(44, Presence::Share);
    let t = meet(&mut n, &seq(PHONE_SEQ));
    let queued = t.plus(4_500_000);
    for i in 0..3 {
        let p = Ipv6Packet::echo_request(US, PHONE, 1, i, b"payload");
        n.handle(Input::Outbound {
            now: queued,
            packet: p,
        })
        .for_each(drop);
    }
    // Ours, and the node's own neighbour echoes.
    let queued = n.backlog();
    assert!(queued >= 3, "{queued}");
    // The phone times out with them still young: they go with it, rather
    // than holding up the host until they expire.
    assert!(tick(&mut n, t.plus(5_100_000)).contains(&Action::PeerDown(PHONE)));
    assert_eq!(n.backlog(), 0);
    assert_eq!(n.stats().dropped_no_peer, queued as u64);
    assert_eq!(n.stats().dropped_expired, 0);
    assert_eq!(n.no_overlap(), None, "no master, no overlap to miss");
}

// spec: AWDL-16
#[test]
fn multicast_goes_in_slots_0_and_10_or_any_slot_on_a_fixed_radio() {
    for (presence, slots) in [(Presence::Share, &[0usize, 10][..]), (Presence::Fixed, &[])] {
        let mut n = node(6, presence);
        let mut t = START;
        let group = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
        let mut sent = Vec::new();
        for i in 0..40u64 {
            let mut p = Ipv6Packet::echo_request(US, PHONE, 1, i as u16, b"m");
            p.dst = group;
            n.handle(Input::Outbound { now: t, packet: p })
                .for_each(drop);
            let end = t.plus(SLOT_US);
            while t < end {
                for f in transmits(&tick(&mut n, t)) {
                    if f.to == group {
                        sent.push(n.clock().slot(t));
                    }
                }
                t = t.plus(512);
            }
        }
        assert!(!sent.is_empty());
        if !slots.is_empty() {
            assert!(
                sent.iter().all(|s| slots.contains(s)),
                "{presence:?}: {sent:?}"
            );
        } else {
            let distinct: std::collections::BTreeSet<_> = sent.iter().collect();
            assert!(distinct.len() > 2, "{presence:?}: {sent:?}");
        }
    }
}

#[test]
fn psfs_every_110_tu_and_a_mif_every_slot() {
    let mut n = node(6, Presence::Fixed);
    let mut t = START;
    let (mut psf, mut mif) = (Vec::new(), Vec::new());
    while t < START.plus(1_000_000) {
        let a: Vec<Action> = n.handle(Input::Timer(t)).collect();
        for f in transmits(&a) {
            if let Ok(frame::Received::Action { subtype, .. }) = frame::parse(&f.bytes) {
                if subtype == subtype::PSF {
                    psf.push(t)
                } else {
                    mif.push(t)
                }
            }
        }
        let Some(Action::ArmTimer(next)) = a.last() else {
            panic!("no timer")
        };
        assert!(*next > t);
        t = *next;
    }
    assert_eq!(psf.first(), Some(&START.plus(110 * TU)));
    assert!(psf.windows(2).all(|w| w[1].since(w[0]) == 110 * TU));
    assert!((14..=16).contains(&mif.len()), "{} MIFs", mif.len());
    // The first goes at once, as legacy's did, and the rest mid-slot.
    assert!(
        mif[1..]
            .windows(2)
            .all(|w| w[1].since(w[0]).abs_diff(SLOT_US) < 2 * TU)
    );
}

#[test]
fn weak_frames_are_ignored_and_known_peers_kept_a_little_longer() {
    let mut n = node(6, Presence::Fixed);
    let f = phone_frame(subtype::MIF, &seq(PHONE_SEQ), 400, 64);
    n.handle(Input::Frame {
        rx_time: START,
        rssi: Some(-66),
        bytes: &f,
    })
    .for_each(drop);
    assert!(n.peer(PHONE).is_none());
    n.handle(Input::Frame {
        rx_time: START,
        rssi: Some(-60),
        bytes: &f,
    })
    .for_each(drop);
    n.handle(Input::Frame {
        rx_time: START.plus(1),
        rssi: Some(-69),
        bytes: &f,
    })
    .for_each(drop);
    assert_eq!(n.peer(PHONE).unwrap().rssi, Some(-69));
    n.handle(Input::Frame {
        rx_time: START.plus(2),
        rssi: Some(-71),
        bytes: &f,
    })
    .for_each(drop);
    assert_eq!(n.peer(PHONE).unwrap().rssi, Some(-69));
}

#[test]
fn a_malformed_frame_changes_nothing() {
    let mut n = node(6, Presence::Fixed);
    let mut f = phone_frame(subtype::MIF, &seq(PHONE_SEQ), 400, 64);
    f.push(21); // half a TLV header
    f.push(2);
    feed(&mut n, START, &f);
    assert!(n.peer(PHONE).is_none());
    assert_eq!(n.stats().rx_malformed, 1);
}

// spec: AWDL-15
#[test]
fn block_ack_sessions_are_accepted_only_when_asked_to() {
    let mut req = Vec::new();
    frame::put_header(&mut req, frame::fc::ACTION, US, PHONE, 3);
    req.extend_from_slice(&[3, 0, 9, 0x02, 0x10, 0, 0, 0, 0]);
    for accept in [false, true] {
        let mut n = node(6, Presence::Fixed);
        let mut cfg = n.config().clone();
        cfg.accept_addba = accept;
        n = Node::new(cfg, START);
        meet(&mut n, &seq(PHONE_SEQ));
        let a = feed(&mut n, START.plus(1_200_000), &req);
        let answered = transmits(&a)
            .iter()
            .any(|f| f.to == PHONE && f.bytes[24] == 3 && f.bytes[25] == 1);
        assert_eq!(answered, accept);
    }
}

fn multicast_slots(n: &mut Node, from: Time) -> std::collections::BTreeSet<usize> {
    let group = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
    let mut t = from;
    let mut sent = std::collections::BTreeSet::new();
    for i in 0..48u64 {
        let mut p = Ipv6Packet::echo_request(US, PHONE, 1, i as u16, b"m");
        p.dst = group;
        n.handle(Input::Outbound { now: t, packet: p })
            .for_each(drop);
        let end = t.plus(SLOT_US);
        while t < end {
            for f in transmits(&tick(n, t)) {
                if f.to == group {
                    sent.insert(n.clock().slot(t));
                }
            }
            t = t.plus(512);
        }
    }
    sent
}

// spec: AWDL-12, AWDL-16
#[test]
fn a_shared_radio_sends_multicast_only_in_slots_it_announces() {
    // The master is on 6 in slot 8 only: nobody on our channel listens in
    // slots 0 and 10, so multicast goes in the one slot we share.
    let mut n = node(6, Presence::Share);
    let t = meet(&mut n, &seq(PHONE_SEQ));
    assert_eq!(multicast_slots(&mut n, t), [8].into());
    // The master is on 149 in slots 0 and 10: both are ours, and only they.
    let mut n = node(149, Presence::Share);
    let t = meet(&mut n, &seq(PHONE_SEQ));
    let slots = multicast_slots(&mut n, t);
    assert!(!slots.is_empty());
    assert!(slots.iter().all(|s| [0, 10].contains(s)), "{slots:?}");
}

// spec: AWDL-12, AWDL-16
#[test]
fn a_shared_radio_sends_unicast_with_acks_and_only_in_slots_both_are_on_its_channel() {
    let mut n = node(6, Presence::Share);
    let mut t = meet(&mut n, &seq(PHONE_SEQ));
    let mut slots = std::collections::BTreeSet::new();
    for i in 0..4 {
        let p = Ipv6Packet::echo_request(US, PHONE, 1, i, b"payload");
        n.handle(Input::Outbound { now: t, packet: p })
            .for_each(drop);
        for _ in 0..(32 * SLOT_US / 256) {
            t = t.plus(256);
            let a = tick(&mut n, t);
            let ours = transmits(&a)
                .into_iter()
                .find(|f| f.to == PHONE && f.bytes.ends_with(b"payload"))
                .cloned();
            if let Some(f) = ours {
                assert!(!f.no_ack, "a shared radio waits for ACKs");
                slots.insert(n.clock().slot(t));
                break;
            }
        }
        t = t.plus(SLOT_US);
    }
    assert_eq!(slots.into_iter().collect::<Vec<_>>(), [8]);
}

// spec: AWDL-12
#[test]
fn peer_info_reports_the_announced_overlap_with_the_master() {
    // Shared on 6: one of the master's sixteen slots names 6.
    let mut n = node(6, Presence::Share);
    meet(&mut n, &seq(PHONE_SEQ));
    let info = n.describe(PHONE);
    assert_eq!(info.overlap_slots, Some(1));
    assert_eq!(info.dominant_channel, Some(149));
    assert!(info.sync_master);
    // Fixed on 149 shares the master's five slots on it.
    let mut n = node(149, Presence::Fixed);
    meet(&mut n, &seq(PHONE_SEQ));
    assert_eq!(n.describe(PHONE).overlap_slots, Some(5));
    // Shared on 44, which the master never visits: NO OVERLAP shows as the
    // sync master with no shared slot, and the channel to move to.
    let mut n = node(44, Presence::Share);
    meet(&mut n, &seq(PHONE_SEQ));
    let info = n.describe(PHONE);
    assert_eq!(info.overlap_slots, Some(0));
    assert_eq!(info.dominant_channel, Some(149));
    assert!(info.sync_master);
    assert_eq!(n.no_overlap(), Some((PHONE, 149)));
    // A peer that hasn't announced a sequence has no overlap to report.
    let unknown = n.describe(MacAddr([9; 6]));
    assert_eq!((unknown.overlap_slots, unknown.sync_master), (None, false));
}

// spec: AWDL-12
#[test]
fn a_shared_radio_returns_to_overlap_when_the_master_moves_to_its_channel() {
    let mut n = node(44, Presence::Share);
    meet(&mut n, &seq(PHONE_SEQ));
    assert_eq!(n.no_overlap(), Some((PHONE, 149)));
    let mut moved = PHONE_SEQ;
    moved[1] = 44;
    moved[2] = 44;
    let t = START.plus(2_000_000);
    feed(&mut n, t, &phone_frame(subtype::PSF, &seq(moved), 400 + 4 * 28, 64));
    tick(&mut n, t.plus(100));
    // The next tick's election adopts what the master now announces.
    let t = START.plus(3_000_000);
    feed(&mut n, t, &phone_frame(subtype::PSF, &seq(moved), 400 + 4 * 42, 64));
    tick(&mut n, t);
    assert_eq!(n.no_overlap(), None);
    let mut want = [0; SLOTS];
    want[1] = 44;
    want[2] = 44;
    assert_eq!(n.sequence().channels(), want);
    assert_eq!(n.describe(PHONE).overlap_slots, Some(2));
}

/// A TCP segment from the phone to us carrying only an ACK (or SYN-ACK).
fn tcp_ack_from_phone(sport: u16, ack: u32, syn: bool) -> Ipv6Packet {
    let mut seg = vec![0u8; 20];
    seg[0..2].copy_from_slice(&sport.to_be_bytes());
    seg[2..4].copy_from_slice(&40000u16.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = 5 << 4;
    seg[13] = if syn { 0x12 } else { 0x10 };
    let mut data = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
    data.extend(PHONE.link_local().octets());
    data.extend(US.link_local().octets());
    data.extend(seg);
    Ipv6Packet {
        dst: US,
        src: PHONE,
        data,
    }
}

/// The phone's PSF as it would send it at `t`, so a long run keeps its
/// master.
fn keep_master(n: &mut Node, t: Time, sequence: &Sequence) {
    let counter = 456 + (t.since(START.plus(1_000_000)) / (16 * TU)) as u16 * 4;
    feed(n, t, &phone_frame(subtype::PSF, sequence, counter, 64));
}

fn adaptive_node(adaptive: bool) -> (Node, Time) {
    let radio = RadioConstraints {
        channel: Channel(6),
        presence: Presence::Fixed,
    };
    let mut cfg = Config::new(US, "owly", radio);
    cfg.adaptive_rate = adaptive;
    cfg.rate = TxRate::Legacy(108);
    let mut phone = PHONE_SEQ;
    phone[3] = 6;
    let mut n = Node::new(cfg, START);
    let t = meet(&mut n, &seq(phone));
    (n, t)
}

/// Sends one packet to the phone and returns the rate of its frame.
fn send_one(n: &mut Node, from: Time, i: u16) -> (Time, TxRate) {
    let p = Ipv6Packet::echo_request(US, PHONE, 2, i, b"payload");
    let mut t = from;
    let mut a: Vec<Action> = n
        .handle(Input::Outbound { now: from, packet: p })
        .collect();
    for _ in 0..4000 {
        if let Some(f) = transmits(&a)
            .into_iter()
            .find(|f| f.to == PHONE && f.bytes.ends_with(b"payload"))
        {
            return (t, f.rate);
        }
        t = t.plus(500);
        a = tick(n, t);
    }
    panic!("packet {i} never sent from {from:?}");
}

#[test]
fn a_fixed_rate_node_ignores_acks() {
    let (mut n, mut t) = adaptive_node(false);
    feed(&mut n, t, &data_from_phone(&tcp_ack_from_phone(5000, 1, true)));
    for i in 0..30u16 {
        let (at, rate) = send_one(&mut n, t, i);
        assert_eq!(rate, TxRate::Legacy(108));
        t = at.plus(400_000);
        let ack = tcp_ack_from_phone(5000, 1 + (i as u32 + 1) * 500_000, false);
        feed(&mut n, t, &data_from_phone(&ack));
    }
    assert!(n.take_rate_changes().is_empty());
}

#[test]
fn an_adaptive_node_starts_at_ofdm_24_and_climbs_while_acks_show_more_goodput() {
    let (mut n, mut t) = adaptive_node(true);
    let t0 = t;
    let mut phone = PHONE_SEQ;
    phone[3] = 6;
    let phone = seq(phone);
    feed(&mut n, t, &data_from_phone(&tcp_ack_from_phone(5000, 1000, true)));
    let mut ack = 1000u32;
    let mut rates = Vec::new();
    for i in 0..80u16 {
        let (at, rate) = send_one(&mut n, t, i);
        rates.push(rate);
        // Each 500 ms step the phone acknowledges more at the higher rates.
        let step = match rate {
            TxRate::Ht { mcs, .. } => 100_000 + 100_000 * (mcs as u32 - 2),
            _ => 100_000,
        };
        ack = ack.wrapping_add(step);
        t = at.plus(1).max(t0.plus((i as u64 + 1) * 500_000));
        feed(&mut n, t, &data_from_phone(&tcp_ack_from_phone(5000, ack, false)));
        keep_master(&mut n, t, &phone);
    }
    assert_eq!(rates[0], TxRate::Legacy(48), "starts at OFDM 24 Mbit/s");
    assert!(
        matches!(rates.last(), Some(TxRate::Ht { mcs, .. }) if *mcs >= 5),
        "{:?}",
        &rates[rates.len() - 5..]
    );
    let changes = n.take_rate_changes();
    assert!(!changes.is_empty());
    assert!(changes.iter().all(|c| c.peer == PHONE));
    assert!(n.rate_control().goodput(PHONE).is_some());
    // Action frames and multicast stay at the basic rate.
    let a = tick(&mut n, t.plus(300_000));
    for f in transmits(&a).into_iter().filter(|f| f.is_action()) {
        assert_eq!(f.rate, TxRate::BASIC);
    }
}

#[test]
fn trickling_acks_leave_the_rate_alone() {
    let (mut n, mut t) = adaptive_node(true);
    feed(&mut n, t, &data_from_phone(&tcp_ack_from_phone(5000, 1, true)));
    // Idle: a few small acks, long gaps.
    for i in 0..20u16 {
        let (at, rate) = send_one(&mut n, t, i);
        assert_eq!(rate, TxRate::Legacy(48));
        t = at.plus(2_000_000);
        let ack = tcp_ack_from_phone(5000, 1 + (i as u32 + 1) * 1000, false);
        feed(&mut n, t, &data_from_phone(&ack));
    }
    assert!(n.take_rate_changes().is_empty());
}

const MAC_CH44_SEQ: [u8; SLOTS] = [44, 44, 149, 0, 0, 0, 0, 0, 6, 44, 44, 0, 0, 0, 0, 0];

#[test]
fn visit_presence_sweeps_discovers_syncs_and_gates_tx_to_visited_slots() {
    let mut n = node(36, Presence::Visit(Channel(44)));
    // 1. Holds Fixed on the home channel for the initial 2.5s window, then sweeps to ch 44.
    let early = tick(&mut n, START.plus(50_000));
    assert!(!early.iter().any(|a| matches!(a, Action::Visit { .. })));
    assert_eq!(n.sequence().channels(), [36; SLOTS]);
    let a = tick(&mut n, START.plus(2_500_000));
    assert!(
        a.contains(&Action::Visit {
            channel: Channel(44),
            dwell_ms: 80,
        }),
        "expected discovery visit after home-listen window: {a:?}"
    );

    // 2. Arrive on ch 44 at t_arr = START + 2510 ms and hear Mac's MIF at start of slot 0 (aw=512, next_tu=64).
    let t_arr = START.plus(2_510_000);
    let a: Vec<Action> = n
        .handle(Input::RadioChannel {
            now: t_arr,
            on_channel: Some(Channel(44)),
            disabled: false,
        })
        .collect();
    assert!(
        transmits(&a).iter().any(|f| f.is_action()),
        "arrival announces immediately on visited channel"
    );
    let mac_seq = seq(MAC_CH44_SEQ);
    let a = feed(&mut n, t_arr, &phone_frame(subtype::MIF, &mac_seq, 512, 64));
    assert!(a.iter().any(|a| matches!(a, Action::PeerUp(p) if p.mac == PHONE)));
    assert_eq!(n.election().sync, PHONE, "immediately adopts peer as sync master");
    let mut want_seq = [0u8; SLOTS];
    want_seq[0] = 44;
    want_seq[1] = 44;
    want_seq[9] = 44;
    want_seq[10] = 44;
    assert_eq!(n.sequence().channels(), want_seq);
    assert_eq!(n.describe(PHONE).overlap_slots, Some(4));

    // 3. Return home after discovery dwell; outbound unicast & multicast wait while at home on ch 36.
    let t_home = t_arr.plus(80_000);
    n.handle(Input::RadioChannel {
        now: t_home,
        on_channel: None,
        disabled: false,
    })
    .for_each(drop);

    let group = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
    let mut mcast = Ipv6Packet::echo_request(US, PHONE, 7, 1, b"mdns");
    mcast.dst = group;
    let ucast = Ipv6Packet::echo_request(US, PHONE, 7, 2, b"data");
    let a_m: Vec<Action> = n
        .handle(Input::Outbound {
            now: t_home.plus(1_000),
            packet: mcast,
        })
        .collect();
    let a_u: Vec<Action> = n
        .handle(Input::Outbound {
            now: t_home.plus(2_000),
            packet: ucast,
        })
        .collect();
    assert!(
        transmits(&a_m).iter().all(|f| !f.bytes.ends_with(b"mdns"))
            && transmits(&a_u).iter().all(|f| !f.bytes.ends_with(b"data")),
        "data frames must not transmit on non-overlapping home channel 36"
    );

    // 4. Advance until the phase-locked visit for slot 9 (t_arr + 9 * SLOT_US - 18_000 us).
    let slot9_start = t_arr.plus(9 * SLOT_US);
    let expected_req = slot9_start.minus(18_000);
    let a = tick(&mut n, expected_req);
    assert!(
        a.contains(&Action::Visit {
            channel: Channel(44),
            dwell_ms: 144,
        }),
        "expected phase-locked 2-slot visit 18 ms before slot 9: {a:?}"
    );

    // 5. Radio arrives 10 ms later (8 ms before slot 9), then at slot 9 unicast flushes and at slot 10 multicast flushes!
    n.handle(Input::RadioChannel {
        now: expected_req.plus(10_000),
        on_channel: Some(Channel(44)),
        disabled: false,
    })
    .for_each(drop);
    let a_s9 = tick(&mut n, slot9_start.plus(1_000));
    assert!(
        transmits(&a_s9)
            .iter()
            .any(|f| f.to == PHONE && f.bytes.ends_with(b"data")),
        "unicast flushes once on ch 44 in slot 9"
    );
    let slot10_start = t_arr.plus(10 * SLOT_US);
    let a_s10 = tick(&mut n, slot10_start.plus(1_000));
    assert!(
        transmits(&a_s10)
            .iter()
            .any(|f| f.to == group && f.bytes.ends_with(b"mdns")),
        "multicast flushes once on ch 44 in multicast slot 10"
    );

    // 6. Kernel circuit-breaker (`disabled: true`) falls back cleanly to Fixed on home channel 36.
    n.handle(Input::RadioChannel {
        now: slot10_start.plus(20_000),
        on_channel: None,
        disabled: true,
    })
    .for_each(drop);
    assert_eq!(n.sequence().channels(), [36; SLOTS]);
    let a_after = tick(&mut n, slot10_start.plus(900_000));
    assert!(
        !a_after.iter().any(|a| matches!(a, Action::Visit { .. })),
        "no further visits requested after disabled=true"
    );
}

#[test]
fn visit_peer_survives_transient_gap_and_expires_after_15s() {
    let mut n = node(36, Presence::Visit(Channel(44)));
    let t0 = START.plus(60_000);
    n.handle(Input::RadioChannel {
        now: t0,
        on_channel: Some(Channel(44)),
        disabled: false,
    })
    .for_each(drop);
    let mac_seq = seq(MAC_CH44_SEQ);
    let up = feed(&mut n, t0, &phone_frame(subtype::MIF, &mac_seq, 512, 64));
    assert!(up.iter().any(|a| matches!(a, Action::PeerUp(p) if p.mac == PHONE)));

    // 6s gap would have dropped a Fixed peer (5s), but Visit keeps it alive.
    let a6 = tick(&mut n, t0.plus(6_000_000));
    assert!(!a6.iter().any(|a| matches!(a, Action::PeerDown(m) if *m == PHONE)));

    // Past 30s, it expires cleanly.
    let a31 = tick(&mut n, t0.plus(31_000_000));
    assert!(a31.iter().any(|a| matches!(a, Action::PeerDown(m) if *m == PHONE)));
}

#[test]
fn visit_recovers_after_transient_disable_and_keeps_peer_alive() {
    let mut n = node(36, Presence::Visit(Channel(44)));
    let t0 = START.plus(60_000);
    n.handle(Input::RadioChannel {
        now: t0,
        on_channel: Some(Channel(44)),
        disabled: false,
    })
    .for_each(drop);
    let mac_seq = seq(MAC_CH44_SEQ);
    let up = feed(&mut n, t0, &phone_frame(subtype::MIF, &mac_seq, 512, 64));
    assert!(up.iter().any(|a| matches!(a, Action::PeerUp(p) if p.mac == PHONE)));

    // Kernel trips off-channel visits (`disabled: true`): falls back to home channel 36.
    let t_dis = t0.plus(100_000);
    n.handle(Input::RadioChannel {
        now: t_dis,
        on_channel: None,
        disabled: true,
    })
    .for_each(drop);
    assert_eq!(n.sequence().channels(), [36; SLOTS]);

    // After 2s cooldown, a recovery visit probe is emitted and the peer is not dropped at 6s.
    let a_probe = tick(&mut n, t_dis.plus(2_100_000));
    assert!(a_probe.iter().any(|a| matches!(a, Action::Visit { .. })));
    let a_6s = tick(&mut n, t0.plus(6_000_000));
    assert!(!a_6s.iter().any(|a| matches!(a, Action::PeerDown(m) if *m == PHONE)));

    // Once the radio confirms recovery (`disabled: false`), visiting sequence resumes.
    n.handle(Input::RadioChannel {
        now: t0.plus(6_100_000),
        on_channel: None,
        disabled: false,
    })
    .for_each(drop);
    assert!(n.sequence().channels().contains(&44));
}

#[test]
fn visit_shares_home_channel_when_master_announces_more_home_slots() {
    let mut n = node(165, Presence::Visit(Channel(44)));
    let t0 = START.plus(60_000);
    let mac_seq = seq([165, 165, 149, 0, 0, 0, 0, 165, 6, 165, 44, 165, 0, 0, 0, 165]);
    let a_feed = feed(&mut n, t0, &phone_frame(subtype::MIF, &mac_seq, 512, 64));
    assert!(
        !a_feed.iter().any(|a| matches!(a, Action::Visit { .. })),
        "no off-channel visits when sharing peer's home slots"
    );

    assert_eq!(n.sequence().channels(), [165; 16]);
    assert_eq!(n.describe(PHONE).overlap_slots, Some(6));

    // While home-synced, behaves like Fixed: both multicast and unicast flush on home ch 165.
    let group = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
    let mut mcast = Ipv6Packet::echo_request(US, PHONE, 7, 1, b"mdns");
    mcast.dst = group;
    let ucast = Ipv6Packet::echo_request(US, PHONE, 7, 2, b"data");
    let t_s1 = t0.plus(SLOT_US + 5_000);
    let a_m: Vec<Action> = n
        .handle(Input::Outbound {
            now: t_s1,
            packet: mcast,
        })
        .collect();
    assert!(
        !a_m.iter().any(|a| matches!(a, Action::Visit { .. }))
            && transmits(&a_m)
                .iter()
                .any(|f| f.to == group && f.bytes.ends_with(b"mdns")),
        "multicast flushes on home ch 165 like Fixed while home-synced"
    );
    let a_u: Vec<Action> = n
        .handle(Input::Outbound {
            now: t_s1.plus(1_000),
            packet: ucast,
        })
        .collect();
    assert!(
        !a_u.iter().any(|a| matches!(a, Action::Visit { .. }))
            && transmits(&a_u)
                .iter()
                .any(|f| f.to == PHONE && f.bytes.ends_with(b"data") && f.no_ack),
        "unicast flushes on home ch 165 with no_ack in shared slot 1 without hopping"
    );

    // At ch-44 slot 10 lead time, still emits zero visits.
    let a_s10 = tick(&mut n, t0.plus(10 * SLOT_US).minus(18_000));
    assert!(!a_s10.iter().any(|a| matches!(a, Action::Visit { .. })));

    // Once the peer expires, home_synced clears and off-channel discovery visits resume.
    let a_exp = tick(&mut n, t0.plus(31_000_000));
    assert!(a_exp.iter().any(|a| matches!(a, Action::PeerDown(m) if *m == PHONE)));
    let a_disc = tick(&mut n, t0.plus(32_000_000));
    assert!(
        a_disc.iter().any(|a| matches!(a, Action::Visit { channel: Channel(44), .. })),
        "discovery visits resume after home-synced peer expires: {a_disc:?}"
    );
}

#[test]
fn visit_stays_home_when_peer_offers_two_home_slots() {
    let mut n = node(165, Presence::Visit(Channel(44)));
    let t0 = START.plus(60_000);
    let mac_seq = seq([44, 44, 149, 0, 0, 0, 165, 165, 6, 44, 44, 0, 0, 0, 0, 0]);
    let a = feed(&mut n, t0, &phone_frame(subtype::MIF, &mac_seq, 512, 64));
    assert!(!a.iter().any(|a| matches!(a, Action::Visit { .. })));
    assert_eq!(n.describe(PHONE).overlap_slots, Some(2));
    // Even after 3s past startup, still stays on home channel without hopping to ch 44.
    let a_late = tick(&mut n, t0.plus(3_000_000));
    assert!(!a_late.iter().any(|a| matches!(a, Action::Visit { .. })));
}
