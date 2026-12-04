//! A radio with no monitor mode: MediaTek's gen4m driver (the Jolla phone),
//! which owly-awdl drives through two vendor primitives instead.
//!
//! Its [`Air`] sends a frame as an nl80211 vendor command (OUI 0x000CE7,
//! subcommand 91) that has the firmware transmit it on the station's
//! channel, and receives what the firmware's ICS sniffer delivers on
//! `/dev/fw_log_ics`. AWDL uses Fixed presence on the connected
//! station channel with a fixed announcement schedule, unless radio.toml
//! says `presence = "shared"` (opt-in, untested on the device): then the node
//! follows the master's sequence and announces only its slots on the station
//! channel, which must be 6, 44 or 149. No manual channel
//! setting or per-slot radio hopping is used. There is no monitor
//! interface. `awdl0` is the same TAP device [`Native`] makes.
//!
//! `/etc/owly/radio.toml` selects it with `backend = "mediatek"`; `station`
//! names the interface (`wlan0` by default). Explicit `presence = "standalone"`
//! uses the gen4m `AWDL_CTRL` standalone op to hold the disconnected station on
//! channels 44, 149, then 6. It never disconnects or changes Wi-Fi management
//! settings.

mod ics;

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use owly_awdl::driver::{Air, AirEvent, Received};
use owly_awdl::frame::Frame;
use owly_awdl::{Channel, Config, Presence, RadioConstraints};
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::{CONFIG, Config as RadioConfig, MediatekPresence, TxRateChoice};
use crate::injection::AWDL_IFACE;
use crate::native::{Native, if_index};
use crate::netlink::{Attrs, Genl};
use crate::probe::missing;
use crate::quirks::Mode;
use crate::radio::{Announce, Backend, Capabilities, Error, Link, LinkState, Status};
use crate::rtnl::Rtnl;
use crate::sys::{Ops, System};

/// The interface to use when radio.toml names none.
pub const STATION: &str = "wlan0";
/// The ICS sniffer's character device.
pub const ICS_DEVICE: &str = "/dev/fw_log_ics";

const CMD_VENDOR: u8 = 103;
const ATTR_IFINDEX: u16 = 3;
const ATTR_VENDOR_ID: u16 = 195;
const ATTR_VENDOR_SUBCMD: u16 = 196;
const ATTR_VENDOR_DATA: u16 = 197;
/// MediaTek OUI and raw injection command: flag byte followed by the MPDU.
const VENDOR_MTK: u32 = 0x0000_0CE7;
const SUBCMD_INJECT_RAW: u32 = 91;
/// MediaTek gen4m AWDL control command: `[op][payload]`; op 1 is `TX_BATCH`,
/// 1..16 entries of `[flags][rate][le16 len][frame]`, replying how many it queued.
const SUBCMD_AWDL_CTRL: u32 = 94;
const AWDL_OP_TX_BATCH: u8 = 1;
const AWDL_OP_OFFCHANNEL: u8 = 4;
/// Attribute of the reply holding the number of frames queued.
const ATTR_QUEUED: u16 = 1;

/// `_IOW(0xfc, 1, int)` and `_IOW(0xfc, 0, int)`, whose argument is the
/// value itself.
const ICS_SET_LEVEL: u32 = 0x4004_fc01;
const ICS_ON_OFF: u32 = 0x4004_fc00;

/// `Air` on the vendor command and the ICS sniffer.
struct MediatekAir {
    genl: Genl,
    ifindex: u32,
    ics: AsyncFd<IcsDevice>,
    buf: Vec<u8>,
    stream: ics::IcsStream,
    /// Events read and not yet handed out: a read may hold several records.
    pending: VecDeque<AirEvent>,
    /// Send unicast data at the scheduler's per-frame rate through `TX_BATCH`,
    /// instead of vendor 91's lowest basic rate. On by default; cleared for
    /// good if the driver lacks it.
    rated: bool,
    standalone: bool,
    visits_unsupported: bool,
    visits_retry_at: Option<Instant>,
}

impl MediatekAir {
    fn open(iface: &str, rated: bool, standalone: Option<(u8, crate::radio::MacAddr, Instant)>) -> io::Result<MediatekAir> {
        let ifindex = if_index(iface)?;
        let mut genl = Genl::open("nl80211")?;
        if standalone.is_some() && standalone_request(&mut genl, ifindex, 2, 0)?.active() {
            return Err(io::Error::other("Standalone is already in use."));
        }
        let ics = open_sniffer()?;
        let mut air = MediatekAir {
            genl,
            ifindex,
            ics: register_ics(ics)?,
            buf: vec![0; 64 * 1024],
            stream: ics::IcsStream::default(),
            pending: VecDeque::new(),
            rated,
            standalone: false,
            visits_unsupported: false,
            visits_retry_at: None,
        };
        if let Some((channel, mac, deadline)) = standalone {
            retry_busy_start(
                deadline,
                || standalone_request(&mut air.genl, ifindex, 1, channel),
                Instant::now,
                std::thread::sleep,
            )?;
            air.standalone = true;
            for _ in 0..30 {
                let state = standalone_request(&mut air.genl, ifindex, 2, 0)?;
                if !state.active() {
                    return Err(io::Error::other(format!("Standalone ended: reason {}.", state.reason())));
                }
                if state.ready() {
                    if state.channel() != channel || state.0[8..14] != mac.0 {
                        return Err(io::Error::other("Standalone channel or MAC mismatch."));
                    }
                    return Ok(air);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "No standalone grant within 3 seconds."));
        }
        Ok(air)
    }
}

// Initial admission requires idle AIS; a scan can refuse every channel at once.
fn retry_busy_start<T>(
    deadline: Instant,
    mut request: impl FnMut() -> io::Result<T>,
    mut now: impl FnMut() -> Instant,
    mut pause: impl FnMut(Duration),
) -> io::Result<T> {
    loop {
        match request() {
            Err(e) if e.raw_os_error() == Some(nix::libc::EBUSY) => {
                let left = deadline.saturating_duration_since(now());
                if left.is_zero() {
                    return Err(e);
                }
                pause(left.min(Duration::from_millis(100)));
            }
            result => return result,
        }
    }
}

impl Drop for MediatekAir {
    fn drop(&mut self) {
        if self.standalone
            && let Err(e) = standalone_request(&mut self.genl, self.ifindex, 0, 0)
        {
            tracing::warn!("Standalone stop failed; driver lease remains responsible: {e}");
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StandaloneState([u8; 24]);

impl StandaloneState {
    fn parse(data: &[u8]) -> io::Result<Self> {
        let state: [u8; 24] = data.try_into().map_err(|_| io::Error::other("Invalid standalone status length."))?;
        if state[0] != 1 || state[1] > 2 || state[3] > 60 || state[5] > 5
            || state[6..8] != [0, 0] || state[14..16] != [0, 0]
            || (state[1] != 0 && !airdrop_channel(state[2])) {
            return Err(io::Error::other("Invalid standalone status layout."));
        }
        Ok(Self(state))
    }
    fn active(self) -> bool { self.0[1] != 0 }
    fn ready(self) -> bool { self.0[1] == 2 }
    fn channel(self) -> u8 { self.0[2] }
    fn reason(self) -> u8 { self.0[5] }
}

fn standalone_payload(action: u8, channel: u8) -> io::Result<[u8; 7]> {
    match action {
        0 | 2 if channel == 0 => Ok([5, action, 0, 0, 0, 0, 0]),
        // Six-second lease, five-second grants; no settings or network changes.
        1 if airdrop_channel(channel) => Ok([5, 1, channel, 6, 0, 0x88, 0x13]),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid standalone request.")),
    }
}

fn standalone_request(genl: &mut Genl, ifindex: u32, action: u8, channel: u8) -> io::Result<StandaloneState> {
    let mut attrs = Attrs::new();
    attrs.u32(ATTR_IFINDEX, ifindex)
        .u32(ATTR_VENDOR_ID, VENDOR_MTK)
        .u32(ATTR_VENDOR_SUBCMD, SUBCMD_AWDL_CTRL)
        .bytes(ATTR_VENDOR_DATA, &standalone_payload(action, channel)?);
    let reply = genl.request(CMD_VENDOR, 0, &attrs)?;
    reply.iter().flat_map(|m| crate::netlink::attrs(m))
        .find(|(t, _)| *t == ATTR_VENDOR_DATA)
        .and_then(|(_, d)| crate::netlink::attrs(d).find(|(t, _)| *t == 3))
        .map(|(_, d)| StandaloneState::parse(d))
        .unwrap_or_else(|| Err(io::Error::other("Missing standalone status.")))
}

/// Returns `Some(recovering)` when a visit request may be sent, `None` when
/// standalone, permanently unsupported, or still inside a kernel-disable cooldown.
fn visit_can_try(
    standalone: bool,
    unsupported: bool,
    retry_at: Option<Instant>,
    now: Instant,
) -> Option<bool> {
    if standalone || unsupported {
        return None;
    }
    match retry_at {
        Some(at) if now < at => None,
        Some(_) => Some(true),
        None => Some(false),
    }
}

pub fn standalone_supported(station: &str) -> io::Result<bool> {
    match standalone_request(&mut Genl::open("nl80211")?, if_index(station)?, 2, 0) {
        Ok(_) => Ok(true),
        Err(e) if e.raw_os_error() == Some(nix::libc::EOPNOTSUPP) => Ok(false),
        Err(e) => Err(e),
    }
}

fn standalone_channels(cfg: &RadioConfig) -> Result<Vec<Channel>, Error> {
    let channels = cfg.channels.as_deref().unwrap_or(&[44, 149, 6]);
    if channels.is_empty() || channels.len() > 3 || channels.iter().enumerate()
        .any(|(i, c)| !airdrop_channel(*c) || channels[..i].contains(c)) {
        return Err(Error::not_now("Standalone channels must be distinct members of 44, 149, 6."));
    }
    Ok(channels.iter().copied().map(Channel).collect())
}

// No live node is required: startup recovery also releases a crashed daemon's hold.
fn recover_standalone(station: &str) -> io::Result<()> {
    if !System.exists(station) {
        return Ok(()); // adapter removal/reset also cancels the kernel lease
    }
    let mut genl = Genl::open("nl80211")?;
    let index = match if_index(station) {
        Ok(i) => i,
        Err(e) if e.raw_os_error() == Some(nix::libc::ENODEV) => return Ok(()),
        Err(e) => return Err(e),
    };
    match standalone_request(&mut genl, index, 2, 0) {
        Ok(state) if !state.active() => return Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(nix::libc::EOPNOTSUPP | nix::libc::ENETDOWN)) => return Ok(()),
        Err(e) => return Err(e),
        _ => {}
    }
    for _ in 0..5 {
        let stopped = standalone_request(&mut genl, index, 0, 0);
        let status = standalone_request(&mut genl, index, 2, 0)?;
        if !status.active() {
            return Ok(());
        }
        tracing::warn!("Standalone cleanup still active: {stopped:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::other("Driver standalone cleanup has not completed."))
}

/// The driver's per-frame rate selector (`TX_BATCH`): 0 keeps the driver default,
/// 0x01..0x08 are OFDM 6..54 Mbit/s, 0x10..0x17 are HT MCS0..7. Unsupported
/// two-stream MCS rates fall back to 0 (driver default).
fn batch_rate_code(rate: owly_awdl::TxRate) -> u8 {
    match rate {
        // Radiotap units of 500 kbit/s: 6, 9, 12, 18, 24, 36, 48, 54 Mbit/s.
        owly_awdl::TxRate::Legacy(r) => match r {
            12 => 0x01,
            18 => 0x02,
            24 => 0x03,
            36 => 0x04,
            48 => 0x05,
            72 => 0x06,
            96 => 0x07,
            108 => 0x08,
            _ => 0,
        },
        owly_awdl::TxRate::Ht { mcs, .. } if mcs <= 7 => 0x10 + mcs,
        owly_awdl::TxRate::Ht { .. } => 0,
    }
}

/// A TX_BATCH request holding one frame. Action frames and multicast keep the
/// driver default rate, as before; only unicast data is rated.
#[cfg(test)]
fn batch_request(ifindex: u32, frame: &Frame) -> Attrs {
    batch_request_for(ifindex, frame, false)
}

fn batch_request_for(ifindex: u32, frame: &Frame, standalone: bool) -> Attrs {
    let rate = if frame.is_action() || frame.to.is_multicast() {
        0
    } else {
        batch_rate_code(frame.rate)
    };
    let mut data = Vec::with_capacity(frame.bytes.len() + 5);
    data.push(AWDL_OP_TX_BATCH);
    data.push(u8::from(frame.no_ack));
    data.push(if standalone { rate.max(1) } else { rate });
    data.extend_from_slice(&(frame.bytes.len() as u16).to_le_bytes());
    data.extend_from_slice(&frame.bytes);
    let mut attrs = Attrs::new();
    attrs
        .u32(ATTR_IFINDEX, ifindex)
        .u32(ATTR_VENDOR_ID, VENDOR_MTK)
        .u32(ATTR_VENDOR_SUBCMD, SUBCMD_AWDL_CTRL)
        .bytes(ATTR_VENDOR_DATA, &data);
    attrs
}

// This character device returns zero for an empty ring, not end-of-stream.
fn read_ics(fd: &OwnedFd, bytes: &mut [u8]) -> io::Result<usize> {
    match nix::unistd::read(fd, bytes)? {
        0 => Err(io::ErrorKind::WouldBlock.into()),
        n => Ok(n),
    }
}

impl Air for MediatekAir {
    async fn recv(&mut self) -> io::Result<Received> {
        loop {
            if let AirEvent::Frame(rx) = self.recv_event().await? {
                return Ok(rx);
            }
        }
    }

    async fn recv_event(&mut self) -> io::Result<AirEvent> {
        loop {
            if let Some(ev) = self.pending.pop_front() {
                return Ok(ev);
            }
            let mut guard = self.ics.readable().await?;
            let read = guard.try_io(|fd| read_ics(&fd.get_ref().fd, &mut self.buf));
            match read {
                Ok(Ok(n)) => {
                    for ev in self.stream.feed_events(&self.buf[..n]) {
                        match ev {
                            ics::IcsEvent::Frame { bytes, rssi } => {
                                self.pending.push_back(AirEvent::Frame(Received { bytes, rssi }));
                            }
                            ics::IcsEvent::Visit { event: 1, channel, .. } => {
                                self.visits_retry_at = None;
                                self.pending.push_back(AirEvent::Channel {
                                    on_channel: Some(channel),
                                    disabled: false,
                                });
                            }
                            ics::IcsEvent::Visit { event: 2 | 3, .. } => {
                                self.pending.push_back(AirEvent::Channel {
                                    on_channel: None,
                                    disabled: false,
                                });
                            }
                            ics::IcsEvent::Visit { event: 5, reason, .. } => {
                                tracing::warn!("off-channel visits disabled by kernel (reason {reason}); pausing visits for 1s");
                                self.visits_retry_at = Some(Instant::now() + Duration::from_secs(1));
                                self.pending.push_back(AirEvent::Channel {
                                    on_channel: None,
                                    disabled: true,
                                });
                            }
                            ics::IcsEvent::Visit { .. } => {}
                        }
                    }
                }
                Ok(Err(e)) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("{ICS_DEVICE} failed: {e}"),
                    ));
                }
                Err(_would_block) => {}
            }
        }
    }

    fn visit(&mut self, channel: u8, dwell_ms: u16) {
        let Some(recovering) = visit_can_try(
            self.standalone,
            self.visits_unsupported,
            self.visits_retry_at,
            Instant::now(),
        ) else {
            return;
        };
        let dwell = dwell_ms.to_le_bytes();
        let data = [AWDL_OP_OFFCHANNEL, channel, 0, dwell[0], dwell[1]];
        let mut attrs = Attrs::new();
        attrs
            .u32(ATTR_IFINDEX, self.ifindex)
            .u32(ATTR_VENDOR_ID, VENDOR_MTK)
            .u32(ATTR_VENDOR_SUBCMD, SUBCMD_AWDL_CTRL)
            .bytes(ATTR_VENDOR_DATA, &data);
        match self.genl.request(CMD_VENDOR, 0, &attrs) {
            Ok(_) => {
                if recovering {
                    tracing::info!("off-channel visits recovered on ch {channel}");
                    self.visits_retry_at = None;
                    self.pending.push_back(AirEvent::Channel {
                        on_channel: None,
                        disabled: false,
                    });
                }
            }
            Err(e) if matches!(e.raw_os_error(), Some(nix::libc::EPERM | nix::libc::EOPNOTSUPP)) => {
                // Note: op6 visits may not be active until airdropd finishes enabling op6 (~50 ms
                // after Acquire), so only disable after EOPNOTSUPP, not transient early EPERM.
                if e.raw_os_error() == Some(nix::libc::EOPNOTSUPP) {
                    tracing::warn!("off-channel visit to ch {channel} unsupported ({e}); falling back to fixed");
                    self.visits_unsupported = true;
                    self.pending.push_back(AirEvent::Channel {
                        on_channel: None,
                        disabled: true,
                    });
                } else if recovering {
                    self.visits_retry_at = Some(Instant::now() + Duration::from_secs(1));
                } else {
                    tracing::debug!("off-channel visit not yet permitted ({e})");
                }
            }
            Err(e) => {
                tracing::debug!("off-channel visit to ch {channel} skipped: {e}");
            }
        }
    }

    fn send(&mut self, frame: Frame) -> Result<(), Frame> {
        if self.rated {
            let a = batch_request_for(self.ifindex, &frame, self.standalone);
            match self.genl.request(CMD_VENDOR, 0, &a) {
                Ok(reply) => {
                    // The driver says how many of the (one) frame it took; none
                    // means it is out of command descriptors, so try again later
                    // instead of losing the frame as vendor 91 silently does.
                    let queued = reply
                        .iter()
                        .flat_map(|m| crate::netlink::attrs(m))
                        .find(|(t, _)| *t == ATTR_VENDOR_DATA)
                        .and_then(|(_, d)| crate::netlink::attrs(d).find(|(t, _)| *t == ATTR_QUEUED))
                        .and_then(|(_, v)| crate::netlink::as_u32(v));
                    return if queued == Some(0) || self.standalone && queued != Some(1) { Err(frame) } else { Ok(()) };
                }
                Err(e) if e.raw_os_error() == Some(nix::libc::ENOBUFS) => return Err(frame),
                Err(e) if self.standalone => {
                    tracing::warn!("Standalone TX_BATCH refused: {e}");
                    return Err(frame);
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(nix::libc::EOPNOTSUPP | nix::libc::EINVAL)
                    ) =>
                {
                    // A driver without `TX_BATCH` (or one that refuses this rate)
                    // answers EOPNOTSUPP or EINVAL: use the raw-inject path from now on.
                    tracing::warn!("TX_BATCH unsupported ({e}); sending at the driver's default rate");
                    self.rated = false;
                }
                Err(e) => {
                    tracing::debug!("TX_BATCH transient error ({e}); retrying later");
                    return Err(frame);
                }
            }
        }
        // Rate selection remains in the driver; preserve the scheduler's ACK policy.
        let a = injection_request(self.ifindex, &frame);
        match self.genl.request(CMD_VENDOR, 0, &a) {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(nix::libc::ENOBUFS) => Err(frame),
            Err(e) => {
                tracing::debug!("couldn't inject a frame: {e}");
                Ok(())
            }
        }
    }
}

// Vendor subcmd 91 raw injection; bit 0 suppresses hardware ACK retries.
fn injection_request(ifindex: u32, frame: &Frame) -> Attrs {
    let mut data = Vec::with_capacity(frame.bytes.len() + 1);
    data.push(u8::from(frame.no_ack));
    data.extend_from_slice(&frame.bytes);
    let mut attrs = Attrs::new();
    attrs.u32(ATTR_IFINDEX, ifindex)
        .u32(ATTR_VENDOR_ID, VENDOR_MTK)
        .u32(ATTR_VENDOR_SUBCMD, SUBCMD_INJECT_RAW)
        .bytes(ATTR_VENDOR_DATA, &data);
    attrs
}

// Closing /dev/fw_log_ics only drops its open count; explicitly stop the feed.
struct IcsDevice {
    fd: OwnedFd,
    control: fn(&OwnedFd, u32, u32) -> io::Result<()>,
}

impl AsRawFd for IcsDevice {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

impl Drop for IcsDevice {
    fn drop(&mut self) {
        if let Err(e) = (self.control)(&self.fd, ICS_ON_OFF, 0) {
            tracing::warn!("ICS capture stop failed: {e}");
        }
    }
}

fn ics_control(fd: &OwnedFd, request: u32, value: u32) -> io::Result<()> {
    #[allow(unsafe_code)]
    // SAFETY: the stock ICS driver takes both ioctl arguments by value.
    let result = unsafe {
        nix::libc::ioctl(fd.as_raw_fd(), request as _, value as nix::libc::c_ulong)
    };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn enable_ics(fd: OwnedFd, control: fn(&OwnedFd, u32, u32) -> io::Result<()>) -> io::Result<IcsDevice> {
    let device = IcsDevice { fd, control };
    for request in [ICS_SET_LEVEL, ICS_ON_OFF] {
        (device.control)(&device.fd, request, 1)?;
    }
    Ok(device)
}

fn register_ics(device: IcsDevice) -> io::Result<AsyncFd<IcsDevice>> {
    #[allow(unsafe_code)]
    // SAFETY: IcsDevice owns a stable descriptor until AsyncFd drops it.
    unsafe { AsyncFd::register(device) }.map_err(|e| io::Error::other(e.to_string()))
}

/// Enables the stock ICS ioctl path; the private SNIFFER command is unsupported.
fn open_sniffer() -> io::Result<IcsDevice> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;

    let fd = open(
        ICS_DEVICE,
        OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io::Error::other(format!("{ICS_DEVICE}: {e}")))?;
    enable_ics(fd, ics_control)
}

/// The MediaTek backend: owly-awdl on the station's own channel.
pub struct Mediatek {
    live: Option<Live>,
}

struct Live {
    node: Native,
    supervisor: JoinHandle<()>,
    stop: watch::Sender<bool>,
}

impl Mediatek {
    pub fn new() -> Self {
        Mediatek { live: None }
    }

    async fn start(&mut self) -> Result<Link, Error> {
        if self.live.is_some() {
            return Err(Error::not_now("The radio is already up."));
        }
        // The file as it is now, not as it was when owlyd started.
        let cfg = RadioConfig::load(std::path::Path::new(CONFIG))
            .map_err(|e| Error::no_radio(format!("Owly's radio settings can't be read: {e}")))?;
        let station = cfg.station.clone().unwrap_or_else(|| STATION.into());
        let presence = cfg
            .mediatek_presence()
            .map_err(|e| Error::no_radio(format!("Owly's radio settings can't be read: {e}")))?;
        let automatic = presence == MediatekPresence::Auto;
        let (peers_tx, peers) = watch::channel(Vec::new());
        let (state_tx, state) = watch::channel(LinkState::Up);
        let (stop, mut stopped) = watch::channel(false);
        let (node, mac, channel, presence) = {
            let station = station.clone();
            tokio::task::spawn_blocking(move || start_node(&station, &cfg, presence, peers_tx))
                .await
                .map_err(|e| Error::no_radio(e.to_string()))??
        };
        let index = node.index;
        let mut failed = node.failed();
        let watched_station = station.clone();
        let supervisor = tokio::spawn(async move {
            let expected_freq = channel.freq_mhz();
            let poll_interval = if presence == MediatekPresence::Standalone {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(5)
            };
            let mut channel_watch = tokio::time::interval(poll_interval);
            loop {
                tokio::select! {
                    _ = stopped.changed() => break,
                    _ = channel_watch.tick() => {
                        let station = watched_station.clone();
                        if presence == MediatekPresence::Standalone {
                            let result = tokio::task::spawn_blocking(move || {
                                let mut genl = Genl::open("nl80211")?;
                                let index = if_index(&station)?;
                                let state = standalone_request(&mut genl, index, 2, 0)?;
                                if !state.active() {
                                    return Err(io::Error::other(format!("Standalone ended: reason {}.", state.reason())));
                                }
                                standalone_request(&mut genl, index, 1, channel.0)
                            }).await;
                            if !matches!(result, Ok(Ok(state)) if state.active()) {
                                state_tx.send_replace(LinkState::Lost(format!("Standalone lease lost: {result:?}")));
                                break;
                            }
                            continue;
                        }
                        let actual = tokio::task::spawn_blocking(move || station_frequency(&System, &station))
                            .await.ok().flatten();
                        if association_changed(expected_freq, actual, automatic) {
                            state_tx.send_replace(LinkState::Lost(format!(
                                "Wi-Fi channel changed during {presence} mode; restart the AirDrop session.",
                                presence = presence.as_str(),
                            )));
                            break;
                        }
                    },
                    Ok(()) = failed.changed() => {
                        if let Some(why) = failed.borrow_and_update().clone() {
                            tracing::warn!("link lost: {why}");
                            state_tx.send_if_modified(|s| {
                                let first = *s == LinkState::Up;
                                if first {
                                    *s = LinkState::Lost(why);
                                }
                                first
                            });
                            break;
                        }
                    }
                }
            }
        });
        self.live = Some(Live {
            node,
            supervisor,
            stop,
        });
        tracing::info!("{} mode up on {station}, channel {}", presence.as_str(), channel.0);
        Ok(Link {
            name: AWDL_IFACE.into(),
            index,
            mac,
            addr: mac.link_local(),
            managed_monitor: presence == MediatekPresence::Standalone,
            announce: Some(match presence {
                MediatekPresence::Fixed | MediatekPresence::Standalone | MediatekPresence::Auto => Announce::FIXED,
                MediatekPresence::Shared | MediatekPresence::Visit => Announce::SHARED,
            }),
            peers,
            state,
        })
    }

    async fn stop(&mut self) {
        if let Some(live) = self.live.take() {
            let _ = live.stop.send(true);
            // Finish a renewal before dropping the node and its kernel session.
            let _ = live.supervisor.await;
            let _ = tokio::task::spawn_blocking(move || live.node.stop()).await;
        }
    }
}

impl Default for Mediatek {
    fn default() -> Self {
        Self::new()
    }
}

// gen4m omits WIPHY_FREQ from GET_INTERFACE; iw link reads associated BSS data.
fn station_frequency(ops: &impl Ops, station: &str) -> Option<u32> {
    ops.link_freq(station).or_else(|| {
        let output = std::process::Command::new("iw")
            .args(["dev", station, "link"]).output().ok()?;
        if !output.status.success() { return None; }
        connected_frequency(std::str::from_utf8(&output.stdout).ok()?)
    })
}

fn association_changed(expected: Option<u32>, actual: Option<u32>, automatic: bool) -> bool {
    match actual {
        Some(frequency) => Some(frequency) != expected,
        None => automatic,
    }
}

fn connected_frequency(link: &str) -> Option<u32> {
    if !link.lines().any(|l| l.trim().starts_with("Connected to ")) {
        return None;
    }
    let value = link.lines().find_map(|l| l.trim().strip_prefix("freq: "))?.trim();
    let mhz = match value.split_once('.') {
        Some((whole, fractional)) if !fractional.is_empty()
            && fractional.bytes().all(|b| b == b'0') => whole,
        Some(_) => return None,
        None => value,
    };
    mhz.parse().ok()
}

/// Conventional 20 MHz 2.4/5 GHz primary channels. The station association
/// still decides availability/regulatory permission; no unassociated retuning.
pub fn supported_fixed_channel(channel: u8) -> bool {
    matches!(channel, 1..=13)
        || ((36..=64).contains(&channel) || (100..=144).contains(&channel))
            && channel.is_multiple_of(4)
        || (149..=177).contains(&channel) && (channel - 149).is_multiple_of(4)
}

/// The channels Apple devices put AWDL slots on.
pub fn airdrop_channel(channel: u8) -> bool {
    matches!(channel, 6 | 44 | 149)
}

#[cfg(test)]
fn fixed_radio(freq: u32) -> Result<RadioConstraints, Error> {
    radio_for(freq, MediatekPresence::Fixed)
}

fn radio_for(freq: u32, presence: MediatekPresence) -> Result<RadioConstraints, Error> {
    let channel = Channel::from_freq_mhz(freq)
        .filter(|c| supported_fixed_channel(c.0))
        .ok_or_else(|| Error::not_now(
            "Fixed mode requires a connected, supported 2.4/5 GHz Wi-Fi channel.",
        ))?;
    match presence {
        MediatekPresence::Fixed | MediatekPresence::Standalone | MediatekPresence::Auto => Ok(RadioConstraints { channel, presence: Presence::Fixed }),
        MediatekPresence::Visit => {
            if airdrop_channel(channel.0) {
                Ok(RadioConstraints { channel, presence: Presence::Fixed })
            } else {
                Ok(RadioConstraints { channel, presence: Presence::Visit(Channel(44)) })
            }
        }
        // The node can share only slots the master announces, and Apple
        // devices announce 6, 44 and 149: elsewhere no slot is ever shared.
        MediatekPresence::Shared if airdrop_channel(channel.0) => {
            Ok(RadioConstraints { channel, presence: Presence::Share })
        }
        MediatekPresence::Shared => Err(Error::not_now(format!(
            "Shared mode needs Wi-Fi on channel 6, 44 or 149, not {}: Apple devices share no AWDL slot with other channels. Move the router or set presence = \"fixed\".",
            channel.0
        ))),
    }
}

fn resolve_for_freq(presence: MediatekPresence, freq: Option<u32>) -> MediatekPresence {
    match (presence, freq) {
        (MediatekPresence::Auto, Some(f)) => {
            if Channel::from_freq_mhz(f).is_some_and(|c| !airdrop_channel(c.0)) {
                MediatekPresence::Visit
            } else {
                MediatekPresence::Fixed
            }
        }
        (MediatekPresence::Auto, None) => MediatekPresence::Standalone,
        (other, _) => other,
    }
}

fn start_node(
    station: &str,
    cfg: &RadioConfig,
    presence: MediatekPresence,
    peers: watch::Sender<Vec<owly_awdl::PeerInfo>>,
) -> Result<(Native, crate::radio::MacAddr, Channel, MediatekPresence), Error> {
    let ops = System;
    let initial_freq = station_frequency(&ops, station);
    let presence = resolve_for_freq(presence, initial_freq);
    let standalone = presence == MediatekPresence::Standalone;
    let mut radio = if standalone {
        if initial_freq.is_some() {
            return Err(Error::not_now("Standalone requires Wi-Fi on and disconnected; it does not disconnect a network."));
        }
        RadioConstraints { channel: standalone_channels(cfg)?[0], presence: Presence::Fixed }
    } else {
        let mut freq = initial_freq;
        for _ in 0..15 {
            if freq.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
            freq = station_frequency(&ops, station);
        }
        let Some(freq) = freq else {
            return Err(Error::not_now(
                "Fixed mode requires a connected, supported 2.4/5 GHz Wi-Fi channel.",
            ));
        };
        radio_for(freq, presence)?
    };
    if presence == MediatekPresence::Visit && !airdrop_channel(radio.channel.0) {
        let visit_ch = standalone_channels(cfg)
            .ok()
            .and_then(|cs| cs.into_iter().find(|c| c.0 != radio.channel.0))
            .unwrap_or(Channel(44));
        radio.presence = Presence::Visit(visit_ch);
    }
    let mac = ops
        .mac(station)
        .ok_or_else(|| Error::no_radio(format!("{station} has no MAC address.")))?;
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "owly".into());
    let channel = radio.channel;
    let mut awdl = Config::new(mac, &name, radio);
    // Per-frame rates through `TX_BATCH` are always tried; a driver without it
    // answers an error once and the backend falls back to vendor subcmd 91 (the
    // driver's lowest basic rate). Unicast data uses `owly-awdl`'s adaptive
    // rate control unless radio.toml pins `tx_rate`.
    let rated = true;
    match cfg
        .tx_rate_choice()
        .map_err(|e| Error::no_radio(format!("Owly's radio settings can't be read: {e}")))?
    {
        TxRateChoice::Auto => awdl.adaptive_rate = true,
        TxRateChoice::Fixed(rate) => awdl.rate = rate,
    }
    awdl.accept_addba = cfg.aggregation.unwrap_or(false);
    awdl.amsdu = cfg.tx_amsdu;
    // The vendor command takes frames up to 2048 bytes.
    awdl.max_frame = 2048;
    let candidates = if standalone { standalone_channels(cfg)? } else { vec![channel] };
    let mut last_error = None;
    let start_deadline = Instant::now() + Duration::from_secs(5);
    for channel in candidates {
        let mut candidate = awdl.clone();
        candidate.radio.channel = channel;
        let rtnl = Rtnl::open().map_err(|e| Error::no_radio(e.to_string()))?;
        let iface = station.to_string();
        match Native::start_with(
            move || MediatekAir::open(&iface, rated, standalone.then_some((channel.0, mac, start_deadline))),
            AWDL_IFACE, candidate, peers.clone(), rtnl,
        ) {
            Ok(node) => return Ok((node, mac, channel, presence)),
            Err(e) => {
                tracing::warn!("Channel {} startup failed: {e}", channel.0);
                last_error = Some(e);
                if !standalone { break; }
            }
        }
    }
    Err(match last_error {
        Some(e) => Error::no_radio(format!("Couldn't start AWDL: {e}")),
        None => Error::no_radio("Couldn't start AWDL: no candidate channels."),
    })

}

impl Backend for Mediatek {
    async fn up(&mut self) -> Result<Link, Error> {
        self.start().await
    }

    async fn down(&mut self) -> Result<(), Error> {
        self.stop().await;
        self.recover().await
    }

    async fn recover(&mut self) -> Result<(), Error> {
        self.stop().await;
        let station = RadioConfig::load(std::path::Path::new(CONFIG))
            .map_err(Error::no_radio)?.station.unwrap_or_else(|| STATION.into());
        tokio::task::spawn_blocking(move || recover_standalone(&station))
            .await.map_err(|e| Error::no_radio(e.to_string()))?
            .map_err(|e| Error::no_radio(e.to_string()))
    }
}

/// Capability report for owlyd. Standalone queries use its CAP_NET_ADMIN permission.
pub fn probe(station: &str) -> Capabilities {
    let ops = System;
    let mut caps = Capabilities::none();
    caps.station = Some(station.into());
    caps.driver = Some("mediatek-gen4m".into());
    if !ops.exists(station) {
        caps.missing.push(missing(
            "hardware",
            format!("There is no interface {station}."),
        ));
        return caps;
    }
    caps.hardware = true;
    caps.status = Some(Status::Untested);
    let frequency = station_frequency(&ops, station);
    let loaded_cfg = RadioConfig::load(std::path::Path::new(CONFIG));
    let presence = resolve_for_freq(
        match loaded_cfg.as_ref().map_err(Clone::clone).and_then(|c| c.mediatek_presence()) {
            Ok(p) => p,
            Err(e) => {
                caps.missing.push(missing("backend", e));
                MediatekPresence::Fixed
            }
        },
        frequency,
    );
    caps.presence = Some(presence.as_str());
    caps.mode = Some(match presence {
        MediatekPresence::Fixed | MediatekPresence::Standalone | MediatekPresence::Auto => Mode::Fixed,
        MediatekPresence::Shared | MediatekPresence::Visit => Mode::Shared,
    });
    if presence == MediatekPresence::Shared {
        caps.issues.push(
            "Shared presence is an opt-in experiment, untested on this phone: the node follows \
             the master's slots and sends with ACKs. Whether it shares any slot with a peer is \
             reported per peer (overlap_slots, sync_master); NO OVERLAP means overlap_slots is 0 \
             for the sync master."
                .into(),
        );
    }
    if !std::path::Path::new(ICS_DEVICE).exists() {
        caps.missing.push(missing(
            "backend",
            format!("{ICS_DEVICE} is missing: the firmware's sniffer isn't there."),
        ));
    }
    caps.associated = Some(frequency.is_some());
    if presence == MediatekPresence::Standalone {
        match loaded_cfg.map_err(Error::no_radio).and_then(|c| standalone_channels(&c)) {
            Ok(channels) => caps.channel = Some(channels[0].0),
            Err(e) => caps.missing.push(missing("radio", e.to_string())),
        }
        if frequency.is_some() {
            caps.missing.push(missing("radio", "Disconnect Wi-Fi before starting standalone."));
        }
        match if_index(station).and_then(|i| standalone_request(&mut Genl::open("nl80211")?, i, 2, 0)) {
            Ok(state) => { if state.active() { caps.channel = Some(state.channel()); } }
            Err(e) => caps.missing.push(missing("backend", format!("Standalone driver unavailable: {e}"))),
        }
        caps.issues.push("Standalone uses an idle-station hold; Wi-Fi scans or a connection can preempt it.".into());
        return caps;
    }
    match frequency {
        Some(freq) => match radio_for(freq, presence) {
            Ok(radio) => caps.channel = Some(radio.channel.0),
            Err(error) => caps.missing.push(missing("radio", error.to_string())),
        },
        None => caps.missing.push(missing(
            "radio",
            "Fixed mode requires a connected, supported 2.4/5 GHz Wi-Fi channel.",
        )),
    }
    caps
}

#[cfg(test)]
mod tests {
    use super::*;

    std::thread_local! {
        static ICS_CALLS: std::cell::RefCell<Vec<(u32, u32)>> = const { std::cell::RefCell::new(Vec::new()) };
        static ICS_FAIL: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    }

    fn mock_ics(fd: &OwnedFd, request: u32, value: u32) -> io::Result<()> {
        // The OFF request must run while the descriptor is still open.
        assert!(nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).is_ok());
        ICS_CALLS.with(|calls| calls.borrow_mut().push((request, value)));
        if value == 1 && ICS_FAIL.with(|fail| fail.get()) == Some(request) {
            Err(io::Error::other("injected ICS setup failure"))
        } else {
            Ok(())
        }
    }

    fn mock_ics_fd() -> OwnedFd {
        std::fs::File::open("/dev/null").unwrap().into()
    }

    #[test]
    fn initial_scan_busy_retries_same_request_until_success() {
        let start = Instant::now();
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let mut calls = 0;
        let result = retry_busy_start(start + Duration::from_secs(5), || {
            calls += 1;
            if calls <= 3 { Err(io::Error::from_raw_os_error(nix::libc::EBUSY)) }
            else { Ok(44) }
        }, || start + elapsed.get(), |wait| elapsed.set(elapsed.get() + wait));
        assert_eq!(result.unwrap(), 44);
        assert_eq!(calls, 4);
        assert_eq!(elapsed.get(), Duration::from_millis(300));
    }

    #[test]
    fn initial_busy_deadline_is_shared_and_wait_is_bounded() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(250);
        let elapsed = std::cell::Cell::new(Duration::ZERO);
        let mut calls = 0;
        let result = retry_busy_start::<()>(deadline, || {
            calls += 1;
            Err(io::Error::from_raw_os_error(nix::libc::EBUSY))
        }, || start + elapsed.get(), |wait| elapsed.set(elapsed.get() + wait));
        assert_eq!(result.unwrap_err().raw_os_error(), Some(nix::libc::EBUSY));
        assert_eq!(calls, 4);
        assert_eq!(elapsed.get(), Duration::from_millis(250));
        let mut next_calls = 0;
        let result = retry_busy_start::<()>(deadline, || {
            next_calls += 1;
            Err(io::Error::from_raw_os_error(nix::libc::EBUSY))
        }, || start + elapsed.get(), |_| panic!("budget must not restart on next channel"));
        assert_eq!(result.unwrap_err().raw_os_error(), Some(nix::libc::EBUSY));
        assert_eq!(next_calls, 1);
    }

    #[test]
    fn initial_start_other_errors_are_not_retried() {
        for errno in [nix::libc::EOPNOTSUPP, nix::libc::ENETDOWN, nix::libc::EIO] {
            let result = retry_busy_start::<()>(Instant::now() + Duration::from_secs(5),
                || Err(io::Error::from_raw_os_error(errno)),
                || panic!("non-busy error needs no clock"),
                |_| panic!("non-busy error must not wait"));
            assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
        }
    }

    #[test]
    fn ics_drop_disables_feed_before_close() {
        ICS_CALLS.with(|calls| calls.borrow_mut().clear());
        ICS_FAIL.with(|fail| fail.set(None));
        let device = enable_ics(mock_ics_fd(), mock_ics).unwrap();
        assert_eq!(ICS_CALLS.with(|calls| calls.borrow().len()), 2);
        drop(device);
        ICS_CALLS.with(|calls| assert_eq!(*calls.borrow(), [
            (ICS_SET_LEVEL, 1), (ICS_ON_OFF, 1), (ICS_ON_OFF, 0),
        ]));
    }

    #[test]
    fn ics_partial_setup_failure_disables_feed() {
        for request in [ICS_SET_LEVEL, ICS_ON_OFF] {
            ICS_CALLS.with(|calls| calls.borrow_mut().clear());
            ICS_FAIL.with(|fail| fail.set(Some(request)));
            assert!(enable_ics(mock_ics_fd(), mock_ics).is_err());
            ICS_CALLS.with(|calls| assert_eq!(calls.borrow().last(), Some(&(ICS_ON_OFF, 0))));
        }
        ICS_FAIL.with(|fail| fail.set(None));
    }

    #[tokio::test]
    async fn ics_registration_failure_disables_feed() {
        ICS_CALLS.with(|calls| calls.borrow_mut().clear());
        ICS_FAIL.with(|fail| fail.set(None));
        let device = enable_ics(mock_ics_fd(), mock_ics).unwrap();
        // epoll cannot register /dev/null: exercise ownership on registration error.
        assert!(register_ics(device).is_err());
        ICS_CALLS.with(|calls| assert_eq!(calls.borrow().last(), Some(&(ICS_ON_OFF, 0))));
    }

    #[test]
    fn automatic_connected_session_ends_on_loss_or_channel_change() {
        assert!(!association_changed(Some(5180), Some(5180), true));
        assert!(association_changed(Some(5180), Some(5220), true));
        assert!(association_changed(Some(5180), None, true));
        // Preserve the explicit Fixed supervisor's handling of unknown frequency.
        assert!(!association_changed(Some(5180), None, false));
        assert!(association_changed(Some(5180), Some(5220), false));
    }


    #[test]
    fn recovery_without_an_interface_needs_no_netlink_or_live_node() {
        assert!(recover_standalone("owly-mvp-interface-that-cannot-exist").is_ok());
    }

    #[test]
    fn standalone_abi_and_channel_order_are_bounded() {
        let cfg = RadioConfig::default();
        assert_eq!(standalone_channels(&cfg).unwrap(), vec![Channel(44), Channel(149), Channel(6)]);
        assert_eq!(standalone_payload(1, 44).unwrap(), [5, 1, 44, 6, 0, 0x88, 0x13]);
        assert_eq!(standalone_payload(0, 0).unwrap(), [5, 0, 0, 0, 0, 0, 0]);
        assert_eq!(standalone_payload(2, 0).unwrap(), [5, 2, 0, 0, 0, 0, 0]);
        for ch in 0..=255 {
            assert_eq!(standalone_payload(1, ch).is_ok(), airdrop_channel(ch));
        }
        for channels in [vec![], vec![44, 44], vec![36], vec![44, 149, 6, 44]] {
            let cfg = RadioConfig { channels: Some(channels), ..RadioConfig::default() };
            assert!(standalone_channels(&cfg).is_err());
        }
        assert!(standalone_payload(3, 44).is_err());
        assert!(standalone_payload(0, 44).is_err());
        let cfg = RadioConfig { presence: Some("standalone".into()), ..RadioConfig::default() };
        assert_eq!(cfg.mediatek_presence().unwrap(), MediatekPresence::Standalone);
    }

    #[test]
    fn standalone_status_rejects_unknown_and_truncated_layouts() {
        let mut data = [0; 24];
        data[0] = 1;
        let state = StandaloneState::parse(&data).unwrap();
        assert!(!state.active());
        data[1] = 1;
        data[2] = 44;
        assert!(StandaloneState::parse(&data).unwrap().active());
        data[1] = 2;
        assert!(StandaloneState::parse(&data).unwrap().ready());
        for len in 0..24 {
            assert!(StandaloneState::parse(&data[..len]).is_err());
        }
        data[0] = 2;
        assert!(StandaloneState::parse(&data).is_err());
        data[0] = 1;
        data[2] = 36;
        assert!(StandaloneState::parse(&data).is_err());
    }

    #[test]
    fn empty_ics_read_waits_and_preserves_real_errors() {
        let (reader, writer) = nix::unistd::pipe().unwrap();
        nix::unistd::write(&writer, b"ics").unwrap();
        drop(writer);
        let mut bytes = [0; 8];
        assert_eq!(read_ics(&reader, &mut bytes).unwrap(), 3);
        assert_eq!(&bytes[..3], b"ics");
        assert_eq!(read_ics(&reader, &mut bytes).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let (_, write_only) = nix::unistd::pipe().unwrap();
        assert_eq!(read_ics(&write_only, &mut bytes).unwrap_err().raw_os_error(), Some(nix::libc::EBADF));
    }

    #[test]
    fn connected_bss_frequency_accepts_device_iw_format() {
        for value in ["5745", "5745.0", "5745.00"] {
            let link = format!("Connected to 00:11:22:33:44:55 (on wlan0)\n\tfreq: {value}\n");
            assert_eq!(connected_frequency(&link), Some(5745));
        }
        for link in ["Not connected.\n", "freq: 5745.0\n",
            "Connected to peer\n", "Connected to peer\nfreq: 5745.5\n",
            "Connected to peer\nfreq: bad\n"] {
            assert_eq!(connected_frequency(link), None);
        }
        assert_eq!(connected_frequency("Connected to peer\nfreq: 5220\n"), Some(5220));
    }

    #[test]
    fn fixed_mode_selects_associated_channel_and_rejects_invalid_bands() {
        for channel in [1, 6, 11, 36, 44, 64, 100, 144, 149, 165, 177] {
            let expected = Channel(channel);
            let radio = fixed_radio(expected.freq_mhz().unwrap()).unwrap();
            assert_eq!(radio.channel, expected);
            assert_eq!(radio.presence, Presence::Fixed);
        }
        for freq in [0, 2484, 2436, 5160, 5210, 5955, 6115] {
            assert!(fixed_radio(freq).is_err());
        }
        assert_eq!(Mode::Fixed.to_string(), "fixed");
    }

    #[test]
    fn shared_mode_needs_an_airdrop_channel_and_acks() {
        for channel in [6u8, 44, 149] {
            let freq = Channel(channel).freq_mhz().unwrap();
            let radio = radio_for(freq, MediatekPresence::Shared).unwrap();
            assert_eq!(radio.channel, Channel(channel));
            assert_eq!(radio.presence, Presence::Share);
            // Shared waits for ACKs and ranks counter-first, unlike Fixed.
            let cfg = Config::new(crate::radio::MacAddr([2, 0, 0, 0, 0, 1]), "owly", radio);
            assert!(!cfg.no_ack);
            assert_eq!(cfg.radio.presence.ranking(), owly_awdl::election::Ranking::CounterFirst);
            let fixed = Config::new(
                crate::radio::MacAddr([2, 0, 0, 0, 0, 1]),
                "owly",
                radio_for(freq, MediatekPresence::Fixed).unwrap(),
            );
            assert!(fixed.no_ack);
            assert_eq!(fixed.radio.presence, Presence::Fixed);
        }
        for channel in [1u8, 11, 36, 100, 165] {
            let freq = Channel(channel).freq_mhz().unwrap();
            let e = radio_for(freq, MediatekPresence::Shared).unwrap_err();
            assert!(e.message.contains("6, 44 or 149"), "{}", e.message);
            assert!(radio_for(freq, MediatekPresence::Fixed).is_ok());
        }
        assert!(radio_for(2484, MediatekPresence::Shared).is_err());
        assert_eq!(Mode::Shared.to_string(), "shared");
        assert!(airdrop_channel(44) && !airdrop_channel(36));
        assert_eq!(resolve_for_freq(MediatekPresence::Auto, Some(5180)), MediatekPresence::Visit);
        assert_eq!(resolve_for_freq(MediatekPresence::Auto, Some(5220)), MediatekPresence::Fixed);
        assert_eq!(resolve_for_freq(MediatekPresence::Auto, None), MediatekPresence::Standalone);
        assert_eq!(
            radio_for(5180, MediatekPresence::Visit).unwrap(),
            RadioConstraints { channel: Channel(36), presence: Presence::Visit(Channel(44)) }
        );
    }

    #[test]
    fn batch_rate_codes_match_the_driver_selector() {
        use owly_awdl::TxRate;
        for (mbps, code) in [(6, 1), (9, 2), (12, 3), (18, 4), (24, 5), (36, 6), (48, 7), (54, 8)] {
            assert_eq!(batch_rate_code(TxRate::parse(&mbps.to_string()).unwrap()), code);
        }
        assert_eq!(batch_rate_code(TxRate::parse("mcs0").unwrap()), 0x10);
        assert_eq!(batch_rate_code(TxRate::parse("mcs7-sgi").unwrap()), 0x17);
        assert_eq!(batch_rate_code(TxRate::parse("mcs12").unwrap()), 0); // driver default
    }

    #[test]
    fn batch_request_rates_only_unicast_data() {
        use crate::radio::MacAddr;
        let peer: MacAddr = "02:11:22:33:44:55".parse().unwrap();
        let data = |to, bytes: Vec<u8>| Frame { bytes, to, rate: owly_awdl::TxRate::parse("24").unwrap(), no_ack: true };
        let unicast = batch_request(7, &data(peer, vec![0x08; 40]));
        let multicast = batch_request(7, &data(MacAddr::BROADCAST, vec![0x08; 40]));
        let action = batch_request(7, &data(peer, vec![0xd0; 40]));
        let body = |a: &Attrs| crate::netlink::attrs(&a.0).nth(3).unwrap().1.to_vec();
        let u = body(&unicast);
        assert_eq!(&u[..5], &[AWDL_OP_TX_BATCH, 1, 0x05, 40, 0]); // op, no-ack, 24 Mbit/s, len
        assert_eq!(body(&multicast)[2], 0); // multicast keeps the default
        assert_eq!(body(&action)[2], 0); // action frames keep the default
        assert_eq!(u.len(), 5 + 40);
        let standalone = body(&batch_request_for(7, &data(peer, vec![0xd0; 40]), true));
        assert_eq!(standalone[2], 1); // explicit OFDM6 even for action/multicast
        assert_eq!(standalone[1], 1); // existing no-ACK policy retained
    }

    #[test]
    fn raw_injection_preserves_ack_policy_and_frame() {
        for no_ack in [false, true] {
            let frame = Frame {
                bytes: vec![0xd0; 24],
                to: crate::radio::MacAddr::BROADCAST,
                rate: owly_awdl::TxRate::BASIC,
                no_ack,
            };
            let attrs = injection_request(7, &frame);
            let got: Vec<_> = crate::netlink::attrs(&attrs.0).collect();
            assert_eq!(crate::netlink::as_u32(got[0].1), Some(7));
            assert_eq!(crate::netlink::as_u32(got[1].1), Some(0xce7));
            assert_eq!(crate::netlink::as_u32(got[2].1), Some(91));
            assert_eq!(got[3].1[0], u8::from(no_ack));
            assert_eq!(&got[3].1[1..], &frame.bytes);
        }
    }

    #[test]
    fn visit_gate_pauses_during_cooldown_and_allows_recovery_probe() {
        let now = Instant::now();
        assert_eq!(visit_can_try(false, false, None, now), Some(false));
        assert_eq!(visit_can_try(true, false, None, now), None);
        assert_eq!(visit_can_try(false, true, None, now), None);

        let retry = now + Duration::from_secs(2);
        assert_eq!(visit_can_try(false, false, Some(retry), now), None);
        assert_eq!(
            visit_can_try(false, false, Some(retry), retry),
            Some(true)
        );
    }
}
