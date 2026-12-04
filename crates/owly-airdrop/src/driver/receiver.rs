//! The receiver driver: accepts TLS connections and runs a
//! [`proto::receiver::Connection`](crate::proto::receiver::Connection) on
//! each, asking the frontend about every `/Ask` and writing uploads through
//! [`Staging`].

use std::collections::HashMap;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_rustls::TlsAcceptor;

use super::staging::Staging;
use super::tls::{self, Identity};
use crate::proto::messages::{AskFile, AskRequest, DiscoverRequest, Offer};
use crate::proto::receiver::{Answer, Config, Connection, Event};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most connections from one address at a time.
const MAX_PER_PEER: usize = 8;
/// An upload must bring at least this much in every `RATE_WINDOW`, about
/// 1 KiB/s, or it's ended: a trickle would otherwise hold it open for good.
const MIN_UPLOAD_BYTES: u64 = 32 << 10;
const RATE_WINDOW: Duration = Duration::from_secs(30);
/// How long after a completed upload an `/Ask` for the same files from the
/// same sender counts as a re-send of it.
const RESEND_WINDOW: Duration = Duration::from_secs(60);
/// The most completed uploads remembered for spotting re-sends.
const MAX_RECENT: usize = 16;
/// The least time between two [`ReceiverEvent::Progress`] of one upload.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// Decides when an upload's progress is worth an event: when it changed and
/// `PROGRESS_INTERVAL` has passed since the last one.
struct ProgressGate {
    next: Instant,
    last: Option<u64>,
}

impl ProgressGate {
    fn new(now: Instant) -> Self {
        ProgressGate { next: now, last: None }
    }

    fn due(&mut self, now: Instant, received: u64) -> bool {
        if now < self.next || self.last == Some(received) {
            return false;
        }
        self.next = now + PROGRESS_INTERVAL;
        self.last = Some(received);
        true
    }

    /// The closing event, unless `received` was just reported.
    fn last_due(&mut self, received: u64) -> bool {
        if self.last == Some(received) {
            return false;
        }
        self.last = Some(received);
        true
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub config: Config,
    /// Where received files go.
    pub destination: PathBuf,
    pub max_connections: usize,
    /// A connection with no traffic for this long, and no prompt up, is
    /// closed.
    pub idle_timeout: Duration,
}

impl Options {
    pub fn new(config: Config, destination: PathBuf) -> Self {
        Options {
            config,
            destination,
            max_connections: 32,
            idle_timeout: Duration::from_secs(60),
        }
    }
}

/// Cancels an accepted incoming upload in flight.
#[derive(Debug, Clone)]
pub struct CancelHandle(Arc<Notify>);

impl CancelHandle {
    pub fn cancel(&self) {
        self.0.notify_one();
    }
}

/// An `/Ask` waiting for the user. Dropping it declines.
#[derive(Debug)]
pub struct Request {
    pub id: u64,
    pub peer: SocketAddrV6,
    pub ask: AskRequest,
    reply: oneshot::Sender<Answer>,
    cancel: Arc<Notify>,
}

impl Request {
    pub fn accept(self) {
        let _ = self.reply.send(Answer::Accept);
    }

    pub fn accept_cancellable(self) -> CancelHandle {
        let handle = CancelHandle(self.cancel);
        let _ = self.reply.send(Answer::Accept);
        handle
    }

    pub fn decline(self) {
        let _ = self.reply.send(Answer::Decline);
    }
}

/// What happened, for the frontend. `id` ties a transfer's events together.
#[derive(Debug)]
pub enum ReceiverEvent {
    Discovered {
        peer: SocketAddrV6,
        request: DiscoverRequest,
    },
    Request(Request),
    /// The sender left, or the prompt timed out, before an answer.
    Withdrawn {
        id: u64,
    },
    Urls {
        id: u64,
        urls: Vec<String>,
    },
    /// While an upload's body arrives, at most a few times a second, and
    /// once more when it's complete. `received` counts compressed body
    /// bytes; `total` is the request's `Content-Length`, `None` when it's
    /// chunked. It can be dropped when the event channel is full.
    Progress {
        id: u64,
        received: u64,
        total: Option<u64>,
    },
    Received {
        id: u64,
        paths: Vec<PathBuf>,
    },
    Failed {
        id: u64,
        reason: String,
    },
}

pub struct Receiver {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    options: Arc<Options>,
    config: Arc<Config>,
    events: mpsc::Sender<ReceiverEvent>,
    ids: Arc<AtomicU64>,
    slots: Arc<Mutex<Slots>>,
    seen: Arc<Mutex<SeenPeers>>,
    recent: Arc<Mutex<RecentUploads>>,
}

/// The uploads completed lately, so a sender that sends one again shows in
/// the log. Bounded: the oldest is forgotten.
#[derive(Default)]
struct RecentUploads(Vec<Recent>);

struct Recent {
    peer: Ipv6Addr,
    sender_id: String,
    files: Vec<AskFile>,
    at: Instant,
}

/// How an `/Ask` relates to an upload completed within [`RESEND_WINDOW`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resend {
    /// Same address and `SenderID`, and a file of the same name.
    SameName(Duration),
    /// Same address and `SenderID`, and the very same file list.
    Identical(Duration),
}

impl RecentUploads {
    fn completed(&mut self, peer: Ipv6Addr, sender_id: &str, files: &[AskFile], now: Instant) {
        self.0
            .retain(|r| now.duration_since(r.at) < RESEND_WINDOW && !(r.peer == peer && r.files == files));
        if self.0.len() >= MAX_RECENT {
            self.0.remove(0);
        }
        self.0.push(Recent {
            peer,
            sender_id: sender_id.into(),
            files: files.to_vec(),
            at: now,
        });
    }

    /// Whether this `/Ask` repeats a completed upload, preferring an
    /// identical one.
    fn resend(&self, peer: Ipv6Addr, sender_id: &str, files: &[AskFile], now: Instant) -> Option<Resend> {
        let mut found = None;
        for r in &self.0 {
            let age = now.duration_since(r.at);
            if age >= RESEND_WINDOW || r.peer != peer || r.sender_id != sender_id {
                continue;
            }
            if r.files == files {
                return Some(Resend::Identical(age));
            }
            if r.files.iter().any(|f| files.iter().any(|g| g.name == f.name)) {
                found = Some(Resend::SameName(age));
            }
        }
        found
    }
}

/// The offered files' names for the log, escaped and cut short (SEC-4).
fn describe_names(files: &[AskFile]) -> String {
    let names: Vec<String> = files
        .iter()
        .take(4)
        .map(|f| format!("{:?}", f.name.chars().take(64).collect::<String>()))
        .collect();
    match files.len() {
        n if n > 4 => format!("{} and {} more", names.join(", "), n - 4),
        _ => names.join(", "),
    }
}

/// Addresses that have connected, so the first contact from each is logged
/// where later ones aren't. It tells an owner whether a device ever reached
/// the receiver. Bounded: the oldest is forgotten.
#[derive(Default)]
struct SeenPeers(Vec<Ipv6Addr>);

/// The most addresses [`SeenPeers`] holds.
const MAX_SEEN: usize = 64;

impl SeenPeers {
    /// True the first time `ip` is seen.
    fn first_contact(&mut self, ip: Ipv6Addr) -> bool {
        if self.0.contains(&ip) {
            return false;
        }
        if self.0.len() >= MAX_SEEN {
            self.0.remove(0);
        }
        self.0.push(ip);
        true
    }
}

/// The connections being served. When every slot is taken, a new connection
/// takes the place of the one that has gone longest without finishing a
/// request, unless that one has an `/Ask` open, so connections that trickle
/// or say nothing can't lock real senders out (SEC-10).
#[derive(Default)]
struct Slots {
    next: u64,
    held: HashMap<u64, Slot>,
}

struct Slot {
    peer: Ipv6Addr,
    /// When the connection opened or last answered a request.
    progress: Instant,
    /// An `/Ask` is open on it: prompting, or accepted and not yet uploaded.
    busy: bool,
    abort: Option<AbortHandle>,
}

impl Slots {
    /// A slot for a connection from `peer`, evicting another if all are
    /// taken, or `None` if there's no room.
    fn admit(&mut self, peer: Ipv6Addr, max: usize) -> Option<u64> {
        if self.held.values().filter(|s| s.peer == peer).count() >= MAX_PER_PEER {
            let (&key, _) = self
                .held
                .iter()
                .filter(|(_, s)| s.peer == peer && !s.busy)
                .min_by_key(|(_, s)| s.progress)?;
            if let Some(slot) = self.held.remove(&key) {
                tracing::debug!(peer = %slot.peer, "closing an older idle connection from peer to make room");
                if let Some(abort) = slot.abort {
                    abort.abort();
                }
            }
        }
        if self.held.len() >= max {
            let (&key, _) = self
                .held
                .iter()
                .filter(|(_, s)| !s.busy)
                .min_by_key(|(_, s)| s.progress)?;
            if let Some(slot) = self.held.remove(&key) {
                tracing::debug!(peer = %slot.peer, "closing a quiet connection to make room");
                if let Some(abort) = slot.abort {
                    abort.abort();
                }
            }
        }
        let key = self.next;
        self.next += 1;
        self.held.insert(
            key,
            Slot {
                peer,
                progress: Instant::now(),
                busy: false,
                abort: None,
            },
        );
        Some(key)
    }
}

/// A connection's slot, given back when its task ends or is aborted.
struct Held {
    slots: Arc<Mutex<Slots>>,
    key: u64,
}

impl Held {
    fn update(&self, f: impl FnOnce(&mut Slot)) {
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = guard.held.get_mut(&self.key) {
            f(slot);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .remove(&self.key);
    }
}

impl Receiver {
    /// Listens on `addr`, a link-local address with its scope (NET-2).
    pub async fn bind(
        addr: SocketAddrV6,
        identity: &Identity,
        options: Options,
    ) -> io::Result<(Self, mpsc::Receiver<ReceiverEvent>)> {
        let listener = TcpListener::bind(addr).await?;
        let acceptor = TlsAcceptor::from(tls::server_config(identity)?);
        let (events, rx) = mpsc::channel(64);
        let config = Arc::new(options.config.clone());
        Ok((
            Receiver {
                listener,
                acceptor,
                options: Arc::new(options),
                config,
                events,
                ids: Arc::new(AtomicU64::new(1)),
                slots: Arc::default(),
                seen: Arc::default(),
                recent: Arc::default(),
            },
            rx,
        ))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddrV6> {
        match self.listener.local_addr()? {
            std::net::SocketAddr::V6(addr) => Ok(addr),
            std::net::SocketAddr::V4(_) => Err(io::Error::other("not IPv6")),
        }
    }

    /// Serves until the event receiver is dropped. A failed connection never
    /// stops the server (SEC-8).
    pub async fn run(self) {
        loop {
            let accepted = tokio::select! {
                accepted = self.listener.accept() => accepted,
                () = self.events.closed() => return,
            };
            let Ok((stream, peer)) = accepted else {
                // Out of descriptors, say: back off rather than spin.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let std::net::SocketAddr::V6(peer) = peer else {
                continue;
            };
            let max = self.options.max_connections;
            let Some(key) = self
                .slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .admit(*peer.ip(), max)
            else {
                continue;
            };
            let held = Held {
                slots: self.slots.clone(),
                key,
            };
            // The first contact from an address is the line that says an
            // Apple device reached this receiver at all.
            if self
                .seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .first_contact(*peer.ip())
            {
                tracing::info!(%peer, "AirDrop receiver: first connection from this address");
            } else {
                tracing::debug!(%peer, "AirDrop receiver: connection");
            }
            let task = Task {
                acceptor: self.acceptor.clone(),
                options: self.options.clone(),
                config: self.config.clone(),
                events: self.events.clone(),
                ids: self.ids.clone(),
                recent: self.recent.clone(),
                peer,
            };
            let handle = tokio::spawn(async move {
                if let Err(e) = task.run(stream, &held).await {
                    tracing::debug!(%peer, "connection ended: {e}");
                }
            });
            let abort = handle.abort_handle();
            if let Some(slot) = self
                .slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .held
                .get_mut(&key)
            {
                slot.abort = Some(abort);
            }
        }
    }
}

/// The request or status line, for the debug log. The peer's bytes, so
/// escaped (SEC-4).
fn first_line(bytes: &[u8]) -> String {
    let line = bytes
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .unwrap_or_default();
    format!(
        "{:?}",
        String::from_utf8_lossy(&line[..line.len().min(200)])
    )
}

/// What `/Discover` carried, for the log. Every string is the sender's, so
/// it's escaped and cut short (SEC-4). Says what kind of sender asked: one
/// with a validation record is signed in to iCloud, which a Contacts Only
/// receiver would check.
fn describe_discover(request: &DiscoverRequest) -> String {
    fn short(s: &Option<String>) -> String {
        match s {
            Some(s) => format!("{:?}", s.chars().take(64).collect::<String>()),
            None => "absent".into(),
        }
    }
    format!(
        "SenderRecordData {}, SenderID {}, SenderComputerName {}, SenderModelName {}",
        match &request.sender_record {
            Some(r) => format!("{} bytes", r.len()),
            None => "absent".into(),
        },
        short(&request.sender_id),
        short(&request.sender_computer_name),
        short(&request.sender_model_name),
    )
}

/// What a failed TLS handshake most likely means, for the log.
fn handshake_hint(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::TimedOut => {
            "connected but never finished the handshake: the peer stalled or its frames stopped arriving"
        }
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => {
            "the peer closed during the handshake: it may not accept our certificate, or the link dropped"
        }
        io::ErrorKind::UnexpectedEof => {
            "the peer closed before sending a full handshake: it probed the port and left"
        }
        _ => "a TLS error: see the message",
    }
}

struct Task {
    acceptor: TlsAcceptor,
    options: Arc<Options>,
    config: Arc<Config>,
    events: mpsc::Sender<ReceiverEvent>,
    ids: Arc<AtomicU64>,
    recent: Arc<Mutex<RecentUploads>>,
    peer: SocketAddrV6,
}

impl Task {
    async fn run(self, stream: TcpStream, held: &Held) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let mut tls = match timeout(HANDSHAKE_TIMEOUT, self.acceptor.accept(stream)).await {
            Ok(Ok(tls)) => tls,
            Ok(Err(e)) => {
                tracing::info!(peer = %self.peer, "TLS handshake failed: {e} ({})", handshake_hint(&e));
                return Err(e);
            }
            Err(_) => {
                let e = io::Error::from(io::ErrorKind::TimedOut);
                tracing::info!(peer = %self.peer, "TLS handshake failed: {e} ({})", handshake_hint(&e));
                return Err(e);
            }
        };
        {
            let (_, session) = tls.get_ref();
            tracing::debug!(
                peer = %self.peer,
                version = ?session.protocol_version(),
                client_certificate = session.peer_certificates().is_some_and(|c| !c.is_empty()),
                "TLS established"
            );
        }
        let mut conn = Connection::new(self.config.clone());
        let mut buf = vec![0; 64 << 10];
        let mut timer: Option<Instant> = None;
        let idle_timeout = self.options.idle_timeout;
        let mut idle = Instant::now() + idle_timeout;
        let mut answer: Option<oneshot::Receiver<Answer>> = None;
        let mut staging: Option<Staging> = None;
        let mut id = 0;
        let mut eof = false;
        // Upload bytes in the current rate window, and when it ends.
        let mut window = (0u64, Instant::now() + RATE_WINDOW);
        let mut gate = ProgressGate::new(Instant::now());
        // The files of this connection's `/Ask`, and who offered them.
        let mut offered: Option<(String, Vec<AskFile>)> = None;
        // When the `/Ask` was accepted, and when the upload was answered.
        let mut accepted_at: Option<Instant> = None;
        let mut responded_at: Option<Instant> = None;
        let mut bytes_after_response = 0u64;
        let mut legacy_ask = false;
        let mut cancel_notify: Option<Arc<Notify>> = None;
        loop {
            while let Some(event) = conn.poll() {
                match event {
                    Event::Transmit(bytes) => {
                        if bytes.starts_with(b"HTTP/") {
                            tracing::debug!(peer = %self.peer, "-> {}", first_line(&bytes));
                            held.update(|s| s.progress = Instant::now());
                            if conn.upload_progress().is_some() && !bytes.starts_with(b"HTTP/1.1 100") {
                                responded_at = Some(Instant::now());
                                tracing::info!(
                                    peer = %self.peer,
                                    since_accept_ms = accepted_at.map(|t| t.elapsed().as_millis() as u64),
                                    "/Upload answered: {}",
                                    first_line(&bytes)
                                );
                            }
                        }
                        // Flushed: tokio-rustls may hold a record back
                        // when the socket is busy, and the peer would wait
                        // on it for good.
                        tls.write_all(&bytes).await?;
                        tls.flush().await?;
                    }
                    Event::SetTimer(after) => timer = after.map(|d| Instant::now() + d),
                    Event::Discovered(request) => {
                        tracing::info!(
                            peer = %self.peer,
                            "/Discover answered as Everyone: {}",
                            describe_discover(&request)
                        );
                        let _ = self.events.try_send(ReceiverEvent::Discovered {
                            peer: self.peer,
                            request,
                        });
                    }
                    Event::Ask(ask) => {
                        tracing::debug!(
                            peer = %self.peer,
                            transfer_type = ?ask.transfer_type,
                            "/Ask {}",
                            ask.described
                        );
                        if ask.transfer_type.as_deref() == Some("links")
                            && matches!(ask.offer, Offer::Files(_))
                        {
                            tracing::warn!(
                                peer = %self.peer,
                                "a link offered as a file: Apple senders don't upload it to a \
                                 receiver without SUPPORTS_URL (MDNS-5)"
                            );
                        }
                        held.update(|s| s.busy = true);
                        legacy_ask = ask.transfer_id.is_none();
                        if let Offer::Files(files) = &ask.offer {
                            let resend = self
                                .recent
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .resend(
                                    *self.peer.ip(),
                                    &ask.sender_id,
                                    files,
                                    Instant::now(),
                                );
                            if let Some(resend) = resend {
                                let (identical, age) = match resend {
                                    Resend::Identical(age) => (true, age),
                                    Resend::SameName(age) => (false, age),
                                };
                                tracing::info!(
                                    peer = %self.peer,
                                    legacy = ask.transfer_id.is_none(),
                                    identical,
                                    "repeated /Ask for {} {:.1} s after a completed upload from this \
                                     sender: it is sending again",
                                    describe_names(files),
                                    age.as_secs_f32()
                                );
                            }
                            offered = Some((ask.sender_id.clone(), files.clone()));
                        }
                        id = self.ids.fetch_add(1, Ordering::Relaxed);
                        let (reply, rx) = oneshot::channel();
                        let cancel = Arc::new(Notify::new());
                        cancel_notify = Some(cancel.clone());
                        answer = Some(rx);
                        let request = Request {
                            id,
                            peer: self.peer,
                            ask,
                            reply,
                            cancel,
                        };
                        // Nobody listening, or too busy: the prompt goes
                        // unanswered and times out as a decline.
                        let _ = self.events.try_send(ReceiverEvent::Request(request));
                    }
                    Event::AskWithdrawn => {
                        answer = None;
                        held.update(|s| s.busy = false);
                        let _ = self.events.send(ReceiverEvent::Withdrawn { id }).await;
                    }
                    Event::Urls(urls) => {
                        let _ = self.events.send(ReceiverEvent::Urls { id, urls }).await;
                    }
                    Event::UploadStarted => match Staging::new(&self.options.destination).await {
                        Ok(s) => {
                            staging = Some(s);
                            window = (0, Instant::now() + RATE_WINDOW);
                            gate = ProgressGate::new(Instant::now());
                            tracing::debug!(
                                peer = %self.peer,
                                since_accept_ms = accepted_at.map(|t| t.elapsed().as_millis() as u64),
                                "/Upload head: {}",
                                conn.upload_head().unwrap_or_default()
                            );
                        }
                        Err(e) => return self.fail(&mut tls, id, e).await,
                    },
                    Event::CreateDir(path) => {
                        let Some(s) = staging.as_mut() else {
                            let e = io::Error::other("upload without staging");
                            return self.fail(&mut tls, id, e).await;
                        };
                        if let Err(e) = s.create_dir(&path).await {
                            return self.fail(&mut tls, id, e).await;
                        }
                    }
                    Event::CreateFile(path) => {
                        let Some(s) = staging.as_mut() else {
                            let e = io::Error::other("upload without staging");
                            return self.fail(&mut tls, id, e).await;
                        };
                        if let Err(e) = s.create_file(&path).await {
                            return self.fail(&mut tls, id, e).await;
                        }
                    }
                    Event::Data(data) => {
                        let Some(s) = staging.as_mut() else {
                            let e = io::Error::other("upload without staging");
                            return self.fail(&mut tls, id, e).await;
                        };
                        if let Err(e) = s.write(&data).await {
                            return self.fail(&mut tls, id, e).await;
                        }
                    }
                    Event::EndFile => {
                        let Some(s) = staging.as_mut() else {
                            let e = io::Error::other("upload without staging");
                            return self.fail(&mut tls, id, e).await;
                        };
                        if let Err(e) = s.end_file().await {
                            return self.fail(&mut tls, id, e).await;
                        }
                    }
                    Event::UploadComplete => {
                        held.update(|s| s.busy = false);
                        let since_accept = accepted_at.map(|t| t.elapsed());
                        // Whether the sender had finished its request when
                        // the archive ended says what an early answer
                        // (UP-11) meets.
                        tracing::info!(
                            peer = %self.peer,
                            legacy = legacy_ask,
                            body_bytes = conn.upload_progress().map(|p| p.0),
                            content_length = ?conn.upload_progress().and_then(|p| p.1),
                            body_ended = ?conn.upload_body_ended(),
                            since_accept_ms = since_accept.map(|t| t.as_millis() as u64),
                            "upload complete"
                        );
                        if let Some((received, total)) = conn.upload_progress()
                            && gate.last_due(received)
                        {
                            let _ = self.events.try_send(ReceiverEvent::Progress { id, received, total });
                        }
                        let Some(s) = staging.take() else {
                            let e = io::Error::other("upload without staging");
                            return self.fail(&mut tls, id, e).await;
                        };
                        let result = s.finish().await;
                        if result.is_ok()
                            && let Some((sender_id, files)) = &offered
                        {
                            self.recent
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .completed(
                                    *self.peer.ip(),
                                    sender_id,
                                    files,
                                    Instant::now(),
                                );
                        }
                        conn.finish_upload(result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
                        let event = match result {
                            Ok(paths) => ReceiverEvent::Received { id, paths },
                            Err(e) => ReceiverEvent::Failed {
                                id,
                                reason: e.to_string(),
                            },
                        };
                        let _ = self.events.send(event).await;
                    }
                    Event::UploadFailed(reason) => {
                        // Dropping staging removes it and everything in it.
                        staging = None;
                        held.update(|s| s.busy = false);
                        let _ = self.events.send(ReceiverEvent::Failed { id, reason }).await;
                    }
                    Event::Close => {
                        let _ = tls.shutdown().await;
                        if let Some(at) = responded_at {
                            tracing::info!(
                                peer = %self.peer,
                                peer_closed_first = eof,
                                after_response_ms = at.elapsed().as_millis() as u64,
                                bytes_after_response,
                                "upload connection closed"
                            );
                        }
                        return Ok(());
                    }
                }
            }
            if staging.is_some()
                && let Some((received, total)) = conn.upload_progress()
                && gate.due(Instant::now(), received)
            {
                let _ = self.events.try_send(ReceiverEvent::Progress { id, received, total });
            }
            let prompting = answer.is_some();
            tokio::select! {
                read = tls.read(&mut buf), if !eof => {
                    match read {
                        Ok(0) => {
                            tracing::debug!(
                                peer = %self.peer,
                                after_response_ms = responded_at.map(|t| t.elapsed().as_millis() as u64),
                                "<- end of stream"
                            );
                            eof = true;
                            conn.receive_eof();
                        }
                        Ok(n) => {
                            if buf[..n].starts_with(b"POST ") || buf[..n].starts_with(b"GET ") {
                                tracing::debug!(peer = %self.peer, "<- {}", first_line(&buf[..n]));
                            }
                            let now = Instant::now();
                            idle = now + idle_timeout;
                            if responded_at.is_some() {
                                bytes_after_response += n as u64;
                            }
                            if staging.is_some() {
                                window.0 += n as u64;
                                if now >= window.1 {
                                    if window.0 < MIN_UPLOAD_BYTES {
                                        let e = io::Error::new(io::ErrorKind::TimedOut, "upload too slow");
                                        return self.fail(&mut tls, id, e).await;
                                    }
                                    window = (0, now + RATE_WINDOW);
                                }
                            }
                            conn.receive(&buf[..n]);
                        }
                        // A reset or TLS error ends the connection, and with
                        // it any prompt or upload.
                        Err(e) => {
                            if prompting {
                                let _ = self.events.send(ReceiverEvent::Withdrawn { id }).await;
                            }
                            if staging.is_some() {
                                let _ = self.events.send(ReceiverEvent::Failed { id, reason: e.to_string() }).await;
                            }
                            return Err(e);
                        }
                    }
                }
                () = sleep_until(timer.unwrap_or(idle)), if timer.is_some() => {
                    timer = None;
                    if answer.take().is_some() {
                        held.update(|s| s.busy = false);
                        let _ = self.events.send(ReceiverEvent::Withdrawn { id }).await;
                    }
                    conn.timeout();
                }
                () = sleep_until(idle), if !prompting && timer.is_none() => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                reply = async {
                    match answer.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                }, if prompting => {
                    answer = None;
                    // A dropped request is a decline.
                    let reply = reply.unwrap_or(Answer::Decline);
                    if reply == Answer::Decline {
                        held.update(|s| s.busy = false);
                    } else {
                        accepted_at = Some(Instant::now());
                    }
                    conn.answer(reply);
                    // The prompt's time doesn't count: the sender gets the
                    // whole idle time for its `/Upload`.
                    idle = Instant::now() + idle_timeout;
                }
                () = async {
                    match cancel_notify.as_ref() {
                        Some(n) => n.notified().await,
                        None => std::future::pending().await,
                    }
                }, if accepted_at.is_some() && cancel_notify.is_some() => {
                    drop(staging.take());
                    held.update(|s| s.busy = false);
                    let _ = tls
                        .write_all(&crate::proto::http::response(
                            401,
                            &[("Connection", "close")],
                            b"",
                        ))
                        .await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                    return Ok(());
                }
            }
        }
    }

    async fn fail<S: AsyncWriteExt + Unpin>(
        &self,
        tls: &mut S,
        id: u64,
        e: io::Error,
    ) -> io::Result<()> {
        let _ = tls
            .write_all(&crate::proto::http::response(
                500,
                &[("Connection", "close")],
                b"",
            ))
            .await;
        let _ = tls.flush().await;
        let _ = tls.shutdown().await;
        let _ = self
            .events
            .send(ReceiverEvent::Failed {
                id,
                reason: e.to_string(),
            })
            .await;
        Err(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn progress_is_throttled_and_skips_repeats() {
        let t0 = Instant::now();
        let mut gate = ProgressGate::new(t0);
        assert!(gate.due(t0, 10));
        assert!(!gate.due(t0 + Duration::from_millis(100), 20));
        assert!(!gate.due(t0 + Duration::from_millis(300), 10));
        assert!(gate.due(t0 + Duration::from_millis(300), 20));
        // The closing event is sent unless it repeats the last.
        assert!(!gate.last_due(20));
        assert!(gate.last_due(30));
    }

    fn file(name: &str) -> AskFile {
        AskFile {
            name: name.into(),
            file_type: "public.png".into(),
            size: None,
            bom_path: format!("./{name}"),
            is_directory: false,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_repeated_ask_is_recognised_for_a_minute() {
        let t0 = Instant::now();
        let mut recent = RecentUploads::default();
        let files = [file("IMG_0237.PNG")];
        recent.completed(addr(1), "1f42a0a9bebe", &files, t0);
        let at = t0 + Duration::from_secs(4);
        assert_eq!(
            recent.resend(addr(1), "1f42a0a9bebe", &files, at),
            Some(Resend::Identical(Duration::from_secs(4)))
        );
        // The same name among other files, or with another type: seen, but
        // not identical.
        let mut other = file("IMG_0237.PNG");
        other.file_type = "public.jpeg".into();
        assert_eq!(
            recent.resend(addr(1), "1f42a0a9bebe", &[other], at),
            Some(Resend::SameName(Duration::from_secs(4)))
        );
        assert_eq!(
            recent.resend(addr(1), "1f42a0a9bebe", &[file("a"), file("IMG_0237.PNG")], at),
            Some(Resend::SameName(Duration::from_secs(4)))
        );
        // Another file, sender, address, or a minute later: not a re-send.
        assert_eq!(recent.resend(addr(1), "1f42a0a9bebe", &[file("IMG_0238.PNG")], at), None);
        assert_eq!(recent.resend(addr(1), "000000000000", &files, at), None);
        assert_eq!(recent.resend(addr(2), "1f42a0a9bebe", &files, at), None);
        assert_eq!(recent.resend(addr(1), "1f42a0a9bebe", &files, t0 + RESEND_WINDOW), None);
        // A re-send that completes counts from its own time, and the list
        // stays bounded.
        recent.completed(addr(1), "1f42a0a9bebe", &files, t0 + Duration::from_secs(50));
        assert_eq!(recent.0.len(), 1);
        assert!(recent.resend(addr(1), "1f42a0a9bebe", &files, t0 + Duration::from_secs(100)).is_some());
        for n in 0..2 * MAX_RECENT as u16 {
            recent.completed(addr(10 + n), "x", &files, t0 + Duration::from_secs(100));
        }
        assert_eq!(recent.0.len(), MAX_RECENT);
    }

    // spec: SEC-4
    #[test]
    fn file_names_in_the_log_are_escaped_and_few() {
        let files: Vec<AskFile> = ["a\nb", "2", "3", "4", "5", "6"].into_iter().map(file).collect();
        assert_eq!(describe_names(&files), r#""a\nb", "2", "3", "4" and 2 more"#);
        assert_eq!(describe_names(&files[1..2]), r#""2""#);
    }

    /// A receiver on the loopback address, and where it saves.
    async fn serve() -> (SocketAddrV6, mpsc::Receiver<ReceiverEvent>, tempfile::TempDir) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let config = Config::new("Receiver");
        let (receiver, events) = Receiver::bind(
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
            &Identity::generate().unwrap(),
            Options::new(config, dir.path().to_path_buf()),
        )
        .await
        .unwrap();
        let addr = receiver.local_addr().unwrap();
        tokio::spawn(receiver.run());
        (addr, events, dir)
    }

    /// Sends a legacy `/Ask` for `a.txt` and its `/Upload` on one
    /// connection, as an iPad does, accepting the prompt if there is one.
    /// Returns the two status lines and whether the receiver then closed.
    async fn legacy_transfer(
        addr: SocketAddrV6,
        events: &mut mpsc::Receiver<ReceiverEvent>,
        prompted: bool,
    ) -> (String, String, bool) {
        use crate::proto::archive::compress::{Compressor, Encoder};
        use crate::proto::archive::cpio::{Entry, odc_header, odc_trailer};
        use crate::proto::plist::{self, Dict, Value};
        use crate::proto::{http, sender::ResponseReader};

        let stream = TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(tls::client_config(None).unwrap());
        let mut tls = connector.connect(tls::server_name(), stream).await.unwrap();
        let mut reader = ResponseReader::new();
        let mut buf = vec![0; 16 << 10];

        let ask = plist::to_bytes(&Value::Dict(Dict::from([
            ("SenderID".into(), Value::String("1f42a0a9bebe".into())),
            ("SenderComputerName".into(), Value::String("iPad".into())),
            (
                "Files".into(),
                Value::Array(vec![Value::Dict(Dict::from([
                    ("FileName".into(), Value::String("a.txt".into())),
                    ("FileBomPath".into(), Value::String("./a.txt".into())),
                    ("FileIsDirectory".into(), Value::Bool(false)),
                    ("FileType".into(), Value::String("public.plain-text".into())),
                ]))]),
            ),
        ])));
        let mut request = http::post_head("/Ask", &[("Content-Length", &ask.len().to_string())]);
        request.extend(ask);
        tls.write_all(&request).await.unwrap();
        tls.flush().await.unwrap();
        if prompted {
            match timeout(Duration::from_secs(10), events.recv()).await {
                Ok(Some(ReceiverEvent::Request(request))) => request.accept(),
                other => panic!("no prompt: {other:?}"),
            }
        }
        let ask_status = loop {
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before answering /Ask");
            if let Some(response) = reader.receive(&buf[..n]).unwrap() {
                break response.status.to_string();
            }
        };

        let data = b"hello";
        let mut raw = odc_header(&Entry {
            name: "./a.txt".into(),
            mode: 0o100644,
            size: data.len() as u64,
            nlink: 1,
            ino: 1,
            uid: 501,
            gid: 20,
            mtime: 0,
        });
        raw.extend_from_slice(data);
        raw.extend(odc_trailer());
        let mut encoder = Encoder::new(Compressor::Gzip, flate2::Compression::fast());
        let mut body = encoder.write(&raw);
        body.extend(encoder.finish());
        let mut request = http::post_head(
            "/Upload",
            &[("Content-Type", "application/x-cpio"), ("Transfer-Encoding", "chunked")],
        );
        request.extend(http::chunk(&body));
        request.extend(http::chunk(b""));
        tls.write_all(&request).await.unwrap();
        tls.flush().await.unwrap();
        let mut reader = ResponseReader::new();
        let upload_status = loop {
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before answering /Upload");
            if let Some(response) = reader.receive(&buf[..n]).unwrap() {
                break response.status.to_string();
            }
        };
        // Whether the receiver closes its side within a second.
        let closed = matches!(timeout(Duration::from_secs(1), tls.read(&mut buf)).await, Ok(Ok(0)));
        (ask_status, upload_status, closed)
    }

    fn saved(dir: &tempfile::TempDir) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    async fn next_received(events: &mut mpsc::Receiver<ReceiverEvent>) {
        loop {
            match timeout(Duration::from_secs(10), events.recv()).await {
                Ok(Some(ReceiverEvent::Received { .. })) => return,
                Ok(Some(_)) => {}
                other => panic!("nothing received: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_resend_is_saved_as_a_second_copy_and_closed() {
        let (addr, mut events, dir) = serve().await;
        for _ in 0..2 {
            let (ask, upload, closed) = legacy_transfer(addr, &mut events, true).await;
            assert_eq!((ask.as_str(), upload.as_str()), ("200", "200"));
            // A chunked upload is answered and then closed from this side.
            assert!(closed);
            next_received(&mut events).await;
        }
        assert_eq!(saved(&dir), ["a (1).txt", "a.txt"]);
    }

    fn addr(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n)
    }

    // spec: SEC-10
    #[test]
    fn a_new_connection_replaces_the_quietest_idle_one() {
        let mut slots = Slots::default();
        let keys: Vec<u64> = (1..=3).map(|n| slots.admit(addr(n), 3).unwrap()).collect();
        // The oldest is prompting; of the others, the second answered a
        // request last.
        slots.held.get_mut(&keys[0]).unwrap().busy = true;
        slots.held.get_mut(&keys[1]).unwrap().progress += Duration::from_secs(5);
        let new = slots.admit(addr(4), 3).unwrap();
        let mut left: Vec<u64> = slots.held.keys().copied().collect();
        left.sort();
        assert_eq!(left, [keys[0], keys[1], new]);
    }

    // spec: SEC-10
    #[test]
    fn busy_connections_are_never_replaced() {
        let mut slots = Slots::default();
        for n in 1..=2 {
            let key = slots.admit(addr(n), 2).unwrap();
            slots.held.get_mut(&key).unwrap().busy = true;
        }
        assert_eq!(slots.admit(addr(3), 2), None);
        assert_eq!(slots.held.len(), 2);
    }

    // spec: SEC-10
    #[test]
    fn one_address_gets_a_few_connections() {
        let mut slots = Slots::default();
        let mut keys = Vec::new();
        for _ in 0..MAX_PER_PEER {
            keys.push(slots.admit(addr(1), 16).unwrap());
        }
        // An idle connection from the same peer is evicted to admit a fresh /Discover.
        let replaced = slots.admit(addr(1), 16).unwrap();
        assert_eq!(slots.held.values().filter(|s| s.peer == addr(1)).count(), MAX_PER_PEER);
        assert!(slots.held.contains_key(&replaced));
        // If every slot for that peer is busy, further connections from it are refused.
        for s in slots.held.values_mut().filter(|s| s.peer == addr(1)) {
            s.busy = true;
        }
        assert_eq!(slots.admit(addr(1), 16), None);
        assert!(slots.admit(addr(2), 16).is_some());
    }

    #[test]
    fn the_first_contact_from_each_address_is_marked() {
        let mut seen = SeenPeers::default();
        assert!(seen.first_contact(addr(1)));
        assert!(!seen.first_contact(addr(1)));
        assert!(seen.first_contact(addr(2)));
        // Bounded: the oldest is forgotten and counts as new again.
        for n in 3..3 + MAX_SEEN as u16 {
            seen.first_contact(addr(n));
        }
        assert_eq!(seen.0.len(), MAX_SEEN);
        assert!(seen.first_contact(addr(1)));
    }

    // spec: DISC-2, SEC-4
    #[test]
    fn discover_log_escapes_and_truncates_the_senders_strings() {
        let request = DiscoverRequest {
            sender_record: Some(vec![0; 1234]),
            sender_computer_name: Some("evil\nname\u{1b}[31m".into()),
            sender_model_name: None,
            sender_id: Some("x".repeat(500)),
        };
        let line = describe_discover(&request);
        assert!(line.contains("SenderRecordData 1234 bytes"));
        assert!(line.contains("SenderModelName absent"));
        assert!(!line.contains('\n') && !line.contains('\u{1b}'));
        assert!(line.contains(r"evil\nname"));
        // 64 characters of the ID and its quotes, not 500.
        assert!(line.len() < 300, "{}", line.len());
        assert!(describe_discover(&DiscoverRequest::default()).contains("SenderRecordData absent"));
    }

    #[test]
    fn handshake_hints_name_the_likely_cause() {
        let hint = |kind| handshake_hint(&io::Error::from(kind));
        assert!(hint(io::ErrorKind::TimedOut).contains("never finished"));
        assert!(hint(io::ErrorKind::ConnectionReset).contains("certificate"));
        assert!(hint(io::ErrorKind::UnexpectedEof).contains("probed"));
        assert!(hint(io::ErrorKind::InvalidData).contains("TLS error"));
    }
}
