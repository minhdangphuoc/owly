//! The sender driver: `/Discover` a receiver, then `/Ask` and `/Upload` on
//! one fresh TLS connection (HTTP-1), running a
//! [`proto::sender::Transfer`](crate::proto::sender::Transfer).
//!
//! The archive is compressed into a temporary file before the `/Ask`, so the
//! upload can carry a `Content-Length` like Finder's (UP-1a).

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::net::SocketAddrV6;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use flate2::Compression;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::tls::{self, Identity};
use crate::proto::archive::compress::{Compressor, Encoder};
use crate::proto::archive::cpio::{self, Entry};
use crate::proto::archive::extract::RelPath;
use crate::proto::mdns::{SUPPORTS_DVZIP, SUPPORTS_MIXED_TYPES, SUPPORTS_PIPELINING};
use crate::proto::messages::{AskFile, Offer};
use crate::proto::sender::{self, Action, Config, Outcome, Receiver, ResponseReader, Transfer};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(10);
/// A write the receiver doesn't take in this long fails the transfer, so a
/// receiver that stops reading can't hold the sender forever (SEC-10).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// What a `/Discover` came to, for the log: which of the ways it can fail
/// it was, since each points at a different part of the path. The receiver's
/// name is its own, so it's escaped (SEC-4).
fn describe_probe(result: &io::Result<Option<Receiver>>) -> String {
    match result {
        Ok(Some(receiver)) => format!(
            "listed as {:?}",
            receiver.computer_name.chars().take(64).collect::<String>()
        ),
        Ok(None) => "answered, but doesn't list us (DISC-1)".into(),
        Err(e) => {
            let hint = match e.kind() {
                io::ErrorKind::ConnectionRefused => {
                    "nothing is listening: an Apple receiver refuses until its BLE wake"
                }
                io::ErrorKind::TimedOut => {
                    "no answer in time: the SYN or its reply was lost on the air, or the peer stalled"
                }
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof => {
                    "the peer closed the connection: it may not accept our TLS, or left the link"
                }
                _ => "see the error",
            };
            format!("failed: {e} ({hint})")
        }
    }
}

/// Runs `attempt` (numbered from 1) until it succeeds or `window` has passed
/// since the first, waiting `pause` between tries. The last error if none
/// does. At least one attempt is made.
async fn retry_for<T, F, Fut>(window: Duration, pause: Duration, mut attempt: F) -> io::Result<T>
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let started = Instant::now();
    let mut n = 1;
    loop {
        match attempt(n).await {
            Ok(value) => return Ok(value),
            Err(e) if started.elapsed() + pause >= window => return Err(e),
            Err(_) => {
                n += 1;
                tokio::time::sleep(pause).await;
            }
        }
    }
}

/// What to send.
#[derive(Debug, Clone)]
pub enum Payload {
    Files(Vec<PathBuf>),
    OpenFiles(Vec<OpenFile>),
    Urls(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct OpenFile {
    pub name: String,
    pub file: std::sync::Arc<File>,
}

/// Upload progress, in bytes of the compressed body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub sent: u64,
    pub total: u64,
}

/// What a transfer reports while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The receiver accepted the `/Ask`. A failure after this one is the
    /// upload's.
    Accepted,
    Progress(Progress),
}

pub struct Sender {
    config: Config,
    connector: TlsConnector,
}

impl Sender {
    pub fn new(config: Config) -> io::Result<Self> {
        Self::with_client_identity(config, None)
    }

    /// A sender that presents a client certificate, as Apple senders do
    /// (TLS-3). For tests.
    #[doc(hidden)]
    pub fn with_client_identity(config: Config, identity: Option<&Identity>) -> io::Result<Self> {
        Ok(Sender {
            config,
            connector: TlsConnector::from(tls::client_config(identity)?),
        })
    }

    async fn connect(&self, addr: SocketAddrV6) -> io::Result<TlsStream<TcpStream>> {
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        stream.set_nodelay(true)?;
        timeout(
            CONNECT_TIMEOUT,
            self.connector.connect(tls::server_name(), stream),
        )
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    /// `/Discover` on a connection of its own (DISCOVERING in §8.1).
    /// `None` if the receiver doesn't want to be listed (DISC-1).
    pub async fn discover(&self, addr: SocketAddrV6) -> io::Result<Option<Receiver>> {
        let started = Instant::now();
        let result = self.discover_once(addr).await;
        tracing::debug!(
            %addr,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "/Discover: {}",
            describe_probe(&result)
        );
        result
    }

    async fn discover_once(&self, addr: SocketAddrV6) -> io::Result<Option<Receiver>> {
        let mut tls = self.connect(addr).await?;
        let response = timeout(DISCOVER_TIMEOUT, async {
            tls.write_all(&sender::discover_request()).await?;
            tls.flush().await?;
            read_response(&mut tls).await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let _ = timeout(CLOSE_TIMEOUT, tls.shutdown()).await;
        Ok(sender::parse_discover_response(&response))
    }

    /// `/Discover` again and again for up to `window`, `pause` apart, until
    /// the receiver answers. For a receiver found without its mDNS (DISC-5):
    /// an iPhone or iPad refuses connections until the BLE advertisement has
    /// woken it, which can take many seconds, so the first refusal or
    /// timeout says nothing. A definite answer, listed or not, ends it at
    /// once; the error is the last attempt's.
    pub async fn discover_retrying(
        &self,
        addr: SocketAddrV6,
        window: Duration,
        pause: Duration,
    ) -> io::Result<Option<Receiver>> {
        retry_for(window, pause, |attempt| async move {
            let result = self.discover(addr).await;
            if let Err(e) = &result {
                tracing::debug!(%addr, attempt, "/Discover failed, retrying: {e}");
            }
            result
        })
        .await
    }

    /// Asks the receiver at `addr` to take `payload`, and uploads it if it
    /// does. `receiver_flags` is its TXT `flags`, or `0` if they aren't
    /// known, and decides between DVZip and gzip (UP-1b).
    pub async fn send(
        &self,
        addr: SocketAddrV6,
        payload: &Payload,
        receiver_flags: u32,
        events: Option<mpsc::UnboundedSender<Event>>,
    ) -> io::Result<Outcome> {
        let started = Instant::now();
        tracing::info!(phase = "prepare", "AirDrop sender");
        let compressor = compressor(receiver_flags);
        let (offer, archive) = match payload {
            Payload::Urls(urls) => (Offer::Urls(urls.clone()), None),
            Payload::Files(paths) => {
                let paths = paths.clone();
                let (offer, file, len) =
                    tokio::task::spawn_blocking(move || prepare(&paths, compressor))
                        .await
                        .map_err(io::Error::other)??;
                (offer, Some((file, len)))
            }
            Payload::OpenFiles(files) => {
                let files = files.clone();
                let (offer, file, len) = tokio::task::spawn_blocking(move || {
                    let paths = files.iter().map(|item| {
                        use std::os::fd::AsRawFd;
                        (item.name.clone(), PathBuf::from(format!("/proc/self/fd/{}", item.file.as_raw_fd())))
                    }).collect::<Vec<_>>();
                    prepare_items(&paths, compressor)
                }).await.map_err(io::Error::other)??;
                (offer, Some((file, len)))
            }
        };
        let transfer_id = uuid_v4()?;
        tracing::info!(%transfer_id, phase = "ask", prepare_ms = started.elapsed().as_millis() as u64,
            archive_bytes = archive.as_ref().map(|(_, len)| *len), "AirDrop sender");
        let body = archive.as_ref().map(|(_, len)| (compressor, *len));
        let mut transfer = Transfer::new(&self.config, &transfer_id, &offer, body);
        let mut archive = archive.map(|(file, _)| tokio::fs::File::from_std(file));

        let mut tls = self.connect(addr).await?;
        let mut buf = vec![0; 16 << 10];
        let mut timer: Option<Instant> = None;
        let mut eof = false;
        loop {
            while let Some(action) = transfer.poll() {
                match action {
                    Action::Transmit(bytes) => {
                        // Flushed, or tokio-rustls may hold it back.
                        if let Err(e) = write(&mut tls, &bytes).await {
                            transfer.receive_eof();
                            tracing::debug!("write failed: {e}");
                        }
                    }
                    Action::SetTimer(after) => timer = after.map(|d| Instant::now() + d),
                    Action::Accepted => {
                        if let Some(events) = &events {
                            let _ = events.send(Event::Accepted);
                        }
                    }
                    Action::SendUpload(head) => {
                        let Some(file) = archive.as_mut() else {
                            return Err(io::Error::other("missing archive"));
                        };
                        if let Err(e) = upload(&mut tls, &head, file, events.as_ref()).await {
                            tracing::warn!(%transfer_id, phase = "upload-failed", error = %e, "AirDrop sender");
                            // Drop the connection rather than pretending the body completed.
                            return Err(e);
                        }
                        transfer.upload_sent();
                        tracing::info!(%transfer_id, phase = "await-response", elapsed_ms = started.elapsed().as_millis() as u64, "AirDrop sender");
                    }
                    Action::Done(outcome) => {
                        tracing::info!(%transfer_id, phase = "finished", elapsed_ms = started.elapsed().as_millis() as u64,
                            result = ?outcome, "AirDrop sender");
                        let _ = timeout(CLOSE_TIMEOUT, tls.shutdown()).await;
                        return Ok(outcome);
                    }
                }
            }
            tokio::select! {
                read = tls.read(&mut buf), if !eof => match read {
                    Ok(0) | Err(_) => {
                        eof = true;
                        transfer.receive_eof();
                    }
                    Ok(n) => transfer.receive(&buf[..n]),
                },
                () = sleep_until(timer.unwrap_or_else(Instant::now)), if timer.is_some() => {
                    timer = None;
                    transfer.timeout();
                }
            }
        }
    }
}

async fn read_response<S: AsyncReadExt + Unpin>(stream: &mut S) -> io::Result<sender::Response> {
    let mut reader = ResponseReader::new();
    let mut buf = vec![0; 16 << 10];
    loop {
        let n = stream.read(&mut buf).await?;
        let result = if n == 0 {
            reader.receive_eof().map(Some)
        } else {
            reader.receive(&buf[..n])
        };
        match result {
            Ok(Some(response)) => return Ok(response),
            Ok(None) => {}
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    }
}

async fn upload<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    head: &[u8],
    file: &mut tokio::fs::File,
    events: Option<&mpsc::UnboundedSender<Event>>,
) -> io::Result<()> {
    let total = file.metadata().await?.len();
    write(stream, head).await?;
    let mut buf = vec![0; 64 << 10];
    let mut sent = 0;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        write(stream, &buf[..n]).await.map_err(|e| io::Error::new(e.kind(),
            format!("upload stopped after {sent} of {total} bytes: {e}")))?;
        sent += n as u64;
        if let Some(events) = events {
            let _ = events.send(Event::Progress(Progress { sent, total }));
        }
    }
    Ok(())
}

/// Writes and flushes `bytes`, failing if the receiver stalls.
async fn write<S: AsyncWriteExt + Unpin>(stream: &mut S, bytes: &[u8]) -> io::Result<()> {
    let written = async {
        stream.write_all(bytes).await?;
        stream.flush().await
    };
    timeout(WRITE_TIMEOUT, written)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the receiver stopped reading"))?
}

/// DVZip unless the receiver's TXT `flags` leave it out. Flags with neither
/// SupportsPipelining nor SupportsMixedTypes aren't a valid receiver's
/// (MDNS-5), such as the `0` of an instance whose TXT hasn't arrived, so
/// they say nothing and get DVZip too (UP-1b).
fn compressor(receiver_flags: u32) -> Compressor {
    let known = receiver_flags & (SUPPORTS_PIPELINING | SUPPORTS_MIXED_TYPES) != 0;
    if known && receiver_flags & SUPPORTS_DVZIP == 0 {
        Compressor::Gzip
    } else {
        Compressor::DvZip
    }
}

/// A fresh transfer ID: an uppercase UUID v4 (§6.4).
fn uuid_v4() -> io::Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// Builds the `/Ask` offer for `paths` and compresses their archive into a
/// temporary file, returning it rewound with its length.
pub fn prepare(paths: &[PathBuf], compressor: Compressor) -> io::Result<(Offer, File, u64)> {
    let mut items = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid(format!("{} has no UTF-8 file name", path.display())))?;
        RelPath::file_name(name).map_err(|e| invalid(e.to_string()))?;
        if items.iter().any(|(n, _): &(String, PathBuf)| n == name) {
            return Err(invalid(format!("two items are called {name}")));
        }
        items.push((name.to_string(), path.clone()));
    }
    prepare_items(&items, compressor)
}

fn prepare_items(items: &[(String, PathBuf)], compressor: Compressor) -> io::Result<(Offer, File, u64)> {
    if items.is_empty() {
        return Err(invalid("nothing to send".into()));
    }

    let mut spool = tempfile::tempfile()?;
    let mut writer = ArchiveWriter {
        encoder: Encoder::new(compressor, Compression::fast()),
        out: io::BufWriter::new(&mut spool),
        ino: 1,
    };
    // UP-2a: the root entry first.
    writer.entry(
        &dir_entry(".", mtime(&std::fs::metadata(&items[0].1)?)),
        None,
    )?;
    let mut files = Vec::new();
    for (name, path) in items {
        let meta = std::fs::metadata(path)?;
        let size = if meta.is_dir() {
            writer.tree(path, &format!("./{name}"))?
        } else if meta.is_file() {
            writer.file(path, &format!("./{name}"), &meta)?;
            meta.len()
        } else {
            return Err(invalid(format!(
                "{} isn't a file or directory",
                path.display()
            )));
        };
        files.push(AskFile {
            name: name.clone(),
            file_type: sender::uti(name, meta.is_dir()).into(),
            size: Some(size),
            bom_path: format!("./{name}"),
            is_directory: meta.is_dir(),
        });
    }
    writer.finish()?;
    let len = spool.stream_position()?;
    spool.rewind()?;
    Ok((Offer::Files(files), spool, len))
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn mtime(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

/// The owner a Mac's archives carry; receivers ignore it.
const UID: u32 = 501;
const GID: u32 = 20;

/// UP-2: entries for an odc archive.
pub fn file_entry(name: &str, size: u64, ino: u32, mtime: u64) -> Entry {
    Entry {
        name: name.into(),
        mode: cpio::MODE_FILE | 0o644,
        size,
        nlink: 1,
        ino,
        uid: UID,
        gid: GID,
        mtime,
    }
}

pub fn dir_entry(name: &str, mtime: u64) -> Entry {
    Entry {
        name: name.into(),
        mode: cpio::MODE_DIR | 0o755,
        size: 0,
        nlink: 2,
        ino: 0,
        uid: UID,
        gid: GID,
        mtime,
    }
}

struct ArchiveWriter<W: Write> {
    encoder: Encoder,
    out: W,
    ino: u32,
}

impl<W: Write> ArchiveWriter<W> {
    fn entry(&mut self, entry: &Entry, data: Option<&mut dyn Read>) -> io::Result<()> {
        let mut entry = entry.clone();
        entry.ino = self.ino;
        self.ino += 1;
        let header = self.encoder.write(&cpio::odc_header(&entry));
        self.out.write_all(&header)?;
        if let Some(data) = data {
            let mut left = entry.size;
            let mut buf = vec![0; 64 << 10];
            while left > 0 {
                let n = data.read(&mut buf[..(left as usize).min(64 << 10)])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "file shrank while sending",
                    ));
                }
                left -= n as u64;
                let compressed = self.encoder.write(&buf[..n]);
                self.out.write_all(&compressed)?;
            }
        }
        Ok(())
    }

    fn file(&mut self, path: &Path, name: &str, meta: &std::fs::Metadata) -> io::Result<()> {
        if meta.len() > cpio::ODC_MAX_SIZE {
            return Err(invalid(format!(
                "{} is too large for an archive",
                path.display()
            )));
        }
        let mut file = File::open(path)?;
        self.entry(
            &file_entry(name, meta.len(), 0, mtime(meta)),
            Some(&mut file),
        )
    }

    /// A directory and everything under it, in name order. Symlinks and
    /// special files are left out. Returns the total file size.
    fn tree(&mut self, path: &Path, name: &str) -> io::Result<u64> {
        self.entry(&dir_entry(name, mtime(&std::fs::metadata(path)?)), None)?;
        let mut children: Vec<_> = std::fs::read_dir(path)?.collect::<Result<_, _>>()?;
        children.sort_by_key(|c| c.file_name());
        let mut total: u64 = 0;
        for child in children {
            let Some(child_name) = child.file_name().to_str().map(String::from) else {
                continue;
            };
            if RelPath::file_name(&child_name).is_err() {
                continue;
            }
            let meta = std::fs::symlink_metadata(child.path())?;
            let child_path = format!("{name}/{child_name}");
            if meta.is_dir() {
                total = total.saturating_add(self.tree(&child.path(), &child_path)?);
            } else if meta.is_file() {
                self.file(&child.path(), &child_path, &meta)?;
                total = total.saturating_add(meta.len());
            }
        }
        Ok(total)
    }

    fn finish(mut self) -> io::Result<()> {
        let trailer = self.encoder.write(&cpio::odc_trailer());
        self.out.write_all(&trailer)?;
        self.out.write_all(&self.encoder.finish())?;
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // spec: SEC-10
    #[tokio::test(start_paused = true)]
    async fn a_receiver_that_stops_reading_fails_the_upload() {
        // A pipe nobody reads: the write fills it, then waits.
        let (mut ours, _theirs) = tokio::io::duplex(1024);
        let started = Instant::now();
        let e = write(&mut ours, &[0; 4096]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), WRITE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn partial_upload_reports_failure_without_final_progress() {
        let mut body = tempfile::tempfile().unwrap();
        body.write_all(&vec![0; 128 << 10]).unwrap();
        body.rewind().unwrap();
        let mut body = tokio::fs::File::from_std(body);
        // One chunk fits; the next cannot be written because nobody reads.
        let (mut stream, _peer) = tokio::io::duplex((64 << 10) + 4);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let error = upload(&mut stream, b"head", &mut body, Some(&tx)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("65536 of 131072 bytes"));
        let Event::Progress(progress) = rx.try_recv().unwrap() else { panic!() };
        assert_eq!(progress.sent, 65536);
        assert_eq!(progress.total, 131072);
        assert!(rx.try_recv().is_err());
    }

    // spec: UP-1b, MDNS-5
    #[test]
    fn gzip_only_for_a_receiver_whose_flags_leave_out_dvzip() {
        assert_eq!(compressor(0x089), Compressor::Gzip);
        assert_eq!(compressor(0x08b), Compressor::DvZip);
        assert_eq!(compressor(0x3fb), Compressor::DvZip);
        // No TXT yet, or flags no valid receiver sends.
        assert_eq!(compressor(0), Compressor::DvZip);
        assert_eq!(compressor(0x001), Compressor::DvZip);
    }

    // spec: DISC-5
    #[tokio::test(start_paused = true)]
    async fn discover_retries_until_the_receiver_is_awake() {
        let started = Instant::now();
        let mut tries = Vec::new();
        let result = retry_for(Duration::from_secs(15), Duration::from_secs(2), |n| {
            tries.push(n);
            async move {
                // Refused for the first four attempts, as an iPhone is until
                // the BLE advertisement has woken it.
                if n < 5 {
                    Err(io::Error::from(io::ErrorKind::ConnectionRefused))
                } else {
                    Ok(n)
                }
            }
        })
        .await;
        assert_eq!(result.unwrap(), 5);
        assert_eq!(tries, [1, 2, 3, 4, 5]);
        assert_eq!(started.elapsed(), Duration::from_secs(8));
    }

    // spec: DISC-5
    #[tokio::test(start_paused = true)]
    async fn discover_gives_up_with_the_last_error_when_the_window_ends() {
        let started = Instant::now();
        let mut count = 0;
        let result: io::Result<()> =
            retry_for(Duration::from_secs(15), Duration::from_secs(2), |n| {
                count = n;
                async move {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("refusal {n}"),
                    ))
                }
            })
            .await;
        let e = result.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(e.to_string(), format!("refusal {count}"));
        // No attempt starts past the window, and none is cut short.
        assert!(started.elapsed() <= Duration::from_secs(15));
        assert!(count >= 7, "{count}");
    }

    #[tokio::test(start_paused = true)]
    async fn discover_tries_once_when_the_window_is_empty() {
        let mut count = 0;
        let result: io::Result<()> = retry_for(Duration::ZERO, Duration::from_secs(2), |n| {
            count = n;
            async { Err(io::Error::from(io::ErrorKind::TimedOut)) }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(count, 1);
    }

    #[test]
    fn probe_log_says_which_way_it_failed() {
        let failed = |kind| describe_probe(&Err(io::Error::from(kind)));
        assert!(failed(io::ErrorKind::ConnectionRefused).contains("BLE wake"));
        assert!(failed(io::ErrorKind::TimedOut).contains("lost on the air"));
        assert!(failed(io::ErrorKind::ConnectionReset).contains("TLS"));
        assert!(describe_probe(&Ok(None)).contains("DISC-1"));
        let receiver = Receiver {
            computer_name: "Jane\n\u{1b}[0m".repeat(40),
            model_name: None,
            record: None,
        };
        let line = describe_probe(&Ok(Some(receiver)));
        assert!(line.starts_with("listed as \""));
        assert!(!line.contains('\n') && !line.contains('\u{1b}'));
        assert!(line.len() < 400);
    }
}
