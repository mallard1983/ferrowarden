//! Event sinks: stdout, rotating JSON-lines file, and RFC 5424 syslog.
//!
//! A sink never fails the caller. [`Sink::write`] reports an I/O problem with
//! a rate-limited `tracing::warn!` (at most once a minute per sink) and
//! carries on, so one broken sink cannot stop the others.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use reqwest::Url;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::{client::TlsStream, TlsConnector};

use super::schema::{Action, Outcome, Reason, SecurityEvent};
use crate::config::EventsConfig;
use crate::error::{FerroError, FerroResult};

/// Minimum time between two warnings about the same failing sink.
const WARN_INTERVAL: Duration = Duration::from_secs(60);
/// Bound on connecting to, and writing to, a remote syslog server, so a hung
/// collector cannot stall the writer task (and with it the other sinks).
const NET_TIMEOUT: Duration = Duration::from_secs(5);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

// ── Sink wrapper ──────────────────────────────────────────────────────────────

pub enum SinkKind {
    Stdout,
    File(FileSink),
    Syslog(Box<SyslogSink>),
    /// Collects lines in memory (tests).
    #[cfg(test)]
    Memory(Arc<std::sync::Mutex<Vec<String>>>),
    /// A remote-class sink that waits for a gate before each write (tests).
    #[cfg(test)]
    Gated(Arc<std::sync::Mutex<Vec<String>>>, Arc<tokio::sync::Notify>),
    /// A remote-class sink whose every write fails, like a collector that is
    /// down (tests).
    #[cfg(test)]
    Failing,
}

pub struct Sink {
    name: &'static str,
    kind: SinkKind,
    last_warn: Option<Instant>,
    /// An event was discarded since the last flush (a write to stdout or
    /// syslog that failed: those keep nothing to retry). The file sink keeps
    /// a failed line in its buffer, so its next flush says whether it was
    /// lost.
    lost: bool,
    /// Failed writes and flushes since start (never reset), read by the
    /// metrics as `ferrowarden_event_sink_failures_total{sink}`. Unlike the
    /// rate-limited warning, every failure counts.
    failures: Arc<AtomicU64>,
}

impl Sink {
    pub fn new(name: &'static str, kind: SinkKind) -> Self {
        Self {
            name,
            kind,
            last_warn: None,
            lost: false,
            failures: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The sink's name and its failure counter, for the event log to read.
    pub fn failure_counter(&self) -> (&'static str, Arc<AtomicU64>) {
        (self.name, self.failures.clone())
    }

    /// Build the sinks enabled in `cfg`. File and syslog setup errors are
    /// startup errors.
    pub fn from_config(cfg: &EventsConfig, profile: crate::tls::Profile) -> FerroResult<Vec<Sink>> {
        let mut sinks = Vec::new();
        if cfg.stdout {
            sinks.push(Sink::new("stdout", SinkKind::Stdout));
        }
        if !cfg.file.is_empty() {
            let file = FileSink::new(PathBuf::from(&cfg.file), cfg.file_max_bytes, cfg.file_keep)
                .map_err(|e| {
                FerroError::Config(format!("cannot open events file {:?}: {e}", cfg.file))
            })?;
            sinks.push(Sink::new("file", SinkKind::File(file)));
        }
        if !cfg.syslog.is_empty() {
            let syslog = SyslogSink::from_config(cfg, profile)?;
            sinks.push(Sink::new("syslog", SinkKind::Syslog(Box::new(syslog))));
        }
        Ok(sinks)
    }

    /// A sink that talks to another host. The event log runs these on their
    /// own queue and task, so a stalled collector cannot hold up the local
    /// sinks.
    pub fn is_remote(&self) -> bool {
        match &self.kind {
            SinkKind::Syslog(_) => true,
            #[cfg(test)]
            SinkKind::Gated(..) | SinkKind::Failing => true,
            _ => false,
        }
    }

    /// Write one event. `line` is the event JSON plus a trailing newline.
    pub async fn write(&mut self, event: &SecurityEvent, line: &[u8]) {
        let result = match &mut self.kind {
            SinkKind::Stdout => write_stdout(line),
            SinkKind::File(f) => f.write(line),
            SinkKind::Syslog(s) => s.send_event(event, line).await,
            #[cfg(test)]
            SinkKind::Memory(lines) => {
                lines
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(line).trim_end().to_string());
                Ok(())
            }
            #[cfg(test)]
            SinkKind::Gated(lines, gate) => {
                gate.notified().await;
                lines
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(line).trim_end().to_string());
                Ok(())
            }
            #[cfg(test)]
            SinkKind::Failing => Err(io::Error::other("the collector is down")),
        };
        if let Err(e) = result {
            // The event is lost for this sink. A file's lines already in its
            // buffer are kept for the next flush, but the line of a failed
            // write is not among them (#136).
            self.lost = true;
            self.report(&e);
        }
    }

    /// Flush buffered output; called once per batch. Returns whether the
    /// flush succeeded and no event was discarded since the last flush (a
    /// failure is also reported with a rate-limited warning).
    pub fn flush(&mut self) -> bool {
        let result = match &mut self.kind {
            SinkKind::File(f) => f.flush(),
            _ => Ok(()),
        };
        let delivered = !std::mem::take(&mut self.lost);
        match result {
            Ok(()) => delivered,
            Err(e) => {
                self.report(&e);
                false
            }
        }
    }

    fn report(&mut self, error: &io::Error) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        if self
            .last_warn
            .is_none_or(|t| now.duration_since(t) >= WARN_INTERVAL)
        {
            self.last_warn = Some(now);
            tracing::warn!(sink = self.name, error = %error, "security event sink write failed; events may be lost for this sink");
        }
    }
}

/// One `write_all` of the whole line on a locked handle, so an event line
/// cannot interleave with a tracing line (tracing also writes whole lines).
fn write_stdout(line: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(line)
}

// ── File sink with size-based rotation ────────────────────────────────────────

pub struct FileSink {
    path: PathBuf,
    max_bytes: u64,
    keep: u32,
    file: Option<BufWriter<Box<dyn Write + Send>>>,
    size: u64,
    /// Consecutive failed writes or flushes on the current handle.
    errors: u32,
}

/// After this many consecutive I/O failures the handle is dropped and
/// reopened (what is still buffered is lost then, and the failures were
/// reported).
const MAX_HANDLE_ERRORS: u32 = 3;

/// Whether the file's last byte is a newline. A file that can't be read counts
/// as unfinished: an empty line too many does no harm.
fn ends_a_line(path: &Path) -> bool {
    let mut last = [0];
    let read = fs::File::open(path).and_then(|mut f| {
        f.seek(SeekFrom::End(-1))?;
        f.read_exact(&mut last)
    });
    read.is_ok() && last == *b"\n"
}

impl FileSink {
    pub fn new(path: PathBuf, max_bytes: u64, keep: u32) -> io::Result<Self> {
        let mut sink = Self {
            path,
            max_bytes,
            keep,
            file: None,
            size: 0,
            errors: 0,
        };
        sink.open()?;
        Ok(sink)
    }

    fn open(&mut self) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                // data-inventory: events-file
                fs::create_dir_all(parent)?;
            }
        }
        // data-inventory: events-file
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o640);
        }
        let file = options.open(&self.path)?;
        self.size = file.metadata()?.len();
        let mut file = BufWriter::new(Box::new(file) as Box<dyn Write + Send>);
        // A crash or a full disk can leave the last line unfinished. End it,
        // or the next event would be joined to it and lost with it.
        if self.size > 0 && !ends_a_line(&self.path) {
            file.write_all(b"\n")?;
            self.size += 1;
        }
        self.file = Some(file);
        self.errors = 0;
        Ok(())
    }

    /// A failed write or flush keeps the handle (and the lines still in its
    /// buffer) so the next flush can retry; only repeated failures reopen.
    fn note_error(&mut self, e: io::Error) -> io::Error {
        self.errors += 1;
        if self.errors >= MAX_HANDLE_ERRORS {
            self.file = None;
        }
        e
    }

    pub fn write(&mut self, line: &[u8]) -> io::Result<()> {
        if self.file.is_none() {
            self.open()?;
        }
        let mut rotate_error = None;
        if self.size > 0 && self.size + line.len() as u64 > self.max_bytes {
            if let Err(e) = self.rotate() {
                if self.file.is_none() {
                    return Err(e);
                }
                // The pre-rotation flush failed and the handle (with its
                // buffered lines) was kept: append to it, rotate on a later
                // write, and still report the error.
                rotate_error = Some(e);
            }
        }
        let file = self.file.as_mut().expect("opened above");
        if let Err(e) = file.write_all(line) {
            return Err(self.note_error(e));
        }
        self.size += line.len() as u64;
        rotate_error.map_or(Ok(()), Err)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            match file.flush() {
                Ok(()) => self.errors = 0,
                Err(e) => return Err(self.note_error(e)),
            }
        }
        Ok(())
    }

    fn numbered(&self, n: u32) -> PathBuf {
        let mut name: OsString = self.path.clone().into_os_string();
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }

    /// `events.jsonl` → `.1`, `.1` → `.2`, … the oldest (`.keep`) is deleted.
    fn rotate(&mut self) -> io::Result<()> {
        // Flush before letting go of the handle. If that fails the buffered
        // lines are still in it: keep it, do not rotate past unwritten data,
        // and let the caller report the error and retry.
        if let Some(file) = self.file.as_mut() {
            file.flush()?;
        }
        // Close next: an open file cannot be renamed on Windows.
        self.file = None;
        let oldest = self.numbered(self.keep);
        if oldest.exists() {
            // data-inventory: events-file-rotation
            fs::remove_file(&oldest)?;
        }
        for n in (1..self.keep).rev() {
            let from = self.numbered(n);
            if from.exists() {
                // data-inventory: events-file-rotation
                fs::rename(&from, self.numbered(n + 1))?;
            }
        }
        // data-inventory: events-file-rotation
        fs::rename(&self.path, self.numbered(1))?;
        self.open()
    }
}

// ── Syslog (RFC 5424) ─────────────────────────────────────────────────────────

/// Test helpers for sinks whose I/O can be made to fail.
#[cfg(test)]
pub mod test_util {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// An in-memory file whose writes fail while `fail` is set.
    #[derive(Clone, Default)]
    pub struct FlakyFile {
        pub fail: Arc<AtomicBool>,
        pub data: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl Write for FlakyFile {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(io::Error::other("disk full"));
            }
            self.data.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl FileSink {
        /// A sink over `file` instead of a real file (the path is only used
        /// for rotation, which the tests that use this do not reach).
        pub fn over(file: FlakyFile, path: PathBuf, max_bytes: u64) -> Self {
            Self {
                path,
                max_bytes,
                keep: 2,
                file: Some(BufWriter::new(Box::new(file))),
                size: 0,
                errors: 0,
            }
        }

        pub fn has_open_file(&self) -> bool {
            self.file.is_some()
        }

        pub fn rotate_now(&mut self) -> io::Result<()> {
            self.rotate()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyslogTransport {
    Udp,
    Tcp,
    Tls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogTarget {
    pub transport: SyslogTransport,
    pub host: String,
    pub port: u16,
}

/// Parse `udp://host:port`, `tcp://host:port` or `tls://host:port`.
pub fn parse_syslog_url(raw: &str) -> Result<SyslogTarget, String> {
    let bad = |why: &str| {
        format!("syslog URL {raw:?} is invalid: {why} (expected udp://host:port, tcp://host:port or tls://host:port)")
    };
    let url = Url::parse(raw).map_err(|_| bad("not a URL"))?;
    let transport = match url.scheme() {
        "udp" => SyslogTransport::Udp,
        "tcp" => SyslogTransport::Tcp,
        "tls" => SyslogTransport::Tls,
        _ => return Err(bad("unsupported scheme")),
    };
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| bad("missing host"))?;
    let port = url.port().ok_or_else(|| bad("missing port"))?;
    if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
        return Err(bad("unexpected path or query"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("credentials are not supported"));
    }
    Ok(SyslogTarget {
        transport,
        host: host.to_string(),
        port,
    })
}

/// Parse a syslog facility: a name (`auth`, `authpriv`, `local0`..`local7`, …)
/// or a number 0-23.
pub fn parse_facility(raw: &str) -> Result<u8, String> {
    let name = raw.trim().to_ascii_lowercase();
    let code = match name.as_str() {
        "kern" => 0,
        "user" => 1,
        "mail" => 2,
        "daemon" => 3,
        "auth" | "security" => 4,
        "syslog" => 5,
        "lpr" => 6,
        "news" => 7,
        "uucp" => 8,
        "cron" => 9,
        "authpriv" => 10,
        "ftp" => 11,
        "local0" => 16,
        "local1" => 17,
        "local2" => 18,
        "local3" => 19,
        "local4" => 20,
        "local5" => 21,
        "local6" => 22,
        "local7" => 23,
        other => match other.parse::<u8>() {
            Ok(n) if n <= 23 => n,
            _ => {
                return Err(format!(
                    "syslog_facility {raw:?} is invalid: use a name such as auth, authpriv, daemon or local0-local7, or a number 0-23"
                ))
            }
        },
    };
    Ok(code)
}

/// RFC 5424 severity for an event: failures are warnings (internal errors
/// `err`), successes informational, dropped-event reports `err`.
fn severity(event: &SecurityEvent) -> u8 {
    if event.event.action == Action::EventsDropped
        || event.event.reason == Some(Reason::InternalError)
    {
        3
    } else if event.event.outcome == Outcome::Failure {
        4
    } else {
        6
    }
}

/// Build one RFC 5424 message: `<PRI>1 TS HOST ferrowarden PID ACTION - JSON`.
pub fn format_syslog(facility: u8, hostname: &str, event: &SecurityEvent, json: &str) -> String {
    let pri = u16::from(facility) * 8 + u16::from(severity(event));
    format!(
        "<{pri}>1 {ts} {hostname} ferrowarden {pid} {msgid} - {json}",
        ts = event
            .timestamp
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        pid = std::process::id(),
        msgid = event.event.action.as_str(),
    )
}

/// The largest UDP payload over IPv4 (65,535 less the IP and UDP headers).
pub const MAX_UDP_DATAGRAM: usize = 65_507;

/// Bytes of an event kept back from what a bounded list is sized against: the
/// syslog header (with a hostname of up to 255 bytes), the fields an event
/// still gets after the list (an outcome, a reason, a status, flags and the
/// count of what was left out), rounded up generously. An event that holds a
/// list the agent or the operator controls (credential names, reasons) sizes
/// the list as `MAX_UDP_DATAGRAM - (the rest of the event + EVENT_RESERVE)`, so
/// that it fits one datagram whatever the list holds.
pub const EVENT_RESERVE: usize = 2048;

fn too_large(len: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("the event is {len} bytes, more than one UDP datagram holds ({MAX_UDP_DATAGRAM}); use tcp:// or tls:// for events this large"),
    )
}

/// Did the system refuse a datagram for its size (`EMSGSIZE`)?
fn is_message_too_long(e: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        e.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = e;
        false
    }
}

/// RFC 6587 octet-counting framing: `<length> <message>`.
pub fn octet_frame(message: &str) -> Vec<u8> {
    let mut out = format!("{} ", message.len()).into_bytes();
    out.extend_from_slice(message.as_bytes());
    out
}

/// A usable RFC 5424 HOSTNAME: printable ASCII without spaces, else `-`.
fn syslog_hostname() -> String {
    let raw = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_default();
    let host = raw.trim();
    if host.is_empty() || host.len() > 255 || !host.bytes().all(|b| b.is_ascii_graphic()) {
        "-".to_string()
    } else {
        host.to_string()
    }
}

enum Conn {
    Udp(UdpSocket),
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Conn {
    /// Whether the collector has closed the connection, as far as this host
    /// has heard. A write to a closed one still succeeds (the first one at
    /// least), and what it took is lost with no error, so this is asked
    /// before each event. Never waits.
    async fn is_closed(&mut self) -> bool {
        match self {
            Self::Udp(_) => false,
            Self::Tcp(s) => ended(s).await,
            Self::Tls(s) => ended(s.as_mut()).await,
        }
    }
}

/// Whether reading from `stream` gives its end or an error. A collector sends
/// nothing; what one sends anyway is dropped, a bounded amount at a time.
async fn ended(stream: &mut (impl AsyncRead + Unpin)) -> bool {
    let mut space = [0u8; 1024];
    for _ in 0..16 {
        let mut buf = ReadBuf::new(&mut space);
        let read =
            std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *stream).poll_read(cx, &mut buf)))
                .await;
        match read {
            Poll::Pending => return false,
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {}
            Poll::Ready(_) => return true,
        }
    }
    false
}

pub struct SyslogSink {
    target: SyslogTarget,
    facility: u8,
    hostname: String,
    tls: Option<TlsConnector>,
    /// The `syslog` crypto profile, named in a failed handshake's error.
    profile: crate::tls::Profile,
    conn: Option<Conn>,
    next_attempt: Instant,
    backoff: Duration,
    /// Why the last attempt failed. A write during the backoff that follows
    /// fails without trying, and repeats this in its error: the sink's
    /// warning is rate limited, so whichever error it shows must carry the
    /// cause (a handshake refused under the crypto profile, say).
    last_failure: Option<String>,
}

impl SyslogSink {
    pub fn from_config(cfg: &EventsConfig, profile: crate::tls::Profile) -> FerroResult<Self> {
        let target = parse_syslog_url(&cfg.syslog).map_err(FerroError::Config)?;
        let facility = parse_facility(&cfg.syslog_facility).map_err(FerroError::Config)?;
        let ca_file = (!cfg.syslog_ca_file.is_empty()).then(|| Path::new(&cfg.syslog_ca_file));
        Self::new(target, facility, ca_file, profile)
    }

    pub fn new(
        target: SyslogTarget,
        facility: u8,
        ca_file: Option<&Path>,
        profile: crate::tls::Profile,
    ) -> FerroResult<Self> {
        let tls = match target.transport {
            SyslogTransport::Tls => Some(tls_connector(ca_file, profile)?),
            _ => None,
        };
        Ok(Self {
            target,
            facility,
            hostname: syslog_hostname(),
            tls,
            profile,
            conn: None,
            next_attempt: Instant::now(),
            backoff: BACKOFF_MIN,
            last_failure: None,
        })
    }

    async fn send_event(&mut self, event: &SecurityEvent, line: &[u8]) -> io::Result<()> {
        let json = String::from_utf8_lossy(line.strip_suffix(b"\n").unwrap_or(line));
        let message = format_syslog(self.facility, &self.hostname, event, &json);
        let frame = match self.target.transport {
            SyslogTransport::Udp => message.into_bytes(),
            SyslogTransport::Tcp | SyslogTransport::Tls => octet_frame(&message),
        };
        if self.target.transport == SyslogTransport::Udp && frame.len() > MAX_UDP_DATAGRAM {
            // This event cannot go as one datagram, whatever the collector
            // does: it alone is lost to this sink, and the socket and its
            // backoff are left as they are, so the events after it are sent.
            return Err(too_large(frame.len()));
        }
        self.send(&frame).await
    }

    /// Send one frame. A stale connection is replaced and the frame resent
    /// once; connection attempts back off exponentially (1 s .. 60 s).
    async fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if let Some(conn) = self.conn.as_mut() {
            if conn.is_closed().await {
                self.conn = None;
            }
        }
        for attempt in 0..2 {
            let had_conn = self.conn.is_some();
            if !had_conn {
                self.connect().await?;
            }
            match self.write_conn(frame).await {
                Ok(()) => return Ok(()),
                // The system's own limit on a datagram, lower than the
                // protocol's: a fault of this message, not of the collector.
                Err(e) if is_message_too_long(&e) => return Err(e),
                Err(e) => {
                    self.conn = None;
                    if had_conn && attempt == 0 {
                        continue; // stale connection: retry on a fresh one
                    }
                    self.fail(&e);
                    return Err(e);
                }
            }
        }
        unreachable!("loop returns on both attempts")
    }

    fn fail(&mut self, e: &io::Error) {
        self.last_failure = Some(e.to_string());
        self.next_attempt = Instant::now() + self.backoff;
        self.backoff = (self.backoff * 2).min(BACKOFF_MAX);
    }

    async fn connect(&mut self) -> io::Result<()> {
        if Instant::now() < self.next_attempt {
            return Err(io::Error::other(match &self.last_failure {
                Some(last) => {
                    format!("reconnect backoff in progress; the last attempt failed: {last}")
                }
                None => "reconnect backoff in progress".to_string(),
            }));
        }
        match timeout(NET_TIMEOUT, self.open_conn()).await {
            Ok(Ok(conn)) => {
                self.conn = Some(conn);
                self.backoff = BACKOFF_MIN;
                self.last_failure = None;
                Ok(())
            }
            Ok(Err(e)) => {
                self.fail(&e);
                Err(e)
            }
            Err(_) => {
                let e = io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
                self.fail(&e);
                Err(e)
            }
        }
    }

    async fn open_conn(&self) -> io::Result<Conn> {
        let host = self.target.host.trim_matches(['[', ']']);
        let addr = (host, self.target.port);
        match self.target.transport {
            SyslogTransport::Udp => {
                let remote = tokio::net::lookup_host(addr)
                    .await?
                    .next()
                    .ok_or_else(|| io::Error::other("syslog host did not resolve"))?;
                let local = if remote.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(local).await?;
                socket.connect(remote).await?;
                Ok(Conn::Udp(socket))
            }
            SyslogTransport::Tcp => Ok(Conn::Tcp(TcpStream::connect(addr).await?)),
            SyslogTransport::Tls => {
                let stream = TcpStream::connect(addr).await?;
                let name = ServerName::try_from(host.to_string())
                    .map_err(|_| io::Error::other("syslog host is not a valid TLS server name"))?;
                let connector = self.tls.as_ref().expect("built for tls transport");
                // A collector that does not meet the profile fails here, and
                // only the sink's warning says so: name the profile, so the
                // cause is plain (docs/tls.md, "Crypto profiles").
                let tls = connector.connect(name, stream).await.map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "TLS handshake with the syslog server failed under crypto profile {}: {e}",
                            self.profile.name()
                        ),
                    )
                })?;
                Ok(Conn::Tls(Box::new(tls)))
            }
        }
    }

    async fn write_conn(&mut self, frame: &[u8]) -> io::Result<()> {
        let result = timeout(NET_TIMEOUT, async {
            match self.conn.as_mut().expect("connected") {
                Conn::Udp(s) => s.send(frame).await.map(|_| ()),
                Conn::Tcp(s) => s.write_all(frame).await,
                Conn::Tls(s) => {
                    s.write_all(frame).await?;
                    s.flush().await
                }
            }
        })
        .await;
        result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "write timed out")))
    }
}

/// TLS client config: webpki roots plus an optional operator CA bundle (PEM),
/// with the `syslog` crypto profile. Hostname verification is always on.
fn tls_connector(
    ca_file: Option<&Path>,
    profile: crate::tls::Profile,
) -> FerroResult<TlsConnector> {
    let mut roots = crate::tls::public_roots();
    if let Some(path) = ca_file {
        let certs = crate::tls::load_pem_certs(path, &format!("syslog_ca_file {path:?}"))
            .map_err(FerroError::Config)?;
        crate::tls::add_roots(&mut roots, &certs).map_err(|e| {
            FerroError::Config(format!(
                "invalid certificate in syslog_ca_file {path:?}: {e}"
            ))
        })?;
    }
    let mut config = crate::tls::client_config(profile, crate::tls::Class::Syslog, roots)
        .map_err(FerroError::Internal)?;
    // Syslog is not HTTP: no ALPN protocol is offered.
    config.alpn_protocols.clear();
    Ok(TlsConnector::from(Arc::new(config)))
}

#[cfg(test)]
mod tests;
