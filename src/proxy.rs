//! The listeners: HTTP and HTTPS proxy, TCP, TLS and UDP forwarders. Transparent ones start in `transparent`.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf,
        WriteHalf,
    },
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot, watch},
    task::AbortHandle,
    time::timeout,
};
use tokio_rustls::{
    LazyConfigAcceptor, StartHandshake, TlsConnector,
    rustls::{
        self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto,
        pki_types::{CertificateDer, ServerName, UnixTime},
    },
};

use crate::{
    ca::Ca,
    cookies::{self, Jar},
    dns::Names,
    intercept::{EDITED, Framing, Gate, Queue, RULES, Rules, Switch, pipe, rules_here},
    replace::{self, Replace},
    scope::Scope,
    store::{Flow, Rec, Store, changed, warn},
    transparent::{self, canonical},
    wire::{Body, Head, bad, framing, read_head, relay},
};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";

/// Larger request bodies are forwarded without being held.
const MAX_HELD: u64 = 8 * 1024 * 1024;
/// Requests past this many are forwarded without being held: held ones are in memory.
const MAX_WAITING: usize = 100;
/// How long to wait for what the other side still has to say after one side is gone.
const LINGER: Duration = Duration::from_secs(2);
/// How long a client may stay silent before we ask whether the server speaks first.
pub const QUIET: Duration = Duration::from_millis(300);

tokio::task_local! {
    /// Set when the client is not on this machine.
    pub static REMOTE: bool;
}

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
pub type Io = Box<dyn Duplex>;
/// A connection to a server and the protocol (ALPN) it chose.
pub type Connected = (Io, Option<Vec<u8>>);
type Reader = BufReader<ReadHalf<Io>>;
type Writer = WriteHalf<Io>;

fn split(io: Io) -> (Reader, Writer) {
    let (r, w) = tokio::io::split(io);
    (BufReader::with_capacity(32 * 1024, r), w)
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// Where to connect, when the client looked `host` up itself.
    pub ip: Option<IpAddr>,
}

#[derive(Clone)]
pub enum Mode {
    Http,
    Tcp(Target),
    /// Decrypts the client's TLS and opens a new TLS connection to the target.
    Tls(Target),
    Udp(Target),
    /// The client says where it was going. The target fills in what it leaves out.
    Transparent(Target),
    /// Answers DNS queries.
    Dns {
        udp: bool,
    },
}

impl Mode {
    /// The command line option that starts it again on `at`. The TCP half of a DNS listener has none: `--dns`
    /// starts both.
    pub fn option(&self, at: impl std::fmt::Display) -> Option<String> {
        let to = |t: &Target| match t.host.as_str() {
            "" => format!("*:{}", t.port),
            host if host.contains(':') => format!("[{host}]:{}", t.port),
            host => format!("{host}:{}", t.port),
        };
        Some(match self {
            Mode::Http => format!("--listen {at}"),
            Mode::Tcp(t) => format!("--tcp {at}={}", to(t)),
            Mode::Tls(t) => format!("--tls {at}={}", to(t)),
            Mode::Udp(t) => format!("--udp {at}={}", to(t)),
            Mode::Transparent(t) if t.port == 0 => format!("--transparent {at}"),
            Mode::Transparent(t) => format!("--transparent {at}={}", to(t)),
            Mode::Dns { udp: true } => format!("--dns {at}"),
            Mode::Dns { udp: false } => return None,
        })
    }
}

/// Where datagrams go: all to one place, or where each says, from one SOCKS client.
enum Route {
    Fixed(Target),
    Socks(SocketAddr),
}

/// A request waiting for the user. `reply` gets the bytes to send, or `None` to drop it.
pub struct Held {
    pub id: u64,
    pub url: String,
    pub request: Vec<u8>,
    pub reply: oneshot::Sender<Option<Vec<u8>>>,
}

#[derive(Default)]
pub struct Intercept {
    pub on: bool,
    /// Only URLs containing this are held.
    pub filter: String,
    pub held: Vec<Held>,
    next: u64,
}

pub struct Listening {
    pub addr: SocketAddr,
    /// What it is: HTTP, TCP, TLS, UDP, Transparent or DNS.
    pub kind: &'static str,
    /// Where it leads, if that is fixed.
    pub target: String,
    pub udp: bool,
    /// Which messages to hold on its TCP, TLS and UDP flows.
    pub rules: Switch,
    pub mode: Mode,
    task: AbortHandle,
}

impl Listening {
    pub fn what(&self) -> String {
        match (self.kind, self.target.as_str()) {
            ("HTTP", _) => "HTTP, HTTPS and SOCKS5 proxy".into(),
            ("DNS", _) => format!("DNS over {}", if self.udp { "UDP" } else { "TCP" }),
            ("Transparent", "") => "transparent".into(),
            ("Transparent", to) => format!("transparent, else {to}"),
            (kind, to) => format!("{kind} -> {to}"),
        }
    }
}

pub struct Proxy {
    pub store: Store,
    pub ca: Ca,
    pub intercept: Mutex<Intercept>,
    /// The addresses that are listed, held and recorded.
    pub scope: Mutex<Scope>,
    /// The match and replace rules for requests on their way to servers.
    pub replace: Mutex<Replace>,
    /// The cookies of the apps that go through here, for the requests sent from here.
    pub jar: Mutex<Jar>,
    /// Messages held on TCP, TLS and UDP flows.
    pub messages: Queue,
    pub listening: Mutex<Vec<Listening>>,
    pub names: Mutex<Names>,
    /// Our newest connections, from and to: a firewall rule may send them back to us.
    dialed: Mutex<VecDeque<(SocketAddr, SocketAddr)>>,
    tls_config: ClientConfig,
}

pub fn authority(s: &str, default_port: u16) -> io::Result<(String, u16)> {
    let s = s.rsplit_once('@').map_or(s, |(_, h)| h);
    let (host, port) = match s.strip_prefix('[') {
        Some(rest) => {
            let (host, after) = rest.split_once(']').ok_or_else(|| bad("unclosed [ in address"))?;
            (host, after.strip_prefix(':'))
        }
        None => match s.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (s, None),
        },
    };
    if host.is_empty() {
        return Err(bad("address has no host"));
    }
    let port = match port {
        Some(p) => p.parse().map_err(|_| bad("bad port number"))?,
        None => default_port,
    };
    Ok((host.to_string(), port))
}

/// A port alone means on this machine only.
pub fn listen_addr(s: &str) -> String {
    if s.contains(':') { s.to_string() } else { format!("127.0.0.1:{s}") }
}

/// `8000=host:80` or `0.0.0.0:8000=host:80`.
pub fn forward_spec(spec: &str, tls: bool) -> io::Result<(String, Target)> {
    let (listen, target) = spec.split_once('=').ok_or_else(|| bad("expected LISTEN=HOST:PORT"))?;
    let (host, port) = authority(target, 0)?;
    if port == 0 {
        return Err(bad("the server needs a port too, like db.example.com:5432"));
    }
    Ok((listen_addr(listen), Target { host, port, tls, ip: None }))
}

/// Reads a SOCKS address: its type, the address and the port.
async fn socks_target(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Target> {
    let host = match r.read_u8().await? {
        1 => Ipv4Addr::from(r.read_u32().await?).to_string(),
        4 => Ipv6Addr::from(r.read_u128().await?).to_string(),
        3 => {
            let mut name = vec![0; r.read_u8().await?.into()];
            r.read_exact(&mut name).await?;
            let name = String::from_utf8(name).ok().filter(|n| !n.is_empty() && !n.contains(char::is_control));
            name.ok_or_else(|| bad("bad SOCKS host name"))?
        }
        _ => return Err(bad("unknown SOCKS address type")),
    };
    Ok(Target { host, port: r.read_u16().await?, tls: false, ip: None })
}

/// The start of a SOCKS reply (version, status) or datagram (two zeros), up to and including the address.
fn socks_head(start: [u8; 2], addr: SocketAddr) -> Vec<u8> {
    let mut out = vec![start[0], start[1], 0];
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend(ip.octets());
        }
    }
    out.extend(addr.port().to_be_bytes());
    out
}

/// Accepts any server certificate, for test targets with self-signed ones (`--insecure`).
#[derive(Debug)]
struct AcceptAny(crypto::WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// Disconnects that happen all the time and are not worth a message.
fn routine(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(e.kind(), UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe | NotConnected)
}

async fn reply(w: &mut (impl AsyncWrite + Unpin), status: &str, kind: &str, body: &str) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(body.as_bytes()).await?;
    w.flush().await
}

/// Whether the first bytes in a tunnel are HTTP/1. SSH, HTTP/2 and others also start with a capital letter.
pub fn looks_http(start: &[u8]) -> bool {
    let methods = ["GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "];
    let line = start.split(|&b| b == b'\n').next().unwrap_or_default();
    methods.iter().any(|m| start.starts_with(m.as_bytes()) || m.as_bytes().starts_with(start))
        || line.windows(7).any(|w| w == b" HTTP/1")
}

/// Turns a proxy-style request (`GET http://host/path`, or `ws://` from some WebSocket clients) into what the server expects.
/// Only the request line changes, and headers meant for the proxy are removed.
fn to_origin(head: &Head) -> Option<(Target, Head, String)> {
    let url = head.target();
    let after =
        |scheme: &str| url.get(..scheme.len()).filter(|p| p.eq_ignore_ascii_case(scheme)).map(|p| &url[p.len()..]);
    let rest = after("http://").or_else(|| after("ws://"))?;
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, port) = authority(&rest[..cut], 80).ok()?;
    let path = match &rest[cut..] {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_string(),
    };
    let mut out = Vec::with_capacity(head.0.len());
    let mut first = true;
    for line in head.0.split_inclusive(|&b| b == b'\n') {
        let lower = line.to_ascii_lowercase();
        if first && !line.trim_ascii().is_empty() {
            first = false;
            match line.windows(url.len()).position(|w| w == url.as_bytes()) {
                Some(i) => {
                    out.extend(&line[..i]);
                    out.extend(path.as_bytes());
                    out.extend(&line[i + url.len()..]);
                }
                None => out.extend(line),
            }
        } else if !lower.starts_with(b"proxy-connection:") && !lower.starts_with(b"proxy-authorization:") {
            out.extend(line);
        }
    }
    Some((Target { host, port, tls: false, ip: None }, Head(out), path))
}

/// Forwards the response. Returns whether both connections can be used again.
/// With `to_the_end`, passes on everything the server sends: an irregular request may get several answers.
async fn response<R, W>(
    store: &Store,
    r: &mut R,
    w: &mut W,
    flow: &mut Flow,
    rec: &Rec,
    to_the_end: bool,
    heard: &(dyn Fn(&Flow, &Head) + Sync),
) -> io::Result<bool>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let head = read_head(r).await?.ok_or_else(|| bad("the server closed without answering"))?;
        rec.write(&head.0)?;
        w.write_all(&head.0).await?;
        w.flush().await?;
        let status = head.status();
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        flow.status = status;
        if status == 101 {
            let to: String = head.values("upgrade").join(" ").chars().take(40).collect();
            let websocket = to.eq_ignore_ascii_case("websocket");
            flow.add_note(&if websocket { "WebSocket".into() } else { format!("upgraded to {to}") });
        }
        // Before the answer has all arrived: a request sent right after it needs its cookies.
        heard(flow, &head);
        let (body, odd) = framing(&head, Some(&flow.method));
        // An upgraded connection (WebSocket) is passed through as it comes.
        let raw = status == 101 || to_the_end;
        store.add(flow.clone());
        let clean = relay(r, w, if raw { Body::Close } else { body }, Some(rec)).await?;
        return Ok(clean && !raw && !odd && body != Body::Close && head.keeps_alive(true));
    }
}

/// Client settings that check the server's certificate against Mozilla's list and this computer's.
pub fn verified_tls() -> ClientConfig {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.into() };
    // A company gateway or an antivirus program may sign HTTPS again, with a certificate only this computer knows.
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()
}

impl Proxy {
    pub fn new(store: Store, ca: Ca, insecure: bool) -> Proxy {
        let mut tls_config = verified_tls();
        if insecure {
            let algorithms = crypto::ring::default_provider().signature_verification_algorithms;
            tls_config.dangerous().set_certificate_verifier(Arc::new(AcceptAny(algorithms)));
        }
        Proxy {
            scope: Mutex::new(Scope::load(&store.dir)),
            replace: Mutex::new(Replace::load(&store.dir)),
            jar: Mutex::default(),
            store,
            ca,
            intercept: Mutex::default(),
            messages: Queue::default(),
            listening: Mutex::default(),
            names: Mutex::default(),
            dialed: Mutex::default(),
            tls_config,
        }
    }

    /// Binds now, so errors reach the caller, then serves in the background.
    /// Must be called inside the tokio runtime.
    pub fn listen(self: &Arc<Self>, addr: &str, mode: Mode) -> io::Result<SocketAddr> {
        let addr = addr.to_socket_addrs()?.next().ok_or_else(|| bad("cannot resolve listen address"))?;
        let listening = self.open(addr, mode, Switch::default())?;
        let local = listening.addr;
        self.listening.lock().unwrap().push(listening);
        Ok(local)
    }

    /// Moves the listener on `from` (for DNS, both of them) to `to`. When `to` cannot be used, it stays where it
    /// was. Connections that are open go on. Must be called inside the tokio runtime, but not from one of its tasks.
    pub fn rebind(self: &Arc<Self>, from: SocketAddr, udp: bool, to: SocketAddr) -> io::Result<SocketAddr> {
        let (dns, moved) = {
            let all = self.listening.lock().unwrap();
            let this = all.iter().find(|l| l.addr == from && l.udp == udp);
            let dns = this.ok_or_else(|| bad("that listener has stopped"))?.kind == "DNS";
            let mine = all.iter().filter(|l| l.addr == from && (l.udp == udp || dns && l.kind == "DNS"));
            // A UDP listener's sessions end with it: the new one takes its settings and gets switches of its own,
            // so that what the old ones hold can be sent on.
            let rules = |l: &Listening| match l.udp {
                true => Arc::new(watch::Sender::new(*l.rules.borrow())),
                false => l.rules.clone(),
            };
            (dns, mine.map(|l| (l.mode.clone(), rules(l))).collect::<Vec<_>>())
        };
        if to == from {
            return Ok(from);
        }
        let open = |mut at: SocketAddr| {
            let mut new: Vec<Listening> = Vec::new();
            for (mode, rules) in &moved {
                match self.open(at, mode.clone(), rules.clone()) {
                    // The other half of a DNS listener takes the same port, also when any free one was asked for.
                    Ok(l) => {
                        at = l.addr;
                        new.push(l);
                    }
                    Err(e) => {
                        new.iter().for_each(|l| l.task.abort());
                        return Err(e);
                    }
                }
            }
            Ok(new)
        };
        // A port that was just let go can take a moment to be free. A DNS query that is still being asked keeps it
        // for as long as that takes.
        let wait = if udp || dns { crate::dns::PATIENCE + Duration::from_secs(1) } else { Duration::from_millis(500) };
        let soon = |at| {
            let end = Instant::now() + wait;
            loop {
                match open(at) {
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < end => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    done => return done,
                }
            }
        };
        // Takes the old ones off the list, and says where they were.
        let close = || {
            let mut all = self.listening.lock().unwrap();
            let mine = |l: &Listening| l.addr == from && (l.udp == udp || dns && l.kind == "DNS");
            let place = all.iter().position(mine).unwrap_or(all.len());
            all.retain(|l| {
                let this = mine(l);
                if this {
                    if l.udp {
                        // As in `stop`. A datagram that is held keeps the socket until it is sent.
                        l.rules.send_replace(Rules::default());
                    }
                    l.task.abort();
                }
                !this
            });
            place
        };
        let (place, new, moved_to) = match open(to) {
            Ok(new) => (close(), new, Ok(())),
            // It may be the old one that holds the port: then it has to let go first.
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && to.port() == from.port() => {
                let place = close();
                match soon(to) {
                    Ok(new) => (place, new, Ok(())),
                    Err(e) => (place, soon(from)?, Err(e)),
                }
            }
            Err(e) => return Err(e),
        };
        let now = new.first().map_or(from, |l| l.addr);
        let mut all = self.listening.lock().unwrap();
        let place = place.min(all.len());
        all.splice(place..place, new);
        moved_to.map(|()| now)
    }

    /// Binds and starts serving, without listing it.
    fn open(self: &Arc<Self>, addr: SocketAddr, mode: Mode, rules: Switch) -> io::Result<Listening> {
        let udp = matches!(mode, Mode::Udp(_) | Mode::Dns { udp: true });
        let (kind, target) = match &mode {
            Mode::Http => ("HTTP", None),
            Mode::Tcp(t) => ("TCP", Some(t)),
            Mode::Tls(t) => ("TLS", Some(t)),
            Mode::Udp(t) => ("UDP", Some(t)),
            Mode::Transparent(t) => ("Transparent", Some(t).filter(|t| !t.host.is_empty())),
            Mode::Dns { .. } => ("DNS", None),
        };
        let target = target.map(|t| format!("{}:{}", t.host, t.port)).unwrap_or_default();
        let kept = mode.clone();
        let explain = |e: io::Error| {
            let text = match e.kind() {
                io::ErrorKind::AddrInUse => {
                    format!("another program already uses port {}; choose another", addr.port())
                }
                io::ErrorKind::PermissionDenied => {
                    format!("port {} needs administrator rights; ports from 1024 up do not", addr.port())
                }
                io::ErrorKind::AddrNotAvailable => format!("this machine does not have the address {}", addr.ip()),
                _ => return e,
            };
            io::Error::new(e.kind(), text)
        };
        let me = self.clone();
        let (local, task) = if udp {
            let socket = std::net::UdpSocket::bind(addr).map_err(explain)?;
            socket.set_nonblocking(true)?;
            let socket = UdpSocket::from_std(socket)?;
            let local = socket.local_addr()?;
            let task = match mode {
                Mode::Udp(target) => {
                    tokio::spawn(RULES.scope(rules.clone(), me.udp(Arc::new(socket), Route::Fixed(target))))
                }
                _ => tokio::spawn(me.dns_udp(socket)),
            };
            (local, task)
        } else {
            let listener = std::net::TcpListener::bind(addr).map_err(explain)?;
            listener.set_nonblocking(true)?;
            let listener = TcpListener::from_std(listener)?;
            (listener.local_addr()?, tokio::spawn(me.accept(listener, Arc::new(mode), rules.clone())))
        };
        let task = task.abort_handle();
        Ok(Listening { addr: local, kind, target, udp, rules, mode: kept, task })
    }

    /// Address of the first HTTP proxy listener.
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.listening.lock().unwrap().iter().find(|l| l.kind == "HTTP").map(|l| l.addr)
    }

    /// Stops accepting on one listener; open connections finish.
    pub fn stop(&self, addr: SocketAddr, udp: bool) {
        self.listening.lock().unwrap().retain(|l| {
            let this = l.addr == addr && l.udp == udp;
            if this {
                // Nobody could switch it off later.
                l.rules.send_replace(Rules::default());
                l.task.abort();
            }
            !this
        });
    }

    async fn accept(self: Arc<Self>, listener: TcpListener, mode: Arc<Mode>, rules: Switch) {
        loop {
            match listener.accept().await {
                Ok((tcp, from)) => {
                    let (me, mode) = (self.clone(), mode.clone());
                    // A forwarder's target was chosen by the user; a proxy's by the client.
                    let remote =
                        matches!(*mode, Mode::Http | Mode::Transparent(_)) && !from.ip().to_canonical().is_loopback();
                    let connection = async move {
                        let done = match &*mode {
                            Mode::Http => me.client(tcp).await,
                            Mode::Tcp(t) => me.raw(Box::new(tcp), t.clone(), "tcp", Vec::new()).await,
                            Mode::Tls(t) => me.tls(BufReader::new(tcp), t.clone(), false).await,
                            Mode::Transparent(t) => transparent::serve(&me, tcp, from, t).await,
                            Mode::Dns { .. } => me.dns_tcp(tcp).await,
                            Mode::Udp(_) => Ok(()),
                        };
                        if let Err(e) = done
                            && !routine(&e)
                        {
                            warn(e);
                        }
                    };
                    tokio::spawn(REMOTE.scope(remote, RULES.scope(rules.clone(), connection)));
                }
                Err(e) => {
                    warn(format!("accept failed: {e}"));
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    /// Connects, including the TLS handshake, within 10 seconds.
    pub(crate) async fn connect(&self, t: &Target, alpn: Vec<Vec<u8>>) -> io::Result<Connected> {
        timeout(Duration::from_secs(10), self.dial(t, alpn))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connection timed out"))?
    }

    /// Fails when `peer`, reached from `local`, is one of our own listeners: that would never end.
    pub fn not_ourselves(&self, local: SocketAddr, peer: SocketAddr, udp: bool) -> io::Result<()> {
        let (local, peer) = (canonical(local).ip(), canonical(peer));
        let ours = |l: &Listening| {
            let on = canonical(l.addr);
            let everywhere = on.ip().is_unspecified() && (peer.ip().is_loopback() || peer.ip() == local);
            l.udp == udp && on.port() == peer.port() && (on.ip() == peer.ip() || everywhere)
        };
        if self.listening.lock().unwrap().iter().any(ours) {
            return Err(bad("that address is SharkHook itself; give the real one with --resolve or --resolver"));
        }
        Ok(())
    }

    /// Whether we made the connection `from` -> `to`.
    pub fn dialed(&self, from: SocketAddr, to: SocketAddr) -> bool {
        self.dialed.lock().unwrap().contains(&(from, to))
    }

    async fn dial(&self, t: &Target, alpn: Vec<Vec<u8>>) -> io::Result<Connected> {
        let tcp = connect_any(self.resolve(t).await?).await?;
        let (local, peer) = (tcp.local_addr()?, tcp.peer_addr()?);
        self.not_ourselves(local, peer, false)?;
        {
            let mut dialed = self.dialed.lock().unwrap();
            dialed.truncate(1023);
            dialed.push_front((canonical(local), canonical(peer)));
        }
        if peer.ip().to_canonical().is_loopback() && REMOTE.try_with(|r| *r).unwrap_or(false) {
            return Err(bad("clients on other machines cannot reach services on this one"));
        }
        tcp.set_nodelay(true)?;
        if !t.tls {
            return Ok((Box::new(tcp), None));
        }
        let mut config = self.tls_config.clone();
        config.alpn_protocols = alpn;
        let name = ServerName::try_from(t.host.clone()).map_err(|_| bad("not a valid server name"))?;
        let tls = TlsConnector::from(Arc::new(config)).connect(name, tcp).await?;
        let chosen = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Ok((Box::new(tls), chosen))
    }

    pub fn stream_flow(&self, kind: &str, t: &Target, note: String) -> io::Result<(Flow, Rec, Rec)> {
        let mut flow = Flow { kind: kind.into(), host: t.host.clone(), port: t.port, note, ..Flow::default() };
        // What is held is shown, so it is kept, whatever the scope says.
        let held = rules_here();
        let held = held.borrow().from_client || held.borrow().from_server;
        let keep = held || self.scope.lock().unwrap().records(&flow);
        let (id, up, down) = self.store.new_flow_if(keep)?;
        flow.id = id;
        Ok((flow, up, down))
    }

    fn gates(&self, flow: &Flow, up: Rec, down: Rec) -> (Gate<'_>, Gate<'_>) {
        let gate = |rec| Gate::new(&self.store, &self.messages, flow, rec);
        (gate(up), gate(down))
    }

    /// Passes bytes through to the target and records them, whatever the protocol.
    pub async fn raw(&self, client: Io, t: Target, kind: &str, alpn: Vec<Vec<u8>>) -> io::Result<()> {
        let server = self.connect(&t, alpn).await;
        self.join(client, server, t, kind).await
    }

    pub async fn join(&self, client: Io, server: io::Result<Connected>, t: Target, kind: &str) -> io::Result<()> {
        let (mut flow, up, down) = self.stream_flow(kind, &t, String::new())?;
        match server {
            Ok((server, chosen)) => {
                flow.note = chosen.map(|p| String::from_utf8_lossy(&p).into_owned()).unwrap_or_default();
                let (up, down) = self.gates(&flow, up, down);
                self.store.add(flow);
                pipe(client, server, up, down).await
            }
            Err(e) => {
                flow.note = format!("unreachable: {e}");
                self.store.add(flow);
                Err(e)
            }
        }
    }

    /// In SSH, SMTP or MySQL the server speaks first. If the client stays silent, connects to see which side does.
    /// Returns the server's connection if it spoke, closed or could not be reached before the client sent anything.
    async fn server_first(
        &self,
        client: &mut (impl AsyncBufRead + Unpin),
        t: &Target,
    ) -> Option<io::Result<Connected>> {
        if timeout(QUIET, client.fill_buf()).await.is_ok() { None } else { self.who_speaks(client, t).await }
    }

    /// The same, for a client that has been silent for a while.
    pub async fn who_speaks(
        &self,
        client: &mut (impl AsyncBufRead + Unpin),
        t: &Target,
    ) -> Option<io::Result<Connected>> {
        let server = async {
            let mut server = BufReader::new(self.connect(t, Vec::new()).await?.0);
            // Browsers open spare connections and servers drop them: that server was reached all the same.
            match server.fill_buf().await {
                Err(e) if !routine(&e) => return Err(e),
                _ => {}
            }
            Ok((Box::new(server) as Io, None))
        };
        tokio::select! {
            biased;
            _ = client.fill_buf() => None,
            server = server => Some(server),
        }
    }

    /// Decrypts a TLS client. HTTP/1.1 is read as HTTP when `http` is set; anything else
    /// (HTTP/2, gRPC, other protocols) is passed through and recorded as a stream.
    async fn tls(&self, client: BufReader<TcpStream>, t: Target, http: bool) -> io::Result<()> {
        // Off, perhaps since the client connected: not one handshake of ours.
        if !self.store.is_recording() {
            return self.pass(client, &Target { tls: false, ..t }, &[]).await;
        }
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client).await?;
        self.handshake(start, t, http).await
    }

    /// The rest of `tls`, once the client's first message is in.
    pub async fn handshake(
        &self,
        start: StartHandshake<BufReader<TcpStream>>,
        t: Target,
        http: bool,
    ) -> io::Result<()> {
        // What was decrypted cannot be handed on as it came. Switched off, such a connection ends, after a moment for
        // what was held to be sent on; the app's next one passes untouched.
        let mut on = self.store.recording.subscribe();
        let off = async {
            let _ = on.wait_for(|on| !*on).await;
            tokio::time::sleep(LINGER).await;
        };
        tokio::select! {
            done = self.decrypted(start, t, http) => done,
            () = off => Ok(()),
        }
    }

    async fn decrypted(
        &self,
        start: StartHandshake<BufReader<TcpStream>>,
        mut t: Target,
        http: bool,
    ) -> io::Result<()> {
        // Without SNI the client connected by address: the CONNECT host, or our own forwarder port.
        let address = if http { t.host.clone() } else { start.io.get_ref().local_addr()?.ip().to_string() };
        let hello = start.client_hello();
        let name = hello.server_name().map(str::to_string).unwrap_or(address);
        let alpn: Vec<Vec<u8>> = hello.alpn().map(|a| a.map(<[u8]>::to_vec).collect()).unwrap_or_default();
        // Listed, or an app that refuses the certificate would leave no trace.
        let untrusted = |mut flow: Flow, e: io::Error| {
            // Each system words a hang-up its own way, at length.
            let why = if routine(&e) { "the app closed the connection".into() } else { e.to_string() };
            flow.note = format!("TLS with the client failed: {why}. Does it trust SharkHook's certificate?");
            self.store.add(flow);
            Ok(())
        };
        let as_http = http && (alpn.is_empty() || alpn.iter().any(|p| p == b"http/1.1"));
        t.tls = true;
        if http
            && name != t.host
            && let Ok(ip) = t.host.parse()
        {
            // The client looked the name up itself. The server still has to be asked for it by name.
            t.ip = Some(ip);
            t.host = name.clone();
        }
        if as_http {
            let mut stream = match start.into_stream(self.ca.server_config(&name)?).await {
                Ok(s) => BufReader::new(s),
                Err(e) => return untrusted(self.stream_flow("tls", &t, String::new())?.0, e),
            };
            if let Some(server) = self.server_first(&mut stream, &t).await {
                return self.join(Box::new(stream), server, t, "tls").await;
            }
            return match stream.fill_buf().await? {
                [] => Ok(()),
                start if looks_http(start) => self.serve(Box::new(stream), Some(t), None).await,
                _ => self.raw(Box::new(stream), t, "tls", Vec::new()).await,
            };
        }
        // Ask the server first, so the client is offered what the server really speaks.
        let (mut flow, up, down) = self.stream_flow("tls", &t, String::new())?;
        let (server, chosen) = match self.connect(&t, alpn).await {
            Ok(ok) => ok,
            Err(e) => {
                flow.note = format!("unreachable: {e}");
                self.store.add(flow);
                return Err(e);
            }
        };
        let mut config = (*self.ca.server_config(&name)?).clone();
        flow.note = chosen.as_deref().map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
        config.alpn_protocols = chosen.into_iter().collect();
        let stream = match start.into_stream(Arc::new(config)).await {
            Ok(s) => s,
            Err(e) => return untrusted(flow, e),
        };
        let (up, down) = self.gates(&flow, up, down);
        self.store.add(flow);
        pipe(stream, server, up, down).await
    }

    /// A new connection on the HTTP proxy port.
    async fn client(self: &Arc<Self>, tcp: TcpStream) -> io::Result<()> {
        tcp.set_nodelay(true)?;
        let mut client = BufReader::new(tcp);
        if client.fill_buf().await?.first() == Some(&5) {
            return self.socks(client).await;
        }
        let Some(head) = read_head(&mut client).await? else { return Ok(()) };
        if head.method() != "CONNECT" {
            return self.serve(Box::new(client), None, Some(head)).await;
        }
        let (host, port) = authority(&head.target(), 443)?;
        client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        client.flush().await?;
        self.tunnel(client, Target { host, port, tls: false, ip: None }).await
    }

    /// SOCKS5 (RFC 1928) without authentication.
    async fn socks(self: &Arc<Self>, mut client: BufReader<TcpStream>) -> io::Result<()> {
        client.read_u8().await?;
        let mut methods = vec![0; client.read_u8().await?.into()];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&0) {
            client.write_all(&[5, 0xff]).await?;
            return Err(bad("a SOCKS client did not offer to connect without a password"));
        }
        client.write_all(&[5, 0]).await?;
        let mut request = [0; 3];
        client.read_exact(&mut request).await?;
        let nowhere = SocketAddr::from(([0, 0, 0, 0], 0));
        let target = match socks_target(&mut client).await {
            Ok(t) => t,
            Err(e) => {
                client.write_all(&socks_head([5, 8], nowhere)).await?;
                return Err(e);
            }
        };
        match request[1] {
            1 => {
                client.write_all(&socks_head([5, 0], nowhere)).await?;
                self.tunnel(client, target).await
            }
            3 => {
                let (mut local, mut from) = (client.get_ref().local_addr()?, client.get_ref().peer_addr()?);
                local.set_port(0);
                // The port the client says it will send from, or 0: then the first datagram decides.
                from.set_port(target.port);
                let socket = UdpSocket::bind(local).await?;
                client.write_all(&socks_head([5, 0], socket.local_addr()?)).await?;
                // The association lasts as long as this connection.
                let mut sink = tokio::io::sink();
                tokio::select! {
                    () = self.clone().udp(Arc::new(socket), Route::Socks(from)) => Ok(()),
                    end = tokio::io::copy(&mut client, &mut sink) => end.map(drop),
                }
            }
            _ => {
                client.write_all(&socks_head([5, 7], nowhere)).await?;
                Err(bad("unsupported SOCKS command"))
            }
        }
    }

    /// The proxy is off: bytes go both ways untouched, until it is switched on. The client then connects again, and
    /// is looked at. `read` is what was already taken from the client.
    pub async fn pass(&self, mut client: BufReader<TcpStream>, t: &Target, read: &[u8]) -> io::Result<()> {
        let (mut server, _) = self.connect(t, Vec::new()).await?;
        server.write_all(read).await?;
        let mut on = self.store.recording.subscribe();
        tokio::select! {
            done = tokio::io::copy_bidirectional(&mut client, &mut server) => done.map(drop),
            _ = on.wait_for(|on| *on) => Ok(()),
        }
    }

    /// After CONNECT or SOCKS: the client's first byte tells TLS, HTTP and other protocols apart.
    async fn tunnel(&self, mut client: BufReader<TcpStream>, t: Target) -> io::Result<()> {
        if !self.store.is_recording() {
            return self.pass(client, &t, &[]).await;
        }
        if let Some(server) = self.server_first(&mut client, &t).await {
            return self.join(Box::new(client), server, t, "tcp").await;
        }
        match client.fill_buf().await? {
            [] => Ok(()),
            [0x16, ..] => self.tls(client, t, true).await,
            start if looks_http(start) => self.serve(Box::new(client), Some(t), None).await,
            _ => self.raw(Box::new(client), t, "tcp", Vec::new()).await,
        }
    }

    /// Reads requests from one client connection. `tunnel` is set after CONNECT.
    pub async fn serve(&self, io: Io, tunnel: Option<Target>, mut pending: Option<Head>) -> io::Result<()> {
        let (mut r, mut w) = split(io);
        let mut upstream = None;
        loop {
            let head = match pending.take() {
                Some(h) => h,
                None => match read_head(&mut r).await? {
                    Some(h) => h,
                    None => break,
                },
            };
            let (target, head, path) = match &tunnel {
                Some(t) => {
                    let path = head.target();
                    (t.clone(), head, path)
                }
                None => match to_origin(&head) {
                    Some(parts) => parts,
                    None => {
                        self.own_page(&mut w, &head).await?;
                        break;
                    }
                },
            };
            let in_tunnel = tunnel.is_some();
            if !self.exchange(&mut r, &mut w, &mut upstream, target, head, path, in_tunnel).await? {
                break;
            }
        }
        let _ = w.shutdown().await;
        // Closing with unread input resets the connection, and the client could lose the answer.
        let _ = timeout(LINGER, tokio::io::copy(&mut r, &mut tokio::io::sink())).await;
        Ok(())
    }

    async fn own_page(&self, w: &mut Writer, head: &Head) -> io::Result<()> {
        match head.target().as_str() {
            "/ca.pem" => reply(w, "200 OK", "application/x-x509-ca-cert", &self.ca.pem()).await,
            t if t.starts_with('/') => {
                let text = "SharkHook is running. Use this address as your HTTP, HTTPS or SOCKS5 proxy.\n\
                            CA certificate: /ca.pem\n";
                reply(w, "200 OK", "text/plain", text).await
            }
            _ => reply(w, "400 Bad Request", "text/plain", "Use http:// addresses, or CONNECT for https://.\n").await,
        }
    }

    /// Waits for the user to forward, edit or drop a request.
    async fn hold(&self, url: String, request: Vec<u8>) -> Option<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        {
            let mut i = self.intercept.lock().unwrap();
            // The body may have been long in coming: holding, or the whole proxy, may be off by now.
            if !i.on || !self.store.is_recording() {
                return Some(request);
            }
            i.next += 1;
            let id = i.next;
            i.held.push(Held { id, url, request, reply: tx });
        }
        changed();
        rx.await.unwrap_or(None)
    }

    fn wants(&self, flow: &Flow) -> bool {
        if !self.store.is_recording() || !self.scope.lock().unwrap().allows(flow) {
            return false;
        }
        let i = self.intercept.lock().unwrap();
        i.on && i.held.len() < MAX_WAITING && flow.url().contains(&i.filter)
    }

    /// One request and its response.
    #[allow(clippy::too_many_arguments)]
    async fn exchange(
        &self,
        r: &mut Reader,
        w: &mut Writer,
        upstream: &mut Option<(Target, Reader, Writer)>,
        target: Target,
        head: Head,
        path: String,
        in_tunnel: bool,
    ) -> io::Result<bool> {
        let (mut body, odd) = framing(&head, None);
        let upgrade = !head.values("upgrade").is_empty();
        let websocket = head.has_token("upgrade", "websocket");
        // From here on: the switch may be flipped while the server is being reached.
        let mut on = self.store.recording.subscribe();
        let was = *on.borrow();
        let mut client_keeps = head.keeps_alive(false);
        let mut flow = Flow {
            kind: if target.tls { "https" } else { "http" }.into(),
            host: target.host.clone(),
            port: target.port,
            method: head.method(),
            path,
            note: if odd { "irregular".into() } else { String::new() },
            ..Flow::default()
        };

        // What the app holds, before anything is edited here.
        let heard = self.store.is_recording() && self.scope.lock().unwrap().allows(&flow);
        if heard {
            self.jar.lock().unwrap().sent(&flow, &head);
        }
        let mut request = head.0;
        let mut dropped = false;
        let small = matches!(body, Body::None) || matches!(body, Body::Len(n) if n <= MAX_HELD);
        // Scope and filter go by what the app asked for, whatever the rules make of it.
        let asked = flow.clone();
        // Match and replace, before the request is held, recorded or sent.
        let (mut ahead, mut rewritten) = (Vec::new(), false);
        let rules = self.replace.lock().unwrap().ready();
        if heard && !odd && !rules.is_empty() {
            let done = replace::request(rules, request, body, upgrade, r, w, || self.store.is_recording()).await?;
            (request, body, ahead, rewritten) = (done.request, done.body, done.ahead, done.changed);
            if let Some((method, path)) = done.line {
                // An answer to HEAD has no body: the client would read the next one wrongly.
                client_keeps &= (method == "HEAD") == (flow.method == "HEAD");
                (flow.method, flow.path) = (method, path);
            }
            if rewritten {
                flow.add_note(replace::REWRITTEN);
                if !self.scope.lock().unwrap().allows(&flow) {
                    flow.add_note(replace::LEFT_SCOPE);
                }
            }
            done.notes.iter().for_each(|note| flow.add_note(note));
        }
        if !odd && !upgrade && small && self.wants(&asked) {
            let head = Head(request.clone());
            if body != Body::None && head.has_token("expect", "100-continue") {
                w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                w.flush().await?;
            }
            relay(r, &mut request, body, None).await?;
            body = Body::None;
            match self.hold(flow.url(), request.clone()).await {
                Some(edited) => {
                    if edited != request {
                        // It may now be something the client does not expect the answer to.
                        client_keeps = false;
                        flow.add_note(EDITED);
                    }
                    let head = Head(edited);
                    (flow.method, flow.path) = (head.method(), head.target());
                    request = head.0;
                }
                None => dropped = true,
            }
        }

        let keep = rewritten || self.scope.lock().unwrap().records(&flow);
        let (id, up_rec, down_rec) = self.store.new_flow_if(keep)?;
        flow.id = id;
        if dropped {
            up_rec.write(&request)?;
            flow.add_note("dropped");
            self.store.add(flow);
            reply(w, "502 Bad Gateway", "text/plain", "Dropped in SharkHook.\n").await?;
            return Ok(false);
        }

        // An idle server connection that has anything to read has been closed, or is out of step.
        let stale = match upstream.as_mut() {
            Some((t, ur, _)) => {
                *t != target
                    // Polled once, without a timer: a zero timeout still waits for the next timer tick.
                    || tokio::select! { biased; _ = ur.fill_buf() => true, () = std::future::ready(()) => false }
            }
            None => false,
        };
        if stale {
            *upstream = None;
        }
        if upstream.is_none() {
            match self.connect(&target, vec![b"http/1.1".to_vec()]).await {
                Ok((io, _)) => {
                    let (ur, uw) = split(io);
                    *upstream = Some((target.clone(), ur, uw));
                }
                Err(e) => {
                    up_rec.write(&request)?;
                    flow.status = 502;
                    flow.add_note(&format!("unreachable: {e}"));
                    self.store.add(flow);
                    let text = format!("SharkHook could not reach {}: {e}\n", target.host);
                    reply(w, "502 Bad Gateway", "text/plain", &text).await?;
                    return Ok(false);
                }
            }
        }
        let Some((_, ur, uw)) = upstream.as_mut() else { return Ok(false) };

        up_rec.write(&request)?;
        let result = async {
            uw.write_all(&request).await?;
            uw.flush().await?;
            let through = odd || upgrade;
            let up = async {
                let mut from = (&ahead[..]).chain(&mut *r);
                relay(&mut from, uw, if through { Body::Close } else { body }, Some(&up_rec)).await?;
                if through {
                    uw.shutdown().await?;
                }
                Ok::<_, io::Error>(())
            };
            // Outside a tunnel the client's next request may be for another server, so it stops at one answer.
            let hear = |flow: &Flow, head: &Head| {
                if heard && self.store.is_recording() {
                    self.jar.lock().unwrap().received(flow, head, cookies::now());
                }
            };
            let down = response(&self.store, ur, w, &mut flow, &down_rec, odd && in_tunnel, &hear);
            // Off, nothing more is decrypted, and bytes missed would leave the messages after them unreadable. So a
            // WebSocket ends when the proxy is switched, either way, and the app opens it again.
            let switched = async { drop(on.wait_for(|on| *on != was).await) };
            tokio::pin!(up, down);
            // The server may answer before the body has been sent (100 Continue, an early error).
            tokio::select! {
                biased;
                sent = &mut up => match sent {
                    Ok(()) => Ok::<_, io::Error>(down.await? && !through),
                    // The server may refuse the body and still have answered.
                    Err(e) => match timeout(LINGER, down).await {
                        Ok(Ok(_)) => Ok(false),
                        _ => Err(e),
                    },
                },
                keeps = &mut down => {
                    keeps?;
                    Ok(false)
                }
                () = switched, if websocket => Ok(false),
            }
        }
        .await;
        if flow.status == 101 {
            self.store.mark(id, "closed");
        }

        match result {
            Ok(reuse) if reuse && client_keeps => Ok(true),
            Ok(_) => {
                *upstream = None;
                Ok(false)
            }
            Err(e) => {
                *upstream = None;
                // With no status yet, no answer has gone to the client.
                if flow.status == 0 {
                    flow.add_note(&format!("failed: {e}"));
                    self.store.add(flow);
                    reply(w, "502 Bad Gateway", "text/plain", &format!("SharkHook: {e}\n")).await?;
                    return Ok(false);
                }
                Err(e)
            }
        }
    }

    /// Sends `request`, exactly as given, to the server of an earlier HTTP flow. Returns the new flow's id.
    pub async fn resend(&self, from: u64, request: Vec<u8>) -> io::Result<u64> {
        let old = self.store.get(from).filter(Flow::is_http).ok_or_else(|| bad("only HTTP flows can be resent"))?;
        let target = Target { host: old.host.clone(), port: old.port, tls: old.kind == "https", ip: None };
        let (server, _) = self.connect(&target, vec![b"http/1.1".to_vec()]).await?;
        let (mut r, mut w) = split(server);
        let (id, up, down) = self.store.new_flow()?;
        let head = Head(request);
        let mut flow = Flow { id, method: head.method(), path: head.target(), status: 0, note: "resent".into(), ..old };
        up.write(&head.0)?;
        // An irregular request may get several answers, and only the server knows when it is done.
        let odd = framing(&head, None).1;
        let mut sink = tokio::io::sink();
        let answer = async {
            let sent = async {
                w.write_all(&head.0).await?;
                w.flush().await
            }
            .await;
            let answer = response(&self.store, &mut r, &mut sink, &mut flow, &down, odd, &|_, _| {}).await;
            // The server may refuse the body and still have answered.
            if answer.is_err() { sent.and(answer) } else { answer }
        };
        let answer = timeout(Duration::from_secs(if odd { 5 } else { 30 }), answer).await;
        let answered = self.store.get(id).is_some();
        let failed = match answer {
            Ok(Ok(_)) => None,
            Err(_) if odd && answered => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some(io::Error::new(io::ErrorKind::TimedOut, "no complete answer in 30 seconds")),
        };
        if let Some(e) = failed {
            if !answered {
                flow.note = format!("resent, failed: {e}");
                self.store.add(flow);
            }
            return Err(e);
        }
        Ok(id)
    }

    /// Each client address and target get their own socket, closed after a minute of silence.
    async fn udp(self: Arc<Self>, listener: Arc<UdpSocket>, mut route: Route) {
        let mut sessions: HashMap<(SocketAddr, Target), mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut buf = vec![0; 65536];
        loop {
            // Windows reports an unreachable peer as a receive error; keep serving the others.
            let Ok((n, from)) = listener.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let mut data = &buf[..n];
            let target = match &mut route {
                Route::Fixed(t) => t.clone(),
                Route::Socks(client) => {
                    let known = from.ip() == client.ip() && (client.port() == 0 || from.port() == client.port());
                    // Two reserved bytes, then the fragment number: fragments are dropped.
                    if !known || data.len() < 3 || data[2] != 0 {
                        continue;
                    }
                    data = &data[3..];
                    let Ok(target) = socks_target(&mut data).await else { continue };
                    *client = from;
                    target
                }
            };
            let socks = matches!(route, Route::Socks(_));
            let key = (from, target);
            sessions.retain(|_, tx| !tx.is_closed());
            if !sessions.contains_key(&key) {
                if sessions.len() >= 512 {
                    continue;
                }
                let (tx, rx) = mpsc::channel(1024);
                sessions.insert(key.clone(), tx);
                let (me, listener, target) = (self.clone(), listener.clone(), key.1.clone());
                let session = async move {
                    if let Err(e) = me.udp_session(listener, from, target, rx, socks).await {
                        warn(format!("udp: {e}"));
                    }
                };
                tokio::spawn(RULES.scope(rules_here(), session));
            }
            if let Some(tx) = sessions.get(&key)
                && let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(data.to_vec())
            {
                warn(format!("udp: datagrams from {from} arrive too fast; one was dropped"));
            }
        }
    }

    async fn udp_session(
        &self,
        listener: Arc<UdpSocket>,
        client: SocketAddr,
        target: Target,
        mut packets: mpsc::Receiver<Vec<u8>>,
        socks: bool,
    ) -> io::Result<()> {
        let (mut flow, up, down) = self.stream_flow("udp", &target, String::new())?;
        let server = match self.resolve(&target).await.map(|all| all[0]) {
            // The same rule as in `dial`; a forwarder's target was chosen by the user.
            Ok(ip) if socks && ip.ip().is_loopback() && !client.ip().to_canonical().is_loopback() => {
                Err(bad("clients on other machines cannot reach services on this one"))
            }
            found => found,
        };
        let opened = async {
            let server = server?;
            let socket = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
            socket.connect(server).await?;
            self.not_ourselves(socket.local_addr()?, server, true)?;
            Ok::<_, io::Error>((server, socket))
        }
        .await;
        flow.note = opened.as_ref().err().map(|e| format!("unreachable: {e}")).unwrap_or_default();
        let (mut up, mut down) = self.gates(&flow, up, down);
        self.store.add(flow);
        let (server, socket) = opened?;
        let head = if socks { socks_head([0, 0], server) } else { Vec::new() };
        let mut buf = vec![0; 65536];
        loop {
            let (up_waits, down_waits) = (up.is_waiting(), down.is_waiting());
            let mut closed = false;
            let (to_server, to_client) = tokio::select! {
                answer = up.wait() => (answer, None),
                answer = down.wait() => (None, answer),
                packet = packets.recv(), if !up_waits => match packet {
                    Some(packet) => (up.offer(packet, 0, Framing::Reads), None),
                    // A stopped listener lets go of what it holds. A SOCKS client that left gets nothing.
                    None => {
                        closed = true;
                        (None, if down_waits && !down.holds() { down.wait().await } else { None })
                    }
                },
                got = socket.recv(&mut buf), if !down_waits => {
                    let n = got?;
                    (None, down.offer(buf[..n].to_vec(), 0, Framing::Reads))
                }
                () = tokio::time::sleep(Duration::from_secs(60)), if !up_waits && !down_waits => return Ok(()),
            };
            if let Some(packet) = to_server {
                up.record(&packet)?;
                socket.send(&packet).await?;
            }
            if let Some(packet) = to_client {
                down.record(&packet)?;
                listener.send_to(&[&head, &packet[..]].concat(), client).await?;
            }
            if closed {
                return Ok(());
            }
        }
    }
}

/// Connects to the first of `addrs` that answers. Each next one is tried when the one before has failed,
/// or after a quarter of a second, IPv6 and IPv4 in turn, so that addresses that lead nowhere (IPv6 on a network
/// that drops it) cost that long and not the whole wait. As browsers do (RFC 8305).
pub(crate) async fn connect_any(addrs: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let first = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (mut order, other): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6() == first);
    for (i, at) in other.into_iter().enumerate() {
        order.insert((2 * i + 1).min(order.len()), at);
    }
    let mut order = order.into_iter();
    let mut tries = tokio::task::JoinSet::new();
    let mut last = bad("no address found for that name");
    loop {
        // The next one starts when the last has failed, or a quarter of a second after it started.
        match order.next() {
            Some(at) => _ = tries.spawn(TcpStream::connect(at)),
            None if tries.is_empty() => return Err(last),
            None => {}
        }
        tokio::select! {
            Some(done) = tries.join_next() => match done {
                Ok(Ok(tcp)) => return Ok(tcp),
                Ok(Err(e)) => last = e,
                Err(_) => {}
            },
            () = tokio::time::sleep(Duration::from_millis(250)), if order.len() > 0 => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 192.0.2.1 and 2001:db8::1 are addresses for documentation: nothing answers there.
    #[tokio::test]
    async fn an_address_that_leads_nowhere_does_not_stop_the_next() {
        let here = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addrs =
            vec!["[2001:db8::1]:9".parse().unwrap(), "192.0.2.1:9".parse().unwrap(), here.local_addr().unwrap()];
        let tcp = timeout(Duration::from_secs(3), connect_any(addrs)).await.expect("in time").unwrap();
        assert_eq!(tcp.peer_addr().unwrap(), here.local_addr().unwrap());
        assert!(connect_any(vec![]).await.is_err());
    }

    /// A server on IPv4 only, asked for by a name that also has an IPv6 address: the refusal comes at
    /// once, so the next address must not be kept waiting.
    #[tokio::test]
    async fn a_refused_address_does_not_delay_the_next() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let here = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addrs = vec![closed, here.local_addr().unwrap()];
        let start = std::time::Instant::now();
        connect_any(addrs).await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(150), "waited {:?}", start.elapsed());
    }

    #[test]
    fn only_http1_is_read_as_http() {
        for http in ["GET / HTTP/1.1\r\n", "PO", "get / HTTP/1.0\r\n", "BREW /pot HTTP/1.1\r\n"] {
            assert!(looks_http(http.as_bytes()), "{http}");
        }
        for other in ["SSH-2.0-client\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "NICK a\r\n", "\0\x01"] {
            assert!(!looks_http(other.as_bytes()), "{other}");
        }
    }

    #[tokio::test]
    async fn other_machines_cannot_reach_services_on_this_one() {
        let dir = std::env::temp_dir().join(format!("sharkhook-remote-{}", std::process::id()));
        let proxy = Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false);
        let service = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let t = Target { host: "localhost".into(), port, tls: false, ip: Some(Ipv4Addr::LOCALHOST.into()) };
        assert!(REMOTE.scope(true, proxy.connect(&t, Vec::new())).await.is_err());
        assert!(REMOTE.scope(false, proxy.connect(&t, Vec::new())).await.is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_listener_moves_or_stays_where_it_was() {
        let dir = std::env::temp_dir().join(format!("sharkhook-rebind-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let _inside = runtime.enter();
        let up = |at: SocketAddr| std::net::TcpStream::connect_timeout(&at, Duration::from_secs(1)).is_ok();
        // Aborting is not at once.
        let gone = |at: SocketAddr| {
            (0..100).any(|_| {
                std::thread::sleep(Duration::from_millis(10));
                !up(at)
            })
        };
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let first = proxy.listen("127.0.0.1:0", Mode::Http).unwrap();
        let other = forward_spec("0=db.example.com:5432", false).unwrap().1;
        let second = proxy.listen("127.0.0.1:0", Mode::Tcp(other)).unwrap();
        let rules = proxy.listening.lock().unwrap()[0].rules.clone();
        rules.send_replace(Rules { from_client: true, ..Rules::default() });

        let moved = proxy.rebind(first, false, any).unwrap();
        assert!(moved != first && up(moved) && gone(first));
        // In the same place in the list, and it holds what it held.
        assert_eq!(proxy.http_addr(), Some(moved));
        assert_eq!(proxy.listening.lock().unwrap()[0].addr, moved);
        assert!(proxy.listening.lock().unwrap()[0].rules.borrow().from_client);

        // A port that is taken: the old one goes on.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(proxy.rebind(moved, false, taken.local_addr().unwrap()).is_err());
        assert!(up(moved) && proxy.http_addr() == Some(moved));
        // The same port on an address where another program has it: the old one has to come back.
        #[cfg(any(target_os = "linux", windows))]
        {
            let there = SocketAddr::new("127.0.0.2".parse().unwrap(), moved.port());
            let _taken = std::net::TcpListener::bind(there).unwrap();
            assert!(proxy.rebind(moved, false, there).is_err());
            assert!(up(moved) && proxy.http_addr() == Some(moved));
        }
        // The same port written another way: the old one is in the way, and has to let go first.
        #[cfg(target_os = "linux")]
        {
            let same: SocketAddr = format!("[::ffff:127.0.0.1]:{}", moved.port()).parse().unwrap();
            assert!(std::net::TcpListener::bind(same).is_err());
            assert_eq!(proxy.rebind(moved, false, same).unwrap(), same);
            assert!(up(moved) && proxy.http_addr() == Some(same));
        }

        // Both halves of a DNS listener move together.
        let dns = proxy.listen("127.0.0.1:0", Mode::Dns { udp: true }).unwrap();
        proxy.listen(&dns.to_string(), Mode::Dns { udp: false }).unwrap();
        let moved = proxy.rebind(dns, false, any).unwrap();
        let halves: Vec<bool> =
            proxy.listening.lock().unwrap().iter().filter(|l| l.addr == moved).map(|l| l.udp).collect();
        assert_eq!(halves, [true, false]);
        assert_eq!(proxy.listening.lock().unwrap().len(), 4);
        assert!(up(second));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The old socket is still in use for a while: the move waits for it, and the listener is not lost.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_listener_that_is_busy_moves_on_its_own_port() {
        use std::net::UdpSocket as Udp;
        let dir = std::env::temp_dir().join(format!("sharkhook-busy-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let _inside = runtime.enter();
        let local = || {
            let socket = Udp::bind("127.0.0.1:0").unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            socket
        };
        let (server, client) = (local(), local());
        // The same port written another way: the old socket has to be let go first.
        let again = |at: SocketAddr| -> SocketAddr { format!("[::ffff:127.0.0.1]:{}", at.port()).parse().unwrap() };
        let mut buf = [0; 512];

        // A DNS query waiting on a server that never answers.
        proxy.names.lock().unwrap().upstream = Some(server.local_addr().unwrap());
        let dns = proxy.listen("127.0.0.1:0", Mode::Dns { udp: true }).unwrap();
        let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01a\x04test\0\0\x01\0\x01";
        client.send_to(query, dns).unwrap();
        server.recv_from(&mut buf).unwrap();
        assert_eq!(proxy.rebind(dns, true, again(dns)).unwrap(), again(dns));

        // A datagram that is held: it is sent on, and the listener goes on holding.
        let spec = format!("0={}", server.local_addr().unwrap());
        let to = forward_spec(&spec, false).unwrap().1;
        let at = proxy.listen("127.0.0.1:0", Mode::Udp(to)).unwrap();
        let switch = |at| proxy.listening.lock().unwrap().iter().find(|l| l.addr == at).unwrap().rules.clone();
        switch(at).send_replace(Rules { from_client: true, ..Rules::default() });
        client.send_to(b"held", at).unwrap();
        let held = (0..1000).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            proxy.messages.with(|waiting| !waiting.is_empty())
        });
        assert!(held, "the datagram was not held");
        assert_eq!(proxy.rebind(at, true, again(at)).unwrap(), again(at));
        let n = server.recv_from(&mut buf).unwrap().0;
        assert_eq!(&buf[..n], b"held");
        assert!(switch(again(at)).borrow().from_client);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Sends one request through the proxy and returns what came back.
    async fn through(proxy: SocketAddr, request: &str) -> String {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut got = vec![0; 4096];
        let n = client.read(&mut got).await.unwrap();
        String::from_utf8_lossy(&got[..n]).into_owned()
    }

    #[tokio::test]
    async fn off_and_out_of_scope_pass_unrecorded_and_a_login_is_remembered() {
        let dir = std::env::temp_dir().join(format!("sharkhook-passing-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = server.local_addr().unwrap();
        // Answers each request with a new cookie, and says back what it was sent.
        tokio::spawn(async move {
            loop {
                let (mut peer, _) = server.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0; 4096];
                    while let Ok(n @ 1..) = peer.read(&mut buf).await {
                        let said = &buf[..n];
                        let head =
                            format!("HTTP/1.1 200 OK\r\nSet-Cookie: sid=new; Path=/\r\nContent-Length: {n}\r\n\r\n");
                        peer.write_all(&[head.as_bytes(), said].concat()).await.unwrap();
                    }
                });
            }
        });
        let listening = proxy.listen("127.0.0.1:0", Mode::Http).unwrap();
        let get = |path: &str| format!("GET http://{at}{path} HTTP/1.1\r\nHost: {at}\r\nCookie: lang=en\r\n\r\n");

        proxy.store.recording.send_replace(false);
        assert!(through(listening, &get("/off")).await.contains("GET /off "));
        // CONNECT is a plain pipe then: nothing is read as TLS or HTTP, so no certificate of ours is involved.
        let mut client = TcpStream::connect(listening).await.unwrap();
        client.write_all(format!("CONNECT {at} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        let mut buf = vec![0; 4096];
        let n = client.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200 "));
        client.write_all(b"\x16\x03\x01 not really").await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert!(buf[..n].ends_with(b"\x16\x03\x01 not really"));
        assert!(proxy.store.flows().is_empty());
        assert_eq!(proxy.jar.lock().unwrap().list(cookies::now()).count(), 0);
        // Switched on, the pipe ends, so that the client comes again and is looked at.
        proxy.store.recording.send_replace(true);
        assert_eq!(timeout(Duration::from_secs(5), client.read(&mut buf)).await.unwrap().unwrap(), 0);

        proxy.scope.lock().unwrap().set(&format!("!{}/private", at.ip()));
        proxy.scope.lock().unwrap().record_only = true;
        assert!(through(listening, &get("/private")).await.contains("GET /private "));
        assert!(proxy.store.flows().is_empty());
        assert!(through(listening, &get("/login")).await.contains("GET /login "));
        assert_eq!(proxy.store.flows().len(), 1);

        // A request sent from here is logged in as the app is.
        let target = Target { host: at.ip().to_string(), port: at.port(), tls: false, ip: None };
        let sent = proxy.with_cookies(&target, b"GET /me HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(sent, b"GET /me HTTP/1.1\r\nCookie: lang=en; sid=new\r\n\r\n");
        assert!(proxy.with_cookies(&target, b"GET /private HTTP/1.1\r\n\r\n").is_none(), "out of scope");

        proxy.store.clear().unwrap();
        assert!(proxy.store.flows().is_empty());
        let left =
            std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "cap"));
        assert_eq!(left.count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_websocket_is_recorded_only_when_it_should_be() {
        let dir = std::env::temp_dir().join(format!("sharkhook-upgraded-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = server.local_addr().unwrap();
        // Agrees, hands out a cookie and says back what it is told.
        tokio::spawn(async move {
            while let Ok((mut peer, _)) = server.accept().await {
                tokio::spawn(async move {
                    let _ = peer.read(&mut vec![0; 4096]).await;
                    let head = "HTTP/1.1 101 Go\r\nUpgrade: WebSocket\r\nSet-Cookie: sid=live; Path=/\r\n\r\n";
                    peer.write_all(head.as_bytes()).await.unwrap();
                    let (mut r, mut w) = peer.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let listening = proxy.listen("127.0.0.1:0", Mode::Http).unwrap();
        let open = async |path: &str| {
            let mut client = TcpStream::connect(listening).await.unwrap();
            let ask = format!("GET http://{at}{path} HTTP/1.1\r\nHost: {at}\r\nUpgrade: websocket\r\n\r\n");
            client.write_all(ask.as_bytes()).await.unwrap();
            assert!(read_head(&mut BufReader::with_capacity(1, &mut client)).await.unwrap().unwrap().status() == 101);
            client
        };
        let say = async |client: &mut TcpStream| {
            client.write_all(b"\x81\x02hi").await.unwrap();
            let mut got = [0; 4];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"\x81\x02hi");
        };
        proxy.scope.lock().unwrap().set(&format!("ws://{}/in", at.ip()));
        proxy.scope.lock().unwrap().record_only = true;
        let mut outside = open("/out").await;
        say(&mut outside).await;
        assert!(proxy.store.flows().is_empty());
        assert_eq!(proxy.jar.lock().unwrap().list(cookies::now()).count(), 0);

        let mut inside = open("/in").await;
        say(&mut inside).await;
        let flow = proxy.store.flows()[0].clone();
        assert!(flow.is_websocket() && flow.note == "WebSocket", "{}", flow.note);
        assert_eq!(proxy.jar.lock().unwrap().list(cookies::now()).count(), 1);
        assert!(proxy.store.request(flow.id).unwrap().ends_with(b"\r\n\r\n"), "without the messages");

        // Switched off, it ends, and so does one that is not recorded. The app's next one passes unseen until the proxy
        // is on again.
        let ends = async |client: &mut TcpStream| {
            let mut buf = [0; 16];
            assert_eq!(timeout(Duration::from_secs(5), client.read(&mut buf)).await.unwrap().unwrap(), 0);
        };
        let size = proxy.store.size(flow.id);
        proxy.store.recording.send_replace(false);
        ends(&mut inside).await;
        ends(&mut outside).await;
        assert_eq!(proxy.store.get(flow.id).unwrap().note, "WebSocket, closed");
        let mut unseen = open("/in").await;
        say(&mut unseen).await;
        assert!(proxy.store.size(flow.id) == size && proxy.store.flows().len() == 1);
        proxy.store.recording.send_replace(true);
        ends(&mut unseen).await;

        // Deleted while it is open, it works on and does not come back.
        let mut again = open("/in").await;
        proxy.store.clear().unwrap();
        say(&mut again).await;
        drop(again);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(proxy.store.flows().is_empty() && !dir.join("index.tsv").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn switched_off_while_connecting_ends_a_websocket_but_not_a_download() {
        let dir = std::env::temp_dir().join(format!("sharkhook-switched-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), true));
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = server.local_addr().unwrap();
        let ask = async |tls: bool, upgrade: &str| {
            let (mut client, io) = tokio::io::duplex(4096);
            let target = Target { host: at.ip().to_string(), port: at.port(), tls, ip: None };
            let proxy = proxy.clone();
            tokio::spawn(async move { proxy.serve(Box::new(io), Some(target), None).await });
            let ask = format!("GET / HTTP/1.1\r\nHost: {at}\r\nUpgrade: {upgrade}\r\n\r\n");
            client.write_all(ask.as_bytes()).await.unwrap();
            (client, server.accept().await.unwrap().0)
        };

        // The server is slow to shake hands, and the proxy is switched off meanwhile.
        let (mut client, peer) = ask(true, "websocket").await;
        proxy.store.recording.send_replace(false);
        let config = proxy.ca.server_config("127.0.0.1").unwrap();
        let mut peer = tokio_rustls::TlsAcceptor::from(config).accept(peer).await.unwrap();
        let _ = peer.write_all(b"HTTP/1.1 101 Go\r\nUpgrade: websocket\r\n\r\n").await;
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), client.read_to_end(&mut got)).await.expect("it ends").unwrap();
        assert!(proxy.store.flows().iter().all(|f| f.note.ends_with("closed")));

        // An offer the server did not take up: an ordinary answer, which goes on.
        proxy.store.recording.send_replace(true);
        let (mut client, mut peer) = ask(false, "h2c").await;
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab").await.unwrap();
        while !got.ends_with(b"ab") {
            assert!(client.read_buf(&mut got).await.unwrap() > 0);
        }
        proxy.store.recording.send_replace(false);
        tokio::time::sleep(Duration::from_millis(100)).await;
        peer.write_all(b"cd").await.unwrap();
        timeout(Duration::from_secs(5), client.read_to_end(&mut got)).await.unwrap().unwrap();
        assert!(got.ends_with(b"abcd"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
