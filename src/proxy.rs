//! The listeners: HTTP and HTTPS proxy, TCP, TLS and UDP forwarders.

use std::{
    collections::HashMap,
    io,
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, oneshot},
    task::AbortHandle,
    time::timeout,
};
use tokio_rustls::{
    LazyConfigAcceptor, TlsConnector,
    rustls::{
        self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto,
        pki_types::{CertificateDer, ServerName, UnixTime},
    },
};

use crate::{
    ca::Ca,
    store::{Flow, Rec, Store},
    wire::{Body, Head, bad, framing, read_head, relay},
};

/// Larger request bodies are forwarded without being held.
const MAX_HELD: u64 = 8 * 1024 * 1024;

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
type Io = Box<dyn Duplex>;
type Reader = BufReader<ReadHalf<Io>>;
type Writer = WriteHalf<Io>;

fn split(io: Io) -> (Reader, Writer) {
    let (r, w) = tokio::io::split(io);
    (BufReader::with_capacity(32 * 1024, r), w)
}

#[derive(Clone, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

pub enum Mode {
    Http,
    Tcp(Target),
    /// Decrypts the client's TLS and opens a new TLS connection to the target.
    Tls(Target),
    Udp(Target),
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
    pub what: String,
    udp: bool,
    task: AbortHandle,
}

pub struct Proxy {
    pub store: Store,
    pub ca: Ca,
    pub intercept: Mutex<Intercept>,
    pub listening: Mutex<Vec<Listening>>,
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

/// `8000=host:80` or `0.0.0.0:8000=host:80`.
pub fn forward_spec(spec: &str, tls: bool) -> io::Result<(String, Target)> {
    let (listen, target) = spec.split_once('=').ok_or_else(|| bad("expected LISTEN=HOST:PORT"))?;
    let listen = if listen.contains(':') { listen.to_string() } else { format!("127.0.0.1:{listen}") };
    let (host, port) = authority(target, 0)?;
    if port == 0 {
        return Err(bad("the target needs a port"));
    }
    Ok((listen, Target { host, port, tls }))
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

/// Turns a proxy-style request (`GET http://host/path`) into what the server expects.
/// Only the request line changes, and headers meant for the proxy are removed.
fn to_origin(head: &Head) -> Option<(Target, Head, String)> {
    let url = head.target();
    let rest = url.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &url[7..])?;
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
    Some((Target { host, port, tls: false }, Head(out), path))
}

/// Forwards the response. Returns whether both connections can be used again.
async fn response<R, W>(
    store: &Store,
    r: &mut R,
    w: &mut W,
    flow: &mut Flow,
    rec: &Rec,
    odd_request: bool,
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
        let (body, odd) = framing(&head, Some(&flow.method));
        // An upgraded connection (WebSocket) or an irregular request is passed through as it comes.
        let raw = status == 101 || odd_request;
        store.add(flow.clone());
        relay(r, w, if raw { Body::Close } else { body }, Some(rec)).await?;
        return Ok(!raw && !odd && body != Body::Close && head.keeps_alive(true));
    }
}

/// Copies both ways until both sides are done.
async fn pipe(client: Io, server: Io, up: &Rec, down: &Rec) -> io::Result<()> {
    let (mut cr, mut cw) = split(client);
    let (mut sr, mut sw) = split(server);
    let there = async {
        relay(&mut cr, &mut sw, Body::Close, Some(up)).await?;
        sw.shutdown().await
    };
    let back = async {
        relay(&mut sr, &mut cw, Body::Close, Some(down)).await?;
        cw.shutdown().await
    };
    tokio::try_join!(there, back)?;
    Ok(())
}

impl Proxy {
    pub fn new(store: Store, ca: Ca, insecure: bool) -> Proxy {
        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.into() })
            .with_no_client_auth();
        if insecure {
            let algorithms = crypto::ring::default_provider().signature_verification_algorithms;
            tls_config.dangerous().set_certificate_verifier(Arc::new(AcceptAny(algorithms)));
        }
        Proxy { store, ca, intercept: Mutex::default(), listening: Mutex::default(), tls_config }
    }

    /// Binds now, so errors reach the caller, then serves in the background.
    /// Must be called inside the tokio runtime.
    pub fn listen(self: &Arc<Self>, addr: &str, mode: Mode) -> io::Result<SocketAddr> {
        let udp = matches!(mode, Mode::Udp(_));
        let to = |t: &Target| format!("{}:{}", t.host, t.port);
        let what = match &mode {
            Mode::Http => "HTTP/HTTPS proxy".to_string(),
            Mode::Tcp(t) => format!("TCP -> {}", to(t)),
            Mode::Tls(t) => format!("TLS -> {}", to(t)),
            Mode::Udp(t) => format!("UDP -> {}", to(t)),
        };
        let addr = addr.to_socket_addrs()?.next().ok_or_else(|| bad("cannot resolve listen address"))?;
        let me = self.clone();
        let (local, task) = if let Mode::Udp(target) = mode {
            let socket = std::net::UdpSocket::bind(addr)?;
            socket.set_nonblocking(true)?;
            let socket = UdpSocket::from_std(socket)?;
            (socket.local_addr()?, tokio::spawn(me.udp(Arc::new(socket), target)))
        } else {
            let listener = std::net::TcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            let listener = TcpListener::from_std(listener)?;
            (listener.local_addr()?, tokio::spawn(me.accept(listener, Arc::new(mode))))
        };
        let task = task.abort_handle();
        self.listening.lock().unwrap().push(Listening { addr: local, what, udp, task });
        Ok(local)
    }

    /// Stops accepting on one listener; open connections finish.
    pub fn stop(&self, addr: SocketAddr) {
        self.listening.lock().unwrap().retain(|l| {
            if l.addr == addr {
                l.task.abort();
            }
            l.addr != addr
        });
    }

    async fn accept(self: Arc<Self>, listener: TcpListener, mode: Arc<Mode>) {
        loop {
            match listener.accept().await {
                Ok((tcp, _)) => {
                    let (me, mode) = (self.clone(), mode.clone());
                    tokio::spawn(async move {
                        let done = match &*mode {
                            Mode::Http => me.client(tcp).await,
                            Mode::Tcp(t) => me.raw(Box::new(tcp), t.clone(), "tcp", Vec::new()).await,
                            Mode::Tls(t) => me.tls(BufReader::new(tcp), t.clone(), false).await,
                            Mode::Udp(_) => Ok(()),
                        };
                        if let Err(e) = done
                            && !routine(&e)
                        {
                            eprintln!("sharkhook: {e}");
                        }
                    });
                }
                Err(e) => {
                    eprintln!("sharkhook: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    /// Connects, including the TLS handshake, within 10 seconds.
    async fn connect(&self, t: &Target, alpn: Vec<Vec<u8>>) -> io::Result<(Io, Option<Vec<u8>>)> {
        timeout(Duration::from_secs(10), self.dial(t, alpn))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connection timed out"))?
    }

    async fn dial(&self, t: &Target, alpn: Vec<Vec<u8>>) -> io::Result<(Io, Option<Vec<u8>>)> {
        let tcp = TcpStream::connect((t.host.as_str(), t.port)).await?;
        let peer = tcp.peer_addr()?;
        let is_self =
            self.listening.lock().unwrap().iter().any(|l| {
                !l.udp && l.addr.port() == peer.port() && (peer.ip().is_loopback() || peer.ip() == l.addr.ip())
            });
        if is_self {
            return Err(bad("that address is SharkHook itself"));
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

    fn stream_flow(&self, kind: &str, t: &Target, note: String) -> io::Result<(Flow, Rec, Rec)> {
        let (id, up, down) = self.store.new_flow()?;
        let flow = Flow { id, kind: kind.into(), host: t.host.clone(), port: t.port, note, ..Flow::default() };
        Ok((flow, up, down))
    }

    /// Passes bytes through to the target and records them, whatever the protocol.
    async fn raw(&self, client: Io, t: Target, kind: &str, alpn: Vec<Vec<u8>>) -> io::Result<()> {
        let (mut flow, up, down) = self.stream_flow(kind, &t, String::new())?;
        match self.connect(&t, alpn).await {
            Ok((server, chosen)) => {
                flow.note = chosen.map(|p| String::from_utf8_lossy(&p).into_owned()).unwrap_or_default();
                self.store.add(flow);
                pipe(client, server, &up, &down).await
            }
            Err(e) => {
                flow.note = format!("unreachable: {e}");
                self.store.add(flow);
                Err(e)
            }
        }
    }

    /// Decrypts a TLS client. HTTP/1.1 is read as HTTP when `http` is set; anything else
    /// (HTTP/2, gRPC, other protocols) is passed through and recorded as a stream.
    async fn tls(&self, client: BufReader<TcpStream>, mut t: Target, http: bool) -> io::Result<()> {
        // Without SNI the client connected by address: the CONNECT host, or our own forwarder port.
        let address = if http { t.host.clone() } else { client.get_ref().local_addr()?.ip().to_string() };
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client).await?;
        let hello = start.client_hello();
        let name = hello.server_name().map(str::to_string).unwrap_or(address);
        let alpn: Vec<Vec<u8>> = hello.alpn().map(|a| a.map(<[u8]>::to_vec).collect()).unwrap_or_default();
        let untrusted = |e: io::Error| {
            io::Error::other(format!("TLS with the client for {name} failed ({e}). Does it trust the SharkHook CA?"))
        };
        let as_http = http && (alpn.is_empty() || alpn.iter().any(|p| p == b"http/1.1"));
        t.tls = true;
        if as_http {
            let stream = start.into_stream(self.ca.server_config(&name)?).await.map_err(untrusted)?;
            let mut stream = BufReader::new(stream);
            return match stream.fill_buf().await?.first() {
                None => Ok(()),
                Some(b'A'..=b'Z') => self.serve(Box::new(stream), Some(t), None).await,
                Some(_) => self.raw(Box::new(stream), t, "tls", Vec::new()).await,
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
        let stream = start.into_stream(Arc::new(config)).await.map_err(untrusted)?;
        self.store.add(flow);
        pipe(Box::new(stream), server, &up, &down).await
    }

    /// A new connection on the HTTP proxy port.
    async fn client(&self, tcp: TcpStream) -> io::Result<()> {
        tcp.set_nodelay(true)?;
        let mut client = BufReader::new(tcp);
        let Some(head) = read_head(&mut client).await? else { return Ok(()) };
        if head.method() != "CONNECT" {
            return self.serve(Box::new(client), None, Some(head)).await;
        }
        let (host, port) = authority(&head.target(), 443)?;
        let t = Target { host, port, tls: false };
        client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        client.flush().await?;
        match client.fill_buf().await?.first() {
            None => Ok(()),
            Some(0x16) => self.tls(client, t, true).await,
            Some(b'A'..=b'Z') => self.serve(Box::new(client), Some(t), None).await,
            Some(_) => self.raw(Box::new(client), t, "tcp", Vec::new()).await,
        }
    }

    /// Reads requests from one client connection. `tunnel` is set after CONNECT.
    async fn serve(&self, io: Io, tunnel: Option<Target>, mut pending: Option<Head>) -> io::Result<()> {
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
            if !self.exchange(&mut r, &mut w, &mut upstream, target, head, path).await? {
                break;
            }
        }
        let _ = w.shutdown().await;
        Ok(())
    }

    async fn own_page(&self, w: &mut Writer, head: &Head) -> io::Result<()> {
        match head.target().as_str() {
            "/ca.pem" => reply(w, "200 OK", "application/x-x509-ca-cert", &self.ca.pem).await,
            t if t.starts_with('/') => {
                let text =
                    "SharkHook is running. Use this address as your HTTP and HTTPS proxy.\nCA certificate: /ca.pem\n";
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
            i.next += 1;
            let id = i.next;
            i.held.push(Held { id, url, request, reply: tx });
        }
        rx.await.unwrap_or(None)
    }

    fn wants(&self, url: &str) -> bool {
        let i = self.intercept.lock().unwrap();
        i.on && url.contains(&i.filter)
    }

    /// One request and its response.
    async fn exchange(
        &self,
        r: &mut Reader,
        w: &mut Writer,
        upstream: &mut Option<(Target, Reader, Writer)>,
        target: Target,
        head: Head,
        path: String,
    ) -> io::Result<bool> {
        let (mut body, odd) = framing(&head, None);
        let upgrade = !head.values("upgrade").is_empty();
        let client_keeps = head.keeps_alive(false);
        let mut flow = Flow {
            kind: if target.tls { "https" } else { "http" }.into(),
            host: target.host.clone(),
            port: target.port,
            method: head.method(),
            path,
            note: if odd { "irregular".into() } else { String::new() },
            ..Flow::default()
        };

        let mut request = head.0;
        let mut dropped = false;
        let small = matches!(body, Body::None) || matches!(body, Body::Len(n) if n <= MAX_HELD);
        if !odd && !upgrade && small && self.wants(&flow.url()) {
            let head = Head(request.clone());
            if head.has_token("expect", "100-continue") {
                w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                w.flush().await?;
            }
            relay(r, &mut request, body, None).await?;
            body = Body::None;
            match self.hold(flow.url(), request.clone()).await {
                Some(edited) => {
                    let head = Head(edited);
                    (flow.method, flow.path) = (head.method(), head.target());
                    request = head.0;
                }
                None => dropped = true,
            }
        }

        let (id, up_rec, down_rec) = self.store.new_flow()?;
        flow.id = id;
        if dropped {
            up_rec.write(&request)?;
            flow.note = "dropped".into();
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
                    flow.note = format!("unreachable: {e}");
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
                relay(r, uw, if through { Body::Close } else { body }, Some(&up_rec)).await?;
                if through {
                    uw.shutdown().await?;
                }
                Ok::<_, io::Error>(())
            };
            let down = response(&self.store, ur, w, &mut flow, &down_rec, odd);
            tokio::pin!(up, down);
            // The server may answer before the body has been sent (100 Continue, an early error).
            tokio::select! {
                biased;
                sent = &mut up => {
                    sent?;
                    Ok::<_, io::Error>(down.await? && !through)
                }
                keeps = &mut down => {
                    keeps?;
                    Ok(false)
                }
            }
        }
        .await;

        match result {
            Ok(reuse) if reuse && client_keeps => Ok(true),
            Ok(_) => {
                *upstream = None;
                Ok(false)
            }
            Err(e) => {
                *upstream = None;
                if flow.status == 0 {
                    flow.note = format!("failed: {e}");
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
        let target = Target { host: old.host.clone(), port: old.port, tls: old.kind == "https" };
        let (server, _) = self.connect(&target, vec![b"http/1.1".to_vec()]).await?;
        let (mut r, mut w) = split(server);
        let (id, up, down) = self.store.new_flow()?;
        let head = Head(request);
        let mut flow = Flow { id, method: head.method(), path: head.target(), status: 0, note: "resent".into(), ..old };
        up.write(&head.0)?;
        w.write_all(&head.0).await?;
        w.flush().await?;
        let mut sink = tokio::io::sink();
        let answer = response(&self.store, &mut r, &mut sink, &mut flow, &down, false);
        let answer = timeout(Duration::from_secs(30), answer).await;
        let failed = match answer {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some(io::Error::new(io::ErrorKind::TimedOut, "no complete answer in 30 seconds")),
        };
        if let Some(e) = failed {
            if flow.status == 0 {
                flow.note = format!("resent, failed: {e}");
                self.store.add(flow);
            }
            return Err(e);
        }
        Ok(id)
    }

    /// Each client address gets its own socket to the target, closed after a minute of silence.
    async fn udp(self: Arc<Self>, listener: Arc<UdpSocket>, target: Target) {
        let mut sessions: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut buf = vec![0; 65536];
        loop {
            // Windows reports an unreachable peer as a receive error; keep serving the others.
            let Ok((n, from)) = listener.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            sessions.retain(|_, tx| !tx.is_closed());
            if !sessions.contains_key(&from) {
                if sessions.len() >= 512 {
                    continue;
                }
                let (tx, rx) = mpsc::channel(64);
                sessions.insert(from, tx);
                let (me, listener, target) = (self.clone(), listener.clone(), target.clone());
                tokio::spawn(async move {
                    if let Err(e) = me.udp_session(listener, from, target, rx).await {
                        eprintln!("sharkhook: udp: {e}");
                    }
                });
            }
            if let Some(tx) = sessions.get(&from) {
                let _ = tx.try_send(buf[..n].to_vec());
            }
        }
    }

    async fn udp_session(
        &self,
        listener: Arc<UdpSocket>,
        client: SocketAddr,
        target: Target,
        mut packets: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let server = tokio::net::lookup_host((target.host.as_str(), target.port))
            .await?
            .next()
            .ok_or_else(|| bad("cannot resolve the target"))?;
        let socket = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
        socket.connect(server).await?;
        let (flow, up, down) = self.stream_flow("udp", &target, String::new())?;
        self.store.add(flow);
        let mut buf = vec![0; 65536];
        loop {
            tokio::select! {
                packet = packets.recv() => {
                    let Some(packet) = packet else { return Ok(()) };
                    up.write(&packet)?;
                    socket.send(&packet).await?;
                }
                got = socket.recv(&mut buf) => {
                    let n = got?;
                    down.write(&buf[..n])?;
                    listener.send_to(&buf[..n], client).await?;
                }
                () = tokio::time::sleep(Duration::from_secs(60)) => return Ok(()),
            }
        }
    }
}
