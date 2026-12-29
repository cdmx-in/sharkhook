//! DNS: finds the real address of a server whose name points at SharkHook, and answers chosen names with
//! SharkHook's own address so that apps connect to it.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use ring::rand::SecureRandom;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket, lookup_host},
    sync::Semaphore,
    time::timeout,
};

use crate::{
    proxy::{Proxy, Target},
    wire::bad,
};

const A: u16 = 1;
const AAAA: u16 = 28;
/// How long the upstream resolver may take.
pub(crate) const PATIENCE: Duration = Duration::from_secs(3);

#[derive(Default, Clone)]
pub struct Names {
    /// Names answered with SharkHook's address. `*.example.com` covers everything below it.
    pub ours: Vec<String>,
    /// Real addresses given by the user.
    pub fixed: HashMap<String, IpAddr>,
    /// Asked instead of the system's resolver.
    pub upstream: Option<SocketAddr>,
}

/// One spelling per name.
pub fn plain(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// The address of a DNS server: `1.1.1.1` or `1.1.1.1:53`.
pub fn resolver(s: &str) -> Option<SocketAddr> {
    s.parse().ok().or_else(|| Some((s.parse::<IpAddr>().ok()?, 53).into()))
}

impl Names {
    fn is_ours(&self, name: &str) -> bool {
        self.ours.iter().any(|n| match n.strip_prefix('*') {
            Some(below) => name.ends_with(below),
            None => n == name,
        })
    }
}

/// The one question of a DNS message.
#[derive(PartialEq, Debug)]
struct Question {
    name: String,
    kind: u16,
    class: u16,
    /// Where it ends in the message.
    end: usize,
}

fn u16_at(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

fn question(p: &[u8]) -> Option<Question> {
    if u16_at(p, 4)? != 1 {
        return None;
    }
    let (mut at, mut name) = (12, String::new());
    loop {
        let n = usize::from(*p.get(at)?);
        at += 1;
        if n == 0 {
            break;
        }
        // Longer values are compression pointers, which a question has no use for.
        if n > 63 || name.len() + n > 254 {
            return None;
        }
        name.push_str(&String::from_utf8_lossy(p.get(at..at + n)?).to_ascii_lowercase());
        name.push('.');
        at += n;
    }
    name.pop();
    Some(Question { name, kind: u16_at(p, at)?, class: u16_at(p, at + 2)?, end: at + 4 })
}

/// An answer that repeats the question and holds at most one address.
fn respond(query: &[u8], q: &Question, truncated: bool, code: u8, ip: Option<IpAddr>) -> Vec<u8> {
    let mut out = query[..2].to_vec();
    out.extend([0x80 | u8::from(truncated) << 1 | query[2] & 1, 0x80 | code]);
    out.extend([0, 1, 0, ip.is_some().into(), 0, 0, 0, 0]);
    out.extend(&query[12..q.end]);
    if let Some(ip) = ip {
        // The name is a pointer to the question. Kept for 10 seconds, so undoing it works at once.
        out.extend([0xc0, 12, 0, q.kind as u8, 0, 1, 0, 0, 0, 10, 0]);
        match ip {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(16);
                out.extend(ip.octets());
            }
        }
    }
    out
}

/// The sender of a datagram can be forged, and its victim gets the answer. So other machines never get more than
/// three times what they sent (the limit QUIC uses); for the rest they have to come back over TCP.
fn limited(query: &[u8], q: &Question, answer: Vec<u8>, to: SocketAddr) -> Vec<u8> {
    let trusted = to.ip().to_canonical().is_loopback();
    if trusted || answer.len() <= 3 * query.len() { answer } else { respond(query, q, true, 0, None) }
}

/// The addresses of type `kind` in an answer. Aliases need no following: a resolver sends the whole chain.
fn addresses(p: &[u8], kind: u16) -> Option<Vec<IpAddr>> {
    let mut at = question(p)?.end;
    let mut out = Vec::new();
    for _ in 0..u16_at(p, 6)? {
        loop {
            match *p.get(at)? {
                0 => break at += 1,
                n if n >= 0xc0 => break at += 2,
                n => at += 1 + usize::from(n),
            }
        }
        let data = p.get(at + 10..at + 10 + usize::from(u16_at(p, at + 8)?))?;
        if u16_at(p, at)? == kind {
            if let Ok(ip) = <[u8; 4]>::try_from(data) {
                out.push(Ipv4Addr::from(ip).into());
            } else if let Ok(ip) = <[u8; 16]>::try_from(data) {
                out.push(Ipv6Addr::from(ip).into());
            }
        }
        at += 10 + data.len();
    }
    Some(out)
}

/// A DNS message on a TCP connection: its length, then the message.
async fn read_message(s: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut message = vec![0; s.read_u16().await?.into()];
    s.read_exact(&mut message).await?;
    Ok(message)
}

async fn write_message(s: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    let length = u16::try_from(message.len()).map_err(|_| bad("DNS message too long"))?;
    s.write_all(&[&length.to_be_bytes(), message].concat()).await
}

impl Proxy {
    /// Where to connect for `t`: the address the client chose, one the user gave, or a lookup.
    pub async fn resolve(&self, t: &Target) -> io::Result<Vec<SocketAddr>> {
        let name = plain(&t.host);
        let (fixed, upstream) = {
            let names = self.names.lock().unwrap();
            (names.fixed.get(&name).copied(), names.upstream)
        };
        let known = t.ip.or_else(|| name.parse().ok()).or(fixed);
        let found: Vec<SocketAddr> = match (known, upstream) {
            (Some(ip), _) => vec![(ip, t.port).into()],
            (None, Some(upstream)) if name != "localhost" => {
                let (v4, v6) = tokio::join!(self.look_up(upstream, &name, A), self.look_up(upstream, &name, AAAA));
                match (v4, v6) {
                    (Err(e), Err(_)) => return Err(io::Error::new(e.kind(), format!("DNS server {upstream}: {e}"))),
                    (v4, v6) => [v4, v6].into_iter().flatten().flatten().map(|ip| (ip, t.port).into()).collect(),
                }
            }
            _ => lookup_host((t.host.as_str(), t.port)).await?.collect(),
        };
        if found.is_empty() { Err(bad("no address found for that name")) } else { Ok(found) }
    }

    async fn look_up(&self, upstream: SocketAddr, name: &str, kind: u16) -> io::Result<Vec<IpAddr>> {
        let mut query = vec![0; 2];
        ring::rand::SystemRandom::new().fill(&mut query).map_err(|_| io::Error::other("no random numbers"))?;
        query.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        if name.len() > 253 {
            return Err(bad("host name too long"));
        }
        for label in name.split('.') {
            if !(1..=63).contains(&label.len()) {
                return Err(bad("not a valid host name"));
            }
            query.push(label.len() as u8);
            query.extend(label.as_bytes());
        }
        query.extend([0, 0, kind as u8, 0, 1]);
        let mut answer = match self.ask(upstream, &query, false).await {
            // Datagrams get lost.
            Err(e) if e.kind() == io::ErrorKind::TimedOut => self.ask(upstream, &query, false).await?,
            answer => answer?,
        };
        if answer[2] & 2 != 0 {
            answer = self.ask(upstream, &query, true).await?;
        }
        addresses(&answer, kind).ok_or_else(|| bad("the DNS server sent an unreadable answer"))
    }

    /// Passes a query on as it is and returns the matching answer.
    async fn ask(&self, upstream: SocketAddr, query: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
        let ask = async {
            if tcp {
                let mut s = TcpStream::connect(upstream).await?;
                self.not_ourselves(s.local_addr()?, upstream, false)?;
                write_message(&mut s, query).await?;
                return read_message(&mut s).await;
            }
            let s = UdpSocket::bind(if upstream.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
            s.connect(upstream).await?;
            self.not_ourselves(s.local_addr()?, upstream, true)?;
            s.send(query).await?;
            let mut buf = vec![0; 65536];
            loop {
                let n = s.recv(&mut buf).await?;
                if n >= 12 && buf[..2] == query[..2] && buf[2] & 0x80 != 0 && question(&buf[..n]) == question(query) {
                    return Ok(buf[..n].to_vec());
                }
            }
        };
        let answer: Vec<u8> = timeout(PATIENCE, ask).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if answer.len() < 12 { Err(bad("the DNS answer is too short")) } else { Ok(answer) }
    }

    /// The answer to a client's query, or `None` for what is not a plain query.
    async fn dns_answer(&self, query: &[u8], us: IpAddr, tcp: bool) -> Option<(Question, Vec<u8>)> {
        let q = question(query)?;
        // An answer, or another operation. Two servers replying to each other would never stop.
        if query[2] & 0xf8 != 0 {
            return None;
        }
        let (ours, upstream) = {
            let names = self.names.lock().unwrap();
            (names.is_ours(&q.name), names.upstream)
        };
        let answer = if ours {
            // Other types get an empty answer. A real HTTPS record would send the client to HTTP/3 or hide its SNI.
            let fits = q.class == 1 && q.kind == if us.is_ipv4() { A } else { AAAA };
            respond(query, &q, false, 0, fits.then_some(us))
        } else {
            match upstream {
                Some(upstream) => self.ask(upstream, query, tcp).await.ok(),
                None => None,
            }
            .unwrap_or_else(|| respond(query, &q, false, 2, None))
        };
        Some((q, answer))
    }

    pub async fn dns_udp(self: Arc<Self>, socket: UdpSocket) {
        let socket = Arc::new(socket);
        // Queries past this many at a time are dropped; clients ask again.
        let slots = Arc::new(Semaphore::new(256));
        let mut buf = vec![0; 4096];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
            let (me, socket, query) = (self.clone(), socket.clone(), buf[..n].to_vec());
            tokio::spawn(async move {
                let _slot = slot;
                let Ok(us) = facing(&socket, from).await else { return };
                if let Some((q, answer)) = me.dns_answer(&query, us, false).await {
                    let _ = socket.send_to(&limited(&query, &q, answer, from), from).await;
                }
            });
        }
    }

    pub async fn dns_tcp(&self, mut client: TcpStream) -> io::Result<()> {
        let us = client.local_addr()?.ip().to_canonical();
        while let Ok(query) = timeout(Duration::from_secs(10), read_message(&mut client)).await {
            let Some((_, answer)) = self.dns_answer(&query?, us, true).await else { break };
            timeout(Duration::from_secs(10), write_message(&mut client, &answer)).await??;
        }
        Ok(())
    }
}

/// Our address as `client` sees it: on a socket that listens on every address, the one that routes to it.
async fn facing(socket: &UdpSocket, client: SocketAddr) -> io::Result<IpAddr> {
    let own = socket.local_addr()?;
    if !own.ip().is_unspecified() {
        return Ok(own.ip());
    }
    let probe = UdpSocket::bind((own.ip(), 0)).await?;
    probe.connect(client).await?;
    Ok(probe.local_addr()?.ip().to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: &[u8] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03WWW\x07example\x03com\0\0\x01\0\x01";

    #[test]
    fn names_match_exactly_or_below_a_star() {
        let names = Names { ours: vec!["a.test".into(), "*.b.test".into()], ..Names::default() };
        for (name, ours) in [("a.test", true), ("x.a.test", false), ("x.b.test", true), ("b.test", false)] {
            assert_eq!(names.is_ours(name), ours, "{name}");
        }
    }

    #[test]
    fn an_answer_repeats_the_question_and_reads_back() {
        let q = question(QUERY).unwrap();
        assert_eq!((q.name.as_str(), q.kind, q.end), ("www.example.com", A, QUERY.len()));
        let ip = IpAddr::from([10, 0, 0, 7]);
        let answer = respond(QUERY, &q, false, 0, Some(ip));
        assert_eq!(addresses(&answer, A), Some(vec![ip]));
        assert_eq!(addresses(&answer, AAAA), Some(vec![]));
    }

    #[test]
    fn other_machines_get_at_most_three_times_what_they_sent() {
        let q = question(QUERY).unwrap();
        let big = vec![0; 3 * QUERY.len() + 1];
        let (near, far) = (SocketAddr::from(([127, 0, 0, 1], 9)), SocketAddr::from(([10, 0, 0, 2], 9)));
        assert_eq!(limited(QUERY, &q, big.clone(), near), big);
        let cut = limited(QUERY, &q, big, far);
        assert!(cut.len() == QUERY.len() && cut[2] & 2 != 0, "{cut:?}");
        let ours = respond(QUERY, &q, false, 0, Some(far.ip()));
        assert_eq!(limited(QUERY, &q, ours.clone(), far), ours);
    }

    #[test]
    fn hostile_messages_never_panic() {
        let good = respond(QUERY, &question(QUERY).unwrap(), false, 0, Some([1, 2, 3, 4].into()));
        let looping = [&good[..QUERY.len()], &[0xc0, QUERY.len() as u8, 0, 1]].concat();
        let mut seed = 1u32;
        for sample in [QUERY, &good, &looping] {
            for cut in 0..=sample.len() {
                let _ = (question(&sample[..cut]), addresses(&sample[..cut], A));
            }
            for _ in 0..20_000 {
                let mut p = sample.to_vec();
                for _ in 0..3 {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let at = (seed >> 8) as usize % p.len();
                    p[at] = (seed >> 24) as u8;
                }
                if let Some(q) = question(&p) {
                    respond(&p, &q, true, 2, Some(Ipv6Addr::LOCALHOST.into()));
                }
                addresses(&p, A);
            }
        }
    }
}
