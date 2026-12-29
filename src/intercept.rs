//! Holds messages on TCP, TLS and UDP flows until the user forwards, edits or drops them.
//! Each direction of a flow has its own `Gate`, so one can wait while the other goes on.

use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{oneshot, watch},
    time::sleep,
};

use crate::{
    decode::varint,
    store::{Flow, Rec, Store, changed},
};

/// Larger messages are passed on without being held.
const MAX_SIZE: u64 = 4 * 1024 * 1024;
/// Held messages are in memory. Past either limit, new ones are passed on without being held.
const MAX_WAITING: usize = 100;
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// How much to read past a held message, which also notices that the sender is gone.
const READ_AHEAD: usize = 64 * 1024;
/// How long to wait for the rest of a message. With the wrong framing it would never come.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long to wait for what the other side still has to say after one side is gone.
const LINGER: Duration = Duration::from_secs(2);
/// The most a UDP datagram can carry over IPv4.
const MAX_DATAGRAM: usize = 65507;

pub const EDITED: &str = "edited";
const DROPPED: &str = "messages dropped";
const MISSED: &str = "not all held";

/// How messages are told apart in a stream. Lengths count what follows them.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub enum Framing {
    #[default]
    Reads,
    U16,
    U16Le,
    U32,
    U32Le,
    Varint,
    Grpc,
}

impl Framing {
    pub const ALL: [(Framing, &str); 7] = [
        (Framing::Reads, "Each read is a message"),
        (Framing::U16, "2-byte length"),
        (Framing::U16Le, "2-byte length, little-endian"),
        (Framing::U32, "4-byte length"),
        (Framing::U32Le, "4-byte length, little-endian"),
        (Framing::Varint, "Varint length"),
        (Framing::Grpc, "gRPC: flag and 4-byte length"),
    ];

    /// Sizes of the header and of the message after it, once enough has arrived to tell.
    fn sizes(self, buf: &[u8]) -> Option<(usize, u64)> {
        Some(match self {
            Framing::Reads => (0, buf.len() as u64),
            Framing::U16 => (2, u16::from_be_bytes(buf.get(..2)?.try_into().ok()?).into()),
            Framing::U16Le => (2, u16::from_le_bytes(buf.get(..2)?.try_into().ok()?).into()),
            Framing::U32 => (4, u32::from_be_bytes(buf.get(..4)?.try_into().ok()?).into()),
            Framing::U32Le => (4, u32::from_le_bytes(buf.get(..4)?.try_into().ok()?).into()),
            Framing::Grpc => (5, u32::from_be_bytes(buf.get(1..5)?.try_into().ok()?).into()),
            Framing::Varint => {
                let mut head = 0;
                match varint(buf, &mut head) {
                    Some(n) => (head, n),
                    // Not a length at all: the rest cannot be told apart.
                    None if buf.len() >= 10 => (0, u64::MAX),
                    None => return None,
                }
            }
        })
    }

    /// The header for a message of `len` bytes. `old` is the header it had.
    fn head(self, len: usize, old: &[u8]) -> Result<Vec<u8>, String> {
        let short = u16::try_from(len).map_err(|_| format!("{len} bytes do not fit a 2-byte length"));
        let long = u32::try_from(len).map_err(|_| format!("{len} bytes do not fit a 4-byte length"));
        Ok(match self {
            Framing::Reads => Vec::new(),
            Framing::U16 => short?.to_be_bytes().to_vec(),
            Framing::U16Le => short?.to_le_bytes().to_vec(),
            Framing::U32 => long?.to_be_bytes().to_vec(),
            Framing::U32Le => long?.to_le_bytes().to_vec(),
            Framing::Grpc => [&old[..1], &long?.to_be_bytes()].concat(),
            Framing::Varint => {
                let mut head = Vec::new();
                put_varint(&mut head, len as u64);
                head
            }
        })
    }
}

pub fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// What one listener holds. Changes apply to open connections too.
#[derive(Clone, Copy, Default)]
pub struct Rules {
    pub from_client: bool,
    pub from_server: bool,
    pub framing: Framing,
}

impl Rules {
    fn holds(&self, from_client: bool) -> bool {
        if from_client { self.from_client } else { self.from_server }
    }
}

pub type Switch = Arc<watch::Sender<Rules>>;

tokio::task_local! {
    /// The rules of the listener a connection came in on.
    pub static RULES: Switch;
}

/// The rules for the connection this runs for. Without a listener nothing is held.
pub fn rules_here() -> Switch {
    RULES.try_with(Arc::clone).unwrap_or_default()
}

/// Cuts a stream into messages while following along with what is not held.
#[derive(Default)]
struct Frames {
    framing: Framing,
    buf: Vec<u8>,
    /// Where the current message starts in `buf`.
    at: usize,
    /// How much of the start of the current message has been passed on already.
    sent: usize,
    /// How much of the current message is still to be passed on as it comes.
    skip: u64,
    /// Sizes of the reads in `buf`, for `Framing::Reads`.
    reads: VecDeque<usize>,
}

impl Frames {
    fn push(&mut self, data: &[u8]) {
        self.buf.drain(..std::mem::take(&mut self.at));
        self.buf.extend(data);
        if self.framing == Framing::Reads {
            self.reads.push_back(data.len());
        }
    }

    /// Bytes that have not been passed on or held yet.
    fn left(&self) -> usize {
        self.buf.len() - self.at - self.sent
    }

    /// The next message starts at the first byte not passed on yet.
    fn set(&mut self, framing: Framing) {
        if self.framing != framing {
            let rest = self.buf.split_off(self.at + self.sent);
            *self = Frames { framing, ..Frames::default() };
            if !rest.is_empty() {
                self.push(&rest);
            }
        }
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        self.at += n;
        self.buf[self.at - n..self.at].to_vec()
    }

    /// The next bytes to deal with. With a header size, they are a whole message to hold; without, they
    /// are to be passed on.
    fn next(&mut self, hold: bool) -> Option<(Vec<u8>, Option<usize>)> {
        loop {
            let rest = &self.buf[self.at..];
            if rest.is_empty() {
                return None;
            }
            if self.skip > 0 {
                let n = self.skip.min(rest.len() as u64);
                self.skip -= n;
                return Some((self.take(n as usize), None));
            }
            let first = if self.framing == Framing::Reads { *self.reads.front()? } else { rest.len() };
            let Some((head, body)) = self.framing.sizes(&rest[..first]) else {
                if hold || rest.len() == self.sent {
                    return None;
                }
                let new = rest[self.sent..].to_vec();
                self.sent += new.len();
                return Some((new, None));
            };
            let total = body.saturating_add(head as u64);
            let whole = hold && self.sent == 0 && total <= MAX_SIZE;
            if whole && (rest.len() as u64) < total {
                return None;
            }
            self.reads.pop_front();
            if whole {
                return Some((self.take(total as usize), Some(head)));
            }
            let sent = std::mem::take(&mut self.sent);
            self.at += sent;
            self.skip = total - sent as u64;
        }
    }
}

/// A message waiting for the user.
pub struct Message {
    pub id: u64,
    pub flow: u64,
    pub url: String,
    pub from_client: bool,
    pub data: Vec<u8>,
    /// Size of the framing header at the start of `data`.
    pub head: usize,
    framing: Framing,
    reply: oneshot::Sender<Verdict>,
}

/// The bytes to send and whether they were edited, or nothing to drop the message.
type Verdict = Option<(Vec<u8>, bool)>;

impl Message {
    /// The bytes to send for an edited `body`. The header changes only if the body did.
    pub fn rebuilt(&self, body: &[u8], fix_length: bool) -> Result<Vec<u8>, String> {
        let (head, old) = self.data.split_at(self.head);
        if self.url.starts_with("udp:") && body.len() > MAX_DATAGRAM {
            return Err(format!("{} bytes do not fit a datagram", body.len()));
        }
        let head = if body == old || !fix_length { head.to_vec() } else { self.framing.head(body.len(), head)? };
        Ok([&head, body].concat())
    }
}

#[derive(Default)]
pub struct Queue {
    waiting: Mutex<Vec<Message>>,
    next: AtomicU64,
}

impl Queue {
    /// Calls `f` with the messages that wait, oldest first.
    pub fn with<T>(&self, f: impl FnOnce(&[Message]) -> T) -> T {
        f(&self.waiting.lock().unwrap())
    }

    /// Sends `verdict` in place of a held message, or drops the message.
    pub fn answer(&self, id: u64, verdict: Option<Vec<u8>>) {
        let mut waiting = self.waiting.lock().unwrap();
        if let Some(at) = waiting.iter().position(|m| m.id == id) {
            // Under the lock: whoever finds the message gone can count on the answer being there.
            let message = waiting.remove(at);
            let _ = message.reply.send(verdict.map(|bytes| {
                let edited = bytes != message.data;
                (bytes, edited)
            }));
        }
    }

    fn withdraw(&self, id: u64) -> Option<Message> {
        let mut waiting = self.waiting.lock().unwrap();
        let at = waiting.iter().position(|m| m.id == id)?;
        let message = waiting.remove(at);
        drop(waiting);
        changed();
        Some(message)
    }
}

/// One direction of a flow. Holds one message at a time, so their order is kept.
pub struct Gate<'a> {
    store: &'a Store,
    queue: &'a Queue,
    flow: u64,
    url: String,
    rec: Rec,
    rules: watch::Receiver<Rules>,
    /// Keeps `rules` open after the listener is gone.
    _switch: Switch,
    /// The message held now, and where its answer arrives.
    held: Option<(u64, oneshot::Receiver<Verdict>)>,
}

impl Drop for Gate<'_> {
    /// The connection is over: the message has nowhere to go.
    fn drop(&mut self) {
        if let Some((id, _)) = &self.held {
            self.queue.withdraw(*id);
        }
    }
}

impl<'a> Gate<'a> {
    pub fn new(store: &'a Store, queue: &'a Queue, flow: &Flow, rec: Rec) -> Gate<'a> {
        let switch = rules_here();
        let rules = switch.subscribe();
        Gate { store, queue, flow: flow.id, url: flow.url(), rec, rules, _switch: switch, held: None }
    }

    pub fn holds(&self) -> bool {
        // A flow that is not recorded (id 0) is not held, and nothing is while the proxy is off.
        self.flow != 0 && self.store.is_recording() && self.rules.borrow().holds(self.rec.from_client)
    }

    pub fn is_waiting(&self) -> bool {
        self.held.is_some()
    }

    /// Records bytes that are about to be sent.
    pub fn record(&self, data: &[u8]) -> io::Result<()> {
        self.rec.write(data)
    }

    /// Holds a message, or gives it back to be sent now.
    pub fn offer(&mut self, data: Vec<u8>, head: usize, framing: Framing) -> Option<Vec<u8>> {
        if !self.holds() {
            return Some(data);
        }
        let mut waiting = self.queue.waiting.lock().unwrap();
        let used: usize = waiting.iter().map(|m| m.data.len()).sum();
        if waiting.len() >= MAX_WAITING || used + data.len() > MAX_BYTES {
            drop(waiting);
            self.store.mark(self.flow, MISSED);
            return Some(data);
        }
        let id = self.queue.next.fetch_add(1, Ordering::Relaxed) + 1;
        let (reply, verdict) = oneshot::channel();
        self.held = Some((id, verdict));
        waiting.push(Message {
            id,
            flow: self.flow,
            url: self.url.clone(),
            from_client: self.rec.from_client,
            data,
            head,
            framing,
            reply,
        });
        drop(waiting);
        changed();
        None
    }

    /// Waits for the held message to be answered, or for holding to be switched off, and returns what to send.
    /// With nothing held, returns nothing when the rules change. Can be cancelled at any time.
    pub async fn wait(&mut self) -> Option<Vec<u8>> {
        let Some((id, answer)) = &mut self.held else {
            let _ = self.rules.changed().await;
            return None;
        };
        let from_client = self.rec.from_client;
        let store = self.store;
        let off = async {
            let _ = self.rules.wait_for(|r| !r.holds(from_client) || !store.is_recording()).await;
        };
        let verdict = tokio::select! {
            biased;
            verdict = &mut *answer => verdict,
            () = off => match self.queue.withdraw(*id) {
                Some(message) => {
                    self.held = None;
                    return Some(message.data);
                }
                // Answered at the same moment.
                None => answer.await,
            },
        };
        self.held = None;
        let Some((bytes, edited)) = verdict.unwrap_or_default() else {
            self.store.mark(self.flow, DROPPED);
            return None;
        };
        if edited {
            self.store.mark(self.flow, EDITED);
        }
        Some(bytes)
    }
}

/// Which side of a copy failed.
enum Broken {
    Reading(io::Error),
    Writing(io::Error),
}

/// Copies one direction to its end, message by message where they are held.
async fn copy(
    mut r: impl AsyncRead + Unpin,
    mut w: impl AsyncWrite + Unpin,
    gate: &mut Gate<'_>,
) -> Result<(), Broken> {
    let mut frames = Frames::default();
    let mut chunk = vec![0; 32 * 1024];
    let (mut ended, mut stuck) = (false, false);
    loop {
        let mut out = Vec::new();
        while !gate.is_waiting() {
            let (hold, framing) = (gate.holds(), gate.rules.borrow().framing);
            frames.set(framing);
            let next = frames.next(hold);
            // What is left is only the start of a message.
            let Some((data, head)) = next.or_else(|| if ended || stuck { frames.next(false) } else { None }) else {
                break;
            };
            match head {
                Some(head) => out.extend(gate.offer(data, head, framing).unwrap_or_default()),
                None => {
                    if hold {
                        gate.store.mark(gate.flow, MISSED);
                    }
                    out.extend(data);
                }
            }
        }
        send(&mut w, gate, &out).await?;
        if ended && !gate.is_waiting() {
            return w.shutdown().await.map_err(Broken::Writing);
        }
        let waiting = gate.is_waiting();
        tokio::select! {
            answer = gate.wait() => send(&mut w, gate, &answer.unwrap_or_default()).await?,
            got = r.read(&mut chunk), if !ended && (!waiting || frames.left() < READ_AHEAD) => {
                match got.map_err(Broken::Reading)? {
                    0 => ended = true,
                    n => frames.push(&chunk[..n]),
                }
                stuck = false;
            }
            () = sleep(PATIENCE), if !waiting && !stuck && frames.left() > 0 => stuck = true,
        }
    }
}

async fn send(w: &mut (impl AsyncWrite + Unpin), gate: &Gate<'_>, data: &[u8]) -> Result<(), Broken> {
    if data.is_empty() {
        return Ok(());
    }
    gate.record(data).map_err(Broken::Writing)?;
    w.write_all(data).await.map_err(Broken::Writing)?;
    w.flush().await.map_err(Broken::Writing)
}

/// Copies both ways until both sides are done.
pub async fn pipe<A, B>(client: A, server: B, mut up: Gate<'_>, mut down: Gate<'_>) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (cr, cw) = tokio::io::split(client);
    let (sr, sw) = tokio::io::split(server);
    let (queue, flow) = (up.queue, up.flow);
    let there = copy(cr, sw, &mut up);
    let back = copy(sr, cw, &mut down);
    tokio::pin!(there, back);
    let whole = |r: Result<(), Broken>| r.map_err(|(Broken::Reading(e) | Broken::Writing(e))| e);
    tokio::select! {
        sent = &mut there => {
            let (e, client_gone) = match sent {
                Ok(()) => return whole(back.await),
                Err(Broken::Reading(e)) => (e, true),
                Err(Broken::Writing(e)) => (e, false),
            };
            // The server may stop reading and still have something to say, and the user may be looking at it.
            let quiet = async {
                sleep(LINGER).await;
                while !client_gone && queue.with(|w| w.iter().any(|m| m.flow == flow)) {
                    sleep(LINGER).await;
                }
            };
            tokio::select! {
                _ = back => {}
                () = quiet => {}
            }
            Err(e)
        }
        got = &mut back => {
            whole(got)?;
            whole(there.await)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ca::Ca,
        proto,
        proxy::{Mode, Proxy, forward_spec},
        store::joined,
    };
    use std::net::SocketAddr;
    use tokio::{
        net::{TcpListener, TcpStream, UdpSocket},
        time::timeout,
    };
    use tokio_rustls::{
        TlsAcceptor, TlsConnector,
        rustls::{
            ClientConfig, ClientConnection, RootCertStore,
            pki_types::{CertificateDer, ServerName, pem::PemObject},
        },
    };

    /// Feeds `data` in reads of `step` bytes and returns what was held and what was passed on.
    fn cut(framing: Framing, data: &[u8], step: usize, hold: impl Fn(usize) -> bool) -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut frames = Frames::default();
        frames.set(framing);
        let (mut held, mut all) = (Vec::new(), Vec::new());
        for (i, read) in data.chunks(step).enumerate() {
            frames.push(read);
            while let Some((bytes, head)) = frames.next(hold(i)) {
                all.extend(&bytes);
                if let Some(head) = head {
                    held.push(bytes[head..].to_vec());
                }
            }
        }
        while let Some((bytes, _)) = frames.next(false) {
            all.extend(bytes);
        }
        (held, all)
    }

    #[test]
    fn messages_are_found_however_the_reads_fall() {
        let bodies = [b"one".to_vec(), Vec::new(), vec![7; 300], b"last".to_vec()];
        for (framing, _) in &Framing::ALL[1..] {
            let mut stream = Vec::new();
            for body in &bodies {
                stream.extend(framing.head(body.len(), &[1]).unwrap());
                stream.extend(body);
            }
            for step in 1..=stream.len() {
                let (held, all) = cut(*framing, &stream, step, |_| true);
                assert!(held == bodies && all == stream, "{framing:?} in reads of {step}");
                // Not holding changes nothing, and holding from the middle on starts at a whole message.
                assert_eq!(cut(*framing, &stream, step, |_| false), (Vec::new(), stream.clone()));
                for from in 0..stream.len() / step {
                    let (held, all) = cut(*framing, &stream, step, |i| i >= from);
                    assert!(bodies.ends_with(&held) && all == stream, "{framing:?}, {step}, from {from}");
                }
            }
        }
        assert_eq!(cut(Framing::Reads, b"abcde", 2, |_| true).0, [&b"ab"[..], b"cd", b"e"]);
    }

    #[test]
    fn wrong_framing_passes_everything_on() {
        for (framing, _) in Framing::ALL {
            for data in [&[0xff; 40][..], b"GET / HTTP/1.1\r\n\r\n", b"\0", &[0x80; 9]] {
                for step in 1..=data.len() {
                    assert_eq!(cut(framing, data, step, |_| true).1, data, "{framing:?}");
                }
            }
        }
        // Another choice starts with the first byte that was not passed on.
        let mut frames = Frames::default();
        frames.set(Framing::U32);
        frames.push(b"\x02ab");
        assert_eq!(frames.next(true), None);
        frames.set(Framing::Varint);
        assert_eq!(frames.next(true), Some((b"\x02ab".to_vec(), Some(1))));
        assert!(Framing::U16.head(70_000, &[]).is_err());
    }

    struct Rig {
        proxy: Arc<Proxy>,
        addr: SocketAddr,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.proxy.store.dir);
        }
    }

    impl Rig {
        fn new(name: &str, mode: fn(crate::proxy::Target) -> Mode, port: u16, rules: Rules) -> Rig {
            let dir = std::env::temp_dir().join(format!("sharkhook-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let proxy = Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), true);
            let proxy = Arc::new(proxy);
            let (listen, target) = forward_spec(&format!("0=127.0.0.1:{port}"), false).unwrap();
            let addr = proxy.listen(&listen, mode(target)).unwrap();
            let rig = Rig { proxy, addr };
            rig.rules(rules);
            rig
        }

        fn rules(&self, rules: Rules) {
            self.proxy.listening.lock().unwrap()[0].rules.send_replace(rules);
        }

        /// Waits for `n` held messages and returns the id, direction and body of each.
        async fn held(&self, n: usize) -> Vec<(u64, bool, Vec<u8>)> {
            let all = |w: &[Message]| w.iter().map(|m| (m.id, m.from_client, m.data[m.head..].to_vec())).collect();
            for _ in 0..500 {
                let held: Vec<_> = self.proxy.messages.with(all);
                if held.len() == n {
                    return held;
                }
                sleep(Duration::from_millis(10)).await;
            }
            panic!("{} messages are held, not {n}", self.proxy.messages.with(<[Message]>::len));
        }

        /// Presses Forward with `body` in the editor.
        fn forward(&self, id: u64, body: &[u8]) {
            let find = |w: &[Message]| w.iter().find(|m| m.id == id).unwrap().rebuilt(body, true).unwrap();
            let bytes = self.proxy.messages.with(find);
            self.proxy.messages.answer(id, Some(bytes));
        }

        fn recorded(&self, from_client: bool) -> Vec<u8> {
            joined(&self.proxy.store.chunks(1).unwrap(), from_client)
        }

        fn note(&self) -> String {
            self.proxy.store.get(1).unwrap().note
        }
    }

    async fn tcp(name: &str, rules: Rules) -> (Rig, TcpStream, TcpStream) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rig = Rig::new(name, Mode::Tcp, server.local_addr().unwrap().port(), rules);
        let client = TcpStream::connect(rig.addr).await.unwrap();
        (rig, client, server.accept().await.unwrap().0)
    }

    async fn expect(s: &mut TcpStream, bytes: &[u8]) {
        let mut got = vec![0; bytes.len()];
        timeout(Duration::from_secs(5), s.read_exact(&mut got)).await.expect("nothing came").unwrap();
        assert_eq!(got, bytes);
    }

    async fn silent(s: &mut TcpStream) {
        let quiet = timeout(Duration::from_millis(200), s.read_u8()).await;
        assert!(quiet.is_err(), "expected nothing, got {quiet:?}");
    }

    const BOTH: Rules = Rules { from_client: true, from_server: true, framing: Framing::Varint };
    const OUT: Rules = Rules { from_server: false, ..BOTH };

    #[tokio::test]
    async fn a_protobuf_message_is_edited_on_its_way_through_a_tcp_forwarder() {
        let (rig, mut client, mut server) = tcp("edit", OUT).await;
        // Two messages, the first cut in half.
        client.write_all(b"\x07\x08\x96").await.unwrap();
        sleep(Duration::from_millis(50)).await;
        client.write_all(b"\x01\x12\x02hi\x02\x08\x01").await.unwrap();
        let (id, from_client, body) = rig.held(1).await.remove(0);
        assert!(from_client);
        let text = proto::to_text(&body).unwrap();
        assert_eq!(text, "1: varint 150\n2: string \"hi\"\n");
        silent(&mut server).await;
        // The other direction is not held up.
        server.write_all(b"\x01x").await.unwrap();
        expect(&mut client, b"\x01x").await;

        rig.forward(id, &proto::to_bytes(&text.replace("hi", "longer")).unwrap());
        expect(&mut server, b"\x0b\x08\x96\x01\x12\x06longer").await;
        let (id, _, body) = rig.held(1).await.remove(0);
        assert_eq!(rig.note(), "edited");
        rig.forward(id, &body);
        expect(&mut server, b"\x02\x08\x01").await;
        // What was sent is kept, not what arrived.
        assert_eq!(rig.recorded(true), b"\x0b\x08\x96\x01\x12\x06longer\x02\x08\x01");
        assert_eq!(rig.recorded(false), b"\x01x");
        // The mark is on disk, and does not make a second flow.
        let again = Store::open(&rig.proxy.store.dir).unwrap();
        assert_eq!(again.flows().iter().map(|f| f.note.as_str()).collect::<Vec<_>>(), ["edited"]);
    }

    #[tokio::test]
    async fn an_untouched_message_keeps_its_bytes_and_a_dropped_one_is_gone() {
        let (rig, mut client, mut server) = tcp("drop", BOTH).await;
        // The length is written with a byte more than it needs.
        client.write_all(b"\x82\0ab").await.unwrap();
        let (up, ..) = rig.held(1).await[0];
        server.write_all(b"\x01x\x01y").await.unwrap();
        // One of each direction, answered in any order.
        let down = rig.held(2).await[1].clone();
        assert_eq!((down.1, down.2), (false, b"x".to_vec()));
        rig.proxy.messages.answer(down.0, None);
        let down = rig.held(2).await[1].clone();
        rig.forward(down.0, &down.2);
        expect(&mut client, b"\x01y").await;
        rig.forward(up, b"ab");
        expect(&mut server, b"\x82\0ab").await;
        assert_eq!(rig.note(), DROPPED);
        assert_eq!(rig.recorded(false), b"\x01y");
    }

    #[tokio::test]
    async fn switching_off_or_stopping_lets_messages_go_in_order() {
        for stop in [false, true] {
            let (rig, mut client, mut server) = tcp(if stop { "stop" } else { "off" }, OUT).await;
            client.write_all(b"\x01a\x01b\x05cut").await.unwrap();
            rig.held(1).await;
            if stop {
                rig.proxy.stop(rig.addr, false)
            } else {
                rig.rules(Rules::default())
            }
            expect(&mut server, b"\x01a\x01b\x05cut").await;
            rig.held(0).await;
            client.write_all(b"more").await.unwrap();
            expect(&mut server, b"more").await;
            assert_eq!(rig.note(), "");
        }
    }

    #[tokio::test]
    async fn the_end_of_a_connection_takes_or_waits_for_what_is_held() {
        // The client says one thing and stops sending. The user can still decide, and the server gets it whole.
        let (rig, mut client, mut server) = tcp("half", OUT).await;
        client.write_all(b"\x01a\x09cut").await.unwrap();
        client.shutdown().await.unwrap();
        let (id, ..) = rig.held(1).await[0];
        rig.forward(id, b"A");
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), server.read_to_end(&mut got)).await.unwrap().unwrap();
        assert_eq!(got, b"\x01A\x09cut");
        assert_eq!(rig.note(), "edited, not all held");

        // The server resets the connection: there is nobody left to send to.
        let (rig, mut client, server) = tcp("reset", OUT).await;
        client.write_all(b"\x01a").await.unwrap();
        rig.held(1).await;
        server.set_zero_linger().unwrap();
        drop(server);
        rig.held(0).await;
    }

    #[tokio::test]
    async fn too_many_or_too_large_messages_are_passed_on_and_noted() {
        let (rig, mut client, mut server) = tcp("large", Rules { framing: Framing::U32, ..OUT }).await;
        let large = [&(MAX_SIZE as u32).to_be_bytes()[..], &vec![b'x'; MAX_SIZE as usize]].concat();
        let sent = large.clone();
        tokio::spawn(async move {
            client.write_all(&sent).await.unwrap();
            client.write_all(b"\0\0\0\x01a").await.unwrap();
            std::future::pending::<()>().await;
        });
        expect(&mut server, &large).await;
        assert_eq!(rig.held(1).await[0].2, b"a");
        assert_eq!(rig.note(), MISSED);

        let store = &rig.proxy.store;
        let (id, rec, _) = store.new_flow().unwrap();
        store.add(Flow { id, kind: "tcp".into(), ..Flow::default() });
        let switch = Switch::default();
        switch.send_replace(OUT);
        let gate = || {
            RULES.sync_scope(switch.clone(), || {
                Gate::new(store, &rig.proxy.messages, &store.get(id).unwrap(), rec.clone())
            })
        };
        let mut gates: Vec<_> = (0..MAX_WAITING).map(|_| gate()).collect();
        let kept = gates.iter_mut().filter_map(|g| g.offer(b"m".to_vec(), 0, Framing::Reads)).count();
        assert_eq!((kept, rig.proxy.messages.with(<[Message]>::len)), (1, MAX_WAITING));
        drop(gates);
        assert_eq!(rig.proxy.messages.with(<[Message]>::len), 1);
        let mut gates: Vec<_> = (0..20).map(|_| gate()).collect();
        gates.iter_mut().for_each(|g| drop(g.offer(vec![0; MAX_SIZE as usize], 0, Framing::Reads)));
        assert!(rig.proxy.messages.with(|w| w.iter().map(|m| m.data.len()).sum::<usize>()) <= MAX_BYTES);
    }

    #[tokio::test]
    async fn half_a_message_does_not_stop_the_app_for_good() {
        let (rig, mut client, mut server) = tcp("stuck", OUT).await;
        client.write_all(b"GET /").await.unwrap();
        let mut got = [0; 5];
        timeout(PATIENCE * 2, server.read_exact(&mut got)).await.expect("the bytes were kept").unwrap();
        assert_eq!((&got, rig.note().as_str()), (b"GET /", MISSED));
    }

    #[tokio::test]
    async fn datagrams_are_edited_in_both_directions() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rig = Rig::new("udp", Mode::Udp, server.local_addr().unwrap().port(), BOTH);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(rig.addr).await.unwrap();
        let mut buf = [0; 64];
        client.send(b"\x08\x01").await.unwrap();
        client.send(b"second").await.unwrap();
        let (id, from_client, body) = rig.held(1).await.remove(0);
        assert!(from_client && body == b"\x08\x01");
        rig.forward(id, b"\x08\x02");
        let (n, from) = timeout(Duration::from_secs(5), server.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"\x08\x02");
        // The next one waits, and the answer to the first can pass it.
        let second = rig.held(1).await.remove(0);
        server.send_to(b"answer", from).await.unwrap();
        let (id, from_client, _) = rig.held(2).await[1];
        assert!(!from_client);
        rig.forward(id, b"");
        assert_eq!(timeout(Duration::from_secs(5), client.recv(&mut buf)).await.unwrap().unwrap(), 0);
        rig.proxy.messages.answer(second.0, None);

        // Stopping the listener lets the rest go.
        server.send_to(b"last", from).await.unwrap();
        rig.held(1).await;
        rig.proxy.stop(rig.addr, true);
        let n = timeout(Duration::from_secs(5), client.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"last");
        assert_eq!((rig.recorded(true), rig.recorded(false)), (b"\x08\x02".to_vec(), b"last".to_vec()));
        assert_eq!(rig.note(), format!("{EDITED}, {DROPPED}"));
        let find = |m: &Message| m.rebuilt(&[0; MAX_DATAGRAM + 1], true);
        let (reply, _) = oneshot::channel();
        let (url, data) = ("udp://h:1".into(), Vec::new());
        let m = Message { id: 0, flow: 0, url, from_client: true, data, head: 0, framing: Framing::Reads, reply };
        assert!(find(&m).is_err());
    }

    #[tokio::test]
    async fn tls_messages_and_http_requests_are_edited_and_marked() {
        use tokio_rustls::{
            TlsAcceptor, TlsConnector,
            rustls::{
                ClientConfig, RootCertStore, ServerConfig,
                pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
            },
        };
        let own = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(own.signing_key.serialize_der().into());
        let config = ServerConfig::builder().with_no_client_auth().with_single_cert(vec![own.cert.der().clone()], key);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let rig = Rig::new("tls", Mode::Tls, port, OUT);
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(rig.proxy.ca.pem().as_bytes()).unwrap()).unwrap();
        let client =
            TlsConnector::from(Arc::new(ClientConfig::builder().with_root_certificates(roots).with_no_client_auth()));
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let connect = async { client.connect(name, TcpStream::connect(rig.addr).await.unwrap()).await.unwrap() };
        let acceptor = TlsAcceptor::from(Arc::new(config.unwrap()));
        let accept = async { acceptor.accept(listener.accept().await.unwrap().0).await.unwrap() };
        let (mut client, mut server) = tokio::join!(connect, accept);
        client.write_all(b"\x02\x08\x01").await.unwrap();
        client.flush().await.unwrap();
        let (id, ..) = rig.held(1).await[0];
        rig.forward(id, b"\x08\xac\x02");
        let mut got = [0; 4];
        timeout(Duration::from_secs(5), server.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!((&got, rig.note().as_str()), (b"\x03\x08\xac\x02", EDITED));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let rig = Rig::new("http", |_| Mode::Http, port, Rules::default());
        rig.proxy.intercept.lock().unwrap().on = true;
        let mut client = TcpStream::connect(rig.addr).await.unwrap();
        client.write_all(format!("GET http://127.0.0.1:{port}/a HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        while rig.proxy.intercept.lock().unwrap().held.is_empty() {
            sleep(Duration::from_millis(10)).await;
        }
        let held = rig.proxy.intercept.lock().unwrap().held.remove(0);
        held.reply.send(Some(b"GET /b HTTP/1.1\r\n\r\n".to_vec())).unwrap();
        let mut server = listener.accept().await.unwrap().0;
        expect(&mut server, b"GET /b HTTP/1.1\r\n\r\n").await;
        server.write_all(b"HTTP/1.1 204 No\r\n\r\n").await.unwrap();
        expect(&mut client, b"HTTP/1.1 204 No\r\n\r\n").await;
        assert_eq!(rig.note(), EDITED);
    }

    #[tokio::test]
    async fn switched_off_nothing_is_left_held() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let rig = Rig::new("off-held", |_| Mode::Http, port, Rules::default());
        rig.proxy.intercept.lock().unwrap().on = true;
        let mut client = TcpStream::connect(rig.addr).await.unwrap();
        let head = format!("POST http://127.0.0.1:{port}/ HTTP/1.1\r\nContent-Length: 2\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        // Switched off while the body is still on its way.
        sleep(Duration::from_millis(100)).await;
        rig.proxy.store.recording.send_replace(false);
        client.write_all(b"hi").await.unwrap();
        let server = timeout(Duration::from_secs(5), listener.accept()).await.expect("it is held");
        expect(&mut server.unwrap().0, b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi").await;
    }

    #[tokio::test]
    async fn switched_off_no_tls_is_taken_part_in() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        // Sends back what it gets, as it gets it.
        tokio::spawn(async move {
            loop {
                let (mut peer, _) = server.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = peer.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let start = b"\x16\x03\x01 not really TLS";

        let forwarder = Rig::new("off-tls", Mode::Tls, port, Rules::default());
        forwarder.proxy.store.recording.send_replace(false);
        let mut client = TcpStream::connect(forwarder.addr).await.unwrap();
        client.write_all(start).await.unwrap();
        expect(&mut client, start).await;

        // A tunnel that was open already.
        let proxy = Rig::new("off-tunnel", |_| Mode::Http, port, Rules::default());
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        expect(&mut client, b"HTTP/1.1 200 Connection established\r\n\r\n").await;
        proxy.proxy.store.recording.send_replace(false);
        client.write_all(start).await.unwrap();
        expect(&mut client, start).await;

        let transparent = Rig::new("off-transparent", Mode::Transparent, port, Rules::default());
        transparent.proxy.store.recording.send_replace(false);
        let roots = RootCertStore::empty();
        let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let name = ServerName::try_from("localhost").unwrap();
        let mut hello = Vec::new();
        ClientConnection::new(Arc::new(config), name).unwrap().write_tls(&mut hello).unwrap();
        let mut client = TcpStream::connect(transparent.addr).await.unwrap();
        client.write_all(&hello).await.unwrap();
        expect(&mut client, &hello).await;
    }

    #[tokio::test]
    async fn switching_off_ends_what_was_decrypted() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let rig = Rig::new("off-open", Mode::Tls, port, Rules::default());
        let tls = TlsAcceptor::from(rig.proxy.ca.server_config("localhost").unwrap());
        tokio::spawn(async move {
            let mut peer = tls.accept(server.accept().await.unwrap().0).await.unwrap();
            let ping = peer.read_u8().await.unwrap();
            peer.write_all(&[ping]).await.unwrap();
            peer.flush().await.unwrap();
            let _ = peer.read_u8().await;
        });
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(rig.proxy.ca.pem().as_bytes()).unwrap()).unwrap();
        let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let tcp = TcpStream::connect(rig.addr).await.unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = TlsConnector::from(Arc::new(config)).connect(name, tcp).await.unwrap();
        client.write_all(b"p").await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'p');
        rig.proxy.store.recording.send_replace(false);
        let end = timeout(Duration::from_secs(10), client.read_u8()).await;
        assert!(end.expect("the decrypted connection is still open").is_err());
    }
}
