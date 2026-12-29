//! Match and replace: rules that rewrite requests on their way to the server. They are kept with the project.
//!
//! Where a request ends is never left to a rule. The headers that say so cannot be touched, a request line or header
//! that a rule makes must be well formed, and the length of a changed body is counted again. A change that would not
//! be is left out, and the flow's note says which rule and why.

use std::{
    borrow::Cow,
    fs,
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use flate2::{Compression, read, write};
use regex_lite::{Regex, RegexBuilder};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufRead, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    time::timeout,
};

use crate::{
    ca,
    store::warn,
    wire::{Body, Head, MAX_HEAD, chunk_size, framing, line, relay},
};

const FILE: &str = "replace.json";
pub const MAX_RULES: usize = 100;
/// The longest thing a rule can match, or put in.
pub const MAX_TEXT: usize = 1000;
/// Memory a compiled expression may take.
const MAX_COMPILED: usize = 256 * 1024;
/// A larger body is streamed as it comes: it is not held in memory, so it is not rewritten.
const MAX_BODY: usize = 8 * 1024 * 1024;
/// What one rule may make: a short match with a long replacement grows fast.
const MAX_MADE: usize = 16 * 1024 * 1024;
/// For all the matching in one request. One search that runs on is not waited for much longer.
const MAX_TIME: Duration = Duration::from_secs(2);
/// A search cannot be stopped once begun, so only so many requests are rewritten at a time.
static WORKERS: Semaphore = Semaphore::const_new(16);
/// Headers that decide how the bytes after the head are read.
const FRAMING: [&str; 3] = ["content-length", "transfer-encoding", "upgrade"];

/// Words a flow's note gets.
pub const REWRITTEN: &str = "rewritten";
/// The path now sent is not in scope, though the one the app asked for was.
pub const LEFT_SCOPE: &str = "moved out of scope";

#[derive(Clone, Copy, PartialEq, Default, Debug)]
pub enum Part {
    Method,
    /// With the query.
    Path,
    #[default]
    Header,
    Body,
}

pub const PARTS: [(Part, &str); 4] =
    [(Part::Method, "Method"), (Part::Path, "Path"), (Part::Header, "Header"), (Part::Body, "Body")];

/// A new one is off: what is half typed must not touch requests.
#[derive(Clone, PartialEq, Default, Debug)]
pub struct Rule {
    pub on: bool,
    pub part: Part,
    pub regex: bool,
    /// Empty, for a header: `with` is a header to add.
    pub find: String,
    /// In a regex rule `$1` is the first group, and `$$` a dollar.
    pub with: String,
}

impl Rule {
    /// The expression to look for, or why the rule cannot be used.
    pub fn check(&self) -> Result<Regex, String> {
        if self.find.chars().count() > MAX_TEXT || self.with.chars().count() > MAX_TEXT {
            return Err(format!("Longer than {MAX_TEXT} characters."));
        }
        if self.find.is_empty() {
            match self.part {
                Part::Header if self.with.is_empty() => {
                    return Err("Write what to match, or a header to add as Name: value.".into());
                }
                Part::Header if !header(self.with.as_bytes()) => {
                    return Err("Cannot be added. Write Name: value. The length headers and Upgrade are fixed.".into());
                }
                Part::Header => {}
                _ => return Err("Write what to match.".into()),
            }
        }
        let pattern = if self.regex { self.find.clone() } else { regex_lite::escape(&self.find) };
        let built = RegexBuilder::new(&pattern).size_limit(MAX_COMPILED).build();
        built.map_err(|e| format!("This expression cannot be used: {e}."))
    }
}

/// The rules that are on and can be used, each with its number.
pub type Ready = Arc<[(usize, Rule, Regex)]>;

#[derive(Default)]
pub struct Replace {
    rules: Vec<Rule>,
    ready: Ready,
    /// Why the saved rules could not be read.
    pub problem: Option<String>,
}

impl Replace {
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn ready(&self) -> Ready {
        self.ready.clone()
    }

    pub fn set(&mut self, rules: Vec<Rule>) {
        let usable = rules.iter().enumerate().filter(|(_, r)| r.on);
        self.ready = usable.filter_map(|(i, r)| Some((i + 1, r.clone(), r.check().ok()?))).collect();
        self.rules = rules;
    }

    pub fn load(project: &Path) -> Replace {
        let (saved, mut problem) = match fs::read_to_string(project.join(FILE)) {
            Ok(saved) => (saved, None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (String::new(), None),
            Err(e) => (String::new(), Some(e.to_string())),
        };
        let parsed: Value = serde_json::from_str(&saved).unwrap_or_default();
        if !saved.is_empty() && !parsed.is_array() {
            problem = Some("it is not a list of rules".into());
        }
        let problem = problem.map(|why| format!("The rules in {FILE} could not be read: {why}."));
        problem.iter().for_each(warn);
        let rules = parsed.as_array().into_iter().flatten().take(MAX_RULES).filter_map(|rule| {
            let text = |key: &str| rule[key].as_str().map(str::to_string);
            Some(Rule {
                on: rule["on"].as_bool()?,
                part: PARTS.iter().find(|p| rule["in"] == p.1)?.0,
                regex: rule["regex"].as_bool()?,
                find: text("find")?,
                with: text("with")?,
            })
        });
        let mut all = Replace { problem, ..Replace::default() };
        all.set(rules.collect());
        all
    }

    pub fn save(&self, project: &Path) -> io::Result<()> {
        let rules: Vec<Value> = self
            .rules
            .iter()
            .map(|r| {
                let part = PARTS.iter().find(|p| p.0 == r.part).map_or("", |p| p.1);
                json!({"on": r.on, "in": part, "regex": r.regex, "find": r.find, "with": r.with})
            })
            .collect();
        ca::replace(&project.join(FILE), &Value::from(rules).to_string())
    }
}

/// A method or the name of a header.
fn token(word: &[u8]) -> bool {
    !word.is_empty() && word.iter().all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn frames(line: &[u8]) -> bool {
    let name = line.split(|&b| b == b':').next().unwrap_or_default().trim_ascii();
    FRAMING.iter().any(|f| name.eq_ignore_ascii_case(f.as_bytes()))
}

/// Whether a rule may make this header line.
fn header(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else { return false };
    let plain = |&b: &u8| b == b'\t' || (b >= b' ' && b != 0x7f);
    token(&line[..colon]) && !frames(line) && line[colon + 1..].iter().all(plain)
}

/// `data` with every match replaced. `None` when nothing matched. Bytes that are not text stay as they are, and no
/// match spans them.
fn substitute(re: &Regex, rule: &Rule, data: &[u8], until: Instant) -> Result<Option<Vec<u8>>, &'static str> {
    let (mut out, mut matched) = (Vec::new(), false);
    for chunk in data.utf8_chunks() {
        let (text, mut copied) = (chunk.valid(), 0);
        for found in re.captures_iter(text) {
            let Some(whole) = found.get(0) else { continue };
            // Each `$` may stand for as much as the whole match.
            let groups = if rule.regex { rule.with.matches('$').count() } else { 0 };
            if out.len() + rule.with.len() + groups * whole.len() > MAX_MADE {
                return Err("it makes too much");
            }
            if Instant::now() > until {
                return Err("it takes too long");
            }
            out.extend(&text.as_bytes()[copied..whole.start()]);
            if rule.regex {
                let mut made = String::new();
                found.expand(&rule.with, &mut made);
                out.extend(made.as_bytes());
            } else {
                out.extend(rule.with.as_bytes());
            }
            (copied, matched) = (whole.end(), true);
        }
        out.extend(&text.as_bytes()[copied..]);
        out.extend(chunk.invalid());
    }
    Ok(matched.then_some(out))
}

/// The head with the rules for its method, path and headers applied.
fn head_rules(rules: &[(usize, Rule, Regex)], head: &[u8], until: Instant, notes: &mut Vec<String>) -> Vec<u8> {
    let all = Head(head.to_vec());
    let mut lines: Vec<Vec<u8>> = all.lines().filter(|l| !l.is_empty()).map(<[u8]>::to_vec).collect();
    let before = lines.clone();
    for (n, rule, re) in rules {
        let mut refuse = |why: &str| notes.push(format!("rule {n} not applied: {why}"));
        match rule.part {
            Part::Body => {}
            // `check` has seen that it is a header that may be added.
            Part::Header if rule.find.is_empty() => lines.push(rule.with.clone().into_bytes()),
            Part::Header => {
                let mut i = 1;
                while i < lines.len() {
                    match substitute(re, rule, &lines[i], until) {
                        Err(why) => refuse(why),
                        Ok(None) => {}
                        Ok(Some(new)) if new == lines[i] => {}
                        Ok(Some(_)) if frames(&lines[i]) => refuse("it would change how the request is framed"),
                        Ok(Some(new)) if new.trim_ascii().is_empty() => {
                            lines.remove(i);
                            continue;
                        }
                        Ok(Some(new)) if header(&new) => lines[i] = new,
                        Ok(Some(_)) => refuse("it does not make a header that may be sent"),
                    }
                    i += 1;
                }
            }
            Part::Method | Part::Path => {
                let mut words: Vec<&[u8]> = lines.first().map_or(Vec::new(), |l| l.split(|&b| b == b' ').collect());
                if words.len() != 3 {
                    refuse("the request line is unusual");
                    continue;
                }
                let at = usize::from(rule.part == Part::Path);
                match substitute(re, rule, words[at], until) {
                    Err(why) => refuse(why),
                    Ok(None) => {}
                    Ok(Some(new)) => {
                        let fine = match rule.part {
                            // After CONNECT the bytes are a tunnel, not requests.
                            Part::Method => token(&new) && new != b"CONNECT",
                            _ => (new == b"*" || new.starts_with(b"/")) && new.iter().all(|&b| b > b' ' && b != 0x7f),
                        };
                        if fine {
                            words[at] = &new;
                            let joined = words.join(&b' ');
                            lines[0] = joined;
                        } else if rule.part == Part::Method {
                            refuse("it does not make a method");
                        } else {
                            refuse("it does not make a path that may be sent");
                        }
                    }
                }
            }
        }
    }
    notes.dedup();
    if lines == before {
        return head.to_vec();
    }
    let mut out = lines.join(&b"\r\n"[..]);
    out.extend(b"\r\n\r\n");
    if out.len() > MAX_HEAD {
        notes.push("head left as it was: over 64 KB when rewritten".into());
        return head.to_vec();
    }
    out
}

fn unpack(encoding: &str, data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let reader: Box<dyn Read + '_> = match encoding {
        "deflate" => Box::new(read::ZlibDecoder::new(data)),
        _ => Box::new(read::MultiGzDecoder::new(data)),
    };
    let mut out = Vec::new();
    let read = reader.take(MAX_BODY as u64 + 1).read_to_end(&mut out);
    read.map_err(|_| "body left as it was: it did not unpack")?;
    if out.len() > MAX_BODY {
        return Err("body left as it was: over 8 MB unpacked");
    }
    Ok(out)
}

fn pack(encoding: &str, data: &[u8]) -> io::Result<Vec<u8>> {
    if encoding == "deflate" {
        let mut packed = write::ZlibEncoder::new(Vec::new(), Compression::default());
        packed.write_all(data)?;
        packed.finish()
    } else {
        let mut packed = write::GzEncoder::new(Vec::new(), Compression::default());
        packed.write_all(data)?;
        packed.finish()
    }
}

/// The body rewritten: unpacked as `encoding` says, and packed again. `None` when it stays as it is.
fn body_rules(
    rules: &[(usize, Rule, Regex)],
    encoding: &str,
    data: &[u8],
    until: Instant,
    notes: &mut Vec<String>,
) -> Option<Vec<u8>> {
    if data.is_empty() {
        return None;
    }
    let packed = !matches!(encoding, "" | "identity");
    let plain = match encoding {
        "" | "identity" => Cow::Borrowed(data),
        "gzip" | "x-gzip" | "deflate" => match unpack(encoding, data) {
            Ok(plain) => Cow::Owned(plain),
            Err(why) => {
                notes.push(why.into());
                return None;
            }
        },
        _ => {
            notes.push("body left as it was: only gzip and deflate can be rewritten".into());
            return None;
        }
    };
    let mut now = plain.to_vec();
    for (n, rule, re) in rules.iter().filter(|r| r.1.part == Part::Body) {
        match substitute(re, rule, &now, until) {
            Ok(Some(new)) => now = new,
            Ok(None) => {}
            Err(why) => notes.push(format!("rule {n} not applied: {why}")),
        }
    }
    if now == *plain {
        return None;
    }
    if !packed {
        return Some(now);
    }
    pack(encoding, &now).map_err(|e| notes.push(format!("body left as it was: {e}"))).ok()
}

/// A body read whole: as it came, what it carries, and the lines after its last chunk.
struct Whole {
    raw: Vec<u8>,
    data: Vec<u8>,
    trailers: Vec<u8>,
}

/// `Err` holds what was read of a body that is too large to keep, or whose chunks are not as they should be. The
/// rest is then streamed after it.
async fn take<R: AsyncBufRead + Unpin>(r: &mut R, body: Body) -> io::Result<Result<Whole, Vec<u8>>> {
    let (mut raw, mut data, mut trailers) = (Vec::new(), Vec::new(), Vec::new());
    if let Body::Len(_) = body {
        relay(r, &mut raw, body, None).await?;
        data.clone_from(&raw);
        return Ok(Ok(Whole { raw, data, trailers }));
    }
    loop {
        let size = chunk_size(&line(r, &mut raw, None).await?);
        // Chunks of one byte each take far more room than what they carry.
        let Some(size) = size.filter(|&n| n <= (MAX_BODY - data.len()) as u64 && raw.len() <= 2 * MAX_BODY) else {
            return Ok(Err(raw));
        };
        if size == 0 {
            break;
        }
        let start = raw.len();
        relay(r, &mut raw, Body::Len(size), None).await?;
        data.extend_from_slice(&raw[start..]);
        if line(r, &mut raw, None).await? != b"\r\n" {
            return Ok(Err(raw));
        }
    }
    loop {
        let trailer = line(r, &mut raw, None).await?;
        if !trailer.ends_with(b"\r\n") || raw.len() > 2 * MAX_BODY {
            return Ok(Err(raw));
        }
        trailers.extend(&trailer);
        if trailer == b"\r\n" {
            return Ok(Ok(Whole { raw, data, trailers }));
        }
    }
}

fn chunked(data: &[u8], trailers: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + trailers.len() + 32);
    // A chunk of no length is the end: an empty body has no other.
    if !data.is_empty() {
        out.extend(format!("{:x}\r\n", data.len()).as_bytes());
        out.extend(data);
        out.extend(b"\r\n");
    }
    out.extend(b"0\r\n");
    out.extend(trailers);
    out
}

/// The head with its Content-Length saying `n`.
fn with_length(head: &[u8], n: usize) -> Vec<u8> {
    head.split_inclusive(|&b| b == b'\n')
        .flat_map(|line| match line.iter().position(|&b| b == b':') {
            Some(colon) if line[..colon].eq_ignore_ascii_case(b"content-length") => {
                [&line[..colon], format!(": {n}\r\n").as_bytes()].concat()
            }
            _ => line.to_vec(),
        })
        .collect()
}

async fn go_on<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    w.flush().await
}

pub struct Rewritten {
    /// The head, with the body after it if that was read here.
    pub request: Vec<u8>,
    /// What is still to be relayed from the client. Its first bytes, already taken, are `ahead`.
    pub body: Body,
    pub ahead: Vec<u8>,
    /// The method and path now sent, if a rule changed them.
    pub line: Option<(String, String)>,
    pub changed: bool,
    /// What was left as it was, and why.
    pub notes: Vec<String>,
}

/// Applies the rules to a request whose head, framed as `body`, was just read from `r`. `w` leads back to the client.
/// `on` says whether the proxy still is, which is asked once the body is in.
pub async fn request<R, W>(
    rules: Ready,
    head: Vec<u8>,
    body: Body,
    upgrade: bool,
    r: &mut R,
    w: &mut W,
    on: impl Fn() -> bool,
) -> io::Result<Rewritten>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let expects = |head: &[u8]| Head(head.to_vec()).has_token("expect", "100-continue");
    let waits = body != Body::None && expects(&head);
    let mut told = false;
    let (mut whole, mut ahead, mut notes) = (None::<Whole>, Vec::new(), Vec::new());
    // After an upgrade the bytes are no longer a body.
    if !upgrade && rules.iter().any(|r| r.1.part == Part::Body) {
        match body {
            Body::Len(n) if n > MAX_BODY as u64 => notes.push("body left as it was: over 8 MB".into()),
            Body::Len(1..) | Body::Chunked => {
                if waits {
                    go_on(w).await?;
                    told = true;
                }
                match take(r, body).await? {
                    Ok(read) => whole = Some(read),
                    Err(read) => {
                        ahead = read;
                        notes.push("body left as it was: over 8 MB or oddly chunked".into());
                    }
                }
            }
            _ => {}
        }
    }
    // The body may have been long in coming: the proxy may be off by now.
    let rules = if on() { rules } else { Arc::from([]) };
    let encoding = Head(head.clone()).values("content-encoding").join(",").to_ascii_lowercase();
    // Away from the other connections: a slow expression holds up only this request, and not for ever.
    let data = whole.as_mut().map(|w| std::mem::take(&mut w.data));
    let asked = head.clone();
    let work = async {
        let permit = WORKERS.acquire().await;
        let rewrite = move || {
            let _busy = permit;
            let (until, mut notes) = (Instant::now() + MAX_TIME, Vec::new());
            let new = head_rules(&rules, &asked, until, &mut notes);
            let made = data.and_then(|data| body_rules(&rules, &encoding, &data, until, &mut notes));
            (new, made, notes)
        };
        tokio::task::spawn_blocking(rewrite).await
    };
    let (mut new, mut made) = match timeout(MAX_TIME + Duration::from_secs(1), work).await {
        Ok(done) => {
            let (new, made, more) = done.map_err(io::Error::other)?;
            notes.extend(more);
            (new, made)
        }
        Err(_) => {
            notes.push("not rewritten: the rules took too long".into());
            (head.clone(), None)
        }
    };

    let mut framed = body;
    if let (Some(made), Body::Len(_)) = (&made, body) {
        new = with_length(&new, made.len());
        framed = Body::Len(made.len() as u64);
    }
    // The last word: one request, that ends where we say it does.
    if framing(&Head(new.clone()), None) != (framed, false) {
        (new, made) = (head.clone(), None);
        notes.push("not rewritten: it would not be framed right".into());
    }
    // The client waits to be told to go on, and the server is no longer asked to say so.
    if waits && !told && !expects(&new) {
        go_on(w).await?;
    }
    let changed = new != head || made.is_some();
    let first = |head: &[u8]| {
        let head = Head(head.to_vec());
        (head.method(), head.target())
    };
    let line = Some(first(&new)).filter(|now| *now != first(&head));
    let (left, rest) = match whole {
        Some(whole) => {
            let rest = match made {
                Some(made) if body == Body::Chunked => chunked(&made, &whole.trailers),
                Some(made) => made,
                None => whole.raw,
            };
            (Body::None, rest)
        }
        None => (body, Vec::new()),
    };
    new.extend(rest);
    Ok(Rewritten { request: new, body: left, ahead, line, changed, notes })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::{
        io::{AsyncReadExt, BufReader},
        net::{TcpListener, TcpStream},
        sync::mpsc,
        time::timeout,
    };

    use super::*;
    use crate::{
        ca::Ca,
        proxy::{Mode, Proxy},
        store::{Store, joined},
        wire::read_head,
    };

    fn rule(part: Part, regex: bool, find: &str, with: &str) -> Rule {
        Rule { on: true, part, regex, find: find.into(), with: with.into() }
    }

    /// A server that keeps each request as it read it, going by the framing as any server would.
    async fn server() -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (peer, _) = listener.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut peer = BufReader::new(peer);
                    while let Ok(Some(head)) = read_head(&mut peer).await {
                        let (body, odd) = framing(&head, None);
                        assert!(!odd, "{:?}", String::from_utf8_lossy(&head.0));
                        let mut request = head.0.clone();
                        relay(&mut peer, &mut request, body, None).await.unwrap();
                        tx.send(request).unwrap();
                        let mut answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n".to_string();
                        if head.method() != "HEAD" {
                            answer += "ok";
                        }
                        peer.write_all(answer.as_bytes()).await.unwrap();
                    }
                });
            }
        });
        (at, rx)
    }

    /// One request and its answer, on a connection that stays.
    async fn send(client: &mut BufReader<TcpStream>, request: &[u8]) {
        client.write_all(request).await.unwrap();
        let head = read_head(client).await.unwrap().unwrap();
        let mut body = Vec::new();
        relay(client, &mut body, framing(&head, Some("GET")).0, None).await.unwrap();
        assert_eq!((head.status(), body.as_slice()), (200, b"ok".as_slice()));
    }

    struct Rig {
        proxy: Arc<Proxy>,
        dir: std::path::PathBuf,
        at: SocketAddr,
        got: mpsc::UnboundedReceiver<Vec<u8>>,
        client: BufReader<TcpStream>,
    }

    impl Rig {
        async fn new(name: &str) -> Rig {
            let dir = std::env::temp_dir().join(format!("sharkhook-replace-{name}-{}", std::process::id()));
            let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
            let (at, got) = server().await;
            let listening = proxy.listen("127.0.0.1:0", Mode::Http).unwrap();
            let client = BufReader::new(TcpStream::connect(listening).await.unwrap());
            Rig { proxy, dir, at, got, client }
        }

        fn rules(&self, rules: Vec<Rule>) {
            self.proxy.replace.lock().unwrap().set(rules);
        }

        /// `POST path`, as a client sends it to a proxy, and as the server should get it.
        fn post(&self, path: &str, rest: &str) -> (Vec<u8>, Vec<u8>) {
            let at = self.at;
            let head = format!("Host: {at}\r\n{rest}");
            (
                format!("POST http://{at}{path} HTTP/1.1\r\n{head}").into_bytes(),
                format!("POST {path} HTTP/1.1\r\n{head}").into_bytes(),
            )
        }

        /// Sends, and returns what reached the server.
        async fn through(&mut self, request: &[u8]) -> Vec<u8> {
            send(&mut self.client, request).await;
            self.got.recv().await.unwrap()
        }

        /// The note of the newest flow, and what was recorded as sent.
        fn recorded(&self) -> (String, Vec<u8>) {
            let flow = self.proxy.store.flows().last().cloned().unwrap();
            (flow.note, joined(&self.proxy.store.chunks(flow.id).unwrap(), true))
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn text(bytes: &[u8]) -> Cow<'_, str> {
        String::from_utf8_lossy(bytes)
    }

    #[tokio::test]
    async fn every_part_is_rewritten_and_framed_again() {
        let mut rig = Rig::new("parts").await;
        let at = rig.at;
        let rules = vec![
            rule(Part::Method, false, "PUT", "PATCH"),
            rule(Part::Path, false, "/v1/", "/v2/"),
            rule(Part::Header, false, "User-Agent: app", "User-Agent: tested"),
            rule(Part::Header, true, "(?i)^x-secret:.*", ""),
            rule(Part::Header, false, "", "X-Added: yes"),
            rule(Part::Body, true, r#""quantity":(\d+)"#, r#""quantity":${1}00"#),
            Rule { on: false, ..rule(Part::Body, false, "keep", "lost") },
        ];
        rig.rules(rules.clone());
        let request = format!(
            "PUT http://{at}/v1/items?n=1 HTTP/1.1\r\nHost: {at}\r\nUser-Agent: app\r\nX-Secret: 1\r\n\
             Content-Length: 19\r\n\r\n{{\"quantity\":2,keep}}"
        );
        let sent = format!(
            "PATCH /v2/items?n=1 HTTP/1.1\r\nHost: {at}\r\nUser-Agent: tested\r\nContent-Length: 21\r\n\
             X-Added: yes\r\n\r\n{{\"quantity\":200,keep}}"
        );
        assert_eq!(text(&rig.through(request.as_bytes()).await), sent);
        assert_eq!(rig.recorded(), (REWRITTEN.into(), sent.into_bytes()));
        assert_eq!(rig.proxy.store.flows()[0].path, "/v2/items?n=1");

        // Chunks become one, and what follows the last one stays. The same connection is still in step.
        let chunks = "8\r\n{\"quanti\r\n6;x=1\r\nty\":5}\r\n0\r\nX-Sum: 1\r\n\r\n";
        let (request, _) = rig.post("/a", &format!("Transfer-Encoding: chunked\r\n\r\n{chunks}"));
        let made = "10\r\n{\"quantity\":500}\r\n0\r\nX-Sum: 1\r\n\r\n";
        let (_, sent) = rig.post("/a", &format!("Transfer-Encoding: chunked\r\nX-Added: yes\r\n\r\n{made}"));
        assert_eq!(text(&rig.through(&request).await), text(&sent));
        assert_eq!(rig.recorded(), (REWRITTEN.into(), sent));

        // A compressed body is unpacked, rewritten and packed again.
        for encoding in ["gzip", "deflate"] {
            let packed = pack(encoding, b"{\"quantity\":7}").unwrap();
            let head = format!("Content-Encoding: {encoding}\r\nContent-Length: {}\r\n\r\n", packed.len());
            let (mut request, _) = rig.post("/z", &head);
            request.extend(&packed);
            let got = rig.through(&request).await;
            let split = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            assert_eq!(unpack(encoding, &got[split..]).unwrap(), b"{\"quantity\":700}");
            let length = format!("Content-Length: {}\r\n", got.len() - split);
            assert!(text(&got[..split]).contains(&length), "{}", text(&got));
        }

        // What cannot be unpacked stays as it is, and the flow says so.
        let (request, _) = rig.post("/br", "Content-Encoding: br\r\nContent-Length: 12\r\n\r\n\"quantity\":1");
        assert!(rig.through(&request).await.ends_with(b"\r\n\r\n\"quantity\":1"));
        assert!(rig.recorded().0.starts_with("rewritten, body left as it was: only gzip"));

        // Bytes that are not text stay.
        let (mut request, _) = rig.post("/bin", "Content-Length: 16\r\n\r\n");
        request.extend(b"\xff\"quantity\":3\xfe\x00\x80");
        assert!(rig.through(&request).await.ends_with(b"\r\n\r\n\xff\"quantity\":300\xfe\x00\x80"));

        // Switched off while a body is still coming in: it goes as it came.
        let (mut request, sent) = rig.post("/v1/slow", "User-Agent: app\r\nContent-Length: 12\r\n\r\n");
        request.extend(b"\"quant");
        rig.client.write_all(&request).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        rig.proxy.store.recording.send_replace(false);
        assert_eq!(text(&rig.through(b"ity\":1").await), format!("{}\"quantity\":1", text(&sent)));
        rig.proxy.store.recording.send_replace(true);

        // All off: byte for byte.
        rig.rules(rules.iter().map(|r| Rule { on: false, ..r.clone() }).collect());
        let (request, sent) = rig.post("/v1/x", "User-Agent: app\r\nContent-Length: 12\r\n\r\n\"quantity\":1");
        assert_eq!(text(&rig.through(&request).await), text(&sent));
        assert_eq!(rig.recorded(), (String::new(), sent.clone()));

        // Out of scope, or with the proxy off: untouched as well.
        rig.rules(rules);
        rig.proxy.scope.lock().unwrap().set("elsewhere.test");
        assert_eq!(text(&rig.through(&request).await), text(&sent));
        rig.proxy.scope.lock().unwrap().set("");
        rig.proxy.store.recording.send_replace(false);
        assert_eq!(text(&rig.through(&request).await), text(&sent));
        rig.proxy.store.recording.send_replace(true);

        // A path that a rule takes out of scope is still recorded, and says where it went.
        {
            let mut scope = rig.proxy.scope.lock().unwrap();
            scope.set("127.0.0.1/v1/");
            scope.record_only = true;
        }
        assert!(rig.through(&request).await.starts_with(b"POST /v2/x "));
        assert_eq!(rig.recorded().0, "rewritten, moved out of scope");
    }

    #[tokio::test]
    async fn what_cannot_be_sent_is_left_as_it_was() {
        let mut rig = Rig::new("refused").await;
        rig.rules(vec![
            rule(Part::Header, false, "X-A: 1", "Content-Length: 99"),
            rule(Part::Header, false, "X-A: 1", "Transfer-Encoding: chunked"),
            rule(Part::Header, true, "(?i)^content-length:.*", ""),
            rule(Part::Header, false, "X-A: 1", "no colon"),
            rule(Part::Path, false, "/x", "/x HTTP/1.1"),
            rule(Part::Method, false, "POST", "CONNECT"),
            rule(Part::Method, false, "POST", "GET / HTTP/1.1"),
        ]);
        let (request, sent) = rig.post("/x", "X-A: 1\r\nContent-Length: 2\r\n\r\nhi");
        assert_eq!(text(&rig.through(&request).await), text(&sent));
        let note = rig.recorded().0;
        assert!((1..=7).all(|n| note.contains(&format!("rule {n} not applied"))), "{note}");
        assert!(!note.contains(REWRITTEN), "{note}");

        // Nothing that could end a line, or the head, can be added.
        for with in ["X: a\r\n\r\nGET /other HTTP/1.1", "X: a\nY: b", "Content-Length: 0", "Upgrade: h2c", " X: a", "X"]
        {
            assert!(rule(Part::Header, false, "", with).check().is_err(), "{with:?}");
        }
        assert!(rule(Part::Body, true, "(", "").check().is_err());
        assert!(rule(Part::Body, true, "a{1000}{1000}", "").check().is_err());
        assert!(rule(Part::Body, false, &"a".repeat(MAX_TEXT + 1), "").check().is_err());
        assert!(rule(Part::Body, false, "", "x").check().is_err());

        // A short match with a long replacement cannot take all the memory.
        let grows = rule(Part::Body, true, "a+", &"$0".repeat(500));
        let until = Instant::now() + MAX_TIME;
        let made = substitute(&grows.check().unwrap(), &grows, &vec![b'a'; 100_000], until);
        assert_eq!(made, Err("it makes too much"));
    }

    #[tokio::test]
    async fn large_bodies_are_streamed_whole_and_a_changed_method_closes_the_connection() {
        let mut rig = Rig::new("large").await;
        rig.rules(vec![rule(Part::Body, false, "a", "bb"), rule(Part::Path, false, "/big", "/large")]);
        let body = "a".repeat(MAX_BODY + 1);
        let (request, _) = rig.post("/big", &format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        let (_, sent) = rig.post("/large", &format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        assert!(rig.through(&request).await == sent);
        assert!(rig.recorded().0.ends_with("over 8 MB"), "{}", rig.recorded().0);

        // Chunked, the size shows only on the way: what was already read is sent first.
        let chunk = format!("100000\r\n{}\r\n", "a".repeat(1 << 20));
        let chunks = format!("Transfer-Encoding: chunked\r\n\r\n{}0\r\n\r\n", chunk.repeat(9));
        let (request, _) = rig.post("/big", &chunks);
        let (_, sent) = rig.post("/large", &chunks);
        assert!(rig.through(&request).await == sent);
        assert!(rig.recorded().0.contains("over 8 MB"), "{}", rig.recorded().0);

        // The connection is still in step. An empty result is a body of no length, in both framings.
        rig.rules(vec![rule(Part::Body, true, "a+", "")]);
        let (request, _) = rig.post("/e", "Content-Length: 3\r\n\r\naaa");
        assert!(rig.through(&request).await.ends_with(b"Content-Length: 0\r\n\r\n"));
        let (request, _) = rig.post("/e", "Transfer-Encoding: chunked\r\n\r\n3\r\naaa\r\n0\r\n\r\n");
        assert!(rig.through(&request).await.ends_with(b"chunked\r\n\r\n0\r\n\r\n"));

        // The app asked for a body and gets an answer without one: the connection must not be used again.
        rig.rules(vec![rule(Part::Method, false, "GET", "HEAD")]);
        let at = rig.at;
        let request = format!("GET http://{at}/ HTTP/1.1\r\nHost: {at}\r\n\r\n");
        rig.client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        timeout(Duration::from_secs(5), rig.client.read_to_string(&mut answer)).await.unwrap().unwrap();
        assert!(answer.ends_with("Content-Length: 2\r\n\r\n"), "{answer}");
        assert!(rig.got.recv().await.unwrap().starts_with(b"HEAD / "));
    }

    #[tokio::test]
    async fn a_held_request_shows_what_will_be_sent() {
        let mut rig = Rig::new("held").await;
        rig.rules(vec![rule(Part::Body, false, "old", "newer")]);
        rig.proxy.intercept.lock().unwrap().on = true;
        let (request, _) = rig.post("/h", "Expect: 100-continue\r\nContent-Length: 3\r\n\r\nold");
        let (_, sent) = rig.post("/h", "Expect: 100-continue\r\nContent-Length: 5\r\n\r\nnewer");
        rig.client.write_all(&request).await.unwrap();
        // Told once to go on, though both the rules and the holding need the body.
        assert_eq!(read_head(&mut rig.client).await.unwrap().unwrap().status(), 100);
        let held = loop {
            if let Some(held) = rig.proxy.intercept.lock().unwrap().held.pop() {
                break held;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(text(&held.request), text(&sent));
        held.reply.send(Some(held.request)).unwrap();
        let answer = read_head(&mut rig.client).await.unwrap().unwrap();
        assert_eq!(answer.status(), 200);
        rig.client.read_exact(&mut [0; 2]).await.unwrap();
        assert_eq!(text(&rig.got.recv().await.unwrap()), text(&sent));
        assert_eq!(rig.recorded(), (REWRITTEN.into(), sent));
    }

    /// The request that opens a WebSocket is one like any other. What is said on it afterwards is left alone.
    #[tokio::test]
    async fn a_websocket_handshake_is_rewritten_and_its_messages_are_not() {
        let rig = Rig::new("socket").await;
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = server.local_addr().unwrap();
        let (tx, mut got) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut peer = BufReader::new(server.accept().await.unwrap().0);
            tx.send(read_head(&mut peer).await.unwrap().unwrap().0).unwrap();
            let head = "HTTP/1.1 101 Go\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
            peer.write_all(head.as_bytes()).await.unwrap();
            let (mut r, mut w) = peer.get_mut().split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        rig.rules(vec![
            rule(Part::Path, false, "/v1/", "/v2/"),
            rule(Part::Header, false, "", "X-Added: yes"),
            rule(Part::Header, true, "(?i)^upgrade:.*", ""),
            rule(Part::Body, false, "old", "newer"),
        ]);
        let listening = rig.proxy.http_addr().unwrap();
        let mut client = BufReader::new(TcpStream::connect(listening).await.unwrap());
        let ask = format!("GET ws://{at}/v1/live HTTP/1.1\r\nHost: {at}\r\nUpgrade: websocket\r\n\r\n");
        client.write_all(ask.as_bytes()).await.unwrap();
        assert_eq!(read_head(&mut client).await.unwrap().unwrap().status(), 101);
        let sent = format!("GET /v2/live HTTP/1.1\r\nHost: {at}\r\nUpgrade: websocket\r\nX-Added: yes\r\n\r\n");
        assert_eq!(text(&got.recv().await.unwrap()), sent);
        client.write_all(b"\x81\x03old").await.unwrap();
        let mut echo = [0; 5];
        timeout(Duration::from_secs(5), client.read_exact(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo, b"\x81\x03old");
        let flow = rig.proxy.store.flows()[0].clone();
        assert!(flow.is_websocket() && flow.path == "/v2/live", "{}", flow.note);
        assert!(flow.note.starts_with("rewritten, rule 3 not applied") && flow.note.ends_with("WebSocket"));
        assert_eq!(text(&rig.proxy.store.request(flow.id).unwrap()), sent);
    }

    /// One search can run for minutes. The request does not wait for it.
    #[test]
    fn a_search_that_runs_on_is_given_up() {
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let mut rig = Rig::new("slow").await;
            let slow = rule(Part::Body, true, "x.{4000}y", "");
            assert!(slow.check().is_ok());
            rig.rules(vec![slow, rule(Part::Header, false, "", "X-Added: yes")]);
            let body = "x".repeat(1 << 20);
            let (request, sent) = rig.post("/slow", &format!("Content-Length: {}\r\n\r\n{body}", body.len()));
            let got = timeout(Duration::from_secs(20), rig.through(&request)).await.unwrap();
            assert!(got == sent, "it goes as it came");
            assert_eq!(rig.recorded().0, "not rewritten: the rules took too long");
        });
        // Not waiting for the search, which goes on.
        runtime.shutdown_background();
    }

    #[test]
    fn rules_are_kept_with_the_project() {
        let dir = std::env::temp_dir().join(format!("sharkhook-rules-{}", std::process::id()));
        crate::store::private_dir(&dir).unwrap();
        let mut all = Replace::default();
        all.set(vec![
            Rule { on: false, ..rule(Part::Path, true, "a\t(\"b\")", "$1\\n") },
            rule(Part::Body, false, "é", ""),
            rule(Part::Method, true, "(", ""),
        ]);
        all.save(&dir).unwrap();
        let again = Replace::load(&dir);
        assert!(again.problem.is_none() && !Rule::default().on);
        // No file is no problem. One that cannot be read is said, and not taken for none.
        fs::remove_file(dir.join(FILE)).unwrap();
        assert!(Replace::load(&dir).problem.is_none());
        fs::create_dir(dir.join(FILE)).unwrap();
        assert!(Replace::load(&dir).problem.unwrap().contains(FILE));
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(again.rules(), all.rules());
        // Only what is on and can be used runs, under the number it is listed by.
        assert_eq!(again.ready().iter().map(|r| r.0).collect::<Vec<_>>(), [2]);
    }
}
