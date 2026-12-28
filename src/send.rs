//! Sends a request as given and reads the answer, without adding it to the flows. Repeater, Intruder, the command
//! line and MCP all go through here.

use std::{
    io,
    net::IpAddr,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    time::timeout,
};

use crate::{
    decode,
    proxy::{Io, Proxy, Target, authority},
    store::{Flow, clean},
    wire::{Body, Head, bad, chunk_size, framing, read_head, relay},
};

/// Most of an answer that is kept.
pub const MAX_ANSWER: u64 = 8 * 1024 * 1024;
/// How long one request may take, unless asked otherwise.
pub const WAIT: Duration = Duration::from_secs(30);

#[derive(Clone, Default)]
pub struct Answer {
    /// Head and body, byte for byte. Interim heads such as 100 Continue are left out.
    pub bytes: Vec<u8>,
    pub status: u16,
    pub millis: u64,
    /// The body was cut at the limit, or did not end in time.
    pub cut: bool,
}

/// A connection kept open between requests to one server.
pub type Kept = Option<(Target, BufReader<Io>)>;

/// `https://host:port`, `http://host`, or `host:port`, where 443 and 8443 mean TLS. A path is ignored.
pub fn target(address: &str) -> io::Result<Target> {
    let address = address.trim();
    let (tls, rest) = match address.split_once("://") {
        Some(("https", rest)) => (Some(true), rest),
        Some(("http", rest)) => (Some(false), rest),
        Some(_) => return Err(bad("the address must start with http:// or https://")),
        None => (None, address),
    };
    let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = authority(rest, 0)?;
    let tls = tls.unwrap_or(matches!(port, 443 | 8443));
    let port = match port {
        0 if tls => 443,
        0 => 80,
        p => p,
    };
    Ok(Target { host, port, tls, ip: None })
}

/// The address of a target, as `target` reads it.
pub fn address(t: &Target) -> String {
    let kind = if t.tls { "https" } else { "http" };
    let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() };
    format!("{kind}://{host}:{}", t.port)
}

pub fn target_of(flow: &Flow) -> Target {
    Target { host: flow.host.clone(), port: flow.port, tls: flow.kind == "https", ip: None }
}

/// Text for an editor, with plain line ends: only for requests that are text and that it can show smoothly.
pub fn editable(request: &[u8]) -> Option<String> {
    if request.len() > 256 * 1024 {
        return None;
    }
    std::str::from_utf8(request).ok().map(|s| s.replace("\r\n", "\n"))
}

/// Editor text back to bytes. Untouched text sends the captured bytes exactly. With no `original`, the text is all
/// there is.
pub fn wire_bytes(edit: &str, original: &[u8], fix_length: bool) -> Vec<u8> {
    if editable(original).as_deref() == Some(edit) && !original.is_empty() {
        return original.to_vec();
    }
    let (head, body) = edit.split_once("\n\n").unwrap_or((edit.trim_end(), ""));
    let original_head = original.windows(4).position(|w| w == b"\r\n\r\n").map_or(original.len(), |i| i + 4);
    let original_body = &original[original_head..];
    let body = if editable(original_body).as_deref() == Some(body) {
        // Only the head was edited. The body may mix line ends.
        String::from_utf8_lossy(original_body).into_owned()
    } else if original_body.windows(2).any(|w| w == b"\r\n") {
        body.replace('\n', "\r\n")
    } else {
        body.to_string()
    };
    let has_length =
        head.lines().any(|l| l.split_once(':').is_some_and(|h| h.0.eq_ignore_ascii_case("content-length")));
    let chunked = head.to_ascii_lowercase().contains("transfer-encoding:");
    let mut out = String::new();
    for line in head.lines() {
        match line.split_once(':') {
            Some((name, _)) if fix_length && name.eq_ignore_ascii_case("content-length") => {
                out.push_str(&format!("{name}: {}", body.len()));
            }
            _ => out.push_str(line),
        }
        out.push_str("\r\n");
    }
    // A body typed into a request that had none still has to be announced.
    if fix_length && !has_length && !chunked && !body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    out.push_str(&body);
    out.into_bytes()
}

/// A request or an answer as people read it: the head as sent, the body unpacked, plain line ends.
pub fn readable(message: &[u8]) -> String {
    let (head, body) = decode::unpacked(message);
    let mut out = String::from_utf8_lossy(head).replace("\r\n", "\n");
    match decode::text(&body) {
        Some(text) => out.push_str(&text.replace("\r\n", "\n")),
        None => out.push_str(&format!("({} bytes of binary data)", body.len())),
    }
    out
}

/// The request as a `curl` command for bash. Headers that curl writes itself are left out.
pub fn curl(target: &Target, request: &[u8]) -> String {
    let (head, body) = decode::unpacked(request);
    let head = String::from_utf8_lossy(head);
    // Each kind of single quote goes into double quotes of its own. PowerShell reads curly ones as quotes too, and so
    // a line pasted there by mistake still runs nothing out of the request.
    let quoted = |s: &str| {
        let mut out = String::from("'");
        for c in s.chars() {
            match c {
                '\'' | '\u{2018}'..='\u{201B}' => out.push_str(&format!("'\"{c}\"'")),
                _ => out.push(c),
            }
        }
        out + "'"
    };
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default();
    let path = first.next().unwrap_or("/");
    let mut base = address(target);
    if target.port == if target.tls { 443 } else { 80 } {
        base.truncate(base.rfind(':').unwrap_or(base.len()));
    }
    // -X HEAD would wait for a body that never comes.
    let how = if method == "HEAD" { "-I".to_string() } else { format!("-X {}", quoted(method)) };
    // As written: no patterns out of [ ] and { }, and no tidying of /../ in the path.
    let mut out = format!("curl -g --path-as-is {how} {}", quoted(&format!("{base}{path}")));
    // A header line that starts with @ would make curl read a file of this machine.
    for line in lines.filter(|l| !l.is_empty() && !l.starts_with('@')) {
        let name = line.split(':').next().unwrap_or_default().to_ascii_lowercase();
        if !["host", "content-length", "connection", "content-encoding", "transfer-encoding"].contains(&name.as_str()) {
            out.push_str(&format!(" \\\n  -H {}", quoted(line)));
        }
    }
    if !body.is_empty() && method != "HEAD" {
        // As it is: curl would read a leading @ as the name of a file.
        out.push_str(&format!(" \\\n  --data-raw {}", quoted(&String::from_utf8_lossy(&body))));
    }
    out
}

/// Where requests may go when a program asks for them: this machine, and the hosts named here. `*.a.test` stands
/// for everything below `a.test`.
#[derive(Default)]
pub struct Scope(pub Vec<String>);

impl Scope {
    pub fn allows(&self, host: &str) -> bool {
        let host = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
        host == "localhost"
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
            || self.0.iter().any(|name| match name.strip_prefix("*.") {
                Some(domain) => host.strip_suffix(domain).is_some_and(|below| below.ends_with('.')),
                None => host == *name,
            })
    }

    pub fn refused(host: &str) -> String {
        format!(
            "{host} is not in scope. Only this machine is, and the hosts named with --scope when the server was started"
        )
    }

    /// Why this request may not go to `target`. It has to be one plain request that every server reads the same
    /// way: a local proxy sends it on by its first line or `Host`, so those must stay in scope, and nothing may follow
    /// that could pass for a second request.
    // ponytail: a local server that forwards for another reason, such as its path, is not seen through.
    pub fn check(&self, target: &Target, request: &[u8]) -> Result<(), String> {
        if !self.allows(&target.host) {
            return Err(Scope::refused(&target.host));
        }
        let odd = || {
            "Only one plain request is sent from here: GET /path HTTP/1.1 with no address in that line, ordinary \
             headers, and a body of exactly the length it announces"
                .to_string()
        };
        // The first byte matters too: a listener takes some for TLS or SOCKS.
        let line = request.split(|&b| b == b'\r').next().unwrap_or_default();
        let words: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        let [method, path, version] = words[..] else { return Err(odd()) };
        if method.is_empty()
            || !method.iter().all(|b| b.is_ascii_uppercase() || *b == b'-')
            || method == b"CONNECT"
            || !(path.starts_with(b"/") || path == b"*")
            || !matches!(version, b"HTTP/1.0" | b"HTTP/1.1")
        {
            return Err(odd());
        }
        let end = request.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(odd)? + 4;
        let (head, body) = request.split_at(end);
        let head = Head(head.to_vec());
        let (framing, irregular) = framing(&head, None);
        let complete = match framing {
            Body::None => body.is_empty(),
            Body::Len(length) => body.len() as u64 == length,
            Body::Chunked => one_chunked_body(body),
            Body::Close => false,
        };
        if irregular || !complete {
            return Err(odd());
        }
        for value in head.values("host") {
            // Not `user@host`, which not everyone reads alike.
            let host = authority(&value, 80).ok().filter(|_| !value.contains('@'));
            let host = host.ok_or_else(|| format!("{} is not a host", clean(&value)))?.0;
            if !self.allows(&host) {
                return Err(Scope::refused(&clean(&host)));
            }
        }
        Ok(())
    }
}

/// Whether `rest` is a chunked body with no trailers, and nothing more.
fn one_chunked_body(mut rest: &[u8]) -> bool {
    loop {
        let Some(end) = rest.windows(2).position(|w| w == b"\r\n") else { return false };
        let (line, after) = rest.split_at(end + 2);
        let size = chunk_size(line).filter(|_| !line[..end].iter().any(|&b| b < 0x20 && b != b'\t'));
        let Some(size) = size.and_then(|n| usize::try_from(n).ok()) else { return false };
        if size == 0 {
            return after == b"\r\n";
        }
        let Some(next) = after.get(size..).and_then(|a| a.strip_prefix(b"\r\n")) else { return false };
        rest = next;
    }
}

impl Proxy {
    /// Sends `request` to `target` exactly as given, over the `kept` connection if it is still good.
    pub async fn send(&self, target: &Target, request: &[u8], kept: &mut Kept, wait: Duration) -> io::Result<Answer> {
        let first = Head(request.iter().take(128).copied().collect()).method();
        if let Some((to, mut io)) = kept.take()
            && to == *target
        {
            // A server connection with anything to read has been closed, or is out of step.
            let stale = tokio::select! { biased; _ = io.fill_buf() => true, () = std::future::ready(()) => false };
            if !stale {
                let done = self.ask_on(io, target, request, &first, kept, wait).await;
                // Sent again on a new connection only when doing it twice changes nothing, and not after a long wait.
                let again = done.as_ref().is_err_and(|e| e.kind() != io::ErrorKind::TimedOut);
                if !again || !matches!(first.as_str(), "GET" | "HEAD" | "OPTIONS") {
                    return done;
                }
            }
        }
        let connected = timeout(wait, self.connect(target, vec![b"http/1.1".to_vec()])).await;
        let (io, _) = connected.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connection timed out"))??;
        self.ask_on(BufReader::with_capacity(32 * 1024, io), target, request, &first, kept, wait).await
    }

    async fn ask_on(
        &self,
        mut io: BufReader<Io>,
        target: &Target,
        request: &[u8],
        method: &str,
        kept: &mut Kept,
        wait: Duration,
    ) -> io::Result<Answer> {
        let started = Instant::now();
        let head = async {
            // The server may answer before it has read everything.
            let sent = async {
                io.write_all(request).await?;
                io.flush().await
            }
            .await;
            loop {
                match read_head(&mut io).await {
                    Ok(Some(head)) if (100..200).contains(&head.status()) && head.status() != 101 => continue,
                    Ok(Some(head)) => return Ok(head),
                    Ok(None) => return Err(sent.err().unwrap_or_else(|| bad("the server closed without answering"))),
                    Err(e) => return Err(sent.err().unwrap_or(e)),
                }
            }
        };
        let head = timeout(wait, head).await;
        let head = head.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))??;
        let status = head.status();
        let (body, odd) = framing(&head, Some(method));
        let body = if status == 101 { Body::None } else { body };
        let keep = !odd && body != Body::Close && head.keeps_alive(true) && status != 101;
        let mut bytes = head.0;
        let left = wait.saturating_sub(started.elapsed());
        let done = {
            let mut limited = (&mut io).take(MAX_ANSWER);
            timeout(left, relay(&mut limited, &mut bytes, body, None)).await
        };
        let complete = matches!(done, Ok(Ok(true)));
        let cut = !complete || bytes.len() as u64 >= MAX_ANSWER;
        if keep && !cut {
            *kept = Some((target.clone(), io));
        }
        Ok(Answer { bytes, status, millis: started.elapsed().as_millis() as u64, cut })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_stay_in_scope() {
        let scope = Scope(vec!["a.test".into(), "*.b.test".into()]);
        for yes in ["localhost", "127.0.0.9", "::1", "[::1]", "A.test.", "x.b.test", "x.y.b.test"] {
            assert!(scope.allows(yes), "{yes}");
        }
        for no in ["b.test", "xb.test", "a.test.evil.test", "10.0.0.1", "169.254.169.254", "0.0.0.0", ""] {
            assert!(!scope.allows(no), "{no}");
        }
        let here = target("http://127.0.0.1:8080").unwrap();
        let ok = |request: &str| scope.check(&here, request.as_bytes()).is_ok();
        assert!(ok("GET /a HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"));
        assert!(ok("GET /a?next=http://evil.test HTTP/1.1\r\nReferer: http://evil.test/\r\nHost: a.test\r\n\r\n"));
        assert!(ok("POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi"));
        assert!(ok("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"));
        assert!(!ok("GET http://evil.test/ HTTP/1.1\r\n\r\n"));
        // Taken for SOCKS by a proxy on this machine.
        assert!(!ok("\u{5}\u{4} /\0x HTTP/1.1\r\nHost: localhost\r\n\r\n"));
        // Read as two hosts.
        assert!(!ok("GET / HTTP/1.1\r\nHost: localhost\r@evil.test:80\r\n\r\n"));
        assert!(!ok("GET / HTTP/1.1\r\nHost: localhost@evil.test\r\n\r\n"));
        // More than the one request, however the second is written.
        for second in ["GET http://evil.test/ HTTP/1.1 x", "GET http://evil.test/", "xCONNECT evil.test:443 HTTP/1.1"] {
            assert!(!ok(&format!("GET / HTTP/1.1\r\n\r\n{second}\r\n\r\n")), "{second}");
            assert!(!ok(&format!("POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\na{second}\r\n\r\n")), "{second}");
        }
        assert!(!ok("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET / HTTP/1.1\r\n\r\n"));
        assert!(!ok("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1;\nx\r\na\r\n0\r\n\r\n"));
        assert!(!ok("CONNECT evil.test:443 HTTP/1.1\r\n\r\n"));
        assert!(!ok("GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n"));
        assert!(!ok("GET / HTTP/1.1\r\nhost : evil.test:80\r\n\r\n"));
        assert!(!ok("GET / HTTP/1.1\r\nHost: a.test\r\n\r\nGET http://evil.test/ HTTP/1.1\r\n\r\n"));
        assert!(!ok("GET / HTTP/1.1\n\nGET / HTTP/1.1\nHost: evil.test\n\n"));
        assert!(scope.check(&target("http://evil.test").unwrap(), b"GET / HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn addresses_are_read_and_written_back() {
        let read = |a| target(a).map(|t| (t.host.clone(), t.port, t.tls)).ok();
        let expect = |host: &str, port, tls| Some((host.to_string(), port, tls));
        assert_eq!(read("https://a.test"), expect("a.test", 443, true));
        assert_eq!(read("http://a.test:8000/x?y"), expect("a.test", 8000, false));
        assert_eq!(read("a.test:8443"), expect("a.test", 8443, true));
        assert_eq!(read("a.test"), expect("a.test", 80, false));
        assert_eq!(read("https://[::1]:9"), expect("::1", 9, true));
        assert_eq!(read("ftp://a.test"), None);
        assert_eq!(address(&target("https://[::1]:9").unwrap()), "https://[::1]:9");
    }

    #[test]
    fn a_curl_command_quotes_what_the_shell_would_read() {
        let request = b"POST /a?x=1&y=2 HTTP/1.1\r\nHost: a.test\r\nX: it's\r\nContent-Length: 4\r\n\r\n$(x)";
        assert_eq!(
            curl(&target("https://a.test").unwrap(), request),
            "curl -g --path-as-is -X 'POST' 'https://a.test/a?x=1&y=2' \\\n  -H 'X: it'\"'\"'s' \\\n  --data-raw '$(x)'"
        );
        let head = b"HEAD /\xe2\x80\x99;calc HTTP/1.1\r\n@secrets.txt\r\n\r\nbody";
        assert_eq!(
            curl(&target("http://a.test").unwrap(), head),
            "curl -g --path-as-is -I 'http://a.test/'\"\u{2019}\"';calc'"
        );
        let other = curl(&target("http://a.test:8080").unwrap(), b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(other, "curl -g --path-as-is -X 'GET' 'http://a.test:8080/'");
    }

    #[test]
    fn untouched_requests_keep_their_bytes_and_edits_fix_the_length() {
        let original = b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\na\n";
        let text = editable(original).unwrap();
        assert_eq!(wire_bytes(&text, original, true), original);
        let edited = text.replace("\n\na\n", "\n\nlonger");
        assert_eq!(wire_bytes(&edited, original, true), b"POST / HTTP/1.1\r\nContent-Length: 6\r\n\r\nlonger");
        // A header edit leaves a body with mixed line ends alone.
        let mixed = b"POST / HTTP/1.1\r\nA: 1\r\n\r\n--b\r\nunix\nfile\r\n--b--";
        let edited = editable(mixed).unwrap().replace("A: 1", "A: 2");
        assert_eq!(
            wire_bytes(&edited, mixed, false),
            String::from_utf8_lossy(mixed).replace("A: 1", "A: 2").as_bytes()
        );
        // Typed from nothing, with a body.
        assert_eq!(wire_bytes("POST / HTTP/1.1\n\nhi", b"", true), b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi");
        assert_eq!(wire_bytes("GET / HTTP/1.1\nHost: a", b"", true), b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    }
}
