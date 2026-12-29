//! HTTP/1 framing. Bytes are forwarded as they arrive; parsing only finds where messages end.

use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::store::Rec;

pub const MAX_HEAD: usize = 64 * 1024;

pub fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// A message head, byte for byte, including the blank line that ends it.
pub struct Head(pub Vec<u8>);

impl Head {
    pub fn lines(&self) -> impl Iterator<Item = &[u8]> {
        self.0.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l)).skip_while(|l| l.is_empty())
    }

    fn word(&self, n: usize) -> String {
        let line = self.lines().next().unwrap_or_default();
        let word = line.split(u8::is_ascii_whitespace).filter(|w| !w.is_empty()).nth(n);
        String::from_utf8_lossy(word.unwrap_or_default()).into_owned()
    }

    pub fn method(&self) -> String {
        self.word(0)
    }

    pub fn target(&self) -> String {
        self.word(1)
    }

    pub fn status(&self) -> u16 {
        self.word(1).parse().unwrap_or(0)
    }

    pub fn values(&self, name: &str) -> Vec<String> {
        self.lines()
            .skip(1)
            .filter_map(|l| {
                let colon = l.iter().position(|&b| b == b':')?;
                l[..colon]
                    .trim_ascii()
                    .eq_ignore_ascii_case(name.as_bytes())
                    .then(|| String::from_utf8_lossy(l[colon + 1..].trim_ascii()).into_owned())
            })
            .collect()
    }

    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.values(name).iter().flat_map(|v| v.split(',')).any(|t| t.trim().eq_ignore_ascii_case(token))
    }

    pub fn keeps_alive(&self, is_response: bool) -> bool {
        let version = self.word(if is_response { 0 } else { 2 });
        version == "HTTP/1.1" && !self.has_token("connection", "close")
    }

    /// Lines that different HTTP parsers are known to read differently.
    fn irregular(&self) -> bool {
        let bare_lf = (0..self.0.len()).any(|i| self.0[i] == b'\n' && (i == 0 || self.0[i - 1] != b'\r'));
        // Includes a carriage return without a line feed.
        let control = self.lines().flatten().any(|&b| b < 0x20 && b != b'\t');
        bare_lf
            || control
            || self.lines().skip(1).filter(|l| !l.is_empty()).any(|l| match l.iter().position(|&b| b == b':') {
                Some(colon) => colon == 0 || l[..colon].iter().any(u8::is_ascii_whitespace),
                None => true,
            })
    }
}

pub async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Option<Head>> {
    let mut raw = Vec::new();
    let mut started = false;
    loop {
        let start = raw.len();
        (&mut *r).take((MAX_HEAD - start) as u64).read_until(b'\n', &mut raw).await?;
        if !raw[start..].ends_with(b"\n") {
            return match raw.len() {
                0 => Ok(None),
                MAX_HEAD => Err(bad("head is larger than 64 KiB")),
                _ => Err(bad("connection closed inside a head")),
            };
        }
        let blank = matches!(&raw[start..], b"\n" | b"\r\n");
        if blank && started {
            return Ok(Some(Head(raw)));
        }
        started |= !blank;
    }
}

#[derive(PartialEq, Debug, Clone, Copy)]
pub enum Body {
    None,
    Len(u64),
    Chunked,
    Close,
}

/// How the body ends, and whether another parser could disagree. `response_to` is the request method.
pub fn framing(head: &Head, response_to: Option<&str>) -> (Body, bool) {
    let lengths = head.values("content-length");
    let codings = head.values("transfer-encoding");
    let mut odd = head.irregular();
    let unframed = if response_to.is_some() { Body::Close } else { Body::None };
    if let Some(method) = response_to {
        let s = head.status();
        if method == "HEAD" || (100..200).contains(&s) || s == 204 || s == 304 {
            return (Body::None, odd);
        }
    }
    if !codings.is_empty() {
        let chunked = codings
            .iter()
            .flat_map(|v| v.split(','))
            .next_back()
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("chunked"));
        odd |= !lengths.is_empty() || !chunked;
        return (if chunked { Body::Chunked } else { unframed }, odd);
    }
    let mut length = None;
    for v in &lengths {
        match v.parse::<u64>() {
            Ok(n) if v.bytes().all(|b| b.is_ascii_digit()) && length.is_none_or(|l| l == n) => length = Some(n),
            _ => odd = true,
        }
    }
    (length.map_or(unframed, Body::Len), odd)
}

/// Copies up to `left` bytes, flushing as they arrive so streams stay live.
async fn copy<R, W>(r: &mut R, w: &mut W, mut left: u64, rec: Option<&Rec>) -> io::Result<u64>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut done = 0;
    while left > 0 {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            break;
        }
        let n = (buf.len() as u64).min(left) as usize;
        if let Some(rec) = rec {
            rec.write(&buf[..n])?;
        }
        w.write_all(&buf[..n]).await?;
        w.flush().await?;
        r.consume(n);
        left -= n as u64;
        done += n as u64;
    }
    Ok(done)
}

pub async fn line<R, W>(r: &mut R, w: &mut W, rec: Option<&Rec>) -> io::Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = Vec::new();
    (&mut *r).take(MAX_HEAD as u64).read_until(b'\n', &mut line).await?;
    if !line.ends_with(b"\n") {
        return Err(bad("chunked body cut short"));
    }
    if let Some(rec) = rec {
        rec.write(&line)?;
    }
    w.write_all(&line).await?;
    w.flush().await?;
    Ok(line)
}

/// The size on a chunk's first line. Only hex digits: `+5` or ` 5` is read differently elsewhere.
pub fn chunk_size(line: &[u8]) -> Option<u64> {
    let digits = line.strip_suffix(b"\r\n")?.split(|&b| b == b';').next()?;
    let digits = std::str::from_utf8(digits).ok().filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))?;
    u64::from_str_radix(digits, 16).ok()
}

/// Returns false if a chunked body had something parsers disagree on; the rest was then passed on as it came.
pub async fn relay<R, W>(r: &mut R, w: &mut W, body: Body, rec: Option<&Rec>) -> io::Result<bool>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let short = || io::Error::new(io::ErrorKind::UnexpectedEof, "body cut short");
    match body {
        Body::None => {}
        Body::Len(n) => {
            if copy(r, w, n, rec).await? != n {
                return Err(short());
            }
        }
        Body::Close => {
            copy(r, w, u64::MAX, rec).await?;
        }
        Body::Chunked => loop {
            let Some(size) = chunk_size(&line(r, w, rec).await?) else {
                copy(r, w, u64::MAX, rec).await?;
                return Ok(false);
            };
            if size == 0 {
                // Trailers, then a blank line.
                while !matches!(line(r, w, rec).await?.as_slice(), b"\r\n" | b"\n") {}
                break;
            }
            if copy(r, w, size, rec).await? != size {
                return Err(short());
            }
            if line(r, w, rec).await? != b"\r\n" {
                copy(r, w, u64::MAX, rec).await?;
                return Ok(false);
            }
        },
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(s: &str) -> (Body, bool) {
        framing(&Head(s.as_bytes().to_vec()), None)
    }

    #[test]
    fn framing_flags_what_parsers_disagree_on() {
        let ok = "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n";
        assert_eq!(request(ok), (Body::Len(4), false));
        let both = "POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(request(both), (Body::Chunked, true));
        for odd in [
            "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length : 4\r\n\r\n",
            "POST / HTTP/1.1\r\nContent-Length: +4\r\n\r\n",
            "POST / HTTP/1.1\nContent-Length: 4\n\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            "POST / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: \x0bchunked\r\n\r\n",
            "POST / HTTP/1.1\r\nA: b\rContent-Length: 4\r\n\r\n",
        ] {
            assert!(request(odd).1, "{odd:?}");
        }
        assert_eq!(chunk_size(b"1f;a=b\r\n"), Some(31));
        for odd in ["+5\r\n", " 5\r\n", "5\n", "\r\n", "5 ;a\r\n"] {
            assert_eq!(chunk_size(odd.as_bytes()), None, "{odd:?}");
        }
    }
}
