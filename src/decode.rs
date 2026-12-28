//! Turns captured bytes into a tree of fields, each tied to the bytes it came from.
//! All input is hostile: every read is bounds checked and every expansion is capped.

mod adb;

use std::{
    collections::{BTreeMap, VecDeque},
    io::Read,
    net::{Ipv4Addr, Ipv6Addr},
    ops::Range,
    sync::LazyLock,
};

use crate::{
    store::{Chunk, Flow, joined},
    wire::{Head, chunk_size},
};

const MAX_DECODED: usize = 16 * 1024 * 1024;
/// Fields in one part. The window lays all of them out for every frame.
const MAX_NODES: usize = 10_000;
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub struct Node {
    pub label: String,
    /// Bytes of the part this field came from, if they are still those bytes.
    pub range: Option<Range<usize>>,
    pub children: Vec<Node>,
}

impl Node {
    fn new(label: impl Into<String>, range: Range<usize>) -> Node {
        Node { label: label.into(), range: Some(range), children: Vec::new() }
    }

    fn note(label: impl Into<String>) -> Node {
        Node { label: label.into(), range: None, children: Vec::new() }
    }

    fn with(mut self, children: Vec<Node>) -> Node {
        self.children = children;
        self
    }
}

pub struct Part {
    pub title: String,
    pub data: Vec<u8>,
    pub nodes: Vec<Node>,
}

pub fn decode(flow: &Flow, chunks: &[Chunk]) -> Vec<Part> {
    if flow.is_http() {
        let mut parts = http("Request", joined(chunks, true), flow, false);
        parts.extend(http("Response", joined(chunks, false), flow, true));
        return parts;
    }
    if flow.kind == "udp" {
        const SHOWN: usize = 500;
        let mut left = MAX_NODES;
        let mut parts: Vec<Part> = chunks
            .iter()
            .take(SHOWN)
            .enumerate()
            .map(|(i, c)| {
                let arrow = if c.from_client { "->" } else { "<-" };
                let title = format!("{arrow} datagram {} ({} bytes)", i + 1, c.data.len());
                let dns_port = matches!(flow.port, 53 | 5353 | 5355);
                let mut nodes = dns_port.then(|| dns(&c.data)).flatten().unwrap_or_else(|| content(&c.data, ""));
                trim(&mut nodes, &mut left);
                Part { title, data: c.data.clone(), nodes }
            })
            .collect();
        if chunks.len() > SHOWN {
            let title = format!("({} more datagrams are not shown)", chunks.len() - SHOWN);
            parts.push(Part { title, data: Vec::new(), nodes: Vec::new() });
        }
        return parts;
    }
    if let Some(parts) = adb::decode(chunks) {
        return parts;
    }
    let (mut parts, mut bodies, mut streams) = (Vec::new(), Vec::new(), BTreeMap::new());
    let mut h2 = flow.note.starts_with("h2");
    for (title, side) in [("Client -> server", "request"), ("Server -> client", "response")] {
        let data = joined(chunks, side == "request");
        h2 |= data.starts_with(H2_PREFACE); // Only the client sends it.
        let nodes = if h2 {
            let nodes = http2(&data, &mut streams);
            bodies.extend(stream_bodies(side, &mut streams));
            nodes
        } else {
            tls(&data).unwrap_or_else(|| content(&data, ""))
        };
        parts.push(Part { title: format!("{title} ({} bytes)", data.len()), data, nodes });
    }
    // Each answer goes after its request.
    bodies.sort_by_key(|b| b.0);
    parts.extend(bodies.into_iter().map(|b| b.1));
    parts
}

pub fn tree_text(nodes: &[Node], depth: usize, out: &mut String) {
    for n in nodes {
        for _ in 0..depth {
            out.push_str("  ");
        }
        out.push_str(&shown(n.label.as_bytes()));
        out.push('\n');
        tree_text(&n.children, depth + 1, out);
    }
}

/// Printable form of one line from the wire.
pub fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.trim_ascii_end())
        .chars()
        .map(|c| if c.is_control() && c != '\t' { '.' } else { c })
        .collect()
}

pub fn text(data: &[u8]) -> Option<&str> {
    std::str::from_utf8(data).ok().filter(|s| s.chars().all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n')))
}

/// Keeps at most `left` fields, counted through the whole tree, and says so where it cuts.
fn trim(nodes: &mut Vec<Node>, left: &mut usize) {
    for i in 0..nodes.len() {
        if *left == 0 {
            nodes.truncate(i);
            nodes.push(Node::note("(more is not shown)"));
            return;
        }
        *left -= 1;
        trim(&mut nodes[i].children, left);
    }
}

fn lines(data: &[u8], base: usize) -> Vec<Node> {
    let mut at = base;
    data.split_inclusive(|&b| b == b'\n')
        .take(MAX_NODES + 1)
        .map(|line| {
            let node = Node::new(shown(line), at..at + line.len());
            at += line.len();
            node
        })
        .collect()
}

/// Length of the head, up to and including its blank line.
fn head_end(data: &[u8]) -> Option<usize> {
    let (mut end, mut seen) = (0, false);
    for line in data.split_inclusive(|&b| b == b'\n') {
        end += line.len();
        let blank = matches!(line, b"\r\n" | b"\n");
        if blank && seen {
            return Some(end);
        }
        seen |= !blank && line.ends_with(b"\n");
    }
    None
}

fn http(title: &str, data: Vec<u8>, flow: &Flow, is_response: bool) -> Vec<Part> {
    let mut nodes = Vec::new();
    let mut body = None;
    let mut at = 0;
    while let Some(len) = head_end(&data[at..]) {
        let head = Head(data[at..at + len].to_vec());
        let mut fields = lines(&data[at..at + len], at);
        fields.retain(|n| !n.label.is_empty());
        if !fields.is_empty() {
            let first = fields.remove(0);
            nodes.push(Node { children: fields, ..first });
        }
        at += len;
        let status = head.status();
        // Interim responses (100 Continue) are followed by another head.
        if is_response && (100..200).contains(&status) && status != 101 && nodes.len() < 20 {
            continue;
        }
        let rest = &data[at..];
        if flow.status == 101 {
            nodes.extend(websocket(&data, at));
        } else if !rest.is_empty() {
            let mut decoded = rest.to_vec();
            if head.has_token("transfer-encoding", "chunked") {
                decoded = dechunk(rest);
            }
            decoded = decompress_all(&head.values("content-encoding").join(","), decoded, MAX_DECODED);
            let kind = head.values("content-type").first().cloned().unwrap_or_default();
            let summary = format!("Body: {} bytes on the wire, {} decoded  {kind}", rest.len(), decoded.len());
            nodes.push(Node::new(summary, at..data.len()));
            body = Some(Part { title: format!("{title} body"), nodes: content(&decoded, &kind), data: decoded });
        }
        break;
    }
    if nodes.is_empty() {
        nodes = content(&data, "");
    }
    let mut parts = vec![Part { title: title.to_string(), data, nodes }];
    parts.extend(body);
    parts
}

/// A message as it reads: the head as sent, and the body with chunking and compression taken off.
pub fn unpacked(message: &[u8]) -> (&[u8], Vec<u8>) {
    let mut at = 0;
    while let Some(len) = head_end(&message[at..]) {
        let head = Head(message[at..at + len].to_vec());
        at += len;
        // Interim responses (100 Continue) are followed by another head.
        if (100..200).contains(&head.status()) && head.status() != 101 {
            continue;
        }
        let mut body = message[at..].to_vec();
        if head.has_token("transfer-encoding", "chunked") {
            body = dechunk(&body);
        }
        return (&message[..at], decompress_all(&head.values("content-encoding").join(","), body, MAX_DECODED));
    }
    (message, Vec::new())
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(nl) = data.iter().position(|&b| b == b'\n') {
        let Some(size) = chunk_size(&data[..=nl]).filter(|&n| n > 0) else { break };
        let rest = &data[nl + 1..];
        let n = usize::try_from(size).unwrap_or(usize::MAX).min(rest.len());
        out.extend(&rest[..n]);
        data = &rest[n..];
        data = data.strip_prefix(b"\r\n").or_else(|| data.strip_prefix(b"\n")).unwrap_or(data);
    }
    out
}

/// Undoes a Content-Encoding list. At most four layers: each one is another decompression pass.
fn decompress_all(encodings: &str, mut data: Vec<u8>, limit: usize) -> Vec<u8> {
    for encoding in encodings.split(',').rev().take(4) {
        if let Some(out) = decompress(encoding, &data, limit) {
            data = out;
        }
    }
    data
}

fn decompress(encoding: &str, data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let reader: Box<dyn Read + '_> = match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(data)),
        "deflate" if data.first() == Some(&0x78) => Box::new(flate2::read::ZlibDecoder::new(data)),
        "deflate" => Box::new(flate2::read::DeflateDecoder::new(data)),
        "br" => Box::new(brotli_decompressor::Decompressor::new(data, 4096)),
        "zstd" => Box::new(ruzstd::decoding::StreamingDecoder::new(data).ok()?),
        _ => return None,
    };
    let mut out = Vec::new();
    // A cut-off capture still shows what did decompress.
    // A panic on hostile input in one of these libraries must not close the window.
    let read = std::panic::AssertUnwindSafe(|| reader.take(limit as u64).read_to_end(&mut out));
    let result = std::panic::catch_unwind(read).ok()?;
    (result.is_ok() || !out.is_empty()).then_some(out)
}

/// Best guess at what a body or message is, from its type and its bytes.
fn content(data: &[u8], content_type: &str) -> Vec<Node> {
    let mut nodes = guess(data, content_type);
    trim(&mut nodes, &mut { MAX_NODES });
    nodes
}

fn guess(data: &[u8], content_type: &str) -> Vec<Node> {
    // Guessing at a schema builds a node per field; larger blobs are not worth the memory.
    let small = data.len() <= 1 << 20;
    let kind = content_type.to_ascii_lowercase();
    if data.is_empty() {
        return Vec::new();
    }
    if kind.starts_with("application/grpc")
        && let Some(nodes) = grpc(data, true)
    {
        return nodes;
    }
    if small
        && (kind.contains("protobuf") || kind.contains("x-proto"))
        && let Some(nodes) = protobuf(data, 0, 0)
    {
        return nodes;
    }
    if kind.contains("x-www-form-urlencoded") {
        return form(data);
    }
    if let Some(s) = text(data) {
        if matches!(s.trim_start().as_bytes().first(), Some(b'{' | b'[')) {
            return pretty_json(s).lines().take(MAX_NODES + 1).map(Node::note).collect();
        }
        return lines(data, 0);
    }
    if small && let Some(nodes) = grpc(data, false) {
        return nodes;
    }
    if small && let Some(nodes) = protobuf(data, 0, 0) {
        return vec![Node::new("Protocol Buffers (no schema)", 0..data.len()).with(nodes)];
    }
    vec![Node::new(format!("{} bytes of binary data", data.len()), 0..data.len())]
}

pub(crate) fn pretty_json(s: &str) -> String {
    let (mut out, mut depth, mut in_string, mut escaped) = (String::new(), 0usize, false, false);
    // The indent is capped so deeply nested input cannot blow up the output.
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.extend(std::iter::repeat_n("  ", depth.min(32)));
    };
    for c in s.chars() {
        if in_string {
            out.push(c);
            in_string = escaped || c != '"';
            escaped = !escaped && c == '\\';
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '{' | '[' => {
                out.push(c);
                depth += 1;
                newline(&mut out, depth);
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_ascii_whitespace() => {}
            c => out.push(c),
        }
        if out.len() > 1 << 20 {
            break;
        }
    }
    out
}

fn percent(s: &[u8]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let hex = (s[i] == b'%').then(|| s.get(i + 1..i + 3)).flatten();
        match hex.and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()) {
            Some(b) => {
                out.push(b);
                i += 3;
            }
            None => {
                out.push(if s[i] == b'+' { b' ' } else { s[i] });
                i += 1;
            }
        }
    }
    shown(&out)
}

fn form(data: &[u8]) -> Vec<Node> {
    let mut at = 0;
    data.split(|&b| b == b'&')
        .take(MAX_NODES + 1)
        .map(|pair| {
            let eq = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
            let value = pair.get(eq + 1..).unwrap_or_default();
            let node = Node::new(format!("{} = {}", percent(&pair[..eq]), percent(value)), at..at + pair.len());
            at += pair.len() + 1;
            node
        })
        .collect()
}

pub fn varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let b = *data.get(*pos)?;
        *pos += 1;
        value |= u64::from(b & 0x7f) << shift;
        if b < 0x80 {
            return Some(value);
        }
    }
    None
}

/// Protocol Buffers without a schema, like `protoc --decode_raw`.
fn protobuf(data: &[u8], base: usize, depth: u8) -> Option<Vec<Node>> {
    let mut pos = 0;
    let mut nodes = Vec::new();
    while pos < data.len() {
        let start = pos;
        let key = varint(data, &mut pos)?;
        let field = key >> 3;
        if field == 0 || field > 0x1fff_ffff || nodes.len() >= MAX_NODES {
            return None;
        }
        let mut children = Vec::new();
        let label = match key & 7 {
            0 => format!("{field}: {}", varint(data, &mut pos)?),
            1 => {
                let b: [u8; 8] = data.get(pos..pos + 8)?.try_into().ok()?;
                pos += 8;
                format!("{field}: fixed64 {} (double {})", u64::from_le_bytes(b), f64::from_le_bytes(b))
            }
            5 => {
                let b: [u8; 4] = data.get(pos..pos + 4)?.try_into().ok()?;
                pos += 4;
                format!("{field}: fixed32 {} (float {})", u32::from_le_bytes(b), f32::from_le_bytes(b))
            }
            2 => {
                let len = usize::try_from(varint(data, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                let value = data.get(pos..end)?;
                let at = base + pos;
                pos = end;
                let inner = if depth < 24 && !value.is_empty() { protobuf(value, at, depth + 1) } else { None };
                match (text(value), inner) {
                    (Some(s), _) if !s.contains(['\r', '\n', '\t']) => format!("{field}: \"{s}\""),
                    (_, Some(inner)) => {
                        children = inner;
                        format!("{field}: message ({len} bytes)")
                    }
                    (Some(s), None) => format!("{field}: {s:?}"),
                    (None, None) => {
                        let hex: String = value.iter().take(32).map(|b| format!("{b:02x}")).collect();
                        format!("{field}: {len} bytes {hex}")
                    }
                }
            }
            _ => return None,
        };
        nodes.push(Node::new(label, base + start..base + pos).with(children));
    }
    (!nodes.is_empty()).then_some(nodes)
}

/// gRPC frames: a flag byte, four bytes of length, then the message.
/// `known` data may stop in the middle of a message; otherwise that means it is not gRPC.
fn grpc(data: &[u8], known: bool) -> Option<Vec<Node>> {
    let mut pos = 0;
    let mut nodes = Vec::new();
    while pos < data.len() && nodes.len() < MAX_NODES {
        let Some(header) = data.get(pos..pos + 5) else {
            nodes.push(Node::new("start of a gRPC message", pos..data.len()));
            return known.then_some(nodes);
        };
        if !matches!(header[0], 0 | 1 | 0x80) {
            return None;
        }
        let len = u32::from_be_bytes(header[1..].try_into().ok()?) as usize;
        let at = pos + 5;
        let Some(body) = data.get(at..at.checked_add(len)?) else {
            let label = format!("gRPC message, {} of {len} bytes captured", data.len() - at);
            nodes.push(Node::new(label, pos..data.len()));
            return known.then_some(nodes);
        };
        let children = match header[0] {
            // Guessing at a schema builds a node per field, so only the first megabyte gets it.
            0 if at + len <= 1 << 20 => protobuf(body, at, 0).unwrap_or_default(),
            0 => Vec::new(),
            1 => vec![Node::note("compressed message")],
            _ => lines(body, at), // gRPC-Web trailers
        };
        nodes.push(Node::new(format!("gRPC message, {len} bytes"), pos..at + len).with(children));
        pos = at + len;
    }
    (!nodes.is_empty()).then_some(nodes)
}

fn be16(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn dns_name(data: &[u8], pos: &mut usize) -> Option<String> {
    let (mut name, mut at, mut jumps) = (String::new(), *pos, 0);
    loop {
        let len = *data.get(at)? as usize;
        if len == 0 {
            at += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            if jumps == 0 {
                *pos = at + 2;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            at = (len & 0x3f) << 8 | *data.get(at + 1)? as usize;
            continue;
        }
        let label = data.get(at + 1..at + 1 + len)?;
        if len > 63 || name.len() > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '?' }));
        at += 1 + len;
    }
    if jumps == 0 {
        *pos = at;
    }
    Some(name)
}

fn record_type(t: usize) -> String {
    let known = [
        (1, "A"),
        (2, "NS"),
        (5, "CNAME"),
        (6, "SOA"),
        (12, "PTR"),
        (15, "MX"),
        (16, "TXT"),
        (28, "AAAA"),
        (33, "SRV"),
        (65, "HTTPS"),
    ];
    known.iter().find(|k| k.0 == t).map_or_else(|| format!("type {t}"), |k| k.1.to_string())
}

fn dns(data: &[u8]) -> Option<Vec<Node>> {
    let flags = be16(data, 2)?;
    let counts = [be16(data, 4)?, be16(data, 6)?, be16(data, 8)?, be16(data, 10)?];
    if counts.iter().sum::<usize>() > 200 {
        return None;
    }
    let kind = if flags & 0x8000 == 0 { "query" } else { "response" };
    let mut nodes = vec![Node::new(format!("DNS {kind}, id {:#06x}, code {}", be16(data, 0)?, flags & 15), 0..12)];
    let mut pos = 12;
    for _ in 0..counts[0] {
        let start = pos;
        let name = dns_name(data, &mut pos)?;
        let t = be16(data, pos)?;
        pos += 4;
        nodes.push(Node::new(format!("Question: {name} {}", record_type(t)), start..pos));
    }
    for (section, count) in [("Answer", counts[1]), ("Authority", counts[2]), ("Additional", counts[3])] {
        for _ in 0..count {
            let start = pos;
            let name = dns_name(data, &mut pos)?;
            let (t, len) = (be16(data, pos)?, be16(data, pos + 8)?);
            let at = pos + 10;
            let value = data.get(at..at + len)?;
            let value = match t {
                1 => Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?).to_string(),
                28 => Ipv6Addr::from(<[u8; 16]>::try_from(value).ok()?).to_string(),
                2 | 5 | 12 => dns_name(data, &mut { at })?,
                _ => format!("{len} bytes"),
            };
            pos = at + len;
            nodes.push(Node::new(format!("{section}: {name} {} {value}", record_type(t)), start..pos));
        }
    }
    Some(nodes)
}

/// Server name and offered protocols from a TLS ClientHello.
fn client_hello(data: &[u8], base: usize) -> Option<Vec<Node>> {
    if *data.first()? != 1 {
        return None;
    }
    let mut pos = 4 + 2 + 32;
    pos += 1 + *data.get(pos)? as usize;
    let ciphers = be16(data, pos)?;
    pos += 2 + ciphers;
    pos += 1 + *data.get(pos)? as usize;
    let end = pos + 2 + be16(data, pos)?;
    pos += 2;
    let mut nodes = vec![Node::note(format!("Client hello, {} cipher suites", ciphers / 2))];
    while pos + 4 <= end.min(data.len()) {
        let (kind, len) = (be16(data, pos)?, be16(data, pos + 2)?);
        let body = data.get(pos + 4..pos + 4 + len)?;
        let range = base + pos..base + pos + 4 + len;
        match kind {
            0 => nodes.push(Node::new(format!("Server name: {}", shown(body.get(5..)?)), range)),
            16 => {
                let mut list = body.get(2..)?;
                let mut names = Vec::new();
                while let Some((&n, rest)) = list.split_first() {
                    let name = rest.get(..n as usize)?;
                    names.push(shown(name));
                    list = &rest[n as usize..];
                }
                nodes.push(Node::new(format!("ALPN: {}", names.join(", ")), range));
            }
            _ => {}
        }
        pos += 4 + len;
    }
    Some(nodes)
}

fn tls(data: &[u8]) -> Option<Vec<Node>> {
    if data.len() < 5 || !(20..=23).contains(&data[0]) || data[1] != 3 {
        return None;
    }
    let mut pos = 0;
    let mut nodes = Vec::new();
    while pos + 5 <= data.len() && nodes.len() < MAX_NODES {
        let kind = match data[pos] {
            20 => "change cipher spec",
            21 => "alert",
            22 => "handshake",
            23 => "application data",
            _ => break,
        };
        let len = be16(data, pos + 3)?;
        let end = (pos + 5 + len).min(data.len());
        let children = if data[pos] == 22 { client_hello(&data[pos + 5..end], pos + 5) } else { None };
        let label = format!("TLS {kind}, version 3.{}, {len} bytes", data[pos + 2]);
        nodes.push(Node::new(label, pos..end).with(children.unwrap_or_default()));
        pos = end;
    }
    Some(nodes)
}

/// Headers every HPACK decoder knows from the start (RFC 7541, appendix A).
#[rustfmt::skip]
const STATIC_HEADERS: [(&str, &str); 61] = [
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"), (":path", "/index.html"),
    (":scheme", "http"), (":scheme", "https"), (":status", "200"), (":status", "204"), (":status", "206"),
    (":status", "304"), (":status", "400"), (":status", "404"), (":status", "500"), ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"), ("accept-language", ""), ("accept-ranges", ""), ("accept", ""),
    ("access-control-allow-origin", ""), ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""),
    ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""),
    ("expect", ""), ("expires", ""), ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""),
    ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""), ("link", ""),
    ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""), ("proxy-authorization", ""), ("range", ""),
    ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""), ("set-cookie", ""),
    ("strict-transport-security", ""), ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""),
    ("www-authenticate", ""),
];

/// Length in bits of the Huffman code of each byte, then of the end mark (RFC 7541, appendix B).
/// The code is canonical, so the lengths are all of it.
#[rustfmt::skip]
const HUFFMAN_BITS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28,
    28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12,
    10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6,
    5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22,
    22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20,
    22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28,
    27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28,
    27, 27, 27, 27, 27, 26, 30,
];

fn huffman(data: &[u8]) -> Option<Vec<u8>> {
    /// Symbols in the order of their codes, and how many there are of each length.
    static CODE: LazyLock<(Vec<usize>, [u32; 31])> = LazyLock::new(|| {
        let mut symbols: Vec<usize> = (0..HUFFMAN_BITS.len()).collect();
        symbols.sort_by_key(|&s| HUFFMAN_BITS[s]);
        let mut counts = [0; 31];
        HUFFMAN_BITS.iter().for_each(|&bits| counts[bits as usize] += 1);
        (symbols, counts)
    });
    let (symbols, counts) = &*CODE;
    let mut out = Vec::new();
    // `first` is the lowest code of this length and `index` its symbol. Every 30-bit code has a symbol,
    // so `len` stays inside `counts`.
    let (mut code, mut first, mut index, mut len) = (0u32, 0u32, 0, 0);
    for bit in data.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)) {
        (code, first, len) = (code << 1 | u32::from(bit), first << 1, len + 1);
        if code - first < counts[len] {
            out.push(u8::try_from(symbols[index + (code - first) as usize]).ok()?);
            (code, first, index, len) = (0, 0, 0, 0);
        } else {
            first += counts[len];
            index += counts[len] as usize;
        }
    }
    // What is left must be padding: less than a byte of ones.
    (len < 8 && code == (1 << len) - 1).then_some(out)
}

/// An HPACK integer whose first byte has `bits` bits of it.
fn hpack_int(data: &[u8], pos: &mut usize, bits: u32) -> Option<usize> {
    let most = (1 << bits) - 1;
    let n = *data.get(*pos)? as usize & most;
    *pos += 1;
    if n < most { Some(n) } else { usize::try_from(varint(data, pos)?).ok()?.checked_add(most) }
}

fn hpack_string(data: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let coded = data.get(*pos)? & 0x80 != 0;
    let len = hpack_int(data, pos, 7)?;
    let raw = data.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    if coded { huffman(raw) } else { Some(raw.to_vec()) }
}

/// Headers of one direction of a connection. Each block can refer to headers sent in earlier ones.
struct Hpack {
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max_size: usize,
    /// Bytes it may still produce: one byte of input can stand for a very long header.
    /// This also bounds the table, whatever size the sender asks for.
    room: usize,
}

struct Header {
    name: Vec<u8>,
    value: Vec<u8>,
    range: Range<usize>,
}

impl Hpack {
    fn get(&self, index: usize) -> Option<(Vec<u8>, Vec<u8>)> {
        let index = index.checked_sub(1)?;
        match STATIC_HEADERS.get(index) {
            Some((name, value)) => Some((name.as_bytes().to_vec(), value.as_bytes().to_vec())),
            None => self.table.get(index - STATIC_HEADERS.len()).cloned(),
        }
    }

    /// Drops the oldest headers until the table fits.
    fn trim(&mut self) {
        while self.size > self.max_size
            && let Some((name, value)) = self.table.pop_back()
        {
            self.size -= name.len() + value.len() + 32;
        }
    }

    /// Adds the headers of a block to `out`. None: it is damaged, and so is the state for later blocks.
    fn read(&mut self, block: &[u8], out: &mut Vec<Header>) -> Option<()> {
        let mut pos = 0;
        while let Some(&first) = block.get(pos) {
            let start = pos;
            let (name, value) = match first {
                0x80.. => self.get(hpack_int(block, &mut pos, 7)?)?,
                0x20..0x40 => {
                    self.max_size = hpack_int(block, &mut pos, 5)?;
                    self.trim();
                    continue;
                }
                _ => {
                    let index = hpack_int(block, &mut pos, if first >= 0x40 { 6 } else { 4 })?;
                    let name = if index == 0 { hpack_string(block, &mut pos)? } else { self.get(index)?.0 };
                    (name, hpack_string(block, &mut pos)?)
                }
            };
            let size = name.len() + value.len() + 32;
            self.room = self.room.checked_sub(size)?;
            if (0x40..0x80).contains(&first) {
                self.size += size;
                self.table.push_front((name.clone(), value.clone()));
                self.trim();
            }
            out.push(Header { name, value, range: start..pos });
        }
        Some(())
    }
}

/// What one HTTP/2 stream carried in one direction.
#[derive(Default)]
struct Stream {
    method: String,
    path: String,
    status: String,
    kind: String,
    encoding: String,
    body: Vec<u8>,
}

/// A header block and the frame it started in.
struct Block {
    node: usize,
    stream: u32,
    /// Where it is in the captured bytes, unless it is spread over several frames.
    base: Option<usize>,
    data: Vec<u8>,
}

impl Block {
    /// `hpack` is None once a block was damaged: those after it cannot be trusted.
    fn read(&self, hpack: &mut Option<Hpack>, streams: &mut BTreeMap<u32, Stream>) -> Vec<Node> {
        let mut headers = Vec::new();
        if hpack.as_mut().and_then(|h| h.read(&self.data, &mut headers)).is_none() {
            *hpack = None;
        }
        let stream = streams.entry(self.stream).or_default();
        let mut nodes = Vec::new();
        for Header { name, value, range } in headers {
            let value = shown(&value);
            nodes.push(Node {
                label: format!("{}: {value}", shown(&name)),
                range: self.base.map(|at| at + range.start..at + range.end),
                children: Vec::new(),
            });
            match name.as_slice() {
                b":method" => stream.method = value,
                b":path" => stream.path = value,
                b":status" => stream.status = value,
                b"content-type" => stream.kind = value,
                b"content-encoding" => stream.encoding = value,
                _ => {}
            }
        }
        if hpack.is_none() {
            nodes.push(Node::note(
                "(headers from here on cannot be read: a header block is damaged, cut off or too large)",
            ));
        }
        nodes
    }
}

/// Lists the frames of one direction and adds what they carry to `streams`.
fn http2(data: &[u8], streams: &mut BTreeMap<u32, Stream>) -> Vec<Node> {
    const NAMES: [&str; 10] = [
        "DATA",
        "HEADERS",
        "PRIORITY",
        "RST_STREAM",
        "SETTINGS",
        "PUSH_PROMISE",
        "PING",
        "GOAWAY",
        "WINDOW_UPDATE",
        "CONTINUATION",
    ];
    let mut nodes = Vec::new();
    let mut hpack = Some(Hpack { table: VecDeque::new(), size: 0, max_size: 4096, room: MAX_DECODED });
    let mut open: Option<Block> = None;
    let mut pos = 0;
    if data.starts_with(H2_PREFACE) {
        pos = H2_PREFACE.len();
        nodes.push(Node::new("HTTP/2 connection preface", 0..pos));
    }
    while let Some(h) = data.get(pos..pos + 9) {
        if nodes.len() >= MAX_NODES {
            nodes.push(Node::note(format!("(only the first {MAX_NODES} frames are decoded)")));
            break;
        }
        let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
        let (kind, flags) = (h[3], h[4]);
        let mut stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
        let end = (pos + 9 + len).min(data.len());
        let name = NAMES.get(kind as usize).copied().unwrap_or("UNKNOWN");
        let label = format!("HTTP/2 {name}, stream {stream}, {len} bytes, flags {flags:#04x}");
        let node = nodes.len();
        nodes.push(Node::new(label, pos..end));

        // The payload without its padding and the fixed fields before a header block.
        let (mut from, mut to) = (pos + 9, pos + 9 + len);
        if matches!(kind, 0 | 1 | 5) && flags & 8 != 0 && from < end {
            to = to.saturating_sub(data[from] as usize);
            from += 1;
        }
        from += match kind {
            1 if flags & 0x20 != 0 => 5,
            5 => 4,
            _ => 0,
        };
        let payload = data.get(from..to.min(end)).unwrap_or_default();
        pos = end;
        match kind {
            0 => streams.entry(stream).or_default().body.extend(payload),
            1 | 5 | 9 => {
                if kind == 5 {
                    // The headers are those of the promised stream.
                    let id = data.get(from - 4..from).unwrap_or_default().iter().fold(0, |n, &b| n << 8 | u32::from(b));
                    stream = id & 0x7fff_ffff;
                }
                if (kind == 9) != open.is_some() {
                    hpack = None; // Part of a header block is missing.
                }
                let block = open.get_or_insert(Block { node, stream, base: Some(from), data: Vec::new() });
                if kind == 9 {
                    block.base = None;
                }
                block.data.extend(payload);
                if flags & 4 != 0
                    && let Some(block) = open.take()
                {
                    nodes[block.node].children = block.read(&mut hpack, streams);
                }
            }
            4 => {
                nodes[node].children = payload
                    .as_chunks::<6>()
                    .0
                    .iter()
                    .take(64)
                    .map(|s| Node::note(format!("setting {} = {}", s[1], u32::from_be_bytes([s[2], s[3], s[4], s[5]]))))
                    .collect();
            }
            _ => {}
        }
    }
    // The capture ended inside a header block: show what did arrive.
    if let Some(block) = open {
        nodes[block.node].children = block.read(&mut hpack, streams);
    }
    nodes
}

fn count(nodes: &[Node]) -> usize {
    nodes.iter().map(|n| 1 + count(&n.children)).sum()
}

/// The body each stream carried, put back together from its DATA frames. Takes them out of `streams`,
/// and leaves the method and path there to name the answers with.
fn stream_bodies(side: &str, streams: &mut BTreeMap<u32, Stream>) -> Vec<(u32, Part)> {
    let mut parts = Vec::new();
    // Limits for all streams together: a connection can hold thousands.
    let (mut room, mut fields, mut left_out) = (MAX_DECODED, 0, 0);
    for (&id, s) in streams.iter_mut() {
        let (kind, encoding) = (std::mem::take(&mut s.kind), std::mem::take(&mut s.encoding));
        let body = std::mem::take(&mut s.body);
        if body.is_empty() {
            continue;
        }
        if parts.len() >= 200 || fields > 50_000 {
            left_out += 1;
            continue;
        }
        let wire = body.len();
        let data = if room > 0 { decompress_all(&encoding, body, room) } else { body };
        room = room.saturating_sub(data.len());
        let what: String = format!("{} {} {}", s.method, s.path, s.status).trim().chars().take(200).collect();
        let title = format!("Stream {id} {side}: {what} ({wire} bytes)");
        let nodes = content(&data, &kind);
        fields += count(&nodes);
        parts.push((id, Part { title, data, nodes }));
    }
    if left_out > 0 {
        let title = format!("({left_out} more {side}s with a body are not shown)");
        parts.push((u32::MAX, Part { title, data: Vec::new(), nodes: Vec::new() }));
    }
    parts
}

/// Undoes permessage-deflate. The compressor's window carries over between messages.
fn inflate(z: &mut flate2::Decompress, payload: &[u8]) -> Option<Vec<u8>> {
    let input = [payload, &[0, 0, 0xff, 0xff]].concat();
    let mut rest = input.as_slice();
    let mut out = Vec::with_capacity(input.len() * 4 + 1024);
    loop {
        let (read, written) = (z.total_in(), out.len());
        let status = z.decompress_vec(rest, &mut out, flate2::FlushDecompress::Sync).ok()?;
        rest = &rest[(z.total_in() - read) as usize..];
        let room = out.len() < out.capacity();
        let stuck = z.total_in() == read && out.len() == written && room;
        if status == flate2::Status::StreamEnd || stuck || (rest.is_empty() && room) || out.len() >= MAX_DECODED {
            return Some(out);
        }
        out.reserve(out.capacity());
    }
}

fn without_ranges(nodes: &mut [Node]) {
    for n in nodes {
        n.range = None;
        without_ranges(&mut n.children);
    }
}

fn websocket(data: &[u8], mut pos: usize) -> Vec<Node> {
    let mut nodes = Vec::new();
    let mut z = flate2::Decompress::new(false);
    let mut decoded = 0;
    // The data message being put together: browsers split large ones into several frames.
    let (mut message, mut begin, mut opening, mut frames) = (Vec::new(), pos, 0, 0);
    let mut show = |range: Range<usize>, first: u8, frames: usize, wire: Vec<u8>, note: &str| {
        let kind = match first & 0x0f {
            0 => "continuation",
            1 => "text",
            2 => "binary",
            8 => "close",
            9 => "ping",
            10 => "pong",
            _ => "reserved",
        };
        let mut label = format!("WebSocket {kind}, {} bytes", wire.len());
        let mut payload = wire;
        if first & 0x40 != 0 {
            payload = inflate(&mut z, &payload).unwrap_or(payload);
            label += &format!(", {} decompressed", payload.len());
        }
        if frames > 1 {
            label += &format!(", in {frames} frames");
        }
        let mut children = content(&payload, "");
        without_ranges(&mut children);
        (payload.len(), Node::new(label + note, range).with(children))
    };
    let mut left = MAX_NODES;
    while pos < data.len() {
        if left == 0 || decoded >= MAX_DECODED {
            nodes.push(Node::note("(more is not shown)"));
            return nodes;
        }
        left -= 1;
        let start = pos;
        let Some(&[first, second]) = data.get(pos..pos + 2) else { break };
        pos += 2;
        let extended = match second & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let Some(bytes) = data.get(pos..pos + extended) else { break };
        let len =
            if extended == 0 { u64::from(second & 0x7f) } else { bytes.iter().fold(0, |n, &b| n << 8 | u64::from(b)) };
        pos += extended;
        let mut mask = [0; 4];
        let masked = second & 0x80 != 0;
        if masked {
            let Some(m) = data.get(pos..pos + 4) else { break };
            mask.copy_from_slice(m);
            pos += 4;
        }
        let Some(end) = usize::try_from(len).ok().and_then(|n| pos.checked_add(n)) else { break };
        let Some(payload) = data.get(pos..end) else { break };
        let payload = payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]);
        pos = end;
        let (size, mut node) = if first & 0x08 != 0 {
            // Control frames may come between the frames of a message.
            show(start..pos, first, 1, payload.collect(), "")
        } else {
            if first & 0x0f != 0 || frames == 0 {
                (begin, opening, frames) = (start, first, 0);
                message.clear();
            }
            message.extend(payload);
            frames += 1;
            if first & 0x80 == 0 {
                continue;
            }
            show(begin..pos, opening, std::mem::take(&mut frames), std::mem::take(&mut message), "")
        };
        decoded += size;
        trim(&mut node.children, &mut left);
        nodes.push(node);
    }
    if frames > 0 {
        let (_, mut node) = show(begin..pos, opening, frames, message, " (unfinished)");
        trim(&mut node.children, &mut left);
        nodes.push(node);
    }
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn as_text(nodes: &[Node]) -> String {
        let mut s = String::new();
        tree_text(nodes, 0, &mut s);
        s
    }

    const PROTO: &[u8] = b"\x08\x96\x01\x12\x02hi\x1a\x03\x08\x96\x01";
    const DNS_ANSWER: &[u8] =
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x02io\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01";

    #[test]
    fn protobuf_grpc_and_dns() {
        let out = as_text(&protobuf(PROTO, 0, 0).unwrap());
        assert_eq!(out, "1: 150\n2: \"hi\"\n3: message (3 bytes)\n  1: 150\n");
        let framed = [&[0, 0, 0, 0, PROTO.len() as u8], PROTO].concat();
        assert!(as_text(&grpc(&framed, false).unwrap()).starts_with("gRPC message, 12 bytes\n  1: 150"));
        let out = as_text(&dns(DNS_ANSWER).unwrap());
        assert!(out.contains("Question: a.io A") && out.contains("Answer: a.io A 127.0.0.1"), "{out}");
    }

    #[test]
    fn gzipped_chunked_json_is_readable() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(br#"{"a":[1,2]}"#).unwrap();
        let gz = gz.finish().unwrap();
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        response.extend(format!("{:x}\r\n", gz.len()).into_bytes());
        response.extend(&gz);
        response.extend(b"\r\n0\r\n\r\n");
        let flow = Flow { kind: "http".into(), status: 200, ..Flow::default() };
        let parts = http("Response", response, &flow, true);
        assert_eq!(as_text(&parts[1].nodes), "{\n  \"a\": [\n    1,\n    2\n  ]\n}\n");
    }

    fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() as u32).to_be_bytes();
        [&len[1..], &[kind, flags, 0, 0, 0, stream], payload].concat()
    }

    fn h2_parts(client: &[u8], server: &[u8]) -> Vec<Part> {
        let flow = Flow { kind: "tls".into(), note: "h2".into(), ..Flow::default() };
        let chunk = |from_client, data: &[u8]| Chunk { from_client, ms: 0, data: data.to_vec() };
        decode(&flow, &[chunk(true, client), chunk(false, server)])
    }

    // RFC 7541, C.4: three requests, each using headers the ones before put in the table.
    const BLOCKS: [&[u8]; 3] = [
        b"\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
        b"\x82\x86\x84\xbe\x58\x86\xa8\xeb\x10\x64\x9c\xbf",
        b"\x82\x87\x85\xbf\x40\x88\x25\xa8\x49\xe9\x5b\xa9\x7d\x7f\x89\x25\xa8\x49\xe9\x5b\xb8\xe8\xb4\xbf",
    ];

    /// The RFC's blocks as plain HEADERS, padded with a priority, and split over CONTINUATION frames.
    fn requests() -> Vec<u8> {
        let padded = [&[3, 0, 0, 0, 0, 16], BLOCKS[1], &[0; 3]].concat();
        [
            H2_PREFACE.to_vec(),
            frame(1, 5, 1, BLOCKS[0]),
            frame(1, 0x2d, 3, &padded),
            frame(1, 1, 5, &BLOCKS[2][..7]),
            frame(9, 0, 5, &BLOCKS[2][7..9]),
            frame(9, 4, 5, &BLOCKS[2][9..]),
        ]
        .concat()
    }

    #[test]
    fn http2_headers_are_readable() {
        let data = requests();
        let parts = h2_parts(&data, b"");
        let nodes = &parts[0].nodes;
        let labels = |n: &Node| n.children.iter().map(|c| c.label.clone()).collect::<Vec<_>>();
        let common = [":method: GET", ":scheme: http", ":path: /", ":authority: www.example.com"];
        assert_eq!(labels(&nodes[1]), common);
        assert_eq!(labels(&nodes[2]), [&common[..], &["cache-control: no-cache"]].concat());
        assert_eq!(&data[nodes[2].children[4].range.clone().unwrap()], &BLOCKS[1][4..]);
        let last = [":method: GET", ":scheme: https", ":path: /index.html", common[3], "custom-key: custom-value"];
        assert_eq!(labels(&nodes[3]), last);

        // Without TLS there is no note, only the client's preface.
        let flow = Flow { kind: "tcp".into(), ..Flow::default() };
        let chunk = |from_client, data| Chunk { from_client, ms: 0, data };
        let parts = decode(&flow, &[chunk(true, requests()), chunk(false, frame(1, 4, 1, b"\x88"))]);
        assert!(as_text(&parts[1].nodes).ends_with("\n  :status: 200\n"));

        // Without the first block the later ones must not show made-up headers.
        let text =
            as_text(&http2(&[frame(1, 4, 3, BLOCKS[1]), frame(1, 4, 5, &[0x82])].concat(), &mut BTreeMap::new()));
        assert!(text.contains(":path: /") && !text.contains(":authority"), "{text}");
        assert_eq!((text.matches("cannot be read").count(), text.matches(":method").count()), (2, 1), "{text}");
    }

    #[test]
    fn grpc_split_over_frames_is_joined() {
        let message = [&[0, 0, 0, 0, PROTO.len() as u8], PROTO].concat();
        let start = b"\x83\x04\x06/a.B/C\x0f\x10\x10application/grpc"; // POST, path, content-type
        let client = [
            frame(1, 4, 1, start),
            frame(1, 4, 3, start),
            frame(0, 0, 1, &message[..3]),
            frame(0, 0, 3, &message[..9]),
            frame(0, 8, 1, &[&[2], &message[3..], &[0; 2]].concat()),
        ]
        .concat();
        let parts = h2_parts(&client, &[frame(1, 4, 1, b"\x88"), frame(0, 1, 1, b"hi")].concat());
        let titles: Vec<_> = parts[2..].iter().map(|p| p.title.as_str()).collect();
        let wanted = [
            "1 request: POST /a.B/C (17 bytes)",
            "1 response: POST /a.B/C 200 (2 bytes)",
            "3 request: POST /a.B/C (9 bytes)",
        ];
        assert_eq!(titles, wanted.map(|t| format!("Stream {t}")));
        assert_eq!(parts[2].data, message);
        assert!(as_text(&parts[2].nodes).starts_with("gRPC message, 12 bytes\n  1: 150\n  2: \"hi\""));
        assert_eq!(as_text(&parts[4].nodes), "gRPC message, 4 of 12 bytes captured\n");
        // gRPC-Web in base64 is text, not a cut-off message.
        assert_eq!(as_text(&content(b"AAAAAAcKBXdvcmxk", "application/grpc-web-text")), "AAAAAAcKBXdvcmxk\n");
    }

    #[test]
    fn http2_expansion_is_capped() {
        // One 8000-byte header in the table, then a million one-byte references to it.
        let mut block = b"\x3f\xe1\x7f\x40\x01a\x7f\xc1\x3d".to_vec();
        block.extend([b'v'; 8000]);
        block.resize(1_000_000, 0xbe);
        let nodes = http2(&frame(1, 4, 1, &block), &mut BTreeMap::new());
        let shown: usize = nodes[0].children.iter().map(|n| n.label.len()).sum();
        assert!((MAX_DECODED / 2..=MAX_DECODED).contains(&shown), "{shown}");

        // Many streams of compressed zeros share one limit.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![0; 8 << 20]).unwrap();
        let gz = gz.finish().unwrap();
        let mut data = Vec::new();
        for id in 0..250 {
            data.extend(frame(1, 4, id, b"\x0f\x0b\x04gzip"));
            data.extend(frame(0, 1, id, &gz));
        }
        let parts = h2_parts(&data, b"");
        assert!(parts[2..].iter().map(|p| p.data.len()).sum::<usize>() < MAX_DECODED + 250 * gz.len());
        assert!(parts.last().unwrap().title.contains("50 more requests"), "{}", parts.last().unwrap().title);
    }

    #[test]
    fn no_flow_can_make_an_endless_tree() {
        let fields = b"\x08\x01".repeat(5000);
        let frame = [b"\x82\x7e\x27\x10".as_slice(), &fields].concat();
        let chunk = |data: Vec<u8>| Chunk { from_client: false, ms: 0, data };
        let web = [b"HTTP/1.1 101 X\r\n\r\n".as_slice(), &frame.repeat(100)].concat();
        let flow = |kind: &str| Flow { kind: kind.into(), status: 101, ..Flow::default() };
        let udp: Vec<Chunk> = (0..600).map(|_| chunk(fields.clone())).collect();
        let lines = b"a\n".repeat(50_000);
        for (kind, chunks) in [("http", vec![chunk(web)]), ("udp", udp), ("tcp", vec![chunk(lines)])] {
            let parts = decode(&flow(kind), &chunks);
            let total: usize = parts.iter().map(|p| count(&p.nodes)).sum();
            assert!((5000..12_000).contains(&total), "{kind}: {total}");
            let text: String = parts.iter().map(|p| p.title.clone() + &as_text(&p.nodes)).collect();
            assert!(text.contains("not shown"), "{kind}");
        }
    }

    #[test]
    fn split_websocket_messages_are_joined_and_the_next_still_decodes() {
        let mut z = flate2::Compress::new(flate2::Compression::default(), false);
        let mut deflate = |text: &str| {
            let mut out = Vec::with_capacity(4096);
            z.compress_vec(text.as_bytes(), &mut out, flate2::FlushCompress::Sync).unwrap();
            out.truncate(out.len() - 4);
            out
        };
        let frame = |first: u8, data: &[u8]| [&[first, data.len() as u8], data].concat();
        let (one, two, three) = (deflate("hello shark"), deflate("hello shark, hello hook"), deflate("hello shark"));
        let mut data = frame(0xc1, &one);
        data.extend(
            [frame(0x41, &two[..3]), frame(0x89, b"hi"), frame(0, &two[3..5]), frame(0x80, &two[5..])].concat(),
        );
        data.extend(frame(0xc1, &three));
        data.extend(frame(0x01, b"cut"));
        let out = as_text(&websocket(&data, 0));
        assert_eq!(out.matches("\n  hello shark\n").count(), 2, "{out}");
        assert!(out.contains(", 23 decompressed, in 3 frames\n  hello shark, hello hook\n"), "{out}");
        assert!(out.contains("ping, 2 bytes\n  hi\n") && out.contains("(unfinished)\n  cut\n"), "{out}");
    }

    #[test]
    fn hostile_input_never_panics() {
        let hello = b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03................................\x00\x00\x02\x13\x01\x01\x00\x00\x00";
        let ws = b"HTTP/1.1 101 X\r\n\r\n\xc1\x85\x01\x02\x03\x04abcde\x82\x7f\xff\xff\xff\xff\xff\xff\xff\xff";
        let h2 = [H2_PREFACE, b"\x00\x00\x05\x00\x08\x00\x00\x00\x01\xffabcd"].concat();
        // Every byte of real HTTP/2 traffic replaced by the values most likely to break a length or an index.
        let push = frame(5, 12, 1, b"\x01\0\0\0\x02\x82\0");
        let real = [requests(), push, frame(0, 9, 1, b"\x02\0\0\0\0\x01a\0\0")].concat();
        for at in 0..real.len() {
            for byte in [0, 1, 0x1f, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xff] {
                let mut data = real.clone();
                data[at] = byte;
                h2_parts(&data, &data[at..]);
            }
        }
        for sample in [PROTO, DNS_ANSWER, hello, ws, &h2, &real, b"a=1&b=%zz&c=%", b"{\"a\":\"\\"] {
            for cut in 0..=sample.len() {
                for data in [&sample[..cut], &sample[cut..]] {
                    for kind in ["http", "tcp", "udp"] {
                        let flow = Flow { kind: kind.into(), port: 53, status: 101, ..Flow::default() };
                        let chunk = Chunk { from_client: true, ms: 0, data: data.to_vec() };
                        decode(&flow, &[chunk]);
                    }
                    h2_parts(data, data);
                    content(data, "application/x-www-form-urlencoded");
                    content(data, "application/grpc");
                    dns(data);
                }
            }
        }
    }
}
