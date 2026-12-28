//! Turns captured bytes into a tree of fields, each tied to the bytes it came from.
//! All input is hostile: every read is bounds checked and every expansion is capped.

use std::{
    io::Read,
    net::{Ipv4Addr, Ipv6Addr},
    ops::Range,
};

use crate::{
    store::{Chunk, Flow, joined},
    wire::{Head, chunk_size},
};

const MAX_DECODED: usize = 16 * 1024 * 1024;
const MAX_NODES: usize = 5000;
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
        return chunks
            .iter()
            .take(500)
            .enumerate()
            .map(|(i, c)| {
                let arrow = if c.from_client { "->" } else { "<-" };
                let title = format!("{arrow} datagram {} ({} bytes)", i + 1, c.data.len());
                let dns_port = matches!(flow.port, 53 | 5353 | 5355);
                let nodes = dns_port.then(|| dns(&c.data)).flatten().unwrap_or_else(|| content(&c.data, ""));
                Part { title, data: c.data.clone(), nodes }
            })
            .collect();
    }
    [("Client -> server", true), ("Server -> client", false)]
        .into_iter()
        .map(|(title, from_client)| {
            let data = joined(chunks, from_client);
            let nodes = if flow.note == "h2" || data.starts_with(H2_PREFACE) {
                http2(&data)
            } else {
                tls(&data).unwrap_or_else(|| content(&data, ""))
            };
            Part { title: format!("{title} ({} bytes)", data.len()), data, nodes }
        })
        .collect()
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

fn text(data: &[u8]) -> Option<&str> {
    std::str::from_utf8(data).ok().filter(|s| s.chars().all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n')))
}

fn lines(data: &[u8], base: usize) -> Vec<Node> {
    let mut at = base;
    data.split_inclusive(|&b| b == b'\n')
        .take(MAX_NODES)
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
            // At most four layers: each one is another decompression pass.
            for encoding in head.values("content-encoding").join(",").split(',').rev().take(4) {
                if let Some(out) = decompress(encoding, &decoded) {
                    decoded = out;
                }
            }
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

fn decompress(encoding: &str, data: &[u8]) -> Option<Vec<u8>> {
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
    let result = reader.take(MAX_DECODED as u64).read_to_end(&mut out);
    (result.is_ok() || !out.is_empty()).then_some(out)
}

/// Best guess at what a body or message is, from its type and its bytes.
fn content(data: &[u8], content_type: &str) -> Vec<Node> {
    // Guessing at a schema builds a node per field; larger blobs are not worth the memory.
    let guess = data.len() <= 1 << 20;
    let kind = content_type.to_ascii_lowercase();
    if data.is_empty() {
        return Vec::new();
    }
    if guess
        && kind.starts_with("application/grpc")
        && let Some(nodes) = grpc(data, 0)
    {
        return nodes;
    }
    if guess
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
            return pretty_json(s).lines().take(MAX_NODES).map(Node::note).collect();
        }
        return lines(data, 0);
    }
    if guess && let Some(nodes) = grpc(data, 0) {
        return nodes;
    }
    if guess && let Some(nodes) = protobuf(data, 0, 0) {
        return vec![Node::new("Protocol Buffers (no schema)", 0..data.len()).with(nodes)];
    }
    vec![Node::new(format!("{} bytes of binary data", data.len()), 0..data.len())]
}

fn pretty_json(s: &str) -> String {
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
        .take(MAX_NODES)
        .map(|pair| {
            let eq = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
            let value = pair.get(eq + 1..).unwrap_or_default();
            let node = Node::new(format!("{} = {}", percent(&pair[..eq]), percent(value)), at..at + pair.len());
            at += pair.len() + 1;
            node
        })
        .collect()
}

fn varint(data: &[u8], pos: &mut usize) -> Option<u64> {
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
fn grpc(data: &[u8], base: usize) -> Option<Vec<Node>> {
    let mut pos = 0;
    let mut nodes = Vec::new();
    while pos < data.len() && nodes.len() < MAX_NODES {
        let header = data.get(pos..pos + 5)?;
        let len = u32::from_be_bytes(header[1..].try_into().ok()?) as usize;
        let body = data.get(pos + 5..(pos + 5).checked_add(len)?)?;
        let children = match header[0] {
            0 => protobuf(body, base + pos + 5, 0).unwrap_or_default(),
            1 => vec![Node::note("compressed message")],
            0x80 => lines(body, base + pos + 5), // gRPC-Web trailers
            _ => return None,
        };
        nodes.push(Node::new(format!("gRPC message, {len} bytes"), base + pos..base + pos + 5 + len).with(children));
        pos += 5 + len;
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

fn http2(data: &[u8]) -> Vec<Node> {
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
    let mut pos = 0;
    if data.starts_with(H2_PREFACE) {
        pos = H2_PREFACE.len();
        nodes.push(Node::new("HTTP/2 connection preface", 0..pos));
    }
    while pos + 9 <= data.len() && nodes.len() < MAX_NODES {
        let h = &data[pos..pos + 9];
        let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
        let (kind, flags) = (h[3], h[4]);
        let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
        let end = (pos + 9 + len).min(data.len());
        let mut payload = &data[pos + 9..end];
        let children = match kind {
            0 => {
                let mut at = pos + 9;
                if flags & 8 != 0
                    && let Some((&pad, rest)) = payload.split_first()
                {
                    payload = &rest[..rest.len().saturating_sub(pad as usize)];
                    at += 1;
                }
                grpc(payload, at)
                    .or_else(|| protobuf(payload, at, 0))
                    .unwrap_or_else(|| if text(payload).is_some() { lines(payload, at) } else { Vec::new() })
            }
            1 | 9 => {
                vec![Node::note("headers are HPACK compressed; export a .pcap and open it in Wireshark to read them")]
            }
            4 => payload
                .as_chunks::<6>()
                .0
                .iter()
                .take(64)
                .map(|s| Node::note(format!("setting {} = {}", s[1], u32::from_be_bytes([s[2], s[3], s[4], s[5]]))))
                .collect(),
            _ => Vec::new(),
        };
        let name = NAMES.get(kind as usize).copied().unwrap_or("UNKNOWN");
        let label = format!("HTTP/2 {name}, stream {stream}, {len} bytes, flags {flags:#04x}");
        nodes.push(Node::new(label, pos..end).with(children));
        pos = end;
    }
    nodes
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
    while nodes.len() < MAX_NODES && decoded < MAX_DECODED {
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
        let mut payload: Vec<u8> = payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]).collect();
        pos = end;
        // ponytail: a compressed message split into several frames is not reassembled.
        if first & 0x40 != 0 {
            payload = inflate(&mut z, &payload).unwrap_or(payload);
        }
        decoded += payload.len();
        let kind = match first & 0x0f {
            0 => "continuation",
            1 => "text",
            2 => "binary",
            8 => "close",
            9 => "ping",
            10 => "pong",
            _ => "reserved",
        };
        let mut children = content(&payload, "");
        without_ranges(&mut children);
        nodes.push(Node::new(format!("WebSocket {kind}, {len} bytes"), start..pos).with(children));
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
        assert!(as_text(&grpc(&framed, 0).unwrap()).starts_with("gRPC message, 12 bytes\n  1: 150"));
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

    #[test]
    fn hostile_input_never_panics() {
        let hello = b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03................................\x00\x00\x02\x13\x01\x01\x00\x00\x00";
        let ws = b"HTTP/1.1 101 X\r\n\r\n\xc1\x85\x01\x02\x03\x04abcde\x82\x7f\xff\xff\xff\xff\xff\xff\xff\xff";
        let h2 = [H2_PREFACE, b"\x00\x00\x05\x00\x08\x00\x00\x00\x01\xffabcd"].concat();
        for sample in [PROTO, DNS_ANSWER, hello, ws, &h2, b"a=1&b=%zz&c=%", b"{\"a\":\"\\"] {
            for cut in 0..=sample.len() {
                for data in [&sample[..cut], &sample[cut..]] {
                    for kind in ["http", "tcp", "udp"] {
                        let flow = Flow { kind: kind.into(), port: 53, status: 101, ..Flow::default() };
                        let chunk = Chunk { from_client: true, ms: 0, data: data.to_vec() };
                        decode(&flow, &[chunk]);
                    }
                    content(data, "application/x-www-form-urlencoded");
                    content(data, "application/grpc");
                    dns(data);
                }
            }
        }
    }
}
