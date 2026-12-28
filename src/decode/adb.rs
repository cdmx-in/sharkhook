//! Android Debug Bridge: the protocol a device speaks (24-byte headers) and the one of the
//! server on port 5037 (four hex digits of length), with the bytes of each stream put together.

use std::ops::Range;

use super::{MAX_NODES, Node, Part, content, count, lines, shown, text, trim};
use crate::store::{Chunk, joined};

const MAX_STREAMS: usize = 200;
const SIDES: [&str; 2] = ["Client -> server", "Server -> client"];

/// `None` when this is not ADB.
pub fn decode(chunks: &[Chunk]) -> Option<Vec<Part>> {
    let sides = [joined(chunks, true), joined(chunks, false)];
    if sides.iter().any(|s| message(s, 0).is_some_and(|m| &m.command == b"CNXN")) {
        return Some(device(chunks, sides));
    }
    let first = counted(&sides[0], 0)?;
    sides[0][first].starts_with(b"host").then(|| server(sides))
}

fn le32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// One line for a label. A destination may be a megabyte long and end in a zero byte.
fn short(data: &[u8]) -> String {
    let data = data.strip_suffix(b"\0").unwrap_or(data);
    shown(&data[..data.len().min(300)])
}

fn part(title: &str, data: Vec<u8>, mut nodes: Vec<Node>) -> Part {
    trim(&mut nodes, &mut { MAX_NODES });
    Part { title: format!("{title} ({} bytes)", data.len()), data, nodes }
}

struct Message {
    command: [u8; 4],
    args: [u32; 2],
    body: Range<usize>,
}

/// A whole message at `at`. The last header word is the command with every bit turned over.
fn message(data: &[u8], at: usize) -> Option<Message> {
    if le32(data, at)? != !le32(data, at + 20)? {
        return None;
    }
    let body = at + 24..(at + 24).checked_add(le32(data, at + 12)? as usize)?;
    data.get(body.clone())?;
    Some(Message { command: data[at..at + 4].try_into().ok()?, args: [le32(data, at + 4)?, le32(data, at + 8)?], body })
}

struct Stream {
    service: String,
    /// The number each side gave it; 0 until known.
    ids: [u32; 2],
    data: [Vec<u8>; 2],
}

fn device(chunks: &[Chunk], sides: [Vec<u8>; 2]) -> Vec<Part> {
    let mut nodes = [Vec::new(), Vec::new()];
    let mut streams: Vec<Stream> = Vec::new();
    let (mut at, mut seen, mut encrypted, mut fields) = ([0; 2], [0; 2], [false; 2], [0; 2]);
    // In order of arrival, because some clients use the same stream number again and again.
    for chunk in chunks {
        let me = usize::from(!chunk.from_client);
        seen[me] += chunk.data.len();
        while !encrypted[me]
            && let Some(m) = message(&sides[me][..seen[me]], at[me])
        {
            let (body, [a, b]) = (&sides[me][m.body.clone()], m.args);
            let mut children = Vec::new();
            // The sender's number for the stream comes first, then the receiver's.
            let stream = streams.iter_mut().rev().find(|s| s.ids[1 - me] == b && [a, 0].contains(&s.ids[me]));
            let service = stream.as_ref().map_or_else(String::new, |s| format!("  {}", s.service));
            let label = match &m.command {
                b"CNXN" => {
                    children = body.split(|&b| b == b';').take(100).map(|p| Node::note(short(p))).collect();
                    format!("CNXN version {a:#010x}, at most {b} bytes a message")
                }
                b"AUTH" => match a {
                    1 => format!("AUTH token to sign, {} bytes", body.len()),
                    2 => format!("AUTH signature, {} bytes", body.len()),
                    3 => format!("AUTH public key {}", short(body)),
                    _ => format!("AUTH type {a}"),
                },
                b"STLS" => {
                    encrypted[me] = true;
                    format!("STLS version {a:#010x}: TLS from here on")
                }
                b"OPEN" => {
                    let service = short(body);
                    let label = format!("OPEN stream {a}  {service}");
                    if streams.len() < MAX_STREAMS {
                        let mut ids = [0; 2];
                        ids[me] = a;
                        streams.push(Stream { service, ids, data: Default::default() });
                    }
                    label
                }
                b"OKAY" => {
                    if let Some(s) = stream {
                        s.ids[me] = a;
                    }
                    format!("OKAY stream {a} to {b}{service}")
                }
                b"WRTE" => {
                    if let Some(s) = stream {
                        s.ids[me] = a;
                        s.data[me].extend(body);
                    }
                    format!("WRTE stream {a} to {b}, {} bytes{service}", body.len())
                }
                b"CLSE" => format!("CLSE stream {a} to {b}{service}"),
                other => format!("{} {a} {b}, {} bytes", shown(other), body.len()),
            };
            // One too many, so that `part` cuts it and says so.
            if fields[me] <= MAX_NODES {
                fields[me] += 1 + children.len();
                nodes[me].push(Node::new(label, at[me]..m.body.end).with(children));
            }
            at[me] = m.body.end;
        }
    }
    let mut parts = Vec::new();
    for (me, data) in sides.into_iter().enumerate() {
        let rest = data.len() - at[me];
        if rest > 0 {
            let what = if encrypted[me] { "encrypted, cannot be decoded" } else { "not a whole ADB message" };
            nodes[me].push(Node::new(format!("{rest} bytes, {what}"), at[me]..data.len()));
        }
        parts.push(part(SIDES[me], data, std::mem::take(&mut nodes[me])));
    }
    // A limit for all streams together.
    let mut fields = 0;
    for s in streams {
        if fields > 50_000 {
            parts.push(part("(more streams are not shown)", Vec::new(), Vec::new()));
            break;
        }
        let both = stream(&s.service, s.data);
        parts.extend(both.inspect(|p| fields += count(&p.nodes)));
    }
    parts
}

/// Both directions of one opened service.
fn stream(service: &str, data: [Vec<u8>; 2]) -> impl Iterator<Item = Part> {
    ["->", "<-"].into_iter().zip(data).filter(|(_, data)| !data.is_empty()).map(move |(arrow, data)| {
        let mut nodes = match service {
            s if s.starts_with("shell,v2") => shell(&data),
            s if s.starts_with("sync:") => sync(&data, arrow == "<-"),
            _ => Vec::new(),
        };
        if nodes.is_empty() {
            nodes = content(&data, "");
        }
        let title: String = service.chars().take(120).collect();
        part(&format!("{arrow} {title}"), data, nodes)
    })
}

/// Shell protocol: what the bytes are, their length, the bytes.
fn shell(data: &[u8]) -> Vec<Node> {
    let (mut nodes, mut at, mut fields) = (Vec::new(), 0, 0);
    while fields <= MAX_NODES
        && let Some(len) = le32(data, at + 1)
    {
        let end = (at + 5).saturating_add(len as usize).min(data.len());
        let body = &data[at + 5..end];
        let label = match data[at] {
            0 => "input",
            1 => "output",
            2 => "errors",
            3 => "exit code",
            4 => "input closed",
            5 => "window size",
            _ => break,
        };
        let node = match (data[at], body) {
            (3, [code]) => Node::new(format!("{label} {code}"), at..end),
            _ => {
                let children = if text(body).is_some() { lines(body, at + 5) } else { Vec::new() };
                Node::new(format!("{label}, {len} bytes"), at..end).with(children)
            }
        };
        fields += 1 + node.children.len();
        nodes.push(node);
        at = end;
    }
    nodes
}

/// File transfer: four letters, then a length and a name or data, or a fixed record.
fn sync(data: &[u8], reply: bool) -> Vec<Node> {
    let (mut nodes, mut at, mut path) = (Vec::new(), 0, false);
    while nodes.len() <= MAX_NODES
        && let Some(n) = le32(data, at + 4)
    {
        let id = &data[at..at + 4];
        let word = |i: usize| le32(data, at + i).unwrap_or(0);
        let size64 = u64::from(word(40)) | u64::from(word(44)) << 32;
        // The newer SEND and RECV come twice: first with the path, then with the details.
        path = !path && matches!(id, b"SND2" | b"RCV2");
        let named = |head: usize, name_len: u32| head.saturating_add(name_len as usize);
        let size = match id {
            b"STAT" if reply => 16,
            b"STA2" | b"LST2" if reply => 72,
            b"DENT" => named(20, word(16)),
            b"DNT2" => named(76, word(72)),
            b"SND2" if !path => 12,
            b"RCV2" if !path => 8,
            // The end of a listing is padded to the size of an entry.
            b"DONE" if reply => {
                8 + data[at + 8..].as_chunks::<4>().0.iter().take(17).take_while(|w| **w == [0; 4]).count() * 4
            }
            b"DONE" | b"OKAY" | b"QUIT" => 8,
            b"STAT" | b"STA2" | b"LST2" | b"LIST" | b"LIS2" | b"SEND" | b"SND2" | b"RECV" | b"RCV2" | b"DATA"
            | b"FAIL" => named(8, n),
            _ => break,
        };
        let end = at.saturating_add(size).min(data.len());
        let tail = |from: usize| short(data.get(at + from..end).unwrap_or_default());
        let label = match (id, size) {
            (b"DATA", _) => format!("DATA, {n} bytes"),
            (b"DONE", 8) if !reply => format!("DONE, modified {n}"),
            (b"STAT", 16) if reply => format!("STAT mode {n:o}, {} bytes, modified {}", word(8), word(12)),
            (b"STA2" | b"LST2", 72) if reply => {
                format!("{} error {n}, mode {:o}, {size64} bytes", shown(id), word(24))
            }
            (b"DENT", _) => format!("DENT {}  mode {n:o}, {} bytes", tail(20), word(8)),
            (b"DNT2", _) => format!("DNT2 {}  mode {:o}, {size64} bytes", tail(76), word(24)),
            (b"SND2", 12) if !path => format!("SND2 mode {n:o}, flags {:#x}", word(8)),
            (b"RCV2", 8) if !path => format!("RCV2 flags {n:#x}"),
            (b"DONE" | b"OKAY" | b"QUIT", _) => shown(id),
            _ => format!("{} {}", shown(id), tail(8)),
        };
        nodes.push(Node::new(label, at..end));
        at = end;
    }
    nodes
}

/// Where the text after four hex digits of length is.
fn counted(data: &[u8], at: usize) -> Option<Range<usize>> {
    let digits = data.get(at..at + 4)?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let len = usize::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
    data.get(at + 4..at + 4 + len)?;
    Some(at + 4..at + 4 + len)
}

fn server([up, down]: [Vec<u8>; 2]) -> Vec<Part> {
    let (mut asked, mut answers) = (Vec::new(), Vec::new());
    let (mut at, mut pos, mut refused, mut fields) = (0, 0, false, 0);
    let mut service = None;
    // Requests to the server itself, until one opens a service on the device.
    while service.is_none()
        && asked.len() <= MAX_NODES
        && fields <= MAX_NODES
        && let Some(r) = counted(&up, at)
    {
        let request = &up[r.clone()];
        asked.push(Node::new(format!("request {}", short(request)), at..r.end));
        at = r.end;
        if !request.starts_with(b"host") {
            service = Some(short(request));
        }
        match down.get(pos..pos + 4) {
            Some(b"OKAY") if !refused => {
                answers.push(Node::new(format!("OKAY  {}", short(request)), pos..pos + 4));
                pos += 4;
            }
            Some(b"FAIL") if !refused => {
                let reason = counted(&down, pos + 4).unwrap_or(pos + 4..pos + 4);
                answers.push(Node::new(format!("FAIL {}", short(&down[reason.clone()])), pos..reason.end));
                (pos, refused) = (reason.end, true);
            }
            _ => refused = true,
        }
        if refused || service.is_some() || request.starts_with(b"host:transport") {
            continue;
        }
        if request.starts_with(b"host:tport:") {
            if let Some(id) = le32(&down, pos).filter(|_| down.len() >= pos + 8) {
                answers.push(Node::new(format!("device number {id}"), pos..pos + 8));
                pos += 8;
            }
            continue;
        }
        // Answers with their length in front; a device list is sent again on every change.
        while fields <= MAX_NODES
            && let Some(r) = counted(&down, pos)
        {
            let label = format!("answer, {} bytes", r.len());
            let children = lines(&down[r.clone()], r.start);
            fields += 1 + children.len();
            answers.push(Node::new(label, pos..r.end).with(children));
            pos = r.end;
        }
    }
    let rest = [up[at..].to_vec(), down[pos..].to_vec()];
    if service.is_none() {
        for (nodes, all, from) in [(&mut asked, &up, at), (&mut answers, &down, pos)] {
            if from < all.len() {
                nodes.push(Node::new(format!("{} more bytes", all.len() - from), from..all.len()));
            }
        }
    }
    let mut parts = vec![part(SIDES[0], up, asked), part(SIDES[1], down, answers)];
    if let Some(service) = service {
        parts.extend(stream(&service, rest));
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        decode::{decode, tree_text},
        store::Flow,
    };

    /// Built from the protocol document: command, two arguments, length, sum of the bytes, magic.
    fn msg(command: &[u8; 4], a: u32, b: u32, body: &[u8]) -> Vec<u8> {
        let command = u32::from_le_bytes(*command);
        let sum = body.iter().map(|&b| u32::from(b)).sum();
        let head = [command, a, b, body.len() as u32, sum, !command];
        [head.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>(), body.to_vec()].concat()
    }

    fn packet(id: &[u8], n: u32, rest: &[u8]) -> Vec<u8> {
        [id, &n.to_le_bytes(), rest].concat()
    }

    fn shown_parts(talk: &[(bool, Vec<u8>)]) -> Vec<String> {
        let flow = Flow { kind: "tcp".into(), ..Flow::default() };
        let chunks: Vec<Chunk> =
            talk.iter().map(|(up, data)| Chunk { from_client: *up, ms: 0, data: data.clone() }).collect();
        decode(&flow, &chunks)
            .iter()
            .map(|p| {
                let mut s = format!("{}\n", p.title);
                tree_text(&p.nodes, 0, &mut s);
                s
            })
            .collect()
    }

    fn device_talk() -> Vec<(bool, Vec<u8>)> {
        let push = [
            packet(b"SND2", 9, b"/data/a,b"),
            packet(b"SND2", 0o100644, &4u32.to_le_bytes()),
            packet(b"DATA", 3, b"abc"),
            packet(b"DONE", 1700000000, b""),
            packet(b"LIST", 5, b"/data"),
        ]
        .concat();
        let (first, second) = push.split_at(20);
        let entry = [&7u32.to_le_bytes()[..], &1u32.to_le_bytes(), &3u32.to_le_bytes(), b"a,b"].concat();
        let listing =
            [packet(b"OKAY", 0, b""), packet(b"DENT", 0o100644, &entry), packet(b"DONE", 0, &[0; 12])].concat();
        vec![
            (true, msg(b"CNXN", 0x0100_0001, 1 << 20, b"host::features=shell_v2,cmd")),
            (false, msg(b"AUTH", 1, 0, &[9; 20])),
            (true, msg(b"AUTH", 2, 0, &[8; 256])),
            (true, msg(b"AUTH", 3, 0, b"QAAA me@pc\0")),
            (false, msg(b"CNXN", 0x0100_0001, 4096, b"device::ro.product.name=x;features=shell_v2")),
            (true, msg(b"OPEN", 1, 0, b"shell,v2,raw:id\0")),
            (false, msg(b"OKAY", 70, 1, b"")),
            (true, msg(b"OPEN", 2, 0, b"sync:\0")),
            (false, msg(b"OKAY", 71, 2, b"")),
            // One shell packet over two messages, with another stream in between.
            (false, msg(b"WRTE", 70, 1, &packet(b"\x01", 6, b"ro"))),
            (true, msg(b"WRTE", 2, 71, first)),
            (true, msg(b"WRTE", 2, 71, second)),
            (false, msg(b"WRTE", 70, 1, &[b"ot\r\n".as_slice(), &packet(b"\x03", 1, &[0])].concat())),
            (false, msg(b"WRTE", 71, 2, &listing)),
            (false, msg(b"CLSE", 70, 1, b"")),
            // The same number again is a new stream; the device opens one too.
            (true, msg(b"OPEN", 1, 0, b"shell:date\0")),
            (false, msg(b"OKAY", 72, 1, b"")),
            (false, msg(b"WRTE", 72, 1, b"Monday\n")),
            (false, msg(b"OPEN", 73, 0, b"tcp:8080\0")),
            (true, msg(b"OKAY", 9, 73, b"")),
            (false, msg(b"WRTE", 73, 9, b"CONNECT a.io:443 HTTP/1.1\r\n")),
        ]
    }

    fn server_talk() -> Vec<(bool, Vec<u8>)> {
        vec![
            (true, b"0012host:tport:serial:".to_vec()),
            (false, [b"OKAY".as_slice(), &5u64.to_le_bytes()].concat()),
            (true, b"000fshell,v2,raw:id".to_vec()),
            (false, [b"OKAY".to_vec(), packet(b"\x01", 5, b"root\n"), packet(b"\x03", 1, &[1])].concat()),
            (true, packet(b"\x04", 0, b"")),
        ]
    }

    #[test]
    fn device_streams_are_put_together() {
        let mut talk = device_talk();
        let parts = shown_parts(&talk);
        assert!(parts[0].contains("OPEN stream 1  shell,v2,raw:id\n"), "{}", parts[0]);
        assert!(parts[0].contains("AUTH public key QAAA me@pc\n"), "{}", parts[0]);
        assert!(parts[1].contains("AUTH token to sign, 20 bytes\n"), "{}", parts[1]);
        assert!(parts[1].contains("  features=shell_v2\n"), "{}", parts[1]);
        assert!(parts[1].contains("CLSE stream 70 to 1  shell,v2,raw:id\n"), "{}", parts[1]);
        assert_eq!(
            parts[2..],
            [
                "<- shell,v2,raw:id (17 bytes)\noutput, 6 bytes\n  root\nexit code 0\n",
                "-> sync: (61 bytes)\nSND2 /data/a,b\nSND2 mode 100644, flags 0x4\nDATA, 3 bytes\n\
                 DONE, modified 1700000000\nLIST /data\n",
                "<- sync: (51 bytes)\nOKAY\nDENT a,b  mode 100644, 7 bytes\nDONE\n",
                "<- shell:date (7 bytes)\nMonday\n",
                "<- tcp:8080 (27 bytes)\nCONNECT a.io:443 HTTP/1.1\n",
            ]
        );
        // Messages split and joined at any byte read the same.
        let whole = parts;
        talk = talk
            .into_iter()
            .flat_map(|(up, data)| data.chunks(5).map(|c| (up, c.to_vec())).collect::<Vec<_>>())
            .collect();
        assert_eq!(shown_parts(&talk), whole);
    }

    #[test]
    fn encrypted_debugging_is_named_not_guessed_at() {
        let hello = b"\x16\x03\x01\x00\x01\x01";
        let parts = shown_parts(&[
            (true, msg(b"CNXN", 0x0100_0001, 1 << 20, b"host::")),
            (false, msg(b"STLS", 0x0100_0000, 0, b"")),
            (true, [msg(b"STLS", 0x0100_0000, 0, b""), hello.to_vec()].concat()),
        ]);
        assert!(parts[0].ends_with("TLS from here on\n6 bytes, encrypted, cannot be decoded\n"), "{}", parts[0]);
    }

    #[test]
    fn server_requests_and_answers() {
        let parts = shown_parts(&server_talk());
        assert_eq!(
            parts,
            [
                "Client -> server (46 bytes)\nrequest host:tport:serial:\nrequest shell,v2,raw:id\n",
                "Server -> client (32 bytes)\nOKAY  host:tport:serial:\ndevice number 5\nOKAY  shell,v2,raw:id\n",
                "-> shell,v2,raw:id (5 bytes)\ninput closed, 0 bytes\n",
                "<- shell,v2,raw:id (16 bytes)\noutput, 5 bytes\n  root\nexit code 1\n",
            ]
        );
        let parts = shown_parts(&[(true, b"000chost:devices".to_vec()), (false, b"OKAY0009X1\tdevice".to_vec())]);
        assert!(parts[1].ends_with("answer, 9 bytes\n  X1\tdevice\n"), "{}", parts[1]);
        let parts = shown_parts(&[(true, b"0010host:transport:x".to_vec()), (false, b"FAIL0009not found".to_vec())]);
        assert!(parts[1].ends_with("FAIL not found\n"), "{}", parts[1]);
        // A number that only looks like a length is not ADB.
        assert_eq!(shown_parts(&[(true, b"0004abcd".to_vec())])[0], "Client -> server (8 bytes)\n0004abcd\n");
    }

    #[test]
    fn no_flow_can_make_an_endless_tree() {
        let lines = packet(b"\x01", 40_000, &b"a\n".repeat(20_000)).repeat(20);
        let hello = (true, msg(b"CNXN", 1, 1, b"host::"));
        let mut talk = vec![hello.clone()];
        for i in 1..100 {
            talk.push((true, msg(b"OPEN", i, 0, b"shell,v2:x")));
            talk.push((false, msg(b"OKAY", i, i, b"")));
            talk.push((false, msg(b"WRTE", i, i, &lines[..100_000])));
        }
        let messages = vec![hello, (false, msg(b"OKAY", 1, 1, b"").repeat(100_000))];
        let answers = vec![
            (true, b"0012host:track-devices".to_vec()),
            (false, [b"OKAY".to_vec(), [b"fffe".to_vec(), b"a\n".repeat(0x7fff)].concat().repeat(50)].concat()),
        ];
        for (talk, most) in [(talk, 70_000), (messages, 11_000), (answers, 11_000)] {
            let parts = shown_parts(&talk);
            let fields: usize = parts.iter().map(|p| p.lines().count()).sum();
            assert!((9_000..most).contains(&fields), "{fields}");
            assert!(parts.iter().any(|p| p.contains("not shown")));
        }
    }

    #[test]
    fn hostile_input_never_panics() {
        let samples: Vec<[Vec<u8>; 2]> = [device_talk(), server_talk()]
            .iter()
            .map(|talk| [true, false].map(|up| talk.iter().filter(|t| t.0 == up).flat_map(|t| t.1.clone()).collect()))
            .collect();
        let mut random = 1u32;
        for [up, down] in samples {
            for i in 0..up.len().max(down.len()) {
                // Cut short, one byte changed, and lengths that lie.
                for change in 0..4 {
                    let mut both = [up.clone(), down.clone()];
                    for side in &mut both {
                        random = random.wrapping_mul(1664525).wrapping_add(1013904223);
                        match change {
                            0 => side.truncate(i),
                            1 if i < side.len() => side[i] = (random >> 24) as u8,
                            2 if i < side.len() => side[i] = 0xff,
                            3 if i + 4 <= side.len() => side[i..i + 4].fill(0xff),
                            _ => {}
                        }
                    }
                    let [up, down] = both;
                    shown_parts(&[(true, up.clone()), (false, down.clone())]);
                    shell(&up);
                    for reply in [true, false] {
                        sync(&up[i.min(up.len())..], reply);
                        sync(&down[i.min(down.len())..], reply);
                    }
                }
            }
        }
    }
}
