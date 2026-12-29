//! The messages of a WebSocket, put together from the recorded bytes of both sides. Lengths and compressed data come
//! from the other end: nothing is reserved on their word, and what is expanded and listed has a limit.

use std::ops::Range;

use flate2::{Decompress, FlushDecompress, Status};

use crate::{store::Chunk, wire::Head};

/// Compressed messages of one connection are expanded up to this many bytes, all together.
const MAX_EXPANDED: usize = 64 * 1024 * 1024;
/// A frame can be two bytes, so a recording of 16 MiB can hold millions of messages.
const MAX_MESSAGES: usize = 200_000;

const BROKEN: &str = "This message is compressed and cannot be expanded. These are its bytes as sent.";
const TOO_LARGE: &str =
    "SharkHook expands up to 64 MiB of compressed messages in a connection. These are the bytes as sent.";
const UNFINISHED: &str = "The rest of this message was not recorded.";

pub struct Message {
    pub from_client: bool,
    /// When its last bytes were seen.
    pub ms: u64,
    /// The first byte of its first frame.
    first: u8,
    pub frames: usize,
    /// Its size as sent, without the frames around it.
    pub wire: usize,
    pub data: Vec<u8>,
    /// What there is to know about `data`, or nothing.
    pub problem: &'static str,
    /// Where it stands in what its side sent.
    pub range: Range<usize>,
}

impl Message {
    pub fn kind(&self) -> &'static str {
        match self.first & 0x0f {
            0 => "continuation",
            1 => "text",
            2 => "binary",
            8 => "close",
            9 => "ping",
            10 => "pong",
            _ => "reserved",
        }
    }

    pub fn is_compressed(&self) -> bool {
        self.first & 0x48 == 0x40
    }

    pub fn is_expanded(&self) -> bool {
        self.is_compressed() && ![BROKEN, TOO_LARGE].contains(&self.problem)
    }
}

/// A message, or a control frame, of which the end has not come yet.
struct Partial {
    first: u8,
    begin: usize,
    frames: usize,
    wire: Vec<u8>,
}

/// One direction. Control frames may come between the frames of a message, so there can be one of each.
struct Side {
    from_client: bool,
    at: usize,
    /// The start of the frame being read: its flags, length and mask.
    head: Vec<u8>,
    /// How much of its payload is still to come, once the start is all there.
    left: Option<u64>,
    mask: [u8; 4],
    turn: usize,
    message: Option<Partial>,
    control: Option<Partial>,
    /// The compressor's window carries over between messages: after one that cannot be read, none can.
    inflate: Result<Decompress, &'static str>,
}

/// The length and the mask of a frame, once all of its start is there.
fn frame(head: &[u8]) -> Option<(u64, [u8; 4])> {
    let &[_, second, ref rest @ ..] = head else { return None };
    let short = second & 0x7f;
    let (length, mask) = rest.split_at_checked(if short == 126 { 2 } else { 8 * usize::from(short == 127) })?;
    let length = if length.is_empty() { short.into() } else { length.iter().fold(0, |n, &b| n << 8 | u64::from(b)) };
    Some((length, if second & 0x80 == 0 { [0; 4] } else { mask.try_into().ok()? }))
}

/// Undoes permessage-deflate, up to `room` bytes. On failure, what came out until then.
fn expand(z: &mut Decompress, wire: &[u8], room: usize) -> Result<Vec<u8>, (Vec<u8>, &'static str)> {
    let mut out = Vec::new();
    let mut block = vec![0; 32 * 1024];
    for mut rest in [wire, &[0, 0, 0xff, 0xff]] {
        loop {
            let (read, written) = (z.total_in(), z.total_out());
            let status = z.decompress(rest, &mut block, FlushDecompress::Sync);
            let (read, written) = ((z.total_in() - read) as usize, (z.total_out() - written) as usize);
            out.extend(&block[..written]);
            rest = &rest[read..];
            match status {
                _ if out.len() > room => return Err((out, TOO_LARGE)),
                Ok(Status::StreamEnd) => {
                    z.reset(false);
                    return Ok(out);
                }
                Ok(_) if rest.is_empty() && written < block.len() => break,
                Ok(_) if read + written > 0 => {}
                _ => return Err((out, BROKEN)),
            }
        }
    }
    Ok(out)
}

impl Side {
    fn new(from_client: bool, at: usize) -> Side {
        let inflate = Ok(Decompress::new(false));
        let (head, left, mask, turn) = (Vec::new(), None, [0; 4], 0);
        Side { from_client, at, head, left, mask, turn, message: None, control: None, inflate }
    }

    /// Stops for good once `out` holds `most` messages.
    fn read(&mut self, mut data: &[u8], ms: u64, room: &mut usize, most: usize, out: &mut Vec<Message>) {
        while out.len() < most {
            let left = match self.left {
                Some(left) => left,
                None => {
                    let Some((&byte, rest)) = data.split_first() else { return };
                    (data, self.at) = (rest, self.at + 1);
                    self.head.push(byte);
                    let Some((left, mask)) = frame(&self.head) else { continue };
                    (self.mask, self.turn) = (mask, 0);
                    let (first, begin) = (self.head[0], self.at - self.head.len());
                    let started = Partial { first, begin, frames: 1, wire: Vec::new() };
                    match &mut self.message {
                        _ if first & 0x08 != 0 => self.control = Some(started),
                        Some(open) if first & 0x0f == 0 => open.frames += 1,
                        message => *message = Some(started),
                    }
                    left
                }
            };
            let first = self.head[0];
            let slot = if first & 0x08 != 0 { &mut self.control } else { &mut self.message };
            let Some(open) = slot else { return };
            let n = left.min(data.len() as u64) as usize;
            open.wire.extend(data[..n].iter().zip(self.turn..).map(|(b, i)| b ^ self.mask[i % 4]));
            (data, self.at, self.turn) = (&data[n..], self.at + n, (self.turn + n) % 4);
            if n as u64 != left {
                self.left = Some(left - n as u64);
                return;
            }
            self.left = None;
            self.head.clear();
            if first & 0x88 != 0
                && let Some(whole) = slot.take()
            {
                out.push(self.message(whole, ms, room, ""));
            }
        }
    }

    fn message(&mut self, whole: Partial, ms: u64, room: &mut usize, problem: &'static str) -> Message {
        let Partial { first, begin, frames, wire } = whole;
        let range = begin..self.at;
        let mut message =
            Message { from_client: self.from_client, ms, first, frames, wire: wire.len(), data: wire, problem, range };
        if message.is_compressed() {
            let expanded = match &mut self.inflate {
                Ok(z) => expand(z, &message.data, *room),
                Err(why) => Err((Vec::new(), *why)),
            };
            match expanded {
                Ok(data) => {
                    *room -= data.len();
                    message.data = data;
                }
                // The start of a message that was cut off is worth reading.
                Err((data, BROKEN)) if !problem.is_empty() && !data.is_empty() => message.data = data,
                Err((_, why)) => {
                    message.problem = why;
                    self.inflate = Err(why);
                }
            }
        }
        message
    }

    /// What has begun and will not go on.
    fn finish(&mut self, ms: u64, room: &mut usize, out: &mut Vec<Message>) {
        self.control = None;
        if let Some(open) = self.message.take() {
            out.push(self.message(open, ms, room, UNFINISHED));
        }
    }
}

/// Both directions of a connection, read on as it is recorded.
pub struct Connection {
    pub messages: Vec<Message>,
    /// There were more messages than are listed.
    pub is_full: bool,
    sides: [Side; 2],
    /// Whether the request, and the answer that agrees to it, have been read past.
    open: [bool; 2],
    room: usize,
    last: u64,
}

impl Default for Connection {
    fn default() -> Connection {
        let sides = [Side::new(true, 0), Side::new(false, 0)];
        Connection { messages: Vec::new(), is_full: false, sides, open: [false; 2], room: MAX_EXPANDED, last: 0 }
    }
}

/// Whether this record is the last before a side's messages. Each head is recorded as one.
fn opens(chunk: &Chunk) -> bool {
    chunk.from_client || Head(chunk.data.clone()).status() == 101
}

impl Connection {
    /// Takes the next record of the flow.
    pub fn read(&mut self, chunk: &Chunk) {
        let side = usize::from(!chunk.from_client);
        if !self.open[side] {
            self.open[side] = opens(chunk);
            return;
        }
        if self.is_full {
            return;
        }
        self.last = chunk.ms;
        self.sides[side].read(&chunk.data, chunk.ms, &mut self.room, MAX_MESSAGES + 1, &mut self.messages);
        self.is_full = self.messages.len() > MAX_MESSAGES;
        self.messages.truncate(MAX_MESSAGES);
    }

    /// Nothing more will be recorded.
    pub fn finish(&mut self) {
        for side in &mut self.sides {
            side.finish(self.last, &mut self.room, &mut self.messages);
        }
    }
}

/// The request and the answer that opened the connection, without its messages.
pub fn opening(mut chunks: Vec<Chunk>) -> Vec<Chunk> {
    let mut open = [false; 2];
    chunks.retain(|c| {
        let open = &mut open[usize::from(!c.from_client)];
        !std::mem::replace(open, *open || opens(c))
    });
    chunks
}

/// The first `most` messages one side sent, whose first frame is at `at` in `data`.
pub fn one_side(data: &[u8], at: usize, most: usize) -> Vec<Message> {
    let (mut side, mut room, mut out) = (Side::new(false, at), MAX_EXPANDED, Vec::new());
    side.read(&data[at..], 0, &mut room, most, &mut out);
    if out.len() < most {
        side.finish(0, &mut room, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    fn chunk(from_client: bool, ms: u64, data: &[u8]) -> Chunk {
        Chunk { from_client, ms, data: data.to_vec() }
    }

    fn deflate(z: &mut Compress, data: &[u8], flush: FlushCompress) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 1024);
        z.compress_vec(data, &mut out, flush).unwrap();
        if out.ends_with(&[0, 0, 0xff, 0xff]) {
            out.truncate(out.len() - 4);
        }
        out
    }

    fn frame(first: u8, mask: Option<[u8; 4]>, data: &[u8]) -> Vec<u8> {
        let flag = if mask.is_some() { 0x80 } else { 0 };
        let mut out = vec![first];
        match data.len() {
            n @ 0..126 => out.push(flag | n as u8),
            n @ 126..0x1_0000 => out.extend([&[flag | 126], &(n as u16).to_be_bytes()[..]].concat()),
            n => out.extend([&[flag | 127], &(n as u64).to_be_bytes()[..]].concat()),
        }
        out.extend(mask.unwrap_or_default().iter().take(4 * usize::from(mask.is_some())));
        out.extend(data.iter().enumerate().map(|(i, b)| b ^ mask.unwrap_or_default()[i % 4]));
        out
    }

    const HEADS: [&[u8]; 3] =
        [b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 103 Early\r\n\r\n", b"HTTP/1.1 101 Switching Protocols\r\n\r\n"];

    fn opened() -> Connection {
        let mut c = Connection::default();
        for (from_client, head) in [(true, HEADS[0]), (false, HEADS[1]), (false, HEADS[2])] {
            c.read(&chunk(from_client, 1, head));
        }
        c
    }

    #[test]
    fn both_sides_are_read_in_the_order_of_time_however_they_were_cut() {
        let mut z = Compress::new(Compression::default(), false);
        let long = "one shark, two sharks, ".repeat(4000);
        let (one, two) =
            (deflate(&mut z, long.as_bytes(), FlushCompress::Sync), deflate(&mut z, b"one shark", FlushCompress::Sync));
        let mask = Some([1, 2, 3, 4]);
        let mut client =
            [frame(0x41, mask, &one[..5]), frame(0x89, mask, b"hi"), frame(0x80, mask, &one[5..])].concat();
        client.extend(frame(0xc1, mask, &two));
        let server = [frame(0x82, None, &[7; 70_000]), frame(0x81, None, b""), frame(0x88, None, b"\x03\xe8bye")];
        let server = server.concat();
        for step in [1, 3, 1000, 100_000] {
            let mut c = opened();
            for (i, part) in client.chunks(step).enumerate() {
                c.read(&chunk(true, 10 + i as u64, part));
            }
            server.chunks(step).for_each(|part| c.read(&chunk(false, 1_000_000, part)));
            c.finish();
            let got: Vec<_> = c.messages.iter().map(|m| (m.from_client, m.kind(), m.frames, m.data.len())).collect();
            let wanted = [
                (true, "ping", 1, 2),
                (true, "text", 2, long.len()),
                (true, "text", 1, 9),
                (false, "binary", 1, 70_000),
                (false, "text", 1, 0),
                (false, "close", 1, 5),
            ];
            assert_eq!(got, wanted, "{step}");
            assert!(c.messages[1].data == long.as_bytes() && c.messages[1].wire == one.len());
            assert!(c.messages.iter().all(|m| m.problem.is_empty()) && c.messages[1].ms <= c.messages[2].ms);
            assert_eq!(client[c.messages[2].range.clone()], frame(0xc1, mask, &two));
        }
    }

    #[test]
    fn a_compressor_may_end_its_stream_and_start_again() {
        let mut all = Vec::new();
        for text in ["first", "second"] {
            let mut z = Compress::new(Compression::default(), false);
            all.extend(frame(0xc1, None, &deflate(&mut z, text.as_bytes(), FlushCompress::Finish)));
        }
        let got: Vec<_> = one_side(&all, 0, 9).into_iter().map(|m| String::from_utf8(m.data).unwrap()).collect();
        assert_eq!(got, ["first", "second"]);
    }

    #[test]
    fn hostile_lengths_and_compressed_data_stay_within_limits() {
        // A gigabyte of zeros in a megabyte, then an ordinary message that needs the window of the one before.
        let mut z = Compress::new(Compression::best(), false);
        let mut bomb = Vec::new();
        let zeros = vec![0; 1 << 20];
        (0..1024).for_each(|_| {
            let mut out = Vec::with_capacity(1 << 16);
            z.compress_vec(&zeros, &mut out, FlushCompress::Sync).unwrap();
            bomb.extend(out);
        });
        let mut c = opened();
        c.read(&chunk(false, 2, &frame(0xc2, None, &bomb)));
        c.read(&chunk(false, 3, &frame(0xc1, None, &deflate(&mut z, b"after", FlushCompress::Sync))));
        c.read(&chunk(false, 4, &frame(0x81, None, b"plain")));
        // The most a length can say, of which little comes.
        c.read(&chunk(true, 5, b"\x81\xff\xff\xff\xff\xff\xff\xff\xff\xff\0\0\0\0start"));
        assert_eq!(c.messages.len(), 3);
        c.finish();
        let got: Vec<_> = c.messages.iter().map(|m| (m.data.len(), m.problem)).collect();
        let after = c.messages[1].wire;
        assert_eq!(got, [(bomb.len(), TOO_LARGE), (after, TOO_LARGE), (5, ""), (5, UNFINISHED)]);

        // Bytes that are not compressed at all, and the start of a message that is.
        let mut z = Compress::new(Compression::default(), false);
        let text: String = (0..500).map(|n| format!("{n} sharks, ")).collect();
        let whole = frame(0xc1, None, &deflate(&mut z, text.as_bytes(), FlushCompress::Sync));
        let cut = one_side(&whole[..whole.len() / 2], 0, 9);
        assert!(
            cut[0].problem == UNFINISHED && cut[0].data.starts_with(b"0 sharks, 1 sharks"),
            "{}",
            cut[0].data.len()
        );
        assert_eq!(one_side(&frame(0xc1, None, &[0xff; 9]), 0, 9)[0].problem, BROKEN);

        // Millions of the smallest frames.
        let mut c = opened();
        (0..300).for_each(|_| c.read(&chunk(false, 1, &b"\x81\0".repeat(1000))));
        assert!(c.is_full && c.messages.len() == MAX_MESSAGES);
        assert_eq!(one_side(&b"\xc1\0".repeat(1000), 0, 10).len(), 10);
    }

    #[test]
    fn the_opening_is_what_comes_before_the_messages() {
        let mut chunks: Vec<Chunk> = [(true, HEADS[0]), (true, b"\x81\0"), (false, HEADS[1]), (false, HEADS[2])]
            .into_iter()
            .map(|(from_client, data)| chunk(from_client, 1, data))
            .collect();
        chunks.push(chunk(false, 1, b"\x81\0"));
        let left: Vec<_> = opening(chunks).into_iter().map(|c| c.data).collect();
        assert_eq!(left, HEADS);
    }
}
