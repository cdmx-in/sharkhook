//! Further protocol decoding by the dissectors of the packet analyser on this computer, when it has one. They know
//! thousands of protocols. A flow is handed over through a pipe, so no decrypted copy is left on disk.

use std::{
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use crate::{decode::Node, pcap, store::Store};

/// A larger flow is not handed over: what comes back is far larger still.
const MAX_FLOW: u64 = 1024 * 1024;
const MAX_OUTPUT: u64 = 4 * 1024 * 1024;
const MAX_FIELDS: usize = 10_000;

/// The protocols found in what each side sent, one tree per protocol.
#[derive(Default)]
pub struct Layers {
    pub client: Vec<Node>,
    pub server: Vec<Node>,
}

fn program() -> PathBuf {
    // On Windows by full path: a bare name is looked up next to this program first, often in Downloads.
    if cfg!(windows) { PathBuf::from(r"C:\Program Files\Wireshark\tshark.exe") } else { PathBuf::from("tshark") }
}

/// Nothing when there is no dissector, the flow is too large or it cannot be read.
pub fn dissect(store: &Store, id: u64) -> Option<Layers> {
    if store.size(id) > MAX_FLOW {
        return None;
    }
    let capture = pcap::bytes(store, id).ok()?;
    let mut command = Command::new(program());
    command.args(["-n", "-r", "-", "-V"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    // Or a console window appears for a moment.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    let mut child = command.spawn().ok()?;
    let mut input = child.stdin.take()?;
    std::thread::spawn(move || input.write_all(&capture));
    let output = child.stdout.take()?;
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = output.take(MAX_OUTPUT).read_to_end(&mut text);
        send.send(text)
    });
    // It reads what the network sent: one that hangs or says too much is ended.
    let text = receive.recv_timeout(Duration::from_secs(20));
    let _ = child.kill();
    let _ = child.wait();
    Some(parse(&String::from_utf8_lossy(&text.ok()?)))
}

/// Reads the indented text: a packet after the other, each with its layers from the outside in.
fn parse(text: &str) -> Layers {
    let mut out = Layers::default();
    let mut left = MAX_FIELDS;
    for packet in text.split("\nFrame ") {
        // The analyser sees our made-up addresses: 10.1.x.x is the client.
        let from_client = packet.contains("Src: 10.1.");
        let side = if from_client { &mut out.client } else { &mut out.server };
        let mut inside = false;
        // Trimmed: on Windows the last line of a packet keeps a lone `\r`.
        let mut lines = packet.lines().map(str::trim_end).peekable();
        while let Some(line) = lines.next() {
            if line.is_empty() || line.starts_with(' ') {
                continue;
            }
            let mut fields = Vec::new();
            while let Some(next) = lines.next_if(|l| l.starts_with(' ')) {
                let text = next.trim_start();
                fields.push(((next.len() - text.len()) / 4, text));
            }
            if line.starts_with("Transmission Control Protocol") || line.starts_with("User Datagram Protocol") {
                inside = true;
                continue;
            }
            // Notes about packets, bytes it could make nothing of, and dumps of them.
            let dump =
                line.split_once("  ").is_some_and(|d| d.0.len() == 4 && d.0.bytes().all(|b| b.is_ascii_hexdigit()));
            if !inside || dump || line.starts_with('[') || line.starts_with("Data (") || line.starts_with("TCP ") {
                continue;
            }
            if left > 0 {
                left -= 1;
                let children = tree(&fields, &mut 0, 1, &mut left);
                side.push(Node { label: line.to_string(), range: None, children });
            }
        }
    }
    out
}

fn tree(lines: &[(usize, &str)], at: &mut usize, depth: usize, left: &mut usize) -> Vec<Node> {
    let mut nodes = Vec::new();
    while let Some(&(level, text)) = lines.get(*at) {
        if level < depth || *left == 0 {
            break;
        }
        *at += 1;
        let children = tree(lines, at, level + 1, left);
        // Bracketed lines are its own remarks, not fields of the message.
        if !text.starts_with('[') {
            *left = left.saturating_sub(1);
            nodes.push(Node { label: text.to_string(), range: None, children });
        }
    }
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_protocols_above_the_transport_are_kept() {
        let text = "Frame 1: 40 bytes\n    Encapsulation type: Raw IP\nRaw packet data\n\
            Internet Protocol Version 4, Src: 10.1.0.1, Dst: 10.2.0.1\nTransmission Control Protocol, Len: 0\n\n\
            Frame 2: 90 bytes\nInternet Protocol Version 4, Src: 10.1.0.1, Dst: 10.2.0.1\n\
            Transmission Control Protocol, Len: 9\n    Source Port: 40001\n[2 Reassembled TCP Segments]\n    x\n\
            MQ Telemetry Transport Protocol\n    Header Flags: 0x10\n        0001 .... = Type: Connect\n    \
            [Response in frame: 3]\n\nFrame 3: 50 bytes\nInternet Protocol Version 4, Src: 10.2.0.1, Dst: 10.1.0.1\n\
            User Datagram Protocol\nData (4 bytes)\n\n0000  01 02 03 04   ....\n    Data: 01020304\n\n\
            Frame 4: 40 bytes\n";
        // As it comes on Windows.
        let layers = parse(&text.replace('\n', "\r\n"));
        assert_eq!(layers.client.len(), 1);
        assert_eq!(layers.client[0].label, "MQ Telemetry Transport Protocol");
        let mut shown = String::new();
        crate::decode::tree_text(&layers.client[0].children, 0, &mut shown);
        assert_eq!(shown, "Header Flags: 0x10\n  0001 .... = Type: Connect\n");
        assert!(layers.server.is_empty());
    }
}
