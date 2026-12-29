//! Writes flows as a .pcap, the usual file of packet captures. Decrypted TLS is written as plain text.
//! The IP addresses are made up (10.1.x.x client, 10.2.x.x server); ports and bytes are real.

use std::{
    io::{self, Write},
    path::Path,
};

use crate::store::{Store, private_file};

const TCP: u8 = 6;
const UDP: u8 = 17;
const SYN: u8 = 0x02;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

fn packet(out: &mut impl Write, ms: u64, from: [u8; 4], to: [u8; 4], protocol: u8, payload: &[u8]) -> io::Result<()> {
    let total = 20 + payload.len();
    let mut ip = [0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[12..16].copy_from_slice(&from);
    ip[16..20].copy_from_slice(&to);
    let mut sum: u32 = ip.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    for n in [(ms / 1000) as u32, (ms % 1000) as u32 * 1000, total as u32, total as u32] {
        out.write_all(&n.to_le_bytes())?;
    }
    out.write_all(&ip)?;
    out.write_all(payload)
}

fn tcp(ports: (u16, u16), seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut s = Vec::with_capacity(20 + data.len());
    s.extend(ports.0.to_be_bytes());
    s.extend(ports.1.to_be_bytes());
    s.extend(seq.to_be_bytes());
    s.extend(ack.to_be_bytes());
    // header length, flags, window, checksum (not checked by default), urgent pointer
    s.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    s.extend(data);
    s
}

/// Reads one flow at a time: all of them together may not fit in memory.
fn write(out: &mut impl Write, store: &Store, ids: &[u64]) -> io::Result<()> {
    out.write_all(&0xa1b2_c3d4_u32.to_le_bytes())?;
    out.write_all(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
    out.write_all(&262_144_u32.to_le_bytes())?;
    out.write_all(&101_u32.to_le_bytes())?; // raw IP
    for &id in ids {
        let Some(flow) = store.get(id) else { continue };
        let chunks = store.chunks(id)?;
        let [hi, lo] = (flow.id as u16).to_be_bytes();
        let (client, server) = ([10, 1, hi, lo], [10, 2, hi, lo]);
        // Decrypted traffic on a TLS port would be read as TLS, so it is moved to the HTTP port.
        let decrypted = flow.kind == "https" || flow.kind == "tls";
        let port = if decrypted && matches!(flow.port, 443 | 8443) { 80 } else { flow.port };
        let up = (40000 + (flow.id % 20000) as u16, port);
        let down = (up.1, up.0);
        if flow.kind == "udp" {
            for c in &chunks {
                let data = &c.data[..c.data.len().min(65507)];
                let (ports, from, to) = if c.from_client { (up, client, server) } else { (down, server, client) };
                let mut segment =
                    [ports.0.to_be_bytes(), ports.1.to_be_bytes(), (8 + data.len() as u16).to_be_bytes(), [0, 0]]
                        .concat();
                segment.extend(data);
                packet(out, c.ms, from, to, UDP, &segment)?;
            }
            continue;
        }
        let Some(start) = chunks.first().map(|c| c.ms) else { continue };
        packet(out, start, client, server, TCP, &tcp(up, 0, 0, SYN, &[]))?;
        packet(out, start, server, client, TCP, &tcp(down, 0, 1, SYN | ACK, &[]))?;
        packet(out, start, client, server, TCP, &tcp(up, 1, 1, ACK, &[]))?;
        let (mut sent, mut received) = (1_u32, 1_u32);
        for c in &chunks {
            for data in c.data.chunks(16 * 1024) {
                let n = data.len() as u32;
                if c.from_client {
                    packet(out, c.ms, client, server, TCP, &tcp(up, sent, received, PSH | ACK, data))?;
                    sent = sent.wrapping_add(n);
                } else {
                    packet(out, c.ms, server, client, TCP, &tcp(down, received, sent, PSH | ACK, data))?;
                    received = received.wrapping_add(n);
                }
            }
        }
    }
    Ok(())
}

/// One flow as a capture in memory.
pub fn bytes(store: &Store, id: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    write(&mut out, store, &[id])?;
    Ok(out)
}

/// Writes the given flows to `path`. The file holds decrypted traffic, so only this user can read it.
pub fn export(store: &Store, ids: &[u64], path: &Path) -> io::Result<()> {
    let file = private_file().write(true).create(true).truncate(false).open(path)?;
    // Not for a pipe such as /dev/stdout.
    if file.metadata()?.is_file() {
        // The file may be an old one that others can read.
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        file.set_len(0)?;
    }
    let mut out = io::BufWriter::new(file);
    write(&mut out, store, ids)?;
    out.flush()
}
