//! For apps that do not know there is a proxy. The server is where the connection was going before a firewall rule
//! sent it here, or else the name the app gives: in its TLS handshake or in the Host header.

use std::{io, net::SocketAddr};

use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{LazyConfigAcceptor, rustls::server::Acceptor};

use crate::{
    proxy::{Proxy, QUIET, REMOTE, Target, authority, listen_addr, looks_http},
    wire::{bad, read_head},
};

/// `443`, `8443=*:443` or `8443=HOST:443`. HOST gets what names no server. The port is where servers listen,
/// when that is not the port we listen on. Returns a target with an empty host or port 0 for what was left out.
pub fn spec(spec: &str) -> io::Result<(String, Target)> {
    let (listen, target) = spec.split_once('=').unwrap_or((spec, ""));
    let (host, port) = if target.is_empty() { (String::new(), 0) } else { authority(target, 0)? };
    if port == 0 && !target.is_empty() {
        return Err(bad("the server needs a port too, like game.example.com:7000"));
    }
    let host = if host == "*" { String::new() } else { host };
    Ok((listen_addr(listen), Target { host, port, tls: false, ip: None }))
}

/// Where the client was going before a REDIRECT rule sent it to us.
#[cfg(target_os = "linux")]
fn redirected_from(tcp: &TcpStream, us: SocketAddr) -> Option<SocketAddr> {
    let socket = socket2::SockRef::from(tcp);
    let to = if us.ip().to_canonical().is_ipv4() { socket.original_dst_v4() } else { socket.original_dst_v6() };
    let to = canonical(to.ok()?.as_socket()?);
    (to != canonical(us)).then_some(to)
}

#[cfg(not(target_os = "linux"))]
fn redirected_from(_: &TcpStream, _: SocketAddr) -> Option<SocketAddr> {
    None
}

/// IPv4 addresses arrive as IPv6 ones on a socket that takes both.
pub fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// The commands that send other programs' connections to `addr`. They are printed, never run.
#[cfg(target_os = "linux")]
pub fn redirect_help(addr: SocketAddr) -> String {
    let (table, port) = (if addr.is_ipv4() { "iptables" } else { "ip6tables" }, addr.port());
    let rule = |chain: &str, who: &str| {
        format!("  {table} -t nat -A {chain} -p tcp -m multiport --dports 80,443{who} -j REDIRECT --to-ports {port}\n")
    };
    let mut out = format!(
        "To bring the connections of user APPUSER to {addr}, run this as root (to undo it, -D instead of -A):\n"
    );
    out += &rule("OUTPUT", " -m owner --uid-owner APPUSER");
    if !addr.ip().is_loopback() {
        out += "For devices that use this machine as their gateway:\n";
        out += &rule("PREROUTING", "");
    }
    out
}

/// The name a TLS client asks for, if its first message tells, and what was read of it to learn that.
async fn server_name(client: &mut BufReader<TcpStream>) -> io::Result<(Option<String>, Vec<u8>)> {
    let (mut acceptor, mut read) = (Acceptor::default(), Vec::new());
    loop {
        let data = client.fill_buf().await?;
        let mut rest = data;
        if rest.is_empty() || !matches!(acceptor.read_tls(&mut rest), Ok(1..)) {
            return Ok((None, read));
        }
        let taken = data.len() - rest.len();
        read.extend_from_slice(&data[..taken]);
        client.consume(taken);
        match acceptor.accept() {
            Ok(Some(hello)) => return Ok((hello.client_hello().server_name().map(str::to_string), read)),
            Ok(None) => {}
            Err(_) => return Ok((None, read)),
        }
    }
}

pub async fn serve(proxy: &Proxy, tcp: TcpStream, from: SocketAddr, fixed: &Target) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let us = tcp.local_addr()?;
    let meant = redirected_from(&tcp, us);
    let mut t = match meant {
        Some(to) => Target { host: to.ip().to_string(), port: to.port(), tls: false, ip: Some(to.ip()) },
        None => Target { port: if fixed.port == 0 { us.port() } else { fixed.port }, ..fixed.clone() },
    };
    let refuse = |kind: &str, t: &Target, why: &str| {
        let host = if t.host.is_empty() { "unknown" } else { &t.host }.to_string();
        let (flow, ..) = proxy.stream_flow(kind, &Target { host, ..t.clone() }, format!("not connected: {why}"))?;
        proxy.store.add(flow);
        Err(bad(why))
    };

    let mut client = BufReader::new(tcp);
    let silent = timeout(QUIET, client.fill_buf()).await.is_err();
    // Only now: our own connection is noted once it is made, and it says nothing before that.
    if meant.is_some_and(|to| proxy.dialed(canonical(from), to)) {
        return refuse("tcp", &t, "a firewall rule sends SharkHook's own connections back to it; leave its user out");
    }
    if silent && !t.host.is_empty() {
        let server = REMOTE.scope(false, proxy.who_speaks(&mut client, &t)).await;
        if let Some(server) = server {
            return proxy.join(Box::new(client), server, t, "tcp").await;
        }
    }
    const NO_NAME: &str = "the app names no server, so give the listener one to use (PORT=HOST:PORT)";
    match client.fill_buf().await? {
        [] => Ok(()),
        // Off: the name is only read, to know where to pass it all on to. No part of the handshake is ours.
        [0x16, ..] if !proxy.store.is_recording() => {
            let (named, read) = server_name(&mut client).await?;
            let remote = named.is_some() && REMOTE.get();
            t.host = named.unwrap_or(t.host);
            if t.host.is_empty() {
                return refuse("tls", &t, NO_NAME);
            }
            REMOTE.scope(remote, proxy.pass(client, &t, &read)).await
        }
        [0x16, ..] => {
            let start = LazyConfigAcceptor::new(Acceptor::default(), client).await?;
            let named = start.client_hello().server_name().map(str::to_string);
            let remote = named.is_some() && REMOTE.get();
            t.host = named.unwrap_or(t.host);
            if t.host.is_empty() {
                return refuse("tls", &t, NO_NAME);
            }
            REMOTE.scope(remote, proxy.handshake(start, t, true)).await
        }
        start if looks_http(start) => {
            let Some(head) = read_head(&mut client).await? else { return Ok(()) };
            let named = head.values("host").first().and_then(|h| authority(h, 80).ok());
            // An address instead of a name is how the client reached us, and says less than what we know.
            let named = named.filter(|(name, _)| t.host.is_empty() || name.parse::<std::net::IpAddr>().is_err());
            let remote = named.is_some() && REMOTE.get();
            if let Some((name, port)) = named {
                t.host = name;
                t.port = if meant.is_some() { t.port } else { port };
            }
            if t.host.is_empty() {
                return refuse("http", &t, NO_NAME);
            }
            REMOTE.scope(remote, proxy.serve(Box::new(client), Some(t), Some(head))).await
        }
        _ if t.host.is_empty() => refuse("tcp", &t, NO_NAME),
        _ => REMOTE.scope(false, proxy.raw(Box::new(client), t, "tcp", Vec::new())).await,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_target_is_optional() {
        let read = |s: &str| super::spec(s).map(|(listen, t)| (listen, t.host, t.port)).ok();
        let expect = |listen: &str, host: &str, port| Some((listen.to_string(), host.to_string(), port));
        assert_eq!(read("443"), expect("127.0.0.1:443", "", 0));
        assert_eq!(read("443="), expect("127.0.0.1:443", "", 0));
        assert_eq!(read("0.0.0.0:8443=*:443"), expect("0.0.0.0:8443", "", 443));
        assert_eq!(read("8443=game.example:7000"), expect("127.0.0.1:8443", "game.example", 7000));
        assert_eq!(read("8443=game.example"), None);
    }
}
