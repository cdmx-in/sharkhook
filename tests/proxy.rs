//! Runs the real program and sends traffic through it.

#![allow(deprecated)]

use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    },
};

struct SharkHook {
    child: Child,
    dir: PathBuf,
    /// Listening addresses, in the order they were asked for.
    addrs: Vec<String>,
}

impl Drop for SharkHook {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn command(dir: &std::path::Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sharkhook"));
    c.env("SHARKHOOK_HOME", dir.join("home")).arg("--project").arg(dir.join("project"));
    c
}

fn start(name: &str, args: &[&str], listeners: usize) -> SharkHook {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    let mut child = command(&dir)
        .args(["run", "--insecure", "--listen", "127.0.0.1:0"])
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let addrs = (0..listeners)
        .map(|_| {
            let line = lines.next().unwrap().unwrap();
            line.strip_prefix("Listening on ").unwrap().split(' ').next().unwrap().to_string()
        })
        .collect();
    // Keep draining, so the program never blocks on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));
    SharkHook { child, dir, addrs }
}

fn cli(w: &SharkHook, args: &[&str]) -> (bool, String) {
    let out = command(&w.dir).args(args).output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.success(), String::from_utf8_lossy(&text).into_owned())
}

async fn read_exact(r: &mut (impl AsyncRead + Unpin), n: usize) -> Vec<u8> {
    let mut buf = vec![0; n];
    let mut got = 0;
    while got < n {
        match timeout(Duration::from_secs(5), r.read(&mut buf[got..])).await {
            Ok(Ok(k)) if k > 0 => got += k,
            _ => break,
        }
    }
    buf.truncate(got);
    buf
}

type Script = Vec<(Vec<u8>, Vec<u8>)>;

/// Answers each connection by the script and reports every message it received.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, script: Script, seen: mpsc::UnboundedSender<Vec<u8>>) {
    for (expected, reply) in script {
        let got = read_exact(&mut s, expected.len()).await;
        if got.is_empty() {
            return;
        }
        seen.send(got).unwrap();
        s.write_all(&reply).await.unwrap();
        s.flush().await.unwrap();
    }
    let _ = read_exact(&mut s, 1).await;
}

async fn server(script: Script, tls: bool) -> (u16, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    let acceptor = tls.then(|| {
        let own = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(own.signing_key.serialize_der().into());
        let config =
            ServerConfig::builder().with_no_client_auth().with_single_cert(vec![own.cert.der().clone()], key).unwrap();
        TlsAcceptor::from(Arc::new(config))
    });
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (script, tx, acceptor) = (script.clone(), tx.clone(), acceptor.clone());
            tokio::spawn(async move {
                match acceptor {
                    Some(a) => serve(a.accept(tcp).await.unwrap(), script, tx).await,
                    None => serve(tcp, script, tx).await,
                }
            });
        }
    });
    (port, rx)
}

async fn exchange(s: &mut (impl AsyncRead + AsyncWrite + Unpin), send: &[u8], expect: &[u8]) {
    s.write_all(send).await.unwrap();
    s.flush().await.unwrap();
    let got = read_exact(s, expect.len()).await;
    assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(expect));
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nx-ODD:  kept \r\n\r\nhi";

async fn seen(rx: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<u8> {
    timeout(Duration::from_secs(5), rx.recv()).await.expect("nothing arrived").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn http_bytes_are_kept_across_keep_alive_chunks_and_continue() {
    let w = start("http", &[], 1);
    let head = b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nX-wEiRd:  two  spaces \r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n";
    let chunked = b"POST /b HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3;e=1\r\nabc\r\n0\r\nT: 1\r\n\r\n";
    let expect_head = b"POST /c HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n";
    let go_on = b"HTTP/1.1 100 Continue\r\n\r\n";
    let (port, mut rx) = server(
        vec![
            (head.to_vec(), OK.to_vec()),
            (chunked.to_vec(), OK.to_vec()),
            (expect_head.to_vec(), go_on.to_vec()),
            (b"body".to_vec(), OK.to_vec()),
        ],
        false,
    )
    .await;

    let mut client = TcpStream::connect(&w.addrs[0]).await.unwrap();
    // The client talks to a proxy: absolute URL and a header meant for the proxy.
    let proxied = |request: &[u8]| {
        let text = String::from_utf8_lossy(request).replacen(" /", &format!(" http://127.0.0.1:{port}/"), 1);
        text.replacen("\r\n", "\r\nProxy-Connection: keep-alive\r\n", 1).into_bytes()
    };
    exchange(&mut client, &proxied(head), OK).await;
    assert_eq!(seen(&mut rx).await, head);
    exchange(&mut client, &proxied(chunked), OK).await;
    assert_eq!(seen(&mut rx).await, chunked);
    exchange(&mut client, &proxied(expect_head), go_on).await;
    exchange(&mut client, b"body", OK).await;

    let (ok, list) = cli(&w, &["list"]);
    assert!(ok && list.contains("/a?x=1") && list.contains("POST") && list.lines().count() == 3, "{list}");
    let (_, raw) = cli(&w, &["show", "1", "--raw", "client"]);
    assert_eq!(raw.as_bytes(), head);

    // Captures hold secrets, and --project may be a directory others can read.
    #[cfg(unix)]
    for name in ["project/1.cap", "project/index.tsv", "home/ca.key"] {
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(w.dir.join(name)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn https_is_decrypted_resent_and_exported() {
    let w = start("https", &[], 1);
    let request = b"GET /secret HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer t\r\n\r\n";
    let (port, mut rx) = server(vec![(request.to_vec(), OK.to_vec())], true).await;

    let mut tcp = TcpStream::connect(&w.addrs[0]).await.unwrap();
    let connect = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
    exchange(&mut tcp, connect.as_bytes(), b"HTTP/1.1 200 Connection established\r\n\r\n").await;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(w.dir.join("home/ca.pem")).unwrap()).unwrap();
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = TlsConnector::from(Arc::new(config)).connect(name, tcp).await.unwrap();
    exchange(&mut tls, request, OK).await;
    assert_eq!(seen(&mut rx).await, request);

    let (ok, shown) = cli(&w, &["show", "1"]);
    assert!(ok && shown.contains("Authorization: Bearer t") && shown.contains("https://127.0.0.1"), "{shown}");

    let (ok, again) = cli(&w, &["resend", "1", "--insecure"]);
    assert!(ok && again.contains("resent") && again.contains("200 OK"), "{again}");
    assert_eq!(seen(&mut rx).await, request);

    let pcap = w.dir.join("out.pcap");
    // An older export that others can read must not stay that way.
    std::fs::write(&pcap, "old").unwrap();
    let (ok, message) = cli(&w, &["pcap", pcap.to_str().unwrap()]);
    assert!(ok, "{message}");
    let bytes = std::fs::read(&pcap).unwrap();
    assert_eq!(&bytes[..4], &0xa1b2_c3d4_u32.to_le_bytes());
    assert!(bytes.windows(request.len()).any(|w| w == request));
    #[cfg(unix)]
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&pcap).unwrap().permissions()) & 0o777,
        0o600
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ambiguous_request_passes_through_byte_for_byte() {
    let w = start("smuggle", &[], 1);
    let tail = b"0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: h\r\n\r\n";
    let request = |path: &str| {
        let head =
            format!("POST {path} HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding : chunked\r\n\r\n");
        [head.as_bytes(), tail].concat()
    };
    let (port, mut rx) = server(vec![(request("/"), OK.to_vec())], false).await;
    let mut client = TcpStream::connect(&w.addrs[0]).await.unwrap();
    exchange(&mut client, &request(&format!("http://127.0.0.1:{port}/")), OK).await;
    assert_eq!(seen(&mut rx).await, request("/"));
    let (_, list) = cli(&w, &["list"]);
    assert!(list.contains("irregular"), "{list}");
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_tls_and_udp_forwarders_record_both_directions() {
    let (tcp_port, mut tcp_rx) = server(vec![(b"\x00\x01ping".to_vec(), b"\x00\x02pong".to_vec())], false).await;
    let (tls_port, mut tls_rx) = server(vec![(b"\x08\x96\x01".to_vec(), b"\x08\x2a".to_vec())], true).await;
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            echo.send_to(&buf[..n], from).await.unwrap();
        }
    });
    let spec = |port: u16| format!("127.0.0.1:0=127.0.0.1:{port}");
    let args = ["--tcp", &spec(tcp_port), "--tls", &spec(tls_port), "--udp", &spec(udp_port)];
    let w = start("forward", &args, 4);

    let mut tcp = TcpStream::connect(&w.addrs[1]).await.unwrap();
    exchange(&mut tcp, b"\x00\x01ping", b"\x00\x02pong").await;
    assert_eq!(seen(&mut tcp_rx).await, b"\x00\x01ping");

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(w.dir.join("home/ca.pem")).unwrap()).unwrap();
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let tcp = TcpStream::connect(&w.addrs[2]).await.unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = TlsConnector::from(Arc::new(config)).connect(name, tcp).await.unwrap();
    exchange(&mut tls, b"\x08\x96\x01", b"\x08\x2a").await;
    assert_eq!(seen(&mut tls_rx).await, b"\x08\x96\x01");

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(&w.addrs[3]).await.unwrap();
    for message in [b"one".as_slice(), b"three"] {
        udp.send(message).await.unwrap();
        let mut buf = [0; 64];
        let n = timeout(Duration::from_secs(5), udp.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], message);
    }

    let (_, list) = cli(&w, &["list"]);
    let id =
        |kind: &str| list.lines().find(|l| l.contains(kind)).unwrap().split_whitespace().next().unwrap().to_string();
    let (_, decoded) = cli(&w, &["show", &id("tls://")]);
    assert!(decoded.contains("Protocol Buffers") && decoded.contains("1: 150"), "{decoded}");
    let (_, datagrams) = cli(&w, &["show", &id("udp://")]);
    assert!(datagrams.contains("-> datagram 1 (3 bytes)") && datagrams.contains("<- datagram 4"), "{datagrams}");
}

/// Greets and sends one request; returns the connection and the reply (10 bytes, for an IPv4 address).
async fn socks(addr: &str, command: u8, target: &[u8], port: u16) -> (TcpStream, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    exchange(&mut s, &[5, 2, 2, 0], &[5, 0]).await;
    s.write_all(&[&[5, command, 0], target, &port.to_be_bytes()].concat()).await.unwrap();
    let reply = read_exact(&mut s, 10).await;
    (s, reply)
}

const CONNECTED: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
const LOCAL: &[u8] = &[1, 127, 0, 0, 1];

#[tokio::test(flavor = "multi_thread")]
async fn socks_connect_reads_http_tls_and_raw_bytes() {
    let w = start("socks", &[], 1);
    let request = b"GET /socks HTTP/1.1\r\nHost: h\r\n\r\n";
    let (http, mut http_rx) = server(vec![(request.to_vec(), OK.to_vec())], false).await;
    let (tls, mut tls_rx) = server(vec![(request.to_vec(), OK.to_vec())], true).await;
    let (raw, mut raw_rx) = server(vec![(b"\x00\x01ping".to_vec(), b"\x00\x02pong".to_vec())], false).await;

    let (mut s, reply) = socks(&w.addrs[0], 1, b"\x03\x09127.0.0.1", http).await;
    assert_eq!(reply, CONNECTED);
    exchange(&mut s, request, OK).await;
    assert_eq!(seen(&mut http_rx).await, request);

    // The client connects by address and names the server only in its TLS handshake.
    let (s, reply) = socks(&w.addrs[0], 1, LOCAL, tls).await;
    assert_eq!(reply, CONNECTED);
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(w.dir.join("home/ca.pem")).unwrap()).unwrap();
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let name = ServerName::try_from("named.invalid").unwrap();
    let mut s = TlsConnector::from(Arc::new(config)).connect(name, s).await.unwrap();
    exchange(&mut s, request, OK).await;
    assert_eq!(seen(&mut tls_rx).await, request);

    let (mut s, reply) = socks(&w.addrs[0], 1, LOCAL, raw).await;
    assert_eq!(reply, CONNECTED);
    exchange(&mut s, b"\x00\x01ping", b"\x00\x02pong").await;
    assert_eq!(seen(&mut raw_rx).await, b"\x00\x01ping");

    // These start with a capital letter too, but are not HTTP/1. A method nobody has heard of is.
    let hello = b"SSH-2.0-client\r\n";
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    for bytes in [&hello[..], preface] {
        let (port, mut rx) = server(vec![(bytes.to_vec(), b"ok".to_vec())], false).await;
        let (mut s, _) = socks(&w.addrs[0], 1, LOCAL, port).await;
        exchange(&mut s, bytes, b"ok").await;
        assert_eq!(seen(&mut rx).await, bytes);
        assert!(cli(&w, &["list", &format!("tcp://127.0.0.1:{port}")]).1.lines().count() == 1);
    }
    let odd = b"BREW /pot HTTP/1.1\r\nHost: h\r\n\r\n";
    let (port, _rx) = server(vec![(odd.to_vec(), OK.to_vec())], false).await;
    let (mut s, _) = socks(&w.addrs[0], 1, LOCAL, port).await;
    exchange(&mut s, odd, OK).await;
    assert!(cli(&w, &["list", "BREW"]).1.contains("/pot"));

    let (_, list) = cli(&w, &["list"]);
    for url in [
        format!("http://127.0.0.1:{http}/socks"),
        format!("https://named.invalid:{tls}/"),
        format!("tcp://127.0.0.1:{raw}"),
    ] {
        assert!(list.contains(&url), "{url} is not in\n{list}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn socks_connects_over_ipv6() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else { return };
    let port = listener.local_addr().unwrap().port();
    let w = start("socks6", &[], 1);
    let target = [&[4][..], &std::net::Ipv6Addr::LOCALHOST.octets()].concat();
    let (mut s, reply) = socks(&w.addrs[0], 1, &target, port).await;
    assert_eq!(reply, CONNECTED);
    s.write_all(b"\x00six").await.unwrap();
    let (mut accepted, _) = timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
    assert_eq!(read_exact(&mut accepted, 4).await, b"\x00six");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_speaks_first_is_heard() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                s.write_all(b"220 ready\r\n").await.unwrap();
                let got = read_exact(&mut s, 6).await;
                s.write_all(&got).await.unwrap();
            });
        }
    });
    let w = start("banner", &[], 1);
    let (mut s, _) = socks(&w.addrs[0], 1, LOCAL, port).await;
    assert_eq!(read_exact(&mut s, 11).await, b"220 ready\r\n");
    exchange(&mut s, b"HELO\r\n", b"HELO\r\n").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_http_client_is_still_read_as_http() {
    let request = b"GET /late HTTP/1.1\r\nHost: h\r\n\r\n";
    let (port, _rx) = server(vec![(request.to_vec(), OK.to_vec())], false).await;
    let w = start("quiet", &[], 1);
    let (mut s, _) = socks(&w.addrs[0], 1, LOCAL, port).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    exchange(&mut s, request, OK).await;
    let (_, list) = cli(&w, &["list"]);
    assert!(list.contains("/late"), "{list}");
}

#[tokio::test(flavor = "multi_thread")]
async fn socks_refuses_what_it_cannot_do() {
    let w = start("socks-refused", &[], 1);
    let mut s = TcpStream::connect(&w.addrs[0]).await.unwrap();
    exchange(&mut s, &[5, 1, 2], &[5, 0xff]).await;
    assert_eq!(socks(&w.addrs[0], 2, LOCAL, 1).await.1[..2], [5, 7]);
    assert_eq!(socks(&w.addrs[0], 1, &[9], 1).await.1[..2], [5, 8]);
    assert_eq!(socks(&w.addrs[0], 1, b"\x03\x03a\nb", 1).await.1[..2], [5, 8]);
}

#[tokio::test(flavor = "multi_thread")]
async fn socks_udp_serves_only_its_client_and_ends_with_the_connection() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            echo.send_to(&buf[..n], from).await.unwrap();
        }
    });
    let w = start("socks-udp", &[], 1);
    let (control, reply) = socks(&w.addrs[0], 3, &[1, 0, 0, 0, 0], 0).await;
    assert_eq!(reply[..8], [5, 0, 0, 1, 127, 0, 0, 1]);
    let relay = ("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]]));
    let packet = |fragment: u8, data: &[u8]| [&[0, 0, fragment], LOCAL, &echo_port.to_be_bytes(), data].concat();
    let answer = async |s: &UdpSocket, wait: u64| {
        let mut buf = [0; 64];
        let n = timeout(Duration::from_millis(wait), s.recv(&mut buf)).await.ok()?.ok()?;
        Some(buf[..n].to_vec())
    };

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(relay).await.unwrap();
    client.send(&packet(0, b"one")).await.unwrap();
    assert_eq!(answer(&client, 5000).await, Some(packet(0, b"one")));

    // A fragment, a cut-off header and another sender get nothing; the client still works.
    client.send(&packet(1, b"part")).await.unwrap();
    client.send(&[0, 0, 0, 3, 200, b'x']).await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stranger.connect(relay).await.unwrap();
    stranger.send(&packet(0, b"mine")).await.unwrap();
    assert_eq!(answer(&stranger, 500).await, None);
    client.send(&packet(0, b"two")).await.unwrap();
    assert_eq!(answer(&client, 5000).await, Some(packet(0, b"two")));

    let (_, list) = cli(&w, &["list"]);
    assert!(list.contains(&format!("udp://127.0.0.1:{echo_port}")) && list.lines().count() == 1, "{list}");

    // A client that names its port keeps everyone else out from the start.
    let port = client.local_addr().unwrap().port();
    let (_named, reply) = socks(&w.addrs[0], 3, &[1, 0, 0, 0, 0], port).await;
    let named = ("127.0.0.1", u16::from_be_bytes([reply[8], reply[9]]));
    stranger.connect(named).await.unwrap();
    stranger.send(&packet(0, b"mine")).await.unwrap();
    assert_eq!(answer(&stranger, 500).await, None);
    client.connect(named).await.unwrap();
    client.send(&packet(0, b"three")).await.unwrap();
    assert_eq!(answer(&client, 5000).await, Some(packet(0, b"three")));
    client.connect(relay).await.unwrap();

    drop(control);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = client.send(&packet(0, b"late")).await;
    assert_eq!(answer(&client, 500).await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_early_answer_to_a_large_upload_reaches_the_client() {
    let w = start("early", &[], 1);
    let refusal = b"HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\n\r\nbig";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            // Closes with most of the upload unread, which resets the connection.
            read_exact(&mut tcp, 10).await;
            tcp.write_all(refusal).await.unwrap();
            // Windows throws away what it has received when a reset arrives, so there this server reads the
            // rest before it closes, as web servers do.
            if cfg!(windows) {
                tokio::spawn(async move {
                    let _ = tcp.shutdown().await;
                    let _ = tokio::io::copy(&mut tcp, &mut tokio::io::sink()).await;
                });
            }
        }
    });
    for _ in 0..20 {
        let client = TcpStream::connect(&w.addrs[0]).await.unwrap();
        let (mut r, mut s) = client.into_split();
        let head = format!("POST http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: h\r\nContent-Length: 4000000\r\n\r\n");
        let upload = tokio::spawn(async move {
            s.write_all(head.as_bytes()).await?;
            s.write_all(&vec![b'x'; 4_000_000]).await
        });
        let got = read_exact(&mut r, refusal.len()).await;
        assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(refusal));
        let _ = upload.await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn after_an_irregular_request_the_next_one_goes_to_its_own_server() {
    let w = start("irregular", &[], 1);
    let folded = b"GET / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n";
    let (port, mut rx) = server(vec![(folded.to_vec(), OK.to_vec())], false).await;
    let mut client = TcpStream::connect(&w.addrs[0]).await.unwrap();
    let request = String::from_utf8_lossy(folded).replace(" / ", &format!(" http://127.0.0.1:{port}/ "));
    exchange(&mut client, request.as_bytes(), OK).await;
    assert_eq!(seen(&mut rx).await, folded);
    // The connection ends, so the client has to open a new one for the next request.
    let _ = client.write_all(b"GET http://127.0.0.1:1/ HTTP/1.1\r\nCookie: for-b-only\r\n\r\n").await;
    assert_eq!(read_exact(&mut client, 1).await, b"");
    assert!(timeout(Duration::from_millis(300), rx.recv()).await.is_err(), "the first server got the second request");
}

#[tokio::test(flavor = "multi_thread")]
async fn odd_chunks_pass_through_unchanged_and_ssh_is_not_read_as_http() {
    let w = start("odd", &[], 1);
    let odd = b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n";
    let (port, mut rx) = server(vec![(odd.to_vec(), OK.to_vec())], false).await;
    let mut client = TcpStream::connect(&w.addrs[0]).await.unwrap();
    let request = String::from_utf8_lossy(odd).replace(" / ", &format!(" http://127.0.0.1:{port}/ "));
    exchange(&mut client, request.as_bytes(), OK).await;
    assert_eq!(seen(&mut rx).await, odd);

    let (port, _rx) = server(vec![(b"SSH-2.0-client\r\n".to_vec(), b"SSH-2.0-server\r\n".to_vec())], false).await;
    let mut client = TcpStream::connect(&w.addrs[0]).await.unwrap();
    let connect = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
    exchange(&mut client, connect.as_bytes(), b"HTTP/1.1 200 Connection established\r\n\r\n").await;
    exchange(&mut client, b"SSH-2.0-client\r\n", b"SSH-2.0-server\r\n").await;
    let (_, list) = cli(&w, &["list"]);
    assert!(list.contains(&format!("tcp://127.0.0.1:{port}")), "{list}");
}

/// Stands in for the browser: notes its arguments and closes at once.
#[cfg(unix)]
#[test]
fn the_browser_command_points_the_browser_at_its_own_proxy_and_certificate() {
    use std::os::unix::fs::PermissionsExt;
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("browser");
    let _ = std::fs::remove_dir_all(&dir);
    let program = dir.join("home/browser/chrome-linux64/chrome");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    let write = |script: &str| {
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = command(&dir).args(["browser", "https://example.test/"]).output().unwrap();
        assert!(!out.status.success());
        String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned()
    };

    let args = dir.join("args");
    let text = write(&format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", args.display()));
    assert!(text.contains("closed at once"), "{text}");
    let args = std::fs::read_to_string(args).unwrap();
    let args: Vec<&str> = args.lines().collect();
    let value = |name: &str| args.iter().find_map(|a| a.strip_prefix(name)).unwrap_or_else(|| panic!("{name}"));
    assert!(text.contains(&format!("the proxy on {}.\n", value("--proxy-server="))), "{text}");
    assert_eq!(value("--ignore-certificate-errors-spki-list=").len(), 44);
    assert_eq!(value("--user-data-dir="), dir.join("project/browser-profile").to_str().unwrap());
    assert_eq!(args.last(), Some(&"https://example.test/"));

    let text =
        write("#!/bin/sh\necho 'error while loading shared libraries: libnss3.so' >&2\necho more >&2\nexit 127\n");
    assert!(text.contains("127") && text.contains("libnss3.so"), "{text}");
}

/// A TLS connection that trusts SharkHook's certificate and asks for `name`.
async fn tls_to(w: &SharkHook, addr: &str, name: &str) -> impl AsyncRead + AsyncWrite + Unpin + use<> {
    tls_over(w, TcpStream::connect(addr).await.unwrap(), name).await
}

async fn tls_over(w: &SharkHook, tcp: TcpStream, name: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(w.dir.join("home/ca.pem")).unwrap()).unwrap();
    let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(name.to_string()).unwrap(), tcp).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_transparent_listener_finds_the_server_by_name() {
    let request = b"GET /tls HTTP/1.1\r\nHost: other\r\n\r\n";
    let (tls, mut tls_rx) = server(vec![(request.to_vec(), OK.to_vec())], true).await;
    let ping = (b"\x00\x01ping".to_vec(), b"\x00\x02pong".to_vec());
    let (raw, mut raw_rx) = server(vec![ping], false).await;
    let banner = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let banner_port = banner.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = banner.accept().await {
            s.write_all(b"220 ready\r\n").await.unwrap();
            read_exact(&mut s, 1).await;
        }
    });
    let args = [
        ["--transparent", &format!("127.0.0.1:0=*:{tls}")],
        ["--transparent", &format!("127.0.0.1:0=127.0.0.1:{raw}")],
        ["--transparent", &format!("127.0.0.1:0=127.0.0.1:{banner_port}")],
        ["--resolve", "Named.invalid=127.0.0.1"],
    ];
    let w = start("transparent", args.as_flattened(), 4);

    let mut s = tls_to(&w, &w.addrs[1], "named.invalid").await;
    exchange(&mut s, request, OK).await;
    assert_eq!(seen(&mut tls_rx).await, request);

    // The Host header names the port too, and is forwarded as it came. It wins over the fixed target.
    let head = |port: u16| format!("GET /plain HTTP/1.1\r\nHost: named.invalid:{port}\r\n\r\n").into_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain = head(listener.local_addr().unwrap().port());
    for addr in &w.addrs[1..3] {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(&plain).await.unwrap();
        let (mut got, _) = timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
        assert_eq!(read_exact(&mut got, plain.len()).await, plain);
        got.write_all(OK).await.unwrap();
        assert_eq!(read_exact(&mut s, OK.len()).await, OK);
    }

    // Other bytes go to the fixed target; so does a client that waits for the server.
    let mut s = TcpStream::connect(&w.addrs[2]).await.unwrap();
    exchange(&mut s, b"\x00\x01ping", b"\x00\x02pong").await;
    assert_eq!(seen(&mut raw_rx).await, b"\x00\x01ping");
    let mut s = TcpStream::connect(&w.addrs[3]).await.unwrap();
    assert_eq!(read_exact(&mut s, 11).await, b"220 ready\r\n");

    // Without one they are refused, and that can be seen.
    let mut s = TcpStream::connect(&w.addrs[1]).await.unwrap();
    s.write_all(b"\x00\x01ping").await.unwrap();
    assert_eq!(read_exact(&mut s, 1).await, b"");
    let (_, list) = cli(&w, &["list"]);
    for part in [&format!("https://named.invalid:{tls}/tls"), &format!("tcp://127.0.0.1:{raw}"), "names no server"] {
        assert!(list.contains(part), "{part} is not in\n{list}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_points_at_sharkhook_does_not_loop() {
    let free = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let udp = format!("{free}=loop.invalid:{}", free.port());
    // The one open to other machines comes last: a warning follows its line.
    let w = start("loop", &["--resolve", "loop.invalid=127.0.0.1", "--udp", &udp, "--transparent", "0.0.0.0:0"], 3);
    let port = w.addrs[2].rsplit(':').next().unwrap();
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
    s.write_all(format!("GET / HTTP/1.1\r\nHost: loop.invalid:{port}\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_exact(&mut s, 12).await, b"HTTP/1.1 502");
    UdpSocket::bind("127.0.0.1:0").await.unwrap().send_to(b"ping", free).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_, list) = cli(&w, &["list"]);
    assert!(list.matches("SharkHook itself").count() == 2 && list.lines().count() == 2, "{list}");
}

/// A DNS answer to `query` with the given IPv4 address, or a long one without.
fn dns_reply(query: &[u8], ip: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = [&query[..2], &[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0], &query[12..]].concat();
    out.extend([0xc0, 12, 0, if ip.is_some() { 1 } else { 16 }, 0, 1, 0, 0, 0, 1]);
    let data = ip.map_or_else(|| [&[200][..], &[b'x'; 200]].concat(), |ip| ip.to_vec());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

fn dns_query(name: &str, kind: u8) -> Vec<u8> {
    let mut out = vec![7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.extend([0, 0, kind, 0, 1]);
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_answers_chosen_names_and_asks_upstream_for_the_rest() {
    // The upstream resolver: 127.0.0.1 for every A query, long text for the rest.
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap().to_string();
    let (tx, mut asked) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = upstream.recv_from(&mut buf).await {
            tx.send(buf[..n].to_vec()).unwrap();
            // An answer to another question comes first and must be ignored.
            upstream.send_to(&dns_reply(&dns_query("forged.test", 1), Some([6, 6, 6, 6])), from).await.unwrap();
            let ip = (buf[n - 3] == 1).then_some([127, 0, 0, 1]);
            upstream.send_to(&dns_reply(&buf[..n], ip), from).await.unwrap();
        }
    });
    let request = b"GET /found HTTP/1.1\r\nHost: h\r\n\r\n";
    let (tls, _rx) = server(vec![(request.to_vec(), OK.to_vec())], true).await;
    let args = [
        ["--dns", "127.0.0.1:0"],
        ["--dns-name", "Game.test"],
        ["--resolver", &upstream_addr],
        ["--transparent", &format!("127.0.0.1:0=*:{tls}")],
    ];
    let w = start("dns", args.as_flattened(), 4);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(&w.addrs[1]).await.unwrap();
    let ask = async |query: &[u8]| {
        client.send(query).await.unwrap();
        let mut buf = [0; 2048];
        let n = timeout(Duration::from_secs(1), client.recv(&mut buf)).await.ok()?.ok()?;
        Some(buf[..n].to_vec())
    };

    let ours = ask(&dns_query("gAme.test", 1)).await.unwrap();
    assert!(ours.ends_with(&[0, 4, 127, 0, 0, 1]) && ours[7] == 1, "{ours:?}");
    // No IPv6 address and no HTTPS record: the client falls back to what we answered.
    for kind in [28, 65] {
        assert_eq!(ask(&dns_query("game.test", kind)).await.unwrap()[2..8], [0x81, 0x80, 0, 1, 0, 0]);
    }
    assert!(asked.try_recv().is_err());
    let other = dns_query("other.test", 16);
    assert_eq!(ask(&other).await.unwrap(), dns_reply(&other, None));
    assert_eq!(seen(&mut asked).await, other);

    // Over TCP, with the length in front.
    let mut s = TcpStream::connect(&w.addrs[2]).await.unwrap();
    let query = dns_query("game.test", 1);
    s.write_all(&[&[0, query.len() as u8], &query[..]].concat()).await.unwrap();
    assert_eq!(read_exact(&mut s, 2 + ours.len()).await.len(), 2 + ours.len());

    // Junk and answers get nothing, and the server lives on.
    for junk in [&b""[..], b"x", &[0xff; 600], &ours, &query[..20]] {
        client.send(junk).await.unwrap();
    }
    assert_eq!(ask(&query).await.unwrap()[2..8], ours[2..8]);

    // SharkHook finds real addresses through the same resolver.
    let mut s = tls_to(&w, &w.addrs[3], "game.test").await;
    exchange(&mut s, request, OK).await;
    let (_, list) = cli(&w, &["list"]);
    assert!(list.contains(&format!("https://game.test:{tls}/found")), "{list}");
}

/// One WebSocket frame, masked as a client's is or not. `first` holds its flags and its type.
fn ws_frame(first: u8, masked: bool, data: &[u8]) -> Vec<u8> {
    let mask = if masked { [9, 8, 7, 6] } else { [0; 4] };
    let mut out = vec![first, 126 | if masked { 0x80 } else { 0 }];
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(&mask[..if masked { 4 } else { 0 }]);
    out.extend(data.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
    out
}

/// Two compressed messages, the first in three frames with a ping between them, then one that is not compressed.
fn ws_messages(masked: bool, name: &str) -> Vec<u8> {
    let mut z = flate2::Compress::new(flate2::Compression::default(), false);
    let mut deflate = |text: String| {
        let mut out = Vec::with_capacity(4096);
        z.compress_vec(text.as_bytes(), &mut out, flate2::FlushCompress::Sync).unwrap();
        out.truncate(out.len() - 4);
        out
    };
    let (one, two) = (deflate(format!("{name} says hello, {name} waves")), deflate(format!("{name} waves again")));
    [
        ws_frame(0x41, masked, &one[..4]),
        ws_frame(0x89, masked, b"still there"),
        ws_frame(0x00, masked, &one[4..9]),
        ws_frame(0x80, masked, &one[9..]),
        ws_frame(0xc1, masked, &two),
        ws_frame(0x81, masked, format!("{name} plainly").as_bytes()),
    ]
    .concat()
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_messages_are_readable_while_the_connection_is_open() {
    let w = start("websocket", &[], 1);
    let request = b"GET /chat HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                    Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n";
    let agreed = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                   Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
    let (sent, answer) = (ws_messages(true, "app"), ws_messages(false, "server"));
    let script = vec![(request.to_vec(), agreed.to_vec()), (sent.clone(), answer.clone())];

    // Browsers ask for a tunnel for ws:// too. Some other clients ask the proxy itself.
    for (n, how) in ["ws tunnel", "wss", "ws"].into_iter().enumerate() {
        let (port, mut rx) = server(script.clone(), how == "wss").await;
        let mut tcp = TcpStream::connect(&w.addrs[0]).await.unwrap();
        let mut request = request.to_vec();
        if how == "ws" {
            let whole = format!("GET ws://127.0.0.1:{port}/chat");
            request = [whole.as_bytes(), &request[b"GET /chat".len()..]].concat();
        } else {
            let connect = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
            exchange(&mut tcp, connect.as_bytes(), b"HTTP/1.1 200 Connection established\r\n\r\n").await;
        }
        let mut client: Box<dyn Both> = match how {
            "wss" => Box::new(tls_over(&w, tcp, "127.0.0.1").await),
            _ => Box::new(tcp),
        };
        // Neither side gets a byte that the other did not send.
        exchange(&mut client, &request, agreed).await;
        assert_eq!(seen(&mut rx).await, script[0].0, "{how}");
        client.write_all(&sent).await.unwrap();
        client.flush().await.unwrap();
        assert_eq!(read_exact(&mut client, answer.len()).await, answer, "{how}");
        assert_eq!(seen(&mut rx).await, sent, "{how}");

        let id = (n + 1).to_string();
        let (_, shown) = cli(&w, &["show", &id]);
        assert!(shown.contains("WebSocket") && !shown.contains("closed"), "{how}: {shown}");
        for name in ["app", "server"] {
            for text in ["says hello", "waves again", "plainly"] {
                assert!(shown.contains(&format!("\n  {name} {text}")), "{how}: {shown}");
            }
        }
        assert_eq!(shown.matches("in 3 frames").count(), 2, "{how}: {shown}");
        drop(client);
        let mut list = String::new();
        for _ in 0..50 {
            list = cli(&w, &["list", "closed"]).1;
            if list.lines().count() == n + 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(list.lines().count(), n + 1, "{how}: {list}");
    }

    // Exports hold it as it was sent.
    let pcap = w.dir.join("out.pcap");
    assert!(cli(&w, &["pcap", pcap.to_str().unwrap()]).0);
    let bytes = std::fs::read(&pcap).unwrap();
    assert!(bytes.windows(sent.len()).any(|w| w == sent) && bytes.windows(answer.len()).any(|w| w == answer));
}

trait Both: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Both for T {}
