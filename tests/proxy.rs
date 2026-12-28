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
            line.strip_prefix("listening on ").unwrap().split(' ').next().unwrap().to_string()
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
    let (ok, message) = cli(&w, &["pcap", pcap.to_str().unwrap()]);
    assert!(ok, "{message}");
    let bytes = std::fs::read(&pcap).unwrap();
    assert_eq!(&bytes[..4], &0xa1b2_c3d4_u32.to_le_bytes());
    assert!(bytes.windows(request.len()).any(|w| w == request));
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
