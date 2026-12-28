//! SharkHook: see, decode, hold and resend the traffic of apps you are allowed to test.
#![deny(unsafe_code)]
// ponytail: the `ring` TLS backend (flagged by rustls for having no post-quantum key exchange)
// keeps the binary small and cross-compiles cleanly; aws-lc-rs is the upgrade.
#![allow(deprecated)]

mod android;
mod browser;
mod ca;
mod decode;
mod dns;
mod gui;
mod intercept;
mod pcap;
mod proto;
mod proxy;
mod store;
mod transparent;
mod wire;

use std::{
    error::Error,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use dns::{Names, plain};
use proxy::{DEFAULT_LISTEN, Mode, Proxy, forward_spec, listen_addr};
use store::Store;

const HELP: &str = "SharkHook shows you what an app sends and receives, and lets you change it.

  sharkhook                     Open the window
  sharkhook browser [URL...]    Open a test browser that is ready to use, and record until you close it
  sharkhook browser --download  Get Google's Chrome for Testing, if you have no browser it can use
  sharkhook android             Record the web traffic of an Android device connected with USB debugging
  sharkhook android --off       Put a device back after a crash or an unplugged cable
  sharkhook run                 Record without a window, until you press Ctrl-C
  sharkhook licenses            Print the licences of what is inside

Look at what was recorded:
  sharkhook list [TEXT]         List the flows, or only those that contain TEXT
  sharkhook show ID             Decode one flow
  sharkhook resend ID           Send a request again
  sharkhook pcap FILE [ID...]   Save flows for Wireshark. The file holds decrypted traffic
  sharkhook ca                  Print where the certificate is that your app must trust

Where apps connect (window, run, browser and android):
  --listen ADDR                 The HTTP, HTTPS and SOCKS5 proxy. Normally 127.0.0.1:8080, or any free port
                                for browser. 'none' leaves it out
  --tcp PORT=HOST:PORT          Pass TCP connections on to one server
  --tls PORT=HOST:PORT          The same, and decrypt TLS on the way
  --udp PORT=HOST:PORT          Pass UDP datagrams on to one server
  --transparent PORT[=HOST:PORT]
                                For apps that ignore proxy settings. Finds the server from the name the app
                                asks for, or from an iptables REDIRECT. Anything else goes to HOST
  --dns ADDR:PORT               A DNS server that leads the names given with --dns-name here, and asks
                                --resolver for the rest

Names, for when a hosts file or DNS leads them here:
  --resolve NAME=IP             The real address of NAME
  --resolver IP[:PORT]          The DNS server to ask for real addresses
  --dns-name NAME               A name for --dns. *.NAME stands for everything below it

More:
  --project DIR                 Keep the flows in DIR
  --insecure                    Accept any certificate from servers
  --serial SERIAL               android: which device, if several are connected
  --raw client|server           show: print the bytes that side sent, and nothing else
  --file FILE                   resend: send what is in FILE instead

Only test systems you own or are allowed to test.";

#[derive(Default)]
struct Options {
    words: Vec<String>,
    listen: Option<String>,
    forwards: Vec<(String, Mode)>,
    project: Option<PathBuf>,
    insecure: bool,
    download: bool,
    raw: Option<String>,
    file: Option<PathBuf>,
    serial: Option<String>,
    off: bool,
    names: Names,
}

fn options(mut args: impl Iterator<Item = String>) -> Result<Options, Box<dyn Error>> {
    let mut o = Options::default();
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{a} needs a value after it. See: sharkhook --help"));
        match a.as_str() {
            "--listen" => o.listen = Some(value()?),
            "--tcp" | "--tls" | "--udp" => {
                let (listen, target) = forward_spec(&value()?, a == "--tls")?;
                let mode = match a.as_str() {
                    "--tcp" => Mode::Tcp(target),
                    "--tls" => Mode::Tls(target),
                    _ => Mode::Udp(target),
                };
                o.forwards.push((listen, mode));
            }
            "--transparent" => {
                let (listen, target) = transparent::spec(&value()?)?;
                o.forwards.push((listen, Mode::Transparent(target)));
            }
            "--dns" => {
                let listen = listen_addr(&value()?);
                o.forwards.push((listen.clone(), Mode::Dns { udp: true }));
                o.forwards.push((listen, Mode::Dns { udp: false }));
            }
            "--dns-name" => o.names.ours.push(plain(&value()?)),
            "--resolve" => {
                let v = value()?;
                let (name, ip) = v
                    .split_once('=')
                    .ok_or("--resolve needs a name and its address, like api.example.com=192.0.2.7")?;
                o.names
                    .fixed
                    .insert(plain(name), ip.parse().map_err(|_| format!("{ip} is not an IP address, like 192.0.2.7"))?);
            }
            "--resolver" => {
                let v = value()?;
                o.names.upstream =
                    Some(dns::resolver(&v).ok_or(format!("--resolver needs an IP address, like 1.1.1.1, not {v}"))?);
            }
            "--project" => o.project = Some(value()?.into()),
            "--insecure" => o.insecure = true,
            "--download" => o.download = true,
            "--raw" => o.raw = Some(value()?),
            "--file" => o.file = Some(value()?.into()),
            "--serial" => o.serial = Some(value()?),
            "--off" => o.off = true,
            "-h" | "--help" => o.words.insert(0, "help".into()),
            _ if a.starts_with('-') => return Err(format!("There is no option {a}. See: sharkhook --help").into()),
            _ => o.words.push(a),
        }
    }
    if o.names.upstream.is_none() && o.forwards.iter().any(|(_, m)| matches!(m, Mode::Dns { .. })) {
        return Err(
            "--dns also needs --resolver, the DNS server to ask for all other names, like --resolver 1.1.1.1".into()
        );
    }
    Ok(o)
}

/// Where the certificate authority and the default project live.
fn home() -> Result<PathBuf, Box<dyn Error>> {
    if let Some(dir) = std::env::var_os("SHARKHOOK_HOME") {
        return Ok(dir.into());
    }
    Ok(std::env::home_dir()
        .ok_or("Your home folder was not found. Set SHARKHOOK_HOME to a folder to use")?
        .join(".sharkhook"))
}

fn open_proxy(o: &Options) -> Result<Arc<Proxy>, Box<dyn Error>> {
    let home = home()?;
    let ca = ca::Ca::load_or_create(&home)?;
    let store = Store::open(&o.project.clone().unwrap_or_else(|| home.join("project")))?;
    let proxy = Proxy::new(store, ca, o.insecure);
    *proxy.names.lock().unwrap() = o.names.clone();
    Ok(Arc::new(proxy))
}

/// Starts every listener asked for. Must run inside the tokio runtime.
fn start(proxy: &Arc<Proxy>, listen: Option<&str>, forwards: Vec<(String, Mode)>) -> Result<(), Box<dyn Error>> {
    let http = listen.unwrap_or(DEFAULT_LISTEN);
    let http = (http != "none").then(|| (http.to_string(), Mode::Http));
    for (addr, mode) in http.into_iter().chain(forwards) {
        proxy.listen(&addr, mode).map_err(|e| format!("Could not listen on {addr}: {e}."))?;
    }
    Ok(())
}

fn command(o: Options) -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut out = io::stdout();
    let word = o.words.first().map(String::as_str).unwrap_or_default().to_string();
    match word.as_str() {
        "help" => writeln!(out, "{HELP}")?,
        "licenses" | "licences" => {
            let packed: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/notices.gz"));
            io::copy(&mut flate2::read::GzDecoder::new(packed), &mut out)?;
        }
        "ca" => writeln!(out, "{}", ca::Ca::load_or_create(&home()?)?.path.display())?,
        "" => {
            let proxy = open_proxy(&o)?;
            let _inside = runtime.enter();
            // A port in use is shown in the window instead of closing it.
            let problem = start(&proxy, o.listen.as_deref(), o.forwards).err().map(|e| e.to_string());
            let android = Arc::new(android::Android::new(&home()?));
            let _put_back = android::PutBack(android.clone());
            let problem = problem.or_else(|| android.left_behind());
            gui::run(proxy, android, runtime.handle().clone(), home()?, problem)?;
        }
        "browser" if o.download => runtime.block_on(async {
            let offer = browser::lookup().await?;
            writeln!(out, "Downloading {offer}")?;
            let home = home()?;
            let progress = |mb| drop(write!(io::stderr(), "\r{mb} MB"));
            let done = browser::download(&offer, home.clone(), progress).await;
            writeln!(io::stderr())?;
            done?;
            let program = browser::find(&home).ok_or("The download finished, but holds no browser. Try again")?;
            writeln!(out, "Ready: {}\nStart it with: sharkhook browser", program.display())?;
            Ok::<_, Box<dyn Error>>(())
        })?,
        "browser" => {
            let program = browser::find(&home()?)
                .ok_or_else(|| format!("{} Install one, or run: sharkhook browser --download", browser::NONE_FOUND))?;
            let proxy = open_proxy(&o)?;
            let _inside = runtime.enter();
            // Any free port: the browser is told which, and a window may be using the usual one.
            start(&proxy, o.listen.as_deref().or(Some("127.0.0.1:0")), o.forwards)?;
            let addr = proxy.http_addr().ok_or("The browser needs the proxy, so leave out --listen none")?;
            writeln!(
                out,
                "{} is open and uses the proxy on {addr}.\nFlows are kept in {}",
                program.display(),
                proxy.store.dir.display()
            )?;
            browser::run(&program, addr, &proxy.ca.key_hash(), &proxy.store.dir, &o.words[1..])?;
        }
        "android" if o.off => writeln!(out, "{}", android::Android::new(&home()?).off(o.serial.as_deref())?)?,
        "run" | "android" => {
            let proxy = open_proxy(&o)?;
            runtime.block_on(async {
                start(&proxy, o.listen.as_deref(), o.forwards)?;
                for l in proxy.listening.lock().unwrap().iter() {
                    writeln!(out, "Listening on {} ({})", l.addr, l.what())?;
                    if !l.addr.ip().is_loopback() {
                        writeln!(out, "  Careful: other devices on your network can use {} too", l.addr)?;
                    }
                }
                #[cfg(target_os = "linux")]
                for l in proxy.listening.lock().unwrap().iter().filter(|l| l.kind == "Transparent") {
                    write!(out, "{}", transparent::redirect_help(l.addr))?;
                }
                writeln!(out, "Certificate your app must trust: {}", proxy.ca.path.display())?;
                writeln!(out, "Flows are kept in {}", proxy.store.dir.display())?;
                out.flush()?;
                if word == "run" {
                    return std::future::pending::<Result<(), Box<dyn Error>>>().await;
                }
                // First, so that Ctrl-C during the change waits for it and then undoes it.
                let stop = android::told_to_stop()?;
                let at = proxy.http_addr().ok_or("The device needs the proxy, so leave out --listen none")?;
                let android = Arc::new(android::Android::new(&home()?));
                let put_back = android::PutBack(android.clone());
                writeln!(out, "\n{}\n", android.start(o.serial.as_deref(), at, &proxy.ca.path)?)?;
                out.flush()?;
                stop.await;
                let said = android.stop();
                std::mem::forget(put_back);
                writeln!(out, "{}", said?)?;
                Ok(())
            })?;
        }
        "list" | "show" | "resend" | "pcap" => {
            let dir = o.project.clone().map_or_else(|| home().map(|h| h.join("project")), Ok)?;
            if !dir.join("index.tsv").exists() {
                return Err(format!("Nothing has been recorded in {} yet. Start with: sharkhook", dir.display()).into());
            }
            let proxy = open_proxy(&o)?;
            let store = &proxy.store;
            let id = |w: &String| {
                w.parse::<u64>().map_err(|_| format!("{w} is not the number of a flow. See them with: sharkhook list"))
            };
            if word == "list" {
                for flow in store.flows().iter() {
                    let line = flow.summary();
                    if o.words.get(1).is_none_or(|t| line.contains(t)) {
                        writeln!(out, "{line}")?;
                    }
                }
            } else if word == "pcap" {
                let path = PathBuf::from(o.words.get(1).ok_or("Which file? For example: sharkhook pcap flows.pcap")?);
                let mut ids = o.words[2..].iter().map(id).collect::<Result<Vec<_>, _>>()?;
                if ids.is_empty() {
                    ids = store.flows().iter().map(|f| f.id).collect();
                }
                pcap::export(store, &ids, &path)?;
                writeln!(out, "Saved {} flows in {}", ids.len(), path.display())?;
            } else {
                let mut wanted = id(o.words.get(1).ok_or("Which flow? See their numbers with: sharkhook list")?)?;
                if word == "resend" {
                    let request = match &o.file {
                        Some(path) => std::fs::read(path)?,
                        None => store::joined(&store.chunks(wanted)?, true),
                    };
                    wanted = runtime.block_on(proxy.resend(wanted, request))?;
                }
                let flow = store
                    .get(wanted)
                    .ok_or_else(|| format!("There is no flow {wanted}. See them with: sharkhook list"))?;
                let chunks = store.chunks(wanted)?;
                match o.raw.as_deref() {
                    Some(side @ ("client" | "server")) => out.write_all(&store::joined(&chunks, side == "client"))?,
                    Some(_) => return Err("--raw needs client or server after it".into()),
                    None => {
                        writeln!(out, "{}", flow.summary())?;
                        if store.is_cut(wanted) {
                            writeln!(
                                out,
                                "(Only the start was kept: SharkHook keeps 16 MiB of a flow and 10 GiB in a project)"
                            )?;
                        }
                        for part in decode::decode(&flow, &chunks) {
                            let mut text = String::new();
                            decode::tree_text(&part.nodes, 0, &mut text);
                            write!(out, "\n== {} ==\n{text}", part.title)?;
                        }
                    }
                }
            }
            out.flush()?;
        }
        other => return Err(format!("There is no command {other}. See: sharkhook --help").into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match options(std::env::args().skip(1)).and_then(command) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader of our output (`| head`) went away.
        Err(e) if e.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) => {
            ExitCode::SUCCESS
        }
        Err(e) => {
            store::warn(e);
            ExitCode::FAILURE
        }
    }
}
