//! SharkHook: see, decode, hold and resend the traffic of apps you are allowed to test.
#![deny(unsafe_code)]
// ponytail: the `ring` TLS backend (flagged by rustls for having no post-quantum key exchange)
// keeps the binary small and cross-compiles cleanly; aws-lc-rs is the upgrade.
#![allow(deprecated)]

mod android;
mod browser;
mod ca;
mod codec;
mod cookies;
mod decode;
mod discover;
mod dissect;
mod dns;
mod gui;
mod intercept;
mod intruder;
mod map;
mod mcp;
mod pcap;
mod proto;
mod proxy;
mod replace;
mod saved;
mod scope;
mod send;
mod store;
mod tokens;
mod transparent;
mod websocket;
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
use serde_json::{Value, json};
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
  sharkhook pcap FILE [ID...]   Save flows as a packet capture. The file holds decrypted traffic
  sharkhook ca                  Print where the certificate is that your app must trust

Attack and automate:
  sharkhook intrude ID --payload LIST...
                                Send a captured request many times, with payloads in the marked places
  sharkhook mcp                 Let an AI client read the flows and send requests (Model Context Protocol)
  sharkhook --version           Print the version

Where apps connect (window, run, browser and android):
  --listen ADDR                 The HTTP, HTTPS and SOCKS5 proxy. Normally 127.0.0.1:8080, or any free port
                                for browser. 'none' leaves it out. The window keeps the listeners you set up in
                                it for next time, unless you name some here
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
  --file FILE                   resend: send what is in FILE instead. intrude: the request, with § marks
  --scope HOST                  mcp: a host requests may go to, besides this machine. *.HOST for all below it

For intrude:
  --payload LIST                list:a,b  file:PATH  numbers:1..100[:STEP[:WIDTH]]  dates:FIRST..LAST  repeat:50
                                brute:abc:1-3  case:a,b  builtin:NAME (sqli, xss, traversal, template, edges,
                                users, passwords, files). Once per list
  --mark VALUE                  Put payloads where VALUE stands. Without it, and with no § in the request, every
                                parameter, cookie and body value is marked
  --attack TYPE                 sniper (normal), ram, pitchfork or cluster
  --rule RULE                   Change each payload: prefix:x, suffix:x, replace:a=b, url-encode, base64-encode...
  --match TEXT                  Mark answers that contain TEXT
  --extract TEXT                Show what stands after TEXT in each answer
  --target URL                  The server, instead of the flow's. Needed with --file
  --threads N, --delay MS       Requests at once (5), and the pause after each
  --limit N                     Send at most N requests
  --no-encode                   Do not URL-encode payloads in the address and forms
  --out FILE                    Also save the results as CSV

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
    /// intrude: what `Config::asked` reads.
    ask: serde_json::Map<String, Value>,
    target: Option<String>,
    out: Option<PathBuf>,
    scope: Vec<String>,
}

fn options(mut args: impl Iterator<Item = String>) -> Result<Options, Box<dyn Error>> {
    let mut o = Options::default();
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{a} needs a value after it. See: sharkhook --help"));
        match a.as_str() {
            "--listen" if o.listen.is_some() => o.forwards.push((value()?, Mode::Http)),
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
            "--payload" | "--mark" | "--rule" | "--match" => {
                let key = match a.as_str() {
                    "--payload" => "payloads",
                    "--rule" => "rules",
                    other => &other[2..],
                };
                let value = value()?;
                if let Some(all) = o.ask.entry(key).or_insert_with(|| json!([])).as_array_mut() {
                    all.push(value.into());
                }
            }
            "--attack" | "--extract" => {
                let value = value()?;
                o.ask.insert(a[2..].into(), value.into());
            }
            "--threads" | "--delay" | "--limit" => {
                let key = if a == "--delay" { "delay_ms" } else { &a[2..] };
                let value = value()?;
                let number: u64 = value.parse().map_err(|_| format!("{a} needs a number, not {value}"))?;
                o.ask.insert(key.into(), number.into());
            }
            "--no-encode" => {
                o.ask.insert("encode".into(), false.into());
            }
            "--target" => o.target = Some(value()?),
            "--out" => o.out = Some(value()?.into()),
            "--scope" => o.scope.push(plain(&value()?)),
            "-V" | "--version" => o.words.insert(0, "version".into()),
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

/// `sharkhook intrude`: prints each answer as it comes.
fn intrude(o: Options, runtime: &tokio::runtime::Runtime) -> Result<(), Box<dyn Error>> {
    let proxy = open_proxy(&o)?;
    let given = o.target.as_deref().map(send::target).transpose()?;
    let (target, template, original) = if let Some(path) = &o.file {
        let template = std::fs::read_to_string(path)
            .map_err(|e| format!("Could not read {}: {e}", path.display()))?
            .replace("\r\n", "\n");
        (given.ok_or("With --file, say where to send it: --target https://host")?, template, Vec::new())
    } else {
        let id: u64 = o
            .words
            .get(1)
            .and_then(|w| w.parse().ok())
            .ok_or("Which request? Give a flow's number (sharkhook list), or --file and --target")?;
        let flow = proxy.store.get(id).ok_or_else(|| format!("There is no flow {id}. See: sharkhook list"))?;
        if !matches!(flow.kind.as_str(), "http" | "https") {
            return Err(format!("Flow {id} is {}, and only HTTP requests can be sent", flow.kind).into());
        }
        let captured = proxy.store.request(id)?;
        let template = send::editable(&captured).ok_or("That request is not text, so it cannot be marked")?;
        (given.unwrap_or_else(|| send::target_of(&flow)), template, captured)
    };
    let config = intruder::Config::asked(target, template, original, &Value::Object(o.ask.clone()))?;
    let job = intruder::Job::new(config)?;
    let mut out = io::stdout();
    writeln!(out, "{} requests to {}\n{}", job.total, send::address(&job.config.target), intruder::Row::HEAD)?;
    runtime.block_on(async {
        let running = tokio::spawn(job.clone().run(proxy.clone()));
        let mut shown = 0;
        loop {
            let done = running.is_finished();
            let lines: Vec<String> = job.rows.lock().unwrap()[shown..].iter().map(intruder::Row::line).collect();
            shown += lines.len();
            for line in lines {
                writeln!(out, "{line}")?;
            }
            if done {
                return Ok::<_, io::Error>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })?;
    if let Some(path) = &o.out {
        let mut rows = job.rows.lock().unwrap().clone();
        rows.sort_by_key(|r| r.n);
        let file = store::private_file().write(true).create(true).truncate(true).open(path);
        file.and_then(|mut f| f.write_all(intruder::csv(&rows).as_bytes()))
            .map_err(|e| format!("Could not save {}: {e}", path.display()))?;
        writeln!(out, "Saved {}", path.display())?;
    }
    Ok(())
}

fn command(o: Options) -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut out = io::stdout();
    let word = o.words.first().map(String::as_str).unwrap_or_default().to_string();
    match word.as_str() {
        "help" => writeln!(out, "{HELP}")?,
        "version" => writeln!(out, "sharkhook {}", env!("CARGO_PKG_VERSION"))?,
        "intrude" => intrude(o, &runtime)?,
        "mcp" => {
            let proxy = open_proxy(&o)?;
            let mut server = mcp::Server::new(proxy, runtime.handle().clone(), send::Scope(o.scope));
            server.serve(io::stdin().lock(), out)?;
        }
        "licenses" | "licences" => {
            let packed: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/notices.gz"));
            io::copy(&mut flate2::read::GzDecoder::new(packed), &mut out)?;
        }
        "ca" => writeln!(out, "{}", ca::Ca::load_or_create(&home()?)?.path.display())?,
        "" => {
            let proxy = open_proxy(&o)?;
            let _inside = runtime.enter();
            // Listeners named here are for this run. Otherwise the window has those it was left with.
            // Either way a port in use is shown in the window instead of closing it.
            let (saved, problem) = if o.listen.is_none() && o.forwards.is_empty() {
                let (saved, problem) = saved::Saved::restore(home()?.join("listeners"), &proxy);
                (Some(saved), problem)
            } else {
                (None, start(&proxy, o.listen.as_deref(), o.forwards).err().map(|e| e.to_string()))
            };
            let android = Arc::new(android::Android::new(&home()?));
            let _put_back = android::PutBack(android.clone());
            let problem = problem.or_else(|| android.left_behind());
            gui::run(proxy, android, runtime.handle().clone(), home()?, saved, problem)?;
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
                        None => store.request(wanted)?,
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
                        // The store has printed the line of a flow that was just made.
                        if word != "resend" {
                            writeln!(out, "{}", flow.summary())?;
                        }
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
