//! The window's listeners, kept for next time as the command line options that start them.

use std::{
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use crate::{
    proxy::{DEFAULT_LISTEN, Mode, Proxy},
    store::private_file,
};

/// One that could not start. It stays in the file until something else takes its place.
struct Unstarted {
    addr: String,
    line: String,
    /// Where the proxy went instead, when this was the proxy.
    stand_in: Option<SocketAddr>,
}

pub struct Saved {
    file: PathBuf,
    unstarted: Mutex<Vec<Unstarted>>,
}

impl Saved {
    /// Starts the listeners in `file`, or the usual proxy when there is no such file, and says what could not
    /// start. A proxy whose port is in use takes any free one. Must run inside the tokio runtime.
    pub fn restore(file: PathBuf, proxy: &Arc<Proxy>) -> (Saved, Option<String>) {
        let usual = || format!("--listen {DEFAULT_LISTEN}");
        let mut problems = Vec::new();
        let text = match fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    problems.push(format!("Your listeners could not be read: {e}."));
                }
                usual()
            }
        };
        let read = |text: &str| crate::options(text.lines().flat_map(|l| l.splitn(2, ' ')).map(String::from));
        let o = read(&text).or_else(|e| {
            problems.push(format!("Your listeners could not be read: {e}."));
            read(&usual())
        });
        let mut unstarted = Vec::new();
        if let Ok(o) = o {
            {
                let mut names = proxy.names.lock().unwrap();
                names.ours.extend(o.names.ours);
                names.upstream = names.upstream.or(o.names.upstream);
            }
            for (addr, mode) in o.listen.map(|a| (a, Mode::Http)).into_iter().chain(o.forwards) {
                let http = matches!(mode, Mode::Http);
                let line = mode.option(&addr);
                let Err(e) = proxy.listen(&addr, mode) else { continue };
                problems.push(format!("Could not listen on {addr}: {e}."));
                let stand_in = (http && proxy.http_addr().is_none())
                    .then(|| proxy.listen("127.0.0.1:0", Mode::Http).ok())
                    .flatten();
                if let Some(at) = stand_in {
                    problems.push(format!("For now the proxy is on {at}."));
                }
                if let Some(line) = line {
                    unstarted.push(Unstarted { addr, line, stand_in });
                }
            }
        }
        let saved = Saved { file, unstarted: Mutex::new(unstarted) };
        (saved, (!problems.is_empty()).then(|| problems.join(" ")))
    }

    /// Writes what listens now.
    pub fn save(&self, proxy: &Proxy) -> io::Result<()> {
        let running: Vec<(SocketAddr, String)> =
            proxy.listening.lock().unwrap().iter().filter_map(|l| Some((l.addr, l.mode.option(l.addr)?))).collect();
        let mut unstarted = self.unstarted.lock().unwrap();
        unstarted.retain(|u| match u.stand_in {
            Some(at) => running.iter().any(|r| r.0 == at),
            None => !running.iter().any(|r| r.0.to_string() == u.addr),
        });
        let mut lines: Vec<String> = running
            .into_iter()
            .map(|(at, line)| unstarted.iter().find(|u| u.stand_in == Some(at)).map_or(line, |u| u.line.clone()))
            .collect();
        lines.extend(unstarted.iter().filter(|u| u.stand_in.is_none()).map(|u| u.line.clone()));
        // What DNS and transparent listeners also go by.
        let has = |option: &str| lines.iter().any(|l| l.starts_with(option));
        let (dns, transparent) = (has("--dns "), has("--transparent "));
        let names = proxy.names.lock().unwrap();
        if dns {
            let mut ours = names.ours.clone();
            ours.sort();
            ours.dedup();
            lines.extend(ours.iter().map(|n| format!("--dns-name {n}")));
        }
        if let Some(upstream) = names.upstream.filter(|_| dns || transparent) {
            lines.push(format!("--resolver {upstream}"));
        }
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        // It can name the servers being tested.
        private_file().write(true).create(true).truncate(true).open(&self.file)?.write_all(text.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ca::Ca, store::Store};

    #[test]
    fn listeners_are_as_they_were_left() {
        let dir = std::env::temp_dir().join(format!("sharkhook-saved-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let new = || Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let _inside = runtime.enter();
        let file = dir.join("listeners");
        let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = taken.local_addr().unwrap();
        let (tcp, udp, any, dns) = (free(), free(), free(), free());

        let proxy = new();
        let rest = format!(
            "--tcp {tcp}=db.example.com:5432\n--udp {udp}=[::1]:53\n--transparent {any}=*:8443\n--dns {dns}\n\
             --dns-name a.test\n--resolver 127.0.0.1:53\n"
        );
        fs::write(&file, format!("--listen {busy}\n{rest}")).unwrap();
        let (saved, problem) = Saved::restore(file.clone(), &proxy);
        assert!(problem.as_ref().unwrap().contains(&busy.to_string()), "{problem:?}");
        let stand_in = proxy.http_addr().unwrap();
        assert!(stand_in.ip().is_loopback() && stand_in != busy);
        assert_eq!(proxy.listening.lock().unwrap().len(), 6);
        // The busy port stays remembered, not the one taken for now.
        saved.save(&proxy).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort();
        let mut wanted: Vec<String> = rest.lines().map(String::from).chain([format!("--listen {busy}")]).collect();
        wanted.sort();
        assert_eq!(lines, wanted);

        // Once changed, the new address is the one kept.
        let moved = proxy.rebind(stand_in, false, "127.0.0.1:0".parse().unwrap()).unwrap();
        saved.save(&proxy).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains(&format!("--listen {moved}\n")) && !text.contains(&busy.to_string()), "{text}");

        // What was removed stays removed.
        let all: Vec<_> = proxy.listening.lock().unwrap().iter().map(|l| (l.addr, l.udp)).collect();
        all.iter().for_each(|&(at, udp)| proxy.stop(at, udp));
        saved.save(&proxy).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "");
        let proxy = new();
        assert_eq!(Saved::restore(file.clone(), &proxy).1, None);
        assert!(proxy.listening.lock().unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }
}
