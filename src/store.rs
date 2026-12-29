//! Flows on disk: `<id>.cap` holds the bytes seen, in order; `index.tsv` has one line per flow.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::sync::watch;

use crate::websocket;

/// Bytes kept per flow. Traffic past this is still forwarded, and the flow is marked as cut.
const MAX_KEPT: u64 = 16 * 1024 * 1024;
/// Bytes kept per project, so that recording cannot fill the disk.
const MAX_PROJECT: u64 = 10 * 1024 * 1024 * 1024;
/// Bytes in front of each record: side, time, length.
const RECORD_HEAD: u64 = 13;
/// A project with this file keeps no flows after the window is closed.
const DISCARD: &str = "keep-nothing";

#[derive(Clone, Default)]
pub struct Flow {
    pub id: u64,
    /// http, https, tcp, tls or udp
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub note: String,
    /// When it was seen, in milliseconds since 1970; 0 in projects from before this was kept.
    pub ms: u64,
}

/// Called when there may be something new to show. Set by the window.
pub static ON_CHANGE: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Not while holding a lock that the window also takes.
pub fn changed() {
    if let Some(f) = ON_CHANGE.get() {
        f();
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

impl Flow {
    pub fn is_http(&self) -> bool {
        self.kind == "http" || self.kind == "https"
    }

    /// Whether it went on as a WebSocket. `upgraded to` is noted for what went on as something else.
    pub fn is_websocket(&self) -> bool {
        self.is_http() && self.status == 101 && !self.note.contains("upgraded to ")
    }

    /// Adds a word to the note, once.
    pub fn add_note(&mut self, word: &str) {
        if self.note.is_empty() {
            self.note = word.into();
        } else if !self.note.split(", ").any(|w| w == word) {
            self.note = format!("{}, {word}", self.note);
        }
    }

    pub fn url(&self) -> String {
        let (kind, host, port) = (&self.kind, &self.host, self.port);
        let host = if host.contains(':') { format!("[{host}]") } else { host.clone() };
        match (kind.as_str(), port) {
            ("http", 80) | ("https", 443) => format!("{kind}://{host}{}", self.path),
            _ => format!("{kind}://{host}:{port}{}", self.path),
        }
    }

    pub fn summary(&self) -> String {
        let status = if self.status == 0 { "-".into() } else { self.status.to_string() };
        let line = format!("{:>5}  {status:<3}  {:<7} {}  {}", self.id, self.method, self.url(), self.note);
        line.trim_end().to_string()
    }
}

/// One read from one side. For UDP, one datagram.
pub struct Chunk {
    pub from_client: bool,
    pub ms: u64,
    pub data: Vec<u8>,
}

pub fn joined(chunks: &[Chunk], from_client: bool) -> Vec<u8> {
    chunks.iter().filter(|c| c.from_client == from_client).flat_map(|c| c.data.iter().copied()).collect()
}

struct Capture {
    /// `None` for a flow that is not kept.
    file: Option<fs::File>,
    on: watch::Receiver<bool>,
    room: u64,
    used: Arc<AtomicU64>,
    cut_mark: Option<PathBuf>,
}

/// Writes one direction of a flow.
#[derive(Clone)]
pub struct Rec {
    capture: Arc<Mutex<Capture>>,
    pub from_client: bool,
}

impl Rec {
    pub fn write(&self, data: &[u8]) -> io::Result<()> {
        let mut c = self.capture.lock().unwrap();
        if c.file.is_none() || !*c.on.borrow() {
            return Ok(());
        }
        let n = (data.len() as u64).min(c.room) as usize;
        // An empty datagram is a record too.
        if c.room > 0 {
            let mut record = Vec::with_capacity(RECORD_HEAD as usize + n);
            record.push(!self.from_client as u8);
            record.extend(now_ms().to_le_bytes());
            record.extend((n as u32).to_le_bytes());
            record.extend(&data[..n]);
            if let Some(file) = &mut c.file {
                file.write_all(&record)?;
            }
            // Many tiny records take more room than their data.
            c.room = c.room.saturating_sub(record.len() as u64);
            c.used.fetch_add(record.len() as u64, Ordering::Relaxed);
        }
        if n < data.len()
            && let Some(mark) = c.cut_mark.take()
        {
            fs::File::create(mark)?;
        }
        drop(c);
        changed();
        Ok(())
    }
}

pub struct Store {
    pub dir: PathBuf,
    next: AtomicU64,
    used: Arc<AtomicU64>,
    flows: Mutex<Vec<Flow>>,
    /// Goes up with every change to `flows`.
    version: AtomicU64,
    /// Off: not one more byte is recorded, nothing is held, and new connections pass straight through the proxy.
    pub recording: watch::Sender<bool>,
    /// Flows below this number were cleared away; what still arrives for them is not wanted.
    cleared: AtomicU64,
}

/// Control characters from traffic must not reach the index or a terminal.
pub fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// Prints a problem. Not eprintln!: it panics when the pipe is closed, and errors can quote hostile input.
pub fn warn(problem: impl std::fmt::Display) {
    let _ = writeln!(io::stderr(), "sharkhook: {}", clean(&problem.to_string()));
}

/// Creates a directory only this user can read: flows hold passwords and cookies.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

/// Options for a file only this user can read, even in a directory others can open.
pub fn private_file() -> fs::OpenOptions {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut o = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

impl Store {
    pub fn open(dir: &Path) -> io::Result<Store> {
        private_dir(dir)?;
        let (mut last, mut used) = (0, 0);
        for entry in fs::read_dir(dir)?.flatten() {
            if let Some(id) = entry.path().file_stem().and_then(|s| s.to_str()?.parse::<u64>().ok()) {
                last = last.max(id);
                used += entry.metadata().map_or(0, |m| m.len());
            }
        }
        let path = dir.join("index.tsv");
        let index = match fs::read(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            index => index?,
        };
        // A full disk or a power cut can leave half a line. Only that flow is lost.
        if index.last().is_some_and(|&b| b != b'\n') {
            fs::OpenOptions::new().append(true).open(&path)?.write_all(b"\n")?;
        }
        let mut flows: Vec<Flow> = Vec::new();
        let mut places = HashMap::new();
        for flow in String::from_utf8_lossy(&index).lines().filter_map(parse_line) {
            let place = *places.entry(flow.id).or_insert(flows.len());
            if place < flows.len() { flows[place] = flow } else { flows.push(flow) }
        }
        Ok(Store {
            dir: dir.to_path_buf(),
            next: AtomicU64::new(last + 1),
            used: Arc::new(AtomicU64::new(used)),
            flows: Mutex::new(flows),
            version: AtomicU64::new(1),
            recording: watch::Sender::new(true),
            cleared: AtomicU64::new(0),
        })
    }

    pub fn was_cleared(&self, id: u64) -> bool {
        id < self.cleared.load(Ordering::SeqCst)
    }

    pub fn is_recording(&self) -> bool {
        *self.recording.borrow()
    }

    /// Whether the flows are still here when the window is opened again.
    pub fn keeps(&self) -> bool {
        !self.dir.join(DISCARD).exists()
    }

    pub fn set_keeps(&self, keep: bool) -> io::Result<()> {
        match keep {
            true => match fs::remove_file(self.dir.join(DISCARD)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            false => private_file().write(true).create(true).truncate(true).open(self.dir.join(DISCARD)).map(drop),
        }
    }

    /// Deletes every recorded flow. Exports and the rest of the folder stay.
    pub fn clear(&self) -> io::Result<()> {
        let mut flows = self.flows.lock().unwrap();
        let mut failed = Ok(());
        for entry in fs::read_dir(&self.dir)?.flatten() {
            let path = entry.path();
            let numbered = path.file_stem().is_some_and(|s| s.to_str().is_some_and(|s| s.parse::<u64>().is_ok()));
            let capture = numbered && path.extension().is_some_and(|e| e == "cap" || e == "cut");
            if (capture || entry.file_name() == "index.tsv")
                && let Err(e) = fs::remove_file(&path)
            {
                failed = Err(e);
            }
        }
        flows.clear();
        self.used.store(0, Ordering::Relaxed);
        self.cleared.store(self.next.load(Ordering::SeqCst), Ordering::SeqCst);
        self.version.fetch_add(1, Ordering::Relaxed);
        drop(flows);
        changed();
        failed
    }

    fn path(&self, id: u64, ext: &str) -> PathBuf {
        self.dir.join(format!("{id}.{ext}"))
    }

    fn recs(&self, file: Option<fs::File>, room: u64, cut_mark: Option<PathBuf>) -> (Rec, Rec) {
        let on = self.recording.subscribe();
        let capture = Arc::new(Mutex::new(Capture { file, on, room, used: self.used.clone(), cut_mark }));
        (Rec { capture: capture.clone(), from_client: true }, Rec { capture, from_client: false })
    }

    /// Returns the id and the writers for the client's and the server's bytes.
    pub fn new_flow(&self) -> io::Result<(u64, Rec, Rec)> {
        self.new_flow_if(true)
    }

    /// The same. A flow that is not to be kept gets the id 0: what is written to it goes nowhere, and `add`
    /// ignores it.
    pub fn new_flow_if(&self, keep: bool) -> io::Result<(u64, Rec, Rec)> {
        // Held while the file is made, so that clear() cannot miss it.
        let _flows = self.flows.lock().unwrap();
        if !keep || !self.is_recording() {
            let (up, down) = self.recs(None, 0, None);
            return Ok((0, up, down));
        }
        loop {
            let id = self.next.fetch_add(1, Ordering::SeqCst);
            match private_file().write(true).create_new(true).open(self.path(id, "cap")) {
                Ok(file) => {
                    let full = self.used.load(Ordering::Relaxed) >= MAX_PROJECT;
                    let room = if full { 0 } else { MAX_KEPT };
                    let (up, down) = self.recs(Some(file), room, Some(self.path(id, "cut")));
                    return Ok((id, up, down));
                }
                // Another SharkHook process is writing to the same project.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub fn add(&self, mut flow: Flow) {
        if flow.id == 0 {
            return;
        }
        for field in [&mut flow.host, &mut flow.method, &mut flow.path, &mut flow.note] {
            *field = clean(field);
        }
        flow.ms = now_ms();
        let mut flows = self.flows.lock().unwrap();
        // Under the lock: it may have been cleared away a moment ago.
        if self.was_cleared(flow.id) {
            return;
        }
        self.save(&flow);
        let line = flow.summary();
        flows.push(flow);
        self.version.fetch_add(1, Ordering::Relaxed);
        // A paused terminal blocks here; the window still needs the list.
        drop(flows);
        changed();
        // Not println!: it panics when the output pipe is closed.
        let _ = writeln!(io::stdout(), "{line}");
    }

    /// Adds a word to a flow's note, once.
    pub fn mark(&self, id: u64, word: &str) {
        let mut flows = self.flows.lock().unwrap();
        if let Some(flow) = flows.iter_mut().rfind(|f| f.id == id)
            && !flow.note.split(", ").any(|w| w == word)
        {
            flow.add_note(word);
            self.save(flow);
            self.version.fetch_add(1, Ordering::Relaxed);
        }
        drop(flows);
        changed();
    }

    /// Appends to the index. A later line for the same flow replaces an earlier one.
    fn save(&self, flow: &Flow) {
        let line = format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            flow.id, flow.kind, flow.host, flow.port, flow.method, flow.path, flow.status, flow.note, flow.ms
        );
        let saved = private_file()
            .create(true)
            .append(true)
            .open(self.dir.join("index.tsv"))
            .and_then(|mut f| f.write_all(line.as_bytes()));
        if let Err(e) = saved {
            warn(format!("could not save flow {}: {e}", flow.id));
        }
    }

    pub fn flows(&self) -> MutexGuard<'_, Vec<Flow>> {
        self.flows.lock().unwrap()
    }

    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    pub fn get(&self, id: u64) -> Option<Flow> {
        self.flows().iter().find(|f| f.id == id).cloned()
    }

    /// Size on disk, to notice that a flow has grown.
    pub fn size(&self, id: u64) -> u64 {
        fs::metadata(self.path(id, "cap")).map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_cut(&self, id: u64) -> bool {
        self.path(id, "cut").exists()
    }

    pub fn chunks(&self, id: u64) -> io::Result<Vec<Chunk>> {
        self.chunks_from(id, &mut 0, u64::MAX)
    }

    /// What was recorded from `at` on, up to about `most` bytes of the file, and moves `at` past it.
    pub fn chunks_from(&self, id: u64, at: &mut u64, most: u64) -> io::Result<Vec<Chunk>> {
        let mut file = fs::File::open(self.path(id, "cap"))?;
        file.seek(SeekFrom::Start(*at))?;
        let mut bytes = Vec::new();
        file.take(most).read_to_end(&mut bytes)?;
        let mut rest = bytes.as_slice();
        let mut chunks = Vec::new();
        // A half-written record at the end (live flow, or a killed process) is left out.
        while rest.len() >= 13 {
            let ms = u64::from_le_bytes(rest[1..9].try_into().unwrap());
            let n = u32::from_le_bytes(rest[9..13].try_into().unwrap()) as usize;
            let Some(data) = rest.get(13..13 + n) else { break };
            chunks.push(Chunk { from_client: rest[0] == 0, ms, data: data.to_vec() });
            rest = &rest[13 + n..];
        }
        if chunks.is_empty() && bytes.len() as u64 == most {
            // One record is larger than that.
            return self.chunks_from(id, at, u64::MAX);
        }
        *at += (bytes.len() - rest.len()) as u64;
        Ok(chunks)
    }

    /// What the client asked, without the messages it sent once the connection was a WebSocket.
    pub fn request(&self, id: u64) -> io::Result<Vec<u8>> {
        let mut chunks = self.chunks(id)?;
        if self.get(id).is_some_and(|f| f.is_websocket()) {
            chunks = websocket::opening(chunks);
        }
        Ok(joined(&chunks, true))
    }
}

fn parse_line(line: &str) -> Option<Flow> {
    // The project may come from someone else.
    let mut f = line.split('\t').map(clean);
    Some(Flow {
        id: f.next()?.parse().ok()?,
        kind: f.next()?,
        host: f.next()?,
        port: f.next()?.parse().ok()?,
        method: f.next()?,
        path: f.next()?,
        status: f.next()?.parse().ok()?,
        note: f.next().unwrap_or_default(),
        ms: f.next().and_then(|ms| ms.parse().ok()).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;

    #[test]
    fn clearing_while_flows_are_opened_leaves_nothing_behind() {
        let dir = std::env::temp_dir().join(format!("sharkhook-clearing-{}", std::process::id()));
        let store = Store::open(&dir).unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    store.new_flow().unwrap();
                }
            });
            for _ in 0..300 {
                std::thread::sleep(std::time::Duration::from_micros(200));
                store.clear().unwrap();
            }
            done.store(true, Ordering::Relaxed);
        });
        let files = fs::read_dir(&dir).unwrap().flatten();
        let ids = files.filter_map(|e| e.path().file_stem()?.to_str()?.parse::<u64>().ok());
        assert_eq!(ids.filter(|&id| store.was_cleared(id)).count(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn records_are_limited_and_a_damaged_index_keeps_the_rest() {
        let dir = std::env::temp_dir().join(format!("sharkhook-store-{}", std::process::id()));
        let store = Store::open(&dir).unwrap();
        let (tiny, up, _) = store.new_flow().unwrap();
        up.write(b"").unwrap();
        up.write(b"x").unwrap();
        assert_eq!(store.chunks(tiny).unwrap().len(), 2);
        // Records of one byte must not grow the file far past the limit.
        up.capture.lock().unwrap().room = 100;
        (0..50).for_each(|_| up.write(b"y").unwrap());
        assert!(store.is_cut(tiny) && store.size(tiny) < 200, "{}", store.size(tiny));

        store.used.store(MAX_PROJECT, Ordering::Relaxed);
        let (full, up, _) = store.new_flow().unwrap();
        up.write(b"not kept").unwrap();
        assert!(store.is_cut(full) && store.size(full) == 0);

        store.add(Flow { id: 1, kind: "http".into(), host: "a".into(), ..Flow::default() });
        let index = dir.join("index.tsv");
        let whole = fs::read(&index).unwrap();
        fs::write(&index, [&whole, b"2\thttp\tb\x1b[2J\t80\tGET\t/\t200\t\n3\thttp\t\xef\xbf".as_slice()].concat())
            .unwrap();
        let store = Store::open(&dir).unwrap();
        store.add(Flow { id: 4, kind: "http".into(), ..Flow::default() });
        let list: Vec<String> = Store::open(&dir).unwrap().flows().iter().map(Flow::summary).collect();
        assert!(list.len() == 3 && !list.concat().contains('\x1b'), "{list:?}");
        // The time is kept, and a line from before it was kept still reads.
        let times: Vec<bool> = Store::open(&dir).unwrap().flows().iter().map(|f| f.ms > 0).collect();
        assert_eq!(times, [true, false, true]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
