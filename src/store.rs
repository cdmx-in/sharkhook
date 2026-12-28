//! Flows on disk: `<id>.cap` holds the bytes seen, in order; `index.tsv` has one line per flow.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// Bytes kept per flow. Traffic past this is still forwarded, and the flow is marked as cut.
const MAX_KEPT: u64 = 16 * 1024 * 1024;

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
}

impl Flow {
    pub fn is_http(&self) -> bool {
        self.kind == "http" || self.kind == "https"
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
    file: fs::File,
    room: u64,
    cut_mark: Option<PathBuf>,
}

/// Writes one direction of a flow.
#[derive(Clone)]
pub struct Rec {
    capture: Arc<Mutex<Capture>>,
    from_client: bool,
}

impl Rec {
    pub fn write(&self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut c = self.capture.lock().unwrap();
        let n = (data.len() as u64).min(c.room) as usize;
        if n > 0 {
            let ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
            let mut record = Vec::with_capacity(13 + n);
            record.push(!self.from_client as u8);
            record.extend(ms.to_le_bytes());
            record.extend((n as u32).to_le_bytes());
            record.extend(&data[..n]);
            c.file.write_all(&record)?;
            c.room -= n as u64;
        }
        if n < data.len()
            && let Some(mark) = c.cut_mark.take()
        {
            fs::File::create(mark)?;
        }
        Ok(())
    }
}

pub struct Store {
    pub dir: PathBuf,
    next: AtomicU64,
    flows: Mutex<Vec<Flow>>,
}

/// Control characters from traffic must not reach the index or a terminal.
pub fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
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
        let last = fs::read_dir(dir)?
            .filter_map(|e| e.ok()?.path().file_stem()?.to_str()?.parse::<u64>().ok())
            .max()
            .unwrap_or(0);
        let index = fs::read_to_string(dir.join("index.tsv")).unwrap_or_default();
        let flows = index.lines().filter_map(parse_line).collect();
        Ok(Store { dir: dir.to_path_buf(), next: AtomicU64::new(last + 1), flows: Mutex::new(flows) })
    }

    fn path(&self, id: u64, ext: &str) -> PathBuf {
        self.dir.join(format!("{id}.{ext}"))
    }

    /// Returns the id and the writers for the client's and the server's bytes.
    pub fn new_flow(&self) -> io::Result<(u64, Rec, Rec)> {
        loop {
            let id = self.next.fetch_add(1, Ordering::SeqCst);
            match private_file().write(true).create_new(true).open(self.path(id, "cap")) {
                Ok(file) => {
                    let capture =
                        Arc::new(Mutex::new(Capture { file, room: MAX_KEPT, cut_mark: Some(self.path(id, "cut")) }));
                    let up = Rec { capture: capture.clone(), from_client: true };
                    return Ok((id, up, Rec { capture, from_client: false }));
                }
                // Another SharkHook process is writing to the same project.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub fn add(&self, mut flow: Flow) {
        for field in [&mut flow.host, &mut flow.method, &mut flow.path, &mut flow.note] {
            *field = clean(field);
        }
        let line = format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            flow.id, flow.kind, flow.host, flow.port, flow.method, flow.path, flow.status, flow.note
        );
        let mut flows = self.flows.lock().unwrap();
        let saved = private_file()
            .create(true)
            .append(true)
            .open(self.dir.join("index.tsv"))
            .and_then(|mut f| f.write_all(line.as_bytes()));
        if let Err(e) = saved {
            eprintln!("sharkhook: could not save flow {}: {e}", flow.id);
        }
        // Not println!: it panics when the output pipe is closed.
        let _ = writeln!(io::stdout(), "{}", flow.summary());
        flows.push(flow);
    }

    pub fn flows(&self) -> MutexGuard<'_, Vec<Flow>> {
        self.flows.lock().unwrap()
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
        let bytes = fs::read(self.path(id, "cap"))?;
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
        Ok(chunks)
    }
}

fn parse_line(line: &str) -> Option<Flow> {
    let mut f = line.split('\t');
    Some(Flow {
        id: f.next()?.parse().ok()?,
        kind: f.next()?.into(),
        host: f.next()?.into(),
        port: f.next()?.parse().ok()?,
        method: f.next()?.into(),
        path: f.next()?.into(),
        status: f.next()?.parse().ok()?,
        note: f.next().unwrap_or_default().into(),
    })
}
