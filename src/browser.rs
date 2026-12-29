//! The test browser: finds one, starts it set up for this proxy, and fetches one when none is installed.

use std::{
    fs,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls::pki_types::ServerName};

use crate::{
    proxy::verified_tls,
    store::private_dir,
    wire::{Body, bad, framing, read_head, relay},
};

const LIST: &str = "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json";
const FILES: &str = "https://storage.googleapis.com/chrome-for-testing-public/";
#[cfg(windows)]
const BUILD: (&str, &str) = ("/win64/chrome-win64.zip", "chrome-win64/chrome.exe");
#[cfg(not(windows))]
const BUILD: (&str, &str) = ("/linux64/chrome-linux64.zip", "chrome-linux64/chrome");
/// The zip is held in memory; Chrome's is about 210 MB.
const MAX_ZIP: u64 = 1 << 30;

pub const NONE_FOUND: &str = "No Chrome, Chromium, Edge or Brave found.";

/// The downloaded browser if there is one, then the usual places.
pub fn find(home: &Path) -> Option<PathBuf> {
    let mut places = vec![home.join("browser").join(BUILD.1)];
    if cfg!(windows) {
        let bases = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"].map(std::env::var_os);
        for program in [
            r"Google\Chrome\Application\chrome.exe",
            r"Chromium\Application\chrome.exe",
            r"Microsoft\Edge\Application\msedge.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ] {
            places.extend(bases.iter().flatten().map(|base| Path::new(base).join(program)));
        }
    } else {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).filter(|d| d.is_absolute()).collect();
        dirs.extend(["/usr/bin", "/usr/local/bin", "/snap/bin"].map(PathBuf::from));
        for name in [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "microsoft-edge-stable",
            "brave-browser",
            "brave-browser-stable",
            "brave",
        ] {
            places.extend(dirs.iter().map(|dir| dir.join(name)));
        }
    }
    places.into_iter().find(|p| p.is_file())
}

/// Runs the browser through `proxy` until the user closes it. It accepts chains holding the key named by
/// `key_hash` (our CA's): nothing is installed, and other bad certificates still fail.
pub fn run(browser: &Path, proxy: SocketAddr, key_hash: &str, project: &Path, pages: &[String]) -> io::Result<()> {
    let ip = match proxy.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    let mut profile = std::path::absolute(project)?.join("browser-profile");
    // Snap programs cannot open hidden folders such as ~/.sharkhook, only their own.
    if let (Ok(name), Some(home)) = (browser.strip_prefix("/snap/bin"), std::env::home_dir()) {
        profile = home.join("snap").join(name).join("common/sharkhook-profile");
    }
    private_dir(&profile)?;
    let blank = ["about:blank".to_string()];
    let log = profile.join("sharkhook-browser.log");
    let started = Instant::now();
    let status = Command::new(browser)
        .arg(format!("--proxy-server={}", SocketAddr::new(ip, proxy.port())))
        .arg("--proxy-bypass-list=<-loopback>")
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(format!("--ignore-certificate-errors-spki-list={key_hash}"))
        .args(["--no-first-run", "--no-default-browser-check"])
        .args(if pages.is_empty() { &blank } else { pages })
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log)?)
        .status()
        .map_err(|e| io::Error::new(e.kind(), format!("{} did not start: {e}", browser.display())))?;
    if !status.success() {
        let log = String::from_utf8_lossy(&fs::read(&log)?).into_owned();
        let why = log.lines().find(|l| l.contains("sandbox") || l.contains("shared libraries")).or(log.lines().last());
        let why = crate::store::clean(why.unwrap_or_default());
        return Err(io::Error::other(format!("The browser stopped ({status}). {why}")));
    }
    if started.elapsed() < Duration::from_secs(3) {
        // A second start hands over to the running browser, which keeps the settings it was started with.
        return Err(io::Error::other(
            "The browser closed at once. If pages fail to load in a test browser that was already open, close it and try again.",
        ));
    }
    Ok(())
}

/// A build that can be downloaded.
#[derive(Clone)]
pub struct Offer {
    url: String,
    pub size: u64,
}

#[cfg(test)]
impl Offer {
    pub fn example() -> Offer {
        Offer { url: format!("{FILES}151.0.7000.10{}", BUILD.0), size: 210_000_000 }
    }
}

impl std::fmt::Display for Offer {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let version = self.url[FILES.len()..].split('/').next().unwrap_or_default();
        write!(f, "Google's Chrome for Testing {version} from storage.googleapis.com, {} MB", self.size / 1_000_000)
    }
}

/// The address of the stable build for this system in Google's list.
fn stable(list: &str) -> Option<&str> {
    let (_, stable) = list.split_once("\"Stable\"")?;
    stable.split('"').find(|s| s.starts_with(FILES) && s.ends_with(BUILD.0))
}

/// Sends one request. The server's certificate is always checked, whatever `--insecure` says.
async fn request(method: &str, url: &str) -> io::Result<(BufReader<ReadHalf<TlsStream<TcpStream>>>, Body)> {
    let (host, path) =
        url.strip_prefix("https://").and_then(|u| u.split_once('/')).ok_or_else(|| bad("bad address"))?;
    let answer = async {
        let name = ServerName::try_from(host.to_string()).map_err(|_| bad("not a valid server name"))?;
        let tcp = crate::proxy::connect_any(tokio::net::lookup_host((host, 443)).await?.collect()).await?;
        let tls = TlsConnector::from(Arc::new(verified_tls())).connect(name, tcp).await?;
        let (r, mut w) = tokio::io::split(tls);
        let head = format!("{method} /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        w.write_all(head.as_bytes()).await?;
        w.flush().await?;
        let mut r = BufReader::with_capacity(64 * 1024, r);
        let head = read_head(&mut r).await?.ok_or_else(|| bad("no answer"))?;
        if head.status() != 200 {
            return Err(io::Error::other(format!("status {}", head.status())));
        }
        // As for a GET, so the answer to HEAD tells the size.
        Ok((r, framing(&head, Some("GET")).0))
    };
    let answer = timeout(Duration::from_secs(20), answer).await.unwrap_or_else(|_| Err(bad("timed out")));
    answer.map_err(|e| io::Error::new(e.kind(), format!("{host}: {e}")))
}

/// Asks Google what the current stable build is and how large.
pub async fn lookup() -> io::Result<Offer> {
    let (r, body) = request("GET", LIST).await?;
    let mut list = Vec::new();
    let mut r = r.take(1 << 20);
    timeout(Duration::from_secs(20), relay(&mut r, &mut list, body, None))
        .await
        .map_err(|_| bad("Google's list of versions did not arrive in time. Try again"))??;
    let list = String::from_utf8_lossy(&list);
    let url = stable(&list).ok_or_else(|| bad("Google has no version for this system"))?.to_string();
    match request("HEAD", &url).await?.1 {
        Body::Len(size) if size <= MAX_ZIP => Ok(Offer { url, size }),
        _ => Err(bad("the download has no usable size")),
    }
}

/// Downloads and unpacks into `home/browser`, replacing an earlier download. `progress` gets whole megabytes.
pub async fn download(offer: &Offer, home: PathBuf, progress: impl Fn(u64)) -> io::Result<()> {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.try_lock().map_err(|_| bad("A download is already running"))?;
    let (mut r, body) = request("GET", &offer.url).await?;
    if body != Body::Len(offer.size) {
        return Err(bad("The download changed on the way. Try again"));
    }
    // ponytail: the whole zip in memory (about 210 MB for a moment), so an interrupted download leaves no file.
    let mut zip = Vec::with_capacity(offer.size as usize);
    while (zip.len() as u64) < offer.size {
        let got = timeout(Duration::from_secs(30), r.fill_buf())
            .await
            .map_err(|_| bad("The download stopped. Check your connection and try again"))??;
        if got.is_empty() {
            return Err(bad("The connection broke before the end. Try again"));
        }
        let (n, before) = (got.len(), zip.len() / 1_000_000);
        zip.extend_from_slice(got);
        r.consume(n);
        if zip.len() / 1_000_000 > before {
            progress(zip.len() as u64 / 1_000_000);
        }
    }
    tokio::task::spawn_blocking(move || install(&zip, &home)).await?
}

/// Unpacks next to the final place and moves it there only when complete.
fn install(zip: &[u8], home: &Path) -> io::Result<()> {
    let [part, old, done] = ["browser.part", "browser.old", "browser"].map(|name| home.join(name));
    let clear = |dir: &Path| if dir.exists() { fs::remove_dir_all(dir) } else { Ok(()) };
    clear(&part)?;
    private_dir(&part)?;
    let unpacked = unzip(zip, &part).and_then(|()| match part.join(BUILD.1).is_file() {
        true => clear(&old),
        false => Err(bad("the download holds no browser")),
    });
    let moved = unpacked.and_then(|()| {
        if done.exists() {
            fs::rename(&done, &old)?;
        }
        fs::rename(&part, &done).inspect_err(|_| drop(fs::rename(&old, &done)))
    });
    // Windows keeps the files of a running browser; the next download removes what stays here.
    let _ = clear(&old);
    moved.inspect_err(|_| drop(clear(&part)))
}

/// Unpacks plain files and folders; anything else in the zip is an error.
fn unzip(zip: &[u8], into: &Path) -> io::Result<()> {
    let broken = || bad("The download is damaged. Try again");
    let number = |at: usize, len: usize| {
        let bytes = zip.get(at..at + len).ok_or_else(broken)?;
        Ok::<_, io::Error>(bytes.iter().rev().fold(0, |n, &b| n << 8 | b as usize))
    };
    let end = zip.windows(4).rposition(|w| w == b"PK\x05\x06").ok_or_else(broken)?;
    let mut at = number(end + 16, 4)?;
    for _ in 0..number(end + 10, 2)? {
        if zip.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err(broken());
        }
        let (method, crc, packed, size) =
            (number(at + 10, 2)?, number(at + 16, 4)?, number(at + 20, 4)?, number(at + 24, 4)?);
        let (name_len, mode, local) = (number(at + 28, 2)?, number(at + 40, 2)?, number(at + 42, 4)?);
        let name = zip.get(at + 46..at + 46 + name_len).and_then(|n| str::from_utf8(n).ok()).ok_or_else(broken)?;
        at += 46 + name_len + number(at + 30, 2)? + number(at + 32, 2)?;

        // Drive letters, streams and Windows separators are refused on every system.
        let inside = Path::new(name).components().all(|c| matches!(c, std::path::Component::Normal(_)));
        if !inside || name.is_empty() || name.contains(['\\', ':', '\0']) || mode & 0o170000 == 0o120000 {
            return Err(bad(&format!("refused {name:?} in the zip file")));
        }
        let path = into.join(name);
        if name.ends_with('/') {
            fs::create_dir_all(&path)?;
            continue;
        }
        fs::create_dir_all(path.parent().ok_or_else(broken)?)?;
        let start = local + 30 + number(local + 26, 2)? + number(local + 28, 2)?;
        let data = zip.get(start..start + packed).ok_or_else(broken)?;
        let plain: Box<dyn Read> = match method {
            0 => Box::new(data),
            8 => Box::new(flate2::read::DeflateDecoder::new(data)),
            _ => return Err(bad("the zip file uses an unknown compression")),
        };
        let mut plain = flate2::CrcReader::new(plain.take(size as u64 + 1));
        let mut file = fs::File::create_new(&path)?;
        if io::copy(&mut plain, &mut file)? != size as u64 || plain.crc().sum() as usize != crc {
            return Err(broken());
        }
        #[cfg(unix)]
        if mode & 0o100 != 0 {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A zip file with these names, contents and Unix modes.
    fn zip(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let (mut out, mut index) = (Vec::new(), Vec::new());
        for (name, data, mode) in files {
            let mut deflate = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            deflate.write_all(data).unwrap();
            let packed = deflate.finish().unwrap();
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let mut common = vec![20, 0, 0, 0, 8, 0, 0, 0, 0, 0];
            for n in [crc.sum(), packed.len() as u32, data.len() as u32, name.len() as u32] {
                common.extend(n.to_le_bytes());
            }
            index.extend(b"PK\x01\x02\x14\x03");
            index.extend(&common);
            index.extend([0; 6]);
            index.extend((mode << 16).to_le_bytes());
            index.extend((out.len() as u32).to_le_bytes());
            index.extend(name.as_bytes());
            out.extend(b"PK\x03\x04");
            out.extend(&common);
            out.extend(name.as_bytes());
            out.extend(packed);
        }
        let start = out.len() as u32;
        out.extend(&index);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend([files.len() as u16; 2].map(u16::to_le_bytes).concat());
        out.extend((index.len() as u32).to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend([0; 2]);
        out
    }

    fn home(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sharkhook-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
    }

    #[test]
    fn a_download_replaces_the_old_one_or_changes_nothing() {
        let home = home("install");
        let good = zip(&[("chrome-linux64/", b"", 0o40755), (BUILD.1, b"one", 0o100755), ("a/b", b"text", 0o100644)]);
        install(&good, &home).unwrap();
        let browser = find(&home).unwrap();
        assert_eq!(browser, home.join("browser").join(BUILD.1));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o111;
            assert_eq!((mode(&browser), mode(&home.join("browser/a/b"))), (0o111, 0));
        }

        let mut damaged = zip(&[(BUILD.1, b"two two two", 0o100755)]);
        let packed_at = 30 + BUILD.1.len();
        damaged[packed_at + 3] ^= 0x55;
        let cut = &good[..good.len() - 30];
        let outside = |name| zip(&[(BUILD.1, b"two", 0o100755), (name, b"x", 0o100644)]);
        for bad in [
            damaged.as_slice(),
            cut,
            b"",
            b"PK\x05\x06",
            &zip(&[("readme", b"no browser", 0o100644)]),
            &zip(&[(BUILD.1, b"two", 0o100755), ("link", b"/etc", 0o120777)]),
            &outside("../../outside"),
            &outside("a/../../../outside"),
            &outside("/tmp/sharkhook-outside"),
            &outside(r"..\outside"),
            &outside("C:outside"),
            &outside(""),
        ] {
            assert!(install(bad, &home).is_err());
            assert_eq!((names(&home), fs::read(&browser).unwrap()), (vec!["browser".into()], b"one".to_vec()));
        }

        install(&zip(&[(BUILD.1, b"two", 0o100755)]), &home).unwrap();
        assert_eq!((names(&home), fs::read(&browser).unwrap()), (vec!["browser".into()], b"two".to_vec()));
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn only_googles_stable_build_is_taken_from_the_list() {
        let url = |channel: &str| format!("{FILES}{channel}{}", BUILD.0);
        let entry = |name: &str, url: &str| format!(r#""{name}":{{"channel":"{name}","url":"{url}"}}"#);
        let list = format!("{{{},{}}}", entry("Beta", &url("2.0")), entry("Stable", &url("1.0")));
        assert_eq!(stable(&list), Some(url("1.0").as_str()));
        let elsewhere = format!("https://example.com/1.0{}", BUILD.0);
        assert_eq!(stable(&entry("Stable", &elsewhere)), None);
        assert!(Offer { url: url("1.0"), size: 209_036_698 }.to_string().contains("Testing 1.0 from"));
    }
}
