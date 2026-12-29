//! Sends an Android device's traffic to the proxy over ADB, and puts the device back afterwards.
//! A device left pointing at a stopped proxy has no internet, so what it had is written down
//! before anything is changed. Serial numbers and all output of adb are untrusted.

use std::{
    env, fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc},
    time::{Duration, Instant},
};

use crate::{
    decode::shown,
    store::{private_dir, private_file, warn},
};

/// One adb command may take this long.
const LIMIT: Duration = Duration::from_secs(20);
const CERTIFICATE: &str = "/sdcard/Download/sharkhook-ca.crt";
/// What Android reads as "no proxy". Deleting the setting instead leaves the old proxy in use.
const NO_PROXY: &str = ":0";

pub const LIMITS: &str = "\
Not captured, or not readable:
- Apps built for Android 7 or newer ignore certificates that a user installed. Exceptions: apps whose own settings \
allow them (usually debug builds), and rooted devices or emulators with the certificate in the system store.
- Apps that pin their certificate refuse the connection.
- Apps that ignore the system proxy, and QUIC (HTTP/3), do not pass through here.";

pub const INSTALL: &str = "\
To read HTTPS, install the certificate: sharkhook-ca.crt in the device's Download folder.
- Android 11 and newer: Settings > Security & privacy > More security & privacy (or More security settings) > Encryption & credentials > \
Install a certificate > CA certificate > Install anyway, then pick the file.
- Android 7 to 10: Settings > Security > Encryption & credentials > Install from storage, then pick the file, \
for use with VPN and apps.
- Names differ between makers: search Settings for \"certificate\".
- Remove it when you are done: Encryption & credentials > User credentials, or Trusted credentials > User.";

pub const UNPLUG: &str = "\
Stop or undo this before you unplug the device: until its proxy is put back, it has no internet.
After a crash or an unplugged cable, connect it again and run: sharkhook android --off";

/// A device that points at us.
#[derive(Clone)]
struct Device {
    serial: String,
    port: u16,
    /// The proxy it had.
    before: String,
}

impl Device {
    fn ours(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

pub struct Android {
    /// One file per device, kept until that device is put back.
    dir: PathBuf,
    /// Those this process changed. Held during a change, so that stopping waits for it.
    on: Mutex<Vec<Device>>,
}

/// Puts the devices back when the program ends by an error or a panic.
pub struct PutBack(pub Arc<Android>);

impl Drop for PutBack {
    fn drop(&mut self) {
        if let Err(e) = self.0.stop() {
            warn(e);
        }
    }
}

fn find_adb() -> io::Result<PathBuf> {
    let var = |name: &str| env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let mut dirs: Vec<PathBuf> = env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect();
    let sdks = [
        var("ANDROID_HOME"),
        var("ANDROID_SDK_ROOT"),
        var("LOCALAPPDATA").filter(|_| cfg!(windows)).map(|d| d.join(r"Android\Sdk")),
        env::home_dir().filter(|_| cfg!(unix)).map(|d| d.join("Android/Sdk")),
        cfg!(unix).then(|| "/usr/lib/android-sdk".into()),
        cfg!(unix).then(|| "/opt/android-sdk".into()),
    ];
    dirs.extend(sdks.into_iter().flatten().map(|d| d.join("platform-tools")));
    // Only full paths: a program called adb in the current folder is not the one that was meant.
    dirs.into_iter()
        .filter(|d| d.is_absolute())
        .map(|d| d.join(if cfg!(windows) { "adb.exe" } else { "adb" }))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            io::Error::other(
                "adb was not found. Install Android's platform-tools and add them to PATH, or set ANDROID_HOME to the SDK",
            )
        })
}

/// Runs adb without a shell on this side. `adb shell` does start one on the device, so nothing
/// that came from outside may be passed to it unchecked.
fn adb(program: &Path, args: &[&str]) -> io::Result<String> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // Its own group: an impatient second Ctrl-C must not stop the undo half way.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    // The same, and no console window.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0200);
    let mut child = command.spawn()?;
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.map(|p| p.take(64 * 1024).read_to_end(&mut bytes));
            let _ = tx.send(bytes);
        });
        rx
    };
    let out = read(child.stdout.take().map(|p| Box::new(p) as _));
    let err = read(child.stderr.take().map(|p| Box::new(p) as _));
    let deadline = Instant::now() + LIMIT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "The device did not answer. Is it still connected?"));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // A background adb server may hold the pipe open after the command has ended.
    let text = |rx: mpsc::Receiver<Vec<u8>>| rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    let (out, err) = (text(out), text(err));
    if status.success() {
        return Ok(String::from_utf8_lossy(&out).into_owned());
    }
    let mut why: String = shown(&[err, out].concat()).chars().take(300).collect();
    if why.contains("SecurityException") {
        why += " (some makers have an extra switch in Developer options: \"USB debugging (Security settings)\")";
    }
    Err(io::Error::other(format!("adb failed: {why}")))
}

fn setting(program: &Path, serial: &str, name: &str) -> io::Result<String> {
    let value = adb(program, &["-s", serial, "shell", "settings", "get", "global", name])?;
    // Some devices print warnings first.
    Ok(value.trim().lines().last().unwrap_or_default().trim().to_string())
}

/// The value goes through the device's shell.
fn is_plain(proxy: &str) -> bool {
    proxy.len() < 300 && proxy.chars().all(|c| c.is_ascii_alphanumeric() || ".:_-".contains(c))
}

fn set_proxy(program: &Path, serial: &str, value: &str) -> io::Result<()> {
    if !is_plain(value) {
        return Err(io::Error::other(format!("not setting the proxy to {}", shown(value.as_bytes()))));
    }
    adb(program, &["-s", serial, "shell", "settings", "put", "global", "http_proxy", value])?;
    // Older devices do not report a failure.
    match setting(program, serial, "http_proxy")? {
        now if now == value => Ok(()),
        now => Err(io::Error::other(format!("the device kept its proxy setting: {}", shown(now.as_bytes())))),
    }
}

/// The proxy to put back later. Refuses one that could not be put back as it was.
fn proxy_before(program: &Path, serial: &str, ours: &str) -> io::Result<String> {
    let get = |name| setting(program, serial, name);
    let empty = |value: &str| matches!(value, "" | "null" | NO_PROXY);
    for (name, what) in
        [("global_proxy_pac_url", "a proxy script"), ("global_http_proxy_exclusion_list", "a proxy with exceptions")]
    {
        if !empty(&get(name)?) {
            return Err(io::Error::other(format!(
                "this device already has {what}, often set by its administrator. SharkHook could not put that back, \
                 so nothing was changed"
            )));
        }
    }
    // The one in use; `http_proxy` is only how it is changed.
    let host = get("global_http_proxy_host")?;
    let proxy = if empty(&host) { get("http_proxy")? } else { format!("{host}:{}", get("global_http_proxy_port")?) };
    if empty(&proxy) || proxy == ours {
        return Ok(NO_PROXY.into());
    }
    if !is_plain(&proxy) {
        let proxy = shown(proxy.as_bytes());
        return Err(io::Error::other(format!("the device has a proxy SharkHook could not put back: {proxy}")));
    }
    Ok(proxy)
}

/// Each connected device, for a list to choose from: serial number, state and model.
pub fn devices() -> io::Result<Vec<[String; 3]>> {
    Ok(listed(&adb(&find_adb()?, &["devices", "-l"])?))
}

/// Reads what `adb devices -l` prints. Lines about adb itself start with `*`.
fn listed(text: &str) -> Vec<[String; 3]> {
    text.lines()
        .filter(|l| !l.starts_with("List ") && !l.starts_with('*'))
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let (serial, state) = (words.next()?, words.next()?);
            let model = words.find_map(|w| w.strip_prefix("model:")).unwrap_or_default().replace('_', " ");
            Some([serial.into(), state.into(), model])
        })
        .collect()
}

/// Serial number and state of each device.
fn connected(program: &Path) -> io::Result<Vec<(String, String)>> {
    let list = adb(program, &["devices"])?;
    Ok(list.lines().filter_map(|l| l.split_once('\t')).map(|(s, state)| (s.into(), state.trim().into())).collect())
}

fn choose(mut devices: Vec<(String, String)>, wanted: Option<&str>) -> io::Result<String> {
    if let Some(wanted) = wanted {
        devices.retain(|d| d.0 == wanted);
    } else if devices.iter().any(|d| d.1 == "device") {
        devices.retain(|d| d.1 == "device");
    }
    let name = |s: &str| shown(s.as_bytes());
    Err(io::Error::other(match devices.as_slice() {
        [(serial, state)] if state == "device" => return Ok(serial.clone()),
        [] if wanted.is_some() => format!("{} is not connected", name(wanted.unwrap_or_default())),
        [] => "No Android device was found. Turn on USB debugging in its Developer options, then connect it".into(),
        [(serial, state)] if state == "unauthorized" => {
            format!("{}: unlock the device and accept the USB debugging question", name(serial))
        }
        [(serial, state)] => format!("{} is not ready: {}", name(serial), name(state)),
        many => {
            let names: Vec<String> = many.iter().map(|d| name(&d.0)).collect();
            format!("Several devices are connected. Choose one by its serial number (--serial): {}", names.join(", "))
        }
    }))
}

impl Android {
    pub fn new(home: &Path) -> Android {
        Android { dir: home.join("android"), on: Mutex::default() }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Device>> {
        self.on.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Serial numbers of the devices that send us their traffic; `None` while that is changing.
    pub fn serials(&self) -> Option<Vec<String>> {
        Some(self.on.try_lock().ok()?.iter().map(|d| shown(d.serial.as_bytes())).collect())
    }

    /// A serial number can hold characters that a file name cannot.
    fn record(&self, serial: &str) -> PathBuf {
        self.dir.join(serial.bytes().map(|b| format!("{b:02x}")).collect::<String>())
    }

    fn save(&self, d: &Device) -> io::Result<()> {
        private_dir(&self.dir)?;
        let mut file = private_file().write(true).create(true).truncate(true).open(self.record(&d.serial))?;
        write!(file, "{}\n{}\n{}\n", d.port, d.before, d.serial)?;
        file.sync_all()
    }

    /// Devices that this or an earlier run changed and did not put back.
    fn recorded(&self) -> Vec<Device> {
        let read = |path: PathBuf| {
            let text = fs::read_to_string(path).ok()?;
            let mut lines = text.lines();
            let port = lines.next()?.parse().ok()?;
            let before = lines.next().filter(|p| is_plain(p) && !p.is_empty())?.to_string();
            Some(Device { port, before, serial: lines.next()?.to_string() })
        };
        fs::read_dir(&self.dir).into_iter().flatten().flatten().filter_map(|e| read(e.path())).collect()
    }

    /// What to tell the user about devices an earlier run left behind.
    pub fn left_behind(&self) -> Option<String> {
        let names: Vec<String> = self.recorded().iter().map(|d| shown(d.serial.as_bytes())).collect();
        let names = names.join(", ");
        (!names.is_empty()).then(|| {
            format!("{names} may still point at SharkHook and have no internet: connect it, then Android > Undo")
        })
    }

    fn undo(&self, program: &Path, d: &Device) -> io::Result<String> {
        let name = shown(d.serial.as_bytes());
        let now = setting(program, &d.serial, "http_proxy")?;
        let said = if now != d.ours() {
            format!("{name}: its proxy setting is not SharkHook's any more, left as it is")
        } else {
            set_proxy(program, &d.serial, &d.before)?;
            match d.before.as_str() {
                NO_PROXY => format!("{name}: proxy turned off again"),
                before => format!("{name}: proxy put back to {before}"),
            }
        };
        // Gone already if the cable was unplugged in between.
        let _ = adb(program, &["-s", &d.serial, "reverse", "--remove", &format!("tcp:{}", d.port)]);
        let _ = fs::remove_file(self.record(&d.serial));
        Ok(said)
    }

    /// Undoes each device and keeps trying the others when one fails.
    fn undo_all(&self, on: &mut Vec<Device>, devices: &[Device]) -> io::Result<String> {
        if devices.is_empty() {
            return Ok(String::new());
        }
        let program = find_adb();
        let (mut said, mut failed) = (Vec::new(), Vec::new());
        for d in devices {
            let done = match &program {
                Ok(p) => self.undo(p, d),
                Err(e) => Err(io::Error::other(e.to_string())),
            };
            match done {
                Ok(text) => {
                    on.retain(|o| o.serial != d.serial);
                    said.push(text);
                }
                Err(e) => failed.push(format!(
                    "{} was NOT put back and may have no internet: its proxy is still {} ({e}). \
                     Connect it, then press Undo in the window or run: sharkhook android --off",
                    shown(d.serial.as_bytes()),
                    d.ours()
                )),
            }
        }
        if failed.is_empty() {
            return Ok(said.join("\n"));
        }
        said.extend(failed);
        Err(io::Error::other(said.join("; ")))
    }

    /// Points a device at the proxy listening on `at`. Returns what the user should know.
    pub fn start(&self, wanted: Option<&str>, at: SocketAddr, certificate: &Path) -> io::Result<String> {
        let local = [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
        if !local.contains(&at.ip()) && !at.ip().is_unspecified() {
            return Err(io::Error::other(format!("adb can only reach a proxy on 127.0.0.1, not {at}")));
        }
        let mut on = self.lock();
        let program = find_adb()?;
        let serial = choose(connected(&program)?, wanted)?;
        // Our own earlier change must not be taken for the device's own proxy.
        let earlier: Vec<Device> = self.recorded().into_iter().filter(|d| d.serial == serial).collect();
        self.undo_all(&mut on, &earlier)?;

        let mut d = Device { serial, port: at.port(), before: String::new() };
        d.before = proxy_before(&program, &d.serial, &d.ours())?;
        let port = format!("tcp:{}", d.port);
        adb(&program, &["-s", &d.serial, "push", &certificate.to_string_lossy(), CERTIFICATE])?;
        // Another tool may be using this port on the device; that one is not ours to replace.
        adb(&program, &["-s", &d.serial, "reverse", "--no-rebind", &port, &port])
            .map_err(|e| io::Error::other(format!("port {} on the device is not free. {e}", d.port)))?;
        if let Err(e) = self.save(&d).and_then(|()| set_proxy(&program, &d.serial, &d.ours())) {
            on.push(d.clone());
            let undone = self.undo_all(&mut on, &[d]).unwrap_or_else(|e| e.to_string());
            return Err(io::Error::other(format!("{e}; {undone}")));
        }
        let name = shown(d.serial.as_bytes());
        let ours = d.ours();
        on.push(d);
        Ok(format!(
            "{name} now sends its web traffic to SharkHook (proxy {ours} on the device).\n\n{UNPLUG}\n\n{INSTALL}\n\n{LIMITS}"
        ))
    }

    /// Puts back every device this process changed.
    pub fn stop(&self) -> io::Result<String> {
        let mut on = self.lock();
        let devices = on.clone();
        self.undo_all(&mut on, &devices)
    }

    /// `--off`: also puts back what an earlier run left.
    pub fn off(&self, wanted: Option<&str>) -> io::Result<String> {
        let mut on = self.lock();
        let mut devices = self.recorded();
        devices.retain(|d| wanted.is_none_or(|w| w == d.serial));
        if devices.is_empty() {
            // The record is lost; only a proxy on the device itself can be one of ours.
            let program = find_adb()?;
            let serial = choose(connected(&program)?, wanted)?;
            let now = setting(&program, &serial, "http_proxy")?;
            let Some(port) = now.strip_prefix("127.0.0.1:").and_then(|p| p.parse().ok()) else {
                return Ok(format!("{} does not use SharkHook, so there is nothing to undo", shown(serial.as_bytes())));
            };
            devices.push(Device { serial, port, before: NO_PROXY.into() });
        }
        self.undo_all(&mut on, &devices)
    }
}

/// Completes on Ctrl-C, or when the terminal or the system ends the program. Starts listening
/// for that when called, not when first awaited.
pub fn told_to_stop() -> io::Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    let (mut a, mut b, mut c) = {
        use tokio::signal::unix::{SignalKind, signal};
        (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?, signal(SignalKind::hangup())?)
    };
    #[cfg(windows)]
    let (mut a, mut b, mut c, mut d) = {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
        (ctrl_c()?, ctrl_break()?, ctrl_close()?, ctrl_shutdown()?)
    };
    Ok(async move {
        #[cfg(unix)]
        tokio::select! { _ = a.recv() => {}, _ = b.recv() => {}, _ = c.recv() => {} }
        #[cfg(windows)]
        tokio::select! { _ = a.recv() => {}, _ = b.recv() => {}, _ = c.recv() => {}, _ = d.recv() => {} }
    })
}
