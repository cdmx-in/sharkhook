//! Everything that opens in the middle: adding a listener, the certificate, Android, the browser and help.

#[cfg(windows)]
use std::process::Command as Spawn;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use eframe::egui::{self, Align, Context, Layout, RichText, ScrollArea, Sense, Stroke, TextEdit, Ui, vec2};

use super::{
    App,
    listeners::kind_icon,
    shortcuts::Command,
    table::{day_and_clock, thousands},
    theme::{colors, icon, mono, strong, tint},
    widgets::{
        Look, Tone, button, callout, choice, dialog, enabled, field, item, segmented, select, soft, spinner, switch,
    },
};
use crate::{
    android,
    browser::{self, Offer},
    cookies::{self, Cookie},
    dns::plain,
    proxy::{Mode, forward_spec},
    replace::{MAX_RULES, MAX_TEXT, PARTS, Part, Rule},
    saved,
    scope::Scope,
    store::{changed, warn},
    transparent,
};

pub enum Dialog {
    Listener(Form),
    Certificate(Renewal),
    Android,
    Browser(Offer),
    Help,
    /// With the list as it is being typed.
    Scope(String),
    Logs,
    Cookies,
    Replace,
    /// The command being listened for a new key, if one is.
    Shortcuts(Option<Command>),
}

/// How far making a new certificate has got. It takes two presses.
#[derive(Clone, Copy, PartialEq, Default)]
pub enum Renewal {
    #[default]
    No,
    Asked,
    Done,
}

/// Who can connect to a listener.
#[derive(Clone, Copy, PartialEq, Default)]
enum Reach {
    #[default]
    Here,
    Network,
    One,
}

/// What is typed to add a listener, or to change where one listens.
#[derive(Default)]
pub struct Form {
    kind: Kind,
    /// The one being changed: its address, and whether it takes datagrams.
    change: Option<(SocketAddr, bool)>,
    reach: Reach,
    /// The address for `Reach::One`.
    host: String,
    /// This machine's addresses, to pick one from.
    own: Option<Vec<String>>,
    port: String,
    target: String,
    names: String,
    resolver: String,
    problem: String,
    touched: bool,
}

#[derive(Clone, Copy, PartialEq, Default)]
enum Kind {
    #[default]
    Proxy,
    Tcp,
    Tls,
    Udp,
    Transparent,
    Dns,
}

impl Kind {
    const ALL: [(Kind, &str, &str); 6] = [
        (Kind::Proxy, "Proxy", "For an app or device with a proxy setting: HTTP, HTTPS and SOCKS5."),
        (Kind::Tcp, "TCP", "For an app that lets you change its server address. Its connections go on to one server."),
        (
            Kind::Tls,
            "TLS",
            "Like TCP, but SharkHook decrypts the connection on the way. The app must trust its certificate.",
        ),
        (Kind::Udp, "UDP", "Datagrams go on to one server, and its answers come back."),
        (
            Kind::Transparent,
            "Transparent",
            "For an app that ignores proxy settings. SharkHook finds the server from the name the app asks for. \
             Point that name here with a hosts file or DNS.",
        ),
        (Kind::Dns, "DNS", "Answers the names you list with this machine's address, to bring in phones and consoles."),
    ];
}

fn row(ui: &mut Ui, name: &str, hint: &str, text: &mut String, example: &str) -> egui::Response {
    ui.spacing_mut().item_spacing.y = 4.0;
    ui.label(strong(name));
    let response = ui.add(field(text, "", example).desired_width(ui.available_width()));
    // Enter adds the listener. If that fails, the field to correct stays ready.
    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
        response.request_focus();
    }
    if !hint.is_empty() {
        let c = colors(ui).soft;
        ui.label(RichText::new(hint).size(12.5).color(c));
    }
    ui.add_space(8.0);
    response
}

/// Buttons at the bottom right, the main one last.
fn footer(ui: &mut Ui, buttons: impl FnOnce(&mut Ui)) {
    ui.add_space(6.0);
    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 34.0), Layout::right_to_left(Align::Center), buttons);
}

#[cfg(test)]
impl Form {
    pub fn each() -> impl Iterator<Item = Form> {
        let problem = "Could not listen on 127.0.0.1:9000: another program already uses this port.";
        // As large as it gets: one address, which others can reach.
        let form = |k: (Kind, _, _)| Form {
            kind: k.0,
            problem: problem.into(),
            reach: Reach::One,
            host: "192.168.100.100".into(),
            ..Form::default()
        };
        Kind::ALL.into_iter().map(form)
    }

    pub fn changes(addr: SocketAddr) -> impl Iterator<Item = Form> {
        let form = move |reach| Form { reach, ..Form::change(addr, false, "Proxy") };
        [Reach::Here, Reach::Network, Reach::One].into_iter().map(form)
    }
}

/// This machine's IPv4 addresses, as far as the standard library reaches: Linux lists them in a file, and Windows
/// gives them when asked for its own name. Any other can be typed.
fn own_addresses() -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/fib_trie").unwrap_or_default();
        let mut last = "";
        for line in table.lines().map(str::trim) {
            match line.split_once("-- ") {
                Some((_, address)) => last = address,
                None if line == "/32 host LOCAL" => found.push(last.into()),
                None => {}
            }
        }
    }
    #[cfg(windows)]
    if let Ok(name) = std::env::var("COMPUTERNAME")
        && let Ok(all) = std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), 0))
    {
        found.extend(all.filter(SocketAddr::is_ipv4).map(|a| a.ip().to_string()));
    }
    found.retain(|a| !a.starts_with("127."));
    found.sort();
    found.dedup();
    found
}

impl Form {
    /// For an app that has no proxy setting.
    pub fn forwarder() -> Form {
        Form { kind: Kind::Tcp, ..Form::default() }
    }

    /// Changes where the listener of `kind` on `addr` listens.
    pub fn change(addr: SocketAddr, udp: bool, kind: &str) -> Form {
        let kind = Kind::ALL.into_iter().find(|k| k.1 == kind).map_or(Kind::Proxy, |k| k.0);
        let reach = match addr.ip() {
            IpAddr::V4(Ipv4Addr::LOCALHOST) => Reach::Here,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED) => Reach::Network,
            _ => Reach::One,
        };
        let host = if reach == Reach::One { addr.ip().to_string() } else { String::new() };
        Form { kind, change: Some((addr, udp)), reach, host, port: addr.port().to_string(), ..Form::default() }
    }

    /// The choice of who can connect, and with which port.
    fn place(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.label(strong("Who can connect"));
            for (reach, name) in
                [(Reach::Here, "This machine only"), (Reach::Network, "All interfaces"), (Reach::One, "One address")]
            {
                if choice(ui, self.reach == reach, "", name).clicked() {
                    self.reach = reach;
                    self.problem.clear();
                }
            }
        });
        if self.reach == Reach::One {
            let own = self.own.get_or_insert_with(own_addresses);
            ui.horizontal(|ui| {
                let room = if own.is_empty() { ui.available_width() } else { ui.available_width() - 168.0 };
                ui.add(field(&mut self.host, "", "An address of this machine").desired_width(room - 20.0));
                if !own.is_empty() {
                    select(ui, "", "Pick one", 160.0, |ui| {
                        for address in own.iter() {
                            if item(ui, self.host == *address, "", address).clicked() {
                                self.host.clone_from(address);
                            }
                        }
                    });
                }
            });
        }
        let open = match self.reach {
            Reach::Here => false,
            Reach::Network => true,
            Reach::One => self.host.trim().parse().is_ok_and(|ip: IpAddr| !ip.is_loopback()),
        };
        if open {
            let c = colors(ui).warn;
            callout(ui, c, icon::WARNING, "Others on your network can connect here and use it.");
        }
        let example = match self.kind {
            Kind::Proxy => "8080",
            Kind::Transparent => "443",
            Kind::Dns => "53",
            _ => "9000",
        };
        let first = row(ui, "Port", "", &mut self.port, example);
        if !self.touched {
            self.touched = true;
            first.request_focus();
        }
    }

    /// The address and port as typed.
    fn address(&self) -> Result<SocketAddr, String> {
        let port = self.port.trim();
        if port.is_empty() {
            return Err("Which port should SharkHook listen on? Any free number from 1024 to 65535 will do.".into());
        }
        let port = port.parse().map_err(|_| format!("{port} is not a port. Write a number from 1 to 65535."))?;
        let ip = match self.reach {
            Reach::Here => Ipv4Addr::LOCALHOST.into(),
            Reach::Network => Ipv4Addr::UNSPECIFIED.into(),
            Reach::One => {
                let host = self.host.trim();
                host.parse().map_err(|_| "Which address? Write one of this machine's, such as 192.168.1.20.")?
            }
        };
        Ok(SocketAddr::new(ip, port))
    }

    /// Returns true when it is done.
    fn show(&mut self, ui: &mut Ui, app: &App) -> bool {
        if let Some((from, _)) = self.change {
            soft(ui, format!("It listens on {from} now. Connections that are open go on."));
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (kind, name, _) in Kind::ALL {
                    if choice(ui, self.kind == kind, kind_icon(name), name).clicked() {
                        self.kind = kind;
                        self.problem.clear();
                    }
                }
            });
            let (_, _, about) = Kind::ALL.into_iter().find(|k| k.0 == self.kind).unwrap_or(Kind::ALL[0]);
            soft(ui, about);
        }
        self.place(ui);
        // Only the place is changed.
        match self.kind {
            _ if self.change.is_some() => {}
            Kind::Proxy => {}
            Kind::Transparent => {
                let hint = "Optional. For connections that name no server, or *:443 for another port.";
                row(ui, "Otherwise send to", hint, &mut self.target, "game.example.com:7000");
                let hint = "Optional. Needed when a hosts file points the name here.";
                row(ui, "Look up real addresses at", hint, &mut self.resolver, "1.1.1.1");
            }
            Kind::Dns => {
                let hint = "Separate them with commas. *.example.com stands for everything below example.com.";
                row(ui, "Names that lead here", hint, &mut self.names, "example.com, *.example.com");
                row(ui, "Ask this server for the rest", "", &mut self.resolver, "1.1.1.1");
            }
            _ => {
                row(ui, "Send it on to", "The server and its port.", &mut self.target, "db.example.com:5432");
            }
        }
        if !self.problem.is_empty() {
            let c = colors(ui).bad;
            callout(ui, c, icon::BAD, &self.problem);
        }
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
        let mut go = enter;
        let mut cancel = false;
        let (sign, word) = match self.change {
            Some(_) => (icon::CHECK, "Save"),
            None => (icon::PLUS, "Add listener"),
        };
        footer(ui, |ui| {
            go |= button(ui, Look::Primary, sign, word).clicked();
            cancel = button(ui, Look::Quiet, "", "Cancel").clicked();
        });
        if cancel {
            return true;
        }
        if !go {
            return false;
        }
        let done = match self.change {
            Some((from, udp)) => self.save(app, from, udp),
            None => self.add(app),
        };
        match done {
            Ok(said) => {
                app.remember();
                app.notices.say("listen", Tone::Good, said);
                true
            }
            Err(problem) => {
                self.problem = problem;
                false
            }
        }
    }

    fn save(&self, app: &App, from: SocketAddr, udp: bool) -> Result<String, String> {
        let to = self.address()?;
        // A captured device goes on pointing at the old port.
        let captured = Some(from) == app.proxy.http_addr() && app.android.serials() != Some(Vec::new());
        let _inside = app.runtime.enter();
        let now = saved::rebind(app.saved.as_ref(), &app.proxy, from, udp, to).map_err(|e| {
            if app.proxy.listening.lock().unwrap().iter().any(|l| l.addr == from && l.udp == udp) {
                return format!("Could not listen on {to}: {e}.");
            }
            if captured {
                app.adb(android::Android::stop);
            }
            format!("Could not listen on {to}, and {from} could not be taken back ({e}), so that listener has stopped.")
        })?;
        if now == from {
            return Ok(format!("Still listening on {now}."));
        }
        if captured {
            app.adb(android::Android::stop);
        }
        let android = if captured { " The Android capture was stopped: start it again." } else { "" };
        Ok(format!("Now listening on {now}. Give this address to whatever used {from}.{android}"))
    }

    fn add(&self, app: &App) -> Result<String, String> {
        let target = self.target.trim();
        let listen = self.address()?.to_string();
        if target.is_empty() && matches!(self.kind, Kind::Tcp | Kind::Tls | Kind::Udp) {
            return Err(
                "Where should the traffic go? Write the server and its port, such as db.example.com:5432.".into()
            );
        }
        let resolver = match self.resolver.trim() {
            "" => None,
            r => Some(crate::dns::resolver(r).ok_or(format!("{r} is not an IP address. Write one such as 1.1.1.1."))?),
        };
        let _inside = app.runtime.enter();
        let bind = |addr: &str, mode| app.proxy.listen(addr, mode).map_err(|e| format!("Could not listen there: {e}."));
        let understood = |e: std::io::Error| format!("That does not look right: {e}.");
        let spec = format!("{listen}={target}");
        let addr = match self.kind {
            Kind::Proxy => bind(&listen, Mode::Http)?,
            Kind::Dns => {
                let names: Vec<String> = self.names.split([',', ' ']).filter(|n| !n.is_empty()).map(plain).collect();
                if names.is_empty() {
                    return Err("Which names should lead here? Write at least one, such as example.com.".into());
                }
                let Some(resolver) = resolver else {
                    return Err("Which DNS server knows the other names? Write its address, such as 1.1.1.1.".into());
                };
                let addr = bind(&listen, Mode::Dns { udp: true })?;
                // The same port for both, also when any free one was asked for.
                if let Err(e) = bind(&addr.to_string(), Mode::Dns { udp: false }) {
                    app.proxy.stop(addr, true);
                    return Err(e);
                }
                let mut all = app.proxy.names.lock().unwrap();
                all.ours.extend(names);
                all.upstream = Some(resolver);
                addr
            }
            Kind::Transparent => {
                let (listen, target) = transparent::spec(&spec).map_err(understood)?;
                let addr = bind(&listen, Mode::Transparent(target))?;
                if resolver.is_some() {
                    app.proxy.names.lock().unwrap().upstream = resolver;
                }
                addr
            }
            kind => {
                let (listen, target) = forward_spec(&spec, kind == Kind::Tls).map_err(understood)?;
                let mode = match kind {
                    Kind::Tcp => Mode::Tcp(target),
                    Kind::Tls => Mode::Tls(target),
                    _ => Mode::Udp(target),
                };
                bind(&listen, mode)?
            }
        };
        Ok(match self.kind {
            Kind::Proxy => format!("The proxy is listening on {addr}. Set it as the proxy of your app or device."),
            Kind::Dns => format!("Answering DNS on {addr}. Set this machine as the DNS server on your device."),
            Kind::Transparent => format!("Listening on {addr}. Now point the app's server name here."),
            _ => format!("Listening on {addr}. Point the app there instead of at {target}."),
        })
    }
}

fn certificate(ui: &mut Ui, app: &App, renewal: &mut Renewal) {
    ui.label("SharkHook signs its own certificates so that it can read HTTPS and TLS. The test browser already accepts them. Any other app has to trust this one file:");
    let path = app.proxy.ca.path.display().to_string();
    let copy = |ui: &mut Ui, text: &str, what: &str| {
        ui.horizontal(|ui| {
            if button(ui, Look::Plain, icon::COPY, "Copy").clicked() {
                ui.ctx().copy_text(text.to_string());
                app.notices.say("copy", Tone::Good, format!("Copied the {what}."));
            }
            ui.add(egui::Label::new(mono(text)).truncate().selectable(true));
        });
    };
    copy(ui, &path, "path");
    if let Some(addr) = app.proxy.http_addr() {
        soft(ui, "Or fetch it from the proxy, for example on another device:");
        copy(ui, &format!("http://{addr}/ca.pem"), "address");
    }
    ui.add_space(4.0);
    ui.label(strong(app.proxy.ca.title()));
    ui.horizontal_wrapped(|ui| {
        if button(ui, Look::Plain, icon::DOWNLOAD, "Save to Downloads").clicked() {
            let home = std::env::home_dir().ok_or_else(|| std::io::Error::other("your home folder was not found"));
            match home.and_then(|home| app.proxy.ca.save(&home.join("Downloads"))) {
                Ok(file) => {
                    let text = format!("Saved {}. Copy it to the device and install it there.", file.display());
                    app.notices.saved("certificate", text, file);
                }
                Err(e) => app.notices.say("certificate", Tone::Bad, format!("It could not be saved: {e}")),
            }
        }
        if *renewal != Renewal::Asked && button(ui, Look::Plain, icon::RESEND, "New certificate").clicked() {
            *renewal = Renewal::Asked;
        }
    });
    #[cfg(windows)]
    if button(ui, Look::Plain, icon::CERTIFICATE, "Trust it for my Windows account").clicked() {
        // By full path: a bare name is looked up next to this program first, often in Downloads.
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let certutil = std::path::PathBuf::from(windows).join(r"System32\certutil.exe");
        match Spawn::new(certutil).args(["-user", "-addstore", "Root"]).arg(&app.proxy.ca.path).spawn() {
            Ok(_) => app.notices.say("trust", Tone::Info, "Windows will ask you to confirm."),
            Err(e) => app.notices.say("trust", Tone::Bad, format!("Windows could not add the certificate: {e}")),
        }
    }
    match *renewal {
        Renewal::No => {}
        Renewal::Asked => {
            let c = colors(ui).warn;
            let text = "A new certificate takes the place of this one. Every phone, computer and app that trusts \
                        this one will have to be given the new one.";
            callout(ui, c, icon::WARNING, text);
            ui.horizontal_wrapped(|ui| {
                if button(ui, Look::Danger, icon::RESEND, "Replace it").clicked() {
                    match app.proxy.ca.renew() {
                        Ok(()) => *renewal = Renewal::Done,
                        Err(e) => {
                            let text = format!("No new certificate was made, and the old one stays: {e}");
                            app.notices.say("certificate", Tone::Bad, text);
                            *renewal = Renewal::No;
                        }
                    }
                }
                if button(ui, Look::Quiet, "", "Keep this one").clicked() {
                    *renewal = Renewal::No;
                }
            });
        }
        Renewal::Done => {
            let c = colors(ui).good;
            let text = "This certificate is new. Install it where the old one was, and remove the old one there. \
                        Close every window of the test browser before you open it again. On Android, press Stop and \
                        then Capture to send it. Restart any other SharkHook that is running.";
            callout(ui, c, icon::GOOD, text);
        }
    }
    ui.add_space(4.0);
    let c = colors(ui).warn;
    callout(
        ui,
        c,
        icon::WARNING,
        "Whoever has the key beside this file can read the traffic of anything that trusts it. Keep it to yourself, and remove the certificate from your trust store when you are done.",
    );
}

/// What the last thing asked of a device said.
#[derive(Clone, Default)]
pub enum Said {
    #[default]
    Nothing,
    Working,
    Done(String),
    Failed(String),
}

/// The connected devices, looked up away from the window.
#[derive(Default)]
struct List {
    looking: bool,
    at: Option<Instant>,
    found: Option<Result<Vec<[String; 3]>, String>>,
}

#[derive(Default)]
pub struct Devices(Arc<Mutex<List>>);

impl Devices {
    /// The list as last seen. It is looked up again every few seconds while someone asks.
    fn get(&self, ctx: &Context) -> Option<Result<Vec<[String; 3]>, String>> {
        const EVERY: Duration = Duration::from_secs(3);
        let mut list = self.0.lock().unwrap();
        // Tests show a fixed list: they must not start adb.
        if cfg!(test) {
            let one = |a: &str, b: &str, c: &str| [a.into(), b.into(), c.into()];
            return Some(Ok(vec![
                one("emulator-5554", "device", "sdk gphone64 x86 64"),
                one("R58M12ABCDE0123456789", "unauthorized", ""),
            ]));
        }
        if !list.looking && list.at.is_none_or(|at| at.elapsed() >= EVERY) {
            list.looking = true;
            let shared = self.0.clone();
            std::thread::spawn(move || {
                let found = android::devices().map_err(|e| e.to_string());
                *shared.lock().unwrap() = List { looking: false, at: Some(Instant::now()), found: Some(found) };
                changed();
            });
        }
        ctx.request_repaint_after(EVERY);
        list.found.clone()
    }
}

/// Points the device here, and puts it back when the program is told to stop.
fn capture(app: &App, serial: String, at: std::net::SocketAddr) {
    let certificate = app.proxy.ca.path.clone();
    let stop = {
        let _inside = app.runtime.enter();
        android::told_to_stop()
    };
    match stop {
        Ok(stop) => {
            let android = app.android.clone();
            app.runtime.spawn(async move {
                stop.await;
                if let Err(e) = android.stop() {
                    warn(e);
                }
                std::process::exit(1);
            });
            app.adb(move |a| a.start(Some(&serial), at, &certificate));
        }
        Err(e) => app.notices.say(
            "android",
            Tone::Bad,
            format!("SharkHook cannot watch for Ctrl+C, so it did not start: {e}"),
        ),
    }
}

fn android_device(ui: &mut Ui, app: &App, devices: &Devices, close_anyway: &mut bool) {
    let c = colors(ui);
    let capturing = app.android.serials();
    let idle = capturing.is_some();
    let capturing = capturing.unwrap_or_default();
    let http = app.proxy.http_addr();
    soft(ui, "Records the web traffic of a phone or tablet over USB.");
    ui.add_space(4.0);
    match devices.get(ui.ctx()) {
        None => {
            ui.horizontal(|ui| {
                spinner(ui, 16.0);
                soft(ui, "Looking for devices.");
            });
        }
        Some(Err(e)) => callout(ui, c.bad, icon::BAD, &e),
        Some(Ok(all)) if all.is_empty() => callout(
            ui,
            c.info,
            icon::INFO,
            "No device found. Turn on USB debugging in its Developer options, then connect it. It shows up here by itself.",
        ),
        Some(Ok(all)) => {
            for [serial, state, model] in all {
                let on = capturing.contains(&serial);
                let ready = state == "device";
                let (color, words) = match state.as_str() {
                    _ if on => (c.accent, "Capturing now"),
                    "device" => (c.good, "Ready"),
                    "unauthorized" => (c.warn, "Unlock it and accept the USB debugging question"),
                    _ => (c.warn, "Not ready"),
                };
                let frame = egui::Frame::new().fill(c.sunken).stroke(Stroke::new(1.0, tint(color, 0.45)));
                frame.corner_radius(10).inner_margin(12.0).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (dot, _) = ui.allocate_exact_size(vec2(10.0, 32.0), Sense::hover());
                        ui.painter().circle_filled(dot.center(), 5.0, color);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if on {
                                if enabled(ui, idle, Look::Danger, icon::STOP, "Stop")
                                    .on_hover_text("Gives the device back the proxy it had")
                                    .clicked()
                                {
                                    let serial = serial.clone();
                                    app.adb(move |a| a.off(Some(&serial)));
                                }
                            } else {
                                let can = idle && ready && http.is_some();
                                let start = enabled(ui, can, Look::Primary, icon::START, "Capture");
                                let why = if http.is_none() { "Start the proxy first." } else { words };
                                if start.on_disabled_hover_text(why).clicked()
                                    && let Some(at) = http
                                {
                                    *close_anyway = false;
                                    capture(app, serial.clone(), at);
                                }
                                if ready
                                    && enabled(ui, idle, Look::Quiet, icon::UNDO, "")
                                        .on_hover_text("Undo what an earlier capture left on this device")
                                        .clicked()
                                {
                                    let serial = serial.clone();
                                    app.adb(move |a| a.off(Some(&serial)));
                                }
                            }
                            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                let name = if model.is_empty() { &serial } else { &model };
                                ui.add(egui::Label::new(strong(name)).truncate());
                                let below =
                                    if model.is_empty() { words.into() } else { format!("{words}  ·  {serial}") };
                                ui.add(egui::Label::new(RichText::new(below).size(12.5).color(color)).wrap());
                            });
                        });
                    });
                });
            }
        }
    }
    let said = app.android_text.lock().unwrap().clone();
    match &said {
        Said::Nothing => {}
        Said::Working => {
            ui.horizontal(|ui| {
                spinner(ui, 16.0);
                soft(ui, "Talking to the device.");
            });
        }
        Said::Done(text) => {
            // The long notes have their own places below.
            let below = [android::INSTALL, android::LIMITS, android::UNPLUG];
            let short: Vec<&str> = text.split("\n\n").filter(|p| !below.contains(p)).collect();
            callout(ui, c.good, icon::GOOD, &short.join("\n\n"));
        }
        Said::Failed(text) => callout(ui, c.bad, icon::BAD, text),
    }
    if !capturing.is_empty() {
        let text = "Press Stop before you unplug the device, or it stays without internet. If that happened, \
                    connect it again and press the undo button beside it.";
        callout(ui, c.warn, icon::WARNING, text);
    }
    for (title, text) in [("How to read its HTTPS", android::INSTALL), ("What is not captured", android::LIMITS)] {
        egui::CollapsingHeader::new(title).id_salt(title).show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(text).size(13.0).color(c.soft)).wrap());
        });
    }
}

fn help(ui: &mut Ui, app: &App) {
    let search = app.format_shortcut(Command::FocusSearch);
    let give =
        format!("{}, {}", app.format_shortcut(Command::GiveRepeater), app.format_shortcut(Command::GiveIntruder));
    let send = format!("{}, {}", app.format_shortcut(Command::ForwardHeld), app.format_shortcut(Command::SendRepeater));
    let f1 = app.format_shortcut(Command::Help);
    for (keys, what) in [
        ("Up, Down", "Move through the flows"),
        ("Page up, Page down", "Move a page at a time"),
        ("Home, End", "First and last flow"),
        ("Enter", "Look inside the chosen flow, in a narrow window"),
        (search.as_str(), "Search the flows"),
        (give.as_str(), "Send the chosen flow to Repeater or Intruder"),
        (send.as_str(), "Forward what is held, or send from Repeater"),
        ("Esc", "Close a dialog, go back, or clear the search"),
        ("Ctrl+Plus, Ctrl+Minus", "Make everything larger or smaller"),
        (f1.as_str(), "This page"),
    ] {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(190.0, 22.0), egui::Sense::hover());
            let c = colors(ui);
            super::widgets::cell(ui, rect, keys, egui::FontId::monospace(13.0), c.accent);
            ui.add(egui::Label::new(what).wrap());
        });
    }
    soft(ui, "These can be changed: see Shortcuts.");
    ui.add_space(6.0);
    let c = colors(ui).info;
    callout(
        ui,
        c,
        icon::INFO,
        "Only test systems you own or are allowed to test. What SharkHook keeps can hold passwords and cookies, so look after its folder.",
    );
    soft(ui, format!("SharkHook {}", env!("CARGO_PKG_VERSION")));
}

/// Changing the app's own keyboard shortcuts. `listening` is the command waiting for a new key, if one is.
fn shortcuts(ui: &mut Ui, app: &App, listening: &mut Option<Command>) -> bool {
    soft(ui, "Only the app's own commands. Moving through the list and editing text keep their own keys.");
    ui.add_space(4.0);
    for cmd in Command::ALL {
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(cmd.label()).wrap());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if button(ui, Look::Quiet, icon::CLOSE, "").on_hover_text("Back to the default").clicked() {
                    app.reset_shortcut(cmd);
                }
                let now = *listening == Some(cmd);
                let text = if now { "Press keys…".to_string() } else { app.format_shortcut(cmd) };
                let tip = if now { "Esc to leave it as it was" } else { "Click, then press the new keys" };
                if choice(ui, now, icon::KEYBOARD, &text).on_hover_text(tip).clicked() {
                    *listening = Some(cmd);
                }
            });
        });
    }
    let (mut done, mut reset_all) = (false, false);
    footer(ui, |ui| {
        done = button(ui, Look::Primary, icon::CHECK, "Done").clicked();
        reset_all = button(ui, Look::Plain, icon::DROP, "Reset all").clicked();
    });
    if reset_all {
        app.reset_all_shortcuts();
        *listening = None;
    }
    done
}

fn browser(ui: &mut Ui, app: &App, offer: &Offer) -> bool {
    ui.label(format!("{} SharkHook can fetch one that is used for testing only:", browser::NONE_FOUND));
    ui.label(strong(offer.to_string()));
    soft(ui, "It stays in SharkHook's own folder. Nothing is installed, and your own browser is left alone.");
    let mut done = false;
    footer(ui, |ui| {
        if button(ui, Look::Primary, icon::DOWNLOAD, "Download").clicked() {
            app.download(offer.clone());
            done = true;
        }
        done |= button(ui, Look::Quiet, "", "Not now").clicked();
    });
    done
}

/// Which addresses are looked at. Returns true when it is done.
fn scope(ui: &mut Ui, app: &App, typed: &mut String) -> bool {
    soft(
        ui,
        "One address a line: api.example.com, *.example.com or https://example.com/shop/. Start a line with ! to \
         leave it out. With nothing to include, everything is in.",
    );
    ui.add_space(4.0);
    let edit = TextEdit::multiline(typed).desired_rows(6).desired_width(f32::INFINITY);
    let example = RichText::new("For example:\n  api.example.com\n  !api.example.com/health").weak();
    let edit = edit.font(egui::TextStyle::Monospace).hint_text(example);
    if ui.add(edit).changed() {
        app.change_scope(|s| s.set(typed));
    }
    let mistakes = Scope::mistakes(typed);
    if !mistakes.is_empty() {
        let lines: Vec<String> = mistakes.iter().take(8).map(usize::to_string).collect();
        let text = format!("Not understood, and so not used: line {}.", lines.join(", "));
        let c = colors(ui).warn;
        callout(ui, c, icon::WARNING, &text);
    }
    let accent = colors(ui).accent;
    let (mut hide, mut record_only) = {
        let s = app.proxy.scope.lock().unwrap();
        (s.hide, s.record_only)
    };
    if switch(ui, &mut hide, accent, "List only what is in scope").changed() {
        app.change_scope(|s| s.hide = hide);
    }
    if switch(ui, &mut record_only, accent, "Record only what is in scope").changed() {
        app.change_scope(|s| s.record_only = record_only);
    }
    soft(ui, "Other traffic still passes. Only what is in scope is held, and only its cookies are kept.");
    let mut done = false;
    footer(ui, |ui| done = button(ui, Look::Primary, icon::CHECK, "Done").clicked());
    done
}

/// What to type in an empty rule.
fn examples(part: Part, regex: bool) -> (&'static str, &'static str) {
    match (part, regex) {
        (Part::Method, _) => ("Match, such as PUT", "Replace with, such as PATCH"),
        (Part::Path, false) => ("Match, such as /v1/", "Replace with, such as /v2/"),
        (Part::Path, true) => (r"Match, such as id=\d+", "Replace with, such as id=1"),
        (Part::Header, false) => ("Match, or nothing to add a header", "Name: value, or nothing to remove"),
        (Part::Header, true) => ("Match, such as (?i)^user-agent:.*", "Name: value, or nothing to remove"),
        (Part::Body, false) => (r#"Match, such as "role":"user""#, r#"Replace with, such as "role":"admin""#),
        (Part::Body, true) => (r#"Match, such as "id":(\d+)"#, "Replace with; $1 is the first group"),
    }
}

/// The match and replace rules. Returns true when it is done.
fn replace(ui: &mut Ui, app: &App) -> bool {
    soft(
        ui,
        "Rules rewrite requests, in turn, while the proxy is on and only for what is in scope. Answers, WebSocket \
         messages, Repeater and Intruder are left alone. A new or edited rule is off until you switch it on.",
    );
    ui.add_space(4.0);
    let (before, problem) = {
        let replace = app.proxy.replace.lock().unwrap();
        (replace.rules().to_vec(), replace.problem.clone())
    };
    if let Some(problem) = problem {
        let warn = colors(ui).warn;
        callout(ui, warn, icon::WARNING, &format!("{problem} A change here replaces the file."));
    }
    // A body is read whole before it is rewritten.
    if before.iter().any(|r| r.part == Part::Body) {
        soft(ui, "A Body rule holds an upload until all of it has arrived (up to 8 MB).");
    }
    let mut rules = before.clone();
    let mut gone = None;
    let c = colors(ui);
    // The rules scroll by themselves, so that the buttons under them stay in sight.
    let room = (ui.ctx().content_rect().height() - ui.min_rect().height() - 214.0).max(200.0);
    let added = egui::Id::new("rule added");
    let list = ScrollArea::vertical().max_height(room).min_scrolled_height(room).auto_shrink([false, true]);
    list.show(ui, |ui| {
        for (i, rule) in rules.iter_mut().enumerate() {
            ui.push_id(i, |ui| {
                let frame = egui::Frame::new().fill(c.raised).stroke(Stroke::new(1.0, c.line));
                frame.corner_radius(10).inner_margin(10.0).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        switch(ui, &mut rule.on, c.accent, &format!("Rule {}", i + 1));
                        segmented(ui, &mut rule.part, c.accent, &PARTS);
                        switch(ui, &mut rule.regex, c.accent, "Regex");
                        if button(ui, Look::Quiet, icon::DROP, "").on_hover_text("Delete this rule").clicked() {
                            gone = Some(i);
                        }
                    });
                    let (find, with) = examples(rule.part, rule.regex);
                    for (text, hint) in [(&mut rule.find, find), (&mut rule.with, with)] {
                        let edit = field(text, "", hint).font(egui::TextStyle::Monospace).char_limit(MAX_TEXT);
                        if ui.add(edit.desired_width(f32::INFINITY)).changed() {
                            rule.on = false;
                        }
                    }
                    if let Err(problem) = rule.check() {
                        ui.label(RichText::new(problem).size(12.5).color(c.warn));
                    }
                });
            });
        }
        // A new rule is below what is in sight: follow it, on the frame that has it.
        if ui.data_mut(|d| d.remove_temp::<bool>(added)).is_some() {
            ui.scroll_to_cursor(Some(Align::BOTTOM));
        }
    });
    if let Some(i) = gone {
        rules.remove(i);
    }
    let (mut done, mut add) = (false, false);
    footer(ui, |ui| {
        done = button(ui, Look::Primary, icon::CHECK, "Done").clicked();
        add = enabled(ui, rules.len() < MAX_RULES, Look::Plain, icon::PLUS, "Add rule").clicked();
    });
    if add {
        rules.push(Rule::default());
        ui.data_mut(|d| d.insert_temp(added, true));
        ui.ctx().request_repaint();
    }
    if rules != before {
        app.change_rules(rules);
    }
    done
}

/// Clearing what was recorded, and whether it outlives the window.
fn logs(ui: &mut Ui, app: &App) -> bool {
    let store = &app.proxy.store;
    let n = store.flows().len();
    let s = if n == 1 { "" } else { "s" };
    soft(ui, format!("{} flow{s} recorded, in {}", thousands(n), store.dir.display()));
    ui.add_space(4.0);
    let mut keep = store.keeps();
    let accent = colors(ui).accent;
    if switch(ui, &mut keep, accent, "Keep them after SharkHook closes").changed()
        && let Err(e) = store.set_keeps(keep)
    {
        app.notices.say("logs", Tone::Bad, format!("That could not be saved: {e}"));
    }
    soft(
        ui,
        if keep {
            "They are there again the next time the window opens."
        } else {
            "For live analysis: every recorded flow is deleted when the window closes. Exports you saved stay."
        },
    );
    if store.flows().iter().any(|f| f.is_websocket() && !f.note.ends_with("closed")) {
        soft(ui, "After deleting, a WebSocket that is still open goes on unseen until the app opens a new one.");
    }
    let (mut done, mut clear) = (false, false);
    footer(ui, |ui| {
        done = button(ui, Look::Primary, icon::CHECK, "Done").clicked();
        clear = enabled(ui, n > 0, Look::Danger, icon::DROP, "Delete all now").clicked();
    });
    if clear {
        match store.clear() {
            Ok(()) => app.notices.say("logs", Tone::Good, "The recorded traffic was deleted."),
            Err(e) => app.notices.say("logs", Tone::Bad, format!("Not everything could be deleted: {e}")),
        }
    }
    done || clear
}

/// The cookies that are put into requests sent from here.
fn cookies(ui: &mut Ui, app: &App) -> bool {
    soft(
        ui,
        "What the app holds, as seen through the proxy. Repeater and Intruder add each to the requests it belongs to, \
         so they are logged in as the app is. Kept in memory only.",
    );
    ui.add_space(4.0);
    let mut jar = app.proxy.jar.lock().unwrap();
    let c = colors(ui);
    let mut add = !jar.off;
    switch(ui, &mut add, c.accent, "Add them to requests sent from here");
    jar.off = !add;
    let held: Vec<Cookie> = jar.list(cookies::now()).cloned().collect();
    if held.is_empty() {
        ui.add_space(4.0);
        soft(ui, "None yet. Log in through the test browser and they appear here.");
    }
    for cookie in &held {
        ui.horizontal(|ui| {
            if button(ui, Look::Quiet, icon::CLOSE, "").on_hover_text("Forget this cookie").clicked() {
                jar.remove(cookie);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let short = |s: &str, n: usize| s.chars().take(n).collect::<String>();
                let pair = format!("{}={}", short(&cookie.name, 60), short(&cookie.value, 200));
                ui.add(egui::Label::new(RichText::new(pair).monospace()).truncate());
                let until = match cookie.expires {
                    Some(t) => day_and_clock(u64::try_from(t).unwrap_or(0).saturating_mul(1000)),
                    None => "the browser closes".into(),
                };
                let place = format!("{}{}  until {until}", cookie.domain, cookie.path);
                ui.add(egui::Label::new(RichText::new(place).size(12.5).color(c.soft)).truncate());
            });
        });
    }
    let (mut done, mut forget) = (false, false);
    footer(ui, |ui| {
        done = button(ui, Look::Primary, icon::CHECK, "Done").clicked();
        forget = enabled(ui, !held.is_empty(), Look::Danger, icon::DROP, "Forget all").clicked();
    });
    if forget {
        jar.clear();
    }
    done
}

/// Draws the open dialog. Returns true when it should go.
pub fn show(ctx: &Context, app: &App, open: &mut Dialog, devices: &Devices, close_anyway: &mut bool) -> bool {
    let (done, close) = match open {
        Dialog::Listener(form) => {
            let (sign, title) = match form.change {
                Some(_) => (icon::TCP, "Change where it listens"),
                None => (icon::PLUS, "Add a listener"),
            };
            dialog(ctx, "listener", sign, title, 520.0, |ui| form.show(ui, app))
        }
        Dialog::Certificate(renewal) => dialog(ctx, "certificate", icon::CERTIFICATE, "Certificate", 520.0, |ui| {
            certificate(ui, app, renewal);
            false
        }),
        Dialog::Android => dialog(ctx, "android", icon::ANDROID, "Android device", 580.0, |ui| {
            android_device(ui, app, devices, close_anyway);
            false
        }),
        Dialog::Browser(offer) => {
            dialog(ctx, "browser", icon::BROWSER, "Get a test browser", 460.0, |ui| browser(ui, app, offer))
        }
        Dialog::Help => dialog(ctx, "help", icon::KEYBOARD, "Keys and help", 500.0, |ui| (help(ui, app), false).1),
        Dialog::Scope(typed) => dialog(ctx, "scope", icon::SCOPE, "Scope", 520.0, |ui| scope(ui, app, typed)),
        Dialog::Logs => dialog(ctx, "logs", icon::DROP, "Recorded traffic", 460.0, |ui| logs(ui, app)),
        Dialog::Cookies => dialog(ctx, "cookies", icon::COOKIE, "Session cookies", 560.0, |ui| cookies(ui, app)),
        Dialog::Replace => dialog(ctx, "replace", icon::REPLACE, "Match and replace", 560.0, |ui| replace(ui, app)),
        Dialog::Shortcuts(listening) => {
            dialog(ctx, "shortcuts", icon::KEYBOARD, "Keyboard shortcuts", 440.0, |ui| shortcuts(ui, app, listening))
        }
    };
    if done || close {
        ctx.memory_mut(|m| m.stop_text_input());
    }
    done || close
}
