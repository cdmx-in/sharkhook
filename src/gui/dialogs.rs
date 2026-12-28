//! Everything that opens in the middle: adding a listener, the certificate, Android, the browser and help.

#[cfg(windows)]
use std::process::Command;

use eframe::egui::{self, Align, Context, Layout, RichText, Ui};

use super::{
    App,
    listeners::kind_icon,
    theme::{colors, icon, mono, strong},
    widgets::{Look, Tone, button, callout, choice, dialog, enabled, field, soft, spinner},
};
use crate::{
    android,
    browser::{self, Offer},
    dns::plain,
    proxy::{Mode, forward_spec, listen_addr},
    store::warn,
    transparent,
};

pub enum Dialog {
    Listener(Form),
    Certificate,
    Android,
    Browser(Offer),
    Help,
}

/// What is typed to add a listener.
#[derive(Default)]
pub struct Form {
    kind: Kind,
    listen: String,
    target: String,
    names: String,
    resolver: String,
    problem: String,
    touched: bool,
}

#[derive(Clone, Copy, PartialEq, Default)]
enum Kind {
    #[default]
    Tcp,
    Tls,
    Udp,
    Transparent,
    Dns,
}

impl Kind {
    const ALL: [(Kind, &str, &str); 5] = [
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
        Kind::ALL.into_iter().map(|k| Form { kind: k.0, problem: problem.into(), ..Form::default() })
    }
}

impl Form {
    /// Returns true when it is done.
    fn show(&mut self, ui: &mut Ui, app: &App) -> bool {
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
        ui.add_space(6.0);
        let example = match self.kind {
            Kind::Transparent => "443",
            Kind::Dns => "53",
            _ => "9000",
        };
        let hint = format!(
            "A port alone can only be used from this machine. Write 0.0.0.0:{example} to let other devices in."
        );
        let first = row(ui, "Listen on port", &hint, &mut self.listen, example);
        if !self.touched {
            self.touched = true;
            first.request_focus();
        }
        match self.kind {
            Kind::Transparent => {
                let hint = "Optional. Where to send connections that name no server, or *:443 for another port.";
                row(ui, "Otherwise send to", hint, &mut self.target, "game.example.com:7000");
                let hint =
                    "Optional. Needed when a hosts file points the name here, so that SharkHook finds the real server.";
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
        let mut add = enter;
        let mut cancel = false;
        footer(ui, |ui| {
            add |= button(ui, Look::Primary, icon::PLUS, "Add listener").clicked();
            cancel = button(ui, Look::Quiet, "", "Cancel").clicked();
        });
        if cancel {
            return true;
        }
        if !add {
            return false;
        }
        match self.add(app) {
            Ok(said) => {
                app.notices.say("listen", Tone::Good, said);
                true
            }
            Err(problem) => {
                self.problem = problem;
                false
            }
        }
    }

    fn add(&self, app: &App) -> Result<String, String> {
        let (listen, target) = (self.listen.trim(), self.target.trim());
        if listen.is_empty() {
            return Err("Which port should SharkHook listen on? Any free number from 1024 to 65535 will do.".into());
        }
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
            Kind::Dns => {
                let names: Vec<String> = self.names.split([',', ' ']).filter(|n| !n.is_empty()).map(plain).collect();
                if names.is_empty() {
                    return Err("Which names should lead here? Write at least one, such as example.com.".into());
                }
                let Some(resolver) = resolver else {
                    return Err("Which DNS server knows the other names? Write its address, such as 1.1.1.1.".into());
                };
                let listen = listen_addr(listen);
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
            Kind::Dns => format!("Answering DNS on {addr}. Set this machine as the DNS server on your device."),
            Kind::Transparent => format!("Listening on {addr}. Now point the app's server name here."),
            _ => format!("Listening on {addr}. Point the app there instead of at {target}."),
        })
    }
}

fn certificate(ui: &mut Ui, app: &App) {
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
    #[cfg(windows)]
    if button(ui, Look::Plain, icon::CERTIFICATE, "Trust it for my Windows account").clicked() {
        // By full path: a bare name is looked up next to this program first, often in Downloads.
        let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let certutil = std::path::PathBuf::from(windows).join(r"System32\certutil.exe");
        match Command::new(certutil).args(["-user", "-addstore", "Root"]).arg(&app.proxy.ca.path).spawn() {
            Ok(_) => app.notices.say("trust", Tone::Info, "Windows will ask you to confirm."),
            Err(e) => app.notices.say("trust", Tone::Bad, format!("Windows could not add the certificate: {e}")),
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

fn android_device(ui: &mut Ui, app: &App, serial: &mut String, close_anyway: &mut bool) {
    let serials = app.android.serials();
    ui.label("Sends the web traffic of a phone or tablet here. Turn on USB debugging in its Developer options, then connect it.");
    row(ui, "Serial number", "Only needed when several devices are connected.", serial, "Any device");
    let wanted = Some(serial.trim().to_string()).filter(|s| !s.is_empty());
    let http = app.proxy.http_addr();
    let idle = serials.is_some();
    ui.horizontal(|ui| {
        let start = enabled(ui, idle && http.is_some(), Look::Primary, icon::START, "Start capturing");
        let start =
            start.on_disabled_hover_text(if idle { "Start the proxy first." } else { "Still working on the device." });
        if start.clicked()
            && let Some(at) = http
        {
            *close_anyway = false;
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
                    app.adb(move |a| a.start(wanted.as_deref(), at, &certificate));
                }
                Err(e) => app.notices.say(
                    "android",
                    Tone::Bad,
                    format!("SharkHook cannot watch for Ctrl+C, so it did not start: {e}"),
                ),
            }
        } else if enabled(ui, idle, Look::Plain, icon::UNDO, "Undo")
            .on_hover_text("Gives the device back the proxy it had")
            .clicked()
        {
            app.adb(move |a| a.off(wanted.as_deref()));
        }
        if !idle {
            spinner(ui, 16.0);
            soft(ui, "Talking to the device.");
        }
    });
    let c = colors(ui);
    if let Some(s) = serials.filter(|s| !s.is_empty()) {
        let text =
            format!("Capturing {}. Press Undo before you unplug it, or it stays without internet.", s.join(", "));
        callout(ui, c.warn, icon::WARNING, &text);
    }
    let said = app.android_text.lock().unwrap().clone();
    if said.is_empty() {
        callout(ui, c.info, icon::INFO, android::LIMITS);
    } else {
        egui::Frame::new().fill(c.sunken).corner_radius(8).inner_margin(12.0).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(said).selectable(true));
        });
    }
}

fn help(ui: &mut Ui) {
    for (keys, what) in [
        ("Up, Down", "Move through the flows"),
        ("Page up, Page down", "Move a page at a time"),
        ("Home, End", "First and last flow"),
        ("Enter", "Look inside the chosen flow, in a narrow window"),
        ("Ctrl+F", "Search"),
        ("Ctrl+Enter", "Forward what is held, or send an edited request"),
        ("Esc", "Close a dialog, go back, or clear the search"),
        ("Ctrl+Plus, Ctrl+Minus", "Make everything larger or smaller"),
        ("F1", "This page"),
    ] {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(190.0, 22.0), egui::Sense::hover());
            let c = colors(ui);
            super::widgets::cell(ui, rect, keys, egui::FontId::monospace(13.0), c.accent);
            ui.add(egui::Label::new(what).wrap());
        });
    }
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

/// Draws the open dialog. Returns true when it should go.
pub fn show(ctx: &Context, app: &App, open: &mut Dialog, serial: &mut String, close_anyway: &mut bool) -> bool {
    let (done, close) = match open {
        Dialog::Listener(form) => dialog(ctx, "listener", icon::PLUS, "Add a listener", 480.0, |ui| form.show(ui, app)),
        Dialog::Certificate => {
            dialog(ctx, "certificate", icon::CERTIFICATE, "Certificate", 520.0, |ui| (certificate(ui, app), false).1)
        }
        Dialog::Android => dialog(ctx, "android", icon::ANDROID, "Android device", 580.0, |ui| {
            android_device(ui, app, serial, close_anyway);
            false
        }),
        Dialog::Browser(offer) => {
            dialog(ctx, "browser", icon::BROWSER, "Get a test browser", 460.0, |ui| browser(ui, app, offer))
        }
        Dialog::Help => dialog(ctx, "help", icon::KEYBOARD, "Keys and help", 500.0, |ui| (help(ui), false).1),
    };
    if done || close {
        ctx.memory_mut(|m| m.stop_text_input());
    }
    done || close
}
