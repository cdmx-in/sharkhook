//! The window: flows on the left, decoded fields and bytes on the right.

use std::{
    io,
    net::SocketAddr,
    ops::Range,
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use eframe::egui::{self, Color32, FontId, RichText, TextFormat, text::LayoutJob};
use tokio::runtime::Handle;

use crate::{
    android::{self, Android},
    browser::{self, Offer},
    decode::{self, Node, Part},
    editor::{self, Editor},
    pcap,
    proxy::{DEFAULT_LISTEN, Listening, Mode, Proxy, forward_spec},
    store::{Flow, joined, warn},
    transparent,
    wire::Head,
};

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Decoded,
    Resend,
    Wireshark,
}

struct View {
    flow: Flow,
    size: u64,
    parts: Vec<Part>,
    request: Vec<u8>,
}

struct Gui {
    proxy: Arc<Proxy>,
    runtime: Handle,
    filter: String,
    selected: Option<u64>,
    view: Option<View>,
    part: usize,
    field: Option<Range<usize>>,
    jump: bool,
    tab: Tab,
    edit: String,
    edit_for: u64,
    fix_length: bool,
    held_edit: String,
    held_for: u64,
    editor: Editor,
    forward_kind: &'static str,
    forward_port: String,
    forward_target: String,
    message: Arc<Mutex<String>>,
    open_flow: Arc<Mutex<Option<u64>>>,
    tshark: Arc<Mutex<String>>,
    /// A browser that can be downloaded, shown until the user answers.
    offer: Arc<Mutex<Option<Offer>>>,
    home: PathBuf,
    android: Arc<Android>,
    android_open: bool,
    android_serial: String,
    android_text: Arc<Mutex<String>>,
    /// The user was told that a device could not be put back, and closes the window anyway.
    close_anyway: bool,
}

pub fn run(
    proxy: Arc<Proxy>,
    android: Arc<Android>,
    runtime: Handle,
    home: PathBuf,
    problem: Option<String>,
) -> Result<(), eframe::Error> {
    #[cfg(windows)]
    hide_own_console();
    let gui = Gui {
        proxy,
        runtime,
        filter: String::new(),
        selected: None,
        view: None,
        part: 0,
        field: None,
        jump: false,
        tab: Tab::Decoded,
        edit: String::new(),
        edit_for: 0,
        fix_length: true,
        held_edit: String::new(),
        held_for: 0,
        editor: Editor::default(),
        forward_kind: "tcp",
        forward_port: String::new(),
        forward_target: String::new(),
        message: Arc::new(Mutex::new(problem.unwrap_or_default())),
        open_flow: Arc::default(),
        tshark: Arc::default(),
        offer: Arc::default(),
        home,
        android,
        android_open: false,
        android_serial: String::new(),
        android_text: Arc::default(),
        close_anyway: false,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };
    eframe::run_native("SharkHook", options, Box::new(move |_| Ok(Box::new(gui))))
}

/// A double-clicked Windows program gets its own console window; close it.
#[cfg(windows)]
#[allow(unsafe_code)]
fn hide_own_console() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
        fn FreeConsole() -> i32;
    }
    let mut ids = [0u32; 2];
    // SAFETY: the buffer holds the two entries we ask for. One attached process means the
    // console was made for us, not inherited from a terminal.
    unsafe {
        if GetConsoleProcessList(ids.as_mut_ptr(), 2) == 1 {
            FreeConsole();
        }
    }
}

pub fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text).monospace()
}

/// Text for the editor, with plain line ends: only for requests that are text and that it can show smoothly.
fn editable(request: &[u8]) -> Option<String> {
    if request.len() > 256 * 1024 {
        return None;
    }
    std::str::from_utf8(request).ok().map(|s| s.replace("\r\n", "\n"))
}

/// Editor text back to bytes. Untouched text sends the captured bytes exactly.
fn wire_bytes(edit: &str, original: &[u8], fix_length: bool) -> Vec<u8> {
    if editable(original).as_deref() == Some(edit) {
        return original.to_vec();
    }
    let (head, body) = edit.split_once("\n\n").unwrap_or((edit.trim_end(), ""));
    let original_head = original.windows(4).position(|w| w == b"\r\n\r\n").map_or(original.len(), |i| i + 4);
    let original_body = &original[original_head..];
    let body = if editable(original_body).as_deref() == Some(body) {
        // Only the head was edited. The body may mix line ends.
        String::from_utf8_lossy(original_body).into_owned()
    } else if original_body.windows(2).any(|w| w == b"\r\n") {
        body.replace('\n', "\r\n")
    } else {
        body.to_string()
    };
    let mut out = String::new();
    for line in head.lines() {
        match line.split_once(':') {
            Some((name, _)) if fix_length && name.eq_ignore_ascii_case("content-length") => {
                out.push_str(&format!("{name}: {}", body.len()));
            }
            _ => out.push_str(line),
        }
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.push_str(&body);
    out.into_bytes()
}

fn tree(ui: &mut egui::Ui, nodes: &[Node], depth: usize, field: &mut Option<Range<usize>>, jump: &mut bool) {
    for (i, node) in nodes.iter().enumerate() {
        // Cut first: this runs for every frame, and a label can be a line of many megabytes.
        let label = decode::shown(node.label.chars().take(400).collect::<String>().as_bytes());
        let chosen = node.range.is_some() && node.range == *field;
        let clicked = if node.children.is_empty() {
            ui.selectable_label(chosen, mono(label)).clicked()
        } else {
            egui::CollapsingHeader::new(mono(label))
                .id_salt(i)
                .default_open(depth < 1 || node.children.len() < 20)
                .show(ui, |ui| tree(ui, &node.children, depth + 1, field, jump))
                .header_response
                .clicked()
        };
        if clicked {
            *field = node.range.clone();
            *jump = true;
        }
    }
}

pub fn hex(ui: &mut egui::Ui, data: &[u8], field: Option<&Range<usize>>, jump: bool) {
    let font = FontId::monospace(12.0);
    let height = ui.fonts_mut(|f| f.row_height(&font));
    let mut area = egui::ScrollArea::both().id_salt("hex").auto_shrink(false);
    if let Some(range) = field.filter(|_| jump) {
        area = area.vertical_scroll_offset((range.start / 16) as f32 * (height + ui.spacing().item_spacing.y));
    }
    let plain = TextFormat { font_id: font, color: ui.visuals().text_color(), ..Default::default() };
    let lit = TextFormat { background: Color32::from_rgb(60, 90, 200), color: Color32::WHITE, ..plain.clone() };
    area.show_rows(ui, height, data.len().div_ceil(16), |ui, rows| {
        for row in rows {
            let start = row * 16;
            let end = (start + 16).min(data.len());
            let format = |i| if field.is_some_and(|r| r.contains(&i)) { lit.clone() } else { plain.clone() };
            let mut job = LayoutJob::default();
            job.wrap.max_width = f32::INFINITY;
            job.append(&format!("{start:08x}  "), 0.0, plain.clone());
            for i in start..start + 16 {
                match data.get(i) {
                    Some(b) => job.append(&format!("{b:02x}"), 0.0, format(i)),
                    None => job.append("  ", 0.0, plain.clone()),
                }
                job.append(if i % 8 == 7 { "  " } else { " " }, 0.0, plain.clone());
            }
            for (i, &byte) in data.iter().enumerate().take(end).skip(start) {
                let c = if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' };
                job.append(c.encode_utf8(&mut [0; 4]), 0.0, format(i));
            }
            ui.label(job);
        }
    });
}

impl Gui {
    fn say(&self, text: impl Into<String>) {
        *self.message.lock().unwrap() = text.into();
    }

    /// Starts the test browser, or finds out what can be downloaded when there is none.
    fn open_browser(&self, addr: SocketAddr) {
        let message = self.message.clone();
        if let Some(program) = browser::find(&self.home) {
            self.say("Browser started. Its traffic appears on the left.");
            let proxy = self.proxy.clone();
            // Not a runtime task: closing the window must not wait for the browser.
            std::thread::spawn(move || {
                if let Err(e) = browser::run(&program, addr, &proxy.ca.key_hash(), &proxy.store.dir, &[]) {
                    *message.lock().unwrap() = e.to_string();
                }
            });
            return;
        }
        self.say(format!("{} Looking for one to download...", browser::NONE_FOUND));
        let offer = self.offer.clone();
        self.runtime.spawn(async move {
            let text = match browser::lookup().await {
                Ok(found) => {
                    *offer.lock().unwrap() = Some(found);
                    String::new()
                }
                Err(e) => format!("{} Install one; the download is not available: {e}", browser::NONE_FOUND),
            };
            *message.lock().unwrap() = text;
        });
    }

    fn browser_offer(&self, ui: &mut egui::Ui) {
        let Some(offer) = self.offer.lock().unwrap().clone() else { return };
        ui.label(format!("{} {offer}", browser::NONE_FOUND));
        let download = ui.button("Download").on_hover_text("Kept in SharkHook's own folder. Nothing is installed.");
        if !download.clicked() {
            if ui.button("Not now").clicked() {
                *self.offer.lock().unwrap() = None;
                self.say("");
            }
            return;
        }
        *self.offer.lock().unwrap() = None;
        let (home, message, size) = (self.home.clone(), self.message.clone(), offer.size / 1_000_000);
        self.say("Downloading...");
        self.runtime.spawn(async move {
            let progress = |mb| *message.lock().unwrap() = format!("Downloading the browser: {mb} of {size} MB");
            let text = match browser::download(&offer, home, progress).await {
                Ok(()) => "The browser is ready. Press \"Open test browser\".".to_string(),
                Err(e) => format!("Download failed: {e}"),
            };
            *message.lock().unwrap() = text;
        });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            match self.proxy.http_addr() {
                Some(addr) => {
                    ui.label(mono(format!("proxy {addr}")));
                    if ui.button("Open test browser").clicked() {
                        self.open_browser(addr);
                    }
                    self.browser_offer(ui);
                }
                None => {
                    ui.colored_label(Color32::LIGHT_RED, "no HTTP proxy running");
                    if ui.button("Start proxy").clicked() {
                        let _inside = self.runtime.enter();
                        // Any free port when the usual one is taken.
                        let started = self
                            .proxy
                            .listen(DEFAULT_LISTEN, Mode::Http)
                            .or_else(|_| self.proxy.listen("127.0.0.1:0", Mode::Http));
                        self.say(match started {
                            Ok(addr) => format!("Listening on {addr}"),
                            Err(e) => format!("Cannot start the proxy: {e}"),
                        });
                    }
                }
            }
            ui.separator();
            {
                let mut i = self.proxy.intercept.lock().unwrap();
                if ui.checkbox(&mut i.on, "Hold requests").changed() && !i.on {
                    for held in i.held.drain(..) {
                        let _ = held.reply.send(Some(held.request));
                    }
                }
                ui.add(
                    egui::TextEdit::singleline(&mut i.filter).hint_text("only URLs containing").desired_width(160.0),
                );
            }
            ui.separator();
            if ui.button("Export all to .pcap").clicked() {
                let path = self.proxy.store.dir.join("all.pcap");
                let ids: Vec<u64> = self.proxy.store.flows().iter().map(|f| f.id).collect();
                self.say("Exporting...");
                let (proxy, message) = (self.proxy.clone(), self.message.clone());
                std::thread::spawn(move || {
                    let text = match pcap::export(&proxy.store, &ids, &path) {
                        Ok(()) => format!("Saved {} (holds decrypted secrets)", path.display()),
                        Err(e) => format!("Export failed: {e}"),
                    };
                    *message.lock().unwrap() = text;
                });
            }
            ui.menu_button("Certificate", |ui| {
                ui.label(mono(self.proxy.ca.path.display().to_string()));
                if ui.button("Copy path").clicked() {
                    ui.ctx().copy_text(self.proxy.ca.path.display().to_string());
                }
                ui.label("Not needed for the test browser. For other apps, trust this file.");
                #[cfg(windows)]
                if ui.button("Trust it for my Windows account").clicked() {
                    // By full path: a bare name is looked up next to this program first, often in Downloads.
                    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
                    let certutil = PathBuf::from(windows).join(r"System32\certutil.exe");
                    let asked =
                        Command::new(certutil).args(["-user", "-addstore", "Root"]).arg(&self.proxy.ca.path).spawn();
                    self.say(match asked {
                        Ok(_) => "Windows will ask you to confirm.".to_string(),
                        Err(e) => format!("certutil failed: {e}"),
                    });
                }
            });
            if ui.button("Android").clicked() {
                self.android_open = true;
            }
            ui.label(self.message.lock().unwrap().as_str());
        });
    }

    /// Runs adb away from the window and shows what it said.
    fn adb(&self, job: impl FnOnce(&Android) -> io::Result<String> + Send + 'static) {
        let (android, text) = (self.android.clone(), self.android_text.clone());
        *text.lock().unwrap() = "Working...".into();
        std::thread::spawn(move || {
            let said = job(&android).unwrap_or_else(|e| e.to_string());
            *text.lock().unwrap() = said;
        });
    }

    fn android(&mut self, ctx: &egui::Context) {
        let serials = self.android.serials();
        // Closing the window ends the proxy, so the devices go first.
        if ctx.input(|i| i.viewport().close_requested())
            && !self.close_anyway
            && serials.as_ref().is_none_or(|s| !s.is_empty())
            && let Err(e) = self.android.stop()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            *self.android_text.lock().unwrap() = format!("{e}\n\nClose the window again to leave it like this.");
            (self.android_open, self.close_anyway) = (true, true);
        }
        let mut open = self.android_open;
        egui::Window::new("Android device").open(&mut open).default_pos([500.0, 60.0]).default_width(720.0).show(
            ctx,
            |ui| {
                ui.label("Sends the web traffic of a device connected over ADB (USB debugging) here.");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.android_serial)
                            .hint_text("serial number, if several")
                            .desired_width(200.0),
                    );
                    let wanted = Some(self.android_serial.trim().to_string()).filter(|s| !s.is_empty());
                    let http = self.proxy.http_addr();
                    let start = egui::Button::new("Start capturing");
                    if ui.add_enabled(serials.is_some() && http.is_some(), start).clicked()
                        && let Some(at) = http
                    {
                        self.close_anyway = false;
                        let certificate = self.proxy.ca.path.clone();
                        let stop = {
                            let _inside = self.runtime.enter();
                            android::told_to_stop()
                        };
                        match stop {
                            Ok(stop) => {
                                let android = self.android.clone();
                                self.runtime.spawn(async move {
                                    stop.await;
                                    if let Err(e) = android.stop() {
                                        warn(e);
                                    }
                                    std::process::exit(1);
                                });
                                self.adb(move |a| a.start(wanted.as_deref(), at, &certificate));
                            }
                            Err(e) => self.say(format!("Cannot watch for Ctrl-C: {e}")),
                        }
                    } else if ui.add_enabled(serials.is_some(), egui::Button::new("Undo")).clicked() {
                        self.adb(move |a| a.off(wanted.as_deref()));
                    }
                });
                if let Some(s) = serials.filter(|s| !s.is_empty()) {
                    ui.colored_label(
                        Color32::YELLOW,
                        format!("Capturing {}. Undo before you unplug it.", s.join(", ")),
                    );
                }
                ui.separator();
                let text = self.android_text.lock().unwrap().clone();
                ui.label(if text.is_empty() { android::LIMITS } else { &text });
            },
        );
        self.android_open = open;
    }

    fn listeners(&mut self, ui: &mut egui::Ui) {
        let row = |l: &Listening| (l.addr, l.udp, l.what.clone(), l.rules.clone());
        let listening: Vec<_> = self.proxy.listening.lock().unwrap().iter().map(row).collect();
        egui::ScrollArea::vertical().id_salt("listeners").max_height(130.0).auto_shrink([false, true]).show(ui, |ui| {
            egui::Grid::new("listeners").show(ui, |ui| {
                for (addr, udp, what, rules) in listening {
                    if ui.small_button("stop").clicked() {
                        if Some(addr) == self.proxy.http_addr() && self.android.serials() != Some(Vec::new()) {
                            self.android_open = true;
                            self.adb(Android::stop);
                        }
                        self.proxy.stop(addr, udp);
                    }
                    ui.label(mono(format!("{addr} {what}")));
                    if what.starts_with("DNS") {
                        ui.label("");
                        ui.label("");
                        ui.label("");
                    } else {
                        editor::rules(ui, (addr, udp), &rules, udp);
                    }
                    if !addr.ip().is_loopback() {
                        ui.colored_label(Color32::LIGHT_RED, "other machines can use this");
                    }
                    ui.end_row();
                }
            });
        });
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("kind").selected_text(self.forward_kind.to_uppercase()).show_ui(ui, |ui| {
                for kind in ["tcp", "tls", "udp", "transparent"] {
                    ui.selectable_value(&mut self.forward_kind, kind, kind.to_uppercase());
                }
            });
            ui.add(egui::TextEdit::singleline(&mut self.forward_port).hint_text("local port").desired_width(70.0));
            ui.label("to");
            ui.add(egui::TextEdit::singleline(&mut self.forward_target).hint_text("host:port").desired_width(180.0))
                .on_hover_text("For a transparent listener: where to send what names no server. May be empty.");
            if ui.button("Add forwarder").clicked() {
                let spec = format!("{}={}", self.forward_port.trim(), self.forward_target.trim());
                let parsed = match self.forward_kind {
                    "transparent" => transparent::spec(&spec),
                    kind => forward_spec(&spec, kind == "tls"),
                };
                let added = parsed.and_then(|(listen, target)| {
                    let mode = match self.forward_kind {
                        "tcp" => Mode::Tcp(target),
                        "tls" => Mode::Tls(target),
                        "transparent" => Mode::Transparent(target),
                        _ => Mode::Udp(target),
                    };
                    let _inside = self.runtime.enter();
                    self.proxy.listen(&listen, mode)
                });
                self.say(match added {
                    Ok(addr) => format!("Listening on {addr}"),
                    Err(e) => format!("Cannot add forwarder: {e}"),
                });
            }
        });
    }

    fn flows(&mut self, ui: &mut egui::Ui) {
        ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("filter").desired_width(f32::INFINITY));
        let proxy = self.proxy.clone();
        let flows = proxy.store.flows();
        let shown: Vec<&Flow> =
            flows.iter().filter(|f| self.filter.is_empty() || f.summary().contains(&self.filter)).collect();
        let height = ui.spacing().interact_size.y;
        egui::ScrollArea::both().auto_shrink(false).stick_to_bottom(true).show_rows(
            ui,
            height,
            shown.len(),
            |ui, rows| {
                for flow in &shown[rows] {
                    let line: String = flow.summary().chars().take(200).collect();
                    let label = egui::Button::selectable(self.selected == Some(flow.id), mono(line))
                        .wrap_mode(egui::TextWrapMode::Extend);
                    if ui.add(label).clicked() {
                        self.selected = Some(flow.id);
                        (self.part, self.field) = (0, None);
                    }
                }
            },
        );
    }

    /// Re-reads and decodes the selected flow when it has changed.
    fn refresh(&mut self) {
        let Some(id) = self.selected else { return };
        let size = self.proxy.store.size(id);
        let Some(flow) = self.proxy.store.get(id) else { return };
        if self.view.as_ref().is_some_and(|v| v.flow.id == id && v.size == size) {
            return;
        }
        let chunks = self.proxy.store.chunks(id).unwrap_or_default();
        let parts = decode::decode(&flow, &chunks);
        self.view = Some(View { flow, size, parts, request: joined(&chunks, true) });
    }

    fn held(&mut self, ui: &mut egui::Ui) -> bool {
        let front = {
            let i = self.proxy.intercept.lock().unwrap();
            i.held.first().map(|h| (h.id, h.url.clone(), h.request.clone(), i.held.len()))
        };
        let Some((id, url, request, waiting)) = front else { return false };
        if self.held_for != id {
            self.held_for = id;
            self.held_edit = editable(&request).unwrap_or_default();
        }
        let is_text = editable(&request).is_some();
        ui.heading(format!("Held request ({waiting} waiting)"));
        ui.label(mono(decode::shown(url.as_bytes())));
        let mut verdict = None;
        ui.horizontal(|ui| {
            if ui.button("Forward").clicked() {
                let bytes =
                    if is_text { wire_bytes(&self.held_edit, &request, self.fix_length) } else { request.clone() };
                verdict = Some(Some(bytes));
            }
            if ui.button("Drop").clicked() {
                verdict = Some(None);
            }
            ui.checkbox(&mut self.fix_length, "set Content-Length to match");
        });
        if let Some(verdict) = verdict {
            let mut i = self.proxy.intercept.lock().unwrap();
            if let Some(at) = i.held.iter().position(|h| h.id == id) {
                let _ = i.held.remove(at).reply.send(verdict);
            }
        } else if is_text {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.add(egui::TextEdit::multiline(&mut self.held_edit).code_editor().desired_width(f32::INFINITY));
            });
        } else {
            ui.label("The request is binary or larger than 256 KiB; it can be forwarded or dropped, not edited.");
        }
        true
    }

    fn detail(&mut self, ui: &mut egui::Ui) {
        self.refresh();
        let Some(view) = self.view.take_if(|v| Some(v.flow.id) == self.selected) else {
            ui.heading("SharkHook");
            ui.label("1. Press \"Open test browser\", or point an app at the proxy address above.");
            ui.label("2. For other protocols, add a TCP, TLS or UDP forwarder below and point the app at its port.");
            ui.label("3. Pick a flow on the left to see it decoded.");
            ui.label("Only test systems you are authorised to test.");
            return;
        };
        ui.label(mono(view.flow.summary()));
        if self.proxy.store.is_cut(view.flow.id) {
            ui.colored_label(
                Color32::YELLOW,
                "Not all bytes were kept: the limits are 16 MiB a flow and 10 GiB a project.",
            );
        }
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Decoded, "Decoded");
            if view.flow.is_http() {
                ui.selectable_value(&mut self.tab, Tab::Resend, "Resend");
            }
            ui.selectable_value(&mut self.tab, Tab::Wireshark, "Wireshark");
        });
        ui.separator();
        match self.tab {
            Tab::Resend if view.flow.is_http() => self.resend(ui, &view),
            Tab::Wireshark => self.wireshark(ui, view.flow.id),
            _ => self.decoded(ui, &view),
        }
        self.view = Some(view);
    }

    fn decoded(&mut self, ui: &mut egui::Ui, view: &View) {
        ui.horizontal_wrapped(|ui| {
            for (i, part) in view.parts.iter().enumerate() {
                if ui.selectable_label(self.part == i, &part.title).clicked() {
                    (self.part, self.field) = (i, None);
                }
            }
        });
        let Some(part) = view.parts.get(self.part).or_else(|| view.parts.first()) else { return };
        let jump = std::mem::take(&mut self.jump);
        egui::Panel::bottom("bytes").resizable(true).default_size(260.0).show(ui, |ui| {
            hex(ui, &part.data, self.field.as_ref(), jump);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::both().id_salt((view.flow.id, self.part)).auto_shrink(false).show(ui, |ui| {
                tree(ui, &part.nodes, 0, &mut self.field, &mut self.jump);
            });
        });
    }

    fn resend(&mut self, ui: &mut egui::Ui, view: &View) {
        if self.edit_for != view.flow.id {
            self.edit_for = view.flow.id;
            self.edit = editable(&view.request).unwrap_or_default();
        }
        let is_text = editable(&view.request).is_some();
        ui.horizontal(|ui| {
            if ui.button("Send").clicked() {
                let bytes =
                    if is_text { wire_bytes(&self.edit, &view.request, self.fix_length) } else { view.request.clone() };
                let (proxy, message, open) = (self.proxy.clone(), self.message.clone(), self.open_flow.clone());
                let id = view.flow.id;
                self.say("Sending...");
                self.runtime.spawn(async move {
                    let text = match proxy.resend(id, bytes).await {
                        Ok(new) => {
                            *open.lock().unwrap() = Some(new);
                            format!("Answer is flow {new}")
                        }
                        Err(e) => format!("Resend failed: {e}"),
                    };
                    *message.lock().unwrap() = text;
                });
            }
            ui.checkbox(&mut self.fix_length, "set Content-Length to match");
            ui.label(format!("goes to {}:{}", view.flow.host, view.flow.port));
        });
        if is_text {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.add(egui::TextEdit::multiline(&mut self.edit).code_editor().desired_width(f32::INFINITY));
            });
        } else {
            let method = Head(view.request.clone()).method();
            ui.label(format!("This {method} request is binary or larger than 256 KiB; Send repeats it unchanged."));
        }
    }

    /// Wireshark's own decoders, when Wireshark is installed.
    fn wireshark(&mut self, ui: &mut egui::Ui, id: u64) {
        let path = self.proxy.store.dir.join(format!("flow-{id}.pcap"));
        let program = |name: &str| {
            // On Windows by full path: a bare name is looked up next to this program first, often in Downloads.
            let installed = PathBuf::from(r"C:\Program Files\Wireshark").join(format!("{name}.exe"));
            if cfg!(windows) { installed } else { PathBuf::from(name) }
        };
        ui.horizontal(|ui| {
            if ui.button("Open in Wireshark").clicked() {
                let opened = pcap::export(&self.proxy.store, &[id], &path)
                    .and_then(|()| Command::new(program("wireshark")).arg(&path).spawn().map(drop));
                self.say(match opened {
                    Ok(()) => "Opened in Wireshark.".to_string(),
                    Err(e) => format!("Wireshark not started ({e}); capture is at {}", path.display()),
                });
            }
            if ui.button("Decode here with tshark").clicked() {
                match pcap::export(&self.proxy.store, &[id], &path) {
                    Ok(()) => {
                        let (out, tshark, path) = (self.tshark.clone(), program("tshark"), path.clone());
                        *out.lock().unwrap() = "Running tshark...".into();
                        std::thread::spawn(move || {
                            let text = match Command::new(tshark).arg("-r").arg(path).arg("-V").output() {
                                Ok(o) => String::from_utf8_lossy(&o.stdout).chars().take(400_000).collect(),
                                Err(e) => format!("tshark is not installed or did not run: {e}"),
                            };
                            *out.lock().unwrap() = text;
                        });
                    }
                    Err(e) => self.say(format!("Export failed: {e}")),
                }
            }
        });
        let text = self.tshark.lock().unwrap().clone();
        let lines: Vec<&str> = text.lines().collect();
        let height = ui.text_style_height(&egui::TextStyle::Monospace);
        egui::ScrollArea::both().auto_shrink(false).show_rows(ui, height, lines.len(), |ui, rows| {
            for line in &lines[rows] {
                ui.add(egui::Label::new(mono(*line)).wrap_mode(egui::TextWrapMode::Extend));
            }
        });
    }
}

impl eframe::App for Gui {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        // Traffic arrives on other threads.
        ui.ctx().request_repaint_after(Duration::from_millis(300));
        if let Some(id) = self.open_flow.lock().unwrap().take() {
            (self.selected, self.part, self.field, self.tab) = (Some(id), 0, None, Tab::Decoded);
        }
        self.android(&ui.ctx().clone());
        egui::Panel::top("toolbar").show(ui, |ui| self.toolbar(ui));
        egui::Panel::bottom("listeners").show(ui, |ui| self.listeners(ui));
        egui::Panel::left("flows").resizable(true).default_size(470.0).show(ui, |ui| self.flows(ui));
        egui::CentralPanel::default().show(ui, |ui| {
            if !self.held(ui) && !self.editor.show(ui, &self.proxy.messages) {
                self.detail(ui);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn untouched_requests_keep_their_bytes_and_edits_fix_the_length() {
        let original = b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\na\n";
        let text = super::editable(original).unwrap();
        assert_eq!(super::wire_bytes(&text, original, true), original);
        let edited = text.replace("\n\na\n", "\n\nlonger");
        assert_eq!(super::wire_bytes(&edited, original, true), b"POST / HTTP/1.1\r\nContent-Length: 6\r\n\r\nlonger");
        // A header edit leaves a body with mixed line ends alone.
        let mixed = b"POST / HTTP/1.1\r\nA: 1\r\n\r\n--b\r\nunix\nfile\r\n--b--";
        let edited = super::editable(mixed).unwrap().replace("A: 1", "A: 2");
        assert_eq!(
            super::wire_bytes(&edited, mixed, true),
            String::from_utf8_lossy(mixed).replace("A: 1", "A: 2").as_bytes()
        );
    }
}
