//! The window: the tools along the top. Proxy has the flows with the chosen one below, the others work on requests
//! handed to them. The look is in `theme` and `widgets`.

mod attack;
mod detail;
mod dialogs;
mod held;
mod listeners;
mod map;
mod message;
mod params;
mod repeater;
mod shortcuts;
mod table;
mod theme;
mod tokens;
mod tools;
mod widgets;

use std::{
    cell::RefCell,
    fs::{File, TryLockError},
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use eframe::egui::{
    self, Align, Color32, Context, Id, Key, Layout, Margin, RichText, Stroke, ThemePreference, Ui, UserAttentionType,
    ViewportCommand, vec2,
};
use tokio::runtime::Handle;

use crate::saved::Saved;
use crate::{
    android::Android,
    browser::{self, Offer},
    pcap,
    proxy::{DEFAULT_LISTEN, Mode, Proxy, Target},
    replace::Rule,
    scope::Scope,
    send,
    store::{ON_CHANGE, changed, joined, private_file, warn},
};
use detail::{Detail, Share, Start};
use dialogs::{Devices, Dialog, Form, Renewal, Said};
use held::Held;
use message::Show;
use shortcuts::{Bindings, Command};
use table::{Picked, Table, thousands};
use theme::{colors, icon, strong};
use widgets::{Look, Notices, Tone, button, choice, field, grip, item, menu, since_shown, soft, switch};

/// From this width on, the flows are above the chosen one, not instead of it.
const BOTH: f32 = 1000.0;
/// From this width on, the buttons at the top right have words.
const WORDS: f32 = 1380.0;
/// A screen lower than this, in points, has no room for the usual window with its title and the task bar.
const LOW_SCREEN: f32 = 900.0;

/// What every part of the window needs.
struct App {
    proxy: Arc<Proxy>,
    runtime: Handle,
    home: PathBuf,
    notices: Notices,
    /// A flow to show as soon as possible, such as the answer to a resent request.
    open_flow: Arc<Mutex<Option<u64>>>,
    /// A browser that can be downloaded, for the dialog to offer.
    offer: Arc<Mutex<Option<Offer>>>,
    android: Arc<Android>,
    android_text: Arc<Mutex<Said>>,
    /// What one part of the window gives to a tool, taken up after the frame.
    handed: RefCell<Vec<Hand>>,
    /// Where the listeners are kept, unless the command line named them.
    saved: Option<Saved>,
    /// The app's own command shortcuts, changed from their defaults.
    bindings: Mutex<Bindings>,
}

#[derive(Clone, Copy, PartialEq, Default, Debug)]
pub enum Tool {
    #[default]
    Proxy,
    Repeater,
    Intruder,
    Decoder,
    Comparer,
    Params,
    Map,
    Tokens,
}

const TOOLS: [(Tool, &str, &str); 8] = [
    (Tool::Proxy, icon::WAVES, "Proxy"),
    (Tool::Repeater, icon::RESEND, "Repeater"),
    (Tool::Intruder, icon::START, "Intruder"),
    (Tool::Decoder, icon::HEX, "Decoder"),
    (Tool::Comparer, icon::UDP, "Comparer"),
    (Tool::Params, icon::SEARCH, "Parameters"),
    (Tool::Map, icon::TREE, "Map"),
    (Tool::Tokens, icon::LOCK, "Tokens"),
];

impl Tool {
    fn color(self, c: &theme::Colors) -> Color32 {
        match self {
            Tool::Proxy | Tool::Map => c.accent,
            Tool::Repeater => c.info,
            Tool::Intruder => c.warn,
            Tool::Decoder => c.mark,
            Tool::Comparer => c.good,
            Tool::Params => c.find,
            Tool::Tokens => c.bad,
        }
    }
}

/// Something for a tool to work on.
pub enum Hand {
    Repeater(Target, Vec<u8>),
    Intruder(Target, Vec<u8>),
    Decoder(Vec<u8>),
    /// A name for it and the message.
    Comparer(String, Vec<u8>),
    Params(Target, Vec<u8>),
    Tokens(Target, Vec<u8>),
}

struct Gui {
    app: App,
    tool: Tool,
    repeater: repeater::Repeater,
    intruder: attack::Intruder,
    decoder: tools::Decoder,
    comparer: tools::Comparer,
    params: params::Params,
    map: map::Map,
    tokens: tokens::Tokens,
    table: Table,
    detail: Detail,
    held: Held,
    selected: Option<u64>,
    /// In a narrow window: whether the details cover the list.
    inside: bool,
    show_held: bool,
    held_before: (usize, u64),
    /// Where the proxy listened last.
    proxy_was: Option<SocketAddr>,
    /// Decided by the height of the window until the user does.
    listeners_open: Option<bool>,
    /// Set by dragging; until then there is room for every listener.
    listeners_height: Option<f32>,
    /// How much of the height the chosen flow has.
    split: Share,
    dialog: Option<Dialog>,
    devices: Devices,
    /// The user was told that a device could not be put back, and closes the window anyway.
    close_anyway: bool,
    typing: bool,
    /// Whether the window has been fitted to the screen.
    fitted: bool,
}

pub fn run(
    proxy: Arc<Proxy>,
    android: Arc<Android>,
    runtime: Handle,
    home: PathBuf,
    saved: Option<Saved>,
    problem: Option<String>,
) -> Result<(), eframe::Error> {
    #[cfg(windows)]
    hide_own_console();
    let bindings = Mutex::new(Bindings::load(&home));
    let app = App {
        proxy,
        runtime,
        home,
        notices: Notices::default(),
        open_flow: Arc::default(),
        offer: Arc::default(),
        android,
        android_text: Arc::default(),
        handed: RefCell::default(),
        saved,
        bindings,
    };
    if let Some(problem) = problem {
        app.notices.say("start", Tone::Bad, problem);
    }
    // A project that keeps nothing is emptied when its last window closes, and when one opens, for what a crash left.
    let proxy = app.proxy.clone();
    let lock = proxy.store.dir.join("windows.lock");
    let windows = private_file().create(true).truncate(false).write(true).open(lock).ok();
    discard(&proxy, windows.as_ref(), false);
    let gui = Gui::new(app);
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([600.0, 400.0])
        .with_icon(theme::window_icon());
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    let done = eframe::run_native(
        "SharkHook",
        options,
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            cc.egui_ctx.set_theme(gui.app.saved_theme());
            // Traffic arrives on other threads. At most this often, however much there is.
            let ctx = cc.egui_ctx.clone();
            let _ = ON_CHANGE.set(Box::new(move || ctx.request_repaint_after(Duration::from_millis(60))));
            Ok(Box::new(gui))
        }),
    );
    discard(&proxy, windows.as_ref(), true);
    done
}

/// Deletes what a project that keeps nothing has recorded, unless another window has it open: its captures are in
/// use. Every window holds the lock on `windows`, shared, until it is `closing`.
fn discard(proxy: &Proxy, windows: Option<&File>, closing: bool) {
    // Where files cannot be locked, delete rather than keep.
    let alone = windows.is_none_or(|lock| {
        let _ = lock.unlock();
        !matches!(lock.try_lock(), Err(TryLockError::WouldBlock))
    });
    if alone && !proxy.store.keeps() {
        // The listeners run until the program ends: from here on they write nothing.
        if closing {
            proxy.store.recording.send_replace(false);
        }
        if let Err(e) = proxy.store.clear() {
            warn(format!("the recorded traffic could not be deleted: {e}"));
        }
    }
    if let Some(lock) = windows {
        let _ = lock.unlock();
        if !closing {
            let _ = lock.lock_shared();
        }
    }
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

const THEMES: [(ThemePreference, &str, &str, &str); 3] = [
    (ThemePreference::System, "system", icon::SYSTEM, "Same as the system"),
    (ThemePreference::Light, "light", icon::SUN, "Chart paper (light)"),
    (ThemePreference::Dark, "dark", icon::MOON, "Night watch (dark)"),
];

/// Where the proxy starts: where it last was, or the usual address. Of an address that was open to the network only the
/// port is taken again, for opening it is the user's to choose.
fn start_at(was: Option<SocketAddr>) -> String {
    match was {
        Some(a) if a.ip().to_canonical().is_loopback() => a.to_string(),
        Some(a) => format!("127.0.0.1:{}", a.port()),
        None => DEFAULT_LISTEN.into(),
    }
}

impl App {
    fn hand(&self, what: Hand) {
        self.handed.borrow_mut().push(what);
    }

    fn saved_theme(&self) -> ThemePreference {
        let saved = std::fs::read_to_string(self.home.join("theme")).unwrap_or_default();
        THEMES.iter().find(|t| t.1 == saved.trim()).map_or(ThemePreference::System, |t| t.0)
    }

    fn themes(&self, ui: &mut Ui) {
        let now = ui.ctx().options(|o| o.theme_preference);
        for (theme, name, icon, title) in THEMES {
            if item(ui, now == theme, icon, title).clicked() {
                ui.ctx().set_theme(theme);
                if let Err(e) = std::fs::write(self.home.join("theme"), name) {
                    self.notices.say("theme", Tone::Bad, format!("The choice could not be saved for next time: {e}"));
                }
            }
        }
    }

    /// `cmd`'s shortcut, used up so it is not also seen elsewhere.
    fn consume_shortcut(&self, ctx: &Context, cmd: Command) -> bool {
        self.bindings.lock().unwrap().consume(ctx, cmd)
    }

    /// What is shown for `cmd`'s shortcut, such as "Ctrl+R".
    fn format_shortcut(&self, cmd: Command) -> String {
        self.bindings.lock().unwrap().format(cmd)
    }

    /// Changes `cmd`'s shortcut and keeps it for next time, unless another command already has it.
    fn change_shortcut(&self, cmd: Command, shortcut: egui::KeyboardShortcut) {
        let mut bindings = self.bindings.lock().unwrap();
        match bindings.set(cmd, shortcut) {
            Ok(()) => self.keep_shortcuts(&bindings),
            Err(other) => {
                self.notices.say("shortcuts", Tone::Bad, format!("{} already uses that key.", other.label()));
            }
        }
    }

    fn reset_shortcut(&self, cmd: Command) {
        let mut bindings = self.bindings.lock().unwrap();
        bindings.reset(cmd);
        self.keep_shortcuts(&bindings);
    }

    fn reset_all_shortcuts(&self) {
        let mut bindings = self.bindings.lock().unwrap();
        bindings.reset_all();
        self.keep_shortcuts(&bindings);
    }

    fn keep_shortcuts(&self, bindings: &Bindings) {
        if let Err(e) = bindings.save(&self.home) {
            self.notices.say("shortcuts", Tone::Bad, format!("The shortcuts could not be saved: {e}"));
        }
    }

    /// Keeps the listeners for next time.
    fn remember(&self) {
        if let Some(saved) = &self.saved
            && let Err(e) = saved.save(&self.proxy)
        {
            // Its own place: what is said next about the listener would otherwise hide it.
            self.notices.say("keep", Tone::Bad, format!("The listeners could not be saved for next time: {e}"));
        }
    }

    fn start_proxy(&self, was: Option<SocketAddr>) {
        let _inside = self.runtime.enter();
        // Where apps already look for it, or any free port when that one is taken.
        let usual = start_at(was);
        let started = self.proxy.listen(&usual, Mode::Http).or_else(|_| self.proxy.listen("127.0.0.1:0", Mode::Http));
        match started {
            Ok(addr) => self.notices.say("listen", Tone::Good, format!("The proxy is listening on {addr}.")),
            Err(e) => self.notices.say("listen", Tone::Bad, format!("The proxy could not start: {e}.")),
        }
        self.remember();
    }

    /// Changes the scope and keeps it with the project.
    fn change_scope(&self, change: impl FnOnce(&mut Scope)) {
        let mut scope = self.proxy.scope.lock().unwrap();
        change(&mut scope);
        if let Err(e) = scope.save(&self.proxy.store.dir) {
            self.notices.say("scope", Tone::Bad, format!("The scope could not be saved: {e}"));
        }
    }

    /// Changes the match and replace rules and keeps them with the project.
    fn change_rules(&self, rules: Vec<Rule>) {
        let mut all = self.proxy.replace.lock().unwrap();
        all.set(rules);
        if let Err(e) = all.save(&self.proxy.store.dir) {
            self.notices.say("replace", Tone::Bad, format!("The rules could not be saved: {e}"));
        }
    }

    /// Switches the proxy on or off. Off, everything waiting is sent on and nothing more is looked at.
    fn set_proxy(&self, on: bool, was: Option<SocketAddr>) {
        self.proxy.store.recording.send_replace(on);
        if !on {
            release(&mut self.proxy.intercept.lock().unwrap());
            // Connections holding a message look again, and send it on.
            for listener in self.proxy.listening.lock().unwrap().iter() {
                listener.rules.send_modify(|_| {});
            }
            self.notices.say("listen", Tone::Info, "The proxy is off. Traffic passes through without being recorded.");
        } else if self.proxy.http_addr().is_none() {
            self.start_proxy(was);
        } else {
            self.notices.say("listen", Tone::Good, "The proxy is on.");
        }
    }

    /// Starts the test browser, or finds out what can be downloaded when there is none. It works whether the proxy
    /// is on or off: off, what it loads passes through unseen.
    fn open_browser(&self) {
        if self.proxy.http_addr().is_none() {
            self.start_proxy(None);
        }
        let Some(addr) = self.proxy.http_addr() else { return };
        let notices = self.notices.clone();
        if let Some(program) = browser::find(&self.home) {
            let what = match self.proxy.store.is_recording() {
                true => "What it loads appears in the list.",
                false => "The proxy is off, so nothing it loads is recorded.",
            };
            notices.say("browser", Tone::Good, format!("The browser is starting. {what}"));
            let proxy = self.proxy.clone();
            // Not a runtime task: closing the window must not wait for the browser.
            std::thread::spawn(move || {
                let started = Instant::now();
                let done = browser::run(&program, addr, &proxy.ca.key_hash(), &proxy.store.dir, &[]);
                // Closed, crashed or killed: what was logged in only as long as it was open is not any more. Not when
                // it never ran, as when a second start hands over to the browser that is open.
                if started.elapsed() >= Duration::from_secs(3) {
                    proxy.jar.lock().unwrap().end_session();
                    changed();
                }
                if let Err(e) = done {
                    notices.say("browser", Tone::Bad, e.to_string());
                }
            });
            return;
        }
        notices.say("browser", Tone::Busy, format!("{} Looking for one to download.", browser::NONE_FOUND));
        let offer = self.offer.clone();
        self.runtime.spawn(async move {
            match browser::lookup().await {
                Ok(found) => {
                    *offer.lock().unwrap() = Some(found);
                    notices.clear("browser");
                    changed();
                }
                Err(e) => {
                    let text = format!(
                        "{} The download is not available either ({e}). Please install one of them.",
                        browser::NONE_FOUND
                    );
                    notices.say("browser", Tone::Bad, text);
                }
            }
        });
    }

    fn download(&self, offer: Offer) {
        let (home, notices, size) = (self.home.clone(), self.notices.clone(), offer.size / 1_000_000);
        notices.say("browser", Tone::Busy, "Starting the download.");
        self.runtime.spawn(async move {
            let progress =
                |mb| notices.say("browser", Tone::Busy, format!("Downloading the browser: {mb} of {size} MB"));
            match browser::download(&offer, home, progress).await {
                Ok(()) => notices.say("browser", Tone::Good, "The browser is ready. Press \"Open test browser\"."),
                Err(e) => notices.say("browser", Tone::Bad, format!("The browser could not be downloaded: {e}")),
            }
        });
    }

    fn export(&self) {
        let path = self.proxy.store.dir.join("all.pcap");
        let ids: Vec<u64> = self.proxy.store.flows().iter().map(|f| f.id).collect();
        if ids.is_empty() {
            self.notices.say("export", Tone::Info, "There is nothing to export yet.");
            return;
        }
        self.notices.say("export", Tone::Busy, format!("Writing {} flows to a file.", thousands(ids.len())));
        let (proxy, notices) = (self.proxy.clone(), self.notices.clone());
        std::thread::spawn(move || match pcap::export(&proxy.store, &ids, &path) {
            Ok(()) => {
                let text = "Saved as the packet capture all.pcap in the project folder. It holds decrypted traffic, so share it with care.";
                notices.saved("export", text, path);
            }
            Err(e) => notices.say("export", Tone::Bad, format!("The export failed: {e}")),
        });
    }

    /// Runs adb away from the window and keeps what it said.
    fn adb(&self, job: impl FnOnce(&Android) -> io::Result<String> + Send + 'static) {
        let (android, text) = (self.android.clone(), self.android_text.clone());
        *text.lock().unwrap() = Said::Working;
        std::thread::spawn(move || {
            let said = job(&android).map_or_else(|e| Said::Failed(e.to_string()), Said::Done);
            *text.lock().unwrap() = said;
            changed();
        });
    }
}

/// Sends on every request that is being held.
fn release(i: &mut crate::proxy::Intercept) {
    for held in i.held.drain(..) {
        let _ = held.reply.send(Some(held.request));
    }
}

impl Gui {
    fn new(app: App) -> Gui {
        Gui {
            app,
            tool: Tool::Proxy,
            repeater: repeater::Repeater::default(),
            intruder: attack::Intruder::default(),
            decoder: tools::Decoder::default(),
            comparer: tools::Comparer::default(),
            params: params::Params::default(),
            map: map::Map::default(),
            tokens: tokens::Tokens::default(),
            table: Table::default(),
            detail: Detail::default(),
            held: Held::default(),
            selected: None,
            inside: false,
            show_held: false,
            held_before: (0, 0),
            proxy_was: None,
            listeners_open: None,
            listeners_height: None,
            split: Share(0.6),
            dialog: None,
            devices: Devices::default(),
            close_anyway: false,
            typing: false,
            fitted: false,
        }
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        let width = ui.available_width();
        let narrow = width < BOTH - 24.0;
        let c = colors(ui);
        let waiting = self.held_before.0;
        ui.horizontal(|ui| {
            let (mark, _) = ui.allocate_exact_size(vec2(26.0, 36.0), egui::Sense::hover());
            theme::paint_hook(ui.painter(), mark.center(), 24.0, c.accent);
            if width > 990.0 {
                ui.label(strong("SharkHook").size(16.0));
                ui.add_space(8.0);
            }
            ui.spacing_mut().item_spacing.x = 2.0;
            for (tool, icon, name) in TOOLS {
                let text = if width < 1300.0 { "" } else { name };
                let count = if tool == Tool::Proxy { waiting } else { 0 };
                let color = if count > 0 { c.hold } else { tool.color(c) };
                let response = widgets::tool(ui, self.tool == tool, color, icon, text, count);
                if response.on_hover_text(name).clicked() {
                    self.tool = tool;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if narrow {
                    let more = button(ui, Look::Plain, icon::MENU, "").on_hover_text("More");
                    menu(&more, 230.0, |ui| {
                        self.tools(ui, |ui, icon, text, _| item(ui, false, icon, text).clicked());
                        ui.separator();
                        self.app.themes(ui);
                    });
                    return;
                }
                let theme = ui.ctx().options(|o| o.theme_preference);
                let now = THEMES.iter().find(|t| t.0 == theme).map_or(icon::SYSTEM, |t| t.2);
                let look = button(ui, Look::Quiet, now, "").on_hover_text("Light or dark");
                menu(&look, 220.0, |ui| self.app.themes(ui));
                self.tools(ui, |ui, icon, text, tip| {
                    let named = width >= WORDS && icon != icon::HELP;
                    button(ui, Look::Quiet, icon, if named { text } else { "" }).on_hover_text(tip).clicked()
                });
            });
        });
        if self.tool == Tool::Proxy {
            self.proxy_bar(ui);
        }
    }

    /// Where the proxy listens and whether it holds requests.
    fn proxy_bar(&mut self, ui: &mut Ui) {
        let width = ui.available_width();
        let c = colors(ui);
        let (waiting, newest) = self.held_before;
        let inline = width >= 1040.0;
        let mut on = false;
        ui.horizontal(|ui| {
            let now = self.app.proxy.http_addr();
            self.proxy_was = now.or(self.proxy_was);
            let recording = self.app.proxy.store.is_recording();
            // On means that something listens and that what passes is looked at.
            let mut running = recording && now.is_some();
            let text = match (width < 740.0, running) {
                (true, _) => "Proxy",
                (false, true) => "Proxy on",
                (false, false) => "Proxy off",
            };
            let tip = "Off: traffic passes straight through. Nothing is decrypted, recorded or held, and the test \
                       browser keeps working.";
            if switch(ui, &mut running, c.accent, text).on_hover_text(tip).changed() {
                self.app.set_proxy(running, self.proxy_was);
            }
            // What waits takes room: a narrow window then has the port only, and the browser's icon.
            let short = waiting > 0 && width < 880.0;
            if short {
                ui.spacing_mut().item_spacing.x = 4.0;
            }
            if let Some(addr) = now {
                let tip = "The proxy is listening here. Click to change or copy the address.";
                let full = addr.to_string();
                // Longer than any IPv4 address is: an IPv6 one.
                let long = full.len() > "255.255.255.255:65535".len() && width < 1200.0;
                let text = if short || long { format!(":{}", addr.port()) } else { full };
                let chip = choice(ui, running, icon::TCP, &format!("{text}  {}", icon::DOWN)).on_hover_text(tip);
                if listeners::address_menu(&chip, &self.app, addr) {
                    self.dialog = Some(Dialog::Listener(Form::change(addr, false, "Proxy")));
                }
            }
            let text = if short || width < 680.0 {
                ""
            } else if width < 820.0 || waiting > 0 && width < 1100.0 {
                "Browser"
            } else {
                "Open test browser"
            };
            let tip = "A separate browser that already uses this proxy and trusts its certificate";
            if button(ui, Look::Primary, icon::BROWSER, text).on_hover_text(tip).clicked() {
                self.app.open_browser();
            }
            ui.add_space(8.0);
            ui.add_enabled_ui(recording, |ui| {
                on = self.hold(ui, if width < 740.0 { "Hold" } else { "Hold requests" });
            });
            if on && inline {
                self.hold_filter(ui, if waiting > 0 { 150.0 } else { 220.0 });
            }
            if waiting > 0 && held::sign(ui, waiting, newest).clicked() {
                (self.show_held, self.inside) = (true, true);
            }
            // What is looked at and what stays: also before there is any traffic.
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let tip = "Delete the recorded traffic, or keep none after closing";
                if button(ui, Look::Quiet, icon::DROP, "").on_hover_text(tip).clicked() {
                    self.dialog = Some(Dialog::Logs);
                }
                let scoped = self.app.proxy.scope.lock().unwrap().len() > 0;
                // Its words must leave room for the button after it.
                let text = if ui.available_width() < 135.0 { "" } else { "Scope" };
                let tip = "Which addresses are listed, held and recorded";
                if choice(ui, scoped, icon::SCOPE, text).on_hover_text(tip).clicked() {
                    self.open_scope();
                }
                let rewriting = !self.app.proxy.replace.lock().unwrap().ready().is_empty();
                let text = if ui.available_width() < 110.0 { "" } else { "Replace" };
                let tip = "Match and replace: rules that rewrite requests on their way to the server";
                if choice(ui, rewriting, icon::REPLACE, text).on_hover_text(tip).clicked() {
                    self.dialog = Some(Dialog::Replace);
                }
            });
        });
        if on && !inline {
            self.hold_filter(ui, width);
        }
    }

    /// The tools at the right, as buttons or in a menu.
    fn tools(&mut self, ui: &mut Ui, mut add: impl FnMut(&mut Ui, &str, &str, &str) -> bool) {
        let tip = format!("Keys and help ({})", self.app.format_shortcut(Command::Help));
        if add(ui, icon::HELP, "Keys and help", &tip) {
            self.dialog = Some(Dialog::Help);
        }
        if add(ui, icon::KEYBOARD, "Shortcuts", "Change the keyboard shortcuts") {
            self.dialog = Some(Dialog::Shortcuts(None));
        }
        if add(ui, icon::EXPORT, "Export", "Save all flows as a .pcap packet capture") {
            self.app.export();
        }
        if add(ui, icon::CERTIFICATE, "Certificate", "The certificate other apps have to trust") {
            self.dialog = Some(Dialog::Certificate(Renewal::No));
        }
        if add(ui, icon::ANDROID, "Android", "Capture a phone or tablet over USB") {
            self.dialog = Some(Dialog::Android);
        }
        if add(ui, icon::COOKIE, "Cookies", "The session cookies that are added to requests sent from here") {
            self.dialog = Some(Dialog::Cookies);
        }
    }

    fn hold(&mut self, ui: &mut Ui, text: &str) -> bool {
        let hold = colors(ui).hold;
        let mut i = self.app.proxy.intercept.lock().unwrap();
        let hint =
            "Web requests wait here until you forward, edit or drop them. Switching this off sends on all that wait.";
        if switch(ui, &mut i.on, hold, text).on_hover_text(hint).changed() && !i.on {
            release(&mut i);
        }
        i.on
    }

    fn open_scope(&mut self) {
        let typed = self.app.proxy.scope.lock().unwrap().text().to_string();
        self.dialog = Some(Dialog::Scope(typed));
    }

    fn hold_filter(&mut self, ui: &mut Ui, width: f32) {
        let mut i = self.app.proxy.intercept.lock().unwrap();
        let filter = field(&mut i.filter, icon::FILTER, "Only addresses with").desired_width(width);
        ui.add(filter).on_hover_text("Requests to other addresses are not held. Leave it empty to hold all.");
    }

    fn status(&mut self, ui: &mut Ui, open: bool) {
        ui.horizontal(|ui| {
            let c = colors(ui);
            let (n, holding) = {
                let all = self.app.proxy.listening.lock().unwrap();
                let holds = |l: &crate::proxy::Listening| l.rules.borrow().from_client || l.rules.borrow().from_server;
                (all.len(), all.iter().filter(|l| holds(l)).count())
            };
            let caret = if open { icon::DOWN } else { icon::UP };
            let text = format!("{caret}  {n} listener{}", if n == 1 { "" } else { "s" });
            let toggle = egui::Label::new(RichText::new(text).size(13.0)).sense(egui::Sense::click());
            let tip = if open { "Hide the listeners" } else { "Show the listeners" };
            if ui.add(toggle).on_hover_text(tip).clicked() {
                self.listeners_open = Some(!open);
                self.tool = Tool::Proxy;
            }
            if holding > 0 {
                ui.label(RichText::new(format!("{}  {holding} holding messages", icon::HOLD)).size(13.0).color(c.hold));
            }
            let all = self.app.proxy.store.flows().len();
            let flows = match self.table.is_partial() {
                true => format!("{} of {} flows", thousands(self.table.shown()), thousands(all)),
                false => format!("{} flow{}", thousands(all), if all == 1 { "" } else { "s" }),
            };
            ui.add_space(8.0);
            ui.label(RichText::new(flows).size(13.0).color(c.soft));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.available_width() > 200.0 {
                    let dir = self.app.proxy.store.dir.display().to_string();
                    let text = RichText::new(format!("Kept in {dir}")).size(13.0).color(c.soft);
                    let label = egui::Label::new(text).truncate().sense(egui::Sense::click());
                    if ui.add(label).on_hover_text("Copy this path. The folder holds passwords and cookies.").clicked()
                    {
                        ui.ctx().copy_text(dir);
                        self.app.notices.say("copy", Tone::Good, "Copied the path of the project folder.");
                    }
                }
            });
        });
    }

    fn select(&mut self, id: u64) {
        if self.selected != Some(id) {
            self.detail.open();
        }
        self.selected = Some(id);
        self.show_held = false;
    }

    fn list(&mut self, ui: &mut Ui) {
        let scope = self.app.proxy.scope.lock().unwrap().clone();
        match self.table.show(ui, &self.app.proxy.store, &scope, self.selected) {
            Some(Picked::Open(id)) => {
                self.select(id);
                self.inside = true;
            }
            Some(Picked::To(tool, id)) => {
                self.select(id);
                self.give(tool, id);
            }
            Some(Picked::Curl(id)) => {
                if let Some((flow, request)) = self.request_of(id) {
                    ui.ctx().copy_text(send::curl(&send::target_of(&flow), &request));
                    self.app.notices.say("copy", Tone::Good, "Copied as a curl command.");
                }
            }
            Some(Picked::Copy(text)) => {
                ui.ctx().copy_text(text);
                self.app.notices.say("copy", Tone::Good, "Copied the address.");
            }
            Some(Picked::Scope(line)) => {
                self.app.change_scope(|s| s.add(&line));
                self.open_scope();
            }
            Some(Picked::Everything) => self.app.change_scope(|s| s.hide = false),
            None => {}
        }
    }

    fn request_of(&self, id: u64) -> Option<(crate::store::Flow, Vec<u8>)> {
        let store = &self.app.proxy.store;
        let flow = store.get(id)?;
        Some((flow, store.request(id).ok()?))
    }

    /// Hands a captured flow to a tool.
    fn give(&mut self, tool: Tool, id: u64) {
        let Some((flow, request)) = self.request_of(id) else { return };
        let target = send::target_of(&flow);
        match tool {
            Tool::Repeater if flow.is_http() => self.app.hand(Hand::Repeater(target, request)),
            Tool::Intruder if flow.is_http() => self.app.hand(Hand::Intruder(target, request)),
            Tool::Params if flow.is_http() => self.app.hand(Hand::Params(target, request)),
            Tool::Decoder => self.app.hand(Hand::Decoder(request)),
            Tool::Tokens if flow.is_http() => self.app.hand(Hand::Tokens(target, request)),
            Tool::Comparer => {
                let name = format!("Flow {id}");
                // An answer is what usually differs.
                let response = self.app.proxy.store.chunks(id).map(|c| joined(&c, false)).unwrap_or_default();
                let what = if response.is_empty() { request } else { response };
                self.app.hand(Hand::Comparer(name, what));
            }
            _ => self.app.notices.say("hand", Tone::Info, "Only web requests can be sent again."),
        }
    }

    /// Takes what was handed over and shows the tool that has it.
    fn take_handed(&mut self, ctx: &Context) {
        for what in std::mem::take(&mut *self.app.handed.borrow_mut()) {
            self.tool = match what {
                Hand::Repeater(target, request) => {
                    self.repeater.add(&target, request);
                    Tool::Repeater
                }
                Hand::Intruder(target, request) => {
                    if !self.intruder.add(&target, request) {
                        let why = "Intruder takes requests that are text of up to 256 KiB. This one is not.";
                        self.app.notices.say("hand", Tone::Bad, why);
                        continue;
                    }
                    Tool::Intruder
                }
                Hand::Decoder(bytes) => {
                    self.decoder.add(bytes);
                    Tool::Decoder
                }
                Hand::Tokens(target, request) => {
                    self.tokens.add(target, request);
                    Tool::Tokens
                }
                Hand::Comparer(name, message) => {
                    // The tool opens once both sides are there.
                    if !self.comparer.add(name, &message) {
                        self.app.notices.say("hand", Tone::Good, "Comparer has one side. Send it another to compare.");
                        continue;
                    }
                    self.app.notices.clear("hand");
                    Tool::Comparer
                }
                Hand::Params(target, request) => {
                    if let Err(why) = self.params.add(&target, request) {
                        self.app.notices.say("hand", Tone::Bad, why);
                        continue;
                    }
                    Tool::Params
                }
            };
            ctx.request_repaint();
        }
    }

    fn details(&mut self, ui: &mut Ui, alone: bool) {
        let back = if self.show_held && self.held_before.0 > 0 {
            self.held.show(ui, &self.app, alone)
        } else if let Some(id) = self.selected {
            self.detail.show(ui, &self.app, id, alone)
        } else if !alone && !self.app.proxy.store.flows().is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                soft(ui, "Pick a flow above to see its request and response.");
            });
            false
        } else {
            match detail::welcome(ui, &self.app) {
                Some(Start::Browser) => self.app.open_browser(),
                Some(Start::Certificate) => self.dialog = Some(Dialog::Certificate(Renewal::No)),
                Some(Start::Listener) => self.dialog = Some(Dialog::Listener(Form::forwarder())),
                None => {}
            }
            false
        };
        if back {
            self.inside = false;
        }
    }

    fn keys(&mut self, ctx: &Context, narrow: bool) {
        // While a new shortcut is being captured, every other key is left alone (consumed below), even Help's.
        let listening = if let Some(Dialog::Shortcuts(cmd)) = &self.dialog { *cmd } else { None };
        if let Some(cmd) = listening {
            if let Some(shortcut) = shortcuts::capture(ctx) {
                self.app.change_shortcut(cmd, shortcut);
                self.dialog = Some(Dialog::Shortcuts(None));
            }
            return;
        }
        if self.app.consume_shortcut(ctx, Command::Help) {
            self.dialog = Some(Dialog::Help);
        }
        if self.dialog.is_some() || egui::Popup::is_any_open(ctx) || self.tool != Tool::Proxy {
            return;
        }
        if let Some(id) = self.selected {
            if self.app.consume_shortcut(ctx, Command::GiveRepeater) {
                self.give(Tool::Repeater, id);
            }
            if self.app.consume_shortcut(ctx, Command::GiveIntruder) {
                self.give(Tool::Intruder, id);
            }
        }
        let search = Id::new("search");
        if self.app.consume_shortcut(ctx, Command::FocusSearch) {
            self.inside = false;
            ctx.memory_mut(|m| m.request_focus(search));
        }
        // Down leads from the search to what it found.
        let down = ctx.memory(|m| m.has_focus(search)) && ctx.input(|i| i.key_pressed(Key::ArrowDown));
        if down {
            ctx.memory_mut(|m| m.surrender_focus(search));
        } else if self.typing || ctx.text_edit_focused() {
            // Esc in a text field only leaves the field.
            return;
        }
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            if narrow && self.inside {
                self.inside = false;
            } else {
                self.table.reset();
            }
        }
        if ctx.input(|i| i.key_pressed(Key::Enter)) && self.selected.is_some() {
            self.inside = true;
        }
        if let Some(id) = self.table.keys(ctx, &self.app.proxy.store, self.selected) {
            self.select(id);
        }
    }

    /// Shows what is held as soon as something is, and calls the user back from other windows.
    fn notice_held(&mut self, ctx: &Context, narrow: bool) {
        let now = held::count(&self.app);
        let before = std::mem::replace(&mut self.held_before, now);
        if now.0 > 0 && before.0 == 0 && !(narrow && self.inside) {
            (self.show_held, self.inside) = (true, true);
        }
        if now.0 == 0 && before.0 > 0 && self.show_held {
            self.show_held = false;
            self.inside = self.inside && self.selected.is_some();
        }
        if now.0 > before.0 && !ctx.input(|i| i.focused) {
            ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(UserAttentionType::Informational));
        }
    }

    /// Closing the window ends the proxy, so the devices go first.
    fn before_closing(&mut self, ctx: &Context) {
        if ctx.input(|i| i.viewport().close_requested())
            && !self.close_anyway
            && self.app.android.serials().is_none_or(|s| !s.is_empty())
            && let Err(e) = self.app.android.stop()
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            let text = format!("{e}\n\nClose the window again to leave it like this.");
            *self.app.android_text.lock().unwrap() = Said::Failed(text);
            self.dialog = Some(Dialog::Android);
            self.close_anyway = true;
        }
    }
}

impl eframe::App for Gui {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        // It opens 800 points high, which on a lower screen runs under the task bar.
        if !std::mem::replace(&mut self.fitted, true)
            && ui.ctx().input(|i| i.viewport().monitor_size).is_some_and(|screen| screen.y < LOW_SCREEN)
        {
            ui.ctx().send_viewport_cmd(ViewportCommand::Maximized(true));
        }
        self.draw(ui);
    }
}

impl Gui {
    fn draw(&mut self, ui: &mut Ui) {
        let ctx = &ui.ctx().clone();
        let size = ctx.content_rect().size();
        let narrow = size.x < BOTH;
        let opened = self.app.open_flow.lock().unwrap().take();
        if let Some(id) = opened {
            self.select(id);
            self.detail.view_as(Show::Pretty);
            (self.tool, self.inside) = (Tool::Proxy, true);
        }
        if let Some(offer) = self.app.offer.lock().unwrap().take() {
            self.dialog = Some(Dialog::Browser(offer));
        }
        self.before_closing(ctx);
        self.notice_held(ctx, narrow);
        self.keys(ctx, narrow);

        let c = colors(ui);
        let bar = egui::Frame::new().fill(c.bg);
        let top = bar.inner_margin(Margin::symmetric(12, 8));
        let top = egui::Panel::top("toolbar").frame(top).show_separator_line(false).show(ui, |ui| self.toolbar(ui));
        // The colour of the tool, or orange while something can be held.
        let holds = |l: &crate::proxy::Listening| l.rules.borrow().from_client || l.rules.borrow().from_server;
        let holding =
            self.app.proxy.intercept.lock().unwrap().on || self.app.proxy.listening.lock().unwrap().iter().any(holds);
        let t = ctx.animate_bool_with_time(Id::new("holding"), holding, 0.24);
        let edge = top.response.rect;
        let under = if self.tool == Tool::Proxy { c.line } else { theme::tint(self.tool.color(c), 0.5) };
        let line = Stroke::new(1.0 + t, under.lerp_to_gamma(c.hold, t));
        ui.painter().hline(edge.x_range(), edge.bottom(), line);

        let proxy = self.tool == Tool::Proxy;
        let mut open = self.listeners_open.unwrap_or(false);
        let status = bar.inner_margin(Margin::symmetric(14, 5));
        egui::Panel::bottom("status").frame(status).show(ui, |ui| self.status(ui, open && proxy));

        let listeners =
            egui::Frame::new().fill(c.panel).inner_margin(Margin { left: 14, right: 14, top: 8, bottom: 0 });
        let most = (size.y * 0.45).max(110.0);
        let idle = self.app.saved.as_ref().map_or(0, |s| s.idle().len());
        let count = (self.app.proxy.listening.lock().unwrap().len() + idle).max(1) as f32;
        let height = self.listeners_height.unwrap_or(92.0 + 38.0 * count).clamp(100.0, most);
        let shown = proxy
            .then(|| {
                egui::Panel::bottom("listeners").frame(listeners).exact_size(height).show_collapsible(
                    ui,
                    &mut open,
                    |ui| listeners::show(ui, &self.app),
                )
            })
            .flatten();
        let below = 32.0 + shown.as_ref().map_or(0.0, |s| s.response.rect.height());
        let edge = shown.as_ref().map(|s| s.response.rect);
        if let Some((form, android)) = shown.map(|s| s.inner) {
            if let Some(form) = form {
                self.dialog = Some(Dialog::Listener(form));
            }
            if android {
                self.dialog = Some(Dialog::Android);
            }
        }

        let pane = egui::Frame::new().fill(c.panel).inner_margin(Margin { left: 12, right: 12, top: 10, bottom: 8 });
        egui::CentralPanel::default().frame(pane).show(ui, |ui| {
            // Each tool fades in when it is chosen.
            ui.set_opacity(0.4 + 0.6 * since_shown(ui.ctx(), Id::new(("tool", self.tool as u8)), 0.16));
            match self.tool {
                Tool::Proxy if narrow && !self.inside => self.list(ui),
                Tool::Proxy if narrow => self.details(ui, true),
                Tool::Proxy if self.app.proxy.store.flows().is_empty() && self.held_before.0 == 0 => {
                    self.details(ui, false);
                }
                Tool::Proxy => {
                    let mut split = Share(self.split.0);
                    detail::panes(ui, &mut split, false, |ui, top| {
                        if top {
                            self.list(ui);
                        } else {
                            self.details(ui, false);
                        }
                    });
                    self.split = split;
                }
                Tool::Repeater => self.repeater.show(ui, &self.app),
                Tool::Intruder => self.intruder.show(ui, &self.app),
                Tool::Decoder => self.decoder.show(ui, &self.app),
                Tool::Comparer => self.comparer.show(ui),
                Tool::Params => self.params.show(ui, &self.app),
                Tool::Map => {
                    if self.map.show(ui, &self.app) {
                        self.open_scope();
                    }
                }
                Tool::Tokens => self.tokens.show(ui, &self.app),
            }
        });
        if let Some(rect) = edge
            && let Some(to) = grip(ui, "above listeners", rect.with_max_y(rect.top() + 1.0))
        {
            self.listeners_height = Some(rect.bottom() - to.y);
        }
        self.take_handed(ctx);

        if let Some(mut open) = self.dialog.take() {
            let done = dialogs::show(ctx, &self.app, &mut open, &self.devices, &mut self.close_anyway);
            if !done {
                self.dialog = Some(open);
            }
        }
        if self.selected.is_some_and(|id| self.app.proxy.store.was_cleared(id)) {
            (self.selected, self.inside) = (None, false);
        }
        self.app.notices.show(ctx, below);
        self.typing = ctx.text_edit_focused();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ca::Ca,
        intercept::{Framing, Gate, RULES, Rules, Switch},
        proxy::Held as HeldRequest,
        replace::{PARTS, Part},
        store::{Flow, Store},
    };
    use eframe::egui::{FontFamily, Modifiers, RawInput, Rect, Shape, epaint::ClippedShape, pos2};

    struct Rig {
        gui: Gui,
        ctx: Context,
        size: egui::Vec2,
        time: f64,
        /// What the next frame gets.
        events: Vec<egui::Event>,
        /// What was put on the clipboard.
        copied: Vec<String>,
        _runtime: tokio::runtime::Runtime,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.gui.app.home);
        }
    }

    impl Rig {
        fn new(name: &str, size: egui::Vec2) -> Rig {
            let home = std::env::temp_dir().join(format!("sharkhook-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&home);
            let proxy =
                Proxy::new(Store::open(&home.join("project")).unwrap(), Ca::load_or_create(&home).unwrap(), true);
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
            let app = App {
                proxy: Arc::new(proxy),
                runtime: runtime.handle().clone(),
                home: home.clone(),
                notices: Notices::default(),
                open_flow: Arc::default(),
                offer: Arc::default(),
                android: Arc::new(Android::new(&home)),
                android_text: Arc::default(),
                handed: RefCell::default(),
                saved: None,
                bindings: Mutex::new(Bindings::load(&home)),
            };
            let ctx = Context::default();
            theme::install(&ctx);
            Rig { gui: Gui::new(app), ctx, size, time: 1.0, events: Vec::new(), copied: Vec::new(), _runtime: runtime }
        }

        fn flow(&self, flow: Flow, up: &[u8], down: &[u8]) -> u64 {
            let store = &self.gui.app.proxy.store;
            let (id, client, server) = store.new_flow().unwrap();
            client.write(up).unwrap();
            server.write(down).unwrap();
            store.add(Flow { id, ..flow });
            id
        }

        /// A WebSocket that is still open. The second is what its server writes with.
        fn websocket(&self, server_says: &[&[u8]]) -> (u64, crate::store::Rec) {
            let store = &self.gui.app.proxy.store;
            let (id, client, server) = store.new_flow().unwrap();
            client.write(b"GET /live HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\r\n").unwrap();
            server.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n").unwrap();
            let (kind, host, path) = ("https".into(), "a.test".into(), "/live".into());
            let (method, note) = ("GET".into(), "WebSocket".into());
            store.add(Flow { id, kind, host, port: 443, method, path, status: 101, note, ms: 0 });
            client.write(b"\x81\x85\0\0\0\0hello").unwrap();
            server_says.iter().for_each(|frame| server.write(frame).unwrap());
            (id, server)
        }

        /// Draws until everything has settled. Returns the last frame, and how long the window would then sleep.
        fn settle(&mut self) -> (Vec<ClippedShape>, Duration) {
            let mut last = None;
            for _ in 0..60 {
                self.time += 0.05;
                let screen_rect = Some(Rect::from_min_size(pos2(0.0, 0.0), self.size));
                let events = std::mem::take(&mut self.events);
                let input =
                    RawInput { events, screen_rect, time: Some(self.time), focused: true, ..RawInput::default() };
                let mut output = self.ctx.run_ui(input, |ui| self.gui.draw(ui));
                output.textures_delta.clear();
                for command in &output.platform_output.commands {
                    if let egui::OutputCommand::CopyText(text) = command {
                        self.copied.push(text.clone());
                    }
                }
                last = Some(output);
            }
            let last = last.unwrap();
            let sleep = last.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
            (last.shapes, sleep)
        }

        /// Looks for text that is cut, off the screen or on top of other text.
        fn check(&mut self, what: &str, wrong: &mut Vec<String>) {
            let (shapes, sleep) = self.settle();
            let at = format!("{what} at {}x{}", self.size.x, self.size.y);
            if sleep < Duration::from_secs(1) && !self.ctx.text_edit_focused() {
                wrong.push(format!("{at}: still drawing after 3 seconds, every {sleep:?}"));
            }
            let screen = Rect::from_min_size(pos2(0.0, 0.0), self.size);
            let mut texts: Vec<(Rect, String)> = Vec::new();
            let mut all = Vec::new();
            let mut shaded = false;
            for shape in shapes {
                flatten(shape.shape, shape.clip_rect, &mut all);
            }
            for (shape, clip) in all {
                match shape {
                    // The shade behind a dialog: what is under it does not count.
                    Shape::Rect(r) if r.rect.contains_rect(screen) && r.fill.a() < 255 => {
                        texts.clear();
                        shaded = true;
                    }
                    // With this much room no dialog has to scroll.
                    Shape::Rect(r) if what == "dialog" && self.size.y >= 700.0 && shaded => {
                        let seen = r.visual_bounding_rect().intersect(clip);
                        if seen.is_positive() && seen.height() < r.rect.height() - 1.0 {
                            wrong.push(format!("{at}: a box is cut: {:?} in {clip:?}", r.rect));
                        }
                    }
                    Shape::Text(t) => {
                        let text = t.galley.text().to_string();
                        let rect = t.galley.mesh_bounds.translate(t.pos.to_vec2());
                        let clip = clip.intersect(screen);
                        let seen = rect.intersect(clip);
                        if text.trim().is_empty() || !seen.is_positive() || seen.height() < 3.0 {
                            continue;
                        }
                        // Traffic scrolls sideways; our own words must fit.
                        let mono =
                            t.galley.job.sections.iter().any(|s| s.format.font_id.family == FontFamily::Monospace);
                        if !mono && (rect.left() < clip.left() - 1.0 || rect.right() > clip.right() + 1.0) {
                            wrong.push(format!("{at}: cut: {text:?} {rect:?} in {clip:?}"));
                        }
                        // Digits on the chart behind are meant to be covered.
                        let chart = text.len() <= 3 && t.galley.job.sections[0].format.font_id.size == 11.0;
                        if !chart {
                            texts.push((seen, text));
                        }
                    }
                    _ => {}
                }
            }
            for (i, (a, first)) in texts.iter().enumerate() {
                for (b, second) in &texts[i + 1..] {
                    let both = a.shrink(1.0).intersect(b.shrink(1.0));
                    if both.is_positive() {
                        wrong.push(format!("{at}: {first:?} and {second:?} overlap at {both:?}"));
                    }
                }
            }
        }
    }

    #[test]
    fn only_the_last_window_empties_a_project_that_keeps_nothing() {
        let rig = Rig::new("windows", vec2(800.0, 600.0));
        let proxy = &rig.gui.app.proxy;
        proxy.store.set_keeps(false).unwrap();
        let lock = proxy.store.dir.join("windows.lock");
        let open = || private_file().create(true).truncate(false).write(true).open(&lock).unwrap();
        let (this, other) = (open(), open());
        other.lock_shared().unwrap();
        rig.flow(Flow { kind: "http".into(), host: "a.test".into(), ..Flow::default() }, b"", b"");
        discard(proxy, Some(&this), false);
        assert_eq!(proxy.store.flows().len(), 1, "another window's captures");
        drop(other);
        discard(proxy, Some(&this), true);
        assert!(proxy.store.flows().is_empty() && !proxy.store.is_recording());
    }

    /// The whole of a message can be selected and copied, not one line of it.
    #[test]
    fn a_message_can_be_selected_across_lines_and_copied() {
        let mut rig = Rig::new("copy", vec2(1280.0, 800.0));
        let flow = Flow { kind: "http".into(), host: "a.test".into(), port: 80, status: 200, ..Flow::default() };
        let flow = Flow { method: "GET".into(), path: "/".into(), ..flow };
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\none\ntwo";
        let id = rig.flow(flow, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n", response);
        rig.gui.select(id);
        let (shapes, _) = rig.settle();
        let mut all = Vec::new();
        shapes.into_iter().for_each(|s| flatten(s.shape, s.clip_rect, &mut all));
        let text = all.iter().find_map(|(s, _)| match s {
            Shape::Text(t) if t.galley.text().starts_with("HTTP/1.1 200") => Some(t),
            _ => None,
        });
        let text = text.expect("the response is one piece of text");
        let line = |n: usize| text.pos + text.galley.rows[n].rect().left_center().to_vec2();
        let (from, to) = (line(0) + vec2(0.5, 0.0), line(3) + vec2(400.0, 0.0));
        let press = |pos, pressed| {
            let (button, modifiers) = (egui::PointerButton::Primary, Modifiers::NONE);
            egui::Event::PointerButton { pos, button, pressed, modifiers }
        };
        for events in [vec![egui::Event::PointerMoved(from), press(from, true)], vec![egui::Event::PointerMoved(to)]] {
            rig.events = events;
            rig.settle();
        }
        rig.events = vec![press(to, false), egui::Event::Copy];
        rig.settle();
        assert_eq!(rig.copied.pop().as_deref(), Some("HTTP/1.1 200 OK\nContent-Length: 7\n\none"));
        let (pressed, repeat, modifiers) = (true, false, Modifiers::COMMAND);
        rig.events = vec![egui::Event::Key { key: Key::A, physical_key: None, pressed, repeat, modifiers }];
        rig.events.push(egui::Event::Copy);
        rig.settle();
        assert_eq!(rig.copied.pop().as_deref(), Some("HTTP/1.1 200 OK\nContent-Length: 7\n\none\ntwo"));
    }

    #[test]
    fn websocket_messages_arrive_in_the_window_and_are_copied_whole() {
        let mut rig = Rig::new("websocket", vec2(1280.0, 800.0));
        let long = "shark ".repeat(100_000);
        let frame = [b"\x81\x7f".as_slice(), &(long.len() as u64).to_be_bytes(), long.as_bytes()].concat();
        let (id, server) = rig.websocket(&[&frame]);
        rig.gui.select(id);
        rig.settle();
        server.write(b"\x81\x11{\"a\":[1,2],\"b\":").unwrap();
        rig.settle();
        assert_eq!(rig.gui.detail.socket.messages().len(), 2, "only its start is there");
        server.write(b"3}").unwrap();
        rig.settle();
        let got: Vec<_> = rig.gui.detail.socket.messages().iter().map(|m| (m.from_client, m.data.len())).collect();
        assert_eq!(got, [(true, 5), (false, long.len()), (false, 17)]);
        let copy = |rig: &mut Rig, n, show| {
            rig.gui.detail.socket.choose(n, show);
            let (shapes, _) = rig.settle();
            let mut all = Vec::new();
            shapes.into_iter().for_each(|s| flatten(s.shape, s.clip_rect, &mut all));
            // The button to the right of the choice of views.
            let at = all.iter().rev().find_map(|(s, _)| match s {
                Shape::Text(t) if t.galley.text() == icon::COPY => Some(t.visual_bounding_rect().center()),
                _ => None,
            });
            let pos = at.expect("a button to copy with");
            let (button, modifiers) = (egui::PointerButton::Primary, Modifiers::NONE);
            let press = |pressed| egui::Event::PointerButton { pos, button, pressed, modifiers };
            rig.events = vec![egui::Event::PointerMoved(pos), press(true), press(false)];
            rig.settle();
            rig.copied.pop().unwrap()
        };
        assert!(copy(&mut rig, 1, Show::Raw) == long);
        assert_eq!(copy(&mut rig, 2, Show::Pretty), "{\n  \"a\": [\n    1,\n    2\n  ],\n  \"b\": 3\n}");
        assert!(copy(&mut rig, 0, Show::Hex).starts_with("00000000  68 65 6c 6c 6f "));
        // The list becomes smaller when a message opens beside it, and the clicked one stays in sight, also when much
        // has come since it was last small.
        for n in 0..40 {
            let text = format!("number {n}");
            server.write(&[&[0x81, text.len() as u8], text.as_bytes()].concat()).unwrap();
        }
        rig.gui.detail.socket.close();
        let text_at = |rig: &mut Rig, text: &str| {
            let mut all = Vec::new();
            rig.settle().0.into_iter().for_each(|s| flatten(s.shape, s.clip_rect, &mut all));
            all.iter().find_map(|(s, clip)| match s {
                Shape::Text(t) if t.galley.text() == text => {
                    Some(t.visual_bounding_rect().center()).filter(|at| clip.contains(*at))
                }
                _ => None,
            })
        };
        assert_eq!(text_at(&mut rig, "number 1"), None);
        let pos = text_at(&mut rig, "number 36").expect("the list is at its end");
        let (button, modifiers) = (egui::PointerButton::Primary, Modifiers::NONE);
        let press = |pressed| egui::Event::PointerButton { pos, button, pressed, modifiers };
        rig.events = vec![egui::Event::PointerMoved(pos), press(true), press(false)];
        rig.settle();
        assert!(text_at(&mut rig, "Text, 9 bytes").is_some() && text_at(&mut rig, "number 36").is_some());
        // Another web request does not disturb it, and what goes to Repeater has no messages in it.
        rig.flow(Flow { kind: "http".into(), status: 200, ..Flow::default() }, b"", b"");
        rig.settle();
        assert_eq!(rig.gui.detail.socket.messages().len(), 43);
        assert!(rig.gui.request_of(id).unwrap().1.ends_with(b"websocket\r\n\r\n"));
    }

    fn flatten(shape: Shape, clip: Rect, out: &mut Vec<(Shape, Rect)>) {
        match shape {
            Shape::Vec(all) => all.into_iter().for_each(|s| flatten(s, clip, out)),
            shape => out.push((shape, clip)),
        }
    }

    #[test]
    fn the_switch_does_not_open_an_address_to_the_network_again() {
        let at = |s: &str| start_at(Some(s.parse().unwrap()));
        assert_eq!(at("127.0.0.1:9000"), "127.0.0.1:9000");
        assert_eq!(at("[::1]:9000"), "[::1]:9000");
        for open in ["0.0.0.0:9000", "[::]:9000", "192.168.1.5:9000"] {
            assert_eq!(at(open), "127.0.0.1:9000", "{open}");
        }
        assert_eq!(start_at(None), DEFAULT_LISTEN);
    }

    /// Every screen and dialog, from the smallest window to a large one.
    #[test]
    fn text_fits_and_the_window_rests() {
        let sizes =
            [(600.0, 400.0), (800.0, 560.0), (960.0, 540.0), (1000.0, 700.0), (1280.0, 800.0), (1920.0, 1080.0)];
        let wrong: Vec<String> = std::thread::scope(|s| {
            let runs = sizes.map(|(w, h)| s.spawn(move || every_screen(vec2(w, h))));
            runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
        });
        assert!(wrong.is_empty(), "{} problems:\n{}", wrong.len(), wrong.join("\n"));
    }

    /// The proxy bar keeps clear of itself at every width, with the longest addresses and the most waiting.
    #[test]
    fn the_proxy_bar_fits_at_every_width() {
        let mut rig = Rig::new("bar", vec2(600.0, 400.0));
        let proxy = rig.gui.app.proxy.clone();
        {
            let _inside = rig._runtime.enter();
            proxy.listen("127.0.0.1:0", Mode::Http).unwrap();
        }
        let mut wrong = Vec::new();
        for addr in ["255.255.255.255:65535", "[fe80::a1b2:c3d4:e5f6:7890]:65535"] {
            proxy.listening.lock().unwrap()[0].addr = addr.parse().unwrap();
            // Off, on, holding, and with as many waiting as there can be.
            for (recording, hold, waiting) in [(false, false, 0), (true, false, 0), (true, true, 0), (true, true, 100)]
            {
                proxy.store.recording.send_replace(recording);
                {
                    let mut i = proxy.intercept.lock().unwrap();
                    i.on = hold;
                    let held = |id| {
                        let (url, request) = ("https://a.test/".into(), b"GET / HTTP/1.1\r\n\r\n".to_vec());
                        HeldRequest { id, url, request, reply: tokio::sync::oneshot::channel().0 }
                    };
                    i.held = (1..=waiting).map(held).collect();
                }
                for width in (600..=1240).step_by(20) {
                    rig.size.x = width as f32;
                    rig.check(&format!("{addr}, recording {recording}, hold {hold}, {waiting} waiting"), &mut wrong);
                }
            }
        }
        assert!(wrong.is_empty(), "{} problems:\n{}", wrong.len(), wrong.join("\n"));
    }

    /// What is half typed must not touch requests.
    #[test]
    fn typing_in_a_rule_switches_it_off() {
        let mut rig = Rig::new("typing", vec2(1000.0, 700.0));
        rig.gui.app.change_rules(vec![Rule { on: true, with: "X-A: 1".into(), ..Rule::default() }]);
        rig.gui.dialog = Some(Dialog::Replace);
        let mut all = Vec::new();
        rig.settle().0.into_iter().for_each(|s| flatten(s.shape, s.clip_rect, &mut all));
        let field = all.iter().find_map(|(s, _)| match s {
            Shape::Text(t) if t.galley.text() == "Match, or nothing to add a header" => Some(t.visual_bounding_rect()),
            _ => None,
        });
        let pos = field.expect("the field to match in").center();
        let (button, modifiers) = (egui::PointerButton::Primary, Modifiers::NONE);
        let press = |pressed| egui::Event::PointerButton { pos, button, pressed, modifiers };
        rig.events = vec![egui::Event::PointerMoved(pos), press(true), press(false)];
        rig.settle();
        assert!(rig.gui.app.proxy.replace.lock().unwrap().rules()[0].on, "a click changes nothing");
        rig.events = vec![egui::Event::Text("U".into())];
        rig.settle();
        let replace = rig.gui.app.proxy.replace.lock().unwrap();
        assert!(replace.rules()[0].find == "U" && !replace.rules()[0].on, "{:?}", replace.rules());
        assert!(replace.ready().is_empty());
    }

    fn every_screen(size: egui::Vec2) -> Vec<String> {
        let mut wrong = Vec::new();
        let mut rig = Rig::new(&format!("layout{}", size.x), size);
        rig.gui.inside = true;
        rig.check("welcome without a proxy", &mut wrong);
        {
            let _inside = rig._runtime.enter();
            let target = |s| crate::proxy::forward_spec(s, false).unwrap().1;
            let proxy = &rig.gui.app.proxy;
            proxy.listen("127.0.0.1:0", Mode::Http).unwrap();
            proxy.listen("127.0.0.1:0", Mode::Tcp(target("0=a-long-server-name.internal.example.com:5432"))).unwrap();
            proxy.listen("0.0.0.0:0", Mode::Udp(target("0=10.0.0.1:53"))).unwrap();
        }
        rig.check("welcome", &mut wrong);
        rig.gui.listeners_open = Some(true);
        rig.check("listeners", &mut wrong);
        {
            // And some that could not start.
            let _inside = rig._runtime.enter();
            let file = rig.gui.app.home.join("listeners");
            let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let at = taken.local_addr().unwrap();
            let lines = format!("--listen {at}\n--tcp {at}=a-long-server-name.internal.example.com:5432\n");
            std::fs::write(&file, lines).unwrap();
            let proxy = rig.gui.app.proxy.clone();
            rig.gui.app.saved = Some(Saved::restore(file, &proxy).0);
        }
        rig.check("listeners that did not start", &mut wrong);
        rig.gui.app.saved = None;
        rig.gui.listeners_open = None;
        rig.gui.inside = false;
        rig.check("empty list", &mut wrong);
        for (tool, _, name) in TOOLS {
            rig.gui.tool = tool;
            rig.check(&format!("empty {name}"), &mut wrong);
        }
        rig.gui.tool = Tool::Proxy;

        let web = Flow { kind: "https".into(), host: "api.example.com".into(), port: 443, ..Flow::default() };
        let path = "/v2/items/17/reviews?limit=20&include=author,photos&locale=en-GB";
        let request =
            format!("POST {path} HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 13\r\n\r\n{{\"quantity\":2}}");
        let post = Flow { method: "POST".into(), path: path.into(), status: 201, note: "edited".into(), ..web.clone() };
        let post = rig.flow(post, request.as_bytes(), b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}");
        let note = "TLS with the client failed: the client did not accept the certificate. Does it trust SharkHook's certificate?";
        let failed = rig.flow(Flow { kind: "tls".into(), note: note.into(), ..web.clone() }, b"", b"");
        let stream = rig.flow(Flow { kind: "tcp".into(), port: 7000, ..web }, b"\x08\x96\x01\x12\x02hi", b"\0\x01");
        rig.check("list", &mut wrong);
        for (key, id) in [(Key::End, stream), (Key::ArrowUp, failed), (Key::Home, post)] {
            let (pressed, repeat, modifiers) = (true, false, Modifiers::NONE);
            rig.events = vec![egui::Event::Key { key, physical_key: None, pressed, repeat, modifiers }];
            rig.settle();
            assert_eq!(rig.gui.selected, Some(id), "{key:?}");
        }
        for (name, id) in [("web flow", post), ("failed flow", failed), ("stream", stream)] {
            rig.gui.select(id);
            rig.gui.inside = true;
            for view in [Show::Pretty, Show::Raw, Show::Hex, Show::Decoded] {
                rig.gui.detail.view_as(view);
                rig.check(name, &mut wrong);
            }
        }
        let text = [
            b"\x81\x7e\x03\xe8".as_slice(),
            &b"{\"price\": 101.25, \"note\": \"a longer text than fits\"} ".repeat(19)[..1000],
        ];
        let bad = b"\xc1\x05\xff\xff\xff\xff\xff";
        let (live, _) =
            rig.websocket(&[&text.concat(), b"\x89\x02hi", b"\x82\x04\x08\x96\x01\0", bad, b"\x88\x05\x03\xe8bye"]);
        rig.gui.select(live);
        rig.check("websocket", &mut wrong);
        assert_eq!(rig.gui.detail.socket.messages().len(), 6);
        for n in 0..6 {
            for view in [Show::Pretty, Show::Raw, Show::Hex, Show::Decoded] {
                rig.gui.detail.socket.choose(n, view);
                rig.check(&format!("websocket message {n} {view:?}"), &mut wrong);
            }
        }
        rig.gui.detail.socket.opening = true;
        rig.check("websocket handshake", &mut wrong);
        rig.gui.detail.view_as(Show::Pretty);
        // Each tool with something in it.
        let target = send::target("https://api.example.com").unwrap();
        rig.gui.repeater.example();
        rig.gui.repeater.add(&target, request.clone().into_bytes());
        rig.gui.tool = Tool::Repeater;
        rig.check("repeater", &mut wrong);
        rig.gui.intruder.add(&target, request.clone().into_bytes());
        rig.gui.tool = Tool::Intruder;
        rig.check("intruder setup", &mut wrong);
        rig.gui.intruder.example();
        rig.check("intruder results", &mut wrong);
        rig.gui.intruder.example_timing();
        rig.check("intruder timing setup", &mut wrong);
        rig.gui.decoder.add(b"eyJhIjoxfQ==".to_vec());
        rig.gui.tool = Tool::Decoder;
        rig.check("decoder", &mut wrong);
        rig.gui.comparer.example();
        rig.gui.tool = Tool::Comparer;
        rig.check("comparer", &mut wrong);
        rig.gui.give(Tool::Params, post);
        rig.settle();
        assert_eq!(rig.gui.tool, Tool::Params);
        rig.check("parameters, not in scope", &mut wrong);
        rig.gui.app.change_scope(|s| s.set("api.example.com"));
        rig.check("parameters setup", &mut wrong);
        for problem in ["", "At \"debug\" the app began to answer every request in another way, so the search ended."] {
            rig.gui.params.example(problem);
            rig.check("parameters results", &mut wrong);
        }
        rig.gui.app.change_scope(|s| s.set(""));
        rig.gui.tool = Tool::Map;
        rig.check("map", &mut wrong);
        rig.gui.app.change_scope(|s| s.set("api.example.com"));
        rig.check("map of a server in scope", &mut wrong);
        assert!(!rig.gui.map.has_asked(), "nothing is sent before the button is pressed");
        for problem in ["", "The server asked for fewer requests (429), so this stopped"] {
            rig.gui.map.example(problem);
            rig.check("map with common paths", &mut wrong);
        }
        rig.gui.app.change_scope(|s| s.set(""));
        rig.gui.tokens.example();
        rig.gui.tool = Tool::Tokens;
        rig.check("tokens", &mut wrong);
        rig.gui.give(Tool::Repeater, post);
        rig.settle();
        assert_eq!(rig.gui.tool, Tool::Repeater, "what is handed over opens its tool");
        rig.gui.tool = Tool::Proxy;
        let cookies = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=0123456789abcdef0123456789abcdef0123456789abcdef; \
                        Max-Age=600\r\nSet-Cookie: theme=dark\r\n\r\n";
        rig.gui.app.proxy.hear(&target, request.as_bytes(), cookies);
        let typed = "api.example.com\n!api.example.com/health\nnot a line".to_string();
        // One rule of each kind, one that cannot be used and one with more in it than fits.
        let rule =
            |part, regex, find: &str, with: &str| Rule { on: true, part, regex, find: find.into(), with: with.into() };
        rig.gui.app.change_rules(vec![
            rule(Part::Method, false, "PUT", "PATCH"),
            rule(Part::Path, true, "(unclosed", ""),
            rule(Part::Header, false, "", ""),
            rule(Part::Header, true, "(?i)^authorization:.*", &"Authorization: Bearer 0123456789".repeat(8)),
            Rule { on: false, ..rule(Part::Body, false, "", "") },
        ]);
        let rest = [
            Dialog::Certificate(Renewal::No),
            Dialog::Certificate(Renewal::Asked),
            Dialog::Certificate(Renewal::Done),
            Dialog::Android,
            Dialog::Help,
            Dialog::Browser(Offer::example()),
            Dialog::Scope(typed),
            Dialog::Logs,
            Dialog::Cookies,
            Dialog::Shortcuts(None),
            Dialog::Shortcuts(Some(Command::GiveRepeater)),
        ];
        let here = rig.gui.app.proxy.http_addr().unwrap();
        for dialog in rest.into_iter().chain(Form::each().chain(Form::changes(here)).map(Dialog::Listener)) {
            rig.gui.dialog = Some(dialog);
            rig.check("dialog", &mut wrong);
        }
        rig.gui.dialog = None;
        let problem = "The rules in replace.json could not be read: Permission denied (os error 13).";
        rig.gui.app.proxy.replace.lock().unwrap().problem = Some(problem.into());
        // The rules two at a time, as a list of them may scroll: those made above, then the hints of empty ones.
        let mut lists: Vec<Vec<Rule>> =
            rig.gui.app.proxy.replace.lock().unwrap().rules().chunks(2).map(Vec::from).collect();
        let empty = |part| [false, true].map(|regex| Rule { part, regex, ..Rule::default() });
        lists.extend(PARTS.map(|part| empty(part.0).to_vec()));
        for rules in lists {
            rig.gui.app.change_rules(rules);
            rig.gui.dialog = Some(Dialog::Replace);
            rig.check("dialog", &mut wrong);
        }
        rig.gui.dialog = None;

        // With a scope that hides everything, and with the proxy off.
        rig.gui.app.change_scope(|s| s.set("nothing.invalid"));
        rig.check("nothing in scope", &mut wrong);
        rig.gui.app.change_scope(|s| s.set(""));
        rig.gui.app.set_proxy(false, None);
        rig.gui.tool = Tool::Proxy;
        rig.gui.inside = false;
        rig.check("proxy off", &mut wrong);
        rig.gui.app.set_proxy(true, None);
        rig.gui.app.notices.clear("listen");

        {
            let mut i = rig.gui.app.proxy.intercept.lock().unwrap();
            i.on = true;
            for id in 1..=6 {
                let (reply, _) = tokio::sync::oneshot::channel();
                let url = format!("https://api.example.com{path}");
                i.held.push(HeldRequest { id, url, request: request.clone().into_bytes(), reply });
            }
        }
        rig.gui.inside = false;
        rig.check("held request", &mut wrong);
        assert!(rig.gui.show_held && rig.gui.inside);
        rig.gui.app.proxy.intercept.lock().unwrap().held.clear();
        let proxy = rig.gui.app.proxy.clone();
        let switch = Switch::default();
        switch.send_replace(Rules { from_client: true, from_server: true, framing: Framing::Varint });
        let (_, up, _) = proxy.store.new_flow().unwrap();
        let flow = proxy.store.get(stream).unwrap();
        let mut gate = RULES.sync_scope(switch, || Gate::new(&proxy.store, &proxy.messages, &flow, up));
        assert!(gate.offer(b"\x05\x08\x01\x12\x01x".to_vec(), 1, Framing::Varint).is_none());
        rig.gui.show_held = true;
        rig.check("held message", &mut wrong);
        // The first letter makes the text invalid. The next ones must still arrive.
        let editor = Id::new(("editor", (true, 0_usize, "held message")));
        rig.ctx.memory_mut(|m| m.request_focus(editor));
        rig.events = vec![egui::Event::Text("x".into())];
        rig.check("held message with a mistake", &mut wrong);
        assert_eq!(rig.ctx.memory(|m| m.focused()), Some(editor));
        assert!(rig.gui.held.has_mistake());
        drop(gate);
        let switch = Switch::default();
        switch.send_replace(Rules { from_client: true, ..Rules::default() });
        let (_, up, _) = proxy.store.new_flow().unwrap();
        let mut gate = RULES.sync_scope(switch, || Gate::new(&proxy.store, &proxy.messages, &flow, up));
        assert!(gate.offer(vec![0xff; 10_005], 0, Framing::Reads).is_none());
        rig.gui.show_held = true;
        rig.check("long held message", &mut wrong);
        wrong
    }
}
