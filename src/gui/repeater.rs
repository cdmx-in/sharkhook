//! Repeater: requests in numbered tabs, each sent as often as wanted, with its answer beside it.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Instant,
};

use eframe::egui::{Label, RichText, Ui};
use tokio::{runtime::Handle, task::AbortHandle};

use super::{
    App, Hand,
    detail::{Share, editor, panes},
    message::{Viewer, outcome},
    shortcuts::Command,
    theme::{colors, icon},
    widgets::{Look, button, callout, choice, enabled, field, heading, soft, spinner, switch},
};
use crate::{
    proxy::{Proxy, Target},
    send::{self, Answer, Kept},
    store::{changed, clean},
};

const BLANK: &str = "GET / HTTP/1.1\nHost: example.com\nUser-Agent: SharkHook\nAccept: */*\n\n";

/// Redirects in a row before giving up.
const HOPS: usize = 10;

/// One request and what came back.
struct Attempt {
    address: String,
    text: String,
    /// What `text` was made from, or all of a request that cannot be edited.
    original: Arc<[u8]>,
    answer: Answer,
    /// The `Cookie` header that went out, when it was not the request's own.
    cookie: Option<String>,
    /// The request after it, when the answer is a redirect.
    next: Option<Next>,
}

/// A request to send: where to, as it can be edited, and as it goes out.
type Next = (Target, Vec<u8>, Vec<u8>);

/// A request that was sent and its answer: more than one when redirects were followed.
struct Hop {
    target: Target,
    request: Vec<u8>,
    /// The request with the cookies of the jar, and of the redirect that led to it.
    sent: Vec<u8>,
    answer: Answer,
}

struct Done {
    hops: Vec<Hop>,
    failed: Option<io::Error>,
    kept: Kept,
}

type Slot = Arc<Mutex<Option<Done>>>;

struct Waiting {
    since: Instant,
    task: AbortHandle,
    slot: Slot,
    /// What was typed, shown again for a request that was sent as typed.
    address: String,
    text: String,
    original: Arc<[u8]>,
}

/// The request a redirect asks for, from the one before as edited (`request`) and as sent.
fn after(from: &Target, request: &[u8], sent: &[u8], answer: &[u8]) -> Option<Next> {
    let (to, next) = send::redirect(from, request, answer)?;
    let wire = send::carry_cookies(from, sent, answer, &to, &next);
    Some((to, next, wire))
}

/// The cookies a request went out with, to be read.
fn cookie_line(request: &[u8]) -> String {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(request.len());
    let head = String::from_utf8_lossy(&request[..end]);
    let cookie = |l: &&str| l.split_once(':').is_some_and(|h| h.0.eq_ignore_ascii_case("cookie"));
    let lines: Vec<&str> = head.split("\r\n").filter(cookie).collect();
    if lines.is_empty() { "no Cookie header".into() } else { clean(&lines.join("; ")) }
}

/// Sends a request, and the ones it is redirected to when `follow` says so. Cookies are added to `wire`, what goes
/// out: the request that is edited stays as it is, for its address may be changed.
async fn run(
    proxy: Arc<Proxy>,
    mut target: Target,
    mut request: Vec<u8>,
    mut wire: Vec<u8>,
    follow: bool,
    mut kept: Kept,
) -> Done {
    let mut hops = Vec::new();
    loop {
        let sent = proxy.with_cookies(&target, &wire).unwrap_or(wire);
        let answer = match proxy.send(&target, &sent, &mut kept, send::WAIT).await {
            Ok(answer) => answer,
            Err(e) => return Done { hops, failed: Some(e), kept },
        };
        proxy.hear(&target, &sent, &answer.bytes);
        let next = (follow && hops.len() < HOPS)
            .then(|| after(&target, &request, &sent, &answer.bytes))
            .flatten()
            .filter(|(to, next, _)| proxy.may_follow(&target, to, next));
        hops.push(Hop { target, request, sent, answer });
        let Some(next) = next else { return Done { hops, failed: None, kept } };
        (target, request, wire) = next;
    }
}

#[derive(Default)]
struct Tab {
    number: usize,
    address: String,
    text: String,
    /// The captured request it started as, or nothing: its line ends are kept.
    original: Arc<[u8]>,
    keep_length: bool,
    history: Vec<Attempt>,
    /// Which attempt is shown.
    at: usize,
    /// How many redirects the last send followed.
    followed: usize,
    error: String,
    kept: Kept,
    waiting: Option<Waiting>,
}

impl Tab {
    /// Binary or huge requests are repeated as they are.
    fn fixed(&self) -> bool {
        !self.original.is_empty() && send::editable(&self.original).is_none()
    }

    /// What is on the screen, as bytes.
    fn request(&self) -> Vec<u8> {
        if self.fixed() {
            self.original.to_vec()
        } else {
            send::wire_bytes(&self.text, &self.original, !self.keep_length)
        }
    }

    /// Whether a line of the scope names where this is addressed. An address that does not parse yet is let
    /// through, so the real error shows once "Send" is clicked.
    fn in_scope(&self, proxy: &Proxy) -> bool {
        send::target(&self.address)
            .ok()
            .is_none_or(|t| proxy.scope.lock().unwrap().names(&send::flow_of(&t, &self.request())))
    }

    fn send(&mut self, proxy: &Arc<Proxy>, runtime: &Handle, follow: bool) {
        let target = match send::target(&self.address) {
            Ok(target) => target,
            Err(e) => {
                self.error = format!("Where should it go? {e}.");
                return;
            }
        };
        let request = self.request();
        self.launch(proxy, runtime, (target, request.clone(), request), follow);
    }

    /// Sends exactly this to exactly there, with the cookies for there.
    fn launch(&mut self, proxy: &Arc<Proxy>, runtime: &Handle, (target, request, wire): Next, follow: bool) {
        self.error.clear();
        if !proxy.scope.lock().unwrap().names(&send::flow_of(&target, &request)) {
            self.error = format!("{} is not in your scope.", target.host);
            return;
        }
        let slot = Slot::default();
        let (proxy, out, kept) = (proxy.clone(), slot.clone(), self.kept.take());
        let task = runtime.spawn(async move {
            let done = run(proxy, target, request, wire, follow, kept).await;
            *out.lock().unwrap() = Some(done);
            changed();
        });
        let (address, text, original) = (self.address.clone(), self.text.clone(), self.original.clone());
        let task = task.abort_handle();
        self.waiting = Some(Waiting { since: Instant::now(), task, slot, address, text, original });
    }

    fn receive(&mut self) {
        let done = self.waiting.as_ref().and_then(|w| w.slot.lock().unwrap().take());
        let Some(done) = done else { return };
        let Some(waiting) = self.waiting.take() else { return };
        self.kept = done.kept;
        self.followed = done.hops.len().saturating_sub(1);
        let untouched = self.address == waiting.address && self.text == waiting.text;
        let answered = !done.hops.is_empty();
        for (i, Hop { target, request, sent, answer }) in done.hops.into_iter().enumerate() {
            let next = after(&target, &request, &sent, &answer.bytes);
            let cookie = (sent != request).then(|| cookie_line(&sent));
            let (address, text, original) = if i == 0 {
                (waiting.address.clone(), waiting.text.clone(), waiting.original.clone())
            } else {
                (send::address(&target), send::editable(&request).unwrap_or_default(), request.into())
            };
            self.history.push(Attempt { address, text, original, answer, cookie, next });
        }
        // ponytail: the last 50 only, each may hold 8 MiB.
        let over = self.history.len().saturating_sub(50);
        self.history.drain(..over);
        // The last request and its answer, side by side. What was typed while waiting stays, and so does the screen
        // when nothing came back.
        if answered {
            self.at = self.history.len() - 1;
            if untouched {
                self.go(self.at);
            }
        }
        self.error = done.failed.map_or(String::new(), |e| format!("The request could not be sent: {e}."));
    }

    fn go(&mut self, to: usize) {
        if let Some(attempt) = self.history.get(to) {
            self.at = to;
            // All three together: what is sent next is what is shown, to the address shown.
            (self.address, self.text) = (attempt.address.clone(), attempt.text.clone());
            self.original = attempt.original.clone();
            self.error.clear();
        }
    }
}

#[derive(Default)]
pub struct Repeater {
    tabs: Vec<Tab>,
    now: usize,
    made: usize,
    response: Viewer,
    across: Share,
    /// Redirects are shown and not followed.
    stay: bool,
}

impl Repeater {
    /// A new tab with this request.
    pub fn add(&mut self, target: &Target, request: Vec<u8>) {
        self.made += 1;
        let text = send::editable(&request).unwrap_or_default();
        let original = request.into();
        let tab = Tab { number: self.made, address: send::address(target), text, original, ..Tab::default() };
        self.tabs.push(tab);
        self.now = self.tabs.len() - 1;
    }

    fn blank(&mut self) {
        self.made += 1;
        let tab =
            Tab { number: self.made, address: "https://example.com".into(), text: BLANK.into(), ..Tab::default() };
        self.tabs.push(tab);
        self.now = self.tabs.len() - 1;
    }

    pub fn show(&mut self, ui: &mut Ui, app: &App) {
        self.tabs.iter_mut().for_each(Tab::receive);
        if self.tabs.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space((ui.available_height() * 0.25).min(140.0));
                ui.label(super::theme::title("Change a request and send it again"));
                soft(ui, "In the flow list, right-click a request and choose \"Send to Repeater\".");
                ui.add_space(6.0);
                if button(ui, Look::Primary, icon::PLUS, "Start with a blank request").clicked() {
                    self.blank();
                }
            });
            return;
        }
        let c = colors(ui);
        self.now = self.now.min(self.tabs.len() - 1);
        let mut close = false;
        ui.horizontal_wrapped(|ui| {
            for (i, tab) in self.tabs.iter().enumerate() {
                if choice(ui, i == self.now, "", &tab.number.to_string()).on_hover_text(&tab.address).clicked() {
                    self.now = i;
                }
            }
            if button(ui, Look::Quiet, icon::PLUS, "").on_hover_text("A blank request").clicked() {
                self.blank();
            }
            close = button(ui, Look::Quiet, icon::CLOSE, "").on_hover_text("Close this request").clicked();
        });
        if close {
            if let Some(waiting) = self.tabs.remove(self.now).waiting {
                waiting.task.abort();
            }
            self.now = self.now.saturating_sub(1);
            return;
        }
        let Some(tab) = self.tabs.get_mut(self.now) else { return };
        let send_key = app.consume_shortcut(ui.ctx(), Command::SendRepeater);
        let room = ui.available_width();
        let in_scope = tab.in_scope(&app.proxy);
        ui.horizontal_wrapped(|ui| {
            let address = field(&mut tab.address, icon::HTTP, "https://host:port");
            ui.add(address.desired_width((room * 0.34).clamp(230.0, 380.0)));
            if let Some(waiting) = &tab.waiting {
                if button(ui, Look::Danger, icon::STOP, "Cancel").clicked() {
                    waiting.task.abort();
                    tab.waiting = None;
                }
            } else {
                let tip = app.format_shortcut(Command::SendRepeater);
                let send = enabled(ui, in_scope, Look::Primary, icon::SEND, "Send").on_hover_text(tip).clicked();
                if send || (send_key && in_scope) {
                    tab.send(&app.proxy, &app.runtime, !self.stay);
                }
            }
            let older = tab.at > 0;
            if enabled(ui, older, Look::Plain, icon::LEFT, "").on_hover_text("The request before").clicked() {
                tab.go(tab.at - 1);
            }
            let newer = tab.at + 1 < tab.history.len();
            if enabled(ui, newer, Look::Plain, icon::RIGHT, "").on_hover_text("The request after").clicked() {
                tab.go(tab.at + 1);
            }
            if !tab.fixed() {
                let mut fix = !tab.keep_length;
                switch(ui, &mut fix, c.accent, "Content-Length").on_hover_text(
                    "Writes the length of the body into the header. Turn it off to send a wrong length on purpose.",
                );
                tab.keep_length = !fix;
            }
            let mut follow = !self.stay;
            switch(ui, &mut follow, c.accent, "Redirects").on_hover_text(
                "Follows redirects as a browser does, on the same server or within your scope, and never from HTTPS \
                 to HTTP. Each step stays in the history.",
            );
            self.stay = !follow;
            let mut jar = app.proxy.jar.lock().unwrap();
            let mut add = !jar.off;
            switch(ui, &mut add, c.accent, "Cookies").on_hover_text(
                "Adds the session cookies SharkHook has for this address before sending, so that the request is \
                 logged in. Turn it off to send it exactly as written.",
            );
            jar.off = !add;
            drop(jar);
            if button(ui, Look::Quiet, icon::START, if room > 900.0 { "To Intruder" } else { "" })
                .on_hover_text("Send this request to Intruder")
                .clicked()
                && let Ok(target) = send::target(&tab.address)
            {
                // What cannot be edited here is handed on as it is, and Intruder says why it cannot take it.
                app.hand(Hand::Intruder(target, tab.request()));
            }
            if let Some(attempt) = tab.history.get(tab.at)
                && button(ui, Look::Quiet, icon::UDP, if room > 900.0 { "Compare" } else { "" })
                    .on_hover_text("Send this answer to Comparer")
                    .clicked()
            {
                let name = format!("Repeater {}, answer {}", tab.number, tab.at + 1);
                app.hand(Hand::Comparer(name, attempt.answer.bytes.clone()));
            }
        });
        ui.horizontal_wrapped(|ui| {
            if let Some(waiting) = &tab.waiting {
                spinner(ui, 16.0);
                soft(ui, format!("Waiting for {} s", waiting.since.elapsed().as_secs()));
            } else if let Some(attempt) = tab.history.get(tab.at) {
                outcome(ui, attempt.answer.status, attempt.answer.millis, attempt.answer.bytes.len());
                let mut older = format!("{} of {}", tab.at + 1, tab.history.len());
                if attempt.answer.cut {
                    older.push_str(", cut short");
                }
                if tab.followed > 0 && tab.at + 1 == tab.history.len() {
                    let s = if tab.followed == 1 { "" } else { "s" };
                    older.push_str(&format!(", after {} redirect{s}", tab.followed));
                }
                soft(ui, older);
                if let Some(next) = attempt.next.clone() {
                    let tip = format!("Send the request this answer asks for, to {}", send::address(&next.0));
                    if button(ui, Look::Plain, icon::RIGHT, "Follow redirect").on_hover_text(tip).clicked() {
                        tab.address = send::address(&next.0);
                        tab.text = send::editable(&next.1).unwrap_or_default();
                        tab.original = next.1.as_slice().into();
                        tab.launch(&app.proxy, &app.runtime, next, !self.stay);
                    }
                }
            } else {
                soft(ui, "Not sent yet. Ctrl+Enter sends it.");
            }
        });
        if !tab.error.is_empty() {
            callout(ui, c.bad, icon::WARNING, &tab.error);
        }
        if !in_scope && let Ok(target) = send::target(&tab.address) {
            let text = format!(
                "{} is not in your scope. This can resend as often as wanted, so it only goes to addresses that a \
                 line of your scope names.",
                target.host
            );
            callout(ui, c.warn, icon::SCOPE, &text);
            let line = if target.host.contains(':') { format!("[{}]", target.host) } else { target.host.clone() };
            if button(ui, Look::Plain, icon::SCOPE, "Add host to scope").clicked() {
                app.change_scope(|s| s.add(&line));
            }
        }
        let across = ui.available_width() >= 640.0;
        let response = &mut self.response;
        panes(ui, &mut self.across, across, |ui, first| {
            if first {
                ui.horizontal(|ui| {
                    heading(ui, c.info, "Request");
                    ui.allocate_space(eframe::egui::vec2(0.0, 26.0));
                    // Said here and not written into the editor.
                    if let Some(line) = tab.history.get(tab.at).and_then(|a| a.cookie.as_ref()) {
                        let text = RichText::new(format!("Sent with {line}")).size(12.5).color(c.soft);
                        ui.add(Label::new(text).truncate());
                    }
                });
                if tab.fixed() {
                    callout(
                        ui,
                        c.info,
                        icon::INFO,
                        "Binary or larger than 256 KiB: Send repeats it exactly as it was.",
                    );
                } else {
                    editor(ui, ("repeater", tab.number), &mut tab.text);
                }
            } else {
                let bytes = tab.history.get(tab.at).map_or(&[][..], |a| &a.answer.bytes);
                response.show(ui, "Response", c.good, bytes, None);
            }
        });
    }
}

#[cfg(test)]
impl Repeater {
    /// A tab with an answer, for the layout test.
    pub fn example(&mut self) {
        let target = send::target("https://a-long-server-name.internal.example.com:8443").unwrap();
        self.add(&target, b"GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec());
        let bytes = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}".to_vec();
        let answer = Answer { bytes, status: 200, millis: 12, cut: false };
        let tab = &mut self.tabs[self.now];
        let next = Some((target, b"GET /b HTTP/1.1\r\n\r\n".to_vec(), Vec::new()));
        let cookie = Some(format!("Cookie: session={}", "0123456789abcdef".repeat(8)));
        let (address, text, original) = (tab.address.clone(), tab.text.clone(), tab.original.clone());
        tab.history.push(Attempt { address, text, original, answer, cookie, next });
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::mpsc,
    };

    use super::*;
    use crate::{ca::Ca, store::Store};

    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    /// A server that gives this answer to whatever it is sent, and passes on what that was.
    async fn server(answer: &str) -> (Target, mpsc::UnboundedReceiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = send::target(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let answer = answer.to_string();
        tokio::spawn(async move {
            while let Ok((mut peer, _)) = listener.accept().await {
                let mut buf = vec![0; 4096];
                let n = peer.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = peer.write_all(answer.as_bytes()).await;
            }
        });
        (at, rx)
    }

    async fn answered(tab: &mut Tab) {
        while tab.waiting.as_ref().is_some_and(|w| w.slot.lock().unwrap().is_none()) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tab.receive();
    }

    fn holds(tab: &Tab, what: &str) -> bool {
        String::from_utf8_lossy(&tab.request()).contains(what)
    }

    #[tokio::test]
    async fn the_next_send_takes_no_secret_to_another_server_and_typing_is_not_undone() {
        let dir = std::env::temp_dir().join(format!("sharkhook-repeater-{}", std::process::id()));
        let proxy = Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false);
        proxy.scope.lock().unwrap().set("127.0.0.1");
        let (proxy, runtime) = (Arc::new(proxy), Handle::current());

        // A binary request with a password, sent on by a redirect to another server.
        let (end, _) = server(OK).await;
        let moved =
            format!("HTTP/1.1 302 Found\r\nLocation: {}/next\r\nContent-Length: 0\r\n\r\n", send::address(&end));
        let (start, _) = server(&moved).await;
        let original = b"POST / HTTP/1.1\r\nAuthorization: secret\r\nContent-Length: 1\r\n\r\n\xff";
        let mut tab = Tab { address: send::address(&start), original: original.as_slice().into(), ..Tab::default() };
        tab.send(&proxy, &runtime, true);
        answered(&mut tab).await;
        assert_eq!((tab.history.len(), &tab.address), (2, &send::address(&end)), "{}", tab.error);
        assert!(!holds(&tab, "secret"), "the password would be sent to where the redirect led");
        tab.go(0);
        assert!(tab.address == send::address(&start) && holds(&tab, "secret"));

        // The jar's cookies go out, and do not get into the editor.
        let (home, mut seen) = server(OK).await;
        proxy.hear(&home, b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=jar\r\n\r\n");
        let typed = "GET / HTTP/1.1\nHost: x\n\n";
        let mut tab = Tab { address: send::address(&home), text: typed.into(), ..Tab::default() };
        tab.send(&proxy, &runtime, true);
        answered(&mut tab).await;
        assert!(seen.recv().await.unwrap().contains("sid=jar"));
        assert!(!holds(&tab, "sid=jar"), "a change of address would take the cookie along: {}", tab.text);

        // Nor does a cookie set on the way, which goes along with the redirect.
        let (end, mut seen) = server(OK).await;
        let moved = format!(
            "HTTP/1.1 302 Found\r\nLocation: {}\r\nSet-Cookie: step=two\r\nContent-Length: 0\r\n\r\n",
            send::address(&end)
        );
        let (start, _) = server(&moved).await;
        (tab.address, tab.text) = (send::address(&start), typed.into());
        tab.send(&proxy, &runtime, true);
        answered(&mut tab).await;
        assert!(seen.recv().await.unwrap().contains("step=two"));
        assert_eq!(tab.address, send::address(&end));
        assert!(!holds(&tab, "step=two") && !holds(&tab, "sid=jar"), "{}", tab.text);
        assert!(tab.history[tab.at].cookie.as_ref().unwrap().contains("step=two"));

        // A send that fails leaves what is on the screen.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let (address, edited) = (format!("http://{closed}"), "GET /edited HTTP/1.1\n\n".to_string());
        (tab.address, tab.text) = (address.clone(), edited.clone());
        tab.send(&proxy, &runtime, true);
        answered(&mut tab).await;
        assert!(!tab.error.is_empty());
        assert_eq!((&tab.address, &tab.text), (&address, &edited));
        // So does an answer, for what was typed while waiting for it.
        tab.address = send::address(&home);
        tab.send(&proxy, &runtime, true);
        tab.text = "typed meanwhile".into();
        answered(&mut tab).await;
        assert_eq!((tab.text.as_str(), tab.history.len()), ("typed meanwhile", 4));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn sending_outside_the_scope_is_refused() {
        let dir = std::env::temp_dir().join(format!("sharkhook-repeater-scope-{}", std::process::id()));
        let proxy = Arc::new(Proxy::new(Store::open(&dir).unwrap(), Ca::load_or_create(&dir).unwrap(), false));
        let runtime = Handle::current();
        let (server, mut seen) = server(OK).await;

        let mut tab = Tab { address: send::address(&server), ..Tab::default() };
        assert!(!tab.in_scope(&proxy), "nothing is named yet, so nothing is a yes");
        tab.send(&proxy, &runtime, true);
        assert!(tab.waiting.is_none() && tab.error.contains("not in your scope"), "{}", tab.error);

        proxy.scope.lock().unwrap().set(&send::address(&server));
        assert!(tab.in_scope(&proxy));
        tab.send(&proxy, &runtime, true);
        answered(&mut tab).await;
        assert!(tab.error.is_empty() && seen.recv().await.is_some(), "{}", tab.error);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
