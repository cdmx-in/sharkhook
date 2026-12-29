//! Repeater: requests in numbered tabs, each sent as often as wanted, with its answer beside it.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Instant,
};

use eframe::egui::{Key, Modifiers, Ui};
use tokio::task::AbortHandle;

use super::{
    App, Hand,
    detail::{Share, editor, panes},
    message::{Viewer, outcome},
    theme::{colors, icon},
    widgets::{Look, button, callout, choice, enabled, field, heading, soft, spinner, switch},
};
use crate::{
    proxy::{Proxy, Target},
    send::{self, Answer, Kept},
    store::changed,
};

const BLANK: &str = "GET / HTTP/1.1\nHost: example.com\nUser-Agent: SharkHook\nAccept: */*\n\n";

/// Redirects in a row before giving up.
const HOPS: usize = 10;

/// One request and what came back.
struct Attempt {
    address: String,
    text: String,
    answer: Answer,
    /// The request after it, when the answer is a redirect.
    next: Option<(Target, Vec<u8>)>,
}

/// A request that was sent and its answer: more than one when redirects were followed.
type Hop = (Target, Vec<u8>, Answer);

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
}

/// Sends a request, and the ones it is redirected to when `follow` says so.
async fn run(proxy: Arc<Proxy>, mut target: Target, mut request: Vec<u8>, follow: bool, mut kept: Kept) -> Done {
    let mut hops = Vec::new();
    loop {
        let answer = match proxy.send(&target, &request, &mut kept, send::WAIT).await {
            Ok(answer) => answer,
            Err(e) => return Done { hops, failed: Some(e), kept },
        };
        proxy.hear(&target, &request, &answer.bytes);
        let next = (follow && hops.len() < HOPS)
            .then(|| send::redirect(&target, &request, &answer.bytes))
            .flatten()
            .filter(|(to, next)| proxy.may_follow(&target, to, next));
        hops.push((target, request, answer));
        let Some(next) = next else { return Done { hops, failed: None, kept } };
        (target, request) = next;
        request = proxy.with_cookies(&target, &request).unwrap_or(request);
    }
}

#[derive(Default)]
struct Tab {
    number: usize,
    address: String,
    text: String,
    /// The captured request it started as, or nothing: its line ends are kept.
    original: Vec<u8>,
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

    fn send(&mut self, app: &App, follow: bool) {
        let target = match send::target(&self.address) {
            Ok(target) => target,
            Err(e) => {
                self.error = format!("Where should it go? {e}.");
                return;
            }
        };
        let mut request = if self.fixed() {
            self.original.clone()
        } else {
            send::wire_bytes(&self.text, &self.original, !self.keep_length)
        };
        // What is added is shown: the request on the screen is the one that was sent.
        if let Some(with) = app.proxy.with_cookies(&target, &request) {
            request = with;
            if !self.fixed() {
                self.text = send::editable(&request).unwrap_or_default();
            }
        }
        self.launch(app, target, request, follow);
    }

    /// Sends exactly this to exactly there.
    fn launch(&mut self, app: &App, target: Target, request: Vec<u8>, follow: bool) {
        self.error.clear();
        let slot = Slot::default();
        let (proxy, out, kept) = (app.proxy.clone(), slot.clone(), self.kept.take());
        let task = app.runtime.spawn(async move {
            let done = run(proxy, target, request, follow, kept).await;
            *out.lock().unwrap() = Some(done);
            changed();
        });
        let (address, text) = (self.address.clone(), self.text.clone());
        self.waiting = Some(Waiting { since: Instant::now(), task: task.abort_handle(), slot, address, text });
    }

    fn receive(&mut self) {
        let done = self.waiting.as_ref().and_then(|w| w.slot.lock().unwrap().take());
        let Some(done) = done else { return };
        let Some(waiting) = self.waiting.take() else { return };
        self.kept = done.kept;
        self.followed = done.hops.len().saturating_sub(1);
        let mut first = true;
        for (target, request, answer) in done.hops {
            let (address, text) = if std::mem::take(&mut first) {
                (waiting.address.clone(), waiting.text.clone())
            } else {
                (send::address(&target), send::editable(&request).unwrap_or_default())
            };
            let next = send::redirect(&target, &request, &answer.bytes);
            self.history.push(Attempt { address, text, answer, next });
        }
        // ponytail: the last 50 only, each may hold 8 MiB.
        let over = self.history.len().saturating_sub(50);
        self.history.drain(..over);
        if let Some(e) = done.failed {
            self.error = format!("The request could not be sent: {e}.");
        }
        // The last request and its answer, side by side.
        if !self.history.is_empty() {
            self.go_to_answer(self.history.len() - 1);
        }
    }

    fn go_to_answer(&mut self, to: usize) {
        let error = std::mem::take(&mut self.error);
        self.go(to);
        self.error = error;
    }

    fn go(&mut self, to: usize) {
        if let Some(attempt) = self.history.get(to) {
            self.at = to;
            // A request that cannot be edited has no text to put back.
            if !attempt.text.is_empty() {
                (self.address, self.text) = (attempt.address.clone(), attempt.text.clone());
            }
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
        let tab = Tab { number: self.made, address: send::address(target), text, original: request, ..Tab::default() };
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
        let send_key = ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::Enter));
        let room = ui.available_width();
        ui.horizontal_wrapped(|ui| {
            let address = field(&mut tab.address, icon::HTTP, "https://host:port");
            ui.add(address.desired_width((room * 0.34).clamp(230.0, 380.0)));
            if let Some(waiting) = &tab.waiting {
                if button(ui, Look::Danger, icon::STOP, "Cancel").clicked() {
                    waiting.task.abort();
                    tab.waiting = None;
                }
            } else if button(ui, Look::Primary, icon::SEND, "Send").on_hover_text("Ctrl+Enter").clicked() || send_key {
                tab.send(app, !self.stay);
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
                "Follows redirects as a browser does, on the same server or within your scope. Each step stays in \
                 the history.",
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
                let request = if tab.fixed() {
                    tab.original.clone()
                } else {
                    send::wire_bytes(&tab.text, &tab.original, !tab.keep_length)
                };
                app.hand(Hand::Intruder(target, request));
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
                if let Some((to, request)) = attempt.next.clone() {
                    let tip = format!("Send the request this answer asks for, to {}", send::address(&to));
                    if button(ui, Look::Plain, icon::RIGHT, "Follow redirect").on_hover_text(tip).clicked() {
                        tab.address = send::address(&to);
                        let request = app.proxy.with_cookies(&to, &request).unwrap_or(request);
                        tab.text = send::editable(&request).unwrap_or_else(|| tab.text.clone());
                        tab.launch(app, to, request, !self.stay);
                    }
                }
            } else {
                soft(ui, "Not sent yet. Ctrl+Enter sends it.");
            }
        });
        if !tab.error.is_empty() {
            callout(ui, c.bad, icon::WARNING, &tab.error);
        }
        let across = ui.available_width() >= 640.0;
        let response = &mut self.response;
        panes(ui, &mut self.across, across, |ui, first| {
            if first {
                ui.horizontal(|ui| {
                    heading(ui, c.info, "Request");
                    ui.allocate_space(eframe::egui::vec2(0.0, 26.0));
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
        let next = Some((target, b"GET /b HTTP/1.1\r\n\r\n".to_vec()));
        tab.history.push(Attempt { address: tab.address.clone(), text: tab.text.clone(), answer, next });
    }
}
