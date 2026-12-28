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
    proxy::Target,
    send::{self, Answer, Kept},
    store::changed,
};

const BLANK: &str = "GET / HTTP/1.1\nHost: example.com\nUser-Agent: SharkHook\nAccept: */*\n\n";

/// One request and what came back.
struct Attempt {
    address: String,
    text: String,
    answer: Answer,
}

type Slot = Arc<Mutex<Option<(io::Result<Answer>, Kept)>>>;

struct Waiting {
    since: Instant,
    task: AbortHandle,
    slot: Slot,
    address: String,
    text: String,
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
    error: String,
    kept: Kept,
    waiting: Option<Waiting>,
}

impl Tab {
    /// Binary or huge requests are repeated as they are.
    fn fixed(&self) -> bool {
        !self.original.is_empty() && send::editable(&self.original).is_none()
    }

    fn send(&mut self, app: &App) {
        let target = match send::target(&self.address) {
            Ok(target) => target,
            Err(e) => {
                self.error = format!("Where should it go? {e}.");
                return;
            }
        };
        let request = if self.fixed() {
            self.original.clone()
        } else {
            send::wire_bytes(&self.text, &self.original, !self.keep_length)
        };
        self.error.clear();
        let slot = Slot::default();
        let (proxy, out, mut kept) = (app.proxy.clone(), slot.clone(), self.kept.take());
        let task = app.runtime.spawn(async move {
            let answer = proxy.send(&target, &request, &mut kept, send::WAIT).await;
            *out.lock().unwrap() = Some((answer, kept));
            changed();
        });
        let (address, text) = (self.address.clone(), self.text.clone());
        self.waiting = Some(Waiting { since: Instant::now(), task: task.abort_handle(), slot, address, text });
    }

    fn receive(&mut self) {
        let done = self.waiting.as_ref().and_then(|w| w.slot.lock().unwrap().take());
        let Some((answer, kept)) = done else { return };
        let Some(waiting) = self.waiting.take() else { return };
        self.kept = kept;
        match answer {
            Ok(answer) => {
                self.history.push(Attempt { address: waiting.address, text: waiting.text, answer });
                // ponytail: the last 50 only, each may hold 8 MiB.
                if self.history.len() > 50 {
                    self.history.remove(0);
                }
                self.at = self.history.len() - 1;
            }
            Err(e) => self.error = format!("The request could not be sent: {e}."),
        }
    }

    fn go(&mut self, to: usize) {
        if let Some(attempt) = self.history.get(to) {
            (self.at, self.address, self.text) = (to, attempt.address.clone(), attempt.text.clone());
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
                tab.send(app);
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
        ui.horizontal(|ui| {
            if let Some(waiting) = &tab.waiting {
                spinner(ui, 16.0);
                soft(ui, format!("Waiting for {} s", waiting.since.elapsed().as_secs()));
            } else if let Some(attempt) = tab.history.get(tab.at) {
                outcome(ui, attempt.answer.status, attempt.answer.millis, attempt.answer.bytes.len());
                let older = format!("{} of {}", tab.at + 1, tab.history.len());
                soft(ui, if attempt.answer.cut { format!("{older}, cut short") } else { older });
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
        tab.history.push(Attempt { address: tab.address.clone(), text: tab.text.clone(), answer });
    }
}
