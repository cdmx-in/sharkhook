//! What waits for the user: HTTP requests, and messages on TCP, TLS and UDP flows. Each can be edited, forwarded or
//! dropped.

use std::f32::consts::PI;

use eframe::egui::{self, Align2, FontId, Id, Margin, RichText, ScrollArea, Sense, Stroke, Ui, vec2};

use super::{
    App,
    detail::{Share, editor, hex, split},
    shortcuts::Command,
    table::thousands,
    theme::{colors, icon, tint, title},
    widgets::{Look, button, callout, cell, enabled, soft, switch, tab},
};
use crate::{
    proto,
    send::{editable, wire_bytes},
};

/// How much of a message the hex editor shows at once.
const PAGE: usize = 4096;

#[derive(Clone, Copy, PartialEq)]
enum Which {
    Request(u64),
    Message(u64),
}

struct Waiting {
    which: Which,
    from_client: bool,
    what: String,
    url: String,
    size: usize,
}

fn waiting(app: &App) -> Vec<Waiting> {
    let intercept = app.proxy.intercept.lock().unwrap();
    let request = |h: &crate::proxy::Held| Waiting {
        which: Which::Request(h.id),
        from_client: true,
        what: crate::wire::Head(h.request.iter().take(64).copied().collect()).method(),
        url: h.url.clone(),
        size: h.request.len(),
    };
    let mut all: Vec<Waiting> = intercept.held.iter().map(request).collect();
    drop(intercept);
    let message = |m: &crate::intercept::Message| Waiting {
        which: Which::Message(m.id),
        from_client: m.from_client,
        what: format!("Flow {}", m.flow),
        url: m.url.clone(),
        size: m.data.len(),
    };
    app.proxy.messages.with(|w| all.extend(w.iter().map(message)));
    all
}

/// How many wait, and a number that changes when something new does.
pub fn count(app: &App) -> (usize, u64) {
    let i = app.proxy.intercept.lock().unwrap();
    let (n, last) = (i.held.len(), i.held.last().map_or(0, |h| h.id));
    drop(i);
    app.proxy.messages.with(|w| (n + w.len(), last + w.last().map_or(0, |m| m.id)))
}

#[derive(Default)]
pub struct Held {
    /// What is being edited.
    now: Option<Which>,
    original: Vec<u8>,
    /// Size of the header with the length, in front of a message.
    head: usize,
    /// What will be sent, as of the last text that made sense.
    bytes: Vec<u8>,
    /// A request as text, or `bytes` as fields when those can be turned back into the same bytes.
    text: Option<String>,
    /// `bytes[page..page + page_len]` as hex.
    hex: String,
    page: usize,
    page_len: usize,
    on_hex: bool,
    problem: Option<String>,
    keep_length: bool,
    share: Share,
}

impl Held {
    fn is_request(&self) -> bool {
        matches!(self.now, Some(Which::Request(_)))
    }

    fn load(&mut self, app: &App, which: Which) {
        let found = match which {
            Which::Request(id) => {
                let i = app.proxy.intercept.lock().unwrap();
                i.held.iter().find(|h| h.id == id).map(|h| (h.request.clone(), 0))
            }
            Which::Message(id) => {
                let get = |m: &crate::intercept::Message| (m.data[m.head..].to_vec(), m.head);
                app.proxy.messages.with(|w| w.iter().find(|m| m.id == id).map(get))
            }
        };
        let (original, head) = found.unwrap_or_default();
        let share = std::mem::take(&mut self.share);
        *self = Held { now: Some(which), original, head, keep_length: self.keep_length, share, ..Held::default() };
        self.restart();
    }

    /// Back to the bytes that came in.
    fn restart(&mut self) {
        self.bytes = self.original.clone();
        self.redraw();
    }

    /// Makes both texts from the bytes.
    fn redraw(&mut self) {
        self.text = if self.is_request() { editable(&self.bytes) } else { proto::to_text(&self.bytes) };
        self.show_page(self.page);
        self.problem = None;
    }

    fn show_page(&mut self, page: usize) {
        self.page = page.min(self.bytes.len());
        self.page_len = PAGE.min(self.bytes.len() - self.page);
        self.hex = proto::to_hex(&self.bytes[self.page..self.page + self.page_len]);
    }

    fn fields_edited(&mut self) {
        match proto::to_bytes(self.text.as_deref().unwrap_or_default()) {
            Ok(bytes) => (self.bytes, self.problem) = (bytes, None),
            Err(e) => self.problem = Some(e),
        }
    }

    fn hex_edited(&mut self) {
        match proto::from_hex(&self.hex) {
            Ok(new) => {
                let len = new.len();
                self.bytes.splice(self.page..self.page + self.page_len, new);
                self.page_len = len;
                self.text = proto::to_text(&self.bytes);
                self.problem = None;
            }
            Err(e) => self.problem = Some(e),
        }
    }

    fn is_changed(&self) -> bool {
        if self.is_request() {
            self.text.is_some() && self.text != editable(&self.original)
        } else {
            self.bytes != self.original
        }
    }

    fn forward(&mut self, app: &App) {
        match self.now {
            Some(Which::Request(_)) => {
                let bytes = match &self.text {
                    Some(text) => wire_bytes(text, &self.original, !self.keep_length),
                    None => self.original.clone(),
                };
                self.answer(app, Some(bytes));
            }
            Some(Which::Message(id)) => {
                let build = |m: &crate::intercept::Message| m.rebuilt(&self.bytes, !self.keep_length);
                match app.proxy.messages.with(|w| w.iter().find(|m| m.id == id).map(build)) {
                    Some(Ok(bytes)) => self.answer(app, Some(bytes)),
                    Some(Err(e)) => self.problem = Some(e),
                    None => {}
                }
            }
            None => {}
        }
    }

    fn answer(&mut self, app: &App, verdict: Option<Vec<u8>>) {
        match self.now.take() {
            Some(Which::Request(id)) => {
                let mut i = app.proxy.intercept.lock().unwrap();
                if let Some(at) = i.held.iter().position(|h| h.id == id) {
                    let _ = i.held.remove(at).reply.send(verdict);
                }
            }
            Some(Which::Message(id)) => app.proxy.messages.answer(id, verdict),
            None => {}
        }
        // The next frame shows what comes after it.
        crate::store::changed();
    }

    /// Returns true when the user wants to go back to the list.
    pub fn show(&mut self, ui: &mut Ui, app: &App, alone: bool) -> bool {
        let all = waiting(app);
        let Some(first) = all.first() else { return false };
        let mut open = self.now.filter(|n| all.iter().any(|w| w.which == *n)).unwrap_or(first.which);
        let mut back = false;
        ui.horizontal(|ui| {
            if alone {
                back = button(ui, Look::Plain, icon::BACK, "").on_hover_text("Back to the list (Esc)").clicked();
            }
            let c = colors(ui);
            let (rect, _) = ui.allocate_exact_size(vec2(30.0, 32.0), Sense::hover());
            let t = pulse(ui, count(app).1);
            ui.painter().circle_filled(rect.center(), 13.0 + 5.0 * t, tint(c.hold, 0.16 + 0.25 * t));
            ui.painter().text(rect.center(), Align2::CENTER_CENTER, icon::HOLD, FontId::proportional(17.0), c.hold);
            ui.label(title("Waiting for you"));
            if ui.available_width() > 200.0 {
                let n = all.len();
                soft(
                    ui,
                    if n == 1 {
                        "The app waits until you decide.".into()
                    } else {
                        format!("{n} are held. Each app waits until you decide.")
                    },
                );
            }
        });
        self.list(ui, &all, &mut open);
        if self.now != Some(open) {
            self.load(app, open);
        }
        self.actions(ui, app);
        if self.now.is_none() {
            return back;
        }
        if self.is_request() {
            self.request(ui)
        } else {
            self.message(ui)
        }
        back
    }

    #[cfg(test)]
    pub fn has_mistake(&self) -> bool {
        self.problem.is_some()
    }

    fn list(&self, ui: &mut Ui, all: &[Waiting], open: &mut Which) {
        const ROW: f32 = 28.0;
        let c = colors(ui);
        let frame = egui::Frame::new().stroke(Stroke::new(1.0, c.line)).corner_radius(8).inner_margin(Margin::same(3));
        frame.show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let height = ROW * all.len().min(4) as f32;
            let area = ScrollArea::vertical().id_salt("held").max_height(height).auto_shrink([false, true]);
            area.show_rows(ui, ROW, all.len(), |ui, range| {
                for w in &all[range] {
                    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::CLICK);
                    let chosen = *open == w.which;
                    let label = format!("{} {}", w.what, w.url);
                    response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Row, true, chosen, &label));
                    let hover = ui.ctx().animate_bool(response.id, response.hovered());
                    let fill = if chosen { tint(c.hold, 0.16) } else { tint(c.text, hover * 0.05) };
                    ui.painter().rect_filled(rect, 5, fill);
                    let at = |from: f32, to: f32| {
                        egui::Rect::from_x_y_ranges(
                            rect.left() + from..=(rect.left() + to).max(rect.left() + from),
                            rect.y_range(),
                        )
                    };
                    let arrow = if w.from_client { icon::TO_SERVER } else { icon::TO_CLIENT };
                    let words = FontId::proportional(13.5);
                    let end = rect.width() - 8.0;
                    cell(ui, at(8.0, 26.0), arrow, words.clone(), c.hold);
                    cell(ui, at(28.0, 104.0), &w.what, FontId::monospace(13.0), c.text);
                    cell(ui, at(108.0, end - 96.0), &w.url, FontId::monospace(13.0), c.text);
                    cell(ui, at(end - 88.0, end), &format!("{} bytes", thousands(w.size)), words, c.soft);
                    let way = if w.from_client { "From the app, to the server" } else { "From the server, to the app" };
                    if response.on_hover_text(way).clicked() {
                        *open = w.which;
                    }
                }
            });
        });
    }

    fn actions(&mut self, ui: &mut Ui, app: &App) {
        let key = app.consume_shortcut(ui.ctx(), Command::ForwardHeld);
        ui.horizontal_wrapped(|ui| {
            let fine = self.problem.is_none();
            let tip = app.format_shortcut(Command::ForwardHeld);
            let forward = enabled(ui, fine, Look::Primary, icon::SEND, "Forward").on_hover_text(tip);
            if fine && (key || forward.clicked()) {
                self.forward(app);
            }
            let hint = if self.is_request() {
                "The server never sees it, and the app gets an error"
            } else {
                "The other side never sees it"
            };
            if button(ui, Look::Danger, icon::DROP, "Drop").on_hover_text(hint).clicked() {
                self.answer(app, None);
            }
            if self.now.is_none() {
                return;
            }
            if (self.is_changed() || !fine) && button(ui, Look::Quiet, icon::UNDO, "Undo changes").clicked() {
                self.restart();
            }
            if self.is_request() && self.text.is_some() || self.head > 0 {
                let mut fix = !self.keep_length;
                let c = colors(ui).accent;
                let (text, hint) = if self.head > 0 {
                    (
                        "Correct the length",
                        format!("Writes the new length into the {}-byte header in front of the message", self.head),
                    )
                } else {
                    ("Correct Content-Length", "Writes the length of the edited body into the header".into())
                };
                switch(ui, &mut fix, c, text).on_hover_text(hint);
                self.keep_length = !fix;
            }
        });
    }

    fn request(&mut self, ui: &mut Ui) {
        if let Some(text) = &mut self.text {
            editor(ui, "held request", text);
        } else {
            let c = colors(ui).info;
            callout(
                ui,
                c,
                icon::INFO,
                "This request holds binary data or is larger than 256 KiB. You can forward or drop it, but not edit it here.",
            );
        }
    }

    fn message(&mut self, ui: &mut Ui) {
        let on_fields = self.text.is_some() && !self.on_hex;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            // Leaving a text with a mistake in it would lose it.
            ui.add_enabled_ui(self.problem.is_none(), |ui| {
                let fields = ui.add_enabled_ui(self.text.is_some(), |ui| tab(ui, on_fields, icon::TREE, "Fields")).inner;
                let why = "Only for Protocol Buffers messages that turn into fields and back into the same bytes, and are not too large.";
                if fields.on_disabled_hover_text(why).on_hover_text("As Protocol Buffers fields").clicked() {
                    self.on_hex = false;
                    self.redraw();
                }
                if tab(ui, !on_fields, icon::HEX, "Hex").clicked() {
                    self.on_hex = true;
                    self.redraw();
                }
                if !on_fields && self.bytes.len() > PAGE {
                    ui.add_space(8.0);
                    if enabled(ui, self.page > 0, Look::Quiet, icon::LEFT, "").on_hover_text("Earlier bytes").clicked() {
                        self.show_page(self.page.saturating_sub(PAGE));
                    }
                    let end = self.page + self.page_len;
                    let more = end < self.bytes.len();
                    if enabled(ui, more, Look::Quiet, icon::RIGHT, "").on_hover_text("Later bytes").clicked() {
                        self.show_page(end);
                    }
                    let end = self.page + self.page_len;
                    soft(ui, format!("Bytes {} to {} of {}", thousands(self.page), thousands(end), thousands(self.bytes.len())));
                }
            });
        });
        let mut share = std::mem::take(&mut self.share);
        split(ui, &mut share, |ui, top| {
            if let Some(problem) = &self.problem
                && !top
            {
                let c = colors(ui).bad;
                callout(ui, c, icon::BAD, &format!("This cannot be sent yet. {problem}"));
                return;
            }
            if !top {
                soft(
                    ui,
                    match self.head {
                        0 => "What will be sent".into(),
                        n => format!("What will be sent, after its {n}-byte header"),
                    },
                );
                hex(ui, &self.bytes, None, false);
                return;
            }
            let salt = (on_fields, self.page, "held message");
            let changed = match &mut self.text {
                Some(fields) if on_fields => editor(ui, salt, fields),
                _ => editor(ui, salt, &mut self.hex),
            }
            .changed();
            if changed {
                if on_fields { self.fields_edited() } else { self.hex_edited() }
            }
        });
        self.share = share;
    }
}

/// Swells three times when `what` changes, then stays at 0.
pub fn pulse(ui: &Ui, what: u64) -> f32 {
    let now = ui.input(|i| i.time);
    let start = ui.ctx().data_mut(|d| {
        let last: &mut (u64, f64) = d.get_temp_mut_or_insert_with(Id::new("pulse"), || (0, now));
        if last.0 != what {
            *last = (what, now);
        }
        last.1
    });
    let t = ((now - start) / 1.5) as f32;
    if t >= 1.0 {
        return 0.0;
    }
    ui.ctx().request_repaint();
    (3.0 * PI * t).sin().powi(2)
}

/// The sign in the toolbar that something waits.
pub fn sign(ui: &mut Ui, n: usize, newest: u64) -> egui::Response {
    let c = colors(ui);
    let t = pulse(ui, newest);
    let text = if n == 1 { "1 waiting".to_string() } else { format!("{n} waiting") };
    let response = button(ui, Look::Hold, icon::HOLD, &text);
    if t > 0.0 {
        let around = response.rect.expand(4.0 * t);
        ui.painter().rect_stroke(around, 8, Stroke::new(2.0, tint(c.hold, 0.6 * t)), egui::StrokeKind::Outside);
    }
    response.on_hover_text(RichText::new("Show what is held"))
}
