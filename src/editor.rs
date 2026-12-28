//! The window's part for held messages: what to hold, and an editor for the message that waits.

use eframe::egui::{self, Color32};

use crate::{
    gui::{hex, mono},
    intercept::{Framing, Queue, Switch},
    proto,
};

/// How much of a message the hex editor shows at once.
const PAGE: usize = 4096;

/// Choices for one listener. A UDP datagram is a message, so it needs no framing.
pub fn rules(ui: &mut egui::Ui, id: impl egui::AsIdSalt, switch: &Switch, udp: bool) {
    let old = *switch.borrow();
    let mut new = old;
    let hint = "TCP, TLS and UDP messages wait to be edited, forwarded or dropped. For HTTP, use \"Hold requests\" above.\n\
                Switching this off forwards them unchanged.";
    ui.checkbox(&mut new.from_client, "hold client -> server").on_hover_text(hint);
    ui.checkbox(&mut new.from_server, "hold server -> client").on_hover_text(hint);
    if udp {
        ui.label("each datagram");
    } else {
        let name = Framing::ALL.iter().find(|f| f.0 == new.framing).map_or("", |f| f.1);
        egui::ComboBox::from_id_salt(id)
            .selected_text(name)
            .width(170.0)
            .show_ui(ui, |ui| {
                for (framing, name) in Framing::ALL {
                    ui.selectable_value(&mut new.framing, framing, name);
                }
            })
            .response
            .on_hover_text(
                "How the app separates messages. On an open connection, the next bytes start a new message.",
            );
    }
    if (new.from_client, new.from_server, new.framing) != (old.from_client, old.from_server, old.framing) {
        switch.send_replace(new);
    }
}

#[derive(Default)]
pub struct Editor {
    /// The message being edited; 0 for none.
    id: u64,
    original: Vec<u8>,
    /// What will be sent, as of the last text that made sense.
    bytes: Vec<u8>,
    /// `bytes` as fields, when that can be turned back into the same bytes.
    fields: Option<String>,
    /// `bytes[page..page + page_len]` as hex.
    hex: String,
    page: usize,
    page_len: usize,
    on_hex: bool,
    problem: Option<String>,
    keep_length: bool,
}

impl Editor {
    fn load(&mut self, id: u64, body: &[u8]) {
        *self = Editor { id, original: body.to_vec(), keep_length: self.keep_length, ..Editor::default() };
        self.bytes = self.original.clone();
        self.redraw();
    }

    /// Makes both texts from the bytes.
    fn redraw(&mut self) {
        self.fields = proto::to_text(&self.bytes);
        self.show_page(self.page);
        self.problem = None;
    }

    fn show_page(&mut self, page: usize) {
        self.page = page.min(self.bytes.len());
        self.page_len = PAGE.min(self.bytes.len() - self.page);
        self.hex = proto::to_hex(&self.bytes[self.page..self.page + self.page_len]);
    }

    fn fields_edited(&mut self) {
        match proto::to_bytes(self.fields.as_deref().unwrap_or_default()) {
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
                self.fields = proto::to_text(&self.bytes);
                self.problem = None;
            }
            Err(e) => self.problem = Some(e),
        }
    }

    /// Shows the held messages. Returns false when there are none.
    pub fn show(&mut self, ui: &mut egui::Ui, queue: &Queue) -> bool {
        let rows: Vec<(u64, String)> = queue.with(|waiting| {
            let row = |m: &crate::intercept::Message| {
                let way = if m.from_client { "client -> server" } else { "server -> client" };
                (m.id, format!("flow {}  {way}  {}  {} bytes", m.flow, m.url, m.data.len()))
            };
            waiting.iter().map(row).collect()
        });
        let Some(first) = rows.first() else { return false };
        let mut open = if rows.iter().any(|r| r.0 == self.id) { self.id } else { first.0 };
        ui.heading(format!("Held messages ({} waiting)", rows.len()));
        egui::ScrollArea::vertical().id_salt("held").max_height(110.0).auto_shrink([false, true]).show(ui, |ui| {
            for (id, row) in &rows {
                let row = egui::Button::selectable(open == *id, mono(row)).wrap_mode(egui::TextWrapMode::Truncate);
                if ui.add(row).clicked() {
                    open = *id;
                }
            }
        });
        if open != self.id {
            queue.with(|waiting| {
                if let Some(m) = waiting.iter().find(|m| m.id == open) {
                    self.load(m.id, &m.data[m.head..]);
                }
            });
        }
        ui.separator();
        // `None` until a button is pressed.
        let mut verdict = None;
        let head = queue.with(|w| w.iter().find(|m| m.id == self.id).map_or(0, |m| m.head));
        ui.horizontal(|ui| {
            if ui.add_enabled(self.problem.is_none(), egui::Button::new("Forward")).clicked() {
                let id = self.id;
                match queue.with(|w| w.iter().find(|m| m.id == id).map(|m| m.rebuilt(&self.bytes, !self.keep_length))) {
                    Some(Ok(bytes)) => verdict = Some(Some(bytes)),
                    Some(Err(e)) => self.problem = Some(e),
                    None => {}
                }
            }
            if ui.button("Drop").clicked() {
                verdict = Some(None);
            }
            let changed = self.bytes != self.original;
            if ui.add_enabled(changed || self.problem.is_some(), egui::Button::new("Undo changes")).clicked() {
                self.bytes = self.original.clone();
                self.redraw();
            }
            if head > 0 {
                let mut fix = !self.keep_length;
                ui.checkbox(&mut fix, format!("set the length in its {head}-byte header to match"));
                self.keep_length = !fix;
            }
            ui.label(match changed {
                _ if self.problem.is_some() => "",
                true => "edited",
                false => "unchanged",
            });
        });
        if let Some(verdict) = verdict {
            queue.answer(self.id, verdict);
            // The next frame shows the message after it.
            ui.ctx().request_repaint();
            return true;
        }
        let fields_view = self.fields.is_some() && !self.on_hex;
        ui.horizontal(|ui| {
            // Leaving a text with a mistake in it would lose it.
            ui.add_enabled_ui(self.problem.is_none(), |ui| {
                let fields = ui.add_enabled(
                    self.fields.is_some(),
                    egui::Button::selectable(fields_view, "Protocol Buffers fields"),
                );
                let fields = fields.on_disabled_hover_text(
                    "Only for messages that turn into fields and back into the same bytes, and are not too large.",
                );
                if fields.clicked() {
                    self.on_hex = false;
                    self.redraw();
                }
                if ui.selectable_label(!fields_view, "Hex").clicked() {
                    self.on_hex = true;
                    self.redraw();
                }
                if !fields_view && self.bytes.len() > PAGE {
                    if ui.add_enabled(self.page > 0, egui::Button::new("<")).clicked() {
                        self.show_page(self.page.saturating_sub(PAGE));
                    }
                    let end = self.page + self.page_len;
                    if ui.add_enabled(end < self.bytes.len(), egui::Button::new(">")).clicked() {
                        self.show_page(end);
                    }
                    ui.label(format!("bytes {} to {} of {}", self.page, self.page + self.page_len, self.bytes.len()));
                }
            });
            if let Some(problem) = &self.problem {
                ui.colored_label(Color32::LIGHT_RED, problem);
            }
        });
        egui::Panel::bottom("held bytes").resizable(true).default_size(200.0).show(ui, |ui| {
            ui.label(if head > 0 {
                format!("Will be sent after the {head}-byte header:")
            } else {
                "Will be sent:".into()
            });
            hex(ui, &self.bytes, None, false);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().id_salt((self.id, fields_view)).auto_shrink(false).show(ui, |ui| {
                let text = match &mut self.fields {
                    Some(fields) if fields_view => fields,
                    _ => &mut self.hex,
                };
                let edit = egui::TextEdit::multiline(text).code_editor().desired_width(f32::INFINITY);
                if ui.add(edit).changed() {
                    if fields_view { self.fields_edited() } else { self.hex_edited() }
                }
            });
        });
        true
    }
}
