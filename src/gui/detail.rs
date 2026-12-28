//! One flow: its fields and bytes, a form to send it again, and what Wireshark makes of it.

use std::{
    collections::HashSet,
    ops::Range,
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
};

use eframe::egui::{
    self, Align, FontId, Id, Layout, Margin, Rect, RichText, ScrollArea, Sense, Stroke, TextFormat, Ui, pos2,
    text::LayoutJob, vec2,
};

use super::{
    App,
    table::{day_and_clock, failed, kind_icon, method_color, status_color},
    theme::{bold, colors, icon, mono, strong, tint, title},
    widgets::{
        Look, Tone, button, callout, choice, depths, enabled, grip, item, one_line, select, since_shown, soft, spinner,
        switch, tab, tag,
    },
};
use crate::{
    decode::{self, Node, Part},
    pcap,
    store::{Flow, changed, joined},
    wire::Head,
};

#[derive(PartialEq, Clone, Copy, Default)]
pub enum Tab {
    #[default]
    Decoded,
    Resend,
    Wireshark,
}

struct View {
    flow: Flow,
    size: u64,
    version: u64,
    parts: Vec<Part>,
    request: Vec<u8>,
}

#[derive(Default)]
pub struct Detail {
    view: Option<View>,
    part: usize,
    fields: Fields,
    jump: bool,
    /// How much of the height the bytes have.
    share: Share,
    pub tab: Tab,
    edit: String,
    edit_for: u64,
    keep_length: bool,
    tshark: Arc<Mutex<Tshark>>,
}

/// The field tree and what was done to it.
#[derive(Default)]
struct Fields {
    chosen: Option<Range<usize>>,
    /// A field was clicked: show its bytes.
    jump: bool,
    /// Fields opened or closed by hand, against how they start.
    turned: HashSet<u64>,
}

/// Part of the height for the lower of two panes.
pub struct Share(f32);

impl Default for Share {
    fn default() -> Share {
        Share(0.45)
    }
}

/// Two panes above each other with a line to drag. `add` gets true for the upper one.
pub fn split(ui: &mut Ui, share: &mut Share, mut add: impl FnMut(&mut Ui, bool)) {
    let all = ui.available_rect_before_wrap();
    let low = (all.height() * share.0).clamp(50.0, (all.height() - 60.0).max(50.0));
    let edge = all.bottom() - low;
    for (rect, top) in [(all.with_max_y(edge - 8.0), true), (all.with_min_y(edge), false)] {
        let builder = egui::UiBuilder::new().max_rect(rect).id_salt(top).layout(Layout::top_down(Align::Min));
        ui.scope_builder(builder, |ui| {
            ui.set_clip_rect(rect.expand(1.0).intersect(ui.clip_rect()));
            add(ui, top);
        });
    }
    let line = Rect::from_x_y_ranges(all.x_range().shrink(all.width() * 0.4), edge - 5.0..=edge - 3.0);
    let c = colors(ui);
    ui.painter().rect_filled(line, 1, c.line);
    if let Some(to) = grip(ui, "between fields and bytes", line) {
        share.0 = ((all.bottom() - to.y - 4.0) / all.height()).clamp(0.1, 0.9);
    }
}

#[derive(Default)]
struct Tshark {
    flow: u64,
    running: bool,
    text: String,
}

/// Text for the editor, with plain line ends: only for requests that are text and that it can show smoothly.
pub fn editable(request: &[u8]) -> Option<String> {
    if request.len() > 256 * 1024 {
        return None;
    }
    std::str::from_utf8(request).ok().map(|s| s.replace("\r\n", "\n"))
}

/// Editor text back to bytes. Untouched text sends the captured bytes exactly.
pub fn wire_bytes(edit: &str, original: &[u8], fix_length: bool) -> Vec<u8> {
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

/// A field that is on the screen or could be scrolled to.
struct Row<'a> {
    node: &'a Node,
    depth: usize,
    key: u64,
    open: bool,
}

fn rows<'a>(nodes: &'a [Node], depth: usize, key: u64, turned: &HashSet<u64>, out: &mut Vec<Row<'a>>) {
    for (i, node) in nodes.iter().enumerate() {
        let key = (key ^ (i as u64 + 1)).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(23);
        let open = (depth < 1 || node.children.len() < 20) != turned.contains(&key);
        out.push(Row { node, depth, key, open });
        if open {
            rows(&node.children, depth + 1, key, turned, out);
        }
    }
}

/// Bytes as numbers and text. Half as many in a line when there is little room.
pub fn hex(ui: &mut Ui, data: &[u8], field: Option<&Range<usize>>, jump: bool) {
    let c = colors(ui);
    let font = FontId::monospace(12.5);
    let (height, digit) = ui.fonts_mut(|f| (f.row_height(&font) + 3.0, f.glyph_width(&font, '0')));
    let line = if ui.available_width() < digit * 78.0 { 8 } else { 16 };
    ui.spacing_mut().item_spacing.y = 0.0;
    let mut area = ScrollArea::both().id_salt("hex").auto_shrink(false);
    if let Some(range) = field.filter(|_| jump) {
        area = area.vertical_scroll_offset((range.start / line) as f32 * height);
    }
    let plain = TextFormat::simple(font, c.text);
    let quiet = TextFormat { color: tint(c.soft, 0.75), ..plain.clone() };
    let letters = TextFormat { color: c.accent, ..plain.clone() };
    let lit = |f: &TextFormat| TextFormat { background: tint(c.accent, 0.3), color: c.text, ..f.clone() };
    area.show_rows(ui, height, data.len().div_ceil(line), |ui, range| {
        for row in range {
            let start = row * line;
            let format = |i: usize, usual: &TextFormat| {
                if field.is_some_and(|r| r.contains(&i)) { lit(usual) } else { usual.clone() }
            };
            let mut job = LayoutJob::default();
            job.wrap.max_width = f32::INFINITY;
            job.append(&format!("{start:08x}   "), 0.0, quiet.clone());
            for i in start..start + line {
                match data.get(i) {
                    Some(b) => job.append(&format!("{b:02x}"), 0.0, format(i, if *b == 0 { &quiet } else { &plain })),
                    None => job.append("  ", 0.0, plain.clone()),
                }
                let both = field.is_some_and(|r| r.contains(&i) && r.contains(&(i + 1))) && i + 1 < start + line;
                let gap = if i % 8 == 7 { "  " } else { " " };
                job.append(gap, 0.0, if both { lit(&plain) } else { plain.clone() });
            }
            job.append(" ", 0.0, plain.clone());
            for (i, &byte) in data.iter().enumerate().take(start + line).skip(start) {
                let shown = byte.is_ascii_graphic() || byte == b' ';
                let c = if shown { byte as char } else { '.' };
                job.append(c.encode_utf8(&mut [0; 4]), 0.0, format(i, if shown { &letters } else { &quiet }));
            }
            let galley = ui.painter().layout_job(job);
            let (rect, _) = ui.allocate_exact_size(vec2(galley.size().x, height), Sense::hover());
            ui.painter().galley(rect.min, galley, c.text);
        }
    });
}

/// An editor for traffic: monospace on the sunken colour, filling what is left.
pub fn editor(ui: &mut Ui, id: impl std::hash::Hash + std::fmt::Debug, text: &mut String) -> egui::Response {
    let c = colors(ui);
    let frame = egui::Frame::new().fill(c.sunken).stroke(Stroke::new(1.0, c.line)).corner_radius(8);
    let frame = frame.inner_margin(Margin { left: 12, right: 4, top: 9, bottom: 4 });
    let shown = frame.show(ui, |ui| {
        // One name whatever is drawn around it, or typing would stop when a message appears.
        let id = Id::new(("editor", id));
        ScrollArea::vertical().id_salt(id).auto_shrink(false).show(ui, |ui| {
            let edit = egui::TextEdit::multiline(text).id(id).code_editor().frame(egui::Frame::NONE);
            let room = ui.available_height();
            ui.add_sized(
                [ui.available_width(), room],
                edit.margin(Margin::ZERO).desired_width(f32::INFINITY).font(FontId::monospace(13.0)),
            )
        })
    });
    let response = shown.inner.inner;
    if response.has_focus() {
        let line = Stroke::new(1.5, c.accent);
        ui.painter().rect_stroke(shown.response.rect, 8, line, egui::StrokeKind::Inside);
    }
    response
}

/// The arrows of the decoder's titles as an icon.
fn part_title(title: &str) -> (&'static str, String) {
    for (from, icon, to) in [
        ("-> ", icon::TO_SERVER, ""),
        ("<- ", icon::TO_CLIENT, ""),
        ("Client -> server", icon::TO_SERVER, "From the app"),
        ("Server -> client", icon::TO_CLIENT, "From the server"),
        ("Request", icon::TO_SERVER, "Request"),
        ("Response", icon::TO_CLIENT, "Response"),
    ] {
        if let Some(rest) = title.strip_prefix(from) {
            let words = format!("{to}{rest}");
            let mut letters = words.chars();
            let first = letters.next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
            return (icon, first + letters.as_str());
        }
    }
    ("", title.to_string())
}

impl Fields {
    /// The field tree. Only the rows on the screen are laid out.
    fn show(&mut self, ui: &mut Ui, nodes: &[Node], salt: (u64, usize)) {
        const HEIGHT: f32 = 24.0;
        let c = colors(ui);
        let mut all = Vec::new();
        rows(nodes, 0, 0, &self.turned, &mut all);
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut turn = None;
        ScrollArea::both().id_salt(salt).auto_shrink(false).show_rows(ui, HEIGHT, all.len(), |ui, range| {
            for row in &all[range] {
                // Cut first: a label can be a line of many megabytes.
                let label = decode::shown(row.node.label.chars().take(400).collect::<String>().as_bytes());
                let mut job = LayoutJob::default();
                job.wrap.max_width = f32::INFINITY;
                let font = FontId::monospace(13.0);
                match label.split_once(": ") {
                    Some((name, value)) if name.len() < 80 => {
                        job.append(&format!("{name}: "), 0.0, TextFormat::simple(font.clone(), c.soft));
                        job.append(value, 0.0, TextFormat::simple(font, c.text));
                    }
                    _ => job.append(&label, 0.0, TextFormat::simple(font, c.text)),
                }
                let galley = ui.painter().layout_job(job);
                let indent = 22.0 + row.depth as f32 * 18.0;
                let size = vec2((indent + galley.size().x + 12.0).max(ui.available_width()), HEIGHT);
                let (rect, response) = ui.allocate_exact_size(size, Sense::CLICK);
                response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::TreeItem, true, &label));
                let chosen = row.node.range.is_some() && row.node.range == self.chosen;
                let hover = ui.ctx().animate_bool(Id::new((salt, row.key)), response.hovered());
                let fill = if chosen { tint(c.accent, 0.2) } else { tint(c.text, hover * 0.05) };
                ui.painter().rect_filled(rect, 4, fill);
                if !row.node.children.is_empty() {
                    let t = ui.ctx().animate_bool(Id::new((salt, row.key, "open")), row.open);
                    caret(ui, pos2(rect.left() + indent - 11.0, rect.center().y), t);
                }
                let at = pos2(rect.left() + indent, rect.center().y - galley.size().y / 2.0);
                ui.painter().galley(at, galley, c.text);
                if response.clicked() {
                    self.chosen = row.node.range.clone();
                    self.jump = true;
                    if !row.node.children.is_empty() {
                        turn = Some(row.key);
                    }
                }
                response.context_menu(|ui| {
                    ui.set_width(180.0);
                    if item(ui, false, icon::COPY, "Copy this line").clicked() {
                        ui.ctx().copy_text(row.node.label.clone());
                        ui.close();
                    }
                });
            }
        });
        if let Some(key) = turn
            && !self.turned.remove(&key)
        {
            self.turned.insert(key);
        }
    }
}

impl Detail {
    pub fn open(&mut self) {
        (self.part, self.fields) = (0, Fields::default());
    }

    /// Re-reads and decodes the flow when it has changed.
    fn refresh(&mut self, app: &App, id: u64) {
        let store = &app.proxy.store;
        let (size, version) = (store.size(id), store.version());
        if self.view.as_ref().is_some_and(|v| v.flow.id == id && v.size == size && v.version == version) {
            return;
        }
        let Some(flow) = store.get(id) else { return };
        // Another flow changed, not this one.
        if let Some(v) = self.view.as_mut().filter(|v| v.flow.id == id && v.size == size) {
            (v.flow, v.version) = (flow, version);
            return;
        }
        let chunks = store.chunks(id).unwrap_or_default();
        let parts = decode::decode(&flow, &chunks);
        self.view = Some(View { flow, size, version, parts, request: joined(&chunks, true) });
    }

    /// Returns true when the user wants to go back to the list.
    pub fn show(&mut self, ui: &mut Ui, app: &App, id: u64, alone: bool) -> bool {
        self.refresh(app, id);
        let Some(view) = self.view.take_if(|v| v.flow.id == id) else {
            ui.label("This flow could not be read. Its file may have been deleted.");
            return alone && button(ui, Look::Plain, icon::BACK, "Back to the list").clicked();
        };
        let back = head(ui, &view.flow, alone);
        if app.proxy.store.is_cut(id) {
            let c = colors(ui).warn;
            callout(
                ui,
                c,
                icon::WARNING,
                "Only the start was kept. SharkHook keeps 16 MiB of each flow and 10 GiB in a project; the rest was passed on but not recorded.",
            );
        }
        let tabs = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            let http = view.flow.is_http();
            let mut tabs = vec![(Tab::Decoded, icon::TREE, "Decoded"), (Tab::Wireshark, icon::WIRESHARK, "Wireshark")];
            if http {
                tabs.insert(1, (Tab::Resend, icon::RESEND, "Edit and resend"));
            }
            let now = if self.tab == Tab::Resend && !http { Tab::Decoded } else { self.tab };
            for (which, icon, name) in tabs {
                if tab(ui, now == which, icon, name).clicked() {
                    self.tab = which;
                }
            }
        });
        let y = tabs.response.rect.bottom();
        ui.painter().hline(ui.max_rect().x_range(), y, Stroke::new(1.0, colors(ui).line));
        ui.add_space(2.0);
        match self.tab {
            Tab::Resend if view.flow.is_http() => self.resend(ui, app, &view),
            Tab::Wireshark => self.wireshark(ui, app, id),
            _ => self.decoded(ui, &view),
        }
        self.view = Some(view);
        back
    }

    fn decoded(&mut self, ui: &mut Ui, view: &View) {
        self.choose_part(ui, &view.parts);
        let Some(part) = view.parts.get(self.part).or_else(|| view.parts.first()) else {
            soft(ui, "Nothing was sent yet.");
            return;
        };
        if view.parts.iter().all(|p| p.data.is_empty() && p.nodes.is_empty()) {
            soft(ui, "No bytes were exchanged in this flow.");
            return;
        }
        let jump = std::mem::take(&mut self.jump);
        let c = colors(ui);
        let bytes = egui::Frame::new().fill(c.sunken).inner_margin(Margin { left: 10, right: 4, top: 8, bottom: 4 });
        let bytes = bytes.corner_radius(8).stroke(Stroke::new(1.0, c.line));
        split(ui, &mut self.share, |ui, top| {
            if top {
                self.fields.show(ui, &part.nodes, (view.flow.id, self.part));
            } else {
                bytes.show(ui, |ui| hex(ui, &part.data, self.fields.chosen.as_ref(), jump));
            }
        });
        self.jump = std::mem::take(&mut self.fields.jump);
    }

    fn choose_part(&mut self, ui: &mut Ui, parts: &[Part]) {
        let titles: Vec<_> = parts.iter().take(400).map(|p| part_title(&p.title)).collect();
        let font = FontId::proportional(14.0);
        let mut width = 0.0;
        for (_, title) in titles.iter().take(12) {
            let text = ui.painter().layout_no_wrap(title.clone(), font.clone(), egui::Color32::WHITE);
            width += text.size().x + 50.0;
        }
        let mut to = None;
        if parts.len() <= 12 && width < ui.available_width() {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (i, (icon, title)) in titles.iter().enumerate() {
                    if choice(ui, self.part == i, icon, title).clicked() {
                        to = Some(i);
                    }
                }
            });
        } else {
            ui.horizontal(|ui| {
                let (icon, name) = titles.get(self.part).cloned().unwrap_or_default();
                let room = (ui.available_width() - 170.0).clamp(120.0, 420.0);
                select(ui, icon, &name, room, |ui| {
                    for (i, (icon, title)) in titles.iter().enumerate() {
                        if item(ui, self.part == i, icon, title).clicked() {
                            to = Some(i);
                        }
                    }
                });
                if enabled(ui, self.part > 0, Look::Plain, icon::LEFT, "").on_hover_text("Previous part").clicked() {
                    to = Some(self.part - 1);
                }
                let more = self.part + 1 < parts.len();
                if enabled(ui, more, Look::Plain, icon::RIGHT, "").on_hover_text("Next part").clicked() {
                    to = Some(self.part + 1);
                }
                soft(ui, format!("{} of {}", self.part + 1, parts.len()));
            });
        }
        if let Some(part) = to {
            (self.part, self.fields) = (part, Fields::default());
        }
    }

    fn resend(&mut self, ui: &mut Ui, app: &App, view: &View) {
        if self.edit_for != view.flow.id {
            self.edit_for = view.flow.id;
            self.edit = editable(&view.request).unwrap_or_default();
        }
        let is_text = editable(&view.request).is_some();
        let send = ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter));
        let to = format!("{}, port {}", view.flow.host, view.flow.port);
        ui.horizontal_wrapped(|ui| {
            let clicked = button(ui, Look::Primary, icon::SEND, "Send").on_hover_text(format!("To {to} (Ctrl+Enter)")).clicked();
            if send || clicked {
                let bytes = if is_text {
                    wire_bytes(&self.edit, &view.request, !self.keep_length)
                } else {
                    view.request.clone()
                };
                let (proxy, notices, open, id) =
                    (app.proxy.clone(), app.notices.clone(), app.open_flow.clone(), view.flow.id);
                notices.say("resend", Tone::Busy, format!("Sending to {}. Waiting for the answer.", view.flow.host));
                app.runtime.spawn(async move {
                    match proxy.resend(id, bytes).await {
                        Ok(new) => {
                            *open.lock().unwrap() = Some(new);
                            notices.say("resend", Tone::Good, format!("Sent. The answer is flow {new}."));
                        }
                        Err(e) => notices.say("resend", Tone::Bad, format!("The request could not be sent: {e}")),
                    }
                });
            }
            if is_text {
                let mut fix = !self.keep_length;
                let accent = colors(ui).accent;
                switch(ui, &mut fix, accent, "Correct Content-Length")
                    .on_hover_text("Writes the length of the edited body into the header. Turn it off to send a wrong length on purpose.");
                self.keep_length = !fix;
                let changed = editable(&view.request).as_deref() != Some(&self.edit);
                if changed && button(ui, Look::Quiet, icon::UNDO, "Undo changes").clicked() {
                    self.edit = editable(&view.request).unwrap_or_default();
                }
            }
            // A label would wrap around the buttons.
            if ui.available_size_before_wrap().x > 60.0 + 7.0 * to.len() as f32 {
                soft(ui, format!("Goes to {to}"));
            }
        });
        if is_text {
            editor(ui, ("resend", view.flow.id), &mut self.edit);
        } else {
            let method = Head(view.request.clone()).method();
            let text = format!(
                "This {method} request holds binary data or is larger than 256 KiB, so it cannot be edited here. Send repeats it exactly as it was."
            );
            let c = colors(ui).info;
            callout(ui, c, icon::INFO, &text);
        }
    }

    /// Wireshark's own decoders, when Wireshark is installed.
    fn wireshark(&mut self, ui: &mut Ui, app: &App, id: u64) {
        let path = app.proxy.store.dir.join(format!("flow-{id}.pcap"));
        let program = |name: &str| {
            // On Windows by full path: a bare name is looked up next to this program first, often in Downloads.
            let installed = PathBuf::from(r"C:\Program Files\Wireshark").join(format!("{name}.exe"));
            if cfg!(windows) { installed } else { PathBuf::from(name) }
        };
        ui.horizontal_wrapped(|ui| {
            if button(ui, Look::Plain, icon::WIRESHARK, "Open in Wireshark").clicked() {
                match pcap::export(&app.proxy.store, &[id], &path) {
                    Ok(()) => match Command::new(program("wireshark")).arg(&path).spawn() {
                        Ok(_) => app.notices.say("wireshark", Tone::Good, "Opening in Wireshark."),
                        Err(e) => app.notices.saved(
                            "wireshark",
                            format!("Wireshark did not start ({e}). Is it installed? The capture is saved, so you can open it yourself."),
                            path.clone(),
                        ),
                    },
                    Err(e) => app.notices.say("wireshark", Tone::Bad, format!("The capture could not be saved: {e}")),
                }
            }
            let running = self.tshark.lock().unwrap().running;
            if enabled(ui, !running, Look::Plain, icon::TREE, "Decode here").on_hover_text("Uses tshark, which comes with Wireshark").clicked() {
                match pcap::export(&app.proxy.store, &[id], &path) {
                    Ok(()) => {
                        let (out, tshark, path) = (self.tshark.clone(), program("tshark"), path.clone());
                        *out.lock().unwrap() = Tshark { flow: id, running: true, text: String::new() };
                        std::thread::spawn(move || {
                            let text = match Command::new(tshark).arg("-r").arg(path).arg("-V").output() {
                                Ok(o) => String::from_utf8_lossy(&o.stdout).chars().take(400_000).collect(),
                                Err(e) => format!("tshark did not run ({e}).\nIt comes with Wireshark: install that and try again."),
                            };
                            *out.lock().unwrap() = Tshark { flow: id, running: false, text };
                            changed();
                        });
                    }
                    Err(e) => app.notices.say("wireshark", Tone::Bad, format!("The capture could not be saved: {e}")),
                }
            }
        });
        let tshark = self.tshark.lock().unwrap();
        if tshark.flow != id {
            soft(ui, "Wireshark knows many more protocols. The capture holds the decrypted traffic of this flow.");
            return;
        }
        if tshark.running {
            ui.horizontal(|ui| {
                spinner(ui, 16.0);
                soft(ui, "tshark is reading the flow.");
            });
            return;
        }
        let lines: Vec<&str> = tshark.text.lines().collect();
        let height = ui.text_style_height(&egui::TextStyle::Monospace);
        ScrollArea::both().id_salt("tshark").auto_shrink(false).show_rows(ui, height, lines.len(), |ui, rows| {
            for line in &lines[rows] {
                ui.add(egui::Label::new(mono(*line)).wrap_mode(egui::TextWrapMode::Extend).selectable(true));
            }
        });
    }
}

/// A caret that turns from right to down.
fn caret(ui: &Ui, at: egui::Pos2, t: f32) {
    let turn = egui::emath::Rot2::from_angle(t * std::f32::consts::FRAC_PI_2);
    let points = [vec2(-2.0, -3.5), vec2(1.8, 0.0), vec2(-2.0, 3.5)].map(|v| at + turn * v);
    ui.painter().add(egui::Shape::line(points.to_vec(), Stroke::new(1.5, colors(ui).soft)));
}

/// Who, what and when. Returns true when "back" was pressed.
fn head(ui: &mut Ui, flow: &Flow, alone: bool) -> bool {
    let mut back = false;
    ui.horizontal(|ui| {
        if alone {
            back = button(ui, Look::Plain, icon::BACK, "").on_hover_text("Back to the list (Esc)").clicked();
        }
        if flow.status > 0 {
            let color = status_color(ui, flow);
            tag(ui, color, &flow.status.to_string());
        }
        let method = if flow.method.is_empty() { flow.kind.to_uppercase() } else { flow.method.clone() };
        let color = method_color(ui, &flow.method);
        tag(ui, color, &method.chars().take(20).collect::<String>());
        soft(ui, format!("Flow {}", flow.id));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if button(ui, Look::Quiet, icon::COPY, "").on_hover_text("Copy the address").clicked() {
                ui.ctx().copy_text(flow.url());
            }
            let c = colors(ui).soft;
            one_line(ui, RichText::new(day_and_clock(flow.ms)).color(c));
        });
    });
    let c = colors(ui);
    let mut job = LayoutJob::default();
    job.append(kind_icon(&flow.kind), 0.0, TextFormat::simple(FontId::proportional(14.0), c.soft));
    let address = decode::shown(flow.url().chars().take(2000).collect::<String>().as_bytes());
    job.append(&address, 8.0, TextFormat::simple(FontId::monospace(13.5), c.text));
    job.wrap.max_rows = 2;
    job.wrap.break_anywhere = true;
    ui.add(egui::Label::new(job).selectable(true));
    if !flow.note.is_empty() {
        let color = if failed(flow) { c.bad } else { c.accent };
        ui.label(RichText::new(&flow.note).color(color));
    }
    back
}

/// What to do first, when no flow is chosen.
pub fn welcome(ui: &mut Ui, app: &App) -> Option<Start> {
    let rect: Rect = ui.available_rect_before_wrap();
    depths(ui, rect);
    let mut start = None;
    let c = colors(ui);
    let id = Id::new("welcome");
    ScrollArea::vertical().id_salt("welcome").auto_shrink(false).show(ui, |ui| {
        ui.add_space((rect.height() * 0.12).min(90.0));
        let side = ((rect.width() - 460.0) / 2.0).clamp(8.0, 90.0);
        let margin = Margin { left: side as i8, right: 8, top: 0, bottom: 12 };
        egui::Frame::new().inner_margin(margin).show(ui, |ui| {
            ui.set_max_width(460.0);
            ui.label(title("See what your app is saying").size(24.0));
            soft(ui, "Pick a flow on the left to look inside. If the list is still empty, start here:");
            ui.add_space(8.0);
            let bring = match app.proxy.http_addr() {
                Some(a) => format!("Set its HTTP proxy to {a} and let it trust SharkHook's certificate."),
                None => {
                    "Start the proxy above, set it in the app, and let the app trust SharkHook's certificate.".into()
                }
            };
            for (n, (icon, what, how, action, key)) in [
                (
                    icon::BROWSER,
                    "Browse",
                    "A separate browser, ready to use. Nothing is installed on your system.".to_string(),
                    "Open test browser",
                    Start::Browser,
                ),
                (icon::HTTP, "Bring another app", bring, "Show certificate", Start::Certificate),
                (
                    icon::TCP,
                    "No proxy settings?",
                    "Let SharkHook listen in front of the server, for TCP, TLS and UDP.".to_string(),
                    "Add a listener",
                    Start::Listener,
                ),
            ]
            .into_iter()
            .enumerate()
            {
                // One after the other.
                let t = since_shown(ui.ctx(), id.with(n), 0.18 + n as f32 * 0.08);
                ui.scope(|ui| {
                    ui.set_opacity(t);
                    let frame = egui::Frame::new().fill(c.raised).stroke(Stroke::new(1.0, c.line)).corner_radius(10);
                    frame.inner_margin(Margin::same(14)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new(icon).size(20.0).color(c.accent));
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 5.0;
                                ui.label(strong(what).family(bold()).size(15.0));
                                soft(ui, how);
                                let look = if n == 0 { Look::Primary } else { Look::Plain };
                                if button(ui, look, "", action).clicked() {
                                    start = Some(key);
                                }
                            });
                        });
                    });
                });
            }
            ui.add_space(4.0);
            soft(ui, "Only test systems you own or are allowed to test.");
        });
    });
    start
}

pub enum Start {
    Browser,
    Certificate,
    Listener,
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
