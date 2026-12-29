//! One flow: its request and response side by side, or for a stream its parts, fields and bytes. Protocols are
//! decoded as soon as they are looked at.

mod socket;

use std::{
    collections::HashSet,
    ops::Range,
    sync::{Arc, Mutex},
};

use eframe::egui::{
    self, Align, FontId, Id, Layout, Margin, Rect, RichText, ScrollArea, Sense, Stroke, TextFormat, Ui, pos2,
    text::LayoutJob, vec2,
};

use super::{
    App, Hand,
    message::{self, Show, Viewer},
    table::{day_and_clock, failed, kind_icon, method_color, status_color},
    theme::{bold, colors, icon, strong, tint, title},
    widgets::{
        Look, button, callout, choice, depths, enabled, grip, item, one_line, segmented, select, since_shown, soft, tag,
    },
};
use crate::{
    decode::{self, Node, Part},
    dissect, send,
    store::{Flow, Store, changed, joined},
    websocket,
};
use socket::Socket;

struct View {
    flow: Flow,
    size: u64,
    version: u64,
    parts: Vec<Part>,
    request: Vec<u8>,
    response: Vec<u8>,
    /// Whether the dissectors have been asked about it.
    asked: bool,
}

/// What the dissectors found, and for which flow and size of it.
#[derive(Default)]
struct Found {
    running: bool,
    ready: Option<(u64, u64, dissect::Layers)>,
}

/// The fields and bytes of one part among several.
#[derive(Default)]
struct Tree {
    part: usize,
    fields: Fields,
    jump: bool,
    /// How much of the height the bytes have.
    share: Share,
}

#[derive(Default)]
struct Side {
    viewer: Viewer,
    tree: Tree,
}

#[derive(Default)]
pub struct Detail {
    view: Option<View>,
    request: Side,
    response: Side,
    /// For what is not HTTP.
    stream: Tree,
    /// For a WebSocket.
    pub socket: Socket,
    /// How much of the width the response has.
    across: Share,
    /// Which of the two is shown when there is room for one.
    answer: bool,
    found: Arc<Mutex<Found>>,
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

/// Part of the room for the second of two panes.
pub struct Share(pub f32);

impl Default for Share {
    fn default() -> Share {
        Share(0.5)
    }
}

/// Two panes above each other with a line to drag. `add` gets true for the upper one.
pub fn split(ui: &mut Ui, share: &mut Share, add: impl FnMut(&mut Ui, bool)) {
    panes(ui, share, false, add);
}

/// Two panes, side by side or above each other, with a line to drag. `add` gets true for the first.
pub fn panes(ui: &mut Ui, share: &mut Share, across: bool, mut add: impl FnMut(&mut Ui, bool)) {
    let all = ui.available_rect_before_wrap();
    let (length, least) = if across { (all.width(), 220.0) } else { (all.height(), 60.0) };
    let second = if length < 2.0 * least { length / 2.0 } else { (length * share.0).clamp(least, length - least) };
    let (first, second, line) = if across {
        let edge = all.right() - second;
        let line = Rect::from_x_y_ranges(edge - 6.0..=edge - 4.0, all.y_range().shrink(all.height() * 0.4));
        (all.with_max_x(edge - 10.0), all.with_min_x(edge), line)
    } else {
        let edge = all.bottom() - second;
        let line = Rect::from_x_y_ranges(all.x_range().shrink(all.width() * 0.4), edge - 5.0..=edge - 3.0);
        (all.with_max_y(edge - 8.0), all.with_min_y(edge), line)
    };
    for (rect, is_first) in [(first, true), (second, false)] {
        let builder = egui::UiBuilder::new().max_rect(rect).id_salt(is_first).layout(Layout::top_down(Align::Min));
        ui.scope_builder(builder, |ui| {
            ui.set_clip_rect(rect.expand(1.0).intersect(ui.clip_rect()));
            add(ui, is_first);
        });
    }
    ui.advance_cursor_after_rect(all);
    let c = colors(ui);
    ui.painter().rect_filled(line, 1, c.line);
    if let Some(to) = grip(ui, &format!("panes {:?}", ui.id()), line) {
        let from_end = if across { all.right() - to.x - 5.0 } else { all.bottom() - to.y - 4.0 };
        share.0 = (from_end / length).clamp(0.1, 0.9);
    }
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

/// The whole tree as text, open or not.
fn outline(nodes: &[Node]) -> String {
    fn add(nodes: &[Node], depth: usize, out: &mut String) {
        for node in nodes {
            out.extend(std::iter::repeat_n("  ", depth));
            out.push_str(&node.label);
            out.push('\n');
            add(&node.children, depth + 1, out);
        }
    }
    let mut out = String::new();
    add(nodes, 0, &mut out);
    out
}

/// Bytes as numbers and text that can be selected. Half as many in a line when there is little room.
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
            ui.add(egui::Label::new(job).selectable(true).extend());
            ui.add_space(3.0);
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
            let mut colored =
                |ui: &Ui, text: &dyn egui::TextBuffer, wrap: f32| message::highlight(ui, text.as_str(), wrap);
            let edit =
                egui::TextEdit::multiline(text).id(id).code_editor().frame(egui::Frame::NONE).layouter(&mut colored);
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
                    if item(ui, false, icon::COPY, "Copy all fields").clicked() {
                        ui.ctx().copy_text(outline(nodes));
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

impl Tree {
    fn show(&mut self, ui: &mut Ui, salt: (u64, usize), parts: &[&Part]) {
        if parts.iter().all(|p| p.data.is_empty() && p.nodes.is_empty()) {
            soft(ui, "No bytes were exchanged here.");
            return;
        }
        self.choose(ui, parts);
        let Some(part) = parts.get(self.part).or_else(|| parts.first()) else { return };
        let jump = std::mem::take(&mut self.jump);
        let salt = (salt.0, salt.1 * 1000 + self.part);
        // What the dissectors found has fields but no bytes of its own. In a low pane the fields come first.
        if part.data.is_empty() || ui.available_height() < 140.0 {
            self.fields.show(ui, &part.nodes, salt);
            return;
        }
        let c = colors(ui);
        let bytes = egui::Frame::new().fill(c.sunken).inner_margin(Margin { left: 10, right: 4, top: 8, bottom: 4 });
        let bytes = bytes.corner_radius(8).stroke(Stroke::new(1.0, c.line));
        let (fields, share) = (&mut self.fields, &mut self.share);
        split(ui, share, |ui, top| {
            if top {
                fields.show(ui, &part.nodes, salt);
            } else {
                bytes.show(ui, |ui| {
                    // The button stands beside the bytes, not over them.
                    let mut room = ui.available_rect_before_wrap();
                    let at = Rect::from_min_size(room.right_top() - vec2(32.0, 0.0), vec2(32.0, 32.0));
                    room.max.x = at.left() - 2.0;
                    ui.scope_builder(egui::UiBuilder::new().max_rect(room), |ui| {
                        hex(ui, &part.data, fields.chosen.as_ref(), jump);
                    });
                    ui.scope_builder(egui::UiBuilder::new().max_rect(at), |ui| {
                        if button(ui, Look::Quiet, icon::COPY, "").on_hover_text("Copy all of these bytes").clicked() {
                            ui.ctx().copy_text(message::hex_text(&part.data));
                        }
                    });
                });
            }
        });
        self.jump = std::mem::take(&mut self.fields.jump);
    }

    fn choose(&mut self, ui: &mut Ui, parts: &[&Part]) {
        if parts.len() < 2 {
            self.part = 0;
            return;
        }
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
                let room = (ui.available_width() - 170.0).clamp(80.0, 420.0);
                select(ui, icon, &name, room, |ui| {
                    for (i, (icon, title)) in titles.iter().enumerate() {
                        if item(ui, self.part == i, icon, title).clicked() {
                            to = Some(i);
                        }
                    }
                });
                if enabled(ui, self.part > 0, Look::Plain, icon::LEFT, "").on_hover_text("Previous part").clicked() {
                    to = Some(self.part.saturating_sub(1));
                }
                let more = self.part + 1 < parts.len();
                if enabled(ui, more, Look::Plain, icon::RIGHT, "").on_hover_text("Next part").clicked() {
                    to = Some(self.part + 1);
                }
                if ui.available_width() > 60.0 {
                    soft(ui, format!("{} of {}", (self.part + 1).min(parts.len()), parts.len()));
                }
            });
        }
        if let Some(part) = to {
            (self.part, self.fields) = (part, Fields::default());
        }
    }
}

/// The parts the dissectors' answer adds, named after the side they belong to.
fn protocols(flow: &Flow, layers: dissect::Layers) -> Vec<Part> {
    let names = match flow.kind.as_str() {
        "udp" => ["-> protocols", "<- protocols"],
        _ if flow.is_http() => ["Request protocols", "Response protocols"],
        _ => ["Client -> server: protocols", "Server -> client: protocols"],
    };
    names
        .into_iter()
        .zip([layers.client, layers.server])
        .filter(|(_, nodes)| !nodes.is_empty())
        .map(|(title, nodes)| Part { title: title.into(), data: Vec::new(), nodes })
        .collect()
}

impl Detail {
    pub fn open(&mut self) {
        for tree in [&mut self.request.tree, &mut self.response.tree, &mut self.stream] {
            (tree.part, tree.fields) = (0, Fields::default());
        }
        self.answer = false;
    }

    /// Shows the given view of request and response.
    pub fn view_as(&mut self, show: Show) {
        (self.request.viewer.show, self.response.viewer.show) = (show, show);
    }

    /// Re-reads and decodes the flow when it has changed.
    fn refresh(&mut self, store: &Store, id: u64) {
        let (size, version) = (store.size(id), store.version());
        let same = |v: &View| v.flow.id == id && (v.size == size || v.flow.is_websocket());
        if self.view.as_ref().is_some_and(|v| same(v) && v.version == version) {
            return;
        }
        let Some(flow) = store.get(id) else { return };
        // Another flow changed, not this one.
        if let Some(v) = self.view.as_mut().filter(|v| same(v)) {
            (v.flow, v.version) = (flow, version);
            return;
        }
        let chunks = match flow.is_websocket() {
            // Its messages are read as they come, by `socket`.
            true => store.chunks_from(id, &mut 0, 1024 * 1024).map(websocket::opening),
            false => store.chunks(id),
        };
        let chunks = chunks.unwrap_or_default();
        let parts = decode::decode(&flow, &chunks);
        let (request, response) = (joined(&chunks, true), joined(&chunks, false));
        self.view = Some(View { flow, size, version, parts, request, response, asked: false });
    }

    /// Has the protocols looked up, away from the window and one flow at a time, and adds what came back.
    fn dissect(&mut self, app: &App) {
        let Some(view) = &mut self.view else { return };
        let mut found = self.found.lock().unwrap();
        if found.ready.as_ref().is_some_and(|r| r.0 == view.flow.id && r.1 == view.size) {
            let Some((_, _, layers)) = found.ready.take() else { return };
            let parts = protocols(&view.flow, layers);
            // Before our own reading of the bytes: they know more.
            view.parts.splice(0..0, parts);
            return;
        }
        let wanted = !view.flow.is_http()
            || self.request.viewer.show == Show::Decoded
            || self.response.viewer.show == Show::Decoded;
        if !wanted || view.asked || found.running {
            return;
        }
        (view.asked, found.running) = (true, true);
        let (store, found, id, size) = (app.proxy.clone(), self.found.clone(), view.flow.id, view.size);
        std::thread::spawn(move || {
            let layers = dissect::dissect(&store.store, id);
            let mut found = found.lock().unwrap();
            found.running = false;
            found.ready = layers.map(|l| (id, size, l));
            drop(found);
            changed();
        });
    }

    /// Returns true when the user wants to go back to the list.
    pub fn show(&mut self, ui: &mut Ui, app: &App, id: u64, alone: bool) -> bool {
        self.refresh(&app.proxy.store, id);
        if self.view.as_ref().is_none_or(|v| v.flow.id != id) {
            ui.label("This flow could not be read. Its file may have been deleted.");
            return alone && button(ui, Look::Plain, icon::BACK, "Back to the list").clicked();
        }
        self.dissect(app);
        let Some(view) = self.view.take() else { return false };
        let back = head(ui, app, &view, alone);
        if app.proxy.store.is_cut(id) {
            let c = colors(ui).warn;
            callout(
                ui,
                c,
                icon::WARNING,
                "Only the start was kept. SharkHook keeps 16 MiB of each flow and 10 GiB in a project; the rest was passed on but not recorded.",
            );
        }
        if view.flow.is_websocket() {
            if self.socket.read(&app.proxy.store, &view.flow) {
                ui.ctx().request_repaint();
            }
            self.socket.show(ui);
        }
        if view.flow.is_websocket() && !self.socket.opening {
            // Its messages are shown.
        } else if view.flow.is_http() {
            self.messages(ui, &view);
        } else {
            let parts: Vec<&Part> = view.parts.iter().collect();
            if parts.is_empty() {
                soft(ui, "Nothing was sent yet.");
            } else {
                self.stream.show(ui, (id, 0), &parts);
            }
        }
        self.view = Some(view);
        back
    }

    fn messages(&mut self, ui: &mut Ui, view: &View) {
        let c = colors(ui);
        let across = ui.available_width() >= 640.0;
        if !across {
            segmented(ui, &mut self.answer, c.accent, &[(false, "Request"), (true, "Response")]);
        }
        let (request, response, id) = (&mut self.request, &mut self.response, view.flow.id);
        let mut one = |ui: &mut Ui, answer: bool| {
            let (side, name, color, bytes) = if answer {
                (&mut *response, "Response", c.good, &view.response)
            } else {
                (&mut *request, "Request", c.info, &view.request)
            };
            let parts: Vec<&Part> = view.parts.iter().filter(|p| p.title.starts_with(name)).collect();
            let Side { viewer, tree } = side;
            let mut decoded = |ui: &mut Ui| tree.show(ui, (id, usize::from(answer)), &parts);
            viewer.show(ui, name, color, bytes, Some(&mut decoded));
        };
        if across {
            panes(ui, &mut self.across, true, |ui, first| one(ui, !first));
        } else {
            one(ui, self.answer);
        }
    }
}

/// A caret that turns from right to down.
fn caret(ui: &Ui, at: egui::Pos2, t: f32) {
    let turn = egui::emath::Rot2::from_angle(t * std::f32::consts::FRAC_PI_2);
    let points = [vec2(-2.0, -3.5), vec2(1.8, 0.0), vec2(-2.0, 3.5)].map(|v| at + turn * v);
    ui.painter().add(egui::Shape::line(points.to_vec(), Stroke::new(1.5, colors(ui).soft)));
}

/// Who, what and when, and where it can go. Returns true when "back" was pressed.
fn head(ui: &mut Ui, app: &App, view: &View, alone: bool) -> bool {
    let flow = &view.flow;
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
            if flow.is_http() {
                let words = ui.available_width() > 420.0;
                let target = send::target_of(flow);
                let tip = "Send to Intruder, to try many values (Ctrl+I)";
                let text = if words { "Intruder" } else { "" };
                if button(ui, Look::Plain, icon::START, text).on_hover_text(tip).clicked() {
                    app.hand(Hand::Intruder(target.clone(), view.request.clone()));
                }
                let tip = "Send to Repeater, to change it and send it again (Ctrl+R)";
                let text = if words { "Repeater" } else { "" };
                if button(ui, Look::Primary, icon::RESEND, text).on_hover_text(tip).clicked() {
                    app.hand(Hand::Repeater(target, view.request.clone()));
                }
            }
            if ui.available_width() > 190.0 {
                let c = colors(ui).soft;
                one_line(ui, RichText::new(day_and_clock(flow.ms)).color(c));
            }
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
